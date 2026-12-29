#!perl
use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/lib";
use NisabaWebTest;
use Test::More;
use Mojo::Util ();
use Test::Mojo;
use App::Nisaba::WebUtil         ();
use App::Nisaba::WebSSO::Storage ();

eval { require App::Nisaba::Web };
plan skip_all => "App::Nisaba::Web failed to load: $@" if $@;

# A client with a secret, so the auth-method vetoes have something to check.
# Signing keys are the provider's, not the client's; the stored secret here is
# deliberately cleartext, standing in for a directory written before hashing.
my $client = FakeEntry->new(
	oidcClientId                 => 'testclient',
	oidcClientSecret             => 'sekret',
	oidcTokenEndpointAuthMethod  => 'client_secret_basic',
	oidcIdTokenSignedResponseAlg => 'RS256',
);

# The provider's own signing key set, which every client's RS256 ID tokens are
# signed with.
my $provider = FakeEntry->new(
	cn               => 'provider',
	oidcProviderJwks =>
		'{"keys":[{"kty":"RSA","n":"oldmodulus","e":"AQAB","kid":"k1","use":"sig","alg":"RS256","d":"oldpriv"}]}',
);

my @added;            # addOIDCClient calls
my @updated;          # oidcClientUpdate calls
my @multi_added;      # oidcClientAddMultiValue calls
my @multi_removed;    # oidcClientRemoveMultiValue calls
my @deleted;          # deleteOIDCClient calls
my @provider_jwks;    # setOIDCProviderJwks calls

sub _install_stubs {
	my ( $app, %overrides ) = @_;
	my %methods = (
		error                      => sub { 0 },
		errorString                => sub { '' },
		errorblank                 => sub { },
		oidcbaseConfigured         => sub { 1 },
		netgroupbaseConfigured     => sub { 0 },
		addOIDCClient              => sub { my ( $s, $a ) = @_; push @added, $a; return 1 },
		getOIDCClientEntry         => sub { return $client },
		getOIDCProviderEntry       => sub { return $provider },
		setOIDCProviderJwks        => sub { my ( $s, $a ) = @_; push @provider_jwks, $a; return 1 },
		oidcClientUpdate           => sub { my ( $s, $a ) = @_; push @updated, $a; return 1 },
		oidcClientAddMultiValue    => sub { my ( $s, $a ) = @_; push @multi_added, $a; return 1 },
		oidcClientRemoveMultiValue => sub { my ( $s, $a ) = @_; push @multi_removed, $a; return 1 },
		deleteOIDCClient           => sub { push @deleted, $_[1]; return 1 },
		%overrides,
	);
	my $fake = bless { ini => { '' => {} } }, 'FakePT';
	Mojo::Util::monkey_patch( 'FakePT', %methods );
	$app->helper( pt => sub { $fake } );
} ## end sub _install_stubs

my $t = Test::Mojo->new('App::Nisaba::Web');
_install_stubs( $t->app );

$t->ua->on(
	start => sub {
		my ( $ua, $tx ) = @_;
		return unless $tx->req->method eq 'POST';
		my $host = $tx->req->url->to_abs->host_port // 'localhost';
		$tx->req->headers->referrer("http://$host/");
		$tx->req->headers->header( 'X-CSRF-Token' => 'testcsrf' );
	}
);
$t->app->hook( before_dispatch => sub { $_[0]->session( admin_user => 'admin', csrf_token => 'testcsrf' ) } );

# ── create: signingAlg=none is rejected ───────────────────────────────────────

@added = ();
$t->post_ok( '/oidc',
	form => { clientType => 'confidential', signingAlg => 'none', redirectURIs => 'https://app.example.com/cb' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/add}, 'create with signingAlg=none is bounced back to the add form' );
is( scalar(@added), 0, 'no OIDC client was created with alg=none' );

# ── update: alg=none is rejected, no write performed ──────────────────────────

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'idTokenSignedResponseAlg', value => 'none' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/testclient}, 'update alg=none redirects back to the client' );
is( scalar(@updated), 0, 'no update was written for alg=none' );

# ── update: clearing the alg is rejected (would fall back to unsigned) ─────────

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'idTokenSignedResponseAlg', value => '' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/testclient}, 'clearing the alg is rejected' );
is( scalar(@updated), 0, 'no update was written when clearing the alg' );

# ── update: RS256 is accepted and written ─────────────────────────────────────

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'idTokenSignedResponseAlg', value => 'RS256' } )->status_is(302);
is( scalar(@updated),       1,                              'RS256 update is written' );
is( $updated[0]{attribute}, 'oidcIdTokenSignedResponseAlg', 'correct attribute updated' );
is( $updated[0]{value},     'RS256',                        'RS256 stored as the signing algorithm' );

# ── update: unimplemented token endpoint auth methods are rejected ────────────

for my $method (qw(private_key_jwt client_secret_jwt bogus_method)) {
	@updated = ();
	$t->post_ok( '/oidc/testclient', form => { action => 'authMethod', value => $method } )
		->status_is(302)
		->header_like( Location => qr{/oidc/testclient}, "auth method '$method' bounces back to the client" );
	is( scalar(@updated), 0, "no update written for unimplemented auth method '$method'" );
}

# ── update: 'none' cannot be set while a secret is stored ────────────────────
# The provider reads 'none' as "this client cannot authenticate, so do not ask
# it to". Leaving a secret behind means the token endpoint accepts anyone
# presenting that client_id while the entry still looks credentialled.

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'authMethod', value => 'none' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/testclient}, "auth method 'none' bounces back while a secret exists" );
is( scalar(@updated), 0, "no update written for 'none' on a client that still has a secret" );

{
	local $client->{attrs}{oidcClientSecret}             = '';
	local $client->{attrs}{oidcIdTokenSignedResponseAlg} = 'RS256';
	@updated = ();
	$t->post_ok( '/oidc/testclient', form => { action => 'authMethod', value => 'none' } )->status_is(302);
	is( scalar(@updated), 1, "'none' is accepted once the secret is gone" );
}

# ── provider keys: rotation replaces nothing, it prepends ────────────────────
# There is one signing key set for the whole provider — every relying party
# validates against the single published set, so a key per client would
# isolate nothing. The new private key goes first; the previous key is
# retained as a public-only entry so already-issued ID tokens keep verifying.

@provider_jwks = ();
$t->post_ok( '/oidc/provider-keys', form => {} )
	->status_is(302)
	->header_like( Location => qr{/oidc$}, 'provider key rotation returns to the client list' );
is( scalar(@provider_jwks), 1, 'rotation wrote a new provider key set' );
my $rotated = Mojo::JSON::decode_json( $provider_jwks[0]{jwks} );
is( scalar @{ $rotated->{keys} }, 2, 'rotated JWKS keeps the previous key' );
ok( defined $rotated->{keys}[0]{d}, 'new first key holds private material' );
isnt( $rotated->{keys}[0]{kid}, 'k1', 'new key has a fresh kid' );
is( $rotated->{keys}[1]{kid}, 'k1',         'previous key is retained' );
is( $rotated->{keys}[1]{n},   'oldmodulus', 'previous public modulus is retained' );
ok( !defined $rotated->{keys}[1]{d}, 'previous key is stripped to public components' );

# The private half never reaches the page: only public components are shown.
$t->get_ok('/oidc')
	->status_is(200)
	->content_like( qr/oldmodulus/, 'the provider public key is displayed' )
	->content_unlike( qr/oldpriv/, 'the provider private exponent is never rendered' );

# ── provider keys: rotation retains at most two previous keys ────────────────

$provider->{attrs}{oidcProviderJwks} = Mojo::JSON::encode_json(
	{
		keys => [
			{ kty => 'RSA', n => 'n1', e => 'AQAB', kid => 'r1', d => 'priv1' },
			{ kty => 'RSA', n => 'n2', e => 'AQAB', kid => 'r2' },
			{ kty => 'RSA', n => 'n3', e => 'AQAB', kid => 'r3' },
		]
	}
);
@provider_jwks = ();
$t->post_ok( '/oidc/provider-keys', form => {} )->status_is(302);
my $capped = Mojo::JSON::decode_json( $provider_jwks[0]{jwks} );
is( scalar @{ $capped->{keys} }, 3, 'rotation caps the set at the new key plus two previous' );
is_deeply(
	[ map { $_->{kid} } @{ $capped->{keys} }[ 1, 2 ] ],
	[ 'r1', 'r2' ],
	'the two newest previous keys are retained; the oldest is dropped'
);

# ── provider keys: generated on demand when the provider has none ────────────

@provider_jwks = ();
_install_stubs( $t->app, getOIDCProviderEntry => sub { return undef } );
$t->get_ok('/oidc')->status_is(200)->content_like( qr/No provider signing key/, 'a missing key is flagged' );
$t->post_ok( '/oidc/provider-keys', form => {} )->status_is(302);
is( scalar(@provider_jwks), 1, 'a provider with no key gets one generated' );
ok( defined Mojo::JSON::decode_json( $provider_jwks[0]{jwks} )->{keys}[0]{d},
	'the generated set holds private material' );
is( scalar @{ Mojo::JSON::decode_json( $provider_jwks[0]{jwks} )->{keys} }, 1, 'and nothing else' );

_install_stubs( $t->app );

# ── create: confidential client success ───────────────────────────────────────

@added         = ();
@updated       = ();
@provider_jwks = ();
$t->post_ok(
	'/oidc',
	form => {
		clientType   => 'confidential',
		signingAlg   => 'RS256',
		clientName   => 'My App',
		redirectURIs => "https://app.example.com/cb\nhttps://app.example.com/cb2",
		scopes       => 'openid profile email',
		grantTypes   => 'authorization_code refresh_token',
	}
)->status_is( 200, 'create renders the client page directly' );

is( scalar(@added), 1, 'one client created' );
like( $added[0]{clientId}, qr/^[a-z0-9]{24}$/, 'client ID is auto-generated' );
# The directory gets a salted digest, never the secret itself.
like( $added[0]{clientSecret}, qr/^\{SSHA256\}[A-Za-z0-9+\/=]+$/, 'the stored client secret is hashed' );
unlike( $added[0]{clientSecret}, qr/^[A-Za-z0-9_-]{48}$/, 'and is not the cleartext secret' );
is( $added[0]{authMethod},               'client_secret_basic', 'confidential default auth method' );
is( $added[0]{idTokenSignedResponseAlg}, 'RS256',               'signing algorithm stored' );
is_deeply(
	$added[0]{redirectURIs},
	[ 'https://app.example.com/cb', 'https://app.example.com/cb2' ],
	'redirect URIs parsed one per line'
);
is_deeply( $added[0]{scopes},     [qw(openid profile email)],             'scopes stored as the allow-list' );
is_deeply( $added[0]{grantTypes}, [qw(authorization_code refresh_token)], 'grant types stored' );

# The cleartext exists only in this one response, for the admin to copy.
my ($shown_secret) = $t->tx->res->body =~ /id="new-client-secret"\s+value="([A-Za-z0-9_-]{48})"/;
ok( $shown_secret, 'the one-time cleartext secret is shown in the response' );
ok( App::Nisaba::WebUtil::client_secret_matches( $shown_secret, $added[0]{clientSecret} ),
	'and the stored digest is the digest of it' );
unlike( $t->tx->res->body, qr/\Q$added[0]{clientSecret}\E/, 'the digest itself is not rendered' );

# Registering a client does not mint a key for it — the provider already has
# one, and it is what signs.
ok( !grep( { $_->{attribute} eq 'oidcJwks' } @updated ), 'create writes no per-client signing key' );
is( scalar(@provider_jwks), 0, 'and leaves the existing provider key alone' );

# On a fresh install with no provider key at all, the first registration
# provisions one: otherwise the token endpoint would answer server_error.
@added         = ();
@provider_jwks = ();
_install_stubs( $t->app, getOIDCProviderEntry => sub { return undef } );
$t->post_ok( '/oidc',
	form => { clientType => 'confidential', signingAlg => 'RS256', redirectURIs => 'https://first.example.com/cb' }
)->status_is(200);
is( scalar(@provider_jwks), 1, 'the first registration provisions the provider signing key' );
ok( defined Mojo::JSON::decode_json( $provider_jwks[0]{jwks} )->{keys}[0]{d},
	'the provisioned set holds private material' );

_install_stubs( $t->app );
@provider_jwks = ();

# ── create: public client gets no secret ─────────────────────────────────────

@added = ();
$t->post_ok( '/oidc',
	form => { clientType => 'public', signingAlg => 'RS256', redirectURIs => 'https://spa.example.com/cb' } )
	->status_is(200);
is( scalar(@added), 1, 'public client created' );
ok( !exists $added[0]{clientSecret}, 'public client has no secret' );
is( $added[0]{authMethod}, 'none', 'public client auth method is none' );

# ── create: HS256 for a public client is vetoed ──────────────────────────────

@added = ();
$t->post_ok( '/oidc',
	form => { clientType => 'public', signingAlg => 'HS256', redirectURIs => 'https://spa.example.com/cb' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/add}, 'HS256 for a public client bounces back to the add form' );
is( scalar(@added), 0, 'no public HS256 client was created' );

# ── create: redirect URIs are validated ──────────────────────────────────────

@added = ();
$t->post_ok( '/oidc', form => { clientType => 'confidential', signingAlg => 'RS256', redirectURIs => 'not-a-uri' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/add}, 'a relative redirect URI is rejected' );
is( scalar(@added), 0, 'no client created with an invalid redirect URI' );

@added = ();
$t->post_ok( '/oidc', form => { clientType => 'confidential', signingAlg => 'RS256', redirectURIs => '' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/add}, 'at least one redirect URI is required' );
is( scalar(@added), 0, 'no client created without redirect URIs' );

# ── update: clearing the secret is vetoed while depended upon ─────────────────

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'clientSecret', value => '' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/testclient}, 'clearing a depended-upon secret is rejected' );
is( scalar(@updated), 0, 'no update written when clearing the secret' );

# ── update: regenerateSecret writes a fresh secret ────────────────────────────

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'regenerateSecret' } )
	->status_is( 200, 'regenerateSecret renders the client page directly' );
my ($sec_update) = grep { $_->{attribute} eq 'oidcClientSecret' } @updated;
ok( $sec_update, 'regenerateSecret wrote a new secret' );
like( $sec_update->{value}, qr/^\{SSHA256\}/, 'the regenerated secret is stored hashed' );
my ($shown_regen) = $t->tx->res->body =~ /id="new-client-secret"\s+value="([A-Za-z0-9_-]{48})"/;
ok( $shown_regen, 'the one-time cleartext secret is shown in the response' );
ok( App::Nisaba::WebUtil::client_secret_matches( $shown_regen, $sec_update->{value} ),
	'and the stored digest is the digest of it' );

# ── update: multi-value add/remove actions ────────────────────────────────────

@multi_added = ();
$t->post_ok( '/oidc/testclient', form => { action => 'redirectURI_add', value => 'https://new.example.com/cb' } )
	->status_is(302);
is( $multi_added[0]{attribute}, 'oidcRedirectURI',            'redirectURI_add targets the right attribute' );
is( $multi_added[0]{value},     'https://new.example.com/cb', 'redirectURI_add passes the value' );

@multi_removed = ();
$t->post_ok( '/oidc/testclient', form => { action => 'scope_remove', value => 'email' } )->status_is(302);
is( $multi_removed[0]{attribute}, 'oidcScope', 'scope_remove targets the right attribute' );
is( $multi_removed[0]{value},     'email',     'scope_remove passes the value' );

@multi_added = ();
$t->post_ok( '/oidc/testclient',
	form => { action => 'postLogoutRedirectURI_add', value => 'https://app.example.com/bye' } )->status_is(302);
is( $multi_added[0]{attribute}, 'oidcPostLogoutRedirectURI', 'postLogoutRedirectURI_add targets the right attribute' );

# ── update: added URIs get the same validation as create ─────────────────────
# A relative or whitespace-containing URI would never survive the SSO
# provider's exact-match redirect checks; refuse to store one.

@multi_added = ();
$t->post_ok( '/oidc/testclient', form => { action => 'redirectURI_add', value => '/relative/callback' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/testclient}, 'a relative redirect URI is rejected' );
is( scalar(@multi_added), 0, 'no value written for a relative redirect URI' );

@multi_added = ();
$t->post_ok( '/oidc/testclient',
	form => { action => 'redirectURI_add', value => 'https://new.example.com/cb with space' } )->status_is(302);
is( scalar(@multi_added), 0, 'no value written for a redirect URI containing whitespace' );

@multi_added = ();
$t->post_ok( '/oidc/testclient', form => { action => 'postLogoutRedirectURI_add', value => 'not-a-uri' } )
	->status_is(302);
is( scalar(@multi_added), 0, 'no value written for a relative post-logout redirect URI' );

# ── redirect URIs: schemes that cannot receive a code are refused ────────────
# javascript: is the one that matters — it reaches an href in the admin UI —
# but none of these can carry an authorization code anywhere.

for my $bad ( 'javascript:alert(1)', 'data:text/html,<script>alert(1)</script>',
	'vbscript:msgbox', 'file:///etc/passwd', )
{
	@multi_added = ();
	$t->post_ok( '/oidc/testclient', form => { action => 'redirectURI_add', value => $bad } )->status_is(302);
	is( scalar(@multi_added), 0, "no value written for redirect URI '$bad'" );
}

# OIDC Core 3.1.2.1: a redirect_uri MUST NOT carry a fragment.
@multi_added = ();
$t->post_ok( '/oidc/testclient', form => { action => 'redirectURI_add', value => 'https://app.example.com/cb#frag' } )
	->status_is(302);
is( scalar(@multi_added), 0, 'no value written for a redirect URI with a fragment' );

# OIDC Registration 2: a web client's redirect URIs must be https, not
# localhost. The fixture client has no oidcApplicationType, which defaults to
# web.
for my $bad ( 'http://app.example.com/cb', 'https://localhost:8080/cb', 'https://127.0.0.1/cb' ) {
	@multi_added = ();
	$t->post_ok( '/oidc/testclient', form => { action => 'redirectURI_add', value => $bad } )->status_is(302);
	is( scalar(@multi_added), 0, "no value written for web-client redirect URI '$bad'" );
}

# A native client may use a loopback or private-use scheme.
{
	local $client->{attrs}{oidcApplicationType} = 'native';
	for my $good ( 'http://127.0.0.1:8080/cb', 'com.example.app:/oauth' ) {
		@multi_added = ();
		$t->post_ok( '/oidc/testclient', form => { action => 'redirectURI_add', value => $good } )->status_is(302);
		is( scalar(@multi_added), 1, "native client may register '$good'" );
	}
}

# The same rules apply to post-logout redirect URIs; the browser lands there too.
@multi_added = ();
$t->post_ok( '/oidc/testclient', form => { action => 'postLogoutRedirectURI_add', value => 'javascript:alert(1)' } )
	->status_is(302);
is( scalar(@multi_added), 0, 'no value written for a javascript: post-logout redirect URI' );

# ── display URIs are constrained to http(s) ──────────────────────────────────
# These are rendered as an href or an img src on the SSO consent screen, in the
# origin that holds the session cookie. HTML escaping leaves javascript:
# untouched, so refusing it on write is what stops an OIDC admin turning a
# client registration into stored XSS.

for my $field (qw(clientURI logoURI policyURI tosURI)) {
	@updated = ();
	$t->post_ok( '/oidc/testclient', form => { action => $field, value => 'javascript:alert(document.cookie)' } )
		->status_is(302)
		->header_like( Location => qr{/oidc/testclient}, "$field: javascript: bounces back" );
	is( scalar(@updated), 0, "no update written for a javascript: $field" );

	@updated = ();
	$t->post_ok( '/oidc/testclient', form => { action => $field, value => 'https://app.example.com/x' } )
		->status_is(302);
	is( scalar(@updated), 1, "$field accepts an https URL" );

	# Clearing an optional field stays allowed.
	@updated = ();
	$t->post_ok( '/oidc/testclient', form => { action => $field, value => '' } )->status_is(302);
	is( scalar(@updated), 1, "$field can still be cleared" );
} ## end for my $field (qw(clientURI logoURI policyURI tosURI))

# ── registration fields the provider does not act on are not offered ─────────
# A control that writes a value nothing reads is worse than no control: an
# operator who sets an ID-token encryption algorithm has every reason to
# believe their tokens are encrypted, and they are not.

for my $unimplemented (
	qw(subjectType sectorIdentifierURI jwksURI requireAuthTime initiateLoginURI
	idTokenEncryptedResponseAlg idTokenEncryptedResponseEnc
	userInfoSignedResponseAlg userInfoEncryptedResponseAlg userInfoEncryptedResponseEnc
	requestObjectSigningAlg requestObjectEncryptionAlg requestObjectEncryptionEnc
	tokenEndpointAuthSigningAlg)
	)
{
	@updated = ();
	$t->post_ok( '/oidc/testclient', form => { action => $unimplemented, value => 'whatever' } )->status_is(302);
	is( scalar(@updated), 0, "'$unimplemented' is not a settable field" );
} ## end for my $unimplemented ( qw(subjectType sectorIdentifierURI jwksURI requireAuthTime initiateLoginURI...))

$t->get_ok('/oidc/testclient')
	->status_is(200)
	->content_unlike( qr/modal-idTokenEncryptedResponseAlg/, 'the client page offers no ID-token encryption control' )
	->content_unlike( qr/modal-subjectType/,                 'the client page offers no subject type control' )
	->content_unlike( qr/modal-jwksURI/,                     'the client page offers no client JWKS URI control' );

# ── application type gates the redirect URI rules ────────────────────────────

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'applicationType', value => 'desktop' } )->status_is(302);
is( scalar(@updated), 0, 'an unknown application type is refused' );

{
	# Switching to web has to leave the already-registered URIs valid.
	local $client->{attrs}{oidcApplicationType} = 'native';
	local $client->{attrs}{oidcRedirectURI}     = ['http://127.0.0.1:8080/cb'];
	@updated = ();
	$t->post_ok( '/oidc/testclient', form => { action => 'applicationType', value => 'web' } )->status_is(302);
	is( scalar(@updated), 0, 'cannot switch to web while a loopback redirect URI is registered' );
}

# ── an admin-supplied secret is hashed too ───────────────────────────────────

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'clientSecret', value => 'chosen-by-hand' } )->status_is(302);
is( scalar(@updated), 1, 'an admin-set secret is written' );
like( $updated[0]{value}, qr/^\{SSHA256\}/, 'and is hashed on the way in' );
ok( App::Nisaba::WebUtil::client_secret_matches( 'chosen-by-hand', $updated[0]{value} ),
	'the stored digest is the digest of what was typed' );

# ── converting a legacy cleartext secret in place ────────────────────────────
# The relying party keeps the secret it already has; only the directory
# representation changes. The fixture's 'sekret' is cleartext.

@updated = ();
$t->post_ok( '/oidc/testclient', form => { action => 'hashSecret' } )
	->status_is(302)
	->header_like( Location => qr{/oidc/testclient}, 'hashing in place returns to the client' );
is( scalar(@updated), 1, 'the secret was rewritten' );
like( $updated[0]{value}, qr/^\{SSHA256\}/, 'as a hash' );
ok(
	App::Nisaba::WebUtil::client_secret_matches( 'sekret', $updated[0]{value} ),
	'of the secret the client already had, so it needs no reconfiguration'
);

# The client page flags a cleartext secret and offers the conversion.
$t->get_ok('/oidc/testclient')
	->status_is(200)
	->content_like( qr/stored in cleartext/, 'a cleartext secret is flagged on the client page' )
	->content_like( qr/value="hashSecret"/,  'with a control to convert it' );

# Nothing to convert once it is hashed.
{
	local $client->{attrs}{oidcClientSecret} = App::Nisaba::WebUtil::hash_client_secret('sekret');
	@updated = ();
	$t->post_ok( '/oidc/testclient', form => { action => 'hashSecret' } )->status_is(302);
	is( scalar(@updated), 0, 'an already-hashed secret is not rewritten' );

	$t->get_ok('/oidc/testclient')
		->status_is(200)
		->content_like( qr/stored hashed/, 'a hashed secret is shown as such' )
		->content_unlike( qr/value="hashSecret"/, 'and offers no conversion' );
}

# ── delete ────────────────────────────────────────────────────────────────────

my $storage = App::Nisaba::WebSSO::Storage->new( { backend => 'SQLite', path => ':memory:' } );
$t->app->helper( sso_storage => sub { $storage } );
$storage->put( 'token', 'doomed', { client_id => 'testclient' },  600 );
$storage->put( 'token', 'kept',   { client_id => 'otherclient' }, 600 );

@deleted = ();
$t->post_ok('/oidc/testclient/delete')
	->status_is(302)
	->header_like( Location => qr{/oidc$}, 'delete redirects to the client index' );
is_deeply( \@deleted, ['testclient'], 'deleteOIDCClient called for the right client' );

is( $storage->get( 'token', 'doomed' ), undef, 'deleting a client removes its grants' );
ok( $storage->get( 'token', 'kept' ), 'and leaves those of other clients alone' );

# Nothing may be purged for a client that is still registered.
$storage->put( 'token', 'still-registered', { client_id => 'testclient' }, 600 );
_install_stubs( $t->app, deleteOIDCClient => sub { die "directory down\n" } );
$t->post_ok('/oidc/testclient/delete')
	->status_is(302)
	->header_like( Location => qr{/oidc/testclient$}, 'a failed delete returns to the client' );
ok( $storage->get( 'token', 'still-registered' ), 'a failed delete keeps the grants' );

# The client is gone by the time the purge runs, so a failure there is
# reported alongside the success.
_install_stubs( $t->app, getOIDCClients => sub { [] } );
$t->app->helper( sso_storage => sub { die "store unavailable\n" } );
$t->app->log->level('fatal');
$t->post_ok('/oidc/testclient/delete')->status_is(302)->header_like( Location => qr{/oidc$} );
$t->get_ok('/oidc')
	->status_is(200)
	->content_like( qr/deleted successfully/,                     'a failed purge still reports the delete' )
	->content_like( qr/could not be removed.*store unavailable/s, 'and says the grants remain' );

done_testing();
