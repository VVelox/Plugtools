package App::Nisaba::WebUtil;

use strict;
use warnings;
use Exporter 'import';
use Mojo::Util                        ();
use MIME::Base64                      ();
use Digest::SHA                       ();
use Crypt::PRNG                       ();
use App::Nisaba::WebUtil::RateLimiter ();

our @EXPORT_OK = qw(secure_compare random_b64url b64url_encode b64url_decode
	hash_client_secret client_secret_matches client_secret_is_hashed);

=head1 NAME

App::Nisaba::WebUtil - small shared security helpers for the Nisaba web apps

=head1 VERSION

Version 0.0.1

=cut

our $VERSION = '0.0.1';

=head1 FUNCTIONS

=head2 secure_compare

    secure_compare( $a, $b )  or  die "mismatch";

Constant-time string comparison. Returns true when C<$a> and C<$b> are equal.
Unlike C<eq>, the time taken does not depend on how many leading characters
match, so it cannot be used as an oracle to recover a secret one character at a
time. Use it whenever one operand is a secret or a MAC/signature (client
secrets, HMACs, tokens).

The length of C<$a> is compared to C<$b> up front, which is standard practice
(e.g. Rails' C<secure_compare>); only the per-character comparison needs to be
constant time. The comparison itself is delegated to
L<Mojo::Util/secure_compare>; this wrapper adds tolerance of C<undef> operands.

=cut

sub secure_compare {
	my ( $x, $y ) = @_;
	return 0 unless defined $x && defined $y;
	return Mojo::Util::secure_compare( $x, $y ) ? 1 : 0;
}

# --------------------------------------------------------------------------- #
# Base64url / random tokens
# --------------------------------------------------------------------------- #

=head2 b64url_encode / b64url_decode

    my $b64url = b64url_encode($bytes);
    my $bytes  = b64url_decode($b64url);

Base64url (RFC 4648 URL-safe alphabet, no padding) encode and decode.

=head2 random_b64url

    my $token = random_b64url(32);

Generate the given number of cryptographically random bytes (default 32) and
return them base64url encoded. Uses L<Crypt::PRNG>, which croaks rather than
returning weak or short output if the underlying entropy source fails.

=cut

sub b64url_encode {
	my ($data) = @_;
	my $b64 = MIME::Base64::encode_base64( $data, '' );
	$b64 =~ tr|+/|-_|;
	$b64 =~ s/=+$//;
	return $b64;
}

sub b64url_decode {
	my ($b64url) = @_;
	$b64url =~ tr|-_|+/|;
	while ( length($b64url) % 4 ) { $b64url .= '=' }
	return MIME::Base64::decode_base64($b64url);
}

sub random_b64url {
	my ($length) = @_;
	$length //= 32;
	return b64url_encode( Crypt::PRNG::random_bytes($length) );
}

# --------------------------------------------------------------------------- #
# OIDC client secrets
# --------------------------------------------------------------------------- #

=head2 hash_client_secret / client_secret_matches / client_secret_is_hashed

    my $stored = hash_client_secret($secret);       # '{SSHA256}...'
    client_secret_matches( $presented, $stored )    or <refuse>;
    client_secret_is_hashed($stored)                or <warn the operator>;

An OIDC client secret is only ever compared, never used as key material, so
the directory has no reason to hold it in a form anyone can read back. These
store and check it as a salted SHA-256 digest.

The format is C<{SSHA256}> followed by base64 of the 32-byte digest with the
16-byte salt appended, deliberately shaped like OpenLDAP's C<{SSHA}>
C<userPassword> convention so it reads as a hashed credential to anyone
inspecting the directory.

A plain salted digest is enough here, rather than a slow KDF: the secrets this
provider issues are 48 characters drawn by a CSPRNG from a 64-character
alphabet, about 288 bits, so there is nothing to brute-force. The salt is there
to keep identical secrets from looking identical, not to slow anything down.

C<client_secret_matches> also accepts a stored value with no C<{SSHA256}>
prefix, comparing it as cleartext, so a directory written before this existed
keeps working. C<client_secret_is_hashed> is how the admin UI tells those
entries apart and offers to convert them.

Note this is only possible because ID tokens are signed with the provider's own
RSA key. C<HS256> used the client secret as an HMAC key, which would have
required recovering the cleartext and made hashing impossible.

=cut

sub hash_client_secret {
	my ($secret) = @_;
	my $salt = Crypt::PRNG::random_bytes(16);
	return '{SSHA256}' . MIME::Base64::encode_base64( Digest::SHA::sha256( $secret . $salt ) . $salt, '' );
}

sub client_secret_matches {
	my ( $presented, $stored ) = @_;
	return 0 unless defined $presented && defined $stored && $stored ne '';

	if ( $stored =~ /\A\{SSHA256\}(.*)\z/s ) {
		my $raw = MIME::Base64::decode_base64($1);

		# 32 bytes of digest and at least one byte of salt, or the value is
		# truncated or corrupt — which must not compare equal to anything.
		return 0 unless length($raw) > 32;

		my $digest = substr $raw, 0, 32;
		my $salt   = substr $raw, 32;
		return secure_compare( Digest::SHA::sha256( $presented . $salt ), $digest );
	} ## end if ( $stored =~ /\A\{SSHA256\}(.*)\z/s )

	# Written before secrets were hashed.
	return secure_compare( $presented, $stored );
} ## end sub client_secret_matches

sub client_secret_is_hashed {
	my ($stored) = @_;
	return ( defined $stored && $stored =~ /\A\{SSHA256\}/ ) ? 1 : 0;
}

# --------------------------------------------------------------------------- #
# Common application startup
# --------------------------------------------------------------------------- #

=head2 install_common_startup

    my $pt = App::Nisaba::WebUtil::install_common_startup(
        $app,
        app_description   => 'App::Nisaba::Web (admin portal)',
        csrf_exempt_paths => ['/token'],    # optional
        samesite          => 'None',        # optional, default Lax
        offsite_redirects => 1,             # optional, see install_security_headers
    );

The startup steps shared by all three Nisaba web apps: share-dir template and
static paths, the shared L<App::Nisaba> instance (config path from
C<$ENV{NISABA_CONFIG}>), session-secret resolution via
L<App::Nisaba::WebSecret>, session-cookie hardening, the C<pt> / C<pt_call> /
C<passkey_login_available> helpers, CSRF protection (with optional exempt
paths), brute-force rate limiting, and Hypnotoad tuning. Returns the
L<App::Nisaba> instance for any app-specific startup that still needs it.

=cut

sub install_common_startup {
	my ( $app, %opts ) = @_;

	# require rather than use: App::Nisaba::WebCSRF imports from this module,
	# so loading it at this module's compile time would be circular.
	require App::Nisaba;
	require App::Nisaba::WebSecret;
	require App::Nisaba::WebCSRF;
	require File::ShareDir;

	my $share = File::ShareDir::dist_dir('App-Nisaba');
	push @{ $app->renderer->paths }, "$share/templates";
	push @{ $app->static->paths },   "$share/public";

	# Shared App::Nisaba instance. Config path via $ENV{NISABA_CONFIG} or default.
	my %pt_args;
	$pt_args{config} = $ENV{NISABA_CONFIG} if $ENV{NISABA_CONFIG};
	my $pt = App::Nisaba->new( \%pt_args );

	# Session secret — from config or NISABA_SECRET. Refuses to start rather
	# than sign sessions with a predictable default (see App::Nisaba::WebSecret).
	$app->secrets(
		[
			App::Nisaba::WebSecret::resolve(
				configured => $pt->{ini}->{''}->{websecret},
				env        => $ENV{NISABA_SECRET},
				app        => $opts{app_description},
			)
		]
	);

	# Harden the session cookie: Secure (HTTPS-only) and an explicit SameSite.
	# Secure is on by default; disable it for plain-HTTP development or testing
	# with cookieSecure=0 in the config or NISABA_COOKIE_SECURE=0 in the env.
	my $cookie_secure = $pt->{ini}->{''}->{cookieSecure} // $ENV{NISABA_COOKIE_SECURE} // 1;
	$app->sessions->secure( $cookie_secure ? 1 : 0 );

	# SameSite defaults to Lax, which is right for the admin and self-service
	# apps: nothing legitimately reaches them from another site.
	#
	# The SSO app passes samesite => 'None', because being entered from another
	# site is its entire job. Lax covers the top-level cross-site GET an RP uses
	# to reach /authorize, but not the cross-site POST that OIDC Core 3.1.2.1
	# also requires the authorization endpoint to accept: the cookie is
	# withheld, the provider sees no session, and the user is made to log in
	# again on every request from such a relying party.
	#
	# Dropping SameSite is not what protects those endpoints anyway — the
	# origin check and the per-session synchronizer token are (see
	# App::Nisaba::WebCSRF), and they apply to the login and consent forms
	# regardless. Browsers reject SameSite=None without Secure, so an instance
	# running plain HTTP falls back to Lax rather than emitting a cookie that
	# is discarded outright.
	my $samesite = $opts{samesite} // 'Lax';
	$samesite = 'Lax' if $samesite eq 'None' && !$cookie_secure;
	$app->sessions->samesite($samesite);

	# Helper to access the App::Nisaba instance
	$app->helper( pt => sub { $pt } );

	# Helper to call a pt method and return an error string (empty = success)
	$app->helper(
		pt_call => sub {
			my ( $c, $code ) = @_;
			eval { $code->() };
			return $@ if $@;
			if ( $c->pt->error ) {
				return $c->pt->errorString || ( 'Error code ' . $c->pt->error );
			}
			return '';
		}
	);

	# Helper: passkey login is available when the passkey schema is loaded
	$app->helper(
		passkey_login_available => sub {
			my ($c) = @_;
			return eval { $c->pt->passkeySchemaAvailable } ? 1 : 0;
		}
	);

	# CSRF: reject state-changing requests whose origin isn't our own, and
	# require the per-session synchronizer token on every such request.
	my @csrf_opts = $opts{csrf_exempt_paths} ? ( exempt_paths => $opts{csrf_exempt_paths} ) : ();
	App::Nisaba::WebCSRF::install_origin_check( $app, @csrf_opts );
	App::Nisaba::WebCSRF::install_token_check( $app, @csrf_opts );

	# Response headers that constrain what a browser will do with our pages.
	install_security_headers( $app, offsite_redirects => $opts{offsite_redirects} );

	# Brute-force rate limiting for the auth endpoints.
	install_rate_limiter($app);

	# Production Hypnotoad tuning from nisabarc / NISABA_HYPNOTOAD_* (see rc/).
	install_hypnotoad_config($app);

	return $pt;
} ## end sub install_common_startup

# --------------------------------------------------------------------------- #
# Shared login flows
# --------------------------------------------------------------------------- #

=head2 handle_password_login

    App::Nisaba::WebUtil::handle_password_login( $c, %callbacks );

The password login flow shared by all three web apps: rate limiting, password
verification, and the hand-off to either the TOTP challenge or a logged-in
session. The app-specific parts are supplied as callbacks:

=over 4

=item * C<render_block> - render args (template/layout) used when the rate
limiter blocks the request.

=item * C<redirect_login> - C<< sub ($c) >>: redirect back to the login form
after a failed password.

=item * C<verify_extra> - optional C<< sub ($c, $user) >>: extra authorization
after the password verifies (e.g. the admin-group check). Must render or
redirect and return false to reject; return true to continue.

=item * C<set_totp_pending> - C<< sub ($c, $user) >>: record in the session
that a TOTP challenge is pending for the user.

=item * C<goto_totp_challenge> - C<< sub ($c) >>: redirect to the TOTP
challenge form.

=item * C<set_logged_in> - C<< sub ($c, $user) >>: record the completed login
in the session.

=item * C<goto_logged_in> - C<< sub ($c) >>: redirect to wherever a completed
login lands.

=back

=cut

sub handle_password_login {
	my ( $c, %opts ) = @_;
	my $user = $c->param('user') // '';
	my $pass = $c->param('pass') // '';

	return unless $c->rate_guard( 'login', user => $user, render => $opts{render_block} );

	my $err = $c->pt_call( sub { $c->pt->userVerifyPassword( { user => $user, password => $pass } ) } );
	if ($err) {
		$c->rate_fail( 'login', user => $user );
		$c->flash( error => 'Invalid username or password.' );
		return $opts{redirect_login}->($c);
	}
	$c->rate_reset( 'login', user => $user );

	if ( $opts{verify_extra} ) {
		return unless $opts{verify_extra}->( $c, $user );
	}

	# Check whether TOTP is active for this user
	my $info;
	$c->pt_call( sub { $info = $c->pt->userSelfInfo( { user => $user } ) } );
	if ( $info && ( $info->{totpStatus} // '' ) eq 'active' ) {
		$opts{set_totp_pending}->( $c, $user );
		return $opts{goto_totp_challenge}->($c);
	}

	$opts{set_logged_in}->( $c, $user );
	return $opts{goto_logged_in}->($c);
} ## end sub handle_password_login

=head2 handle_totp_challenge

    App::Nisaba::WebUtil::handle_totp_challenge( $c, %callbacks );

The TOTP challenge flow shared by all three web apps. The caller pulls the
pending user out of the session (redirecting to login when there is none) and
passes it as C<pending_user>; C<render_block>, C<set_logged_in>, and
C<goto_logged_in> are as for L</handle_password_login>, and
C<redirect_totp_challenge> redirects back to the challenge form after a bad
code.

=cut

sub handle_totp_challenge {
	my ( $c, %opts ) = @_;
	my $user = $opts{pending_user};

	return unless $c->rate_guard( 'totp', user => $user, render => $opts{render_block} );

	my $code = $c->param('code') // '';

	my $ok;
	my $err = $c->pt_call( sub { $ok = $c->pt->userTotpVerify( { user => $user, code => $code } ) } );
	if ( $err || !$ok ) {
		$c->rate_fail( 'totp', user => $user );
		$c->flash( error => 'Invalid TOTP code. Please try again.' );
		return $opts{redirect_totp_challenge}->($c);
	}
	$c->rate_reset( 'totp', user => $user );

	$opts{set_logged_in}->( $c, $user );
	return $opts{goto_logged_in}->($c);
} ## end sub handle_totp_challenge

=head2 webauthn_context / webauthn_verifier

    my $context  = App::Nisaba::WebUtil::webauthn_context($c);
    my $verifier = App::Nisaba::WebUtil::webauthn_verifier($context);

C<webauthn_context> computes the WebAuthn relying-party parameters for a
request: C<rp_id> and C<uv> (user verification) from the config, falling back
to the request host and C<preferred>, plus the request C<origin> including any
non-default port. C<webauthn_verifier> builds an L<Authen::WebAuthn> verifier
from a context, or returns undef when the module is not installed.

=cut

sub webauthn_context {
	my ($c) = @_;
	my $url = $c->req->url->to_abs;
	my $ini = $c->pt->{ini}->{''};

	my $origin = $url->scheme . '://' . $url->host;
	my $port   = $url->port;
	$origin .= ":$port"
		if $port
		&& !( ( $url->scheme eq 'https' && $port == 443 ) || ( $url->scheme eq 'http' && $port == 80 ) );

	return {
		rp_id  => ( $ini->{passkeyRpId}             || $url->host ),
		uv     => ( $ini->{passkeyUserVerification} || 'preferred' ),
		origin => $origin,
	};
} ## end sub webauthn_context

sub webauthn_verifier {
	my ($context) = @_;
	return eval {
		require Authen::WebAuthn;
		Authen::WebAuthn->new( rp_id => $context->{rp_id}, origin => $context->{origin} );
	};
}

=head2 handle_passkey_login_start / handle_passkey_login_finish

    App::Nisaba::WebUtil::handle_passkey_login_start( $c,
        challenge_session_key => 'passkey_login_challenge' );
    App::Nisaba::WebUtil::handle_passkey_login_finish( $c,
        challenge_session_key => 'passkey_login_challenge', %callbacks );

The WebAuthn passkey login flow shared by all three web apps: challenge
generation (start), then assertion verification, sign-count update, and TOTP
hand-off (finish). The challenge lives in the session under
C<challenge_session_key>. C<handle_passkey_login_finish> takes the same
C<verify_extra>, C<set_totp_pending>, and C<set_logged_in> callbacks as
L</handle_password_login>; both success responses are rendered as JSON here,
so no navigation callbacks are needed.

=cut

sub handle_passkey_login_start {
	my ( $c, %opts ) = @_;

	my $challenge_b64 = random_b64url(32);
	$c->session( $opts{challenge_session_key} => $challenge_b64 );

	my $context = webauthn_context($c);

	# Empty allowCredentials triggers discoverable-credential (resident key) mode
	$c->render(
		json => {
			challenge        => $challenge_b64,
			rpId             => $context->{rp_id},
			userVerification => $context->{uv},
			allowCredentials => [],
			timeout          => 60000,
		}
	);
} ## end sub handle_passkey_login_start

sub handle_passkey_login_finish {
	my ( $c, %opts ) = @_;

	return unless $c->rate_guard( 'passkey', render => { json => 1 } );

	my $challenge_b64 = $c->session( $opts{challenge_session_key} );
	unless ($challenge_b64) {
		return $c->render( json => { error => 'No login in progress' }, status => 400 );
	}
	delete $c->session->{ $opts{challenge_session_key} };

	my $body = $c->req->json;
	unless ( $body && ref $body->{response} eq 'HASH' ) {
		return $c->render( json => { error => 'Invalid request body' }, status => 400 );
	}

	my $credential_id = $body->{id} // '';
	unless ($credential_id) {
		return $c->render( json => { error => 'Missing credential ID' }, status => 400 );
	}

	# Look up which user owns this credential
	my $found;
	my $find_err
		= $c->pt_call( sub { $found = $c->pt->userPasskeyFindByCredentialId( { credentialId => $credential_id } ) } );
	if ( $find_err || !$found ) {
		return $c->render( json => { error => 'Unknown passkey' }, status => 401 );
	}

	my $user = $found->{user};
	my $cred = $found->{credential};

	if ( $opts{verify_extra} ) {
		return unless $opts{verify_extra}->( $c, $user );
	}

	my $context  = webauthn_context($c);
	my $verifier = webauthn_verifier($context);
	unless ($verifier) {
		return $c->render(
			json   => { error => 'WebAuthn not available on this server (Authen::WebAuthn not installed)' },
			status => 501,
		);
	}

	my $result = eval {
		$verifier->validate_assertion(
			challenge_b64          => $challenge_b64,
			credential_pubkey_b64  => $cred->{cosePublicKey},
			stored_sign_count      => $cred->{signCount},
			requested_uv           => $context->{uv},
			client_data_json_b64   => $body->{response}{clientDataJSON},
			authenticator_data_b64 => $body->{response}{authenticatorData},
			signature_b64          => $body->{response}{signature},
			user_handle_b64        => $body->{response}{userHandle},
			token_binding_id_b64   => undef,
		);
	};
	if ($@) {
		( my $msg = $@ ) =~ s/ at \S+ line \d+\.?\s*$//;
		$c->rate_fail('passkey');
		return $c->render( json => { error => "Verification failed: $msg" }, status => 401 );
	}
	$c->rate_reset('passkey');

	# Update sign count and last-used timestamp (best-effort; don't abort login on failure)
	$c->pt_call(
		sub {
			$c->pt->userPasskeyCredentialUpdate(
				{
					user         => $user,
					credentialId => $credential_id,
					signCount    => $result->{sign_count} // $cred->{signCount},
					backupState  => ( $result->{bs} // 0 ) ? 'TRUE' : 'FALSE',
				}
			);
		}
	);

	# Check whether TOTP is also required
	my $info;
	$c->pt_call( sub { $info = $c->pt->userSelfInfo( { user => $user } ) } );
	if ( $info && ( $info->{totpStatus} // '' ) eq 'active' ) {
		$opts{set_totp_pending}->( $c, $user );
		return $c->render( json => { ok => 1, totp_required => 1 } );
	}

	$opts{set_logged_in}->( $c, $user );
	$c->render( json => { ok => 1 } );
} ## end sub handle_passkey_login_finish

# --------------------------------------------------------------------------- #
# Rate limiting
# --------------------------------------------------------------------------- #

=head2 install_security_headers

    App::Nisaba::WebUtil::install_security_headers($app);
    App::Nisaba::WebUtil::install_security_headers( $app, offsite_redirects => 1 );

Adds the response headers that tell a browser what it may do with our pages,
on every response from the given app:

=over 4

=item * C<X-Frame-Options: DENY> and C<frame-ancestors 'none'> :: the pages
must never be framed. This matters most for the SSO consent screen: framed,
its "Allow" button can be clickjacked, and durably so, since the same click
can tick "remember this decision".

=item * C<form-action 'self'> and C<base-uri 'none'> :: an injected form or
C<< <base> >> tag cannot redirect a submission somewhere else. C<form-action>
is left out when C<offsite_redirects> is true. Chrome and Safari apply it to
the redirect that answers a form as well as to the form itself, which would
block the SSO app from returning the user to a relying party after login,
consent or logout.

=item * C<X-Content-Type-Options: nosniff> :: no MIME sniffing.

=item * C<Referrer-Policy: same-origin> :: URLs stay inside the origin, so an
authorization request's parameters are not handed to the relying party in a
C<Referer>. Same-origin requests still carry the full referrer, which the
CSRF origin check falls back to.

=item * C<Strict-Transport-Security> :: only on requests that actually arrived
over HTTPS, so a plain-HTTP development instance does not pin itself.

=back

Scripts load only from this origin, so an injected C<< <script> >> block or
C<onclick> attribute does not run. That goes for the templates as well: page
scripts belong in F<share/public/js>, with any values they need passed in
C<data-*> attributes. Styles follow the same rule: no
C<< <style> >> blocks or C<style> attributes, only classes from Bootstrap or
F<share/public/css/nisaba.css>. Mojolicious' development error page has inline
scripts and styles of its own, so parts of it do not work.

=cut

sub install_security_headers {
	my ( $app, %opts ) = @_;

	my $csp = join '; ',
		q{default-src 'self'},
		q{script-src 'self'},
		q{style-src 'self'},
		# Client logo URIs are arbitrary https images, and the TOTP enrolment QR
		# code is a data: URI.
		q{img-src 'self' data: https:},
		q{connect-src 'self'},
		( $opts{offsite_redirects} ? () : q{form-action 'self'} ),
		q{frame-ancestors 'none'},
		q{base-uri 'none'},
		q{object-src 'none'};

	$app->hook(
		after_dispatch => sub {
			my ($c) = @_;
			my $headers = $c->res->headers;

			$headers->header( 'Content-Security-Policy' => $csp );
			$headers->header( 'X-Frame-Options'         => 'DENY' );
			$headers->header( 'X-Content-Type-Options'  => 'nosniff' );
			$headers->header( 'Referrer-Policy'         => 'same-origin' );

			# HSTS is meaningless — and, on a development instance, actively
			# unhelpful — unless this request really came in over TLS.
			$headers->strict_transport_security('max-age=31536000; includeSubDomains')
				if ( $c->req->url->to_abs->scheme // '' ) eq 'https';
		}
	);

	return 1;
} ## end sub install_security_headers

=head2 install_sso_storage

    App::Nisaba::WebUtil::install_sso_storage($app);

    $c->sso_storage->purge_client($client_id);

Adds an C<sso_storage> helper returning the L<App::Nisaba::WebSSO::Storage>
grant store, configured from C<ssoStorageBackend>, C<ssoStoragePath> and
C<ssoStorageCleanupInterval>. The store is opened on first use and kept.

The SSO app keeps its grants in it. The admin app uses it to remove a deleted
client's grants, so both must run on the same host with the same config and as
a user that can write to the store.

=cut

sub install_sso_storage {
	my ($app) = @_;

	require App::Nisaba::WebSSO::Storage;

	my $sso_storage;
	$app->helper(
		sso_storage => sub {
			my ($c) = @_;
			return $sso_storage if $sso_storage;
			my $ini = $c->pt->{ini}->{''} // {};
			$sso_storage = App::Nisaba::WebSSO::Storage->new(
				{
					backend          => ( $ini->{ssoStorageBackend} // 'SQLite' ),
					path             => $ini->{ssoStoragePath},
					cleanup_interval => $ini->{ssoStorageCleanupInterval},
				}
			);
			return $sso_storage;
		}
	);

	return 1;
} ## end sub install_sso_storage

=head2 install_rate_limiter

    App::Nisaba::WebUtil::install_rate_limiter($app);

Installs brute-force rate limiting on a Mojolicious app. Adds a lazily-built,
shared L<App::Nisaba::WebUtil::RateLimiter> (config is read from the app's
C<pt> helper on first use) plus controller helpers:

=over 4

=item * C<< $c->rate_guard($scope, %opts) >> - checks the limit and, if blocked,
renders a 429 (or 503 when the limiter DB is unavailable) and returns false;
returns true when the request may proceed. Pass C<< render => {...} >> with the
form template to re-render on a block, or C<< render => { json => 1 } >>, and
C<< hit => 1 >> for request-rate scopes.

=item * C<< $c->rate_fail($scope, %opts) >> - record a failed attempt.

=item * C<< $c->rate_reset($scope, %opts) >> - clear on success (the IP backstop
is intentionally not cleared).

=item * C<< $c->rate_check / $c->rate_hit >> - the underlying evaluators.

=back

C<%opts> carries the key parts, e.g. C<< user => $user >>; the client IP is
taken from C<< $c->tx->remote_address >>. When rate limiting is disabled
(C<rateLimit=0>) all helpers allow. When it is enabled but the store cannot be
opened, guarded endpoints fail B<closed>.

=cut

# scope => ordered list of sub-limits. 'backstop' sub-limits (the per-IP one)
# are not cleared on success so a single valid credential can't reset them.
my %SCOPE_KEYS = (
	login =>
		[ { scope => 'login', parts => [ 'user', 'ip' ] }, { scope => 'login_ip', parts => ['ip'], backstop => 1 } ],
	totp =>
		[ { scope => 'totp', parts => [ 'user', 'ip' ] }, { scope => 'totp_ip', parts => ['ip'], backstop => 1 } ],
	forgot =>
		[ { scope => 'forgot', parts => [ 'user', 'ip' ] }, { scope => 'forgot_ip', parts => ['ip'], backstop => 1 } ],
	passkey => [ { scope => 'passkey', parts => ['ip'] } ],
	reset   => [ { scope => 'reset',   parts => ['ip'] } ],
	token   =>
		[ { scope => 'token', parts => [ 'user', 'ip' ] }, { scope => 'token_ip', parts => ['ip'], backstop => 1 } ],
);

# Built-in defaults; every value is overridable in the config (see below).
my %DEFAULT_POLICIES = (
	login     => { max => 8,   window => 900,  lockout => 900 },
	login_ip  => { max => 50,  window => 900,  lockout => 1800 },
	totp      => { max => 5,   window => 300,  lockout => 900 },
	totp_ip   => { max => 50,  window => 900,  lockout => 1800 },
	passkey   => { max => 30,  window => 900,  lockout => 900 },
	reset     => { max => 20,  window => 3600, lockout => 3600 },
	forgot    => { max => 3,   window => 3600, lockout => 3600 },
	forgot_ip => { max => 10,  window => 3600, lockout => 3600 },
	token     => { max => 10,  window => 900,  lockout => 900 },
	token_ip  => { max => 100, window => 900,  lockout => 1800 },
);

sub install_rate_limiter {
	my ($app) = @_;

	# Lazily built and memoized, so tests (which override the pt helper after
	# startup) and the real app both read config from pt at first use.
	my %limiter_state = ( built => 0, enabled => 0, rl => undef );
	my $ensure        = sub {
		my ($c) = @_;
		return \%limiter_state if $limiter_state{built};
		$limiter_state{built} = 1;
		my $ini     = ( eval { $c->pt->{ini}->{''} } ) || {};
		my $enabled = $ini->{rateLimit} // $ENV{NISABA_RATELIMIT} // 1;
		$limiter_state{enabled} = ( $enabled && $enabled ne '0' ) ? 1 : 0;
		if ( $limiter_state{enabled} ) {
			my $path = $ini->{rateLimitPath} // $ENV{NISABA_RATELIMIT_PATH}
				// $App::Nisaba::WebUtil::RateLimiter::DEFAULT_PATH;
			$limiter_state{rl} = eval {
				App::Nisaba::WebUtil::RateLimiter->new(
					{ path => $path, policies => { _policies_from_config($ini) } } );
			};
			$c->app->log->error( 'Rate limiter DB unavailable, failing closed: ' . ( $@ || '' ) )
				if !$limiter_state{rl};
		} ## end if ( $limiter_state{enabled} )
		return \%limiter_state;
	}; ## end $ensure = sub

	$app->helper( rate_limiter => sub { my $c = shift; $ensure->($c)->{rl} } );

	$app->helper(
		rate_check => sub { my ( $c, $scope, %parts ) = @_; _rl_evaluate( $c, $ensure->($c), $scope, \%parts, 0 ) }
	);
	$app->helper(
		rate_hit => sub { my ( $c, $scope, %parts ) = @_; _rl_evaluate( $c, $ensure->($c), $scope, \%parts, 1 ) } );
	$app->helper( rate_fail =>
			sub { my ( $c, $scope, %parts ) = @_; _rl_mutate( $c, $ensure->($c), $scope, \%parts, 'fail' ); return } );
	$app->helper( rate_reset =>
			sub { my ( $c, $scope, %parts ) = @_; _rl_mutate( $c, $ensure->($c), $scope, \%parts, 'reset' ); return } );

	$app->helper(
		rate_guard => sub {
			my ( $c, $scope, %opts ) = @_;
			my $render = delete $opts{render} || {};
			my $hit    = delete $opts{hit} ? 1                             : 0;
			my $result = $hit              ? $c->rate_hit( $scope, %opts ) : $c->rate_check( $scope, %opts );
			return 1 if $result->{allowed};
			_rl_render_block( $c, $result, $render );
			return 0;
		}
	);

	return 1;
} ## end sub install_rate_limiter

# Populate the Mojolicious "hypnotoad" config section from nisabarc keys and/or
# NISABA_HYPNOTOAD_* environment variables, so the production Hypnotoad server
# (see rc/) can be tuned without a separate Mojolicious config file. Called from
# each web app's startup; a no-op (hypnotoad uses its own defaults) when nothing
# is set. Must run during startup, before hypnotoad reads config('hypnotoad').
#
# Config key / env var / hypnotoad setting (all optional):
#   hypnotoadListen           NISABA_LISTEN                        listen (space-separated URLs)
#   hypnotoadWorkers          NISABA_HYPNOTOAD_WORKERS             workers
#   hypnotoadClients          NISABA_HYPNOTOAD_CLIENTS             clients
#   hypnotoadAccepts          NISABA_HYPNOTOAD_ACCEPTS             accepts
#   hypnotoadSpare            NISABA_HYPNOTOAD_SPARE               spare
#   hypnotoadBacklog          NISABA_HYPNOTOAD_BACKLOG             backlog
#   hypnotoadRequests         NISABA_HYPNOTOAD_REQUESTS            requests
#   hypnotoadGracefulTimeout  NISABA_HYPNOTOAD_GRACEFUL_TIMEOUT    graceful_timeout
#   hypnotoadHeartbeatInterval NISABA_HYPNOTOAD_HEARTBEAT_INTERVAL heartbeat_interval
#   hypnotoadHeartbeatTimeout NISABA_HYPNOTOAD_HEARTBEAT_TIMEOUT   heartbeat_timeout
#   hypnotoadInactivityTimeout NISABA_HYPNOTOAD_INACTIVITY_TIMEOUT inactivity_timeout
#   hypnotoadKeepAliveTimeout NISABA_HYPNOTOAD_KEEP_ALIVE_TIMEOUT  keep_alive_timeout
#   hypnotoadUpgradeTimeout   NISABA_HYPNOTOAD_UPGRADE_TIMEOUT     upgrade_timeout
#   hypnotoadPidFile          NISABA_HYPNOTOAD_PID_FILE            pid_file
#   hypnotoadProxy            NISABA_HYPNOTOAD_PROXY               proxy (reverse-proxy header handling)
sub install_hypnotoad_config {
	my ($app) = @_;
	my $ini = ( eval { $app->pt->{ini}->{''} } ) || {};

	my %hypnotoad_config = %{ $app->config('hypnotoad') || {} };

	# nisabarc key, env var, hypnotoad setting — coerced to a number.
	my @numeric = (
		[ 'hypnotoadWorkers',           'NISABA_HYPNOTOAD_WORKERS',            'workers' ],
		[ 'hypnotoadClients',           'NISABA_HYPNOTOAD_CLIENTS',            'clients' ],
		[ 'hypnotoadAccepts',           'NISABA_HYPNOTOAD_ACCEPTS',            'accepts' ],
		[ 'hypnotoadSpare',             'NISABA_HYPNOTOAD_SPARE',              'spare' ],
		[ 'hypnotoadBacklog',           'NISABA_HYPNOTOAD_BACKLOG',            'backlog' ],
		[ 'hypnotoadRequests',          'NISABA_HYPNOTOAD_REQUESTS',           'requests' ],
		[ 'hypnotoadGracefulTimeout',   'NISABA_HYPNOTOAD_GRACEFUL_TIMEOUT',   'graceful_timeout' ],
		[ 'hypnotoadHeartbeatInterval', 'NISABA_HYPNOTOAD_HEARTBEAT_INTERVAL', 'heartbeat_interval' ],
		[ 'hypnotoadHeartbeatTimeout',  'NISABA_HYPNOTOAD_HEARTBEAT_TIMEOUT',  'heartbeat_timeout' ],
		[ 'hypnotoadInactivityTimeout', 'NISABA_HYPNOTOAD_INACTIVITY_TIMEOUT', 'inactivity_timeout' ],
		[ 'hypnotoadKeepAliveTimeout',  'NISABA_HYPNOTOAD_KEEP_ALIVE_TIMEOUT', 'keep_alive_timeout' ],
		[ 'hypnotoadUpgradeTimeout',    'NISABA_HYPNOTOAD_UPGRADE_TIMEOUT',    'upgrade_timeout' ],
	);
	for my $mapping (@numeric) {
		my ( $config_key, $env_var, $hypnotoad_key ) = @{$mapping};
		my $value = $ini->{$config_key} // $ENV{$env_var};
		next unless defined $value && $value ne '';
		$hypnotoad_config{$hypnotoad_key} = $value + 0;
	}

	# One or more whitespace-separated listen URLs. A single TLS URL such as
	# https://*:8443?cert=...&key=... contains no whitespace, so it survives.
	my $listen = $ini->{hypnotoadListen} // $ENV{NISABA_LISTEN};
	if ( defined $listen && $listen ne '' ) {
		$hypnotoad_config{listen} = [ grep { length } split ' ', $listen ];
	}

	# Hypnotoad's default pid_file sits next to the application script, which is
	# not writable under a hardened service; honour an explicit path.
	my $pid_file = $ini->{hypnotoadPidFile} // $ENV{NISABA_HYPNOTOAD_PID_FILE};
	$hypnotoad_config{pid_file} = $pid_file if defined $pid_file && $pid_file ne '';

	# Trust reverse-proxy headers (X-Forwarded-*). MOJO_REVERSE_PROXY is honoured
	# as a fallback for parity with the rest of the stack.
	my $proxy = $ini->{hypnotoadProxy} // $ENV{NISABA_HYPNOTOAD_PROXY} // $ENV{MOJO_REVERSE_PROXY};
	$hypnotoad_config{proxy} = 1 if defined $proxy && $proxy ne '' && $proxy ne '0';

	$app->config( hypnotoad => \%hypnotoad_config ) if %hypnotoad_config;
	return 1;
} ## end sub install_hypnotoad_config

sub _policies_from_config {
	my ($ini) = @_;
	my %policies;
	for my $scope ( keys %DEFAULT_POLICIES ) {
		my $camel = join '', map { ucfirst } split /_/, $scope;
		my %policy;
		for my $param (qw(max window lockout)) {
			my $key   = 'rateLimit' . $camel . ucfirst($param);
			my $value = $ini->{$key};
			$policy{$param} = ( defined $value && $value ne '' ) ? ( $value + 0 ) : $DEFAULT_POLICIES{$scope}{$param};
		}
		$policies{$scope} = \%policy;
	} ## end for my $scope ( keys %DEFAULT_POLICIES )
	return %policies;
} ## end sub _policies_from_config

sub _rl_subscopes { return @{ $SCOPE_KEYS{ $_[0] } || [] } }

sub _rl_build_id {
	my ( $sub_limit, $parts, $ip ) = @_;
	my @id_values;
	for my $key_part ( @{ $sub_limit->{parts} } ) {
		push @id_values, $ip                        if $key_part eq 'ip';
		push @id_values, lc( $parts->{user} // '' ) if $key_part eq 'user';
	}
	return join( "\0", @id_values );
}

# Returns { allowed => 1|0, retry_after => secs, unavailable => 1? }.
sub _rl_evaluate {
	my ( $c, $limiter_state, $scope, $parts, $record ) = @_;
	return { allowed => 1 }                                      unless $limiter_state->{enabled};
	return { allowed => 0, unavailable => 1, retry_after => 30 } unless $limiter_state->{rl};

	my $ip    = $c->tx->remote_address // '';
	my $worst = { allowed => 1, retry_after => 0 };
	for my $sub_limit ( _rl_subscopes($scope) ) {
		my $id     = _rl_build_id( $sub_limit, $parts, $ip );
		my $result = eval {
				  $record
				? $limiter_state->{rl}->hit( $sub_limit->{scope}, $id )
				: $limiter_state->{rl}->check( $sub_limit->{scope}, $id );
		};
		return { allowed => 0, unavailable => 1, retry_after => 30 } if $@;
		if ( !$result->{allowed} && ( $result->{retry_after} // 0 ) > $worst->{retry_after} ) {
			$worst = { allowed => 0, retry_after => $result->{retry_after} };
		}
	} ## end for my $sub_limit ( _rl_subscopes($scope) )
	return $worst;
} ## end sub _rl_evaluate

sub _rl_mutate {
	my ( $c, $limiter_state, $scope, $parts, $op ) = @_;
	return unless $limiter_state->{enabled} && $limiter_state->{rl};
	my $ip = $c->tx->remote_address // '';
	for my $sub_limit ( _rl_subscopes($scope) ) {
		next if $op eq 'reset' && $sub_limit->{backstop};
		my $id = _rl_build_id( $sub_limit, $parts, $ip );
		eval { $limiter_state->{rl}->$op( $sub_limit->{scope}, $id ) };
	}
	return;
} ## end sub _rl_mutate

sub _rl_render_block {
	my ( $c, $result, $render ) = @_;
	my $retry_after_seconds = $result->{retry_after} || 30;
	my $status              = $result->{unavailable} ? 503 : 429;
	$c->res->headers->header( 'Retry-After' => $retry_after_seconds );

	if ( $render->{json} ) {
		# Error codes from the IANA OAuth Extensions Error Registry rather than
		# invented ones: a client parsing an OAuth error response has no idea
		# what 'too_many_requests' means. slow_down (RFC 8628 Section 3.5) is
		# the registered "you are going too fast", and temporarily_unavailable
		# (RFC 6749 Section 4.1.2.1) the registered "try again later". The HTTP
		# status and Retry-After carry the same message for anything that does
		# not read the body.
		return $c->render(
			json => {
				error             => ( $result->{unavailable} ? 'temporarily_unavailable' : 'slow_down' ),
				error_description => (
					$result->{unavailable}
					? 'The service is temporarily unavailable.'
					: 'Too many failed attempts; retry after the interval given in Retry-After.'
				),
				retry_after => ( $retry_after_seconds + 0 ),
			},
			status => $status,
		);
	} ## end if ( $render->{json} )

	my $message
		= $result->{unavailable}
		? 'The service is temporarily unavailable. Please try again shortly.'
		: 'Too many attempts. Please try again in ' . _rl_fmt_secs($retry_after_seconds) . '.';
	$c->stash( rate_error => $message );
	return $c->render( %$render, status => $status );
} ## end sub _rl_render_block

sub _rl_fmt_secs {
	my ($seconds) = @_;
	return "$seconds seconds" if $seconds < 90;
	my $minutes = int( ( $seconds + 59 ) / 60 );
	return "$minutes minute" . ( $minutes == 1 ? '' : 's' );
}

=head1 AUTHOR

Zane C. Bowers-Hadley, C<< <vvelox at vvelox.net> >>

=head1 LICENSE

Same terms as Perl itself.

=cut

1;
