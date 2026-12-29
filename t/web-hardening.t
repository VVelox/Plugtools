#!perl
use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/lib";
use NisabaWebTest 'keep_cookie_secure';
use Test::More;

# ── secure_compare ────────────────────────────────────────────────────────────

require_ok('App::Nisaba::WebUtil');
App::Nisaba::WebUtil->import('secure_compare');

ok( secure_compare( 'abc',       'abc' ),       'equal strings compare true' );
ok( !secure_compare( 'abc',      'abd' ),       'different same-length strings compare false' );
ok( !secure_compare( 'abc',      'abcd' ),      'different-length strings compare false' );
ok( !secure_compare( '',         'x' ),         'empty vs non-empty compare false' );
ok( secure_compare( '',          '' ),          'two empty strings compare true' );
ok( !secure_compare( undef,      'x' ),         'undef operand compares false' );
ok( secure_compare( "\x00a\xff", "\x00a\xff" ), 'binary-safe equal compare true' );

# ── client secret hashing ─────────────────────────────────────────────────────
# A client secret is only ever compared, never used as key material, so the
# directory has no reason to hold one anybody can read back. That is only true
# because HS256 — which used the secret as an HMAC key — was dropped.

App::Nisaba::WebUtil->import(qw(hash_client_secret client_secret_matches client_secret_is_hashed));

my $secret = 'a-client-secret-that-is-long-and-random-enough';
my $hashed = hash_client_secret($secret);

like( $hashed, qr/\A\{SSHA256\}/, 'a hashed secret carries the scheme marker' );
unlike( $hashed, qr/\Q$secret\E/, 'and does not contain the secret' );
ok( client_secret_is_hashed($hashed),  'a hashed secret is recognised as hashed' );
ok( !client_secret_is_hashed($secret), 'a cleartext secret is recognised as not hashed' );

ok( client_secret_matches( $secret,  $hashed ), 'the right secret matches its hash' );
ok( !client_secret_matches( 'wrong', $hashed ), 'a wrong secret does not' );
ok( !client_secret_matches( '',      $hashed ), 'nor does an empty one' );
ok( !client_secret_matches( $secret, '' ),      'and nothing matches an absent stored secret' );
ok( !client_secret_matches( undef,   $hashed ), 'an undef presented secret does not match' );

isnt( hash_client_secret($secret), hash_client_secret($secret), 'the salt makes each hash of a secret distinct' );
ok( client_secret_matches( $secret, hash_client_secret($secret) ), 'both still verify' );

# Written before hashing existed: compared as cleartext so nothing breaks.
ok( client_secret_matches( $secret,  $secret ), 'a legacy cleartext secret still verifies' );
ok( !client_secret_matches( 'wrong', $secret ), 'and a wrong one against it still fails' );

# A truncated or corrupt digest must not compare equal to anything.
ok( !client_secret_matches( $secret, '{SSHA256}' ),         'an empty digest matches nothing' );
ok( !client_secret_matches( $secret, '{SSHA256}c2hvcnQ=' ), 'a too-short digest matches nothing' );
ok( !client_secret_matches( '',      '{SSHA256}' ),         'not even an empty secret' );

# ── session cookie flags ──────────────────────────────────────────────────────

SKIP: {
	eval { require Test::Mojo; require App::Nisaba::WebSelfService; 1 }
		or skip( "Mojolicious / WebSelfService unavailable: $@", 4 );

	# Default (no NISABA_COOKIE_SECURE): cookie must be Secure + SameSite=Lax.
	{
		local $ENV{NISABA_COOKIE_SECURE};
		delete $ENV{NISABA_COOKIE_SECURE};
		my $t = Test::Mojo->new('App::Nisaba::WebSelfService');
		$t->get_ok('/login')
			->header_like( 'Set-Cookie' => qr/;\s*secure/i,       'session cookie is Secure by default' )
			->header_like( 'Set-Cookie' => qr/;\s*SameSite=Lax/i, 'session cookie is SameSite=Lax' );
	}

	# Opt-out: NISABA_COOKIE_SECURE=0 drops the Secure flag (plain-HTTP dev).
	{
		local $ENV{NISABA_COOKIE_SECURE} = '0';
		my $t = Test::Mojo->new('App::Nisaba::WebSelfService');
		$t->get_ok('/login')
			->header_unlike( 'Set-Cookie' => qr/;\s*secure/i, 'NISABA_COOKIE_SECURE=0 drops the Secure flag' );
	}
} ## end SKIP:

# ── SameSite: Lax everywhere except the SSO provider ─────────────────────────
# Being entered from another site is what an SSO provider is for. Lax covers
# the top-level cross-site GET an RP uses to reach /authorize, but withholds
# the cookie from the cross-site POST that OIDC Core also requires the
# endpoint to accept — those relying parties' users would log in again every
# time. The origin check and the synchronizer token are what guard the forms
# there regardless.

SKIP: {
	eval { require Test::Mojo; require App::Nisaba::WebSSO; 1 }
		or skip( "Mojolicious / WebSSO unavailable: $@", 2 );

	{
		local $ENV{NISABA_COOKIE_SECURE};
		delete $ENV{NISABA_COOKIE_SECURE};
		my $t = Test::Mojo->new('App::Nisaba::WebSSO');
		$t->app->sessions->default_expiration(3600);
		$t->app->hook( before_dispatch => sub { $_[0]->session( probe => 1 ) } );
		$t->get_ok('/.well-known/openid-configuration')
			->header_like( 'Set-Cookie' => qr/;\s*SameSite=None/i, 'the SSO app sends SameSite=None' )
			->header_like( 'Set-Cookie' => qr/;\s*secure/i,        'which browsers only accept alongside Secure' );
	}

	# Without Secure a SameSite=None cookie is discarded outright, so a
	# plain-HTTP instance falls back to Lax rather than emitting a dead cookie.
	{
		local $ENV{NISABA_COOKIE_SECURE} = '0';
		my $t = Test::Mojo->new('App::Nisaba::WebSSO');
		$t->app->hook( before_dispatch => sub { $_[0]->session( probe => 1 ) } );
		$t->get_ok('/.well-known/openid-configuration')->header_like(
			'Set-Cookie' => qr/;\s*SameSite=Lax/i,
			'without Secure it falls back to Lax instead of a cookie browsers drop'
		);
	}
} ## end SKIP:

# ── Response security headers ────────────────────────────────────────────────
# Framing is the one that matters most: the SSO consent screen, framed, has a
# clickjackable "Allow" button, and the same click can tick "remember this
# decision" and make the grant durable.

SKIP: {
	eval { require Test::Mojo; 1 } or skip( "Mojolicious unavailable: $@", 1 );

	my @apps = (
		[ 'App::Nisaba::WebSelfService', '/login' ],
		[ 'App::Nisaba::Web',            '/login' ],
		[ 'App::Nisaba::WebSSO',         '/.well-known/openid-configuration' ],
	);

	for my $app (@apps) {
		my ( $class, $path ) = @{$app};
		eval "require $class; 1" or next;    ## no critic (BuiltinFunctions::ProhibitStringyEval)

		my $t = Test::Mojo->new($class);
		$t->get_ok($path)
			->header_is( 'X-Frame-Options' => 'DENY', "$class: X-Frame-Options denies framing" )
			->header_like(
				'Content-Security-Policy' => qr/frame-ancestors 'none'/,
				"$class: CSP forbids framing"
			)
			->header_like( 'Content-Security-Policy' => qr/base-uri 'none'/, "$class: CSP forbids a base tag" )
			->header_is( 'X-Content-Type-Options' => 'nosniff',     "$class: no MIME sniffing" )
			->header_is( 'Referrer-Policy'        => 'same-origin', "$class: referrers stay in the origin" );

		# The SSO forms are answered with a redirect to the relying party, and
		# Chrome and Safari would block that under form-action 'self'.
		if ( $class eq 'App::Nisaba::WebSSO' ) {
			$t->header_unlike(
				'Content-Security-Policy' => qr/form-action/,
				"$class: CSP leaves form redirects to relying parties alone"
			);
		} else {
			$t->header_like(
				'Content-Security-Policy' => qr/form-action 'self'/,
				"$class: CSP pins form submissions to this origin"
			);
		}

		# HSTS only when the request really arrived over TLS: a plain-HTTP
		# development instance must not pin itself.
		ok( !defined $t->tx->res->headers->strict_transport_security, "$class: no HSTS on a plain-HTTP request" );
	} ## end for my $app (@apps)
} ## end SKIP:

done_testing();
