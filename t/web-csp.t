#!perl
use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/lib";
use NisabaWebTest;

use Test::More;
use Mojo::File ();
use Test::Mojo;

# script-src 'self' and style-src 'self' make a browser ignore inline scripts,
# on* attributes and inline styles without a word in the server log, so one
# slipping back into a template would look fine to every other test here while
# being dead in practice.

my $share = Mojo::File->new($FindBin::Bin)->dirname->child('share');
my %script_urls;
my %stylesheet_urls;

for my $template ( $share->child('templates')->list_tree->each ) {
	my $name   = $template->to_rel( $share->child('templates') );
	my $markup = $template->slurp('UTF-8');

	my @inline_scripts;
	while ( $markup =~ /(<script\b[^>]*>)/gi ) {
		my $tag = $1;
		if   ( $tag =~ /\bsrc="([^"]+)"/i ) { $script_urls{$1} = 1 }
		else                                { push @inline_scripts, $tag }
	}
	is_deeply( \@inline_scripts, [], "$name has no inline scripts" );
	unlike( $markup, qr/\son[a-z]+\s*=\s*["']/i, "$name has no inline event handlers" );
	unlike( $markup, qr/["']\s*javascript:/i,    "$name has no javascript: URLs" );
	unlike( $markup, qr/<style\b/i,              "$name has no inline style blocks" );
	unlike( $markup, qr/\sstyle\s*=\s*["']/i,    "$name has no style attributes" );
	$stylesheet_urls{$1} = 1 while $markup =~ /<link rel="stylesheet" href="([^"]+)"/g;
} ## end for my $template ( $share->child('templates'...))

ok( scalar keys %script_urls,             'the templates load scripts from files' );
ok( $stylesheet_urls{'/css/nisaba.css'}, 'the templates load styles from a file' );

my @apps = (
	[ 'App::Nisaba::WebSelfService', '/login' ],
	[ 'App::Nisaba::Web',            '/login' ],
	[ 'App::Nisaba::WebSSO',         '/sso/login?rid=test-request' ],
);

for my $app (@apps) {
	my ( $class, $login_path ) = @{$app};

SKIP: {
		eval "require $class; 1" or skip( "$class failed to load: $@", 1 );    ## no critic (BuiltinFunctions::ProhibitStringyEval)

		my $t = Test::Mojo->new($class);
		$t->app->helper( passkey_login_available => sub { 1 } );

		# The SSO login page only renders while an authorization request is waiting.
		$t->app->hook(
			before_dispatch => sub { $_[0]->session( sso_authz => { 'test-request' => { created => time() } } ) } )
			if $class eq 'App::Nisaba::WebSSO';

		$t->get_ok($login_path)
			->status_is(200)
			->header_like( 'Content-Security-Policy' => qr/script-src 'self'(?:;|\z)/, "$class: only our own scripts may run" )
			->header_like( 'Content-Security-Policy' => qr/style-src 'self'(?:;|\z)/, "$class: only our own styles apply" )
			->element_exists( 'script[src="/js/passkey.js"]', "$class: the login page loads the passkey script" );

		# The script reads its endpoints from here, so a missing one breaks
		# passkey login.
		for my $attribute (qw(data-start-url data-finish-url data-totp-url data-success-url)) {
			$t->attr_like( '#pk-login-btn', $attribute, qr{\A/}, "$class: the passkey button carries $attribute" );
		}

		# Losing the request id would strand the user after a passkey login.
		if ( $class eq 'App::Nisaba::WebSSO' ) {
			for my $attribute (qw(data-totp-url data-success-url)) {
				$t->attr_like( '#pk-login-btn', $attribute, qr/\?rid=test-request\z/, "$class: $attribute keeps the request id" );
			}
		}

		for my $url ( sort keys %script_urls ) {
			$t->get_ok($url)->status_is(200)->content_type_like( qr/javascript/, "$class: $url is served as JavaScript" );
		}
		for my $url ( sort keys %stylesheet_urls ) {
			$t->get_ok($url)->status_is(200)->content_type_like( qr{text/css}, "$class: $url is served as CSS" );
		}

		# Mojolicious' own production error pages use inline styles, so ours
		# have to be the ones rendered.
		$t->app->mode('production');
		$t->app->routes->get( '/test-exception' => sub { die "secret detail\n" } );
		$t->app->log->level('fatal');
		for my $error_page ( [ '/css/no-such-file', 404, 'Page Not Found' ], [ '/test-exception', 500, 'Server Error' ] ) {
			my ( $url, $status, $title ) = @{$error_page};
			$t->get_ok($url)
				->status_is($status)
				->text_is( '.card-header' => $title, "$class: our own $status page is used" )
				->element_exists_not( 'style', "$class: the $status page has no inline styles" )
				->content_unlike( qr/secret detail/, "$class: the $status page does not leak the error" );
		} ## end for my $error_page ( [ '/css/no-such-file'...])
	} ## end SKIP:
} ## end for my $app (@apps)

done_testing();
