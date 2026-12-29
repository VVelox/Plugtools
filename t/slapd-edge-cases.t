#!perl
use strict;
use warnings;

# Tests things that need a REAL OpenLDAP slapd (see t/lib/PlugtoolsSlapdTest.pm)
# to go wrong: missing attributes, names needing escaped in a DN, objectClass
# rules, plugins, StartTLS, and entering a password on a terminal.
#
# Skips cleanly when slapd / Test::OpenLDAP / the OS schema files are absent.

use Test::More;
use File::Basename ();
use File::Spec;
use File::Temp ();
use lib File::Spec->catdir( File::Basename::dirname(__FILE__), 'lib' );
use PlugtoolsSlapdTest;
use PlugtoolsTestPlugin;

my ( $env, $skip ) = PlugtoolsSlapdTest::setup();
plan skip_all => $skip if $skip;

my $pt = $env->{pt};
sub pt_try { return PlugtoolsSlapdTest::pt_try( $pt, @_ ) }

END { PlugtoolsSlapdTest::teardown($env) }

# slapd startup can take a few seconds; still guard against wedging.
alarm(300);
local $SIG{ALRM} = sub { die "test watchdog expired — slapd wedged?\n" };

my ( $ret, $err );
my $alice_dn = 'uid=alice,ou=users,dc=example,dc=com';

sub user_attribute {
	my ( $user, $attribute ) = @_;
	return scalar( $pt->getUserEntry( { user => $user } )->get_value($attribute) );
}

$pt->addGroup( { group => 'devs', gid => 5000 } );
$pt->addUser( { user => 'alice', group => 'devs' } );

# ── Attributes that are not set ─────────────────────────────────────────────

is( $env->{admin}->modify( $alice_dn, delete => [ 'gecos', 'loginShell' ] )->code, 0, 'gecos and loginShell removed' );
( $ret, $err ) = pt_try( sub { $pt->userGECOSchange( { user => 'alice', gecos => 'Alice' } ) } );
is( $err,                               '',      'userGECOSchange when there is none' );
is( user_attribute( 'alice', 'gecos' ), 'Alice', 'and it is set' );
( $ret, $err ) = pt_try( sub { $pt->userShellChange( { user => 'alice', shell => '/bin/sh' } ) } );
is( $err,                                    '',        'userShellChange when there is none' );
is( user_attribute( 'alice', 'loginShell' ), '/bin/sh', 'and it is set' );

( $ret, $err ) = pt_try( sub { $pt->groupDescriptionChange( { group => 'devs', description => '' } ) } );
is( $err, '', 'clearing a group description when there is none' );
$pt->addNetgroup( { group => 'servers' } );
( $ret, $err ) = pt_try( sub { $pt->netgroupDescriptionChange( { group => 'servers', description => '' } ) } );
is( $err, '', 'clearing a netgroup description when there is none' );

# ── Names needing escaped ───────────────────────────────────────────────────

for my $name ( 'a,b', 'c++', 'x+cn=y', '#hash' ) {
	( $ret, $err ) = pt_try( sub { $pt->addGroup( { group => $name } ) } );
	is( $err, '', "addGroup $name" );
	ok( $pt->isLDAPgroup($name), "$name is found by name" );
	( $ret, $err ) = pt_try( sub { $pt->deleteGroup($name) } );
	is( $err, '', "deleteGroup $name" );

	( $ret, $err ) = pt_try( sub { $pt->addUser( { user => $name, group => 'devs' } ) } );
	is( $err, '', "addUser $name" );
	( $ret, $err ) = pt_try( sub { $pt->deleteUser( { user => $name } ) } );
	is( $err, '', "deleteUser $name" );

	( $ret, $err ) = pt_try( sub { $pt->addNetgroup( { group => $name } ) } );
	is( $err, '', "addNetgroup $name" );
	( $ret, $err ) = pt_try( sub { $pt->deleteNetgroup( { group => $name } ) } );
	is( $err, '', "deleteNetgroup $name" );
} ## end for my $name ( 'a,b', 'c++', 'x+cn=y', '#hash')

# ── groupPrimary ────────────────────────────────────────────────────────────

{
	local $pt->{ini}{''}{groupPrimary} = 'gidNumber';
	( $ret, $err ) = pt_try( sub { $pt->addGroup( { group => 'bygid', gid => 5200 } ) } );
	is( $err,                      '',                                           'groupPrimary=gidNumber' );
	is( $pt->findGroupDN('bygid'), 'gidNumber=5200,ou=groups,dc=example,dc=com', 'and it is used for the DN' );
}

# ── Users that are not inetOrgPerson ────────────────────────────────────────

( $ret, $err ) = pt_try( sub { $pt->userDescriptionAdd( { user => 'alice', description => 'a tester' } ) } );
is( $err, '', 'userDescriptionAdd does not need inetOrgPerson' );
( $ret, $err ) = pt_try( sub { $pt->userMailAdd( { user => 'alice', mail => 'alice@example.com' } ) } );
is( $pt->error, 34, 'userMailAdd prior to converting fails' );
like( $err, qr/userConvertToInetOrgPerson/, 'and says what to do about it' );
$pt->userConvertToInetOrgPerson( { user => 'alice' } );
( $ret, $err ) = pt_try( sub { $pt->userMailAdd( { user => 'alice', mail => 'alice@example.com' } ) } );
is( $err, '', 'userMailAdd after converting' );

# ── Plugins ─────────────────────────────────────────────────────────────────

{
	local $pt->{ini}{''}{pluginUserSetPass} = 'PlugtoolsTestPlugin';
	( $ret, $err ) = pt_try( sub { $pt->userSetPass( { user => 'alice', pass => 'plugin-pass' } ) } );
	is( $err,                                '', 'userSetPass with a plugin that does not change the entry' );
	is( scalar(@PlugtoolsTestPlugin::CALLS), 1,  'and the plugin was called' );
}

# ── StartTLS with the default SSLversion ────────────────────────────────────

SKIP: {
	eval { require IO::Socket::SSL; 1 } or skip 'IO::Socket::SSL not installed', 2;
	my $tls_dir = File::Temp->newdir;
	system(   "openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -days 2"
			. " -keyout $tls_dir/key.pem -out $tls_dir/cert.pem >/dev/null 2>&1" ) == 0
		or skip 'could not generate a certificate using openssl', 2;
	my $tls_mesg = $env->{admin}->modify( 'cn=config',
		add => [ olcTLSCertificateFile => "$tls_dir/cert.pem", olcTLSCertificateKeyFile => "$tls_dir/key.pem" ] );
	skip 'could not enable TLS for slapd: ' . $tls_mesg->error, 2 if $tls_mesg->code;

	local $pt->{ini}{''}{starttls} = 1;
	delete $pt->{ldapConnection};
	( $ret, $err ) = pt_try( sub { $pt->connect } );
	is( $err, '', 'StartTLS works with the default SSLversion' );
	ok( $ret && $ret->cipher, 'and the connection is encrypted' );
	delete $pt->{ldapConnection};
} ## end SKIP:

# ── plupass on a terminal ───────────────────────────────────────────────────

SKIP: {
	eval { require IO::Pty; 1 } or skip 'IO::Pty not installed', 3;

	my $config_dir = File::Temp->newdir;
	open my $config_fh, '>', "$config_dir/plugtoolsrc" or die "could not write the config: $!";
	print $config_fh "$_=$pt->{ini}{''}{$_}\n" for sort keys %{ $pt->{ini}{''} };
	close $config_fh;

	my $script = File::Spec->catfile( File::Basename::dirname(__FILE__), File::Spec->updir, 'src_bin', 'plupass' );
	my $pty    = IO::Pty->new;
	my $pid    = fork;
	die "could not fork: $!" if !defined($pid);
	if ( !$pid ) {
		$pty->make_slave_controlling_terminal;
		my $terminal = $pty->slave;
		close $pty;
		open STDIN,  '<&', $terminal or die $!;
		open STDOUT, '>&', $terminal or die $!;
		open STDERR, '>&', $terminal or die $!;
		$ENV{XDG_CONFIG_HOME} = "$config_dir";
		exec( $^X, ( map { "-I$_" } @INC ), $script, '-u', 'alice' ) or die $!;
	} ## end if ( !$pid )

	# a typo that is then corrected using backspace, waiting for each prompt
	my $output = '';
	for my $prompt ( 1 .. 2 ) {
		while ( ( () = $output =~ /password:/g ) < $prompt && sysread( $pty, my $read, 1024 ) ) {
			$output .= $read;
		}
		print $pty "typed-pasx\x7fs\r";
		$pty->flush;
	}
	while ( sysread( $pty, my $read, 1024 ) ) { $output .= $read; }
	waitpid( $pid, 0 );

	is( $? >> 8, 0, 'plupass on a terminal succeeds' ) or diag($output);
	unlike( $output, qr/typed/, 'and the password is not shown' );
	is( Net::LDAP->new( $env->{uri} )->bind( $alice_dn, password => 'typed-pass' )->code,
		0, 'and backspace corrects the password' );
} ## end SKIP:

done_testing;
