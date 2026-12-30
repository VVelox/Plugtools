#!perl
use strict;
use warnings;

# Tests the ways of getting the password for the bind DN other than having it in the
# config, passSecretService and passPrompt.
#
# A stand-in for secret-tool is put in PATH, so neither D-Bus nor a Secret Service is
# needed. Actually binding is tested against a REAL OpenLDAP slapd, as the in-memory
# server does not check passwords. Those are skipped if it is not usable.

use Test::More;
use File::Basename ();
use File::Spec;
use File::Temp ();
use lib File::Spec->catdir( File::Basename::dirname(__FILE__), 'lib' );
use Plugtools;
use PlugtoolsLDAPTest;
use PlugtoolsSlapdTest;

my $temp_dir    = File::Temp->newdir;
my $config_path = "$temp_dir/plugtoolsrc";
my $secret_path = "$temp_dir/secret";
my $calls_path  = "$temp_dir/calls";

alarm(120);
local $SIG{ALRM} = sub { die "test watchdog expired\n" };

delete @ENV{qw(SUDO_UID DBUS_SESSION_BUS_ADDRESS)};

sub write_file {
	my ( $path, $content ) = @_;
	open my $fh, '>', $path or die "could not write $path: $!";
	print $fh $content;
	close $fh;
	return;
}

sub read_file {
	my ($path) = @_;
	open my $fh, '<', $path or return '';
	local $/;
	return scalar(<$fh>) // '';
}

# Creates a Plugtools object using the specified config values. Returns the object, or
# undef if new failed. The error is then in $@ and the code in $Error::Helper::error.
sub new_with {
	my (%ini) = @_;
	%ini = (
		bind      => 'cn=admin,dc=example,dc=com',
		userbase  => 'ou=users,dc=example,dc=com',
		groupbase => 'ou=groups,dc=example,dc=com',
		%ini
	);
	write_file( $config_path, join( '', map { "$_=$ini{$_}\n" } sort keys %ini ) );
	return eval { Plugtools->new( { config => $config_path } ) };
} ## end sub new_with

# ── Config ──────────────────────────────────────────────────────────────────

ok( !new_with(), 'some way of getting the password is required' );
is( $Error::Helper::error, 2, 'and the error is missingRequired' );
ok( !new_with( passPrompt => 0 ),                    'a false passPrompt is not one' );
ok( new_with( pass        => 'x', passPrompt => 0 ), 'and does not conflict with pass' );

for my $conflict (
	{ pass              => 'x',   passPrompt        => 1 },
	{ pass              => 'x',   passSecretService => 'a=b' },
	{ passSecretService => 'a=b', passPrompt        => 1 },
	)
{
	ok( !new_with( %{$conflict} ), join( ' and ', sort keys %{$conflict} ) . ' can not both be used' );
	is( $Error::Helper::error, 74, 'and the error is passConfigInvalid' );
}

for my $invalid ( '', 'Title', 'Title=', '=plugtools', 'Title=a,', 'Title=a,b', 'Title=a,,UserName=b' ) {
	ok( !new_with( passSecretService => $invalid ), "passSecretService '$invalid' is refused" );
	is( $Error::Helper::error, 74, 'and the error is passConfigInvalid' );
}

my $pt     = new_with( passSecretService => 'Title=LDAP admin, UserName=cn=admin\,dc=example\,dc=com' );
my @lookup = ( 'secret-tool', 'lookup', 'Title', 'LDAP admin', 'UserName', 'cn=admin,dc=example,dc=com' );
is_deeply( [ $pt->_secretToolCommand(1001) ], \@lookup, 'attributes are split and unescaped' );

# ── sudo ────────────────────────────────────────────────────────────────────

is_deeply( [ $pt->_secretToolCommand(0) ], \@lookup, 'root without sudo runs it directly' );
{
	# high enough to not have a /run/user directory
	local $ENV{SUDO_UID} = 4000000001;
	my ( $ret, $err ) = PlugtoolsLDAPTest::pt_try( $pt, sub { $pt->_secretToolCommand(0) } );
	like( $err, qr/session bus/, 'sudo without a findable session bus errors' );
	is( $pt->error, 72, 'and the error is secretServiceFailed' );
	$pt->errorblank;

	local $ENV{DBUS_SESSION_BUS_ADDRESS} = 'unix:path=/tmp/dbus-test,guid=1';
	is_deeply(
		[ $pt->_secretToolCommand(0) ],
		[
			'sudo', '-n', '-u', '#4000000001', '--', 'env',
			'DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/dbus-test,guid=1', @lookup
		],
		'root via sudo runs it as the user who ran sudo'
	);
	is_deeply( [ $pt->_secretToolCommand(1001) ], \@lookup, 'non-root runs it directly even if SUDO_UID is set' );
}

# ── Fetching it ─────────────────────────────────────────────────────────────

{
	local $ENV{PATH} = "$temp_dir/nothing-here";
	my ( $ret, $err ) = PlugtoolsLDAPTest::pt_try( $pt, sub { $pt->connect } );
	like( $err, qr/Failed to run "secret-tool"/, 'secret-tool not being installed errors' );
	is( $pt->error, 72, 'and the error is secretServiceFailed' );
}

# Logs that it was called and prints the contents of the secret file, failing the same
# as secret-tool does for no match if there is not one.
mkdir "$temp_dir/bin" or die $!;
write_file( "$temp_dir/bin/secret-tool", <<"FAKE" );
#!/bin/sh
echo "\$@" >> '$calls_path'
exec cat '$secret_path' 2> /dev/null
FAKE
chmod 0755, "$temp_dir/bin/secret-tool" or die $!;
local $ENV{PATH} = "$temp_dir/bin:$ENV{PATH}";

for my $case ( [ undef, 'nothing matching' ], [ '', 'a empty password' ] ) {
	my ( $secret, $what ) = @{$case};
	write_file( $secret_path, $secret ) if defined($secret);
	my ( $ret, $err ) = PlugtoolsLDAPTest::pt_try( $pt, sub { $pt->connect } );
	like( $err, qr/did not return a password/, "$what errors" );
	is( $pt->error, 72, 'and the error is secretServiceFailed' );
}

# ── Binding with it ─────────────────────────────────────────────────────────

my ( $env, $skip ) = PlugtoolsSlapdTest::setup();
END { PlugtoolsSlapdTest::teardown($env) }

SKIP: {
	skip $skip, 1 if $skip;

	my %ini            = %{ $env->{pt}{ini}{''} };
	my $admin_password = delete $ini{pass};
	unlink $calls_path;

	$pt = new_with( %ini, passSecretService => 'Title=plugtools' );
	is( read_file($calls_path), '', 'reading the config does not fetch the password' );

	write_file( $secret_path, 'wrong' );
	my ( $ret, $err ) = PlugtoolsLDAPTest::pt_try( $pt, sub { $pt->connect } );
	like( $err, qr/Binding to the LDAP server failed/, 'a wrong password fails to bind' );

	write_file( $secret_path, $admin_password );
	( $ret, $err ) = PlugtoolsLDAPTest::pt_try( $pt, sub { $pt->connect } );
	is( $err, '', 'it is fetched again after failing, and the right one binds' );
	delete $pt->{ldapConnection};
	( $ret, $err ) = PlugtoolsLDAPTest::pt_try( $pt, sub { $pt->connect } );
	is( $err,                   '',                             'reconnecting works' );
	is( read_file($calls_path), "lookup Title plugtools\n" x 2, 'and reuses the password' );

	$pt->addUser( { user => 'alice', group => 'alice' } );

	eval { require IO::Pty; 1 } or skip 'IO::Pty not installed', 1;
	new_with( %ini, passPrompt => 1 ) or die $@;

	# Runs plupass with a controlling terminal and STDIN being the new password.
	# Takes what to type at the prompt. Returns the exit code and terminal output.
	my $run_plupass = sub {
		my ($typed) = @_;
		write_file( "$temp_dir/new-password", "new-pass\nnew-pass\n" );
		my $script
			= File::Spec->catfile( File::Basename::dirname(__FILE__), File::Spec->updir, 'src_bin', 'plupass' );
		my $pty = IO::Pty->new;
		my $pid = fork;
		die "could not fork: $!" if !defined($pid);
		if ( !$pid ) {
			$pty->make_slave_controlling_terminal;
			my $terminal = $pty->slave;
			close $pty;
			open STDIN,  '<',  "$temp_dir/new-password" or die $!;
			open STDOUT, '>&', $terminal                or die $!;
			open STDERR, '>&', $terminal                or die $!;
			$ENV{XDG_CONFIG_HOME} = "$temp_dir";
			exec( $^X, ( map { "-I$_" } @INC ), $script, '-u', 'alice' ) or die $!;
		} ## end if ( !$pid )

		my $output = '';
		while ( $output !~ /Password for \Q$ini{bind}\E: / && sysread( $pty, my $read, 1024 ) ) {
			$output .= $read;
		}
		print $pty $typed;
		$pty->flush;
		while ( sysread( $pty, my $read, 1024 ) ) { $output .= $read; }
		waitpid( $pid, 0 );
		return ( $? >> 8, $output );
	}; ## end $run_plupass = sub

	my ( $exit, $output ) = $run_plupass->("$admin_password\r");
	is( $exit, 0, 'plupass with passPrompt succeeds' ) or diag($output);
	unlike( $output, qr/\Q$admin_password\E/, 'and the password is not shown' );
	is(
		Net::LDAP->new( $env->{uri} )->bind( 'uid=alice,ou=users,dc=example,dc=com', password => 'new-pass' )->code,
		0,
		'and STDIN is left for the new password'
	);

	( $exit, $output ) = $run_plupass->("\r");
	is( $exit, 73, 'entering nothing exits using passPromptFailed' ) or diag($output);
	like( $output, qr/No password entered/, 'and says why' );

	( $exit, $output ) = $run_plupass->("\x03");
	is( $exit, 73, 'as does being interrupted' ) or diag($output);
} ## end SKIP:

done_testing;
