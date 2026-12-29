#!perl
use strict;
use warnings;

# Tests that the CLI tools exit with the documented exit codes. All Plugtools
# errors are fatal, so a tool that does not catch them exits with whatever die
# picks instead of the error code.
#
# The tools are run with XDG_CONFIG_HOME pointed at a temp dir, so this also
# covers the default config being plugtoolsrc. Also covers switches that were
# previously ignored.

use Test::More;
use File::Basename ();
use File::Spec;
use File::Temp ();
use IPC::Open3 qw(open3);
use Symbol     qw(gensym);
use lib File::Spec->catdir( File::Basename::dirname(__FILE__), 'lib' );
use PlugtoolsLDAPTest;

my $script_dir = File::Spec->catdir( File::Basename::dirname(__FILE__), File::Spec->updir, 'src_bin' );
my $config_dir = File::Temp->newdir;
local $ENV{XDG_CONFIG_HOME} = "$config_dir";

alarm(120);
local $SIG{ALRM} = sub { die "test watchdog expired\n" };

# Writes the config the tools will read by default.
sub write_config {
	my (%ini) = @_;
	my $path = File::Spec->catfile( "$config_dir", 'plugtoolsrc' );
	open my $fh, '>', $path or die "could not write $path: $!";
	print $fh "$_=$ini{$_}\n" for sort keys %ini;
	close $fh;
	return;
}

# Runs a tool and checks the exit code. Args are the expected exit code, what to
# feed it via STDIN, the tool name, and then the args for it.
sub exits_with {
	my ( $expected, $stdin, $tool, @args ) = @_;
	my $pid = open3(
		my $to_tool,
		my $from_tool,
		my $errors = gensym,
		$^X,
		( map { "-I$_" } @INC ),
		File::Spec->catfile( $script_dir, $tool ), @args
	);
	local $SIG{PIPE} = 'IGNORE';
	print $to_tool $stdin;
	close $to_tool;
	my $output = join '', <$from_tool>, <$errors>;
	waitpid( $pid, 0 );
	is( $? >> 8, $expected, "$tool @args exits $expected" ) or diag($output);
	return $output;
} ## end sub exits_with

# ── Usage errors ────────────────────────────────────────────────────────────

exits_with( 254, '', $_ ) for qw(plgadd plgmod plgrm plngmod pluadd plumod plupass plurm);
exits_with( 253, '', 'plgmod',  '-g', 'devs' );
exits_with( 253, '', 'plngmod', '-g', 'devs' );
exits_with( 253, '', 'plumod',  '-u', 'alice' );
exits_with( 249, '', 'plgmod',  '-g', 'devs',  '-a', 'ad', '-u', 'alice' );
exits_with( 249, '', 'plngmod', '-g', 'devs',  '-a', 'remove' );
exits_with( 249, '', 'plumod',  '-u', 'alice', '-a', 'shel', '-s', '/bin/sh' );

# ── Config errors ───────────────────────────────────────────────────────────

my %minimal_args = (
	plgadd   => [ '-g', 'devs' ],
	plgclean => [],
	plgmod   => [ '-g', 'devs', '-a', 'add', '-u', 'alice' ],
	plgrm    => [ '-g', 'devs' ],
	plngmod  => [ '-g', 'devs', '-a', 'delete' ],
	pluadd   => [ '-u', 'alice' ],
	plumod   => [ '-u', 'alice', '-a', 'shell', '-s', '/bin/sh' ],
	plupass  => [ '-u', 'alice' ],
	plurm    => [ '-u', 'alice' ],
);

exits_with( 1, '', $_, @{ $minimal_args{$_} } ) for sort keys %minimal_args;

write_config( bind => 'cn=admin,dc=example,dc=com', userbase => 'ou=users', groupbase => 'ou=groups' );
for my $tool ( sort keys %minimal_args ) {
	my $output = exits_with( 2, '', $tool, @{ $minimal_args{$tool} } );
	like( $output, qr/"pass" is not defined/, "$tool prints what went wrong" );
}

# ── Against a LDAP server ───────────────────────────────────────────────────

my ( $env, $skip ) = PlugtoolsLDAPTest::setup();
END { PlugtoolsLDAPTest::teardown($env) }

SKIP: {
	skip $skip, 1 if $skip;

	write_config( %{ $env->{pt}{ini}{''} } );

	exits_with( 0,   '', 'plgadd', '-g', 'devs', '-G', 5000 );
	exits_with( 10,  '', 'plgadd', '-g', 'devs' );
	exits_with( 0,   '', 'pluadd', '-u', 'alice', '-g', 'devs' );
	exits_with( 9,   '', 'pluadd', '-u', 'alice' );
	exits_with( 0,   '', 'plumod', '-u', 'alice', '-a', 'shell', '-s', '/bin/sh' );
	exits_with( 17,  '', 'plurm',  '-u', 'nosuchuser' );
	exits_with( 14,  '', 'plgrm',  '-g', 'nosuchgroup' );
	exits_with( 0,   '', 'plgmod', '-g', 'devs', '-a', 'description', '-c', 'the devs' );
	exits_with( 8,   '', 'plgmod', '-g', 'devs', '-a', 'gid',         '-G', 'bad' );
	exits_with( 253, "one\ntwo\n", 'plupass', '-u', 'alice' );
	exits_with( 0,   '',           'plurm',   '-u', 'alice' );

	# pluadd -l prints the entry and -S picks the skeleton. The home is kept
	# under the temp dir via HOMEproto.
	my $skeleton = File::Spec->catdir( "$config_dir", 'skeleton' );
	mkdir $skeleton or die "could not create $skeleton: $!";
	open my $skeleton_fh, '>', File::Spec->catfile( $skeleton, 'from_skeleton' ) or die $!;
	close $skeleton_fh;
	write_config( %{ $env->{pt}{ini}{''} }, HOMEproto => "$config_dir/home_%%USERNAME%%" );
	my $output = exits_with(
		0, '',   'pluadd', '-u', 'bob', '-g', 'devs',    '-G', 5000, '-H',
		1, '-O', 0,        '-p', 0,     '-S', $skeleton, '-l'
	);
	like( $output, qr/uid=bob,/, 'pluadd -l prints the new entry' );
	ok( -e "$config_dir/home_bob/from_skeleton", 'pluadd -S is used for the new home' );

	# the default mode must leave the directories usable, but not make files executable
	exits_with( 0, '', 'pluadd', '-u', 'dave', '-g', 'devs', '-H', 1, '-O', 0, '-S', $skeleton );
	is( ( stat "$config_dir/home_dave" )[2] & oct(7777), oct(750), 'default mode for the home directory' );
	is( ( stat "$config_dir/home_dave/from_skeleton" )[2] & oct(7777), oct(640), 'default mode for a file in it' );

	# with no skeleton, a empty home is created
	exits_with( 0, '', 'pluadd', '-u', 'erin', '-g', 'devs', '-H', 1, '-O', 0, '-S', '' );
	ok( -d "$config_dir/home_erin", 'blank home created when there is no skeleton' );

	# dot.foo is .foo in FreeBSD skeletons
	open my $dot_fh, '>', File::Spec->catfile( $skeleton, 'dot.profile' ) or die $!;
	close $dot_fh;
	exits_with( 0, '', 'pluadd', '-u', 'frank', '-g', 'devs', '-H', 1, '-O', 0, '-S', $skeleton );
	ok( -e "$config_dir/home_frank/" . ( $^O eq 'freebsd' ? '.profile' : 'dot.profile' ),
		'dot. files handled as the OS does' );

	# the user is not in NSS, so chown fails
	like(
		exits_with( 23, '', 'pluadd', '-u', 'nosuchuser', '-g', 'devs', '-H', 1, '-S', '' ),
		qr{Chowning "[^"]+" to "nosuchuser:devs" failed},
		'failing to chown says what it was trying to chown it to'
	);

	# plgmod -U decides if users of the old GID are updated
	my $gid_of_bob = sub { return $env->{pt}->getUserEntry( { user => 'bob' } )->get_value('gidNumber') };
	exits_with( 0, '', 'plgmod', '-g', 'devs', '-a', 'gid', '-G', 5001, '-U', 0 );
	is( $gid_of_bob->(), 5000, 'plgmod -U 0 leaves the primary GID of users alone' );
	exits_with( 0, '', 'plgmod', '-g', 'devs', '-a', 'gid', '-G', 5000 );
	exits_with( 0, '', 'plgmod', '-g', 'devs', '-a', 'gid', '-G', 5002, '-U', 1 );
	is( $gid_of_bob->(), 5002, 'plgmod -U 1 updates the primary GID of users' );

	# nothing listens on port 1
	write_config( %{ $env->{pt}{ini}{''} }, port => 1 );
	exits_with( 11, '', 'plgrm', '-g', 'devs' );
} ## end SKIP:

done_testing;
