package PlugtoolsLDAPTest;

# Shared harness for testing Plugtools against an in-memory LDAP server
# (Net::LDAP::Server::Test). Used by the t/ldap-*.t tests.
#
# Hard-won gotchas this module encapsulates:
#
#   * Net::LDAP::Server must be required explicitly: Net::LDAP::Server::Test's
#     inline server package loads it via `use base`, which silently tolerates
#     the module being absent — the forked server then dies on the first
#     connection and every later LDAP call blocks forever.
#
#   * The server is handed an already-listening IPv4 socket rather than a port
#     number: given a bare port, Net::LDAP::Server::Test may bind via
#     IO::Socket::INET6 on '::' (unreachable from 127.0.0.1 on systems where
#     IPv6 sockets are v6-only by default, e.g. FreeBSD). Pre-binding also
#     avoids a free-port race.
#
#   * Plugtools::connect() opens a NEW connection for every method call and
#     never unbinds. The test server's forked child exits as soon as its last
#     open connection closes, so setup() holds one "anchor" connection open
#     for the lifetime of the environment to keep the server alive between
#     Plugtools's short-lived per-call connections.
#
#   * Plugtools is constructed with all_errors_fatal, so errors die() as
#     well as setting the error code. pt_try() wraps calls to handle that.

use strict;
use warnings;
use File::Spec;
use File::Temp ();
use IO::Socket::INET;

# Build a test environment. Returns ( $env, undef ) on success or
# ( undef, $skip_reason ) when a prerequisite is missing — callers turn the
# reason into plan skip_all.
#
# $env is a hashref: { pt, server, anchor, port, config }.
#
# Options:
#   ini => { key => value, ... }   extra/overriding config keys
sub setup {
	my (%opts) = @_;

	eval { require Net::LDAP::Server; require Net::LDAP::Server::Test; 1 }
		or return ( undef, "Net::LDAP::Server::Test not usable: $@" );
	eval { require Net::LDAP; require Plugtools; 1 }
		or return ( undef, "Plugtools failed to load: $@" );

	my $listen = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => 0,
		Listen    => 5,
		Proto     => 'tcp',
		Reuse     => 1,
	) or return ( undef, "cannot allocate a local listening socket: $!" );
	my $port = $listen->sockport;

	my $server = eval { Net::LDAP::Server::Test->new( $listen, auto_schema => 1 ) };
	return ( undef, "could not spawn test LDAP server: $@" ) unless $server;

	my $anchor = Net::LDAP->new( '127.0.0.1', port => $port );
	unless ($anchor) {
		$server->stop;
		return ( undef, 'could not connect to the test LDAP server' );
	}
	$anchor->bind;

	# Config safety: NSScheck off (LDAP-only), createHome/removeHome off so no
	# cp/chown/rm ever touches the filesystem during tests.
	my %ini = (
		server       => '127.0.0.1',
		port         => $port,
		bind         => 'cn=admin,dc=example,dc=com',
		pass         => 'testpass',
		userbase     => 'ou=users,dc=example,dc=com',
		groupbase    => 'ou=groups,dc=example,dc=com',
		netgroupbase => 'ou=netgroup,dc=example,dc=com',
		NSScheck     => 0,
		createHome   => 0,
		removeHome   => 0,
		%{ $opts{ini} // {} },
	);

	my $config = File::Temp->new( TEMPLATE => 'plugtoolsrc-XXXXXX', TMPDIR => 1 );
	for my $key ( sort keys %ini ) {
		print $config "$key=$ini{$key}\n";
	}
	close $config;

	my $pt = eval { Plugtools->new( { config => $config->filename } ) };
	unless ($pt) {
		$server->stop;
		return ( undef, "Plugtools->new failed: $@" );
	}

	return (
		{
			pt     => $pt,
			server => $server,
			anchor => $anchor,
			port   => $port,
			config => $config,    # keep the File::Temp object alive
		},
		undef
	);
} ## end sub setup

# Eval-wrapped pt call.
# Returns ( $return_value, $error_string ); $error_string is '' on success.
# Error::Helper's warn() chatter is swallowed for the duration of the call by
# pointing STDERR at the null device ($SIG{__WARN__} is not enough — the
# messages are printed to STDERR directly, not raised via warn()). Expected-
# error tests assert on the returned error string, so the stderr copy is just
# noise.
sub pt_try {
	my ( $pt, $code ) = @_;
	open my $saved_stderr, '>&', \*STDERR or die "cannot dup STDERR: $!";
	open STDERR,           '>',  File::Spec->devnull;
	my $ret = eval { $code->() };
	open STDERR, '>&', $saved_stderr;
	close $saved_stderr;
	if ($@) {
		my $err = $@;
		$err =~ s/\s+\z//;
		return ( undef, $err );
	}
	if ( $pt->error ) {
		return ( $ret, $pt->errorString || ( 'Error code ' . $pt->error ) );
	}
	return ( $ret, '' );
} ## end sub pt_try

sub teardown {
	my ($env) = @_;
	return unless $env;
	eval { $env->{anchor}->unbind } if $env->{anchor};
	eval { $env->{server}->stop }   if $env->{server};
}

1;
