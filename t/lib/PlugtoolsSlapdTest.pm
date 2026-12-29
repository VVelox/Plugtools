package PlugtoolsSlapdTest;

# Harness for testing Plugtools against a REAL OpenLDAP slapd, spawned via
# Test::OpenLDAP on a unix (ldapi://) socket. Complements PlugtoolsLDAPTest
# (Net::LDAP::Server::Test), covering what the in-memory server cannot:
#
#   * the SetPassword extended operation (userSetPass)
#   * real schema enforcement and real bind authentication
#
# setup() spawns slapd, loads the stock cosine / inetorgperson / nis schemas from
# the OS's OpenLDAP schema directory (olc-format .ldif files) over LDAP (cn=config
# is writable by the admin rootdn), creates the base tree (suffix +
# ou=users/groups/netgroup), and points a Plugtools instance at the ldapi socket.

use strict;
use warnings;
use File::Basename ();
use File::Spec;
use File::Temp ();

use lib File::Basename::dirname(__FILE__);
use PlugtoolsLDAPTest;    # for pt_try

# Delegate: identical call semantics as the in-memory harness.
*pt_try = \&PlugtoolsLDAPTest::pt_try;

my $SUFFIX = 'dc=example,dc=com';

# Candidate locations of the OS's olc-format schema LDIF files.
my @SCHEMA_DIRS = (
	'/usr/local/etc/openldap/schema',    # FreeBSD
	'/etc/ldap/schema',                  # Debian/Ubuntu
	'/etc/openldap/schema',              # RHEL/Fedora/Arch
);

# Build a test environment. Returns ( $env, undef ) on success or
# ( undef, $skip_reason ). $env: { pt, slapd, admin, uri, config }.
sub setup {
	my (%opts) = @_;

	eval { require Test::OpenLDAP; require Net::LDAP; require Net::LDAP::LDIF; 1 }
		or return ( undef, "Test::OpenLDAP not usable: $@" );
	if ( my $reason = Test::OpenLDAP->skip ) {
		return ( undef, $reason );
	}
	eval { require Plugtools; 1 }
		or return ( undef, "Plugtools failed to load: $@" );

	my ($schema_dir) = grep { -f File::Spec->catfile( $_, 'nis.ldif' ) } @SCHEMA_DIRS;
	return ( undef, 'could not find the OpenLDAP schema directory (nis.ldif)' )
		unless $schema_dir;

	my $slapd = eval { Test::OpenLDAP->new( suffix => $SUFFIX ) };
	return ( undef, "Test::OpenLDAP->new failed: $@" ) unless $slapd;

	# uri() carries the suffix as a path component; Plugtools just needs
	# scheme + encoded socket.
	my ($uri) = $slapd->uri =~ m{^(ldapi://[^/]+)};

	my $admin = Net::LDAP->new($uri);
	unless ($admin) {
		eval { $slapd->DESTROY };
		return ( undef, "could not connect to slapd at $uri: $@" );
	}
	my $mesg = $admin->bind( $slapd->admin_user, password => $slapd->admin_password );
	if ( $mesg->code ) {
		eval { $slapd->DESTROY };
		return ( undef, 'admin bind failed: ' . $mesg->error );
	}

	my $err = _load_schemas( $admin, $schema_dir );
	if ($err) {
		eval { $slapd->DESTROY };
		return ( undef, $err );
	}

	$err = _create_base_tree($admin);
	if ($err) {
		eval { $slapd->DESTROY };
		return ( undef, $err );
	}

	my %ini = (
		server       => $uri,
		port         => 389,                      # ignored for ldapi://
		bind         => $slapd->admin_user,
		pass         => $slapd->admin_password,
		userbase     => "ou=users,$SUFFIX",
		groupbase    => "ou=groups,$SUFFIX",
		netgroupbase => "ou=netgroup,$SUFFIX",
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
		eval { $slapd->DESTROY };
		return ( undef, "Plugtools->new failed: $@" );
	}

	return (
		{
			pt     => $pt,
			slapd  => $slapd,
			admin  => $admin,
			uri    => $uri,
			config => $config,
		},
		undef
	);
} ## end sub setup

# Load the stock olc-format schema LDIFs into cn=config over LDAP. Returns an
# error string, or '' on success.
sub _load_schemas {
	my ( $ldap, $schema_dir ) = @_;

	# Stock schemas, in dependency order.
	for my $name (qw(cosine inetorgperson nis)) {
		my $path = File::Spec->catfile( $schema_dir, "$name.ldif" );
		return "stock schema $path not found" unless -f $path;
		my $ldif = Net::LDAP::LDIF->new( $path, 'r', onerror => 'undef' );
		while ( my $entry = $ldif->read_entry ) {
			$entry->changetype('add');
			my $mesg = $ldap->add($entry);
			return "loading stock schema $name failed: " . $mesg->error if $mesg->code;
		}
	} ## end for my $name (qw(cosine inetorgperson nis))

	return '';
} ## end sub _load_schemas

# Create the suffix entry and the OUs Plugtools's bases point at.
# Returns an error string, or '' on success.
sub _create_base_tree {
	my ($ldap) = @_;

	my @entries = (
		[ $SUFFIX, [ objectClass => [ 'dcObject', 'organization' ], dc => 'example', o => 'Example' ] ],
		map { [ "ou=$_,$SUFFIX", [ objectClass => 'organizationalUnit', ou => $_ ] ] } qw(users groups netgroup),
	);
	for my $e (@entries) {
		my $mesg = $ldap->add( $e->[0], attrs => $e->[1] );
		return "adding $e->[0] failed: " . $mesg->error if $mesg->code;
	}
	return '';
} ## end sub _create_base_tree

sub teardown {
	my ($env) = @_;
	return unless $env;
	eval { $env->{admin}->unbind }  if $env->{admin};
	eval { $env->{slapd}->DESTROY } if $env->{slapd};
}

1;
