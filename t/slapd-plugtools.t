#!perl
use strict;
use warnings;

# Integration tests for Plugtools against a REAL OpenLDAP slapd (spawned by
# Test::OpenLDAP — see t/lib/PlugtoolsSlapdTest.pm). This covers everything the
# in-memory Net::LDAP::Server::Test harness cannot:
#
#   * the SetPassword extended operation (userSetPass)
#   * real bind authentication (slapd verifies hashed userPassword)
#   * real schema enforcement (undefined attributes rejected by the server)
#
# Skips cleanly when slapd / Test::OpenLDAP / the OS schema files are absent.

use Test::More;
use File::Basename ();
use File::Spec;
use lib File::Spec->catdir( File::Basename::dirname(__FILE__), 'lib' );
use PlugtoolsSlapdTest;

my ( $env, $skip ) = PlugtoolsSlapdTest::setup();
plan skip_all => $skip if $skip;

my $pt = $env->{pt};
sub pt_try { return PlugtoolsSlapdTest::pt_try( $pt, @_ ) }

END { PlugtoolsSlapdTest::teardown($env) }

# slapd startup can take a few seconds; still guard against wedging.
alarm(300);
local $SIG{ALRM} = sub { die "test watchdog expired — slapd wedged?\n" };

# ── connect() over ldapi:// ─────────────────────────────────────────────────

my $ldap_check = $pt->connect;
ok( $ldap_check && !$pt->error, 'Plugtools::connect() binds to slapd over ldapi://' );

my ( $ret, $err );

# ── CRUD smoke against real schema enforcement ──────────────────────────────

( $ret, $err ) = pt_try( sub { $pt->addGroup( { group => 'devs', gid => 5000 } ) } );
is( $err, '', 'addGroup accepted by real slapd (posixGroup schema-valid)' );

( $ret, $err ) = pt_try(
	sub {
		$pt->addUser(
			{
				user  => 'alice',
				uid   => 6000,
				group => 'devs',
				gecos => 'Alice Wonderland',
				shell => '/bin/sh',
			}
		);
	}
);
is( $err, '', 'addUser accepted by real slapd (posixAccount schema-valid)' );

my ($entry);
( $entry, $err ) = pt_try( sub { $pt->getUserEntry( { user => 'alice' } ) } );
is( $err,                       '',                 'getUserEntry works against slapd' );
is( $entry->get_value('gecos'), 'Alice Wonderland', 'gecos round-trips through slapd' );

( $ret, $err ) = pt_try(
	sub {
		$pt->addNetgroup( { group => 'webservers', triples => [ '(www1,,example.com)', '(www2,,example.com)' ] } );
	}
);
is( $err, '', 'addNetgroup accepted by real slapd (nisNetgroup schema-valid)' );

# The NIS schema has no equality matching rule for triples, which the in-memory server does
# not care about, but slapd does.
sub webserver_triples {
	return [ sort $pt->getNetgroupEntry( { group => 'webservers' } )->get_value('nisNetgroupTriple') ];
}
( $ret, $err )
	= pt_try( sub { $pt->netgroupTripleRemove( { group => 'webservers', triple => '(www1,,example.com)' } ) } );
is( $err, '', 'netgroupTripleRemove works against slapd' );
is_deeply( webserver_triples(), ['(www2,,example.com)'], 'and leaves the other one' );
( $ret, $err )
	= pt_try( sub { $pt->netgroupTripleRemove( { group => 'webservers', triple => '(www2,,example.com)' } ) } );
is( $err, '', 'removing the last triple' );
is_deeply( webserver_triples(), [], 'leaves none' );

for my $triple ( '(www3,,example.com)', '(www4,,example.com)' ) {
	( $ret, $err ) = pt_try( sub { $pt->netgroupTripleAdd( { group => 'webservers', triple => $triple } ) } );
	is( $err, '', "netgroupTripleAdd of $triple works against slapd" );
}
is_deeply( webserver_triples(), [ '(www3,,example.com)', '(www4,,example.com)' ], 'and both are there' );
( $ret, $err ) = pt_try( sub { $pt->netgroupTripleAdd( { group => 'webservers', triple => 'not a triple' } ) } );
is( $pt->error, 34, 'something that is not a triple is refused' );
is_deeply( webserver_triples(), [ '(www3,,example.com)', '(www4,,example.com)' ], 'and changes nothing' );

# A value the schema does not allow must be rejected BY THE SERVER — this
# exercises Plugtools's LDAP-error handling with a genuine slapd error.
# alice is not an inetOrgPerson yet, so she may not have a title.
{
	my $alice = $pt->getUserEntry( { user => 'alice' } );
	$alice->replace( title => 'Tester' );
	my $update = $alice->update( $pt->connect );
	is( $update->code, 65, 'attribute not allowed by the schema is rejected (objectClassViolation)' );
}

# ── Password lifecycle: SetPassword extended operation ──────────────────────

( $ret, $err ) = pt_try( sub { $pt->userHasPassword( { user => 'alice' } ) } );
is( $err, '', 'userHasPassword ran' );
ok( !$ret, 'new user has no password' );

( $ret, $err ) = pt_try( sub { $pt->userSetPass( { user => 'alice', pass => 'correct horse' } ) } );
is( $err, '', 'userSetPass succeeds (SetPassword extended operation)' );

( $ret, $err ) = pt_try( sub { $pt->userHasPassword( { user => 'alice' } ) } );
ok( $ret, 'user has a password after userSetPass' );

# slapd stores the password hashed; verify it with real binds as the user.
my ($alice_dn);
( $alice_dn, $err ) = pt_try( sub { $pt->findUserDN('alice') } );

sub alice_bind_code {
	my ($password) = @_;
	my $ldap = Net::LDAP->new( $env->{uri} ) or die "could not connect to slapd: $@";
	return $ldap->bind( $alice_dn, password => $password )->code;
}

is( alice_bind_code('correct horse'),  0,  'correct password binds' );
is( alice_bind_code('battery staple'), 49, 'wrong password is rejected' );

( $ret, $err ) = pt_try( sub { $pt->userSetPass( { user => 'alice', pass => 'new-pass-123' } ) } );
is( $err,                             '', 'userSetPass succeeds when changing the password' );
is( alice_bind_code('new-pass-123'),  0,  'changed password binds' );
is( alice_bind_code('correct horse'), 49, 'old password no longer binds after the change' );

# Remove the password.
( $ret, $err ) = pt_try( sub { $pt->userRemovePassword( { user => 'alice' } ) } );
is( $err, '', 'userRemovePassword succeeds' );

( $ret, $err ) = pt_try( sub { $pt->userHasPassword( { user => 'alice' } ) } );
ok( !$ret, 'password gone after userRemovePassword' );

isnt( alice_bind_code('new-pass-123'), 0, 'binding fails once the password is removed' );

# ── inetOrgPerson conversion against real structural-class rules ────────────
# userConvertToInetOrgPerson swaps the structural class (account →
# inetOrgPerson) by rebuilding the entry; OpenLDAP enforces structural-class
# rules for modify, so this proves the rebuild strategy works on a real
# server.

( $ret, $err ) = pt_try( sub { $pt->userConvertToInetOrgPerson( { user => 'alice' } ) } );
is( $err, '', 'userConvertToInetOrgPerson succeeds against real slapd' );

( $entry, $err ) = pt_try( sub { $pt->getUserEntry( { user => 'alice' } ) } );
my %oc = map { lc($_) => 1 } $entry->get_value('objectClass');
ok( $oc{inetorgperson}, 'entry now carries inetOrgPerson' );
ok( !$oc{account},      'structural class account was dropped' );

( $ret, $err ) = pt_try( sub { $pt->userMailAdd( { user => 'alice', mail => 'alice@example.com' } ) } );
is( $err, '', 'userMailAdd succeeds post-conversion' );
( $ret, $err ) = pt_try( sub { $pt->userSNchange( { user => 'alice', sn => 'Wonderland' } ) } );
is( $err, '', 'userSNchange succeeds post-conversion' );
( $entry, $err ) = pt_try( sub { $pt->getUserEntry( { user => 'alice' } ) } );
is( $entry->get_value('mail'), 'alice@example.com', 'mail round-trips' );
is( $entry->get_value('sn'),   'Wonderland',        'sn round-trips' );

# ── Cleanup on the real server ──────────────────────────────────────────────

( $ret, $err ) = pt_try( sub { $pt->deleteNetgroup( { group => 'webservers' } ) } );
is( $err, '', 'deleteNetgroup works against slapd' );
# Not being able to look for other users of the primary group must not be taken
# as there being none, so nothing may be removed.
{
	my $real_search = \&Net::LDAP::search;
	no warnings 'redefine';
	local *Net::LDAP::search = sub {
		my ( $ldap, %search ) = @_;
		$search{base} = 'ou=nosuchbase,dc=example,dc=com' if $search{filter} =~ /posixAccount.*gidNumber=/;
		return $real_search->( $ldap, %search );
	};
	( $ret, $err ) = pt_try( sub { $pt->deleteUser( { user => 'alice' } ) } );
	is( $pt->error, 37, 'deleteUser fails if it can not look for other users of the group' );
}
ok( $pt->isLDAPuser('alice') && $pt->isLDAPgroup('devs'), 'and neither the user or group was removed' );

# Likewise for not being able to look for the primary group.
{
	local $pt->{ini}{''}{groupbase} = 'ou=nosuchbase,dc=example,dc=com';
	( $ret, $err ) = pt_try( sub { $pt->deleteUser( { user => 'alice' } ) } );
	is( $pt->error, 27, 'deleteUser fails if it can not look for the primary group' );
}
ok( $pt->isLDAPuser('alice'), 'and the user was not removed' );

( $ret, $err ) = pt_try( sub { $pt->deleteUser( { user => 'alice' } ) } );
is( $err, '', 'deleteUser works against slapd' );

# alice was the only member of her primary group, so deleteUser's removeGroup
# cascade (on by default) deleted 'devs' too.
( $ret, $err ) = pt_try( sub { $pt->isLDAPgroup('devs') } );
ok( !$ret, 'empty primary group cascade-deleted with the user' );

( $ret, $err ) = pt_try( sub { $pt->getUsers } );
is_deeply( $ret, [], 'no users remain' );
( $ret, $err ) = pt_try( sub { $pt->getGroups } );
is_deeply( $ret, [], 'no groups remain' );

done_testing;
