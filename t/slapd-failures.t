#!perl
use strict;
use warnings;

# Tests that LDAP operations that fail are reported as errors, against a REAL
# OpenLDAP slapd (see t/lib/PlugtoolsSlapdTest.pm). OpenLDAP often leaves the
# error message empty for these, only setting the result code, so checking the
# message is not enough. The in-memory server does not cover this as it does not
# do access control and accepts missing bases.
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
END { PlugtoolsSlapdTest::teardown($env) }

# slapd startup can take a few seconds; still guard against wedging.
alarm(300);
local $SIG{ALRM} = sub { die "test watchdog expired — slapd wedged?\n" };

my %working_config = %{ $pt->{ini}{''} };

# Checks that something fails with the expected error code when some of the config
# is changed. The cached connection is dropped so the changes are used.
sub fails_with {
	my ( $expected, $config_changes, $code, $name ) = @_;
	%{ $pt->{ini}{''} } = ( %working_config, %{$config_changes} );
	delete $pt->{ldapConnection};
	my ( $ret, $err ) = PlugtoolsSlapdTest::pt_try( $pt, $code );
	is( $pt->error, $expected, $name ) or diag("returned: $err");
	%{ $pt->{ini}{''} } = %working_config;
	delete $pt->{ldapConnection};
	return;
} ## end sub fails_with

sub members_of_devs {
	my ($group) = grep { $_->get_value('cn') eq 'devs' } @{ $pt->getGroups };
	return [ sort $group->get_value('memberUid') ];
}

# ── Fixtures ────────────────────────────────────────────────────────────────

$pt->addGroup( { group => 'devs', gid => 5000 } );
for my $user (qw(alice bob)) {
	$pt->addUser( { user => $user, group => 'devs', shell => '/bin/sh' } );
	$pt->groupAddUser( { group => 'devs', user => $user } );
}
$pt->userSetPass( { user => 'alice', pass => 'alice-pass' } );
is_deeply( members_of_devs(), [qw(alice bob)], 'fixtures added' );

# ── Binding ─────────────────────────────────────────────────────────────────

fails_with( 13, { pass => 'wrong' }, sub { $pt->connect },             'connect fails with the wrong password' );
fails_with( 13, { pass => 'wrong' }, sub { $pt->isLDAPuser('alice') }, 'and so do the methods using it' );

# ── Bases that do not exist ─────────────────────────────────────────────────

my %no_users  = ( userbase  => 'ou=nosuchbase,dc=example,dc=com' );
my %no_groups = ( groupbase => 'ou=nosuchbase,dc=example,dc=com' );

fails_with( 32, \%no_users,  sub { $pt->addUser( { user => 'carol', group => 'devs' } ) },   'addUser' );
fails_with( 32, \%no_users,  sub { $pt->isLDAPuser('alice') },                               'isLDAPuser' );
fails_with( 37, \%no_users,  sub { $pt->getUsers },                                          'getUsers' );
fails_with( 27, \%no_groups, sub { $pt->addGroup( { group => 'ops' } ) },                    'addGroup' );
fails_with( 27, \%no_groups, sub { $pt->isLDAPgroup('devs') },                               'isLDAPgroup' );
fails_with( 27, \%no_groups, sub { $pt->getGroups },                                         'getGroups' );
fails_with( 27, \%no_groups, sub { $pt->removeUserFromGroups('alice') },                     'removeUserFromGroups' );
fails_with( 27, \%no_groups, sub { $pt->userGIDchange( { user => 'alice', gid => 5000 } ) }, 'userGIDchange' );

fails_with( 32, \%no_users, sub { $pt->groupClean }, 'groupClean' );
is_deeply( members_of_devs(), [qw(alice bob)], 'groupClean removed nobody when it could not look up users' );

# ── Lacking access ──────────────────────────────────────────────────────────

my %as_alice = ( bind => 'uid=alice,ou=users,dc=example,dc=com', pass => 'alice-pass' );

fails_with( 34, \%as_alice, sub { $pt->userShellChange( { user => 'bob', shell => '/bin/csh' } ) }, 'userShellChange' );
fails_with( 34, \%as_alice, sub { $pt->userGECOSchange( { user => 'bob', gecos => 'x' } ) },        'userGECOSchange' );
fails_with( 31, \%as_alice, sub { $pt->userUIDchange( { user => 'bob', uid => 9000 } ) },           'userUIDchange' );
fails_with( 34, \%as_alice, sub { $pt->userCNadd( { user => 'bob', cn => 'x' } ) },                 'userCNadd' );
fails_with( 36, \%as_alice, sub { $pt->userSetPass( { user => 'bob', pass => 'x' } ) },             'userSetPass' );
fails_with( 34, \%as_alice, sub { $pt->groupAddUser( { group => 'devs', user => 'carol' } ) },      'groupAddUser' );
fails_with( 25, \%as_alice, sub { $pt->groupRemoveUser( { group => 'devs', user => 'bob' } ) },     'groupRemoveUser' );
fails_with( 29, \%as_alice, sub { $pt->groupGIDchange( { group => 'devs', gid => 5001 } ) },        'groupGIDchange' );
fails_with( 25, \%as_alice, sub { $pt->removeUserFromGroups('bob') }, 'removeUserFromGroups' );

fails_with( 34, \%as_alice, sub { $pt->deleteUser( { user => 'bob' } ) }, 'deleteUser' );
fails_with( 16, \%as_alice, sub { $pt->deleteGroup('devs') },             'deleteGroup' );

$pt->groupAddUser( { group => 'devs', user => 'nosuchuser' } );
fails_with( 25, \%as_alice, sub { $pt->groupClean }, 'groupClean when it can not update the group' );
$pt->groupRemoveUser( { group => 'devs', user => 'nosuchuser' } );

# ── IDs that are in use ─────────────────────────────────────────────────────

my $uid_of_alice = $pt->getUserEntry( { user => 'alice' } )->get_value('uidNumber');
fails_with( 65, {}, sub { $pt->addUser( { user => 'carol', uid => $uid_of_alice } ) }, 'addUser with a used UID' );
ok( !$pt->isLDAPgroup('carol'), 'and the primary group was not created' );
fails_with(
	65, {},
	sub { $pt->userUIDchange( { user => 'bob', uid => $uid_of_alice } ) },
	'userUIDchange to a used UID'
);
ok( $pt->userUIDchange( { user => 'alice', uid => $uid_of_alice } ), 'userUIDchange to the current UID is fine' );
$pt->addGroup( { group => 'ops', gid => 5100 } );
fails_with( 20, {}, sub { $pt->groupGIDchange( { group => 'ops', gid => 5000 } ) }, 'groupGIDchange to a used GID' );
ok( $pt->groupGIDchange( { group => 'ops', gid => 5100 } ), 'groupGIDchange to the current GID is fine' );

SKIP: {
	my ($local_user)  = getpwuid(0);
	my ($local_group) = getgrgid(0);
	skip 'UID or GID 0 has no name', 5 if !defined($local_user) || !defined($local_group);

	my %nss = ( NSScheck => 1 );
	fails_with( 65, \%nss, sub { $pt->addUser( { user => 'carol', uid => 0 } ) },       'addUser, used in NSS' );
	fails_with( 65, \%nss, sub { $pt->userUIDchange( { user => 'bob', uid => 0 } ) },   'userUIDchange, used in NSS' );
	fails_with( 20, \%nss, sub { $pt->groupGIDchange( { group => 'ops', gid => 0 } ) }, 'groupGIDchange, used in NSS' );

	$pt->groupAddUser( { group => 'devs', user => $_ } ) for ( $local_user, 'nosuchuser' );
	$pt->{ini}{''}{NSScheck} = 1;
	$pt->groupClean;
	is_deeply( members_of_devs(), [ sort 'alice', 'bob', $local_user ], 'groupClean keeps users in NSS' );
	$pt->{ini}{''}{NSScheck} = 0;
	$pt->groupClean;
	is_deeply( members_of_devs(), [qw(alice bob)], 'unless NSScheck is false' );
} ## end SKIP:

# ── A GID change that can't look up users ───────────────────────────────────

fails_with( 37, \%no_users, sub { $pt->groupGIDchange( { group => 'devs', gid => 5001 } ) }, 'groupGIDchange' );
my ($devs) = grep { $_->get_value('cn') eq 'devs' } @{ $pt->getGroups };
is( $devs->get_value('gidNumber'), 5000, 'the group is not changed if its users can not be found' );

# ── Partial results ─────────────────────────────────────────────────────────
# The server only returning some of the entries is an error as well. The limit
# does not apply to the rootdn, so this is done as alice.

my ($database) = $env->{admin}->search( base => 'cn=config', filter => '(olcSuffix=dc=example,dc=com)' )->entries;
my $limit = $env->{admin}->modify( $database->dn, replace => { olcSizeLimit => 1 } );
is( $limit->code, 0, 'size limit set' );
fails_with( 37, \%as_alice, sub { $pt->getUsers }, 'getUsers when there are more users than the limit' );
fails_with(
	37, \%as_alice,
	sub { $pt->addUser( { user => 'carol', group => 'devs' } ) },
	'addUser when it can not see all of the UIDs in use'
);

# With a higher hard limit, paged results are able to get everything.
$pt->addUser( { user => "user$_", group => 'devs' } ) for ( 1 .. 210 );
$limit = $env->{admin}->modify( $database->dn, replace => { olcSizeLimit => 'size.soft=5 size.hard=1000' } );
is( $limit->code, 0, 'soft size limit set' );
%{ $pt->{ini}{''} } = ( %working_config, %as_alice );
delete $pt->{ldapConnection};
my ( $users, $users_err ) = PlugtoolsSlapdTest::pt_try( $pt, sub { $pt->getUsers } );
is( $users_err, '', 'getUsers works past the soft limit' );
my %names = map { $_->get_value('uid') => 1 } @{ $users // [] };
is( scalar( keys %names ), 212, 'and returns every user once' );

done_testing;
