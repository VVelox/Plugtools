#!perl
use strict;
use warnings;

# Tests the config handling of new, how it reports errors, and that it is usable
# by a subclass.

use Test::More;
use File::Spec;
use File::Temp ();
use Plugtools;

my $config_dir = File::Temp->newdir;
local $ENV{XDG_CONFIG_HOME} = "$config_dir";

ok( !defined( eval { Plugtools->new } ), 'new dies when there is no config' );
is( $Error::Helper::error, 1, 'and the error code is available via $Error::Helper::error' );

my $config_path = File::Spec->catfile( "$config_dir", 'plugtoolsrc' );
open my $fh, '>', $config_path or die "could not write $config_path: $!";
print $fh "bind=cn=admin,dc=example,dc=com\npass=test%XDG_CONFIG_HOME%pass\n"
	. "userbase=ou=users,dc=example,dc=com\ngroupbase=ou=groups,dc=example,dc=com\n";
close $fh;

my $pt = Plugtools->new;
isa_ok( $pt, 'Plugtools' );
is( $pt->{ini}{''}{userbase}, 'ou=users,dc=example,dc=com', 'plugtoolsrc is read by default' );
is( $pt->{ini}{''}{pass},     'test%XDG_CONFIG_HOME%pass',  'environment variables are not expanded' );
is( $pt->{ini}{''}{UIDstart}, 1001,                         'defaults are filled in' );

@Plugtools::TestSubclass::ISA = ('Plugtools');
is( ref( Plugtools::TestSubclass->new( { config => $config_path } ) ),
	'Plugtools::TestSubclass', 'new blesses into the calling class' );

done_testing;
