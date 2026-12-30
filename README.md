# Plugtools

Tools for managing users, groups, and netgroups in LDAP.

- `Plugtools` :: The Perl module everything below uses. It handles users,
  groups, netgroups, picking free UIDs and GIDs, passwords, and running plugins
  when something changes.
- `pluadd`, `plumod`, `plupass`, `plurm` :: Add, modify, set the password of,
  and remove users.
- `plgadd`, `plgmod`, `plgrm`, `plgclean` :: Add, modify, and remove groups, and
  clean users that no longer exist out of them.
- `plngmod` :: Modify or delete netgroups.

If you also want SSH keys, TOTP, passkeys, OIDC, or a web interface, see
[App::Nisaba](https://github.com/LilithSec/App-Nisaba), which builds on this.

## Usage

The config is `~/.config/plugtoolsrc`.

```ini
server=ldap.example.com
starttls=1
TLSverify=require
bind=cn=admin,dc=example,dc=com
pass=WhateverYouSetAsApassword
userbase=ou=users,dc=example,dc=com
groupbase=ou=groups,dc=example,dc=com
```

It holds the password for the bind DN, so make sure only you can read it.

```shell
chmod 600 ~/.config/plugtoolsrc
```

Or keep it out of the config by using `passSecretService` to fetch it from KeePassXC or
the like, or `passPrompt` to be asked for it. See
[configuration](docs/configuration.md#bind-password).

Then...

```shell
# add a user, with the UID and GID picked automatically
pluadd -u vixen -c 'Vixen Fox' -s /bin/sh

# add them to a group and set their password
plgmod -g wheel -a add -u vixen
plupass -u vixen

# remove users that no longer exist from all groups
plgclean
```

Or from Perl...

```perl
use Plugtools;

my $pt = Plugtools->new;
$pt->addUser( { user => 'vixen', gecos => 'Vixen Fox', shell => '/bin/sh' } );
```

## Install

### From source

```shell
cpanm --installdeps .
perl Makefile.PL
make
make test
make install
```

### FreeBSD

```shell
pkg install p5-perl-ldap p5-Term-ReadKey p5-Error-Helper p5-File-BaseDir \
    p5-String-ShellQuote p5-IO-Socket-SSL p5-App-cpanminus
cpanm Plugtools
```

For `passSecretService`, also install `libsecret`.

### Debian

```shell
apt-get install libnet-ldap-perl libterm-readkey-perl libfile-basedir-perl \
    libstring-shellquote-perl libio-socket-ssl-perl cpanminus
cpanm Plugtools
```

For `passSecretService`, also install `libsecret-tools`.

## Documentation

- [usage](docs/usage.md) :: The command line tools.
- [configuration](docs/configuration.md) :: Everything that can be set in the
  config.
- `perldoc Plugtools` :: The module, error codes, and writing plugins.
- `perldoc pluadd` :: And likewise for each of the other tools.
