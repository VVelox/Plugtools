# Configuration

The module and all of the tools read `~/.config/plugtoolsrc`, or wherever
`XDG_CONFIG_HOME` points. It is an INI file with everything at the top level.
Anything Plugtools does not know about is ignored, so it may be shared with
[App::Nisaba](https://github.com/LilithSec/App-Nisaba).

```shell
ln -s nisabarc ~/.config/plugtoolsrc
```

## Required

| key         | what                                             |
|-------------|--------------------------------------------------|
| `bind`      | DN to bind as, e.g. `cn=admin,dc=example,dc=com` |
| `pass`      | password for the bind DN                         |
| `userbase`  | base DN for users                                |
| `groupbase` | base DN for groups                               |

The base DNs need to already exist, and the bind DN needs to be able to write
under them and set passwords.

## LDAP connection

| key          | default     | what                                  |
|--------------|-------------|---------------------------------------|
| `server`     | `127.0.0.1` | LDAP server                           |
| `port`       | `389`       | LDAP port                             |
| `starttls`   | unset       | use StartTLS after connecting         |
| `TLSverify`  | `none`      | `none`, `optional`, or `require`      |
| `SSLversion` | empty       | `SSL_version` for IO::Socket::SSL, empty for its default |
| `SSLciphers` | `ALL`       | OpenSSL cipher string                 |

For anything not on localhost you want `starttls=1` and `TLSverify=require`.

## Users and groups

| key            | default               | what                                                      |
|----------------|-----------------------|-----------------------------------------------------------|
| `userPrimary`  | `uid`                 | attribute used in user DNs: `uid`, `cn`, or `uidNumber`   |
| `groupPrimary` | `cn`                  | attribute used in group DNs: `cn` or `gidNumber`          |
| `UIDstart`     | `1001`                | first UID to try when picking one                         |
| `GIDstart`     | `1001`                | first GID to try when picking one                         |
| `NSScheck`     | `1`                   | also check NSS for conflicts and if a user exists         |
| `defaultShell` | `/bin/tcsh`           | shell for new users                                       |
| `HOMEproto`    | `/home/%%USERNAME%%/` | home for new users, `%%USERNAME%%` is replaced            |
| `userUpdate`   | `1`                   | update the primary GID of users when a group GID changes  |
| `removeHome`   | `0`                   | remove the home directory when removing a user            |
| `removeGroup`  | `1`                   | remove the primary group of a removed user if it is empty |

## Home directories

These only matter on the machine that holds the home directories.

| key            | default      | what                                      |
|----------------|--------------|-------------------------------------------|
| `createHome`   | `1`          | create the home directory for a new user  |
| `skeletonHome` | `/etc/skel/` or `/usr/share/skel/` | what to copy into it, empty for nothing |
| `chownHome`    | `1`          | chown it to the user                      |
| `chmodHome`    | `1`          | chmod it                                  |
| `chmodValue`   | `u=rwX,g=rX,o=` | the mode to use for that, see below |

The mode is used for both files and directories, so use `X` rather than a numeric
mode. With `640` nobody can enter the directories, and with `750` all of the files
become executable.

## Netgroups

| key            | default | what                                              |
|----------------|---------|---------------------------------------------------|
| `netgroupbase` | empty   | base DN for netgroups, which are disabled without |

## Plugins

Each of these is a comma separated list of Perl modules to run when the matching
action happens.

- `pluginAddUser`
- `pluginAddGroup`
- `pluginDeleteUser`
- `pluginDeleteGroup`
- `pluginGroupAddUser`
- `pluginGroupRemoveUser`
- `pluginGroupGIDchange`
- `pluginUserSetPass`
- `pluginUserGECOSchange`
- `pluginUserShellChange`
- `pluginUserUIDchange`
- `pluginUserGIDchange`

`Plugtools::Plugins::Dump` prints what it is passed and is a good starting point
for writing one.

```ini
pluginAddUser=Plugtools::Plugins::Dump
```

See the PLUGINS section of `perldoc Plugtools` for what a plugin is passed.
