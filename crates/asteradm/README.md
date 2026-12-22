# asteradm

`asteradm` is a command-line utility for Aster administration.

## Subcommands

- `node` — manage local node state.
  - `init` — create node identity keys and an API token.
- `mission` — manage a mission authority.
  - `init` — generate and encrypt the mission root secret and initialize issuance records.
  - `install --store=systemd-creds` — pass a bundle from stdin to the existing
    `aster-credential-admin install` command. Requires `--operation` and
    `--load-operation`, the installed helper, and root privileges. This wrapper
    does not change agent configuration or restart the service. See
    [mission directories](../../docs/reference/mission-directories.md).

## Build

Run from the repository root:

```sh
cargo build -p asteradm
```

## Usage

See the manual pages for commands and options. View them from the repository root:

```sh
man -l crates/asteradm/man/asteradm.1
man -l crates/asteradm/man/asteradm-node.1
man -l crates/asteradm/man/asteradm-mission.1
```
