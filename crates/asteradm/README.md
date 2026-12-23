# asteradm

`asteradm` is a command-line utility for Aster administration.

## Subcommands

- `node` — manage local node state.
  - `init` — create node identity keys and an API token.
  - `inspect` — show a stopped node's store summary.
- `mission` — manage a mission authority.
  - `init` — generate and encrypt the mission root secret.
  - `issue` — create a fresh node bundle with explicit grants.
  - `revoke` — revoke a mission principal through a running admin node.
  - `rekey` — rotate scope keys through a running admin node.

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
