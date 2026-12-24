# asteradm

`asteradm` is a command-line utility for Aster administration.

## Subcommands

- `node` — manage local node state.
  - `init` — create node identity keys and an API token.
  - `inspect` — show a stopped node's store summary.
- `mission` — manage a mission authority.
  - `init` — generate and encrypt the mission root secret.
  - `issue` — create a fresh node bundle with explicit grants.

## Build

Run from the repository root:

```sh
cargo build -p asteradm
```

## Usage

The commands use user data paths by default. Use `--system` to select
`/var/lib/aster`. Mission initialization and issuance require a mission name.

See the manual pages for commands and options. View them from the repository root:

```sh
man -l crates/asteradm/man/asteradm.1
man -l crates/asteradm/man/asteradm-node.1
man -l crates/asteradm/man/asteradm-mission.1
```
