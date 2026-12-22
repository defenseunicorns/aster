# asteradm

`asteradm` is a command-line utility for Aster administration.

## Subcommands

- `node` — manage local node state.
  - `init` — create node identity keys and an API token.
- `mission` — manage mission secrets and install node bundles.
  - `init` — generate and encrypt the mission root secret and initialize issuance records.
  - `install --store=systemd-creds` — encrypt a bundle from stdin for the systemd service.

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
