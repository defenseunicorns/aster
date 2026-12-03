# asteradm

`asteradm` is a command-line utility for Aster node administration.
It requires Unix.

## Build and run

Run from the repository root:

```sh
cargo build -p asteradm
./target/debug/asteradm --help
```

## Initialize a node

Create the node keys and API token:

```sh
./target/debug/asteradm node init --state ./node-1
```

The parent directory must exist. The command creates these files in the
specified node directory:

| File | Contents |
| --- | --- |
| `identity.key` | Private node key |
| `identity.key.pub` | Public node key |
| `api-token` | API access token |

The command refuses to overwrite these files unless you use `--force`.
This option replaces the keys and token with new values.

The global `--json` option shows the result as JSON:

```sh
./target/debug/asteradm --json node init --state ./node-2
```

## Command reference

See [asteradm(1)](man/asteradm.1) for global options and
[asteradm-node(1)](man/asteradm-node.1) for node commands.
