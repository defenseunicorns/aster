# Mission directories

Run one mission at a time from a directory of decrypted bundles. An external
provisioning tool, administrator, or user supplies the files. The agent does
not decrypt files, install credentials, or accept bundle uploads through RPC.

## Build

From the repository root:

```sh
cargo build --locked -p aster-agent --features systemd-provider --bin aster-agent
cargo build --locked -p asterctl -p asteradm
```

The binaries are in `target/debug`. The agent reads raw bundles from the
selected directory, including a systemd credential directory. The separate
Compose binary keeps its existing schema and provider.

## Plain directory

An operator-managed directory contains decrypted bundle files on disk.
Protect the directory and files with the same care as other secrets.

Use schema v1. In directory mode, the `credentials` object contains only
`client_token_file`. For example:

```json
{
  "schema_version": 1,
  "state": {"directory": "/var/lib/aster-directory-agent"},
  "application": {"listen": "127.0.0.1:8181"},
  "health": {"listen": "127.0.0.1:8182"},
  "mesh": {
    "bind": "0.0.0.0:8183",
    "emission_policy": "normal",
    "sync_interval_ms": 500,
    "peers": []
  },
  "credentials": {"client_token_file": "/run/aster/client-token"},
  "storage": {
    "max_items": 10000,
    "max_payload_bytes": 67108864,
    "operations": {
      "max_records": 1000000,
      "max_logical_bytes": 201326592,
      "emergency_reserve": 10000
    }
  }
}
```

These storage values are examples, not sizing recommendations. The API token
must already exist in an owner-only regular file. Save the configuration as
`agent-directory.json`, create the mission directory, and run:

```sh
aster-agent --check-config ./agent-directory.json --mission-dir /path/to/missions
aster-agent --config ./agent-directory.json --mission-dir /path/to/missions
```

`--check-config` checks the configuration, not the directory contents or token.
All existing transport and storage settings still apply.

Only filenames ending in `.bundle` are mission candidates. Other files, such
as API tokens and transport credentials, are ignored. Copy the raw output of
bundle issuance to a name such as `member.bundle`, owned by the agent user,
with mode `0600`. Publish complete files with an atomic rename from a temporary
name that does not end in `.bundle`. The agent checks permissions, file type,
bundle size, and bundle contents. A suffix alone does not make a valid bundle.
It rejects symbolic links and non-regular bundle files.

Send SIGHUP to the agent process after changing files:

```sh
kill -HUP "$AGENT_PID"
asterctl --token-file /run/aster/client-token mission list
asterctl --token-file /run/aster/client-token --json mission list
```

The listener and process stay in place during a mission refresh:

| Directory contents | Result |
| --- | --- |
| Empty on startup | Start the authenticated status API without a mission. |
| One valid bundle, no active mission | Start that mission. |
| Same bundle bytes as the active mission | Keep the mission running. |
| Empty after removal | Stop the mission; keep its database. |
| Different bundle while a mission is active | Reject the replacement; keep the current mission. |
| Multiple bundles, invalid bundle, missing or unreadable directory | Report an error; keep the current mission. Startup fails if no service is running yet. |

To change missions, remove the old bundle and send SIGHUP. Wait until
`mission list` is empty. Then add the new bundle and send SIGHUP again.
SIGHUP also reloads the API token. A failed token reload keeps the previous
token. Mission errors do not prevent token reload.

If a node or transport task stops unexpectedly, the agent stops that mission
and confirms cleanup before rebuilding it in the same process. The API returns
503 during recovery. Retryable source and startup failures use the existing
backoff: a 250 ms base delay that doubles to 30 seconds, with jitter and no
attempt limit. Unconfirmed cleanup or exhausted cleanup capacity stops the
agent. SIGTERM cancels recovery. Removing the bundle and sending SIGHUP also
cancels recovery after confirmed cleanup, leaving the status API ready with no
mission. An empty directory without SIGHUP, or a missing or unreadable source,
does not unload the mission. During normal shutdown, the agent closes Event
streams before waiting for HTTP requests.

`mission list` uses the existing authenticated `GetStatus` RPC. JSON output is
an array of zero or one object with Base64 `mission_authority` and `identity`
fields. It reports the loaded mission, not every file on disk. It does not
expose bundle bytes or credentials. With no mission, other mission operations
are unavailable. Multiple active missions are not supported yet.

Directory mode stores each mission under
`state.directory/missions/<mission-authority-hex>`. The existing database
checks still bind each store to its mission authority. Removing a bundle does
not remove state. Restarting or returning to a mission reuses that mission's
state. Directory mode does not automatically move a database created by the
older single-file mode, which used `state.directory` directly. If its root
`mesh.redb` is present, mission startup fails rather than silently opening an
empty store. Stop the agent and plan the state-directory migration before
changing an existing deployment. Keep a backup of the complete old state
directory; no automatic migration or deletion is performed.

## systemd credential store

The package service passes `${CREDENTIALS_DIRECTORY}` to `--mission-dir`.
It uses the same configuration and raw bundle format as an operator-managed
directory. systemd decrypts the installed file when the service starts.

Requires root, systemd 255 or later, and an existing systemd host key.
The encrypted output directory must exist on ext4, be root-owned, and have
mode `0700`. Prepare the directory and install an issued bundle:

```sh
sudo install -d -m 0700 /etc/credstore.encrypted
sudo asteradm mission install --store=systemd-creds < member.bundle
sudo systemctl restart aster-agent.service
```

The default output is `/etc/credstore.encrypted/aster-provisioning.bundle`,
with mode `0600`. `--output PATH` selects another absolute output path.
For a custom path, set `LoadCredentialEncrypted=aster-provisioning.bundle:PATH`
in the service configuration. The command validates the input bundle and
uses `systemd-creds encrypt --with-key=host` to encrypt its raw bytes.
Recovery requires the system host key and the original machine ID.

Installation refuses an existing output file. To replace a bundle, remove
the encrypted output, install the replacement, and restart the service.
To unload a mission, remove the encrypted output and restart the service.
The installer does not restart the service. `--json` reports the output path.

The packaged unit looks up `aster-provisioning.bundle` in systemd's encrypted
credential search path. A missing credential is allowed. A non-secret marker
keeps the credential directory available for empty startup. Remove any
same-named credential from other systemd search locations before expecting
an empty startup.

Changes to encrypted credentials require a service restart. SIGHUP rereads
the service's current credential files but cannot refresh systemd's snapshot.
The agent never treats a missing directory as an empty one.

The packaged service uses `Restart=on-failure` if cleanup cannot be confirmed
or a terminal startup failure occurs.
