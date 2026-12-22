# Mission directories

Run one mission at a time from a directory of decrypted bundles. An external
provisioning tool, administrator, or user supplies the files. The agent does
not decrypt files, install credentials, or accept bundle uploads through RPC.

## Build

From the repository root:

```sh
cargo build --locked -p aster-agent --features systemd-provider --bin aster-agent
cargo build --locked -p asterctl -p asteradm
cargo build --locked -p aster-systemd-credentials --bin aster-credential-admin
```

The binaries are in `target/debug`. This agent binary includes the
`systemd-provider` feature and supports both directory providers. The separate
Compose binary keeps its existing schema and provider.

## Plain directory

The plain provider reads raw bundle bytes from an operator-managed disk
directory. This is an explicit choice to keep decrypted provisioning material
on disk. Protect the directory and files with the same care as other secrets.

Use schema v1. Its `credentials` object contains only `client_token_file` in
plain-directory mode. For example:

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
`--mission-provider plain` is optional; plain is the default for directory mode.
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

The package service passes `${CREDENTIALS_DIRECTORY}` to `--mission-dir` and
selects `--mission-provider systemd-creds`. Keep the existing schema-v1
`mission_secret_ref_file` and `mission_load_id` fields in this mode.

The existing installer is available through a small wrapper:

```sh
sudo asteradm mission install --store=systemd-creds \
  --operation "$INSTALL_OPERATION_ID" \
  --load-operation "$LOAD_OPERATION_ID" < member.bundle
```

Both IDs use the existing installer's 64-hexadecimal-character format. Reuse
an install operation ID only when retrying the same operation. The wrapper
passes stdin and options to `aster-credential-admin install`; that executable
must be on the administrator's command search path. It retains the installer's
root checks, encryption, protected files, and operation ledger. It passes
through installer output and does not support `--json`. It does not change the
agent configuration or restart the service. Existing rotation, recovery, and
removal operations remain in `aster-credential-admin`.

Set the configuration's load ID and reference path to the installed values,
then restart the service. See the [systemd credential provider
procedure](../../crates/aster-systemd-credentials/README.md) for the existing store setup and
lifecycle commands.

The installer keeps encrypted data at
`/etc/aster/provisioning/active/credential.cred`. systemd decrypts it to
`aster-provisioning.bundle` in the service's credential directory at startup.
That file contains the existing provider envelope, not just raw bundle bytes.
The directory adapter uses the existing loader to validate the read-only
credential mount, metadata, reference, and load ID before reading its payload.
Do not copy a raw bundle into a systemd credential file to bypass these checks.
There is no fallback from the systemd provider to plain files.

Changes to encrypted credentials require a service restart. SIGHUP cannot
refresh systemd's credential mount. The supplied unit still requires its
explicitly configured encrypted credential file to exist. Empty-directory
startup is available with the plain provider; a systemd deployment must supply
a valid credential directory and adjust credential delivery deliberately if it
needs to start without a mission. The agent never treats a missing directory
as an empty one.

The packaged service uses `Restart=on-failure` if the directory runner exits
because cleanup could not be confirmed or a terminal startup failure occurs.
