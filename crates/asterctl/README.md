# asterctl

<!-- ASTER-BLOB-CAPABILITY:BEGIN -->
```json
{
  "schema": 1,
  "surface": "asterctl_readme",
  "local_publish_waits_for_peer": false,
  "rust_agent_asterctl_publish_read": "implemented",
  "blob_status_scope": "receiver_local_durable_state",
  "blob_status_reports_remote_delivery_peer_or_convergence": false,
  "blob_remote_progress": "opt_in",
  "cli_download_resume": "post_merge"
}
```
<!-- ASTER-BLOB-CAPABILITY:RENDERED -->
Local Blob publication commits without waiting for a peer. Rust, the native-gRPC agent, and asterctl implement bounded Blob publication and authenticated reads. Blob status is local by default. Remote progress is optional and reports saved receiver data. CLI download resume is post-merge work; an interrupted download restarts at byte zero.
<!-- ASTER-BLOB-CAPABILITY:END -->

Clean Room — Privileged

`asterctl` is a command-line utility for introspecting and controlling Aster
nodes through a running `aster-agent`. 

The plaintext RPC client accepts only loopback IPv4 or IPv6 addresses. Remote
agents require a local authenticated tunnel endpoint; `--host` cannot send
bearer tokens or Event payloads directly over a remote plaintext connection.

Currently it provides `status`, `mission list`, `publish`, `query`, `subscribe`,
`subscriptions`, `unsubscribe`, `blob publish`, `blob status`, and `blob read`.

See man page for usage details

## Build and run

```sh
cargo build --locked -p asterctl
./target/debug/asterctl --help
man -l crates/asterctl/man/asterctl.1
```

## Loaded missions

`mission list` shows the loaded mission's authority ID and node identity.
See [asterctl-mission(1)](man/asterctl-mission.1) for usage.

## Verification

Run the CLI unit and process regressions with `cargo test --locked -p asterctl`.

For a compatibility smoke against the checked-in agent, run:

```sh
cargo build --locked -p asterctl -p aster-agent \
    --bin asterctl --bin aster-agent-acceptance-fixture \
    --features aster-agent/client,aster-agent/acceptance-test-provider
python3 tools/test-asterctl-real.py
```

The smoke uses ephemeral test-only provisioning and exercises authenticated
status, finite-TTL publication and its idempotent replay, query, subscription
creation and replay, subscription listing, deletion and repeated deletion,
and rejected authentication. It does not qualify deployed
credentials, packages, or network delivery.

## Arguments

```text
asterctl [OPTIONS] [COMMAND [ARGS...]]
asterctl --help
```

| Argument | Meaning |
| --- | --- |
| `-h, --host IP` | Agent IPv4 or IPv6 address; default `127.0.0.1` |
| `-p, --port PORT` | RPC port, 1–65535; default `8181` |
| `--timeout SECONDS` | Client timeout for each RPC, 1–86400 whole seconds; default `10`, Blob publish/read default `900`; agent-side limits also apply |
| `-j, --json` | Pretty JSON, except remote progress, which uses compact NDJSON records; RPC fields use ProtoJSON |
| `-t, --token TOKEN` | Plain-text API token, without the `Bearer ` prefix |
| `--token-file PATH` | Read that same token from a regular file |
| `--system` | Use `/var/lib/aster` for default token, client ID, and journal paths |
| `--help` | Show help without connecting or reading a token file |

Global options can precede or follow the command. Omitting it selects `status`.
The API token defaults to `$XDG_DATA_HOME/aster/keys/api-token`.
Use `--token TOKEN` (`-t`) or `--token-file PATH` to override it.
Repeated sources and combining both options are errors. `--help` requires no token. Long
options with values accept both `--name value` and `--name=value`. Short
options with values require a separate argument, such as `-p 8181`; `-p=8181`
is rejected. Flags such as `--json`, `--help`, and `--tombstone` take no value.
File paths passed as a separate argument use the operating system's native
path representation.

The token must match the agent's `credentials.client_token_file`: 32–256 ASCII
letters, digits, or `-._~`. A token file may have trailing LF/CRLF; its maximum
size is 258 bytes. Other whitespace is not trimmed. Normal filesystem access
permissions apply; keep the file private, for example with mode `0600`.
Plain-text command-line arguments may appear in process listings and shell
history. The CLI never includes tokens or remote error messages in diagnostics.

The client uses ConnectRPC with Protobuf messages over HTTP and sends one
Bearer authorization header. Blob transfers use native gRPC over HTTP/2 so
request and response pages remain bounded; the Event commands retain their
existing Connect protocol behavior. The current agent accepts loopback
listeners; `--host` does not change that server restriction. There is no TLS.
Each RPC has a configurable timeout (10 seconds by default; Blob publish/read
use 15 minutes by default), a 4-MiB response limit and a 4-MiB decoded-element budget.
Use `--timeout 30` or `--timeout=30` before or after the command to change the
client deadline. The agent may enforce a shorter deadline: the current
`aster-agent` caps each RPC at 15 minutes, even when the client requests more.
Query applies a fresh deadline to each page request, not to the whole query.
The RPC timeout does not limit time spent entering a payload on stdin.
It is also independent of the node-to-node profile-5 attempt. The two-minute
authenticated-progress timeout is the shorter stall bound. The sender derives
its hard deadline from exact canonical wire bytes; the receiver opens before
authenticated OPEN and initially derives its hard deadline from the full
profile wire ceiling. The legacy ten-minute constant is not a normal-success
timeout.

## Publish and read Blobs

The machine-checked capability block above is authoritative for publication,
status, and download behavior. Node-to-node profile-5 transfer resumes from a
receiver checkpoint independently of the CLI output path.

```sh
asterctl --token-file ./client.token --json blob publish \
    --file ./map.bin --topic imagery.maps --scope mission/team/alpha \
    --operation-key map-001 --media-type application/octet-stream \
    --progress auto

asterctl --token-file ./client.token blob status \
    --publication-id "$PUBLICATION_ID" \
    --topic imagery.maps --scope mission/team/alpha --wait

asterctl --token-file ./client.token blob publish \
    --file ./map.bin --topic imagery.maps --scope mission/team/alpha \
    --operation-key map-remote --remote-progress \
    --remote-progress-ttl-ms 60000 --remote-progress-timeout 30

asterctl --token-file ./client.token blob read \
    --id "$BLOB_ID" --topic imagery.maps --scope mission/team/alpha \
    --output ./downloaded-map.bin
```

`blob publish` requires a nonempty regular source file. The path remains local;
its contents stream to the local agent. The client sends metadata first, then
streams canonical chunks of at most 512 KiB without buffering the whole Blob
or treating the current backend size policy as a public maximum. The current agent may
reject a source above its configured backend limit. Keep the opened source
file's contents and length unchanged until the command exits. Detectable size
changes fail the command with an unknown publication outcome; in-place
same-length mutation is outside the command contract and can produce mixed
source bytes. `--schema-id` is Base64;
`--ttl-ms` accepts positive unsigned 64-bit milliseconds, including
`18446744073709551615`. Omitting it selects durable publication.

The file CLI intentionally rejects an empty source. Rust applications can
publish the authenticated semantic-v9/profile-5 empty Blob by opening a stream
with `total_len == 0`, writing no DATA, and finishing it; reading offset zero
then returns the sole empty, complete terminal page.

`blob read` requires an exact Blob ID, topic, scope, and destination. On Linux,
it requires a destination directory owned by the current user and not writable
by group or other users. It writes to a randomly named mode-0600 sibling,
synchronizes the complete verified stream, then atomically renames that exact
inode with no-replace semantics and synchronizes the directory. The requested
destination remains absent until publication, and an existing or concurrently
created destination is never overwritten. Failure cleanup removes the sibling
on a best-effort basis; filesystem errors or an abrupt process or host failure
can leave that hidden owner-only file for operator cleanup. A post-publication
directory-sync error says that the output exists and must be verified before
retrying. The command fails before contacting the agent on non-Linux platforms
and fails closed when the destination filesystem cannot provide named staging,
atomic no-replace rename, or directory synchronization. Every streamed page
must have contiguous offsets, stable authenticated metadata and TTL, and an
exact complete length. Blob bytes go only to the output filesystem; stdout
contains metadata and never Blob plaintext.

`--progress auto|always|never` is available only on Blob publish/read and
defaults to `auto`. It writes progress to stderr only on a terminal. `always`
writes newline-delimited stderr records. `never` writes no progress records.
Without `--remote-progress`, stdout has one text or JSON result. Publish
progress shows bytes sent, accepted, and saved. A failed read reports discarded
staged bytes and leaves the requested destination absent. Downloads restart at
byte zero. Local upload and peer transfer can resume from a receiver checkpoint.

`--remote-progress` asks receivers to report saved Blob progress. Without this
flag, no progress request or report Event is sent. A durable Blob needs an
explicit request life. A receiver reports 100% only after the Blob is saved,
verified, and available.

Remote progress uses the normal Event topic `aster.blob-progress.v1`. The
[mission bundle](../../docs/operator-guide.md#understand-the-two-credentials)
must grant this topic for the Blob scope. Run this command once on each agent,
with the Blob scope:

```sh
asterctl --token-file ./client.token subscribe \
    --scope mission/team/alpha --operation-key blob-progress-reader \
    aster.blob-progress.v1
```

A missing grant rejects the request. A missing subscription can cause a timeout
with no receiver report.

Without `--wait`, the command exits when all reported receivers reach 100% or
the timeout ends. A timeout, including no reports, exits successfully. The view
is bounded. Extra reports can keep it active until the timeout. Use `--wait` to
renew the request and retry temporary errors until you stop the command.
Progress failure does not change a successful local publish result.
Human live remote progress goes to stderr. With `--json`, stdout gets the local
record and the final remote record. JSON live remote records go to stderr only
with `--wait`. Each record is one compact NDJSON line.

Both text formats use exactly `TTL: durable` or `TTL: MILLISECONDS ms`. Finite
JSON includes `"ttlMs": "MILLISECONDS"`; durable JSON omits `ttlMs`.
`blob publish --json` also includes `publicationId` and `operation_key`. Use
that publication identity with `blob status` on the node whose durable state
is being inspected; `--wait` is an observation operation. A retry after an earlier
commit returns `inserted: false`; a retry after a request that did not commit
may return `inserted: true`. A retained publication that has expired or been
retired is reported as expired/retired, while reuse of a key after its retained
record has been removed follows the agent's then-current operation-key policy.
If a publish result is unusable or its TTL does not exactly match the request,
the outcome is unknown; retry the identical request using the same operation
key.

`asterctl status` also reports an observed, non-reserving Blob-capacity snapshot.
Check it on both publisher and receiver before a large transfer, but allow
filesystem, database, journal, and operational reserve beyond the logical byte
count.

See [asterctl-blob(1)](man/asterctl-blob.1).

## Publish

On first use, `asterctl` saves a UUID v4 in
`${XDG_DATA_HOME:-$HOME/.local/share}/aster/asterctl/client-id`.
If XDG_DATA_HOME is unset, empty, or relative, the CLI uses `$HOME/.local/share`.
Later runs use the same UUID. The default journal path is
`${XDG_DATA_HOME:-$HOME/.local/share}/aster/asterctl/<client_id>/<host>_<port>/journal.redb`.
`publish`, `subscribe`, `unsubscribe`, and `client-status` create a missing
journal on first use, including a path set with `--journal`. Recovery commands
require the existing journal. Use `publication-reconstruct` to recover available
results into a new journal after journal loss.

Without `--journal`, `publication-reconstruct` creates missing default directories.
It uses the saved client ID unless `--client-id` is set.
The CLI syncs directories created for the default identity or journal before it contacts the agent.

While the client identity lock is busy, the CLI reports the wait on stderr and retries once per second.
`publish`, `subscribe`, `unsubscribe`, and `client-status` also wait for `journal.lock` when they use the default journal path.
Recovery commands and explicit journal paths do not wait for `journal.lock`.
They can fail if another process has the journal open.
Press `Ctrl+C` to cancel a lock wait. `--timeout` does not limit this wait.

```sh
asterctl --token-file ./client.token publish \
    --topic chat.events --scope mission/team/alpha "Hello, Aster!"
```

`--client-id` overrides the saved UUID without changing its file. An explicit ID
can contain 1–64 UTF-8 bytes. For a lowercase UUID v4, the directory name is
the UUID. For other IDs, the directory name is `id-` followed by the hexadecimal
encoding of the ID bytes.
`--journal` overrides the journal location. Its parent directory must already exist.
For example:

```sh
asterctl --token-file ./client.token publish \
    --journal ./publisher.redb --client-id chat-controller \
    --topic chat.events --scope mission/team/alpha "Hello, Aster!"

cat image.png | asterctl --token-file ./client.token publish \
    --journal ./publisher.redb --client-id chat-controller \
    --topic chat.events --scope mission/team/alpha
```

Keep the journal in a protected directory. It contains publication requests
and payloads in plaintext. The CLI opens an existing journal with the selected
client ID and does not replace it.
Do not
delete and recreate an established journal or choose a new client ID to retry
an uncertain operation. If the journal is lost, explicit partial reconstruction into a new path is
available:

```sh
asterctl --token-file ./agent.token publication-reconstruct \
    --journal ./reconstructed.redb --client-id chat-controller
```

This returns the agent frontier and retained committed receipts. It cannot
recover unsent intents, acknowledged receipts or business effects, and never
republishes guessed work. Reconcile application records before acknowledging
these receipts. If an RPC fails after journal creation, resume
`publication-recover` using the new path. Ordinary `open` still fails closed.
A corrupt journal should be preserved for diagnosis; reconstruction never
overwrites an existing path.

Supply one `MSG` argument or read the payload from stdin until EOF. When stdin
is a terminal, the CLI prints instructions to stderr before reading: finish
with Ctrl-D on an empty line, or cancel with Ctrl-C. Piped input, an explicit
`MSG`, and tombstone publications do not print these instructions. Payload
bytes are preserved, including NUL bytes and newlines from stdin; no newline is
added to `MSG`. Use `--` before a message beginning with `-`. The complete
encoded request, including space for the largest session and sequence fields,
must fit within 1 MiB. The journal-backed CLI additionally limits the payload
to 65,536 bytes, matching the Rust and Go publication journals. Each journal
retains at most eight entries within a 1 MiB logical serialized-state budget,
including metadata and reserved result/recovery space. Apply committed results
idempotently and use `publication-ack` to free journal capacity. The journal
budget does not cap the physical database file size.

Fresh publish JSON contains the numbered `result` and the service's transient
`inserted` observation. Recovery/retry JSON contains the retained committed
result; that receipt does not retain an insertion observation.

The CLI recovers its fenced publication session, assigns a positive operation
sequence durably, and announces that sequence before `PublishNumberedEvent`.
It saves the committed result before displaying it. A failed publication stays
journaled; new publication is blocked while an earlier intent remains pending.
After an uncertain outcome, recover using the same journal and identity:

```sh
asterctl --token-file ./client.token --json publication-recover \
    --journal ./publisher.redb --client-id chat-controller
asterctl --token-file ./client.token --json publication-retry \
    --journal ./publisher.redb --client-id chat-controller --sequence 1
```

`publication-show --sequence N` inspects one retained original intent locally;
it does not contact the agent. This supports applying a recovered result using
the exact original payload after process replacement.

`publication-retry` sends the original journaled intent or displays its recovered
committed receipt. Apply the result idempotently, then reclaim its journal and
server result rows explicitly:

```sh
asterctl --token-file ./client.token publication-ack \
    --journal ./publisher.redb --client-id chat-controller --sequence 1
```

`publication-abandon` with the same identity and `--sequence N` permanently
consumes the next unadmitted sequence. It cannot undo a committed Event. Use it
only when deliberately discarding that pending operation. Transport errors do
not trigger abandonment. TTL cleanup may retire Event content while its
committed receipt remains recoverable until acknowledgement.

See `asterctl publish --help` or [asterctl-publish(1)](man/asterctl-publish.1) for
publication options. Subscription creation retains its existing operation-key
model until the separate client-ownership increment.

## Query

```sh
asterctl --token-file ./client.token query
asterctl --token-file ./client.token query \
    --topic chat.events --scope 'mission/team/*' --limit 102020
asterctl --token-file ./client.token --json query --logical-key device-1
```

Without `--limit`, query displays all matching Events. `--limit N` caps the
number of Events displayed, independently of the agent's per-request scan
bound. The client continues even when an intermediate response contains no
matches. Zero displays no Events and does not contact the agent.

Filters are optional and combined. `--scope mission/team` selects the exact
scope; `--scope 'mission/team/*'` also includes every sub-scope. The trailing
`/*` is the only supported wildcard form. Quote it to prevent shell expansion.
An omitted logical key applies no filter; `--logical-key ''` selects an empty key.

The client reads incrementally, keeping a bounded RPC response in memory.
If a response exceeds the agent's budget, it reduces the internal scan size
and retries the same read. Other RPC errors stop the command.
See [asterctl-query(1)](man/asterctl-query.1) for the command reference.

## Subscribe

```sh
asterctl --token-file ./client.token subscribe \
    --journal ./publisher.redb --client-id chat-controller \
    --scope mission/team/alpha --operation-key=auto chat.events
asterctl --token-file ./client.token --json subscribe \
    --journal ./publisher.redb --client-id chat-controller \
    --scope 'mission/team/*' --operation-key chat-reader chat.events
```

`subscribe` and `unsubscribe` use the same identity and journal defaults as
`publish`. Use `--client-id` to select a different subscription owner and
`--journal` to select a journal path. Keep the journal across restarts.
These commands recover the client session before they change subscriptions.
`client-status --journal PATH --client-id ID` reports the client status without
recovery or session takeover. If the journal is absent, the command creates it.
A client absent from the server returns unregistered status, no current session,
and zero ownership counts. The journal retains session zero until recovery;
the status request omits that unissued session. A registered client with no
observed session reports recovery-required; a positive observed session can
report current, fenced, or recovery-required. Status preserves the journal and
never claims a session. Mutation commands retain their existing recovery checks. `publication-recover` also returns the recovered
`client` context for direct JSON calls.

`TOPIC` is a required positional argument; `--scope` is also required.
The scope wildcard has the same meaning as in `query`. Use `--` before a
topic beginning with `-`.

Subscriptions persist after the command exits and across agent restarts.
Matching Events already stored on the node are also eligible for delivery.
The command creates the subscription; retrieving deliveries is a separate RPC.

`--operation-key KEY|auto` is required. If the subscription already exists for
that key and the same parameters, the command exits with code `0` and prints
its ID to stdout. Reusing the key with different parameters fails.
JSON reports `inserted: false` for an identical existing subscription. This
changes the previous CLI behavior, which returned code `1` for that retry.
See [asterctl-subscribe(1)](man/asterctl-subscribe.1).

## Subscriptions

```sh
asterctl --token-file ./client.token subscriptions
asterctl --token-file ./client.token subscriptions --json
```

Lists the node's Event subscriptions in subscription-ID order. Text output
shows the ID, topic, scope, and operation key. A trailing `/*` in the scope
includes sub-scopes. UTF-8 operation keys are quoted and escaped; other keys
are labeled Base64.

JSON is an array with `subscriptionId`, `topic`, `scope`,
`includeDescendantScopes`, and `operationKey`. IDs and operation keys use
Base64; `scope` has no `/*` suffix. An empty list produces no text, or `[]`
in JSON. See [asterctl-subscriptions(1)](man/asterctl-subscriptions.1).

## Unsubscribe

```sh
asterctl --token-file ./client.token unsubscribe "$SUBSCRIPTION_ID" \
    --journal ./publisher.redb --client-id chat-controller
asterctl --token-file ./client.token --json unsubscribe "$SUBSCRIPTION_ID" \
    --journal ./publisher.redb --client-id chat-controller
```

Removes an Event subscription and its delivery ledger. Use the ID returned by
`subscribe` or listed by `subscriptions`.

Prints `Subscription removed` or `Subscription already absent`; both succeed.
With `--json`, prints `alreadyAbsent`: `false` when removed, `true` when already
absent.

See [asterctl-unsubscribe(1)](man/asterctl-unsubscribe.1).

## Operation keys and manual recovery

`blob publish` and `subscribe` require `--operation-key KEY|auto`.
`--operation-key auto` and `--operation-key=auto` are equivalent. An omitted
key is an argument error (exit code `2`), detected before sending an RPC:

```text
asterctl: --operation-key is required; specify a key or 'auto'
```

An explicit key is 1–256 UTF-8 bytes and is sent unchanged. The exact value
`auto` is reserved: it generates a new key from 16 random bytes encoded as
32 lowercase hexadecimal characters. After the request is prepared and
validated, the generated key is written to stderr and flushed before the RPC
is sent, including with `--json`:

```text
asterctl: operation-key=8f129cd0e346a27b9014fe6c72a583bd
```

If writing or flushing that message fails, the command exits with code `1`
without sending the RPC. Subscription JSON results
also include `operation_key`, for both explicit and generated keys.

A timeout, lost connection, or unusable response can leave the operation's
outcome unknown: the agent may already have committed it. In that case, the
command exits with code `1` and reports the key and recovery instruction on
stderr, for example:

```text
asterctl: CreateEventSubscription outcome unknown: deadline_exceeded
retry the identical request with --operation-key=8f129cd0e346a27b9014fe6c72a583bd
```

Request rejections
such as `invalid_argument` or `aborted` are reported as failures. Codes that
also represent lost or unusable responses, including `resource_exhausted`,
are conservatively reported as unknown outcomes.

To recover, repeat the request against the same agent with the printed key
and identical parameters and payload. For stdin, retain and reuse the original
bytes. Do not use `auto` for that retry: every invocation generates a new key.
No automatic subscription retry is performed. Subscription creation keeps no
persistent journal; printing
and flushing a key does not guarantee durable storage. Automation should save
an explicit key and the request before invoking the command.

Existing scripts must now supply a key or explicitly select `auto`. The literal
key `auto` can no longer be supplied through this option.

## Output and exit status

Plain text groups status into node, peers, storage, publication operations, and
delivery sections, with aligned labels. Counters use comma-separated thousands;
booleans display `Yes` or `No`; enum names display as readable words (for
example, `Last contact complete`). Unknown enum values display as `Unknown (N)`.
Identities remain full standard padded base64.

Publication results show the client operation sequence, committed Event and
transfer IDs, original acceptance marker, and current content status. Retired
content retains its committed identity and includes a retirement reason in
JSON. Use query to inspect source counters, priority, or TTL while content is
available. Printing a result does not acknowledge or erase it.

Storage sizes use binary units (`B`, `KiB`, `MiB`, and so on), rounded to at most
two decimal places. Durations use days, hours, minutes, and seconds, such as
`2h` or `1m 5s`. Zero remains visible as `0`, `0 B`, or `0 s`. Capacity usage
and hard limits appear together as `used / limit`. See the
[text output example](tests/status.txt).

RPC response fields use ProtoJSON with lowerCamelCase field names:

- `uint64` values are exact decimal strings;
- enums use their full Protobuf names; unknown numeric values remain numeric;
- bytes use standard padded base64;
- booleans remain `true` or `false`, including defaults;
- finite doubles are numbers; nonfinite doubles follow ProtoJSON strings.

Both formats include scalar defaults and empty peer lists, but omit absent
message fields and absent `ttlMs`. Present nested messages include their scalar defaults. For
example, `estimatedSecondsToExhaustion` equal to zero is printed as `0 s` in
text and `"0"` in JSON. Status does not add fields such as `running`, `online`,
or `endpoint`.

Query text displays each Event with aligned metadata and its payload. Text
values are quoted and escaped; non-UTF-8 logical keys and payloads are labeled
Base64. JSON output is one array of Events, each encoded with the ProtoJSON
types above. An empty query produces no text, or `[]` in JSON.

Subscribe prints only the Base64 subscription ID and a newline to stdout.
Its JSON result contains `subscriptionId` and `inserted`, including `false`
when an identical subscription already exists.

`publish` and `subscribe` JSON objects additionally contain the
top-level CLI field `operation_key`. It is the actual key as a UTF-8 string,
with JSON escaping as needed, not Base64 or the reserved selector `auto`.
This field is added by the CLI; it is not part of the RPC response schema.

Results, including an existing subscription ID, go to stdout with a final
newline. Errors and
the pre-send generated-key message go to stderr. Query writes Events as they
arrive; if a later request fails, earlier output remains and the JSON array may
be incomplete. Exit codes are `0` for success/help (including an identical existing
subscription and a downstream closed stdout pipe), `1` for
authentication/RPC/input/output/command errors, and `2` for invalid arguments,
including a missing operation key. RPC diagnostics use
fixed protocol error codes; `publish` and `subscribe` include the operation key
when recovery is needed. Remote error text and API tokens are never included.
Rejections and read failures may include local troubleshooting hints.
Mutation timeouts still report an unknown outcome: the agent may have committed
the request. Retry `publish` or `subscribe` only with the same operation key and
identical parameters and payload; retry `unsubscribe` with the same subscription ID.

## Configured peers

`asterctl peer add NAME --public-key KEY --endpoint IP:PORT` adds a transport
pin through the agent. Obtain a node's public key with `asteradm node public-key`.
Use `peer list`, `peer update NAME --name NEW`, `peer update NAME --endpoint
IP:PORT`, `peer remove NAME`, or `peer reload`. Update cannot change the public
key; replace a key with remove and add. `--json peer list` returns the configured
name, public key, and endpoint for each peer.

The agent owns `peers.d`, persistence, validation, and runtime application.
Manual file edits require reload. A failed reload preserves the active set.
A saved-but-not-applied error requires reload or agent restart. If an RPC times
out, inspect `peer list` before retrying. Peer configuration does not replace
mission credentials or revoke membership. Removal closes sessions and stops configured retries.
See [asterctl-peer(1)](man/asterctl-peer.1).
