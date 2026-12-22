# Aster agent configuration version 1

> ****

This reference describes the strict JSON accepted by the customer Event/Blob
runtime. The profile has exact manual peers, at most one customer-controlled
connectivity relay, and optional exact Blob receive interests. Each Blob
selector independently names one topic and one scope; wildcard/descendant
selection and generic multi-scope forwarding are absent. The profile also has
no State or Record operations, Blob application subscriptions, automatic
discovery, or bridge fields. Unknown and duplicate fields are rejected at every
object level.

The repository `aster-agent` binary can validate this document with
`--check-config`. Without `--mission-dir`, the customer runtime uses the
protected `ProvisioningSecretLoader` configured by its build. Directory mode
supports the explicit provider choices described below. The repository's
unprotected acceptance fixture remains test-only.

## Mission directory mode

`--mission-dir PATH` selects directory mode. The default plain provider uses
only `client_token_file` in the `credentials` object; omit the reference and
load-ID fields. `--mission-provider systemd-creds` keeps all three existing
credential fields and all provider validation. See [mission directories](mission-directories.md)
for the full example, SIGHUP rules, state layout, and systemd restart procedure.

## Safe evaluation example

Every path inside the JSON must be absolute. The credential files must already
exist and meet the rules below before this example passes validation. The
all-zero `mission_load_id` is a synthetic operation identifier, not a
credential or provisioning reference.

```json
{
  "schema_version": 1,
  "state": {
    "directory": "/var/lib/aster-agent"
  },
  "application": {
    "listen": "127.0.0.1:8181"
  },
  "health": {
    "listen": "127.0.0.1:8182"
  },
  "mesh": {
    "bind": "0.0.0.0:8183",
    "emission_policy": "normal",
    "sync_interval_ms": 500,
    "blob_interests": [],
    "peers": []
  },
  "credentials": {
    "client_token_file": "/run/aster-agent/client-token",
    "mission_secret_ref_file": "/run/aster-agent/mission-reference",
    "mission_load_id": "0000000000000000000000000000000000000000000000000000000000000000"
  },
  "storage": {
    "max_items": 10000,
    "max_payload_bytes": 67108864,
    "blob_depot": {
      "max_bytes": 67108864,
      "max_chunks": 4096,
      "max_variants": 64
    },
    "operations": {
      "max_records": 1000000,
      "max_logical_bytes": 201326592,
      "emergency_reserve": 10000
    }
  },
  "limits": {
    "max_connections": 64,
    "max_unauthenticated_connections": 8,
    "max_header_bytes": 16384,
    "first_authentication_timeout_ms": 5000,
    "max_in_flight_requests": 64,
    "shutdown_grace_ms": 30000
  }
}
```

The 10,000-item/64-MiB values are the capacity at which the repository's
crash/recovery acceptance scenario passed. They are qualification evidence,
not a production sizing recommendation and not a change to the validation
minimum. Logical limits do not include redb/filesystem overhead, process RSS,
untracked files, snapshots, swap, backups, or Blob-depot allocation.
The operation values select the candidate ledger capacity: 1,000,000 permanent
records, 192 MiB of logical bytes, and 10,000 emergency records. They do not
advance the approved evaluation workload boundary or constitute scale/rate
qualification. Include this separate logical allocation plus backend overhead
in deployment state sizing.

The example's empty `blob_interests` receives no Blob work from the mesh. Its
explicit `blob_depot` still bounds local Blob publication. Omitting both new
fields also receives no Blob work and retains the compiled depot defaults; it
is the compatibility behavior for an older configuration.

To receive one exact Blob source lane, replace the empty array with a canonical
`TOPIC@SCOPE` selector and keep explicit nonzero depot limits. For example, the
following complete `mesh` and `storage` objects are valid JSON and select only
`imagery.maps` in exactly `mission/team/alpha`:

```json
{
  "mesh": {
    "bind": "0.0.0.0:8183",
    "emission_policy": "normal",
    "sync_interval_ms": 500,
    "blob_interests": [
      "imagery.maps@mission/team/alpha"
    ],
    "peers": []
  },
  "storage": {
    "max_items": 10000,
    "max_payload_bytes": 67108864,
    "blob_depot": {
      "max_bytes": 67108864,
      "max_chunks": 4096,
      "max_variants": 64
    },
    "operations": {
      "max_records": 1000000,
      "max_logical_bytes": 201326592,
      "emergency_reserve": 10000
    }
  }
}
```

## Field reference

All fields below are required unless the Default column says otherwise.
Unsigned integer fields use their JSON integer representation.

| JSON path | Type | Default | Accepted value and rule |
|---|---|---|---|
| `schema_version` | integer | none | Exactly `1`. |
| `state.directory` | string path | none | Absolute lexical path. Validation does not create or open it; startup requires exclusive access to the durable state. |
| `application.listen` | socket address | none | IPv4 or IPv6 loopback only. Must differ from `health.listen`. Plaintext Connect/gRPC/gRPC-Web. |
| `health.listen` | socket address | none | IPv4 or IPv6 loopback only. Must differ from `application.listen`. Plaintext HTTP health only. |
| `mesh.bind` | socket address | none | Valid IP socket address for the selected mesh carrier. It is not an application listener. |
| `mesh.emission_policy` | string enum | none | `normal` or `receive_only`. The selection is applied at startup and changes require restart. Receive-only accepts authenticated inbound work but initiates no contacts and discloses no local Event/control inventory or objects; it is not physical radio silence. |
| `mesh.sync_interval_ms` | integer | none | `1..=60000`. |
| `mesh.blob_interests` | array of strings | `[]` | `0..=256` unique canonical exact selectors, each encoded as one `TOPIC@SCOPE`. Topic and scope use the normal canonical Aster name rules. Empty or omitted means receive no Blob network work. Descendant-scope and wildcard intent are not supported. Changing this restart-only field requires process restart. |
| `mesh.peers` | array of strings | none | Exact manual Iroh peers. At most 256 distinct mission identities may appear across this array and an active `btle.peer`; the array may contain 256 entries when BTLE names one of them, otherwise an additional BTLE identity limits it to 255. Each peer is `CARRIER_ID@IP:PORT=MISSION_NODE_ID_HEX64`. Carrier identities must be unique and mission identities within this array must be unique; distinct peers may share a socket address. |
| `mesh.relay` | object or `null` | omitted/`null` | At most one controlled relay. See Relay below. |
| `blob_progress` | object | omitted | Optional receiver progress limits. Omission uses all child defaults. Unknown fields are rejected. |
| `blob_progress.default_request_interval_ms` | integer | `1000` | `100..=60000`. The agent uses this interval when a request does not set one. |
| `blob_progress.minimum_report_interval_ms` | integer | `1000` | `100..=60000`. A receiver does not send changed progress more often than this interval. |
| `blob_progress.maximum_lease_ms` | integer | `86400000` | `100..=86400000`. The agent limits each progress request and report to this life. |
| `blob_progress.maximum_active_requests` | integer | `128` | `1..=128`. The agent limits active receiver requests and local views to this count. |
| `btle.enabled` | boolean | `true` within object | An absent object grants no BTLE authority. `{ "enabled": false }` is the only disabled form; no other BTLE field may accompany it. |
| `btle.peer` | string | none | Exact 64-hex mission `NodeId` for the one rostered peer. It may name the same mission peer as one `mesh.peers` entry so automatic selection can choose Iroh or BTLE for that peer; the shared distinct-identity cap remains 256. |
| `btle.deployment_scope_id` | string | none | Exactly 64 hexadecimal characters decoding to a nonzero 32-byte discovery scope. It is not a peer identity. |
| `btle.policy` | string enum | none | Exactly `rostered`. Discovery supplies a transient locator only; normal mission authentication still admits the peer. |
| `btle.emission_policy` | string enum | none | `normal` or `receive_only`, selected only at startup. It cannot be `normal` when `mesh.emission_policy` is `receive_only`. The first `receive_only` profile keeps BTLE radio-inert. |
| `btle.priority` | integer | none | Nonzero `u16` local adapter-selection priority. It does not enter the wire protocol. |
| `btle.credential` | string | none | Exactly `aster-btle-roster`. The Debian service obtains this optional encrypted credential from the systemd credential store. |
| `credentials.client_token_file` | string path | none | Absolute path to the owner-only bearer-token file. |
| `credentials.mission_secret_ref_file` | string path | none | Absolute path to one owner-only canonical serialized `ProvisioningSecretRef`; JSON never carries its bytes. |
| `credentials.mission_load_id` | string | none | Exactly 64 hexadecimal characters (case-insensitive), decoded as the provider load-operation ID. |
| `storage.max_items` | integer | none | Aggregate logical store limit, `4161..=18446744073709551615`. |
| `storage.max_payload_bytes` | integer | none | Aggregate logical retained-byte limit, `17891328..=18446744073709551615`. |
| `storage.blob_depot` | object | compiled depot limits | Optional only while `mesh.blob_interests` is empty. A nonempty interest list requires this object with exactly the three nonzero `u64` limits below. It may also be supplied with empty interests to bound local Blob publication. |
| `storage.blob_depot.max_bytes` | integer | none within object | Nonzero aggregate bytes reserved by active plus deletion-owned expected Blob chunk records, including each fixed file header. |
| `storage.blob_depot.max_chunks` | integer | none within object | Nonzero aggregate active plus deletion-owned durable chunk-row limit, including unfinished staging. |
| `storage.blob_depot.max_variants` | integer | none within object | Nonzero aggregate active plus deletion-owned epoch-specific variant limit, including public and unpublished variants. |
| `storage.operations` | object | none | Required; exactly the three fields below. No implicit defaults in agent config v1. |
| `storage.operations.max_records` | integer | none | Nonzero `u64` permanent-record ceiling, greater than `emergency_reserve`. |
| `storage.operations.max_logical_bytes` | integer | none | Nonzero `u64` logical ledger-plus-reverse-index byte ceiling, at least `emergency_reserve * 162`. |
| `storage.operations.emergency_reserve` | integer | none | Nonzero `u64` emergency-record reserve below `max_records`; multiplication by `162` must fit `u64`. |
| `limits` | object | compiled ceilings | May be omitted or contain any subset of the six tightening fields below. |
| `limits.max_connections` | integer | `64` | `1..=64` total application connections. |
| `limits.max_unauthenticated_connections` | integer | `8` | `1..=8` not-yet-authenticated application connections. This is an independent ceiling and may exceed a tightened `max_connections`, although doing so provides no extra total capacity. |
| `limits.max_header_bytes` | integer | `16384` | `1..=16384` parsed application request-header bytes. |
| `limits.first_authentication_timeout_ms` | integer | `5000` | `1..=5000` from connection admission to the first authenticated request. |
| `limits.max_in_flight_requests` | integer | `64` | `1..=64` business responses/streams in flight across the node. |
| `limits.shutdown_grace_ms` | integer | `30000` | `1..=30000` for application drain and selected-node shutdown together. A second termination signal or expiry forces exit code `2`; clean shutdown is `0` and a terminal failure is `1`. |

BTLE controller inventory and selection are automatic; controller identity is
not configuration. Complete policy plus a current encrypted roster credential
authorizes composition, while missing BlueZ or compatible hardware leaves the
adapter unavailable without blocking node readiness or durable publication.
Credential replacement and BTLE policy changes require `systemctl restart
aster-agent.service`; `systemctl reload` reloads only the application bearer
token. A replacement roster generation is validated and durably checkpointed
before the new adapter lease is exposed.

The packaged service writes its current sanitized BTLE status to the system
journal. A host operator authorized by the Linux journal ACLs can read the
latest record without granting an Aster application token:

```console
journalctl --unit=aster-agent.service --boot --output=cat --no-pager \
  | grep '"operation":"btle_status"' | tail -1
```

The record contains only timestamp, operation, adapter kind, availability,
closed reason, and support tag. Service readiness remains independent of BTLE
availability. Journal authorization is owned by the host (normally root or an
explicit journal-reader group); do not grant journal access to expose BTLE
status to an application.

The server also retains compiled, non-configurable bounds: 1 MiB encoded
request/message, 4 MiB protobuf element memory, 2 MiB encoded protobuf
response, RPC deadlines of 10 ms through 15 minutes (10-second default), 32
HTTP/2 streams per connection, and streaming poll backoff of 100 through
60,000 ms. Event query, delivery, and scan pages are each `1..=1024`.

RPC deadlines also bound established response streams. An authenticated
connection with no active response closes after 60 seconds idle. At 30 minutes
of connection age, new requests receive `Unavailable`; existing responses have
at most 30 seconds of additional grace before closure. HTTP/2 keepalive runs
every 30 seconds with a 20-second acknowledgement timeout. These compiled
connection limits cannot be relaxed through version-one configuration.

`mesh.blob_interests` is receive policy, not authorization. Every Blob send and
read remains subject to current mission route/content authority, epoch, and
revocation checks. During an eligible contact the selector is protected by the
authenticated carrier, but authenticated peers can observe the exact configured
topic/scope interest metadata under the current policy. Do not treat interest
metadata as secret from authenticated peers under this policy.
When `mesh.emission_policy` is `receive_only`, the validated selectors remain
configured for a later normal-mode restart, but the running node advertises,
requests, stages, promotes, and counts zero Blob network work.

These interests are also independent of application access. The public agent
API can publish and read locally authorized Blobs without a receive interest.
Conversely, receiving a Blob through the mesh does not create a Blob
application subscription; that Rust subscription surface is not exposed by the
agent API.

When both peers negotiate semantic v9, these exact selectors feed the
profile-5 Blob streaming lane. Publication through the local agent commits
independently of peer availability. A later eligible contact transfers bounded
authenticated segments, and interruption resumes only from the receiver's
durable checkpoint. Semantic-v7/v8 profile 4 remains the compatibility path;
one profile-5 attempt does not fall back in place to profile 4.

## Relay

When `mesh.relay` is present, all three scalar fields are required and
`der_roots` defaults to an empty array:

| JSON path | Type | Default | Accepted value and rule |
|---|---|---|---|
| `mesh.relay.url` | string | none | HTTPS root-origin URL, at most 2,048 serialized bytes, with a host and no username, password, non-root path, query, or fragment. |
| `mesh.relay.trust` | string enum | none | `webpki` or `der_roots`. |
| `mesh.relay.route_policy` | string enum | none | `direct_preferred` or `relay_only`. |
| `mesh.relay.der_roots` | array of paths | `[]` | With `webpki`, must be empty. With `der_roots`, requires `1..=8` absolute paths. Each file must be regular, nonempty, valid DER CA certificate data, at most 65,536 bytes; aggregate data is at most 262,144 bytes. |

`webpki` selects the embedded WebPKI roots. `der_roots` replaces that set with
only the supplied roots. DER-root files are public trust anchors and do not use
the credential-file owner/no-follow policy. The relay URL and route policy are
carrier locators only: they grant no mission identity, scope, topic, or Event
authorization. Every relay contact must still pass the same exact carrier and
independent mission authentication as a direct contact. Public/default relay
selection and relay fallback outside this one pinned origin are not supported.

## Storage reserve calculation

The aggregate `max_items` and `max_payload_bytes` values map directly to
`StoreLimits`. Validation then reserves:

- 4,096 items for mission-control authority;
- 64 items of emergency tombstone slack;
- 16,777,216 bytes for controls and canonical publication intent;
- 65,536 bytes of emergency tombstone slack; and
- capacity for at least one 1,048,576-byte maximum agent message.

Therefore `max_items >= 4096 + 64 + 1 = 4161` and
`max_payload_bytes >= 16777216 + 65536 + 1048576 = 17891328`.
The ordinary global Event custody ceiling is derived, not independently
configured: `max_items - 4160` and `max_payload_bytes - 16842752`. Version 1
has no per-scope or bridge quota and never raises a limit automatically.
`storage.blob_depot` is separate aggregate physical-depot accounting: bytes
cover active and deletion-owned expected chunk-file reservations, chunks cover
durable chunk rows including unfinished staging, and variants cover active and
deletion-owned epoch-specific imports whether public or unpublished. Logical
retirement does not release those charges; successful physical finalization
does. The limits do not cover redb allocation, directory blocks, snapshots,
backups, swap, unrelated directory entries, or all filesystem overhead.
Saturation returns the sanitized public resource-exhaustion error; clients must
back off or request a smaller valid page.

The permanent Event operation ledger uses the separate required `operations`
quota, validated by the store's `EventOperationLimits` rules. One active record
uses 98 logical ledger bytes plus a 64-byte reverse-index key; a retired record
uses 67 bytes. Ordinary admission preserves `emergency_reserve` records and
`emergency_reserve * 162` bytes. The ordinary ceilings are therefore
`max_records - emergency_reserve` and
`max_logical_bytes - emergency_reserve * 162`. The exact byte-reserve boundary
is valid even when no ordinary active record fits. The 64-active-alias limit
per Event is a fixed profile constant and cannot be configured.

Reaching either selected operation ceiling rejects new keys with
`PUBLIC_ERROR_REASON_OPERATION_CAPACITY_EXHAUSTED`; it is terminal for that
attempt and must not be retried with a new operation key. Exact active retries
recover their original result, exact retired retries remain `ExpiredOrRetired`,
and changed intent remains a conflict. Reopening an existing v3 ledger with
lower limits preserves its records and accounting, even when retained use is
already above a new ceiling. Startup and background structural audit can still
complete; admission rejects growth. Lowering a limit never resets, migrates,
deletes, or rebinds existing v3 operation records. Legacy-schema migration
continues to require capacity for its complete image and fails atomically if
the selected limits cannot hold it.

Authenticated `GetStatus.publish_operation_capacity` now exposes two capacity
views. `ledger_mode` identifies the active mutually exclusive `LEGACY` or
`NUMBERED` ledger. `rows` and `bytes` are that ledger's actual durable record
count and logical bytes; `row_hard_limit` and `byte_hard_limit` are the
configured candidate limits. The approved evaluation workload boundary remains 1,024
operations pending evidence and role review: `profile_boundary = 1024`,
`profile_remaining = max(1024 - rows, 0)`, `profile_warning` starts at 512, and
`profile_exhausted` starts at 1,024. An exhausted approved profile can therefore
coexist with candidate implementation headroom. These observations do not
approve a higher evaluation workload or grant requirements evidence credit.

In legacy mode, `active_rows`, `retired_rows`, and `reverse_rows` distinguish
live operation references from permanent compact fences. In numbered mode they
are zero, while `numbered_clients`, `numbered_outstanding_results`, and
`numbered_reverse_rows` report the exact sparse-result breakdown.
`ordinary_remaining` is the smaller of ordinary record and byte headroom,
using 162 bytes per prospective legacy active record or a conservative 292
bytes per prospective numbered result. `emergency_remaining` is zero for
numbered mode until numbered tombstones can use the reserve. Every subtraction
saturates at zero. `warning_state` is `OK` below 70%, `WARNING` at 70%,
`CRITICAL` at 90%, and `EXHAUSTED` when no ordinary record fits. Occupancy uses
the larger fraction of ordinary record and byte limits.

`rolling_accept_rate` counts newly committed ledger rows over the preceding
monotonic 60 seconds, divided by 60. A newly bound legacy alias, direct compact
retired fence, numbered client, or numbered outstanding result counts; exact
retries, session takeovers, acknowledgements, conflicts, and failed admissions
add nothing. Restart begins an empty observation window, so the first minute
can understate the ongoing rate. Samples exactly 60 seconds old expire.
`estimated_seconds_to_exhaustion` is ordinary headroom divided by that rate,
rounded up to whole seconds and saturated at `u64::MAX`; zero means no observed
rate (or zero headroom). The observations are not durable authority.

For the legacy ledger, nested `audit` has `state`, `scanned`, and `total`.
`PENDING` means the background pass has not started; `RUNNING` reports traversal
of one fixed snapshot; `COMPLETE` means traversal and final accounting checks
passed; `FAILED` closes new Event publication. Counts include ledger and reverse
rows; records committed after the snapshot belong to the next pass. In numbered
mode this field still describes only the legacy background audit and does not
claim numbered-ledger audit coverage. After failure, reported store and
operation usage/headroom are last-known figures and must not be treated as
trusted current capacity. Completion is structural integrity evidence, not
qualification of the configured capacity.

In legacy mode, operation keys are permanent for the mission even after payload
retirement. In numbered mode, client records remain durable and sequence
numbers are never reused, while acknowledgement reclaims the result and its
reverse row. For capacity remediation, close the mission and start a new
mission namespace, or select a larger prequalified limit before mission start.
Never manually delete ledger or reverse-index rows, reuse a legacy key or
numbered sequence, or rely on automatic rollover or limit increases.
Crate-level constructors that do not select operation limits retain
`EventOperationLimits::DEFAULT`; strict agent config v1 always requires all
three explicit values.

The profile workload boundary for unacknowledged Event deliveries is 256,
while the implementation hard ceiling remains 262,144. `GetStatus` reports
both the current pending count and these boundaries. Operators should stop new
workload and drain/acknowledge deliveries when profile saturation is reported.

## Credential files

On Unix, both credential files are opened with no final-symlink following and
close-on-exec and nonblocking open, so a FIFO cannot block validation or token
reload before descriptor-type checks. Each must be a regular file owned by the process's effective
user, with no permission bits outside owner read/write (`0600` or stricter),
and its complete metadata must remain stable across the bounded read.
Non-Unix secure credential loading currently fails closed.

The token file is at most 258 bytes before trailing CR/LF removal. The token
after removal must be 32 through 256 ASCII bytes drawn only from letters,
digits, `-`, `.`, `_`, and `~`. The canonical mission-reference file is at most
8,192 bytes. Parent-directory symlink/rename resistance is not claimed; the
deployment owner must provide the directory ownership and isolation boundary.

`SIGHUP` rereads only `client_token_file`. A completely validated replacement
atomically becomes active; a failed reload retains the previous token and
readiness. Emission policy, mission reference, load ID, peers, Blob interests,
relay, storage, and limits change only through restart.

## Validation and diagnostics

Run the supported side-effect-free validation mode:

```sh
cargo run --locked -p aster-agent -- \
  --check-config /absolute/path/to/agent.json
```

`--check-config` parses every JSON and cross-field rule, reads relay DER roots
when configured, and validates both credential files including canonical
mission-reference decoding. It does not create/open state, bind a socket, or
invoke a provisioning provider. Provider availability and durable-state
opening are startup checks. `--check-config` and `--config` are mutually
exclusive and neither may be combined with legacy development flags.

Success is silent with exit code `0`. Failure is nonzero and contains only one
of these fixed configuration reasons (the stock CLI prefixes it with `ERROR`):

- `configuration path must be absolute`
- `configuration Blob interests require explicit depot limits`
- `configuration contains a duplicate field`
- `configuration contains a duplicate Blob interest`
- `configuration listeners must be distinct`
- `configuration contains a duplicate peer carrier`
- `configuration contains a duplicate peer mission`
- `credential file boundary is invalid`
- `configuration file cannot be read`
- `configuration emission policy is invalid`
- `configuration Blob depot limits are invalid`
- `configuration Blob interest is invalid`
- `configuration mission load id is invalid`
- `configuration peer is invalid`
- `configuration relay is invalid`
- `configuration storage limits are invalid`
- `configuration storage.operations requires nonzero limits, emergency_reserve < max_records, and max_logical_bytes >= emergency_reserve * 162 without overflow`
- `configuration limit is out of range`
- `configuration listener must be loopback`
- `configuration is missing a required field`
- `configuration storage cannot preserve required reserves`
- `configuration synchronization interval is out of range`
- `configuration syntax is invalid`
- `configuration has too many peers`
- `configuration has too many Blob interests`
- `configuration contains an unknown field`
- `configuration schema version is unsupported`

Diagnostics do not echo field values, paths, credentials, peer coordinates,
provider text, or raw lower-level errors. Treat the reason as a rule category;
inspect the configuration locally without copying sensitive values into logs.

The schema is strict rather than forward-compatible: an older agent rejects
`mesh.blob_interests` and `storage.blob_depot` as unknown fields. Rolling back
the executable therefore also requires restoring a configuration without those
fields; changing only the binary fails closed at configuration validation.

## Supported boundary

Customer qualification additionally requires a protected provider and a
deployment-owned dedicated network namespace containing only the agent and its
intended trusted application. Plaintext loopback without that isolation is
development-only. Protected provider delivery, namespace and service-manager
artifacts, packaging, amd64/arm64 validation, representative deployment,
physical/mixed-network proof, security review, SBOM/signing, and release
authorization remain open and owned by their respective workstreams.
