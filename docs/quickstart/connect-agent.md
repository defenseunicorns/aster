# Local application agent quickstart

> ****

`aster-agent` is an out-of-process application boundary over the running
selected Aster node. It serves Event operations through Connect, gRPC, and
gRPC-Web on plaintext loopback TCP. It also serves bounded native-gRPC Blob
publish/read streams on platforms supported by the selected node and store.
`PublishBlob` uses node-owned durable upload staging and does not create an
agent-owned plaintext staging file. Separately, `asterctl blob-read` requires
Linux atomic no-replace output finalization in an owner-controlled qualifying
directory; a capable native-gRPC client is not subject to that CLI destination
filesystem rule. The agent does not expose keys,
sealed content, carriers, transport choice, reconciliation messages, or
mission provisioning over RPC.

The customer profile accepts exact manual peers, permits at most one
customer-controlled pinned connectivity relay, and can configure exact Blob
topic/scope selectors, each independently subject to mission authorization. It
has no wildcard/descendant or generic multi-scope forwarding. The agent does
not include State or Record operations, Blob subscription/status operations,
automatic discovery, or bridges.

## Choose the correct runtime boundary

The packaged service reads raw bundles through `--mission-dir`. Use the
[mission-directory guide](../reference/mission-directories.md) for that mode.
Its `--check-config` invocation also needs `--mission-dir` and does not read
the directory contents or API token.

Without `--mission-dir`, the following modes remain available:

- strict `--check-config` validates the customer JSON and credential files;
- the legacy individual flags run a development-only unprotected reference
  loader for local integration.

The stock binary does **not** turn that legacy loader into a customer provider.
A customer binary must compose the public `run_customer_agent` entry point
with exactly one protected `ProvisioningSecretLoader`. The deployment and
provisioning owners supply and qualify that binary and its secret store.

The repository acceptance fixture is an unprotected test-only provider. It is
never a customer binary or production provisioning option.

## Validate customer configuration

Create the paths and JSON described in the
[version-one configuration reference](../reference/aster-agent-config-v1.md),
then run:

```sh
ASTER_AGENT_CONFIG=/absolute/path/to/agent.json
cargo run --locked -p aster-agent -- \
  --check-config "$ASTER_AGENT_CONFIG"
```

Exit `0` is silent success. A nonzero result contains only a fixed sanitized
rule category. Validation reads the configuration, optional relay roots, and
both credential files, but does not create/open state, bind sockets, or invoke
a protected provider.

## Configure optional Blob mesh receipt

Blob application access and Blob network receipt are separate. The public agent
API can publish and read locally authorized Blobs without a mesh receive
interest. To receive matching Blob work from peers after restart, configure
`mesh.blob_interests` with unique exact `TOPIC@SCOPE` values and configure all
three nonzero `storage.blob_depot` limits. The version-one reference contains a
complete copyable file; these are its relevant valid JSON objects:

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

Absent or empty interests mean receive none. At most 256 are accepted;
malformed selectors, descendant/wildcard intent, a repeated canonical pair, or
a 257th selector fails validation without echoing its value. A nonempty list
without explicit depot limits also fails. Depot limits may be configured with
an empty list to bound local publication; their byte, chunk-row, and
epoch-specific variant accounting is aggregate across active, unfinished, and
deletion-owned depot work as described in the
[configuration reference](../reference/aster-agent-config-v1.md#storage-reserve-calculation).

The selector is receive policy, not authorization. Current mission
route/content authorization, epoch, and revocation checks remain authoritative.
The interest travels inside the authenticated contact, but authenticated peers
can observe the exact configured topic/scope interest metadata under the current
policy. Review that metadata exposure before enabling an interest.

Changing Blob interests or depot limits requires restart. Older agents reject
the new fields as unknown, so a binary rollback must also restore a
configuration without them. Receiving network content still does not create an
application Blob subscription: public Blob API access, static mesh receive
interests, and the Rust-only application subscription surface are three
independent controls.

For the provider-composed artifact, the supported start interface is:

```sh
CUSTOMER_ASTER_AGENT=/absolute/path/to/provider-composed-aster-agent
ASTER_AGENT_CONFIG=/absolute/path/to/agent.json
"$CUSTOMER_ASTER_AGENT" --config "$ASTER_AGENT_CONFIG" &
ASTER_AGENT_PID=$!
```

Keep the PID in the service manager in a real deployment. The selected
provider is checked during startup; the service does not become ready merely
because JSON validation succeeded.

## Observe liveness and readiness

The separate health listener is unauthenticated and returns an empty body. For
a configuration using `127.0.0.1:8182`:

```sh
curl --fail --silent --output /dev/null \
  --write-out 'livez=%{http_code}\n' \
  http://127.0.0.1:8182/livez
curl --fail --silent --output /dev/null \
  --write-out 'readyz=%{http_code}\n' \
  http://127.0.0.1:8182/readyz
```

`/livez` is `200` while Starting, Ready, or Draining and `503` in Failed.
`/readyz` is `200` only in Ready and `503` while Starting, Draining, or Failed.
After Stopped, the listener is absent. Readiness means the local durable Event
authority and application listener accept work; it does not require a peer,
carrier connectivity, a recent contact, an empty queue, or convergence.
Offline-first publication is ready behavior.

`GetStatus` also returns configured and effective emission mode, aggregate
logical store use/limits, durable publish-operation usage, and pending
delivery pressure. The approved profile remains unchanged: operation
`profile_warning` begins at 512 records and `profile_exhausted` at 1,024;
`profile_boundary` is 1,024 and `profile_remaining` saturates at zero. Pending
delivery workload saturates at 256. A higher configured limit does not approve
a larger evaluation workload.

In `publish_operation_capacity`, normal status always reports `NUMBERED`,
including a fresh store. `rows`/`bytes` are the actual client plus sparse-result
use; the configured candidate limits remain separate from the frozen evaluation
profile. Legacy active/retired/reverse counters are zero. `numbered_clients`,
`numbered_outstanding_results`, and `numbered_reverse_rows` give the breakdown.
Acknowledgement reduces result rows and bytes while retaining the client.

`ordinary_remaining` and `warning_state` use the active ledger's record and
byte accounting. Numbered headroom conservatively reserves 292 logical bytes
for a future result. `emergency_remaining` reports numbered tombstone result
headroom within the hard limits beyond ordinary admission. The candidate
`warning_state` becomes `WARNING` at 70% and `CRITICAL` at 90% of the larger
ordinary record/byte occupancy, then `EXHAUSTED` when no ordinary record fits.
Candidate headroom can remain positive after the approved profile is exhausted.

`rolling_accept_rate` counts first committed numbered publications during the
last monotonic 60 seconds, divided by 60. Claims, retries, acknowledgement,
retirement, and failed admission add no work. The window starts empty on
restart. The exhaustion estimate is conservative headroom divided by this
rate; it is planning information, not a validated throughput result.

Normal startup is numbered-only, including a fresh store with zero clients.
A nonempty old Event operation ledger is refused before schema migration or
custody maintenance. Keep that state for explicit read-only inspection and
provision a fresh store; there is no automatic deletion or conversion. The
legacy audit status field remains historical diagnostic metadata and does not
claim a background numbered-ledger audit. Numbered clients remain durable,
while acknowledgement removes committed sparse result rows. Content expiry
alone does not acknowledge application progress.

## Publish Events with a finite lifetime

On Linux, `PublishNumberedEventRequest.ttl_ms` optionally selects a positive lifetime
in milliseconds. For example, add `"ttlMs": "30000"` to a Connect JSON
publication to retain the Event for 30 seconds of tracked custody age. Omit
`ttl_ms` for the existing durable behavior. Zero and finite tombstones return
`InvalidArgument`; finite publication on unsupported clock platforms returns
`PermissionDenied` with `PUBLIC_ERROR_REASON_FAILED_PRECONDITION`.

The duration is part of the publisher-signed Event header. It is not a UTC
deletion timestamp. Existing custody-age accounting carries elapsed lifetime
across nodes; forwarding never resets it. Unknown clock continuity withholds
finite Events rather than assuming they are fresh. See the
[custody clock and forwarding contract](selected-custody-api.md#understand-age-and-expiry).

Events in query, poll, and stream responses include the original `ttl_ms`.
A numbered publication returns an immutable receipt and current content
availability. TTL participates in the journaled intent: changing it under the
same client and sequence conflicts. Exact replay can still return the original
receipt after content retirement, until the application acknowledges it;
acknowledged sequences cannot be published again.

At expiry, query, poll, stream, and forwarding withhold the Event. Existing
bounded maintenance runs during publication, reads, and periodic runtime work;
it removes expired content and delivery bookkeeping and releases logical row
and byte capacity for new Events. Active transfer leases can delay removal of
bytes, but cannot make an expired Event visible. No acknowledgement, consumer
enrollment, or manual deletion call is required. Expiry does not prove that any
consumer processed the Event. Database files need not shrink when rows are
removed.

Finite TTL remains beyond the approved Linux Event MVP v0.1 profile, which
excludes finite TTL and predates numbered-only publication. That historical
profile and its retained evidence do not qualify the current API. Numbered
client rows and sparse publication results have configured count and byte
limits; acknowledgement compacts results without allowing sequence reuse.
Custody retirement fences and causal history have separate retention
boundaries. Content reuse does not establish indefinitely bounded total state,
and global deletion propagation remains separate.

Use regenerated clients with the current server. Confirm finite publication
through query metadata while its content is retained; the minimal publication
receipt preserves the original identity and causal position, not content TTL.
Mesh wire and storage formats are unchanged by this application API transition.

## Use crash-safe numbered publication

The completed numbered-publication transition replaces caller
chosen publication keys with `(client_id, operation_sequence)` between an SDK
and its local agent. Initialize one journal explicitly, keep both its file and
configured `client_id` stable, open it exclusively, and call `recover()` before
allocating work. Its sequence-ordered report lists `Pending` intents to send
with `publish_journaled()` or cancel with `abandon()`, `Committed(result)`
receipts to apply idempotently then `acknowledge()`, and transient `Retired`
sequences that need no action. The report is returned only after the complete
recovery RPC succeeds. `publish()` flushes the complete intent before
transmission and the committed result before returning it. On failure,
`assigned_sequence()` distinguishes a pre-assignment journal error from an
assigned intent whose RPC outcome needs recovery. A cancelled assigned
operation must be passed to `abandon()` before a later sequence can be admitted.
Successful abandon and acknowledgement, and validated recovery of consumed
sequences, delete their full local rows and payloads.

The journal is durable protocol state. A missing, corrupt, already-open, or
wrong-client journal fails closed; `open` never recreates it.

On Unix, the Rust SDK and native example journals open the parent directory
before exclusive, no-follow file creation and synchronize that same retained
directory after the initial durable transaction. Parent components must not be
symlinks or `..`. The native example can create private nested parents; it
opens each child relative to the retained ancestor and synchronizes each child
and parent before proceeding. The SDK requires existing parents. Rust journal
filesystem operations fail as unsupported on non-Unix platforms; directory
synchronization must also be supported by the filesystem.

The Go acceptance journal uses descriptor-relative Unix operations through
`golang.org/x/sys/unix` (pinned in its module):
its lock, read, exclusive temporary creation, replacement, cleanup, and parent
synchronization all use the same retained directory. Renaming or replacing an
ancestor pathname does not redirect an already-open journal's writes. Rust
updates remain on the preopened redb file and retain redb writer exclusion.
Keep journal directories private: this is not protection against an authorized
writer unlinking/replacing the journal or its lock inside the retained directory,
nor does it reconstruct a renamed journal's location for the next process.

A failed directory synchronization returns an error without deleting or
reinitializing the valid written state. Preserve that file and its client ID;
close and reopen it for recovery, rather than starting a new identity. A Go
save failure disables further RPCs on that owner until close/reopen. Tests use
deterministic directory replacement and injected synchronization failures; they
do not qualify filesystem, device, or physical power-loss recovery and do not advance retained requirements evidence.

Initialization is a separate one-time operation:

```no_run
# #[cfg(feature = "client")]
# async fn numbered(
#     client: aster_agent::proto::aster::application::v1alpha1::AsterApplicationServiceClient<connectrpc::client::SharedHttp2Connection>,
#     path: &std::path::Path,
# ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
use aster_agent::{proto::aster::application::v1alpha1 as api, sdk::{NumberedEventSdk, PublicationJournal, RecoveredState}};

let client_id = b"orders-publisher";
// Explicit fresh provisioning only; omit this initialization when reopening.
PublicationJournal::initialize(path, client_id)?;
let sdk = NumberedEventSdk::open(client, path, client_id)?;
let report = sdk.recover().await?;
for operation in report.operations {
    let committed = match operation.state {
        RecoveredState::Pending => Some(sdk.publish_journaled(operation.sequence).await?),
        RecoveredState::Committed(result) => Some(result),
        RecoveredState::Retired => None,
    };
    if let Some(committed) = committed {
        // Apply the business effect idempotently before acknowledgement.
        let _ = committed;
        sdk.acknowledge(operation.sequence).await?;
    }
}
let (sequence, committed) = match sdk.publish(api::PublishNumberedEventRequest {
    topic: "ops.alpha".into(),
    scope: "mission/apps".into(),
    priority: api::Priority::Priority.into(),
    logical_key: b"order-42".to_vec(),
    payload: b"ready".to_vec(),
    ..Default::default()
}).await {
    Ok(published) => published,
    Err(error) => {
        // Preserve this sequence and recover after reconnect if it exists.
        let _assigned_sequence_to_reconcile = error.assigned_sequence();
        return Err(error.into());
    }
};
// Apply the business effect idempotently before acknowledging the result.
sdk.acknowledge(sequence).await?;
# let _ = committed;
# Ok(())
# }
```

The agent retains `allocated_through` plus at most 4,096 sparse outstanding
results per client. Acknowledgement can compact a later result while an older
one remains outstanding. If TTL cleanup removes Event content first, recovery
still returns the immutable commit receipt with `Retired(reason)`. Session
takeover fences older publication mutations and is idempotent by its persisted
claim nonce. Recovery completion is repeatable with the same session and
snapshot revision after a lost response.

This profile requires a fresh store boundary. A store containing the older
arbitrary-key Event publication ledger is refused without migration or
deletion, and a numbered store refuses later arbitrary-key publications.
Persistent Event subscriptions, polling, delivery cursors and acknowledgements
require the same stable client owner and recovered session as publication.
Subscription records require version-2 ownership encoding and IDs use the
version-2 client namespace. Startup refuses populated unowned subscription
state without modifying the original bytes; it does not infer an owner or
provide a compatibility mutation path. Empty subscription state can initialize.
For partial Rust SDK/CLI journal-loss reconstruction, permanent offline
retirement and admission tuning, see
[the lifecycle procedure](event-client-lifecycle.md).
Neither reconstruction nor retirement recovers lost application effects or
permits client-ID reuse.

## Select normal or receive-only operation

Set required `mesh.emission_policy` to `normal` or `receive_only` before
startup. Changing it requires process restart. Receive-only keeps local health
and authenticated application APIs ready and continues to accept authenticated
inbound mesh work. It does not initiate contacts or disclose local Event or
control inventory/objects.

Receive-only is a zero-transfer mode for locally held application/control
objects, not physical radio silence: the carrier may still receive traffic and
the protocol may emit mandatory acknowledgements or other transport responses.
Use deployment/network controls when a customer requires actual radio silence.
Configured Blob selectors remain available for a later normal-mode restart,
but `receive_only` advertises, requests, stages, promotes, and counts zero Blob
network work.

## Exercise the repository development path

For local development only, prepare disposable owner-only files:

```sh
mise install
ASTER_AGENT_ROOT="$(mktemp -d)"
install -m 600 bindings/testdata/non-production-provisioning.bundle \
  "$ASTER_AGENT_ROOT/mission.unprotected-reference.bundle"
openssl rand -hex 32 > "$ASTER_AGENT_ROOT/client.token"
chmod 600 "$ASTER_AGENT_ROOT/client.token"
```

Start the legacy development adapter in one terminal:

```sh
cargo run --locked -p aster-agent -- \
  --state "$ASTER_AGENT_ROOT/state" \
  --mesh-bind 127.0.0.1:0 \
  --listen 127.0.0.1:8181 \
  --blob-interest imagery.maps@mission/team/alpha \
  --mission-bundle-unprotected-reference \
    "$ASTER_AGENT_ROOT/mission.unprotected-reference.bundle" \
  --client-token-file "$ASTER_AGENT_ROOT/client.token"
```

In another terminal, run the repository's small Connect sample:

```sh
./examples/connect_agent.sh "$ASTER_AGENT_ROOT/client.token" \
  "$ASTER_AGENT_ROOT/connect-publication.redb" --initialize-publication-journal
```

The sample gets status, creates a durable subscription, publishes while no
peer is configured, polls, and acknowledges the Event. Protobuf JSON encodes
`bytes` fields as base64. This path is useful for API integration only; it does
not exercise customer configuration, health, token reload, protected
provisioning, or the customer supervisor.

On later runs omit the initialization flag and retain the same journal and
fixed client identity. Recovery reports unresolved work before a new publication;
use `asterctl publication-retry` or explicit `publication-abandon` to resolve a
pending sequence. The sample retains publication receipts. After saving your
application's progress, use `asterctl publication-ack --journal PATH --client-id
connect-quickstart/v1 --sequence N` with the token option to compact a result.
Delivery acknowledgement and publication-result acknowledgement are separate.

`--blob-interest` is repeatable and uses the same exact `TOPIC@SCOPE`, duplicate,
and 256-selector rules, but it belongs only to this legacy development path.
It is not the customer configuration interface and does not grant application
API access or create an application subscription.

## Authenticate application calls

Rust callers can use the [compile-checked API examples](../../crates/aster-agent/README.md)
for authenticated Connect and gRPC clients, borrowed and owned responses, and
the development/migration server entry point. Enable the `aster-agent` `client`
feature for the generated Rust client. Customer binaries use the provider-composed
runtime described above.

Generate a normal client from the local authoritative schema at
[`proto/aster/application/v1alpha1/aster.proto`](../../proto/aster/application/v1alpha1/aster.proto).
The module needs no Buf Schema Registry. Point it at the configured application
listener and attach exactly one header to every unary call and stream:

```text
Authorization: Bearer <contents of client_token_file>
```

The server authenticates headers before reading or decoding a request body.
Missing, invalid, or duplicate authorization values all return the same public
authentication failure. Request/message, decode-memory, response, deadline,
header, connection, HTTP/2 stream, and in-flight operation bounds remain in
force; see the [configuration reference](../reference/aster-agent-config-v1.md).

The current schema intentionally replaces the unreleased PR 95 `PublishBlob`
client-streaming request/unary receipt with a bidirectional `v1alpha1` stream.
There are no production deployments, so there is no deployed-client
compatibility promise for the old shape. Stop old clients, upgrade the agent,
regenerate bindings,
and implement metadata/accepted/data/checkpoint/finish/complete handling before
reconnecting. Preserve operation keys and exact intent for unknown-outcome
recovery. No additive legacy upload method is retained because it would freeze
a second mutation/recovery grammar without a deployed consumer.

## Publish and retry safely

`PublishNumberedEvent` returns only after local durable acceptance. Use one
stable configured client identity and a durable publication journal. Recover
once per process incarnation, finish original pending work, and journal each
complete intent before transmission. An unknown response must be resolved with
the same session, sequence, and intent. Apply the result idempotently and save
application progress before acknowledging it. Missing or corrupt journals fail
closed; ordinary `PublishEvent` and `PublishEvents` RPCs are removed.

For sustained traffic, `NumberedEventSdk::publish_journaled_pipeline` uses the
native HTTP/2 `PublishNumberedEvents` stream. It maintains an eight-request
window, persists each response before admitting another request, and rotates
healthy streams after eight seconds. Ordered in-band failures preserve failed
and later intents. A client must repair or explicitly abandon a failed next
sequence before later work can commit; independent configured clients can
continue. gRPC-Web request streaming is unsupported. Browser callers use
ordered unary numbered calls within each client.

A publication failure does not mean the application wants to discard the work.
Repair the cause and retry the original journaled intent; do not replace it
under the same sequence. Abandon only uncommitted work you choose to skip, and
allocate replacement work separately. After an unknown outcome, recover or
replay the original intent to determine whether it committed before considering
abandonment. The SDK does not skip failed work automatically.

The sole node actor groups already-admitted adjacent non-Flash publications,
splits incompatible custody cohorts, and falls back in order after a failed
cohort. It does not wait to fill a batch or delay other actor work. Flash Events
retain singleton urgency. Publication completes at the local durable commit;
mesh synchronization and application delivery do not gate its response. These
bounds preserve the pipeline capability without a physical rate claim.

`QueryEvents` returns an acceptance-marker-ordered page. Continue from
`scanned_through` while `has_more` is true rather than raising the request
above its bound. The optional `before_acceptance_marker` is an exclusive upper
bound: when both markers are supplied, only
`after_acceptance_marker < marker < before_acceptance_marker` is scanned.
Omitting the upper bound preserves the unbounded query; an explicit zero,
equal bounds, or reversed bounds returns an empty page. `limit` still bounds
rows scanned, including nonmatches. `has_more` refers only to the requested
interval; an empty interval leaves `scanned_through` at the supplied lower
marker. Keep the same upper bound when continuing from `scanned_through`.

## Inspect Event subscriptions

`ListEventSubscriptions` takes an empty request and returns `subscriptions`, a
full list of this node's Consume subscriptions ordered by subscription ID. Each row
contains `subscription_id`, `owner_client_id`, `topic`, `scope`,
`include_descendant_scopes`, and
the `operation_key` bytes (including non-UTF-8 keys; Protobuf
JSON represents bytes as base64).

## Commit before acknowledging

Client ownership coordinates cooperating processes. The shared mission bearer
credential does not provide per-client security isolation.

`CreateEventSubscription` creates or replays an immutable durable selector by
the pair of owning client ID and operation key. Create, poll, stream, acknowledgement
and delete require `client: {clientId, session}` from a recovered durable journal.
`GetEventClientStatus` reads the current session, caller disposition and bounded
owned subscription/delivery counts without taking over. Queries, gaps and listing
remain read-only while fenced. `PollEvents` and `StreamEvents` use the same durable ledger and
deliver at least once until acknowledgement succeeds:

1. Receive an Event and its delivery attempt.
2. Apply and durably commit the application's idempotent effect.
3. Call `AcknowledgeEvent` with the subscription and Event IDs.
4. Treat a successful repeat acknowledgement as completion as well.

If the client disconnects, a deadline expires, the process fails, or the
stream is cancelled before acknowledgement, the Event remains eligible for
redelivery. After restart, an unacknowledged Event is returned with a higher
attempt count. The attempt count is observability, not a deduplication key;
deduplicate application work by stable Event identity. An acknowledged Event
remains complete across restart.

`StreamEvents` revalidates the session before each buffered delivery and each
new poll. Takeover terminates subsequent delivery with the session-fenced error.
A delivery already authorized and in flight can arrive after takeover; the
application must still commit effects idempotently.

`StreamEvents` is sequential bounded polling convenience. It never
acknowledges implicitly and does not provide exactly-once application effects.
`DeleteEventSubscription` idempotently removes the selector and its delivery
ledger; recreating a selector establishes a new subscription contract.

### Generated-Go client replacement example

The [two-process Go example](../../conformance/agent-go/cmd/agent-smoke/README.md)
journals, publishes, and retries one fixed client/sequence intent, then exits after validating the
exact attempt-one delivery without ACK. A new client process attaches to the
same live agent and durable subscription, validates exact attempt-two
redelivery, and ACKs. Successful empty, caught-up polls then span at least
500 ms before a final exact retained-Event query. The window starts after the
first successful empty response and requires a successful final poll initiated
at or after its end; slow RPC responses cannot consume the observation window.

This is a bounded exclusive-consumer integration example, not agent-crash,
exactly-once application, physical-network, or production-provider evidence.
The existing process checker includes it without changing runtime or wire
semantics. Its fixture remains unprotected and test-only.

## Back off on resource pressure

`ResourceExhausted` with public reason
`PUBLIC_ERROR_REASON_RESOURCE_EXHAUSTION` is retryable, but
immediate repetition cannot bypass a configured capacity or response bound.
Use the optional `retry_delay_ms` when present; otherwise apply bounded
jittered application backoff. For query, poll, or gap pages, reduce the valid
page/scan request. For durable-storage pressure, wait for operator-controlled
retirement/capacity recovery rather than silently increasing the configured
limit or assigning a replacement publication sequence.

`ResourceExhausted` with
`PUBLIC_ERROR_REASON_OPERATION_CAPACITY_EXHAUSTED` is different: the durable
idempotency map reached its dedicated row or byte hard ceiling. It is
non-retryable and carries no retry delay. Stop new publication, preserve the
original client, sequence, and complete intent. Apply and acknowledge retained
results to release headroom; a failed pending sequence may then be retried.

`Unavailable` with `PUBLIC_ERROR_REASON_DRAINING` or
`PUBLIC_ERROR_REASON_STATE_UNAVAILABLE` is retryable only after `/readyz`
returns `200`. A Ready agent can also return `STATE_UNAVAILABLE` while an earlier
`PublishBlob` attempt for the same operation is still finalizing. Readiness
does not mean that operation has finished: apply bounded backoff and retry the
identical request with the same `operation_key`. The earlier attempt can still
commit after the client disconnects. `asterctl` reports an unknown outcome and
prints the exact retry key; it does not retry automatically.
Authentication failures require credential refresh.
Malformed input, unsupported values, operation-key conflicts, missing durable
objects, and failed preconditions are not automatic-retry conditions.

## Decode public error details

Application and admission failures constructed by Aster contain one protobuf
detail with type `aster.application.v1alpha1.PublicErrorDetail`. It carries a
stable `reason`, fixed `operation`, `retryable`, and optional
`retry_delay_ms`. Transport/protocol failures constructed by the Connect layer
may carry only their standard code, so the Connect/gRPC/gRPC-Web code remains
authoritative. The typed detail supplies safe handling without exposing
request values or internal chains.

| Current public reason | Usual Connect code | Retryable | Meaning/action |
|---|---|---:|---|
| `PUBLIC_ERROR_REASON_MALFORMED_INPUT` | `InvalidArgument` | no | Correct the request encoding or required identifier. |
| `PUBLIC_ERROR_REASON_UNSUPPORTED_VALUE` | `InvalidArgument` | no | Correct a bounded value such as stream backoff or page limit. |
| `PUBLIC_ERROR_REASON_OPERATION_KEY_CONFLICT` | `Aborted` | no | Do not change the intent under the same client and sequence. |
| `PUBLIC_ERROR_REASON_MISSING_DURABLE_OBJECT` | `NotFound` | no | The named subscription/Event is unavailable or retired. |
| `PUBLIC_ERROR_REASON_FAILED_PRECONDITION` | `PermissionDenied`, `Unavailable`, or `FailedPrecondition` | no | Resolve authorization, policy, or provisioning state before retrying. |
| `PUBLIC_ERROR_REASON_RESOURCE_EXHAUSTION` | `ResourceExhausted` | yes | Back off, reduce a valid page, or wait for capacity recovery. |
| `PUBLIC_ERROR_REASON_OPERATION_CAPACITY_EXHAUSTED` | `ResourceExhausted` | no | Stop new publication and escalate; preserve the original numbered intent. |
| `PUBLIC_ERROR_REASON_DRAINING` | `Unavailable` | yes | Wait for a Ready process. |
| `PUBLIC_ERROR_REASON_STATE_UNAVAILABLE` | `Unavailable` | yes | Wait for a Ready process, then back off; Blob finalization can remain active under the same operation key. |
| `PUBLIC_ERROR_REASON_AUTHENTICATION_FAILED` | `Unauthenticated` | no | Refresh credentials; do not repeat the same failed authorization. |
| `PUBLIC_ERROR_REASON_INTERNAL` | `Internal` or `DataLoss` | no | Treat as a sanitized terminal request failure and investigate fixed operator telemetry. |

`PUBLIC_ERROR_REASON_UNSPECIFIED` is not intentionally emitted.
`PUBLIC_ERROR_REASON_DEADLINE` is present in the schema vocabulary, but the
current Aster mapping does not construct it; enforce deadline handling from the
standard Connect code. Production paths currently omit `retry_delay_ms`, so a
client must use its own bounded backoff when `retryable` is true and no delay
is supplied.

Framework decoding and protocol failures retain standard error codes with a
fixed sanitized message; raw decoder diagnostics are not part of the public
contract. Rejected requests retain only their protocol framing choice before
authentication failure encoding.

With the generated Go client, decode typed details rather than parsing the
human message:

```go
var connectErr *connect.Error
if errors.As(err, &connectErr) {
    for _, encoded := range connectErr.Details() {
        value, decodeErr := encoded.Value()
        if decodeErr != nil {
            continue
        }
        if detail, ok := value.(*applicationv1alpha1.PublicErrorDetail); ok {
            retryable := detail.GetRetryable()
            delayMS := detail.RetryDelayMs // nil means no server delay supplied
            _ = retryable
            _ = delayMS
        }
    }
}
```

Do not log request bodies, authorization headers, Event payloads, logical
keys, topics/scopes, credential references, state paths, peers, or raw
lower-level errors. Unknown internal failures are reduced to a fixed Internal
result.

## Reload and stop

Replace the configured token file atomically while preserving its owner-only
regular-file rules, then signal the process:

```sh
kill -HUP "$ASTER_AGENT_PID"
```

Only the bearer token reloads. A valid replacement becomes active atomically
and the old token is rejected; a failed reload retains the old token and Ready
state. Emission policy, mission reference, peers, relay, storage, and limits
require restart.

Start bounded draining with either signal:

```sh
kill -TERM "$ASTER_AGENT_PID"
# Or, for an interactive supervisor:
kill -INT "$ASTER_AGENT_PID"
wait "$ASTER_AGENT_PID"
```

The first signal makes readiness false, rejects new business work, stops new
stream polls, gives accepted unary work and selected-node shutdown the one
configured `shutdown_grace_ms` deadline, then stops health. Clean drain exits
`0`. Deadline expiry or a second termination signal forces exit `2`; terminal
runtime failure exits `1`. The compiled maximum and default grace are 30,000
ms. The selected-node acceptance passed with 10,000 ms and forced with 3,000
ms in that scenario; this is operational sizing evidence, not a universal
deployment recommendation.

After an unclean stop, restart against the same exclusively owned state.
Durably accepted Events remain queryable, unacknowledged deliveries remain
eligible for redelivery, and acknowledged deliveries remain complete. Corrupt,
incompatible, unreadable, or multiply owned state fails closed before Ready.

## Customer support boundary

Both listeners are plaintext loopback. Customer use requires a
deployment-owned dedicated network namespace containing only the agent and its
intended trusted application; bearer authentication remains mandatory inside
it. An unisolated loopback process is development-only. Do not expose either
listener through a Service, ingress, host port, or remote tunnel.

Protected provider delivery, namespace and service-manager artifacts,
packaging, amd64/arm64 qualification, representative deployment,
physical/mixed-network acceptance, security review, SBOM/signing, and release
authorization are still open and owned outside this Event-service increment.
The black-box checker in `tools/check-aster-agent-process.py` is the executable
contract those owners run against their artifacts; its repository fixture does
not satisfy those gates.

The checker includes a nonempty streaming phase: the generated client compares
every exposed Event field against the retained publication and verifies that
the delivery attempt increased. Its receipt contains only the match result,
delivery count, and attempt. Scanning that sanitized client receipt alone does
not establish wire-error redaction; the server wire regressions inspect raw
error bodies and trailers separately.
