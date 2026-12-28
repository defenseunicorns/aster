# Unattended Linux BTLE Event evaluation

This runbook exercises two provisioned Linux nodes, one controller and one
mission peer per process, and semantic-v9 Event data. The transport-neutral
node starts before its Linux/BlueZ supervisor and remains usable while BTLE is
absent. This is evaluation, not a production deployment.

This explicit-controller evaluator remains separate from both the current
source-level automatic agent composition and the packaged agent. Under
`Normal`, the source composition can start at most one rostered operational
epoch; the selector does not see `Available` until its listener,
advertisement, and scan owners are ready. No controller or transport is
required for node readiness or durable publication. See the
[carrier guide](../transports.md#automatic-linux-btle-event-composition)
for current policy, resolver behavior, and package status.

For the exact packaged-service, rostered-discovery setup selected for the
initial two-node evaluation, use the
[two-node Linux BTLE procedure](btle-linux-two-node.md). This evaluator remains
the lower-level fixed-controller and rostered diagnostic path; passing it does
not substitute for the packaged two-node procedure.

The Debian source profile can compose BTLE when complete policy and the optional
encrypted roster credential are present; it remains unqualified. This runbook
does not execute the package service identity or close the package-confinement,
support-matrix, or physical qualification gates; the carrier guide records the
specific service-profile gaps. `bluez` is only a Debian `Suggests`: Aster does
not depend on or start it, though package managers configured to install
suggested packages may install it.

## Verify the source-level automatic composition

These deterministic source tests cover automatic registration, readiness with
an injected unavailable supervisor, injected coarse availability and loss
propagation, shutdown ownership, and `ReceiveOnly` without using a controller
or emitting RF. The driver resolver suite separately covers a stable empty
controller inventory. The final focused driver test covers lifecycle
publication of `Available` after the operational owners start:

```console
cargo test --locked -p aster-agent --features sdk-test-support btle --lib
cargo test --locked -p aster-agent --features sdk-test-support \
  --test customer_runtime unavailable_supervisor_keeps_node_ready_and_publication_durable
cargo test --locked -p aster-agent --features sdk-test-support \
  --test customer_runtime composition_boundary_propagates_availability_and_loss
cargo test --locked -p aster-agent --features sdk-test-support \
  --test customer_runtime runtime_shutdown_cancels_btle_before_node
cargo test --locked -p aster-agent --features sdk-test-support \
  --test customer_runtime receive_only_keeps_btle_unavailable_without_operational_activation
cargo test --locked -p aster-ble-linux controller_resolver --lib
cargo test --locked -p aster-ble-linux \
  operational_event_path_publishes_available_once --lib
```

They do not run the Debian unit, validate the package service identity, or
qualify hardware. The agent emits one coalesced allowlisted current-status
record; detailed driver lifecycle edges remain internal. Do not expect status
or logs to expose controller names, addresses, PSMs, peer IDs, credentials, or
detailed probe state.

## Modes and limits

- `--transport fixed`: exact provisioned peer address/type and PSM.
- `--transport rostered`: authenticated transient discovery and a
  kernel-allocated listener PSM.

Evaluator modes are explicit and mutually exclusive. Failure never starts the
other mode or an IP carrier. This evaluator has no pairing workflow, automatic
controller choice, multi-peer operation, daemon mode, State/Record/Blob
transfer, requirement credit, support promise, or production authorization.

The lower complete 32-byte mission `NodeId` initiates; the higher listens. This
Linux role rule is not protocol behavior and there is no `--role` option.

## Prerequisites and build

Each host needs:

- its own mission bundle and owner-only state directory;
- the exact peer mission `NodeId`;
- one controller name, exact local address, and LE address type; and
- a compatible Linux kernel, BlueZ, controller, and LE L2CAP CoC driver.

Fixed mode additionally needs exact peer address/type and PSM `0x80`–`0xff`.
Rostered mode needs the shared `ASTRBD02` discovery artifact and independent
nonzero 32-byte deployment-scope ID.

Clean restart requires a kernel containing the fix for
[CVE-2026-72333](https://kernel.googlesource.com/pub/scm/linux/security/vulns/+/ffaa1b4ec1ea8813a90a5a6f9f577958c848a33c/cve/published/2026/CVE-2026-72333.mbox).
Linux 6.18.21–6.18.39 are affected; 6.18.40 is the first fixed 6.18 release.
Qualify the installed distribution source/backport, not only `uname` output.

```console
cargo build --locked \
  -p aster-transport-startup -p aster-agent -p asterctl \
  --bin aster-btle-event --bin aster-agent --bin asterctl
```

## Prepare durable application state

The receiver must have an exact durable `Consume` subscription before contact;
the publisher Event must already be committed. An initialized state directory
is bound to its canonical path and filesystem, so do not copy it after first
open.

An embedding should prepare both through retained application handles. For a
standalone run, prepare the receiver with a peerless loopback agent:

```console
umask 077
openssl rand -hex 32 > /owner-only/receiver/client.token

target/debug/asterctl publication-init \
  --journal /owner-only/receiver/subscriber.redb \
  --client-id btle-evaluation-consumer/v1

target/debug/aster-agent \
  --state /owner-only/receiver/state \
  --mesh-bind 127.0.0.1:0 \
  --listen 127.0.0.1:8181 \
  --mission-bundle-unprotected-reference /owner-only/receiver/mission.bundle \
  --client-token-file /owner-only/receiver/client.token
```

After `AGENT status=ready`, in another terminal:

```console
target/debug/asterctl --token-file /owner-only/receiver/client.token \
  subscribe \
  --journal /owner-only/receiver/subscriber.redb \
  --client-id btle-evaluation-consumer/v1 \
  --scope EVENT_SCOPE \
  --operation-key btle-evaluation-consume/v1 \
  EVENT_TOPIC
```

Stop the agent cleanly before starting `aster-btle-event` against the same
state. Prepare the publisher through its Event API or the
[Android quickstart's peerless procedure](btle-android-ring1.md#publish-the-linux-event-before-contact).
Set a new logical key for each trial Event. With `asterctl publish`, use
`--logical-key TRIAL_KEY`. Keep the same receiver subscription and journal for
later trials. Use the loopback agent to prepare and query the durable state.

## Run fixed mode

Start with controllers detached or powered off to test startup without BTLE.
On each host substitute its local and peer values:

```console
target/debug/aster-btle-event \
  --transport fixed \
  --adapter hciN \
  --local-address AA:BB:CC:DD:EE:FF \
  --local-address-type public \
  --peer-address 11:22:33:44:55:66 \
  --peer-address-type public \
  --psm 0x81 \
  --state /owner-only/path/to/state \
  --mission-bundle /owner-only/path/to/mission.bundle \
  --mission-peer PEER_MISSION_NODE_ID_HEX64 \
  --contact-cadence-seconds 60
```

Use `random` where observed. Cadence accepts 1–86,400 seconds and defaults to
60; it is implementation policy, not a wire or performance value.

## Run rostered mode

Rostered mode has no peer address/type or PSM. Both nodes bind a dynamic
listener, advertise its authenticated PSM, and scan. The lower mission
`NodeId` opens the newest recent proof-valid candidate; the higher admits only
a recently observed inbound locator. The mission handshake still authenticates
the exact configured peer before Event work.

The evaluation-only credential file must be an effective-UID-owned, mode-0600,
one-link regular `ASTRBD02` artifact. It is read once through the credential
authority; raw secrets are never command-line or environment values.

```console
target/debug/aster-btle-event \
  --transport rostered \
  --adapter hciN \
  --local-address AA:BB:CC:DD:EE:FF \
  --local-address-type public \
  --state /owner-only/path/to/state \
  --mission-bundle /owner-only/path/to/mission.bundle \
  --mission-peer PEER_MISSION_NODE_ID_HEX64 \
  --discovery-scope-id DEPLOYMENT_SCOPE_ID_HEX64 \
  --discovery-credential-unprotected-reference /owner-only/path/to/discovery.credential \
  --contact-cadence-seconds 60
```

Fixed mode rejects rostered options and rostered mode rejects fixed peer
locator options. Credential expiry drains the rostered epoch and parks the
adapter; it does not trigger fallback or stop local durable operations.

## Attach controllers and verify Event delivery

Attach or power each exact controller using the normal host procedure. The
evaluator does not mutate controller state. In fixed mode, the evaluator reports
the opening or listening role. Require this contact result on both hosts:

```text
BTLE_CARRIER status=contact-complete
```

Verify delivery in both modes with the receiver's durable application query
after shutdown.

### Check recovery

Use a separate trial with a fresh Event for each action. Start the controller
under test with power on. Keep the peer controller off until you complete the
action. This prevents delivery before recovery. With the evaluators running,
power off and restore the same controller or restart BlueZ on the host under
test. Before the action, verify that the test host has started BTLE. In fixed
mode, wait for its opening or listening record. In rostered mode, use the
host's Bluetooth status to confirm that the selected adapter reports
`Discovering: yes` while the evaluator is running. Stop other discovery
clients before this check.

Keep each evaluator running if it survives the action. If an evaluator exits
with a terminal error, record the failure. After the controller and BlueZ are
available, start only the failed evaluator again. Record whether recovery
required a replacement process. Power on the peer controller. In fixed mode,
wait for the contact result on both hosts. In rostered mode, allow three
minutes with the 60-second cadence shown above, then shut down both evaluators.
Verify the fresh Event with the receiver query.

## Clean shutdown and restart

Send SIGINT or SIGTERM. Require exit status `0` on each host. Check `$?`
immediately after the evaluator returns to its shell. Aster confirms each
required BlueZ cleanup request before it exits successfully. If the evaluator
reports `Linux BTLE platform cleanup could not be confirmed`, record a failed
stop. Inspect RF state separately when the test requires it.

For clean restart, leave controllers powered and make no peer, trust, pairing,
advertisement, or controller change. While the evaluators are stopped, prepare a
fresh Event for the existing receiver subscription. Close the preparation agents
and start fresh evaluator processes with the same mode and configuration. In
fixed mode, require `BTLE_CARRIER status=contact-complete` on both hosts. Verify
the fresh Event after shutdown in both modes.

If the open times out with `Bluetooth: Unable to allocate ident: -28`, the
kernel is affected by CVE-2026-72333. Do not add peer disconnect, controller
reset, or power mutation as Aster recovery.

## Verify the durable application result

After evaluators stop, reopen the receiver with the peerless loopback agent and
query the exact selector:

```console
target/debug/asterctl --token-file /owner-only/receiver/client.token \
  --json query \
  --topic EVENT_TOPIC \
  --scope EVENT_SCOPE \
  --logical-key TRIAL_KEY \
  --limit 2
```

Require exactly one Event whose ID and payload bytes or digest match the source
publication for this trial.

## Evidence and claim boundary

For an explicit evaluator run, retain source/artifact identity; OS and
architecture, kernel and BlueZ, controller vendor/product/revision, and
firmware/driver when exposed; mode, address-type class, role, MTUs, Event size,
and cadence; availability/contact/recovery/shutdown timestamps; application
receipt; and sanitized cleanup/resource observations. Keep hostname, machine
ID, addresses, adapter names or indexes, serials, transient paths, allocated
PSMs, mission or peer IDs, credentials, and payloads out of shared records.

There is no current compatibility-report command, export, or customer-status
surface. The field guidance above is for a future explicitly authorized manual
evidence workflow only; it is not runtime authority and cannot create a support
row.

One hardware stack does not qualify another, and this procedure does
not establish discovery support, multi-peer/controller operation, other data
classes, packaging, performance thresholds, or production readiness.
