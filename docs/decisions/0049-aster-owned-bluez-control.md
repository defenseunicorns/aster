# Decision 0049: Own the required BlueZ control lifecycle in Aster

Clean Room — Privileged

- Status: accepted
- Date: 2026-12-28
- Decision issue: [#224](https://github.com/defenseunicorns/aster/issues/224)

## Context

The Linux BTLE adapter uses BlueR 0.17.4. BlueR removes advertisements and
stops its final shared discovery lease in detached tasks. Aster cannot wait for
the BlueZ reply. BlueR also retains D-Bus and subscriber events in unbounded
queues before they reach Aster's bounded discovery queue.

Aster already retains interrupted platform owners, blocks overlapping retries,
and bounds its own discovery observations. These controls do not acknowledge a
BlueZ cleanup request and do not bound the earlier BlueR queues.

An upstream change was considered first. The proposed BlueR change required a
large general-purpose event and lifecycle extension and was closed without an
upstream release. Aster needs only a small subset of BlueZ operations.

The optional Compose deployment also has two different concerns. Direct BTLE
needs access to the host BlueZ service. Some restricted environments may later
need a host companion instead. No field requirement yet identifies which host
operations are prohibited. The issue 224 change must not invent that deployment
protocol, but it must not tie BTLE semantics to the current process boundary.

## Decision

Add a private BlueZ control module to `aster-ble-linux`. It owns the exact D-Bus
operations and signals required for Linux BTLE advertisement, discovery, and
controller and peer observation. BlueR remains in use only for Linux L2CAP
socket operations and its existing bounded Bluetooth value types. Production
code does not create a BlueR session because every BlueR 0.17.4 session starts
the unbounded event dispatcher, even if its caller requests no event stream.

The new module uses the existing `dbus`, `dbus-crossroads`, and `dbus-tokio`
stack already present through BlueR. It does not implement a general BlueZ
client or copy BlueR's public API.

The change is private to the Linux adapter. It adds no executable, service,
sidecar, IPC protocol, configuration field, command, transport selector,
protocol byte, or semantic change. Event and Blob continue to use the existing
transport-neutral contact and scheduling paths.

## Considered approaches

| Approach | Result |
|---|---|
| Wait for new BlueR APIs | Rejected for this work. No released API supplies the required guarantees. |
| Add the exact BlueZ control subset to Aster | Selected. It provides the required ownership with a narrow private surface. |
| Add a BTLE companion now | Deferred. Its IPC and installation boundary depend on field restrictions that are not known. |
| Maintain a BlueR fork | Rejected. It adds permanent dependency and supply-chain ownership. |
| Restart the full agent on resource pressure | Defense in depth only. It does not acknowledge normal cleanup. |
| Accept the limitation | Retains evaluation status and does not close issue 224. |

## Control boundary

The private module supplies four functions to existing Linux adapter code:

1. read exact controller and peer properties;
2. observe controller, peer, and BlueZ-owner changes;
3. register and explicitly remove one fixed or rostered advertisement; and
4. start and explicitly stop one filtered discovery operation.

Existing Aster ownership remains outside this module:

- `OwnedAdvertisement` retains advertisement cleanup custody;
- `OwnedScan` retains discovery cleanup custody;
- the rostered lifecycle owns deadlines, credential rotation, and terminal
  containment; and
- the contact layer owns Event and Blob framing, authentication, scheduling,
  and persistence.

The module accepts only validated controller and peer identity and the exact
advertisement properties required by the fixed or rostered path. It returns
closed controller signals and bounded discovery observations. It does not
receive mission credentials or implement Aster authentication.

This boundary can be placed behind a companion in later work. This decision
does not add a companion abstraction or claim that restricted deployment is
qualified.

## D-Bus session

Each control owner opens an Aster-owned system D-Bus connection. The connection
records the unique owner of `org.bluez`. Events and callbacks are accepted only
from the expected bus or BlueZ owner.

The connection installs signal receivers before it takes a BlueZ snapshot or
starts discovery. This preserves the existing subscribe-before-snapshot rule.
`org.bluez` owner loss, adapter removal, or connection loss terminates the
related control owner.

Every property snapshot, control call, and cleanup call for one owner uses that
same connection and recorded BlueZ owner. The result is rejected if the BlueZ
owner changes before the reply. Calls retain BlueR's current private 120-second
method timeout. Existing shorter start, contact, and cleanup deadlines
remain the outer custody boundaries. The number of pending method calls is
limited by the existing single-owner lifecycle; the module does not create a
general request queue.

## Bounded signal ingress

The D-Bus callback does not retain raw messages or decoded property maps. It
validates the sender, object path, interface, and member, then converts a
relevant signal into one small internal event:

- BlueZ owner changed;
- adapter added, removed, or changed; or
- selected-adapter device added, removed, or changed.

Adapter names are accepted only within the existing 64-byte controller-name
limit. Device paths must contain a canonical Bluetooth address. All retained
events therefore have a fixed maximum size.

Each event channel accepts at most 64 normal events. One additional physical
slot is reserved for a terminal marker. Normal events require a capacity
permit. If no permit is available, the callback closes normal admission and
places one ordered overflow marker after all accepted events. No later event is
accepted. The owner drains the earlier events, observes the marker, and reports
a terminal platform failure.

This bounds retained ingress memory by the channel count multiplied by the
fixed event size. It does not claim to bound transient libdbus allocation,
kernel socket buffers, or the memory used while decoding a requested property
reply.

Signals are wake notifications. The consumer obtains the exact bounded
controller or device snapshot through BlueZ properties. It does not retain an
arbitrary signal property map. Repeated wakes can be coalesced only while they
refer to the same already-pending object. The initial device snapshot retains
at most the existing 256 device paths. Overflow is never silently dropped or
reported as ordinary scan idle.

Signal receivers and advertisement method dispatch use direct filtered D-Bus
callbacks. They do not add an intermediate `msg_stream` or another unbounded
channel.

## Advertisement ownership

Aster exports only the advertisement properties and `Release` method required
by its current fixed and rostered Linux paths. The fixed listener supplies the
existing empty connectable advertisement. The rostered path supplies its
existing encoded service UUID and service data. Both use the same explicit
owner lifecycle. Aster keeps the existing
`/org/bluez/bluer/advertising/` object-path prefix so deployed AppArmor policy
needs only one narrow method-rule update rather than a path migration.

Registration exports the object before it calls `RegisterAdvertisement`.
Failed registration removes the object. Successful registration returns an
owned handle tied to the same D-Bus connection and BlueZ owner.

Explicit release:

1. sends `UnregisterAdvertisement` once;
2. retains the in-flight call in the existing advertisement owner task if its
   caller is cancelled;
3. waits for the BlueZ reply; and
4. removes the exported object only after confirmed removal.

A successful reply is acknowledged cleanup. A BlueZ `Release` callback is a
distinct terminal removal result. It proves that the advertisement is absent,
but it is not reported as success for Aster's request. Connection loss,
timeout, or another D-Bus error is unconfirmed cleanup. Aster does not start a
replacement owner in that process after an unconfirmed result.

Only the recorded BlueZ unique owner can issue `Release`. Another bus client
cannot create cleanup evidence.

The owner interfaces carry typed terminal outcomes. Explicit request success,
daemon `Release`, BlueZ or adapter loss, ingress overflow, and unconfirmed
cleanup do not share a generic successful termination path. The fixed listener
waits for explicit advertisement removal before its operation returns.

## Discovery ownership

The rostered Linux lifecycle serializes discovery ownership and gives the
control module one owner at a time. The control module does not implement
BlueR's general shared-lease mechanism.

Start performs these steps in order:

1. install the bounded signal receiver;
2. set the existing LE, service-UUID, and duplicate-data filter;
3. call and await `StartDiscovery`;
4. take a bounded initial device snapshot; and
5. deliver later relevant device wakes through the same bounded ingress.

Stop sends `StopDiscovery` once and waits for its reply in the existing scan
owner task. Cancellation of the caller does not discard that task. A successful
reply is acknowledged cleanup. Timeout, owner loss, connection loss, or another
D-Bus error is unconfirmed and terminal.

The existing Aster observation queue, device limit, scan schedule, candidate
admission, and cleanup deadline remain unchanged.

## Controller observation

The fixed-controller availability monitor and automatic controller resolver use
the same bounded event mechanism. They subscribe before their initial snapshot
and refresh the exact controller state after a relevant wake. An ingress
overflow terminates the monitor or resolver. It cannot enter the ordinary
reconnect loop as if BlueZ were temporarily absent.

Passive compatibility probes, exact pre-I/O controller checks, and peer ACL
property reads use the Aster-owned D-Bus connection. L2CAP bind, connect,
accept, and stream operations continue to use BlueR without creating a BlueR
session.

## Failure rules

- A successful cleanup result requires the success reply to Aster's D-Bus
  request.
- An authenticated daemon callback can prove removal, but it is not reported as
  success for a caller-requested operation.
- Connection loss fences the old client but is not cleanup acknowledgement.
- Cleanup ambiguity is terminal and does not authorize a replacement owner in
  the same process.
- Ingress overflow is an ordered terminal event gap.
- An observation-queue capacity result remains a separate recoverable scan
  outcome.
- Diagnostics use existing closed failure categories and do not expose adapter
  or peer locators.

## Deployment effect

The direct systemd and Compose deployments retain their current topology and
host requirements. The D-Bus method policy, Linux capabilities, device mounts,
and network mode do not change.

The Compose AppArmor profile narrows inbound advertisement and signal rules to
the BlueZ peer. It also adds exact outbound rules for the object, property,
discovery, and advertisement methods that the control layer uses. Existing
direct Compose hosts must have no installed profile or the same profile as this
release. This increment does not define how to replace a different installed
profile. New hosts follow the existing profile installation procedure. This
policy update does not add a component or change the deployment approach.

The change does not make direct BTLE portable to rootless Docker, Docker
Desktop, or a host that prohibits system D-Bus access. A later restricted-host
design can place this control boundary in an approved host companion. That work
must define its own authorization, IPC, installation, and authority-lock
contract after the field restriction is known.

## Verification

Focused tests must prove:

- only authenticated BlueZ and bus signals enter the event queue;
- accepted events remain ordered before terminal overflow;
- no normal event follows overflow;
- irrelevant and malformed signals retain no event;
- subscribe-before-snapshot does not lose an adapter or device wake;
- advertisement removal sends one request and waits for its result;
- only the recorded BlueZ owner can complete `Release`;
- fixed and rostered advertisements use the same explicit cleanup contract;
- discovery stop sends one request and waits for its result;
- cancelled cleanup remains owned by the current owner task;
- timeout and connection loss remain unconfirmed and terminal;
- observation capacity remains separate from ingress overflow;
- no production path creates a BlueR session;
- L2CAP operations continue without a BlueR session; and
- the updated AppArmor profile admits only the required `Release` callback.

Hardware validation uses the normal Aster executables on two Linux BTLE nodes.
It includes repeated advertisement and discovery cycles, process restart, one
Event transfer, and one 4 MiB Blob transfer with remote progress. The evidence
must show the actual commands, output, timings, BlueZ cleanup replies, and
absence of active discovery and advertisements after stop.

Only focused Linux BTLE tests and repository checks affected by the diff are
required locally. Unchanged full-repository tests remain CI work.

## Completion

Issue 224 can close only when:

1. all production BlueR session construction and event subscriptions are
   removed;
2. Aster uses acknowledged advertisement and discovery cleanup;
3. focused tests and affected repository checks pass;
4. the two-node hardware validation passes on the final commit; and
5. independent architecture, security, UX, and code-quality reviews accept the
   result.
