# Decision 0049: Own the required BlueZ control lifecycle in Aster

Clean Room — Privileged

- Status: accepted
- Date: 2026-12-28
- Decision issue: [#224](https://github.com/defenseunicorns/aster/issues/224)

## Decision

BlueR 0.17.4 uses detached cleanup tasks that discard BlueZ replies. Its event
queues can grow before events reach Aster's bounded discovery queue. Aster
therefore owns the required BlueZ D-Bus calls and signals inside the Linux BTLE
adapter. BlueR supplies L2CAP sockets and Bluetooth value types.

This decision keeps the existing transport protocol, beacon, and deployment
topology. A separate host helper would need its own deployment and authority
design.

## Connection and signal limits

Each client records the unique BlueZ bus owner. It uses this owner for method
calls, accepts signals and callbacks only from this owner, and invalidates the
client if the owner or connection changes. The I/O task has an owner from the
start of setup. Cancelling setup closes the connection.

Each observing connection registers one D-Bus match per signal type. Replacing
a stream does not add bus matches. The local subscription limit covers the
controller stream and two sets of adapter streams during inventory refresh.
The scan uses its own observing connection.

Callbacks retain only the event type and bounded adapter or device identity.
Each stream accepts up to 64 normal events and reserves one slot for a
terminal marker. Overflow closes admission and places the marker after the
accepted events. The observing client retains the overflow state when it
replaces a stream or stops a scan. The initial scan snapshot retains up to 256
device paths.
These limits apply to retained events and paths. D-Bus uses separate buffers
and allocations for message decoding.

## Cleanup and recovery

Discovery subscribes before it sets the filter and calls `StartDiscovery`.
Advertisement registration exports the callback object before it calls
`RegisterAdvertisement`. The fixed and rostered paths use the same
advertisement cleanup contract.

The scan and advertisement owners retain cleanup across caller cancellation.
A successful reply to `StopDiscovery` or `UnregisterAdvertisement` confirms
the corresponding request. A BlueZ `Release` callback confirms advertisement
removal. An in-flight unregister still requires its own reply. A
`Discovering=false` signal prompts a check of the current adapter state. If
discovery has stopped, the scan owner requests `StopDiscovery` for its own
session. An explicit BlueZ error reports a failed request. A timeout or owner
or connection loss can leave the result unknown.
If Aster cannot confirm requested cleanup, the owner terminates and blocks
replacement in the same process. Signal ingress overflow also terminates the
affected owner. A full observation queue remains a separate scan outcome.

## Deployment and verification

The Compose AppArmor profile permits only the D-Bus operations that this
deployment uses. The `Release` callback uses the existing advertisement
paths. Follow the existing profile installation instructions in the
[Compose guide](../release/docker-compose-btle.md).

Tests cover bounded signal delivery, subscription replacement, cancellation
during connection setup, and cleanup acknowledgement. Verify repeated scan and
advertisement cycles, restart recovery, and Event transfer on two Linux BTLE
nodes before hardware qualification. Record the BlueZ cleanup replies and
inspect scan and advertisement state after stop.
