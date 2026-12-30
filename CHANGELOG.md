# Changelog

All notable changes to this project will be documented in this file.

See the [release versioning policy](docs/release/versioning.md) for the
compatibility matrix format.

## [Unreleased]

### Security

- Updated `p521` to 0.14.1 to fix RUSTSEC-2026-0662.

### Removed

- Removed the separate P-256-only security profile, its bundle format, and its runtime APIs.
- Removed `asterctl publication-init`. The `publish`, `subscribe`, `unsubscribe`, and `client-status` commands create journals on first use.
- Removed unused support for the CBOR binary format and all related code.

### Added

- Add user-specific default paths and `--system` for configuration, keys, missions, and client data.
- Add `asterctl mission list` to show the loaded mission.
- Add `asteradm node inspect` to show existing node database statistics
- Add `asteradm mission issue` to create fresh node bundles with explicit grants and UUID serials, saved to `./<LABEL>.bundle` by default.
- Carry existing Profile 5 Blob transfers and incremental Event turns on one
  Linux BTLE CoC after mission authentication. Selection is internal and automatic. Blob and
  Event commands, RPCs, status, checkpoints, and resume semantics do not
  change. The internal Blob fragment default is 16 KiB.
- Add an opt-in Kubernetes build of the agent image that accepts read-only
  Secret mounts and uses the existing credential generation checks.
- Publish versioned AMD64 and ARM64 UDS agent images from GitHub Actions and
  retain the published image digest for packaging.
- Add a Helm chart that runs one Aster agent with persistent state and
  operator-supplied credentials.
- Add `asteradm mission init` to generate and encrypt the root secret for a mission.
- Manage Blob receive interests through the Rust API, agent RPC, or
  `asterctl blob interests`. The node saves interests in the mission database.
  Changes apply to new transfers. Transfers that the node already accepted continue.

- An adapter-neutral bounded ordered-contact contract with typed
  authenticated-carrier and unauthenticated-locator evidence, plus an Iroh
  parity implementation, selected-runtime integration, and an implemented-
  uncredited Linux LE L2CAP Ring-1 Event evaluation adapter. Physical BTLE
  qualification and production support remain open.
- Optional `before_acceptance_marker` filter for `QueryEvents` RPC call
- `asterctl unsubscribe` command to remove an Event subscription by ID.
- subsriptions option for asterctl to get Event subscriptions list
- `ListEventSubscriptions` RPC to list the node's Event subscriptions with their IDs, operation keys, and topic/scope filters.
- `asterctl` CLI utility.
- Local delivery and transfer status for State, Record, and Blob operations.
- Numbered Event publication with durable operation tracking and crash-safe recovery.
- Separately bounded, non-evictable Blob physical-lineage and publication-replay
  fences; typed publication/pending-source variant references; and exact
  lifecycle accounting with audit-first atomic predecessor migration.
- Persistent six-class Blob maintenance discovery with independently nonzero
  row/file/byte budgets, durable fair cursors, and automatic bounded startup and
  periodic background turns.
- Bounded Blob pressure recovery for the exact rejected publication,
  network-staging, or depot partition. It evicts only strictly lower-priority
  work in deterministic incomplete-before-completed order, then expiry class
  and finite deadline, exact completion fraction, acceptance order, and exact
  identity, and never skips an oversized first
  atomic candidate, reconciles local caches, and retries admission once.
  Deletion remains manifest-backed and resumable, with depot capacity charged
  until physical finalization.
- Rust selected-Blob finite publication options, exact original-TTL echoes,
  page-bounded lifecycle checks, and tagged content/retirement delivery with
  separately bound acknowledgement tokens. C FFI Blob lifetime fields remain
  unchanged.
- Additive local `PublishBlob` and `ReadBlob` Protobuf/RPC streams and
  `asterctl blob-publish`/`blob-read` commands for durable or finite-TTL file
  publication and authenticated read to a new file. Transfers use bounded
  native HTTP/2 frames/pages, exact operation-key recovery and original-TTL
  output. The current 64-MiB backend admission and 30-second agent stream cap
  are implementation limits, not wire guarantees; Blob subscription commands,
  FFI lifetime controls, large-file qualification, and release acceptance are
  not included.

### Changed

- `asterctl` saves a client ID and selects a journal path by default. Use `--client-id` and `--journal` to override them.
- Moved `asterctl blob-publish`, `blob-read`, and `blob-status` to `blob publish`, `blob read`, and `blob status`.

- Replaced Iroh 1.4.1 with 1.5.0 and removed the vendored netlink patch.
- Replaced the SQLite-backed application runtime and C, Go, and Python bindings
  with the `aster-node` runtime and redb; removed atomic publication batches,
  Blob batches, and dynamic bridge administration.

- Removed outdated `aster-ip` and `aster-relay`, replaced by Iroh.
- Hardened publication journals against parent-directory renames and replacement.
- Removed `MeshService` and updated tests.
- Restored runtime-volume diagnostics using Aster/Iroh.

- Faster Blob transfers. Breaking change: both nodes must be updated.
- Replaced libp2p-based tests with Event delivery and reconnection tests using Iroh. Removed the unused libp2p provider and its dependencies.
- Fixed a test failure caused by `iroh` in the checkout directory name.
- Upgrade dependencies: Iroh 1.3.0 (public DNS disabled)
- Reduced CI turnaround with Rust compiler caching and partitioned nextest runs.
- Prefiltered Event query candidates before authentication to avoid unnecessary verification work.
- Aligned the wire and envelope contract with semantic protocol version 6.
- Bounded indexed Event-custody expiry and retirement to a resumable 1,024-dependency-unit cleanup pass. Pressure eviction still scans all retained custody rows while keeping at most 1,024 candidates in scratch memory. New local and selected-reconciliation Events schedule coalesced prompt contact attempts, with failed attempts falling back to periodic retry; bridge propagation is unchanged. Custody schema v1/v2 stores require recreation, and the supporting measurements are current-code engineering evidence rather than target qualification.
- Reused custody authorization decisions within each send attempt.
- Continued accumulating only provable monotonic custody intervals after exact
  clock-continuity loss. Finite Event/RouteEvent rows remain withheld below TTL,
  re-anchor through the existing bounded expiration index across restarts, and
  expire once their conservative lower bound reaches TTL. The change is
  wire-neutral.
- Made local Blob admission, network staging, publication promotion, and pending
  abort transactionally update their lifecycle fences, typed roots, counters,
  and ordinary visibility without changing semantic-v5 wire bytes or durable
  publication behavior.
- Deliberately changed the Rust `BlobDeliveryPage::deliveries` field from
  `Vec<BlobDelivery>` to `Vec<BlobDeliveryItem>` so one bounded page can carry
  either content metadata or a retirement notice. This is a Rust source
  compatibility break; callers must match the tagged delivery item.

### Fixed

- Fixed unintended database file changes when opening with provisioning for a
  different mission was rejected.
- Fixed Store inspection, Event-operation audits, and compatibility checks to
  read validated file descriptors instead of reopening paths.
- Fixed redb 4.5 compatibility in Store and publication journals.
- Fixed unused-field warnings in `aster-node` builds.

### Security

- Fixed RUSTSEC-2026-0649 and RUSTSEC-2026-0650 by updating serde_json to 1.0.157 in the workspace and fuzz lockfiles.
- Fixed RUSTSEC-2026-0592 by updating url to 2.5.9 in the workspace and fuzz lockfiles; replaced yanked chacha20 and wnaf releases with 0.10.2 and 0.14.1.
- Fixed RUSTSEC-2026-0459 by updating rusqlite to 0.41.1 and libsqlite3-sys to 0.39.1.
- Bounded abandoned received Profile-5 uploads with a receiver-local 30-day
  idle-retention lease refreshed by durable checkpoint progress, reclaimed
  interrupted atomic pack-marker temporaries during writable recovery, and
  bound local upload expiry to the exact custody-continuity generation. This
  changes only the unreleased Profile-5 upload encoding; incompatible
  development depots still require reset or Blob reimport.


- Updated ctutils to 0.4.5 and crypto-bigint to 0.7.9 to address RUSTSEC-2026-0385 and RUSTSEC-2026-0387.
- Created Unix publication journals with owner-only permissions and rejected insecure existing journal files.

- Restricted `asterctl` plaintext RPC to loopback addresses before credential or payload loading.

- Hardened inbound handshakes and health admission against resource exhaustion.
