//! Crash-safe storage for mission-bound Aster semantic Events and compatibility data.
//!
//! One redb transaction authority owns disjoint logical namespaces for
//! content-verified semantic Events, selected State versions, immutable Record
//! revisions, and signed Blob publications; a bounded non-semantic cache of
//! route-verified exact Event transfers; the retained caller-ID opaque
//! compatibility API; source-authenticated mission-wide Flash controls; and
//! audited Event/RouteEvent custody age, quota, retirement, lease, retry, and
//! receipt state. An additive selected Event bridge namespace retains opaque
//! authorization, source, and wrapper candidates; only freshly verified core
//! capabilities can promote its process-live route projection. Event, State,
//! Record, and Blob share only their causal ledgers; custody is selected for
//! Event/RouteEvent only. Blob ciphertext
//! chunks live in a paired, fixed depot whose durable markers remain inside the
//! same redb authority. Opaque IDs cannot collide with or promote into a semantic
//! or control namespace. Semantic mutation requires a live strong capability from
//! `aster-core`, while persisted decoded metadata is only structurally audited.
//! [`StoreLimits`] bound aggregate redb rows and charged logical payload bytes
//! across the accounted namespaces. Charged bytes are physical accounted bytes
//! plus the exact future retirement-growth reserve for active Blob operations.
//! Numbered Event client and sparse-result rows are separately bounded by
//! [`EventOperationLimits`]. Normal nodes refuse nonempty legacy Event publication
//! ledgers before repair or migration; inspection and writer fixtures remain
//! available for historical evidence. Both quotas remain part of deployment's
//! total logical state-allocation calculation. Selector/delivery/custody ledgers
//! have separate caps, while accepted-dot and causal-frontier aggregate
//! retirement remains an explicit open boundary. [`BlobDepotLimits`] separately
//! bound durable depot import/chunk rows and redb-marked chunk-file bytes, without
//! claiming a bound on untracked filesystem allocation. [`BlobLifecycleLimits`]
//! independently bound non-evictable physical-lineage and accepted-publication
//! replay fences plus publication lifecycle rows. Exact typed references keep
//! publication and pending-source ownership of depot variants distinct. A
//! persistent six-class scheduler performs row/file/byte-bounded fair discovery
//! and exact manifest-authorized reclamation of already-unreferenced staging and
//! completed variants. Charged physical accounting remains in force until
//! deletion finalization, and durable manifests resume safely after restart.
//! Blob admission may perform one bounded pressure-recovery attempt for the
//! exact rejected partition and strictly lower-priority work. Depot variants,
//! chunks, and bytes remain charged until manifest-backed physical deletion
//! finalizes; only then can depot pressure authorize the single retry.
//! Policy-invalidated live publications retire atomically with their operation
//! and delivery aliases; permanent fences remain, and the retained retirement
//! records expire after 45 days of accumulated conservative lower-bound age.
//! The selected Rust Blob API activates finite TTL and tagged retirement
//! delivery on top of this lifecycle state. CLI, RPC, Protobuf, FFI, public GC,
//! and route-only custody surfaces remain outside this crate's supported boundary.

#![forbid(unsafe_code)]

mod blob;
mod blob_subscription;
mod bridge_event;
mod custody;
#[allow(dead_code)] // Ledger codec/delta pieces become authoritative in Tasks 3-5.
mod event_operation;
mod numbered_event_operation;
mod record_subscription;
mod state_subscription;

pub use blob::*;
pub use blob_subscription::*;
pub use bridge_event::*;
pub use custody::*;
pub use event_operation::{
    EventOperationAuditProgress, EventOperationAuditState, EventOperationAuditStatus,
    EventOperationKey, EventOperationLimits, EventOperationStats, MAX_EVENT_OPERATION_ALIASES,
};
pub use numbered_event_operation::*;
pub use record_subscription::*;
pub use state_subscription::*;

use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use aster_mesh::engine::EnvelopeHeader;
use aster_mesh::{
    CausalStamp, ContentVerifiedEventEnvelope, ContentVerifiedRecordEnvelope,
    ContentVerifiedStateEnvelope, DataClass as SemanticDataClass, Dot, MAX_CAUSAL_CONTEXT_ENTRIES,
    NodeId, Priority, RouteVerifiedEventEnvelope, Scope, ScopeRekeyPublicationCapability,
    ScopeRekeyRecipient, Topic, VerifiedControlEnvelope, VerifiedControlKind,
    VerifiedControlPrincipal, VerifiedCustodyClaims, VersionVector,
};
use aster_profile::{InventorySnapshot, ItemId};
use redb::backends::FileBackend;
use redb::{
    Database, Durability, MultimapTableHandle, ReadableDatabase, ReadableTable,
    ReadableTableMetadata, TableDefinition, TableHandle,
};
use sha2::{Digest, Sha256};

const ITEMS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("aster.items.v1");
// These identifiers are the already-persisted v1 schema. Keep their bytes stable even
// though the public API now uses the more accurate "acceptance marker" vocabulary.
const ACCEPTANCE_MARKERS: TableDefinition<&[u8], u64> = TableDefinition::new("aster.effects.v1");
const METADATA: TableDefinition<&str, u64> = TableDefinition::new("aster.metadata.v1");
const LAST_ACCEPTANCE_MARKER: &str = "last_effect_marker";
const ITEM_COUNT: &str = "item_count";
const TOTAL_PAYLOAD_BYTES: &str = "total_payload_bytes";

// Event tables extend the same redb transaction authority without sharing a
// caller-controlled key namespace with legacy opaque ITEMS. EVENT_BYTES and
// EVENT_ACCEPTANCE_MARKERS use exact source-envelope SHA-256 transfer identity;
// the distinct semantic item identifier remains unique in SEMANTIC_ITEMS.
const EVENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("aster.semantic-events.v1");
const EVENT_BYTES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-event-bytes.v1");
const EVENT_ACCEPTANCE_MARKERS: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.semantic-event-markers.v1");
// Marker order is an inverse of EVENT_ACCEPTANCE_MARKERS. It exists only to
// bound application scans; neither direction confers cryptographic authority.
const EVENT_ACCEPTANCE_ORDER: TableDefinition<u64, &[u8]> =
    TableDefinition::new("aster.semantic-event-acceptance-order.v1");
const SEMANTIC_ITEMS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-items.v1");
const ACCEPTED_DOTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("aster.accepted-dots.v1");
const ACCEPTED_EVENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.accepted-events.v1");
const CAUSAL_FRONTIER: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.causal-frontier.v1");
// Allocation high-water: aborted uploads leave unused counters that must not be reissued.
const PUBLISHER_HIGH_WATER: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.publisher-high-water.v1");
const EVENT_HIGH_WATER: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.event-high-water.v1");
const EVENT_OPERATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.event-operations.v1");
const EVENT_OPERATION_WITNESSES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.event-operation-witnesses.v1");
// State exact representations and acceptance markers are intentionally disjoint
// from Event storage. The causal dot, publisher counter, and topic/scope
// frontier ledgers above remain shared across semantic classes.
const STATES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("aster.semantic-states.v1");
const STATE_BYTES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-state-bytes.v1");
const STATE_ACCEPTANCE_MARKERS: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.semantic-state-markers.v1");
// Marker order is the audited inverse used to construct complete bounded State
// subscription snapshots. Neither direction is cryptographic authority.
pub(crate) const STATE_ACCEPTANCE_ORDER: TableDefinition<u64, &[u8]> =
    TableDefinition::new("aster.semantic-state-acceptance-order.v1");
const STATE_SEMANTIC_ITEMS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-state-items.v1");
const STATE_GROUP_VERSIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-state-group-versions.v1");
const STATE_OPERATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.state-operations.v1");
// Record is a separately audited selected-store namespace. Its exact transfer,
// semantic, key-version, and idempotent-operation indexes never alias State,
// while its accepted dots and publisher/topic/scope causal ledgers are shared.
const RECORDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("aster.semantic-records.v1");
const RECORD_BYTES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-record-bytes.v1");
const RECORD_ACCEPTANCE_MARKERS: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.semantic-record-markers.v1");
// Marker order is the audited inverse used to construct complete bounded Record
// subscription snapshots. Neither direction is cryptographic authority.
pub(crate) const RECORD_ACCEPTANCE_ORDER: TableDefinition<u64, &[u8]> =
    TableDefinition::new("aster.semantic-record-acceptance-order.v1");
const RECORD_SEMANTIC_ITEMS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-record-items.v1");
const RECORD_GROUP_VERSIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-record-group-versions.v1");
const RECORD_OPERATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.record-operations.v1");
// Durable application selectors and pending at-least-once deliveries are a
// single schema group. A selector is intent, never content or route authority.
const EVENT_SUBSCRIPTIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-event-subscriptions.v1");
const EVENT_SUBSCRIPTION_PENDING: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-event-delivery-pending.v1");
const EVENT_DELIVERY_ACKNOWLEDGEMENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-event-delivery-acknowledgements.v1");
const ROUTE_CACHE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.route-event-cache.v1");
const ROUTE_CACHE_CLAIMS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.route-event-claims.v1");
const SEMANTIC_DOMAIN: TableDefinition<&str, &[u8]> =
    TableDefinition::new("aster.semantic-domain.v1");
// Durable local scheduling metadata. These rows are mission-bound, but they
// are neither semantic objects nor application-visible quota consumers.
const MUTABLE_TRANSFER_CURSORS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.mutable-transfer-cursors.v1");
const MUTABLE_TRANSFER_CURSOR_KEY_BYTES: usize = 34;
const MUTABLE_TRANSFER_CURSOR_VALUE_BYTES: usize = 32;
// Local receipt-free Event scheduling state. This is implementation metadata,
// never delivery evidence and never part of the protocol acceptance surface.
const EVENT_PAGE_ATTEMPT_CURSORS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.event-page-attempt-cursors.v1");
const EVENT_PAGE_ATTEMPT_CURSOR_KEY_BYTES: usize = 33;
const EVENT_PAGE_ATTEMPT_CURSOR_VALUE_BYTES: usize = 64;
const MISSION_AUTHORITY_ID: &str = "mission_authority_id";
// Security-profile policy is an additive, explicitly selected store binding.
// Legacy opens neither create nor require this table. The one retained record
// repeats the stable mission authority so a profile/generation high-water can
// never be detached from the mission domain that authenticated it.
const SECURITY_PROFILE_POLICY: TableDefinition<&str, &[u8]> =
    TableDefinition::new("aster.security-profile-policy.v1");
const SECURITY_PROFILE_POLICY_KEY: &str = "binding";
const SECURITY_PROFILE_POLICY_MAGIC: &[u8; 8] = b"ASTRSPB1";
const SECURITY_PROFILE_POLICY_BODY_BYTES: usize = 8 + 32 + 2 + 8;
const SECURITY_PROFILE_POLICY_RECORD_BYTES: usize = SECURITY_PROFILE_POLICY_BODY_BYTES + 32;
const SECURITY_PROFILE_POLICY_DIGEST_DOMAIN: &[u8] = b"aster/security-profile-policy-binding/v1";
const SEMANTIC_ITEM_COUNT: &str = "semantic_event_item_count";
const SEMANTIC_TOTAL_BYTES: &str = "semantic_event_total_bytes";
const LAST_SEMANTIC_ACCEPTANCE_MARKER: &str = "last_semantic_acceptance_marker";
const EVENT_OPERATION_COUNT: &str = "semantic_event_operation_count";
const EVENT_OPERATION_TOTAL_BYTES: &str = "semantic_event_operation_total_bytes";
// Selected Event/Route tombstone payload rows are counted by custody metadata.
// These two counters add only Event-operation rows that resolve to those
// durable tombstones, so the combined partition cannot consume Control reserve.
const EVENT_TOMBSTONE_OPERATION_COUNT: &str = "semantic_event_tombstone_operation_count";
const EVENT_TOMBSTONE_OPERATION_TOTAL_BYTES: &str =
    "semantic_event_tombstone_operation_total_bytes";
const STATE_ITEM_COUNT: &str = "semantic_state_item_count";
const STATE_TOTAL_BYTES: &str = "semantic_state_total_bytes";
const LAST_STATE_ACCEPTANCE_MARKER: &str = "last_semantic_state_acceptance_marker";
const STATE_OPERATION_COUNT: &str = "semantic_state_operation_count";
const STATE_OPERATION_TOTAL_BYTES: &str = "semantic_state_operation_total_bytes";
const RECORD_ITEM_COUNT: &str = "semantic_record_item_count";
const RECORD_TOTAL_BYTES: &str = "semantic_record_total_bytes";
const LAST_RECORD_ACCEPTANCE_MARKER: &str = "last_semantic_record_acceptance_marker";
const RECORD_OPERATION_COUNT: &str = "semantic_record_operation_count";
const RECORD_OPERATION_TOTAL_BYTES: &str = "semantic_record_operation_total_bytes";
const ROUTE_CACHE_ITEM_COUNT: &str = "route_event_cache_item_count";
const ROUTE_CACHE_TOTAL_BYTES: &str = "route_event_cache_total_bytes";
const EVENT_SUBSCRIPTION_COUNT: &str = "semantic_event_subscription_count";
const EVENT_PENDING_DELIVERY_COUNT: &str = "semantic_event_pending_delivery_count";
const EVENT_ACKNOWLEDGEMENT_COUNT: &str = "semantic_event_acknowledgement_count";
const EVENT_SELECTOR_REVISION: &str = "semantic_event_selector_revision";

// Mission controls use their own exact-transfer namespace. A control becomes
// applied only when one redb transaction moves it from CONTROL_PENDING into the
// contiguous CONTROL_APPLIED prefix and updates every effect index and the head.
// The returned suffix is therefore the sole selected-composition input to the
// provider's post-commit activation seam.
const CONTROL_RECORDS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.mission-controls.v1");
const CONTROL_BYTES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.mission-control-bytes.v1");
const CONTROL_SEQUENCE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("aster.mission-control-sequence.v1");
const CONTROL_PENDING: TableDefinition<u64, &[u8]> =
    TableDefinition::new("aster.mission-control-pending.v1");
const CONTROL_APPLIED: TableDefinition<u64, &[u8]> =
    TableDefinition::new("aster.mission-control-applied.v1");
const CONTROL_REVOCATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.mission-control-revocations.v1");
const CONTROL_SCOPE_EPOCHS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("aster.mission-control-scope-epochs.v1");
// Local reservation receipts are inserted atomically with the exact control;
// remote controls never acquire one. They prove the committed source control
// matched the optimistic chain head used before randomized sealing.
const CONTROL_RESERVATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.mission-control-reservations.v1");
// Local scope-rekey publications bind the operator's canonical non-secret
// intent to the exact applied control. Remote controls intentionally have no
// local publication intent and therefore cannot be mistaken for an exact CLI
// retry after a crash.
const CONTROL_PUBLICATION_INTENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.mission-control-publication-intents.v1");
const CONTROL_HEAD: TableDefinition<&str, &[u8]> =
    TableDefinition::new("aster.mission-control-head.v1");
const CONTROL_HEAD_KEY: &str = "head";
const CONTROL_REJECTED_SEQUENCE_FENCE: &str = "mission_control_rejected_sequence_fence";
const CONTROL_ITEM_COUNT: &str = "mission_control_item_count";
const CONTROL_TOTAL_BYTES: &str = "mission_control_total_bytes";
const CONTROL_PUBLICATION_INTENT_TOTAL_BYTES: &str =
    "mission_control_publication_intent_total_bytes";

// This table is deliberately absent from live historical stores. Once created,
// it must contain exactly one self-checking, mission-bound record. Every valid
// phase is terminal to normal Store opens; only ZeroizationStore may advance it.
const ZEROIZATION: TableDefinition<&str, &[u8]> = TableDefinition::new("aster.zeroization.v1");
const ZEROIZATION_STATE_KEY: &str = "state";
const ZEROIZATION_MAGIC: &[u8; 8] = b"ASTRZ001";
const ZEROIZATION_DIGEST_BYTES: usize = 32;
const ZEROIZATION_HEADER_BYTES: usize = 50;
/// Maximum nonsecret artifact descriptor bytes retained for one zeroization target.
pub const MAX_ZEROIZATION_DESCRIPTOR_BYTES: usize = 8 * 1024;
const MAX_ZEROIZATION_RECORD_BYTES: usize =
    ZEROIZATION_HEADER_BYTES + (2 * MAX_ZEROIZATION_DESCRIPTOR_BYTES) + ZEROIZATION_DIGEST_BYTES;

const EVENT_METADATA_VERSION: u8 = 1;
const EVENT_OPERATION_LEGACY_VERSION: u8 = 1;
const EVENT_OPERATION_VERSION: u8 = 2;
const EVENT_OPERATION_WITNESS_VERSION: u8 = 1;
const EVENT_PUBLICATION_INTENT_DOMAIN: &[u8] = b"aster/event-publication-intent/v2";
const STATE_METADATA_VERSION: u8 = 1;
const STATE_OPERATION_VERSION: u8 = 1;
const STATE_PUBLICATION_INTENT_DOMAIN: &[u8] = b"aster/state-publication-intent/v1";
const RECORD_METADATA_VERSION: u8 = 1;
const RECORD_OPERATION_VERSION: u8 = 1;
const RECORD_PUBLICATION_INTENT_DOMAIN: &[u8] = b"aster/record-publication-intent/v1";
const RECORD_RESOLUTION_INTENT_DOMAIN: &[u8] = b"aster/record-resolution-intent/v1";
const EVENT_SUBSCRIPTION_VERSION: u8 = 2;
const EVENT_PENDING_DELIVERY_VERSION: u8 = 1;
const EVENT_ACKNOWLEDGEMENT_VERSION: u8 = 1;
const EVENT_SUBSCRIPTION_ID_DOMAIN: &[u8] = b"aster/client-event-subscription-id/v2";
const LEGACY_CONTROL_METADATA_VERSION: u8 = 1;
const CONTROL_METADATA_VERSION: u8 = 2;
const CONTROL_RESERVATION_VERSION: u8 = 1;
const CONTROL_PUBLICATION_INTENT_VERSION: u8 = 1;
const CONTROL_EFFECT_INDEX_VERSION: u8 = 1;
const CONTROL_HEAD_VERSION: u8 = 1;
/// Maximum number of semantic Events returned by one cursor page.
pub const MAX_EVENT_PAGE: usize = 1_024;
/// Maximum byte length of one application operation key.
pub const MAX_EVENT_OPERATION_KEY_BYTES: usize = 256;
/// Maximum legacy Event operation rows accepted by store-open migration.
/// Current publication uses [`EventOperationLimits`].
pub const MAX_EVENT_OPERATIONS: u64 = 4_096;
/// Maximum legacy raw-key plus record bytes accepted by migration.
pub const MAX_EVENT_OPERATION_BYTES: u64 = 512 * 1024;
/// Maximum byte length of one selected-State application operation key.
pub const MAX_STATE_OPERATION_KEY_BYTES: usize = 256;
/// Maximum source-authenticated logical-key bytes for one selected State.
pub const MAX_STATE_LOGICAL_KEY_BYTES: usize = 4 * 1024;
/// Maximum retained versions freshly projected for one exact State key.
pub const MAX_STATE_VERSIONS_PER_KEY: usize = 1_024;
/// Maximum durable idempotent State operation mappings per store.
pub const MAX_STATE_OPERATIONS: u64 = 4_096;
/// Maximum aggregate key plus record bytes retained by State operation mappings.
pub const MAX_STATE_OPERATION_BYTES: u64 = 512 * 1024;
/// Maximum byte length of one selected-Record application operation key.
pub const MAX_RECORD_OPERATION_KEY_BYTES: usize = 256;
/// Maximum source-authenticated logical-key bytes for one selected Record.
pub const MAX_RECORD_LOGICAL_KEY_BYTES: usize = 4 * 1024;
/// Maximum retained versions freshly projected for one exact Record key.
pub const MAX_RECORD_VERSIONS_PER_KEY: usize = 1_024;
/// Maximum durable idempotent Record operation mappings per store.
pub const MAX_RECORD_OPERATIONS: u64 = 4_096;
/// Maximum aggregate key plus record bytes retained by Record operation mappings.
pub const MAX_RECORD_OPERATION_BYTES: u64 = 512 * 1024;
/// Maximum retained State or Record rows admitted per live semantic-v4 class.
///
/// Stopped history may use broader aggregate store limits. A running node
/// authenticates every retained network-profile row at startup, so this smaller
/// explicit bound keeps that gate finite and independently testable.
pub const MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS: u64 = 4_096;
/// Maximum exact retained State or Record bytes authenticated for one live class (16 MiB).
pub const MAX_MUTABLE_NETWORK_BYTES_PER_CLASS: u64 = 16 * 1024 * 1024;
/// Maximum configured mission peers represented by durable mutable-transfer cursors.
pub const MAX_MUTABLE_TRANSFER_CURSOR_PEERS: usize = 256;
/// Maximum durable mutable-transfer cursor rows across all three classes and local modes.
pub const MAX_MUTABLE_TRANSFER_CURSORS: usize = MAX_MUTABLE_TRANSFER_CURSOR_PEERS * 3 * 2;
/// Implementation-local peer bound for durable receipt-free Event attempt cursors.
///
/// This is a local allocation bound, not a wire limit or receiver rejection rule.
pub const MAX_EVENT_PAGE_ATTEMPT_CURSOR_PEERS: usize = 256;
/// Maximum local Event attempt cursor rows: one row per configured peer and priority.
pub const MAX_EVENT_PAGE_ATTEMPT_CURSORS: usize = MAX_EVENT_PAGE_ATTEMPT_CURSOR_PEERS * 4;
/// Maximum byte length of one durable Event subscription operation key.
pub const MAX_EVENT_SUBSCRIPTION_KEY_BYTES: usize = 256;
/// Maximum durable Consume plus Carry selectors in one mission-bound store.
pub const MAX_EVENT_SUBSCRIPTIONS: u64 = 256;
/// Maximum application deliveries returned by one Event poll.
pub const MAX_EVENT_POLL_DELIVERIES: usize = 128;
/// Maximum accepted or pending rows freshly verified by one Event poll.
pub const MAX_EVENT_SUBSCRIPTION_SCAN: usize = MAX_EVENT_PAGE;
/// Dedicated hard cap for unacknowledged Event deliveries across subscriptions.
pub const MAX_EVENT_PENDING_DELIVERIES: u64 = 262_144;
/// Hard cap for durable idempotent Event acknowledgement receipts.
pub const MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS: u64 = 262_144;
const MAX_LOGICAL_KEY_BYTES: usize = 4 * 1024;
/// Maximum route-verified, content-unopened source representations retained per store.
pub const MAX_ROUTE_CACHE_ITEMS: u64 = 1_024;
/// Maximum exact bytes retained in the route-only cache (8 MiB).
pub const MAX_ROUTE_CACHE_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum randomized route-only representations retained for one semantic claim.
pub const MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC: u64 = 4;
/// Maximum retained pending plus applied mission-control objects per store.
pub const MAX_CONTROL_ITEMS: u64 = 4_096;
/// Maximum exact controls plus canonical local publication-intent bytes retained per store.
pub const MAX_CONTROL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONTROL_INTENT_RECIPIENTS: usize = 128;
const MAX_CONTROL_INTENT_TOPICS_PER_RECIPIENT: usize = 128;

/// Default maximum number of accepted items in one store.
pub const DEFAULT_MAX_ITEMS: u64 = 10_000;
/// Default maximum charged logical payload bytes in one store (64 MiB).
///
/// Charged bytes equal physical accounted payload/source bytes plus the exact
/// future retirement-growth reserve for active Blob operations.
pub const DEFAULT_MAX_TOTAL_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Semantic class of one durable mutable-transfer scheduling cursor.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MutableTransferCursorClass {
    /// Selected mutable State transfers.
    State,
    /// Immutable Record-revision transfers.
    Record,
    /// Immutable selected Blob source transfers.
    Blob,
    /// Completed semantic-v9/profile-5 Blob stream publications.
    BlobStream,
}

impl MutableTransferCursorClass {
    const fn tag(self) -> u8 {
        match self {
            Self::State => 1,
            Self::Record => 2,
            Self::Blob => 3,
            Self::BlobStream => 4,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, StoreError> {
        match tag {
            1 => Ok(Self::State),
            2 => Ok(Self::Record),
            3 => Ok(Self::Blob),
            4 => Ok(Self::BlobStream),
            _ => Err(StoreError::MutableTransferCursorInvariant(
                "mutable-transfer cursor key has an invalid class tag",
            )),
        }
    }
}

/// Local scheduling mode of one durable mutable-transfer cursor.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MutableTransferCursorMode {
    /// Locally offer retained objects to the peer.
    OfferToPeer,
    /// Locally fetch missing objects from the peer.
    FetchFromPeer,
}

impl MutableTransferCursorMode {
    const fn tag(self) -> u8 {
        match self {
            Self::OfferToPeer => 1,
            Self::FetchFromPeer => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, StoreError> {
        match tag {
            1 => Ok(Self::OfferToPeer),
            2 => Ok(Self::FetchFromPeer),
            _ => Err(StoreError::MutableTransferCursorInvariant(
                "mutable-transfer cursor key has an invalid local-mode tag",
            )),
        }
    }
}

/// Durable local position for one peer and one Event priority tier.
///
/// The generations scope the position to the exact authenticated receiver
/// selector and local emission policy used to construct the attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventPageAttemptCursor {
    last_attempted: [u8; 32],
    acceptance_order: u64,
    attempt_sequence: u64,
    selector_generation: u64,
    emission_generation: u64,
}

impl EventPageAttemptCursor {
    pub const fn new(
        last_attempted: [u8; 32],
        acceptance_order: u64,
        attempt_sequence: u64,
        selector_generation: u64,
        emission_generation: u64,
    ) -> Self {
        Self {
            last_attempted,
            acceptance_order,
            attempt_sequence,
            selector_generation,
            emission_generation,
        }
    }

    pub const fn last_attempted(self) -> [u8; 32] {
        self.last_attempted
    }
    pub const fn acceptance_order(self) -> u64 {
        self.acceptance_order
    }
    pub const fn attempt_sequence(self) -> u64 {
        self.attempt_sequence
    }
    pub const fn selector_generation(self) -> u64 {
        self.selector_generation
    }
    pub const fn emission_generation(self) -> u64 {
        self.emission_generation
    }
}

/// One member of an atomic Event-page attempt cursor update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventPageAttemptCursorUpdate {
    priority: Priority,
    expected: Option<EventPageAttemptCursor>,
    new: EventPageAttemptCursor,
}

impl EventPageAttemptCursorUpdate {
    pub const fn new(
        priority: Priority,
        expected: Option<EventPageAttemptCursor>,
        new: EventPageAttemptCursor,
    ) -> Self {
        Self {
            priority,
            expected,
            new,
        }
    }
}

/// Validated durable admission limits for one store.
///
/// Both limits count aggregate legacy opaque rows, accepted exact source-sealed
/// Event, State, Record, and signed Blob representations, durable State, Record,
/// Blob, and not-yet-migrated legacy Event operation mappings, route-only cache
/// entries, exact controls, canonical local control-publication intents, and
/// opaque selected Event bridge authorizations, deduplicated sources, wrappers,
/// and route metadata. The byte limit charges physical accounted payload and
/// source bytes plus the exact future retirement-growth reserve for each active
/// Blob operation; [`BlobStoreStats::operation_bytes`] remains physical.
/// Permanent schema-v3 Event operations are governed by
/// [`EventOperationLimits`] instead, but remain part of deployment's total state
/// allocation. Physical Blob-depot files are governed by [`BlobDepotLimits`]
/// instead of being double-counted here. Unmarked or hostile untracked filesystem
/// allocation and filesystem/redb overhead remain outside these logical
/// admission claims.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreLimits {
    max_items: u64,
    max_total_payload_bytes: u64,
}

impl StoreLimits {
    /// Constructs nonzero store admission limits.
    pub const fn new(
        max_items: u64,
        max_total_payload_bytes: u64,
    ) -> Result<Self, StoreLimitsError> {
        if max_items == 0 {
            return Err(StoreLimitsError::ZeroMaxItems);
        }
        if max_total_payload_bytes == 0 {
            return Err(StoreLimitsError::ZeroMaxTotalPayloadBytes);
        }
        Ok(Self {
            max_items,
            max_total_payload_bytes,
        })
    }

    /// Returns the maximum accepted-item count.
    pub const fn max_items(self) -> u64 {
        self.max_items
    }

    /// Returns the maximum charged logical payload bytes.
    ///
    /// This includes physical accounted payload/source bytes plus the exact
    /// future retirement-growth reserve for active Blob operations.
    pub const fn max_total_payload_bytes(self) -> u64 {
        self.max_total_payload_bytes
    }
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_items: DEFAULT_MAX_ITEMS,
            max_total_payload_bytes: DEFAULT_MAX_TOTAL_PAYLOAD_BYTES,
        }
    }
}

/// Invalid store-limit configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreLimitsError {
    /// At least one item must be admissible.
    ZeroMaxItems,
    /// At least one opaque payload byte must be admissible.
    ZeroMaxTotalPayloadBytes,
}

impl fmt::Display for StoreLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMaxItems => formatter.write_str("maximum item count must be nonzero"),
            Self::ZeroMaxTotalPayloadBytes => {
                formatter.write_str("maximum total payload bytes must be nonzero")
            }
        }
    }
}

impl Error for StoreLimitsError {}

/// The result of atomically accepting an item and recording its acceptance marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    /// The identifier and bytes were new and committed with this marker.
    Inserted { acceptance_marker: u64 },
    /// The same identifier and exact bytes were already committed.
    Duplicate { acceptance_marker: u64 },
}

impl ApplyOutcome {
    /// Returns the durable marker associated with the item.
    pub const fn acceptance_marker(self) -> u64 {
        match self {
            Self::Inserted { acceptance_marker } | Self::Duplicate { acceptance_marker } => {
                acceptance_marker
            }
        }
    }

    /// Returns whether this call inserted a new durable item.
    pub const fn inserted(self) -> bool {
        matches!(self, Self::Inserted { .. })
    }
}

/// Exact SHA-256 identity of one stable source-sealed transfer representation.
///
/// This is deliberately distinct from both [`EventSemanticId`] and the selected
/// profile's generic [`ItemId`]. The explicit conversion method is the only
/// place an Event transfer key enters the current reconciliation adapter.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventTransferId([u8; 32]);

impl EventTransferId {
    /// Constructs an exact transfer identifier from complete digest bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the exact transfer identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Explicitly adapts this exact transfer key into the current reconciliation key type.
    pub const fn reconciliation_item_id(self) -> ItemId {
        ItemId::new(self.0)
    }

    /// Explicitly adapts a received reconciliation key back into an Event transfer key.
    pub const fn from_reconciliation_item_id(id: ItemId) -> Self {
        Self(*id.as_bytes())
    }
}

/// Source-authenticated semantic identity of an Event independent of route sealing randomness.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventSemanticId([u8; 32]);

impl EventSemanticId {
    /// Constructs an authenticated semantic identifier from complete bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the exact semantic identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Exact SHA-256 identity of one stable source-sealed State representation.
///
/// The explicit conversion methods are the only places a State transfer key
/// enters or leaves the class-specific reconciliation adapter.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StateTransferId([u8; 32]);

impl StateTransferId {
    /// Constructs an exact State transfer identifier from complete digest bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the exact State transfer identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Adapts this exact key into the State reconciliation lane.
    pub const fn reconciliation_item_id(self) -> ItemId {
        ItemId::new(self.0)
    }

    /// Adapts a State-lane reconciliation key back into an exact transfer key.
    pub const fn from_reconciliation_item_id(id: ItemId) -> Self {
        Self(*id.as_bytes())
    }
}

/// Source-authenticated semantic identity of a State version.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StateSemanticId([u8; 32]);

impl StateSemanticId {
    /// Constructs a semantic State identifier from complete bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Constructs a semantic State identifier from complete durable bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the semantic State identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Exact SHA-256 identity of one stable source-sealed Record representation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RecordTransferId([u8; 32]);

impl RecordTransferId {
    /// Constructs an exact Record transfer identifier from complete digest bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the exact Record transfer identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Adapts this exact key into the Record reconciliation lane.
    pub const fn reconciliation_item_id(self) -> ItemId {
        ItemId::new(self.0)
    }

    /// Adapts a Record-lane reconciliation key back into an exact transfer key.
    pub const fn from_reconciliation_item_id(id: ItemId) -> Self {
        Self(*id.as_bytes())
    }
}

/// Source-authenticated semantic identity of one immutable Record revision.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RecordSemanticId([u8; 32]);

impl RecordSemanticId {
    /// Constructs a semantic Record identifier from complete bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the semantic Record identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Exact SHA-256 identity of one stable source-sealed mission control.
///
/// This type is deliberately distinct from [`EventTransferId`] even though
/// both currently use SHA-256. Callers must retain the authenticated object
/// class alongside the digest when composing a shared reconciliation lane.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ControlTransferId([u8; 32]);

impl ControlTransferId {
    /// Constructs an exact control transfer identifier from complete digest bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the exact transfer identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Explicitly adapts this control transfer key to the current reconciliation key.
    pub const fn reconciliation_item_id(self) -> ItemId {
        ItemId::new(self.0)
    }

    /// Explicitly adapts a reconciliation key back into a control transfer key.
    pub const fn from_reconciliation_item_id(id: ItemId) -> Self {
        Self(*id.as_bytes())
    }
}

/// Exact durable control policy observed by a mission-bound store snapshot.
///
/// Fields are private so application code cannot manufacture a token. The
/// token is reusable only while the durable head remains exact and there are
/// no pending control-chain links. A database transaction always rechecks it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlPolicySnapshot {
    authority: NodeId,
    head: Option<(u64, ControlTransferId)>,
}

impl ControlPolicySnapshot {
    /// Stable mission authority whose policy was captured.
    pub const fn authority(&self) -> NodeId {
        self.authority
    }

    /// Exact applied control head, absent only before the first control.
    pub const fn head(&self) -> Option<(u64, ControlTransferId)> {
        self.head
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ScopeRekeyRecipientIntent {
    node: NodeId,
    route_access: bool,
    readable_topics: Vec<Topic>,
}

/// Canonical non-secret operator intent for one local scope-rekey publication.
///
/// This binds authority/signer, scope/epoch, the exact signed public registry
/// artifact and provider-authenticated generation, and sorted recipient access
/// modes. It contains no key material. The intent becomes authoritative only
/// when atomically paired with an applied, source-authenticated control.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeRekeyPublicationIntent {
    authority: NodeId,
    signer: NodeId,
    scope: Scope,
    epoch: u64,
    registry_identity: [u8; 32],
    registry_generation: u64,
    recipients: Vec<ScopeRekeyRecipientIntent>,
}

impl ScopeRekeyPublicationIntent {
    /// Canonicalizes a provider-authenticated rekey request for durable retry matching.
    ///
    /// `registry_generation` must be the generation returned by the provider
    /// while authenticating `signed_public_registry` for the same sealing call.
    pub fn new(
        principal: VerifiedControlPrincipal,
        signed_public_registry: &[u8],
        registry_generation: u64,
        scope: Scope,
        epoch: u64,
        recipients: &[ScopeRekeyRecipient],
    ) -> Result<Self, StoreError> {
        if signed_public_registry.is_empty()
            || registry_generation == 0
            || epoch == 0
            || recipients.is_empty()
            || recipients.len() > MAX_CONTROL_INTENT_RECIPIENTS
        {
            return Err(StoreError::InvalidControlPublicationIntent);
        }
        let mut recipients = recipients
            .iter()
            .map(|recipient| ScopeRekeyRecipientIntent {
                node: recipient.node(),
                route_access: recipient.has_route_access(),
                readable_topics: recipient.readable_topics().to_vec(),
            })
            .collect::<Vec<_>>();
        recipients.sort_by_key(|recipient| recipient.node);
        if recipients
            .windows(2)
            .any(|pair| pair[0].node == pair[1].node)
            || recipients.iter().any(|recipient| {
                (!recipient.route_access && recipient.readable_topics.is_empty())
                    || recipient.readable_topics.len() > MAX_CONTROL_INTENT_TOPICS_PER_RECIPIENT
                    || recipient
                        .readable_topics
                        .windows(2)
                        .any(|pair| pair[0] >= pair[1])
            })
        {
            return Err(StoreError::InvalidControlPublicationIntent);
        }
        Ok(Self {
            authority: principal.authority(),
            signer: principal.signer(),
            scope,
            epoch,
            registry_identity: Sha256::digest(signed_public_registry).into(),
            registry_generation,
            recipients,
        })
    }

    pub const fn authority(&self) -> NodeId {
        self.authority
    }

    pub const fn signer(&self) -> NodeId {
        self.signer
    }

    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn registry_identity(&self) -> &[u8; 32] {
        &self.registry_identity
    }

    pub const fn registry_generation(&self) -> u64 {
        self.registry_generation
    }

    pub fn recipient_count(&self) -> usize {
        self.recipients.len()
    }

    /// Canonical recipient identities bound to this durable operator intent.
    pub fn recipient_nodes(&self) -> impl ExactSizeIterator<Item = NodeId> + '_ {
        self.recipients.iter().map(|recipient| recipient.node)
    }
}

/// Optimistic local mission-control reservation captured before randomized sealing.
///
/// Commit rechecks the durable head in the same transaction that stores and
/// applies the control. A racing publisher receives [`StoreError::ControlReservationChanged`]
/// and must reserve and seal again.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlReservation {
    authority: NodeId,
    signer: NodeId,
    previous_sequence: u64,
    sequence: u64,
    previous_control: Option<ControlTransferId>,
}

impl ControlReservation {
    /// Stable mission authority namespace.
    pub const fn authority(&self) -> NodeId {
        self.authority
    }

    /// Delegated control signer selected by the local provider.
    pub const fn signer(&self) -> NodeId {
        self.signer
    }

    /// Previously applied durable chain sequence.
    pub const fn previous_sequence(&self) -> u64 {
        self.previous_sequence
    }

    /// Reserved nonzero next chain sequence.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Exact currently applied predecessor, absent only for sequence one.
    pub const fn previous_control(&self) -> Option<ControlTransferId> {
        self.previous_control
    }
}

/// Authenticated durable effect retained with an exact mission-control transfer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoredControlEffect {
    /// Revokes one principal at a strictly increasing generation.
    Revocation { subject: NodeId, generation: u64 },
    /// Activates a strictly increasing epoch for one scope.
    ScopeEpoch { scope: Scope, epoch: u64 },
}

/// Durable source-authenticated mission control.
///
/// Reloading this value is not a live cryptographic capability. Runtime must
/// freshly call `aster-core` verification, compare every claim and the exact
/// bytes, and only prepare provider activation for ordered applied rows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredControl {
    /// Exact SHA-256 transfer identity.
    pub transfer_id: ControlTransferId,
    /// Stable mission authority.
    pub authority: NodeId,
    /// Delegated source signer authenticated by the provider.
    pub signer: NodeId,
    /// Nonzero stable-authority chain position.
    pub sequence: u64,
    /// Exact predecessor transfer identity.
    pub previous_control: Option<ControlTransferId>,
    /// Authenticated effect.
    pub effect: StoredControlEffect,
    /// Canonical recipient identities authenticated from an exact fresh-rekey wire envelope.
    ///
    /// `None` is valid only for revocations and legacy scope-epoch controls that did not
    /// carry recipient packages. Fresh rekeys always persist a nonempty list.
    pub scope_rekey_recipients: Option<Vec<NodeId>>,
    /// Whether the recipient field was authenticated and persisted in the current format.
    ///
    /// A false value is a bounded migration token for a metadata-v1 scope row. Such rows
    /// cannot participate in control mutation until exact bytes are freshly verified and
    /// transactionally backfilled.
    pub scope_rekey_recipient_metadata_authenticated: bool,
    /// Exact source-sealed bytes.
    pub sealed: Vec<u8>,
    /// Whether this row belongs to the durable contiguous applied prefix.
    pub applied: bool,
}

impl StoredControl {
    /// Mission controls are always scheduled at Flash priority.
    pub const fn priority(&self) -> Priority {
        Priority::Flash
    }

    /// Returns the authenticated core control kind without deriving it from bytes.
    pub const fn kind(&self) -> VerifiedControlKind {
        match self.effect {
            StoredControlEffect::Revocation { .. } => VerifiedControlKind::Revocation,
            StoredControlEffect::ScopeEpoch { .. } => VerifiedControlKind::ScopeEpoch,
        }
    }

    /// Returns whether this exact applied control revokes `node`.
    pub fn revokes(&self, node: NodeId) -> bool {
        matches!(&self.effect, StoredControlEffect::Revocation { subject, .. } if *subject == node)
    }
}

/// Exact reason an authenticated control input was rejected from durable state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlRejectionReason {
    /// The stable mission authority had already been durably revoked.
    AuthorityRevoked(NodeId),
    /// The delegated signer had already been durably revoked.
    SignerRevoked(NodeId),
    /// A recipient authenticated from the fresh-rekey wire envelope was already revoked.
    ScopeRekeyRecipientRevoked(NodeId),
    /// An earlier rejected exact link invalidated this control's predecessor.
    InvalidatedPredecessor(ControlTransferId),
    /// The authenticated link did not name the exact applied predecessor.
    PredecessorMismatch,
    /// The authenticated effect rolled back an already applied generation or epoch.
    EffectRollback,
    /// A legacy scope epoch omitted recipient evidence after revocation began.
    LegacyRecipientSetUnavailable,
    /// A prior rejection fences out descendants above this missing sequence.
    RejectedSequenceFence(u64),
}

impl ControlRejectionReason {
    /// Returns the durably revoked principal, when revocation caused rejection directly.
    pub const fn revoked_principal(self) -> Option<NodeId> {
        match self {
            Self::AuthorityRevoked(principal)
            | Self::SignerRevoked(principal)
            | Self::ScopeRekeyRecipientRevoked(principal) => Some(principal),
            Self::InvalidatedPredecessor(_)
            | Self::PredecessorMismatch
            | Self::EffectRollback
            | Self::LegacyRecipientSetUnavailable
            | Self::RejectedSequenceFence(_) => None,
        }
    }
}

/// Authenticated input removed because its authority, signer, or exact
/// predecessor became invalid after a committed revocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RejectedControl {
    pub transfer_id: ControlTransferId,
    pub signer: NodeId,
    pub reason: ControlRejectionReason,
}

/// Result of atomically storing a mission control and advancing any now-contiguous prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlOutcome {
    /// Exact input was already retained and no new chain link became applied.
    Duplicate { transfer_id: ControlTransferId },
    /// Exact input is durable but remains outside the contiguous applied prefix.
    Pending { transfer_id: ControlTransferId },
    /// Input was not retained because its authenticated principal was revoked.
    Rejected {
        transfer_id: ControlTransferId,
        signer: NodeId,
        reason: ControlRejectionReason,
        rejected: Vec<RejectedControl>,
    },
    /// This transaction durably committed an exact ordered activation suffix.
    ///
    /// Only entries in `activated` may cross the core post-commit activation
    /// boundary. `rejected` can include the input itself even while an unrelated
    /// pending prefix becomes applied in this same transaction.
    Applied {
        transfer_id: ControlTransferId,
        activated: Vec<StoredControl>,
        rejected: Vec<RejectedControl>,
    },
}

impl ControlOutcome {
    /// Ordered exact durable suffix eligible for fresh verification and provider activation.
    pub fn activated(&self) -> &[StoredControl] {
        match self {
            Self::Applied { activated, .. } => activated,
            Self::Duplicate { .. } | Self::Pending { .. } | Self::Rejected { .. } => &[],
        }
    }

    /// Returns the authenticated input rejected by this operation, including
    /// the case where another prefix became applied in the same transaction.
    pub fn rejected_input(&self) -> Option<RejectedControl> {
        match self {
            Self::Rejected {
                transfer_id,
                signer,
                reason,
                ..
            } => Some(RejectedControl {
                transfer_id: *transfer_id,
                signer: *signer,
                reason: *reason,
            }),
            Self::Applied {
                transfer_id,
                rejected,
                ..
            } => rejected
                .iter()
                .find(|control| control.transfer_id == *transfer_id)
                .copied(),
            Self::Duplicate { .. } | Self::Pending { .. } => None,
        }
    }
}

/// Canonically ordered exact mission-control identities for reconciliation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ControlInventory(Vec<ControlTransferId>);

impl ControlInventory {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &ControlTransferId> {
        self.0.iter()
    }

    pub fn reconciliation_snapshot(&self) -> InventorySnapshot {
        InventorySnapshot::new(
            self.0
                .iter()
                .copied()
                .map(ControlTransferId::reconciliation_item_id),
        )
    }
}

/// Canonical public-request identity for one idempotent Event publication.
///
/// Reservation dots, causal context, Event sequence, and key epoch are
/// deliberately excluded.  The authenticated application fields and plaintext
/// digest remain stable when an exact request is resealed after a crash or
/// rekey, while changed intent cannot reuse the operation key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventPublicationSpec {
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    priority: Priority,
    logical_key: Vec<u8>,
    tombstone: bool,
    ttl_ms: Option<u64>,
}

impl EventPublicationSpec {
    /// Constructs the stable non-payload fields of an Event request.
    pub fn new(
        publisher: NodeId,
        topic: Topic,
        scope: Scope,
        priority: Priority,
        logical_key: Vec<u8>,
        tombstone: bool,
        ttl_ms: Option<u64>,
    ) -> Result<Self, StoreError> {
        if logical_key.len() > MAX_LOGICAL_KEY_BYTES {
            return Err(StoreError::InvalidSemanticEvent(
                "logical key exceeds 4096 bytes",
            ));
        }
        Ok(Self {
            publisher,
            topic,
            scope,
            priority,
            logical_key,
            tombstone,
            ttl_ms,
        })
    }
}

/// Canonical request plus exact plaintext digest for one idempotent Event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventPublicationIntent {
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    priority: Priority,
    logical_key: Vec<u8>,
    content_len: u64,
    payload_digest: [u8; 32],
    tombstone: bool,
    ttl_ms: Option<u64>,
}

impl EventPublicationIntent {
    /// Constructs one bounded canonical Event request from its exact plaintext.
    pub fn new(spec: EventPublicationSpec, payload: &[u8]) -> Result<Self, StoreError> {
        if spec.tombstone && !payload.is_empty() {
            return Err(StoreError::InvalidSemanticEvent(
                "Event tombstone payload must be empty",
            ));
        }
        let content_len =
            u64::try_from(payload.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        Ok(Self {
            publisher: spec.publisher,
            topic: spec.topic,
            scope: spec.scope,
            priority: spec.priority,
            logical_key: spec.logical_key,
            content_len,
            payload_digest: Sha256::digest(payload).into(),
            tombstone: spec.tombstone,
            ttl_ms: spec.ttl_ms,
        })
    }

    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    pub const fn priority(&self) -> Priority {
        self.priority
    }

    pub fn logical_key(&self) -> &[u8] {
        &self.logical_key
    }

    pub const fn content_len(&self) -> u64 {
        self.content_len
    }

    pub const fn tombstone(&self) -> bool {
        self.tombstone
    }

    pub const fn ttl_ms(&self) -> Option<u64> {
        self.ttl_ms
    }

    fn matches_payload(&self, payload: &[u8]) -> bool {
        u64::try_from(payload.len()) == Ok(self.content_len)
            && <[u8; 32]>::from(Sha256::digest(payload)) == self.payload_digest
    }
}

/// Historical opaque-key writer fixture; unavailable in normal store builds.
/// Exact borrowed inputs for one atomic idempotent Event commit.
#[cfg(any(test, feature = "test-utils"))]
pub struct EventOperationRequest<'a> {
    operation: &'a EventOperationKey,
    intent: &'a EventPublicationIntent,
    payload: &'a [u8],
    predecessor: Option<EventSemanticId>,
}

/// Exact borrowed inputs for one atomic numbered Event commit.
pub struct NumberedEventOperationRequest<'a> {
    client: &'a EventClientId,
    session: EventPublicationSession,
    sequence: EventOperationSequence,
    predecessor: Option<EventSemanticId>,
    intent: &'a EventPublicationIntent,
    payload: &'a [u8],
}

impl<'a> NumberedEventOperationRequest<'a> {
    pub fn new(
        client: &'a EventClientId,
        session: EventPublicationSession,
        sequence: EventOperationSequence,
        predecessor: Option<EventSemanticId>,
        intent: &'a EventPublicationIntent,
        payload: &'a [u8],
    ) -> Result<Self, StoreError> {
        if !intent.matches_payload(payload) {
            return Err(NumberedEventOperationError::IntentConflict.into());
        }
        Ok(Self {
            client,
            session,
            sequence,
            predecessor,
            intent,
            payload,
        })
    }
}

/// Exact policy generation and monotonic checkpoint for one local finite Event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalCustodyCheckpoint {
    policy_revision: CustodyPolicyRevision,
    sample: aster_mesh::CustodySample,
}

impl LocalCustodyCheckpoint {
    pub const fn new(
        policy_revision: CustodyPolicyRevision,
        sample: aster_mesh::CustodySample,
    ) -> Self {
        Self {
            policy_revision,
            sample,
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl<'a> EventOperationRequest<'a> {
    /// Binds an operation key, stable intent, exact plaintext, and optional
    /// authenticated reaction predecessor.
    pub fn new(
        operation: &'a EventOperationKey,
        intent: &'a EventPublicationIntent,
        payload: &'a [u8],
        predecessor: Option<EventSemanticId>,
    ) -> Result<Self, StoreError> {
        if !intent.matches_payload(payload) {
            return Err(StoreError::EventOperationConflict);
        }
        Ok(Self {
            operation,
            intent,
            payload,
            predecessor,
        })
    }

    pub const fn operation(&self) -> &EventOperationKey {
        self.operation
    }

    pub const fn intent(&self) -> &EventPublicationIntent {
        self.intent
    }

    pub const fn payload(&self) -> &[u8] {
        self.payload
    }

    pub const fn predecessor(&self) -> Option<EventSemanticId> {
        self.predecessor
    }
}

/// Bounded application idempotency key for one local State publication.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StateOperationKey(Vec<u8>);

impl StateOperationKey {
    /// Validates a nonempty bounded operation key.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, StoreError> {
        let bytes = bytes.into();
        if bytes.is_empty() || bytes.len() > MAX_STATE_OPERATION_KEY_BYTES {
            return Err(StoreError::InvalidStateOperationKey {
                length: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// Returns the exact durable key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Canonical public-request identity for one idempotent State publication.
///
/// The digest intentionally excludes reservation counters, causal context, and
/// key epoch. An exact retry after a crash or rekey therefore resolves the
/// original committed result, while any change to application-visible request
/// fields fails closed as an operation conflict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatePublicationIntent {
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    priority: Priority,
    logical_key: Vec<u8>,
    content_len: u64,
    payload_digest: [u8; 32],
    tombstone: bool,
    digest: [u8; 32],
}

impl StatePublicationIntent {
    /// Constructs and hashes one canonical State request.
    pub fn new(
        publisher: NodeId,
        topic: Topic,
        scope: Scope,
        priority: Priority,
        logical_key: Vec<u8>,
        payload: &[u8],
        tombstone: bool,
    ) -> Result<Self, StoreError> {
        if logical_key.is_empty() || logical_key.len() > MAX_STATE_LOGICAL_KEY_BYTES {
            return Err(StoreError::InvalidSemanticState(
                "logical key length is outside 1..=4096 bytes",
            ));
        }
        if tombstone && !payload.is_empty() {
            return Err(StoreError::InvalidSemanticState(
                "State tombstone payload must be empty",
            ));
        }
        let content_len =
            u64::try_from(payload.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let payload_digest = Sha256::digest(payload).into();
        let mut intent = Self {
            publisher,
            topic,
            scope,
            priority,
            logical_key,
            content_len,
            payload_digest,
            tombstone,
            digest: [0; 32],
        };
        intent.digest = state_publication_intent_digest(&intent)?;
        Ok(intent)
    }

    /// Returns the authenticated publisher bound into this request identity.
    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    pub const fn priority(&self) -> Priority {
        self.priority
    }

    pub fn logical_key(&self) -> &[u8] {
        &self.logical_key
    }

    pub const fn content_len(&self) -> u64 {
        self.content_len
    }

    pub const fn tombstone(&self) -> bool {
        self.tombstone
    }

    fn digest(&self) -> [u8; 32] {
        self.digest
    }

    fn matches_payload(&self, payload: &[u8]) -> bool {
        u64::try_from(payload.len()) == Ok(self.content_len)
            && <[u8; 32]>::from(Sha256::digest(payload)) == self.payload_digest
    }
}

/// Exact borrowed inputs for one atomic idempotent State commit.
pub struct StateOperationRequest<'a> {
    operation: &'a StateOperationKey,
    intent: &'a StatePublicationIntent,
    payload: &'a [u8],
}

impl<'a> StateOperationRequest<'a> {
    /// Binds an operation key to one canonical intent and exact plaintext.
    pub fn new(
        operation: &'a StateOperationKey,
        intent: &'a StatePublicationIntent,
        payload: &'a [u8],
    ) -> Result<Self, StoreError> {
        if !intent.matches_payload(payload) {
            return Err(StoreError::StateOperationConflict);
        }
        Ok(Self {
            operation,
            intent,
            payload,
        })
    }

    /// Returns the durable operation key.
    pub const fn operation(&self) -> &StateOperationKey {
        self.operation
    }

    /// Returns the canonical public-request intent.
    pub const fn intent(&self) -> &StatePublicationIntent {
        self.intent
    }

    /// Returns the exact plaintext authenticated by the strong State capability.
    pub const fn payload(&self) -> &[u8] {
        self.payload
    }
}

/// Bounded application idempotency key for one local Record publication.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RecordOperationKey(Vec<u8>);

impl RecordOperationKey {
    /// Validates a nonempty bounded operation key.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, StoreError> {
        let bytes = bytes.into();
        if bytes.is_empty() || bytes.len() > MAX_RECORD_OPERATION_KEY_BYTES {
            return Err(StoreError::InvalidRecordOperationKey {
                length: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// Returns the exact durable key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Canonical public-request identity for one idempotent Record publication.
///
/// Reservation counters, causal context, and key epoch are excluded so an
/// authorized retry after crash or rekey resolves its exact committed result.
/// Publisher, selector, priority, logical key, payload digest, and tombstone
/// intent are bound, so a key cannot be replayed for another public request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordPublicationIntent {
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    priority: Priority,
    logical_key: Vec<u8>,
    content_len: u64,
    payload_digest: [u8; 32],
    tombstone: bool,
    digest: [u8; 32],
}

impl RecordPublicationIntent {
    /// Constructs and hashes one canonical Record request.
    pub fn new(
        publisher: NodeId,
        topic: Topic,
        scope: Scope,
        priority: Priority,
        logical_key: Vec<u8>,
        payload: &[u8],
        tombstone: bool,
    ) -> Result<Self, StoreError> {
        validate_record_logical_key(&logical_key)?;
        if tombstone && !payload.is_empty() {
            return Err(StoreError::InvalidSemanticRecord(
                "Record tombstone payload must be empty",
            ));
        }
        let content_len =
            u64::try_from(payload.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let payload_digest = Sha256::digest(payload).into();
        let mut intent = Self {
            publisher,
            topic,
            scope,
            priority,
            logical_key,
            content_len,
            payload_digest,
            tombstone,
            digest: [0; 32],
        };
        intent.digest = record_publication_intent_digest(&intent)?;
        Ok(intent)
    }

    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    pub const fn priority(&self) -> Priority {
        self.priority
    }

    pub fn logical_key(&self) -> &[u8] {
        &self.logical_key
    }

    pub const fn content_len(&self) -> u64 {
        self.content_len
    }

    pub const fn tombstone(&self) -> bool {
        self.tombstone
    }

    fn digest(&self) -> [u8; 32] {
        self.digest
    }

    fn matches_payload(&self, payload: &[u8]) -> bool {
        u64::try_from(payload.len()) == Ok(self.content_len)
            && <[u8; 32]>::from(Sha256::digest(payload)) == self.payload_digest
    }
}

/// Exact borrowed inputs for one atomic idempotent Record commit.
pub struct RecordOperationRequest<'a> {
    operation: &'a RecordOperationKey,
    intent: &'a RecordPublicationIntent,
    payload: &'a [u8],
}

impl<'a> RecordOperationRequest<'a> {
    /// Binds an operation key to one canonical intent and exact plaintext.
    pub fn new(
        operation: &'a RecordOperationKey,
        intent: &'a RecordPublicationIntent,
        payload: &'a [u8],
    ) -> Result<Self, StoreError> {
        if !intent.matches_payload(payload) {
            return Err(StoreError::RecordOperationConflict);
        }
        Ok(Self {
            operation,
            intent,
            payload,
        })
    }

    pub const fn operation(&self) -> &RecordOperationKey {
        self.operation
    }

    pub const fn intent(&self) -> &RecordPublicationIntent {
        self.intent
    }

    pub const fn payload(&self) -> &[u8] {
        self.payload
    }
}

/// One explicit user-authorized conflict resolution bound to an exact head plan.
///
/// The store never runs arbitrary merge code. The application computes bytes,
/// signs a normal Record revision, and presents the complete freshly verified
/// projection that it intends to supersede. Commit atomically rechecks that plan.
pub struct RecordResolutionRequest<'a> {
    publication: &'a RecordOperationRequest<'a>,
    plan: &'a RecordProjectionPlan,
}

impl<'a> RecordResolutionRequest<'a> {
    pub fn new(
        publication: &'a RecordOperationRequest<'a>,
        plan: &'a RecordProjectionPlan,
    ) -> Result<Self, StoreError> {
        if publication.intent.topic() != plan.topic()
            || publication.intent.scope() != plan.scope()
            || publication.intent.logical_key() != plan.logical_key()
        {
            return Err(StoreError::RecordOperationConflict);
        }
        Ok(Self { publication, plan })
    }

    pub const fn publication(&self) -> &RecordOperationRequest<'a> {
        self.publication
    }

    pub const fn plan(&self) -> &RecordProjectionPlan {
        self.plan
    }

    fn operation_digest(&self) -> Result<[u8; 32], StoreError> {
        let heads = self.plan.heads().collect::<Vec<_>>();
        if heads.len() < 2 {
            return Err(StoreError::RecordConflictRequiresResolution);
        }
        let head_count =
            u32::try_from(heads.len()).map_err(|_| StoreError::RecordProjectionLimitExceeded {
                current: heads.len(),
                limit: MAX_RECORD_VERSIONS_PER_KEY,
            })?;
        let mut digest = Sha256::new();
        digest.update(RECORD_RESOLUTION_INTENT_DOMAIN);
        digest.update(self.publication.intent().digest());
        digest.update(head_count.to_be_bytes());
        for head in heads {
            digest.update(head.record().semantic_id.as_bytes());
        }
        Ok(digest.finalize().into())
    }
}

/// Stable mission-local identity of one durable Event subscription.
///
/// The identifier is deterministically derived from the mission authority and
/// application operation key. It carries no content, route, or policy authority.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventSubscriptionId([u8; 32]);

impl EventSubscriptionId {
    /// Constructs an identifier from complete durable bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the complete durable identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Bounded application idempotency key for one Event subscription.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventSubscriptionKey(Vec<u8>);

impl EventSubscriptionKey {
    /// Validates one nonempty durable subscription key.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, StoreError> {
        let bytes = bytes.into();
        if bytes.is_empty() || bytes.len() > MAX_EVENT_SUBSCRIPTION_KEY_BYTES {
            return Err(StoreError::InvalidEventSubscriptionKey {
                length: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// Returns the exact durable operation-key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Local effect requested for Events selected by a durable topic/scope filter.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum EventSubscriptionMode {
    /// Replicate matching Events and deliver content-authorized Events to the application.
    Consume,
    /// Replicate matching Events for store-and-forward without application delivery.
    Carry,
}

/// One local Consume subscription, excluding delivery progress.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventSubscriptionSnapshot {
    /// Stable owning application client, independent of session rollover.
    pub owner: EventClientId,
    /// Stable subscription identity.
    pub id: EventSubscriptionId,
    /// Exact application operation key.
    pub operation_key: EventSubscriptionKey,
    /// Subscription selector.
    pub spec: EventSubscriptionSpec,
}

/// One durable Event receive selector.
///
/// This is local intent only. Callers must independently enforce current
/// mission policy, route grants, source verification, and content grants.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventSubscriptionSpec {
    /// Whether matching Events are application-delivered or retained only for forwarding.
    pub mode: EventSubscriptionMode,
    /// Exact selected topic.
    pub topic: Topic,
    /// Exact selected scope or ancestor scope when descendants are enabled.
    pub scope: Scope,
    /// Whether descendant scopes are included in addition to the exact scope.
    pub include_descendant_scopes: bool,
}

impl EventSubscriptionSpec {
    fn matches(&self, event: &StoredEvent) -> bool {
        self.topic == event.header.topic
            && if self.include_descendant_scopes {
                self.scope.contains(&event.header.scope)
            } else {
                self.scope == event.header.scope
            }
    }

    fn replication_selector(&self) -> EventReplicationSelector {
        EventReplicationSelector {
            topic: self.topic.clone(),
            scope: self.scope.clone(),
            include_descendant_scopes: self.include_descendant_scopes,
            mode: self.mode,
        }
    }
}

/// Canonical peer-interest projection with its effective local delivery mode.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventReplicationSelector {
    /// Exact requested topic.
    pub topic: Topic,
    /// Exact requested scope or ancestor scope when descendants are enabled.
    pub scope: Scope,
    /// Whether descendant scopes are included in addition to the exact scope.
    pub include_descendant_scopes: bool,
    mode: EventSubscriptionMode,
}

impl EventReplicationSelector {
    /// Effective local mode for this exact canonical selector projection.
    ///
    /// When multiple durable rows have the same projection, Consume dominates
    /// Carry. Call [`EventReplicationPolicySnapshot::effective_mode`] when
    /// different selector projections may overlap for one Event.
    pub const fn mode(&self) -> EventSubscriptionMode {
        self.mode
    }

    /// Returns whether a freshly source-verified Event is within this receive intent.
    pub fn matches(&self, topic: &Topic, scope: &Scope) -> bool {
        &self.topic == topic
            && if self.include_descendant_scopes {
                self.scope.contains(scope)
            } else {
                &self.scope == scope
            }
    }
}

/// Exact control and receive-selector state captured in one redb read transaction.
///
/// Empty `selectors` means receive-none. Persisted selectors remain intent,
/// not authority; runtime code must intersect them with authenticated route policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventReplicationPolicySnapshot {
    control: ControlPolicySnapshot,
    selector_revision: u64,
    selectors: Vec<EventReplicationSelector>,
}

impl EventReplicationPolicySnapshot {
    /// Exact settled control policy captured with the selector projection.
    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control
    }

    /// Mutation generation advances on every durable subscription insertion or removal.
    ///
    /// An idempotent exact retry does not advance it. Every actual mutation
    /// advances it even when the canonical topic/scope projection is unchanged,
    /// so an in-flight Event guard always observes the durable intent mutation.
    pub const fn selector_revision(&self) -> u64 {
        self.selector_revision
    }

    /// Returns the monotonic durable selector mutation generation.
    ///
    /// This is the preferred vocabulary for [`Self::selector_revision`], whose
    /// name remains available for source compatibility with earlier callers.
    pub const fn selector_generation(&self) -> u64 {
        self.selector_revision
    }

    /// Canonically sorted unique receive selectors. Empty means receive-none.
    pub fn selectors(&self) -> &[EventReplicationSelector] {
        &self.selectors
    }

    /// Returns the effective local mode for a freshly source-verified Event.
    ///
    /// `None` means receive-none. Consume dominates Carry whenever any
    /// overlapping canonical selector requests application delivery. This is
    /// read-only local intent and cannot expand route or content authority.
    pub fn effective_mode(&self, topic: &Topic, scope: &Scope) -> Option<EventSubscriptionMode> {
        let mut matched = None;
        for selector in &self.selectors {
            if !selector.matches(topic, scope) {
                continue;
            }
            if selector.mode == EventSubscriptionMode::Consume {
                return Some(EventSubscriptionMode::Consume);
            }
            matched = Some(EventSubscriptionMode::Carry);
        }
        matched
    }
}

/// Result of idempotently creating one durable Event subscription.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventSubscriptionCreateOutcome {
    /// Stable mission-local subscription identity.
    pub id: EventSubscriptionId,
    /// True only when this call inserted the durable row.
    pub inserted: bool,
}

/// Result of idempotently removing one durable Event subscription.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventSubscriptionRemoveOutcome {
    /// Stable mission-local subscription identity supplied by the caller.
    pub id: EventSubscriptionId,
    /// True only when this call removed the durable selector and its delivery ledgers.
    pub removed: bool,
}

/// Existing unacknowledged Event returned for fresh verification before poll commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventPendingDeliveryCandidate {
    /// Exact accepted Event requiring fresh source and content verification.
    pub event: StoredEvent,
    /// Last durably committed attempt; commit increments it before returning delivery.
    pub previous_attempt: u64,
}

/// Bounded structural poll plan which confers no source or content authority.
///
/// Before committing, the selected node must freshly source-verify every
/// `pending` and `scanned` Event, content-open every selected delivery, and
/// classify verified inactive pending Events for retirement. Commit rechecks
/// policy, cursor, pending attempts, and the exact structural selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventSubscriptionPollPlan {
    context: EventClientContext,
    subscription: EventSubscriptionId,
    spec: EventSubscriptionSpec,
    expected_discovered_through: u64,
    pending: Vec<EventPendingDeliveryCandidate>,
    scanned: Vec<StoredEvent>,
    scanned_through: u64,
    delivery_limit: usize,
    has_more: bool,
}

impl EventSubscriptionPollPlan {
    /// Stable identity of the planned subscription.
    pub const fn subscription(&self) -> EventSubscriptionId {
        self.subscription
    }

    /// Exact durable selector observed by the plan transaction.
    pub const fn spec(&self) -> &EventSubscriptionSpec {
        &self.spec
    }

    /// Durable cursor before the unfiltered acceptance scan.
    pub const fn discovered_through(&self) -> u64 {
        self.expected_discovered_through
    }

    /// Marker-ordered unacknowledged candidates requiring fresh verification.
    pub fn pending_candidates(&self) -> &[EventPendingDeliveryCandidate] {
        &self.pending
    }

    /// Unfiltered acceptance-order rows which must all be freshly source-verified.
    pub fn scanned_candidates(&self) -> &[StoredEvent] {
        &self.scanned
    }

    /// Last acceptance marker included in the unfiltered scan.
    pub const fn scanned_through(&self) -> u64 {
        self.scanned_through
    }

    /// Whether bounded preparation observed undiscovered or unplanned pending work.
    pub const fn has_more(&self) -> bool {
        self.has_more
    }
}

/// Privileged unpublished-store composition input after fresh node verification.
///
/// This type is deliberately not a type-enforced cryptographic capability.
/// `aster-node` must freshly source/content verify the complete poll plan before
/// constructing it. Commit only rechecks durable policy and the exact structural
/// active/inactive classification; using this seam from an untrusted caller is
/// outside the crate's security boundary.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EventSubscriptionPollSelection {
    /// Exact active matching semantic IDs, pending first then newly scanned.
    pub deliveries: Vec<EventSemanticId>,
    /// Exact inactive pending semantic IDs, in pending-candidate order.
    pub inactive_pending: Vec<EventSemanticId>,
}

/// One at-least-once Event delivery attempt committed before application return.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventSubscriptionDelivery {
    /// Exact accepted Event for this committed attempt.
    pub event: StoredEvent,
    /// Nonzero durable delivery-attempt number.
    pub attempt: u64,
}

/// Result of one bounded Event subscription poll commit.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EventSubscriptionDeliveryPage {
    /// Marker-ordered attempts committed before return.
    pub deliveries: Vec<EventSubscriptionDelivery>,
    /// Durable discovery cursor committed by this page.
    pub scanned_through: u64,
    /// Whether preparation observed bounded work beyond this page.
    pub has_more: bool,
}

/// Idempotent acknowledgement result for one semantic Event delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventDeliveryAck {
    /// This call atomically removed the pending delivery row.
    Acknowledged,
    /// An exact durable acknowledgement receipt already exists.
    AlreadyAcknowledged,
}

/// Optimistic Event publication reservation derived only from durable ledgers.
///
/// Sealing may occur after this value is returned. Commit rechecks both high
/// waters in the redb write transaction; a concurrent publisher receives
/// [`StoreError::ReservationChanged`] and must reserve and seal again.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventReservation {
    control_policy: ControlPolicySnapshot,
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    previous_counter: u64,
    counter: u64,
    previous_event_sequence: u64,
    event_sequence: u64,
    context: VersionVector,
}

impl EventReservation {
    /// Exact settled control policy atomically observed with this reservation.
    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control_policy
    }

    /// Source identity for this reservation.
    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    /// Reserved nonzero source causal counter.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Reserved nonzero position in the publisher/topic/scope Event stream.
    pub const fn event_sequence(&self) -> u64 {
        self.event_sequence
    }

    /// Directly accepted causal frontier captured for this topic and scope.
    pub const fn context(&self) -> &VersionVector {
        &self.context
    }

    /// Builds the exact proven Event header for source sealing.
    pub fn header(
        &self,
        priority: Priority,
        logical_key: Vec<u8>,
        ttl_ms: Option<u64>,
        content_len: u64,
        tombstone: bool,
        key_epoch: u64,
    ) -> Result<EnvelopeHeader, StoreError> {
        if logical_key.len() > MAX_LOGICAL_KEY_BYTES {
            return Err(StoreError::InvalidSemanticEvent(
                "logical key exceeds 4096 bytes",
            ));
        }
        Ok(EnvelopeHeader {
            class: SemanticDataClass::Event,
            topic: self.topic.clone(),
            scope: self.scope.clone(),
            priority,
            stamp: CausalStamp {
                dot: Dot {
                    publisher: self.publisher,
                    counter: self.counter,
                },
                context: self.context.clone(),
            },
            event_sequence: Some(self.event_sequence),
            logical_key,
            blob_route: None,
            ttl_ms,
            content_len,
            tombstone,
            key_epoch,
        })
    }
}

/// Optimistic local State publication reservation derived from shared causal ledgers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateReservation {
    control_policy: ControlPolicySnapshot,
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    previous_counter: u64,
    counter: u64,
    context: VersionVector,
}

impl StateReservation {
    /// Exact settled control policy observed with the reservation.
    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control_policy
    }

    /// Source identity for this reservation.
    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    /// Reserved nonzero publisher-global causal counter.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Topic/scope causal frontier captured by this reservation.
    pub const fn context(&self) -> &VersionVector {
        &self.context
    }

    /// Builds the exact authenticated State header for source sealing.
    pub fn header(
        &self,
        priority: Priority,
        logical_key: Vec<u8>,
        content_len: u64,
        tombstone: bool,
        key_epoch: u64,
    ) -> Result<EnvelopeHeader, StoreError> {
        if logical_key.is_empty() || logical_key.len() > MAX_STATE_LOGICAL_KEY_BYTES {
            return Err(StoreError::InvalidSemanticState(
                "logical key length is outside 1..=4096 bytes",
            ));
        }
        if tombstone && content_len != 0 {
            return Err(StoreError::InvalidSemanticState(
                "State tombstone content length must be zero",
            ));
        }
        Ok(EnvelopeHeader {
            class: SemanticDataClass::State,
            topic: self.topic.clone(),
            scope: self.scope.clone(),
            priority,
            stamp: CausalStamp {
                dot: Dot {
                    publisher: self.publisher,
                    counter: self.counter,
                },
                context: self.context.clone(),
            },
            event_sequence: None,
            logical_key,
            blob_route: None,
            ttl_ms: None,
            content_len,
            tombstone,
            key_epoch,
        })
    }
}

/// One source-authenticated State version and its exact retained representation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredState {
    /// SHA-256 identity of the exact sealed representation.
    pub transfer_id: StateTransferId,
    /// Stable source-authenticated identity of this semantic version.
    pub semantic_id: StateSemanticId,
    /// Full source-authenticated State header.
    pub header: EnvelopeHeader,
    /// Exact stable source-sealed representation.
    pub sealed: Vec<u8>,
    /// State-local marker allocated at first acceptance.
    pub acceptance_marker: u64,
}

/// Compact State sender row joined to a source-authenticated runtime claim.
///
/// This projection deliberately omits the exact sealed bytes and the possibly
/// large causal context/logical key. The opaque metadata fingerprint is minted
/// from the complete canonical durable metadata row, so a runtime cache can
/// detect any durable-claim change without cloning the source representation on
/// every contact. An actual send must still load and freshly authenticate the
/// exact sealed bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateSenderProjection {
    transfer_id: StateTransferId,
    semantic_id: StateSemanticId,
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    key_epoch: u64,
    exact_len: u64,
    acceptance_marker: u64,
    metadata_fingerprint: [u8; 32],
}

impl StateSenderProjection {
    /// Exact stable source-representation identity.
    pub const fn transfer_id(&self) -> StateTransferId {
        self.transfer_id
    }

    /// Source-authenticated semantic State identity.
    pub const fn semantic_id(&self) -> StateSemanticId {
        self.semantic_id
    }

    /// Source-authenticated publisher.
    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    /// Source-authenticated topic.
    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    /// Source-authenticated scope.
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Source-authenticated route-key epoch.
    pub const fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// Exact retained source-envelope length.
    pub const fn exact_len(&self) -> u64 {
        self.exact_len
    }

    /// Store-local immutable acceptance order marker.
    pub const fn acceptance_marker(&self) -> u64 {
        self.acceptance_marker
    }

    /// Opaque SHA-256 fingerprint of the complete canonical metadata row.
    pub const fn metadata_fingerprint(&self) -> [u8; 32] {
        self.metadata_fingerprint
    }
}

/// Deterministic role of one retained version in an exact-key State projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateVersionDisposition {
    /// Deterministic current value: the greatest semantic ID among causal maxima.
    Current,
    /// Another causal maximum retained for recovery.
    Concurrent,
    /// A retained version causally dominated by another accepted version.
    Superseded,
}

/// One retained State version plus its freshly recomputed structural disposition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateProjectionCandidate {
    state: StoredState,
    disposition: Option<StateVersionDisposition>,
}

impl StateProjectionCandidate {
    /// Returns the retained version that requires fresh cryptographic verification.
    pub const fn state(&self) -> &StoredState {
        &self.state
    }

    /// Returns this candidate's deterministic active disposition.
    ///
    /// `None` means the current structural policy marks the retained row
    /// revoked or stale. The row remains in the plan so callers must freshly
    /// authenticate it before trusting either its exclusion or its claims.
    pub const fn disposition(&self) -> Option<StateVersionDisposition> {
        self.disposition
    }
}

/// Exact policy-bound State version set prepared for fresh application verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateProjectionPlan {
    control_policy: ControlPolicySnapshot,
    topic: Topic,
    scope: Scope,
    logical_key: Vec<u8>,
    candidates: Vec<StateProjectionCandidate>,
}

impl StateProjectionPlan {
    /// Exact settled control policy captured with this projection.
    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control_policy
    }

    /// Exact selected topic.
    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    /// Exact selected scope.
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Exact selected application key.
    pub fn logical_key(&self) -> &[u8] {
        &self.logical_key
    }

    /// Semantic-ID ordered versions requiring fresh verification.
    pub fn candidates(&self) -> &[StateProjectionCandidate] {
        &self.candidates
    }

    /// Returns the one deterministic current candidate, when any active version exists.
    pub fn current(&self) -> Option<&StateProjectionCandidate> {
        self.candidates
            .iter()
            .find(|candidate| candidate.disposition == Some(StateVersionDisposition::Current))
    }
}

/// Result of an atomic idempotent local State publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StateOnceOutcome {
    /// This transaction inserted both the State and operation mapping.
    Inserted { state: StoredState },
    /// This transaction bound a new operation key to an already accepted State.
    BoundExisting { state: StoredState },
    /// The exact operation and request intent were already committed.
    Existing { state: StoredState },
}

impl StateOnceOutcome {
    /// Returns the durable State resolved by this operation.
    pub const fn state(&self) -> &StoredState {
        match self {
            Self::Inserted { state } | Self::BoundExisting { state } | Self::Existing { state } => {
                state
            }
        }
    }

    /// Returns whether this call inserted a new semantic State representation.
    pub const fn inserted(&self) -> bool {
        matches!(self, Self::Inserted { .. })
    }
}

/// Optimistic local Record publication reservation derived from shared causal ledgers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordReservation {
    control_policy: ControlPolicySnapshot,
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    previous_counter: u64,
    counter: u64,
    context: VersionVector,
}

impl RecordReservation {
    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control_policy
    }

    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    pub const fn counter(&self) -> u64 {
        self.counter
    }

    pub const fn context(&self) -> &VersionVector {
        &self.context
    }

    /// Builds the exact authenticated Record header for source sealing.
    pub fn header(
        &self,
        priority: Priority,
        logical_key: Vec<u8>,
        content_len: u64,
        tombstone: bool,
        key_epoch: u64,
    ) -> Result<EnvelopeHeader, StoreError> {
        validate_record_logical_key(&logical_key)?;
        if tombstone && content_len != 0 {
            return Err(StoreError::InvalidSemanticRecord(
                "Record tombstone content length must be zero",
            ));
        }
        Ok(EnvelopeHeader {
            class: SemanticDataClass::Record,
            topic: self.topic.clone(),
            scope: self.scope.clone(),
            priority,
            stamp: CausalStamp {
                dot: Dot {
                    publisher: self.publisher,
                    counter: self.counter,
                },
                context: self.context.clone(),
            },
            event_sequence: None,
            logical_key,
            blob_route: None,
            ttl_ms: None,
            content_len,
            tombstone,
            key_epoch,
        })
    }
}

/// One source-authenticated immutable Record revision and exact retained representation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredRecord {
    pub transfer_id: RecordTransferId,
    pub semantic_id: RecordSemanticId,
    pub header: EnvelopeHeader,
    pub sealed: Vec<u8>,
    pub acceptance_marker: u64,
}

/// Compact Record sender row joined to a source-authenticated runtime claim.
///
/// See [`StateSenderProjection`] for the cache/final-send boundary. Record
/// publication keeps the same separation: this row is discovery metadata, not
/// authority to release source bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordSenderProjection {
    transfer_id: RecordTransferId,
    semantic_id: RecordSemanticId,
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    key_epoch: u64,
    exact_len: u64,
    acceptance_marker: u64,
    metadata_fingerprint: [u8; 32],
}

impl RecordSenderProjection {
    /// Exact stable source-representation identity.
    pub const fn transfer_id(&self) -> RecordTransferId {
        self.transfer_id
    }

    /// Source-authenticated semantic Record identity.
    pub const fn semantic_id(&self) -> RecordSemanticId {
        self.semantic_id
    }

    /// Source-authenticated publisher.
    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    /// Source-authenticated topic.
    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    /// Source-authenticated scope.
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Source-authenticated route-key epoch.
    pub const fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// Exact retained source-envelope length.
    pub const fn exact_len(&self) -> u64 {
        self.exact_len
    }

    /// Store-local immutable acceptance order marker.
    pub const fn acceptance_marker(&self) -> u64 {
        self.acceptance_marker
    }

    /// Opaque SHA-256 fingerprint of the complete canonical metadata row.
    pub const fn metadata_fingerprint(&self) -> [u8; 32] {
        self.metadata_fingerprint
    }
}

/// Deterministic structural role of one retained Record revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordVersionDisposition {
    /// Greatest full semantic ID among the active causal maxima.
    Current,
    /// Another active causal maximum retained as a conflict sibling.
    Concurrent,
    /// A retained revision explicitly observed by another active revision.
    Superseded,
}

/// One retained Record revision plus its freshly recomputed disposition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordProjectionCandidate {
    record: StoredRecord,
    disposition: Option<RecordVersionDisposition>,
}

impl RecordProjectionCandidate {
    pub const fn record(&self) -> &StoredRecord {
        &self.record
    }

    /// `None` marks a retained revision inactive under current revocation/epoch policy.
    pub const fn disposition(&self) -> Option<RecordVersionDisposition> {
        self.disposition
    }
}

/// Exact policy-bound Record revision set prepared for fresh application verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordProjectionPlan {
    control_policy: ControlPolicySnapshot,
    topic: Topic,
    scope: Scope,
    logical_key: Vec<u8>,
    candidates: Vec<RecordProjectionCandidate>,
}

impl RecordProjectionPlan {
    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control_policy
    }

    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn logical_key(&self) -> &[u8] {
        &self.logical_key
    }

    pub fn candidates(&self) -> &[RecordProjectionCandidate] {
        &self.candidates
    }

    pub fn current(&self) -> Option<&RecordProjectionCandidate> {
        self.candidates
            .iter()
            .find(|candidate| candidate.disposition == Some(RecordVersionDisposition::Current))
    }

    /// Returns every active causal maximum in full semantic-ID order.
    pub fn heads(&self) -> impl Iterator<Item = &RecordProjectionCandidate> {
        self.candidates.iter().filter(|candidate| {
            matches!(
                candidate.disposition,
                Some(RecordVersionDisposition::Current | RecordVersionDisposition::Concurrent)
            )
        })
    }
}

/// Result of an atomic idempotent local Record publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordOnceOutcome {
    Inserted { record: StoredRecord },
    BoundExisting { record: StoredRecord },
    Existing { record: StoredRecord },
}

impl RecordOnceOutcome {
    pub const fn record(&self) -> &StoredRecord {
        match self {
            Self::Inserted { record }
            | Self::BoundExisting { record }
            | Self::Existing { record } => record,
        }
    }

    pub const fn inserted(&self) -> bool {
        matches!(self, Self::Inserted { .. })
    }
}

/// One source-authenticated Event and its exact retained transfer representation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredEvent {
    /// SHA-256 identity used by reconciliation and fetch for the exact sealed bytes.
    pub transfer_id: EventTransferId,
    /// Semantic item identity authenticated inside the source envelope.
    pub semantic_id: EventSemanticId,
    /// Full source-authenticated Event header.
    pub header: EnvelopeHeader,
    /// Exact stable source-sealed representation.
    pub sealed: Vec<u8>,
    /// Durable marker allocated when this representation was first accepted.
    pub acceptance_marker: u64,
}

/// Bounded structural filter for accepted Event candidates.
///
/// Matching uses metadata retained only after content-verified admission. The
/// returned rows are still durable structure rather than live cryptographic
/// capabilities; callers must freshly authenticate their exact sealed bytes
/// before exposing content or taking an application effect.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EventQueryFilter {
    /// Exact source-authenticated publisher, or every publisher when absent.
    pub publisher: Option<NodeId>,
    /// Exact source-authenticated topic, or every topic when absent.
    pub topic: Option<Topic>,
    /// Exact or ancestor source-authenticated scope, or every scope when absent.
    pub scope: Option<Scope>,
    /// Exact source-authenticated logical key, or every key when absent.
    pub logical_key: Option<Vec<u8>>,
    /// Includes descendants of `scope`; ignored when `scope` is absent.
    pub include_descendant_scopes: bool,
}

impl EventQueryFilter {
    fn matches(&self, event: &StoredEvent) -> bool {
        if self
            .publisher
            .is_some_and(|publisher| event.header.stamp.dot.publisher != publisher)
        {
            return false;
        }
        if self
            .topic
            .as_ref()
            .is_some_and(|topic| event.header.topic != *topic)
        {
            return false;
        }
        if let Some(scope) = &self.scope {
            let matches = if self.include_descendant_scopes {
                scope.contains(&event.header.scope)
            } else {
                event.header.scope == *scope
            };
            if !matches {
                return false;
            }
        }
        if self
            .logical_key
            .as_ref()
            .is_some_and(|logical_key| event.header.logical_key != *logical_key)
        {
            return false;
        }
        true
    }
}

/// One bounded marker-ordered scan of structurally accepted Event rows.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EventCandidatePage {
    /// Matching accepted Events in durable acceptance order.
    pub events: Vec<StoredEvent>,
    /// Last acceptance marker examined, or the input marker when no row was examined.
    pub scanned_through: u64,
    /// Whether an accepted row exists after `scanned_through`, independent of matches.
    pub has_more: bool,
}

/// Canonically ordered exact Event transfer identities for reconciliation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EventInventory(Vec<EventTransferId>);

impl EventInventory {
    /// Returns the number of exact source representations in this inventory.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the semantic Event inventory is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates exact transfer identities in canonical byte order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &EventTransferId> {
        self.0.iter()
    }

    /// Explicitly adapts exact Event transfer identities to the current Negentropy profile.
    pub fn reconciliation_snapshot(&self) -> InventorySnapshot {
        InventorySnapshot::new(
            self.0
                .iter()
                .copied()
                .map(EventTransferId::reconciliation_item_id),
        )
    }
}

/// Canonically ordered exact State transfer identities for its typed lane.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StateInventory(Vec<StateTransferId>);

impl StateInventory {
    /// Returns the number of retained State representations.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether this State inventory is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates exact State transfer identities in canonical byte order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &StateTransferId> {
        self.0.iter()
    }

    /// Adapts exact State identities to the class-specific reconciliation lane.
    pub fn reconciliation_snapshot(&self) -> InventorySnapshot {
        InventorySnapshot::new(
            self.0
                .iter()
                .copied()
                .map(StateTransferId::reconciliation_item_id),
        )
    }
}

/// Canonically ordered exact Record transfer identities for its typed lane.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecordInventory(Vec<RecordTransferId>);

impl RecordInventory {
    /// Returns the number of retained Record representations.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether this Record inventory is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates exact Record transfer identities in canonical byte order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &RecordTransferId> {
        self.0.iter()
    }

    /// Adapts exact Record identities to the class-specific reconciliation lane.
    pub fn reconciliation_snapshot(&self) -> InventorySnapshot {
        InventorySnapshot::new(
            self.0
                .iter()
                .copied()
                .map(RecordTransferId::reconciliation_item_id),
        )
    }
}

/// Result of retaining a route-verified Event without content acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteCacheOutcome {
    /// A new exact transfer representation entered the bounded route cache.
    Inserted {
        transfer_id: EventTransferId,
        semantic_claim: EventSemanticId,
        disposition: CustodyPeerApplyDisposition,
    },
    /// The same exact route-verified representation is already retained, either
    /// in this cache or as a content-accepted semantic Event.
    Duplicate {
        transfer_id: EventTransferId,
        semantic_claim: EventSemanticId,
        disposition: CustodyPeerApplyDisposition,
    },
}

impl RouteCacheOutcome {
    /// Returns whether the receiver's current replication mode is satisfied or
    /// still requires a later content-acceptance retry.
    pub const fn custody_disposition(self) -> CustodyPeerApplyDisposition {
        match self {
            Self::Inserted { disposition, .. } | Self::Duplicate { disposition, .. } => disposition,
        }
    }
}

/// Route-authenticated metadata and exact bytes that have not passed content AEAD.
///
/// This type is intentionally distinct from [`StoredEvent`]. It confers no
/// semantic acceptance and never participates in accepted-dot, Event-position,
/// operation, or application-reaction APIs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteCachedEvent {
    pub transfer_id: EventTransferId,
    pub semantic_claim: EventSemanticId,
    pub header_claim: EnvelopeHeader,
    pub sealed: Vec<u8>,
}

/// One mission-bound exact transfer row, separated by content-acceptance state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoredEventTransfer {
    /// Content was authenticated before semantic acceptance.
    Accepted(StoredEvent),
    /// Only source/route metadata has been authenticated; content must be reopened.
    RouteCached(RouteCachedEvent),
}

/// Result of an atomic idempotent local Event operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventOnceOutcome {
    /// Exact retry of a compact permanent fence, with no retained result pointer.
    RetiredOperation { reason: CustodyRetirementReason },
    /// This transaction committed the operation and Event together.
    Inserted {
        /// Exact transfer identity of the newly retained representation.
        transfer_id: EventTransferId,
        /// Semantic identity authenticated inside the Event.
        semantic_id: EventSemanticId,
        /// Durable acceptance marker paired with the transfer representation.
        acceptance_marker: u64,
    },
    /// This transaction durably bound a new operation key to an exact Event
    /// representation that was already content-accepted.
    BoundExisting {
        /// Exact transfer identity of the retained representation.
        transfer_id: EventTransferId,
        /// Semantic identity authenticated inside the Event.
        semantic_id: EventSemanticId,
        /// Original durable acceptance marker.
        acceptance_marker: u64,
    },
    /// The operation was already durably mapped to this Event.
    Existing {
        /// Exact transfer identity of the retained representation.
        transfer_id: EventTransferId,
        /// Semantic identity authenticated inside the Event.
        semantic_id: EventSemanticId,
        /// Original durable acceptance marker.
        acceptance_marker: u64,
    },
    /// The operation remains permanently bound to its original accepted
    /// identity after exact payload bytes were retired.
    Retired {
        transfer_id: EventTransferId,
        semantic_id: EventSemanticId,
        acceptance_marker: u64,
        reason: CustodyRetirementReason,
    },
}

/// One ordinary Event publication attempt paired with its exact durable writer count.
///
/// The result may be an error after a policy-significant custody transition or
/// permanent retirement fence was deliberately committed. Callers can retry
/// or report the failure without losing that durable side effect from their
/// writer diagnostics.
pub struct EventOnceCommitAttempt {
    result: Result<EventOnceOutcome, StoreError>,
    writer_commits: u64,
}

impl EventOnceCommitAttempt {
    /// Returns the exact number of redb writer transactions committed.
    pub const fn writer_commits(&self) -> u64 {
        self.writer_commits
    }

    /// Consumes the attempt and returns its publication outcome or exact error.
    pub fn into_result(self) -> Result<EventOnceOutcome, StoreError> {
        self.result
    }
}

/// One already-reserved, source-verified ordinary Event operation prepared for
/// an ordered durable group commit.
#[cfg(any(test, feature = "test-utils"))]
pub struct ReservedEventOnceCommit<'a> {
    request: &'a EventOperationRequest<'a>,
    reservation: &'a EventReservation,
    event: &'a ContentVerifiedEventEnvelope,
    sealed: &'a [u8],
}

#[cfg(any(test, feature = "test-utils"))]
impl<'a> ReservedEventOnceCommit<'a> {
    /// Binds one operation request to its exact reservation and verified bytes.
    pub const fn new(
        request: &'a EventOperationRequest<'a>,
        reservation: &'a EventReservation,
        event: &'a ContentVerifiedEventEnvelope,
        sealed: &'a [u8],
    ) -> Self {
        Self {
            request,
            reservation,
            event,
            sealed,
        }
    }
}

/// Ordered outcomes and exact redb writer-commit count for one Event cohort.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(any(test, feature = "test-utils"))]
pub struct EventGroupCommitOutcome {
    outcomes: Vec<EventOnceOutcome>,
    writer_commits: u64,
}

#[cfg(any(test, feature = "test-utils"))]
impl EventGroupCommitOutcome {
    /// Returns outcomes in the same order as the submitted cohort.
    pub fn outcomes(&self) -> &[EventOnceOutcome] {
        &self.outcomes
    }

    /// Returns the exact number of redb writer transactions committed.
    pub const fn writer_commits(&self) -> u64 {
        self.writer_commits
    }

    /// Consumes the group result and returns its ordered per-Event outcomes.
    pub fn into_outcomes(self) -> Vec<EventOnceOutcome> {
        self.outcomes
    }
}

/// One already-reserved, source-verified numbered Event operation prepared for
/// an ordered durable group commit.
pub struct ReservedNumberedEventCommit<'a> {
    request: &'a NumberedEventOperationRequest<'a>,
    reservation: &'a EventReservation,
    event: &'a ContentVerifiedEventEnvelope,
    sealed: &'a [u8],
}

impl<'a> ReservedNumberedEventCommit<'a> {
    /// Binds one operation request to its exact reservation and verified bytes.
    pub const fn new(
        request: &'a NumberedEventOperationRequest<'a>,
        reservation: &'a EventReservation,
        event: &'a ContentVerifiedEventEnvelope,
        sealed: &'a [u8],
    ) -> Self {
        Self {
            request,
            reservation,
            event,
            sealed,
        }
    }
}

/// Ordered outcomes and exact redb writer-commit count for one Event cohort.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NumberedEventGroupCommitOutcome {
    outcomes: Vec<NumberedEventPublishOutcome>,
    writer_commits: u64,
}

impl NumberedEventGroupCommitOutcome {
    /// Returns outcomes in the same order as the submitted cohort.
    pub fn outcomes(&self) -> &[NumberedEventPublishOutcome] {
        &self.outcomes
    }

    /// Returns the exact number of redb writer transactions committed.
    pub const fn writer_commits(&self) -> u64 {
        self.writer_commits
    }

    /// Consumes the group result and returns its ordered per-Event outcomes.
    pub fn into_outcomes(self) -> Vec<NumberedEventPublishOutcome> {
        self.outcomes
    }
}

/// Stable resolution of one durable Event operation mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventOperationResolution {
    Live(Box<StoredEvent>),
    /// A compact permanent fence retains no Event/result pointer.
    RetiredOperation {
        reason: CustodyRetirementReason,
    },
    /// The operation identity remains durable while payload bytes are retained
    /// solely for lease drain. It is
    /// not application or sender authority.
    Withheld {
        transfer_id: EventTransferId,
        semantic_id: EventSemanticId,
        acceptance_marker: u64,
    },
    Retired {
        transfer_id: EventTransferId,
        semantic_id: EventSemanticId,
        acceptance_marker: u64,
        reason: CustodyRetirementReason,
    },
}

/// Missing half-open range in one authenticated publisher Event stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventGap {
    /// Source-authenticated publisher identity.
    pub publisher: NodeId,
    /// Source-authenticated topic.
    pub topic: Topic,
    /// Source-authenticated scope.
    pub scope: Scope,
    /// First absent sequence.
    pub start_sequence: u64,
    /// First observed sequence after the gap.
    pub end_sequence: u64,
}

/// One accepted exact-stream position in a structural gap scan.
///
/// The retained row is not a live source or content capability. Callers must
/// freshly verify [`Self::event`] before deriving application-visible gap truth.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventGapCandidate {
    sequence: u64,
    event: StoredEvent,
}

impl EventGapCandidate {
    /// Source-authenticated sequence encoded by the retained Event row.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Exact accepted Event requiring fresh source and content verification.
    pub const fn event(&self) -> &StoredEvent {
        &self.event
    }
}

/// Bounded, policy-bound exact-stream structure for application-side gap verification.
///
/// Candidates are accepted positions strictly after `after_sequence`, ordered
/// by sequence, and bounded by the requested scan limit. Neither candidates nor
/// high-water metadata are authenticated public truth. The selected node must
/// freshly verify every candidate and then call
/// [`Store::require_event_gap_scan_plan_with_policy`] before exposing gaps.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventGapScanPlan {
    control_policy: ControlPolicySnapshot,
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    after_sequence: u64,
    scan_limit: usize,
    candidates: Vec<EventGapCandidate>,
    scanned_through: u64,
    high_water: u64,
    has_more: bool,
}

impl EventGapScanPlan {
    /// Exact settled control policy captured with the structural scan.
    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control_policy
    }

    /// Exact selected publisher stream.
    pub const fn publisher(&self) -> NodeId {
        self.publisher
    }

    /// Exact selected topic stream.
    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    /// Exact selected scope stream.
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Exclusive sequence boundary supplied by the caller.
    pub const fn after_sequence(&self) -> u64 {
        self.after_sequence
    }

    /// Maximum accepted rows examined by this plan.
    pub const fn scan_limit(&self) -> usize {
        self.scan_limit
    }

    /// Sequence-ordered accepted rows requiring fresh verification.
    pub fn candidates(&self) -> &[EventGapCandidate] {
        &self.candidates
    }

    /// Last candidate sequence, or `after_sequence` when no candidate exists.
    pub const fn scanned_through(&self) -> u64 {
        self.scanned_through
    }

    /// Exact structural stream maximum observed in the plan transaction.
    pub const fn high_water(&self) -> u64 {
        self.high_water
    }

    /// Whether another accepted position exists beyond this bounded page.
    pub const fn has_more(&self) -> bool {
        self.has_more
    }
}

/// A consistent point-in-time summary of the store.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StoreStats {
    /// Number of accepted items.
    pub items: u64,
    /// Number of acceptance markers.
    pub acceptance_markers: u64,
    /// Sum of exact opaque accepted-item byte lengths.
    pub total_payload_bytes: u64,
    /// Last allocated acceptance marker, or zero when the store is empty.
    pub last_acceptance_marker: u64,
}

/// Exact logical usage charged against the aggregate store limits.
///
/// Payload bytes are physical accounted payload/source bytes plus the exact
/// future retirement-growth reserve for active Blob operations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AggregateStoreUsage {
    /// Number of logical rows charged against [`StoreLimits::max_items`].
    pub items: u64,
    /// Logical payload bytes charged against
    /// [`StoreLimits::max_total_payload_bytes`].
    pub payload_bytes: u64,
}

/// Consistent counts for the mission-bound semantic Event namespace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EventStoreStats {
    /// Number of logically retained content-verified Event representations,
    /// including rows marked unavailable while lease/legacy drain completes.
    pub events: u64,
    /// Retained Event rows already unavailable to public/application senders.
    pub retiring_events: u64,
    /// Number of semantic Event acceptance markers.
    pub acceptance_markers: u64,
    /// Sum of exact source-sealed Event bytes.
    pub total_sealed_bytes: u64,
    /// Last semantic acceptance marker, or zero when empty.
    pub last_acceptance_marker: u64,
    /// Logically retained route/source-verified representations not yet content-accepted.
    pub route_cached: u64,
    /// Retained route-cache rows already unavailable to senders.
    pub retiring_route_cached: u64,
    /// Exact bytes retained in the route-only cache.
    pub route_cached_bytes: u64,
    /// Exact permanent Event operation ledger accounting.
    pub operation_stats: EventOperationStats,
}

/// Consistent counts for the mission-bound semantic State namespace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StateStoreStats {
    /// Number of content-verified State versions retained without silent discard.
    pub states: u64,
    /// Number of State-local acceptance markers.
    pub acceptance_markers: u64,
    /// Sum of exact retained source-sealed State bytes.
    pub total_sealed_bytes: u64,
    /// Last State-local marker, or zero when empty.
    pub last_acceptance_marker: u64,
    /// Durable idempotent State operation mappings.
    pub operations: u64,
    /// Aggregate operation-key plus operation-record bytes.
    pub operation_bytes: u64,
}

/// Consistent counts for the mission-bound semantic Record namespace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RecordStoreStats {
    /// Number of content-verified immutable Record revisions retained.
    pub records: u64,
    /// Number of Record-local acceptance markers.
    pub acceptance_markers: u64,
    /// Sum of exact retained source-sealed Record bytes.
    pub total_sealed_bytes: u64,
    /// Last Record-local marker, or zero when empty.
    pub last_acceptance_marker: u64,
    /// Durable idempotent Record operation mappings.
    pub operations: u64,
    /// Aggregate operation-key plus operation-record bytes.
    pub operation_bytes: u64,
}

/// Consistent durable counts for Event selectors and application deliveries.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EventSubscriptionStats {
    /// Consume plus Carry subscription rows.
    pub subscriptions: u64,
    /// Unacknowledged application delivery rows.
    pub pending_deliveries: u64,
    /// Durable idempotent acknowledgement receipts.
    pub acknowledged_deliveries: u64,
    /// Mutation generation advanced by each actual subscription insert or remove.
    pub selector_revision: u64,
}

/// Consistent counts for the mission-wide control namespace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ControlStoreStats {
    /// Total retained exact control transfers, applied plus pending.
    pub controls: u64,
    /// Controls in the contiguous durable applied prefix.
    pub applied: u64,
    /// Authenticated out-of-order controls retained without effect authority.
    pub pending: u64,
    /// Sum of exact retained source-sealed control bytes.
    pub total_sealed_bytes: u64,
    /// Sum of canonical non-secret local scope-rekey publication-intent bytes.
    pub publication_intent_bytes: u64,
    /// Contiguous applied mission-control sequence.
    pub head_sequence: u64,
    /// Active durable revocation effects.
    pub revocations: u64,
    /// Active durable scope-epoch effects.
    pub scope_epochs: u64,
    /// Locally committed controls paired with an exact reservation receipt.
    pub reservation_receipts: u64,
    /// Metadata-v1 scope rows still requiring exact cryptographic recipient backfill.
    pub scope_rekey_recipient_backfills_required: u64,
}

/// Local artifact whose exact destruction is recorded during terminal cleanup.
///
/// The store persists only bounded, caller-encoded nonsecret descriptors. The
/// runtime owns their path/file-identity semantics and must fsync destruction
/// before advancing the corresponding durable receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZeroizationArtifact {
    /// Mission cryptographic provisioning bundle.
    MissionBundle,
    /// Local carrier identity key.
    CarrierIdentity,
}

/// Exact bounded nonsecret artifact targets for crash-resumable zeroization.
///
/// Descriptor bytes are opaque to this crate. They are stored and compared
/// exactly so a retry cannot silently substitute a same-path replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZeroizationIntent {
    mission_bundle_descriptor: Vec<u8>,
    carrier_identity_descriptor: Vec<u8>,
}

impl ZeroizationIntent {
    /// Constructs an intent with exactly one nonempty descriptor per required artifact.
    pub fn new(
        mission_bundle_descriptor: impl Into<Vec<u8>>,
        carrier_identity_descriptor: impl Into<Vec<u8>>,
    ) -> Result<Self, StoreError> {
        let mission_bundle_descriptor = mission_bundle_descriptor.into();
        validate_zeroization_descriptor(
            ZeroizationArtifact::MissionBundle,
            &mission_bundle_descriptor,
        )?;
        let carrier_identity_descriptor = carrier_identity_descriptor.into();
        validate_zeroization_descriptor(
            ZeroizationArtifact::CarrierIdentity,
            &carrier_identity_descriptor,
        )?;
        Ok(Self {
            mission_bundle_descriptor,
            carrier_identity_descriptor,
        })
    }

    /// Returns the exact persisted descriptor for `artifact`.
    pub fn descriptor(&self, artifact: ZeroizationArtifact) -> &[u8] {
        match artifact {
            ZeroizationArtifact::MissionBundle => &self.mission_bundle_descriptor,
            ZeroizationArtifact::CarrierIdentity => &self.carrier_identity_descriptor,
        }
    }
}

/// Durable lifecycle of one mission-bound store.
///
/// Every state except `Live` is a terminal access lockout. Intermediate names
/// report durable cleanup receipts, not claims about physical media erasure.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StoreZeroizationState {
    /// Normal mission-bound operation is authorized by this store boundary.
    #[default]
    Live,
    /// Terminal lockout is durable; neither artifact has a destruction receipt.
    CleanupPending,
    /// Mission-bundle destruction was durably acknowledged after runtime fsync.
    MissionDestroyed,
    /// Both artifact destructions were durably acknowledged after runtime fsync.
    IdentityDestroyed,
    /// Cleanup was explicitly finalized after both destruction receipts.
    Complete,
}

impl StoreZeroizationState {
    /// Returns whether normal Store opens and data APIs must fail closed.
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Live)
    }

    /// Returns whether mission-bundle destruction has a durable receipt.
    pub const fn mission_destroyed(self) -> bool {
        matches!(
            self,
            Self::MissionDestroyed | Self::IdentityDestroyed | Self::Complete
        )
    }

    /// Returns whether carrier-identity destruction has a durable receipt.
    pub const fn identity_destroyed(self) -> bool {
        matches!(self, Self::IdentityDestroyed | Self::Complete)
    }
}

/// Read-only lifecycle truth for one existing store.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StoreZeroizationStatus {
    state: StoreZeroizationState,
    mission_authority: Option<NodeId>,
    intent: Option<ZeroizationIntent>,
}

impl StoreZeroizationStatus {
    /// Returns the durable lifecycle phase.
    pub const fn state(&self) -> StoreZeroizationState {
        self.state
    }

    /// Returns the stable mission binding, when present.
    pub const fn mission_authority(&self) -> Option<NodeId> {
        self.mission_authority
    }

    /// Returns exact nonsecret cleanup targets after terminal transition.
    pub const fn intent(&self) -> Option<&ZeroizationIntent> {
        self.intent.as_ref()
    }
}

/// Result of an idempotent terminal-lockout transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BeginZeroizationOutcome {
    /// This call durably entered cleanup-pending state.
    EnteredCleanupPending,
    /// The exact intent was already terminal at this phase or later.
    AlreadyStarted(StoreZeroizationState),
}

/// Result of durably recording one artifact destruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactDestructionOutcome {
    /// This call durably advanced the artifact receipt.
    Marked,
    /// This artifact already had a durable receipt.
    AlreadyMarked,
}

/// Result of idempotently finalizing completed artifact cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalizeZeroizationOutcome {
    /// This call durably advanced the lifecycle to complete.
    Finalized,
    /// The lifecycle was already complete.
    AlreadyComplete,
}

/// One strictly read-only, internally consistent view of an existing store.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StoreInspection {
    /// Canonical complete-ID inventory from the audited read transaction.
    pub inventory: InventorySnapshot,
    /// Durable legacy opaque counts and byte accounting from the same read transaction.
    pub stats: StoreStats,
    /// Mission-bound semantic Event and route-cache counts from the same read transaction.
    pub event_stats: EventStoreStats,
    /// Mission-bound semantic State counts from the same read transaction.
    pub state_stats: StateStoreStats,
    /// Mission-bound semantic Record counts from the same read transaction.
    pub record_stats: RecordStoreStats,
    /// Mission-bound signed Blob publication and ciphertext-depot counts.
    pub blob_stats: BlobStoreStats,
    /// Event receive-selector and pending-delivery counts from the same transaction.
    pub event_subscription_stats: EventSubscriptionStats,
    /// State application-delivery selector and ledger counts from the same transaction.
    pub state_subscription_stats: StateSubscriptionStats,
    /// Record whole-projection selector and ledger counts from the same transaction.
    pub record_subscription_stats: RecordSubscriptionStats,
    /// Blob immutable-publication selector and ledger counts from the same transaction.
    pub blob_subscription_stats: BlobSubscriptionStats,
    /// Mission-wide Flash control counts from the same audited read transaction.
    pub control_stats: ControlStoreStats,
    /// Selected opaque Event bridge candidates and process-live projections.
    pub bridge_event_stats: BridgeStoreStats,
    /// Mission-bound custody, quota, lease, retry, and retirement counts.
    pub custody_stats: CustodyStoreStats,
    /// Stable mission authority binding, when this store has been provisioned.
    pub mission_authority: Option<NodeId>,
    /// Durable terminal-lockout and crash-resumable cleanup truth.
    pub zeroization: StoreZeroizationStatus,
}

/// Startup proof that the exact backing lock rejected a concurrent writable open.
///
/// This only proves the filesystem/backend lock behavior observed while the
/// current [`Store`] handle was live; it is not an async network-send lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessExclusiveLockProof(());

/// Immutable identity captured from the exact file handle owned by redb.
///
/// On Unix this is the `fstat(2)` device/inode pair from the no-follow file
/// descriptor passed directly into redb. Other platforms report identity as
/// unavailable rather than deriving it from a pathname and overstating proof.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct StoreBackingIdentity {
    unix_device_inode: Option<(u64, u64)>,
}

impl StoreBackingIdentity {
    /// Returns the exact Unix device/inode pair, or `None` where unavailable.
    pub const fn unix_device_inode(self) -> Option<(u64, u64)> {
        self.unix_device_inode
    }
}

/// Durable authenticated security-policy selection for one mission store.
///
/// `profile_id` is an opaque registry identifier, not a numeric strength rank.
/// `policy_generation` is the authenticated monotonic policy high-water retained
/// for this exact mission authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityProfilePolicyBinding {
    mission_authority: NodeId,
    profile_id: u16,
    policy_generation: u64,
}

impl SecurityProfilePolicyBinding {
    /// Stable mission authority whose authenticated policy established this binding.
    pub const fn mission_authority(self) -> NodeId {
        self.mission_authority
    }

    /// Exact opaque security-profile registry identifier.
    pub const fn profile_id(self) -> u16 {
        self.profile_id
    }

    /// Highest authenticated policy generation accepted through the binding path.
    pub const fn policy_generation(self) -> u64 {
        self.policy_generation
    }
}

/// Failures from the durable accepted-item authority.
#[derive(Debug)]
pub enum StoreError {
    /// The storage engine rejected an operation.
    Backend(redb::Error),
    /// Blob publication metadata, policy, or physical-depot failure.
    Blob(BlobStoreError),
    /// Selected Event bridge authorization, candidate, or promotion failure.
    Bridge(BridgeStoreError),
    /// Custody, finite-lifetime, quota, lease, or peer-receipt failure.
    Custody(CustodyStoreError),
    /// The selected store path could not be resolved to a stable file identity.
    StorePath(std::io::Error),
    /// The exact opened backing file violates the local single-owner safety policy.
    StoreBackingInvariant(&'static str),
    /// A stable identifier was presented with bytes different from the committed bytes.
    IdentityConflict { id: ItemId },
    /// An accepted item exists without its atomically paired acceptance marker.
    MissingAcceptanceMarker { id: ItemId },
    /// An acceptance marker exists without its atomically paired accepted item.
    OrphanedAcceptanceMarker { id: ItemId },
    /// A stored table key was not a complete 32-byte item identifier.
    InvalidStoredIdLength {
        /// Table containing the invalid key.
        table: &'static str,
        /// Observed key length.
        length: usize,
    },
    /// Accepting another item would exceed the configured item-count quota.
    ItemLimitExceeded {
        /// Currently committed item count.
        current: u64,
        /// Configured maximum item count.
        limit: u64,
    },
    /// Accepting charged logical bytes would exceed the configured payload-byte quota.
    PayloadByteLimitExceeded {
        /// Currently charged logical payload bytes.
        current: u64,
        /// Logical bytes charged by the rejected item.
        incoming: u64,
        /// Configured maximum charged logical payload bytes.
        limit: u64,
    },
    /// The durable item count cannot be represented by the accounting type.
    ItemCountAccountingOverflow,
    /// A physical accounted byte count or charged logical payload-byte sum cannot be represented.
    PayloadByteAccountingOverflow,
    /// Durable accounting metadata disagrees with reconstructed item-table truth.
    AccountingMismatch {
        /// Accounting field that differs.
        field: &'static str,
        /// Value stored in durable metadata.
        durable: u64,
        /// Value reconstructed from accepted items.
        reconstructed: u64,
    },
    /// A required durable accounting field is absent.
    MissingAccountingMetadata {
        /// Missing metadata field.
        field: &'static str,
    },
    /// The monotonically increasing acceptance-marker counter is exhausted.
    AcceptanceMarkerExhausted,
    /// A core Event capability did not match its exact sealed bytes or TTL boundary.
    SemanticVerification(String),
    /// Source-authenticated Event metadata was internally inconsistent.
    InvalidSemanticEvent(&'static str),
    /// A finite-TTL Event arrived before authenticated custody tracking was available.
    AuthenticatedCustodyAgeRequired,
    /// One semantic item was replayed with a different exact source representation.
    SemanticRepresentationConflict {
        /// Authenticated semantic item identifier.
        semantic_id: EventSemanticId,
        /// First accepted exact source-envelope identity.
        accepted_envelope_id: EventTransferId,
        /// Replayed exact source-envelope identity.
        received_envelope_id: EventTransferId,
    },
    /// A publisher reused an already accepted causal counter for another item.
    CausalEquivocation {
        /// Source-authenticated publisher identity.
        publisher: NodeId,
        /// Reused source causal counter.
        counter: u64,
    },
    /// A publisher reused one Event stream position for another item.
    EventEquivocation {
        /// Source-authenticated publisher identity.
        publisher: NodeId,
        /// Reused per-stream Event sequence.
        sequence: u64,
    },
    /// An optimistic publisher or stream reservation changed before commit.
    ReservationChanged,
    /// An application operation key was empty or exceeded its explicit bound.
    InvalidEventOperationKey {
        /// Observed key length.
        length: usize,
    },
    /// An Event operation key was replayed with another canonical public intent.
    EventOperationConflict,
    /// Legacy operations lack a durable mission binding required for migration.
    EventOperationMigrationMissingMissionBinding,
    /// A legacy operation lacks the authenticated intent needed for migration.
    EventOperationMigrationMissingAuthenticatedIntent,
    /// Distinct legacy raw keys produced the same mission-bound fingerprint.
    EventOperationMigrationFingerprintCollision,
    /// A legacy Event exceeds the destination's bounded operation alias count.
    EventOperationMigrationAliasOverflow,
    /// The complete migration image exceeds the configured destination limits.
    EventOperationMigrationDestinationCapacity,
    /// A complete operation audit was cancelled between bounded pages.
    EventOperationAuditCancelled,
    /// A logical operation-ledger invariant blocked final Event retirement.
    /// Backend/I/O errors and other custody or security invariants are never
    /// wrapped in this category. The failed transaction remains uncommitted.
    EventOperationRetirementInvariant(Box<StoreError>),
    /// The dedicated durable Event operation row cap was reached.
    EventOperationLimitExceeded { current: u64, limit: u64 },
    /// Retaining another Event operation would exceed its dedicated byte cap.
    EventOperationByteLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    /// Numbered publication client/session/recovery state rejected the operation.
    NumberedEventOperation(NumberedEventOperationError),
    /// A core State capability did not match its exact sealed bytes or payload.
    StateVerification(String),
    /// Source-authenticated State metadata was internally inconsistent.
    InvalidSemanticState(&'static str),
    /// A new State publisher cannot fit in the exact topic/scope causal frontier.
    StateCausalFrontierLimitExceeded { current: usize, limit: usize },
    /// One semantic State was replayed with a different exact representation.
    StateRepresentationConflict {
        semantic_id: StateSemanticId,
        accepted_envelope_id: StateTransferId,
        received_envelope_id: StateTransferId,
    },
    /// An optimistic State publisher reservation changed before commit.
    StateReservationChanged,
    /// A State operation key was empty or exceeded its explicit bound.
    InvalidStateOperationKey { length: usize },
    /// A State operation key was replayed with another public-request intent.
    StateOperationConflict,
    /// The dedicated durable State operation row cap was reached.
    StateOperationLimitExceeded { current: u64, limit: u64 },
    /// Retaining another State operation would exceed its dedicated byte cap.
    StateOperationByteLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    /// One exact-key State projection exceeded its explicit retained-version bound.
    StateProjectionLimitExceeded { current: usize, limit: usize },
    /// A prepared State projection no longer matches durable structure or policy.
    StateProjectionPlanChanged,
    /// A durable State subscription operation key was empty or over its bound.
    InvalidStateSubscriptionKey { length: usize },
    /// The dedicated durable State subscription cap was reached.
    StateSubscriptionLimitExceeded { current: u64, limit: u64 },
    /// The dedicated unacknowledged State delivery cap was reached.
    StatePendingDeliveryLimitExceeded { current: u64, limit: u64 },
    /// The durable State acknowledgement-receipt cap was reached.
    StateAcknowledgementReceiptLimitExceeded { current: u64, limit: u64 },
    /// Pending and acknowledged State delivery rows exhausted their shared bound.
    StateDeliveryLedgerLimitExceeded { current: u64, limit: u64 },
    /// A State subscription operation key was replayed with another specification.
    StateSubscriptionConflict,
    /// The requested durable State subscription does not exist.
    StateSubscriptionNotFound,
    /// One bounded State subscription poll limit was invalid.
    StateSubscriptionPollLimitExceeded { requested: usize, maximum: usize },
    /// A prepared State poll no longer matches its exact snapshot or ledger.
    StateSubscriptionPlanChanged,
    /// A selected State was never durably delivered by this subscription.
    StateDeliveryNotFound,
    /// Opaque State delivery-token bytes have an unknown version or zero counter.
    InvalidStateDeliveryToken,
    /// A State delivery token is not bound to the supplied subscription and State.
    StateDeliveryTokenBindingMismatch,
    /// The durable State delivery-attempt counter is exhausted.
    StateDeliveryAttemptExhausted,
    /// The durable State current-projection tenure counter is exhausted.
    StateDeliveryTenureExhausted,
    /// An acknowledgement token belongs to another tenure of the stable subscription ID.
    StateSubscriptionIncarnationChanged { current: u64, received: u64 },
    /// An acknowledgement token belongs to another current-projection tenure.
    StateDeliveryTenureChanged { current: u64, received: u64 },
    /// An acknowledgement token names an attempt not issued in its tenure.
    StateDeliveryAttemptChanged { current: u64, received: u64 },
    /// The durable State selector generation changed after poll preparation.
    StateSelectorGenerationChanged,
    /// A durable State table or index disagreed with its paired authority row.
    StateInvariant(&'static str),
    /// A State publisher was revoked by the applied mission-control prefix.
    StatePublisherRevoked(NodeId),
    /// A State uses a scope key epoch older than durable control policy.
    StateKeyEpochStale { current: u64, received: u64 },
    /// A State claims a provisioned future epoch that is not durably active.
    StateKeyEpochNotActive { current: u64, received: u64 },
    /// One semantic digest appears in both Event and State namespaces.
    SemanticNamespaceCollision { semantic_id: [u8; 32] },
    /// A core Record capability did not match its exact sealed bytes or payload.
    RecordVerification(String),
    /// Source-authenticated Record metadata was internally inconsistent.
    InvalidSemanticRecord(&'static str),
    /// A new Record publisher cannot fit in the exact topic/scope causal frontier.
    RecordCausalFrontierLimitExceeded { current: usize, limit: usize },
    /// One semantic Record was replayed with a different exact representation.
    RecordRepresentationConflict {
        semantic_id: RecordSemanticId,
        accepted_envelope_id: RecordTransferId,
        received_envelope_id: RecordTransferId,
    },
    /// An optimistic Record publisher reservation changed before commit.
    RecordReservationChanged,
    /// A Record operation key was empty or exceeded its explicit bound.
    InvalidRecordOperationKey { length: usize },
    /// A Record operation key was replayed with another public-request intent.
    RecordOperationConflict,
    /// The dedicated durable Record operation row cap was reached.
    RecordOperationLimitExceeded { current: u64, limit: u64 },
    /// Retaining another Record operation would exceed its dedicated byte cap.
    RecordOperationByteLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    /// One exact-key Record projection exceeded its retained-version bound.
    RecordProjectionLimitExceeded { current: usize, limit: usize },
    /// A prepared Record projection no longer matches durable structure or policy.
    RecordProjectionPlanChanged,
    /// A durable Record subscription operation key was empty or over its bound.
    InvalidRecordSubscriptionKey { length: usize },
    /// The dedicated durable Record subscription cap was reached.
    RecordSubscriptionLimitExceeded { current: u64, limit: u64 },
    /// The dedicated unacknowledged Record projection-delivery cap was reached.
    RecordPendingDeliveryLimitExceeded { current: u64, limit: u64 },
    /// The durable Record acknowledgement-receipt cap was reached.
    RecordAcknowledgementReceiptLimitExceeded { current: u64, limit: u64 },
    /// Pending and acknowledged Record projection rows exhausted their shared bound.
    RecordDeliveryLedgerLimitExceeded { current: u64, limit: u64 },
    /// A Record subscription operation key was replayed with another specification.
    RecordSubscriptionConflict,
    /// The requested durable Record subscription does not exist.
    RecordSubscriptionNotFound,
    /// One bounded Record subscription poll limit was invalid.
    RecordSubscriptionPollLimitExceeded { requested: usize, maximum: usize },
    /// A prepared Record poll no longer matches its exact snapshot or ledger.
    RecordSubscriptionPlanChanged,
    /// A selected Record projection was never durably delivered by this subscription.
    RecordDeliveryNotFound,
    /// Opaque Record delivery-token bytes have an unknown version or zero counter.
    InvalidRecordDeliveryToken,
    /// A Record delivery token is not bound to the supplied subscription and projection.
    RecordDeliveryTokenBindingMismatch,
    /// The durable Record delivery-attempt counter is exhausted.
    RecordDeliveryAttemptExhausted,
    /// The durable Record projection-tenure counter is exhausted.
    RecordDeliveryTenureExhausted,
    /// An acknowledgement token belongs to another incarnation of the stable subscription ID.
    RecordSubscriptionIncarnationChanged { current: u64, received: u64 },
    /// An acknowledgement token belongs to another head-set tenure.
    RecordDeliveryTenureChanged { current: u64, received: u64 },
    /// An acknowledgement token names an attempt not issued in its tenure.
    RecordDeliveryAttemptChanged { current: u64, received: u64 },
    /// The durable Record selector generation changed after poll preparation.
    RecordSelectorGenerationChanged,
    /// An ordinary publication would implicitly collapse multiple conflict heads.
    RecordConflictRequiresResolution,
    /// A durable Record table or index disagreed with its paired authority row.
    RecordInvariant(&'static str),
    /// A Record publisher was revoked by the applied mission-control prefix.
    RecordPublisherRevoked(NodeId),
    /// A Record uses a scope key epoch older than durable control policy.
    RecordKeyEpochStale { current: u64, received: u64 },
    /// A Record claims a provisioned future epoch that is not durably active.
    RecordKeyEpochNotActive { current: u64, received: u64 },
    /// A durable Blob subscription operation key was empty or over its bound.
    InvalidBlobSubscriptionKey { length: usize },
    /// The dedicated durable Blob subscription cap was reached.
    BlobSubscriptionLimitExceeded { current: u64, limit: u64 },
    /// The dedicated unacknowledged Blob delivery cap was reached.
    BlobPendingDeliveryLimitExceeded { current: u64, limit: u64 },
    /// The durable Blob acknowledgement-receipt cap was reached.
    BlobAcknowledgementReceiptLimitExceeded { current: u64, limit: u64 },
    /// Pending and acknowledged Blob delivery rows exhausted their shared bound.
    BlobDeliveryLedgerLimitExceeded { current: u64, limit: u64 },
    /// A Blob subscription operation key was replayed with another specification.
    BlobSubscriptionConflict,
    /// The requested durable Blob subscription does not exist.
    BlobSubscriptionNotFound,
    /// One bounded Blob subscription poll limit was invalid.
    BlobSubscriptionPollLimitExceeded { requested: usize, maximum: usize },
    /// A prepared Blob poll no longer matches its exact snapshot or ledger.
    BlobSubscriptionPlanChanged,
    /// A selected Blob publication was never durably delivered by this subscription.
    BlobDeliveryNotFound,
    /// Opaque Blob delivery-token bytes have an unknown version or zero counter.
    InvalidBlobDeliveryToken,
    /// A Blob delivery token is not bound to the supplied subscription and publication.
    BlobDeliveryTokenBindingMismatch,
    /// The durable Blob delivery-attempt counter is exhausted.
    BlobDeliveryAttemptExhausted,
    /// The durable Blob visibility-tenure counter is exhausted.
    BlobDeliveryTenureExhausted,
    /// An acknowledgement token belongs to another incarnation of the stable subscription ID.
    BlobSubscriptionIncarnationChanged { current: u64, received: u64 },
    /// An acknowledgement token belongs to another active-publication tenure.
    BlobDeliveryTenureChanged { current: u64, received: u64 },
    /// An acknowledgement token names an attempt not issued in its tenure.
    BlobDeliveryAttemptChanged { current: u64, received: u64 },
    /// The durable Blob selector generation changed after poll preparation.
    BlobSelectorGenerationChanged,
    /// A durable Blob subscription table or index disagreed with its authority row.
    BlobInvariant(&'static str),
    /// One Event cursor request exceeded the explicit page bound.
    EventPageLimitExceeded {
        /// Requested number of rows.
        requested: usize,
        /// Maximum rows accepted in one request.
        maximum: usize,
    },
    /// A durable Event subscription operation key was empty or over its bound.
    InvalidEventSubscriptionKey {
        /// Observed key length.
        length: usize,
    },
    /// The dedicated durable Event subscription cap was reached.
    EventSubscriptionLimitExceeded { current: u64, limit: u64 },
    /// The dedicated unacknowledged Event delivery cap was reached.
    EventPendingDeliveryLimitExceeded { current: u64, limit: u64 },
    /// The durable Event acknowledgement-receipt cap was reached.
    EventAcknowledgementReceiptLimitExceeded { current: u64, limit: u64 },
    /// Pending and acknowledged delivery rows exhausted their shared bound.
    EventDeliveryLedgerLimitExceeded { current: u64, limit: u64 },
    /// An Event subscription operation key was replayed with another specification.
    EventSubscriptionConflict,
    /// The requested durable Event subscription does not exist.
    EventSubscriptionNotFound,
    /// Carry selectors cannot be polled or acknowledged as application subscriptions.
    EventSubscriptionNotConsumable,
    /// One bounded Event subscription poll limit was invalid.
    EventSubscriptionPollLimitExceeded { requested: usize, maximum: usize },
    /// A prepared poll no longer matches the durable cursor or pending attempts.
    EventSubscriptionPlanChanged,
    /// A prepared exact-stream gap scan no longer matches durable structure or policy.
    EventGapScanPlanChanged,
    /// A selected Event was never durably delivered by this subscription.
    EventDeliveryNotFound,
    /// The durable delivery-attempt counter is exhausted.
    EventDeliveryAttemptExhausted,
    /// The canonical receive-selector state changed or belongs to another store.
    EventSelectorRevisionChanged,
    /// The exact replication snapshot does not select this Event for receipt.
    EventReplicationNotSelected,
    /// The exact replication snapshot selects this Event only for Carry retention.
    EventReplicationNotConsumable,
    /// A reactive predecessor was not an accepted semantic Event.
    MissingReactionPredecessor { semantic_id: EventSemanticId },
    /// A reaction reservation did not causally observe its accepted predecessor.
    ReactionContextMissing { semantic_id: EventSemanticId },
    /// A durable semantic table or index disagreed with its paired authority row.
    SemanticInvariant(&'static str),
    /// The bounded route-only cache reached its item-count limit.
    RouteCacheItemLimitExceeded { current: u64, limit: u64 },
    /// Retaining more exact route-only bytes would exceed the cache byte limit.
    RouteCacheByteLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    /// Semantic/cache state has not been bound to a stable mission authority.
    MissionNotBound,
    /// A token or requested reopen belongs to another stable mission authority.
    MissionAuthorityMismatch { bound: NodeId, received: NodeId },
    /// A policy-aware reopen requested a different complete security profile.
    SecurityProfileMismatch { bound: u16, received: u16 },
    /// An authenticated policy generation moved below the durable high-water.
    SecurityPolicyGenerationRollback { high_water: u64, received: u64 },
    /// Ordinary reopen cannot advance the authenticated policy high-water.
    SecurityPolicyGenerationAdvanceRequired { high_water: u64, received: u64 },
    /// Durable security-profile policy state is partial, malformed, or mission-detached.
    SecurityProfilePolicyInvariant(&'static str),
    /// A configured mutable-transfer peer set exceeds its durable bound.
    MutableTransferCursorPeerLimitExceeded { requested: usize, limit: usize },
    /// Inserting a new mutable-transfer cursor would exceed its dedicated row bound.
    MutableTransferCursorLimitExceeded { current: u64, limit: u64 },
    /// Durable mutable-transfer cursor metadata is malformed or overbound.
    MutableTransferCursorInvariant(&'static str),
    /// A configured Event-page attempt peer set exceeds its local allocation bound.
    EventPageAttemptCursorPeerLimitExceeded { requested: usize, limit: usize },
    /// Inserting Event-page attempt cursors would exceed their dedicated row bound.
    EventPageAttemptCursorLimitExceeded { current: u64, limit: u64 },
    /// Durable Event-page attempt cursor metadata is malformed or overbound.
    EventPageAttemptCursorInvariant(&'static str),
    /// One semantic claim reached its route-only representation cap.
    RouteCacheSemanticRepresentationLimit {
        semantic_id: EventSemanticId,
        current: u64,
        limit: u64,
    },
    /// An idempotent operation key was replayed with another causal predecessor.
    OperationPredecessorMismatch,
    /// A control policy snapshot cannot be issued or used while controls are pending.
    ControlPolicyUnsettled { pending: u64 },
    /// The expected exact control policy no longer matches durable state.
    ControlPolicyChanged,
    /// An Event publisher was revoked by the applied mission-control prefix.
    EventPublisherRevoked(NodeId),
    /// An Event uses a scope key epoch older than durable control policy.
    EventKeyEpochStale { current: u64, received: u64 },
    /// An Event uses a provisioned future epoch not yet activated by control policy.
    EventKeyEpochNotActive { current: u64, received: u64 },
    /// A core control capability did not match its exact source-sealed bytes.
    ControlVerification(String),
    /// Authenticated control claims were internally inconsistent.
    InvalidControl(&'static str),
    /// Two exact controls claim one stable-authority sequence or predecessor chain.
    ControlFork,
    /// A revocation generation or scope epoch moved backward or failed to increase.
    ControlRollback,
    /// A delegated source signer was already durably revoked.
    ControlSignerRevoked(NodeId),
    /// The stable mission authority was already durably revoked.
    ControlAuthorityRevoked(NodeId),
    /// A fresh-rekey recipient was already durably revoked.
    ControlRecipientRevoked(NodeId),
    /// Legacy scope rows must be freshly authenticated and backfilled before control mutation.
    ControlRecipientMetadataMigrationRequired { remaining: u64 },
    /// The optimistic local control reservation no longer matches the durable head.
    ControlReservationChanged,
    /// The stable mission-authority control sequence is exhausted.
    ControlSequenceExhausted,
    /// Durable control tables or indexes disagree.
    ControlInvariant(&'static str),
    /// A local scope-rekey publication intent was empty or non-canonical.
    InvalidControlPublicationIntent,
    /// Local scope-rekey commit omitted its required durable intent binding.
    MissingControlPublicationIntent,
    /// An applied scope-rekey has no local intent and cannot prove an exact retry.
    ControlPublicationIntentUnknown { transfer_id: ControlTransferId },
    /// A requested scope-rekey intent differs from the exact committed publication.
    ControlPublicationIntentConflict { transfer_id: ControlTransferId },
    /// The dedicated control item cap was reached.
    ControlItemLimitExceeded { current: u64, limit: u64 },
    /// Retaining an exact control would exceed the dedicated control byte cap.
    ControlByteLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    /// One exact digest appears in both Event and control transfer namespaces.
    TransferNamespaceCollision { transfer_id: [u8; 32] },
    /// The selected store backing did not enforce its second-writer exclusion lock.
    ProcessExclusiveLockUnavailable,
    /// The exact store already has another writable process/handle.
    StoreInUse,
    /// A normal open or data API reached a durably terminal store.
    StoreZeroized(StoreZeroizationState),
    /// The terminal schema is partial, corrupt, or disagrees with mission binding.
    ZeroizationInvariant(&'static str),
    /// A required nonsecret artifact descriptor was empty or over its bound.
    InvalidZeroizationDescriptor {
        /// Required artifact whose descriptor was invalid.
        artifact: ZeroizationArtifact,
        /// Observed descriptor byte length.
        length: usize,
    },
    /// A retry supplied artifact targets different from the durable intent.
    ZeroizationIntentConflict,
    /// A zeroization receipt/finalization step was requested out of order.
    ZeroizationOrderViolation(&'static str),
}

impl StoreError {
    /// Returns whether a read-only redb open was refused solely because writer recovery is needed.
    ///
    /// Callers may defer inspection only for this exact condition and must then
    /// acquire a writable store path whose first transaction enforces terminal
    /// state before any application schema access.
    pub const fn is_read_only_repair_required(&self) -> bool {
        // redb intentionally refuses allocator repair from a read-only handle
        // after an unclean exit; this was also observed after node SIGKILL.
        matches!(
            self,
            Self::Backend(redb::Error::RepairAborted)
                | Self::Custody(CustodyStoreError::LegacyCustodyMigrationRequired)
        )
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(error) => write!(formatter, "redb storage error: {error}"),
            Self::Blob(error) => write!(formatter, "{error}"),
            Self::Bridge(error) => write!(formatter, "{error}"),
            Self::Custody(error) => write!(formatter, "{error}"),
            Self::StorePath(error) => write!(formatter, "store path error: {error}"),
            Self::StoreBackingInvariant(reason) => {
                write!(formatter, "store backing-file invariant failed: {reason}")
            }
            Self::IdentityConflict { .. } => formatter
                .write_str("the item identifier is already committed with different opaque bytes"),
            Self::MissingAcceptanceMarker { .. } => {
                formatter.write_str("accepted item is missing its atomic acceptance marker")
            }
            Self::OrphanedAcceptanceMarker { .. } => {
                formatter.write_str("acceptance marker exists without its accepted item")
            }
            Self::InvalidStoredIdLength { table, length } => {
                write!(
                    formatter,
                    "{table} contains a {length}-byte item identifier"
                )
            }
            Self::ItemLimitExceeded { current, limit } => write!(
                formatter,
                "item count {current} is already at configured limit {limit}"
            ),
            Self::PayloadByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "accepting {incoming} charged logical payload bytes at current charged total {current} would exceed configured limit {limit}"
            ),
            Self::ItemCountAccountingOverflow => {
                formatter.write_str("durable item-count accounting overflow")
            }
            Self::PayloadByteAccountingOverflow => formatter.write_str(
                "physical accounted or charged logical payload-byte accounting overflow",
            ),
            Self::AccountingMismatch {
                field,
                durable,
                reconstructed,
            } => write!(
                formatter,
                "durable {field} accounting {durable} differs from reconstructed value {reconstructed}"
            ),
            Self::MissingAccountingMetadata { field } => {
                write!(
                    formatter,
                    "required durable accounting field {field} is absent"
                )
            }
            Self::AcceptanceMarkerExhausted => {
                formatter.write_str("the acceptance-marker counter is exhausted")
            }
            Self::SemanticVerification(error) => {
                write!(formatter, "source Event verification failed: {error}")
            }
            Self::InvalidSemanticEvent(reason) => {
                write!(formatter, "invalid source-authenticated Event: {reason}")
            }
            Self::AuthenticatedCustodyAgeRequired => formatter
                .write_str("finite-TTL Event requires authenticated cumulative custody tracking"),
            Self::SemanticRepresentationConflict { .. } => formatter
                .write_str("semantic item was replayed with a different source-sealed envelope"),
            Self::CausalEquivocation { counter, .. } => {
                write!(
                    formatter,
                    "publisher reused accepted causal counter {counter}"
                )
            }
            Self::EventEquivocation { sequence, .. } => {
                write!(
                    formatter,
                    "publisher reused accepted Event sequence {sequence}"
                )
            }
            Self::ReservationChanged => {
                formatter.write_str("durable Event reservation changed before commit")
            }
            Self::InvalidEventOperationKey { length } => write!(
                formatter,
                "Event operation key length {length} is outside 1..={MAX_EVENT_OPERATION_KEY_BYTES}"
            ),
            Self::EventOperationConflict => {
                formatter.write_str("Event operation retry differs from its durable public intent")
            }
            Self::EventOperationMigrationMissingMissionBinding => {
                formatter.write_str("Event operation migration lacks a mission binding")
            }
            Self::EventOperationMigrationMissingAuthenticatedIntent => {
                formatter.write_str("Event operation migration lacks authenticated intent")
            }
            Self::EventOperationMigrationFingerprintCollision => {
                formatter.write_str("Event operation migration fingerprint collision")
            }
            Self::EventOperationMigrationAliasOverflow => {
                formatter.write_str("Event operation migration exceeds the alias limit")
            }
            Self::EventOperationMigrationDestinationCapacity => {
                formatter.write_str("Event operation migration exceeds destination capacity")
            }
            Self::EventOperationAuditCancelled => {
                formatter.write_str("Event operation audit cancelled before completion")
            }
            Self::EventOperationRetirementInvariant(error) => {
                write!(formatter, "Event operation retirement invariant: {error}")
            }
            Self::EventOperationLimitExceeded { current, limit } => write!(
                formatter,
                "Event operation count {current} is at dedicated limit {limit}"
            ),
            Self::EventOperationByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "retaining {incoming} Event operation bytes at {current} would exceed dedicated limit {limit}"
            ),
            Self::NumberedEventOperation(error) => write!(formatter, "{error}"),
            Self::StateVerification(error) => {
                write!(formatter, "source State verification failed: {error}")
            }
            Self::InvalidSemanticState(reason) => {
                write!(formatter, "invalid source-authenticated State: {reason}")
            }
            Self::StateCausalFrontierLimitExceeded { current, limit } => write!(
                formatter,
                "State causal frontier publisher count {current} is at limit {limit}"
            ),
            Self::StateRepresentationConflict { .. } => formatter
                .write_str("semantic State was replayed with another source representation"),
            Self::StateReservationChanged => {
                formatter.write_str("durable State reservation changed before commit")
            }
            Self::InvalidStateOperationKey { length } => write!(
                formatter,
                "State operation key length {length} is outside 1..={MAX_STATE_OPERATION_KEY_BYTES}"
            ),
            Self::StateOperationConflict => {
                formatter.write_str("State operation retry differs from its durable request intent")
            }
            Self::StateOperationLimitExceeded { current, limit } => write!(
                formatter,
                "State operation count {current} is at dedicated limit {limit}"
            ),
            Self::StateOperationByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "retaining {incoming} State operation bytes at {current} would exceed dedicated limit {limit}"
            ),
            Self::StateProjectionLimitExceeded { current, limit } => write!(
                formatter,
                "State key has {current} retained versions beyond projection limit {limit}"
            ),
            Self::StateProjectionPlanChanged => {
                formatter.write_str("durable State projection changed; prepare and verify again")
            }
            Self::InvalidStateSubscriptionKey { length } => write!(
                formatter,
                "State subscription key length {length} is outside 1..={MAX_STATE_SUBSCRIPTION_KEY_BYTES}"
            ),
            Self::StateSubscriptionLimitExceeded { current, limit } => write!(
                formatter,
                "State subscription count {current} is at dedicated limit {limit}"
            ),
            Self::StatePendingDeliveryLimitExceeded { current, limit } => write!(
                formatter,
                "pending State delivery count {current} is at dedicated limit {limit}"
            ),
            Self::StateAcknowledgementReceiptLimitExceeded { current, limit } => write!(
                formatter,
                "State acknowledgement receipt count {current} is at dedicated limit {limit}"
            ),
            Self::StateDeliveryLedgerLimitExceeded { current, limit } => write!(
                formatter,
                "combined pending and acknowledged State delivery count {current} exceeds shared limit {limit}"
            ),
            Self::StateSubscriptionConflict => formatter
                .write_str("State subscription retry differs from its durable specification"),
            Self::StateSubscriptionNotFound => {
                formatter.write_str("durable State subscription was not found")
            }
            Self::StateSubscriptionPollLimitExceeded { requested, maximum } => write!(
                formatter,
                "State subscription poll request {requested} exceeds maximum {maximum}"
            ),
            Self::StateSubscriptionPlanChanged => {
                formatter.write_str("durable State subscription poll state changed; prepare again")
            }
            Self::StateDeliveryNotFound => {
                formatter.write_str("semantic State was not delivered by this subscription")
            }
            Self::InvalidStateDeliveryToken => {
                formatter.write_str("State delivery token bytes are invalid")
            }
            Self::StateDeliveryTokenBindingMismatch => formatter
                .write_str("State delivery token is bound to another subscription or State"),
            Self::StateDeliveryAttemptExhausted => {
                formatter.write_str("State delivery attempt counter is exhausted")
            }
            Self::StateDeliveryTenureExhausted => {
                formatter.write_str("State delivery tenure counter is exhausted")
            }
            Self::StateSubscriptionIncarnationChanged { current, received } => write!(
                formatter,
                "State subscription incarnation changed from token {received} to {current}"
            ),
            Self::StateDeliveryTenureChanged { current, received } => write!(
                formatter,
                "State delivery tenure changed from token {received} to {current}"
            ),
            Self::StateDeliveryAttemptChanged { current, received } => write!(
                formatter,
                "State delivery token attempt {received} was not issued through {current}"
            ),
            Self::StateSelectorGenerationChanged => {
                formatter.write_str("durable State receive-selector state changed")
            }
            Self::StateInvariant(reason) => {
                write!(
                    formatter,
                    "durable semantic State invariant failed: {reason}"
                )
            }
            Self::StatePublisherRevoked(_) => {
                formatter.write_str("State publisher is durably revoked")
            }
            Self::StateKeyEpochStale { current, received } => write!(
                formatter,
                "State key epoch {received} is older than durable scope epoch {current}"
            ),
            Self::StateKeyEpochNotActive { current, received } => write!(
                formatter,
                "State key epoch {received} is not the active scope epoch {current}"
            ),
            Self::SemanticNamespaceCollision { .. } => {
                formatter.write_str("one semantic digest appears in multiple semantic namespaces")
            }
            Self::RecordVerification(error) => {
                write!(formatter, "source Record verification failed: {error}")
            }
            Self::InvalidSemanticRecord(reason) => {
                write!(formatter, "invalid source-authenticated Record: {reason}")
            }
            Self::RecordCausalFrontierLimitExceeded { current, limit } => write!(
                formatter,
                "Record causal frontier publisher count {current} is at limit {limit}"
            ),
            Self::RecordRepresentationConflict { .. } => formatter
                .write_str("semantic Record was replayed with another source representation"),
            Self::RecordReservationChanged => {
                formatter.write_str("durable Record reservation changed before commit")
            }
            Self::InvalidRecordOperationKey { length } => write!(
                formatter,
                "Record operation key length {length} is outside 1..={MAX_RECORD_OPERATION_KEY_BYTES}"
            ),
            Self::RecordOperationConflict => formatter
                .write_str("Record operation retry differs from its durable request intent"),
            Self::RecordOperationLimitExceeded { current, limit } => write!(
                formatter,
                "Record operation count {current} is at dedicated limit {limit}"
            ),
            Self::RecordOperationByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "retaining {incoming} Record operation bytes at {current} would exceed dedicated limit {limit}"
            ),
            Self::RecordProjectionLimitExceeded { current, limit } => write!(
                formatter,
                "Record key has {current} retained versions beyond projection limit {limit}"
            ),
            Self::RecordProjectionPlanChanged => {
                formatter.write_str("durable Record projection changed; prepare and verify again")
            }
            Self::InvalidRecordSubscriptionKey { length } => write!(
                formatter,
                "Record subscription key length {length} is outside 1..={MAX_RECORD_SUBSCRIPTION_KEY_BYTES}"
            ),
            Self::RecordSubscriptionLimitExceeded { current, limit } => write!(
                formatter,
                "Record subscription count {current} is at dedicated limit {limit}"
            ),
            Self::RecordPendingDeliveryLimitExceeded { current, limit } => write!(
                formatter,
                "pending Record projection delivery count {current} is at dedicated limit {limit}"
            ),
            Self::RecordAcknowledgementReceiptLimitExceeded { current, limit } => write!(
                formatter,
                "Record acknowledgement receipt count {current} is at dedicated limit {limit}"
            ),
            Self::RecordDeliveryLedgerLimitExceeded { current, limit } => write!(
                formatter,
                "combined pending and acknowledged Record projection count {current} exceeds shared limit {limit}"
            ),
            Self::RecordSubscriptionConflict => formatter
                .write_str("Record subscription retry differs from its durable specification"),
            Self::RecordSubscriptionNotFound => {
                formatter.write_str("durable Record subscription was not found")
            }
            Self::RecordSubscriptionPollLimitExceeded { requested, maximum } => write!(
                formatter,
                "Record subscription poll request {requested} exceeds maximum {maximum}"
            ),
            Self::RecordSubscriptionPlanChanged => {
                formatter.write_str("durable Record subscription poll state changed; prepare again")
            }
            Self::RecordDeliveryNotFound => {
                formatter.write_str("Record projection was not delivered by this subscription")
            }
            Self::InvalidRecordDeliveryToken => {
                formatter.write_str("Record delivery token bytes are invalid")
            }
            Self::RecordDeliveryTokenBindingMismatch => formatter
                .write_str("Record delivery token is bound to another subscription or projection"),
            Self::RecordDeliveryAttemptExhausted => {
                formatter.write_str("Record delivery attempt counter is exhausted")
            }
            Self::RecordDeliveryTenureExhausted => {
                formatter.write_str("Record delivery tenure counter is exhausted")
            }
            Self::RecordSubscriptionIncarnationChanged { current, received } => write!(
                formatter,
                "Record subscription incarnation changed from token {received} to {current}"
            ),
            Self::RecordDeliveryTenureChanged { current, received } => write!(
                formatter,
                "Record delivery tenure changed from token {received} to {current}"
            ),
            Self::RecordDeliveryAttemptChanged { current, received } => write!(
                formatter,
                "Record delivery token attempt {received} was not issued through {current}"
            ),
            Self::RecordSelectorGenerationChanged => {
                formatter.write_str("durable Record receive-selector state changed")
            }
            Self::RecordConflictRequiresResolution => {
                formatter.write_str("Record conflict requires an explicit stale-guarded resolution")
            }
            Self::RecordInvariant(reason) => write!(
                formatter,
                "durable semantic Record invariant failed: {reason}"
            ),
            Self::RecordPublisherRevoked(_) => {
                formatter.write_str("Record publisher is durably revoked")
            }
            Self::RecordKeyEpochStale { current, received } => write!(
                formatter,
                "Record key epoch {received} is older than durable scope epoch {current}"
            ),
            Self::RecordKeyEpochNotActive { current, received } => write!(
                formatter,
                "Record key epoch {received} is not the active scope epoch {current}"
            ),
            Self::InvalidBlobSubscriptionKey { length } => write!(
                formatter,
                "Blob subscription key length {length} is outside 1..={MAX_BLOB_SUBSCRIPTION_KEY_BYTES}"
            ),
            Self::BlobSubscriptionLimitExceeded { current, limit } => write!(
                formatter,
                "Blob subscription count {current} is at dedicated limit {limit}"
            ),
            Self::BlobPendingDeliveryLimitExceeded { current, limit } => write!(
                formatter,
                "pending Blob delivery count {current} is at dedicated limit {limit}"
            ),
            Self::BlobAcknowledgementReceiptLimitExceeded { current, limit } => write!(
                formatter,
                "Blob acknowledgement receipt count {current} is at dedicated limit {limit}"
            ),
            Self::BlobDeliveryLedgerLimitExceeded { current, limit } => write!(
                formatter,
                "combined pending and acknowledged Blob delivery count {current} exceeds shared limit {limit}"
            ),
            Self::BlobSubscriptionConflict => formatter
                .write_str("Blob subscription retry differs from its durable specification"),
            Self::BlobSubscriptionNotFound => {
                formatter.write_str("durable Blob subscription was not found")
            }
            Self::BlobSubscriptionPollLimitExceeded { requested, maximum } => write!(
                formatter,
                "Blob subscription poll request {requested} exceeds maximum {maximum}"
            ),
            Self::BlobSubscriptionPlanChanged => {
                formatter.write_str("durable Blob subscription poll state changed; prepare again")
            }
            Self::BlobDeliveryNotFound => {
                formatter.write_str("Blob publication was not delivered by this subscription")
            }
            Self::InvalidBlobDeliveryToken => {
                formatter.write_str("Blob delivery token bytes are invalid")
            }
            Self::BlobDeliveryTokenBindingMismatch => formatter
                .write_str("Blob delivery token is bound to another subscription or publication"),
            Self::BlobDeliveryAttemptExhausted => {
                formatter.write_str("Blob delivery attempt counter is exhausted")
            }
            Self::BlobDeliveryTenureExhausted => {
                formatter.write_str("Blob delivery tenure counter is exhausted")
            }
            Self::BlobSubscriptionIncarnationChanged { current, received } => write!(
                formatter,
                "Blob subscription incarnation changed from token {received} to {current}"
            ),
            Self::BlobDeliveryTenureChanged { current, received } => write!(
                formatter,
                "Blob delivery tenure changed from token {received} to {current}"
            ),
            Self::BlobDeliveryAttemptChanged { current, received } => write!(
                formatter,
                "Blob delivery token attempt {received} was not issued through {current}"
            ),
            Self::BlobSelectorGenerationChanged => {
                formatter.write_str("durable Blob receive-selector state changed")
            }
            Self::BlobInvariant(reason) => write!(
                formatter,
                "durable Blob subscription invariant failed: {reason}"
            ),
            Self::EventPageLimitExceeded { requested, maximum } => write!(
                formatter,
                "Event page request {requested} exceeds maximum {maximum}"
            ),
            Self::InvalidEventSubscriptionKey { length } => write!(
                formatter,
                "Event subscription key length {length} is outside 1..={MAX_EVENT_SUBSCRIPTION_KEY_BYTES}"
            ),
            Self::EventSubscriptionLimitExceeded { current, limit } => write!(
                formatter,
                "Event subscription count {current} is at dedicated limit {limit}"
            ),
            Self::EventPendingDeliveryLimitExceeded { current, limit } => write!(
                formatter,
                "pending Event delivery count {current} is at dedicated limit {limit}"
            ),
            Self::EventAcknowledgementReceiptLimitExceeded { current, limit } => write!(
                formatter,
                "Event acknowledgement receipt count {current} is at dedicated limit {limit}"
            ),
            Self::EventDeliveryLedgerLimitExceeded { current, limit } => write!(
                formatter,
                "combined pending and acknowledged Event delivery count {current} exceeds shared limit {limit}"
            ),
            Self::EventSubscriptionConflict => formatter
                .write_str("Event subscription retry differs from its durable specification"),
            Self::EventSubscriptionNotFound => {
                formatter.write_str("durable Event subscription was not found")
            }
            Self::EventSubscriptionNotConsumable => {
                formatter.write_str("Carry Event selector has no application delivery surface")
            }
            Self::EventSubscriptionPollLimitExceeded { requested, maximum } => write!(
                formatter,
                "Event subscription poll request {requested} exceeds maximum {maximum}"
            ),
            Self::EventSubscriptionPlanChanged => {
                formatter.write_str("durable Event subscription poll state changed; prepare again")
            }
            Self::EventGapScanPlanChanged => formatter
                .write_str("durable Event gap scan state changed; prepare and verify again"),
            Self::EventDeliveryNotFound => {
                formatter.write_str("semantic Event was not delivered by this subscription")
            }
            Self::EventDeliveryAttemptExhausted => {
                formatter.write_str("Event delivery attempt counter is exhausted")
            }
            Self::EventSelectorRevisionChanged => {
                formatter.write_str("durable Event receive-selector state changed")
            }
            Self::EventReplicationNotSelected => {
                formatter.write_str("exact Event replication snapshot selects receive-none")
            }
            Self::EventReplicationNotConsumable => {
                formatter.write_str("exact Event replication snapshot selects Carry, not Consume")
            }
            Self::MissingReactionPredecessor { .. } => {
                formatter.write_str("reactive predecessor is not an accepted semantic Event")
            }
            Self::ReactionContextMissing { .. } => formatter
                .write_str("reactive Event does not causally observe its accepted predecessor"),
            Self::SemanticInvariant(reason) => {
                write!(
                    formatter,
                    "durable semantic Event invariant failed: {reason}"
                )
            }
            Self::RouteCacheItemLimitExceeded { current, limit } => write!(
                formatter,
                "route-only Event cache count {current} is at limit {limit}"
            ),
            Self::RouteCacheByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "retaining {incoming} route-only bytes at current total {current} would exceed limit {limit}"
            ),
            Self::MissionNotBound => {
                formatter.write_str("semantic Event store is not bound to a mission authority")
            }
            Self::MissionAuthorityMismatch { .. } => {
                formatter.write_str("semantic Event token belongs to a different mission authority")
            }
            Self::SecurityProfileMismatch { bound, received } => write!(
                formatter,
                "security profile {received:#06x} differs from durable profile {bound:#06x}"
            ),
            Self::SecurityPolicyGenerationRollback {
                high_water,
                received,
            } => write!(
                formatter,
                "security-policy generation {received} is below durable high-water {high_water}"
            ),
            Self::SecurityPolicyGenerationAdvanceRequired {
                high_water,
                received,
            } => write!(
                formatter,
                "security-policy generation {received} exceeds durable high-water {high_water}; use the explicit binding path"
            ),
            Self::SecurityProfilePolicyInvariant(reason) => write!(
                formatter,
                "durable security-profile policy invariant failed: {reason}"
            ),
            Self::MutableTransferCursorPeerLimitExceeded { requested, limit } => write!(
                formatter,
                "mutable-transfer cursor peer count {requested} exceeds limit {limit}"
            ),
            Self::MutableTransferCursorLimitExceeded { current, limit } => write!(
                formatter,
                "mutable-transfer cursor row count {current} is at limit {limit}"
            ),
            Self::MutableTransferCursorInvariant(reason) => write!(
                formatter,
                "durable mutable-transfer cursor invariant failed: {reason}"
            ),
            Self::EventPageAttemptCursorPeerLimitExceeded { requested, limit } => write!(
                formatter,
                "Event-page attempt cursor peer count {requested} exceeds limit {limit}"
            ),
            Self::EventPageAttemptCursorLimitExceeded { current, limit } => write!(
                formatter,
                "Event-page attempt cursor row count {current} is at limit {limit}"
            ),
            Self::EventPageAttemptCursorInvariant(reason) => write!(
                formatter,
                "durable Event-page attempt cursor invariant failed: {reason}"
            ),
            Self::RouteCacheSemanticRepresentationLimit { current, limit, .. } => write!(
                formatter,
                "route-only semantic claim has {current} representations at limit {limit}"
            ),
            Self::OperationPredecessorMismatch => {
                formatter.write_str("Event operation key was replayed with a different predecessor")
            }
            Self::ControlPolicyUnsettled { pending } => write!(
                formatter,
                "control policy has {pending} pending chain links and cannot authorize Event I/O"
            ),
            Self::ControlPolicyChanged => {
                formatter.write_str("exact durable control policy changed")
            }
            Self::EventPublisherRevoked(_) => {
                formatter.write_str("Event publisher is durably revoked")
            }
            Self::EventKeyEpochStale { current, received } => write!(
                formatter,
                "Event key epoch {received} is older than durable scope epoch {current}"
            ),
            Self::EventKeyEpochNotActive { current, received } => write!(
                formatter,
                "Event key epoch {received} is newer than active scope epoch {current}"
            ),
            Self::ControlVerification(error) => {
                write!(formatter, "source control verification failed: {error}")
            }
            Self::InvalidControl(reason) => {
                write!(formatter, "invalid source-authenticated control: {reason}")
            }
            Self::ControlFork => formatter.write_str("mission control-chain fork detected"),
            Self::ControlRollback => {
                formatter.write_str("mission control effect generation or epoch rollback detected")
            }
            Self::ControlSignerRevoked(_) => {
                formatter.write_str("delegated mission-control signer is revoked")
            }
            Self::ControlAuthorityRevoked(_) => {
                formatter.write_str("stable mission-control authority is revoked")
            }
            Self::ControlRecipientRevoked(_) => {
                formatter.write_str("scope-rekey recipient is durably revoked")
            }
            Self::ControlRecipientMetadataMigrationRequired { remaining } => write!(
                formatter,
                "{remaining} legacy scope controls require authenticated recipient backfill"
            ),
            Self::ControlReservationChanged => {
                formatter.write_str("durable mission-control head changed; reserve and seal again")
            }
            Self::ControlSequenceExhausted => {
                formatter.write_str("mission-control sequence is exhausted")
            }
            Self::ControlInvariant(reason) => {
                write!(
                    formatter,
                    "durable mission-control invariant failed: {reason}"
                )
            }
            Self::InvalidControlPublicationIntent => {
                formatter.write_str("local scope-rekey publication intent is invalid")
            }
            Self::MissingControlPublicationIntent => formatter
                .write_str("local scope-rekey commit is missing its durable publication intent"),
            Self::ControlPublicationIntentUnknown { .. } => {
                formatter.write_str("applied scope-rekey has no durable local publication intent")
            }
            Self::ControlPublicationIntentConflict { .. } => {
                formatter.write_str("scope-rekey retry differs from its durable publication intent")
            }
            Self::ControlItemLimitExceeded { current, limit } => write!(
                formatter,
                "mission-control count {current} is at dedicated limit {limit}"
            ),
            Self::ControlByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "retaining {incoming} control bytes at current total {current} would exceed dedicated limit {limit}"
            ),
            Self::TransferNamespaceCollision { .. } => formatter.write_str(
                "one exact digest appears in both Event and mission-control transfer namespaces",
            ),
            Self::ProcessExclusiveLockUnavailable => {
                formatter.write_str("store backing did not enforce exclusive writer ownership")
            }
            Self::StoreInUse => formatter.write_str("store already has a writable owner"),
            Self::StoreZeroized(state) => {
                write!(
                    formatter,
                    "store is terminally locked out in {state:?} state"
                )
            }
            Self::ZeroizationInvariant(reason) => {
                write!(formatter, "durable zeroization invariant failed: {reason}")
            }
            Self::InvalidZeroizationDescriptor { artifact, length } => write!(
                formatter,
                "{artifact:?} zeroization descriptor length {length} is outside 1..={MAX_ZEROIZATION_DESCRIPTOR_BYTES}"
            ),
            Self::ZeroizationIntentConflict => formatter
                .write_str("zeroization retry targets differ from the durable artifact intent"),
            Self::ZeroizationOrderViolation(reason) => {
                write!(
                    formatter,
                    "zeroization cleanup step is out of order: {reason}"
                )
            }
        }
    }
}

impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Backend(error) => Some(error),
            Self::Blob(error) => Some(error),
            Self::Bridge(error) => Some(error),
            Self::Custody(error) => Some(error),
            Self::NumberedEventOperation(error) => Some(error),
            Self::EventOperationRetirementInvariant(error) => Some(error.as_ref()),
            Self::StorePath(error) => Some(error),
            _ => None,
        }
    }
}

impl From<BlobStoreError> for StoreError {
    fn from(error: BlobStoreError) -> Self {
        Self::Blob(error)
    }
}

impl From<BridgeStoreError> for StoreError {
    fn from(error: BridgeStoreError) -> Self {
        Self::Bridge(error)
    }
}

impl From<CustodyStoreError> for StoreError {
    fn from(error: CustodyStoreError) -> Self {
        Self::Custody(error)
    }
}

impl From<NumberedEventOperationError> for StoreError {
    fn from(error: NumberedEventOperationError) -> Self {
        Self::NumberedEventOperation(error)
    }
}

macro_rules! impl_backend_conversion {
    ($($error:ty),+ $(,)?) => {
        $(
            impl From<$error> for StoreError {
                fn from(error: $error) -> Self {
                    Self::Backend(error.into())
                }
            }
        )+
    };
}

impl_backend_conversion!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    redb::SetDurabilityError,
);

#[derive(Clone, Copy)]
enum EventOrigin {
    Local,
    Remote,
}

#[derive(Clone, Copy)]
enum EventAdmissionGuard<'a> {
    Current,
    Control(&'a ControlPolicySnapshot),
    Replication {
        expected: &'a EventReplicationPolicySnapshot,
        requirement: EventReplicationRequirement,
    },
}

#[derive(Clone, Copy)]
enum EventReplicationRequirement {
    Receive,
    Consume,
}

struct PreparedEvent {
    mission_authority: NodeId,
    transfer_id: EventTransferId,
    semantic_id: EventSemanticId,
    header: EnvelopeHeader,
    sealed: Vec<u8>,
    encoded_metadata: Vec<u8>,
}

impl PreparedEvent {
    fn from_verified(
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
        origin: EventOrigin,
    ) -> Result<Self, StoreError> {
        Self::from_verified_internal(event, sealed, origin, false)
    }

    fn from_verified_with_custody(
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
        origin: EventOrigin,
    ) -> Result<Self, StoreError> {
        Self::from_verified_internal(event, sealed, origin, true)
    }

    fn from_verified_internal(
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
        origin: EventOrigin,
        authenticated_custody: bool,
    ) -> Result<Self, StoreError> {
        event
            .verify_exact_sealed(sealed)
            .map_err(|error| StoreError::SemanticVerification(error.to_string()))?;
        if event.ttl_ms().is_some() && !event.tombstone() && !authenticated_custody {
            return Err(StoreError::AuthenticatedCustodyAgeRequired);
        }
        if matches!(origin, EventOrigin::Local) {
            event
                .ensure_live_for_local_publication()
                .map_err(|error| StoreError::SemanticVerification(error.to_string()))?;
        } else if !authenticated_custody {
            event
                .ensure_remote_acceptance_without_forwarding_age()
                .map_err(|error| StoreError::SemanticVerification(error.to_string()))?;
        }
        let header = event.header().clone();
        validate_event_header(&header)?;
        let transfer_id = EventTransferId::new(event.envelope_id());
        let semantic_id = EventSemanticId::new(event.item_id());
        let encoded_metadata = encode_event_metadata(transfer_id, semantic_id, &header)?;
        Ok(Self {
            mission_authority: event.mission_authority_id(),
            transfer_id,
            semantic_id,
            header,
            sealed: sealed.to_vec(),
            encoded_metadata,
        })
    }
}

struct PreparedState {
    mission_authority: NodeId,
    transfer_id: StateTransferId,
    semantic_id: StateSemanticId,
    header: EnvelopeHeader,
    sealed: Vec<u8>,
    encoded_metadata: Vec<u8>,
}

impl PreparedState {
    fn from_verified(
        state: &ContentVerifiedStateEnvelope,
        sealed: &[u8],
    ) -> Result<Self, StoreError> {
        state
            .verify_exact_sealed(sealed)
            .map_err(|error| StoreError::StateVerification(error.to_string()))?;
        state
            .ensure_live_for_local_publication()
            .map_err(|error| StoreError::StateVerification(error.to_string()))?;
        let header = state.header().clone();
        validate_state_header(&header)?;
        let transfer_id = StateTransferId::new(state.envelope_id());
        let semantic_id = StateSemanticId::new(state.item_id());
        let encoded_metadata = encode_state_metadata(transfer_id, semantic_id, &header)?;
        Ok(Self {
            mission_authority: state.mission_authority_id(),
            transfer_id,
            semantic_id,
            header,
            sealed: sealed.to_vec(),
            encoded_metadata,
        })
    }
}

struct PreparedRecord {
    mission_authority: NodeId,
    transfer_id: RecordTransferId,
    semantic_id: RecordSemanticId,
    header: EnvelopeHeader,
    sealed: Vec<u8>,
    encoded_metadata: Vec<u8>,
}

impl PreparedRecord {
    fn from_verified(
        record: &ContentVerifiedRecordEnvelope,
        sealed: &[u8],
    ) -> Result<Self, StoreError> {
        record
            .verify_exact_sealed(sealed)
            .map_err(|error| StoreError::RecordVerification(error.to_string()))?;
        let header = record.header().clone();
        validate_record_header(&header)?;
        let transfer_id = RecordTransferId::new(record.envelope_id());
        let semantic_id = RecordSemanticId::new(record.item_id());
        let encoded_metadata = encode_record_metadata(transfer_id, semantic_id, &header)?;
        Ok(Self {
            mission_authority: record.mission_authority_id(),
            transfer_id,
            semantic_id,
            header,
            sealed: sealed.to_vec(),
            encoded_metadata,
        })
    }
}

struct StateCommit {
    state: StoredState,
    apply: ApplyOutcome,
    operation_existing: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StateMetadata {
    transfer_id: StateTransferId,
    semantic_id: StateSemanticId,
    header: EnvelopeHeader,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StateOperationRecord {
    transfer_id: StateTransferId,
    intent_digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct PendingStateOperation<'a> {
    key: &'a StateOperationKey,
    intent_digest: [u8; 32],
}

struct RecordCommit {
    record: StoredRecord,
    apply: ApplyOutcome,
    operation_existing: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RecordMetadata {
    transfer_id: RecordTransferId,
    semantic_id: RecordSemanticId,
    header: EnvelopeHeader,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecordOperationRecord {
    transfer_id: RecordTransferId,
    intent_digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct PendingRecordOperation<'a> {
    key: &'a RecordOperationKey,
    intent_digest: [u8; 32],
}

#[derive(Clone, Copy)]
#[cfg(any(test, feature = "test-utils"))]
struct PendingOperation<'a> {
    key: &'a EventOperationKey,
    predecessor: Option<EventSemanticId>,
    intent_digest: [u8; 32],
}

#[derive(Clone, Copy)]
enum PendingEventOperation<'a> {
    #[cfg(any(test, feature = "test-utils"))]
    Legacy(PendingOperation<'a>),
    Numbered(numbered_event_operation::PendingNumberedEventOperation<'a>),
}

impl PendingEventOperation<'_> {
    const fn predecessor(self) -> Option<EventSemanticId> {
        match self {
            #[cfg(any(test, feature = "test-utils"))]
            Self::Legacy(operation) => operation.predecessor,
            Self::Numbered(operation) => operation.predecessor,
        }
    }
}

#[derive(Clone, Copy)]
struct PendingEventCustody {
    expected_policy: CustodyPolicyRevision,
    authenticated_age_ms: u64,
    sample: Option<aster_mesh::CustodySample>,
}

enum EventCommitResult {
    Retained(EventCommit),
    RetiredOperation {
        #[cfg(any(test, feature = "test-utils"))]
        reason: CustodyRetirementReason,
    },
    Numbered {
        result: NumberedEventResult,
        inserted: bool,
    },
}

enum PreparedEventStage {
    NoCommit(EventCommitResult),
    Commit(EventCommitResult),
    CommitError(StoreError),
}

impl EventCommitResult {
    fn into_apply(self) -> Result<ApplyOutcome, StoreError> {
        match self {
            Self::Retained(committed) => Ok(committed.apply),
            Self::RetiredOperation { .. } => Err(CustodyStoreError::AlreadyRetired.into()),
            Self::Numbered { .. } => Err(StoreError::SemanticInvariant(
                "numbered Event result reached a non-numbered commit caller",
            )),
        }
    }
}

/// Result of one atomic numbered Event publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NumberedEventPublishOutcome {
    pub result: NumberedEventResult,
    pub inserted: bool,
}

/// One numbered publication attempt, including writer commits made before an error.
pub struct NumberedEventCommitAttempt {
    pub result: Result<NumberedEventPublishOutcome, StoreError>,
    pub writer_commits: u64,
}

struct EventCommit {
    #[cfg(any(test, feature = "test-utils"))]
    transfer_id: EventTransferId,
    #[cfg(any(test, feature = "test-utils"))]
    semantic_id: EventSemanticId,
    apply: ApplyOutcome,
    #[cfg(any(test, feature = "test-utils"))]
    operation_existing: bool,
    #[cfg(any(test, feature = "test-utils"))]
    retirement: Option<CustodyRetirementReason>,
}

#[cfg(any(test, feature = "test-utils"))]
fn event_once_outcome(result: EventCommitResult) -> Result<EventOnceOutcome, StoreError> {
    let committed = match result {
        EventCommitResult::Retained(committed) => committed,
        EventCommitResult::RetiredOperation { reason } => {
            return Ok(EventOnceOutcome::RetiredOperation { reason });
        }
        EventCommitResult::Numbered { .. } => {
            return Err(StoreError::SemanticInvariant(
                "numbered Event result reached the legacy result converter",
            ));
        }
    };
    let transfer_id = committed.transfer_id;
    let semantic_id = committed.semantic_id;
    let acceptance_marker = committed.apply.acceptance_marker();
    if let Some(reason) = committed.retirement {
        Ok(EventOnceOutcome::Retired {
            transfer_id,
            semantic_id,
            acceptance_marker,
            reason,
        })
    } else if committed.operation_existing {
        Ok(EventOnceOutcome::Existing {
            transfer_id,
            semantic_id,
            acceptance_marker,
        })
    } else if matches!(committed.apply, ApplyOutcome::Inserted { .. }) {
        Ok(EventOnceOutcome::Inserted {
            transfer_id,
            semantic_id,
            acceptance_marker,
        })
    } else {
        Ok(EventOnceOutcome::BoundExisting {
            transfer_id,
            semantic_id,
            acceptance_marker,
        })
    }
}

fn numbered_event_outcome(
    result: EventCommitResult,
) -> Result<NumberedEventPublishOutcome, StoreError> {
    match result {
        EventCommitResult::Numbered { result, inserted } => {
            Ok(NumberedEventPublishOutcome { result, inserted })
        }
        _ => Err(StoreError::SemanticInvariant(
            "legacy Event result reached the numbered result converter",
        )),
    }
}

fn state_once_outcome(committed: StateCommit) -> StateOnceOutcome {
    if committed.operation_existing {
        StateOnceOutcome::Existing {
            state: committed.state,
        }
    } else if committed.apply.inserted() {
        StateOnceOutcome::Inserted {
            state: committed.state,
        }
    } else {
        StateOnceOutcome::BoundExisting {
            state: committed.state,
        }
    }
}

fn record_once_outcome(committed: RecordCommit) -> RecordOnceOutcome {
    if committed.operation_existing {
        RecordOnceOutcome::Existing {
            record: committed.record,
        }
    } else if committed.apply.inserted() {
        RecordOnceOutcome::Inserted {
            record: committed.record,
        }
    } else {
        RecordOnceOutcome::BoundExisting {
            record: committed.record,
        }
    }
}

struct EventMetadata {
    transfer_id: EventTransferId,
    semantic_id: EventSemanticId,
    header: EnvelopeHeader,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OperationRecord {
    transfer_id: EventTransferId,
    predecessor: Option<EventSemanticId>,
    payload_digest: [u8; 32],
    intent_digest: [u8; 32],
    legacy_unbound: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EventSubscriptionRecord {
    owner: EventClientId,
    operation_key: EventSubscriptionKey,
    spec: EventSubscriptionSpec,
    discovered_through: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EventPendingDeliveryRecord {
    semantic_id: EventSemanticId,
    attempts: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EventAcknowledgementRecord {
    acceptance_marker: u64,
    attempts: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ControlRecord {
    transfer_id: ControlTransferId,
    authority: NodeId,
    signer: NodeId,
    sequence: u64,
    previous_control: Option<ControlTransferId>,
    effect: StoredControlEffect,
    scope_rekey_recipients: Option<Vec<NodeId>>,
    scope_rekey_recipient_metadata_authenticated: bool,
}

struct PreparedControl {
    record: ControlRecord,
    sealed: Vec<u8>,
    encoded: Vec<u8>,
}

impl PreparedControl {
    fn from_verified(control: &VerifiedControlEnvelope, sealed: &[u8]) -> Result<Self, StoreError> {
        control
            .verify_exact_sealed(sealed)
            .map_err(|error| StoreError::ControlVerification(error.to_string()))?;
        let transfer_id = ControlTransferId::new(control.envelope_id());
        let previous_control = control.previous_control().map(ControlTransferId::new);
        let effect = match control.kind() {
            VerifiedControlKind::Revocation => StoredControlEffect::Revocation {
                subject: control
                    .revocation_subject()
                    .ok_or(StoreError::InvalidControl(
                        "revocation capability is missing its subject",
                    ))?,
                generation: control
                    .revocation_generation()
                    .ok_or(StoreError::InvalidControl(
                        "revocation capability is missing its generation",
                    ))?,
            },
            VerifiedControlKind::ScopeEpoch => StoredControlEffect::ScopeEpoch {
                scope: control.scope().cloned().ok_or(StoreError::InvalidControl(
                    "scope-epoch capability is missing its scope",
                ))?,
                epoch: control.scope_epoch().ok_or(StoreError::InvalidControl(
                    "scope-epoch capability is missing its epoch",
                ))?,
            },
        };
        let record = ControlRecord {
            transfer_id,
            authority: control.authority_id(),
            signer: control.signer(),
            sequence: control.control_sequence(),
            previous_control,
            effect,
            scope_rekey_recipients: control
                .scope_rekey_recipient_nodes()
                .map(<[NodeId]>::to_vec),
            scope_rekey_recipient_metadata_authenticated: true,
        };
        validate_control_record(&record)?;
        let encoded = encode_control_record(&record)?;
        Ok(Self {
            record,
            sealed: sealed.to_vec(),
            encoded,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ControlInsert {
    Inserted,
    Duplicate,
    Rejected(RejectedControl),
}

#[derive(Default)]
struct ControlActivation {
    activated: Vec<StoredControl>,
    rejected: Vec<RejectedControl>,
}

#[cfg(test)]
#[derive(Default)]
struct BlobDepotTestCounters {
    full_open_audits: std::sync::atomic::AtomicU64,
    begin_write_transactions: std::sync::atomic::AtomicU64,
    root_creations: std::sync::atomic::AtomicU64,
    authenticated_read_opens: std::sync::atomic::AtomicU64,
    full_completion_rechecks: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
type BlobCarrierRangePostReadGate = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);

#[cfg(test)]
type BlobCarrierCommitPostSnapshotGate = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SecurityProfilePolicyOpenMode {
    InitializeOrValidate,
    BindOrAdvance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SecurityProfilePolicyExpectation {
    binding: SecurityProfilePolicyBinding,
    mode: SecurityProfilePolicyOpenMode,
}

/// One exact backing-file handle to the durable accepted-item and acceptance-marker domain.
///
/// Writable construction passes a validated file descriptor directly to redb;
/// [`Store::backing_identity`] reports the immutable handle identity captured at
/// open. On Linux and Android, it also retains an Aster-owned nonblocking
/// exclusive lock on that exact open-file description. Unix platforms
/// synchronize the retained parent directory before returning a usable handle.
/// Other platforms make neither backing-identity nor parent-directory durability
/// claims.
pub struct Store {
    database: Database,
    _process_writer_lock: ProcessWriterLock,
    path: PathBuf,
    backing_identity: StoreBackingIdentity,
    limits: StoreLimits,
    blob_depot_limits: BlobDepotLimits,
    blob_lease_registry: blob::lease::BlobLifecycleLeaseRegistry,
    operation_limits: EventOperationLimits,
    blob_lifecycle_limits: BlobLifecycleLimits,
    mission_authority: Option<NodeId>,
    live: AtomicBool,
    blob_depot_lock: std::sync::RwLock<()>,
    blob_completion_authority: std::sync::Arc<()>,
    blob_depot_owner_token: [u8; 32],
    blob_depot_owner_binding: [u8; 32],
    #[cfg(test)]
    blob_depot_test_counters: BlobDepotTestCounters,
    #[cfg(test)]
    blob_carrier_range_post_read_gate: std::sync::Mutex<Option<BlobCarrierRangePostReadGate>>,
    #[cfg(test)]
    blob_carrier_commit_post_snapshot_gate:
        std::sync::Mutex<Option<BlobCarrierCommitPostSnapshotGate>>,
    #[cfg(any(test, feature = "test-utils"))]
    blob_carrier_commit_post_install_sample: std::sync::Mutex<Option<aster_mesh::CustodySample>>,
}

/// Exact-writer cleanup handle for a live or terminal mission-bound store.
///
/// This type deliberately exposes no opaque, Event, or control data API. It
/// can only inspect preserved rows, enter terminal lockout, and advance the
/// one-way crash-resumable cleanup receipts.
pub struct ZeroizationStore {
    database: Database,
    _process_writer_lock: ProcessWriterLock,
    path: PathBuf,
    backing_identity: StoreBackingIdentity,
    status: StoreZeroizationStatus,
}

struct OpenedStoreBacking {
    file: std::fs::File,
    #[cfg(unix)]
    parent_directory: std::fs::File,
    #[cfg(unix)]
    path: PathBuf,
    identity: StoreBackingIdentity,
    length: u64,
    newly_created: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct ProcessWriterLock {
    file: std::fs::File,
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
struct ProcessWriterLock;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn acquire_process_writer_lock(file: &std::fs::File) -> Result<ProcessWriterLock, StoreError> {
    let retained = file.try_clone().map_err(StoreError::StorePath)?;
    lock_process_writer_file(&retained)?;
    Ok(ProcessWriterLock { file: retained })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn lock_process_writer_file(file: &std::fs::File) -> Result<(), StoreError> {
    match rustix::fs::flock(file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(()),
        Err(error) if error == rustix::io::Errno::WOULDBLOCK => Err(StoreError::StoreInUse),
        Err(error) => Err(StoreError::StorePath(error.into())),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn acquire_process_writer_lock(_file: &std::fs::File) -> Result<ProcessWriterLock, StoreError> {
    Ok(ProcessWriterLock)
}

#[cfg(unix)]
fn open_store_backing_file(
    path: &Path,
    create_new: bool,
    read_only: bool,
) -> Result<OpenedStoreBacking, StoreError> {
    use std::os::unix::fs::MetadataExt as _;

    let parent_path = path.parent().ok_or_else(|| {
        StoreError::StorePath(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "store path has no parent directory",
        ))
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        StoreError::StorePath(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "store path has no final component",
        ))
    })?;
    let parent_descriptor = rustix::fs::open(
        parent_path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|error| StoreError::StorePath(error.into()))?;
    let access = if read_only {
        rustix::fs::OFlags::RDONLY
    } else {
        rustix::fs::OFlags::RDWR
    };
    let mut flags = access
        | rustix::fs::OFlags::CLOEXEC
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::NONBLOCK;
    let mode = if create_new {
        flags |= rustix::fs::OFlags::CREATE | rustix::fs::OFlags::EXCL;
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR
    } else {
        rustix::fs::Mode::empty()
    };
    let descriptor = rustix::fs::openat(&parent_descriptor, file_name, flags, mode)
        .map_err(|error| StoreError::StorePath(error.into()))?;
    let file = std::fs::File::from(descriptor);
    let parent_directory = std::fs::File::from(parent_descriptor);
    let metadata = file.metadata().map_err(StoreError::StorePath)?;
    if !metadata.is_file() {
        return Err(StoreError::StoreBackingInvariant(
            "backing handle is not a regular file",
        ));
    }
    if metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(StoreError::StoreBackingInvariant(
            "backing handle is not owned by the effective user",
        ));
    }
    if metadata.nlink() != 1 {
        return Err(StoreError::StoreBackingInvariant(
            "backing handle must have exactly one filesystem link",
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(StoreError::StoreBackingInvariant(
            "backing handle is group- or world-writable",
        ));
    }
    Ok(OpenedStoreBacking {
        parent_directory,
        path: path.to_path_buf(),
        identity: StoreBackingIdentity {
            unix_device_inode: Some((metadata.dev(), metadata.ino())),
        },
        length: metadata.len(),
        newly_created: create_new,
        file,
    })
}

#[cfg(not(unix))]
fn open_store_backing_file(
    path: &Path,
    create_new: bool,
    read_only: bool,
) -> Result<OpenedStoreBacking, StoreError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(!read_only).create_new(create_new);
    let file = options.open(path).map_err(StoreError::StorePath)?;
    let metadata = file.metadata().map_err(StoreError::StorePath)?;
    if !metadata.is_file() {
        return Err(StoreError::StoreBackingInvariant(
            "backing handle is not a regular file",
        ));
    }
    Ok(OpenedStoreBacking {
        identity: StoreBackingIdentity {
            unix_device_inode: None,
        },
        length: metadata.len(),
        newly_created: create_new,
        file,
    })
}

fn open_existing_store_backing(path: &Path) -> Result<OpenedStoreBacking, StoreError> {
    validate_nonempty_store_backing(open_store_backing_file(path, false, false)?)
}

struct PublicationPreflightTemporary(Option<PathBuf>);

impl Drop for PublicationPreflightTemporary {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn reject_legacy_publication_read(read: &redb::ReadTransaction) -> Result<(), StoreError> {
    let names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    for definition in [
        EVENT_OPERATIONS,
        EVENT_OPERATION_WITNESSES,
        event_operation::EVENT_OPERATION_LEDGER_V3,
        event_operation::ACTIVE_OPERATION_BY_EVENT_V1,
    ] {
        if names.contains(definition.name()) && read.open_table(definition)?.len()? != 0 {
            return Err(NumberedEventOperationError::LegacyStoreRequiresFreshState.into());
        }
    }
    reject_legacy_subscriptions_read(read)
}

fn reject_legacy_subscriptions_read(read: &redb::ReadTransaction) -> Result<(), StoreError> {
    let names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if read.list_multimap_tables()?.any(|table| {
        [
            EVENT_SUBSCRIPTIONS.name(),
            EVENT_SUBSCRIPTION_PENDING.name(),
            EVENT_DELIVERY_ACKNOWLEDGEMENTS.name(),
        ]
        .contains(&table.name())
    }) {
        return Err(StoreError::SemanticInvariant(
            "Event subscription schema has the wrong table kind",
        ));
    }
    for definition in [EVENT_SUBSCRIPTION_PENDING, EVENT_DELIVERY_ACKNOWLEDGEMENTS] {
        if !names.contains(EVENT_SUBSCRIPTIONS.name())
            && names.contains(definition.name())
            && read.open_table(definition)?.len()? != 0
        {
            return Err(StoreError::SemanticInvariant(
                "Event delivery state has no owned subscription table",
            ));
        }
    }
    if names.contains(EVENT_SUBSCRIPTIONS.name()) {
        let rows = read.open_table(EVENT_SUBSCRIPTIONS)?;
        if rows.len()? > MAX_EVENT_SUBSCRIPTIONS {
            return Err(StoreError::SemanticInvariant(
                "Event subscriptions exceed their safety cap",
            ));
        }
        for row in rows.iter()? {
            let (_, value) = row?;
            let record = decode_event_subscription_record(value.value())?;
            numbered_event_operation::require_owner_registered_read(read, &record.owner)?;
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
thread_local! {
    static READ_ONLY_BACKING_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

fn open_read_only_store_backing(path: &Path) -> Result<OpenedStoreBacking, StoreError> {
    let backing = validate_nonempty_store_backing(open_store_backing_file(path, false, true)?)?;
    #[cfg(all(test, unix))]
    if let Some(hook) = READ_ONLY_BACKING_TEST_HOOK.take() {
        hook();
    }
    Ok(backing)
}

fn validate_nonempty_store_backing(
    backing: OpenedStoreBacking,
) -> Result<OpenedStoreBacking, StoreError> {
    if backing.length == 0 {
        return Err(StoreError::StoreBackingInvariant(
            "existing backing file is empty",
        ));
    }
    Ok(backing)
}

fn open_or_create_store_backing(path: &Path) -> Result<OpenedStoreBacking, StoreError> {
    let backing = match open_store_backing_file(path, false, false) {
        Ok(backing) => backing,
        Err(StoreError::StorePath(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            match open_store_backing_file(path, true, false) {
                Ok(backing) => backing,
                Err(StoreError::StorePath(error))
                    if error.kind() == std::io::ErrorKind::AlreadyExists =>
                {
                    open_store_backing_file(path, false, false)?
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    if !backing.newly_created && backing.length == 0 {
        return Err(StoreError::StoreBackingInvariant(
            "existing backing file is empty",
        ));
    }
    Ok(backing)
}

#[cfg(all(test, unix))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParentSyncTestAction {
    Observe,
    Fail,
}

#[cfg(all(test, unix))]
#[derive(Debug)]
struct ParentSyncTestHook {
    path: PathBuf,
    action: ParentSyncTestAction,
    invocations: usize,
}

#[cfg(all(test, unix))]
static PARENT_SYNC_TEST_HOOK: std::sync::Mutex<Option<ParentSyncTestHook>> =
    std::sync::Mutex::new(None);

// This is deliberately required for existing writers too. A failed creation
// barrier can leave an initialized named database, and its retry must not bypass
// the first successful proof that the directory entry is durable.
#[cfg(unix)]
fn sync_store_parent(parent: &std::fs::File, path: &Path) -> std::io::Result<()> {
    #[cfg(not(test))]
    let _ = path;
    #[cfg(test)]
    {
        let mut hook = PARENT_SYNC_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hook) = hook.as_mut()
            && hook.path == path
        {
            hook.invocations += 1;
            if hook.action == ParentSyncTestAction::Fail {
                return Err(std::io::Error::other(
                    "injected new-store parent synchronization failure",
                ));
            }
        }
    }
    parent.sync_all()
}

fn database_from_store_backing(
    backing: OpenedStoreBacking,
) -> Result<(Database, StoreBackingIdentity, ProcessWriterLock), StoreError> {
    let identity = backing.identity;
    #[cfg(unix)]
    let parent_directory = backing.parent_directory;
    #[cfg(unix)]
    let path = backing.path;
    let process_writer_lock = acquire_process_writer_lock(&backing.file)?;
    let database = match Database::builder().create_with_backend(FileBackend::new(backing.file)) {
        Ok(database) => database,
        Err(redb::DatabaseError::DatabaseAlreadyOpen) => return Err(StoreError::StoreInUse),
        Err(error) => return Err(error.into()),
    };
    // Redb 5's Linux compatibility probe can unlock the flock shared by
    // these descriptors. Restore it while redb's own writer lock is held.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    lock_process_writer_file(&process_writer_lock.file)?;
    #[cfg(unix)]
    {
        if let Err(error) = sync_store_parent(&parent_directory, &path) {
            drop(database);
            return Err(StoreError::StorePath(error));
        }
    }
    Ok((database, identity, process_writer_lock))
}

fn open_existing_store_database(
    path: &Path,
) -> Result<(Database, StoreBackingIdentity, ProcessWriterLock), StoreError> {
    database_from_store_backing(open_existing_store_backing(path)?)
}

fn open_or_create_store_database(
    path: &Path,
) -> Result<(Database, StoreBackingIdentity, ProcessWriterLock), StoreError> {
    database_from_store_backing(open_or_create_store_backing(path)?)
}

fn require_exact_writer_exclusion(
    path: &Path,
    expected: StoreBackingIdentity,
) -> Result<ProcessExclusiveLockProof, StoreError> {
    let backing = open_existing_store_backing(path)?;
    if backing.identity != expected {
        return Err(StoreError::ProcessExclusiveLockUnavailable);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    match rustix::fs::flock(
        &backing.file,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    ) {
        Err(error) if error == rustix::io::Errno::WOULDBLOCK => Ok(ProcessExclusiveLockProof(())),
        Err(error) => Err(StoreError::StorePath(error.into())),
        Ok(()) => Err(StoreError::ProcessExclusiveLockUnavailable),
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    match Database::builder().create_with_backend(FileBackend::new(backing.file)) {
        Err(redb::DatabaseError::DatabaseAlreadyOpen) => Ok(ProcessExclusiveLockProof(())),
        Err(error) => Err(error.into()),
        Ok(second_writer) => {
            drop(second_writer);
            Err(StoreError::ProcessExclusiveLockUnavailable)
        }
    }
}

fn remove_event_client_subscriptions_write(
    write: &redb::WriteTransaction,
    client: &EventClientId,
) -> Result<(), StoreError> {
    let table = write.open_table(EVENT_SUBSCRIPTIONS)?;
    if table.len()? > MAX_EVENT_SUBSCRIPTIONS {
        return Err(StoreError::SemanticInvariant(
            "subscription safety cap exceeded",
        ));
    }
    let mut ids = Vec::new();
    for row in table.iter()? {
        let (key, value) = row?;
        if decode_event_subscription_record(value.value())?.owner == *client {
            ids.push(parse_event_subscription_id(key.value())?);
        }
    }
    drop(table);
    remove_event_subscriptions_write(write, &ids)
}
fn remove_event_subscription_write(
    write: &redb::WriteTransaction,
    id: EventSubscriptionId,
) -> Result<(), StoreError> {
    remove_event_subscriptions_write(write, &[id])
}

// Retirement gathers ownership once, then visits each delivery table once.
// Keep the per-selector generation meaning while writing accounting only once.
fn remove_event_subscriptions_write(
    write: &redb::WriteTransaction,
    ids: &[EventSubscriptionId],
) -> Result<(), StoreError> {
    if ids.is_empty() {
        return Ok(());
    }
    let owned: std::collections::BTreeSet<_> = ids.iter().map(|id| *id.as_bytes()).collect();
    let subscription_count = write.open_table(EVENT_SUBSCRIPTIONS)?.len()?;
    let pending_count = write.open_table(EVENT_SUBSCRIPTION_PENDING)?.len()?;
    let acknowledgement_count = write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?.len()?;
    let (selector_generation, next_subscription_count) = {
        let metadata = write.open_table(METADATA)?;
        for (field, reconstructed) in [
            (EVENT_SUBSCRIPTION_COUNT, subscription_count),
            (EVENT_PENDING_DELIVERY_COUNT, pending_count),
            (EVENT_ACKNOWLEDGEMENT_COUNT, acknowledgement_count),
        ] {
            let durable = metadata
                .get(field)?
                .ok_or(StoreError::MissingAccountingMetadata { field })?
                .value();
            if durable != reconstructed {
                return Err(StoreError::AccountingMismatch {
                    field,
                    durable,
                    reconstructed,
                });
            }
        }
        let generation = metadata
            .get(EVENT_SELECTOR_REVISION)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_SELECTOR_REVISION,
            })?
            .value();
        validate_event_selector_generation(generation, subscription_count)?;
        let next_count = subscription_count.checked_sub(ids.len() as u64).ok_or(
            StoreError::SemanticInvariant("Event subscription counter underflow"),
        )?;
        (generation, next_count)
    };

    let mut pending_removals = Vec::new();
    {
        let pending = write.open_table(EVENT_SUBSCRIPTION_PENDING)?;
        for row in pending.iter()? {
            let (key, value) = row?;
            let key_bytes: [u8; 40] = key.value().try_into().map_err(|_| {
                StoreError::SemanticInvariant("Event pending-delivery key has invalid length")
            })?;
            let (row_subscription, _) = parse_event_pending_delivery_key(&key_bytes)?;
            if owned.contains(row_subscription.as_bytes()) {
                let pending = decode_event_pending_delivery_record(value.value())?;
                pending_removals.push((key_bytes, pending.semantic_id));
            }
        }
    }
    let mut acknowledgement_removals = Vec::new();
    {
        let acknowledgements = write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?;
        for row in acknowledgements.iter()? {
            let (key, value) = row?;
            let key_bytes: [u8; 64] = key.value().try_into().map_err(|_| {
                StoreError::SemanticInvariant("Event acknowledgement key has invalid length")
            })?;
            let (row_subscription, semantic_id) = parse_event_acknowledgement_key(&key_bytes)?;
            if owned.contains(row_subscription.as_bytes()) {
                decode_event_acknowledgement_record(value.value())?;
                acknowledgement_removals.push((key_bytes, semantic_id));
            }
        }
    }
    let removed_pending = u64::try_from(pending_removals.len())
        .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    let removed_acknowledgements = u64::try_from(acknowledgement_removals.len())
        .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    let next_pending_count =
        pending_count
            .checked_sub(removed_pending)
            .ok_or(StoreError::SemanticInvariant(
                "Event pending-delivery counter underflow",
            ))?;
    let next_acknowledgement_count = acknowledgement_count
        .checked_sub(removed_acknowledgements)
        .ok_or(StoreError::SemanticInvariant(
            "Event acknowledgement counter underflow",
        ))?;
    let next_generation = selector_generation
        .checked_add(ids.len() as u64)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;

    {
        let mut pending = write.open_table(EVENT_SUBSCRIPTION_PENDING)?;
        for (key, semantic_id) in &pending_removals {
            pending.remove(key.as_slice())?;
            custody::remove_event_pending_retirement_reference_write(
                write,
                *semantic_id,
                key.as_slice(),
            )?;
        }
    }
    {
        let mut acknowledgements = write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?;
        for (key, semantic_id) in &acknowledgement_removals {
            acknowledgements.remove(key.as_slice())?;
            custody::remove_event_acknowledgement_retirement_reference_write(
                write,
                *semantic_id,
                key.as_slice(),
            )?;
        }
    }
    {
        let mut subscriptions = write.open_table(EVENT_SUBSCRIPTIONS)?;
        for id in ids {
            if subscriptions.remove(id.as_bytes().as_slice())?.is_none() {
                return Err(StoreError::SemanticInvariant(
                    "Event subscription disappeared during its write transaction",
                ));
            }
        }
    }
    {
        let mut metadata = write.open_table(METADATA)?;
        metadata.insert(EVENT_SUBSCRIPTION_COUNT, next_subscription_count)?;
        metadata.insert(EVENT_PENDING_DELIVERY_COUNT, next_pending_count)?;
        metadata.insert(EVENT_ACKNOWLEDGEMENT_COUNT, next_acknowledgement_count)?;
        metadata.insert(EVENT_SELECTOR_REVISION, next_generation)?;
    }
    Ok(())
}

impl Store {
    /// Opens a store with conservative default admission limits.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_limits(path, StoreLimits::default())
    }

    /// Opens or creates a store bound to one stable mission authority.
    ///
    /// For a clean existing store, a mismatched binding is detected through a
    /// read-only redb handle before application mutation. If read-only open
    /// returns the exact backend-recovery-required signal, a writable open may
    /// first recover redb; its first transaction then checks terminal state and
    /// the existing mission binding before any other Aster schema access. Binding
    /// is to the stable authority, never a rotatable per-node credential identity.
    pub fn open_for_mission(
        path: impl AsRef<Path>,
        mission_authority: NodeId,
    ) -> Result<Self, StoreError> {
        Self::open_with_limits_for_mission(path, StoreLimits::default(), mission_authority)
    }

    /// Opens or initializes the exact security-profile policy binding for a mission store.
    ///
    /// A store without this additive binding records `profile_id` and
    /// `policy_generation` atomically with its stable mission authority. An
    /// existing binding accepts only the same profile and generation. A lower
    /// generation is rejected as rollback; a higher generation is rejected
    /// with [`StoreError::SecurityPolicyGenerationAdvanceRequired`] so an
    /// ordinary reopen can never advance policy state implicitly. Use
    /// [`Self::open_for_mission_and_bind_security_profile_policy`] only after
    /// authenticating a newer policy.
    ///
    /// `profile_id` is opaque. Numeric ordering has no strength meaning.
    pub fn open_for_mission_with_security_profile_policy(
        path: impl AsRef<Path>,
        mission_authority: NodeId,
        profile_id: u16,
        policy_generation: u64,
    ) -> Result<Self, StoreError> {
        Self::open_for_mission_with_security_profile_policy_mode(
            path.as_ref(),
            SecurityProfilePolicyBinding {
                mission_authority,
                profile_id,
                policy_generation,
            },
            SecurityProfilePolicyOpenMode::InitializeOrValidate,
        )
    }

    /// Explicitly binds or advances an authenticated mission security policy.
    ///
    /// This has the same exact-profile and rollback checks as ordinary
    /// policy-aware reopen, but it may advance to a higher authenticated policy
    /// generation. It never changes the durable profile ID. Same-generation
    /// calls are idempotent.
    pub fn open_for_mission_and_bind_security_profile_policy(
        path: impl AsRef<Path>,
        mission_authority: NodeId,
        profile_id: u16,
        policy_generation: u64,
    ) -> Result<Self, StoreError> {
        Self::open_for_mission_with_security_profile_policy_mode(
            path.as_ref(),
            SecurityProfilePolicyBinding {
                mission_authority,
                profile_id,
                policy_generation,
            },
            SecurityProfilePolicyOpenMode::BindOrAdvance,
        )
    }

    fn open_for_mission_with_security_profile_policy_mode(
        path: &Path,
        binding: SecurityProfilePolicyBinding,
        mode: SecurityProfilePolicyOpenMode,
    ) -> Result<Self, StoreError> {
        if binding.policy_generation == 0 {
            return Err(StoreError::SecurityProfilePolicyInvariant(
                "policy generation must be nonzero",
            ));
        }
        let expectation = SecurityProfilePolicyExpectation { binding, mode };
        let readable_preflight = if path.exists() {
            match reject_terminal_normal_open(path) {
                Ok(()) => true,
                Err(error) if error.is_read_only_repair_required() => false,
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        if readable_preflight {
            match inspect_mission_binding_read_only(path) {
                Ok(Some(bound)) if bound != binding.mission_authority => {
                    return Err(StoreError::MissionAuthorityMismatch {
                        bound,
                        received: binding.mission_authority,
                    });
                }
                Ok(_) => {}
                Err(error) if error.is_read_only_repair_required() => {}
                Err(error) => return Err(error),
            }
            match inspect_security_profile_policy_read_only(path) {
                Ok(Some(current)) => {
                    validate_security_profile_policy_expectation(current, expectation)?;
                }
                Ok(None) => {}
                Err(error) if error.is_read_only_repair_required() => {}
                Err(error) => return Err(error),
            }
        }
        let store = Self::open_with_limits_internal(
            path,
            StoreLimits::default(),
            BlobDepotLimits::default(),
            EventOperationLimits::DEFAULT,
            BlobLifecycleLimits::default(),
            BlobLeaseLimits::default(),
            Some(binding.mission_authority),
            Some(expectation),
            false,
        )?;
        debug_assert_eq!(store.mission_authority, Some(binding.mission_authority));
        Ok(store)
    }

    /// Opens a mission-bound store with explicit item/byte limits.
    pub fn open_with_limits_for_mission(
        path: impl AsRef<Path>,
        limits: StoreLimits,
        mission_authority: NodeId,
    ) -> Result<Self, StoreError> {
        Self::open_with_limits_and_blob_depot_limits_for_mission(
            path,
            limits,
            BlobDepotLimits::default(),
            mission_authority,
        )
    }

    /// Opens a mission-bound store with explicit redb and physical Blob-depot limits.
    pub fn open_with_limits_and_blob_depot_limits_for_mission(
        path: impl AsRef<Path>,
        limits: StoreLimits,
        blob_depot_limits: BlobDepotLimits,
        mission_authority: NodeId,
    ) -> Result<Self, StoreError> {
        Self::open_with_limits_and_operation_limits_for_mission(
            path,
            limits,
            blob_depot_limits,
            EventOperationLimits::DEFAULT,
            mission_authority,
        )
    }

    /// Opens a mission-bound store with explicit ordinary, physical Blob-depot,
    /// and permanent Event-operation ledger limits.
    ///
    /// The Event-operation logical-byte limit remains part of the deployment's
    /// total state-allocation preflight even though schema-v3 operation rows do
    /// not consume [`StoreLimits`]. Existing legacy operation rows remain
    /// ordinary-accounted until migration makes the v3 ledger authoritative.
    pub fn open_with_limits_and_operation_limits_for_mission(
        path: impl AsRef<Path>,
        limits: StoreLimits,
        blob_depot_limits: BlobDepotLimits,
        operation_limits: EventOperationLimits,
        mission_authority: NodeId,
    ) -> Result<Self, StoreError> {
        Self::open_with_all_limits_for_mission(
            path,
            limits,
            blob_depot_limits,
            operation_limits,
            BlobLifecycleLimits::default(),
            mission_authority,
        )
    }

    /// Opens a mission-bound store with every independent durable admission limit.
    ///
    /// Lifecycle fences and publication rows are a separate non-evictable
    /// authority from ordinary store, Blob-depot, and Event-operation limits.
    pub fn open_with_all_limits_for_mission(
        path: impl AsRef<Path>,
        limits: StoreLimits,
        blob_depot_limits: BlobDepotLimits,
        operation_limits: EventOperationLimits,
        blob_lifecycle_limits: BlobLifecycleLimits,
        mission_authority: NodeId,
    ) -> Result<Self, StoreError> {
        Self::open_with_all_limits_and_blob_lease_limits_for_mission(
            path,
            limits,
            blob_depot_limits,
            operation_limits,
            blob_lifecycle_limits,
            BlobLeaseLimits::default(),
            mission_authority,
        )
    }

    /// Node-internal open seam for process-local Blob concurrency bounds.
    ///
    /// The lease limits are reconstructed on every open and are never durable
    /// lifecycle policy or wire-visible Blob state.
    #[doc(hidden)]
    pub fn open_with_all_limits_and_blob_lease_limits_for_mission(
        path: impl AsRef<Path>,
        limits: StoreLimits,
        blob_depot_limits: BlobDepotLimits,
        operation_limits: EventOperationLimits,
        blob_lifecycle_limits: BlobLifecycleLimits,
        blob_lease_limits: BlobLeaseLimits,
        mission_authority: NodeId,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let readable_preflight = if path.exists() {
            match reject_terminal_normal_open(path) {
                Ok(()) => true,
                Err(error) if error.is_read_only_repair_required() => false,
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        if readable_preflight {
            match inspect_mission_binding_read_only(path) {
                Ok(Some(bound)) if bound != mission_authority => {
                    return Err(StoreError::MissionAuthorityMismatch {
                        bound,
                        received: mission_authority,
                    });
                }
                Ok(_) => {}
                Err(error) if error.is_read_only_repair_required() => {}
                Err(error) => return Err(error),
            }
        }
        let store = Self::open_with_limits_internal(
            path,
            limits,
            blob_depot_limits,
            operation_limits,
            blob_lifecycle_limits,
            blob_lease_limits,
            Some(mission_authority),
            None,
            false,
        )?;
        debug_assert_eq!(store.mission_authority, Some(mission_authority));
        Ok(store)
    }

    /// Normal numbered-only node open. Read-only preflight precedes repair or migration,
    /// and the exact acquired writer repeats the legacy-table refusal before any mutation.
    pub fn open_numbered_for_mission(
        path: impl AsRef<Path>,
        limits: StoreLimits,
        blob_depot_limits: BlobDepotLimits,
        operation_limits: EventOperationLimits,
        mission_authority: NodeId,
    ) -> Result<Self, StoreError> {
        Self::open_numbered_with_all_limits_and_blob_lease_limits_for_mission(
            path,
            limits,
            blob_depot_limits,
            operation_limits,
            BlobLifecycleLimits::default(),
            BlobLeaseLimits::default(),
            mission_authority,
        )
    }

    /// Opens a numbered-only store with explicit Blob lifecycle and lease limits.
    pub fn open_numbered_with_all_limits_and_blob_lease_limits_for_mission(
        path: impl AsRef<Path>,
        limits: StoreLimits,
        blob_depot_limits: BlobDepotLimits,
        operation_limits: EventOperationLimits,
        blob_lifecycle_limits: BlobLifecycleLimits,
        blob_lease_limits: BlobLeaseLimits,
        mission_authority: NodeId,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        Self::require_numbered_publication_compatible(path)?;
        Self::open_with_limits_internal(
            path,
            limits,
            blob_depot_limits,
            operation_limits,
            blob_lifecycle_limits,
            blob_lease_limits,
            Some(mission_authority),
            None,
            true,
        )
    }

    /// Refuses pre-numbered Event publication ledgers without modifying their bytes.
    /// Call before a normal node open, schema migration, maintenance, identity or network startup.
    /// Historical stores remain available to the explicit read-only inspection APIs.
    pub fn require_numbered_publication_compatible(
        path: impl AsRef<Path>,
    ) -> Result<(), StoreError> {
        Self::require_store_compatible(path, reject_legacy_publication_read)
    }

    fn require_store_compatible(
        path: impl AsRef<Path>,
        check: impl Fn(&redb::ReadTransaction) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let path = path.as_ref();
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(StoreError::StorePath(error)),
            Ok(_) => {}
        }
        let mut backing = open_read_only_store_backing(path)?;
        // Only one database uses this open file description. Keep the original
        // descriptor solely to copy its bytes if the read-only open needs repair;
        // never use the duplicate to open a second database handle.
        let file = backing.file.try_clone().map_err(StoreError::StorePath)?;
        match redb::Builder::new().open_read_only_with_backend(FileBackend::new(file)) {
            Ok(database) => check(&database.begin_read()?)?,
            Err(error) => {
                let error = StoreError::from(error);
                if !error.is_read_only_repair_required() {
                    return Err(error);
                }
                // An unclean redb allocator cannot be inspected through a read-only
                // handle. Repair an owner-only disposable copy, never the original,
                // so crash recovery does not bypass the legacy refusal boundary.
                let mut nonce = [0_u8; 16];
                getrandom::fill(&mut nonce).map_err(|_| {
                    StoreError::StoreBackingInvariant(
                        "publication preflight random source unavailable",
                    )
                })?;
                let suffix = nonce
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                let temporary_path =
                    std::env::temp_dir().join(format!("aster-publication-preflight-{suffix}.redb"));
                let mut temporary = open_store_backing_file(&temporary_path, true, false)?;
                let mut cleanup = PublicationPreflightTemporary(Some(temporary_path.clone()));
                #[cfg(unix)]
                {
                    std::fs::remove_file(&temporary_path).map_err(StoreError::StorePath)?;
                    cleanup.0 = None;
                }
                std::io::Seek::rewind(&mut backing.file).map_err(StoreError::StorePath)?;
                let copied = std::io::copy(
                    &mut std::io::Read::take(&mut backing.file, backing.length.saturating_add(1)),
                    &mut temporary.file,
                )
                .map_err(StoreError::StorePath)?;
                if copied != backing.length {
                    return Err(StoreError::StoreBackingInvariant(
                        "publication preflight source length changed",
                    ));
                }
                let database =
                    redb::Builder::new().create_with_backend(FileBackend::new(temporary.file))?;
                check(&database.begin_read()?)?;
                drop(database);
                drop(cleanup);
            }
        }
        if backing.identity != open_read_only_store_backing(path)?.identity {
            return Err(StoreError::StoreBackingInvariant(
                "publication preflight backing identity changed",
            ));
        }
        Ok(())
    }

    /// Opens and audits an existing store without creating, repairing, or writing it.
    ///
    /// Every present v1 schema group must be complete, canonical, and agree with
    /// its accepted-item and acceptance-marker tables. Wholly absent additive
    /// State, Record, or Blob groups are reported empty without repair; partial
    /// groups fail closed. This path deliberately uses redb's read-only handle,
    /// so an absent store is never created as a side effect of inspection.
    pub fn inspect_existing(path: impl AsRef<Path>) -> Result<StoreInspection, StoreError> {
        let path = std::path::absolute(path).map_err(StoreError::StorePath)?;
        let backing = open_read_only_store_backing(&path)?;
        let before = backing.identity;
        let database =
            redb::Builder::new().open_read_only_with_backend(FileBackend::new(backing.file))?;
        let after = open_read_only_store_backing(&path)?.identity;
        if before != after {
            return Err(StoreError::StoreBackingInvariant(
                "backing path changed during read-only inspection",
            ));
        }
        inspect_readable(&database, &path, before)
    }

    /// Inspects only exact terminal-schema and mission-binding truth without writing.
    ///
    /// This remains available after terminal lockout even if cleanup is incomplete.
    /// Ordinary namespace counts can be paired from [`Self::inspect_existing`].
    pub fn inspect_zeroization_state(
        path: impl AsRef<Path>,
    ) -> Result<StoreZeroizationStatus, StoreError> {
        let database = match redb::Builder::new().open_read_only(path) {
            Ok(database) => database,
            Err(redb::DatabaseError::DatabaseAlreadyOpen) => return Err(StoreError::StoreInUse),
            Err(error) => return Err(error.into()),
        };
        inspect_zeroization_readable(&database)
    }

    /// Recovers redb after an unclean shutdown and returns only terminal-schema truth.
    ///
    /// This acquires the existing path's exact writer so redb may perform its
    /// backend recovery, then reads the mission binding and zeroization table.
    /// On Unix the existing file is opened no-follow and validated before its
    /// exact descriptor is passed to redb; an existing empty file is rejected.
    /// On Unix, the retained exact parent directory must synchronize before status
    /// is returned.
    /// It performs no Aster application migration, audit, repair, or mission
    /// binding and is valid for an unbound live store. The writer is dropped
    /// before this method returns.
    pub fn recover_zeroization_state(
        path: impl AsRef<Path>,
    ) -> Result<StoreZeroizationStatus, StoreError> {
        let path = std::path::absolute(path).map_err(StoreError::StorePath)?;
        let (database, _, _process_writer_lock) = open_existing_store_database(&path)?;
        inspect_zeroization_readable(&database)
    }

    /// Opens an existing mission-bound store under the exact writer lock solely for cleanup.
    ///
    /// Unlike normal opens, this accepts live and terminal phases and exposes no
    /// data mutation/read API. Writable open may perform redb's required backend
    /// recovery after an unclean shutdown, but performs no application schema
    /// migration or repair. It opens an existing file only, and callers can
    /// compare [`ZeroizationStore::backing_identity`] before terminal entry. On
    /// Unix, its retained exact parent directory is synchronized before cleanup
    /// becomes usable.
    pub fn open_for_zeroization(path: impl AsRef<Path>) -> Result<ZeroizationStore, StoreError> {
        let path = std::path::absolute(path).map_err(StoreError::StorePath)?;
        let (database, backing_identity, process_writer_lock) =
            open_existing_store_database(&path)?;
        let status = inspect_zeroization_readable(&database)?;
        if status.mission_authority.is_none() {
            return Err(StoreError::MissionNotBound);
        }
        Ok(ZeroizationStore {
            database,
            _process_writer_lock: process_writer_lock,
            path,
            backing_identity,
            status,
        })
    }

    /// Opens or creates a store and applies explicit admission limits.
    ///
    /// Opening scans the accepted-item table and audits every item/acceptance-marker pair.
    /// Absent accounting fields are reconstructed for migration and committed;
    /// present counters or marker high-water values must exactly match item-table
    /// truth or opening fails closed. Existing data is preserved even if a newly
    /// supplied limit is lower; subsequent new-item admission remains closed until
    /// usage is within the configured limit.
    pub fn open_with_limits(
        path: impl AsRef<Path>,
        limits: StoreLimits,
    ) -> Result<Self, StoreError> {
        Self::open_with_limits_internal(
            path.as_ref(),
            limits,
            BlobDepotLimits::default(),
            EventOperationLimits::DEFAULT,
            BlobLifecycleLimits::default(),
            BlobLeaseLimits::default(),
            None,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)] // One internal seam carries independent durable and process-local limits.
    fn open_with_limits_internal(
        path: &Path,
        limits: StoreLimits,
        blob_depot_limits: BlobDepotLimits,
        operation_limits: EventOperationLimits,
        blob_lifecycle_limits: BlobLifecycleLimits,
        blob_lease_limits: BlobLeaseLimits,
        expected_mission_authority: Option<NodeId>,
        expected_security_profile_policy: Option<SecurityProfilePolicyExpectation>,
        numbered_publication_only: bool,
    ) -> Result<Self, StoreError> {
        let path = std::path::absolute(path).map_err(StoreError::StorePath)?;
        // Reject a different mission before even a writable redb open can change
        // allocator metadata. The exact writer still repeats this check below.
        Self::require_store_compatible(&path, |read| {
            reject_legacy_subscriptions_read(read)?;
            if let Some(expected) = expected_mission_authority
                && let Some(bound) = inspect_mission_binding_read(read)?
                && bound != expected
            {
                return Err(StoreError::MissionAuthorityMismatch {
                    bound,
                    received: expected,
                });
            }
            Ok(())
        })?;
        if path.exists() {
            match reject_terminal_normal_open(&path) {
                Ok(()) => match inspect_control_state_read_only(&path) {
                    Ok(()) => {}
                    Err(error) if error.is_read_only_repair_required() => {}
                    Err(error) => return Err(error),
                },
                Err(error) if error.is_read_only_repair_required() => {}
                Err(error) => return Err(error),
            }
        }
        let (database, backing_identity, process_writer_lock) =
            open_or_create_store_database(&path)?;

        let write = database.begin_write()?;
        if numbered_publication_only {
            let names = write
                .list_tables()?
                .map(|table| table.name().to_owned())
                .collect::<std::collections::BTreeSet<_>>();
            for definition in [
                EVENT_OPERATIONS,
                EVENT_OPERATION_WITNESSES,
                event_operation::EVENT_OPERATION_LEDGER_V3,
                event_operation::ACTIVE_OPERATION_BY_EVENT_V1,
            ] {
                if names.contains(definition.name()) && write.open_table(definition)?.len()? != 0 {
                    return Err(NumberedEventOperationError::LegacyStoreRequiresFreshState.into());
                }
            }
        }
        // Recheck under the exact writer transaction before opening any table.
        // This closes the gap between the read-only startup check and migration.
        enforce_live_write(&write)?;
        if let Some(expected) = expected_mission_authority {
            check_expected_mission_binding(&write, expected)?;
        }
        if let Some(expected) = expected_security_profile_policy {
            bind_security_profile_policy_write(&write, expected)?;
        }
        let (item_count, total_payload_bytes, max_acceptance_marker) = {
            let items = write.open_table(ITEMS)?;
            let acceptance_markers = write.open_table(ACCEPTANCE_MARKERS)?;
            let mut item_count = 0u64;
            let mut total_payload_bytes = 0u64;

            for row in items.iter()? {
                let (key, value) = row?;
                let id = parse_id("item table", key.value())?;
                if acceptance_markers.get(key.value())?.is_none() {
                    return Err(StoreError::MissingAcceptanceMarker { id });
                }
                item_count = item_count
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?;
                let length = u64::try_from(value.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
                total_payload_bytes = total_payload_bytes
                    .checked_add(length)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            }

            let mut max_acceptance_marker = 0u64;
            for row in acceptance_markers.iter()? {
                let (key, value) = row?;
                let id = parse_id("acceptance-marker table", key.value())?;
                if items.get(key.value())?.is_none() {
                    return Err(StoreError::OrphanedAcceptanceMarker { id });
                }
                max_acceptance_marker = max_acceptance_marker.max(value.value());
            }
            (item_count, total_payload_bytes, max_acceptance_marker)
        };
        {
            let mut metadata = write.open_table(METADATA)?;
            let durable_marker = metadata
                .get(LAST_ACCEPTANCE_MARKER)?
                .map(|value| value.value());
            match durable_marker {
                Some(durable) if durable != max_acceptance_marker => {
                    return Err(StoreError::AccountingMismatch {
                        field: LAST_ACCEPTANCE_MARKER,
                        durable,
                        reconstructed: max_acceptance_marker,
                    });
                }
                Some(_) => {}
                None => {
                    metadata.insert(LAST_ACCEPTANCE_MARKER, max_acceptance_marker)?;
                }
            }

            let durable_items = metadata.get(ITEM_COUNT)?.map(|value| value.value());
            match durable_items {
                Some(durable) if durable != item_count => {
                    return Err(StoreError::AccountingMismatch {
                        field: ITEM_COUNT,
                        durable,
                        reconstructed: item_count,
                    });
                }
                Some(_) => {}
                None => {
                    metadata.insert(ITEM_COUNT, item_count)?;
                }
            }

            let durable_payload_bytes = metadata
                .get(TOTAL_PAYLOAD_BYTES)?
                .map(|value| value.value());
            match durable_payload_bytes {
                Some(durable) if durable != total_payload_bytes => {
                    return Err(StoreError::AccountingMismatch {
                        field: TOTAL_PAYLOAD_BYTES,
                        durable,
                        reconstructed: total_payload_bytes,
                    });
                }
                Some(_) => {}
                None => {
                    metadata.insert(TOTAL_PAYLOAD_BYTES, total_payload_bytes)?;
                }
            }
        }
        // Resolve the database side of the Blob depot binding before any
        // additive Blob migration. A foreign/pre-marker physical root blocks
        // migration while this exact writer transaction can still roll back.
        blob::depot::prepare_depot_owner_token_write(&write, &path)?;
        blob::depot::recover_upload_pack_transitions_write(&write, &path, backing_identity)?;
        let operation_migration =
            event_operation::stage_legacy_event_operations_write(&write, operation_limits)?;
        // Audit all retained metadata, predecessor relations, witnesses and
        // legacy accounting before replacing any legacy row.
        let (mut blob_stats, blob_deletion_migration) = audit_semantic_tables(&write, limits)?;
        if let Some(migration) = &operation_migration {
            migration.apply(&write)?;
        }
        let operation_stats = event_operation::audit_event_operation_accounting_write(&write)?;
        let numbered_operation_stats =
            numbered_event_operation::audit_numbered_tables_write(&write)?;
        let blob_depot_owner_token = blob::depot::depot_owner_token_write(&write)?;
        let blob_depot_owner_binding = blob::depot::bind_depot_owner_write(
            &write,
            &path,
            backing_identity,
            blob_depot_owner_token,
            blob_stats,
        )?;
        let blob_lifecycle_migration = blob::lifecycle::stage_blob_lifecycle_migration_write(
            &write,
            blob_lifecycle_limits,
            blob_depot_owner_binding,
            &mut blob_stats,
        )?;
        let blob_lifecycle_was_predecessor = blob_lifecycle_migration.is_some();
        if let Some(migration) = &blob_lifecycle_migration {
            migration.apply(&write)?;
        }
        // Pressure v4 is derived only after the authoritative Blob lifecycle,
        // publication, and pending-source encodings have reached their final
        // current image in this same top-level transaction.
        blob::pressure::audit_or_migrate_pressure_after_lifecycle_write(
            &write,
            blob_lifecycle_was_predecessor,
        )?;
        audit_control_tables(&write)?;
        let mut mission_authority = read_mission_binding(&write)?;
        let bridge_event_stats =
            bridge_event::audit_bridge_tables_write(&write, mission_authority, limits, true)?;
        let mutable_transfer_cursors =
            audit_mutable_transfer_cursors_write(&write, mission_authority)?;
        let event_page_attempt_cursors =
            audit_event_page_attempt_cursors_write(&write, mission_authority)?;
        if mission_authority.is_none()
            && (write.open_table(EVENTS)?.len()? != 0
                || write.open_table(STATES)?.len()? != 0
                || write.open_table(RECORDS)?.len()? != 0
                || write.open_table(blob::BLOB_PUBLICATIONS)?.len()? != 0
                || write.open_table(blob::BLOB_IMPORTS)?.len()? != 0
                || write.open_table(blob::BLOB_CHUNKS)?.len()? != 0
                || write.open_table(ROUTE_CACHE)?.len()? != 0
                || write.open_table(CONTROL_RECORDS)?.len()? != 0
                || operation_stats.records_total != 0
                || numbered_operation_stats.clients != 0
                || numbered_operation_stats.outstanding_results != 0
                || bridge_event_stats.aggregate_items()? != 0
                || mutable_transfer_cursors.rows != 0
                || event_page_attempt_cursors.rows != 0)
        {
            return Err(StoreError::SemanticInvariant(
                "unbound store contains mission-scoped Event, State, Record, Blob, or control state",
            ));
        }
        if mission_authority.is_none()
            && let Some(expected) = expected_mission_authority
        {
            write
                .open_table(SEMANTIC_DOMAIN)?
                .insert(MISSION_AUTHORITY_ID, expected.as_slice())?;
            mission_authority = Some(expected);
        }
        let security_profile_policy =
            inspect_security_profile_policy_write(&write, mission_authority)?;
        if expected_security_profile_policy.is_some() && security_profile_policy.is_none() {
            return Err(StoreError::SecurityProfilePolicyInvariant(
                "policy-aware open did not retain its binding",
            ));
        }
        custody::audit_custody_tables_write(&write, limits, mission_authority)?;
        numbered_event_operation::audit_numbered_result_authority_write(&write)?;
        if operation_migration.is_some()
            || blob_lifecycle_migration.is_some()
            || blob_deletion_migration
        {
            // A failed physical audit must not leave a committed database
            // migration behind. Keep all fallible depot validation/reclaim in
            // this same transaction for the bounded conversions. The
            // token/binding checks above forbid adopting an existing root with
            // a newly generated owner token; this audit never creates a root.
            blob::depot::audit_depot_write(
                &write,
                &path,
                backing_identity,
                blob_depot_owner_token,
                blob_stats,
            )?;
        }
        #[cfg(test)]
        if operation_migration.is_some() && event_operation::MIGRATION_TEST_FAULT.get() == 2 {
            return Err(StoreError::SemanticInvariant(
                "injected Event operation migration abort",
            ));
        }
        #[cfg(test)]
        if blob_lifecycle_migration.is_some()
            && blob::lifecycle::TEST_BLOB_LIFECYCLE_MIGRATION_FAULT.get()
        {
            return Err(StoreError::SemanticInvariant(
                "injected Blob lifecycle migration abort",
            ));
        }
        write.commit()?;

        // Opens without either database migration retain the separate physical
        // audit after persisting their database owner token. The second exact
        // writer transaction rechecks terminal and mission truth before depot
        // effects. A migration already completed this audit before its commit.
        if operation_migration.is_none()
            && blob_lifecycle_migration.is_none()
            && !blob_deletion_migration
            && let Some(authority) = mission_authority
        {
            let physical = database.begin_write()?;
            enforce_live_write(&physical)?;
            check_expected_mission_binding(&physical, authority)?;
            blob::depot::audit_depot_write(
                &physical,
                &path,
                backing_identity,
                blob_depot_owner_token,
                blob_stats,
            )?;
            physical.commit()?;
        }

        // Cleanup markers must outlive the transaction that removes their
        // upload rows. Reclaim them only from a fresh writer after that row
        // absence is durable; the writer lock prevents a concurrent retry
        // from creating a row while its marker is being removed.
        if let Some(authority) = mission_authority {
            let cleanup = database.begin_write()?;
            enforce_live_write(&cleanup)?;
            check_expected_mission_binding(&cleanup, authority)?;
            blob::depot::reclaim_upload_cleanup_markers_after_commit(
                &cleanup,
                &path,
                backing_identity,
                blob_depot_owner_token,
            )?;
            cleanup.commit()?;
        }

        Ok(Self {
            database,
            _process_writer_lock: process_writer_lock,
            path,
            backing_identity,
            limits,
            blob_depot_limits,
            blob_lease_registry: blob::lease::BlobLifecycleLeaseRegistry::new(blob_lease_limits),
            operation_limits,
            blob_lifecycle_limits,
            mission_authority,
            live: AtomicBool::new(true),
            blob_depot_lock: std::sync::RwLock::new(()),
            blob_completion_authority: std::sync::Arc::new(()),
            blob_depot_owner_token,
            blob_depot_owner_binding,
            #[cfg(test)]
            blob_depot_test_counters: BlobDepotTestCounters::default(),
            #[cfg(test)]
            blob_carrier_range_post_read_gate: std::sync::Mutex::new(None),
            #[cfg(test)]
            blob_carrier_commit_post_snapshot_gate: std::sync::Mutex::new(None),
            #[cfg(any(test, feature = "test-utils"))]
            blob_carrier_commit_post_install_sample: std::sync::Mutex::new(None),
        })
    }

    /// Returns the admission limits active on this handle.
    pub const fn limits(&self) -> StoreLimits {
        self.limits
    }

    /// Returns the permanent Event-operation ledger limits active on this handle.
    pub const fn operation_limits(&self) -> EventOperationLimits {
        self.operation_limits
    }

    /// Returns the non-evictable Blob lifecycle authority limits active on this handle.
    pub const fn blob_lifecycle_limits(&self) -> BlobLifecycleLimits {
        self.blob_lifecycle_limits
    }

    /// Returns exact logical usage charged against this handle's aggregate
    /// store limits.
    pub fn aggregate_usage(&self) -> Result<AggregateStoreUsage, StoreError> {
        let read = self.database.begin_read()?;
        let metadata = read.open_table(METADATA)?;
        let usage = aggregate_usage_read(&read, &metadata)?;
        Ok(AggregateStoreUsage {
            items: usage.items,
            payload_bytes: usage.bytes,
        })
    }

    /// Returns the stable mission authority binding, when provisioned.
    pub const fn mission_authority(&self) -> Option<NodeId> {
        self.mission_authority
    }

    /// Reads the additive durable security-profile policy binding, when present.
    ///
    /// Legacy stores and stores opened only through legacy APIs may return
    /// `None`. This read never creates or advances policy state.
    pub fn security_profile_policy_binding(
        &self,
    ) -> Result<Option<SecurityProfilePolicyBinding>, StoreError> {
        let read = self.database.begin_read()?;
        inspect_security_profile_policy_read(&read, self.mission_authority)
    }

    /// Reads one durable local mutable-transfer scheduling cursor.
    ///
    /// The raw 32-byte transfer identity is interpreted only in the class bound
    /// by the key. Cursor metadata is mission-bound and excluded from ordinary
    /// semantic item and byte quotas.
    pub fn mutable_transfer_cursor(
        &self,
        peer: NodeId,
        class: MutableTransferCursorClass,
        mode: MutableTransferCursorMode,
    ) -> Result<Option<[u8; MUTABLE_TRANSFER_CURSOR_VALUE_BYTES]>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_mutable_transfer_cursor_mission_read(&read, authority)?;
        let key = mutable_transfer_cursor_key(peer, class, mode);
        read.open_table(MUTABLE_TRANSFER_CURSORS)?
            .get(key.as_slice())?
            .map(|value| {
                value.value().try_into().map_err(|_| {
                    StoreError::MutableTransferCursorInvariant(
                        "mutable-transfer cursor value has invalid length",
                    )
                })
            })
            .transpose()
    }

    /// Atomically advances one durable mutable-transfer cursor by compare-and-set.
    ///
    /// An already-current `new` value is idempotent success even when `expected`
    /// is stale. Any other expected-value mismatch returns `false` without a
    /// write; a matching absent value may lazily create a valid bounded row.
    pub fn compare_and_advance_mutable_transfer_cursor(
        &self,
        peer: NodeId,
        class: MutableTransferCursorClass,
        mode: MutableTransferCursorMode,
        expected: Option<[u8; MUTABLE_TRANSFER_CURSOR_VALUE_BYTES]>,
        new: [u8; MUTABLE_TRANSFER_CURSOR_VALUE_BYTES],
    ) -> Result<bool, StoreError> {
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        require_mutable_transfer_cursor_mission_write(&write, authority)?;
        let audit = audit_mutable_transfer_cursors_write(&write, Some(authority))?;
        let key = mutable_transfer_cursor_key(peer, class, mode);
        let current = write
            .open_table(MUTABLE_TRANSFER_CURSORS)?
            .get(key.as_slice())?
            .map(|value| {
                value.value().try_into().map_err(|_| {
                    StoreError::MutableTransferCursorInvariant(
                        "mutable-transfer cursor value has invalid length",
                    )
                })
            })
            .transpose()?;
        if current == Some(new) {
            return Ok(true);
        }
        if current != expected {
            return Ok(false);
        }
        if current.is_none() {
            let limit = u64::try_from(MAX_MUTABLE_TRANSFER_CURSORS)
                .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
            if audit.rows >= limit {
                return Err(StoreError::MutableTransferCursorLimitExceeded {
                    current: audit.rows,
                    limit,
                });
            }
            if !audit.peers.contains(&peer)
                && audit.peers.len() >= MAX_MUTABLE_TRANSFER_CURSOR_PEERS
            {
                return Err(StoreError::MutableTransferCursorPeerLimitExceeded {
                    requested: audit
                        .peers
                        .len()
                        .checked_add(1)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?,
                    limit: MAX_MUTABLE_TRANSFER_CURSOR_PEERS,
                });
            }
        }
        write
            .open_table(MUTABLE_TRANSFER_CURSORS)?
            .insert(key.as_slice(), new.as_slice())?;
        write.commit()?;
        Ok(true)
    }

    /// Prunes mutable-transfer cursors that do not belong to the configured peers.
    ///
    /// Startup calls this after authenticating the mission peer configuration.
    /// The input is deduplicated, bounded, and never persisted as separate policy.
    pub fn reconcile_mutable_transfer_cursor_peers(
        &self,
        configured_peers: &[NodeId],
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        let configured_peers = configured_peers
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        if configured_peers.len() > MAX_MUTABLE_TRANSFER_CURSOR_PEERS {
            return Err(StoreError::MutableTransferCursorPeerLimitExceeded {
                requested: configured_peers.len(),
                limit: MAX_MUTABLE_TRANSFER_CURSOR_PEERS,
            });
        }
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        require_mutable_transfer_cursor_mission_write(&write, authority)?;
        audit_mutable_transfer_cursors_write(&write, Some(authority))?;
        let mut stale = Vec::new();
        {
            let table = write.open_table(MUTABLE_TRANSFER_CURSORS)?;
            for row in table.iter()? {
                let (key, value) = row?;
                let (peer, _, _, _) =
                    decode_mutable_transfer_cursor_row(key.value(), value.value())?;
                if !configured_peers.contains(&peer) {
                    stale.push(key.value().to_vec());
                }
            }
        }
        {
            let mut table = write.open_table(MUTABLE_TRANSFER_CURSORS)?;
            for key in stale {
                table.remove(key.as_slice())?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// Reads one local receipt-free Event attempt cursor.
    pub fn event_page_attempt_cursor(
        &self,
        peer: NodeId,
        priority: Priority,
    ) -> Result<Option<EventPageAttemptCursor>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_mutable_transfer_cursor_mission_read(&read, authority)?;
        let key = event_page_attempt_cursor_key(peer, priority);
        read.open_table(EVENT_PAGE_ATTEMPT_CURSORS)?
            .get(key.as_slice())?
            .map(|value| decode_event_page_attempt_cursor_value(value.value()))
            .transpose()
    }

    /// Atomically compare-and-advances all priority cursors for one attempted turn.
    ///
    /// This records scheduling progress immediately before carrier emission. It
    /// does not assert remote receipt, durable application, or delivery.
    pub fn compare_and_advance_event_page_attempt_cursors(
        &self,
        peer: NodeId,
        updates: &[EventPageAttemptCursorUpdate],
    ) -> Result<bool, StoreError> {
        if updates.is_empty() {
            return Ok(true);
        }
        let mut priorities = std::collections::BTreeSet::new();
        if updates.len() > 4
            || updates
                .iter()
                .any(|update| !priorities.insert(update.priority))
        {
            return Err(StoreError::EventPageAttemptCursorInvariant(
                "Event-page attempt cursor update priorities are not unique and bounded",
            ));
        }
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        require_mutable_transfer_cursor_mission_write(&write, authority)?;
        let audit = audit_event_page_attempt_cursors_write(&write, Some(authority))?;
        let mut current_rows = Vec::with_capacity(updates.len());
        {
            let table = write.open_table(EVENT_PAGE_ATTEMPT_CURSORS)?;
            for update in updates {
                let key = event_page_attempt_cursor_key(peer, update.priority);
                let current = table
                    .get(key.as_slice())?
                    .map(|value| decode_event_page_attempt_cursor_value(value.value()))
                    .transpose()?;
                if current != update.expected {
                    return Ok(false);
                }
                current_rows.push((key, current));
            }
        }
        let new_rows = current_rows
            .iter()
            .filter(|(_, current)| current.is_none())
            .count();
        let resulting_rows = audit
            .rows
            .checked_add(
                u64::try_from(new_rows).map_err(|_| StoreError::ItemCountAccountingOverflow)?,
            )
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        let limit = u64::try_from(MAX_EVENT_PAGE_ATTEMPT_CURSORS)
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
        if resulting_rows > limit {
            return Err(StoreError::EventPageAttemptCursorLimitExceeded {
                current: audit.rows,
                limit,
            });
        }
        if new_rows != 0
            && !audit.peers.contains(&peer)
            && audit.peers.len() >= MAX_EVENT_PAGE_ATTEMPT_CURSOR_PEERS
        {
            return Err(StoreError::EventPageAttemptCursorPeerLimitExceeded {
                requested: audit
                    .peers
                    .len()
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?,
                limit: MAX_EVENT_PAGE_ATTEMPT_CURSOR_PEERS,
            });
        }
        {
            let mut table = write.open_table(EVENT_PAGE_ATTEMPT_CURSORS)?;
            for (update, (key, current)) in updates.iter().zip(&current_rows) {
                if *current != Some(update.new) {
                    let value = encode_event_page_attempt_cursor_value(update.new);
                    table.insert(key.as_slice(), value.as_slice())?;
                }
            }
        }
        write.commit()?;
        Ok(true)
    }

    /// Prunes Event attempt cursors for peers outside authenticated configuration.
    pub fn reconcile_event_page_attempt_cursor_peers(
        &self,
        configured_peers: &[NodeId],
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        let configured_peers = configured_peers
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        if configured_peers.len() > MAX_EVENT_PAGE_ATTEMPT_CURSOR_PEERS {
            return Err(StoreError::EventPageAttemptCursorPeerLimitExceeded {
                requested: configured_peers.len(),
                limit: MAX_EVENT_PAGE_ATTEMPT_CURSOR_PEERS,
            });
        }
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        require_mutable_transfer_cursor_mission_write(&write, authority)?;
        audit_event_page_attempt_cursors_write(&write, Some(authority))?;
        let mut stale = Vec::new();
        {
            let table = write.open_table(EVENT_PAGE_ATTEMPT_CURSORS)?;
            for row in table.iter()? {
                let (key, value) = row?;
                let (peer, _, _) =
                    decode_event_page_attempt_cursor_row(key.value(), value.value())?;
                if !configured_peers.contains(&peer) {
                    stale.push(key.value().to_vec());
                }
            }
        }
        {
            let mut table = write.open_table(EVENT_PAGE_ATTEMPT_CURSORS)?;
            for key in stale {
                table.remove(key.as_slice())?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// Returns the immutable identity of the exact file handle owned by redb.
    pub const fn backing_identity(&self) -> StoreBackingIdentity {
        self.backing_identity
    }

    /// Consumes a terminal normal handle into cleanup without reopening its pathname.
    ///
    /// The durable terminal marker and mission binding are re-read through the
    /// existing redb handle. The same database lock and backing-file identity
    /// move into the restricted cleanup capability unchanged.
    pub fn into_zeroization(self) -> Result<ZeroizationStore, StoreError> {
        let status = inspect_zeroization_readable(&self.database)?;
        if status.mission_authority.is_none() {
            return Err(StoreError::MissionNotBound);
        }
        if !status.state.is_terminal() {
            return Err(StoreError::ZeroizationOrderViolation(
                "terminal lockout is required before converting the live store",
            ));
        }
        let Self {
            database,
            _process_writer_lock,
            path,
            backing_identity,
            limits: _,
            blob_depot_limits: _,
            blob_lease_registry: _,
            operation_limits: _,
            blob_lifecycle_limits: _,
            mission_authority: _,
            live: _,
            blob_depot_lock: _,
            blob_completion_authority: _,
            blob_depot_owner_token: _,
            blob_depot_owner_binding: _,
            #[cfg(test)]
                blob_depot_test_counters: _,
            #[cfg(test)]
                blob_carrier_range_post_read_gate: _,
            #[cfg(test)]
                blob_carrier_commit_post_snapshot_gate: _,
            #[cfg(any(test, feature = "test-utils"))]
                blob_carrier_commit_post_install_sample: _,
        } = self;
        Ok(ZeroizationStore {
            database,
            _process_writer_lock,
            path,
            backing_identity,
            status,
        })
    }

    /// Captures an exact settled control policy for transaction-bound Event I/O.
    pub fn control_policy_snapshot(&self) -> Result<ControlPolicySnapshot, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        control_policy_snapshot_read(&read, authority)
    }

    /// Captures settled control policy and the canonical receive-selector projection atomically.
    ///
    /// An empty selector slice means receive-none. The snapshot is a durable
    /// consistency token only; it does not confer route or content authority.
    pub fn event_replication_policy_snapshot(
        &self,
    ) -> Result<EventReplicationPolicySnapshot, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let control = control_policy_snapshot_read(&read, authority)?;
        let metadata = read.open_table(METADATA)?;
        let selector_revision = metadata
            .get(EVENT_SELECTOR_REVISION)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_SELECTOR_REVISION,
            })?
            .value();
        let selectors = canonical_event_replication_selectors_read(&read)?;
        Ok(EventReplicationPolicySnapshot {
            control,
            selector_revision,
            selectors,
        })
    }

    /// Rechecks a replication snapshot in one current read transaction.
    pub fn require_event_replication_policy(
        &self,
        expected: &EventReplicationPolicySnapshot,
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, &expected.control)?;
        let revision = read
            .open_table(METADATA)?
            .get(EVENT_SELECTOR_REVISION)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_SELECTOR_REVISION,
            })?
            .value();
        if revision != expected.selector_revision {
            return Err(StoreError::EventSelectorRevisionChanged);
        }
        if canonical_event_replication_selectors_read(&read)? != expected.selectors {
            return Err(StoreError::EventSelectorRevisionChanged);
        }
        Ok(())
    }

    /// Observes ownership without taking over or changing publication/recovery state.
    pub fn event_client_status(
        &self,
        client: &EventClientId,
        observed_session: Option<EventPublicationSession>,
    ) -> Result<EventClientStatus, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let (current_session, disposition) =
            numbered_event_operation::client_disposition_read(&read, client, observed_session)?;
        if current_session.is_none() {
            return Ok(EventClientStatus {
                current_session: None,
                disposition,
                subscriptions: 0,
                pending_deliveries: 0,
                acknowledged_deliveries: 0,
                ownership_metadata_bytes: 0,
            });
        }
        let table = read.open_table(EVENT_SUBSCRIPTIONS)?;
        if table.len()? > MAX_EVENT_SUBSCRIPTIONS {
            return Err(StoreError::SemanticInvariant(
                "Event subscriptions exceed their safety cap",
            ));
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut ownership_metadata_bytes = 0;
        for row in table.iter()? {
            let (id, value) = row?;
            let record = decode_event_subscription_record(value.value())?;
            numbered_event_operation::require_owner_registered_read(&read, &record.owner)?;
            let subscription = parse_event_subscription_id(id.value())?;
            if event_subscription_id(authority, &record.owner, &record.operation_key)
                != subscription
            {
                return Err(StoreError::SemanticInvariant(
                    "Event subscription identifier differs from its owner and operation key",
                ));
            }
            if &record.owner == client {
                ids.insert(subscription);
                ownership_metadata_bytes += 1 + record.owner.as_bytes().len() as u64;
            }
        }
        let pending = read.open_table(EVENT_SUBSCRIPTION_PENDING)?;
        let acknowledgements = read.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?;
        if pending.len()? > MAX_EVENT_PENDING_DELIVERIES
            || acknowledgements.len()? > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS
        {
            return Err(StoreError::SemanticInvariant(
                "Event delivery rows exceed their safety cap",
            ));
        }
        let mut pending_deliveries = 0;
        for row in pending.iter()? {
            let (key, _) = row?;
            if ids.contains(&parse_event_pending_delivery_key(key.value())?.0) {
                pending_deliveries += 1;
            }
        }
        let mut acknowledged_deliveries = 0;
        for row in acknowledgements.iter()? {
            let (key, _) = row?;
            if ids.contains(&parse_event_acknowledgement_key(key.value())?.0) {
                acknowledged_deliveries += 1;
            }
        }
        Ok(EventClientStatus {
            current_session,
            disposition,
            subscriptions: ids.len() as u64,
            pending_deliveries,
            acknowledged_deliveries,
            ownership_metadata_bytes,
        })
    }

    /// Returns structurally audited Event subscription counts.
    pub fn event_subscription_stats(&self) -> Result<EventSubscriptionStats, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        event_subscription_stats_read(&read)
    }

    /// Reads the complete local Consume subscription snapshot without delivery mutation.
    pub fn list_event_subscriptions(&self) -> Result<Vec<EventSubscriptionSnapshot>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        if read_mission_binding_read(&read)? != Some(authority) {
            return Err(StoreError::SemanticInvariant(
                "Event subscription mission binding differs from the open store",
            ));
        }
        let subscriptions = read.open_table(EVENT_SUBSCRIPTIONS)?;
        let count = subscriptions.len()?;
        if count > MAX_EVENT_SUBSCRIPTIONS {
            return Err(StoreError::SemanticInvariant(
                "Event subscription count exceeds its safety cap",
            ));
        }
        let metadata = read.open_table(METADATA)?;
        let durable = metadata
            .get(EVENT_SUBSCRIPTION_COUNT)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_SUBSCRIPTION_COUNT,
            })?
            .value();
        if durable != count {
            return Err(StoreError::AccountingMismatch {
                field: EVENT_SUBSCRIPTION_COUNT,
                durable,
                reconstructed: count,
            });
        }
        let revision = metadata
            .get(EVENT_SELECTOR_REVISION)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_SELECTOR_REVISION,
            })?
            .value();
        validate_event_selector_generation(revision, count)?;
        let last_marker = metadata
            .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: LAST_SEMANTIC_ACCEPTANCE_MARKER,
            })?
            .value();
        // Only subscription rows and their metadata are audited here. Delivery
        // and Event integrity belongs to the full audit, not this bounded read.
        let mut snapshot = Vec::new();
        // redb byte-slice keys iterate in lexicographic raw-ID order. Do not
        // canonicalize selectors: separate operation keys remain separate rows.
        for row in subscriptions.iter()? {
            let (key, value) = row?;
            let id = parse_event_subscription_id(key.value())?;
            let record = decode_event_subscription_record(value.value())?;
            numbered_event_operation::require_owner_registered_read(&read, &record.owner)?;
            if event_subscription_id(authority, &record.owner, &record.operation_key) != id {
                return Err(StoreError::SemanticInvariant(
                    "Event subscription identifier differs from its operation key",
                ));
            }
            if record.discovered_through > last_marker
                || (record.spec.mode == EventSubscriptionMode::Carry
                    && record.discovered_through != 0)
            {
                return Err(StoreError::SemanticInvariant(
                    "Event subscription contains an invalid delivery cursor",
                ));
            }
            if record.spec.mode == EventSubscriptionMode::Consume {
                snapshot.push(EventSubscriptionSnapshot {
                    owner: record.owner.clone(),
                    id,
                    operation_key: record.operation_key,
                    spec: record.spec,
                });
            }
        }
        Ok(snapshot)
    }

    /// Idempotently creates one durable Consume or Carry Event selector.
    pub fn create_event_subscription_with_policy(
        &self,
        context: &EventClientContext,
        policy: &ControlPolicySnapshot,
        key: &EventSubscriptionKey,
        spec: EventSubscriptionSpec,
    ) -> Result<EventSubscriptionCreateOutcome, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let id = event_subscription_id(authority, &context.client_id, key);
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        numbered_event_operation::require_client_context_write(&write, context)?;
        require_control_policy_write(&write, authority, policy)?;
        let existing = write
            .open_table(EVENT_SUBSCRIPTIONS)?
            .get(id.as_bytes().as_slice())?
            .map(|value| decode_event_subscription_record(value.value()))
            .transpose()?;
        if let Some(existing) = existing {
            if existing.operation_key != *key || existing.spec != spec {
                return Err(StoreError::EventSubscriptionConflict);
            }
            return Ok(EventSubscriptionCreateOutcome {
                id,
                inserted: false,
            });
        }

        let current_count = {
            let subscriptions = write.open_table(EVENT_SUBSCRIPTIONS)?;
            for row in subscriptions.iter()? {
                let (_, value) = row?;
                decode_event_subscription_record(value.value())?;
            }
            subscriptions.len()?
        };
        if current_count >= MAX_EVENT_SUBSCRIPTIONS {
            return Err(StoreError::EventSubscriptionLimitExceeded {
                current: current_count,
                limit: MAX_EVENT_SUBSCRIPTIONS,
            });
        }
        let record = EventSubscriptionRecord {
            owner: context.client_id.clone(),
            operation_key: key.clone(),
            spec,
            discovered_through: 0,
        };
        let encoded = encode_event_subscription_record(&record)?;
        write
            .open_table(EVENT_SUBSCRIPTIONS)?
            .insert(id.as_bytes().as_slice(), encoded.as_slice())?;
        {
            let mut metadata = write.open_table(METADATA)?;
            let durable_count = metadata
                .get(EVENT_SUBSCRIPTION_COUNT)?
                .ok_or(StoreError::MissingAccountingMetadata {
                    field: EVENT_SUBSCRIPTION_COUNT,
                })?
                .value();
            if durable_count != current_count {
                return Err(StoreError::AccountingMismatch {
                    field: EVENT_SUBSCRIPTION_COUNT,
                    durable: durable_count,
                    reconstructed: current_count,
                });
            }
            metadata.insert(
                EVENT_SUBSCRIPTION_COUNT,
                current_count
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?,
            )?;
            let revision = metadata
                .get(EVENT_SELECTOR_REVISION)?
                .ok_or(StoreError::MissingAccountingMetadata {
                    field: EVENT_SELECTOR_REVISION,
                })?
                .value();
            validate_event_selector_generation(revision, current_count)?;
            metadata.insert(
                EVENT_SELECTOR_REVISION,
                revision
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?,
            )?;
        }
        write.commit()?;
        Ok(EventSubscriptionCreateOutcome { id, inserted: true })
    }

    /// Idempotently removes one selector and all of its application-delivery state.
    ///
    /// An actual removal atomically purges pending rows and acknowledgement
    /// receipts, updates all three durable counters, and advances the selector
    /// mutation generation. Retrying an already completed removal returns
    /// `removed: false` without advancing the generation.
    pub fn remove_event_subscription_with_policy(
        &self,
        context: &EventClientContext,
        policy: &ControlPolicySnapshot,
        id: EventSubscriptionId,
    ) -> Result<EventSubscriptionRemoveOutcome, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        numbered_event_operation::require_client_context_write(&write, context)?;
        require_control_policy_write(&write, authority, policy)?;

        let record = write
            .open_table(EVENT_SUBSCRIPTIONS)?
            .get(id.as_bytes().as_slice())?
            .map(|value| decode_event_subscription_record(value.value()))
            .transpose()?;
        let Some(record) = record else {
            return Ok(EventSubscriptionRemoveOutcome { id, removed: false });
        };
        if record.owner != context.client_id {
            return Err(NumberedEventOperationError::SubscriptionOwnerMismatch.into());
        }
        if event_subscription_id(authority, &record.owner, &record.operation_key) != id {
            return Err(StoreError::SemanticInvariant(
                "Event subscription identifier differs from its operation key",
            ));
        }

        remove_event_subscription_write(&write, id)?;
        write.commit()?;
        Ok(EventSubscriptionRemoveOutcome { id, removed: true })
    }

    /// Prepares one bounded unfiltered verification plan for a Consume subscription.
    ///
    /// This read returns durable bytes and structural intent, never source or
    /// content authority. The selected node must freshly authenticate every
    /// pending and scanned candidate. Pending candidates precede newly scanned
    /// candidates, and both groups are in acceptance-marker order.
    pub fn prepare_event_subscription_poll_with_policy(
        &self,
        context: &EventClientContext,
        policy: &ControlPolicySnapshot,
        subscription: EventSubscriptionId,
        delivery_limit: usize,
        scan_limit: usize,
    ) -> Result<EventSubscriptionPollPlan, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        if delivery_limit == 0 || delivery_limit > MAX_EVENT_POLL_DELIVERIES {
            return Err(StoreError::EventSubscriptionPollLimitExceeded {
                requested: delivery_limit,
                maximum: MAX_EVENT_POLL_DELIVERIES,
            });
        }
        if scan_limit == 0 || scan_limit > MAX_EVENT_SUBSCRIPTION_SCAN {
            return Err(StoreError::EventSubscriptionPollLimitExceeded {
                requested: scan_limit,
                maximum: MAX_EVENT_SUBSCRIPTION_SCAN,
            });
        }
        let read = self.database.begin_read()?;
        numbered_event_operation::require_client_context_read(&read, context)?;
        require_control_policy_read(&read, authority, policy)?;
        let record = read
            .open_table(EVENT_SUBSCRIPTIONS)?
            .get(subscription.as_bytes().as_slice())?
            .map(|value| decode_event_subscription_record(value.value()))
            .transpose()?
            .ok_or(StoreError::EventSubscriptionNotFound)?;
        if record.owner != context.client_id {
            return Err(NumberedEventOperationError::SubscriptionOwnerMismatch.into());
        }
        if record.spec.mode != EventSubscriptionMode::Consume {
            return Err(StoreError::EventSubscriptionNotConsumable);
        }

        let mut pending_candidates = Vec::new();
        let mut pending_rows_scanned = 0usize;
        let mut structurally_active = 0usize;
        let mut pending_has_more = false;
        let mut start = [0u8; 40];
        start[..32].copy_from_slice(subscription.as_bytes());
        let mut end = [0xffu8; 40];
        end[..32].copy_from_slice(subscription.as_bytes());
        {
            let pending = read.open_table(EVENT_SUBSCRIPTION_PENDING)?;
            let bounds = (
                std::ops::Bound::Included(start.as_slice()),
                std::ops::Bound::Included(end.as_slice()),
            );
            let mut rows = pending.range(bounds)?;
            loop {
                if pending_rows_scanned == scan_limit || structurally_active == delivery_limit {
                    pending_has_more = rows.next().transpose()?.is_some();
                    break;
                }
                let Some(row) = rows.next().transpose()? else {
                    break;
                };
                let (key, value) = row;
                pending_rows_scanned = pending_rows_scanned
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?;
                let (row_subscription, marker) = parse_event_pending_delivery_key(key.value())?;
                if row_subscription != subscription {
                    return Err(StoreError::SemanticInvariant(
                        "Event pending-delivery range escaped its subscription prefix",
                    ));
                }
                let pending_record = decode_event_pending_delivery_record(value.value())?;
                let event = load_event_by_semantic_from_read(&read, pending_record.semantic_id)?;
                let Some(event) = event else {
                    if custody::event_pending_retirement_reference_exists_read(
                        &read,
                        pending_record.semantic_id,
                        key.value(),
                    )? {
                        continue;
                    }
                    return Err(StoreError::SemanticInvariant(
                        "pending Event delivery references a missing Event",
                    ));
                };
                if !custody::sender_row_live_read(
                    &read,
                    CustodyObjectKey::event(event.transfer_id),
                )? {
                    if custody::event_pending_retirement_reference_exists_read(
                        &read,
                        pending_record.semantic_id,
                        key.value(),
                    )? {
                        continue;
                    }
                    return Err(StoreError::SemanticInvariant(
                        "pending Event delivery references unavailable custody",
                    ));
                }
                if event.acceptance_marker != marker
                    || marker > record.discovered_through
                    || !record.spec.matches(&event)
                {
                    return Err(StoreError::SemanticInvariant(
                        "pending Event delivery differs from its subscription ledger",
                    ));
                }
                if !event_is_inactive_read(&read, &event)? {
                    structurally_active = structurally_active
                        .checked_add(1)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                }
                pending_candidates.push(EventPendingDeliveryCandidate {
                    event,
                    previous_attempt: pending_record.attempts,
                });
            }
        }

        let last_marker = read
            .open_table(METADATA)?
            .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: LAST_SEMANTIC_ACCEPTANCE_MARKER,
            })?
            .value();
        let mut scanned = Vec::new();
        let mut scanned_rows = 0usize;
        let mut scanned_through = record.discovered_through;
        if !pending_has_more
            && pending_rows_scanned < scan_limit
            && structurally_active < delivery_limit
        {
            let acceptance_order = read.open_table(EVENT_ACCEPTANCE_ORDER)?;
            let bounds = (
                std::ops::Bound::Excluded(record.discovered_through),
                std::ops::Bound::Unbounded,
            );
            let mut expected_marker = record.discovered_through.checked_add(1);
            for row in acceptance_order.range(bounds)? {
                if pending_rows_scanned + scanned_rows == scan_limit
                    || structurally_active == delivery_limit
                {
                    break;
                }
                let (marker, transfer) = row?;
                let marker = marker.value();
                if expected_marker != Some(marker) {
                    return Err(StoreError::SemanticInvariant(
                        "Event subscription scan encountered a nonconsecutive marker",
                    ));
                }
                let transfer = parse_transfer_id("Event acceptance-order table", transfer.value())?;
                scanned_rows += 1;
                scanned_through = marker;
                expected_marker = marker.checked_add(1);
                if !custody::sender_row_live_read(&read, CustodyObjectKey::event(transfer))? {
                    continue;
                }
                let Some(event) = load_event_from_read(&read, transfer)? else {
                    if custody::retired_event_read(&read, transfer)?.is_none() {
                        return Err(StoreError::SemanticInvariant(
                            "Event acceptance-order index points to missing non-retired bytes",
                        ));
                    }
                    continue;
                };
                if event.acceptance_marker != marker {
                    return Err(StoreError::SemanticInvariant(
                        "Event acceptance-order index differs from its forward marker",
                    ));
                }
                if record.spec.matches(&event) && !event_is_inactive_read(&read, &event)? {
                    structurally_active = structurally_active
                        .checked_add(1)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                }
                scanned.push(event);
            }
        }
        if scanned_through < last_marker
            && !pending_has_more
            && pending_rows_scanned + scanned_rows < scan_limit
            && structurally_active < delivery_limit
        {
            return Err(StoreError::SemanticInvariant(
                "Event subscription scan ended before the acceptance high-water",
            ));
        }
        Ok(EventSubscriptionPollPlan {
            context: context.clone(),
            subscription,
            spec: record.spec,
            expected_discovered_through: record.discovered_through,
            pending: pending_candidates,
            scanned,
            scanned_through,
            delivery_limit,
            has_more: pending_has_more || scanned_through < last_marker,
        })
    }

    /// Commits the exact freshly verified classification of one poll plan.
    ///
    /// This is a privileged unpublished-store composition seam, not a
    /// type-enforced security capability. `aster-node` must construct
    /// `selection` only after fresh source verification and content
    /// authorization. The transaction atomically rechecks control policy,
    /// subscription state, cursor, candidates, structural matching,
    /// inactivity, and attempts, but cannot prove the caller performed those
    /// cryptographic checks.
    pub fn commit_event_subscription_poll_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        plan: &EventSubscriptionPollPlan,
        selection: &EventSubscriptionPollSelection,
    ) -> Result<EventSubscriptionDeliveryPage, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        if plan.delivery_limit == 0
            || plan.delivery_limit > MAX_EVENT_POLL_DELIVERIES
            || plan.pending.len() + plan.scanned.len() > MAX_EVENT_SUBSCRIPTION_SCAN
        {
            return Err(StoreError::EventSubscriptionPlanChanged);
        }
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        numbered_event_operation::require_client_context_write(&write, &plan.context)?;
        require_control_policy_write(&write, authority, policy)?;
        let mut subscription_record = write
            .open_table(EVENT_SUBSCRIPTIONS)?
            .get(plan.subscription.as_bytes().as_slice())?
            .map(|value| decode_event_subscription_record(value.value()))
            .transpose()?
            .ok_or(StoreError::EventSubscriptionNotFound)?;
        if subscription_record.owner != plan.context.client_id {
            return Err(NumberedEventOperationError::SubscriptionOwnerMismatch.into());
        }
        if subscription_record.spec.mode != EventSubscriptionMode::Consume {
            return Err(StoreError::EventSubscriptionNotConsumable);
        }
        if subscription_record.spec != plan.spec
            || subscription_record.discovered_through != plan.expected_discovered_through
        {
            return Err(StoreError::EventSubscriptionPlanChanged);
        }

        let mut required_deliveries = Vec::new();
        let mut required_inactive = Vec::new();
        let mut pending_attempts = std::collections::BTreeMap::new();
        for candidate in &plan.pending {
            let marker = candidate.event.acceptance_marker;
            let key = event_pending_delivery_key(plan.subscription, marker);
            let durable = write
                .open_table(EVENT_SUBSCRIPTION_PENDING)?
                .get(key.as_slice())?
                .map(|value| decode_event_pending_delivery_record(value.value()))
                .transpose()?
                .ok_or(StoreError::EventSubscriptionPlanChanged)?;
            let event = load_event_by_semantic_from_write(&write, durable.semantic_id)?
                .ok_or(StoreError::EventSubscriptionPlanChanged)?;
            if !custody::sender_row_live_write(&write, CustodyObjectKey::event(event.transfer_id))?
            {
                return Err(StoreError::EventSubscriptionPlanChanged);
            }
            if durable.semantic_id != candidate.event.semantic_id
                || durable.attempts != candidate.previous_attempt
                || event != candidate.event
                || marker > subscription_record.discovered_through
                || !subscription_record.spec.matches(&event)
            {
                return Err(StoreError::EventSubscriptionPlanChanged);
            }
            pending_attempts.insert(event.semantic_id, durable.attempts);
            if event_is_inactive_write(&write, &event)? {
                required_inactive.push(event.semantic_id);
            } else {
                required_deliveries.push(event.semantic_id);
            }
        }

        let mut expected_marker = plan.expected_discovered_through.checked_add(1);
        let mut durable_scanned = Vec::new();
        if plan.scanned_through < plan.expected_discovered_through {
            return Err(StoreError::EventSubscriptionPlanChanged);
        }
        if plan.scanned_through > plan.expected_discovered_through {
            let acceptance_order = write.open_table(EVENT_ACCEPTANCE_ORDER)?;
            let bounds = (
                std::ops::Bound::Excluded(plan.expected_discovered_through),
                std::ops::Bound::Included(plan.scanned_through),
            );
            for row in acceptance_order.range(bounds)? {
                let (marker, transfer) = row?;
                let marker = marker.value();
                if expected_marker != Some(marker) {
                    return Err(StoreError::EventSubscriptionPlanChanged);
                }
                let transfer = parse_transfer_id("Event acceptance-order table", transfer.value())?;
                expected_marker = marker.checked_add(1);
                if !custody::sender_row_live_write(&write, CustodyObjectKey::event(transfer))? {
                    continue;
                }
                let Some(event) = load_event_from_write(&write, transfer)? else {
                    if custody::retired_event_write(&write, transfer)?.is_none() {
                        return Err(StoreError::EventSubscriptionPlanChanged);
                    }
                    continue;
                };
                if event.acceptance_marker != marker {
                    return Err(StoreError::EventSubscriptionPlanChanged);
                }
                if subscription_record.spec.matches(&event)
                    && !event_is_inactive_write(&write, &event)?
                {
                    required_deliveries.push(event.semantic_id);
                }
                durable_scanned.push(event);
            }
        }
        if durable_scanned != plan.scanned
            || required_deliveries != selection.deliveries
            || required_inactive != selection.inactive_pending
            || required_deliveries.len() > plan.delivery_limit
        {
            return Err(StoreError::EventSubscriptionPlanChanged);
        }

        let durable_pending_count = write
            .open_table(METADATA)?
            .get(EVENT_PENDING_DELIVERY_COUNT)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_PENDING_DELIVERY_COUNT,
            })?
            .value();
        let current_acceptance_high_water = write
            .open_table(METADATA)?
            .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: LAST_SEMANTIC_ACCEPTANCE_MARKER,
            })?
            .value();
        let actual_pending_count = write.open_table(EVENT_SUBSCRIPTION_PENDING)?.len()?;
        if durable_pending_count != actual_pending_count {
            return Err(StoreError::AccountingMismatch {
                field: EVENT_PENDING_DELIVERY_COUNT,
                durable: durable_pending_count,
                reconstructed: actual_pending_count,
            });
        }
        let inactive_count = u64::try_from(required_inactive.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
        let new_delivery_count = required_deliveries
            .iter()
            .filter(|semantic_id| !pending_attempts.contains_key(semantic_id))
            .count();
        let new_delivery_count = u64::try_from(new_delivery_count)
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
        let final_pending_count = durable_pending_count
            .checked_sub(inactive_count)
            .ok_or(StoreError::SemanticInvariant(
                "inactive Event delivery retirement underflows accounting",
            ))?
            .checked_add(new_delivery_count)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if final_pending_count > MAX_EVENT_PENDING_DELIVERIES {
            return Err(StoreError::EventPendingDeliveryLimitExceeded {
                current: final_pending_count,
                limit: MAX_EVENT_PENDING_DELIVERIES,
            });
        }
        let durable_acknowledgement_count = write
            .open_table(METADATA)?
            .get(EVENT_ACKNOWLEDGEMENT_COUNT)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_ACKNOWLEDGEMENT_COUNT,
            })?
            .value();
        let actual_acknowledgement_count =
            write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?.len()?;
        if durable_acknowledgement_count != actual_acknowledgement_count {
            return Err(StoreError::AccountingMismatch {
                field: EVENT_ACKNOWLEDGEMENT_COUNT,
                durable: durable_acknowledgement_count,
                reconstructed: actual_acknowledgement_count,
            });
        }
        let combined_delivery_rows = durable_acknowledgement_count
            .checked_add(final_pending_count)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if combined_delivery_rows > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS {
            return Err(StoreError::EventDeliveryLedgerLimitExceeded {
                current: combined_delivery_rows,
                limit: MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS,
            });
        }

        {
            let mut pending = write.open_table(EVENT_SUBSCRIPTION_PENDING)?;
            for semantic_id in &required_inactive {
                let event = plan
                    .pending
                    .iter()
                    .find(|candidate| candidate.event.semantic_id == *semantic_id)
                    .ok_or(StoreError::EventSubscriptionPlanChanged)?;
                let key =
                    event_pending_delivery_key(plan.subscription, event.event.acceptance_marker);
                if pending.remove(key.as_slice())?.is_none() {
                    return Err(StoreError::EventSubscriptionPlanChanged);
                }
                custody::remove_event_pending_retirement_reference_write(
                    &write,
                    *semantic_id,
                    key.as_slice(),
                )?;
            }
        }

        let mut deliveries = Vec::with_capacity(required_deliveries.len());
        for semantic_id in &required_deliveries {
            let event = plan
                .pending
                .iter()
                .map(|candidate| &candidate.event)
                .chain(plan.scanned.iter())
                .find(|event| event.semantic_id == *semantic_id)
                .cloned()
                .ok_or(StoreError::EventSubscriptionPlanChanged)?;
            let attempt = match pending_attempts.get(semantic_id) {
                Some(previous) => previous
                    .checked_add(1)
                    .ok_or(StoreError::EventDeliveryAttemptExhausted)?,
                None => 1,
            };
            let key = event_pending_delivery_key(plan.subscription, event.acceptance_marker);
            let encoded = encode_event_pending_delivery_record(EventPendingDeliveryRecord {
                semantic_id: *semantic_id,
                attempts: attempt,
            });
            write
                .open_table(EVENT_SUBSCRIPTION_PENDING)?
                .insert(key.as_slice(), encoded.as_slice())?;
            custody::insert_event_pending_retirement_reference_write(
                &write,
                *semantic_id,
                key.as_slice(),
            )?;
            deliveries.push(EventSubscriptionDelivery { event, attempt });
        }

        subscription_record.discovered_through = plan.scanned_through;
        let encoded_subscription = encode_event_subscription_record(&subscription_record)?;
        write.open_table(EVENT_SUBSCRIPTIONS)?.insert(
            plan.subscription.as_bytes().as_slice(),
            encoded_subscription.as_slice(),
        )?;
        write
            .open_table(METADATA)?
            .insert(EVENT_PENDING_DELIVERY_COUNT, final_pending_count)?;
        write.commit()?;
        Ok(EventSubscriptionDeliveryPage {
            deliveries,
            scanned_through: plan.scanned_through,
            has_more: plan.has_more || plan.scanned_through < current_acceptance_high_water,
        })
    }

    /// Idempotently acknowledges one semantic Event delivery.
    ///
    /// A first acknowledgement succeeds only while the exact pending-delivery
    /// row exists. It atomically replaces that row with a bounded durable
    /// receipt. Exact retries consult the receipt directly; merely discovered,
    /// inactive, missing, or structurally matching Events without either proof
    /// fail closed.
    pub fn acknowledge_event_delivery_with_policy(
        &self,
        context: &EventClientContext,
        policy: &ControlPolicySnapshot,
        subscription: EventSubscriptionId,
        semantic_id: EventSemanticId,
    ) -> Result<EventDeliveryAck, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        numbered_event_operation::require_client_context_write(&write, context)?;
        require_control_policy_write(&write, authority, policy)?;
        let record = write
            .open_table(EVENT_SUBSCRIPTIONS)?
            .get(subscription.as_bytes().as_slice())?
            .map(|value| decode_event_subscription_record(value.value()))
            .transpose()?
            .ok_or(StoreError::EventSubscriptionNotFound)?;
        if record.owner != context.client_id {
            return Err(NumberedEventOperationError::SubscriptionOwnerMismatch.into());
        }
        if record.spec.mode != EventSubscriptionMode::Consume {
            return Err(StoreError::EventSubscriptionNotConsumable);
        }
        let acknowledgement_key = event_acknowledgement_key(subscription, semantic_id);
        let durable_acknowledgement_count = write
            .open_table(METADATA)?
            .get(EVENT_ACKNOWLEDGEMENT_COUNT)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_ACKNOWLEDGEMENT_COUNT,
            })?
            .value();
        let actual_acknowledgement_count =
            write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?.len()?;
        if durable_acknowledgement_count != actual_acknowledgement_count {
            return Err(StoreError::AccountingMismatch {
                field: EVENT_ACKNOWLEDGEMENT_COUNT,
                durable: durable_acknowledgement_count,
                reconstructed: actual_acknowledgement_count,
            });
        }
        let existing_receipt = write
            .open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?
            .get(acknowledgement_key.as_slice())?
            .map(|value| decode_event_acknowledgement_record(value.value()))
            .transpose()?;
        if let Some(receipt) = existing_receipt {
            let event = load_event_by_semantic_from_write(&write, semantic_id)?;
            let Some(event) = event else {
                if custody::event_acknowledgement_retirement_reference_exists_write(
                    &write,
                    semantic_id,
                    acknowledgement_key.as_slice(),
                )? {
                    return Ok(EventDeliveryAck::AlreadyAcknowledged);
                }
                return Err(StoreError::SemanticInvariant(
                    "Event acknowledgement references a missing accepted Event",
                ));
            };
            if receipt.acceptance_marker != event.acceptance_marker
                || receipt.acceptance_marker > record.discovered_through
                || !record.spec.matches(&event)
            {
                return Err(StoreError::SemanticInvariant(
                    "Event acknowledgement differs from its subscription ledger",
                ));
            }
            let pending_key = event_pending_delivery_key(subscription, receipt.acceptance_marker);
            if write
                .open_table(EVENT_SUBSCRIPTION_PENDING)?
                .get(pending_key.as_slice())?
                .is_some()
            {
                return Err(StoreError::SemanticInvariant(
                    "Event delivery is both pending and acknowledged",
                ));
            }
            return Ok(EventDeliveryAck::AlreadyAcknowledged);
        }
        let event = load_event_by_semantic_from_write(&write, semantic_id)?
            .ok_or(StoreError::EventDeliveryNotFound)?;
        if !custody::sender_row_live_write(&write, CustodyObjectKey::event(event.transfer_id))? {
            return Err(StoreError::EventDeliveryNotFound);
        }
        if event.acceptance_marker > record.discovered_through || !record.spec.matches(&event) {
            return Err(StoreError::EventDeliveryNotFound);
        }
        let key = event_pending_delivery_key(subscription, event.acceptance_marker);
        let pending_record = write
            .open_table(EVENT_SUBSCRIPTION_PENDING)?
            .get(key.as_slice())?
            .map(|value| decode_event_pending_delivery_record(value.value()))
            .transpose()?;
        let Some(pending_record) = pending_record else {
            return Err(StoreError::EventDeliveryNotFound);
        };
        if pending_record.semantic_id != semantic_id {
            return Err(StoreError::SemanticInvariant(
                "pending Event delivery key differs from its semantic identity",
            ));
        }
        let acknowledgement_count =
            next_event_acknowledgement_count(durable_acknowledgement_count)?;
        let durable_pending_count = write
            .open_table(METADATA)?
            .get(EVENT_PENDING_DELIVERY_COUNT)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_PENDING_DELIVERY_COUNT,
            })?
            .value();
        let actual_pending_count = write.open_table(EVENT_SUBSCRIPTION_PENDING)?.len()?;
        if durable_pending_count != actual_pending_count {
            return Err(StoreError::AccountingMismatch {
                field: EVENT_PENDING_DELIVERY_COUNT,
                durable: durable_pending_count,
                reconstructed: actual_pending_count,
            });
        }
        let acknowledgement = encode_event_acknowledgement_record(EventAcknowledgementRecord {
            acceptance_marker: event.acceptance_marker,
            attempts: pending_record.attempts,
        });
        if write
            .open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?
            .insert(acknowledgement_key.as_slice(), acknowledgement.as_slice())?
            .is_some()
        {
            return Err(StoreError::EventSubscriptionPlanChanged);
        }
        custody::insert_event_acknowledgement_retirement_reference_write(
            &write,
            semantic_id,
            acknowledgement_key.as_slice(),
        )?;
        if write
            .open_table(EVENT_SUBSCRIPTION_PENDING)?
            .remove(key.as_slice())?
            .is_none()
        {
            return Err(StoreError::EventSubscriptionPlanChanged);
        }
        custody::remove_event_pending_retirement_reference_write(
            &write,
            semantic_id,
            key.as_slice(),
        )?;
        let pending_count =
            durable_pending_count
                .checked_sub(1)
                .ok_or(StoreError::SemanticInvariant(
                    "Event pending-delivery acknowledgement underflows accounting",
                ))?;
        {
            let mut metadata = write.open_table(METADATA)?;
            metadata.insert(EVENT_PENDING_DELIVERY_COUNT, pending_count)?;
            metadata.insert(EVENT_ACKNOWLEDGEMENT_COUNT, acknowledgement_count)?;
        }
        write.commit()?;
        Ok(EventDeliveryAck::Acknowledged)
    }

    /// Proves that a second writable backing open is rejected while this handle is live.
    ///
    /// Selected startup must call this for the exact path used to construct
    /// this handle. Success is an observed backend/filesystem exclusion proof,
    /// not a substitute for policy-bound transactions or an async send lease.
    pub fn require_process_exclusive_lock(&self) -> Result<ProcessExclusiveLockProof, StoreError> {
        self.require_live()?;
        require_exact_writer_exclusion(&self.path, self.backing_identity)
    }

    /// Durably enters terminal cleanup-pending state with exact artifact targets.
    ///
    /// The caller must first stop and drain asynchronous work. The in-memory
    /// handle then fail-closes before waiting for the write transaction, and the
    /// transaction serializes any mutation that already passed the API gate.
    /// This is a software lifecycle boundary and makes no physical-erasure claim.
    pub fn begin_zeroization(
        &mut self,
        intent: &ZeroizationIntent,
    ) -> Result<BeginZeroizationOutcome, StoreError> {
        let authority = self.mission_authority.ok_or(StoreError::MissionNotBound)?;
        self.live.store(false, Ordering::SeqCst);
        // Drain the one borrowed physical-depot adapter after closing its live
        // gate. The terminal transaction cannot commit while ciphertext I/O is
        // in flight, and every adapter method also observes the closed gate.
        let _depot_guard = self.blob_depot_lock.write().map_err(|_| {
            StoreError::Blob(BlobStoreError::DepotIntegrity("depot lock is poisoned"))
        })?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        let outcome = begin_zeroization_write(&write, authority, intent)?;
        write.commit()?;
        Ok(outcome)
    }

    fn require_live(&self) -> Result<(), StoreError> {
        if self.live.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(StoreError::StoreZeroized(
                StoreZeroizationState::CleanupPending,
            ))
        }
    }

    fn require_bound_mission(&self) -> Result<NodeId, StoreError> {
        self.require_live()?;
        self.mission_authority.ok_or(StoreError::MissionNotBound)
    }

    /// Holds an uncommitted write transaction while `operation` runs.
    ///
    /// This test-only seam lets dependent crates prove that read-only work does
    /// not enter redb's serialized writer queue. The transaction is always
    /// dropped without a commit.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_test_uncommitted_write_transaction<T>(
        &self,
        operation: impl FnOnce() -> T,
    ) -> Result<T, StoreError> {
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        custody::require_custody_mission_write(&write, authority)?;
        let result = operation();
        drop(write);
        Ok(result)
    }

    fn require_mission_authority(&self, received: NodeId) -> Result<(), StoreError> {
        let bound = self.require_bound_mission()?;
        if bound != received {
            return Err(StoreError::MissionAuthorityMismatch { bound, received });
        }
        Ok(())
    }

    /// Reserves the next local mission-control chain link for a provider-authenticated principal.
    pub fn reserve_control(
        &self,
        principal: VerifiedControlPrincipal,
    ) -> Result<ControlReservation, StoreError> {
        let authority = self.require_bound_mission()?;
        if principal.authority() != authority {
            return Err(StoreError::MissionAuthorityMismatch {
                bound: authority,
                received: principal.authority(),
            });
        }
        let read = self.database.begin_read()?;
        ensure_control_recipient_metadata_current_read(&read)?;
        if control_principal_revoked_read(&read, authority)? {
            return Err(StoreError::ControlAuthorityRevoked(authority));
        }
        if control_principal_revoked_read(&read, principal.signer())? {
            return Err(StoreError::ControlSignerRevoked(principal.signer()));
        }
        let (previous_sequence, previous_control) = read_control_head(&read)?
            .map_or((0, None), |(sequence, transfer_id)| {
                (sequence, Some(transfer_id))
            });
        let sequence = previous_sequence
            .checked_add(1)
            .ok_or(StoreError::ControlSequenceExhausted)?;
        Ok(ControlReservation {
            authority,
            signer: principal.signer(),
            previous_sequence,
            sequence,
            previous_control,
        })
    }

    /// Atomically commits one locally sealed mission control against its durable reservation.
    ///
    /// Any returned `Applied` suffix was committed before this method returned.
    /// Pending, duplicate, and rejected outcomes expose no activation suffix.
    pub fn commit_reserved_control(
        &self,
        reservation: &ControlReservation,
        control: &VerifiedControlEnvelope,
        sealed: &[u8],
    ) -> Result<ControlOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedControl::from_verified(control, sealed)?;
        if matches!(
            prepared.record.effect,
            StoredControlEffect::ScopeEpoch { .. }
        ) {
            return Err(StoreError::MissingControlPublicationIntent);
        }
        self.commit_prepared_control(&prepared, Some(reservation), None)
    }

    /// Atomically commits a locally sealed scope rekey and its canonical publication intent.
    ///
    /// The provider-minted capability must bind this exact verified envelope to
    /// every registry, scope, epoch, and full recipient-policy field in `intent`.
    pub fn commit_reserved_scope_rekey_control(
        &self,
        reservation: &ControlReservation,
        control: &VerifiedControlEnvelope,
        sealed: &[u8],
        publication: &ScopeRekeyPublicationCapability,
        intent: &ScopeRekeyPublicationIntent,
    ) -> Result<ControlOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedControl::from_verified(control, sealed)?;
        if !matches!(
            prepared.record.effect,
            StoredControlEffect::ScopeEpoch { .. }
        ) {
            return Err(StoreError::InvalidControlPublicationIntent);
        }
        validate_scope_rekey_publication_capability(publication, control, intent)?;
        self.commit_prepared_control(&prepared, Some(reservation), Some(intent))
    }

    /// Atomically retains one remotely received provider-verified mission control.
    ///
    /// Out-of-order controls are retained as bounded pending transport inputs.
    /// Their effects confer no authority until the same transaction advances a
    /// contiguous chain prefix and returns it in `ControlOutcome::Applied`.
    pub fn ingest_verified_control(
        &self,
        control: &VerifiedControlEnvelope,
        sealed: &[u8],
    ) -> Result<ControlOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedControl::from_verified(control, sealed)?;
        self.commit_prepared_control(&prepared, None, None)
    }

    /// Returns metadata-v1 scope controls that require authenticated recipient backfill.
    ///
    /// Rows are bounded by the control item cap and returned in chain sequence order.
    /// Loading them confers no authority; callers must freshly verify each exact sealed
    /// envelope before passing its capability to [`Self::backfill_scope_rekey_recipients`].
    pub fn scope_rekey_recipient_backfill_controls(
        &self,
    ) -> Result<Vec<StoredControl>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let ids = {
            let records = read.open_table(CONTROL_RECORDS)?;
            let mut ids = Vec::new();
            for row in records.iter()? {
                let (key, encoded) = row?;
                if !decode_control_record(encoded.value())?
                    .scope_rekey_recipient_metadata_authenticated
                {
                    ids.push(parse_control_transfer_id(
                        "mission control record table",
                        key.value(),
                    )?);
                }
            }
            ids
        };
        let mut controls = Vec::with_capacity(ids.len());
        for transfer_id in ids {
            controls.push(load_control_read(&read, transfer_id)?.ok_or(
                StoreError::ControlInvariant("recipient backfill row disappeared"),
            )?);
        }
        controls.sort_by_key(|control| control.sequence);
        Ok(controls)
    }

    /// Transactionally backfills authenticated recipient IDs for one metadata-v1 scope row.
    ///
    /// The strong core capability must have been freshly derived from the row's exact sealed
    /// bytes. Every stored claim and any local publication intent are rechecked. A pending
    /// suffix whose authenticated recipient is already revoked is removed in this transaction;
    /// an unsafe applied history fails closed.
    pub fn backfill_scope_rekey_recipients(
        &self,
        control: &VerifiedControlEnvelope,
        sealed: &[u8],
    ) -> Result<(), StoreError> {
        self.backfill_scope_rekey_recipients_batch(&[(control, sealed)])
    }

    /// Transactionally backfills a bounded, freshly authenticated migration batch.
    ///
    /// Inputs may mix metadata-v1 rows with already-current exact rows after an
    /// interrupted migration. The batch is canonicalized by control sequence,
    /// all retained claims and local intents are checked, and the complete
    /// mutation is audited and committed once. If an earlier unsafe pending row
    /// purges its dependent suffix, later authenticated inputs from the original
    /// one-pass source list are skipped only within that exact purged range.
    pub fn backfill_scope_rekey_recipients_batch(
        &self,
        controls: &[(&VerifiedControlEnvelope, &[u8])],
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        if controls.is_empty() {
            return Ok(());
        }
        if controls.len()
            > usize::try_from(MAX_CONTROL_ITEMS).expect("control item limit fits usize")
        {
            return Err(StoreError::InvalidControl(
                "recipient backfill batch exceeds the control item limit",
            ));
        }

        let mut prepared = Vec::with_capacity(controls.len());
        for (control, sealed) in controls {
            if control.authority_id() != authority {
                return Err(StoreError::MissionAuthorityMismatch {
                    bound: authority,
                    received: control.authority_id(),
                });
            }
            let control = PreparedControl::from_verified(control, sealed)?;
            if !matches!(
                &control.record.effect,
                StoredControlEffect::ScopeEpoch { .. }
            ) {
                return Err(StoreError::InvalidControl(
                    "recipient backfill requires a scope-epoch control",
                ));
            }
            prepared.push(control);
        }
        prepared.sort_by_key(|control| control.record.sequence);
        if prepared
            .windows(2)
            .any(|pair| pair[0].record.sequence == pair[1].record.sequence)
        {
            return Err(StoreError::InvalidControl(
                "recipient backfill batch contains a duplicate sequence",
            ));
        }

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let mut purged_from = None;
        for prepared in prepared {
            let Some(stored) = load_control_write(&write, prepared.record.transfer_id)? else {
                if purged_from.is_some_and(|first| prepared.record.sequence >= first) {
                    continue;
                }
                return Err(StoreError::ControlInvariant(
                    "recipient backfill control is not retained",
                ));
            };
            let claims_match = stored.transfer_id == prepared.record.transfer_id
                && stored.authority == prepared.record.authority
                && stored.signer == prepared.record.signer
                && stored.sequence == prepared.record.sequence
                && stored.previous_control == prepared.record.previous_control
                && stored.effect == prepared.record.effect
                && stored.sealed == prepared.sealed;
            if !claims_match {
                return Err(StoreError::ControlFork);
            }
            if stored.scope_rekey_recipient_metadata_authenticated {
                if stored.scope_rekey_recipients != prepared.record.scope_rekey_recipients {
                    return Err(StoreError::ControlFork);
                }
                continue;
            }

            let existing_intent = write
                .open_table(CONTROL_PUBLICATION_INTENTS)?
                .get(prepared.record.transfer_id.as_bytes().as_slice())?
                .map(|value| decode_scope_rekey_publication_intent(value.value()))
                .transpose()?;
            if let Some(intent) = existing_intent.as_ref() {
                let reservation = write
                    .open_table(CONTROL_RESERVATIONS)?
                    .get(prepared.record.transfer_id.as_bytes().as_slice())?
                    .map(|value| decode_control_reservation(value.value()))
                    .transpose()?
                    .ok_or(StoreError::ControlInvariant(
                        "legacy local rekey intent lost its reservation receipt",
                    ))?;
                validate_control_publication_intent(
                    Some(intent),
                    Some(&reservation),
                    &prepared.record,
                )
                .map_err(|_| {
                    StoreError::ControlInvariant(
                        "authenticated legacy rekey recipients differ from local intent",
                    )
                })?;
            }

            write.open_table(CONTROL_RECORDS)?.insert(
                prepared.record.transfer_id.as_bytes().as_slice(),
                prepared.encoded.as_slice(),
            )?;
            let rejection = if !stored.applied {
                if let Some(recipient) = first_revoked_scope_rekey_recipient_write(
                    &write,
                    prepared.record.scope_rekey_recipients.as_deref(),
                )? {
                    Some(ControlRejectionReason::ScopeRekeyRecipientRevoked(
                        recipient,
                    ))
                } else if prepared.record.scope_rekey_recipients.is_none()
                    && write.open_table(CONTROL_REVOCATIONS)?.len()? != 0
                {
                    Some(ControlRejectionReason::LegacyRecipientSetUnavailable)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(reason) = rejection {
                purge_pending_control_suffix(&write, stored.sequence, reason)?;
                purged_from = Some(stored.sequence);
            }
        }
        audit_control_tables(&write)?;
        write.commit()?;
        Ok(())
    }

    /// Proves that an applied scope rekey is an exact retry of one local publication intent.
    pub fn verify_scope_rekey_publication_intent(
        &self,
        transfer_id: ControlTransferId,
        expected: &ScopeRekeyPublicationIntent,
    ) -> Result<(), StoreError> {
        self.require_mission_authority(expected.authority)?;
        let read = self.database.begin_read()?;
        let stored = load_control_read(&read, transfer_id)?
            .ok_or(StoreError::ControlPublicationIntentUnknown { transfer_id })?;
        if !stored.scope_rekey_recipient_metadata_authenticated {
            return Err(control_recipient_metadata_migration_error_read(&read)?);
        }
        if !stored.applied
            || stored.authority != expected.authority
            || stored.signer != expected.signer
            || !matches!(
                &stored.effect,
                StoredControlEffect::ScopeEpoch { scope, epoch }
                    if scope == &expected.scope && *epoch == expected.epoch
            )
            || !stored
                .scope_rekey_recipients
                .as_deref()
                .is_some_and(|nodes| nodes.iter().copied().eq(expected.recipient_nodes()))
        {
            return Err(StoreError::ControlPublicationIntentConflict { transfer_id });
        }
        let encoded = read
            .open_table(CONTROL_PUBLICATION_INTENTS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or(StoreError::ControlPublicationIntentUnknown { transfer_id })?;
        if decode_scope_rekey_publication_intent(&encoded)? != *expected {
            return Err(StoreError::ControlPublicationIntentConflict { transfer_id });
        }
        Ok(())
    }

    /// Proves that an applied scope rekey is an exact retry of a caller request.
    ///
    /// This comparison deliberately uses the generation already committed in the
    /// durable intent. It hashes and canonicalizes the supplied public request but
    /// does not authenticate the registry, consult a provider high-water mark,
    /// reserve a sequence, or perform randomized sealing.
    pub fn verify_scope_rekey_publication_request(
        &self,
        transfer_id: ControlTransferId,
        principal: VerifiedControlPrincipal,
        signed_public_registry: &[u8],
        scope: Scope,
        epoch: u64,
        recipients: &[ScopeRekeyRecipient],
    ) -> Result<(), StoreError> {
        self.require_mission_authority(principal.authority())?;
        let read = self.database.begin_read()?;
        let stored = load_control_read(&read, transfer_id)?
            .ok_or(StoreError::ControlPublicationIntentUnknown { transfer_id })?;
        if !stored.scope_rekey_recipient_metadata_authenticated {
            return Err(control_recipient_metadata_migration_error_read(&read)?);
        }
        let encoded = read
            .open_table(CONTROL_PUBLICATION_INTENTS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or(StoreError::ControlPublicationIntentUnknown { transfer_id })?;
        let committed = decode_scope_rekey_publication_intent(&encoded)?;
        let expected = ScopeRekeyPublicationIntent::new(
            principal,
            signed_public_registry,
            committed.registry_generation,
            scope,
            epoch,
            recipients,
        )
        .map_err(|_| StoreError::ControlPublicationIntentConflict { transfer_id })?;
        if !stored.applied
            || stored.authority != expected.authority
            || stored.signer != expected.signer
            || !matches!(
                &stored.effect,
                StoredControlEffect::ScopeEpoch { scope, epoch }
                    if scope == &expected.scope && *epoch == expected.epoch
            )
            || committed != expected
            || !stored
                .scope_rekey_recipients
                .as_deref()
                .is_some_and(|nodes| nodes.iter().copied().eq(expected.recipient_nodes()))
        {
            return Err(StoreError::ControlPublicationIntentConflict { transfer_id });
        }
        Ok(())
    }

    /// Rejects a fresh-rekey plan if any authenticated recipient is already revoked.
    ///
    /// Commit repeats this check in its write transaction; this read-only check is
    /// the early guard used before reservation and randomized sealing.
    pub fn ensure_scope_rekey_recipients_active(
        &self,
        recipients: &[NodeId],
    ) -> Result<(), StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        ensure_control_recipient_metadata_current_read(&read)?;
        for recipient in recipients {
            if control_principal_revoked_read(&read, *recipient)? {
                return Err(StoreError::ControlRecipientRevoked(*recipient));
            }
        }
        Ok(())
    }

    /// Returns all retained applied and pending control transfer identities in byte order.
    pub fn control_inventory(&self) -> Result<ControlInventory, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let records = read.open_table(CONTROL_RECORDS)?;
        let mut ids = Vec::new();
        for row in records.iter()? {
            let (key, _) = row?;
            ids.push(parse_control_transfer_id(
                "mission control record table",
                key.value(),
            )?);
        }
        ids.sort_unstable();
        Ok(ControlInventory(ids))
    }

    /// Reads one exact retained control while preserving pending/applied state.
    pub fn get_control(
        &self,
        transfer_id: ControlTransferId,
    ) -> Result<Option<StoredControl>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        load_control_read(&read, transfer_id)
    }

    /// Returns the audited applied control prefix in strict sequence order.
    ///
    /// Runtime must freshly verify and compare every row before replaying it
    /// into a fresh provider. Merely loading this vector confers no capability.
    pub fn applied_controls(&self) -> Result<Vec<StoredControl>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let applied = read.open_table(CONTROL_APPLIED)?;
        let mut controls = Vec::new();
        for row in applied.iter()? {
            let (sequence, value) = row?;
            let transfer_id =
                parse_control_transfer_id("applied mission control table", value.value())?;
            let control = load_control_read(&read, transfer_id)?.ok_or(
                StoreError::ControlInvariant("applied index points to a missing control"),
            )?;
            if !control.applied || control.sequence != sequence.value() {
                return Err(StoreError::ControlInvariant(
                    "applied index sequence or state differs from its control",
                ));
            }
            controls.push(control);
        }
        Ok(controls)
    }

    /// Returns the exact durable applied chain head.
    pub fn control_head(&self) -> Result<Option<(u64, ControlTransferId)>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        read_control_head(&read)
    }

    /// Returns whether the applied mission-control prefix revokes `principal`.
    pub fn is_control_principal_revoked(&self, principal: NodeId) -> Result<bool, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        control_principal_revoked_read(&read, principal)
    }

    /// Returns the active revocation generation and exact source control for one principal.
    pub fn active_revocation(
        &self,
        subject: NodeId,
    ) -> Result<Option<(u64, ControlTransferId)>, StoreError> {
        let bound = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let value = read
            .open_table(CONTROL_REVOCATIONS)?
            .get(subject.as_slice())?
            .map(|value| value.value().to_vec());
        let Some(value) = value else {
            return Ok(None);
        };
        let (authority, generation, transfer_id) = decode_revocation_index(&value)?;
        if authority != bound {
            return Err(StoreError::ControlInvariant(
                "revocation index belongs to another mission authority",
            ));
        }
        Ok(Some((generation, transfer_id)))
    }

    /// Returns the applied key epoch and source control for one scope.
    pub fn active_scope_epoch(
        &self,
        scope: &Scope,
    ) -> Result<Option<(u64, ControlTransferId)>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        read.open_table(CONTROL_SCOPE_EPOCHS)?
            .get(scope.as_str())?
            .map(|value| decode_scope_epoch_index(value.value()))
            .transpose()
    }

    /// Finds one exact effect in the bounded durable applied-control prefix.
    ///
    /// This historical lookup does not consult only the current revocation or
    /// scope-epoch high-water. It lets a stopped authority recover an older
    /// exact local publication after later controls advanced the same subject
    /// or scope. More than one matching applied effect is a durable invariant
    /// failure.
    pub fn find_applied_control_effect(
        &self,
        expected: &StoredControlEffect,
    ) -> Result<Option<ControlTransferId>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let applied = read.open_table(CONTROL_APPLIED)?;
        let mut found = None;
        for row in applied.iter()? {
            let (_, value) = row?;
            let transfer_id =
                parse_control_transfer_id("applied mission control table", value.value())?;
            let stored = load_control_read(&read, transfer_id)?.ok_or(
                StoreError::ControlInvariant("applied index points to a missing control"),
            )?;
            if &stored.effect != expected {
                continue;
            }
            if found.replace(transfer_id).is_some() {
                return Err(StoreError::ControlInvariant(
                    "applied control effect is not historically unique",
                ));
            }
        }
        Ok(found)
    }

    /// Checks whether an applied control has an exact local reservation receipt
    /// owned by the supplied provider-authenticated authority/signer.
    ///
    /// This proof deliberately ignores current revocation liveness so the same
    /// signer can recover the terminal receipt for its own already-committed
    /// revocation. It never turns a remotely ingested row or a row emitted by a
    /// different delegated signer into a local crash-idempotency receipt.
    pub fn local_control_receipt_matches(
        &self,
        transfer_id: ControlTransferId,
        principal: VerifiedControlPrincipal,
    ) -> Result<bool, StoreError> {
        self.require_mission_authority(principal.authority())?;
        let read = self.database.begin_read()?;
        let Some(stored) = load_control_read(&read, transfer_id)? else {
            return Ok(false);
        };
        if !stored.applied {
            return Ok(false);
        }
        let Some(reservation) = read
            .open_table(CONTROL_RESERVATIONS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| decode_control_reservation(value.value()))
            .transpose()?
        else {
            return Ok(false);
        };
        if reservation.authority != stored.authority
            || reservation.signer != stored.signer
            || reservation.sequence != stored.sequence
            || reservation.previous_control != stored.previous_control
            || reservation.previous_sequence.checked_add(1) != Some(reservation.sequence)
        {
            return Err(StoreError::ControlInvariant(
                "local control receipt differs from its applied control",
            ));
        }
        Ok(reservation.authority == principal.authority()
            && reservation.signer == principal.signer())
    }

    /// Returns structurally audited mission-control counts from one snapshot.
    pub fn control_stats(&self) -> Result<ControlStoreStats, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        Ok(inspect_control_tables(&read, self.mission_authority)?.unwrap_or_default())
    }

    fn commit_prepared_control(
        &self,
        prepared: &PreparedControl,
        reservation: Option<&ControlReservation>,
        publication_intent: Option<&ScopeRekeyPublicationIntent>,
    ) -> Result<ControlOutcome, StoreError> {
        self.require_mission_authority(prepared.record.authority)?;
        validate_control_publication_intent(publication_intent, reservation, &prepared.record)?;
        let publication_intent_encoded = publication_intent
            .map(encode_scope_rekey_publication_intent)
            .transpose()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        ensure_control_recipient_metadata_current_write(&write)?;

        let existing_receipt = if let Some(reservation) = reservation {
            let existing = write
                .open_table(CONTROL_RESERVATIONS)?
                .get(prepared.record.transfer_id.as_bytes().as_slice())?
                .map(|value| decode_control_reservation(value.value()))
                .transpose()?;
            match existing {
                Some(existing) if existing != *reservation => {
                    return Err(StoreError::ControlInvariant(
                        "control reservation receipt differs from replayed reservation",
                    ));
                }
                Some(_) => true,
                None => false,
            }
        } else {
            false
        };
        let existing_intent = write
            .open_table(CONTROL_PUBLICATION_INTENTS)?
            .get(prepared.record.transfer_id.as_bytes().as_slice())?
            .map(|value| decode_scope_rekey_publication_intent(value.value()))
            .transpose()?;
        match (
            publication_intent,
            existing_intent.as_ref(),
            existing_receipt,
        ) {
            (Some(expected), Some(existing), true) if expected == existing => {}
            (Some(_), Some(_), _) => {
                return Err(StoreError::ControlPublicationIntentConflict {
                    transfer_id: prepared.record.transfer_id,
                });
            }
            (Some(_), None, true) => {
                return Err(StoreError::ControlPublicationIntentUnknown {
                    transfer_id: prepared.record.transfer_id,
                });
            }
            (None, Some(_), _) if reservation.is_none() => {}
            (None, Some(_), _) => {
                return Err(StoreError::ControlInvariant(
                    "control has a publication intent without a matching local retry",
                ));
            }
            (Some(_), None, false) | (None, None, _) => {}
        }
        if publication_intent.is_some()
            && !existing_receipt
            && let Some(recipient) = first_revoked_scope_rekey_recipient_write(
                &write,
                prepared.record.scope_rekey_recipients.as_deref(),
            )?
        {
            return Err(StoreError::ControlRecipientRevoked(recipient));
        }
        if let Some(reservation) = reservation {
            validate_control_reservation_claims(reservation, &prepared.record)?;
            if !existing_receipt {
                validate_control_reservation_head(&write, reservation)?;
            }
        }

        let inserted = insert_control(
            &write,
            prepared,
            self.limits,
            publication_intent_encoded.as_ref().map_or(0, Vec::len),
        )?;
        if matches!(inserted, ControlInsert::Inserted)
            && let Some(encoded) = publication_intent_encoded.as_ref()
        {
            admit_control_publication_intent(&write, encoded.len(), self.limits)?;
        }
        let mut rejected_before_activation = Vec::new();
        if let ControlInsert::Rejected(rejected) = inserted {
            rejected_before_activation.push(rejected);
            let head_sequence =
                read_control_head_write(&write)?.map_or(0, |(sequence, _)| sequence);
            let occupied_sequence = write
                .open_table(CONTROL_PENDING)?
                .get(prepared.record.sequence)?
                .is_some();
            if prepared.record.sequence > head_sequence && !occupied_sequence {
                rejected_before_activation.extend(purge_pending_control_descendants(
                    &write,
                    prepared.record.sequence,
                )?);
            }
        }
        let mut activation = activate_control_chain(&write, prepared.record.authority)?;
        if !rejected_before_activation.is_empty() {
            rejected_before_activation.append(&mut activation.rejected);
            activation.rejected = rejected_before_activation;
        }
        let outcome = control_outcome(prepared.record.transfer_id, inserted, activation);
        if let Some(reservation) = reservation
            && !existing_receipt
            && outcome.rejected_input().is_none()
        {
            let Some(stored) = load_control_write(&write, prepared.record.transfer_id)? else {
                return Err(StoreError::ControlInvariant(
                    "local committed control disappeared before its receipt",
                ));
            };
            if !stored.applied {
                return Err(StoreError::ControlInvariant(
                    "local control reservation cannot receipt a pending control",
                ));
            }
            let encoded = encode_control_reservation(reservation);
            write.open_table(CONTROL_RESERVATIONS)?.insert(
                prepared.record.transfer_id.as_bytes().as_slice(),
                encoded.as_slice(),
            )?;
            if let Some(encoded) = publication_intent_encoded.as_ref() {
                write.open_table(CONTROL_PUBLICATION_INTENTS)?.insert(
                    prepared.record.transfer_id.as_bytes().as_slice(),
                    encoded.as_slice(),
                )?;
            }
        }
        write.commit()?;
        Ok(outcome)
    }

    /// Atomically accepts `bytes` under a caller-supplied complete item identifier.
    ///
    /// The first acceptance stores the item and a new nonzero acceptance marker in one
    /// redb transaction. Replaying the same identifier and exact bytes is harmless
    /// and returns the original marker. Reusing an identifier for different bytes is
    /// an error and changes no durable state.
    pub fn apply(&self, id: ItemId, bytes: &[u8]) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let existing = {
            let items = write.open_table(ITEMS)?;
            items
                .get(id.as_bytes().as_slice())?
                .map(|value| value.value().to_vec())
        };

        if let Some(existing) = existing {
            if existing != bytes {
                return Err(StoreError::IdentityConflict { id });
            }
            let marker = {
                let acceptance_markers = write.open_table(ACCEPTANCE_MARKERS)?;
                acceptance_markers
                    .get(id.as_bytes().as_slice())?
                    .map(|value| value.value())
            }
            .ok_or(StoreError::MissingAcceptanceMarker { id })?;
            return Ok(ApplyOutcome::Duplicate {
                acceptance_marker: marker,
            });
        }

        {
            let acceptance_markers = write.open_table(ACCEPTANCE_MARKERS)?;
            if acceptance_markers.get(id.as_bytes().as_slice())?.is_some() {
                return Err(StoreError::OrphanedAcceptanceMarker { id });
            }
        }

        let incoming =
            u64::try_from(bytes.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let marker = {
            let mut metadata = write.open_table(METADATA)?;
            if self.mission_authority.is_some() {
                require_ordinary_aggregate_capacity(&write, &metadata, self.limits, 1, incoming)?;
            } else {
                require_aggregate_capacity(&write, &metadata, self.limits, 1, incoming)?;
            }
            let current_items = metadata.get(ITEM_COUNT)?.map_or(0, |value| value.value());
            let next_items = current_items
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;

            let current_payload_bytes = metadata
                .get(TOTAL_PAYLOAD_BYTES)?
                .map_or(0, |value| value.value());
            let next_payload_bytes = current_payload_bytes
                .checked_add(incoming)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;

            let previous = metadata
                .get(LAST_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value());
            let marker = previous
                .checked_add(1)
                .ok_or(StoreError::AcceptanceMarkerExhausted)?;
            metadata.insert(LAST_ACCEPTANCE_MARKER, marker)?;
            metadata.insert(ITEM_COUNT, next_items)?;
            metadata.insert(TOTAL_PAYLOAD_BYTES, next_payload_bytes)?;
            marker
        };

        {
            let mut items = write.open_table(ITEMS)?;
            items.insert(id.as_bytes().as_slice(), bytes)?;
        }
        {
            let mut acceptance_markers = write.open_table(ACCEPTANCE_MARKERS)?;
            acceptance_markers.insert(id.as_bytes().as_slice(), marker)?;
        }
        write.commit()?;

        Ok(ApplyOutcome::Inserted {
            acceptance_marker: marker,
        })
    }

    /// Derives the next local Event dot, stream sequence, and causal context
    /// from permanent redb acceptance ledgers.
    pub fn reserve_event(
        &self,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<EventReservation, StoreError> {
        self.require_live()?;
        self.reserve_event_internal(publisher, topic, scope, None, None)
    }

    /// Reserves a local Event only under one exact settled control policy.
    pub fn reserve_event_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<EventReservation, StoreError> {
        self.require_live()?;
        self.reserve_event_internal(publisher, topic, scope, None, Some(policy))
    }

    /// Derives a local Event reservation whose causal context explicitly
    /// observes one already accepted semantic predecessor.
    ///
    /// Normal frontier construction remains topic/scope-scoped. This method is
    /// the explicit bridge for a reaction whose predecessor belongs to another
    /// topic; it does not widen the durable frontier globally.
    pub fn reserve_reaction_event(
        &self,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        predecessor: EventSemanticId,
    ) -> Result<EventReservation, StoreError> {
        self.require_live()?;
        self.reserve_event_internal(publisher, topic, scope, Some(predecessor), None)
    }

    /// Reserves a reaction only under one exact settled control policy.
    pub fn reserve_reaction_event_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        predecessor: EventSemanticId,
    ) -> Result<EventReservation, StoreError> {
        self.require_live()?;
        self.reserve_event_internal(publisher, topic, scope, Some(predecessor), Some(policy))
    }

    /// Derives ordered local Event reservations from one exact durable snapshot.
    ///
    /// Every entry corresponds to the same publisher/topic/scope stream.  An
    /// optional semantic predecessor augments only that entry's causal context.
    /// Later reservations observe the preceding reserved local dot, exactly as
    /// if each earlier Event had committed before the next reservation.
    pub fn reserve_event_group_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        predecessors: &[Option<EventSemanticId>],
    ) -> Result<Vec<EventReservation>, StoreError> {
        self.require_live()?;
        self.reserve_event_group_internal(publisher, topic, scope, predecessors, Some(policy))
    }

    fn reserve_event_internal(
        &self,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        predecessor: Option<EventSemanticId>,
        expected_policy: Option<&ControlPolicySnapshot>,
    ) -> Result<EventReservation, StoreError> {
        self.reserve_event_group_internal(
            publisher,
            topic,
            scope,
            std::slice::from_ref(&predecessor),
            expected_policy,
        )?
        .pop()
        .ok_or(StoreError::SemanticInvariant(
            "singleton Event reservation produced no result",
        ))
    }

    fn reserve_event_group_internal(
        &self,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        predecessors: &[Option<EventSemanticId>],
        expected_policy: Option<&ControlPolicySnapshot>,
    ) -> Result<Vec<EventReservation>, StoreError> {
        if predecessors.is_empty() {
            return Err(StoreError::InvalidSemanticEvent(
                "Event reservation group is empty",
            ));
        }
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let control_policy = match expected_policy {
            Some(expected) => {
                require_control_policy_read(&read, authority, expected)?;
                *expected
            }
            None => control_policy_snapshot_read(&read, authority)?,
        };
        if control_principal_revoked_read(&read, publisher)? {
            return Err(StoreError::EventPublisherRevoked(publisher));
        }
        let publisher_high_water = read.open_table(PUBLISHER_HIGH_WATER)?;
        let event_high_water = read.open_table(EVENT_HIGH_WATER)?;
        let frontier = read.open_table(CAUSAL_FRONTIER)?;

        let previous_counter = publisher_high_water
            .get(publisher.as_slice())?
            .map_or(0, |value| value.value());
        let stream = event_stream_key(publisher, topic, scope)?;
        let previous_event_sequence = event_high_water
            .get(stream.as_slice())?
            .map_or(0, |value| value.value());

        let prefix = event_domain_prefix(topic, scope)?;
        let mut base_context = VersionVector::default();
        let mut direct_publishers = 0usize;
        for row in frontier.iter()? {
            let (key, value) = row?;
            let key = key.value();
            if !key.starts_with(&prefix) {
                continue;
            }
            if key.len() != prefix.len() + 32 {
                return Err(StoreError::SemanticInvariant(
                    "causal frontier contains an invalid domain key",
                ));
            }
            direct_publishers = direct_publishers
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            if direct_publishers > MAX_CAUSAL_CONTEXT_ENTRIES {
                return Err(StoreError::SemanticInvariant(
                    "causal frontier exceeds the proven context bound",
                ));
            }
            let context_publisher: NodeId = key[prefix.len()..]
                .try_into()
                .map_err(|_| StoreError::SemanticInvariant("invalid causal frontier key"))?;
            let context_counter = value.value();
            if context_counter == 0 {
                return Err(StoreError::SemanticInvariant(
                    "causal frontier contains a zero counter",
                ));
            }
            base_context.observe(Dot {
                publisher: context_publisher,
                counter: context_counter,
            });
        }
        if base_context.counter(&publisher) == 0 && direct_publishers == MAX_CAUSAL_CONTEXT_ENTRIES
        {
            return Err(StoreError::InvalidSemanticEvent(
                "causal frontier publisher limit reached",
            ));
        }

        let semantic_items = read.open_table(SEMANTIC_ITEMS)?;
        let events = read.open_table(EVENTS)?;
        let mut reservations = Vec::with_capacity(predecessors.len());
        let mut preceding_counter = previous_counter;
        let mut preceding_event_sequence = previous_event_sequence;
        for predecessor in predecessors.iter().copied() {
            let counter =
                preceding_counter
                    .checked_add(1)
                    .ok_or(StoreError::InvalidSemanticEvent(
                        "publisher causal counter is exhausted",
                    ))?;
            let event_sequence =
                preceding_event_sequence
                    .checked_add(1)
                    .ok_or(StoreError::InvalidSemanticEvent(
                        "publisher Event sequence is exhausted",
                    ))?;
            let mut context = base_context.clone();
            if preceding_counter > previous_counter {
                context.observe(Dot {
                    publisher,
                    counter: preceding_counter,
                });
            }
            if let Some(predecessor) = predecessor {
                let predecessor_transfer = semantic_items
                    .get(predecessor.as_bytes().as_slice())?
                    .map(|value| parse_transfer_id("semantic item table", value.value()))
                    .transpose()?
                    .ok_or(StoreError::MissingReactionPredecessor {
                        semantic_id: predecessor,
                    })?;
                let predecessor_metadata = events
                    .get(predecessor_transfer.as_bytes().as_slice())?
                    .map(|value| decode_event_metadata(value.value()))
                    .transpose()?
                    .ok_or(StoreError::MissingReactionPredecessor {
                        semantic_id: predecessor,
                    })?;
                let predecessor_dot = predecessor_metadata.header.stamp.dot;
                if context.counter(&predecessor_dot.publisher) < predecessor_dot.counter {
                    if context.counter(&predecessor_dot.publisher) == 0
                        && context.len() == MAX_CAUSAL_CONTEXT_ENTRIES
                    {
                        return Err(StoreError::InvalidSemanticEvent(
                            "reaction context exceeds the proven context bound",
                        ));
                    }
                    context.observe(predecessor_dot);
                }
            }

            reservations.push(EventReservation {
                control_policy,
                publisher,
                topic: topic.clone(),
                scope: scope.clone(),
                previous_counter: preceding_counter,
                counter,
                previous_event_sequence: preceding_event_sequence,
                event_sequence,
                context,
            });
            preceding_counter = counter;
            preceding_event_sequence = event_sequence;
        }
        Ok(reservations)
    }

    /// Derives the next local State dot and topic/scope causal context from the
    /// same permanent ledgers used by Event publication.
    pub fn reserve_state(
        &self,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<StateReservation, StoreError> {
        self.require_live()?;
        self.reserve_state_internal(publisher, topic, scope, None)
    }

    /// Reserves a local State publication under one exact settled control policy.
    pub fn reserve_state_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<StateReservation, StoreError> {
        self.require_live()?;
        self.reserve_state_internal(publisher, topic, scope, Some(policy))
    }

    fn reserve_state_internal(
        &self,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        expected_policy: Option<&ControlPolicySnapshot>,
    ) -> Result<StateReservation, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let control_policy = match expected_policy {
            Some(expected) => {
                require_control_policy_read(&read, authority, expected)?;
                *expected
            }
            None => control_policy_snapshot_read(&read, authority)?,
        };
        if control_principal_revoked_read(&read, publisher)? {
            return Err(StoreError::StatePublisherRevoked(publisher));
        }
        let previous_counter = read
            .open_table(PUBLISHER_HIGH_WATER)?
            .get(publisher.as_slice())?
            .map_or(0, |value| value.value());
        let counter = previous_counter
            .checked_add(1)
            .ok_or(StoreError::InvalidSemanticState(
                "publisher causal counter is exhausted",
            ))?;

        let prefix = event_domain_prefix(topic, scope)?;
        let frontier = read.open_table(CAUSAL_FRONTIER)?;
        let mut context = VersionVector::default();
        let mut direct_publishers = 0usize;
        for row in frontier.iter()? {
            let (key, value) = row?;
            let key = key.value();
            if !key.starts_with(&prefix) {
                continue;
            }
            if key.len() != prefix.len() + 32 || value.value() == 0 {
                return Err(StoreError::StateInvariant(
                    "causal frontier contains an invalid domain row",
                ));
            }
            direct_publishers = direct_publishers
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            if direct_publishers > MAX_CAUSAL_CONTEXT_ENTRIES {
                return Err(StoreError::StateInvariant(
                    "causal frontier exceeds the proven context bound",
                ));
            }
            let context_publisher: NodeId = key[prefix.len()..]
                .try_into()
                .map_err(|_| StoreError::StateInvariant("invalid causal frontier key"))?;
            context.observe(Dot {
                publisher: context_publisher,
                counter: value.value(),
            });
        }
        if context.counter(&publisher) == 0 && direct_publishers == MAX_CAUSAL_CONTEXT_ENTRIES {
            return Err(StoreError::StateCausalFrontierLimitExceeded {
                current: direct_publishers,
                limit: MAX_CAUSAL_CONTEXT_ENTRIES,
            });
        }

        Ok(StateReservation {
            control_policy,
            publisher,
            topic: topic.clone(),
            scope: scope.clone(),
            previous_counter,
            counter,
            context,
        })
    }

    /// Derives the next local Record dot and topic/scope context from the shared ledgers.
    pub fn reserve_record(
        &self,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<RecordReservation, StoreError> {
        self.require_live()?;
        self.reserve_record_internal(publisher, topic, scope, None)
    }

    /// Reserves a local Record publication under one exact settled control policy.
    pub fn reserve_record_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<RecordReservation, StoreError> {
        self.require_live()?;
        self.reserve_record_internal(publisher, topic, scope, Some(policy))
    }

    fn reserve_record_internal(
        &self,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        expected_policy: Option<&ControlPolicySnapshot>,
    ) -> Result<RecordReservation, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let control_policy = match expected_policy {
            Some(expected) => {
                require_control_policy_read(&read, authority, expected)?;
                *expected
            }
            None => control_policy_snapshot_read(&read, authority)?,
        };
        if control_principal_revoked_read(&read, publisher)? {
            return Err(StoreError::RecordPublisherRevoked(publisher));
        }
        let previous_counter = read
            .open_table(PUBLISHER_HIGH_WATER)?
            .get(publisher.as_slice())?
            .map_or(0, |value| value.value());
        let counter = previous_counter
            .checked_add(1)
            .ok_or(StoreError::InvalidSemanticRecord(
                "publisher causal counter is exhausted",
            ))?;

        let prefix = event_domain_prefix(topic, scope)?;
        let frontier = read.open_table(CAUSAL_FRONTIER)?;
        let mut context = VersionVector::default();
        let mut direct_publishers = 0usize;
        for row in frontier.iter()? {
            let (key, value) = row?;
            let key = key.value();
            if !key.starts_with(&prefix) {
                continue;
            }
            if key.len() != prefix.len() + 32 || value.value() == 0 {
                return Err(StoreError::RecordInvariant(
                    "causal frontier contains an invalid domain row",
                ));
            }
            direct_publishers = direct_publishers
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            if direct_publishers > MAX_CAUSAL_CONTEXT_ENTRIES {
                return Err(StoreError::RecordInvariant(
                    "causal frontier exceeds the proven context bound",
                ));
            }
            let context_publisher: NodeId = key[prefix.len()..]
                .try_into()
                .map_err(|_| StoreError::RecordInvariant("invalid causal frontier key"))?;
            context.observe(Dot {
                publisher: context_publisher,
                counter: value.value(),
            });
        }
        if context.counter(&publisher) == 0 && direct_publishers == MAX_CAUSAL_CONTEXT_ENTRIES {
            return Err(StoreError::RecordCausalFrontierLimitExceeded {
                current: direct_publishers,
                limit: MAX_CAUSAL_CONTEXT_ENTRIES,
            });
        }
        Ok(RecordReservation {
            control_policy,
            publisher,
            topic: topic.clone(),
            scope: scope.clone(),
            previous_counter,
            counter,
            context,
        })
    }

    /// Retains one exact route/source-metadata-verified representation without
    /// granting semantic acceptance.
    ///
    /// This is the only API that accepts the weaker [`RouteVerifiedEventEnvelope`]
    /// capability. It never mutates semantic, causal, stream, operation, or
    /// acceptance-marker state. Finite-TTL inputs remain unavailable until the
    /// selected transport supplies authenticated cumulative custody age.
    pub fn cache_route_verified_event(
        &self,
        event: &RouteVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<RouteCacheOutcome, StoreError> {
        self.require_live()?;
        self.cache_route_verified_event_internal(EventAdmissionGuard::Current, event, sealed, None)
    }

    /// Retains one route-verified Event only under an exact settled control policy.
    pub fn cache_route_verified_event_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        event: &RouteVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<RouteCacheOutcome, StoreError> {
        self.require_live()?;
        self.cache_route_verified_event_internal(
            EventAdmissionGuard::Control(policy),
            event,
            sealed,
            None,
        )
    }

    /// Retains one route-verified Event only while an exact replication snapshot remains current.
    ///
    /// The snapshot's control policy, mutation generation, and full canonical
    /// selector projection are rechecked in the same write transaction before
    /// cache mutation. Both Carry and Consume select receipt; receive-none
    /// fails closed.
    pub fn cache_route_verified_event_with_replication_policy(
        &self,
        expected: &EventReplicationPolicySnapshot,
        event: &RouteVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<RouteCacheOutcome, StoreError> {
        self.require_live()?;
        self.cache_route_verified_event_internal(
            EventAdmissionGuard::Replication {
                expected,
                requirement: EventReplicationRequirement::Receive,
            },
            event,
            sealed,
            None,
        )
    }

    /// Atomically retains one route-verified finite Event together with the
    /// unforgeable session custody claim for those exact bytes.
    pub fn cache_route_verified_event_with_custody_policy(
        &self,
        expected: &EventReplicationPolicySnapshot,
        expected_custody: CustodyPolicyRevision,
        claims: &VerifiedCustodyClaims,
        receiver_sample: aster_mesh::CustodySample,
        event: &RouteVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<RouteCacheOutcome, StoreError> {
        self.require_live()?;
        event
            .verify_exact_sealed(sealed)
            .map_err(|error| StoreError::SemanticVerification(error.to_string()))?;
        let transfer_id = EventTransferId::new(event.envelope_id());
        validate_verified_event_custody_claims(claims, transfer_id, event.header(), sealed)?;
        self.cache_route_verified_event_internal(
            EventAdmissionGuard::Replication {
                expected,
                requirement: EventReplicationRequirement::Receive,
            },
            event,
            sealed,
            Some(PendingEventCustody {
                expected_policy: expected_custody,
                authenticated_age_ms: claims.forwarding_age_ms(),
                sample: Some(receiver_sample),
            }),
        )
    }

    fn cache_route_verified_event_internal(
        &self,
        guard: EventAdmissionGuard<'_>,
        event: &RouteVerifiedEventEnvelope,
        sealed: &[u8],
        pending_custody: Option<PendingEventCustody>,
    ) -> Result<RouteCacheOutcome, StoreError> {
        let route_disposition = match guard {
            EventAdmissionGuard::Replication { expected, .. }
                if expected.effective_mode(event.topic(), event.scope())
                    == Some(EventSubscriptionMode::Consume) =>
            {
                CustodyPeerApplyDisposition::ContentAcceptancePending
            }
            EventAdmissionGuard::Current
            | EventAdmissionGuard::Control(_)
            | EventAdmissionGuard::Replication { .. } => CustodyPeerApplyDisposition::Satisfied,
        };
        self.require_mission_authority(event.mission_authority_id())?;
        event
            .verify_exact_sealed(sealed)
            .map_err(|error| StoreError::SemanticVerification(error.to_string()))?;
        if event.ttl_ms().is_some() && !event.tombstone() && pending_custody.is_none() {
            return Err(StoreError::AuthenticatedCustodyAgeRequired);
        }
        validate_event_header(event.header())?;
        let transfer_id = EventTransferId::new(event.envelope_id());
        let semantic_claim = EventSemanticId::new(event.item_id());
        let encoded = encode_event_metadata(transfer_id, semantic_claim, event.header())?;
        let prepared = PreparedEvent {
            mission_authority: event.mission_authority_id(),
            transfer_id,
            semantic_id: semantic_claim,
            header: event.header().clone(),
            sealed: sealed.to_vec(),
            encoded_metadata: encoded.clone(),
        };
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        enforce_event_policy_write(&write, event.mission_authority_id(), guard, event.header())?;
        custody::require_custody_mission_write(&write, event.mission_authority_id())?;
        let custody = pending_custody.unwrap_or(PendingEventCustody {
            expected_policy: custody::policy_revision_write(&write)?,
            authenticated_age_ms: 0,
            sample: None,
        });
        if custody::policy_revision_write(&write)? != custody.expected_policy {
            return Err(CustodyStoreError::PolicyChanged.into());
        }
        let custody_continuity = custody
            .sample
            .map(|sample| custody::observe_continuity_write(&write, sample))
            .transpose()?;
        let custody = PendingEventCustody {
            sample: custody_continuity
                .map(custody::ContinuityRecord::sample)
                .or(custody.sample),
            ..custody
        };
        if custody::policy_revision_write(&write)? != custody.expected_policy {
            write.commit()?;
            return Err(CustodyStoreError::PolicyChanged.into());
        }
        if write
            .open_table(CONTROL_RECORDS)?
            .get(transfer_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(STATES)?
                .get(transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(RECORDS)?
                .get(transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(blob::BLOB_PUBLICATIONS)?
                .get(transfer_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *transfer_id.as_bytes(),
            });
        }
        if write
            .open_table(STATE_SEMANTIC_ITEMS)?
            .get(semantic_claim.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(RECORD_SEMANTIC_ITEMS)?
                .get(semantic_claim.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(blob::BLOB_SEMANTIC_ITEMS)?
                .get(semantic_claim.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *semantic_claim.as_bytes(),
            });
        }
        let accepted_transfer = write
            .open_table(SEMANTIC_ITEMS)?
            .get(semantic_claim.as_bytes().as_slice())?
            .map(|value| parse_transfer_id("semantic item table", value.value()))
            .transpose()?;
        if let Some(accepted_transfer) = accepted_transfer {
            if accepted_transfer != transfer_id {
                return Err(StoreError::SemanticRepresentationConflict {
                    semantic_id: semantic_claim,
                    accepted_envelope_id: accepted_transfer,
                    received_envelope_id: transfer_id,
                });
            }
            let accepted = load_event_from_write(&write, accepted_transfer)?.ok_or(
                StoreError::SemanticInvariant(
                    "semantic item index points to a missing Event representation",
                ),
            )?;
            if accepted.semantic_id != semantic_claim
                || accepted.header != *event.header()
                || accepted.sealed != sealed
            {
                return Err(StoreError::SemanticInvariant(
                    "accepted Event differs from an exact route-cache replay",
                ));
            }
            let admission = prepared_event_custody_admission(
                &prepared,
                false,
                custody,
                accepted.acceptance_marker,
            )?;
            if matches!(
                custody::admit_event_custody_row_write(
                    &write,
                    &admission,
                    custody_continuity,
                    self.limits,
                )?,
                CustodyAdmissionOutcome::AlreadyRetired { .. }
            ) {
                return Err(StoreError::SemanticInvariant(
                    "live accepted Event is paired with retired custody authority",
                ));
            }
            purge_route_cache_semantic_claim(
                &write,
                transfer_id,
                semantic_claim,
                event.header(),
                sealed,
            )?;
            write.commit()?;
            return Ok(RouteCacheOutcome::Duplicate {
                transfer_id,
                semantic_claim,
                disposition: CustodyPeerApplyDisposition::Satisfied,
            });
        }
        if load_event_from_write(&write, transfer_id)?.is_some() {
            return Err(StoreError::SemanticInvariant(
                "Event representation exists without its semantic item index",
            ));
        }
        let existing = write
            .open_table(ROUTE_CACHE)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let existing_claim = write
            .open_table(ROUTE_CACHE_CLAIMS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let route_acceptance_order = {
            let metadata = write.open_table(METADATA)?;
            let last_event = metadata
                .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value());
            let route_count = metadata
                .get(ROUTE_CACHE_ITEM_COUNT)?
                .map_or(0, |value| value.value());
            last_event
                .checked_add(route_count)
                .and_then(|value| value.checked_add(1))
                .ok_or(StoreError::AcceptanceMarkerExhausted)?
        };
        match (existing, existing_claim) {
            (Some(existing), Some(existing_claim)) => {
                if existing != sealed || existing_claim != encoded {
                    return Err(StoreError::SemanticInvariant(
                        "route-cache identity was reused for different exact bytes or claims",
                    ));
                }
                let admission = prepared_event_custody_admission(
                    &prepared,
                    true,
                    custody,
                    route_acceptance_order,
                )?;
                if matches!(
                    custody::admit_custody_row_write(
                        &write,
                        &admission,
                        custody_continuity,
                        self.limits,
                    )?,
                    CustodyAdmissionOutcome::AlreadyRetired { .. }
                ) {
                    return Err(StoreError::SemanticInvariant(
                        "live route cache is paired with retired custody authority",
                    ));
                }
                write.commit()?;
                return Ok(RouteCacheOutcome::Duplicate {
                    transfer_id,
                    semantic_claim,
                    disposition: route_disposition,
                });
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(StoreError::SemanticInvariant(
                    "route-cache bytes and claim are not atomically paired",
                ));
            }
            (None, None) => {}
        }
        let mut semantic_representation_count = 0u64;
        for row in write.open_table(ROUTE_CACHE_CLAIMS)?.iter()? {
            let (_, value) = row?;
            if decode_event_metadata(value.value())?.semantic_id == semantic_claim {
                semantic_representation_count = semantic_representation_count
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?;
            }
        }
        if semantic_representation_count >= MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC {
            return Err(StoreError::RouteCacheSemanticRepresentationLimit {
                semantic_id: semantic_claim,
                current: semantic_representation_count,
                limit: MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC,
            });
        }
        let incoming =
            u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let admission =
            prepared_event_custody_admission(&prepared, true, custody, route_acceptance_order)?;
        if matches!(
            custody::admit_custody_row_write(&write, &admission, custody_continuity, self.limits,)?,
            CustodyAdmissionOutcome::AlreadyRetired { .. }
        ) {
            write.commit()?;
            return Ok(RouteCacheOutcome::Duplicate {
                transfer_id,
                semantic_claim,
                disposition: CustodyPeerApplyDisposition::Satisfied,
            });
        }
        custody::make_aggregate_capacity_write(
            &write,
            self.limits,
            custody::AggregateCapacityRequest {
                usage: CustodyUsage {
                    items: 1,
                    bytes: incoming,
                },
                priority: prepared.header.priority,
                emergency: prepared.header.tombstone,
                continuity: custody_continuity,
                sample: custody.sample,
            },
        )?;
        {
            let mut metadata = write.open_table(METADATA)?;
            if prepared.header.tombstone {
                require_aggregate_capacity(&write, &metadata, self.limits, 1, incoming)?;
            } else {
                require_ordinary_aggregate_capacity(&write, &metadata, self.limits, 1, incoming)?;
            }
            let current_items = metadata
                .get(ROUTE_CACHE_ITEM_COUNT)?
                .map_or(0, |value| value.value());
            let next_items = current_items
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            if next_items > MAX_ROUTE_CACHE_ITEMS {
                return Err(StoreError::RouteCacheItemLimitExceeded {
                    current: current_items,
                    limit: MAX_ROUTE_CACHE_ITEMS,
                });
            }
            let current_bytes = metadata
                .get(ROUTE_CACHE_TOTAL_BYTES)?
                .map_or(0, |value| value.value());
            let next_bytes = current_bytes
                .checked_add(incoming)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            if next_bytes > MAX_ROUTE_CACHE_BYTES {
                return Err(StoreError::RouteCacheByteLimitExceeded {
                    current: current_bytes,
                    incoming,
                    limit: MAX_ROUTE_CACHE_BYTES,
                });
            }
            metadata.insert(ROUTE_CACHE_ITEM_COUNT, next_items)?;
            metadata.insert(ROUTE_CACHE_TOTAL_BYTES, next_bytes)?;
        }
        write
            .open_table(ROUTE_CACHE)?
            .insert(transfer_id.as_bytes().as_slice(), sealed)?;
        write
            .open_table(ROUTE_CACHE_CLAIMS)?
            .insert(transfer_id.as_bytes().as_slice(), encoded.as_slice())?;
        write.commit()?;
        Ok(RouteCacheOutcome::Inserted {
            transfer_id,
            semantic_claim,
            disposition: route_disposition,
        })
    }

    /// Reads a route-only cached representation without implying content acceptance.
    pub fn get_route_cached_event(
        &self,
        transfer_id: EventTransferId,
    ) -> Result<Option<RouteCachedEvent>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        if !custody::sender_row_live_read(&read, CustodyObjectKey::route_event(transfer_id))? {
            return Ok(None);
        }
        let cache = read.open_table(ROUTE_CACHE)?;
        let claims = read.open_table(ROUTE_CACHE_CLAIMS)?;
        let sealed = cache
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let encoded = claims
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        match (sealed, encoded) {
            (None, None) => Ok(None),
            (Some(sealed), Some(encoded)) => {
                let metadata = decode_event_metadata(&encoded)?;
                if metadata.transfer_id != transfer_id
                    || EventTransferId::new(Sha256::digest(&sealed).into()) != transfer_id
                {
                    return Err(StoreError::SemanticInvariant(
                        "route-cache representation fails exact identity audit",
                    ));
                }
                Ok(Some(RouteCachedEvent {
                    transfer_id,
                    semantic_claim: metadata.semantic_id,
                    header_claim: metadata.header,
                    sealed,
                }))
            }
            _ => Err(StoreError::SemanticInvariant(
                "route-cache bytes and claim are not atomically paired",
            )),
        }
    }

    /// Returns exact route-cache transfer keys, kept separate from semantic inventory.
    pub fn route_cache_inventory(&self) -> Result<EventInventory, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let cache = read.open_table(ROUTE_CACHE)?;
        let claims = read.open_table(ROUTE_CACHE_CLAIMS)?;
        let mut ids = Vec::new();
        for row in cache.iter()? {
            let (key, _) = row?;
            let transfer_id = parse_transfer_id("route Event cache", key.value())?;
            if claims.get(key.value())?.is_none() {
                return Err(StoreError::SemanticInvariant(
                    "route-cache bytes are missing their route claim",
                ));
            }
            if custody::sender_row_live_read(&read, CustodyObjectKey::route_event(transfer_id))? {
                ids.push(transfer_id);
            }
        }
        for row in claims.iter()? {
            let (key, _) = row?;
            if cache.get(key.value())?.is_none() {
                return Err(StoreError::SemanticInvariant(
                    "route-cache claim is missing exact source bytes",
                ));
            }
        }
        ids.sort_unstable();
        Ok(EventInventory(ids))
    }

    /// Returns the disjoint union of semantic and route-only exact transfer keys.
    pub fn transfer_inventory(&self) -> Result<EventInventory, StoreError> {
        let accepted = self.event_inventory()?;
        let cached = self.route_cache_inventory()?;
        let mut ids = accepted
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        for transfer_id in cached.iter().copied() {
            if !ids.insert(transfer_id) {
                return Err(StoreError::SemanticInvariant(
                    "one transfer identity exists in semantic and route-cache namespaces",
                ));
            }
        }
        Ok(EventInventory(ids.into_iter().collect()))
    }

    /// Returns one transfer inventory from the exact expected control-policy snapshot.
    ///
    /// The database read is snapshot-consistent. Success does not keep a lease
    /// alive after return and therefore cannot by itself linearize a later
    /// asynchronous network send.
    pub fn transfer_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<EventInventory, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        transfer_inventory_read(&read)
    }

    /// Reads one exact transfer while preserving its content-acceptance state.
    ///
    /// Persisted metadata is structurally audited, not a live cryptographic
    /// capability. Runtime consumers must reverify the returned sealed bytes
    /// through the mission-bound core provider before forwarding or acting.
    pub fn get_transfer(
        &self,
        transfer_id: EventTransferId,
    ) -> Result<Option<StoredEventTransfer>, StoreError> {
        self.require_live()?;
        if let Some(event) = self.get_event(transfer_id)? {
            return Ok(Some(StoredEventTransfer::Accepted(event)));
        }
        Ok(self
            .get_route_cached_event(transfer_id)?
            .map(StoredEventTransfer::RouteCached))
    }

    /// Reads one exact transfer from the exact expected control-policy snapshot.
    ///
    /// Success only binds the returned bytes to this redb read transaction; it
    /// does not claim async network-send linearization after the method returns.
    pub fn get_transfer_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        transfer_id: EventTransferId,
    ) -> Result<Option<StoredEventTransfer>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        load_transfer_read(&read, transfer_id)
    }

    /// Atomically rechecks one scheduled custody object and loads its exact
    /// source representation without weakening a live-row integrity failure
    /// into a stale-candidate result.
    ///
    /// `None` means that this exact class is absent, retiring, retired, expired,
    /// or withheld for unknown finite age in the same snapshot. A sendable live
    /// row whose paired exact Event/route bytes are missing is an invariant
    /// error. The expected custody policy revision prevents a plan from being
    /// reused after a policy transition; lease acquisition remains the final
    /// asynchronous send-authority check.
    pub fn load_scheduled_custody_transfer(
        &self,
        object: CustodyObjectKey,
        sample: Option<aster_mesh::CustodySample>,
        expected_policy: CustodyPolicyRevision,
    ) -> Result<Option<StoredEventTransfer>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let (expected_class, opposite) = match object.class() {
            CustodyObjectClass::Event => (
                CustodyObjectClass::Event,
                CustodyObjectKey::route_event(EventTransferId::new(object.transfer_id())),
            ),
            CustodyObjectClass::RouteEvent => (
                CustodyObjectClass::RouteEvent,
                CustodyObjectKey::event(EventTransferId::new(object.transfer_id())),
            ),
            CustodyObjectClass::State | CustodyObjectClass::Record | CustodyObjectClass::Blob => {
                return Err(CustodyStoreError::InvalidAdmission(
                    "scheduled custody transfer must be an Event or RouteEvent",
                )
                .into());
            }
        };
        let read = self.database.begin_read()?;
        custody::require_policy_revision_read(&read, expected_policy)?;
        let status = custody::sender_status_read(&read, object, sample)?;
        if !status.is_some_and(CustodySenderStatus::is_sendable) {
            return Ok(None);
        }
        if custody::sender_status_read(&read, opposite, sample)?.is_some() {
            return Err(StoreError::SemanticInvariant(
                "one Event transfer has custody state in both accepted and route namespaces",
            ));
        }
        let transfer_id = EventTransferId::new(object.transfer_id());
        let transfer =
            load_transfer_read(&read, transfer_id)?.ok_or(StoreError::SemanticInvariant(
                "sendable custody row is missing its exact Event transfer representation",
            ))?;
        let actual_class = match transfer {
            StoredEventTransfer::Accepted(_) => CustodyObjectClass::Event,
            StoredEventTransfer::RouteCached(_) => CustodyObjectClass::RouteEvent,
        };
        if actual_class != expected_class {
            return Err(StoreError::SemanticInvariant(
                "sendable custody class differs from its exact Event representation",
            ));
        }
        Ok(Some(transfer))
    }

    /// Returns one sorted, class-exact sender inventory under the same control,
    /// custody-policy, continuity, and source-representation snapshot.
    ///
    /// No sealed bytes are cloned. The method nevertheless verifies that every
    /// returned live custody row has exactly one paired accepted/route source
    /// representation and that the complete projection stays within the
    /// configured aggregate item and byte bounds.
    pub fn sender_transfer_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        sample: Option<aster_mesh::CustodySample>,
        expected_custody_policy: CustodyPolicyRevision,
    ) -> Result<Vec<CustodySenderProjection>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        custody::require_policy_revision_read(&read, expected_custody_policy)?;
        sender_transfer_inventory_read(&read, sample, self.limits)
    }

    /// Visits the bounded sender source snapshot used to prewarm a fresh
    /// cryptographically verified metadata cache.
    ///
    /// Control and custody policy, finite-age eligibility, exact transfer
    /// class, and every source row are checked in one redb read transaction.
    /// The aggregate item/byte preflight completes before any sealed bytes are
    /// cloned. At most one exact source representation is materialized at a
    /// time and its borrow cannot escape the visitor call. Callers must freshly
    /// verify every visited representation and must still use
    /// [`Store::load_scheduled_custody_transfer`] plus a transfer lease for an
    /// actual asynchronous send.
    pub fn visit_sender_transfer_sources_with_policy<E, F>(
        &self,
        policy: &ControlPolicySnapshot,
        sample: Option<aster_mesh::CustodySample>,
        expected_custody_policy: CustodyPolicyRevision,
        mut visitor: F,
    ) -> Result<usize, E>
    where
        E: From<StoreError>,
        F: FnMut(&StoredEventTransfer) -> Result<(), E>,
    {
        self.require_live().map_err(E::from)?;
        let authority = self.require_bound_mission().map_err(E::from)?;
        let read = self
            .database
            .begin_read()
            .map_err(|error| E::from(StoreError::from(error)))?;
        require_control_policy_read(&read, authority, policy).map_err(E::from)?;
        custody::require_policy_revision_read(&read, expected_custody_policy).map_err(E::from)?;
        let projections =
            sender_transfer_inventory_read(&read, sample, self.limits).map_err(E::from)?;
        let visited = projections.len();
        for projection in projections {
            let key = projection.object();
            let transfer_id = EventTransferId::new(key.transfer_id());
            let transfer = load_transfer_read(&read, transfer_id)
                .map_err(E::from)?
                .ok_or_else(|| {
                    E::from(StoreError::SemanticInvariant(
                        "sender inventory row disappeared from its source snapshot",
                    ))
                })?;
            if !matches!(
                (key.class(), &transfer),
                (CustodyObjectClass::Event, StoredEventTransfer::Accepted(_))
                    | (
                        CustodyObjectClass::RouteEvent,
                        StoredEventTransfer::RouteCached(_)
                    )
            ) {
                return Err(E::from(StoreError::SemanticInvariant(
                    "sender inventory class differs from its exact Event representation",
                )));
            }
            visitor(&transfer)?;
        }
        Ok(visited)
    }

    /// Visits every retained Event/RouteEvent custody source before startup
    /// maintenance, including retiring, expired, and indeterminate rows.
    ///
    /// The exact control and custody-policy snapshots are linearization guards,
    /// not filters: inactive epochs and revoked publishers are still visited so
    /// no unverified durable metadata can authorize expiry or quota retirement.
    /// All custody/source metadata, class pairing, exact lengths, aggregate
    /// bounds, and transfer-namespace uniqueness are preflighted in one read
    /// transaction. At most one exact representation is materialized at a time.
    /// Callers must freshly authenticate every visited source and complete this
    /// gate before quota replacement, expiry collection, or pressure retirement.
    pub fn visit_retained_custody_event_sources_with_policy<E, F>(
        &self,
        policy: &ControlPolicySnapshot,
        expected_custody_policy: CustodyPolicyRevision,
        mut visitor: F,
    ) -> Result<usize, E>
    where
        E: From<StoreError>,
        F: FnMut(&StoredEventTransfer) -> Result<(), E>,
    {
        self.require_live().map_err(E::from)?;
        let authority = self.require_bound_mission().map_err(E::from)?;
        let read = self
            .database
            .begin_read()
            .map_err(|error| E::from(StoreError::from(error)))?;
        require_control_policy_read(&read, authority, policy).map_err(E::from)?;
        custody::require_policy_revision_read(&read, expected_custody_policy).map_err(E::from)?;
        let projections =
            retained_transfer_source_inventory_read(&read, self.limits).map_err(E::from)?;
        let visited = projections.len();
        for projection in projections {
            let key = projection.object();
            let transfer_id = EventTransferId::new(key.transfer_id());
            let transfer = match key.class() {
                CustodyObjectClass::Event => load_event_from_read(&read, transfer_id)
                    .map_err(E::from)?
                    .map(StoredEventTransfer::Accepted),
                CustodyObjectClass::RouteEvent => load_route_cached_event_read(&read, transfer_id)
                    .map_err(E::from)?
                    .map(StoredEventTransfer::RouteCached),
                CustodyObjectClass::State
                | CustodyObjectClass::Record
                | CustodyObjectClass::Blob => {
                    return Err(E::from(StoreError::SemanticInvariant(
                        "retained Event source inventory contains a non-Event custody class",
                    )));
                }
            }
            .ok_or_else(|| {
                E::from(StoreError::SemanticInvariant(
                    "retained custody row disappeared from its exact source snapshot",
                ))
            })?;
            visitor(&transfer)?;
        }
        Ok(visited)
    }

    /// Authenticates and accepts one remotely received durable Event.
    ///
    /// The selected mission session does not yet carry authenticated cumulative
    /// custody age. Finite-TTL non-tombstone imports therefore fail closed
    /// instead of manufacturing an age of zero.
    pub fn apply_verified_event(
        &self,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedEvent::from_verified(event, sealed, EventOrigin::Remote)?;
        self.commit_prepared_event(&prepared, None, None, EventAdmissionGuard::Current, None)
            .and_then(EventCommitResult::into_apply)
    }

    /// Accepts one remotely verified Event only under an exact settled control policy.
    pub fn apply_verified_event_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedEvent::from_verified(event, sealed, EventOrigin::Remote)?;
        self.commit_prepared_event(
            &prepared,
            None,
            None,
            EventAdmissionGuard::Control(policy),
            None,
        )
        .and_then(EventCommitResult::into_apply)
    }

    /// Accepts one remotely verified Event only while an exact replication snapshot remains current.
    ///
    /// The snapshot's control policy, mutation generation, full canonical
    /// selector projection, and effective Consume mode for this Event are
    /// checked in the same write transaction before any semantic or route-cache
    /// mutation.
    pub fn apply_verified_event_with_replication_policy(
        &self,
        expected: &EventReplicationPolicySnapshot,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedEvent::from_verified(event, sealed, EventOrigin::Remote)?;
        self.commit_prepared_event(
            &prepared,
            None,
            None,
            EventAdmissionGuard::Replication {
                expected,
                requirement: EventReplicationRequirement::Consume,
            },
            None,
        )
        .and_then(EventCommitResult::into_apply)
    }
    /// Atomically accepts a bounded group of remotely verified durable Events
    /// while one exact replication snapshot remains current.
    pub fn apply_verified_event_batch_with_replication_policy(
        &self,
        expected: &EventReplicationPolicySnapshot,
        events: &[(&ContentVerifiedEventEnvelope, &[u8])],
    ) -> Result<Vec<ApplyOutcome>, StoreError> {
        self.require_live()?;
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let prepared = events
            .iter()
            .map(|(event, sealed)| PreparedEvent::from_verified(event, sealed, EventOrigin::Remote))
            .collect::<Result<Vec<_>, _>>()?;
        for event in &prepared {
            self.require_mission_authority(event.mission_authority)?;
        }
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let mut commit_required = false;
        let mut outcomes = Vec::with_capacity(prepared.len());
        for prepared in &prepared {
            let staged = self.stage_prepared_event(
                &write,
                prepared,
                None,
                None,
                EventAdmissionGuard::Replication {
                    expected,
                    requirement: EventReplicationRequirement::Consume,
                },
                None,
            )?;
            let outcome = match staged {
                PreparedEventStage::NoCommit(outcome) => outcome,
                PreparedEventStage::Commit(outcome) => {
                    commit_required = true;
                    outcome
                }
                PreparedEventStage::CommitError(error) => return Err(error),
            };
            outcomes.push(outcome.into_apply()?);
        }
        if commit_required {
            write.commit()?;
        }
        Ok(outcomes)
    }

    /// Atomically accepts a bounded mixed durable/finite Event group while one
    /// exact replication and custody-policy snapshot remains current.
    ///
    /// Finite non-tombstone entries must supply session-verified custody claims;
    /// durable entries supply `None`. All source bytes, age claims, receiver
    /// checkpoint establishment, policy checks, and content mutations share one
    /// redb writer transaction.
    pub fn apply_verified_event_batch_with_optional_custody_policy(
        &self,
        expected: &EventReplicationPolicySnapshot,
        expected_custody: CustodyPolicyRevision,
        receiver_sample: aster_mesh::CustodySample,
        events: &[(
            &ContentVerifiedEventEnvelope,
            &[u8],
            Option<&VerifiedCustodyClaims>,
        )],
    ) -> Result<Vec<ApplyOutcome>, StoreError> {
        self.require_live()?;
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let prepared = events
            .iter()
            .map(|(event, sealed, claims)| {
                let prepared = if claims.is_some() {
                    PreparedEvent::from_verified_with_custody(event, sealed, EventOrigin::Remote)?
                } else {
                    PreparedEvent::from_verified(event, sealed, EventOrigin::Remote)?
                };
                let pending = claims
                    .map(|claims| {
                        validate_verified_event_custody_claims(
                            claims,
                            prepared.transfer_id,
                            &prepared.header,
                            &prepared.sealed,
                        )
                        .map(|authenticated_age_ms| PendingEventCustody {
                            expected_policy: expected_custody,
                            authenticated_age_ms,
                            sample: Some(receiver_sample),
                        })
                    })
                    .transpose()?;
                Ok((prepared, pending))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        for (event, _) in &prepared {
            self.require_mission_authority(event.mission_authority)?;
        }
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let mut commit_required = false;
        let mut outcomes = Vec::with_capacity(prepared.len());
        for (prepared, custody) in &prepared {
            let staged = self.stage_prepared_event(
                &write,
                prepared,
                None,
                None,
                EventAdmissionGuard::Replication {
                    expected,
                    requirement: EventReplicationRequirement::Consume,
                },
                *custody,
            )?;
            let outcome = match staged {
                PreparedEventStage::NoCommit(outcome) => outcome,
                PreparedEventStage::Commit(outcome) => {
                    commit_required = true;
                    outcome
                }
                PreparedEventStage::CommitError(error) => return Err(error),
            };
            outcomes.push(outcome.into_apply()?);
        }
        if commit_required {
            write.commit()?;
        }
        Ok(outcomes)
    }

    /// Atomically accepts a remotely content-verified finite Event together
    /// with the session-authenticated custody claim for its exact bytes.
    ///
    /// Neither capability is sufficient alone: the source envelope supplies
    /// semantic authority, while `claims` is unforgeable outside the
    /// authenticated session receiver. Transfer digest, exact length, TTL,
    /// priority, replication policy, and custody policy are all rechecked in
    /// the same redb writer transaction.
    pub fn apply_verified_event_with_custody_policy(
        &self,
        expected: &EventReplicationPolicySnapshot,
        expected_custody: CustodyPolicyRevision,
        claims: &VerifiedCustodyClaims,
        receiver_sample: aster_mesh::CustodySample,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let prepared =
            PreparedEvent::from_verified_with_custody(event, sealed, EventOrigin::Remote)?;
        let authenticated_age_ms = validate_verified_event_custody_claims(
            claims,
            prepared.transfer_id,
            &prepared.header,
            &prepared.sealed,
        )?;
        self.commit_prepared_event(
            &prepared,
            None,
            None,
            EventAdmissionGuard::Replication {
                expected,
                requirement: EventReplicationRequirement::Consume,
            },
            Some(PendingEventCustody {
                expected_policy: expected_custody,
                authenticated_age_ms,
                sample: Some(receiver_sample),
            }),
        )
        .and_then(EventCommitResult::into_apply)
    }

    /// Historical raw local-publication fixture; unavailable in normal store builds.
    /// Commits one locally sealed Event against its optimistic durable reservation.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event(
        &self,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedEvent::from_verified(event, sealed, EventOrigin::Local)?;
        self.commit_prepared_event(
            &prepared,
            Some(reservation),
            None,
            EventAdmissionGuard::Control(&reservation.control_policy),
            None,
        )
        .and_then(EventCommitResult::into_apply)
    }

    /// Historical raw local-publication fixture; unavailable in normal store builds.
    /// Commits a reserved local Event only if its captured policy remains exact.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        if policy != &reservation.control_policy {
            return Err(StoreError::ControlPolicyChanged);
        }
        let prepared = PreparedEvent::from_verified(event, sealed, EventOrigin::Local)?;
        self.commit_prepared_event(
            &prepared,
            Some(reservation),
            None,
            EventAdmissionGuard::Control(policy),
            None,
        )
        .and_then(EventCommitResult::into_apply)
    }

    /// Atomically commits a local Event and a durable application operation mapping.
    ///
    /// When `predecessor` is present, it must already be an accepted semantic
    /// Event and the reservation context must observe its authenticated dot.
    /// The operation row, source envelope, semantic ledgers, reconciliation
    /// item, and acceptance marker are committed in the same redb transaction.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event_once(
        &self,
        request: &EventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<EventOnceOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedEvent::from_verified(event, sealed, EventOrigin::Local)?;
        let operation = prepare_event_operation(request, event, &prepared.header)?;
        let committed = self.commit_prepared_event(
            &prepared,
            Some(reservation),
            Some(PendingEventOperation::Legacy(operation)),
            EventAdmissionGuard::Control(&reservation.control_policy),
            None,
        )?;
        event_once_outcome(committed)
    }

    /// Commits one idempotent local Event operation under an exact settled policy.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &EventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<EventOnceOutcome, StoreError> {
        self.commit_reserved_event_once_with_policy_observed(
            policy,
            request,
            reservation,
            event,
            sealed,
        )
        .into_result()
    }

    /// Commits one idempotent local Event operation and reports every writer
    /// transaction, including one that commits before returning an error.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event_once_with_policy_observed(
        &self,
        policy: &ControlPolicySnapshot,
        request: &EventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> EventOnceCommitAttempt {
        let mut writer_commits = 0u64;
        let result = (|| {
            self.require_live()?;
            if policy != &reservation.control_policy {
                return Err(StoreError::ControlPolicyChanged);
            }
            let prepared = PreparedEvent::from_verified(event, sealed, EventOrigin::Local)?;
            let operation = prepare_event_operation(request, event, &prepared.header)?;
            let committed = self.commit_prepared_event_counted(
                &prepared,
                Some(reservation),
                Some(PendingEventOperation::Legacy(operation)),
                EventAdmissionGuard::Control(policy),
                None,
                &mut writer_commits,
            )?;
            event_once_outcome(committed)
        })();
        EventOnceCommitAttempt {
            result,
            writer_commits,
        }
    }

    /// Atomically commits one local finite Event operation and establishes its
    /// age-zero custody checkpoint. Source bytes, permanent operation/causal
    /// fences, quota accounting, and custody state share one redb commit.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event_once_with_custody_policy(
        &self,
        policy: &ControlPolicySnapshot,
        custody: LocalCustodyCheckpoint,
        request: &EventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<EventOnceOutcome, StoreError> {
        self.commit_reserved_event_once_with_custody_policy_observed(
            policy,
            custody,
            request,
            reservation,
            event,
            sealed,
        )
        .into_result()
    }

    /// Commits one finite local Event operation and reports every writer
    /// transaction, including a continuity transition or retirement fence
    /// committed before the returned error.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event_once_with_custody_policy_observed(
        &self,
        policy: &ControlPolicySnapshot,
        custody: LocalCustodyCheckpoint,
        request: &EventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> EventOnceCommitAttempt {
        let mut writer_commits = 0u64;
        let result = (|| {
            self.require_live()?;
            if policy != &reservation.control_policy {
                return Err(StoreError::ControlPolicyChanged);
            }
            let prepared =
                PreparedEvent::from_verified_with_custody(event, sealed, EventOrigin::Local)?;
            let operation = prepare_event_operation(request, event, &prepared.header)?;
            let committed = self.commit_prepared_event_counted(
                &prepared,
                Some(reservation),
                Some(PendingEventOperation::Legacy(operation)),
                EventAdmissionGuard::Control(policy),
                Some(PendingEventCustody {
                    expected_policy: custody.policy_revision,
                    authenticated_age_ms: 0,
                    sample: Some(custody.sample),
                }),
                &mut writer_commits,
            )?;
            event_once_outcome(committed)
        })();
        EventOnceCommitAttempt {
            result,
            writer_commits,
        }
    }

    /// Atomically commits an ordered cohort of durable ordinary Event operations.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event_group_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        commits: &[ReservedEventOnceCommit<'_>],
    ) -> Result<EventGroupCommitOutcome, StoreError> {
        self.commit_reserved_event_group_once_internal(policy, None, commits)
    }

    /// Atomically commits an ordered cohort of finite ordinary Event operations
    /// under one common commit-adjacent custody checkpoint.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_reserved_event_group_once_with_custody_policy(
        &self,
        policy: &ControlPolicySnapshot,
        custody: LocalCustodyCheckpoint,
        commits: &[ReservedEventOnceCommit<'_>],
    ) -> Result<EventGroupCommitOutcome, StoreError> {
        self.commit_reserved_event_group_once_internal(
            policy,
            Some(PendingEventCustody {
                expected_policy: custody.policy_revision,
                authenticated_age_ms: 0,
                sample: Some(custody.sample),
            }),
            commits,
        )
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn commit_reserved_event_group_once_internal(
        &self,
        policy: &ControlPolicySnapshot,
        custody: Option<PendingEventCustody>,
        commits: &[ReservedEventOnceCommit<'_>],
    ) -> Result<EventGroupCommitOutcome, StoreError> {
        self.require_live()?;
        let first = commits.first().ok_or(StoreError::InvalidSemanticEvent(
            "Event commit group is empty",
        ))?;
        let cohort = (
            first.reservation.publisher,
            &first.reservation.topic,
            &first.reservation.scope,
        );
        let mut prepared = Vec::with_capacity(commits.len());
        for item in commits {
            if policy != &item.reservation.control_policy {
                return Err(StoreError::ControlPolicyChanged);
            }
            if item.reservation.publisher != cohort.0
                || &item.reservation.topic != cohort.1
                || &item.reservation.scope != cohort.2
            {
                return Err(StoreError::InvalidSemanticEvent(
                    "Event commit group crosses a publisher, topic, or scope boundary",
                ));
            }
            let event = match custody {
                Some(_) => PreparedEvent::from_verified_with_custody(
                    item.event,
                    item.sealed,
                    EventOrigin::Local,
                )?,
                None => PreparedEvent::from_verified(item.event, item.sealed, EventOrigin::Local)?,
            };
            self.require_mission_authority(event.mission_authority)?;
            let operation = prepare_event_operation(item.request, item.event, &event.header)?;
            prepared.push((event, operation, item.reservation));
        }

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let mut outcomes = Vec::with_capacity(prepared.len());
        let mut commit_required = false;
        for (event, operation, reservation) in &prepared {
            match self.stage_prepared_event(
                &write,
                event,
                Some(reservation),
                Some(PendingEventOperation::Legacy(*operation)),
                EventAdmissionGuard::Control(policy),
                custody,
            )? {
                PreparedEventStage::NoCommit(outcome) => {
                    outcomes.push(event_once_outcome(outcome)?);
                }
                PreparedEventStage::Commit(outcome) => {
                    commit_required = true;
                    outcomes.push(event_once_outcome(outcome)?);
                }
                PreparedEventStage::CommitError(error) => return Err(error),
            }
        }
        let writer_commits = if commit_required {
            write.commit()?;
            1
        } else {
            0
        };
        Ok(EventGroupCommitOutcome {
            outcomes,
            writer_commits,
        })
    }

    /// Atomically commits an ordered cohort of durable numbered Event operations.
    pub fn commit_reserved_numbered_event_group_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        commits: &[ReservedNumberedEventCommit<'_>],
    ) -> Result<NumberedEventGroupCommitOutcome, StoreError> {
        self.commit_reserved_numbered_event_group_internal(policy, None, commits)
    }

    /// Atomically commits an ordered cohort of finite numbered Event operations
    /// under one common commit-adjacent custody checkpoint.
    pub fn commit_reserved_numbered_event_group_with_custody_policy(
        &self,
        policy: &ControlPolicySnapshot,
        custody: LocalCustodyCheckpoint,
        commits: &[ReservedNumberedEventCommit<'_>],
    ) -> Result<NumberedEventGroupCommitOutcome, StoreError> {
        self.commit_reserved_numbered_event_group_internal(
            policy,
            Some(PendingEventCustody {
                expected_policy: custody.policy_revision,
                authenticated_age_ms: 0,
                sample: Some(custody.sample),
            }),
            commits,
        )
    }

    fn commit_reserved_numbered_event_group_internal(
        &self,
        policy: &ControlPolicySnapshot,
        custody: Option<PendingEventCustody>,
        commits: &[ReservedNumberedEventCommit<'_>],
    ) -> Result<NumberedEventGroupCommitOutcome, StoreError> {
        self.require_live()?;
        let first = commits.first().ok_or(StoreError::InvalidSemanticEvent(
            "Event commit group is empty",
        ))?;
        let cohort = (
            first.reservation.publisher,
            &first.reservation.topic,
            &first.reservation.scope,
        );
        let mut prepared = Vec::with_capacity(commits.len());
        for item in commits {
            if policy != &item.reservation.control_policy {
                return Err(StoreError::ControlPolicyChanged);
            }
            if item.reservation.publisher != cohort.0
                || &item.reservation.topic != cohort.1
                || &item.reservation.scope != cohort.2
            {
                return Err(StoreError::InvalidSemanticEvent(
                    "Event commit group crosses a publisher, topic, or scope boundary",
                ));
            }
            let event = match custody {
                Some(_) => PreparedEvent::from_verified_with_custody(
                    item.event,
                    item.sealed,
                    EventOrigin::Local,
                )?,
                None => PreparedEvent::from_verified(item.event, item.sealed, EventOrigin::Local)?,
            };
            self.require_mission_authority(event.mission_authority)?;
            let operation =
                prepare_numbered_event_operation(item.request, item.event, &event.header)?;
            prepared.push((event, operation, item.reservation));
        }

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let mut outcomes = Vec::with_capacity(prepared.len());
        let mut commit_required = false;
        for (event, operation, reservation) in &prepared {
            match self.stage_prepared_event(
                &write,
                event,
                Some(reservation),
                Some(PendingEventOperation::Numbered(*operation)),
                EventAdmissionGuard::Control(policy),
                custody,
            )? {
                PreparedEventStage::NoCommit(outcome) => {
                    outcomes.push(numbered_event_outcome(outcome)?);
                }
                PreparedEventStage::Commit(outcome) => {
                    commit_required = true;
                    outcomes.push(numbered_event_outcome(outcome)?);
                }
                PreparedEventStage::CommitError(error) => return Err(error),
            }
        }
        let writer_commits = if commit_required {
            write.commit()?;
            1
        } else {
            0
        };
        Ok(NumberedEventGroupCommitOutcome {
            outcomes,
            writer_commits,
        })
    }

    /// Atomically commits one numbered local Event and its recoverable result.
    pub fn commit_reserved_numbered_event_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &NumberedEventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<NumberedEventPublishOutcome, StoreError> {
        self.commit_reserved_numbered_event_with_policy_observed(
            policy,
            request,
            reservation,
            event,
            sealed,
        )
        .result
    }

    /// Reports durable writer commits even when the numbered attempt fails.
    pub fn commit_reserved_numbered_event_with_policy_observed(
        &self,
        policy: &ControlPolicySnapshot,
        request: &NumberedEventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> NumberedEventCommitAttempt {
        let mut writer_commits = 0;
        let result = (|| {
            self.require_live()?;
            if policy != &reservation.control_policy {
                return Err(StoreError::ControlPolicyChanged);
            }
            let prepared = PreparedEvent::from_verified(event, sealed, EventOrigin::Local)?;
            let operation = prepare_numbered_event_operation(request, event, &prepared.header)?;
            numbered_event_outcome(self.commit_prepared_event_counted(
                &prepared,
                Some(reservation),
                Some(PendingEventOperation::Numbered(operation)),
                EventAdmissionGuard::Control(policy),
                None,
                &mut writer_commits,
            )?)
        })();
        NumberedEventCommitAttempt {
            result,
            writer_commits,
        }
    }

    /// Atomically commits one finite numbered Event, its age checkpoint, and result.
    pub fn commit_reserved_numbered_event_with_custody_policy(
        &self,
        policy: &ControlPolicySnapshot,
        custody: LocalCustodyCheckpoint,
        request: &NumberedEventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> Result<NumberedEventPublishOutcome, StoreError> {
        self.commit_reserved_numbered_event_with_custody_policy_observed(
            policy,
            custody,
            request,
            reservation,
            event,
            sealed,
        )
        .result
    }

    /// Reports durable writer commits even when the numbered attempt fails.
    pub fn commit_reserved_numbered_event_with_custody_policy_observed(
        &self,
        policy: &ControlPolicySnapshot,
        custody: LocalCustodyCheckpoint,
        request: &NumberedEventOperationRequest<'_>,
        reservation: &EventReservation,
        event: &ContentVerifiedEventEnvelope,
        sealed: &[u8],
    ) -> NumberedEventCommitAttempt {
        let mut writer_commits = 0;
        let result = (|| {
            self.require_live()?;
            if policy != &reservation.control_policy {
                return Err(StoreError::ControlPolicyChanged);
            }
            let prepared =
                PreparedEvent::from_verified_with_custody(event, sealed, EventOrigin::Local)?;
            let operation = prepare_numbered_event_operation(request, event, &prepared.header)?;
            numbered_event_outcome(self.commit_prepared_event_counted(
                &prepared,
                Some(reservation),
                Some(PendingEventOperation::Numbered(operation)),
                EventAdmissionGuard::Control(policy),
                Some(PendingEventCustody {
                    expected_policy: custody.policy_revision,
                    authenticated_age_ms: 0,
                    sample: Some(custody.sample),
                }),
                &mut writer_commits,
            )?)
        })();
        NumberedEventCommitAttempt {
            result,
            writer_commits,
        }
    }

    /// Compares a request with its mission-bound commitment before resolving
    /// any Event bytes, in one read transaction. Commit rechecks authority.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn event_operation_resolution_for_request(
        &self,
        request: &EventOperationRequest<'_>,
    ) -> Result<Option<EventOperationResolution>, StoreError> {
        self.require_live()?;
        self.resolve_event_operation(
            request.operation,
            Some(event_operation_intent_digest(
                request.intent,
                request.predecessor,
            )?),
        )
    }

    /// Resolves an idempotent application operation to its live accepted Event.
    pub fn event_for_operation(
        &self,
        operation: &EventOperationKey,
    ) -> Result<Option<StoredEvent>, StoreError> {
        Ok(match self.event_operation_resolution(operation)? {
            Some(EventOperationResolution::Live(event)) => Some(*event),
            _ => None,
        })
    }

    /// Resolves one mission-bound operation in a single read transaction.
    pub fn event_operation_resolution(
        &self,
        operation: &EventOperationKey,
    ) -> Result<Option<EventOperationResolution>, StoreError> {
        self.resolve_event_operation(operation, None)
    }

    fn resolve_event_operation(
        &self,
        operation: &EventOperationKey,
        intent_digest: Option<[u8; 32]>,
    ) -> Result<Option<EventOperationResolution>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let fingerprint = event_operation::event_operation_fingerprint(&authority, operation);
        let Some(record) = read
            .open_table(event_operation::EVENT_OPERATION_LEDGER_V3)?
            .get(fingerprint.as_slice())?
            .map(|value| event_operation::decode_event_operation_ledger_record(value.value()))
            .transpose()?
        else {
            return Ok(None);
        };
        let transfer_id = match record {
            event_operation::EventOperationLedgerRecord::Active {
                intent_digest: stored,
                transfer_id,
            } => {
                if intent_digest.is_some_and(|digest| digest != stored) {
                    return Err(StoreError::EventOperationConflict);
                }
                transfer_id
            }
            event_operation::EventOperationLedgerRecord::Retired {
                intent_digest: stored,
                reason,
            } => {
                if intent_digest.is_some_and(|digest| digest != stored) {
                    return Err(StoreError::EventOperationConflict);
                }
                return Ok(Some(EventOperationResolution::RetiredOperation { reason }));
            }
        };
        match custody::event_custody_authority_read(&read, transfer_id)? {
            custody::EventCustodyAuthority::Live { .. } => {
                let event = load_event_from_read(&read, transfer_id)?.ok_or(
                    StoreError::SemanticInvariant(
                        "sender-live Event operation lost exact retained bytes",
                    ),
                )?;
                return Ok(Some(EventOperationResolution::Live(Box::new(event))));
            }
            custody::EventCustodyAuthority::Retired { reason, .. } => {
                return Ok(Some(EventOperationResolution::RetiredOperation { reason }));
            }
            custody::EventCustodyAuthority::Missing => {}
        }
        if let Some((semantic_id, acceptance_marker, reason)) =
            custody::retired_event_receipt_read(&read, transfer_id)?
        {
            return Ok(Some(EventOperationResolution::Retired {
                transfer_id,
                semantic_id,
                acceptance_marker,
                reason,
            }));
        }
        let encoded = read
            .open_table(EVENTS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or(StoreError::SemanticInvariant(
                "withheld Event operation lost permanent metadata",
            ))?;
        let metadata = decode_event_metadata(&encoded)?;
        let acceptance_marker = read
            .open_table(EVENT_ACCEPTANCE_MARKERS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value())
            .ok_or(StoreError::SemanticInvariant(
                "withheld Event operation lost its acceptance marker",
            ))?;
        Ok(Some(EventOperationResolution::Withheld {
            transfer_id,
            semantic_id: metadata.semantic_id,
            acceptance_marker,
        }))
    }

    /// Reads one exact source Event by its transfer/inventory identity.
    ///
    /// Legacy opaque rows never cross this API because a paired semantic row is required.
    pub fn get_event(
        &self,
        transfer_id: EventTransferId,
    ) -> Result<Option<StoredEvent>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let events = read.open_table(EVENTS)?;
        let Some(encoded) = events
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
        else {
            return Ok(None);
        };
        if !custody::sender_row_live_read(&read, CustodyObjectKey::event(transfer_id))? {
            return Ok(None);
        }
        let event_bytes = read.open_table(EVENT_BYTES)?;
        let markers = read.open_table(EVENT_ACCEPTANCE_MARKERS)?;
        let sealed = event_bytes
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing exact source bytes",
            ))?;
        let marker = markers
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value())
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its acceptance marker",
            ))?;
        decode_stored_event(transfer_id, &encoded, sealed, marker).map(Some)
    }

    /// Resolves a semantic Event identity to its one retained exact representation.
    pub fn event_by_semantic_id(
        &self,
        semantic_id: EventSemanticId,
    ) -> Result<Option<StoredEvent>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let semantic_items = read.open_table(SEMANTIC_ITEMS)?;
        let transfer = semantic_items
            .get(semantic_id.as_bytes().as_slice())?
            .map(|value| parse_transfer_id("semantic item table", value.value()))
            .transpose()?;
        drop(semantic_items);
        drop(read);
        transfer
            .map(|id| self.get_event(id))
            .transpose()?
            .flatten()
            .map_or(Ok(None), |event| Ok(Some(event)))
    }

    /// Returns only exact source-authenticated Event transfer identities.
    pub fn event_inventory(&self) -> Result<EventInventory, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let events = read.open_table(EVENTS)?;
        let event_bytes = read.open_table(EVENT_BYTES)?;
        let markers = read.open_table(EVENT_ACCEPTANCE_MARKERS)?;
        let mut ids = Vec::new();
        for row in events.iter()? {
            let (key, _) = row?;
            let transfer_id = parse_transfer_id("Event metadata table", key.value())?;
            if !custody::sender_row_live_read(&read, CustodyObjectKey::event(transfer_id))? {
                continue;
            }
            if event_bytes.get(key.value())?.is_none() || markers.get(key.value())?.is_none() {
                return Err(StoreError::SemanticInvariant(
                    "Event inventory row is not atomically paired",
                ));
            }
            ids.push(transfer_id);
        }
        ids.sort_unstable();
        Ok(EventInventory(ids))
    }

    /// Returns the number of accepted semantic Event representations.
    pub fn event_count(&self) -> Result<u64, StoreError> {
        u64::try_from(self.event_inventory()?.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)
    }

    /// Returns structurally audited semantic and route-cache receipt counts.
    pub fn event_stats(&self) -> Result<EventStoreStats, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let events = read.open_table(EVENTS)?;
        let event_bytes = read.open_table(EVENT_BYTES)?;
        let event_markers = read.open_table(EVENT_ACCEPTANCE_MARKERS)?;
        let route_cache = read.open_table(ROUTE_CACHE)?;
        let route_claims = read.open_table(ROUTE_CACHE_CLAIMS)?;
        let operations = read.open_table(EVENT_OPERATIONS)?;
        let metadata = read.open_table(METADATA)?;
        let (retiring_events, retiring_route_cached) = custody::retiring_event_counts_read(&read)?;
        let mut total_sealed_bytes = 0u64;
        let mut live_events = 0u64;
        let mut last_acceptance_marker = 0u64;
        for row in events.iter()? {
            let (key, _) = row?;
            let transfer_id = parse_transfer_id("Event metadata table", key.value())?;
            let bytes = match event_bytes.get(key.value())? {
                Some(bytes) => bytes,
                None if custody::retired_event_read(&read, transfer_id)?.is_some() => {
                    let marker = event_markers
                        .get(key.value())?
                        .map(|value| value.value())
                        .ok_or(StoreError::SemanticInvariant(
                            "retired Event stats row is missing its acceptance marker",
                        ))?;
                    last_acceptance_marker = last_acceptance_marker.max(marker);
                    continue;
                }
                None => {
                    return Err(StoreError::SemanticInvariant(
                        "Event stats row is missing non-retired exact source bytes",
                    ));
                }
            };
            if custody::retired_event_read(&read, transfer_id)?.is_some() {
                return Err(StoreError::SemanticInvariant(
                    "retired Event stats row still retains exact source bytes",
                ));
            }
            live_events = live_events
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            total_sealed_bytes = total_sealed_bytes
                .checked_add(
                    u64::try_from(bytes.value().len())
                        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
                )
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            let marker = event_markers
                .get(key.value())?
                .map(|value| value.value())
                .ok_or(StoreError::SemanticInvariant(
                    "Event stats row is missing its acceptance marker",
                ))?;
            last_acceptance_marker = last_acceptance_marker.max(marker);
        }
        let mut route_cached_bytes = 0u64;
        for row in route_cache.iter()? {
            let (key, value) = row?;
            if route_claims.get(key.value())?.is_none() {
                return Err(StoreError::SemanticInvariant(
                    "route-cache stats row is missing its claim",
                ));
            }
            route_cached_bytes = route_cached_bytes
                .checked_add(
                    u64::try_from(value.value().len())
                        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
                )
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        }
        let mut legacy_operation_bytes = 0u64;
        for row in operations.iter()? {
            let (key, value) = row?;
            EventOperationKey::new(key.value().to_vec())?;
            decode_operation_record(value.value())?;
            legacy_operation_bytes = legacy_operation_bytes
                .checked_add(
                    key.value()
                        .len()
                        .checked_add(value.value().len())
                        .and_then(|length| u64::try_from(length).ok())
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?,
                )
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        }
        let operation_stats = event_operation::inspect_event_operation_accounting_read(&read)?;
        let legacy_operations = operations.len()?;
        let stats = EventStoreStats {
            events: live_events,
            retiring_events,
            acceptance_markers: event_markers.len()?,
            total_sealed_bytes,
            last_acceptance_marker,
            route_cached: route_cache.len()?,
            retiring_route_cached,
            route_cached_bytes,
            operation_stats,
        };
        for (field, durable, reconstructed) in [
            (
                SEMANTIC_ITEM_COUNT,
                metadata
                    .get(SEMANTIC_ITEM_COUNT)?
                    .map_or(0, |value| value.value()),
                stats.events,
            ),
            (
                SEMANTIC_TOTAL_BYTES,
                metadata
                    .get(SEMANTIC_TOTAL_BYTES)?
                    .map_or(0, |value| value.value()),
                stats.total_sealed_bytes,
            ),
            (
                LAST_SEMANTIC_ACCEPTANCE_MARKER,
                metadata
                    .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
                    .map_or(0, |value| value.value()),
                stats.last_acceptance_marker,
            ),
            (
                ROUTE_CACHE_ITEM_COUNT,
                metadata
                    .get(ROUTE_CACHE_ITEM_COUNT)?
                    .map_or(0, |value| value.value()),
                stats.route_cached,
            ),
            (
                ROUTE_CACHE_TOTAL_BYTES,
                metadata
                    .get(ROUTE_CACHE_TOTAL_BYTES)?
                    .map_or(0, |value| value.value()),
                stats.route_cached_bytes,
            ),
            (
                EVENT_OPERATION_COUNT,
                metadata
                    .get(EVENT_OPERATION_COUNT)?
                    .map_or(0, |value| value.value()),
                legacy_operations,
            ),
            (
                EVENT_OPERATION_TOTAL_BYTES,
                metadata
                    .get(EVENT_OPERATION_TOTAL_BYTES)?
                    .map_or(0, |value| value.value()),
                legacy_operation_bytes,
            ),
        ] {
            if durable != reconstructed {
                return Err(StoreError::AccountingMismatch {
                    field,
                    durable,
                    reconstructed,
                });
            }
        }
        Ok(stats)
    }

    /// Returns one bounded acceptance-ordered page of matching Event candidates.
    ///
    /// At most `scan_limit` accepted rows after `after_acceptance_marker` are
    /// examined, even when the filter matches none of them. `scanned_through`
    /// therefore advances by examined rows rather than returned rows, and
    /// `has_more` reports continuation independently of match count, within the
    /// exclusive `before_acceptance_marker` bound when present. Empty intervals
    /// leave `scanned_through` at the lower bound and have no continuation.
    ///
    /// The exact control-policy snapshot is checked in the same redb read
    /// transaction as the index and Event rows. Success does not keep that
    /// policy leased after return, and persisted Event metadata is not a live
    /// source/content capability. Callers must freshly authenticate every
    /// returned `sealed` representation before application use.
    pub fn query_event_candidates_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        filter: &EventQueryFilter,
        after_acceptance_marker: u64,
        before_acceptance_marker: Option<u64>,
        scan_limit: usize,
    ) -> Result<EventCandidatePage, StoreError> {
        let authority = self.require_bound_mission()?;
        if scan_limit == 0 || scan_limit > MAX_EVENT_PAGE {
            return Err(StoreError::EventPageLimitExceeded {
                requested: scan_limit,
                maximum: MAX_EVENT_PAGE,
            });
        }
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let acceptance_order = read.open_table(EVENT_ACCEPTANCE_ORDER)?;
        let metadata = read.open_table(METADATA)?;
        let last_acceptance_marker = metadata
            .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
            .map_or(0, |value| value.value());
        let mut page = EventCandidatePage {
            scanned_through: after_acceptance_marker,
            ..EventCandidatePage::default()
        };
        let last_acceptance_marker = before_acceptance_marker
            .map_or(last_acceptance_marker, |before| {
                last_acceptance_marker.min(before.saturating_sub(1))
            });
        let mut expected_marker = after_acceptance_marker.checked_add(1);
        let mut visited = 0usize;
        let range = (
            std::ops::Bound::Excluded(after_acceptance_marker),
            before_acceptance_marker.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded),
        );
        for row in acceptance_order.range(range)?.take(scan_limit) {
            let (marker, transfer) = row?;
            let marker = marker.value();
            if expected_marker != Some(marker) {
                return Err(StoreError::SemanticInvariant(
                    "Event acceptance-order query encountered a nonconsecutive marker",
                ));
            }
            let transfer_id = parse_transfer_id("Event acceptance-order table", transfer.value())?;
            visited += 1;
            page.scanned_through = marker;
            expected_marker = marker.checked_add(1);
            if !custody::sender_row_live_read(&read, CustodyObjectKey::event(transfer_id))? {
                continue;
            }
            let Some(event) = load_event_from_read(&read, transfer_id)? else {
                if custody::retired_event_read(&read, transfer_id)?.is_none() {
                    return Err(StoreError::SemanticInvariant(
                        "Event acceptance-order index points to missing non-retired bytes",
                    ));
                }
                continue;
            };
            if event.acceptance_marker != marker {
                return Err(StoreError::SemanticInvariant(
                    "Event acceptance-order index differs from its forward marker",
                ));
            }
            if filter.matches(&event) {
                page.events.push(event);
            }
        }
        if visited < scan_limit && page.scanned_through < last_acceptance_marker {
            return Err(StoreError::SemanticInvariant(
                "Event acceptance-order query ended before durable acceptance high-water",
            ));
        }
        page.has_more = page.scanned_through < last_acceptance_marker;
        Ok(page)
    }

    /// Returns a bounded marker-ordered page of semantic Events.
    pub fn events_after(
        &self,
        after_acceptance_marker: u64,
        limit: usize,
    ) -> Result<Vec<StoredEvent>, StoreError> {
        self.require_bound_mission()?;
        if limit > MAX_EVENT_PAGE {
            return Err(StoreError::EventPageLimitExceeded {
                requested: limit,
                maximum: MAX_EVENT_PAGE,
            });
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let read = self.database.begin_read()?;
        let events = read.open_table(EVENTS)?;
        let event_bytes = read.open_table(EVENT_BYTES)?;
        let markers = read.open_table(EVENT_ACCEPTANCE_MARKERS)?;
        let mut page = Vec::new();
        for row in events.iter()? {
            let (key, value) = row?;
            let transfer_id = parse_transfer_id("Event metadata table", key.value())?;
            let marker = markers.get(key.value())?.map(|value| value.value()).ok_or(
                StoreError::SemanticInvariant("Event page row is missing its acceptance marker"),
            )?;
            if marker <= after_acceptance_marker {
                continue;
            }
            let Some(sealed) = event_bytes
                .get(key.value())?
                .map(|value| value.value().to_vec())
            else {
                if custody::retired_event_read(&read, transfer_id)?.is_some() {
                    continue;
                }
                return Err(StoreError::SemanticInvariant(
                    "Event page row is missing non-retired exact source bytes",
                ));
            };
            page.push(decode_stored_event(
                transfer_id,
                value.value(),
                sealed,
                marker,
            )?);
        }
        page.sort_by_key(|event| (event.acceptance_marker, event.transfer_id));
        page.truncate(limit);
        Ok(page)
    }

    /// Returns a marker-ordered page from the exact expected control-policy snapshot.
    ///
    /// The returned bytes are policy-bound at read time only; callers need a
    /// process-local policy guard through any later asynchronous send.
    pub fn events_after_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        after_acceptance_marker: u64,
        limit: usize,
    ) -> Result<Vec<StoredEvent>, StoreError> {
        let authority = self.require_bound_mission()?;
        if limit > MAX_EVENT_PAGE {
            return Err(StoreError::EventPageLimitExceeded {
                requested: limit,
                maximum: MAX_EVENT_PAGE,
            });
        }
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        events_after_read(&read, after_acceptance_marker, limit)
    }

    /// Prepares a bounded exact-stream structural scan for fresh gap verification.
    ///
    /// The page contains at most `scan_limit` accepted positions strictly after
    /// `after_sequence`. Every returned Event must be freshly source/content
    /// verified by the selected node. Only then may the caller recheck this exact
    /// plan with [`Self::require_event_gap_scan_plan_with_policy`] and derive gaps
    /// bounded by its verified candidates. This method never returns a gap as
    /// authenticated public truth.
    pub fn prepare_event_gap_scan_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        after_sequence: u64,
        scan_limit: usize,
    ) -> Result<EventGapScanPlan, StoreError> {
        let authority = self.require_bound_mission()?;
        if scan_limit == 0 || scan_limit > MAX_EVENT_PAGE {
            return Err(StoreError::EventPageLimitExceeded {
                requested: scan_limit,
                maximum: MAX_EVENT_PAGE,
            });
        }
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        event_gap_scan_plan_read(
            &read,
            *policy,
            publisher,
            topic,
            scope,
            after_sequence,
            scan_limit,
        )
    }

    /// Rechecks a freshly verified exact-stream gap plan in one current read transaction.
    ///
    /// Success proves only that settled policy, stream high-water, and the exact
    /// bounded accepted rows still match preparation. The caller remains
    /// responsible for the fresh cryptographic verification performed between
    /// prepare and recheck.
    pub fn require_event_gap_scan_plan_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        plan: &EventGapScanPlan,
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        if *policy != plan.control_policy {
            return Err(StoreError::EventGapScanPlanChanged);
        }
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let current = event_gap_scan_plan_read(
            &read,
            *policy,
            plan.publisher,
            &plan.topic,
            &plan.scope,
            plan.after_sequence,
            plan.scan_limit,
        )?;
        if current != *plan {
            return Err(StoreError::EventGapScanPlanChanged);
        }
        Ok(())
    }

    /// Reports missing half-open ranges in all accepted Event streams.
    ///
    /// Out-of-order acceptance remains valid. For sequences 1 and 3 this
    /// returns `[2, 3)`; accepting sequence 2 later closes the gap.
    pub fn event_gaps(&self) -> Result<Vec<EventGap>, StoreError> {
        use std::collections::{BTreeMap, BTreeSet};

        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let events = read.open_table(EVENTS)?;
        let mut streams = BTreeMap::<(NodeId, Topic, Scope), BTreeSet<u64>>::new();
        for row in events.iter()? {
            let (_, value) = row?;
            let metadata = decode_event_metadata(value.value())?;
            let sequence = event_sequence(&metadata.header)?;
            streams
                .entry((
                    metadata.header.stamp.dot.publisher,
                    metadata.header.topic,
                    metadata.header.scope,
                ))
                .or_default()
                .insert(sequence);
        }
        let mut gaps = Vec::new();
        for ((publisher, topic, scope), sequences) in streams {
            let mut expected = 1u64;
            for sequence in sequences {
                if sequence > expected {
                    gaps.push(EventGap {
                        publisher,
                        topic: topic.clone(),
                        scope: scope.clone(),
                        start_sequence: expected,
                        end_sequence: sequence,
                    });
                }
                expected = expected.max(sequence.saturating_add(1));
            }
        }
        Ok(gaps)
    }

    fn commit_prepared_event(
        &self,
        prepared: &PreparedEvent,
        reservation: Option<&EventReservation>,
        operation: Option<PendingEventOperation<'_>>,
        guard: EventAdmissionGuard<'_>,
        pending_custody: Option<PendingEventCustody>,
    ) -> Result<EventCommitResult, StoreError> {
        let mut writer_commits = 0u64;
        self.commit_prepared_event_counted(
            prepared,
            reservation,
            operation,
            guard,
            pending_custody,
            &mut writer_commits,
        )
    }

    fn commit_prepared_event_counted(
        &self,
        prepared: &PreparedEvent,
        reservation: Option<&EventReservation>,
        operation: Option<PendingEventOperation<'_>>,
        guard: EventAdmissionGuard<'_>,
        pending_custody: Option<PendingEventCustody>,
        writer_commits: &mut u64,
    ) -> Result<EventCommitResult, StoreError> {
        self.require_mission_authority(prepared.mission_authority)?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        match self.stage_prepared_event(
            &write,
            prepared,
            reservation,
            operation,
            guard,
            pending_custody,
        )? {
            PreparedEventStage::NoCommit(outcome) => Ok(outcome),
            PreparedEventStage::Commit(outcome) => {
                write.commit()?;
                *writer_commits = 1;
                Ok(outcome)
            }
            PreparedEventStage::CommitError(error) => {
                write.commit()?;
                *writer_commits = 1;
                Err(error)
            }
        }
    }

    fn stage_prepared_event(
        &self,
        write: &redb::WriteTransaction,
        prepared: &PreparedEvent,
        reservation: Option<&EventReservation>,
        operation: Option<PendingEventOperation<'_>>,
        guard: EventAdmissionGuard<'_>,
        pending_custody: Option<PendingEventCustody>,
    ) -> Result<PreparedEventStage, StoreError> {
        enforce_event_policy_write(write, prepared.mission_authority, guard, &prepared.header)?;
        custody::require_custody_mission_write(write, prepared.mission_authority)?;
        let custody = pending_custody.unwrap_or(PendingEventCustody {
            expected_policy: custody::policy_revision_write(write)?,
            authenticated_age_ms: 0,
            sample: None,
        });
        if custody::policy_revision_write(write)? != custody.expected_policy {
            return Err(CustodyStoreError::PolicyChanged.into());
        }
        let custody_continuity = custody
            .sample
            .map(|sample| custody::observe_continuity_write(write, sample))
            .transpose()?;
        let custody = PendingEventCustody {
            sample: custody_continuity
                .map(custody::ContinuityRecord::sample)
                .or(custody.sample),
            ..custody
        };
        if custody::policy_revision_write(write)? != custody.expected_policy {
            // Persist a one-time clock transition even though the source
            // admission plan is now stale; no Event bytes have changed yet.
            return Ok(PreparedEventStage::CommitError(
                CustodyStoreError::PolicyChanged.into(),
            ));
        }

        if write
            .open_table(CONTROL_RECORDS)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(STATES)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(RECORDS)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(blob::BLOB_PUBLICATIONS)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *prepared.transfer_id.as_bytes(),
            });
        }

        // Compare the durable intent before loading any retained Event bytes.
        // The operation result wins before optimistic reservation checks.
        if let Some(operation) = operation {
            match operation {
                PendingEventOperation::Numbered(operation) => {
                    if let numbered_event_operation::NumberedOperationResolution::Existing(result) =
                        numbered_event_operation::resolve_numbered_operation_write(
                            write, operation,
                        )?
                    {
                        return Ok(PreparedEventStage::NoCommit(EventCommitResult::Numbered {
                            result,
                            inserted: false,
                        }));
                    }
                }
                #[cfg(any(test, feature = "test-utils"))]
                PendingEventOperation::Legacy(operation) => {
                    numbered_event_operation::legacy_operation_allowed_write(write)?;
                    let fingerprint = event_operation::event_operation_fingerprint(
                        &prepared.mission_authority,
                        operation.key,
                    );
                    let existing = write
                        .open_table(event_operation::EVENT_OPERATION_LEDGER_V3)?
                        .get(fingerprint.as_slice())?
                        .map(|value| {
                            event_operation::decode_event_operation_ledger_record(value.value())
                        })
                        .transpose()?;
                    if let Some(existing) = existing {
                        let (intent_digest, transfer_id) = match existing {
                            event_operation::EventOperationLedgerRecord::Active {
                                intent_digest,
                                transfer_id,
                            } => (intent_digest, transfer_id),
                            event_operation::EventOperationLedgerRecord::Retired {
                                intent_digest,
                                reason,
                            } => {
                                if intent_digest != operation.intent_digest {
                                    return Err(StoreError::EventOperationConflict);
                                }
                                return Ok(PreparedEventStage::NoCommit(
                                    EventCommitResult::RetiredOperation {
                                        #[cfg(any(test, feature = "test-utils"))]
                                        reason,
                                    },
                                ));
                            }
                        };
                        if intent_digest != operation.intent_digest {
                            return Err(StoreError::EventOperationConflict);
                        }
                        match custody::event_custody_authority_write(write, transfer_id)? {
                            custody::EventCustodyAuthority::Retired { reason, .. } => {
                                return Ok(PreparedEventStage::NoCommit(
                                    EventCommitResult::RetiredOperation {
                                        #[cfg(any(test, feature = "test-utils"))]
                                        reason,
                                    },
                                ));
                            }
                            custody::EventCustodyAuthority::Live { .. } => {}
                            custody::EventCustodyAuthority::Missing => {
                                return Err(CustodyStoreError::AlreadyRetired.into());
                            }
                        }
                        if let Some(stored) = load_event_from_write(write, transfer_id)? {
                            return Ok(PreparedEventStage::NoCommit(EventCommitResult::Retained(
                                EventCommit {
                                    #[cfg(any(test, feature = "test-utils"))]
                                    transfer_id,
                                    #[cfg(any(test, feature = "test-utils"))]
                                    semantic_id: stored.semantic_id,
                                    apply: ApplyOutcome::Duplicate {
                                        acceptance_marker: stored.acceptance_marker,
                                    },
                                    #[cfg(any(test, feature = "test-utils"))]
                                    operation_existing: true,
                                    #[cfg(any(test, feature = "test-utils"))]
                                    retirement: None,
                                },
                            )));
                        }
                        let (semantic_id, acceptance_marker, reason) =
                            custody::retired_event_receipt_write(write, transfer_id)?.ok_or(
                                StoreError::SemanticInvariant(
                                    "Event operation points to missing live and retired authority",
                                ),
                            )?;
                        return Ok(PreparedEventStage::NoCommit(EventCommitResult::Retained(
                            EventCommit {
                                #[cfg(any(test, feature = "test-utils"))]
                                transfer_id,
                                #[cfg(any(test, feature = "test-utils"))]
                                semantic_id,
                                apply: ApplyOutcome::Duplicate { acceptance_marker },
                                #[cfg(any(test, feature = "test-utils"))]
                                operation_existing: true,
                                #[cfg(any(test, feature = "test-utils"))]
                                retirement: Some(reason),
                            },
                        )));
                    }
                }
            }
        }

        if let Some(reservation) = reservation {
            validate_reservation(reservation, prepared)?;
        }

        if let Some(predecessor) = operation.and_then(PendingEventOperation::predecessor) {
            let predecessor_transfer = {
                let semantic_items = write.open_table(SEMANTIC_ITEMS)?;
                semantic_items
                    .get(predecessor.as_bytes().as_slice())?
                    .map(|value| parse_transfer_id("semantic item table", value.value()))
                    .transpose()?
                    .ok_or(StoreError::MissingReactionPredecessor {
                        semantic_id: predecessor,
                    })?
            };
            let predecessor_event = write
                .open_table(EVENTS)?
                .get(predecessor_transfer.as_bytes().as_slice())?
                .map(|value| decode_event_metadata(value.value()))
                .transpose()?
                .ok_or(StoreError::MissingReactionPredecessor {
                    semantic_id: predecessor,
                })?;
            if !prepared
                .header
                .stamp
                .context
                .observes(predecessor_event.header.stamp.dot)
            {
                return Err(StoreError::ReactionContextMissing {
                    semantic_id: predecessor,
                });
            }
        }

        if write
            .open_table(STATE_SEMANTIC_ITEMS)?
            .get(prepared.semantic_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(RECORD_SEMANTIC_ITEMS)?
                .get(prepared.semantic_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(blob::BLOB_SEMANTIC_ITEMS)?
                .get(prepared.semantic_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *prepared.semantic_id.as_bytes(),
            });
        }
        if let Some(retired_route) =
            custody::retired_route_semantic_write(write, prepared.semantic_id.as_bytes())?
        {
            let retired_transfer = EventTransferId::new(retired_route.transfer_id());
            if retired_transfer == prepared.transfer_id {
                return Err(CustodyStoreError::AlreadyRetired.into());
            }
            return Err(StoreError::SemanticRepresentationConflict {
                semantic_id: prepared.semantic_id,
                accepted_envelope_id: retired_transfer,
                received_envelope_id: prepared.transfer_id,
            });
        }
        let accepted_representation = {
            let semantic_items = write.open_table(SEMANTIC_ITEMS)?;
            semantic_items
                .get(prepared.semantic_id.as_bytes().as_slice())?
                .map(|value| parse_transfer_id("semantic item table", value.value()))
                .transpose()?
        };
        if let Some(accepted) = accepted_representation {
            if accepted != prepared.transfer_id {
                return Err(StoreError::SemanticRepresentationConflict {
                    semantic_id: prepared.semantic_id,
                    accepted_envelope_id: accepted,
                    received_envelope_id: prepared.transfer_id,
                });
            }
            if let custody::EventCustodyAuthority::Retired {
                semantic_id,
                acceptance_marker,
                reason,
                ..
            } = custody::event_custody_authority_write(write, accepted)?
            {
                let metadata = write
                    .open_table(EVENTS)?
                    .get(accepted.as_bytes().as_slice())?
                    .map(|value| decode_event_metadata(value.value()))
                    .transpose()?
                    .ok_or(StoreError::SemanticInvariant(
                        "retired Event lost its permanent metadata",
                    ))?;
                if semantic_id != prepared.semantic_id
                    || metadata.semantic_id != prepared.semantic_id
                    || metadata.header != prepared.header
                    || write
                        .open_table(EVENT_ACCEPTANCE_MARKERS)?
                        .get(accepted.as_bytes().as_slice())?
                        .map(|value| value.value())
                        != Some(acceptance_marker)
                {
                    return Err(StoreError::SemanticInvariant(
                        "retired Event differs from an exact authenticated replay",
                    ));
                }
                if let Some(operation) = operation {
                    let numbered = admit_pending_event_operation_write(
                        write,
                        &prepared.mission_authority,
                        operation,
                        CommittedEventReceipt {
                            transfer_id: accepted,
                            semantic_id,
                            acceptance_marker,
                        },
                        CommittedEventContent::Retired(reason),
                        self.operation_limits,
                        prepared.header.tombstone,
                    )?;
                    return Ok(PreparedEventStage::Commit(match numbered {
                        Some(result) => EventCommitResult::Numbered {
                            result,
                            inserted: false,
                        },
                        None => EventCommitResult::RetiredOperation {
                            #[cfg(any(test, feature = "test-utils"))]
                            reason,
                        },
                    }));
                }
                return Ok(PreparedEventStage::Commit(EventCommitResult::Retained(
                    EventCommit {
                        #[cfg(any(test, feature = "test-utils"))]
                        transfer_id: accepted,
                        #[cfg(any(test, feature = "test-utils"))]
                        semantic_id,
                        apply: ApplyOutcome::Duplicate { acceptance_marker },
                        #[cfg(any(test, feature = "test-utils"))]
                        operation_existing: false,
                        #[cfg(any(test, feature = "test-utils"))]
                        retirement: Some(reason),
                    },
                )));
            }
            let stored =
                load_event_from_write(write, accepted)?.ok_or(StoreError::SemanticInvariant(
                    "semantic item index points to a missing Event representation",
                ))?;
            if stored.semantic_id != prepared.semantic_id
                || stored.header != prepared.header
                || stored.sealed != prepared.sealed
            {
                return Err(StoreError::SemanticInvariant(
                    "accepted Event representation differs from exact replay",
                ));
            }
            let custody_admission = prepared_event_custody_admission(
                prepared,
                false,
                custody,
                stored.acceptance_marker,
            )?;
            if matches!(
                custody::admit_event_custody_row_write(
                    write,
                    &custody_admission,
                    custody_continuity,
                    self.limits,
                )?,
                CustodyAdmissionOutcome::AlreadyRetired { .. }
            ) {
                return Err(StoreError::SemanticInvariant(
                    "live Event representation is paired with retired custody authority",
                ));
            }
            purge_route_cache_semantic_claim(
                write,
                prepared.transfer_id,
                prepared.semantic_id,
                &prepared.header,
                &prepared.sealed,
            )?;
            if let Some(operation) = operation {
                let numbered = admit_pending_event_operation_write(
                    write,
                    &prepared.mission_authority,
                    operation,
                    CommittedEventReceipt {
                        transfer_id: prepared.transfer_id,
                        semantic_id: prepared.semantic_id,
                        acceptance_marker: stored.acceptance_marker,
                    },
                    CommittedEventContent::Available,
                    self.operation_limits,
                    prepared.header.tombstone,
                )?;
                if let Some(result) = numbered {
                    return Ok(PreparedEventStage::Commit(EventCommitResult::Numbered {
                        result,
                        inserted: false,
                    }));
                }
            }
            return Ok(PreparedEventStage::Commit(EventCommitResult::Retained(
                EventCommit {
                    #[cfg(any(test, feature = "test-utils"))]
                    transfer_id: accepted,
                    #[cfg(any(test, feature = "test-utils"))]
                    semantic_id: prepared.semantic_id,
                    apply: ApplyOutcome::Duplicate {
                        acceptance_marker: stored.acceptance_marker,
                    },
                    #[cfg(any(test, feature = "test-utils"))]
                    operation_existing: false,
                    #[cfg(any(test, feature = "test-utils"))]
                    retirement: None,
                },
            )));
        }

        if let Some(reservation) = reservation {
            let current_counter = write
                .open_table(PUBLISHER_HIGH_WATER)?
                .get(reservation.publisher.as_slice())?
                .map_or(0, |value| value.value());
            let stream = event_stream_key(
                reservation.publisher,
                &reservation.topic,
                &reservation.scope,
            )?;
            let current_sequence = write
                .open_table(EVENT_HIGH_WATER)?
                .get(stream.as_slice())?
                .map_or(0, |value| value.value());
            if current_counter != reservation.previous_counter
                || current_sequence != reservation.previous_event_sequence
            {
                return Err(StoreError::ReservationChanged);
            }
        }

        let dot_key = accepted_dot_key(prepared.header.stamp.dot);
        if let Some(accepted) = write
            .open_table(ACCEPTED_DOTS)?
            .get(dot_key.as_slice())?
            .map(|value| parse_semantic_id("accepted dot table", value.value()))
            .transpose()?
        {
            if accepted != prepared.semantic_id {
                return Err(StoreError::CausalEquivocation {
                    publisher: prepared.header.stamp.dot.publisher,
                    counter: prepared.header.stamp.dot.counter,
                });
            }
            return Err(StoreError::SemanticInvariant(
                "accepted dot is missing its semantic item index",
            ));
        }

        let sequence = event_sequence(&prepared.header)?;
        let position_key = accepted_event_key(
            prepared.header.stamp.dot.publisher,
            &prepared.header.topic,
            &prepared.header.scope,
            sequence,
        )?;
        if let Some(accepted) = write
            .open_table(ACCEPTED_EVENTS)?
            .get(position_key.as_slice())?
            .map(|value| parse_semantic_id("accepted Event table", value.value()))
            .transpose()?
        {
            if accepted != prepared.semantic_id {
                return Err(StoreError::EventEquivocation {
                    publisher: prepared.header.stamp.dot.publisher,
                    sequence,
                });
            }
            return Err(StoreError::SemanticInvariant(
                "accepted Event position is missing its semantic item index",
            ));
        }

        ensure_frontier_capacity(
            write,
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.header.stamp.dot.publisher,
            SemanticDataClass::Event,
        )?;

        if write
            .open_table(EVENTS)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
        {
            return Err(StoreError::SemanticInvariant(
                "Event representation exists without its semantic item index",
            ));
        }

        let existing_item = write
            .open_table(EVENT_BYTES)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let existing_marker = write
            .open_table(EVENT_ACCEPTANCE_MARKERS)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .map(|value| value.value());
        if existing_item.is_some() || existing_marker.is_some() {
            return Err(StoreError::SemanticInvariant(
                "semantic Event bytes or marker exist without semantic metadata",
            ));
        }
        let prospective_marker = {
            let metadata = write.open_table(METADATA)?;
            let previous = metadata
                .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value());
            previous
                .checked_add(1)
                .ok_or(StoreError::AcceptanceMarkerExhausted)?
        };
        let custody_admission =
            prepared_event_custody_admission(prepared, false, custody, prospective_marker)?;
        if matches!(
            custody::admit_event_custody_row_write(
                write,
                &custody_admission,
                custody_continuity,
                self.limits,
            )?,
            CustodyAdmissionOutcome::AlreadyRetired { .. }
        ) {
            // The authenticated transfer is permanently fenced without ever
            // entering semantic visibility. Committing this narrow fence makes
            // exact replay stable while preserving all acceptance ledgers.
            return Ok(PreparedEventStage::CommitError(
                CustodyStoreError::AlreadyRetired.into(),
            ));
        }
        purge_route_cache_semantic_claim(
            write,
            prepared.transfer_id,
            prepared.semantic_id,
            &prepared.header,
            &prepared.sealed,
        )?;
        let incoming = u64::try_from(prepared.sealed.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        custody::make_aggregate_capacity_write(
            write,
            self.limits,
            custody::AggregateCapacityRequest {
                usage: CustodyUsage {
                    items: 1,
                    bytes: incoming,
                },
                priority: prepared.header.priority,
                emergency: prepared.header.tombstone,
                continuity: custody_continuity,
                sample: custody.sample,
            },
        )?;
        let marker = {
            let mut metadata = write.open_table(METADATA)?;
            if prepared.header.tombstone {
                require_aggregate_capacity(write, &metadata, self.limits, 1, incoming)?;
            } else {
                require_ordinary_aggregate_capacity(write, &metadata, self.limits, 1, incoming)?;
            }
            let semantic_items = metadata
                .get(SEMANTIC_ITEM_COUNT)?
                .map_or(0, |value| value.value());
            let semantic_bytes = metadata
                .get(SEMANTIC_TOTAL_BYTES)?
                .map_or(0, |value| value.value());
            let next_semantic_items = semantic_items
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            let next_semantic_bytes = semantic_bytes
                .checked_add(incoming)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            let previous = metadata
                .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value());
            let marker = previous
                .checked_add(1)
                .ok_or(StoreError::AcceptanceMarkerExhausted)?;
            if marker != prospective_marker {
                return Err(StoreError::SemanticInvariant(
                    "Event marker changed inside one writer transaction",
                ));
            }
            metadata.insert(SEMANTIC_ITEM_COUNT, next_semantic_items)?;
            metadata.insert(SEMANTIC_TOTAL_BYTES, next_semantic_bytes)?;
            metadata.insert(LAST_SEMANTIC_ACCEPTANCE_MARKER, marker)?;
            marker
        };
        write.open_table(EVENT_BYTES)?.insert(
            prepared.transfer_id.as_bytes().as_slice(),
            prepared.sealed.as_slice(),
        )?;
        write
            .open_table(EVENT_ACCEPTANCE_MARKERS)?
            .insert(prepared.transfer_id.as_bytes().as_slice(), marker)?;
        if write
            .open_table(EVENT_ACCEPTANCE_ORDER)?
            .insert(marker, prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
        {
            return Err(StoreError::SemanticInvariant(
                "Event acceptance marker is already indexed to another transfer",
            ));
        }

        write.open_table(EVENTS)?.insert(
            prepared.transfer_id.as_bytes().as_slice(),
            prepared.encoded_metadata.as_slice(),
        )?;
        write.open_table(SEMANTIC_ITEMS)?.insert(
            prepared.semantic_id.as_bytes().as_slice(),
            prepared.transfer_id.as_bytes().as_slice(),
        )?;
        write.open_table(ACCEPTED_DOTS)?.insert(
            dot_key.as_slice(),
            prepared.semantic_id.as_bytes().as_slice(),
        )?;
        write.open_table(ACCEPTED_EVENTS)?.insert(
            position_key.as_slice(),
            prepared.semantic_id.as_bytes().as_slice(),
        )?;

        update_high_water(
            write,
            prepared.header.stamp.dot.publisher,
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.header.stamp.dot.counter,
            sequence,
        )?;

        if let Some(operation) = operation {
            let numbered = admit_pending_event_operation_write(
                write,
                &prepared.mission_authority,
                operation,
                CommittedEventReceipt {
                    transfer_id: prepared.transfer_id,
                    semantic_id: prepared.semantic_id,
                    acceptance_marker: marker,
                },
                CommittedEventContent::Available,
                self.operation_limits,
                prepared.header.tombstone,
            )?;
            if let Some(result) = numbered {
                return Ok(PreparedEventStage::Commit(EventCommitResult::Numbered {
                    result,
                    inserted: true,
                }));
            }
        }
        Ok(PreparedEventStage::Commit(EventCommitResult::Retained(
            EventCommit {
                #[cfg(any(test, feature = "test-utils"))]
                transfer_id: prepared.transfer_id,
                #[cfg(any(test, feature = "test-utils"))]
                semantic_id: prepared.semantic_id,
                apply: ApplyOutcome::Inserted {
                    acceptance_marker: marker,
                },
                #[cfg(any(test, feature = "test-utils"))]
                operation_existing: false,
                #[cfg(any(test, feature = "test-utils"))]
                retirement: None,
            },
        )))
    }

    /// Commits one locally sealed State against its optimistic durable reservation.
    pub fn commit_reserved_state(
        &self,
        reservation: &StateReservation,
        state: &ContentVerifiedStateEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedState::from_verified(state, sealed)?;
        self.commit_prepared_state(
            &prepared,
            &reservation.control_policy,
            Some(reservation),
            None,
        )
        .map(|committed| committed.apply)
    }

    /// Commits one reserved State only while its exact captured policy remains current.
    pub fn commit_reserved_state_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &StateReservation,
        state: &ContentVerifiedStateEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        if policy != &reservation.control_policy {
            return Err(StoreError::ControlPolicyChanged);
        }
        let prepared = PreparedState::from_verified(state, sealed)?;
        self.commit_prepared_state(&prepared, policy, Some(reservation), None)
            .map(|committed| committed.apply)
    }

    /// Atomically commits one local State and its canonical application request intent.
    pub fn commit_reserved_state_once(
        &self,
        request: &StateOperationRequest<'_>,
        reservation: &StateReservation,
        state: &ContentVerifiedStateEnvelope,
        sealed: &[u8],
    ) -> Result<StateOnceOutcome, StoreError> {
        self.require_live()?;
        state
            .verify_exact_payload(request.payload)
            .map_err(|error| StoreError::StateVerification(error.to_string()))?;
        validate_state_publication_intent(request.intent, request.payload, state.header())?;
        let prepared = PreparedState::from_verified(state, sealed)?;
        let committed = self.commit_prepared_state(
            &prepared,
            &reservation.control_policy,
            Some(reservation),
            Some(PendingStateOperation {
                key: request.operation,
                intent_digest: request.intent.digest(),
            }),
        )?;
        Ok(state_once_outcome(committed))
    }

    /// Commits one idempotent local State request under an exact settled policy.
    pub fn commit_reserved_state_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &StateOperationRequest<'_>,
        reservation: &StateReservation,
        state: &ContentVerifiedStateEnvelope,
        sealed: &[u8],
    ) -> Result<StateOnceOutcome, StoreError> {
        self.require_live()?;
        if policy != &reservation.control_policy {
            return Err(StoreError::ControlPolicyChanged);
        }
        state
            .verify_exact_payload(request.payload)
            .map_err(|error| StoreError::StateVerification(error.to_string()))?;
        validate_state_publication_intent(request.intent, request.payload, state.header())?;
        let prepared = PreparedState::from_verified(state, sealed)?;
        let committed = self.commit_prepared_state(
            &prepared,
            policy,
            Some(reservation),
            Some(PendingStateOperation {
                key: request.operation,
                intent_digest: request.intent.digest(),
            }),
        )?;
        Ok(state_once_outcome(committed))
    }

    /// Resolves one idempotent State operation to its accepted durable version.
    ///
    /// This is a privileged structural lookup, not an exposure capability. The
    /// operation mapping grants no current authority, and callers must freshly
    /// source/content verify the returned exact bytes and enforce current policy
    /// before returning the State outside the trusted node boundary.
    pub fn state_for_operation(
        &self,
        operation: &StateOperationKey,
    ) -> Result<Option<StoredState>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let transfer = read
            .open_table(STATE_OPERATIONS)?
            .get(operation.as_bytes())?
            .map(|value| {
                decode_state_operation_record(value.value()).map(|record| record.transfer_id)
            })
            .transpose()?;
        transfer
            .map(|transfer| load_state_from_read(&read, transfer))
            .transpose()
            .map(Option::flatten)
    }

    /// Reads one exact source State by its transfer identity.
    pub fn get_state(
        &self,
        transfer_id: StateTransferId,
    ) -> Result<Option<StoredState>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        load_state_from_read(&read, transfer_id)
    }

    /// Returns all retained State transfer keys under one exact control policy.
    pub fn state_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<StateInventory, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let states = read.open_table(STATES)?;
        let mut ids = Vec::new();
        for row in states.iter()? {
            let (key, _) = row?;
            let id = parse_state_transfer_id("State inventory", key.value())?;
            load_state_from_read(&read, id)?.ok_or(StoreError::StateInvariant(
                "State inventory row is missing its exact representation",
            ))?;
            ids.push(id);
        }
        ids.sort_unstable();
        Ok(StateInventory(ids))
    }

    /// Returns the active State transfer keys eligible for a fresh network inventory.
    ///
    /// Retained rows from a revoked publisher or stale scope epoch remain available to
    /// stopped projection/history APIs, but they are omitted from sender discovery in
    /// the same settled-policy read snapshot.
    pub fn active_state_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<StateInventory, StoreError> {
        Ok(StateInventory(
            self.state_sender_inventory_with_policy(policy)?
                .into_iter()
                .map(|projection| projection.transfer_id())
                .collect(),
        ))
    }

    /// Returns one compact, active State sender snapshot without cloning sealed bytes.
    ///
    /// Revocation, numeric epoch activity, metadata/source pairing, aggregate
    /// bounds, and the exact control policy are evaluated in one read snapshot.
    /// The returned rows are discovery projections only; callers must join them
    /// to a freshly authenticated route-lineage cache and must reauthenticate
    /// exact bytes before an actual send.
    pub fn state_sender_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<Vec<StateSenderProjection>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        state_sender_inventory_read(&read, self.limits, true)
    }

    /// Returns every retained compact State row, including inactive history.
    ///
    /// This supports bounded startup/historical source proof and exact claim
    /// reconstruction. It does not make an inactive row sender-eligible.
    pub fn retained_state_sender_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<Vec<StateSenderProjection>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        state_sender_inventory_read(&read, self.limits, false)
    }

    /// Reads one compact State sender row under an exact settled policy.
    pub fn state_sender_projection_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        transfer_id: StateTransferId,
    ) -> Result<Option<StateSenderProjection>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let Some(projection) = state_sender_projection_read(&read, transfer_id)? else {
            return Ok(None);
        };
        if mutable_source_is_inactive_read(
            &read,
            projection.publisher(),
            projection.scope(),
            projection.key_epoch(),
        )? {
            return Ok(None);
        }
        Ok(Some(projection))
    }

    /// Reads one exact retained State source and its compact sender projection.
    ///
    /// Unlike [`Self::state_sender_projection_with_policy`], this includes
    /// inactive history. The source and projection come from one redb read
    /// snapshot so a runtime can atomically bind a just-committed exact row to
    /// its already authenticated route capability before a later control can
    /// replace same-epoch key material.
    pub fn retained_state_source_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        transfer_id: StateTransferId,
    ) -> Result<Option<(StoredState, StateSenderProjection)>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let Some(projection) = state_sender_projection_read(&read, transfer_id)? else {
            return Ok(None);
        };
        let state = load_state_from_read(&read, transfer_id)?.ok_or(StoreError::StateInvariant(
            "retained State projection is missing its exact source representation",
        ))?;
        Ok(Some((state, projection)))
    }

    /// Visits every retained State source once under one exact control snapshot.
    ///
    /// Inactive and historical rows are deliberately included so startup can
    /// prove their exact source bytes before the final verifier filters route
    /// lineage. The bulk metadata/source pairing preflight happens before the
    /// visitor receives at most one cloned source representation at a time.
    pub fn visit_retained_state_sources_with_policy<E, F>(
        &self,
        policy: &ControlPolicySnapshot,
        mut visitor: F,
    ) -> Result<usize, E>
    where
        E: From<StoreError>,
        F: FnMut(&StoredState, &StateSenderProjection) -> Result<(), E>,
    {
        let authority = self.require_bound_mission().map_err(E::from)?;
        let read = self
            .database
            .begin_read()
            .map_err(|error| E::from(StoreError::from(error)))?;
        require_control_policy_read(&read, authority, policy).map_err(E::from)?;
        let projections =
            state_sender_inventory_read(&read, self.limits, false).map_err(E::from)?;
        let visited = projections.len();
        for projection in projections {
            let state = load_state_from_read(&read, projection.transfer_id())
                .map_err(E::from)?
                .ok_or_else(|| {
                    E::from(StoreError::StateInvariant(
                        "retained State projection disappeared from its source snapshot",
                    ))
                })?;
            visitor(&state, &projection)?;
        }
        Ok(visited)
    }

    /// Accepts one remotely content-verified State under exact settled policy.
    ///
    /// Finite-TTL remote State is rejected because the selected network profile
    /// does not yet authenticate cumulative forwarding age.
    pub fn apply_verified_state_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        state: &ContentVerifiedStateEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        state
            .ensure_remote_acceptance_without_forwarding_age()
            .map_err(|error| StoreError::StateVerification(error.to_string()))?;
        let prepared = PreparedState::from_verified(state, sealed)?;
        self.commit_prepared_state(&prepared, policy, None, None)
            .map(|committed| committed.apply)
    }

    /// Resolves one semantic State identity to its retained exact representation.
    pub fn state_by_semantic_id(
        &self,
        semantic_id: StateSemanticId,
    ) -> Result<Option<StoredState>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let transfer = read
            .open_table(STATE_SEMANTIC_ITEMS)?
            .get(semantic_id.as_bytes().as_slice())?
            .map(|value| parse_state_transfer_id("State semantic item table", value.value()))
            .transpose()?;
        transfer
            .map(|transfer| load_state_from_read(&read, transfer))
            .transpose()
            .map(Option::flatten)
    }

    /// Prepares every retained version for one exact State key under settled policy.
    ///
    /// Returned metadata remains structural. The selected node must freshly
    /// source/content verify every candidate and then call
    /// [`Self::require_state_projection_plan_with_policy`] before exposure.
    pub fn prepare_state_projection_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        topic: &Topic,
        scope: &Scope,
        logical_key: &[u8],
    ) -> Result<StateProjectionPlan, StoreError> {
        let authority = self.require_bound_mission()?;
        validate_state_logical_key(logical_key)?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        state_projection_plan_read(&read, *policy, topic, scope, logical_key)
    }

    /// Rechecks exact policy and the complete freshly verified State projection set.
    pub fn require_state_projection_plan_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        plan: &StateProjectionPlan,
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        if policy != plan.control_policy() {
            return Err(StoreError::StateProjectionPlanChanged);
        }
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let current = state_projection_plan_read(
            &read,
            *policy,
            plan.topic(),
            plan.scope(),
            plan.logical_key(),
        )?;
        if current != *plan {
            return Err(StoreError::StateProjectionPlanChanged);
        }
        Ok(())
    }

    /// Returns structurally audited State counts from one read snapshot.
    pub fn state_stats(&self) -> Result<StateStoreStats, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let states = read.open_table(STATES)?;
        let state_bytes = read.open_table(STATE_BYTES)?;
        let markers = read.open_table(STATE_ACCEPTANCE_MARKERS)?;
        let operations = read.open_table(STATE_OPERATIONS)?;
        let metadata = read.open_table(METADATA)?;
        let mut total_sealed_bytes = 0u64;
        let mut last_acceptance_marker = 0u64;
        for row in states.iter()? {
            let (key, _) = row?;
            let bytes = state_bytes
                .get(key.value())?
                .ok_or(StoreError::StateInvariant(
                    "State stats row is missing exact source bytes",
                ))?;
            total_sealed_bytes = total_sealed_bytes
                .checked_add(
                    u64::try_from(bytes.value().len())
                        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
                )
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            let marker = markers.get(key.value())?.map(|value| value.value()).ok_or(
                StoreError::StateInvariant("State stats row is missing its acceptance marker"),
            )?;
            last_acceptance_marker = last_acceptance_marker.max(marker);
        }
        let mut operation_bytes = 0u64;
        for row in operations.iter()? {
            let (key, value) = row?;
            StateOperationKey::new(key.value().to_vec())?;
            decode_state_operation_record(value.value())?;
            operation_bytes = operation_bytes
                .checked_add(
                    key.value()
                        .len()
                        .checked_add(value.value().len())
                        .and_then(|length| u64::try_from(length).ok())
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?,
                )
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        }
        let stats = StateStoreStats {
            states: states.len()?,
            acceptance_markers: markers.len()?,
            total_sealed_bytes,
            last_acceptance_marker,
            operations: operations.len()?,
            operation_bytes,
        };
        for (field, durable, reconstructed) in [
            (
                STATE_ITEM_COUNT,
                metadata
                    .get(STATE_ITEM_COUNT)?
                    .map_or(0, |value| value.value()),
                stats.states,
            ),
            (
                STATE_TOTAL_BYTES,
                metadata
                    .get(STATE_TOTAL_BYTES)?
                    .map_or(0, |value| value.value()),
                stats.total_sealed_bytes,
            ),
            (
                LAST_STATE_ACCEPTANCE_MARKER,
                metadata
                    .get(LAST_STATE_ACCEPTANCE_MARKER)?
                    .map_or(0, |value| value.value()),
                stats.last_acceptance_marker,
            ),
            (
                STATE_OPERATION_COUNT,
                metadata
                    .get(STATE_OPERATION_COUNT)?
                    .map_or(0, |value| value.value()),
                stats.operations,
            ),
            (
                STATE_OPERATION_TOTAL_BYTES,
                metadata
                    .get(STATE_OPERATION_TOTAL_BYTES)?
                    .map_or(0, |value| value.value()),
                stats.operation_bytes,
            ),
        ] {
            if durable != reconstructed {
                return Err(StoreError::AccountingMismatch {
                    field,
                    durable,
                    reconstructed,
                });
            }
        }
        Ok(stats)
    }

    fn commit_prepared_state(
        &self,
        prepared: &PreparedState,
        policy: &ControlPolicySnapshot,
        reservation: Option<&StateReservation>,
        operation: Option<PendingStateOperation<'_>>,
    ) -> Result<StateCommit, StoreError> {
        self.require_mission_authority(prepared.mission_authority)?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        enforce_state_policy_write(&write, prepared.mission_authority, policy, &prepared.header)?;

        if write
            .open_table(EVENTS)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(ROUTE_CACHE)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(CONTROL_RECORDS)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(RECORDS)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(blob::BLOB_PUBLICATIONS)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *prepared.transfer_id.as_bytes(),
            });
        }

        // Authority, settled policy, revocation, and key epoch are checked above.
        // Only then may an operation mapping resolve a durable result.
        if let Some(operation) = operation {
            let existing = write
                .open_table(STATE_OPERATIONS)?
                .get(operation.key.as_bytes())?
                .map(|value| decode_state_operation_record(value.value()))
                .transpose()?;
            if let Some(existing) = existing {
                if existing.intent_digest != operation.intent_digest {
                    return Err(StoreError::StateOperationConflict);
                }
                let state = load_state_from_write(&write, existing.transfer_id)?.ok_or(
                    StoreError::StateInvariant(
                        "State operation points to a missing semantic version",
                    ),
                )?;
                return Ok(StateCommit {
                    apply: ApplyOutcome::Duplicate {
                        acceptance_marker: state.acceptance_marker,
                    },
                    state,
                    operation_existing: true,
                });
            }
        }

        if let Some(reservation) = reservation {
            if policy != &reservation.control_policy {
                return Err(StoreError::ControlPolicyChanged);
            }
            validate_state_reservation(reservation, prepared)?;
        }

        if write
            .open_table(SEMANTIC_ITEMS)?
            .get(prepared.semantic_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(RECORD_SEMANTIC_ITEMS)?
                .get(prepared.semantic_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(blob::BLOB_SEMANTIC_ITEMS)?
                .get(prepared.semantic_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *prepared.semantic_id.as_bytes(),
            });
        }
        if custody::retired_route_semantic_exists_write(&write, prepared.semantic_id.as_bytes())? {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *prepared.semantic_id.as_bytes(),
            });
        }
        for row in write.open_table(ROUTE_CACHE_CLAIMS)?.iter()? {
            let (_, claim) = row?;
            if decode_event_metadata(claim.value())?.semantic_id.as_bytes()
                == prepared.semantic_id.as_bytes()
            {
                return Err(StoreError::SemanticNamespaceCollision {
                    semantic_id: *prepared.semantic_id.as_bytes(),
                });
            }
        }
        let accepted_representation = write
            .open_table(STATE_SEMANTIC_ITEMS)?
            .get(prepared.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_state_transfer_id("State semantic item table", value.value()))
            .transpose()?;
        if let Some(accepted) = accepted_representation {
            if accepted != prepared.transfer_id {
                return Err(StoreError::StateRepresentationConflict {
                    semantic_id: prepared.semantic_id,
                    accepted_envelope_id: accepted,
                    received_envelope_id: prepared.transfer_id,
                });
            }
            let state =
                load_state_from_write(&write, accepted)?.ok_or(StoreError::StateInvariant(
                    "State semantic item index points to a missing representation",
                ))?;
            if state.semantic_id != prepared.semantic_id
                || state.header != prepared.header
                || state.sealed != prepared.sealed
            {
                return Err(StoreError::StateInvariant(
                    "accepted State representation differs from exact replay",
                ));
            }
            if let Some(operation) = operation {
                let encoded = encode_state_operation_record(StateOperationRecord {
                    transfer_id: prepared.transfer_id,
                    intent_digest: operation.intent_digest,
                });
                admit_state_operation(&write, self.limits, operation.key, encoded.len())?;
                write
                    .open_table(STATE_OPERATIONS)?
                    .insert(operation.key.as_bytes(), encoded.as_slice())?;
            }
            write.commit()?;
            return Ok(StateCommit {
                apply: ApplyOutcome::Duplicate {
                    acceptance_marker: state.acceptance_marker,
                },
                state,
                operation_existing: false,
            });
        }

        if let Some(reservation) = reservation {
            let current_counter = write
                .open_table(PUBLISHER_HIGH_WATER)?
                .get(reservation.publisher.as_slice())?
                .map_or(0, |value| value.value());
            if current_counter != reservation.previous_counter {
                return Err(StoreError::StateReservationChanged);
            }
        }

        let dot_key = accepted_dot_key(prepared.header.stamp.dot);
        if let Some(accepted) = write
            .open_table(ACCEPTED_DOTS)?
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
        {
            if accepted != *prepared.semantic_id.as_bytes() {
                return Err(StoreError::CausalEquivocation {
                    publisher: prepared.header.stamp.dot.publisher,
                    counter: prepared.header.stamp.dot.counter,
                });
            }
            return Err(StoreError::StateInvariant(
                "accepted dot is missing its State semantic item index",
            ));
        }

        ensure_frontier_capacity(
            &write,
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.header.stamp.dot.publisher,
            SemanticDataClass::State,
        )?;
        if write
            .open_table(STATES)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(STATE_BYTES)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(STATE_ACCEPTANCE_MARKERS)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::StateInvariant(
                "State exact namespace contains an unindexed partial representation",
            ));
        }

        let group_prefix = state_group_prefix(
            &prepared.header.topic,
            &prepared.header.scope,
            &prepared.header.logical_key,
        )?;
        let group_versions = write.open_table(STATE_GROUP_VERSIONS)?;
        let mut version_count = 0usize;
        for row in group_versions.iter()? {
            let (key, _) = row?;
            if key.value().starts_with(&group_prefix) {
                version_count = version_count
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?;
                if version_count >= MAX_STATE_VERSIONS_PER_KEY {
                    return Err(StoreError::StateProjectionLimitExceeded {
                        current: version_count,
                        limit: MAX_STATE_VERSIONS_PER_KEY,
                    });
                }
            }
        }
        drop(group_versions);

        let incoming = u64::try_from(prepared.sealed.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let marker = {
            let mut metadata = write.open_table(METADATA)?;
            require_mutable_class_capacity(
                &metadata,
                self.limits,
                STATE_ITEM_COUNT,
                STATE_TOTAL_BYTES,
                incoming,
            )?;
            require_ordinary_aggregate_capacity(&write, &metadata, self.limits, 1, incoming)?;
            let state_items = metadata
                .get(STATE_ITEM_COUNT)?
                .map_or(0, |value| value.value());
            let state_bytes = metadata
                .get(STATE_TOTAL_BYTES)?
                .map_or(0, |value| value.value());
            let next_state_items = state_items
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            let next_state_bytes = state_bytes
                .checked_add(incoming)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            let previous_marker = metadata
                .get(LAST_STATE_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value());
            let marker = previous_marker
                .checked_add(1)
                .ok_or(StoreError::AcceptanceMarkerExhausted)?;
            metadata.insert(STATE_ITEM_COUNT, next_state_items)?;
            metadata.insert(STATE_TOTAL_BYTES, next_state_bytes)?;
            metadata.insert(LAST_STATE_ACCEPTANCE_MARKER, marker)?;
            marker
        };

        write.open_table(STATE_BYTES)?.insert(
            prepared.transfer_id.as_bytes().as_slice(),
            prepared.sealed.as_slice(),
        )?;
        write
            .open_table(STATE_ACCEPTANCE_MARKERS)?
            .insert(prepared.transfer_id.as_bytes().as_slice(), marker)?;
        if write
            .open_table(STATE_ACCEPTANCE_ORDER)?
            .insert(marker, prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
        {
            return Err(StoreError::StateInvariant(
                "State acceptance marker is already indexed to another transfer",
            ));
        }
        write.open_table(STATES)?.insert(
            prepared.transfer_id.as_bytes().as_slice(),
            prepared.encoded_metadata.as_slice(),
        )?;
        write.open_table(STATE_SEMANTIC_ITEMS)?.insert(
            prepared.semantic_id.as_bytes().as_slice(),
            prepared.transfer_id.as_bytes().as_slice(),
        )?;
        let group_key = state_group_version_key(
            &prepared.header.topic,
            &prepared.header.scope,
            &prepared.header.logical_key,
            prepared.semantic_id,
        )?;
        write.open_table(STATE_GROUP_VERSIONS)?.insert(
            group_key.as_slice(),
            prepared.transfer_id.as_bytes().as_slice(),
        )?;
        write.open_table(ACCEPTED_DOTS)?.insert(
            dot_key.as_slice(),
            prepared.semantic_id.as_bytes().as_slice(),
        )?;
        update_causal_high_water(
            &write,
            prepared.header.stamp.dot.publisher,
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.header.stamp.dot.counter,
        )?;
        if let Some(operation) = operation {
            let encoded = encode_state_operation_record(StateOperationRecord {
                transfer_id: prepared.transfer_id,
                intent_digest: operation.intent_digest,
            });
            admit_state_operation(&write, self.limits, operation.key, encoded.len())?;
            write
                .open_table(STATE_OPERATIONS)?
                .insert(operation.key.as_bytes(), encoded.as_slice())?;
        }
        write.commit()?;

        Ok(StateCommit {
            state: StoredState {
                transfer_id: prepared.transfer_id,
                semantic_id: prepared.semantic_id,
                header: prepared.header.clone(),
                sealed: prepared.sealed.clone(),
                acceptance_marker: marker,
            },
            apply: ApplyOutcome::Inserted {
                acceptance_marker: marker,
            },
            operation_existing: false,
        })
    }

    /// Commits one locally sealed Record against its optimistic durable reservation.
    pub fn commit_reserved_record(
        &self,
        reservation: &RecordReservation,
        record: &ContentVerifiedRecordEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedRecord::from_verified(record, sealed)?;
        self.commit_prepared_record(
            &prepared,
            reservation.control_policy(),
            Some(reservation),
            None,
            None,
        )
        .map(|committed| committed.apply)
    }

    /// Commits one reserved Record only while its captured policy remains current.
    pub fn commit_reserved_record_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &RecordReservation,
        record: &ContentVerifiedRecordEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        if policy != reservation.control_policy() {
            return Err(StoreError::ControlPolicyChanged);
        }
        let prepared = PreparedRecord::from_verified(record, sealed)?;
        self.commit_prepared_record(&prepared, policy, Some(reservation), None, None)
            .map(|committed| committed.apply)
    }

    /// Atomically commits one local Record and its canonical request intent.
    pub fn commit_reserved_record_once(
        &self,
        request: &RecordOperationRequest<'_>,
        reservation: &RecordReservation,
        record: &ContentVerifiedRecordEnvelope,
        sealed: &[u8],
    ) -> Result<RecordOnceOutcome, StoreError> {
        self.require_live()?;
        record
            .verify_exact_payload(request.payload())
            .map_err(|error| StoreError::RecordVerification(error.to_string()))?;
        validate_record_publication_intent(request.intent(), request.payload(), record.header())?;
        let prepared = PreparedRecord::from_verified(record, sealed)?;
        let committed = self.commit_prepared_record(
            &prepared,
            reservation.control_policy(),
            Some(reservation),
            Some(PendingRecordOperation {
                key: request.operation(),
                intent_digest: request.intent().digest(),
            }),
            None,
        )?;
        Ok(record_once_outcome(committed))
    }

    /// Commits one idempotent local Record request under exact settled policy.
    pub fn commit_reserved_record_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &RecordOperationRequest<'_>,
        reservation: &RecordReservation,
        record: &ContentVerifiedRecordEnvelope,
        sealed: &[u8],
    ) -> Result<RecordOnceOutcome, StoreError> {
        self.require_live()?;
        if policy != reservation.control_policy() {
            return Err(StoreError::ControlPolicyChanged);
        }
        record
            .verify_exact_payload(request.payload())
            .map_err(|error| StoreError::RecordVerification(error.to_string()))?;
        validate_record_publication_intent(request.intent(), request.payload(), record.header())?;
        let prepared = PreparedRecord::from_verified(record, sealed)?;
        let committed = self.commit_prepared_record(
            &prepared,
            policy,
            Some(reservation),
            Some(PendingRecordOperation {
                key: request.operation(),
                intent_digest: request.intent().digest(),
            }),
            None,
        )?;
        Ok(record_once_outcome(committed))
    }

    /// Commits an explicit resolution only against the exact freshly verified head plan.
    ///
    /// A successful resolution is an ordinary signed Record revision. No merge
    /// callback or policy code is registered or executed by replicated ingest.
    pub fn commit_reserved_record_resolution_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &RecordResolutionRequest<'_>,
        reservation: &RecordReservation,
        record: &ContentVerifiedRecordEnvelope,
        sealed: &[u8],
    ) -> Result<RecordOnceOutcome, StoreError> {
        self.require_live()?;
        if policy != reservation.control_policy() {
            return Err(StoreError::ControlPolicyChanged);
        }
        let publication = request.publication();
        record
            .verify_exact_payload(publication.payload())
            .map_err(|error| StoreError::RecordVerification(error.to_string()))?;
        validate_record_publication_intent(
            publication.intent(),
            publication.payload(),
            record.header(),
        )?;
        let prepared = PreparedRecord::from_verified(record, sealed)?;
        let committed = self.commit_prepared_record(
            &prepared,
            policy,
            Some(reservation),
            Some(PendingRecordOperation {
                key: publication.operation(),
                intent_digest: request.operation_digest()?,
            }),
            Some(request.plan()),
        )?;
        Ok(record_once_outcome(committed))
    }

    /// Resolves one privileged idempotent Record operation to its durable revision.
    pub fn record_for_operation(
        &self,
        operation: &RecordOperationKey,
    ) -> Result<Option<StoredRecord>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let transfer = read
            .open_table(RECORD_OPERATIONS)?
            .get(operation.as_bytes())?
            .map(|value| {
                decode_record_operation_record(value.value()).map(|record| record.transfer_id)
            })
            .transpose()?;
        transfer
            .map(|transfer| load_record_from_read(&read, transfer))
            .transpose()
            .map(Option::flatten)
    }

    /// Reads one exact source Record by transfer identity.
    pub fn get_record(
        &self,
        transfer_id: RecordTransferId,
    ) -> Result<Option<StoredRecord>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        load_record_from_read(&read, transfer_id)
    }

    /// Returns all retained Record transfer keys under one exact control policy.
    pub fn record_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<RecordInventory, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let records = read.open_table(RECORDS)?;
        let mut ids = Vec::new();
        for row in records.iter()? {
            let (key, _) = row?;
            let id = parse_record_transfer_id("Record inventory", key.value())?;
            load_record_from_read(&read, id)?.ok_or(StoreError::RecordInvariant(
                "Record inventory row is missing its exact representation",
            ))?;
            ids.push(id);
        }
        ids.sort_unstable();
        Ok(RecordInventory(ids))
    }

    /// Returns the active Record transfer keys eligible for a fresh network inventory.
    ///
    /// Retained rows from a revoked publisher or stale scope epoch remain available to
    /// stopped conflict/history APIs, but they are omitted from sender discovery in the
    /// same settled-policy read snapshot.
    pub fn active_record_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<RecordInventory, StoreError> {
        Ok(RecordInventory(
            self.record_sender_inventory_with_policy(policy)?
                .into_iter()
                .map(|projection| projection.transfer_id())
                .collect(),
        ))
    }

    /// Returns one compact, active Record sender snapshot without cloning sealed bytes.
    pub fn record_sender_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<Vec<RecordSenderProjection>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        record_sender_inventory_read(&read, self.limits, true)
    }

    /// Returns every retained compact Record row, including inactive history.
    ///
    /// This supports bounded startup/historical source proof and exact claim
    /// reconstruction. It does not make an inactive row sender-eligible.
    pub fn retained_record_sender_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<Vec<RecordSenderProjection>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        record_sender_inventory_read(&read, self.limits, false)
    }

    /// Reads one compact Record sender row under an exact settled policy.
    pub fn record_sender_projection_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        transfer_id: RecordTransferId,
    ) -> Result<Option<RecordSenderProjection>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let Some(projection) = record_sender_projection_read(&read, transfer_id)? else {
            return Ok(None);
        };
        if mutable_source_is_inactive_read(
            &read,
            projection.publisher(),
            projection.scope(),
            projection.key_epoch(),
        )? {
            return Ok(None);
        }
        Ok(Some(projection))
    }

    /// Reads one exact retained Record source and its compact sender projection.
    ///
    /// Inactive history is included and both values are cloned from one redb
    /// read snapshot. This is the admission-time seam for preserving an exact
    /// authenticated route lineage across a later same-epoch replacement.
    pub fn retained_record_source_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        transfer_id: RecordTransferId,
    ) -> Result<Option<(StoredRecord, RecordSenderProjection)>, StoreError> {
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let Some(projection) = record_sender_projection_read(&read, transfer_id)? else {
            return Ok(None);
        };
        let record =
            load_record_from_read(&read, transfer_id)?.ok_or(StoreError::RecordInvariant(
                "retained Record projection is missing its exact source representation",
            ))?;
        Ok(Some((record, projection)))
    }

    /// Visits every retained Record source once under one exact control snapshot.
    pub fn visit_retained_record_sources_with_policy<E, F>(
        &self,
        policy: &ControlPolicySnapshot,
        mut visitor: F,
    ) -> Result<usize, E>
    where
        E: From<StoreError>,
        F: FnMut(&StoredRecord, &RecordSenderProjection) -> Result<(), E>,
    {
        let authority = self.require_bound_mission().map_err(E::from)?;
        let read = self
            .database
            .begin_read()
            .map_err(|error| E::from(StoreError::from(error)))?;
        require_control_policy_read(&read, authority, policy).map_err(E::from)?;
        let projections =
            record_sender_inventory_read(&read, self.limits, false).map_err(E::from)?;
        let visited = projections.len();
        for projection in projections {
            let record = load_record_from_read(&read, projection.transfer_id())
                .map_err(E::from)?
                .ok_or_else(|| {
                    E::from(StoreError::RecordInvariant(
                        "retained Record projection disappeared from its source snapshot",
                    ))
                })?;
            visitor(&record, &projection)?;
        }
        Ok(visited)
    }

    /// Accepts one remotely content-verified Record under exact settled policy.
    ///
    /// Replicated ingest stores the authenticated revision and recomputes the
    /// DAG projection only; it never invokes application merge code.
    pub fn apply_verified_record_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        record: &ContentVerifiedRecordEnvelope,
        sealed: &[u8],
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let prepared = PreparedRecord::from_verified(record, sealed)?;
        self.commit_prepared_record(&prepared, policy, None, None, None)
            .map(|committed| committed.apply)
    }

    /// Resolves one Record semantic identity to its exact retained representation.
    pub fn record_by_semantic_id(
        &self,
        semantic_id: RecordSemanticId,
    ) -> Result<Option<StoredRecord>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let transfer = read
            .open_table(RECORD_SEMANTIC_ITEMS)?
            .get(semantic_id.as_bytes().as_slice())?
            .map(|value| parse_record_transfer_id("Record semantic item table", value.value()))
            .transpose()?;
        transfer
            .map(|transfer| load_record_from_read(&read, transfer))
            .transpose()
            .map(Option::flatten)
    }

    /// Prepares every retained revision for one exact Record key under settled policy.
    pub fn prepare_record_projection_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        topic: &Topic,
        scope: &Scope,
        logical_key: &[u8],
    ) -> Result<RecordProjectionPlan, StoreError> {
        let authority = self.require_bound_mission()?;
        validate_record_logical_key(logical_key)?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        record_projection_plan_read(&read, *policy, topic, scope, logical_key)
    }

    /// Rechecks exact policy and the complete freshly verified Record projection set.
    pub fn require_record_projection_plan_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        plan: &RecordProjectionPlan,
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        if policy != plan.control_policy() {
            return Err(StoreError::RecordProjectionPlanChanged);
        }
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let current = record_projection_plan_read(
            &read,
            *policy,
            plan.topic(),
            plan.scope(),
            plan.logical_key(),
        )?;
        if current != *plan {
            return Err(StoreError::RecordProjectionPlanChanged);
        }
        Ok(())
    }

    /// Returns structurally audited Record counts from one read snapshot.
    pub fn record_stats(&self) -> Result<RecordStoreStats, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        record_stats_read(&read)
    }

    fn commit_prepared_record(
        &self,
        prepared: &PreparedRecord,
        policy: &ControlPolicySnapshot,
        reservation: Option<&RecordReservation>,
        operation: Option<PendingRecordOperation<'_>>,
        resolution: Option<&RecordProjectionPlan>,
    ) -> Result<RecordCommit, StoreError> {
        self.require_mission_authority(prepared.mission_authority)?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        enforce_record_policy_write(&write, prepared.mission_authority, policy, &prepared.header)?;

        for table in [
            EVENTS,
            STATE_BYTES,
            ROUTE_CACHE,
            CONTROL_BYTES,
            blob::BLOB_PUBLICATIONS,
        ] {
            if write
                .open_table(table)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            {
                return Err(StoreError::TransferNamespaceCollision {
                    transfer_id: *prepared.transfer_id.as_bytes(),
                });
            }
        }

        // Policy/revocation/active epoch are enforced before an operation replay resolves.
        if let Some(operation) = operation {
            let existing = write
                .open_table(RECORD_OPERATIONS)?
                .get(operation.key.as_bytes())?
                .map(|value| decode_record_operation_record(value.value()))
                .transpose()?;
            if let Some(existing) = existing {
                if existing.intent_digest != operation.intent_digest {
                    return Err(StoreError::RecordOperationConflict);
                }
                let record = load_record_from_write(&write, existing.transfer_id)?.ok_or(
                    StoreError::RecordInvariant(
                        "Record operation points to a missing semantic revision",
                    ),
                )?;
                return Ok(RecordCommit {
                    apply: ApplyOutcome::Duplicate {
                        acceptance_marker: record.acceptance_marker,
                    },
                    record,
                    operation_existing: true,
                });
            }
        }

        if let Some(reservation) = reservation {
            if policy != reservation.control_policy() {
                return Err(StoreError::ControlPolicyChanged);
            }
            validate_record_reservation(reservation, prepared)?;
        }
        let current = record_projection_plan_write(
            &write,
            *policy,
            &prepared.header.topic,
            &prepared.header.scope,
            &prepared.header.logical_key,
        )?;
        let heads = current.heads().collect::<Vec<_>>();
        match (reservation, resolution) {
            (Some(_), Some(expected)) => {
                if expected.control_policy() != policy
                    || current != *expected
                    || heads.len() < 2
                    || heads.iter().any(|head| {
                        !prepared
                            .header
                            .stamp
                            .context
                            .observes(head.record().header.stamp.dot)
                    })
                {
                    return Err(StoreError::RecordProjectionPlanChanged);
                }
            }
            (Some(_), None) => {
                let observed_heads = heads
                    .iter()
                    .filter(|head| {
                        prepared
                            .header
                            .stamp
                            .context
                            .observes(head.record().header.stamp.dot)
                    })
                    .count();
                if observed_heads >= 2 {
                    return Err(StoreError::RecordConflictRequiresResolution);
                }
            }
            // A replicated revision is already a source-authenticated immutable
            // fact. Ingest retains it and recomputes structural heads; it does
            // not execute or attempt to reconstruct the publisher's local merge
            // callback/intent guard.
            (None, None) => {}
            (None, Some(_)) => {
                return Err(StoreError::RecordProjectionPlanChanged);
            }
        }

        if write
            .open_table(SEMANTIC_ITEMS)?
            .get(prepared.semantic_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(STATE_SEMANTIC_ITEMS)?
                .get(prepared.semantic_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(blob::BLOB_SEMANTIC_ITEMS)?
                .get(prepared.semantic_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *prepared.semantic_id.as_bytes(),
            });
        }
        if custody::retired_route_semantic_exists_write(&write, prepared.semantic_id.as_bytes())? {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *prepared.semantic_id.as_bytes(),
            });
        }
        for row in write.open_table(ROUTE_CACHE_CLAIMS)?.iter()? {
            let (_, claim) = row?;
            if decode_event_metadata(claim.value())?.semantic_id.as_bytes()
                == prepared.semantic_id.as_bytes()
            {
                return Err(StoreError::SemanticNamespaceCollision {
                    semantic_id: *prepared.semantic_id.as_bytes(),
                });
            }
        }
        let accepted_representation = write
            .open_table(RECORD_SEMANTIC_ITEMS)?
            .get(prepared.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_record_transfer_id("Record semantic item table", value.value()))
            .transpose()?;
        if let Some(accepted) = accepted_representation {
            if accepted != prepared.transfer_id {
                return Err(StoreError::RecordRepresentationConflict {
                    semantic_id: prepared.semantic_id,
                    accepted_envelope_id: accepted,
                    received_envelope_id: prepared.transfer_id,
                });
            }
            let record =
                load_record_from_write(&write, accepted)?.ok_or(StoreError::RecordInvariant(
                    "Record semantic item index points to a missing representation",
                ))?;
            if record.semantic_id != prepared.semantic_id
                || record.header != prepared.header
                || record.sealed != prepared.sealed
            {
                return Err(StoreError::RecordInvariant(
                    "accepted Record representation differs from exact replay",
                ));
            }
            if let Some(operation) = operation {
                let encoded = encode_record_operation_record(RecordOperationRecord {
                    transfer_id: prepared.transfer_id,
                    intent_digest: operation.intent_digest,
                });
                admit_record_operation(&write, self.limits, operation.key, encoded.len())?;
                write
                    .open_table(RECORD_OPERATIONS)?
                    .insert(operation.key.as_bytes(), encoded.as_slice())?;
            }
            write.commit()?;
            return Ok(RecordCommit {
                apply: ApplyOutcome::Duplicate {
                    acceptance_marker: record.acceptance_marker,
                },
                record,
                operation_existing: false,
            });
        }

        if let Some(reservation) = reservation {
            let current_counter = write
                .open_table(PUBLISHER_HIGH_WATER)?
                .get(reservation.publisher.as_slice())?
                .map_or(0, |value| value.value());
            if current_counter != reservation.previous_counter {
                return Err(StoreError::RecordReservationChanged);
            }
        }
        let dot_key = accepted_dot_key(prepared.header.stamp.dot);
        if let Some(accepted) = write
            .open_table(ACCEPTED_DOTS)?
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
        {
            if accepted != *prepared.semantic_id.as_bytes() {
                return Err(StoreError::CausalEquivocation {
                    publisher: prepared.header.stamp.dot.publisher,
                    counter: prepared.header.stamp.dot.counter,
                });
            }
            return Err(StoreError::RecordInvariant(
                "accepted dot is missing its Record semantic item index",
            ));
        }
        ensure_frontier_capacity(
            &write,
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.header.stamp.dot.publisher,
            SemanticDataClass::Record,
        )?;
        if write
            .open_table(RECORDS)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(RECORD_BYTES)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(RECORD_ACCEPTANCE_MARKERS)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(StoreError::RecordInvariant(
                "Record exact namespace contains an unindexed partial representation",
            ));
        }
        let group_prefix = record_group_prefix(
            &prepared.header.topic,
            &prepared.header.scope,
            &prepared.header.logical_key,
        )?;
        let group_versions = write.open_table(RECORD_GROUP_VERSIONS)?;
        let mut version_count = 0usize;
        for row in group_versions.iter()? {
            let (key, _) = row?;
            if key.value().starts_with(&group_prefix) {
                version_count = version_count
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?;
                if version_count >= MAX_RECORD_VERSIONS_PER_KEY {
                    return Err(StoreError::RecordProjectionLimitExceeded {
                        current: version_count,
                        limit: MAX_RECORD_VERSIONS_PER_KEY,
                    });
                }
            }
        }
        drop(group_versions);

        let incoming = u64::try_from(prepared.sealed.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let marker = {
            let mut metadata = write.open_table(METADATA)?;
            require_mutable_class_capacity(
                &metadata,
                self.limits,
                RECORD_ITEM_COUNT,
                RECORD_TOTAL_BYTES,
                incoming,
            )?;
            require_ordinary_aggregate_capacity(&write, &metadata, self.limits, 1, incoming)?;
            let item_count = metadata
                .get(RECORD_ITEM_COUNT)?
                .map_or(0, |value| value.value());
            let total_bytes = metadata
                .get(RECORD_TOTAL_BYTES)?
                .map_or(0, |value| value.value());
            let next_count = item_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            let next_bytes = total_bytes
                .checked_add(incoming)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            let previous_marker = metadata
                .get(LAST_RECORD_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value());
            let marker = previous_marker
                .checked_add(1)
                .ok_or(StoreError::AcceptanceMarkerExhausted)?;
            metadata.insert(RECORD_ITEM_COUNT, next_count)?;
            metadata.insert(RECORD_TOTAL_BYTES, next_bytes)?;
            metadata.insert(LAST_RECORD_ACCEPTANCE_MARKER, marker)?;
            marker
        };
        write.open_table(RECORD_BYTES)?.insert(
            prepared.transfer_id.as_bytes().as_slice(),
            prepared.sealed.as_slice(),
        )?;
        write
            .open_table(RECORD_ACCEPTANCE_MARKERS)?
            .insert(prepared.transfer_id.as_bytes().as_slice(), marker)?;
        if write
            .open_table(RECORD_ACCEPTANCE_ORDER)?
            .insert(marker, prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
        {
            return Err(StoreError::RecordInvariant(
                "Record acceptance marker is already indexed to another transfer",
            ));
        }
        write.open_table(RECORDS)?.insert(
            prepared.transfer_id.as_bytes().as_slice(),
            prepared.encoded_metadata.as_slice(),
        )?;
        write.open_table(RECORD_SEMANTIC_ITEMS)?.insert(
            prepared.semantic_id.as_bytes().as_slice(),
            prepared.transfer_id.as_bytes().as_slice(),
        )?;
        let group_key = record_group_version_key(
            &prepared.header.topic,
            &prepared.header.scope,
            &prepared.header.logical_key,
            prepared.semantic_id,
        )?;
        write.open_table(RECORD_GROUP_VERSIONS)?.insert(
            group_key.as_slice(),
            prepared.transfer_id.as_bytes().as_slice(),
        )?;
        write.open_table(ACCEPTED_DOTS)?.insert(
            dot_key.as_slice(),
            prepared.semantic_id.as_bytes().as_slice(),
        )?;
        update_causal_high_water(
            &write,
            prepared.header.stamp.dot.publisher,
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.header.stamp.dot.counter,
        )?;
        if let Some(operation) = operation {
            let encoded = encode_record_operation_record(RecordOperationRecord {
                transfer_id: prepared.transfer_id,
                intent_digest: operation.intent_digest,
            });
            admit_record_operation(&write, self.limits, operation.key, encoded.len())?;
            write
                .open_table(RECORD_OPERATIONS)?
                .insert(operation.key.as_bytes(), encoded.as_slice())?;
        }
        write.commit()?;
        Ok(RecordCommit {
            record: StoredRecord {
                transfer_id: prepared.transfer_id,
                semantic_id: prepared.semantic_id,
                header: prepared.header.clone(),
                sealed: prepared.sealed.clone(),
                acceptance_marker: marker,
            },
            apply: ApplyOutcome::Inserted {
                acceptance_marker: marker,
            },
            operation_existing: false,
        })
    }

    /// Reads the exact opaque bytes for an accepted item.
    ///
    /// A half-present item/acceptance-marker pair is reported as an invariant failure rather
    /// than being delivered silently.
    pub fn get(&self, id: ItemId) -> Result<Option<Vec<u8>>, StoreError> {
        self.require_live()?;
        let read = self.database.begin_read()?;
        let items = read.open_table(ITEMS)?;
        let acceptance_markers = read.open_table(ACCEPTANCE_MARKERS)?;
        let bytes = items
            .get(id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let marker = acceptance_markers
            .get(id.as_bytes().as_slice())?
            .map(|value| value.value());

        match (bytes, marker) {
            (Some(bytes), Some(_)) => Ok(Some(bytes)),
            (None, None) => Ok(None),
            (Some(_), None) => Err(StoreError::MissingAcceptanceMarker { id }),
            (None, Some(_)) => Err(StoreError::OrphanedAcceptanceMarker { id }),
        }
    }

    /// Returns whether an item and its paired acceptance marker are present.
    pub fn contains(&self, id: ItemId) -> Result<bool, StoreError> {
        self.get(id).map(|bytes| bytes.is_some())
    }

    /// Returns the durable acceptance marker paired with an item.
    pub fn acceptance_marker(&self, id: ItemId) -> Result<Option<u64>, StoreError> {
        self.require_live()?;
        let read = self.database.begin_read()?;
        let items = read.open_table(ITEMS)?;
        let acceptance_markers = read.open_table(ACCEPTANCE_MARKERS)?;
        let item_exists = items.get(id.as_bytes().as_slice())?.is_some();
        let marker = acceptance_markers
            .get(id.as_bytes().as_slice())?
            .map(|value| value.value());

        match (item_exists, marker) {
            (true, Some(marker)) => Ok(Some(marker)),
            (false, None) => Ok(None),
            (true, None) => Err(StoreError::MissingAcceptanceMarker { id }),
            (false, Some(_)) => Err(StoreError::OrphanedAcceptanceMarker { id }),
        }
    }

    /// Returns the canonical complete-ID inventory after auditing every item/acceptance-marker pair.
    pub fn inventory(&self) -> Result<InventorySnapshot, StoreError> {
        self.require_live()?;
        let read = self.database.begin_read()?;
        let items = read.open_table(ITEMS)?;
        let acceptance_markers = read.open_table(ACCEPTANCE_MARKERS)?;
        let mut ids = Vec::new();

        for row in items.iter()? {
            let (key, _) = row?;
            let id = parse_id("item table", key.value())?;
            if acceptance_markers.get(key.value())?.is_none() {
                return Err(StoreError::MissingAcceptanceMarker { id });
            }
            ids.push(id);
        }

        for row in acceptance_markers.iter()? {
            let (key, _) = row?;
            let id = parse_id("acceptance-marker table", key.value())?;
            if items.get(key.value())?.is_none() {
                return Err(StoreError::OrphanedAcceptanceMarker { id });
            }
        }

        Ok(InventorySnapshot::new(ids))
    }

    /// Returns consistent item, acceptance-marker, byte, and last-marker counts from one read snapshot.
    pub fn stats(&self) -> Result<StoreStats, StoreError> {
        self.require_live()?;
        let read = self.database.begin_read()?;
        let items = read.open_table(ITEMS)?;
        let acceptance_markers = read.open_table(ACCEPTANCE_MARKERS)?;
        let metadata = read.open_table(METADATA)?;

        let mut reconstructed_items = 0u64;
        let mut reconstructed_payload_bytes = 0u64;
        for row in items.iter()? {
            let (key, value) = row?;
            let id = parse_id("item table", key.value())?;
            if acceptance_markers.get(key.value())?.is_none() {
                return Err(StoreError::MissingAcceptanceMarker { id });
            }
            reconstructed_items = reconstructed_items
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            let length = u64::try_from(value.value().len())
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
            reconstructed_payload_bytes = reconstructed_payload_bytes
                .checked_add(length)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        }
        for row in acceptance_markers.iter()? {
            let (key, _) = row?;
            let id = parse_id("acceptance-marker table", key.value())?;
            if items.get(key.value())?.is_none() {
                return Err(StoreError::OrphanedAcceptanceMarker { id });
            }
        }

        let durable_items = metadata.get(ITEM_COUNT)?.map_or(0, |value| value.value());
        if durable_items != reconstructed_items {
            return Err(StoreError::AccountingMismatch {
                field: ITEM_COUNT,
                durable: durable_items,
                reconstructed: reconstructed_items,
            });
        }
        let durable_payload_bytes = metadata
            .get(TOTAL_PAYLOAD_BYTES)?
            .map_or(0, |value| value.value());
        if durable_payload_bytes != reconstructed_payload_bytes {
            return Err(StoreError::AccountingMismatch {
                field: TOTAL_PAYLOAD_BYTES,
                durable: durable_payload_bytes,
                reconstructed: reconstructed_payload_bytes,
            });
        }

        Ok(StoreStats {
            items: reconstructed_items,
            acceptance_markers: acceptance_markers.len()?,
            total_payload_bytes: reconstructed_payload_bytes,
            last_acceptance_marker: metadata
                .get(LAST_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value()),
        })
    }
}

impl ZeroizationStore {
    /// Returns the immutable identity of the exact file handle owned by redb.
    pub const fn backing_identity(&self) -> StoreBackingIdentity {
        self.backing_identity
    }

    /// Returns the stable mission authority bound to this cleanup handle.
    pub fn mission_authority(&self) -> NodeId {
        self.status
            .mission_authority
            .expect("ZeroizationStore construction requires a mission binding")
    }

    /// Returns the current durable lifecycle phase.
    pub const fn zeroization_state(&self) -> StoreZeroizationState {
        self.status.state
    }

    /// Returns exact persisted nonsecret artifact targets after lockout begins.
    pub const fn zeroization_intent(&self) -> Option<&ZeroizationIntent> {
        self.status.intent.as_ref()
    }

    /// Returns whether mission-bundle destruction has a durable receipt.
    pub const fn mission_destroyed(&self) -> bool {
        self.status.state.mission_destroyed()
    }

    /// Returns whether carrier-identity destruction has a durable receipt.
    pub const fn identity_destroyed(&self) -> bool {
        self.status.state.identity_destroyed()
    }

    /// Returns a terminal-safe, fully audited snapshot of preserved namespaces.
    pub fn inspect_preserved(&self) -> Result<StoreInspection, StoreError> {
        inspect_readable(&self.database, &self.path, self.backing_identity)
    }

    /// Proves exact-path backend writer exclusion while this cleanup handle is live.
    pub fn require_process_exclusive_lock(&self) -> Result<ProcessExclusiveLockProof, StoreError> {
        require_exact_writer_exclusion(&self.path, self.backing_identity)
    }

    /// Durably enters terminal cleanup-pending state, or validates an exact retry.
    pub fn begin_zeroization(
        &mut self,
        intent: &ZeroizationIntent,
    ) -> Result<BeginZeroizationOutcome, StoreError> {
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        let outcome = begin_zeroization_write(&write, self.mission_authority(), intent)?;
        write.commit()?;
        self.refresh()?;
        Ok(outcome)
    }

    /// Durably acknowledges destruction and fsync of the original mission artifact.
    pub fn mark_mission_destroyed(&mut self) -> Result<ArtifactDestructionOutcome, StoreError> {
        self.mark_artifact_destroyed(ZeroizationArtifact::MissionBundle)
    }

    /// Durably acknowledges destruction and fsync of the original carrier identity.
    pub fn mark_identity_destroyed(&mut self) -> Result<ArtifactDestructionOutcome, StoreError> {
        self.mark_artifact_destroyed(ZeroizationArtifact::CarrierIdentity)
    }

    /// Durably finalizes cleanup after both artifact receipts exist.
    pub fn finalize_zeroization(&mut self) -> Result<FinalizeZeroizationOutcome, StoreError> {
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        let outcome = finalize_zeroization_write(&write, self.mission_authority())?;
        write.commit()?;
        self.refresh()?;
        Ok(outcome)
    }

    fn mark_artifact_destroyed(
        &mut self,
        artifact: ZeroizationArtifact,
    ) -> Result<ArtifactDestructionOutcome, StoreError> {
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        let outcome = mark_artifact_destroyed_write(&write, self.mission_authority(), artifact)?;
        write.commit()?;
        self.refresh()?;
        Ok(outcome)
    }

    fn refresh(&mut self) -> Result<(), StoreError> {
        self.status = inspect_zeroization_readable(&self.database)?;
        Ok(())
    }
}

fn validate_control_record(record: &ControlRecord) -> Result<(), StoreError> {
    if record.sequence == 0 {
        return Err(StoreError::InvalidControl(
            "control sequence must be nonzero",
        ));
    }
    if (record.sequence == 1) != record.previous_control.is_none() {
        return Err(StoreError::ControlFork);
    }
    if !record.scope_rekey_recipient_metadata_authenticated
        && (!matches!(&record.effect, StoredControlEffect::ScopeEpoch { .. })
            || record.scope_rekey_recipients.is_some())
    {
        return Err(StoreError::InvalidControl(
            "legacy recipient metadata marker is invalid",
        ));
    }
    match &record.effect {
        StoredControlEffect::Revocation { generation, .. } if *generation == 0 => Err(
            StoreError::InvalidControl("revocation generation must be nonzero"),
        ),
        StoredControlEffect::Revocation { .. } if record.scope_rekey_recipients.is_some() => Err(
            StoreError::InvalidControl("revocation cannot carry scope-rekey recipients"),
        ),
        StoredControlEffect::ScopeEpoch { epoch, .. } if *epoch == 0 => {
            Err(StoreError::InvalidControl("scope epoch must be nonzero"))
        }
        StoredControlEffect::ScopeEpoch { .. }
            if record
                .scope_rekey_recipients
                .as_ref()
                .is_some_and(|recipients| {
                    recipients.is_empty()
                        || recipients.len() > MAX_CONTROL_INTENT_RECIPIENTS
                        || recipients.windows(2).any(|pair| pair[0] >= pair[1])
                }) =>
        {
            Err(StoreError::InvalidControl(
                "scope-rekey recipients are empty, oversized, or non-canonical",
            ))
        }
        StoredControlEffect::Revocation { .. } | StoredControlEffect::ScopeEpoch { .. } => Ok(()),
    }
}

fn validate_control_reservation_claims(
    reservation: &ControlReservation,
    record: &ControlRecord,
) -> Result<(), StoreError> {
    if reservation.authority != record.authority
        || reservation.signer != record.signer
        || reservation.sequence != record.sequence
        || reservation.previous_control != record.previous_control
        || reservation.previous_sequence.checked_add(1) != Some(reservation.sequence)
    {
        return Err(StoreError::InvalidControl(
            "sealed control does not match its durable reservation",
        ));
    }
    Ok(())
}

fn validate_scope_rekey_publication_capability(
    publication: &ScopeRekeyPublicationCapability,
    control: &VerifiedControlEnvelope,
    intent: &ScopeRekeyPublicationIntent,
) -> Result<(), StoreError> {
    let recipient_nodes_match = control.scope_rekey_recipient_nodes().is_some_and(|nodes| {
        nodes
            .iter()
            .copied()
            .eq(publication.recipient_policies().map(|(node, _, _)| node))
    });
    let recipient_policies_match = publication.recipient_policies().eq(intent
        .recipients
        .iter()
        .map(|recipient| {
            (
                recipient.node,
                recipient.route_access,
                recipient.readable_topics.as_slice(),
            )
        }));
    if publication.sealed_envelope_id() != control.envelope_id()
        || publication.mission_authority_id() != control.mission_authority_id()
        || publication.mission_authority_id() != intent.authority
        || control.kind() != VerifiedControlKind::ScopeEpoch
        || control.mission_authority_id() != intent.authority
        || control.signer() != intent.signer
        || control.scope() != Some(publication.scope())
        || control.scope_epoch() != Some(publication.epoch())
        || publication.signed_registry_sha256() != intent.registry_identity
        || publication.registry_generation() != intent.registry_generation
        || publication.scope() != &intent.scope
        || publication.epoch() != intent.epoch
        || !recipient_nodes_match
        || !recipient_policies_match
    {
        return Err(StoreError::InvalidControlPublicationIntent);
    }
    Ok(())
}

fn validate_control_publication_intent(
    intent: Option<&ScopeRekeyPublicationIntent>,
    reservation: Option<&ControlReservation>,
    record: &ControlRecord,
) -> Result<(), StoreError> {
    match (&record.effect, reservation, intent) {
        (StoredControlEffect::ScopeEpoch { .. }, Some(_), None) => {
            return Err(StoreError::MissingControlPublicationIntent);
        }
        (StoredControlEffect::Revocation { .. }, _, Some(_))
        | (StoredControlEffect::ScopeEpoch { .. }, None, Some(_)) => {
            return Err(StoreError::InvalidControlPublicationIntent);
        }
        _ => {}
    }
    let Some(intent) = intent else {
        return Ok(());
    };
    let StoredControlEffect::ScopeEpoch { scope, epoch } = &record.effect else {
        return Err(StoreError::InvalidControlPublicationIntent);
    };
    if intent.authority != record.authority
        || intent.signer != record.signer
        || &intent.scope != scope
        || intent.epoch != *epoch
        || intent.registry_generation == 0
        || intent.recipients.is_empty()
        || (record.scope_rekey_recipient_metadata_authenticated
            && !record
                .scope_rekey_recipients
                .as_deref()
                .is_some_and(|nodes| nodes.iter().copied().eq(intent.recipient_nodes())))
    {
        return Err(StoreError::InvalidControlPublicationIntent);
    }
    Ok(())
}

fn validate_control_reservation_head(
    write: &redb::WriteTransaction,
    reservation: &ControlReservation,
) -> Result<(), StoreError> {
    let current = read_control_head_write(write)?;
    let expected = match current {
        Some((sequence, transfer_id)) => (sequence, Some(transfer_id)),
        None => (0, None),
    };
    if expected != (reservation.previous_sequence, reservation.previous_control) {
        return Err(StoreError::ControlReservationChanged);
    }
    Ok(())
}

fn control_rejected_sequence_fence_write(
    write: &redb::WriteTransaction,
) -> Result<Option<u64>, StoreError> {
    Ok(write
        .open_table(METADATA)?
        .get(CONTROL_REJECTED_SEQUENCE_FENCE)?
        .map(|value| value.value()))
}

fn set_control_rejected_sequence_fence(
    write: &redb::WriteTransaction,
    sequence: u64,
) -> Result<(), StoreError> {
    if sequence == 0 {
        return Err(StoreError::ControlInvariant(
            "rejected control sequence fence is zero",
        ));
    }
    let head = read_control_head_write(write)?.map_or(0, |(sequence, _)| sequence);
    if sequence <= head {
        return Ok(());
    }
    let current = control_rejected_sequence_fence_write(write)?;
    let next = current.map_or(sequence, |current| current.min(sequence));
    write
        .open_table(METADATA)?
        .insert(CONTROL_REJECTED_SEQUENCE_FENCE, next)?;
    Ok(())
}

fn clear_control_rejected_sequence_fence_after_apply(
    write: &redb::WriteTransaction,
    applied_sequence: u64,
) -> Result<(), StoreError> {
    if control_rejected_sequence_fence_write(write)? == Some(applied_sequence) {
        write
            .open_table(METADATA)?
            .remove(CONTROL_REJECTED_SEQUENCE_FENCE)?;
    }
    Ok(())
}

fn insert_control(
    write: &redb::WriteTransaction,
    prepared: &PreparedControl,
    limits: StoreLimits,
    publication_intent_len: usize,
) -> Result<ControlInsert, StoreError> {
    validate_control_record(&prepared.record)?;
    let calculated = ControlTransferId::new(Sha256::digest(&prepared.sealed).into());
    if calculated != prepared.record.transfer_id || prepared.sealed.is_empty() {
        return Err(StoreError::InvalidControl(
            "control exact bytes do not match their transfer identity",
        ));
    }

    if let Some(existing) = load_control_write(write, prepared.record.transfer_id)? {
        if existing.authority != prepared.record.authority
            || existing.signer != prepared.record.signer
            || existing.sequence != prepared.record.sequence
            || existing.previous_control != prepared.record.previous_control
            || existing.effect != prepared.record.effect
            || existing.scope_rekey_recipients != prepared.record.scope_rekey_recipients
            || existing.scope_rekey_recipient_metadata_authenticated
                != prepared.record.scope_rekey_recipient_metadata_authenticated
            || existing.sealed != prepared.sealed
        {
            return Err(StoreError::ControlFork);
        }
        return Ok(ControlInsert::Duplicate);
    }

    let head_sequence = read_control_head_write(write)?.map_or(0, |(sequence, _)| sequence);
    if let Some(fence) = control_rejected_sequence_fence_write(write)?
        && head_sequence < fence
        && prepared.record.sequence > fence
    {
        return Ok(ControlInsert::Rejected(RejectedControl {
            transfer_id: prepared.record.transfer_id,
            signer: prepared.record.signer,
            reason: ControlRejectionReason::RejectedSequenceFence(fence),
        }));
    }

    let rejection = if control_principal_revoked_write(write, prepared.record.authority)? {
        Some(ControlRejectionReason::AuthorityRevoked(
            prepared.record.authority,
        ))
    } else if control_principal_revoked_write(write, prepared.record.signer)? {
        Some(ControlRejectionReason::SignerRevoked(
            prepared.record.signer,
        ))
    } else if matches!(
        &prepared.record.effect,
        StoredControlEffect::ScopeEpoch { .. }
    ) && prepared.record.scope_rekey_recipient_metadata_authenticated
        && prepared.record.scope_rekey_recipients.is_none()
        && write.open_table(CONTROL_REVOCATIONS)?.len()? != 0
    {
        Some(ControlRejectionReason::LegacyRecipientSetUnavailable)
    } else {
        first_revoked_scope_rekey_recipient_write(
            write,
            prepared.record.scope_rekey_recipients.as_deref(),
        )?
        .map(ControlRejectionReason::ScopeRekeyRecipientRevoked)
    };
    if let Some(reason) = rejection {
        return Ok(ControlInsert::Rejected(RejectedControl {
            transfer_id: prepared.record.transfer_id,
            signer: prepared.record.signer,
            reason,
        }));
    }

    if let Some(occupied) = write
        .open_table(CONTROL_SEQUENCE)?
        .get(prepared.record.sequence)?
        .map(|value| parse_control_transfer_id("mission control sequence table", value.value()))
        .transpose()?
    {
        if occupied != prepared.record.transfer_id {
            return Err(StoreError::ControlFork);
        }
        return Err(StoreError::ControlInvariant(
            "control sequence index exists without its control record",
        ));
    }

    if write
        .open_table(EVENTS)?
        .get(prepared.record.transfer_id.as_bytes().as_slice())?
        .is_some()
        || write
            .open_table(STATES)?
            .get(prepared.record.transfer_id.as_bytes().as_slice())?
            .is_some()
        || write
            .open_table(ROUTE_CACHE)?
            .get(prepared.record.transfer_id.as_bytes().as_slice())?
            .is_some()
        || write
            .open_table(RECORDS)?
            .get(prepared.record.transfer_id.as_bytes().as_slice())?
            .is_some()
        || write
            .open_table(blob::BLOB_PUBLICATIONS)?
            .get(prepared.record.transfer_id.as_bytes().as_slice())?
            .is_some()
    {
        return Err(StoreError::TransferNamespaceCollision {
            transfer_id: *prepared.record.transfer_id.as_bytes(),
        });
    }

    let incoming = u64::try_from(prepared.sealed.len())
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let intent_incoming = u64::try_from(publication_intent_len)
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let combined_incoming = incoming
        .checked_add(intent_incoming)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    custody::make_aggregate_capacity_write(
        write,
        limits,
        custody::AggregateCapacityRequest {
            usage: CustodyUsage {
                items: 1,
                bytes: combined_incoming,
            },
            priority: Priority::Flash,
            emergency: true,
            continuity: None,
            sample: None,
        },
    )?;
    {
        let mut metadata = write.open_table(METADATA)?;
        require_aggregate_capacity(write, &metadata, limits, 1, incoming)?;
        let controls = metadata
            .get(CONTROL_ITEM_COUNT)?
            .map_or(0, |value| value.value());
        let next_controls = controls
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if next_controls > MAX_CONTROL_ITEMS {
            return Err(StoreError::ControlItemLimitExceeded {
                current: controls,
                limit: MAX_CONTROL_ITEMS,
            });
        }
        let control_bytes = metadata
            .get(CONTROL_TOTAL_BYTES)?
            .map_or(0, |value| value.value());
        let next_control_bytes = control_bytes
            .checked_add(incoming)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        let control_intent_bytes = metadata
            .get(CONTROL_PUBLICATION_INTENT_TOTAL_BYTES)?
            .map_or(0, |value| value.value());
        let next_retained_control_bytes = next_control_bytes
            .checked_add(control_intent_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        if next_retained_control_bytes > MAX_CONTROL_BYTES {
            return Err(StoreError::ControlByteLimitExceeded {
                current: control_bytes.saturating_add(control_intent_bytes),
                incoming,
                limit: MAX_CONTROL_BYTES,
            });
        }

        metadata.insert(CONTROL_ITEM_COUNT, next_controls)?;
        metadata.insert(CONTROL_TOTAL_BYTES, next_control_bytes)?;
    }

    write.open_table(CONTROL_BYTES)?.insert(
        prepared.record.transfer_id.as_bytes().as_slice(),
        prepared.sealed.as_slice(),
    )?;
    write.open_table(CONTROL_RECORDS)?.insert(
        prepared.record.transfer_id.as_bytes().as_slice(),
        prepared.encoded.as_slice(),
    )?;
    write.open_table(CONTROL_SEQUENCE)?.insert(
        prepared.record.sequence,
        prepared.record.transfer_id.as_bytes().as_slice(),
    )?;
    write.open_table(CONTROL_PENDING)?.insert(
        prepared.record.sequence,
        prepared.record.transfer_id.as_bytes().as_slice(),
    )?;
    Ok(ControlInsert::Inserted)
}

fn admit_control_publication_intent(
    write: &redb::WriteTransaction,
    encoded_len: usize,
    limits: StoreLimits,
) -> Result<(), StoreError> {
    let incoming =
        u64::try_from(encoded_len).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let mut metadata = write.open_table(METADATA)?;
    require_aggregate_capacity(write, &metadata, limits, 0, incoming)?;
    let sealed_bytes = metadata
        .get(CONTROL_TOTAL_BYTES)?
        .map_or(0, |value| value.value());
    let intent_bytes = metadata
        .get(CONTROL_PUBLICATION_INTENT_TOTAL_BYTES)?
        .map_or(0, |value| value.value());
    let current_control_bytes = sealed_bytes
        .checked_add(intent_bytes)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    let next_intent_bytes = intent_bytes
        .checked_add(incoming)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    let next_control_bytes = sealed_bytes
        .checked_add(next_intent_bytes)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if next_control_bytes > MAX_CONTROL_BYTES {
        return Err(StoreError::ControlByteLimitExceeded {
            current: current_control_bytes,
            incoming,
            limit: MAX_CONTROL_BYTES,
        });
    }
    metadata.insert(CONTROL_PUBLICATION_INTENT_TOTAL_BYTES, next_intent_bytes)?;
    Ok(())
}

fn validate_control_effect_order(
    write: &redb::WriteTransaction,
    record: &ControlRecord,
) -> Result<(), StoreError> {
    match &record.effect {
        StoredControlEffect::Revocation {
            subject,
            generation,
        } => {
            if let Some((authority, prior_generation, _)) = write
                .open_table(CONTROL_REVOCATIONS)?
                .get(subject.as_slice())?
                .map(|value| decode_revocation_index(value.value()))
                .transpose()?
            {
                if authority != record.authority {
                    return Err(StoreError::ControlFork);
                }
                if prior_generation >= *generation {
                    return Err(StoreError::ControlRollback);
                }
            }
        }
        StoredControlEffect::ScopeEpoch { scope, epoch } => {
            if let Some((prior_epoch, _)) = write
                .open_table(CONTROL_SCOPE_EPOCHS)?
                .get(scope.as_str())?
                .map(|value| decode_scope_epoch_index(value.value()))
                .transpose()?
                && prior_epoch >= *epoch
            {
                return Err(StoreError::ControlRollback);
            }
        }
    }
    Ok(())
}

fn apply_control_effect(
    write: &redb::WriteTransaction,
    record: &ControlRecord,
) -> Result<Option<NodeId>, StoreError> {
    match &record.effect {
        StoredControlEffect::Revocation {
            subject,
            generation,
        } => {
            let encoded =
                encode_revocation_index(record.authority, *generation, record.transfer_id);
            write
                .open_table(CONTROL_REVOCATIONS)?
                .insert(subject.as_slice(), encoded.as_slice())?;
            Ok(Some(*subject))
        }
        StoredControlEffect::ScopeEpoch { scope, epoch } => {
            let encoded = encode_scope_epoch_index(*epoch, record.transfer_id);
            write
                .open_table(CONTROL_SCOPE_EPOCHS)?
                .insert(scope.as_str(), encoded.as_slice())?;
            Ok(None)
        }
    }
}

fn activate_control_chain(
    write: &redb::WriteTransaction,
    authority: NodeId,
) -> Result<ControlActivation, StoreError> {
    let (mut sequence, mut previous) = read_control_head_write(write)?
        .map_or((0, None), |(sequence, transfer_id)| {
            (sequence, Some(transfer_id))
        });
    let mut result = ControlActivation::default();
    while let Some(next_sequence) = sequence.checked_add(1) {
        let next_id = {
            let pending = write.open_table(CONTROL_PENDING)?;
            let value = pending
                .get(next_sequence)?
                .map(|value| value.value().to_vec());
            value
                .map(|value| parse_control_transfer_id("pending mission control table", &value))
                .transpose()?
        };
        let Some(next_id) = next_id else { break };
        let mut next = load_control_write(write, next_id)?.ok_or(StoreError::ControlInvariant(
            "pending index points to a missing control",
        ))?;
        if next.authority != authority || next.sequence != next_sequence {
            return Err(StoreError::ControlFork);
        }
        if next.previous_control != previous {
            result.rejected.extend(purge_pending_control_suffix(
                write,
                next_sequence,
                ControlRejectionReason::PredecessorMismatch,
            )?);
            break;
        }
        let rejection = if control_principal_revoked_write(write, authority)? {
            Some(ControlRejectionReason::AuthorityRevoked(authority))
        } else if control_principal_revoked_write(write, next.signer)? {
            Some(ControlRejectionReason::SignerRevoked(next.signer))
        } else {
            first_revoked_scope_rekey_recipient_write(
                write,
                next.scope_rekey_recipients.as_deref(),
            )?
            .map(ControlRejectionReason::ScopeRekeyRecipientRevoked)
        };
        if let Some(reason) = rejection {
            result
                .rejected
                .extend(purge_pending_control_suffix(write, next_sequence, reason)?);
            break;
        }

        let record = ControlRecord {
            transfer_id: next.transfer_id,
            authority: next.authority,
            signer: next.signer,
            sequence: next.sequence,
            previous_control: next.previous_control,
            effect: next.effect.clone(),
            scope_rekey_recipients: next.scope_rekey_recipients.clone(),
            scope_rekey_recipient_metadata_authenticated: next
                .scope_rekey_recipient_metadata_authenticated,
        };
        if matches!(&record.effect, StoredControlEffect::ScopeEpoch { .. })
            && record.scope_rekey_recipients.is_none()
            && write.open_table(CONTROL_REVOCATIONS)?.len()? != 0
        {
            result.rejected.extend(purge_pending_control_suffix(
                write,
                next_sequence,
                ControlRejectionReason::LegacyRecipientSetUnavailable,
            )?);
            break;
        }
        match validate_control_effect_order(write, &record) {
            Ok(()) => {}
            Err(StoreError::ControlRollback) => {
                result.rejected.extend(purge_pending_control_suffix(
                    write,
                    next_sequence,
                    ControlRejectionReason::EffectRollback,
                )?);
                break;
            }
            Err(error) => return Err(error),
        }
        let revoked = apply_control_effect(write, &record)?;
        {
            write.open_table(CONTROL_PENDING)?.remove(next_sequence)?;
        }
        write
            .open_table(CONTROL_APPLIED)?
            .insert(next_sequence, next_id.as_bytes().as_slice())?;
        let encoded_head = encode_control_head(next_sequence, next_id);
        write
            .open_table(CONTROL_HEAD)?
            .insert(CONTROL_HEAD_KEY, encoded_head.as_slice())?;
        clear_control_rejected_sequence_fence_after_apply(write, next_sequence)?;
        next.applied = true;
        sequence = next_sequence;
        previous = Some(next_id);
        result.activated.push(next);

        if let Some(principal) = revoked {
            result
                .rejected
                .extend(purge_revoked_control_suffixes(write, principal)?);
        }
    }
    Ok(result)
}

fn purge_revoked_control_suffixes(
    write: &redb::WriteTransaction,
    principal: NodeId,
) -> Result<Vec<RejectedControl>, StoreError> {
    let mut first = None;
    let candidates = {
        let pending = write.open_table(CONTROL_PENDING)?;
        let mut candidates = Vec::new();
        for row in pending.iter()? {
            let (sequence, value) = row?;
            let transfer_id =
                parse_control_transfer_id("pending mission control table", value.value())?;
            candidates.push((sequence.value(), transfer_id));
        }
        candidates
    };
    for (sequence, transfer_id) in candidates {
        let record = load_control_write(write, transfer_id)?.ok_or(
            StoreError::ControlInvariant("pending index points to a missing control"),
        )?;
        if record.authority == principal
            || record.signer == principal
            || record
                .scope_rekey_recipients
                .as_deref()
                .is_some_and(|recipients| recipients.contains(&principal))
        {
            let reason = if record.authority == principal {
                ControlRejectionReason::AuthorityRevoked(principal)
            } else if record.signer == principal {
                ControlRejectionReason::SignerRevoked(principal)
            } else {
                ControlRejectionReason::ScopeRekeyRecipientRevoked(principal)
            };
            first = Some((sequence, reason));
            break;
        }
    }
    match first {
        Some((first, reason)) => purge_pending_control_suffix(write, first, reason),
        None => Ok(Vec::new()),
    }
}

fn purge_pending_control_suffix(
    write: &redb::WriteTransaction,
    first_sequence: u64,
    first_reason: ControlRejectionReason,
) -> Result<Vec<RejectedControl>, StoreError> {
    purge_pending_control_range(write, first_sequence, Some(first_reason))
}

fn purge_pending_control_descendants(
    write: &redb::WriteTransaction,
    rejected_sequence: u64,
) -> Result<Vec<RejectedControl>, StoreError> {
    purge_pending_control_range(write, rejected_sequence, None)
}

fn purge_pending_control_range(
    write: &redb::WriteTransaction,
    first_sequence: u64,
    retained_first_reason: Option<ControlRejectionReason>,
) -> Result<Vec<RejectedControl>, StoreError> {
    set_control_rejected_sequence_fence(write, first_sequence)?;
    let mut removals = Vec::<(u64, StoredControl)>::new();
    let candidates = {
        let pending = write.open_table(CONTROL_PENDING)?;
        let mut candidates = Vec::new();
        for row in pending.iter()? {
            let (sequence, value) = row?;
            if sequence.value() < first_sequence
                || (retained_first_reason.is_none() && sequence.value() == first_sequence)
            {
                continue;
            }
            let transfer_id =
                parse_control_transfer_id("pending mission control table", value.value())?;
            candidates.push((sequence.value(), transfer_id));
        }
        candidates
    };
    for (sequence, transfer_id) in candidates {
        let control = load_control_write(write, transfer_id)?.ok_or(
            StoreError::ControlInvariant("pending index points to a missing control"),
        )?;
        if control.applied {
            return Err(StoreError::ControlInvariant(
                "pending suffix contains an applied control",
            ));
        }
        removals.push((sequence, control));
    }
    if removals.is_empty() {
        return Ok(Vec::new());
    }
    if retained_first_reason.is_some()
        && removals.first().map(|(sequence, _)| *sequence) != Some(first_sequence)
    {
        return Err(StoreError::ControlInvariant(
            "rejected control suffix lost its first retained row",
        ));
    }

    let removed_items =
        u64::try_from(removals.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    let removed_bytes = removals.iter().try_fold(0u64, |total, (_, control)| {
        let length = u64::try_from(control.sealed.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        total
            .checked_add(length)
            .ok_or(StoreError::PayloadByteAccountingOverflow)
    })?;
    {
        let mut records = write.open_table(CONTROL_RECORDS)?;
        let mut bytes = write.open_table(CONTROL_BYTES)?;
        let mut sequence_index = write.open_table(CONTROL_SEQUENCE)?;
        let mut pending = write.open_table(CONTROL_PENDING)?;
        let mut reservations = write.open_table(CONTROL_RESERVATIONS)?;
        let publication_intents = write.open_table(CONTROL_PUBLICATION_INTENTS)?;
        for (sequence, control) in &removals {
            if publication_intents
                .get(control.transfer_id.as_bytes().as_slice())?
                .is_some()
            {
                return Err(StoreError::ControlInvariant(
                    "pending control unexpectedly has a local publication intent",
                ));
            }
            records.remove(control.transfer_id.as_bytes().as_slice())?;
            bytes.remove(control.transfer_id.as_bytes().as_slice())?;
            sequence_index.remove(*sequence)?;
            pending.remove(*sequence)?;
            reservations.remove(control.transfer_id.as_bytes().as_slice())?;
        }
    }
    {
        let mut metadata = write.open_table(METADATA)?;
        let items = metadata
            .get(CONTROL_ITEM_COUNT)?
            .map_or(0, |value| value.value())
            .checked_sub(removed_items)
            .ok_or(StoreError::ControlInvariant(
                "control item counter underflow while rejecting pending suffix",
            ))?;
        let bytes = metadata
            .get(CONTROL_TOTAL_BYTES)?
            .map_or(0, |value| value.value())
            .checked_sub(removed_bytes)
            .ok_or(StoreError::ControlInvariant(
                "control byte counter underflow while rejecting pending suffix",
            ))?;
        metadata.insert(CONTROL_ITEM_COUNT, items)?;
        metadata.insert(CONTROL_TOTAL_BYTES, bytes)?;
    }
    removals
        .into_iter()
        .enumerate()
        .map(|(index, (_, control))| {
            let reason = match (index, retained_first_reason) {
                (0, Some(reason)) => reason,
                _ => {
                    ControlRejectionReason::InvalidatedPredecessor(control.previous_control.ok_or(
                        StoreError::ControlInvariant(
                            "rejected control suffix lost its predecessor",
                        ),
                    )?)
                }
            };
            Ok(RejectedControl {
                transfer_id: control.transfer_id,
                signer: control.signer,
                reason,
            })
        })
        .collect()
}

fn control_outcome(
    transfer_id: ControlTransferId,
    inserted: ControlInsert,
    mut activation: ControlActivation,
) -> ControlOutcome {
    if let ControlInsert::Rejected(rejected) = inserted
        && !activation.rejected.contains(&rejected)
    {
        activation.rejected.push(rejected);
    }
    if !activation.activated.is_empty() {
        return ControlOutcome::Applied {
            transfer_id,
            activated: activation.activated,
            rejected: activation.rejected,
        };
    }
    if let ControlInsert::Rejected(rejected) = inserted {
        return ControlOutcome::Rejected {
            transfer_id: rejected.transfer_id,
            signer: rejected.signer,
            reason: rejected.reason,
            rejected: activation.rejected,
        };
    }
    if let Some(rejected) = activation
        .rejected
        .iter()
        .find(|rejected| rejected.transfer_id == transfer_id)
        .copied()
    {
        return ControlOutcome::Rejected {
            transfer_id: rejected.transfer_id,
            signer: rejected.signer,
            reason: rejected.reason,
            rejected: activation.rejected,
        };
    }
    match inserted {
        ControlInsert::Inserted => ControlOutcome::Pending { transfer_id },
        ControlInsert::Duplicate => ControlOutcome::Duplicate { transfer_id },
        ControlInsert::Rejected(_) => unreachable!("rejected insert handled above"),
    }
}

fn validate_reservation(
    reservation: &EventReservation,
    prepared: &PreparedEvent,
) -> Result<(), StoreError> {
    let header = &prepared.header;
    if header.stamp.dot.publisher != reservation.publisher
        || header.stamp.dot.counter != reservation.counter
        || header.topic != reservation.topic
        || header.scope != reservation.scope
        || header.event_sequence != Some(reservation.event_sequence)
        || header.stamp.context != reservation.context
    {
        return Err(StoreError::InvalidSemanticEvent(
            "sealed Event does not match its durable reservation",
        ));
    }
    Ok(())
}

fn validate_verified_event_custody_claims(
    claims: &VerifiedCustodyClaims,
    transfer_id: EventTransferId,
    header: &EnvelopeHeader,
    sealed: &[u8],
) -> Result<u64, StoreError> {
    let exact_len =
        u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    if claims.transfer_id().as_bytes() != transfer_id.as_bytes()
        || claims.exact_len() != exact_len
        || claims.source_ttl_ms() != header.ttl_ms
        || claims.source_priority() != header.priority
        || claims.policy_revision() == 0
    {
        return Err(CustodyStoreError::InvalidAdmission(
            "authenticated custody claims differ from the verified source Event",
        )
        .into());
    }
    Ok(claims.forwarding_age_ms())
}

fn prepared_event_custody_admission(
    prepared: &PreparedEvent,
    route_only: bool,
    custody: PendingEventCustody,
    acceptance_order: u64,
) -> Result<CustodyAdmission, StoreError> {
    let accounted_bytes = u64::try_from(prepared.sealed.len())
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let key = if route_only {
        CustodyObjectKey::route_event(prepared.transfer_id)
    } else {
        CustodyObjectKey::event(prepared.transfer_id)
    };
    let admission = CustodyAdmission {
        key,
        semantic_id: *prepared.semantic_id.as_bytes(),
        topic: prepared.header.topic.clone(),
        scope: prepared.header.scope.clone(),
        source_publisher: prepared.header.stamp.dot.publisher,
        key_epoch: prepared.header.key_epoch,
        priority: prepared.header.priority,
        ttl_ms: prepared.header.ttl_ms,
        tombstone: prepared.header.tombstone,
        route_only,
        accounted_bytes,
        authenticated_age_ms: custody.authenticated_age_ms,
        sample: custody.sample,
        acceptance_order,
        protection: CustodyProtection::new(false, false, prepared.header.tombstone, false),
    };
    admission.validate()?;
    Ok(admission)
}

fn validate_state_reservation(
    reservation: &StateReservation,
    prepared: &PreparedState,
) -> Result<(), StoreError> {
    let header = &prepared.header;
    if header.stamp.dot.publisher != reservation.publisher
        || header.stamp.dot.counter != reservation.counter
        || header.topic != reservation.topic
        || header.scope != reservation.scope
        || header.stamp.context != reservation.context
    {
        return Err(StoreError::InvalidSemanticState(
            "sealed State does not match its durable reservation",
        ));
    }
    Ok(())
}

fn validate_record_reservation(
    reservation: &RecordReservation,
    prepared: &PreparedRecord,
) -> Result<(), StoreError> {
    let header = &prepared.header;
    if header.stamp.dot.publisher != reservation.publisher
        || header.stamp.dot.counter != reservation.counter
        || header.topic != reservation.topic
        || header.scope != reservation.scope
        || header.stamp.context != reservation.context
    {
        return Err(StoreError::InvalidSemanticRecord(
            "sealed Record does not match its durable reservation",
        ));
    }
    Ok(())
}

fn purge_route_cache_semantic_claim(
    write: &redb::WriteTransaction,
    accepted_transfer_id: EventTransferId,
    semantic_id: EventSemanticId,
    accepted_header: &EnvelopeHeader,
    accepted_sealed: &[u8],
) -> Result<(), StoreError> {
    let mut removals = Vec::<(EventTransferId, u64)>::new();
    {
        let cache = write.open_table(ROUTE_CACHE)?;
        let claims = write.open_table(ROUTE_CACHE_CLAIMS)?;
        for row in claims.iter()? {
            let (key, value) = row?;
            let transfer_id = parse_transfer_id("route Event claim table", key.value())?;
            let metadata = decode_event_metadata(value.value())?;
            if metadata.transfer_id != transfer_id {
                return Err(StoreError::SemanticInvariant(
                    "route-cache claim differs from its transfer key",
                ));
            }
            if metadata.semantic_id != semantic_id {
                continue;
            }
            let cached = cache
                .get(key.value())?
                .ok_or(StoreError::SemanticInvariant(
                    "route-cache claim is missing exact source bytes",
                ))?;
            if EventTransferId::new(Sha256::digest(cached.value()).into()) != transfer_id {
                return Err(StoreError::SemanticInvariant(
                    "route-cache bytes fail exact transfer identity audit",
                ));
            }
            if transfer_id == accepted_transfer_id
                && (cached.value() != accepted_sealed || metadata.header != *accepted_header)
            {
                return Err(StoreError::SemanticInvariant(
                    "content-verified Event differs from its route-cache representation",
                ));
            }
            removals.push((
                transfer_id,
                u64::try_from(cached.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            ));
        }
    }
    if removals.is_empty() {
        return Ok(());
    }
    let removed_items =
        u64::try_from(removals.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    let removed_bytes = removals.iter().try_fold(0u64, |total, (_, length)| {
        total
            .checked_add(*length)
            .ok_or(StoreError::PayloadByteAccountingOverflow)
    })?;
    {
        let mut cache = write.open_table(ROUTE_CACHE)?;
        let mut claims = write.open_table(ROUTE_CACHE_CLAIMS)?;
        for (transfer_id, _) in &removals {
            cache.remove(transfer_id.as_bytes().as_slice())?;
            claims.remove(transfer_id.as_bytes().as_slice())?;
        }
    }
    let mut counters = write.open_table(METADATA)?;
    let current_items = counters
        .get(ROUTE_CACHE_ITEM_COUNT)?
        .map_or(0, |value| value.value());
    let current_bytes = counters
        .get(ROUTE_CACHE_TOTAL_BYTES)?
        .map_or(0, |value| value.value());
    let next_items =
        current_items
            .checked_sub(removed_items)
            .ok_or(StoreError::SemanticInvariant(
                "route-cache item counter underflow",
            ))?;
    let next_bytes =
        current_bytes
            .checked_sub(removed_bytes)
            .ok_or(StoreError::SemanticInvariant(
                "route-cache byte counter underflow",
            ))?;
    counters.insert(ROUTE_CACHE_ITEM_COUNT, next_items)?;
    counters.insert(ROUTE_CACHE_TOTAL_BYTES, next_bytes)?;
    Ok(())
}

fn update_high_water(
    write: &redb::WriteTransaction,
    publisher: NodeId,
    topic: &Topic,
    scope: &Scope,
    counter: u64,
    sequence: u64,
) -> Result<(), StoreError> {
    update_causal_high_water(write, publisher, topic, scope, counter)?;
    let stream = event_stream_key(publisher, topic, scope)?;
    {
        let mut events = write.open_table(EVENT_HIGH_WATER)?;
        let current = events
            .get(stream.as_slice())?
            .map_or(0, |value| value.value());
        if sequence > current {
            events.insert(stream.as_slice(), sequence)?;
        }
    }
    Ok(())
}

fn update_causal_high_water(
    write: &redb::WriteTransaction,
    publisher: NodeId,
    topic: &Topic,
    scope: &Scope,
    counter: u64,
) -> Result<(), StoreError> {
    {
        let mut publishers = write.open_table(PUBLISHER_HIGH_WATER)?;
        let current = publishers
            .get(publisher.as_slice())?
            .map_or(0, |value| value.value());
        if counter > current {
            publishers.insert(publisher.as_slice(), counter)?;
        }
    }
    let frontier_key = causal_frontier_key(topic, scope, publisher)?;
    {
        let mut frontier = write.open_table(CAUSAL_FRONTIER)?;
        let current = frontier
            .get(frontier_key.as_slice())?
            .map_or(0, |value| value.value());
        if counter > current {
            frontier.insert(frontier_key.as_slice(), counter)?;
        }
    }
    Ok(())
}

fn require_aggregate_capacity(
    write: &redb::WriteTransaction,
    metadata: &redb::Table<'_, &str, u64>,
    limits: StoreLimits,
    incoming_items: u64,
    incoming_bytes: u64,
) -> Result<(), StoreError> {
    require_aggregate_capacity_bounds(
        aggregate_usage_write(write, metadata)?,
        limits.max_items(),
        limits.max_total_payload_bytes(),
        incoming_items,
        incoming_bytes,
    )
}

fn require_aggregate_capacity_bounds(
    usage: CustodyUsage,
    max_items: u64,
    max_total_payload_bytes: u64,
    incoming_items: u64,
    incoming_bytes: u64,
) -> Result<(), StoreError> {
    let next_items = usage
        .items
        .checked_add(incoming_items)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if next_items > max_items {
        return Err(StoreError::ItemLimitExceeded {
            current: usage.items,
            limit: max_items,
        });
    }

    let next_bytes = usage
        .bytes
        .checked_add(incoming_bytes)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if next_bytes > max_total_payload_bytes {
        return Err(StoreError::PayloadByteLimitExceeded {
            current: usage.bytes,
            incoming: incoming_bytes,
            limit: max_total_payload_bytes,
        });
    }
    Ok(())
}

fn require_mutable_class_capacity(
    metadata: &redb::Table<'_, &str, u64>,
    limits: StoreLimits,
    item_count_field: &'static str,
    total_bytes_field: &'static str,
    incoming_bytes: u64,
) -> Result<(), StoreError> {
    let item_limit = limits.max_items().min(MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS);
    let current_items = metadata
        .get(item_count_field)?
        .map_or(0, |value| value.value());
    let next_items = current_items
        .checked_add(1)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if next_items > item_limit {
        return Err(StoreError::ItemLimitExceeded {
            current: current_items,
            limit: item_limit,
        });
    }

    let byte_limit = limits
        .max_total_payload_bytes()
        .min(MAX_MUTABLE_NETWORK_BYTES_PER_CLASS);
    let current_bytes = metadata
        .get(total_bytes_field)?
        .map_or(0, |value| value.value());
    let next_bytes = current_bytes
        .checked_add(incoming_bytes)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if next_bytes > byte_limit {
        return Err(StoreError::PayloadByteLimitExceeded {
            current: current_bytes,
            incoming: incoming_bytes,
            limit: byte_limit,
        });
    }
    Ok(())
}

fn aggregate_usage_from_metadata<T>(metadata: &T) -> Result<CustodyUsage, StoreError>
where
    T: redb::ReadableTable<&'static str, u64>,
{
    let items = [
        ITEM_COUNT,
        SEMANTIC_ITEM_COUNT,
        EVENT_OPERATION_COUNT,
        STATE_ITEM_COUNT,
        STATE_OPERATION_COUNT,
        RECORD_ITEM_COUNT,
        RECORD_OPERATION_COUNT,
        blob::BLOB_ITEM_COUNT,
        blob::BLOB_OPERATION_COUNT,
        ROUTE_CACHE_ITEM_COUNT,
        CONTROL_ITEM_COUNT,
        bridge_event::BRIDGE_AUTHORIZATION_ITEM_COUNT,
        bridge_event::BRIDGE_EVENT_SOURCE_ITEM_COUNT,
        bridge_event::BRIDGE_EVENT_ROUTE_ITEM_COUNT,
    ]
    .into_iter()
    .try_fold(0u64, |total, field| {
        total
            .checked_add(metadata.get(field)?.map_or(0, |value| value.value()))
            .ok_or(StoreError::ItemCountAccountingOverflow)
    })?;
    let bytes = [
        TOTAL_PAYLOAD_BYTES,
        SEMANTIC_TOTAL_BYTES,
        EVENT_OPERATION_TOTAL_BYTES,
        STATE_TOTAL_BYTES,
        STATE_OPERATION_TOTAL_BYTES,
        RECORD_TOTAL_BYTES,
        RECORD_OPERATION_TOTAL_BYTES,
        blob::BLOB_TOTAL_BYTES,
        blob::BLOB_OPERATION_TOTAL_BYTES,
        ROUTE_CACHE_TOTAL_BYTES,
        CONTROL_TOTAL_BYTES,
        CONTROL_PUBLICATION_INTENT_TOTAL_BYTES,
        bridge_event::BRIDGE_AUTHORIZATION_TOTAL_BYTES,
        bridge_event::BRIDGE_EVENT_SOURCE_TOTAL_BYTES,
        bridge_event::BRIDGE_EVENT_ROUTE_TOTAL_BYTES,
    ]
    .into_iter()
    .try_fold(0u64, |total, field| {
        total
            .checked_add(metadata.get(field)?.map_or(0, |value| value.value()))
            .ok_or(StoreError::PayloadByteAccountingOverflow)
    })?;
    Ok(CustodyUsage { items, bytes })
}

fn aggregate_usage_with_blob_retirement_reserve(
    mut usage: CustodyUsage,
    active_blob_operations: u64,
) -> Result<CustodyUsage, StoreError> {
    let reserve = active_blob_operations
        .checked_mul(blob::MAX_BLOB_OPERATION_RETIREMENT_GROWTH_BYTES)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    usage.bytes = usage
        .bytes
        .checked_add(reserve)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    Ok(usage)
}

fn aggregate_usage_write(
    write: &redb::WriteTransaction,
    metadata: &redb::Table<'_, &str, u64>,
) -> Result<CustodyUsage, StoreError> {
    let physical = aggregate_usage_from_metadata(metadata)?;
    let operation_count = metadata
        .get(blob::BLOB_OPERATION_COUNT)?
        .map_or(0, |value| value.value());
    let active_operations = blob::lifecycle::active_operation_count_write(write, operation_count)?;
    aggregate_usage_with_blob_retirement_reserve(physical, active_operations)
}

fn aggregate_usage_read(
    read: &redb::ReadTransaction,
    metadata: &redb::ReadOnlyTable<&str, u64>,
) -> Result<CustodyUsage, StoreError> {
    let physical = aggregate_usage_from_metadata(metadata)?;
    let operation_count = metadata
        .get(blob::BLOB_OPERATION_COUNT)?
        .map_or(0, |value| value.value());
    let active_operations = blob::lifecycle::active_operation_count_read(read, operation_count)?;
    aggregate_usage_with_blob_retirement_reserve(physical, active_operations)
}

fn require_ordinary_aggregate_capacity(
    write: &redb::WriteTransaction,
    metadata: &redb::Table<'_, &str, u64>,
    limits: StoreLimits,
    incoming_items: u64,
    incoming_bytes: u64,
) -> Result<(), StoreError> {
    require_aggregate_capacity(write, metadata, limits, incoming_items, incoming_bytes)?;
    let (item_reserve, byte_reserve) = custody::custody_emergency_reserve(limits);
    let total = aggregate_usage_write(write, metadata)?;
    let control = CustodyUsage {
        items: metadata
            .get(CONTROL_ITEM_COUNT)?
            .map_or(0, |value| value.value()),
        bytes: metadata
            .get(CONTROL_TOTAL_BYTES)?
            .map_or(0, |value| value.value())
            .checked_add(
                metadata
                    .get(CONTROL_PUBLICATION_INTENT_TOTAL_BYTES)?
                    .map_or(0, |value| value.value()),
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
    };
    let tombstone_payload = custody::selected_tombstone_payload_usage_write(write)?;
    let tombstone = CustodyUsage {
        items: tombstone_payload
            .items
            .checked_add(
                metadata
                    .get(EVENT_TOMBSTONE_OPERATION_COUNT)?
                    .map_or(0, |value| value.value()),
            )
            .ok_or(StoreError::ItemCountAccountingOverflow)?,
        bytes: tombstone_payload
            .bytes
            .checked_add(
                metadata
                    .get(EVENT_TOMBSTONE_OPERATION_TOTAL_BYTES)?
                    .map_or(0, |value| value.value()),
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
    };
    let ordinary = CustodyUsage {
        items: total
            .items
            .checked_sub(control.items)
            .and_then(|value| value.checked_sub(tombstone.items))
            .ok_or(StoreError::SemanticInvariant(
                "classified aggregate item accounting exceeds total usage",
            ))?,
        bytes: total
            .bytes
            .checked_sub(control.bytes)
            .and_then(|value| value.checked_sub(tombstone.bytes))
            .ok_or(StoreError::SemanticInvariant(
                "classified aggregate byte accounting exceeds total usage",
            ))?,
    };
    let max_items = limits
        .max_items()
        .checked_sub(item_reserve)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if ordinary
        .items
        .checked_add(incoming_items)
        .ok_or(StoreError::ItemCountAccountingOverflow)?
        > max_items
    {
        return Err(StoreError::ItemLimitExceeded {
            current: ordinary.items,
            limit: max_items,
        });
    }
    let max_bytes = limits
        .max_total_payload_bytes()
        .checked_sub(byte_reserve)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if ordinary
        .bytes
        .checked_add(incoming_bytes)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?
        > max_bytes
    {
        return Err(StoreError::PayloadByteLimitExceeded {
            current: ordinary.bytes,
            incoming: incoming_bytes,
            limit: max_bytes,
        });
    }
    Ok(())
}

fn admit_state_operation(
    write: &redb::WriteTransaction,
    limits: StoreLimits,
    operation: &StateOperationKey,
    encoded_record_len: usize,
) -> Result<(), StoreError> {
    let incoming = operation
        .as_bytes()
        .len()
        .checked_add(encoded_record_len)
        .and_then(|length| u64::try_from(length).ok())
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    let mut metadata = write.open_table(METADATA)?;
    let current_count = metadata
        .get(STATE_OPERATION_COUNT)?
        .map_or(0, |value| value.value());
    let next_count = current_count
        .checked_add(1)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if next_count > MAX_STATE_OPERATIONS {
        return Err(StoreError::StateOperationLimitExceeded {
            current: current_count,
            limit: MAX_STATE_OPERATIONS,
        });
    }
    let current_bytes = metadata
        .get(STATE_OPERATION_TOTAL_BYTES)?
        .map_or(0, |value| value.value());
    let next_bytes = current_bytes
        .checked_add(incoming)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if next_bytes > MAX_STATE_OPERATION_BYTES {
        return Err(StoreError::StateOperationByteLimitExceeded {
            current: current_bytes,
            incoming,
            limit: MAX_STATE_OPERATION_BYTES,
        });
    }
    require_ordinary_aggregate_capacity(write, &metadata, limits, 1, incoming)?;
    metadata.insert(STATE_OPERATION_COUNT, next_count)?;
    metadata.insert(STATE_OPERATION_TOTAL_BYTES, next_bytes)?;
    Ok(())
}

fn admit_record_operation(
    write: &redb::WriteTransaction,
    limits: StoreLimits,
    operation: &RecordOperationKey,
    encoded_record_len: usize,
) -> Result<(), StoreError> {
    let incoming = operation
        .as_bytes()
        .len()
        .checked_add(encoded_record_len)
        .and_then(|length| u64::try_from(length).ok())
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    let mut metadata = write.open_table(METADATA)?;
    let current_count = metadata
        .get(RECORD_OPERATION_COUNT)?
        .map_or(0, |value| value.value());
    let next_count = current_count
        .checked_add(1)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if next_count > MAX_RECORD_OPERATIONS {
        return Err(StoreError::RecordOperationLimitExceeded {
            current: current_count,
            limit: MAX_RECORD_OPERATIONS,
        });
    }
    let current_bytes = metadata
        .get(RECORD_OPERATION_TOTAL_BYTES)?
        .map_or(0, |value| value.value());
    let next_bytes = current_bytes
        .checked_add(incoming)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if next_bytes > MAX_RECORD_OPERATION_BYTES {
        return Err(StoreError::RecordOperationByteLimitExceeded {
            current: current_bytes,
            incoming,
            limit: MAX_RECORD_OPERATION_BYTES,
        });
    }
    require_ordinary_aggregate_capacity(write, &metadata, limits, 1, incoming)?;
    metadata.insert(RECORD_OPERATION_COUNT, next_count)?;
    metadata.insert(RECORD_OPERATION_TOTAL_BYTES, next_bytes)?;
    Ok(())
}

fn ensure_frontier_capacity(
    write: &redb::WriteTransaction,
    topic: &Topic,
    scope: &Scope,
    incoming_publisher: NodeId,
    class: SemanticDataClass,
) -> Result<(), StoreError> {
    let prefix = event_domain_prefix(topic, scope)?;
    let upper = lexicographic_prefix_upper_bound(&prefix)?;
    let frontier = write.open_table(CAUSAL_FRONTIER)?;
    let mut direct_publishers = 0usize;
    let mut incoming_present = false;
    for row in frontier.range((
        std::ops::Bound::<&[u8]>::Included(prefix.as_slice()),
        std::ops::Bound::<&[u8]>::Excluded(upper.as_slice()),
    ))? {
        let (key, value) = row?;
        let key = key.value();
        #[cfg(test)]
        if class == SemanticDataClass::Blob {
            blob::record_test_blob_frontier_row();
        }
        if key.len() != prefix.len() + 32 || value.value() == 0 {
            return Err(StoreError::SemanticInvariant(
                "causal frontier contains an invalid row",
            ));
        }
        direct_publishers = direct_publishers
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if key[prefix.len()..] == incoming_publisher {
            incoming_present = true;
        }
    }
    if direct_publishers > MAX_CAUSAL_CONTEXT_ENTRIES {
        return Err(StoreError::SemanticInvariant(
            "causal frontier exceeds the proven context bound",
        ));
    }
    if !incoming_present && direct_publishers == MAX_CAUSAL_CONTEXT_ENTRIES {
        return Err(match class {
            SemanticDataClass::State => StoreError::StateCausalFrontierLimitExceeded {
                current: direct_publishers,
                limit: MAX_CAUSAL_CONTEXT_ENTRIES,
            },
            SemanticDataClass::Record => StoreError::RecordCausalFrontierLimitExceeded {
                current: direct_publishers,
                limit: MAX_CAUSAL_CONTEXT_ENTRIES,
            },
            SemanticDataClass::Blob => {
                StoreError::Blob(BlobStoreError::CausalFrontierLimitExceeded {
                    current: direct_publishers,
                    limit: MAX_CAUSAL_CONTEXT_ENTRIES,
                })
            }
            SemanticDataClass::Event => {
                StoreError::InvalidSemanticEvent("causal frontier publisher limit reached")
            }
        });
    }
    Ok(())
}

fn load_event_from_write(
    write: &redb::WriteTransaction,
    transfer_id: EventTransferId,
) -> Result<Option<StoredEvent>, StoreError> {
    let encoded = write
        .open_table(EVENTS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    if custody::retired_event_write(write, transfer_id)?.is_some() {
        return Ok(None);
    }
    let sealed = write
        .open_table(EVENT_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::SemanticInvariant(
            "Event metadata is missing exact source bytes",
        ))?;
    let marker = write
        .open_table(EVENT_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or(StoreError::SemanticInvariant(
            "Event metadata is missing its acceptance marker",
        ))?;
    decode_stored_event(transfer_id, &encoded, sealed, marker).map(Some)
}

fn decode_stored_event(
    transfer_id: EventTransferId,
    encoded: &[u8],
    sealed: Vec<u8>,
    acceptance_marker: u64,
) -> Result<StoredEvent, StoreError> {
    let metadata = decode_event_metadata(encoded)?;
    if metadata.transfer_id != transfer_id {
        return Err(StoreError::SemanticInvariant(
            "Event metadata transfer identity differs from its table key",
        ));
    }
    let calculated = EventTransferId::new(Sha256::digest(&sealed).into());
    if calculated != transfer_id {
        return Err(StoreError::SemanticInvariant(
            "exact source bytes differ from their Event transfer identity",
        ));
    }
    Ok(StoredEvent {
        transfer_id,
        semantic_id: metadata.semantic_id,
        header: metadata.header,
        sealed,
        acceptance_marker,
    })
}

fn load_event_from_read(
    read: &redb::ReadTransaction,
    transfer_id: EventTransferId,
) -> Result<Option<StoredEvent>, StoreError> {
    let encoded = read
        .open_table(EVENTS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    if custody::retired_event_read(read, transfer_id)?.is_some() {
        return Ok(None);
    }
    let sealed = read
        .open_table(EVENT_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::SemanticInvariant(
            "Event metadata is missing exact source bytes",
        ))?;
    let marker = read
        .open_table(EVENT_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or(StoreError::SemanticInvariant(
            "Event metadata is missing its acceptance marker",
        ))?;
    decode_stored_event(transfer_id, &encoded, sealed, marker).map(Some)
}

fn load_state_from_write(
    write: &redb::WriteTransaction,
    transfer_id: StateTransferId,
) -> Result<Option<StoredState>, StoreError> {
    let encoded = write
        .open_table(STATES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let sealed = write
        .open_table(STATE_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::StateInvariant(
            "State metadata is missing exact source bytes",
        ))?;
    let marker = write
        .open_table(STATE_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or(StoreError::StateInvariant(
            "State metadata is missing its acceptance marker",
        ))?;
    decode_stored_state(transfer_id, &encoded, sealed, marker).map(Some)
}

fn load_state_from_read(
    read: &redb::ReadTransaction,
    transfer_id: StateTransferId,
) -> Result<Option<StoredState>, StoreError> {
    let encoded = read
        .open_table(STATES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let sealed = read
        .open_table(STATE_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::StateInvariant(
            "State metadata is missing exact source bytes",
        ))?;
    let marker = read
        .open_table(STATE_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or(StoreError::StateInvariant(
            "State metadata is missing its acceptance marker",
        ))?;
    decode_stored_state(transfer_id, &encoded, sealed, marker).map(Some)
}

fn state_sender_projection_read(
    read: &redb::ReadTransaction,
    transfer_id: StateTransferId,
) -> Result<Option<StateSenderProjection>, StoreError> {
    let states = read.open_table(STATES)?;
    let Some(encoded) = states.get(transfer_id.as_bytes().as_slice())? else {
        return Ok(None);
    };
    let metadata = decode_state_metadata(encoded.value())?;
    if metadata.transfer_id != transfer_id {
        return Err(StoreError::StateInvariant(
            "State metadata transfer identity differs from its table key",
        ));
    }
    let metadata_fingerprint = Sha256::digest(encoded.value()).into();
    let state_bytes = read.open_table(STATE_BYTES)?;
    let sealed =
        state_bytes
            .get(transfer_id.as_bytes().as_slice())?
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing exact source bytes",
            ))?;
    let exact_len = u64::try_from(sealed.value().len())
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let markers = read.open_table(STATE_ACCEPTANCE_MARKERS)?;
    let acceptance_marker = markers
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or(StoreError::StateInvariant(
            "State metadata is missing its acceptance marker",
        ))?;
    if acceptance_marker == 0 {
        return Err(StoreError::StateInvariant(
            "State acceptance marker must be nonzero",
        ));
    }
    Ok(Some(StateSenderProjection {
        transfer_id,
        semantic_id: metadata.semantic_id,
        publisher: metadata.header.stamp.dot.publisher,
        topic: metadata.header.topic,
        scope: metadata.header.scope,
        key_epoch: metadata.header.key_epoch,
        exact_len,
        acceptance_marker,
        metadata_fingerprint,
    }))
}

fn decode_stored_state(
    transfer_id: StateTransferId,
    encoded: &[u8],
    sealed: Vec<u8>,
    acceptance_marker: u64,
) -> Result<StoredState, StoreError> {
    let metadata = decode_state_metadata(encoded)?;
    if metadata.transfer_id != transfer_id {
        return Err(StoreError::StateInvariant(
            "State metadata transfer identity differs from its table key",
        ));
    }
    if StateTransferId::new(Sha256::digest(&sealed).into()) != transfer_id {
        return Err(StoreError::StateInvariant(
            "exact source bytes differ from their State transfer identity",
        ));
    }
    Ok(StoredState {
        transfer_id,
        semantic_id: metadata.semantic_id,
        header: metadata.header,
        sealed,
        acceptance_marker,
    })
}

fn state_is_inactive_read(
    read: &redb::ReadTransaction,
    state: &StoredState,
) -> Result<bool, StoreError> {
    mutable_source_is_inactive_read(
        read,
        state.header.stamp.dot.publisher,
        &state.header.scope,
        state.header.key_epoch,
    )
}

fn mutable_source_is_inactive_read(
    read: &redb::ReadTransaction,
    publisher: NodeId,
    scope: &Scope,
    key_epoch: u64,
) -> Result<bool, StoreError> {
    if control_principal_revoked_read(read, publisher)? {
        return Ok(true);
    }
    let current_epoch = read
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(current, _)| current);
    Ok(key_epoch != current_epoch)
}

fn state_projection_plan_read(
    read: &redb::ReadTransaction,
    control_policy: ControlPolicySnapshot,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
) -> Result<StateProjectionPlan, StoreError> {
    let prefix = state_group_prefix(topic, scope, logical_key)?;
    let groups = read.open_table(STATE_GROUP_VERSIONS)?;
    let mut states = Vec::new();
    let mut retained_count = 0usize;
    for row in groups.iter()? {
        let (key, value) = row?;
        if !key.value().starts_with(&prefix) {
            continue;
        }
        if key.value().len() != prefix.len() + 32 {
            return Err(StoreError::StateInvariant(
                "State group index contains an invalid exact-key row",
            ));
        }
        retained_count = retained_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if retained_count > MAX_STATE_VERSIONS_PER_KEY {
            return Err(StoreError::StateProjectionLimitExceeded {
                current: retained_count,
                limit: MAX_STATE_VERSIONS_PER_KEY,
            });
        }
        let semantic_id = StateSemanticId::new(
            key.value()[prefix.len()..]
                .try_into()
                .map_err(|_| StoreError::StateInvariant("invalid State group semantic ID"))?,
        );
        let transfer_id = parse_state_transfer_id("State group index", value.value())?;
        let state = load_state_from_read(read, transfer_id)?.ok_or(StoreError::StateInvariant(
            "State group index points to a missing version",
        ))?;
        if state.semantic_id != semantic_id
            || state.header.topic != *topic
            || state.header.scope != *scope
            || state.header.logical_key != logical_key
        {
            return Err(StoreError::StateInvariant(
                "State group index differs from authenticated metadata",
            ));
        }
        let active = !state_is_inactive_read(read, &state)?;
        states.push((state, active));
    }
    states.sort_by_key(|(state, _)| state.semantic_id);

    let maximal = states
        .iter()
        .filter(|(_, active)| *active)
        .filter(|(candidate, _)| {
            !states.iter().any(|(other, other_active)| {
                *other_active
                    && other.semantic_id != candidate.semantic_id
                    && other
                        .header
                        .stamp
                        .context
                        .observes(candidate.header.stamp.dot)
            })
        })
        .map(|(state, _)| state.semantic_id)
        .collect::<std::collections::BTreeSet<_>>();
    let winner = maximal.iter().next_back().copied();
    let candidates = states
        .into_iter()
        .map(|(state, active)| {
            let disposition = if !active {
                None
            } else if Some(state.semantic_id) == winner {
                Some(StateVersionDisposition::Current)
            } else if maximal.contains(&state.semantic_id) {
                Some(StateVersionDisposition::Concurrent)
            } else {
                Some(StateVersionDisposition::Superseded)
            };
            StateProjectionCandidate { state, disposition }
        })
        .collect();
    Ok(StateProjectionPlan {
        control_policy,
        topic: topic.clone(),
        scope: scope.clone(),
        logical_key: logical_key.to_vec(),
        candidates,
    })
}

fn load_record_from_write(
    write: &redb::WriteTransaction,
    transfer_id: RecordTransferId,
) -> Result<Option<StoredRecord>, StoreError> {
    let encoded = write
        .open_table(RECORDS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let sealed = write
        .open_table(RECORD_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::RecordInvariant(
            "Record metadata is missing exact source bytes",
        ))?;
    let marker = write
        .open_table(RECORD_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or(StoreError::RecordInvariant(
            "Record metadata is missing its acceptance marker",
        ))?;
    decode_stored_record(transfer_id, &encoded, sealed, marker).map(Some)
}

fn load_record_from_read(
    read: &redb::ReadTransaction,
    transfer_id: RecordTransferId,
) -> Result<Option<StoredRecord>, StoreError> {
    let encoded = read
        .open_table(RECORDS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let sealed = read
        .open_table(RECORD_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::RecordInvariant(
            "Record metadata is missing exact source bytes",
        ))?;
    let marker = read
        .open_table(RECORD_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or(StoreError::RecordInvariant(
            "Record metadata is missing its acceptance marker",
        ))?;
    decode_stored_record(transfer_id, &encoded, sealed, marker).map(Some)
}

fn record_sender_projection_read(
    read: &redb::ReadTransaction,
    transfer_id: RecordTransferId,
) -> Result<Option<RecordSenderProjection>, StoreError> {
    let records = read.open_table(RECORDS)?;
    let Some(encoded) = records.get(transfer_id.as_bytes().as_slice())? else {
        return Ok(None);
    };
    let metadata = decode_record_metadata(encoded.value())?;
    if metadata.transfer_id != transfer_id {
        return Err(StoreError::RecordInvariant(
            "Record metadata transfer identity differs from its table key",
        ));
    }
    let metadata_fingerprint = Sha256::digest(encoded.value()).into();
    let record_bytes = read.open_table(RECORD_BYTES)?;
    let sealed =
        record_bytes
            .get(transfer_id.as_bytes().as_slice())?
            .ok_or(StoreError::RecordInvariant(
                "Record metadata is missing exact source bytes",
            ))?;
    let exact_len = u64::try_from(sealed.value().len())
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let markers = read.open_table(RECORD_ACCEPTANCE_MARKERS)?;
    let acceptance_marker = markers
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or(StoreError::RecordInvariant(
            "Record metadata is missing its acceptance marker",
        ))?;
    if acceptance_marker == 0 {
        return Err(StoreError::RecordInvariant(
            "Record acceptance marker must be nonzero",
        ));
    }
    Ok(Some(RecordSenderProjection {
        transfer_id,
        semantic_id: metadata.semantic_id,
        publisher: metadata.header.stamp.dot.publisher,
        topic: metadata.header.topic,
        scope: metadata.header.scope,
        key_epoch: metadata.header.key_epoch,
        exact_len,
        acceptance_marker,
        metadata_fingerprint,
    }))
}

fn decode_stored_record(
    transfer_id: RecordTransferId,
    encoded: &[u8],
    sealed: Vec<u8>,
    acceptance_marker: u64,
) -> Result<StoredRecord, StoreError> {
    let metadata = decode_record_metadata(encoded)?;
    if metadata.transfer_id != transfer_id {
        return Err(StoreError::RecordInvariant(
            "Record metadata transfer identity differs from its table key",
        ));
    }
    if RecordTransferId::new(Sha256::digest(&sealed).into()) != transfer_id {
        return Err(StoreError::RecordInvariant(
            "exact source bytes differ from their Record transfer identity",
        ));
    }
    Ok(StoredRecord {
        transfer_id,
        semantic_id: metadata.semantic_id,
        header: metadata.header,
        sealed,
        acceptance_marker,
    })
}

fn record_is_inactive_read(
    read: &redb::ReadTransaction,
    record: &StoredRecord,
) -> Result<bool, StoreError> {
    mutable_source_is_inactive_read(
        read,
        record.header.stamp.dot.publisher,
        &record.header.scope,
        record.header.key_epoch,
    )
}

fn record_is_inactive_write(
    write: &redb::WriteTransaction,
    record: &StoredRecord,
) -> Result<bool, StoreError> {
    if control_principal_revoked_write(write, record.header.stamp.dot.publisher)? {
        return Ok(true);
    }
    let current_epoch = write
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(record.header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(current, _)| current);
    Ok(record.header.key_epoch != current_epoch)
}

fn reduce_record_projection(
    control_policy: ControlPolicySnapshot,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
    mut records: Vec<(StoredRecord, bool)>,
) -> RecordProjectionPlan {
    records.sort_by_key(|(record, _)| record.semantic_id);
    // Only an explicit causal-context observation dominates another revision.
    // Dot order, arrival order, and tombstone status never imply dominance.
    let maximal = records
        .iter()
        .filter(|(_, active)| *active)
        .filter(|(candidate, _)| {
            !records.iter().any(|(other, other_active)| {
                *other_active
                    && other.semantic_id != candidate.semantic_id
                    && other
                        .header
                        .stamp
                        .context
                        .observes(candidate.header.stamp.dot)
            })
        })
        .map(|(record, _)| record.semantic_id)
        .collect::<std::collections::BTreeSet<_>>();
    let winner = maximal.iter().next_back().copied();
    let candidates = records
        .into_iter()
        .map(|(record, active)| {
            let disposition = if !active {
                None
            } else if Some(record.semantic_id) == winner {
                Some(RecordVersionDisposition::Current)
            } else if maximal.contains(&record.semantic_id) {
                Some(RecordVersionDisposition::Concurrent)
            } else {
                Some(RecordVersionDisposition::Superseded)
            };
            RecordProjectionCandidate {
                record,
                disposition,
            }
        })
        .collect();
    RecordProjectionPlan {
        control_policy,
        topic: topic.clone(),
        scope: scope.clone(),
        logical_key: logical_key.to_vec(),
        candidates,
    }
}

fn record_projection_plan_read(
    read: &redb::ReadTransaction,
    control_policy: ControlPolicySnapshot,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
) -> Result<RecordProjectionPlan, StoreError> {
    let prefix = record_group_prefix(topic, scope, logical_key)?;
    let groups = read.open_table(RECORD_GROUP_VERSIONS)?;
    let mut records = Vec::new();
    for row in groups.iter()? {
        let (key, value) = row?;
        if !key.value().starts_with(&prefix) {
            continue;
        }
        if key.value().len() != prefix.len() + 32 {
            return Err(StoreError::RecordInvariant(
                "Record group index contains an invalid exact-key row",
            ));
        }
        if records.len() >= MAX_RECORD_VERSIONS_PER_KEY {
            return Err(StoreError::RecordProjectionLimitExceeded {
                current: records.len() + 1,
                limit: MAX_RECORD_VERSIONS_PER_KEY,
            });
        }
        let semantic_id = RecordSemanticId::new(
            key.value()[prefix.len()..]
                .try_into()
                .map_err(|_| StoreError::RecordInvariant("invalid Record group semantic ID"))?,
        );
        let transfer_id = parse_record_transfer_id("Record group index", value.value())?;
        let record = load_record_from_read(read, transfer_id)?.ok_or(
            StoreError::RecordInvariant("Record group index points to a missing revision"),
        )?;
        if record.semantic_id != semantic_id
            || record.header.topic != *topic
            || record.header.scope != *scope
            || record.header.logical_key != logical_key
        {
            return Err(StoreError::RecordInvariant(
                "Record group index differs from authenticated metadata",
            ));
        }
        let active = !record_is_inactive_read(read, &record)?;
        records.push((record, active));
    }
    Ok(reduce_record_projection(
        control_policy,
        topic,
        scope,
        logical_key,
        records,
    ))
}

fn record_projection_plan_write(
    write: &redb::WriteTransaction,
    control_policy: ControlPolicySnapshot,
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
) -> Result<RecordProjectionPlan, StoreError> {
    let prefix = record_group_prefix(topic, scope, logical_key)?;
    let groups = write.open_table(RECORD_GROUP_VERSIONS)?;
    let mut records = Vec::new();
    for row in groups.iter()? {
        let (key, value) = row?;
        if !key.value().starts_with(&prefix) {
            continue;
        }
        if key.value().len() != prefix.len() + 32 {
            return Err(StoreError::RecordInvariant(
                "Record group index contains an invalid exact-key row",
            ));
        }
        if records.len() >= MAX_RECORD_VERSIONS_PER_KEY {
            return Err(StoreError::RecordProjectionLimitExceeded {
                current: records.len() + 1,
                limit: MAX_RECORD_VERSIONS_PER_KEY,
            });
        }
        let semantic_id = RecordSemanticId::new(
            key.value()[prefix.len()..]
                .try_into()
                .map_err(|_| StoreError::RecordInvariant("invalid Record group semantic ID"))?,
        );
        let transfer_id = parse_record_transfer_id("Record group index", value.value())?;
        let record = load_record_from_write(write, transfer_id)?.ok_or(
            StoreError::RecordInvariant("Record group index points to a missing revision"),
        )?;
        if record.semantic_id != semantic_id
            || record.header.topic != *topic
            || record.header.scope != *scope
            || record.header.logical_key != logical_key
        {
            return Err(StoreError::RecordInvariant(
                "Record group index differs from authenticated metadata",
            ));
        }
        let active = !record_is_inactive_write(write, &record)?;
        records.push((record, active));
    }
    Ok(reduce_record_projection(
        control_policy,
        topic,
        scope,
        logical_key,
        records,
    ))
}

fn record_stats_read(read: &redb::ReadTransaction) -> Result<RecordStoreStats, StoreError> {
    let records = read.open_table(RECORDS)?;
    let record_bytes = read.open_table(RECORD_BYTES)?;
    let markers = read.open_table(RECORD_ACCEPTANCE_MARKERS)?;
    let operations = read.open_table(RECORD_OPERATIONS)?;
    let metadata = read.open_table(METADATA)?;
    let mut total_sealed_bytes = 0u64;
    let mut last_acceptance_marker = 0u64;
    for row in records.iter()? {
        let (key, _) = row?;
        let bytes = record_bytes
            .get(key.value())?
            .ok_or(StoreError::RecordInvariant(
                "Record stats row is missing exact source bytes",
            ))?;
        total_sealed_bytes = total_sealed_bytes
            .checked_add(
                u64::try_from(bytes.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        let marker = markers.get(key.value())?.map(|value| value.value()).ok_or(
            StoreError::RecordInvariant("Record stats row is missing its acceptance marker"),
        )?;
        last_acceptance_marker = last_acceptance_marker.max(marker);
    }
    let mut operation_bytes = 0u64;
    for row in operations.iter()? {
        let (key, value) = row?;
        RecordOperationKey::new(key.value().to_vec())?;
        decode_record_operation_record(value.value())?;
        operation_bytes = operation_bytes
            .checked_add(
                key.value()
                    .len()
                    .checked_add(value.value().len())
                    .and_then(|length| u64::try_from(length).ok())
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    let stats = RecordStoreStats {
        records: records.len()?,
        acceptance_markers: markers.len()?,
        total_sealed_bytes,
        last_acceptance_marker,
        operations: operations.len()?,
        operation_bytes,
    };
    for (field, reconstructed) in [
        (RECORD_ITEM_COUNT, stats.records),
        (RECORD_TOTAL_BYTES, stats.total_sealed_bytes),
        (LAST_RECORD_ACCEPTANCE_MARKER, stats.last_acceptance_marker),
        (RECORD_OPERATION_COUNT, stats.operations),
        (RECORD_OPERATION_TOTAL_BYTES, stats.operation_bytes),
    ] {
        let durable = metadata.get(field)?.map_or(0, |value| value.value());
        if durable != reconstructed {
            return Err(StoreError::AccountingMismatch {
                field,
                durable,
                reconstructed,
            });
        }
    }
    Ok(stats)
}

fn load_route_cached_event_read(
    read: &redb::ReadTransaction,
    transfer_id: EventTransferId,
) -> Result<Option<RouteCachedEvent>, StoreError> {
    let sealed = read
        .open_table(ROUTE_CACHE)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let encoded = read
        .open_table(ROUTE_CACHE_CLAIMS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    match (sealed, encoded) {
        (None, None) => Ok(None),
        (Some(sealed), Some(encoded)) => {
            let metadata = decode_event_metadata(&encoded)?;
            if metadata.transfer_id != transfer_id
                || EventTransferId::new(Sha256::digest(&sealed).into()) != transfer_id
            {
                return Err(StoreError::SemanticInvariant(
                    "route-cache representation fails exact identity audit",
                ));
            }
            Ok(Some(RouteCachedEvent {
                transfer_id,
                semantic_claim: metadata.semantic_id,
                header_claim: metadata.header,
                sealed,
            }))
        }
        _ => Err(StoreError::SemanticInvariant(
            "route-cache bytes and claim are not atomically paired",
        )),
    }
}

fn load_transfer_read(
    read: &redb::ReadTransaction,
    transfer_id: EventTransferId,
) -> Result<Option<StoredEventTransfer>, StoreError> {
    let event_live = custody::sender_row_live_read(read, CustodyObjectKey::event(transfer_id))?;
    let route_live =
        custody::sender_row_live_read(read, CustodyObjectKey::route_event(transfer_id))?;
    if event_live && route_live {
        return Err(StoreError::SemanticInvariant(
            "one Event transfer has live accepted and route custody rows",
        ));
    }
    if read
        .open_table(EVENT_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .is_some()
        && read
            .open_table(ROUTE_CACHE)?
            .get(transfer_id.as_bytes().as_slice())?
            .is_some()
    {
        return Err(StoreError::SemanticInvariant(
            "one Event transfer has accepted and route exact representations",
        ));
    }
    if event_live {
        return load_event_from_read(read, transfer_id)?
            .map(StoredEventTransfer::Accepted)
            .ok_or(StoreError::SemanticInvariant(
                "live accepted custody row is missing its exact Event representation",
            ))
            .map(Some);
    }
    if route_live {
        return load_route_cached_event_read(read, transfer_id)?
            .map(StoredEventTransfer::RouteCached)
            .ok_or(StoreError::SemanticInvariant(
                "live route custody row is missing its exact Event representation",
            ))
            .map(Some);
    }
    Ok(None)
}

fn sender_transfer_inventory_read(
    read: &redb::ReadTransaction,
    sample: Option<aster_mesh::CustodySample>,
    limits: StoreLimits,
) -> Result<Vec<CustodySenderProjection>, StoreError> {
    let projections = custody::sender_event_projection_read(read, sample, limits.max_items())?;
    transfer_source_projections_read(read, projections, limits, true)
}

fn retained_transfer_source_inventory_read(
    read: &redb::ReadTransaction,
    limits: StoreLimits,
) -> Result<Vec<CustodySenderProjection>, StoreError> {
    let projections = custody::retained_event_projection_read(read, limits.max_items())?;
    transfer_source_projections_read(read, projections, limits, false)
}

fn transfer_source_projections_read(
    read: &redb::ReadTransaction,
    projections: Vec<CustodySenderProjection>,
    limits: StoreLimits,
    filter_inactive: bool,
) -> Result<Vec<CustodySenderProjection>, StoreError> {
    let key_count =
        u64::try_from(projections.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    if key_count > limits.max_items() {
        return Err(StoreError::ItemLimitExceeded {
            current: key_count,
            limit: limits.max_items(),
        });
    }
    let events = read.open_table(EVENTS)?;
    let event_bytes = read.open_table(EVENT_BYTES)?;
    let event_markers = read.open_table(EVENT_ACCEPTANCE_MARKERS)?;
    let route_cache = read.open_table(ROUTE_CACHE)?;
    let route_claims = read.open_table(ROUTE_CACHE_CLAIMS)?;
    let revocations = read.open_table(CONTROL_REVOCATIONS)?;
    let scope_epochs = read.open_table(CONTROL_SCOPE_EPOCHS)?;
    let mut total_bytes = 0u64;
    let mut active = Vec::with_capacity(projections.len());
    for projection in projections {
        let key = projection.object();
        let transfer_id = EventTransferId::new(key.transfer_id());
        let encoded_key = transfer_id.as_bytes().as_slice();
        let event_metadata = events
            .get(encoded_key)?
            .map(|value| decode_event_metadata(value.value()))
            .transpose()?;
        let event_length = event_bytes
            .get(encoded_key)?
            .map(|value| value.value().len());
        let event_marker = event_markers.get(encoded_key)?.is_some();
        if event_metadata.is_some() != event_length.is_some()
            || event_metadata.is_some() != event_marker
        {
            return Err(StoreError::SemanticInvariant(
                "sender Event metadata, bytes, and acceptance marker are not atomically paired",
            ));
        }
        let route_length = route_cache
            .get(encoded_key)?
            .map(|value| value.value().len());
        let route_metadata = route_claims
            .get(encoded_key)?
            .map(|value| decode_event_metadata(value.value()))
            .transpose()?;
        if route_length.is_some() != route_metadata.is_some() {
            return Err(StoreError::SemanticInvariant(
                "sender route Event bytes and claim are not atomically paired",
            ));
        }
        if event_metadata.is_some() && route_metadata.is_some() {
            return Err(StoreError::SemanticInvariant(
                "one Event transfer has accepted and route exact representations",
            ));
        }
        let (metadata, source_length) = match key.class() {
            CustodyObjectClass::Event => (
                event_metadata.ok_or(StoreError::SemanticInvariant(
                    "live accepted custody row is missing its exact Event representation",
                ))?,
                event_length.expect("paired accepted Event source length"),
            ),
            CustodyObjectClass::RouteEvent => (
                route_metadata.ok_or(StoreError::SemanticInvariant(
                    "live route custody row is missing its exact Event representation",
                ))?,
                route_length.expect("paired route Event source length"),
            ),
            CustodyObjectClass::State | CustodyObjectClass::Record | CustodyObjectClass::Blob => {
                return Err(StoreError::SemanticInvariant(
                    "sender Event inventory contains a non-Event custody class",
                ));
            }
        };
        let incoming =
            u64::try_from(source_length).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        if metadata.transfer_id != transfer_id
            || *metadata.semantic_id.as_bytes() != projection.semantic_id()
            || metadata.header.stamp.dot.publisher != projection.source_publisher()
            || metadata.header.topic != *projection.topic()
            || metadata.header.scope != *projection.scope()
            || metadata.header.key_epoch != projection.key_epoch()
            || metadata.header.priority != projection.priority()
            || metadata.header.ttl_ms != projection.ttl_ms()
            || metadata.header.tombstone != projection.tombstone()
            || incoming != projection.accounted_bytes()
        {
            return Err(StoreError::SemanticInvariant(
                "sender custody projection differs from authenticated Event metadata or exact length",
            ));
        }
        let active_epoch = scope_epochs
            .get(projection.scope().as_str())?
            .map(|value| decode_scope_epoch_index(value.value()))
            .transpose()?
            .map_or(1, |(epoch, _)| epoch);
        if filter_inactive
            && (projection.key_epoch() != active_epoch
                || revocations
                    .get(projection.source_publisher().as_slice())?
                    .is_some())
        {
            continue;
        }
        let Some(next_total) = total_bytes.checked_add(incoming) else {
            return Err(StoreError::PayloadByteAccountingOverflow);
        };
        if next_total > limits.max_total_payload_bytes() {
            return Err(StoreError::PayloadByteLimitExceeded {
                current: total_bytes,
                incoming,
                limit: limits.max_total_payload_bytes(),
            });
        }
        total_bytes = next_total;
        active.push(projection);
    }
    Ok(active)
}

fn state_sender_inventory_read(
    read: &redb::ReadTransaction,
    limits: StoreLimits,
    filter_inactive: bool,
) -> Result<Vec<StateSenderProjection>, StoreError> {
    let item_limit = limits.max_items().min(MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS);
    let byte_limit = limits
        .max_total_payload_bytes()
        .min(MAX_MUTABLE_NETWORK_BYTES_PER_CLASS);
    let states = read.open_table(STATES)?;
    let state_bytes = read.open_table(STATE_BYTES)?;
    let markers = read.open_table(STATE_ACCEPTANCE_MARKERS)?;
    let revocations = read.open_table(CONTROL_REVOCATIONS)?;
    let scope_epochs = read.open_table(CONTROL_SCOPE_EPOCHS)?;
    let mut projections = Vec::new();
    let mut total_bytes = 0u64;
    for row in states.iter()? {
        let (key, encoded) = row?;
        let transfer_id = parse_state_transfer_id("State sender inventory", key.value())?;
        let metadata = decode_state_metadata(encoded.value())?;
        if metadata.transfer_id != transfer_id {
            return Err(StoreError::StateInvariant(
                "State sender metadata differs from its table key",
            ));
        }
        let sealed = state_bytes
            .get(key.value())?
            .ok_or(StoreError::StateInvariant(
                "State sender metadata is missing exact source bytes",
            ))?;
        let acceptance_marker = markers.get(key.value())?.map(|value| value.value()).ok_or(
            StoreError::StateInvariant("State sender metadata is missing its acceptance marker"),
        )?;
        if acceptance_marker == 0 {
            return Err(StoreError::StateInvariant(
                "State sender acceptance marker must be nonzero",
            ));
        }
        let exact_len = u64::try_from(sealed.value().len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let active_epoch = scope_epochs
            .get(metadata.header.scope.as_str())?
            .map(|value| decode_scope_epoch_index(value.value()))
            .transpose()?
            .map_or(1, |(epoch, _)| epoch);
        if filter_inactive
            && (metadata.header.key_epoch != active_epoch
                || revocations
                    .get(metadata.header.stamp.dot.publisher.as_slice())?
                    .is_some())
        {
            continue;
        }
        let next_count = projections
            .len()
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if u64::try_from(next_count).map_err(|_| StoreError::ItemCountAccountingOverflow)?
            > item_limit
        {
            return Err(StoreError::ItemLimitExceeded {
                current: u64::try_from(next_count)
                    .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
                limit: item_limit,
            });
        }
        total_bytes = total_bytes
            .checked_add(exact_len)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        if total_bytes > byte_limit {
            return Err(StoreError::PayloadByteLimitExceeded {
                current: total_bytes - exact_len,
                incoming: exact_len,
                limit: byte_limit,
            });
        }
        projections.push(StateSenderProjection {
            transfer_id,
            semantic_id: metadata.semantic_id,
            publisher: metadata.header.stamp.dot.publisher,
            topic: metadata.header.topic,
            scope: metadata.header.scope,
            key_epoch: metadata.header.key_epoch,
            exact_len,
            acceptance_marker,
            metadata_fingerprint: Sha256::digest(encoded.value()).into(),
        });
    }
    for row in state_bytes.iter()? {
        let (key, _) = row?;
        if states.get(key.value())?.is_none() || markers.get(key.value())?.is_none() {
            return Err(StoreError::StateInvariant(
                "State sender source bytes are not atomically paired",
            ));
        }
    }
    for row in markers.iter()? {
        let (key, _) = row?;
        if states.get(key.value())?.is_none() || state_bytes.get(key.value())?.is_none() {
            return Err(StoreError::StateInvariant(
                "State sender acceptance marker is not atomically paired",
            ));
        }
    }
    projections.sort_by_key(StateSenderProjection::transfer_id);
    Ok(projections)
}

fn record_sender_inventory_read(
    read: &redb::ReadTransaction,
    limits: StoreLimits,
    filter_inactive: bool,
) -> Result<Vec<RecordSenderProjection>, StoreError> {
    let item_limit = limits.max_items().min(MAX_MUTABLE_NETWORK_ITEMS_PER_CLASS);
    let byte_limit = limits
        .max_total_payload_bytes()
        .min(MAX_MUTABLE_NETWORK_BYTES_PER_CLASS);
    let records = read.open_table(RECORDS)?;
    let record_bytes = read.open_table(RECORD_BYTES)?;
    let markers = read.open_table(RECORD_ACCEPTANCE_MARKERS)?;
    let revocations = read.open_table(CONTROL_REVOCATIONS)?;
    let scope_epochs = read.open_table(CONTROL_SCOPE_EPOCHS)?;
    let mut projections = Vec::new();
    let mut total_bytes = 0u64;
    for row in records.iter()? {
        let (key, encoded) = row?;
        let transfer_id = parse_record_transfer_id("Record sender inventory", key.value())?;
        let metadata = decode_record_metadata(encoded.value())?;
        if metadata.transfer_id != transfer_id {
            return Err(StoreError::RecordInvariant(
                "Record sender metadata differs from its table key",
            ));
        }
        let sealed = record_bytes
            .get(key.value())?
            .ok_or(StoreError::RecordInvariant(
                "Record sender metadata is missing exact source bytes",
            ))?;
        let acceptance_marker = markers.get(key.value())?.map(|value| value.value()).ok_or(
            StoreError::RecordInvariant("Record sender metadata is missing its acceptance marker"),
        )?;
        if acceptance_marker == 0 {
            return Err(StoreError::RecordInvariant(
                "Record sender acceptance marker must be nonzero",
            ));
        }
        let exact_len = u64::try_from(sealed.value().len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let active_epoch = scope_epochs
            .get(metadata.header.scope.as_str())?
            .map(|value| decode_scope_epoch_index(value.value()))
            .transpose()?
            .map_or(1, |(epoch, _)| epoch);
        if filter_inactive
            && (metadata.header.key_epoch != active_epoch
                || revocations
                    .get(metadata.header.stamp.dot.publisher.as_slice())?
                    .is_some())
        {
            continue;
        }
        let next_count = projections
            .len()
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if u64::try_from(next_count).map_err(|_| StoreError::ItemCountAccountingOverflow)?
            > item_limit
        {
            return Err(StoreError::ItemLimitExceeded {
                current: u64::try_from(next_count)
                    .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
                limit: item_limit,
            });
        }
        total_bytes = total_bytes
            .checked_add(exact_len)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        if total_bytes > byte_limit {
            return Err(StoreError::PayloadByteLimitExceeded {
                current: total_bytes - exact_len,
                incoming: exact_len,
                limit: byte_limit,
            });
        }
        projections.push(RecordSenderProjection {
            transfer_id,
            semantic_id: metadata.semantic_id,
            publisher: metadata.header.stamp.dot.publisher,
            topic: metadata.header.topic,
            scope: metadata.header.scope,
            key_epoch: metadata.header.key_epoch,
            exact_len,
            acceptance_marker,
            metadata_fingerprint: Sha256::digest(encoded.value()).into(),
        });
    }
    for row in record_bytes.iter()? {
        let (key, _) = row?;
        if records.get(key.value())?.is_none() || markers.get(key.value())?.is_none() {
            return Err(StoreError::RecordInvariant(
                "Record sender source bytes are not atomically paired",
            ));
        }
    }
    for row in markers.iter()? {
        let (key, _) = row?;
        if records.get(key.value())?.is_none() || record_bytes.get(key.value())?.is_none() {
            return Err(StoreError::RecordInvariant(
                "Record sender acceptance marker is not atomically paired",
            ));
        }
    }
    projections.sort_by_key(RecordSenderProjection::transfer_id);
    Ok(projections)
}

fn transfer_inventory_read(read: &redb::ReadTransaction) -> Result<EventInventory, StoreError> {
    let events = read.open_table(EVENTS)?;
    let event_bytes = read.open_table(EVENT_BYTES)?;
    let event_markers = read.open_table(EVENT_ACCEPTANCE_MARKERS)?;
    let route_cache = read.open_table(ROUTE_CACHE)?;
    let route_claims = read.open_table(ROUTE_CACHE_CLAIMS)?;
    let mut ids = std::collections::BTreeSet::new();
    for row in events.iter()? {
        let (key, _) = row?;
        let transfer_id = parse_transfer_id("Event metadata table", key.value())?;
        if !custody::sender_row_live_read(read, CustodyObjectKey::event(transfer_id))? {
            if custody::retired_event_read(read, transfer_id)?.is_some()
                && (event_bytes.get(key.value())?.is_some()
                    || event_markers.get(key.value())?.is_none())
            {
                return Err(StoreError::SemanticInvariant(
                    "retired Event inventory fence is inconsistent",
                ));
            }
            continue;
        }
        if event_bytes.get(key.value())?.is_none() || event_markers.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "Event inventory row is not atomically paired",
            ));
        }
        ids.insert(transfer_id);
    }
    for row in event_bytes.iter()? {
        let (key, _) = row?;
        if events.get(key.value())?.is_none() || event_markers.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "Event exact bytes are not atomically paired",
            ));
        }
    }
    for row in event_markers.iter()? {
        let (key, _) = row?;
        let transfer_id = parse_transfer_id("Event marker table", key.value())?;
        if events.get(key.value())?.is_none()
            || (event_bytes.get(key.value())?.is_none()
                && custody::retired_event_read(read, transfer_id)?.is_none())
        {
            return Err(StoreError::SemanticInvariant(
                "Event acceptance marker is not atomically paired",
            ));
        }
    }
    for row in route_cache.iter()? {
        let (key, _) = row?;
        if route_claims.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "route-cache bytes are missing their route claim",
            ));
        }
        let transfer_id = parse_transfer_id("route Event cache", key.value())?;
        if !custody::sender_row_live_read(read, CustodyObjectKey::route_event(transfer_id))? {
            continue;
        }
        if !ids.insert(transfer_id) {
            return Err(StoreError::SemanticInvariant(
                "one transfer identity exists in semantic and route-cache namespaces",
            ));
        }
    }
    for row in route_claims.iter()? {
        let (key, _) = row?;
        if route_cache.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "route-cache claim is missing exact source bytes",
            ));
        }
    }
    Ok(EventInventory(ids.into_iter().collect()))
}

fn event_gap_scan_plan_read(
    read: &redb::ReadTransaction,
    control_policy: ControlPolicySnapshot,
    publisher: NodeId,
    topic: &Topic,
    scope: &Scope,
    after_sequence: u64,
    scan_limit: usize,
) -> Result<EventGapScanPlan, StoreError> {
    let stream = event_stream_key(publisher, topic, scope)?;
    let high_water = read
        .open_table(EVENT_HIGH_WATER)?
        .get(stream.as_slice())?
        .map_or(0, |value| value.value());
    let start = accepted_event_key(publisher, topic, scope, after_sequence)?;
    let accepted = read.open_table(ACCEPTED_EVENTS)?;
    let bounds = (
        std::ops::Bound::Excluded(start.as_slice()),
        std::ops::Bound::<&[u8]>::Unbounded,
    );
    let mut candidates = Vec::with_capacity(scan_limit);
    let mut has_more = false;
    let mut scanned_through = after_sequence;
    for (scanned_rows, row) in accepted.range(bounds)?.enumerate() {
        let (key, value) = row?;
        let key = key.value();
        if !key.starts_with(&stream) {
            break;
        }
        if key.len() != stream.len() + 8 {
            return Err(StoreError::SemanticInvariant(
                "accepted Event stream position has invalid length",
            ));
        }
        let sequence = u64::from_be_bytes(
            key[stream.len()..]
                .try_into()
                .expect("validated Event sequence suffix"),
        );
        if sequence <= after_sequence || sequence > high_water {
            return Err(StoreError::SemanticInvariant(
                "accepted Event stream position disagrees with its scan boundary or high-water",
            ));
        }
        if scanned_rows == scan_limit {
            has_more = true;
            break;
        }
        scanned_through = sequence;
        let semantic_id = parse_semantic_id("accepted Event table", value.value())?;
        let transfer_id = read
            .open_table(SEMANTIC_ITEMS)?
            .get(semantic_id.as_bytes().as_slice())?
            .map(|value| parse_transfer_id("semantic item table", value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "accepted Event stream position points to a missing semantic index",
            ))?;
        let encoded = read
            .open_table(EVENTS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or(StoreError::SemanticInvariant(
                "accepted Event stream position points to missing metadata",
            ))?;
        let metadata = decode_event_metadata(&encoded)?;
        if metadata.semantic_id != semantic_id
            || metadata.header.stamp.dot.publisher != publisher
            || metadata.header.topic != *topic
            || metadata.header.scope != *scope
            || event_sequence(&metadata.header)? != sequence
        {
            return Err(StoreError::SemanticInvariant(
                "accepted Event stream position differs from its semantic metadata",
            ));
        }
        if !custody::sender_row_live_read(read, CustodyObjectKey::event(transfer_id))? {
            continue;
        }
        let Some(event) = load_event_from_read(read, transfer_id)? else {
            if custody::retired_event_read(read, transfer_id)?.is_none() {
                return Err(StoreError::SemanticInvariant(
                    "accepted Event stream position points to missing non-retired bytes",
                ));
            }
            continue;
        };
        if event.semantic_id != semantic_id
            || event.header.stamp.dot.publisher != publisher
            || event.header.topic != *topic
            || event.header.scope != *scope
            || event_sequence(&event.header)? != sequence
        {
            return Err(StoreError::SemanticInvariant(
                "accepted Event stream position differs from its semantic Event",
            ));
        }
        candidates.push(EventGapCandidate { sequence, event });
    }
    if (has_more && high_water <= scanned_through) || (!has_more && high_water > scanned_through) {
        return Err(StoreError::SemanticInvariant(
            "Event stream high-water differs from its accepted positions",
        ));
    }
    Ok(EventGapScanPlan {
        control_policy,
        publisher,
        topic: topic.clone(),
        scope: scope.clone(),
        after_sequence,
        scan_limit,
        candidates,
        scanned_through,
        high_water,
        has_more,
    })
}

fn events_after_read(
    read: &redb::ReadTransaction,
    after_acceptance_marker: u64,
    limit: usize,
) -> Result<Vec<StoredEvent>, StoreError> {
    let events = read.open_table(EVENTS)?;
    let event_bytes = read.open_table(EVENT_BYTES)?;
    let markers = read.open_table(EVENT_ACCEPTANCE_MARKERS)?;
    let mut page = Vec::new();
    for row in events.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_transfer_id("Event metadata table", key.value())?;
        let marker = markers.get(key.value())?.map(|value| value.value()).ok_or(
            StoreError::SemanticInvariant("Event page row is missing its acceptance marker"),
        )?;
        if marker <= after_acceptance_marker {
            continue;
        }
        let Some(sealed) = event_bytes
            .get(key.value())?
            .map(|value| value.value().to_vec())
        else {
            if custody::retired_event_read(read, transfer_id)?.is_some() {
                continue;
            }
            return Err(StoreError::SemanticInvariant(
                "Event page row is missing non-retired exact source bytes",
            ));
        };
        page.push(decode_stored_event(
            transfer_id,
            value.value(),
            sealed,
            marker,
        )?);
    }
    page.sort_by_key(|event| (event.acceptance_marker, event.transfer_id));
    page.truncate(limit);
    Ok(page)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ZeroizationRecord {
    state: StoreZeroizationState,
    authority: NodeId,
    intent: ZeroizationIntent,
}

fn validate_zeroization_descriptor(
    artifact: ZeroizationArtifact,
    descriptor: &[u8],
) -> Result<(), StoreError> {
    if descriptor.is_empty() || descriptor.len() > MAX_ZEROIZATION_DESCRIPTOR_BYTES {
        return Err(StoreError::InvalidZeroizationDescriptor {
            artifact,
            length: descriptor.len(),
        });
    }
    Ok(())
}

fn zeroization_phase_and_flags(state: StoreZeroizationState) -> Result<(u8, u8), StoreError> {
    match state {
        StoreZeroizationState::Live => Err(StoreError::ZeroizationInvariant(
            "live state must be represented by an absent terminal table",
        )),
        StoreZeroizationState::CleanupPending => Ok((1, 0)),
        StoreZeroizationState::MissionDestroyed => Ok((2, 1)),
        StoreZeroizationState::IdentityDestroyed => Ok((3, 3)),
        StoreZeroizationState::Complete => Ok((4, 3)),
    }
}

fn encode_zeroization_record(record: &ZeroizationRecord) -> Result<Vec<u8>, StoreError> {
    let (phase, flags) = zeroization_phase_and_flags(record.state)?;
    let mission = record.intent.descriptor(ZeroizationArtifact::MissionBundle);
    let identity = record
        .intent
        .descriptor(ZeroizationArtifact::CarrierIdentity);
    validate_zeroization_descriptor(ZeroizationArtifact::MissionBundle, mission)?;
    validate_zeroization_descriptor(ZeroizationArtifact::CarrierIdentity, identity)?;
    let mission_len =
        u32::try_from(mission.len()).map_err(|_| StoreError::InvalidZeroizationDescriptor {
            artifact: ZeroizationArtifact::MissionBundle,
            length: mission.len(),
        })?;
    let identity_len =
        u32::try_from(identity.len()).map_err(|_| StoreError::InvalidZeroizationDescriptor {
            artifact: ZeroizationArtifact::CarrierIdentity,
            length: identity.len(),
        })?;
    let mut encoded = Vec::with_capacity(
        ZEROIZATION_HEADER_BYTES + mission.len() + identity.len() + ZEROIZATION_DIGEST_BYTES,
    );
    encoded.extend_from_slice(ZEROIZATION_MAGIC);
    encoded.push(phase);
    encoded.push(flags);
    encoded.extend_from_slice(record.authority.as_slice());
    encoded.extend_from_slice(&mission_len.to_be_bytes());
    encoded.extend_from_slice(&identity_len.to_be_bytes());
    encoded.extend_from_slice(mission);
    encoded.extend_from_slice(identity);
    let digest: [u8; ZEROIZATION_DIGEST_BYTES] = Sha256::digest(&encoded).into();
    encoded.extend_from_slice(&digest);
    Ok(encoded)
}

fn decode_zeroization_record(encoded: &[u8]) -> Result<ZeroizationRecord, StoreError> {
    if encoded.len() > MAX_ZEROIZATION_RECORD_BYTES {
        return Err(StoreError::ZeroizationInvariant(
            "terminal record exceeds maximum encoded length",
        ));
    }
    if encoded.len() < ZEROIZATION_HEADER_BYTES + ZEROIZATION_DIGEST_BYTES {
        return Err(StoreError::ZeroizationInvariant(
            "terminal record is shorter than its fixed header and digest",
        ));
    }
    let digest_offset = encoded.len() - ZEROIZATION_DIGEST_BYTES;
    let expected: [u8; ZEROIZATION_DIGEST_BYTES] = Sha256::digest(&encoded[..digest_offset]).into();
    if encoded[digest_offset..] != expected {
        return Err(StoreError::ZeroizationInvariant(
            "terminal record digest does not match its encoded state",
        ));
    }
    if &encoded[..ZEROIZATION_MAGIC.len()] != ZEROIZATION_MAGIC {
        return Err(StoreError::ZeroizationInvariant(
            "terminal record magic or schema version is invalid",
        ));
    }
    let phase = encoded[8];
    let flags = encoded[9];
    let state = match (phase, flags) {
        (1, 0) => StoreZeroizationState::CleanupPending,
        (2, 1) => StoreZeroizationState::MissionDestroyed,
        (3, 3) => StoreZeroizationState::IdentityDestroyed,
        (4, 3) => StoreZeroizationState::Complete,
        _ => {
            return Err(StoreError::ZeroizationInvariant(
                "terminal phase and artifact receipts disagree",
            ));
        }
    };
    let authority = parse_node_id("zeroization mission authority", &encoded[10..42])?;
    let mission_len =
        usize::try_from(u32::from_be_bytes(encoded[42..46].try_into().map_err(
            |_| StoreError::ZeroizationInvariant("invalid mission descriptor length"),
        )?))
        .map_err(|_| StoreError::ZeroizationInvariant("invalid mission descriptor length"))?;
    let identity_len =
        usize::try_from(u32::from_be_bytes(encoded[46..50].try_into().map_err(
            |_| StoreError::ZeroizationInvariant("invalid identity descriptor length"),
        )?))
        .map_err(|_| StoreError::ZeroizationInvariant("invalid identity descriptor length"))?;
    if mission_len == 0 || mission_len > MAX_ZEROIZATION_DESCRIPTOR_BYTES {
        return Err(StoreError::ZeroizationInvariant(
            "terminal mission descriptor length is outside its bound",
        ));
    }
    if identity_len == 0 || identity_len > MAX_ZEROIZATION_DESCRIPTOR_BYTES {
        return Err(StoreError::ZeroizationInvariant(
            "terminal identity descriptor length is outside its bound",
        ));
    }
    let payload_len =
        mission_len
            .checked_add(identity_len)
            .ok_or(StoreError::ZeroizationInvariant(
                "terminal descriptor lengths overflow",
            ))?;
    if ZEROIZATION_HEADER_BYTES.checked_add(payload_len) != Some(digest_offset) {
        return Err(StoreError::ZeroizationInvariant(
            "terminal descriptor lengths do not match the record",
        ));
    }
    let mission_end = ZEROIZATION_HEADER_BYTES + mission_len;
    let intent = ZeroizationIntent::new(
        encoded[ZEROIZATION_HEADER_BYTES..mission_end].to_vec(),
        encoded[mission_end..digest_offset].to_vec(),
    )
    .map_err(|_| StoreError::ZeroizationInvariant("terminal artifact descriptor is invalid"))?;
    Ok(ZeroizationRecord {
        state,
        authority,
        intent,
    })
}

fn inspect_zeroization_readable(
    database: &impl ReadableDatabase,
) -> Result<StoreZeroizationStatus, StoreError> {
    let read = database.begin_read()?;
    inspect_zeroization_read(&read)
}

fn inspect_zeroization_read(
    read: &redb::ReadTransaction,
) -> Result<StoreZeroizationStatus, StoreError> {
    let multimap_names = read
        .list_multimap_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if multimap_names.contains(ZEROIZATION.name()) {
        return Err(StoreError::ZeroizationInvariant(
            "reserved terminal table name has the wrong table kind",
        ));
    }
    if multimap_names.contains(SEMANTIC_DOMAIN.name()) {
        return Err(StoreError::SemanticInvariant(
            "semantic mission domain has the wrong table kind",
        ));
    }
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let mission_authority = if table_names.contains(SEMANTIC_DOMAIN.name()) {
        let domain = read.open_table(SEMANTIC_DOMAIN)?;
        domain
            .get(MISSION_AUTHORITY_ID)?
            .map(|value| parse_node_id("semantic mission authority", value.value()))
            .transpose()?
    } else {
        None
    };
    inspect_mutable_transfer_cursors_read(read, mission_authority)?;
    inspect_event_page_attempt_cursors_read(read, mission_authority)?;
    if !table_names.contains(ZEROIZATION.name()) {
        return Ok(StoreZeroizationStatus {
            state: StoreZeroizationState::Live,
            mission_authority,
            intent: None,
        });
    }
    let terminal = read.open_table(ZEROIZATION)?;
    if terminal.len()? != 1 {
        return Err(StoreError::ZeroizationInvariant(
            "terminal table must contain exactly one state record",
        ));
    }
    let encoded = terminal
        .get(ZEROIZATION_STATE_KEY)?
        .ok_or(StoreError::ZeroizationInvariant(
            "terminal table is missing its state record",
        ))?;
    let record = decode_zeroization_record(encoded.value())?;
    if mission_authority != Some(record.authority) {
        return Err(StoreError::ZeroizationInvariant(
            "terminal authority differs from the stable mission binding",
        ));
    }
    Ok(StoreZeroizationStatus {
        state: record.state,
        mission_authority,
        intent: Some(record.intent),
    })
}

fn zeroization_record_write(
    write: &redb::WriteTransaction,
) -> Result<Option<ZeroizationRecord>, StoreError> {
    if write
        .list_multimap_tables()?
        .any(|table| table.name() == ZEROIZATION.name())
    {
        return Err(StoreError::ZeroizationInvariant(
            "reserved terminal table name has the wrong table kind",
        ));
    }
    let present = write
        .list_tables()?
        .any(|table| table.name() == ZEROIZATION.name());
    if !present {
        return Ok(None);
    }
    let terminal = write.open_table(ZEROIZATION)?;
    if terminal.len()? != 1 {
        return Err(StoreError::ZeroizationInvariant(
            "terminal table must contain exactly one state record",
        ));
    }
    let encoded = terminal
        .get(ZEROIZATION_STATE_KEY)?
        .ok_or(StoreError::ZeroizationInvariant(
            "terminal table is missing its state record",
        ))?;
    Ok(Some(decode_zeroization_record(encoded.value())?))
}

fn enforce_live_write(write: &redb::WriteTransaction) -> Result<(), StoreError> {
    match zeroization_record_write(write)? {
        None => Ok(()),
        Some(record) => Err(StoreError::StoreZeroized(record.state)),
    }
}

fn require_zeroization_authority(
    write: &redb::WriteTransaction,
    authority: NodeId,
) -> Result<(), StoreError> {
    match read_mission_binding(write)? {
        Some(bound) if bound == authority => Ok(()),
        Some(bound) => Err(StoreError::MissionAuthorityMismatch {
            bound,
            received: authority,
        }),
        None => Err(StoreError::MissionNotBound),
    }
}

fn write_zeroization_record(
    write: &redb::WriteTransaction,
    record: &ZeroizationRecord,
) -> Result<(), StoreError> {
    let encoded = encode_zeroization_record(record)?;
    let mut terminal = write.open_table(ZEROIZATION)?;
    terminal.insert(ZEROIZATION_STATE_KEY, encoded.as_slice())?;
    Ok(())
}

fn begin_zeroization_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    intent: &ZeroizationIntent,
) -> Result<BeginZeroizationOutcome, StoreError> {
    require_zeroization_authority(write, authority)?;
    if let Some(record) = zeroization_record_write(write)? {
        if record.authority != authority {
            return Err(StoreError::ZeroizationInvariant(
                "terminal authority differs from the cleanup handle",
            ));
        }
        if &record.intent != intent {
            return Err(StoreError::ZeroizationIntentConflict);
        }
        return Ok(BeginZeroizationOutcome::AlreadyStarted(record.state));
    }
    write_zeroization_record(
        write,
        &ZeroizationRecord {
            state: StoreZeroizationState::CleanupPending,
            authority,
            intent: intent.clone(),
        },
    )?;
    Ok(BeginZeroizationOutcome::EnteredCleanupPending)
}

fn mark_artifact_destroyed_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    artifact: ZeroizationArtifact,
) -> Result<ArtifactDestructionOutcome, StoreError> {
    require_zeroization_authority(write, authority)?;
    let mut record = zeroization_record_write(write)?.ok_or(
        StoreError::ZeroizationOrderViolation("terminal cleanup has not begun"),
    )?;
    if record.authority != authority {
        return Err(StoreError::ZeroizationInvariant(
            "terminal authority differs from the cleanup handle",
        ));
    }
    let next = match (artifact, record.state) {
        (ZeroizationArtifact::MissionBundle, StoreZeroizationState::CleanupPending) => {
            StoreZeroizationState::MissionDestroyed
        }
        (ZeroizationArtifact::MissionBundle, _) if record.state.mission_destroyed() => {
            return Ok(ArtifactDestructionOutcome::AlreadyMarked);
        }
        (ZeroizationArtifact::CarrierIdentity, StoreZeroizationState::CleanupPending) => {
            return Err(StoreError::ZeroizationOrderViolation(
                "mission bundle must be destroyed before carrier identity",
            ));
        }
        (ZeroizationArtifact::CarrierIdentity, StoreZeroizationState::MissionDestroyed) => {
            StoreZeroizationState::IdentityDestroyed
        }
        (ZeroizationArtifact::CarrierIdentity, _) if record.state.identity_destroyed() => {
            return Ok(ArtifactDestructionOutcome::AlreadyMarked);
        }
        _ => {
            return Err(StoreError::ZeroizationInvariant(
                "terminal artifact state cannot advance",
            ));
        }
    };
    record.state = next;
    write_zeroization_record(write, &record)?;
    Ok(ArtifactDestructionOutcome::Marked)
}

fn finalize_zeroization_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
) -> Result<FinalizeZeroizationOutcome, StoreError> {
    require_zeroization_authority(write, authority)?;
    let mut record = zeroization_record_write(write)?.ok_or(
        StoreError::ZeroizationOrderViolation("terminal cleanup has not begun"),
    )?;
    if record.authority != authority {
        return Err(StoreError::ZeroizationInvariant(
            "terminal authority differs from the cleanup handle",
        ));
    }
    match record.state {
        StoreZeroizationState::IdentityDestroyed => {
            record.state = StoreZeroizationState::Complete;
            write_zeroization_record(write, &record)?;
            Ok(FinalizeZeroizationOutcome::Finalized)
        }
        StoreZeroizationState::Complete => Ok(FinalizeZeroizationOutcome::AlreadyComplete),
        _ => Err(StoreError::ZeroizationOrderViolation(
            "both artifact destruction receipts are required before finalization",
        )),
    }
}

fn reject_terminal_normal_open(path: &Path) -> Result<(), StoreError> {
    let status = Store::inspect_zeroization_state(path)?;
    if status.state.is_terminal() {
        Err(StoreError::StoreZeroized(status.state))
    } else {
        Ok(())
    }
}

fn encode_security_profile_policy_binding(binding: SecurityProfilePolicyBinding) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(SECURITY_PROFILE_POLICY_RECORD_BYTES);
    encoded.extend_from_slice(SECURITY_PROFILE_POLICY_MAGIC);
    encoded.extend_from_slice(binding.mission_authority.as_slice());
    encoded.extend_from_slice(&binding.profile_id.to_be_bytes());
    encoded.extend_from_slice(&binding.policy_generation.to_be_bytes());
    debug_assert_eq!(encoded.len(), SECURITY_PROFILE_POLICY_BODY_BYTES);
    let mut digest = Sha256::new();
    digest.update(SECURITY_PROFILE_POLICY_DIGEST_DOMAIN);
    digest.update(&encoded);
    encoded.extend_from_slice(&digest.finalize());
    debug_assert_eq!(encoded.len(), SECURITY_PROFILE_POLICY_RECORD_BYTES);
    encoded
}

fn decode_security_profile_policy_binding(
    encoded: &[u8],
) -> Result<SecurityProfilePolicyBinding, StoreError> {
    if encoded.len() != SECURITY_PROFILE_POLICY_RECORD_BYTES {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding record has invalid length",
        ));
    }
    if &encoded[..SECURITY_PROFILE_POLICY_MAGIC.len()] != SECURITY_PROFILE_POLICY_MAGIC {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding record has invalid version magic",
        ));
    }
    let mut digest = Sha256::new();
    digest.update(SECURITY_PROFILE_POLICY_DIGEST_DOMAIN);
    digest.update(&encoded[..SECURITY_PROFILE_POLICY_BODY_BYTES]);
    let expected_digest: [u8; 32] = digest.finalize().into();
    if &encoded[SECURITY_PROFILE_POLICY_BODY_BYTES..] != expected_digest.as_slice() {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding record checksum does not match",
        ));
    }
    let authority_start = SECURITY_PROFILE_POLICY_MAGIC.len();
    let authority_end = authority_start + 32;
    let mission_authority = encoded[authority_start..authority_end]
        .try_into()
        .map_err(|_| {
            StoreError::SecurityProfilePolicyInvariant(
                "binding record has invalid mission authority",
            )
        })?;
    let profile_end = authority_end + 2;
    let profile_id = u16::from_be_bytes(encoded[authority_end..profile_end].try_into().map_err(
        |_| {
            StoreError::SecurityProfilePolicyInvariant(
                "binding record has invalid profile identifier",
            )
        },
    )?);
    let policy_generation = u64::from_be_bytes(
        encoded[profile_end..SECURITY_PROFILE_POLICY_BODY_BYTES]
            .try_into()
            .map_err(|_| {
                StoreError::SecurityProfilePolicyInvariant(
                    "binding record has invalid policy generation",
                )
            })?,
    );
    if policy_generation == 0 {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding policy generation must be nonzero",
        ));
    }
    Ok(SecurityProfilePolicyBinding {
        mission_authority,
        profile_id,
        policy_generation,
    })
}

fn validate_security_profile_policy_mission(
    binding: SecurityProfilePolicyBinding,
    mission_authority: Option<NodeId>,
) -> Result<(), StoreError> {
    match mission_authority {
        Some(authority) if authority == binding.mission_authority => Ok(()),
        Some(_) => Err(StoreError::SecurityProfilePolicyInvariant(
            "binding authority differs from the stable mission authority",
        )),
        None => Err(StoreError::SecurityProfilePolicyInvariant(
            "binding exists without a stable mission authority",
        )),
    }
}

fn validate_security_profile_policy_expectation(
    current: SecurityProfilePolicyBinding,
    expected: SecurityProfilePolicyExpectation,
) -> Result<bool, StoreError> {
    if current.mission_authority != expected.binding.mission_authority {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding authority differs from the requested mission authority",
        ));
    }
    if current.profile_id != expected.binding.profile_id {
        return Err(StoreError::SecurityProfileMismatch {
            bound: current.profile_id,
            received: expected.binding.profile_id,
        });
    }
    if expected.binding.policy_generation < current.policy_generation {
        return Err(StoreError::SecurityPolicyGenerationRollback {
            high_water: current.policy_generation,
            received: expected.binding.policy_generation,
        });
    }
    if expected.binding.policy_generation == current.policy_generation {
        return Ok(false);
    }
    match expected.mode {
        SecurityProfilePolicyOpenMode::InitializeOrValidate => {
            Err(StoreError::SecurityPolicyGenerationAdvanceRequired {
                high_water: current.policy_generation,
                received: expected.binding.policy_generation,
            })
        }
        SecurityProfilePolicyOpenMode::BindOrAdvance => Ok(true),
    }
}

fn inspect_security_profile_policy_read(
    read: &redb::ReadTransaction,
    mission_authority: Option<NodeId>,
) -> Result<Option<SecurityProfilePolicyBinding>, StoreError> {
    if read
        .list_multimap_tables()?
        .any(|table| table.name() == SECURITY_PROFILE_POLICY.name())
    {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding table has the wrong table kind",
        ));
    }
    if !read
        .list_tables()?
        .any(|table| table.name() == SECURITY_PROFILE_POLICY.name())
    {
        return Ok(None);
    }
    let table = read.open_table(SECURITY_PROFILE_POLICY)?;
    if table.len()? != 1 {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding table must contain exactly one record",
        ));
    }
    let encoded = table.get(SECURITY_PROFILE_POLICY_KEY)?.ok_or(
        StoreError::SecurityProfilePolicyInvariant("binding table is missing its canonical record"),
    )?;
    let binding = decode_security_profile_policy_binding(encoded.value())?;
    validate_security_profile_policy_mission(binding, mission_authority)?;
    Ok(Some(binding))
}

fn inspect_security_profile_policy_write(
    write: &redb::WriteTransaction,
    mission_authority: Option<NodeId>,
) -> Result<Option<SecurityProfilePolicyBinding>, StoreError> {
    if write
        .list_multimap_tables()?
        .any(|table| table.name() == SECURITY_PROFILE_POLICY.name())
    {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding table has the wrong table kind",
        ));
    }
    if !write
        .list_tables()?
        .any(|table| table.name() == SECURITY_PROFILE_POLICY.name())
    {
        return Ok(None);
    }
    let table = write.open_table(SECURITY_PROFILE_POLICY)?;
    if table.len()? != 1 {
        return Err(StoreError::SecurityProfilePolicyInvariant(
            "binding table must contain exactly one record",
        ));
    }
    let encoded = table.get(SECURITY_PROFILE_POLICY_KEY)?.ok_or(
        StoreError::SecurityProfilePolicyInvariant("binding table is missing its canonical record"),
    )?;
    let binding = decode_security_profile_policy_binding(encoded.value())?;
    validate_security_profile_policy_mission(binding, mission_authority)?;
    Ok(Some(binding))
}

fn inspect_security_profile_policy_read_only(
    path: &Path,
) -> Result<Option<SecurityProfilePolicyBinding>, StoreError> {
    let database = redb::Builder::new().open_read_only(path)?;
    let read = database.begin_read()?;
    let mission_authority = if read
        .list_tables()?
        .any(|table| table.name() == SEMANTIC_DOMAIN.name())
    {
        let domain = read.open_table(SEMANTIC_DOMAIN)?;
        domain
            .get(MISSION_AUTHORITY_ID)?
            .map(|value| parse_node_id("semantic mission authority", value.value()))
            .transpose()?
    } else {
        None
    };
    inspect_security_profile_policy_read(&read, mission_authority)
}

fn bind_security_profile_policy_write(
    write: &redb::WriteTransaction,
    expected: SecurityProfilePolicyExpectation,
) -> Result<(), StoreError> {
    let mission_authority = read_mission_binding(write)?;
    let current = inspect_security_profile_policy_write(write, mission_authority)?;
    match current {
        Some(current) => {
            if validate_security_profile_policy_expectation(current, expected)? {
                let encoded = encode_security_profile_policy_binding(expected.binding);
                write
                    .open_table(SECURITY_PROFILE_POLICY)?
                    .insert(SECURITY_PROFILE_POLICY_KEY, encoded.as_slice())?;
            }
        }
        None => {
            if let Some(authority) = mission_authority
                && authority != expected.binding.mission_authority
            {
                return Err(StoreError::MissionAuthorityMismatch {
                    bound: authority,
                    received: expected.binding.mission_authority,
                });
            }
            let encoded = encode_security_profile_policy_binding(expected.binding);
            write
                .open_table(SECURITY_PROFILE_POLICY)?
                .insert(SECURITY_PROFILE_POLICY_KEY, encoded.as_slice())?;
        }
    }
    Ok(())
}

fn inspect_mission_binding_read_only(path: &Path) -> Result<Option<NodeId>, StoreError> {
    let database = redb::Builder::new().open_read_only(path)?;
    inspect_mission_binding_read(&database.begin_read()?)
}

fn inspect_mission_binding_read(
    read: &redb::ReadTransaction,
) -> Result<Option<NodeId>, StoreError> {
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let binding = if table_names.contains(SEMANTIC_DOMAIN.name()) {
        let domain = read.open_table(SEMANTIC_DOMAIN)?;
        domain
            .get(MISSION_AUTHORITY_ID)?
            .map(|value| parse_node_id("semantic mission authority", value.value()))
            .transpose()?
    } else {
        None
    };
    if binding.is_none() {
        if table_names.contains(EVENT_OPERATIONS.name())
            && read.open_table(EVENT_OPERATIONS)?.len()? != 0
        {
            return Err(StoreError::EventOperationMigrationMissingMissionBinding);
        }
        let semantic_rows = if table_names.contains(EVENTS.name()) {
            read.open_table(EVENTS)?.len()?
        } else {
            0
        };
        let state_rows = if table_names.contains(STATES.name()) {
            read.open_table(STATES)?.len()?
        } else {
            0
        };
        let record_rows = if table_names.contains(RECORDS.name()) {
            read.open_table(RECORDS)?.len()?
        } else {
            0
        };
        let blob_publication_rows = if table_names.contains(blob::BLOB_PUBLICATIONS.name()) {
            read.open_table(blob::BLOB_PUBLICATIONS)?.len()?
        } else {
            0
        };
        let blob_import_rows = if table_names.contains(blob::BLOB_IMPORTS.name()) {
            read.open_table(blob::BLOB_IMPORTS)?.len()?
        } else {
            0
        };
        let blob_chunk_rows = if table_names.contains(blob::BLOB_CHUNKS.name()) {
            read.open_table(blob::BLOB_CHUNKS)?.len()?
        } else {
            0
        };
        let cached_rows = if table_names.contains(ROUTE_CACHE.name()) {
            read.open_table(ROUTE_CACHE)?.len()?
        } else {
            0
        };
        let control_rows = if table_names.contains(CONTROL_RECORDS.name()) {
            read.open_table(CONTROL_RECORDS)?.len()?
        } else {
            0
        };
        let cursor_rows = if table_names.contains(MUTABLE_TRANSFER_CURSORS.name()) {
            read.open_table(MUTABLE_TRANSFER_CURSORS)?.len()?
        } else {
            0
        };
        let event_attempt_cursor_rows = if table_names.contains(EVENT_PAGE_ATTEMPT_CURSORS.name()) {
            read.open_table(EVENT_PAGE_ATTEMPT_CURSORS)?.len()?
        } else {
            0
        };
        if semantic_rows != 0
            || state_rows != 0
            || record_rows != 0
            || blob_publication_rows != 0
            || blob_import_rows != 0
            || blob_chunk_rows != 0
            || cached_rows != 0
            || control_rows != 0
            || cursor_rows != 0
            || event_attempt_cursor_rows != 0
        {
            return Err(StoreError::SemanticInvariant(
                "unbound store contains mission-scoped Event, State, Record, Blob, or control state",
            ));
        }
    }
    Ok(binding)
}

fn inspect_control_state_read_only(path: &Path) -> Result<(), StoreError> {
    let database = redb::Builder::new().open_read_only(path)?;
    let read = database.begin_read()?;
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let mission_authority = if table_names.contains(SEMANTIC_DOMAIN.name()) {
        let domain = read.open_table(SEMANTIC_DOMAIN)?;
        domain
            .get(MISSION_AUTHORITY_ID)?
            .map(|value| parse_node_id("semantic mission authority", value.value()))
            .transpose()?
    } else {
        None
    };
    inspect_control_tables(&read, mission_authority)?;
    Ok(())
}

fn check_expected_mission_binding(
    write: &redb::WriteTransaction,
    expected: NodeId,
) -> Result<(), StoreError> {
    if write
        .list_multimap_tables()?
        .any(|table| table.name() == SEMANTIC_DOMAIN.name())
    {
        return Err(StoreError::SemanticInvariant(
            "semantic mission domain has the wrong table kind",
        ));
    }
    let domain_exists = write
        .list_tables()?
        .any(|table| table.name() == SEMANTIC_DOMAIN.name());
    let bound = if domain_exists {
        let domain = write.open_table(SEMANTIC_DOMAIN)?;
        domain
            .get(MISSION_AUTHORITY_ID)?
            .map(|value| parse_node_id("semantic mission authority", value.value()))
            .transpose()?
    } else {
        None
    };
    match bound {
        Some(bound) if bound != expected => Err(StoreError::MissionAuthorityMismatch {
            bound,
            received: expected,
        }),
        Some(_) | None => Ok(()),
    }
}

fn read_mission_binding(write: &redb::WriteTransaction) -> Result<Option<NodeId>, StoreError> {
    let domain = write.open_table(SEMANTIC_DOMAIN)?;
    domain
        .get(MISSION_AUTHORITY_ID)?
        .map(|value| parse_node_id("semantic mission authority", value.value()))
        .transpose()
}

fn read_mission_binding_read(read: &redb::ReadTransaction) -> Result<Option<NodeId>, StoreError> {
    let domain = read.open_table(SEMANTIC_DOMAIN)?;
    domain
        .get(MISSION_AUTHORITY_ID)?
        .map(|value| parse_node_id("semantic mission authority", value.value()))
        .transpose()
}

fn event_page_attempt_cursor_key(
    peer: NodeId,
    priority: Priority,
) -> [u8; EVENT_PAGE_ATTEMPT_CURSOR_KEY_BYTES] {
    let mut key = [0u8; EVENT_PAGE_ATTEMPT_CURSOR_KEY_BYTES];
    key[..32].copy_from_slice(peer.as_slice());
    key[32] = priority as u8;
    key
}

fn encode_event_page_attempt_cursor_value(
    cursor: EventPageAttemptCursor,
) -> [u8; EVENT_PAGE_ATTEMPT_CURSOR_VALUE_BYTES] {
    let mut value = [0u8; EVENT_PAGE_ATTEMPT_CURSOR_VALUE_BYTES];
    value[..32].copy_from_slice(&cursor.last_attempted);
    value[32..40].copy_from_slice(&cursor.acceptance_order.to_be_bytes());
    value[40..48].copy_from_slice(&cursor.attempt_sequence.to_be_bytes());
    value[48..56].copy_from_slice(&cursor.selector_generation.to_be_bytes());
    value[56..64].copy_from_slice(&cursor.emission_generation.to_be_bytes());
    value
}

fn decode_event_page_attempt_cursor_value(
    value: &[u8],
) -> Result<EventPageAttemptCursor, StoreError> {
    let value: [u8; EVENT_PAGE_ATTEMPT_CURSOR_VALUE_BYTES] = value.try_into().map_err(|_| {
        StoreError::EventPageAttemptCursorInvariant(
            "Event-page attempt cursor value has invalid length",
        )
    })?;
    Ok(EventPageAttemptCursor::new(
        value[..32].try_into().expect("fixed Event cursor ID"),
        u64::from_be_bytes(value[32..40].try_into().expect("fixed acceptance order")),
        u64::from_be_bytes(value[40..48].try_into().expect("fixed attempt sequence")),
        u64::from_be_bytes(value[48..56].try_into().expect("fixed selector generation")),
        u64::from_be_bytes(value[56..64].try_into().expect("fixed emission generation")),
    ))
}

fn decode_event_page_attempt_cursor_row(
    key: &[u8],
    value: &[u8],
) -> Result<(NodeId, Priority, EventPageAttemptCursor), StoreError> {
    let key: [u8; EVENT_PAGE_ATTEMPT_CURSOR_KEY_BYTES] = key.try_into().map_err(|_| {
        StoreError::EventPageAttemptCursorInvariant(
            "Event-page attempt cursor key has invalid length",
        )
    })?;
    let peer = key[..32].try_into().map_err(|_| {
        StoreError::EventPageAttemptCursorInvariant(
            "Event-page attempt cursor key has an invalid peer",
        )
    })?;
    let priority =
        Priority::from_wire(key[32]).ok_or(StoreError::EventPageAttemptCursorInvariant(
            "Event-page attempt cursor key has an invalid priority",
        ))?;
    Ok((
        peer,
        priority,
        decode_event_page_attempt_cursor_value(value)?,
    ))
}

#[derive(Default)]
struct EventPageAttemptCursorAudit {
    rows: u64,
    peers: std::collections::BTreeSet<NodeId>,
}

fn audit_event_page_attempt_cursor_rows(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    mission_authority: Option<NodeId>,
) -> Result<EventPageAttemptCursorAudit, StoreError> {
    let rows = table.len()?;
    if rows
        > u64::try_from(MAX_EVENT_PAGE_ATTEMPT_CURSORS)
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(StoreError::EventPageAttemptCursorInvariant(
            "Event-page attempt cursor table exceeds its row bound",
        ));
    }
    if rows != 0 && mission_authority.is_none() {
        return Err(StoreError::EventPageAttemptCursorInvariant(
            "unbound store contains Event-page attempt cursor rows",
        ));
    }
    let mut peers = std::collections::BTreeSet::new();
    for row in table.iter()? {
        let (key, value) = row?;
        let (peer, _, _) = decode_event_page_attempt_cursor_row(key.value(), value.value())?;
        peers.insert(peer);
        if peers.len() > MAX_EVENT_PAGE_ATTEMPT_CURSOR_PEERS {
            return Err(StoreError::EventPageAttemptCursorInvariant(
                "Event-page attempt cursor table exceeds its peer bound",
            ));
        }
    }
    Ok(EventPageAttemptCursorAudit { rows, peers })
}

fn audit_event_page_attempt_cursors_write(
    write: &redb::WriteTransaction,
    mission_authority: Option<NodeId>,
) -> Result<EventPageAttemptCursorAudit, StoreError> {
    if write
        .list_multimap_tables()?
        .any(|table| table.name() == EVENT_PAGE_ATTEMPT_CURSORS.name())
    {
        return Err(StoreError::EventPageAttemptCursorInvariant(
            "Event-page attempt cursor table has the wrong table kind",
        ));
    }
    let table = write.open_table(EVENT_PAGE_ATTEMPT_CURSORS)?;
    audit_event_page_attempt_cursor_rows(&table, mission_authority)
}

fn inspect_event_page_attempt_cursors_read(
    read: &redb::ReadTransaction,
    mission_authority: Option<NodeId>,
) -> Result<EventPageAttemptCursorAudit, StoreError> {
    if read
        .list_multimap_tables()?
        .any(|table| table.name() == EVENT_PAGE_ATTEMPT_CURSORS.name())
    {
        return Err(StoreError::EventPageAttemptCursorInvariant(
            "Event-page attempt cursor table has the wrong table kind",
        ));
    }
    if !read
        .list_tables()?
        .any(|table| table.name() == EVENT_PAGE_ATTEMPT_CURSORS.name())
    {
        return Ok(EventPageAttemptCursorAudit::default());
    }
    let table = read.open_table(EVENT_PAGE_ATTEMPT_CURSORS)?;
    audit_event_page_attempt_cursor_rows(&table, mission_authority)
}

fn mutable_transfer_cursor_key(
    peer: NodeId,
    class: MutableTransferCursorClass,
    mode: MutableTransferCursorMode,
) -> [u8; MUTABLE_TRANSFER_CURSOR_KEY_BYTES] {
    let mut key = [0u8; MUTABLE_TRANSFER_CURSOR_KEY_BYTES];
    key[..32].copy_from_slice(peer.as_slice());
    key[32] = class.tag();
    key[33] = mode.tag();
    key
}

fn decode_mutable_transfer_cursor_row(
    key: &[u8],
    value: &[u8],
) -> Result<
    (
        NodeId,
        MutableTransferCursorClass,
        MutableTransferCursorMode,
        [u8; MUTABLE_TRANSFER_CURSOR_VALUE_BYTES],
    ),
    StoreError,
> {
    let key: [u8; MUTABLE_TRANSFER_CURSOR_KEY_BYTES] = key.try_into().map_err(|_| {
        StoreError::MutableTransferCursorInvariant("mutable-transfer cursor key has invalid length")
    })?;
    let peer: NodeId = key[..32].try_into().map_err(|_| {
        StoreError::MutableTransferCursorInvariant(
            "mutable-transfer cursor key has an invalid peer",
        )
    })?;
    let class = MutableTransferCursorClass::from_tag(key[32])?;
    let mode = MutableTransferCursorMode::from_tag(key[33])?;
    let value = value.try_into().map_err(|_| {
        StoreError::MutableTransferCursorInvariant(
            "mutable-transfer cursor value has invalid length",
        )
    })?;
    Ok((peer, class, mode, value))
}

#[derive(Default)]
struct MutableTransferCursorAudit {
    rows: u64,
    peers: std::collections::BTreeSet<NodeId>,
}

fn audit_mutable_transfer_cursor_rows(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    mission_authority: Option<NodeId>,
) -> Result<MutableTransferCursorAudit, StoreError> {
    let rows = table.len()?;
    if rows
        > u64::try_from(MAX_MUTABLE_TRANSFER_CURSORS)
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(StoreError::MutableTransferCursorInvariant(
            "mutable-transfer cursor table exceeds its row bound",
        ));
    }
    if rows != 0 && mission_authority.is_none() {
        return Err(StoreError::MutableTransferCursorInvariant(
            "unbound store contains mutable-transfer cursor rows",
        ));
    }
    let mut peers = std::collections::BTreeSet::new();
    for row in table.iter()? {
        let (key, value) = row?;
        let (peer, _, _, _) = decode_mutable_transfer_cursor_row(key.value(), value.value())?;
        peers.insert(peer);
        if peers.len() > MAX_MUTABLE_TRANSFER_CURSOR_PEERS {
            return Err(StoreError::MutableTransferCursorInvariant(
                "mutable-transfer cursor table exceeds its peer bound",
            ));
        }
    }
    Ok(MutableTransferCursorAudit { rows, peers })
}

fn audit_mutable_transfer_cursors_write(
    write: &redb::WriteTransaction,
    mission_authority: Option<NodeId>,
) -> Result<MutableTransferCursorAudit, StoreError> {
    if write
        .list_multimap_tables()?
        .any(|table| table.name() == MUTABLE_TRANSFER_CURSORS.name())
    {
        return Err(StoreError::MutableTransferCursorInvariant(
            "mutable-transfer cursor table has the wrong table kind",
        ));
    }
    let table = write.open_table(MUTABLE_TRANSFER_CURSORS)?;
    audit_mutable_transfer_cursor_rows(&table, mission_authority)
}

fn inspect_mutable_transfer_cursors_read(
    read: &redb::ReadTransaction,
    mission_authority: Option<NodeId>,
) -> Result<MutableTransferCursorAudit, StoreError> {
    if read
        .list_multimap_tables()?
        .any(|table| table.name() == MUTABLE_TRANSFER_CURSORS.name())
    {
        return Err(StoreError::MutableTransferCursorInvariant(
            "mutable-transfer cursor table has the wrong table kind",
        ));
    }
    if !read
        .list_tables()?
        .any(|table| table.name() == MUTABLE_TRANSFER_CURSORS.name())
    {
        return Ok(MutableTransferCursorAudit::default());
    }
    let table = read.open_table(MUTABLE_TRANSFER_CURSORS)?;
    audit_mutable_transfer_cursor_rows(&table, mission_authority)
}

fn require_mutable_transfer_cursor_mission_read(
    read: &redb::ReadTransaction,
    expected: NodeId,
) -> Result<(), StoreError> {
    match read_mission_binding_read(read)? {
        Some(bound) if bound == expected => Ok(()),
        Some(bound) => Err(StoreError::MissionAuthorityMismatch {
            bound,
            received: expected,
        }),
        None => Err(StoreError::MissionNotBound),
    }
}

fn require_mutable_transfer_cursor_mission_write(
    write: &redb::WriteTransaction,
    expected: NodeId,
) -> Result<(), StoreError> {
    match read_mission_binding(write)? {
        Some(bound) if bound == expected => Ok(()),
        Some(bound) => Err(StoreError::MissionAuthorityMismatch {
            bound,
            received: expected,
        }),
        None => Err(StoreError::MissionNotBound),
    }
}

#[derive(Default)]
struct StateAuditSnapshot {
    count: u64,
    total_bytes: u64,
    last_marker: u64,
    expected_dots: std::collections::BTreeMap<Vec<u8>, [u8; 32]>,
    expected_publisher_high: std::collections::BTreeMap<Vec<u8>, u64>,
    expected_frontier: std::collections::BTreeMap<Vec<u8>, u64>,
    // Fixed commitments retained after a Blob publication record expires.
    // The Blob lifecycle audit derives these only from a permanent replay dot
    // and its matching causal-fence digest; the final shared audit then
    // requires the exact surviving frontier row.
    historical_frontier: std::collections::BTreeMap<[u8; 32], u64>,
    domain_publishers: std::collections::BTreeMap<Vec<u8>, std::collections::BTreeSet<NodeId>>,
}

fn audit_state_tables(
    write: &redb::WriteTransaction,
) -> Result<(StateAuditSnapshot, bool), StoreError> {
    let exact_legacy_current_extensions = preflight_state_schema_group(write)?;
    if write
        .list_multimap_tables()?
        .any(|table| table.name() == STATE_ACCEPTANCE_ORDER.name())
    {
        return Err(StoreError::StateInvariant(
            "State acceptance-order index has the wrong table kind",
        ));
    }
    let acceptance_order_existed = write
        .list_tables()?
        .any(|table| table.name() == STATE_ACCEPTANCE_ORDER.name());
    if !acceptance_order_existed
        && !state_subscription::state_subscription_schema_wholly_absent_write(write)?
    {
        return Err(StoreError::StateInvariant(
            "State acceptance-order index is missing from current schema",
        ));
    }
    let states = write.open_table(STATES)?;
    let state_bytes = write.open_table(STATE_BYTES)?;
    let state_markers = write.open_table(STATE_ACCEPTANCE_MARKERS)?;
    let mut state_acceptance_order = write.open_table(STATE_ACCEPTANCE_ORDER)?;
    let state_semantic_items = write.open_table(STATE_SEMANTIC_ITEMS)?;
    let state_groups = write.open_table(STATE_GROUP_VERSIONS)?;
    let state_operations = write.open_table(STATE_OPERATIONS)?;
    let events = write.open_table(EVENTS)?;
    let event_semantic_items = write.open_table(SEMANTIC_ITEMS)?;
    let route_cache = write.open_table(ROUTE_CACHE)?;
    let route_claims = write.open_table(ROUTE_CACHE_CLAIMS)?;
    let controls = write.open_table(CONTROL_RECORDS)?;
    let accepted_dots = write.open_table(ACCEPTED_DOTS)?;
    let publisher_high_water = write.open_table(PUBLISHER_HIGH_WATER)?;
    let frontier = write.open_table(CAUSAL_FRONTIER)?;
    // Decode each bounded route claim once; State collision checks below are
    // logarithmic set lookups rather than a State-by-claim nested scan.
    let mut route_semantic_ids = std::collections::BTreeSet::<[u8; 32]>::new();
    for row in route_claims.iter()? {
        let (_, claim) = row?;
        route_semantic_ids.insert(*decode_event_metadata(claim.value())?.semantic_id.as_bytes());
    }

    let mut snapshot = StateAuditSnapshot::default();
    let mut marker_values = std::collections::BTreeSet::new();
    let mut expected_groups = std::collections::BTreeMap::<Vec<u8>, StateTransferId>::new();
    let mut group_counts = std::collections::BTreeMap::<Vec<u8>, usize>::new();
    for row in states.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_state_transfer_id("State metadata table", key.value())?;
        let metadata = decode_state_metadata(value.value())?;
        if metadata.transfer_id != transfer_id {
            return Err(StoreError::StateInvariant(
                "State metadata transfer identity differs from its table key",
            ));
        }
        if events.get(key.value())?.is_some()
            || route_cache.get(key.value())?.is_some()
            || controls.get(key.value())?.is_some()
        {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *transfer_id.as_bytes(),
            });
        }
        let sealed = state_bytes
            .get(key.value())?
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing exact source bytes",
            ))?;
        if StateTransferId::new(Sha256::digest(sealed.value()).into()) != transfer_id {
            return Err(StoreError::StateInvariant(
                "State source bytes fail exact transfer identity audit",
            ));
        }
        let marker = state_markers
            .get(key.value())?
            .map(|value| value.value())
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing its acceptance marker",
            ))?;
        if marker == 0 || !marker_values.insert(marker) {
            return Err(StoreError::StateInvariant(
                "State acceptance markers must be nonzero and unique",
            ));
        }
        let ordered_transfer = state_acceptance_order
            .get(marker)?
            .map(|value| value.value().to_vec());
        match ordered_transfer {
            Some(ordered_transfer) => {
                let ordered_transfer =
                    parse_state_transfer_id("State acceptance-order table", &ordered_transfer)?;
                if ordered_transfer != transfer_id {
                    return Err(StoreError::StateInvariant(
                        "State acceptance-order index differs from its forward marker",
                    ));
                }
            }
            None if acceptance_order_existed => {
                return Err(StoreError::StateInvariant(
                    "State acceptance-order index is missing an accepted State",
                ));
            }
            None => {
                if state_acceptance_order
                    .insert(marker, transfer_id.as_bytes().as_slice())?
                    .is_some()
                {
                    return Err(StoreError::StateInvariant(
                        "State acceptance marker is already indexed to another transfer",
                    ));
                }
            }
        }
        let indexed_transfer = state_semantic_items
            .get(metadata.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_state_transfer_id("State semantic item table", value.value()))
            .transpose()?
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing its semantic item index",
            ))?;
        if indexed_transfer != transfer_id {
            return Err(StoreError::StateInvariant(
                "State semantic item index points to another representation",
            ));
        }
        if event_semantic_items
            .get(metadata.semantic_id.as_bytes().as_slice())?
            .is_some()
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *metadata.semantic_id.as_bytes(),
            });
        }
        if route_semantic_ids.contains(metadata.semantic_id.as_bytes()) {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *metadata.semantic_id.as_bytes(),
            });
        }

        let dot = metadata.header.stamp.dot;
        let dot_key = accepted_dot_key(dot).to_vec();
        if snapshot
            .expected_dots
            .insert(dot_key.clone(), *metadata.semantic_id.as_bytes())
            .is_some()
        {
            return Err(StoreError::StateInvariant(
                "multiple States claim one accepted causal dot",
            ));
        }
        let accepted_semantic = accepted_dots
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing its accepted-dot ledger row",
            ))?;
        if accepted_semantic != *metadata.semantic_id.as_bytes() {
            return Err(StoreError::StateInvariant(
                "accepted-dot ledger points to another semantic item",
            ));
        }

        let group_prefix = state_group_prefix(
            &metadata.header.topic,
            &metadata.header.scope,
            &metadata.header.logical_key,
        )?;
        let group_count = group_counts.entry(group_prefix).or_default();
        *group_count = group_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if *group_count > MAX_STATE_VERSIONS_PER_KEY {
            return Err(StoreError::StateProjectionLimitExceeded {
                current: *group_count,
                limit: MAX_STATE_VERSIONS_PER_KEY,
            });
        }
        let group_key = state_group_version_key(
            &metadata.header.topic,
            &metadata.header.scope,
            &metadata.header.logical_key,
            metadata.semantic_id,
        )?;
        if expected_groups.insert(group_key, transfer_id).is_some() {
            return Err(StoreError::StateInvariant(
                "multiple State versions claim one group index key",
            ));
        }

        let publisher_high = publisher_high_water
            .get(dot.publisher.as_slice())?
            .map_or(0, |value| value.value());
        if publisher_high < dot.counter {
            return Err(StoreError::StateInvariant(
                "publisher high-water is behind an accepted State dot",
            ));
        }
        snapshot
            .expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        let frontier_key = causal_frontier_key(
            &metadata.header.topic,
            &metadata.header.scope,
            dot.publisher,
        )?;
        let direct_frontier = frontier
            .get(frontier_key.as_slice())?
            .map_or(0, |value| value.value());
        if direct_frontier < dot.counter {
            return Err(StoreError::StateInvariant(
                "causal frontier is behind a directly accepted State dot",
            ));
        }
        snapshot
            .expected_frontier
            .entry(frontier_key)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        snapshot
            .domain_publishers
            .entry(event_domain_prefix(
                &metadata.header.topic,
                &metadata.header.scope,
            )?)
            .or_default()
            .insert(dot.publisher);

        snapshot.count = snapshot
            .count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        snapshot.total_bytes = snapshot
            .total_bytes
            .checked_add(
                u64::try_from(sealed.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        snapshot.last_marker = snapshot.last_marker.max(marker);
    }

    if snapshot.last_marker != snapshot.count
        || marker_values.iter().copied().ne(1..=snapshot.count)
    {
        return Err(StoreError::StateInvariant(
            "State acceptance markers are not a contiguous allocation history",
        ));
    }
    for row in state_bytes.iter()? {
        let (key, _) = row?;
        parse_state_transfer_id("State byte table", key.value())?;
        if states.get(key.value())?.is_none() {
            return Err(StoreError::StateInvariant(
                "State bytes are missing metadata",
            ));
        }
    }
    for row in state_markers.iter()? {
        let (key, _) = row?;
        parse_state_transfer_id("State marker table", key.value())?;
        if states.get(key.value())?.is_none() {
            return Err(StoreError::StateInvariant(
                "State marker is missing metadata",
            ));
        }
    }
    if state_acceptance_order.len()? != snapshot.count {
        return Err(StoreError::StateInvariant(
            "State acceptance-order index has missing or orphan rows",
        ));
    }
    for row in state_acceptance_order.iter()? {
        let (marker, transfer) = row?;
        let marker = marker.value();
        if marker == 0 {
            return Err(StoreError::StateInvariant(
                "State acceptance-order index contains a zero marker",
            ));
        }
        let transfer_id =
            parse_state_transfer_id("State acceptance-order table", transfer.value())?;
        if states.get(transfer_id.as_bytes().as_slice())?.is_none() {
            return Err(StoreError::StateInvariant(
                "State acceptance-order index points to a missing accepted State",
            ));
        }
        if state_markers
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value())
            != Some(marker)
        {
            return Err(StoreError::StateInvariant(
                "State acceptance-order index differs from its forward marker",
            ));
        }
    }
    if state_semantic_items.len()? != snapshot.count {
        return Err(StoreError::StateInvariant(
            "State semantic item index has missing or orphan rows",
        ));
    }
    for row in state_semantic_items.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_state_semantic_id("State semantic item table", key.value())?;
        let transfer_id = parse_state_transfer_id("State semantic item table", value.value())?;
        let encoded =
            states
                .get(transfer_id.as_bytes().as_slice())?
                .ok_or(StoreError::StateInvariant(
                    "State semantic item index points to a missing version",
                ))?;
        if decode_state_metadata(encoded.value())?.semantic_id != semantic_id {
            return Err(StoreError::StateInvariant(
                "State semantic item index differs from metadata",
            ));
        }
    }
    if state_groups.len()? != snapshot.count {
        return Err(StoreError::StateInvariant(
            "State group index has missing or orphan rows",
        ));
    }
    for row in state_groups.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_state_transfer_id("State group index", value.value())?;
        if expected_groups.get(key.value()) != Some(&transfer_id) {
            return Err(StoreError::StateInvariant(
                "State group index contains an orphan or mismatched row",
            ));
        }
    }
    let mut operation_count = 0u64;
    let mut operation_bytes = 0u64;
    for row in state_operations.iter()? {
        let (key, value) = row?;
        StateOperationKey::new(key.value().to_vec())?;
        let record = decode_state_operation_record(value.value())?;
        if states
            .get(record.transfer_id.as_bytes().as_slice())?
            .is_none()
        {
            return Err(StoreError::StateInvariant(
                "State operation points to a missing version",
            ));
        }
        operation_count = operation_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        let row_bytes = key
            .value()
            .len()
            .checked_add(value.value().len())
            .and_then(|length| u64::try_from(length).ok())
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        operation_bytes = operation_bytes
            .checked_add(row_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    if operation_count > MAX_STATE_OPERATIONS || operation_bytes > MAX_STATE_OPERATION_BYTES {
        return Err(StoreError::StateInvariant(
            "State operation usage exceeds its durable safety caps",
        ));
    }

    {
        let mut metadata = write.open_table(METADATA)?;
        audit_or_initialize_counter(&mut metadata, STATE_ITEM_COUNT, snapshot.count)?;
        audit_or_initialize_counter(&mut metadata, STATE_TOTAL_BYTES, snapshot.total_bytes)?;
        audit_or_initialize_counter(
            &mut metadata,
            LAST_STATE_ACCEPTANCE_MARKER,
            snapshot.last_marker,
        )?;
        audit_or_initialize_counter(&mut metadata, STATE_OPERATION_COUNT, operation_count)?;
        audit_or_initialize_counter(&mut metadata, STATE_OPERATION_TOTAL_BYTES, operation_bytes)?;
    }
    Ok((snapshot, exact_legacy_current_extensions))
}

fn preflight_state_schema_group(write: &redb::WriteTransaction) -> Result<bool, StoreError> {
    let state_tables = [
        STATES.name(),
        STATE_BYTES.name(),
        STATE_ACCEPTANCE_MARKERS.name(),
        STATE_SEMANTIC_ITEMS.name(),
        STATE_GROUP_VERSIONS.name(),
        STATE_OPERATIONS.name(),
    ];
    if write.list_multimap_tables()?.any(|table| {
        state_tables.contains(&table.name()) || table.name() == STATE_ACCEPTANCE_ORDER.name()
    }) {
        return Err(StoreError::StateInvariant(
            "mission-scoped State schema has the wrong table kind",
        ));
    }
    let table_names = write
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let present_tables = state_tables
        .iter()
        .filter(|name| table_names.contains(**name))
        .count();
    let metadata_presence = {
        let metadata = write.open_table(METADATA)?;
        [
            metadata.get(STATE_ITEM_COUNT)?.is_some(),
            metadata.get(STATE_TOTAL_BYTES)?.is_some(),
            metadata.get(LAST_STATE_ACCEPTANCE_MARKER)?.is_some(),
            metadata.get(STATE_OPERATION_COUNT)?.is_some(),
            metadata.get(STATE_OPERATION_TOTAL_BYTES)?.is_some(),
        ]
    };
    let present_metadata = metadata_presence.iter().filter(|present| **present).count();
    let acceptance_order_present = table_names.contains(STATE_ACCEPTANCE_ORDER.name());
    let subscription_schema_absent =
        state_subscription::state_subscription_schema_wholly_absent_write(write)?;
    if present_tables == 0 && present_metadata == 0 {
        if acceptance_order_present || !subscription_schema_absent {
            return Err(StoreError::StateInvariant(
                "mission-scoped State schema group is incomplete",
            ));
        }
        write.open_table(STATES)?;
        write.open_table(STATE_BYTES)?;
        write.open_table(STATE_ACCEPTANCE_MARKERS)?;
        write.open_table(STATE_SEMANTIC_ITEMS)?;
        write.open_table(STATE_GROUP_VERSIONS)?;
        write.open_table(STATE_OPERATIONS)?;
        let mut metadata = write.open_table(METADATA)?;
        metadata.insert(STATE_ITEM_COUNT, 0)?;
        metadata.insert(STATE_TOTAL_BYTES, 0)?;
        metadata.insert(LAST_STATE_ACCEPTANCE_MARKER, 0)?;
        metadata.insert(STATE_OPERATION_COUNT, 0)?;
        metadata.insert(STATE_OPERATION_TOTAL_BYTES, 0)?;
        return Ok(true);
    }
    if present_tables != state_tables.len() || present_metadata != metadata_presence.len() {
        return Err(StoreError::StateInvariant(
            "mission-scoped State schema group is incomplete",
        ));
    }
    match (acceptance_order_present, subscription_schema_absent) {
        (false, true) => Ok(true),
        (true, false) => Ok(false),
        (true, true) => Err(StoreError::StateInvariant(
            "State subscription schema group is incomplete",
        )),
        (false, false) => Err(StoreError::StateInvariant(
            "State acceptance-order index is missing from current schema",
        )),
    }
}

fn preflight_record_schema_group(write: &redb::WriteTransaction) -> Result<bool, StoreError> {
    let record_tables = [
        RECORDS.name(),
        RECORD_BYTES.name(),
        RECORD_ACCEPTANCE_MARKERS.name(),
        RECORD_SEMANTIC_ITEMS.name(),
        RECORD_GROUP_VERSIONS.name(),
        RECORD_OPERATIONS.name(),
    ];
    if write.list_multimap_tables()?.any(|table| {
        record_tables.contains(&table.name()) || table.name() == RECORD_ACCEPTANCE_ORDER.name()
    }) {
        return Err(StoreError::RecordInvariant(
            "mission-scoped Record schema has the wrong table kind",
        ));
    }
    let table_names = write
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let present_tables = record_tables
        .iter()
        .filter(|name| table_names.contains(**name))
        .count();
    let metadata_presence = {
        let metadata = write.open_table(METADATA)?;
        [
            metadata.get(RECORD_ITEM_COUNT)?.is_some(),
            metadata.get(RECORD_TOTAL_BYTES)?.is_some(),
            metadata.get(LAST_RECORD_ACCEPTANCE_MARKER)?.is_some(),
            metadata.get(RECORD_OPERATION_COUNT)?.is_some(),
            metadata.get(RECORD_OPERATION_TOTAL_BYTES)?.is_some(),
        ]
    };
    let present_metadata = metadata_presence.iter().filter(|present| **present).count();
    let acceptance_order_present = table_names.contains(RECORD_ACCEPTANCE_ORDER.name());
    let subscription_schema_absent =
        record_subscription::record_subscription_schema_wholly_absent_write(write)?;
    if present_tables == 0 && present_metadata == 0 {
        if acceptance_order_present || !subscription_schema_absent {
            return Err(StoreError::RecordInvariant(
                "mission-scoped Record schema group is incomplete",
            ));
        }
        write.open_table(RECORDS)?;
        write.open_table(RECORD_BYTES)?;
        write.open_table(RECORD_ACCEPTANCE_MARKERS)?;
        write.open_table(RECORD_SEMANTIC_ITEMS)?;
        write.open_table(RECORD_GROUP_VERSIONS)?;
        write.open_table(RECORD_OPERATIONS)?;
        let mut metadata = write.open_table(METADATA)?;
        metadata.insert(RECORD_ITEM_COUNT, 0)?;
        metadata.insert(RECORD_TOTAL_BYTES, 0)?;
        metadata.insert(LAST_RECORD_ACCEPTANCE_MARKER, 0)?;
        metadata.insert(RECORD_OPERATION_COUNT, 0)?;
        metadata.insert(RECORD_OPERATION_TOTAL_BYTES, 0)?;
        return Ok(true);
    }
    if present_tables != record_tables.len() || present_metadata != metadata_presence.len() {
        return Err(StoreError::RecordInvariant(
            "mission-scoped Record schema group is incomplete",
        ));
    }
    match (acceptance_order_present, subscription_schema_absent) {
        (false, true) => Ok(true),
        (true, false) => Ok(false),
        (true, true) => Err(StoreError::RecordInvariant(
            "Record subscription schema group is incomplete",
        )),
        (false, false) => Err(StoreError::RecordInvariant(
            "Record acceptance-order index is missing from current schema",
        )),
    }
}

fn audit_record_tables(
    write: &redb::WriteTransaction,
    shared: &mut StateAuditSnapshot,
) -> Result<bool, StoreError> {
    let exact_legacy_record_extensions = preflight_record_schema_group(write)?;
    let records = write.open_table(RECORDS)?;
    let record_bytes = write.open_table(RECORD_BYTES)?;
    let markers = write.open_table(RECORD_ACCEPTANCE_MARKERS)?;
    let mut acceptance_order = write.open_table(RECORD_ACCEPTANCE_ORDER)?;
    let semantic_items = write.open_table(RECORD_SEMANTIC_ITEMS)?;
    let groups = write.open_table(RECORD_GROUP_VERSIONS)?;
    let operations = write.open_table(RECORD_OPERATIONS)?;
    let events = write.open_table(EVENTS)?;
    let states = write.open_table(STATES)?;
    let event_items = write.open_table(SEMANTIC_ITEMS)?;
    let state_items = write.open_table(STATE_SEMANTIC_ITEMS)?;
    let route_cache = write.open_table(ROUTE_CACHE)?;
    let controls = write.open_table(CONTROL_RECORDS)?;
    let accepted_dots = write.open_table(ACCEPTED_DOTS)?;
    let publisher_high = write.open_table(PUBLISHER_HIGH_WATER)?;
    let frontier = write.open_table(CAUSAL_FRONTIER)?;
    let mut route_semantics = std::collections::BTreeSet::new();
    for row in write.open_table(ROUTE_CACHE_CLAIMS)?.iter()? {
        let (_, value) = row?;
        route_semantics.insert(*decode_event_metadata(value.value())?.semantic_id.as_bytes());
    }
    let mut count = 0u64;
    let mut total_bytes = 0u64;
    let mut last_marker = 0u64;
    let mut marker_values = std::collections::BTreeSet::new();
    let mut expected_groups = std::collections::BTreeMap::<Vec<u8>, RecordTransferId>::new();
    let mut group_counts = std::collections::BTreeMap::<Vec<u8>, usize>::new();
    for row in records.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_record_transfer_id("Record metadata table", key.value())?;
        let metadata = decode_record_metadata(value.value())?;
        if metadata.transfer_id != transfer_id {
            return Err(StoreError::RecordInvariant(
                "Record metadata transfer identity differs from its table key",
            ));
        }
        if events.get(key.value())?.is_some()
            || states.get(key.value())?.is_some()
            || route_cache.get(key.value())?.is_some()
            || controls.get(key.value())?.is_some()
        {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *transfer_id.as_bytes(),
            });
        }
        let sealed = record_bytes
            .get(key.value())?
            .ok_or(StoreError::RecordInvariant(
                "Record metadata is missing exact source bytes",
            ))?;
        if RecordTransferId::new(Sha256::digest(sealed.value()).into()) != transfer_id {
            return Err(StoreError::RecordInvariant(
                "Record source bytes fail exact transfer identity audit",
            ));
        }
        let marker = markers.get(key.value())?.map(|value| value.value()).ok_or(
            StoreError::RecordInvariant("Record metadata is missing its acceptance marker"),
        )?;
        if marker == 0 || !marker_values.insert(marker) {
            return Err(StoreError::RecordInvariant(
                "Record acceptance markers must be nonzero and unique",
            ));
        }
        let ordered = acceptance_order
            .get(marker)?
            .map(|value| value.value().to_vec());
        match ordered {
            Some(ordered) => {
                if parse_record_transfer_id("Record acceptance-order table", &ordered)?
                    != transfer_id
                {
                    return Err(StoreError::RecordInvariant(
                        "Record acceptance-order index differs from its forward marker",
                    ));
                }
            }
            None if !exact_legacy_record_extensions => {
                return Err(StoreError::RecordInvariant(
                    "Record acceptance-order index is missing an accepted Record",
                ));
            }
            None => {
                if acceptance_order
                    .insert(marker, transfer_id.as_bytes().as_slice())?
                    .is_some()
                {
                    return Err(StoreError::RecordInvariant(
                        "Record acceptance marker is indexed to another transfer",
                    ));
                }
            }
        }
        let indexed = semantic_items
            .get(metadata.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_record_transfer_id("Record semantic item table", value.value()))
            .transpose()?
            .ok_or(StoreError::RecordInvariant(
                "Record metadata is missing its semantic item index",
            ))?;
        if indexed != transfer_id {
            return Err(StoreError::RecordInvariant(
                "Record semantic item index points to another representation",
            ));
        }
        if event_items
            .get(metadata.semantic_id.as_bytes().as_slice())?
            .is_some()
            || state_items
                .get(metadata.semantic_id.as_bytes().as_slice())?
                .is_some()
            || route_semantics.contains(metadata.semantic_id.as_bytes())
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *metadata.semantic_id.as_bytes(),
            });
        }
        let dot = metadata.header.stamp.dot;
        let dot_key = accepted_dot_key(dot).to_vec();
        if shared
            .expected_dots
            .insert(dot_key.clone(), *metadata.semantic_id.as_bytes())
            .is_some()
        {
            return Err(StoreError::RecordInvariant(
                "multiple semantic objects claim one accepted causal dot",
            ));
        }
        let durable_dot = accepted_dots
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
            .ok_or(StoreError::RecordInvariant(
                "Record metadata is missing its accepted-dot ledger row",
            ))?;
        if durable_dot != *metadata.semantic_id.as_bytes() {
            return Err(StoreError::RecordInvariant(
                "accepted-dot ledger points to another semantic item",
            ));
        }
        let group_prefix = record_group_prefix(
            &metadata.header.topic,
            &metadata.header.scope,
            &metadata.header.logical_key,
        )?;
        let group_count = group_counts.entry(group_prefix).or_default();
        *group_count = group_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if *group_count > MAX_RECORD_VERSIONS_PER_KEY {
            return Err(StoreError::RecordProjectionLimitExceeded {
                current: *group_count,
                limit: MAX_RECORD_VERSIONS_PER_KEY,
            });
        }
        let group_key = record_group_version_key(
            &metadata.header.topic,
            &metadata.header.scope,
            &metadata.header.logical_key,
            metadata.semantic_id,
        )?;
        if expected_groups.insert(group_key, transfer_id).is_some() {
            return Err(StoreError::RecordInvariant(
                "multiple Record revisions claim one group index key",
            ));
        }
        let publisher_value = publisher_high
            .get(dot.publisher.as_slice())?
            .map_or(0, |value| value.value());
        if publisher_value < dot.counter {
            return Err(StoreError::RecordInvariant(
                "publisher high-water is behind an accepted Record dot",
            ));
        }
        shared
            .expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        let frontier_key = causal_frontier_key(
            &metadata.header.topic,
            &metadata.header.scope,
            dot.publisher,
        )?;
        let frontier_value = frontier
            .get(frontier_key.as_slice())?
            .map_or(0, |value| value.value());
        if frontier_value < dot.counter {
            return Err(StoreError::RecordInvariant(
                "causal frontier is behind an accepted Record dot",
            ));
        }
        shared
            .expected_frontier
            .entry(frontier_key)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        shared
            .domain_publishers
            .entry(event_domain_prefix(
                &metadata.header.topic,
                &metadata.header.scope,
            )?)
            .or_default()
            .insert(dot.publisher);
        count = count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        total_bytes = total_bytes
            .checked_add(
                u64::try_from(sealed.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        last_marker = last_marker.max(marker);
    }
    if last_marker != count || marker_values.iter().copied().ne(1..=count) {
        return Err(StoreError::RecordInvariant(
            "Record acceptance markers are not a contiguous allocation history",
        ));
    }
    if record_bytes.len()? != count
        || markers.len()? != count
        || acceptance_order.len()? != count
        || semantic_items.len()? != count
        || groups.len()? != count
    {
        return Err(StoreError::RecordInvariant(
            "Record schema has missing or orphan rows",
        ));
    }
    for row in record_bytes.iter()? {
        let (key, _) = row?;
        if records.get(key.value())?.is_none() {
            return Err(StoreError::RecordInvariant("Record bytes are orphaned"));
        }
    }
    for row in markers.iter()? {
        let (key, _) = row?;
        if records.get(key.value())?.is_none() {
            return Err(StoreError::RecordInvariant("Record marker is orphaned"));
        }
    }
    for row in acceptance_order.iter()? {
        let (marker, transfer) = row?;
        if marker.value() == 0 {
            return Err(StoreError::RecordInvariant(
                "Record acceptance-order index contains a zero marker",
            ));
        }
        let transfer = parse_record_transfer_id("Record acceptance-order table", transfer.value())?;
        if records.get(transfer.as_bytes().as_slice())?.is_none()
            || markers
                .get(transfer.as_bytes().as_slice())?
                .map(|value| value.value())
                != Some(marker.value())
        {
            return Err(StoreError::RecordInvariant(
                "Record acceptance-order index contains an orphan or mismatched row",
            ));
        }
    }
    for row in semantic_items.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_record_semantic_id("Record semantic item table", key.value())?;
        let transfer_id = parse_record_transfer_id("Record semantic item table", value.value())?;
        let encoded =
            records
                .get(transfer_id.as_bytes().as_slice())?
                .ok_or(StoreError::RecordInvariant(
                    "Record semantic item index points to a missing revision",
                ))?;
        if decode_record_metadata(encoded.value())?.semantic_id != semantic_id {
            return Err(StoreError::RecordInvariant(
                "Record semantic item index differs from metadata",
            ));
        }
    }
    for row in groups.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_record_transfer_id("Record group index", value.value())?;
        if expected_groups.get(key.value()) != Some(&transfer_id) {
            return Err(StoreError::RecordInvariant(
                "Record group index contains an orphan or mismatched row",
            ));
        }
    }
    let mut operation_count = 0u64;
    let mut operation_bytes = 0u64;
    for row in operations.iter()? {
        let (key, value) = row?;
        RecordOperationKey::new(key.value().to_vec())?;
        let operation = decode_record_operation_record(value.value())?;
        if records
            .get(operation.transfer_id.as_bytes().as_slice())?
            .is_none()
        {
            return Err(StoreError::RecordInvariant(
                "Record operation points to a missing revision",
            ));
        }
        operation_count = operation_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        operation_bytes = operation_bytes
            .checked_add(
                key.value()
                    .len()
                    .checked_add(value.value().len())
                    .and_then(|length| u64::try_from(length).ok())
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    if operation_count > MAX_RECORD_OPERATIONS || operation_bytes > MAX_RECORD_OPERATION_BYTES {
        return Err(StoreError::RecordInvariant(
            "Record operation usage exceeds its durable safety caps",
        ));
    }
    let mut metadata = write.open_table(METADATA)?;
    audit_or_initialize_counter(&mut metadata, RECORD_ITEM_COUNT, count)?;
    audit_or_initialize_counter(&mut metadata, RECORD_TOTAL_BYTES, total_bytes)?;
    audit_or_initialize_counter(&mut metadata, LAST_RECORD_ACCEPTANCE_MARKER, last_marker)?;
    audit_or_initialize_counter(&mut metadata, RECORD_OPERATION_COUNT, operation_count)?;
    audit_or_initialize_counter(&mut metadata, RECORD_OPERATION_TOTAL_BYTES, operation_bytes)?;
    Ok(exact_legacy_record_extensions)
}

fn audit_semantic_tables(
    write: &redb::WriteTransaction,
    _limits: StoreLimits,
) -> Result<(BlobStoreStats, bool), StoreError> {
    // Opening every table here is the non-destructive schema extension for old
    // stores. Existing v1 opaque item/effect bytes remain untouched and use a
    // disjoint caller-controlled key namespace.
    let (mut state_audit, exact_legacy_state_extensions) = audit_state_tables(write)?;
    let exact_legacy_record_extensions = audit_record_tables(write, &mut state_audit)?;
    let blob_audit = blob::audit_blob_tables_write(write, &mut state_audit)?;
    let wrong_multimap_tables = write
        .list_multimap_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if wrong_multimap_tables.contains(EVENT_ACCEPTANCE_ORDER.name()) {
        return Err(StoreError::SemanticInvariant(
            "Event acceptance-order index has the wrong table kind",
        ));
    }
    if wrong_multimap_tables.contains(EVENT_OPERATION_WITNESSES.name()) {
        return Err(StoreError::SemanticInvariant(
            "Event operation-witness index has the wrong table kind",
        ));
    }
    let acceptance_order_existed = write
        .list_tables()?
        .any(|table| table.name() == EVENT_ACCEPTANCE_ORDER.name());
    let events = write.open_table(EVENTS)?;
    let event_bytes = write.open_table(EVENT_BYTES)?;
    let event_markers = write.open_table(EVENT_ACCEPTANCE_MARKERS)?;
    let mut event_acceptance_order = write.open_table(EVENT_ACCEPTANCE_ORDER)?;
    let semantic_items = write.open_table(SEMANTIC_ITEMS)?;
    let state_semantic_items = write.open_table(STATE_SEMANTIC_ITEMS)?;
    let accepted_dots = write.open_table(ACCEPTED_DOTS)?;
    let accepted_events = write.open_table(ACCEPTED_EVENTS)?;
    let frontier = write.open_table(CAUSAL_FRONTIER)?;
    let publisher_high_water = write.open_table(PUBLISHER_HIGH_WATER)?;
    let event_high_water = write.open_table(EVENT_HIGH_WATER)?;
    let operations = write.open_table(EVENT_OPERATIONS)?;
    let operation_witnesses = write.open_table(EVENT_OPERATION_WITNESSES)?;
    if operations.len()? > MAX_EVENT_OPERATIONS || operation_witnesses.len()? > operations.len()? {
        return Err(StoreError::SemanticInvariant(
            "Event operation or witness table exceeds its bounded cardinality",
        ));
    }
    let route_cache = write.open_table(ROUTE_CACHE)?;
    let route_claims = write.open_table(ROUTE_CACHE_CLAIMS)?;
    let _domain = write.open_table(SEMANTIC_DOMAIN)?;
    let event_operation_metadata_present = {
        let metadata = write.open_table(METADATA)?;
        let count = metadata.get(EVENT_OPERATION_COUNT)?.is_some();
        let bytes = metadata.get(EVENT_OPERATION_TOTAL_BYTES)?.is_some();
        if count != bytes {
            return Err(StoreError::SemanticInvariant(
                "Event operation accounting metadata is incomplete",
            ));
        }
        count
    };
    let event_tombstone_operation_metadata_present = {
        let metadata = write.open_table(METADATA)?;
        let count = metadata.get(EVENT_TOMBSTONE_OPERATION_COUNT)?.is_some();
        let bytes = metadata
            .get(EVENT_TOMBSTONE_OPERATION_TOTAL_BYTES)?
            .is_some();
        if count != bytes {
            return Err(StoreError::SemanticInvariant(
                "Event tombstone-operation accounting metadata is incomplete",
            ));
        }
        count
    };

    let mut reconstructed_event_count = 0u64;
    let mut reconstructed_event_history_count = 0u64;
    let mut reconstructed_event_bytes = 0u64;
    let mut reconstructed_last_marker = 0u64;
    let mut acceptance_marker_values = std::collections::BTreeSet::new();
    let mut expected_dots = state_audit.expected_dots;
    let mut expected_positions = std::collections::BTreeMap::<Vec<u8>, EventSemanticId>::new();
    let mut expected_publisher_high = state_audit.expected_publisher_high;
    let mut expected_event_high = std::collections::BTreeMap::<Vec<u8>, u64>::new();
    let mut expected_frontier = state_audit.expected_frontier;
    let historical_frontier = state_audit.historical_frontier;
    let mut domain_publishers = state_audit.domain_publishers;

    for row in events.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_transfer_id("Event metadata table", key.value())?;
        let metadata = decode_event_metadata(value.value())?;
        if metadata.transfer_id != transfer_id {
            return Err(StoreError::SemanticInvariant(
                "Event metadata transfer identity differs from its table key",
            ));
        }
        let retirement = custody::retired_event_write(write, transfer_id)?;
        let sealed = event_bytes
            .get(key.value())?
            .map(|value| value.value().to_vec());
        match (&sealed, retirement) {
            (Some(sealed), None)
                if EventTransferId::new(Sha256::digest(sealed).into()) == transfer_id => {}
            (None, Some((semantic_id, _))) if semantic_id == metadata.semantic_id => {}
            (Some(_), Some(_)) => {
                return Err(StoreError::SemanticInvariant(
                    "retired Event still retains exact source bytes",
                ));
            }
            _ => {
                return Err(StoreError::SemanticInvariant(
                    "Event payload/retirement state differs from its exact identity",
                ));
            }
        }
        let marker = event_markers
            .get(key.value())?
            .map(|value| value.value())
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its acceptance marker",
            ))?;
        if marker == 0 || !acceptance_marker_values.insert(marker) {
            return Err(StoreError::SemanticInvariant(
                "semantic acceptance markers must be nonzero and unique",
            ));
        }
        if retirement.is_some_and(|(_, retired_marker)| retired_marker != marker) {
            return Err(StoreError::SemanticInvariant(
                "retired Event fence differs from its acceptance marker",
            ));
        }
        let ordered_transfer = event_acceptance_order
            .get(marker)?
            .map(|value| value.value().to_vec());
        match ordered_transfer {
            Some(ordered_transfer) => {
                let ordered_transfer =
                    parse_transfer_id("Event acceptance-order table", &ordered_transfer)?;
                if ordered_transfer != transfer_id {
                    return Err(StoreError::SemanticInvariant(
                        "Event acceptance-order index differs from its forward marker",
                    ));
                }
            }
            None if acceptance_order_existed => {
                return Err(StoreError::SemanticInvariant(
                    "Event acceptance-order index is missing an accepted Event",
                ));
            }
            None => {
                if event_acceptance_order
                    .insert(marker, transfer_id.as_bytes().as_slice())?
                    .is_some()
                {
                    return Err(StoreError::SemanticInvariant(
                        "Event acceptance marker is already indexed to another transfer",
                    ));
                }
            }
        }
        reconstructed_event_history_count = reconstructed_event_history_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if let Some(sealed) = sealed {
            reconstructed_event_count = reconstructed_event_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            reconstructed_event_bytes = reconstructed_event_bytes
                .checked_add(
                    u64::try_from(sealed.len())
                        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
                )
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        }
        reconstructed_last_marker = reconstructed_last_marker.max(marker);
        let indexed_transfer = semantic_items
            .get(metadata.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_transfer_id("semantic item table", value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its semantic item index",
            ))?;
        if indexed_transfer != transfer_id {
            return Err(StoreError::SemanticInvariant(
                "semantic item index points to another Event representation",
            ));
        }
        if state_semantic_items
            .get(metadata.semantic_id.as_bytes().as_slice())?
            .is_some()
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *metadata.semantic_id.as_bytes(),
            });
        }
        let dot = metadata.header.stamp.dot;
        let dot_key = accepted_dot_key(dot).to_vec();
        if expected_dots
            .insert(dot_key.clone(), *metadata.semantic_id.as_bytes())
            .is_some()
        {
            return Err(StoreError::SemanticInvariant(
                "multiple Events claim one accepted causal dot",
            ));
        }
        let accepted_semantic = accepted_dots
            .get(dot_key.as_slice())?
            .map(|value| parse_semantic_id("accepted dot table", value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its accepted-dot ledger row",
            ))?;
        if accepted_semantic != metadata.semantic_id {
            return Err(StoreError::SemanticInvariant(
                "accepted-dot ledger points to another semantic item",
            ));
        }
        let sequence = event_sequence(&metadata.header)?;
        let position = accepted_event_key(
            dot.publisher,
            &metadata.header.topic,
            &metadata.header.scope,
            sequence,
        )?;
        if expected_positions
            .insert(position.clone(), metadata.semantic_id)
            .is_some()
        {
            return Err(StoreError::SemanticInvariant(
                "multiple Events claim one accepted stream position",
            ));
        }
        let positioned_semantic = accepted_events
            .get(position.as_slice())?
            .map(|value| parse_semantic_id("accepted Event table", value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its accepted-position ledger row",
            ))?;
        if positioned_semantic != metadata.semantic_id {
            return Err(StoreError::SemanticInvariant(
                "accepted Event position points to another semantic item",
            ));
        }
        let publisher_high = publisher_high_water
            .get(dot.publisher.as_slice())?
            .map_or(0, |value| value.value());
        if publisher_high < dot.counter {
            return Err(StoreError::SemanticInvariant(
                "publisher high-water is behind an accepted Event dot",
            ));
        }
        expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        let stream = event_stream_key(
            dot.publisher,
            &metadata.header.topic,
            &metadata.header.scope,
        )?;
        let event_high = event_high_water
            .get(stream.as_slice())?
            .map_or(0, |value| value.value());
        if event_high < sequence {
            return Err(StoreError::SemanticInvariant(
                "Event stream high-water is behind an accepted position",
            ));
        }
        expected_event_high
            .entry(stream.clone())
            .and_modify(|current| *current = (*current).max(sequence))
            .or_insert(sequence);
        let frontier_key = causal_frontier_key(
            &metadata.header.topic,
            &metadata.header.scope,
            dot.publisher,
        )?;
        let direct_frontier = frontier
            .get(frontier_key.as_slice())?
            .map_or(0, |value| value.value());
        if direct_frontier < dot.counter {
            return Err(StoreError::SemanticInvariant(
                "causal frontier is behind a directly accepted Event dot",
            ));
        }
        expected_frontier
            .entry(frontier_key)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        domain_publishers
            .entry(event_domain_prefix(
                &metadata.header.topic,
                &metadata.header.scope,
            )?)
            .or_default()
            .insert(dot.publisher);
    }

    if reconstructed_last_marker != reconstructed_event_history_count
        || acceptance_marker_values
            .iter()
            .copied()
            .ne(1..=reconstructed_event_history_count)
    {
        return Err(StoreError::SemanticInvariant(
            "semantic acceptance markers are not a contiguous allocation history",
        ));
    }
    if domain_publishers
        .values()
        .any(|publishers| publishers.len() > MAX_CAUSAL_CONTEXT_ENTRIES)
    {
        return Err(StoreError::SemanticInvariant(
            "causal frontier exceeds the proven context bound",
        ));
    }

    for row in event_bytes.iter()? {
        let (key, _) = row?;
        parse_transfer_id("semantic Event byte table", key.value())?;
        if events.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "semantic Event bytes are missing metadata",
            ));
        }
    }
    for row in event_markers.iter()? {
        let (key, _) = row?;
        parse_transfer_id("semantic Event marker table", key.value())?;
        if events.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "semantic Event marker is missing metadata",
            ));
        }
    }
    if event_acceptance_order.len()? != reconstructed_event_history_count {
        return Err(StoreError::SemanticInvariant(
            "Event acceptance-order index has missing or orphan rows",
        ));
    }
    for row in event_acceptance_order.iter()? {
        let (marker, transfer) = row?;
        let marker = marker.value();
        if marker == 0 {
            return Err(StoreError::SemanticInvariant(
                "Event acceptance-order index contains a zero marker",
            ));
        }
        let transfer_id = parse_transfer_id("Event acceptance-order table", transfer.value())?;
        if events.get(transfer_id.as_bytes().as_slice())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "Event acceptance-order index points to a missing accepted Event",
            ));
        }
        if event_markers
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value())
            != Some(marker)
        {
            return Err(StoreError::SemanticInvariant(
                "Event acceptance-order index differs from its forward marker",
            ));
        }
    }
    {
        let mut metadata = write.open_table(METADATA)?;
        audit_or_initialize_counter(
            &mut metadata,
            SEMANTIC_ITEM_COUNT,
            reconstructed_event_count,
        )?;
        audit_or_initialize_counter(
            &mut metadata,
            SEMANTIC_TOTAL_BYTES,
            reconstructed_event_bytes,
        )?;
        audit_or_initialize_counter(
            &mut metadata,
            LAST_SEMANTIC_ACCEPTANCE_MARKER,
            reconstructed_last_marker,
        )?;
    }

    for row in semantic_items.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_semantic_id("semantic item table", key.value())?;
        let transfer_id = parse_transfer_id("semantic item table", value.value())?;
        let encoded = events
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or(StoreError::SemanticInvariant(
                "semantic item index points to a missing Event",
            ))?;
        if decode_event_metadata(&encoded)?.semantic_id != semantic_id {
            return Err(StoreError::SemanticInvariant(
                "semantic item index key differs from Event metadata",
            ));
        }
    }

    if accepted_dots.len()?
        != u64::try_from(expected_dots.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(StoreError::SemanticInvariant(
            "accepted-dot ledger has missing or orphan rows",
        ));
    }
    for row in accepted_dots.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_digest32("accepted dot table", value.value())?;
        if expected_dots.get(key.value()) != Some(&semantic_id) {
            return Err(StoreError::SemanticInvariant(
                "accepted-dot ledger contains an orphan or mismatched row",
            ));
        }
    }
    if accepted_events.len()?
        != u64::try_from(expected_positions.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(StoreError::SemanticInvariant(
            "accepted Event-position ledger has missing or orphan rows",
        ));
    }
    for row in accepted_events.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_semantic_id("accepted Event table", value.value())?;
        if expected_positions.get(key.value()) != Some(&semantic_id) {
            return Err(StoreError::SemanticInvariant(
                "accepted Event-position ledger contains an orphan or mismatched row",
            ));
        }
    }

    audit_publisher_high_water(&publisher_high_water, &expected_publisher_high)?;
    audit_exact_u64_index(
        &event_high_water,
        &expected_event_high,
        "Event stream high-water contains an orphan, missing, or inflated row",
    )?;
    audit_causal_frontier_with_expired_blob_evidence(
        &frontier,
        &expected_frontier,
        &historical_frontier,
    )?;

    let mut operation_count = 0u64;
    let mut operation_bytes = 0u64;
    let mut tombstone_operation_count = 0u64;
    let mut tombstone_operation_bytes = 0u64;
    let mut witnessed_legacy_targets = std::collections::BTreeSet::new();
    for row in operations.iter()? {
        let (key, value) = row?;
        EventOperationKey::new(key.value().to_vec())?;
        let record = decode_operation_record(value.value())?;
        let transfer_id = record.transfer_id;
        let witness = operation_witnesses
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| decode_event_operation_witness(value.value()))
            .transpose()?;
        if record.legacy_unbound
            && witness.is_none()
            && event_bytes
                .get(transfer_id.as_bytes().as_slice())?
                .is_none()
        {
            return Err(StoreError::SemanticInvariant(
                "unbound legacy Event operation lost its protected payload",
            ));
        }
        let reaction_metadata = events
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| decode_event_metadata(value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "Event operation points to a missing Event",
            ))?;
        if record.legacy_unbound {
            if witness.is_some() {
                witnessed_legacy_targets.insert(transfer_id);
            }
        } else {
            if witness.is_some_and(|digest| digest != record.payload_digest) {
                return Err(StoreError::SemanticInvariant(
                    "Event operation witness differs from a bound operation",
                ));
            }
            let intent = event_operation_intent_from_header(
                &reaction_metadata.header,
                record.payload_digest,
            );
            if record.intent_digest != event_operation_intent_digest(&intent, record.predecessor)? {
                return Err(StoreError::SemanticInvariant(
                    "Event operation intent differs from retained Event metadata",
                ));
            }
        }
        if let Some(predecessor) = record.predecessor {
            let predecessor_transfer = semantic_items
                .get(predecessor.as_bytes().as_slice())?
                .map(|value| parse_transfer_id("semantic item table", value.value()))
                .transpose()?
                .ok_or(StoreError::SemanticInvariant(
                    "Event operation predecessor is missing",
                ))?;
            let predecessor_metadata = events
                .get(predecessor_transfer.as_bytes().as_slice())?
                .map(|value| decode_event_metadata(value.value()))
                .transpose()?
                .ok_or(StoreError::SemanticInvariant(
                    "Event operation predecessor metadata is missing",
                ))?;
            if !reaction_metadata
                .header
                .stamp
                .context
                .observes(predecessor_metadata.header.stamp.dot)
            {
                return Err(StoreError::SemanticInvariant(
                    "Event operation result does not observe its predecessor",
                ));
            }
        }
        let row_bytes = key
            .value()
            .len()
            .checked_add(value.value().len())
            .and_then(|length| u64::try_from(length).ok())
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        operation_count = operation_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        operation_bytes = operation_bytes
            .checked_add(row_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        if reaction_metadata.header.tombstone {
            tombstone_operation_count = tombstone_operation_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            tombstone_operation_bytes = tombstone_operation_bytes
                .checked_add(row_bytes)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        }
    }
    if operation_count > MAX_EVENT_OPERATIONS || operation_bytes > MAX_EVENT_OPERATION_BYTES {
        return Err(StoreError::SemanticInvariant(
            "Event operation usage exceeds its durable safety caps",
        ));
    }
    if operation_witnesses.len()? > operation_count {
        return Err(StoreError::SemanticInvariant(
            "Event operation witness count exceeds operation authority",
        ));
    }
    for row in operation_witnesses.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_transfer_id("Event operation witness", key.value())?;
        let _ = decode_event_operation_witness(value.value())?;
        if !witnessed_legacy_targets.contains(&transfer_id) {
            return Err(StoreError::SemanticInvariant(
                "Event operation witness has no legacy operation target",
            ));
        }
    }
    drop(operations);
    drop(operation_witnesses);
    {
        let mut metadata = write.open_table(METADATA)?;
        if event_operation_metadata_present {
            let durable_count = metadata
                .get(EVENT_OPERATION_COUNT)?
                .expect("checked Event operation count")
                .value();
            let durable_bytes = metadata
                .get(EVENT_OPERATION_TOTAL_BYTES)?
                .expect("checked Event operation bytes")
                .value();
            if durable_count != operation_count || durable_bytes != operation_bytes {
                return Err(StoreError::SemanticInvariant(
                    "Event operation accounting differs from reconstructed rows",
                ));
            }
        } else {
            metadata.insert(EVENT_OPERATION_COUNT, operation_count)?;
            metadata.insert(EVENT_OPERATION_TOTAL_BYTES, operation_bytes)?;
        }
        if event_tombstone_operation_metadata_present {
            let durable_count = metadata
                .get(EVENT_TOMBSTONE_OPERATION_COUNT)?
                .expect("checked Event tombstone-operation count")
                .value();
            let durable_bytes = metadata
                .get(EVENT_TOMBSTONE_OPERATION_TOTAL_BYTES)?
                .expect("checked Event tombstone-operation bytes")
                .value();
            if durable_count != tombstone_operation_count
                || durable_bytes != tombstone_operation_bytes
            {
                return Err(StoreError::SemanticInvariant(
                    "Event tombstone-operation accounting differs from reconstructed rows",
                ));
            }
        } else {
            metadata.insert(EVENT_TOMBSTONE_OPERATION_COUNT, tombstone_operation_count)?;
            metadata.insert(
                EVENT_TOMBSTONE_OPERATION_TOTAL_BYTES,
                tombstone_operation_bytes,
            )?;
        }
    }

    let mut reconstructed_route_count = 0u64;
    let mut reconstructed_route_bytes = 0u64;
    let mut route_semantic_counts = std::collections::BTreeMap::<EventSemanticId, u64>::new();
    for row in route_cache.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_transfer_id("route Event cache", key.value())?;
        if events.get(key.value())?.is_some() {
            return Err(StoreError::SemanticInvariant(
                "one transfer identity exists in semantic and route-cache namespaces",
            ));
        }
        if EventTransferId::new(Sha256::digest(value.value()).into()) != transfer_id {
            return Err(StoreError::SemanticInvariant(
                "route-cache bytes fail exact transfer identity audit",
            ));
        }
        let claim = route_claims
            .get(key.value())?
            .map(|value| value.value().to_vec())
            .ok_or(StoreError::SemanticInvariant(
                "route-cache bytes are missing their route claim",
            ))?;
        let claim = decode_event_metadata(&claim)?;
        if claim.transfer_id != transfer_id {
            return Err(StoreError::SemanticInvariant(
                "route-cache claim differs from its transfer key",
            ));
        }
        if let Some(accepted) = semantic_items
            .get(claim.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_transfer_id("semantic item table", value.value()))
            .transpose()?
        {
            return Err(StoreError::SemanticRepresentationConflict {
                semantic_id: claim.semantic_id,
                accepted_envelope_id: accepted,
                received_envelope_id: transfer_id,
            });
        }
        let semantic_count = route_semantic_counts.entry(claim.semantic_id).or_default();
        *semantic_count = semantic_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if *semantic_count > MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC {
            return Err(StoreError::RouteCacheSemanticRepresentationLimit {
                semantic_id: claim.semantic_id,
                current: *semantic_count,
                limit: MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC,
            });
        }
        reconstructed_route_count = reconstructed_route_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        reconstructed_route_bytes = reconstructed_route_bytes
            .checked_add(
                u64::try_from(value.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    if reconstructed_route_count > MAX_ROUTE_CACHE_ITEMS
        || reconstructed_route_bytes > MAX_ROUTE_CACHE_BYTES
    {
        return Err(StoreError::SemanticInvariant(
            "route-cache durable usage exceeds its configured safety cap",
        ));
    }
    for row in route_claims.iter()? {
        let (key, _) = row?;
        parse_transfer_id("route Event claim table", key.value())?;
        if route_cache.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "route-cache claim is missing exact source bytes",
            ));
        }
    }
    {
        let mut metadata = write.open_table(METADATA)?;
        audit_or_initialize_counter(
            &mut metadata,
            ROUTE_CACHE_ITEM_COUNT,
            reconstructed_route_count,
        )?;
        audit_or_initialize_counter(
            &mut metadata,
            ROUTE_CACHE_TOTAL_BYTES,
            reconstructed_route_bytes,
        )?;
    }
    drop(events);
    drop(event_bytes);
    drop(event_markers);
    drop(event_acceptance_order);
    drop(semantic_items);
    drop(state_semantic_items);
    drop(accepted_dots);
    drop(accepted_events);
    drop(frontier);
    drop(publisher_high_water);
    drop(event_high_water);
    drop(route_cache);
    drop(route_claims);
    drop(_domain);
    audit_event_subscription_tables(write)?;
    state_subscription::audit_state_subscription_tables(write, exact_legacy_state_extensions)?;
    record_subscription::audit_record_subscription_tables(write, exact_legacy_record_extensions)?;
    blob_subscription::audit_blob_subscription_tables(write)?;
    Ok((blob_audit.stats, blob_audit.deletion_schema_migrated))
}

fn parse_event_subscription_id(bytes: &[u8]) -> Result<EventSubscriptionId, StoreError> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        StoreError::SemanticInvariant("Event subscription identifier has invalid length")
    })?;
    Ok(EventSubscriptionId::from_bytes(bytes))
}

fn load_event_by_semantic_from_write(
    write: &redb::WriteTransaction,
    semantic_id: EventSemanticId,
) -> Result<Option<StoredEvent>, StoreError> {
    let transfer = write
        .open_table(SEMANTIC_ITEMS)?
        .get(semantic_id.as_bytes().as_slice())?
        .map(|value| parse_transfer_id("semantic item table", value.value()))
        .transpose()?;
    match transfer {
        Some(transfer) => load_event_from_write(write, transfer),
        None => Ok(None),
    }
}

fn load_event_by_semantic_from_read(
    read: &redb::ReadTransaction,
    semantic_id: EventSemanticId,
) -> Result<Option<StoredEvent>, StoreError> {
    let transfer = read
        .open_table(SEMANTIC_ITEMS)?
        .get(semantic_id.as_bytes().as_slice())?
        .map(|value| parse_transfer_id("semantic item table", value.value()))
        .transpose()?;
    match transfer {
        Some(transfer) => load_event_from_read(read, transfer),
        None => Ok(None),
    }
}

fn audit_event_subscription_tables(write: &redb::WriteTransaction) -> Result<(), StoreError> {
    let wrong_kind = write.list_multimap_tables()?.any(|table| {
        table.name() == EVENT_SUBSCRIPTIONS.name()
            || table.name() == EVENT_SUBSCRIPTION_PENDING.name()
            || table.name() == EVENT_DELIVERY_ACKNOWLEDGEMENTS.name()
    });
    if wrong_kind {
        return Err(StoreError::SemanticInvariant(
            "Event subscription schema has the wrong table kind",
        ));
    }
    let table_names = write
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let subscription_table_present = table_names.contains(EVENT_SUBSCRIPTIONS.name());
    let pending_table_present = table_names.contains(EVENT_SUBSCRIPTION_PENDING.name());
    let mut acknowledgement_table_present =
        table_names.contains(EVENT_DELIVERY_ACKNOWLEDGEMENTS.name());
    let mut metadata_presence = {
        let metadata = write.open_table(METADATA)?;
        [
            metadata.get(EVENT_SUBSCRIPTION_COUNT)?.is_some(),
            metadata.get(EVENT_PENDING_DELIVERY_COUNT)?.is_some(),
            metadata.get(EVENT_SELECTOR_REVISION)?.is_some(),
            metadata.get(EVENT_ACKNOWLEDGEMENT_COUNT)?.is_some(),
        ]
    };
    let present_metadata = metadata_presence.iter().filter(|present| **present).count();
    if !subscription_table_present
        && !pending_table_present
        && !acknowledgement_table_present
        && present_metadata == 0
    {
        write.open_table(EVENT_SUBSCRIPTIONS)?;
        write.open_table(EVENT_SUBSCRIPTION_PENDING)?;
        write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?;
        let mut metadata = write.open_table(METADATA)?;
        metadata.insert(EVENT_SUBSCRIPTION_COUNT, 0)?;
        metadata.insert(EVENT_PENDING_DELIVERY_COUNT, 0)?;
        metadata.insert(EVENT_SELECTOR_REVISION, 0)?;
        metadata.insert(EVENT_ACKNOWLEDGEMENT_COUNT, 0)?;
        return Ok(());
    }
    let exact_legacy_group = subscription_table_present
        && pending_table_present
        && !acknowledgement_table_present
        && metadata_presence[..3].iter().all(|present| *present)
        && !metadata_presence[3];
    let subscription_rows = if subscription_table_present {
        write.open_table(EVENT_SUBSCRIPTIONS)?.len()?
    } else {
        0
    };
    let pending_rows = if pending_table_present {
        write.open_table(EVENT_SUBSCRIPTION_PENDING)?.len()?
    } else {
        0
    };
    let acknowledgement_rows = if acknowledgement_table_present {
        write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?.len()?
    } else {
        0
    };
    if subscription_rows > MAX_EVENT_SUBSCRIPTIONS
        || pending_rows > MAX_EVENT_PENDING_DELIVERIES
        || acknowledgement_rows > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS
        || pending_rows
            .checked_add(acknowledgement_rows)
            .ok_or(StoreError::ItemCountAccountingOverflow)?
            > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS
    {
        return Err(StoreError::SemanticInvariant(
            "Event subscription tables exceed their bounded cardinality",
        ));
    }
    if exact_legacy_group {
        let mut legacy_projections = std::collections::BTreeSet::new();
        let legacy_subscription_count = {
            let subscriptions = write.open_table(EVENT_SUBSCRIPTIONS)?;
            for row in subscriptions.iter()? {
                let (_, value) = row?;
                let spec = decode_event_subscription_record(value.value())?.spec;
                legacy_projections.insert((spec.topic, spec.scope, spec.include_descendant_scopes));
            }
            subscriptions.len()?
        };
        let legacy_revision = write
            .open_table(METADATA)?
            .get(EVENT_SELECTOR_REVISION)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_SELECTOR_REVISION,
            })?
            .value();
        let expected_legacy_revision = u64::try_from(legacy_projections.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
        if legacy_revision != expected_legacy_revision {
            return Err(StoreError::AccountingMismatch {
                field: EVENT_SELECTOR_REVISION,
                durable: legacy_revision,
                reconstructed: expected_legacy_revision,
            });
        }
        write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?;
        {
            let mut metadata = write.open_table(METADATA)?;
            metadata.insert(EVENT_ACKNOWLEDGEMENT_COUNT, 0)?;
            metadata.insert(EVENT_SELECTOR_REVISION, legacy_subscription_count)?;
        }
        acknowledgement_table_present = true;
        metadata_presence[3] = true;
    }
    if !subscription_table_present
        || !pending_table_present
        || !acknowledgement_table_present
        || !metadata_presence.iter().all(|present| *present)
    {
        return Err(StoreError::SemanticInvariant(
            "Event subscription schema group is incomplete",
        ));
    }

    let authority = read_mission_binding(write)?;
    let last_marker = write
        .open_table(METADATA)?
        .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: LAST_SEMANTIC_ACCEPTANCE_MARKER,
        })?
        .value();
    let mut subscriptions = std::collections::BTreeMap::new();
    {
        let table = write.open_table(EVENT_SUBSCRIPTIONS)?;
        for row in table.iter()? {
            let (key, value) = row?;
            let id = parse_event_subscription_id(key.value())?;
            let record = decode_event_subscription_record(value.value())?;
            numbered_event_operation::require_owner_registered_write(write, &record.owner)?;
            let authority = authority.ok_or(StoreError::SemanticInvariant(
                "unbound store contains Event subscriptions",
            ))?;
            if event_subscription_id(authority, &record.owner, &record.operation_key) != id {
                return Err(StoreError::SemanticInvariant(
                    "Event subscription identifier differs from its operation key",
                ));
            }
            if record.discovered_through > last_marker {
                return Err(StoreError::SemanticInvariant(
                    "Event subscription cursor exceeds the acceptance high-water",
                ));
            }
            if record.spec.mode == EventSubscriptionMode::Carry && record.discovered_through != 0 {
                return Err(StoreError::SemanticInvariant(
                    "Carry Event subscription has an application-delivery cursor",
                ));
            }
            if subscriptions.insert(id, record).is_some() {
                return Err(StoreError::SemanticInvariant(
                    "duplicate Event subscription identifier",
                ));
            }
        }
    }
    let subscription_count =
        u64::try_from(subscriptions.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    if subscription_count > MAX_EVENT_SUBSCRIPTIONS {
        return Err(StoreError::SemanticInvariant(
            "Event subscription count exceeds its durable safety cap",
        ));
    }

    let mut pending_count = 0u64;
    let mut pending_semantics = std::collections::BTreeSet::new();
    {
        let pending = write.open_table(EVENT_SUBSCRIPTION_PENDING)?;
        for row in pending.iter()? {
            let (key, value) = row?;
            let (subscription, marker) = parse_event_pending_delivery_key(key.value())?;
            let record = decode_event_pending_delivery_record(value.value())?;
            let subscription_record =
                subscriptions
                    .get(&subscription)
                    .ok_or(StoreError::SemanticInvariant(
                        "pending Event delivery references a missing subscription",
                    ))?;
            if subscription_record.spec.mode != EventSubscriptionMode::Consume {
                return Err(StoreError::SemanticInvariant(
                    "pending Event delivery references a Carry subscription",
                ));
            }
            match load_event_by_semantic_from_write(write, record.semantic_id)? {
                Some(event)
                    if event.acceptance_marker == marker
                        && marker <= subscription_record.discovered_through
                        && subscription_record.spec.matches(&event) => {}
                None if marker <= subscription_record.discovered_through
                    && custody::event_pending_retirement_reference_exists_write(
                        write,
                        record.semantic_id,
                        key.value(),
                    )? => {}
                Some(_) | None => {
                    return Err(StoreError::SemanticInvariant(
                        "pending Event delivery differs from its subscription ledger",
                    ));
                }
            }
            if !pending_semantics.insert((subscription, record.semantic_id)) {
                return Err(StoreError::SemanticInvariant(
                    "duplicate pending Event semantic delivery",
                ));
            }
            pending_count = pending_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
        }
    }
    if pending_count > MAX_EVENT_PENDING_DELIVERIES {
        return Err(StoreError::SemanticInvariant(
            "pending Event delivery count exceeds its durable safety cap",
        ));
    }
    let mut acknowledgement_count = 0u64;
    {
        let acknowledgements = write.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?;
        for row in acknowledgements.iter()? {
            let (key, value) = row?;
            let (subscription, semantic_id) = parse_event_acknowledgement_key(key.value())?;
            let receipt = decode_event_acknowledgement_record(value.value())?;
            let subscription_record =
                subscriptions
                    .get(&subscription)
                    .ok_or(StoreError::SemanticInvariant(
                        "Event acknowledgement references a missing subscription",
                    ))?;
            if subscription_record.spec.mode != EventSubscriptionMode::Consume {
                return Err(StoreError::SemanticInvariant(
                    "Event acknowledgement references a Carry subscription",
                ));
            }
            match load_event_by_semantic_from_write(write, semantic_id)? {
                Some(event)
                    if receipt.acceptance_marker == event.acceptance_marker
                        && receipt.acceptance_marker <= subscription_record.discovered_through
                        && subscription_record.spec.matches(&event) => {}
                None if receipt.acceptance_marker <= subscription_record.discovered_through
                    && custody::event_acknowledgement_retirement_reference_exists_write(
                        write,
                        semantic_id,
                        key.value(),
                    )? => {}
                Some(_) | None => {
                    return Err(StoreError::SemanticInvariant(
                        "Event acknowledgement differs from its subscription ledger",
                    ));
                }
            }
            if pending_semantics.contains(&(subscription, semantic_id)) {
                return Err(StoreError::SemanticInvariant(
                    "Event delivery is both pending and acknowledged",
                ));
            }
            acknowledgement_count = acknowledgement_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
        }
    }
    if acknowledgement_count > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS {
        return Err(StoreError::SemanticInvariant(
            "Event acknowledgement count exceeds its durable safety cap",
        ));
    }
    if pending_count
        .checked_add(acknowledgement_count)
        .ok_or(StoreError::ItemCountAccountingOverflow)?
        > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS
    {
        return Err(StoreError::SemanticInvariant(
            "combined pending and acknowledged Event delivery count exceeds its durable safety cap",
        ));
    }
    let metadata = write.open_table(METADATA)?;
    for (field, reconstructed) in [
        (EVENT_SUBSCRIPTION_COUNT, subscription_count),
        (EVENT_PENDING_DELIVERY_COUNT, pending_count),
        (EVENT_ACKNOWLEDGEMENT_COUNT, acknowledgement_count),
    ] {
        let durable = metadata
            .get(field)?
            .ok_or(StoreError::MissingAccountingMetadata { field })?
            .value();
        if durable != reconstructed {
            return Err(StoreError::AccountingMismatch {
                field,
                durable,
                reconstructed,
            });
        }
    }
    let selector_revision = metadata
        .get(EVENT_SELECTOR_REVISION)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: EVENT_SELECTOR_REVISION,
        })?
        .value();
    validate_event_selector_generation(selector_revision, subscription_count)?;
    Ok(())
}

#[derive(Default)]
struct ControlAuditSnapshot {
    records: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    bytes: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    sequence: std::collections::BTreeMap<u64, Vec<u8>>,
    pending: std::collections::BTreeMap<u64, Vec<u8>>,
    applied: std::collections::BTreeMap<u64, Vec<u8>>,
    revocations: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    scope_epochs: std::collections::BTreeMap<String, Vec<u8>>,
    reservations: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    publication_intents: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    head: std::collections::BTreeMap<String, Vec<u8>>,
    rejected_sequence_fence: Option<u64>,
    event_ids: std::collections::BTreeSet<Vec<u8>>,
    route_cache_ids: std::collections::BTreeSet<Vec<u8>>,
}

fn collect_control_snapshot_write(
    write: &redb::WriteTransaction,
) -> Result<ControlAuditSnapshot, StoreError> {
    // Opening every table is the non-destructive schema extension. No old
    // opaque or Event row is rewritten or promoted.
    let records = write.open_table(CONTROL_RECORDS)?;
    let bytes = write.open_table(CONTROL_BYTES)?;
    let sequence = write.open_table(CONTROL_SEQUENCE)?;
    let pending = write.open_table(CONTROL_PENDING)?;
    let applied = write.open_table(CONTROL_APPLIED)?;
    let revocations = write.open_table(CONTROL_REVOCATIONS)?;
    let scope_epochs = write.open_table(CONTROL_SCOPE_EPOCHS)?;
    let reservations = write.open_table(CONTROL_RESERVATIONS)?;
    let publication_intents = write.open_table(CONTROL_PUBLICATION_INTENTS)?;
    let head = write.open_table(CONTROL_HEAD)?;
    let events = write.open_table(EVENTS)?;
    let route_cache = write.open_table(ROUTE_CACHE)?;
    let mut snapshot = ControlAuditSnapshot::default();
    for row in records.iter()? {
        let (key, value) = row?;
        snapshot
            .records
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in bytes.iter()? {
        let (key, value) = row?;
        snapshot
            .bytes
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in sequence.iter()? {
        let (key, value) = row?;
        snapshot
            .sequence
            .insert(key.value(), value.value().to_vec());
    }
    for row in pending.iter()? {
        let (key, value) = row?;
        snapshot.pending.insert(key.value(), value.value().to_vec());
    }
    for row in applied.iter()? {
        let (key, value) = row?;
        snapshot.applied.insert(key.value(), value.value().to_vec());
    }
    for row in revocations.iter()? {
        let (key, value) = row?;
        snapshot
            .revocations
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in scope_epochs.iter()? {
        let (key, value) = row?;
        snapshot
            .scope_epochs
            .insert(key.value().to_owned(), value.value().to_vec());
    }
    for row in reservations.iter()? {
        let (key, value) = row?;
        snapshot
            .reservations
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in publication_intents.iter()? {
        let (key, value) = row?;
        snapshot
            .publication_intents
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in head.iter()? {
        let (key, value) = row?;
        snapshot
            .head
            .insert(key.value().to_owned(), value.value().to_vec());
    }
    snapshot.rejected_sequence_fence = write
        .open_table(METADATA)?
        .get(CONTROL_REJECTED_SEQUENCE_FENCE)?
        .map(|value| value.value());
    for row in events.iter()? {
        let (key, _) = row?;
        snapshot.event_ids.insert(key.value().to_vec());
    }
    for row in route_cache.iter()? {
        let (key, _) = row?;
        snapshot.route_cache_ids.insert(key.value().to_vec());
    }
    Ok(snapshot)
}

fn audit_control_tables(write: &redb::WriteTransaction) -> Result<(), StoreError> {
    let snapshot = collect_control_snapshot_write(write)?;
    let mission_authority = read_mission_binding(write)?;
    let stats = validate_control_snapshot(&snapshot, mission_authority)?;
    let mut metadata = write.open_table(METADATA)?;
    audit_or_initialize_counter(&mut metadata, CONTROL_ITEM_COUNT, stats.controls)?;
    audit_or_initialize_counter(&mut metadata, CONTROL_TOTAL_BYTES, stats.total_sealed_bytes)?;
    audit_or_initialize_counter(
        &mut metadata,
        CONTROL_PUBLICATION_INTENT_TOTAL_BYTES,
        stats.publication_intent_bytes,
    )?;
    Ok(())
}

fn validate_control_snapshot(
    snapshot: &ControlAuditSnapshot,
    mission_authority: Option<NodeId>,
) -> Result<ControlStoreStats, StoreError> {
    let mut decoded = std::collections::BTreeMap::<ControlTransferId, ControlRecord>::new();
    let mut total_bytes = 0u64;
    for (key, encoded) in &snapshot.records {
        let transfer_id = parse_control_transfer_id("mission control record table", key)?;
        let record = decode_control_record(encoded)?;
        if record.transfer_id != transfer_id {
            return Err(StoreError::ControlInvariant(
                "control record identity differs from its key",
            ));
        }
        let Some(authority) = mission_authority else {
            return Err(StoreError::ControlInvariant(
                "unbound store contains mission-control state",
            ));
        };
        if record.authority != authority {
            return Err(StoreError::MissionAuthorityMismatch {
                bound: authority,
                received: record.authority,
            });
        }
        let sealed = snapshot.bytes.get(key).ok_or(StoreError::ControlInvariant(
            "control record is missing exact bytes",
        ))?;
        if sealed.is_empty() || ControlTransferId::new(Sha256::digest(sealed).into()) != transfer_id
        {
            return Err(StoreError::ControlInvariant(
                "control exact bytes fail transfer identity audit",
            ));
        }
        total_bytes = total_bytes
            .checked_add(
                u64::try_from(sealed.len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        if snapshot.sequence.get(&record.sequence).map(Vec::as_slice) != Some(key.as_slice()) {
            return Err(StoreError::ControlInvariant(
                "control sequence forward index is missing or mismatched",
            ));
        }
        let pending = snapshot.pending.get(&record.sequence).map(Vec::as_slice);
        let applied = snapshot.applied.get(&record.sequence).map(Vec::as_slice);
        if !matches!((pending, applied), (Some(id), None) | (None, Some(id)) if id == key) {
            return Err(StoreError::ControlInvariant(
                "control is not in exactly one pending or applied index",
            ));
        }
        if snapshot.event_ids.contains(key) || snapshot.route_cache_ids.contains(key) {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *transfer_id.as_bytes(),
            });
        }
        if decoded.insert(transfer_id, record).is_some() {
            return Err(StoreError::ControlInvariant(
                "duplicate control transfer identity",
            ));
        }
    }

    if snapshot.bytes.len() != snapshot.records.len()
        || snapshot.sequence.len() != snapshot.records.len()
        || snapshot
            .pending
            .len()
            .saturating_add(snapshot.applied.len())
            != snapshot.records.len()
    {
        return Err(StoreError::ControlInvariant(
            "control forward and inverse table cardinalities differ",
        ));
    }
    for key in snapshot.bytes.keys() {
        parse_control_transfer_id("mission control byte table", key)?;
        if !snapshot.records.contains_key(key) {
            return Err(StoreError::ControlInvariant(
                "control exact bytes are missing their record",
            ));
        }
    }
    for (sequence, id) in &snapshot.sequence {
        let transfer_id = parse_control_transfer_id("mission control sequence table", id)?;
        let record = decoded
            .get(&transfer_id)
            .ok_or(StoreError::ControlInvariant(
                "control sequence inverse index points to a missing record",
            ))?;
        if record.sequence != *sequence {
            return Err(StoreError::ControlInvariant(
                "control sequence inverse index differs from record metadata",
            ));
        }
    }

    let mut previous = None;
    let mut expected_sequence = 1u64;
    let mut revoked = std::collections::BTreeSet::<NodeId>::new();
    let mut expected_revocations = std::collections::BTreeMap::<Vec<u8>, Vec<u8>>::new();
    let mut revocation_generations = std::collections::BTreeMap::<NodeId, u64>::new();
    let mut expected_scope_epochs = std::collections::BTreeMap::<String, Vec<u8>>::new();
    let mut scope_epoch_values = std::collections::BTreeMap::<String, u64>::new();
    let mut applied_head = None;
    for (sequence, id) in &snapshot.applied {
        if *sequence != expected_sequence {
            return Err(StoreError::ControlInvariant(
                "applied control chain is not a contiguous sequence from one",
            ));
        }
        let transfer_id = parse_control_transfer_id("applied mission control table", id)?;
        let record = decoded
            .get(&transfer_id)
            .ok_or(StoreError::ControlInvariant(
                "applied control index points to a missing record",
            ))?;
        if record.sequence != *sequence || record.previous_control != previous {
            return Err(StoreError::ControlInvariant(
                "applied control predecessor chain is not exact and contiguous",
            ));
        }
        if revoked.contains(&record.authority) || revoked.contains(&record.signer) {
            return Err(StoreError::ControlInvariant(
                "applied control was signed after its authority or signer was revoked",
            ));
        }
        if matches!(&record.effect, StoredControlEffect::ScopeEpoch { .. })
            && record.scope_rekey_recipient_metadata_authenticated
            && record.scope_rekey_recipients.is_none()
            && !revoked.is_empty()
        {
            return Err(StoreError::ControlInvariant(
                "applied legacy scope epoch follows a revocation without recipient evidence",
            ));
        }
        if record.scope_rekey_recipient_metadata_authenticated
            && record
                .scope_rekey_recipients
                .as_deref()
                .is_some_and(|recipients| {
                    recipients
                        .iter()
                        .any(|recipient| revoked.contains(recipient))
                })
        {
            return Err(StoreError::ControlInvariant(
                "applied scope rekey names an already-revoked recipient",
            ));
        }
        match &record.effect {
            StoredControlEffect::Revocation {
                subject,
                generation,
            } => {
                if revocation_generations
                    .get(subject)
                    .is_some_and(|prior| prior >= generation)
                {
                    return Err(StoreError::ControlInvariant(
                        "applied revocation generations are not strictly increasing",
                    ));
                }
                revocation_generations.insert(*subject, *generation);
                expected_revocations.insert(
                    subject.to_vec(),
                    encode_revocation_index(record.authority, *generation, transfer_id),
                );
                revoked.insert(*subject);
            }
            StoredControlEffect::ScopeEpoch { scope, epoch } => {
                if scope_epoch_values
                    .get(scope.as_str())
                    .is_some_and(|prior| prior >= epoch)
                {
                    return Err(StoreError::ControlInvariant(
                        "applied scope epochs are not strictly increasing",
                    ));
                }
                scope_epoch_values.insert(scope.as_str().to_owned(), *epoch);
                expected_scope_epochs.insert(
                    scope.as_str().to_owned(),
                    encode_scope_epoch_index(*epoch, transfer_id),
                );
            }
        }
        previous = Some(transfer_id);
        applied_head = Some((*sequence, transfer_id));
        expected_sequence =
            expected_sequence
                .checked_add(1)
                .ok_or(StoreError::ControlInvariant(
                    "applied control sequence overflow",
                ))?;
    }

    match (applied_head, snapshot.head.get(CONTROL_HEAD_KEY)) {
        (None, None) => {}
        (Some(expected), Some(encoded)) if decode_control_head(encoded)? == expected => {}
        _ => {
            return Err(StoreError::ControlInvariant(
                "mission-control head differs from the applied prefix",
            ));
        }
    }
    if snapshot.head.len() > usize::from(applied_head.is_some()) {
        return Err(StoreError::ControlInvariant(
            "mission-control head table contains an unknown row",
        ));
    }

    let head_sequence = applied_head.map_or(0, |(sequence, _)| sequence);
    if let Some(fence) = snapshot.rejected_sequence_fence {
        if fence == 0 || fence <= head_sequence {
            return Err(StoreError::ControlInvariant(
                "rejected control sequence fence is stale or invalid",
            ));
        }
        if snapshot.pending.keys().any(|sequence| *sequence > fence) {
            return Err(StoreError::ControlInvariant(
                "pending control exceeds the rejected sequence fence",
            ));
        }
    }
    for (sequence, id) in &snapshot.pending {
        let transfer_id = parse_control_transfer_id("pending mission control table", id)?;
        let record = decoded
            .get(&transfer_id)
            .ok_or(StoreError::ControlInvariant(
                "pending control index points to a missing record",
            ))?;
        if *sequence <= head_sequence || record.sequence != *sequence {
            return Err(StoreError::ControlInvariant(
                "pending control overlaps or precedes the applied head",
            ));
        }
        if revoked.contains(&record.authority) || revoked.contains(&record.signer) {
            return Err(StoreError::ControlInvariant(
                "pending suffix retains a revoked authority or signer",
            ));
        }
        if record.scope_rekey_recipient_metadata_authenticated
            && record
                .scope_rekey_recipients
                .as_deref()
                .is_some_and(|recipients| {
                    recipients
                        .iter()
                        .any(|recipient| revoked.contains(recipient))
                })
        {
            return Err(StoreError::ControlInvariant(
                "pending scope rekey retains an already-revoked recipient",
            ));
        }
    }

    if snapshot.revocations != expected_revocations {
        return Err(StoreError::ControlInvariant(
            "revocation effect index has missing, orphan, stale, or mismatched rows",
        ));
    }
    if snapshot.scope_epochs != expected_scope_epochs {
        return Err(StoreError::ControlInvariant(
            "scope-epoch effect index has missing, orphan, stale, or mismatched rows",
        ));
    }

    for (key, encoded) in &snapshot.reservations {
        let transfer_id = parse_control_transfer_id("control reservation receipt table", key)?;
        let record = decoded
            .get(&transfer_id)
            .ok_or(StoreError::ControlInvariant(
                "control reservation receipt points to a missing record",
            ))?;
        if !snapshot.applied.contains_key(&record.sequence) {
            return Err(StoreError::ControlInvariant(
                "control reservation receipt points to a non-applied control",
            ));
        }
        let reservation = decode_control_reservation(encoded)?;
        validate_control_reservation_claims(&reservation, record).map_err(|_| {
            StoreError::ControlInvariant(
                "control reservation receipt differs from committed control claims",
            )
        })?;
        match &record.effect {
            StoredControlEffect::ScopeEpoch { .. }
                if !snapshot.publication_intents.contains_key(key) =>
            {
                return Err(StoreError::ControlInvariant(
                    "local scope-rekey receipt is missing its publication intent",
                ));
            }
            StoredControlEffect::Revocation { .. }
                if snapshot.publication_intents.contains_key(key) =>
            {
                return Err(StoreError::ControlInvariant(
                    "revocation receipt has an impossible scope-rekey intent",
                ));
            }
            StoredControlEffect::Revocation { .. } | StoredControlEffect::ScopeEpoch { .. } => {}
        }
    }

    for (key, encoded) in &snapshot.publication_intents {
        let transfer_id = parse_control_transfer_id("control publication-intent table", key)?;
        let record = decoded
            .get(&transfer_id)
            .ok_or(StoreError::ControlInvariant(
                "control publication intent points to a missing record",
            ))?;
        if !snapshot.applied.contains_key(&record.sequence)
            || !snapshot.reservations.contains_key(key)
        {
            return Err(StoreError::ControlInvariant(
                "control publication intent is not paired with a local applied receipt",
            ));
        }
        let intent = decode_scope_rekey_publication_intent(encoded)?;
        validate_control_publication_intent(
            Some(&intent),
            Some(&decode_control_reservation(
                snapshot
                    .reservations
                    .get(key)
                    .ok_or(StoreError::ControlInvariant(
                        "publication intent lost its reservation receipt",
                    ))?,
            )?),
            record,
        )
        .map_err(|_| {
            StoreError::ControlInvariant(
                "control publication intent differs from committed control claims",
            )
        })?;
    }

    let publication_intent_bytes =
        snapshot
            .publication_intents
            .values()
            .try_fold(0u64, |total, encoded| {
                total
                    .checked_add(
                        u64::try_from(encoded.len())
                            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
                    )
                    .ok_or(StoreError::PayloadByteAccountingOverflow)
            })?;
    let controls = u64::try_from(snapshot.records.len())
        .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    if controls > MAX_CONTROL_ITEMS
        || total_bytes
            .checked_add(publication_intent_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?
            > MAX_CONTROL_BYTES
    {
        return Err(StoreError::ControlInvariant(
            "durable control usage exceeds its dedicated safety cap",
        ));
    }
    Ok(ControlStoreStats {
        controls,
        applied: u64::try_from(snapshot.applied.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        pending: u64::try_from(snapshot.pending.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        total_sealed_bytes: total_bytes,
        publication_intent_bytes,
        head_sequence,
        revocations: u64::try_from(snapshot.revocations.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        scope_epochs: u64::try_from(snapshot.scope_epochs.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        reservation_receipts: u64::try_from(snapshot.reservations.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        scope_rekey_recipient_backfills_required: u64::try_from(
            decoded
                .values()
                .filter(|record| !record.scope_rekey_recipient_metadata_authenticated)
                .count(),
        )
        .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
    })
}

fn audit_or_initialize_counter(
    metadata: &mut redb::Table<'_, &str, u64>,
    field: &'static str,
    reconstructed: u64,
) -> Result<(), StoreError> {
    let durable = metadata.get(field)?.map(|value| value.value());
    match durable {
        Some(durable) if durable != reconstructed => Err(StoreError::AccountingMismatch {
            field,
            durable,
            reconstructed,
        }),
        Some(_) => Ok(()),
        None => {
            metadata.insert(field, reconstructed)?;
            Ok(())
        }
    }
}

fn audit_publisher_high_water<T: ReadableTable<&'static [u8], u64>>(
    table: &T,
    retained: &std::collections::BTreeMap<Vec<u8>, u64>,
) -> Result<(), StoreError> {
    // Accepted dots and pending uploads establish a floor, not an exact index.
    // An aborted upload no longer has a row, but its allocation remains durable.
    for row in table.iter()? {
        let (key, value) = row?;
        parse_node_id("publisher high-water", key.value())?;
        if value.value() == 0 {
            return Err(StoreError::SemanticInvariant(
                "publisher high-water contains a zero counter",
            ));
        }
    }
    for (publisher, minimum) in retained {
        if table
            .get(publisher.as_slice())?
            .is_none_or(|value| value.value() < *minimum)
        {
            return Err(StoreError::SemanticInvariant(
                "publisher high-water is missing or behind retained dots",
            ));
        }
    }
    Ok(())
}

fn audit_exact_u64_index(
    table: &redb::Table<'_, &[u8], u64>,
    expected: &std::collections::BTreeMap<Vec<u8>, u64>,
    failure: &'static str,
) -> Result<(), StoreError> {
    if table.len()?
        != u64::try_from(expected.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(StoreError::SemanticInvariant(failure));
    }
    for row in table.iter()? {
        let (key, value) = row?;
        if value.value() == 0 || expected.get(key.value()) != Some(&value.value()) {
            return Err(StoreError::SemanticInvariant(failure));
        }
    }
    Ok(())
}

fn audit_causal_frontier_with_expired_blob_evidence<T: ReadableTable<&'static [u8], u64>>(
    table: &T,
    expected: &std::collections::BTreeMap<Vec<u8>, u64>,
    historical: &std::collections::BTreeMap<[u8; 32], u64>,
) -> Result<(), StoreError> {
    let mut unmatched_expected = expected.clone();
    let mut unmatched_historical = historical.clone();
    for row in table.iter()? {
        let (key, value) = row?;
        let counter = value.value();
        if counter == 0 {
            return Err(StoreError::SemanticInvariant(
                "causal frontier contains an orphan, missing, or inflated row",
            ));
        }
        let digest: [u8; 32] = Sha256::digest(key.value()).into();
        let live = unmatched_expected.remove(key.value());
        let expired = unmatched_historical.remove(&digest);
        let required = match (live, expired) {
            (Some(live), Some(expired)) => Some(live.max(expired)),
            (Some(live), None) => Some(live),
            (None, Some(expired)) => Some(expired),
            (None, None) => None,
        };
        if required != Some(counter) {
            return Err(StoreError::SemanticInvariant(
                "causal frontier contains an orphan, missing, or inflated row",
            ));
        }
    }
    if unmatched_expected.is_empty() && unmatched_historical.is_empty() {
        Ok(())
    } else {
        Err(StoreError::SemanticInvariant(
            "causal frontier is missing live or permanent expired Blob evidence",
        ))
    }
}

fn validate_event_header(header: &EnvelopeHeader) -> Result<(), StoreError> {
    if header.class != SemanticDataClass::Event {
        return Err(StoreError::InvalidSemanticEvent(
            "authenticated data class is not Event",
        ));
    }
    if header.stamp.dot.counter == 0 {
        return Err(StoreError::InvalidSemanticEvent(
            "causal counter must be nonzero",
        ));
    }
    if header.stamp.context.len() > MAX_CAUSAL_CONTEXT_ENTRIES
        || header
            .stamp
            .context
            .iter()
            .any(|(_, counter)| *counter == 0)
        || header.stamp.context.counter(&header.stamp.dot.publisher) >= header.stamp.dot.counter
    {
        return Err(StoreError::InvalidSemanticEvent(
            "causal context is internally inconsistent",
        ));
    }
    if header.logical_key.len() > MAX_LOGICAL_KEY_BYTES {
        return Err(StoreError::InvalidSemanticEvent(
            "logical key exceeds 4096 bytes",
        ));
    }
    if event_sequence(header)? == 0 {
        return Err(StoreError::InvalidSemanticEvent(
            "Event sequence must be nonzero",
        ));
    }
    if header.blob_route.is_some() {
        return Err(StoreError::InvalidSemanticEvent(
            "Event cannot carry a Blob route commitment",
        ));
    }
    Ok(())
}

fn validate_state_logical_key(logical_key: &[u8]) -> Result<(), StoreError> {
    if logical_key.is_empty() || logical_key.len() > MAX_STATE_LOGICAL_KEY_BYTES {
        return Err(StoreError::InvalidSemanticState(
            "logical key length is outside 1..=4096 bytes",
        ));
    }
    Ok(())
}

fn validate_state_header(header: &EnvelopeHeader) -> Result<(), StoreError> {
    if header.class != SemanticDataClass::State {
        return Err(StoreError::InvalidSemanticState(
            "authenticated data class is not State",
        ));
    }
    if header.stamp.dot.counter == 0 {
        return Err(StoreError::InvalidSemanticState(
            "causal counter must be nonzero",
        ));
    }
    if header.stamp.context.len() > MAX_CAUSAL_CONTEXT_ENTRIES
        || header
            .stamp
            .context
            .iter()
            .any(|(_, counter)| *counter == 0)
        || header.stamp.context.counter(&header.stamp.dot.publisher) >= header.stamp.dot.counter
    {
        return Err(StoreError::InvalidSemanticState(
            "causal context is internally inconsistent",
        ));
    }
    validate_state_logical_key(&header.logical_key)?;
    if header.event_sequence.is_some() {
        return Err(StoreError::InvalidSemanticState(
            "State cannot carry an Event sequence",
        ));
    }
    if header.blob_route.is_some() {
        return Err(StoreError::InvalidSemanticState(
            "State cannot carry a Blob route commitment",
        ));
    }
    if header.ttl_ms.is_some() {
        return Err(StoreError::InvalidSemanticState(
            "selected State foundation does not admit finite TTL",
        ));
    }
    if header.tombstone && header.content_len != 0 {
        return Err(StoreError::InvalidSemanticState(
            "State tombstone content length must be zero",
        ));
    }
    Ok(())
}

fn validate_record_logical_key(logical_key: &[u8]) -> Result<(), StoreError> {
    if logical_key.is_empty() || logical_key.len() > MAX_RECORD_LOGICAL_KEY_BYTES {
        return Err(StoreError::InvalidSemanticRecord(
            "logical key length is outside 1..=4096 bytes",
        ));
    }
    Ok(())
}

fn validate_record_header(header: &EnvelopeHeader) -> Result<(), StoreError> {
    if header.class != SemanticDataClass::Record {
        return Err(StoreError::InvalidSemanticRecord(
            "authenticated data class is not Record",
        ));
    }
    if header.stamp.dot.counter == 0 {
        return Err(StoreError::InvalidSemanticRecord(
            "causal counter must be nonzero",
        ));
    }
    if header.stamp.context.len() > MAX_CAUSAL_CONTEXT_ENTRIES
        || header
            .stamp
            .context
            .iter()
            .any(|(_, counter)| *counter == 0)
        || header.stamp.context.counter(&header.stamp.dot.publisher) >= header.stamp.dot.counter
    {
        return Err(StoreError::InvalidSemanticRecord(
            "causal context is internally inconsistent",
        ));
    }
    validate_record_logical_key(&header.logical_key)?;
    if header.event_sequence.is_some() {
        return Err(StoreError::InvalidSemanticRecord(
            "Record cannot carry an Event sequence",
        ));
    }
    if header.blob_route.is_some() {
        return Err(StoreError::InvalidSemanticRecord(
            "Record cannot carry a Blob route commitment",
        ));
    }
    if header.ttl_ms.is_some() {
        return Err(StoreError::InvalidSemanticRecord(
            "selected Record foundation does not admit finite TTL",
        ));
    }
    if header.tombstone && header.content_len != 0 {
        return Err(StoreError::InvalidSemanticRecord(
            "Record tombstone content length must be zero",
        ));
    }
    Ok(())
}

fn event_sequence(header: &EnvelopeHeader) -> Result<u64, StoreError> {
    header
        .event_sequence
        .ok_or(StoreError::InvalidSemanticEvent(
            "Event requires a source-authenticated sequence",
        ))
}

fn event_domain_prefix(topic: &Topic, scope: &Scope) -> Result<Vec<u8>, StoreError> {
    let mut key = Vec::with_capacity(4 + topic.as_str().len() + scope.as_str().len());
    push_short_bytes(&mut key, topic.as_str().as_bytes())?;
    push_short_bytes(&mut key, scope.as_str().as_bytes())?;
    Ok(key)
}

fn lexicographic_prefix_upper_bound(prefix: &[u8]) -> Result<Vec<u8>, StoreError> {
    let mut upper = prefix.to_vec();
    let index =
        upper
            .iter()
            .rposition(|byte| *byte != u8::MAX)
            .ok_or(StoreError::SemanticInvariant(
                "durable index prefix has no finite successor",
            ))?;
    upper[index] = upper[index]
        .checked_add(1)
        .expect("successor byte was checked below u8::MAX");
    upper.truncate(index + 1);
    Ok(upper)
}

fn state_group_prefix(
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
) -> Result<Vec<u8>, StoreError> {
    validate_state_logical_key(logical_key)?;
    let mut key = event_domain_prefix(topic, scope)?;
    let length = u32::try_from(logical_key.len()).map_err(|_| {
        StoreError::InvalidSemanticState("logical key exceeds group-index encoding bound")
    })?;
    key.extend_from_slice(&length.to_be_bytes());
    key.extend_from_slice(logical_key);
    Ok(key)
}

fn state_group_version_key(
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
    semantic_id: StateSemanticId,
) -> Result<Vec<u8>, StoreError> {
    let mut key = state_group_prefix(topic, scope, logical_key)?;
    key.extend_from_slice(semantic_id.as_bytes());
    Ok(key)
}

fn record_group_prefix(
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
) -> Result<Vec<u8>, StoreError> {
    validate_record_logical_key(logical_key)?;
    let mut key = event_domain_prefix(topic, scope)?;
    let length = u32::try_from(logical_key.len()).map_err(|_| {
        StoreError::InvalidSemanticRecord("logical key exceeds group-index encoding bound")
    })?;
    key.extend_from_slice(&length.to_be_bytes());
    key.extend_from_slice(logical_key);
    Ok(key)
}

fn record_group_version_key(
    topic: &Topic,
    scope: &Scope,
    logical_key: &[u8],
    semantic_id: RecordSemanticId,
) -> Result<Vec<u8>, StoreError> {
    let mut key = record_group_prefix(topic, scope, logical_key)?;
    key.extend_from_slice(semantic_id.as_bytes());
    Ok(key)
}

fn causal_frontier_key(
    topic: &Topic,
    scope: &Scope,
    publisher: NodeId,
) -> Result<Vec<u8>, StoreError> {
    let mut key = event_domain_prefix(topic, scope)?;
    key.extend_from_slice(&publisher);
    Ok(key)
}

fn event_stream_key(
    publisher: NodeId,
    topic: &Topic,
    scope: &Scope,
) -> Result<Vec<u8>, StoreError> {
    let mut key = Vec::with_capacity(36 + topic.as_str().len() + scope.as_str().len());
    key.extend_from_slice(&publisher);
    key.extend_from_slice(&event_domain_prefix(topic, scope)?);
    Ok(key)
}

fn accepted_dot_key(dot: Dot) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(&dot.publisher);
    key[32..].copy_from_slice(&dot.counter.to_be_bytes());
    key
}

fn accepted_event_key(
    publisher: NodeId,
    topic: &Topic,
    scope: &Scope,
    sequence: u64,
) -> Result<Vec<u8>, StoreError> {
    let mut key = event_stream_key(publisher, topic, scope)?;
    key.extend_from_slice(&sequence.to_be_bytes());
    Ok(key)
}

fn push_short_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), StoreError> {
    let length = u16::try_from(bytes.len()).map_err(|_| {
        StoreError::InvalidSemanticEvent("canonical name exceeds durable encoding bound")
    })?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn encode_event_metadata(
    transfer_id: EventTransferId,
    semantic_id: EventSemanticId,
    header: &EnvelopeHeader,
) -> Result<Vec<u8>, StoreError> {
    validate_event_header(header)?;
    let sequence = event_sequence(header)?;
    let mut output = Vec::new();
    output.push(EVENT_METADATA_VERSION);
    output.extend_from_slice(transfer_id.as_bytes());
    output.extend_from_slice(semantic_id.as_bytes());
    output.push(header.priority as u8);
    let mut flags = 0u8;
    if header.ttl_ms.is_some() {
        flags |= 1;
    }
    if header.tombstone {
        flags |= 2;
    }
    output.push(flags);
    output.extend_from_slice(&header.stamp.dot.publisher);
    output.extend_from_slice(&header.stamp.dot.counter.to_be_bytes());
    output.extend_from_slice(&sequence.to_be_bytes());
    output.extend_from_slice(&header.content_len.to_be_bytes());
    output.extend_from_slice(&header.key_epoch.to_be_bytes());
    if let Some(ttl_ms) = header.ttl_ms {
        output.extend_from_slice(&ttl_ms.to_be_bytes());
    }
    push_short_bytes(&mut output, header.topic.as_str().as_bytes())?;
    push_short_bytes(&mut output, header.scope.as_str().as_bytes())?;
    let logical_length = u32::try_from(header.logical_key.len()).map_err(|_| {
        StoreError::InvalidSemanticEvent("logical key exceeds durable encoding bound")
    })?;
    output.extend_from_slice(&logical_length.to_be_bytes());
    output.extend_from_slice(&header.logical_key);
    let context_length = u32::try_from(header.stamp.context.len()).map_err(|_| {
        StoreError::InvalidSemanticEvent("causal context exceeds durable encoding bound")
    })?;
    output.extend_from_slice(&context_length.to_be_bytes());
    for (publisher, counter) in header.stamp.context.iter() {
        output.extend_from_slice(publisher);
        output.extend_from_slice(&counter.to_be_bytes());
    }
    Ok(output)
}

fn decode_event_metadata(bytes: &[u8]) -> Result<EventMetadata, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != EVENT_METADATA_VERSION {
        return Err(StoreError::SemanticInvariant(
            "unknown Event metadata encoding version",
        ));
    }
    let transfer_id = EventTransferId::new(cursor.array()?);
    let semantic_id = EventSemanticId::new(cursor.array()?);
    let priority = Priority::from_wire(cursor.u8()?).ok_or(StoreError::SemanticInvariant(
        "unknown authenticated Event priority",
    ))?;
    let flags = cursor.u8()?;
    if flags & !3 != 0 {
        return Err(StoreError::SemanticInvariant(
            "Event metadata contains unknown flags",
        ));
    }
    let publisher = cursor.array()?;
    let counter = cursor.u64()?;
    let sequence = cursor.u64()?;
    let content_len = cursor.u64()?;
    let key_epoch = cursor.u64()?;
    let ttl_ms = if flags & 1 != 0 {
        Some(cursor.u64()?)
    } else {
        None
    };
    let topic = Topic::new(cursor.short_string()?)
        .map_err(|_| StoreError::SemanticInvariant("invalid Event topic encoding"))?;
    let scope = Scope::new(cursor.short_string()?)
        .map_err(|_| StoreError::SemanticInvariant("invalid Event scope encoding"))?;
    let logical_length = usize::try_from(cursor.u32()?)
        .map_err(|_| StoreError::SemanticInvariant("invalid Event logical-key length"))?;
    if logical_length > MAX_LOGICAL_KEY_BYTES {
        return Err(StoreError::SemanticInvariant(
            "Event logical key exceeds its bound",
        ));
    }
    let logical_key = cursor.take(logical_length)?.to_vec();
    let context_length = usize::try_from(cursor.u32()?)
        .map_err(|_| StoreError::SemanticInvariant("invalid Event context length"))?;
    if context_length > MAX_CAUSAL_CONTEXT_ENTRIES {
        return Err(StoreError::SemanticInvariant(
            "Event causal context exceeds its bound",
        ));
    }
    let mut context = VersionVector::default();
    for _ in 0..context_length {
        let context_publisher = cursor.array()?;
        let context_counter = cursor.u64()?;
        if context_counter == 0 || context.counter(&context_publisher) != 0 {
            return Err(StoreError::SemanticInvariant(
                "Event causal context is not canonical",
            ));
        }
        context.observe(Dot {
            publisher: context_publisher,
            counter: context_counter,
        });
    }
    cursor.finish()?;
    let header = EnvelopeHeader {
        class: SemanticDataClass::Event,
        topic,
        scope,
        priority,
        stamp: CausalStamp {
            dot: Dot { publisher, counter },
            context,
        },
        event_sequence: Some(sequence),
        logical_key,
        blob_route: None,
        ttl_ms,
        content_len,
        tombstone: flags & 2 != 0,
        key_epoch,
    };
    validate_event_header(&header).map_err(|_| {
        StoreError::SemanticInvariant("decoded Event metadata is internally inconsistent")
    })?;
    Ok(EventMetadata {
        transfer_id,
        semantic_id,
        header,
    })
}

fn encode_state_metadata(
    transfer_id: StateTransferId,
    semantic_id: StateSemanticId,
    header: &EnvelopeHeader,
) -> Result<Vec<u8>, StoreError> {
    validate_state_header(header)?;
    let mut output = Vec::new();
    output.push(STATE_METADATA_VERSION);
    output.extend_from_slice(transfer_id.as_bytes());
    output.extend_from_slice(semantic_id.as_bytes());
    output.push(header.priority as u8);
    output.push(u8::from(header.tombstone));
    output.extend_from_slice(&header.stamp.dot.publisher);
    output.extend_from_slice(&header.stamp.dot.counter.to_be_bytes());
    output.extend_from_slice(&header.content_len.to_be_bytes());
    output.extend_from_slice(&header.key_epoch.to_be_bytes());
    push_short_bytes(&mut output, header.topic.as_str().as_bytes())?;
    push_short_bytes(&mut output, header.scope.as_str().as_bytes())?;
    let logical_length = u32::try_from(header.logical_key.len()).map_err(|_| {
        StoreError::InvalidSemanticState("logical key exceeds durable encoding bound")
    })?;
    output.extend_from_slice(&logical_length.to_be_bytes());
    output.extend_from_slice(&header.logical_key);
    let context_length = u32::try_from(header.stamp.context.len()).map_err(|_| {
        StoreError::InvalidSemanticState("causal context exceeds durable encoding bound")
    })?;
    output.extend_from_slice(&context_length.to_be_bytes());
    for (publisher, counter) in header.stamp.context.iter() {
        output.extend_from_slice(publisher);
        output.extend_from_slice(&counter.to_be_bytes());
    }
    Ok(output)
}

fn decode_state_metadata(bytes: &[u8]) -> Result<StateMetadata, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != STATE_METADATA_VERSION {
        return Err(StoreError::StateInvariant(
            "unknown State metadata encoding version",
        ));
    }
    let transfer_id = StateTransferId::new(cursor.array()?);
    let semantic_id = StateSemanticId::new(cursor.array()?);
    let priority = Priority::from_wire(cursor.u8()?).ok_or(StoreError::StateInvariant(
        "unknown authenticated State priority",
    ))?;
    let tombstone = match cursor.u8()? {
        0 => false,
        1 => true,
        _ => return Err(StoreError::StateInvariant("invalid State metadata flags")),
    };
    let publisher = cursor.array()?;
    let counter = cursor.u64()?;
    let content_len = cursor.u64()?;
    let key_epoch = cursor.u64()?;
    let topic = Topic::new(cursor.short_string()?)
        .map_err(|_| StoreError::StateInvariant("invalid State topic encoding"))?;
    let scope = Scope::new(cursor.short_string()?)
        .map_err(|_| StoreError::StateInvariant("invalid State scope encoding"))?;
    let logical_length = usize::try_from(cursor.u32()?)
        .map_err(|_| StoreError::StateInvariant("invalid State logical-key length"))?;
    if logical_length == 0 || logical_length > MAX_STATE_LOGICAL_KEY_BYTES {
        return Err(StoreError::StateInvariant(
            "State logical key exceeds its bound",
        ));
    }
    let logical_key = cursor.take(logical_length)?.to_vec();
    let context_length = usize::try_from(cursor.u32()?)
        .map_err(|_| StoreError::StateInvariant("invalid State context length"))?;
    if context_length > MAX_CAUSAL_CONTEXT_ENTRIES {
        return Err(StoreError::StateInvariant(
            "State causal context exceeds its bound",
        ));
    }
    let mut context = VersionVector::default();
    for _ in 0..context_length {
        let context_publisher = cursor.array()?;
        let context_counter = cursor.u64()?;
        if context_counter == 0 || context.counter(&context_publisher) != 0 {
            return Err(StoreError::StateInvariant(
                "State causal context is not canonical",
            ));
        }
        context.observe(Dot {
            publisher: context_publisher,
            counter: context_counter,
        });
    }
    cursor.finish()?;
    let header = EnvelopeHeader {
        class: SemanticDataClass::State,
        topic,
        scope,
        priority,
        stamp: CausalStamp {
            dot: Dot { publisher, counter },
            context,
        },
        event_sequence: None,
        logical_key,
        blob_route: None,
        ttl_ms: None,
        content_len,
        tombstone,
        key_epoch,
    };
    validate_state_header(&header).map_err(|_| {
        StoreError::StateInvariant("decoded State metadata is internally inconsistent")
    })?;
    Ok(StateMetadata {
        transfer_id,
        semantic_id,
        header,
    })
}

fn state_publication_intent_digest(
    intent: &StatePublicationIntent,
) -> Result<[u8; 32], StoreError> {
    let topic_len = u16::try_from(intent.topic.as_str().len())
        .map_err(|_| StoreError::InvalidSemanticState("topic exceeds intent encoding bound"))?;
    let scope_len = u16::try_from(intent.scope.as_str().len())
        .map_err(|_| StoreError::InvalidSemanticState("scope exceeds intent encoding bound"))?;
    let logical_len = u32::try_from(intent.logical_key.len()).map_err(|_| {
        StoreError::InvalidSemanticState("logical key exceeds intent encoding bound")
    })?;
    let mut digest = Sha256::new();
    digest.update(STATE_PUBLICATION_INTENT_DOMAIN);
    digest.update(intent.publisher);
    digest.update(topic_len.to_be_bytes());
    digest.update(intent.topic.as_str().as_bytes());
    digest.update(scope_len.to_be_bytes());
    digest.update(intent.scope.as_str().as_bytes());
    digest.update([intent.priority as u8]);
    digest.update(logical_len.to_be_bytes());
    digest.update(&intent.logical_key);
    digest.update(intent.content_len.to_be_bytes());
    digest.update(intent.payload_digest);
    digest.update([u8::from(intent.tombstone)]);
    Ok(digest.finalize().into())
}

fn validate_state_publication_intent(
    intent: &StatePublicationIntent,
    payload: &[u8],
    header: &EnvelopeHeader,
) -> Result<(), StoreError> {
    if !intent.matches_payload(payload)
        || header.stamp.dot.publisher != intent.publisher
        || header.topic != intent.topic
        || header.scope != intent.scope
        || header.priority != intent.priority
        || header.logical_key != intent.logical_key
        || header.content_len != intent.content_len
        || header.tombstone != intent.tombstone
    {
        return Err(StoreError::StateOperationConflict);
    }
    Ok(())
}

fn encode_state_operation_record(record: StateOperationRecord) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(65);
    encoded.push(STATE_OPERATION_VERSION);
    encoded.extend_from_slice(record.transfer_id.as_bytes());
    encoded.extend_from_slice(&record.intent_digest);
    encoded
}

fn decode_state_operation_record(bytes: &[u8]) -> Result<StateOperationRecord, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != STATE_OPERATION_VERSION {
        return Err(StoreError::StateInvariant(
            "unknown State operation encoding version",
        ));
    }
    let transfer_id = StateTransferId::new(cursor.array()?);
    let intent_digest = cursor.array()?;
    cursor.finish()?;
    Ok(StateOperationRecord {
        transfer_id,
        intent_digest,
    })
}

fn encode_record_metadata(
    transfer_id: RecordTransferId,
    semantic_id: RecordSemanticId,
    header: &EnvelopeHeader,
) -> Result<Vec<u8>, StoreError> {
    validate_record_header(header)?;
    let mut output = Vec::new();
    output.push(RECORD_METADATA_VERSION);
    output.extend_from_slice(transfer_id.as_bytes());
    output.extend_from_slice(semantic_id.as_bytes());
    output.push(header.priority as u8);
    output.push(u8::from(header.tombstone));
    output.extend_from_slice(&header.stamp.dot.publisher);
    output.extend_from_slice(&header.stamp.dot.counter.to_be_bytes());
    output.extend_from_slice(&header.content_len.to_be_bytes());
    output.extend_from_slice(&header.key_epoch.to_be_bytes());
    push_short_bytes(&mut output, header.topic.as_str().as_bytes())?;
    push_short_bytes(&mut output, header.scope.as_str().as_bytes())?;
    let logical_length = u32::try_from(header.logical_key.len()).map_err(|_| {
        StoreError::InvalidSemanticRecord("logical key exceeds durable encoding bound")
    })?;
    output.extend_from_slice(&logical_length.to_be_bytes());
    output.extend_from_slice(&header.logical_key);
    let context_length = u32::try_from(header.stamp.context.len()).map_err(|_| {
        StoreError::InvalidSemanticRecord("causal context exceeds durable encoding bound")
    })?;
    output.extend_from_slice(&context_length.to_be_bytes());
    for (publisher, counter) in header.stamp.context.iter() {
        output.extend_from_slice(publisher);
        output.extend_from_slice(&counter.to_be_bytes());
    }
    Ok(output)
}

fn decode_record_metadata(bytes: &[u8]) -> Result<RecordMetadata, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != RECORD_METADATA_VERSION {
        return Err(StoreError::RecordInvariant(
            "unknown Record metadata encoding version",
        ));
    }
    let transfer_id = RecordTransferId::new(cursor.array()?);
    let semantic_id = RecordSemanticId::new(cursor.array()?);
    let priority = Priority::from_wire(cursor.u8()?).ok_or(StoreError::RecordInvariant(
        "unknown authenticated Record priority",
    ))?;
    let tombstone = match cursor.u8()? {
        0 => false,
        1 => true,
        _ => return Err(StoreError::RecordInvariant("invalid Record metadata flags")),
    };
    let publisher = cursor.array()?;
    let counter = cursor.u64()?;
    let content_len = cursor.u64()?;
    let key_epoch = cursor.u64()?;
    let topic = Topic::new(cursor.short_string()?)
        .map_err(|_| StoreError::RecordInvariant("invalid Record topic encoding"))?;
    let scope = Scope::new(cursor.short_string()?)
        .map_err(|_| StoreError::RecordInvariant("invalid Record scope encoding"))?;
    let logical_length = usize::try_from(cursor.u32()?)
        .map_err(|_| StoreError::RecordInvariant("invalid Record logical-key length"))?;
    if logical_length == 0 || logical_length > MAX_RECORD_LOGICAL_KEY_BYTES {
        return Err(StoreError::RecordInvariant(
            "Record logical key exceeds its bound",
        ));
    }
    let logical_key = cursor.take(logical_length)?.to_vec();
    let context_length = usize::try_from(cursor.u32()?)
        .map_err(|_| StoreError::RecordInvariant("invalid Record context length"))?;
    if context_length > MAX_CAUSAL_CONTEXT_ENTRIES {
        return Err(StoreError::RecordInvariant(
            "Record causal context exceeds its bound",
        ));
    }
    let mut context = VersionVector::default();
    for _ in 0..context_length {
        let context_publisher = cursor.array()?;
        let context_counter = cursor.u64()?;
        if context_counter == 0 || context.counter(&context_publisher) != 0 {
            return Err(StoreError::RecordInvariant(
                "Record causal context is not canonical",
            ));
        }
        context.observe(Dot {
            publisher: context_publisher,
            counter: context_counter,
        });
    }
    cursor.finish()?;
    let header = EnvelopeHeader {
        class: SemanticDataClass::Record,
        topic,
        scope,
        priority,
        stamp: CausalStamp {
            dot: Dot { publisher, counter },
            context,
        },
        event_sequence: None,
        logical_key,
        blob_route: None,
        ttl_ms: None,
        content_len,
        tombstone,
        key_epoch,
    };
    validate_record_header(&header).map_err(|_| {
        StoreError::RecordInvariant("decoded Record metadata is internally inconsistent")
    })?;
    Ok(RecordMetadata {
        transfer_id,
        semantic_id,
        header,
    })
}

fn record_publication_intent_digest(
    intent: &RecordPublicationIntent,
) -> Result<[u8; 32], StoreError> {
    let topic_len = u16::try_from(intent.topic.as_str().len())
        .map_err(|_| StoreError::InvalidSemanticRecord("topic exceeds intent encoding bound"))?;
    let scope_len = u16::try_from(intent.scope.as_str().len())
        .map_err(|_| StoreError::InvalidSemanticRecord("scope exceeds intent encoding bound"))?;
    let logical_len = u32::try_from(intent.logical_key.len()).map_err(|_| {
        StoreError::InvalidSemanticRecord("logical key exceeds intent encoding bound")
    })?;
    let mut digest = Sha256::new();
    digest.update(RECORD_PUBLICATION_INTENT_DOMAIN);
    digest.update(intent.publisher);
    digest.update(topic_len.to_be_bytes());
    digest.update(intent.topic.as_str().as_bytes());
    digest.update(scope_len.to_be_bytes());
    digest.update(intent.scope.as_str().as_bytes());
    digest.update([intent.priority as u8]);
    digest.update(logical_len.to_be_bytes());
    digest.update(&intent.logical_key);
    digest.update(intent.content_len.to_be_bytes());
    digest.update(intent.payload_digest);
    digest.update([u8::from(intent.tombstone)]);
    Ok(digest.finalize().into())
}

fn validate_record_publication_intent(
    intent: &RecordPublicationIntent,
    payload: &[u8],
    header: &EnvelopeHeader,
) -> Result<(), StoreError> {
    if !intent.matches_payload(payload)
        || header.stamp.dot.publisher != intent.publisher
        || header.topic != intent.topic
        || header.scope != intent.scope
        || header.priority != intent.priority
        || header.logical_key != intent.logical_key
        || header.content_len != intent.content_len
        || header.tombstone != intent.tombstone
    {
        return Err(StoreError::RecordOperationConflict);
    }
    Ok(())
}

fn encode_record_operation_record(record: RecordOperationRecord) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(65);
    encoded.push(RECORD_OPERATION_VERSION);
    encoded.extend_from_slice(record.transfer_id.as_bytes());
    encoded.extend_from_slice(&record.intent_digest);
    encoded
}

fn decode_record_operation_record(bytes: &[u8]) -> Result<RecordOperationRecord, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != RECORD_OPERATION_VERSION {
        return Err(StoreError::RecordInvariant(
            "unknown Record operation encoding version",
        ));
    }
    let transfer_id = RecordTransferId::new(cursor.array()?);
    let intent_digest = cursor.array()?;
    cursor.finish()?;
    Ok(RecordOperationRecord {
        transfer_id,
        intent_digest,
    })
}

fn event_operation_intent_digest(
    intent: &EventPublicationIntent,
    predecessor: Option<EventSemanticId>,
) -> Result<[u8; 32], StoreError> {
    let mut digest = Sha256::new();
    digest.update(EVENT_PUBLICATION_INTENT_DOMAIN);
    digest.update(intent.publisher);
    for value in [
        intent.topic.as_str().as_bytes(),
        intent.scope.as_str().as_bytes(),
    ] {
        digest.update(
            u16::try_from(value.len())
                .map_err(|_| StoreError::InvalidSemanticEvent("Event intent name is too long"))?
                .to_be_bytes(),
        );
        digest.update(value);
    }
    digest.update([intent.priority as u8]);
    digest.update(
        u32::try_from(intent.logical_key.len())
            .map_err(|_| StoreError::InvalidSemanticEvent("Event intent key is too long"))?
            .to_be_bytes(),
    );
    digest.update(&intent.logical_key);
    digest.update(intent.content_len.to_be_bytes());
    digest.update(intent.payload_digest);
    digest.update([u8::from(intent.tombstone)]);
    match intent.ttl_ms {
        Some(ttl) => {
            digest.update([1]);
            digest.update(ttl.to_be_bytes());
        }
        None => digest.update([0]),
    }
    match predecessor {
        Some(predecessor) => {
            digest.update([1]);
            digest.update(predecessor.as_bytes());
        }
        None => digest.update([0]),
    }
    Ok(digest.finalize().into())
}

fn event_operation_intent_from_header(
    header: &EnvelopeHeader,
    payload_digest: [u8; 32],
) -> EventPublicationIntent {
    EventPublicationIntent {
        publisher: header.stamp.dot.publisher,
        topic: header.topic.clone(),
        scope: header.scope.clone(),
        priority: header.priority,
        logical_key: header.logical_key.clone(),
        content_len: header.content_len,
        payload_digest,
        tombstone: header.tombstone,
        ttl_ms: header.ttl_ms,
    }
}

fn validate_event_publication_intent(
    intent: &EventPublicationIntent,
    payload: &[u8],
    header: &EnvelopeHeader,
) -> Result<(), StoreError> {
    if !intent.matches_payload(payload)
        || header.stamp.dot.publisher != intent.publisher
        || header.topic != intent.topic
        || header.scope != intent.scope
        || header.priority != intent.priority
        || header.logical_key != intent.logical_key
        || header.content_len != intent.content_len
        || header.tombstone != intent.tombstone
        || header.ttl_ms != intent.ttl_ms
    {
        return Err(StoreError::EventOperationConflict);
    }
    Ok(())
}

#[cfg(any(test, feature = "test-utils"))]
fn prepare_event_operation<'a>(
    request: &'a EventOperationRequest<'a>,
    event: &ContentVerifiedEventEnvelope,
    header: &EnvelopeHeader,
) -> Result<PendingOperation<'a>, StoreError> {
    event
        .verify_exact_payload(request.payload)
        .map_err(|_| StoreError::EventOperationConflict)?;
    validate_event_publication_intent(request.intent, request.payload, header)?;
    Ok(PendingOperation {
        key: request.operation,
        predecessor: request.predecessor,
        intent_digest: event_operation_intent_digest(request.intent, request.predecessor)?,
    })
}

fn prepare_numbered_event_operation<'a>(
    request: &'a NumberedEventOperationRequest<'a>,
    event: &ContentVerifiedEventEnvelope,
    header: &EnvelopeHeader,
) -> Result<numbered_event_operation::PendingNumberedEventOperation<'a>, StoreError> {
    event
        .verify_exact_payload(request.payload)
        .map_err(|_| NumberedEventOperationError::IntentConflict)?;
    validate_event_publication_intent(request.intent, request.payload, header)
        .map_err(|_| NumberedEventOperationError::IntentConflict)?;
    Ok(numbered_event_operation::PendingNumberedEventOperation {
        client: request.client,
        session: request.session,
        sequence: request.sequence,
        predecessor: request.predecessor,
        intent_digest: event_operation_intent_digest(request.intent, request.predecessor)?,
    })
}

fn admit_pending_event_operation_write(
    write: &redb::WriteTransaction,
    _mission_authority: &NodeId,
    operation: PendingEventOperation<'_>,
    receipt: CommittedEventReceipt,
    content: CommittedEventContent,
    limits: EventOperationLimits,
    tombstone: bool,
) -> Result<Option<NumberedEventResult>, StoreError> {
    match operation {
        #[cfg(any(test, feature = "test-utils"))]
        PendingEventOperation::Legacy(operation) => {
            match content {
                CommittedEventContent::Available => {
                    event_operation::admit_active_event_operation_write(
                        write,
                        _mission_authority,
                        operation.key,
                        operation.intent_digest,
                        receipt.transfer_id,
                        limits,
                        tombstone,
                    )?;
                }
                CommittedEventContent::Retired(reason) => {
                    event_operation::admit_retired_event_operation_write(
                        write,
                        _mission_authority,
                        operation.key,
                        operation.intent_digest,
                        reason,
                        limits,
                    )?;
                }
            }
            Ok(None)
        }
        PendingEventOperation::Numbered(operation) => {
            numbered_event_operation::admit_numbered_result_write(
                write, operation, receipt, content, limits, tombstone,
            )
            .map(Some)
        }
    }
}

fn encode_operation_record(record: OperationRecord) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(130);
    encoded.push(EVENT_OPERATION_VERSION);
    encoded.extend_from_slice(record.transfer_id.as_bytes());
    match record.predecessor {
        Some(predecessor) => {
            encoded.push(1);
            encoded.extend_from_slice(predecessor.as_bytes());
        }
        None => encoded.push(0),
    }
    encoded.extend_from_slice(&record.payload_digest);
    encoded.extend_from_slice(&record.intent_digest);
    encoded
}

fn decode_operation_record(bytes: &[u8]) -> Result<OperationRecord, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    let version = cursor.u8()?;
    if !matches!(
        version,
        EVENT_OPERATION_LEGACY_VERSION | EVENT_OPERATION_VERSION
    ) {
        return Err(StoreError::SemanticInvariant(
            "unknown Event operation encoding version",
        ));
    }
    let transfer_id = EventTransferId::new(cursor.array()?);
    let predecessor = match cursor.u8()? {
        0 => None,
        1 => Some(EventSemanticId::new(cursor.array()?)),
        _ => {
            return Err(StoreError::SemanticInvariant(
                "invalid Event operation predecessor flag",
            ));
        }
    };
    let (payload_digest, intent_digest) = if version == EVENT_OPERATION_VERSION {
        (cursor.array()?, cursor.array()?)
    } else {
        ([0; 32], [0; 32])
    };
    cursor.finish()?;
    let record = OperationRecord {
        transfer_id,
        predecessor,
        payload_digest,
        intent_digest,
        legacy_unbound: version == EVENT_OPERATION_LEGACY_VERSION,
    };
    if version == EVENT_OPERATION_VERSION && encode_operation_record(record).as_slice() != bytes {
        return Err(StoreError::SemanticInvariant(
            "Event operation encoding is not canonical",
        ));
    }
    Ok(record)
}

#[cfg(test)]
fn encode_event_operation_witness(payload_digest: [u8; 32]) -> [u8; 33] {
    let mut encoded = [0u8; 33];
    encoded[0] = EVENT_OPERATION_WITNESS_VERSION;
    encoded[1..].copy_from_slice(&payload_digest);
    encoded
}

fn decode_event_operation_witness(bytes: &[u8]) -> Result<[u8; 32], StoreError> {
    let encoded: [u8; 33] = bytes
        .try_into()
        .map_err(|_| StoreError::SemanticInvariant("Event operation witness has invalid length"))?;
    if encoded[0] != EVENT_OPERATION_WITNESS_VERSION {
        return Err(StoreError::SemanticInvariant(
            "unknown Event operation witness version",
        ));
    }
    Ok(encoded[1..].try_into().expect("fixed witness digest"))
}

fn event_operation_witness_write(
    write: &redb::WriteTransaction,
    transfer_id: EventTransferId,
) -> Result<Option<[u8; 32]>, StoreError> {
    write
        .open_table(EVENT_OPERATION_WITNESSES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| decode_event_operation_witness(value.value()))
        .transpose()
}

fn event_subscription_id(
    authority: NodeId,
    owner: &EventClientId,
    key: &EventSubscriptionKey,
) -> EventSubscriptionId {
    let mut digest = Sha256::new();
    digest.update(EVENT_SUBSCRIPTION_ID_DOMAIN);
    digest.update(authority);
    digest.update([owner.as_bytes().len() as u8]);
    digest.update(owner.as_bytes());
    digest.update(
        u16::try_from(key.as_bytes().len())
            .expect("validated subscription key fits u16")
            .to_be_bytes(),
    );
    digest.update(key.as_bytes());
    EventSubscriptionId(digest.finalize().into())
}

fn encode_event_subscription_record(
    record: &EventSubscriptionRecord,
) -> Result<Vec<u8>, StoreError> {
    let key_length = u16::try_from(record.operation_key.as_bytes().len()).map_err(|_| {
        StoreError::SemanticInvariant("Event subscription operation key exceeds its bound")
    })?;
    let topic = record.spec.topic.as_str().as_bytes();
    let scope = record.spec.scope.as_str().as_bytes();
    let topic_length = u16::try_from(topic.len())
        .map_err(|_| StoreError::SemanticInvariant("Event subscription topic exceeds its bound"))?;
    let scope_length = u16::try_from(scope.len())
        .map_err(|_| StoreError::SemanticInvariant("Event subscription scope exceeds its bound"))?;
    let mut encoded =
        Vec::with_capacity(17 + record.operation_key.as_bytes().len() + topic.len() + scope.len());
    encoded.push(EVENT_SUBSCRIPTION_VERSION);
    encoded.push(record.owner.as_bytes().len() as u8);
    encoded.extend_from_slice(record.owner.as_bytes());
    encoded.push(match record.spec.mode {
        EventSubscriptionMode::Consume => 0,
        EventSubscriptionMode::Carry => 1,
    });
    encoded.push(u8::from(record.spec.include_descendant_scopes));
    encoded.extend_from_slice(&record.discovered_through.to_be_bytes());
    encoded.extend_from_slice(&key_length.to_be_bytes());
    encoded.extend_from_slice(record.operation_key.as_bytes());
    encoded.extend_from_slice(&topic_length.to_be_bytes());
    encoded.extend_from_slice(topic);
    encoded.extend_from_slice(&scope_length.to_be_bytes());
    encoded.extend_from_slice(scope);
    Ok(encoded)
}

fn decode_event_subscription_record(bytes: &[u8]) -> Result<EventSubscriptionRecord, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != EVENT_SUBSCRIPTION_VERSION {
        return Err(StoreError::SemanticInvariant(
            "unknown Event subscription encoding version",
        ));
    }
    let owner_length = usize::from(cursor.u8()?);
    let owner = EventClientId::new(cursor.take(owner_length)?.to_vec())
        .map_err(|_| StoreError::SemanticInvariant("invalid Event subscription owner"))?;
    let mode = match cursor.u8()? {
        0 => EventSubscriptionMode::Consume,
        1 => EventSubscriptionMode::Carry,
        _ => {
            return Err(StoreError::SemanticInvariant(
                "invalid Event subscription mode",
            ));
        }
    };
    let include_descendant_scopes = match cursor.u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(StoreError::SemanticInvariant(
                "invalid Event subscription descendant flag",
            ));
        }
    };
    let discovered_through = cursor.u64()?;
    let key_length = usize::from(cursor.u16()?);
    let operation_key = EventSubscriptionKey::new(cursor.take(key_length)?.to_vec())
        .map_err(|_| StoreError::SemanticInvariant("invalid Event subscription operation key"))?;
    let topic = Topic::new(cursor.short_string()?)
        .map_err(|_| StoreError::SemanticInvariant("invalid Event subscription topic"))?;
    let scope = Scope::new(cursor.short_string()?)
        .map_err(|_| StoreError::SemanticInvariant("invalid Event subscription scope"))?;
    cursor.finish()?;
    let record = EventSubscriptionRecord {
        owner,
        operation_key,
        spec: EventSubscriptionSpec {
            mode,
            topic,
            scope,
            include_descendant_scopes,
        },
        discovered_through,
    };
    if encode_event_subscription_record(&record)?.as_slice() != bytes {
        return Err(StoreError::SemanticInvariant(
            "Event subscription encoding is not canonical",
        ));
    }
    Ok(record)
}

fn event_pending_delivery_key(subscription: EventSubscriptionId, marker: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(subscription.as_bytes());
    key[32..].copy_from_slice(&marker.to_be_bytes());
    key
}

fn parse_event_pending_delivery_key(
    bytes: &[u8],
) -> Result<(EventSubscriptionId, u64), StoreError> {
    let bytes: [u8; 40] = bytes.try_into().map_err(|_| {
        StoreError::SemanticInvariant("Event pending-delivery key has invalid length")
    })?;
    let subscription = EventSubscriptionId(bytes[..32].try_into().expect("fixed prefix"));
    let marker = u64::from_be_bytes(bytes[32..].try_into().expect("fixed suffix"));
    if marker == 0 {
        return Err(StoreError::SemanticInvariant(
            "Event pending-delivery key contains a zero marker",
        ));
    }
    Ok((subscription, marker))
}

fn encode_event_pending_delivery_record(record: EventPendingDeliveryRecord) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(41);
    encoded.push(EVENT_PENDING_DELIVERY_VERSION);
    encoded.extend_from_slice(record.semantic_id.as_bytes());
    encoded.extend_from_slice(&record.attempts.to_be_bytes());
    encoded
}

fn decode_event_pending_delivery_record(
    bytes: &[u8],
) -> Result<EventPendingDeliveryRecord, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != EVENT_PENDING_DELIVERY_VERSION {
        return Err(StoreError::SemanticInvariant(
            "unknown Event pending-delivery encoding version",
        ));
    }
    let semantic_id = EventSemanticId::new(cursor.array()?);
    let attempts = cursor.u64()?;
    cursor.finish()?;
    if attempts == 0 {
        return Err(StoreError::SemanticInvariant(
            "Event pending-delivery attempt count is zero",
        ));
    }
    Ok(EventPendingDeliveryRecord {
        semantic_id,
        attempts,
    })
}

fn event_acknowledgement_key(
    subscription: EventSubscriptionId,
    semantic_id: EventSemanticId,
) -> [u8; 64] {
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(subscription.as_bytes());
    key[32..].copy_from_slice(semantic_id.as_bytes());
    key
}

fn next_event_acknowledgement_count(current: u64) -> Result<u64, StoreError> {
    if current >= MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS {
        return Err(StoreError::EventAcknowledgementReceiptLimitExceeded {
            current,
            limit: MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS,
        });
    }
    current
        .checked_add(1)
        .ok_or(StoreError::ItemCountAccountingOverflow)
}

fn parse_event_acknowledgement_key(
    bytes: &[u8],
) -> Result<(EventSubscriptionId, EventSemanticId), StoreError> {
    let bytes: [u8; 64] = bytes.try_into().map_err(|_| {
        StoreError::SemanticInvariant("Event acknowledgement key has invalid length")
    })?;
    Ok((
        EventSubscriptionId(bytes[..32].try_into().expect("fixed prefix")),
        EventSemanticId::new(bytes[32..].try_into().expect("fixed suffix")),
    ))
}

fn encode_event_acknowledgement_record(record: EventAcknowledgementRecord) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(17);
    encoded.push(EVENT_ACKNOWLEDGEMENT_VERSION);
    encoded.extend_from_slice(&record.acceptance_marker.to_be_bytes());
    encoded.extend_from_slice(&record.attempts.to_be_bytes());
    encoded
}

fn decode_event_acknowledgement_record(
    bytes: &[u8],
) -> Result<EventAcknowledgementRecord, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != EVENT_ACKNOWLEDGEMENT_VERSION {
        return Err(StoreError::SemanticInvariant(
            "unknown Event acknowledgement encoding version",
        ));
    }
    let acceptance_marker = cursor.u64()?;
    let attempts = cursor.u64()?;
    cursor.finish()?;
    if acceptance_marker == 0 {
        return Err(StoreError::SemanticInvariant(
            "Event acknowledgement contains a zero acceptance marker",
        ));
    }
    if attempts == 0 {
        return Err(StoreError::SemanticInvariant(
            "Event acknowledgement contains a zero attempt count",
        ));
    }
    Ok(EventAcknowledgementRecord {
        acceptance_marker,
        attempts,
    })
}

fn encode_control_record(record: &ControlRecord) -> Result<Vec<u8>, StoreError> {
    validate_control_record(record)?;
    if !record.scope_rekey_recipient_metadata_authenticated {
        return Err(StoreError::InvalidControl(
            "legacy scope row must be authenticated before re-encoding",
        ));
    }
    let mut output = Vec::new();
    output.push(CONTROL_METADATA_VERSION);
    output.extend_from_slice(record.transfer_id.as_bytes());
    output.extend_from_slice(&record.authority);
    output.extend_from_slice(&record.signer);
    output.extend_from_slice(&record.sequence.to_be_bytes());
    match record.previous_control {
        Some(previous) => {
            output.push(1);
            output.extend_from_slice(previous.as_bytes());
        }
        None => output.push(0),
    }
    match &record.effect {
        StoredControlEffect::Revocation {
            subject,
            generation,
        } => {
            output.push(1);
            output.extend_from_slice(subject);
            output.extend_from_slice(&generation.to_be_bytes());
        }
        StoredControlEffect::ScopeEpoch { scope, epoch } => {
            output.push(2);
            let scope = scope.as_str().as_bytes();
            let length = u16::try_from(scope.len())
                .map_err(|_| StoreError::InvalidControl("scope exceeds encoded control bound"))?;
            output.extend_from_slice(&length.to_be_bytes());
            output.extend_from_slice(scope);
            output.extend_from_slice(&epoch.to_be_bytes());
        }
    }
    match record.scope_rekey_recipients.as_deref() {
        None => output.push(0),
        Some(recipients) => {
            output.push(1);
            let count = u16::try_from(recipients.len()).map_err(|_| {
                StoreError::InvalidControl("scope-rekey recipient count exceeds encoded bound")
            })?;
            output.extend_from_slice(&count.to_be_bytes());
            for recipient in recipients {
                output.extend_from_slice(recipient);
            }
        }
    }
    Ok(output)
}

fn decode_control_record(bytes: &[u8]) -> Result<ControlRecord, StoreError> {
    let mut cursor = ControlDecodeCursor::new(bytes);
    let version = cursor.u8()?;
    if !matches!(
        version,
        LEGACY_CONTROL_METADATA_VERSION | CONTROL_METADATA_VERSION
    ) {
        return Err(StoreError::ControlInvariant(
            "unsupported durable control metadata version",
        ));
    }
    let transfer_id = ControlTransferId::new(cursor.array()?);
    let authority = cursor.array()?;
    let signer = cursor.array()?;
    let sequence = cursor.u64()?;
    let previous_control = match cursor.u8()? {
        0 => None,
        1 => Some(ControlTransferId::new(cursor.array()?)),
        _ => {
            return Err(StoreError::ControlInvariant(
                "invalid previous-control presence tag",
            ));
        }
    };
    let effect = match cursor.u8()? {
        1 => StoredControlEffect::Revocation {
            subject: cursor.array()?,
            generation: cursor.u64()?,
        },
        2 => {
            let length = usize::from(cursor.u16()?);
            let scope = std::str::from_utf8(cursor.take(length)?)
                .map_err(|_| StoreError::ControlInvariant("control scope is not UTF-8"))?;
            StoredControlEffect::ScopeEpoch {
                scope: Scope::new(scope).map_err(|_| {
                    StoreError::ControlInvariant("control scope is structurally invalid")
                })?,
                epoch: cursor.u64()?,
            }
        }
        _ => {
            return Err(StoreError::ControlInvariant(
                "unknown durable mission-control kind",
            ));
        }
    };
    let (scope_rekey_recipients, scope_rekey_recipient_metadata_authenticated) =
        if version == LEGACY_CONTROL_METADATA_VERSION {
            (
                None,
                !matches!(&effect, StoredControlEffect::ScopeEpoch { .. }),
            )
        } else {
            let recipients = match cursor.u8()? {
                0 => None,
                1 => {
                    let count = usize::from(cursor.u16()?);
                    if count == 0 || count > MAX_CONTROL_INTENT_RECIPIENTS {
                        return Err(StoreError::ControlInvariant(
                            "scope-rekey recipient count is outside its durable bound",
                        ));
                    }
                    let mut recipients = Vec::with_capacity(count);
                    for _ in 0..count {
                        recipients.push(cursor.array()?);
                    }
                    Some(recipients)
                }
                _ => {
                    return Err(StoreError::ControlInvariant(
                        "invalid scope-rekey recipient presence tag",
                    ));
                }
            };
            (recipients, true)
        };
    cursor.finish()?;
    let record = ControlRecord {
        transfer_id,
        authority,
        signer,
        sequence,
        previous_control,
        effect,
        scope_rekey_recipients,
        scope_rekey_recipient_metadata_authenticated,
    };
    validate_control_record(&record).map_err(|_| {
        StoreError::ControlInvariant("stored control metadata has invalid chain or effect fields")
    })?;
    Ok(record)
}

fn encode_control_reservation(reservation: &ControlReservation) -> Vec<u8> {
    let mut output = Vec::new();
    output.push(CONTROL_RESERVATION_VERSION);
    output.extend_from_slice(&reservation.authority);
    output.extend_from_slice(&reservation.signer);
    output.extend_from_slice(&reservation.previous_sequence.to_be_bytes());
    output.extend_from_slice(&reservation.sequence.to_be_bytes());
    match reservation.previous_control {
        Some(previous) => {
            output.push(1);
            output.extend_from_slice(previous.as_bytes());
        }
        None => output.push(0),
    }
    output
}

fn decode_control_reservation(bytes: &[u8]) -> Result<ControlReservation, StoreError> {
    let mut cursor = ControlDecodeCursor::new(bytes);
    if cursor.u8()? != CONTROL_RESERVATION_VERSION {
        return Err(StoreError::ControlInvariant(
            "unsupported control reservation receipt version",
        ));
    }
    let authority = cursor.array()?;
    let signer = cursor.array()?;
    let previous_sequence = cursor.u64()?;
    let sequence = cursor.u64()?;
    let previous_control = match cursor.u8()? {
        0 => None,
        1 => Some(ControlTransferId::new(cursor.array()?)),
        _ => {
            return Err(StoreError::ControlInvariant(
                "invalid reservation predecessor tag",
            ));
        }
    };
    cursor.finish()?;
    let reservation = ControlReservation {
        authority,
        signer,
        previous_sequence,
        sequence,
        previous_control,
    };
    if reservation.previous_sequence.checked_add(1) != Some(reservation.sequence)
        || (reservation.sequence == 1) != reservation.previous_control.is_none()
    {
        return Err(StoreError::ControlInvariant(
            "durable control reservation receipt is inconsistent",
        ));
    }
    Ok(reservation)
}

fn encode_scope_rekey_publication_intent(
    intent: &ScopeRekeyPublicationIntent,
) -> Result<Vec<u8>, StoreError> {
    validate_scope_rekey_publication_intent_structure(intent)?;
    let mut output = Vec::new();
    output.push(CONTROL_PUBLICATION_INTENT_VERSION);
    output.extend_from_slice(&intent.authority);
    output.extend_from_slice(&intent.signer);
    let scope = intent.scope.as_str().as_bytes();
    let scope_len =
        u16::try_from(scope.len()).map_err(|_| StoreError::InvalidControlPublicationIntent)?;
    output.extend_from_slice(&scope_len.to_be_bytes());
    output.extend_from_slice(scope);
    output.extend_from_slice(&intent.epoch.to_be_bytes());
    output.extend_from_slice(&intent.registry_identity);
    output.extend_from_slice(&intent.registry_generation.to_be_bytes());
    let recipient_count = u16::try_from(intent.recipients.len())
        .map_err(|_| StoreError::InvalidControlPublicationIntent)?;
    output.extend_from_slice(&recipient_count.to_be_bytes());
    for recipient in &intent.recipients {
        output.extend_from_slice(&recipient.node);
        let access_mode = match (recipient.route_access, recipient.readable_topics.is_empty()) {
            (true, true) => 0,
            (true, false) => 1,
            (false, false) => 2,
            (false, true) => return Err(StoreError::InvalidControlPublicationIntent),
        };
        output.push(access_mode);
        let topic_count = u16::try_from(recipient.readable_topics.len())
            .map_err(|_| StoreError::InvalidControlPublicationIntent)?;
        output.extend_from_slice(&topic_count.to_be_bytes());
        for topic in &recipient.readable_topics {
            let topic = topic.as_str().as_bytes();
            let topic_len = u16::try_from(topic.len())
                .map_err(|_| StoreError::InvalidControlPublicationIntent)?;
            output.extend_from_slice(&topic_len.to_be_bytes());
            output.extend_from_slice(topic);
        }
    }
    Ok(output)
}

fn decode_scope_rekey_publication_intent(
    bytes: &[u8],
) -> Result<ScopeRekeyPublicationIntent, StoreError> {
    let mut cursor = ControlDecodeCursor::new(bytes);
    if cursor.u8()? != CONTROL_PUBLICATION_INTENT_VERSION {
        return Err(StoreError::ControlInvariant(
            "unsupported control publication-intent version",
        ));
    }
    let authority = cursor.array()?;
    let signer = cursor.array()?;
    let scope_len = usize::from(cursor.u16()?);
    let scope = std::str::from_utf8(cursor.take(scope_len)?)
        .map_err(|_| StoreError::ControlInvariant("publication-intent scope is not UTF-8"))?;
    let scope = Scope::new(scope)
        .map_err(|_| StoreError::ControlInvariant("publication-intent scope is invalid"))?;
    let epoch = cursor.u64()?;
    let registry_identity = cursor.array()?;
    let registry_generation = cursor.u64()?;
    let recipient_count = usize::from(cursor.u16()?);
    if recipient_count == 0 || recipient_count > MAX_CONTROL_INTENT_RECIPIENTS {
        return Err(StoreError::ControlInvariant(
            "publication-intent recipient bound is invalid",
        ));
    }
    let mut recipients = Vec::with_capacity(recipient_count);
    for _ in 0..recipient_count {
        let node = cursor.array()?;
        let access_mode = cursor.u8()?;
        let topic_count = usize::from(cursor.u16()?);
        if topic_count > MAX_CONTROL_INTENT_TOPICS_PER_RECIPIENT {
            return Err(StoreError::ControlInvariant(
                "publication-intent topic bound is invalid",
            ));
        }
        let mut readable_topics = Vec::with_capacity(topic_count);
        for _ in 0..topic_count {
            let topic_len = usize::from(cursor.u16()?);
            let topic = std::str::from_utf8(cursor.take(topic_len)?).map_err(|_| {
                StoreError::ControlInvariant("publication-intent topic is not UTF-8")
            })?;
            readable_topics.push(Topic::new(topic).map_err(|_| {
                StoreError::ControlInvariant("publication-intent topic is invalid")
            })?);
        }
        let route_access = match (access_mode, topic_count) {
            (0, 0) => true,
            (1, 1..) => true,
            (2, 1..) => false,
            _ => {
                return Err(StoreError::ControlInvariant(
                    "publication-intent access mode is invalid",
                ));
            }
        };
        recipients.push(ScopeRekeyRecipientIntent {
            node,
            route_access,
            readable_topics,
        });
    }
    cursor.finish()?;
    let intent = ScopeRekeyPublicationIntent {
        authority,
        signer,
        scope,
        epoch,
        registry_identity,
        registry_generation,
        recipients,
    };
    validate_scope_rekey_publication_intent_structure(&intent).map_err(|_| {
        StoreError::ControlInvariant("publication-intent encoding is not canonical")
    })?;
    Ok(intent)
}

fn validate_scope_rekey_publication_intent_structure(
    intent: &ScopeRekeyPublicationIntent,
) -> Result<(), StoreError> {
    if intent.epoch == 0
        || intent.registry_generation == 0
        || intent.recipients.is_empty()
        || intent.recipients.len() > MAX_CONTROL_INTENT_RECIPIENTS
        || intent
            .recipients
            .windows(2)
            .any(|pair| pair[0].node >= pair[1].node)
        || intent.recipients.iter().any(|recipient| {
            (!recipient.route_access && recipient.readable_topics.is_empty())
                || recipient.readable_topics.len() > MAX_CONTROL_INTENT_TOPICS_PER_RECIPIENT
                || recipient
                    .readable_topics
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
        })
    {
        return Err(StoreError::InvalidControlPublicationIntent);
    }
    Ok(())
}

fn encode_control_head(sequence: u64, transfer_id: ControlTransferId) -> Vec<u8> {
    let mut output = Vec::with_capacity(41);
    output.push(CONTROL_HEAD_VERSION);
    output.extend_from_slice(&sequence.to_be_bytes());
    output.extend_from_slice(transfer_id.as_bytes());
    output
}

fn decode_control_head(bytes: &[u8]) -> Result<(u64, ControlTransferId), StoreError> {
    let mut cursor = ControlDecodeCursor::new(bytes);
    if cursor.u8()? != CONTROL_HEAD_VERSION {
        return Err(StoreError::ControlInvariant(
            "unsupported mission-control head version",
        ));
    }
    let sequence = cursor.u64()?;
    let transfer_id = ControlTransferId::new(cursor.array()?);
    cursor.finish()?;
    if sequence == 0 {
        return Err(StoreError::ControlInvariant(
            "mission-control head sequence is zero",
        ));
    }
    Ok((sequence, transfer_id))
}

fn encode_revocation_index(
    authority: NodeId,
    generation: u64,
    transfer_id: ControlTransferId,
) -> Vec<u8> {
    let mut output = Vec::with_capacity(73);
    output.push(CONTROL_EFFECT_INDEX_VERSION);
    output.extend_from_slice(&authority);
    output.extend_from_slice(&generation.to_be_bytes());
    output.extend_from_slice(transfer_id.as_bytes());
    output
}

fn decode_revocation_index(bytes: &[u8]) -> Result<(NodeId, u64, ControlTransferId), StoreError> {
    let mut cursor = ControlDecodeCursor::new(bytes);
    if cursor.u8()? != CONTROL_EFFECT_INDEX_VERSION {
        return Err(StoreError::ControlInvariant(
            "unsupported revocation index version",
        ));
    }
    let authority = cursor.array()?;
    let generation = cursor.u64()?;
    let transfer_id = ControlTransferId::new(cursor.array()?);
    cursor.finish()?;
    if generation == 0 {
        return Err(StoreError::ControlInvariant(
            "revocation index generation is zero",
        ));
    }
    Ok((authority, generation, transfer_id))
}

fn encode_scope_epoch_index(epoch: u64, transfer_id: ControlTransferId) -> Vec<u8> {
    let mut output = Vec::with_capacity(41);
    output.push(CONTROL_EFFECT_INDEX_VERSION);
    output.extend_from_slice(&epoch.to_be_bytes());
    output.extend_from_slice(transfer_id.as_bytes());
    output
}

fn decode_scope_epoch_index(bytes: &[u8]) -> Result<(u64, ControlTransferId), StoreError> {
    let mut cursor = ControlDecodeCursor::new(bytes);
    if cursor.u8()? != CONTROL_EFFECT_INDEX_VERSION {
        return Err(StoreError::ControlInvariant(
            "unsupported scope-epoch index version",
        ));
    }
    let epoch = cursor.u64()?;
    let transfer_id = ControlTransferId::new(cursor.array()?);
    cursor.finish()?;
    if epoch == 0 {
        return Err(StoreError::ControlInvariant(
            "scope-epoch index value is zero",
        ));
    }
    Ok((epoch, transfer_id))
}

struct ControlDecodeCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ControlDecodeCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], StoreError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(StoreError::ControlInvariant(
                "control metadata length overflow",
            ))?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(StoreError::ControlInvariant(
                "control metadata is truncated",
            ))?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, StoreError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("two bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("eight bytes"),
        ))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        Ok(self.take(N)?.try_into().expect("exact checked length"))
    }

    fn finish(self) -> Result<(), StoreError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(StoreError::ControlInvariant(
                "control metadata has trailing bytes",
            ))
        }
    }
}

fn decode_stored_control(
    transfer_id: ControlTransferId,
    encoded: &[u8],
    sealed: Vec<u8>,
    applied: bool,
) -> Result<StoredControl, StoreError> {
    let record = decode_control_record(encoded)?;
    if record.transfer_id != transfer_id {
        return Err(StoreError::ControlInvariant(
            "control metadata transfer identity differs from its key",
        ));
    }
    if ControlTransferId::new(Sha256::digest(&sealed).into()) != transfer_id {
        return Err(StoreError::ControlInvariant(
            "control exact bytes differ from their transfer identity",
        ));
    }
    Ok(StoredControl {
        transfer_id,
        authority: record.authority,
        signer: record.signer,
        sequence: record.sequence,
        previous_control: record.previous_control,
        effect: record.effect,
        scope_rekey_recipients: record.scope_rekey_recipients,
        scope_rekey_recipient_metadata_authenticated: record
            .scope_rekey_recipient_metadata_authenticated,
        sealed,
        applied,
    })
}

fn load_control_write(
    write: &redb::WriteTransaction,
    transfer_id: ControlTransferId,
) -> Result<Option<StoredControl>, StoreError> {
    let encoded = write
        .open_table(CONTROL_RECORDS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let sealed = write
        .open_table(CONTROL_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::ControlInvariant(
            "control metadata is missing exact bytes",
        ))?;
    let record = decode_control_record(&encoded)?;
    let pending = write
        .open_table(CONTROL_PENDING)?
        .get(record.sequence)?
        .map(|value| value.value().to_vec());
    let applied = write
        .open_table(CONTROL_APPLIED)?
        .get(record.sequence)?
        .map(|value| value.value().to_vec());
    let is_applied = match (pending, applied) {
        (Some(id), None) if id == transfer_id.as_bytes() => false,
        (None, Some(id)) if id == transfer_id.as_bytes() => true,
        _ => {
            return Err(StoreError::ControlInvariant(
                "control is not in exactly one pending or applied index",
            ));
        }
    };
    decode_stored_control(transfer_id, &encoded, sealed, is_applied).map(Some)
}

fn load_control_read(
    read: &redb::ReadTransaction,
    transfer_id: ControlTransferId,
) -> Result<Option<StoredControl>, StoreError> {
    let encoded = read
        .open_table(CONTROL_RECORDS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let sealed = read
        .open_table(CONTROL_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or(StoreError::ControlInvariant(
            "control metadata is missing exact bytes",
        ))?;
    let record = decode_control_record(&encoded)?;
    let pending = read
        .open_table(CONTROL_PENDING)?
        .get(record.sequence)?
        .map(|value| value.value().to_vec());
    let applied = read
        .open_table(CONTROL_APPLIED)?
        .get(record.sequence)?
        .map(|value| value.value().to_vec());
    let is_applied = match (pending, applied) {
        (Some(id), None) if id == transfer_id.as_bytes() => false,
        (None, Some(id)) if id == transfer_id.as_bytes() => true,
        _ => {
            return Err(StoreError::ControlInvariant(
                "control is not in exactly one pending or applied index",
            ));
        }
    };
    decode_stored_control(transfer_id, &encoded, sealed, is_applied).map(Some)
}

fn read_control_head(
    read: &redb::ReadTransaction,
) -> Result<Option<(u64, ControlTransferId)>, StoreError> {
    read.open_table(CONTROL_HEAD)?
        .get(CONTROL_HEAD_KEY)?
        .map(|value| decode_control_head(value.value()))
        .transpose()
}

fn read_control_head_write(
    write: &redb::WriteTransaction,
) -> Result<Option<(u64, ControlTransferId)>, StoreError> {
    write
        .open_table(CONTROL_HEAD)?
        .get(CONTROL_HEAD_KEY)?
        .map(|value| decode_control_head(value.value()))
        .transpose()
}

fn control_policy_snapshot_read(
    read: &redb::ReadTransaction,
    authority: NodeId,
) -> Result<ControlPolicySnapshot, StoreError> {
    let pending = read.open_table(CONTROL_PENDING)?.len()?;
    if pending != 0 {
        return Err(StoreError::ControlPolicyUnsettled { pending });
    }
    Ok(ControlPolicySnapshot {
        authority,
        head: read_control_head(read)?,
    })
}

fn require_control_policy_read(
    read: &redb::ReadTransaction,
    authority: NodeId,
    expected: &ControlPolicySnapshot,
) -> Result<(), StoreError> {
    if expected.authority != authority {
        return Err(StoreError::MissionAuthorityMismatch {
            bound: authority,
            received: expected.authority,
        });
    }
    let current = control_policy_snapshot_read(read, authority)?;
    if current != *expected {
        return Err(StoreError::ControlPolicyChanged);
    }
    Ok(())
}

fn require_control_policy_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    expected: &ControlPolicySnapshot,
) -> Result<(), StoreError> {
    if expected.authority != authority {
        return Err(StoreError::MissionAuthorityMismatch {
            bound: authority,
            received: expected.authority,
        });
    }
    let pending = write.open_table(CONTROL_PENDING)?.len()?;
    if pending != 0 {
        return Err(StoreError::ControlPolicyUnsettled { pending });
    }
    if read_control_head_write(write)? != expected.head {
        return Err(StoreError::ControlPolicyChanged);
    }
    Ok(())
}

fn event_is_inactive_read(
    read: &redb::ReadTransaction,
    event: &StoredEvent,
) -> Result<bool, StoreError> {
    if control_principal_revoked_read(read, event.header.stamp.dot.publisher)? {
        return Ok(true);
    }
    let current = read
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(event.header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(current, _)| current);
    Ok(event.header.key_epoch != current)
}

fn event_is_inactive_write(
    write: &redb::WriteTransaction,
    event: &StoredEvent,
) -> Result<bool, StoreError> {
    if control_principal_revoked_write(write, event.header.stamp.dot.publisher)? {
        return Ok(true);
    }
    let current = write
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(event.header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(current, _)| current);
    Ok(event.header.key_epoch != current)
}

fn enforce_event_policy_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    guard: EventAdmissionGuard<'_>,
    header: &EnvelopeHeader,
) -> Result<(), StoreError> {
    match guard {
        EventAdmissionGuard::Current => {
            let pending = write.open_table(CONTROL_PENDING)?.len()?;
            if pending != 0 {
                return Err(StoreError::ControlPolicyUnsettled { pending });
            }
        }
        EventAdmissionGuard::Control(expected) => {
            require_control_policy_write(write, authority, expected)?;
        }
        EventAdmissionGuard::Replication {
            expected,
            requirement,
        } => {
            require_control_policy_write(write, authority, expected.control_policy())?;
            let revision = write
                .open_table(METADATA)?
                .get(EVENT_SELECTOR_REVISION)?
                .ok_or(StoreError::MissingAccountingMetadata {
                    field: EVENT_SELECTOR_REVISION,
                })?
                .value();
            if revision != expected.selector_revision() {
                return Err(StoreError::EventSelectorRevisionChanged);
            }
            if canonical_event_replication_selectors_write(write)? != expected.selectors {
                return Err(StoreError::EventSelectorRevisionChanged);
            }
            let expected_mode = expected.effective_mode(&header.topic, &header.scope);
            let current_mode =
                event_replication_effective_mode_write(write, &header.topic, &header.scope)?;
            if current_mode != expected_mode {
                return Err(StoreError::EventSelectorRevisionChanged);
            }
            match (current_mode, requirement) {
                (None, _) => return Err(StoreError::EventReplicationNotSelected),
                (Some(EventSubscriptionMode::Carry), EventReplicationRequirement::Consume) => {
                    return Err(StoreError::EventReplicationNotConsumable);
                }
                (Some(_), EventReplicationRequirement::Receive)
                | (Some(EventSubscriptionMode::Consume), EventReplicationRequirement::Consume) => {}
            }
        }
    }
    let publisher = header.stamp.dot.publisher;
    if control_principal_revoked_write(write, publisher)? {
        return Err(StoreError::EventPublisherRevoked(publisher));
    }
    let current = write
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(current, _)| current);
    if header.key_epoch < current {
        return Err(StoreError::EventKeyEpochStale {
            current,
            received: header.key_epoch,
        });
    }
    if header.key_epoch > current {
        return Err(StoreError::EventKeyEpochNotActive {
            current,
            received: header.key_epoch,
        });
    }
    Ok(())
}

fn enforce_state_policy_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    expected: &ControlPolicySnapshot,
    header: &EnvelopeHeader,
) -> Result<(), StoreError> {
    require_control_policy_write(write, authority, expected)?;
    let publisher = header.stamp.dot.publisher;
    if control_principal_revoked_write(write, publisher)? {
        return Err(StoreError::StatePublisherRevoked(publisher));
    }
    let current_epoch = write
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(epoch, _)| epoch);
    if header.key_epoch < current_epoch {
        return Err(StoreError::StateKeyEpochStale {
            current: current_epoch,
            received: header.key_epoch,
        });
    }
    if header.key_epoch > current_epoch {
        return Err(StoreError::StateKeyEpochNotActive {
            current: current_epoch,
            received: header.key_epoch,
        });
    }
    Ok(())
}

fn enforce_record_policy_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    expected: &ControlPolicySnapshot,
    header: &EnvelopeHeader,
) -> Result<(), StoreError> {
    require_control_policy_write(write, authority, expected)?;
    let publisher = header.stamp.dot.publisher;
    if control_principal_revoked_write(write, publisher)? {
        return Err(StoreError::RecordPublisherRevoked(publisher));
    }
    let current_epoch = write
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(epoch, _)| epoch);
    if header.key_epoch < current_epoch {
        return Err(StoreError::RecordKeyEpochStale {
            current: current_epoch,
            received: header.key_epoch,
        });
    }
    if header.key_epoch > current_epoch {
        return Err(StoreError::RecordKeyEpochNotActive {
            current: current_epoch,
            received: header.key_epoch,
        });
    }
    Ok(())
}

fn canonical_event_replication_projection(
    selectors: impl IntoIterator<Item = EventReplicationSelector>,
) -> Vec<EventReplicationSelector> {
    let mut effective_modes = std::collections::BTreeMap::new();
    for selector in selectors {
        let key = (
            selector.topic,
            selector.scope,
            selector.include_descendant_scopes,
        );
        effective_modes
            .entry(key)
            .and_modify(|mode| {
                if selector.mode == EventSubscriptionMode::Consume {
                    *mode = EventSubscriptionMode::Consume;
                }
            })
            .or_insert(selector.mode);
    }
    effective_modes
        .into_iter()
        .map(
            |((topic, scope, include_descendant_scopes), mode)| EventReplicationSelector {
                topic,
                scope,
                include_descendant_scopes,
                mode,
            },
        )
        .collect()
}

fn validate_event_selector_generation(
    generation: u64,
    subscription_count: u64,
) -> Result<(), StoreError> {
    if generation < subscription_count || !(generation - subscription_count).is_multiple_of(2) {
        return Err(StoreError::SemanticInvariant(
            "Event selector mutation generation is inconsistent with the live subscription count",
        ));
    }
    Ok(())
}

fn canonical_event_replication_selectors_read(
    read: &redb::ReadTransaction,
) -> Result<Vec<EventReplicationSelector>, StoreError> {
    let subscriptions = read.open_table(EVENT_SUBSCRIPTIONS)?;
    if subscriptions.len()? > MAX_EVENT_SUBSCRIPTIONS {
        return Err(StoreError::SemanticInvariant(
            "Event subscription table exceeds its proven admission bound",
        ));
    }
    let mut selectors = Vec::new();
    for row in subscriptions.iter()? {
        let (_, value) = row?;
        selectors.push(
            decode_event_subscription_record(value.value())?
                .spec
                .replication_selector(),
        );
    }
    Ok(canonical_event_replication_projection(selectors))
}

fn canonical_event_replication_selectors_write(
    write: &redb::WriteTransaction,
) -> Result<Vec<EventReplicationSelector>, StoreError> {
    let subscriptions = write.open_table(EVENT_SUBSCRIPTIONS)?;
    if subscriptions.len()? > MAX_EVENT_SUBSCRIPTIONS {
        return Err(StoreError::SemanticInvariant(
            "Event subscription table exceeds its proven admission bound",
        ));
    }
    let mut selectors = Vec::new();
    for row in subscriptions.iter()? {
        let (_, value) = row?;
        selectors.push(
            decode_event_subscription_record(value.value())?
                .spec
                .replication_selector(),
        );
    }
    Ok(canonical_event_replication_projection(selectors))
}

fn event_replication_effective_mode_write(
    write: &redb::WriteTransaction,
    topic: &Topic,
    scope: &Scope,
) -> Result<Option<EventSubscriptionMode>, StoreError> {
    let subscriptions = write.open_table(EVENT_SUBSCRIPTIONS)?;
    let count = subscriptions.len()?;
    if count > MAX_EVENT_SUBSCRIPTIONS {
        return Err(StoreError::SemanticInvariant(
            "Event subscription table exceeds its proven admission bound",
        ));
    }
    let mut matched = None;
    for row in subscriptions.iter()? {
        let (_, encoded) = row?;
        let selector = decode_event_subscription_record(encoded.value())?
            .spec
            .replication_selector();
        if !selector.matches(topic, scope) {
            continue;
        }
        if selector.mode() == EventSubscriptionMode::Consume {
            return Ok(Some(EventSubscriptionMode::Consume));
        }
        matched = Some(EventSubscriptionMode::Carry);
    }
    Ok(matched)
}

fn control_principal_revoked_read(
    read: &redb::ReadTransaction,
    principal: NodeId,
) -> Result<bool, StoreError> {
    Ok(read
        .open_table(CONTROL_REVOCATIONS)?
        .get(principal.as_slice())?
        .is_some())
}

fn control_principal_revoked_write(
    write: &redb::WriteTransaction,
    principal: NodeId,
) -> Result<bool, StoreError> {
    Ok(write
        .open_table(CONTROL_REVOCATIONS)?
        .get(principal.as_slice())?
        .is_some())
}

fn control_recipient_metadata_backfill_count_read(
    read: &redb::ReadTransaction,
) -> Result<u64, StoreError> {
    let records = read.open_table(CONTROL_RECORDS)?;
    let mut remaining = 0u64;
    for row in records.iter()? {
        let (_, encoded) = row?;
        if !decode_control_record(encoded.value())?.scope_rekey_recipient_metadata_authenticated {
            remaining = remaining
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
        }
    }
    Ok(remaining)
}

fn control_recipient_metadata_backfill_count_write(
    write: &redb::WriteTransaction,
) -> Result<u64, StoreError> {
    let records = write.open_table(CONTROL_RECORDS)?;
    let mut remaining = 0u64;
    for row in records.iter()? {
        let (_, encoded) = row?;
        if !decode_control_record(encoded.value())?.scope_rekey_recipient_metadata_authenticated {
            remaining = remaining
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
        }
    }
    Ok(remaining)
}

fn control_recipient_metadata_migration_error_read(
    read: &redb::ReadTransaction,
) -> Result<StoreError, StoreError> {
    let remaining = control_recipient_metadata_backfill_count_read(read)?;
    if remaining == 0 {
        return Err(StoreError::ControlInvariant(
            "legacy recipient metadata marker was not counted",
        ));
    }
    Ok(StoreError::ControlRecipientMetadataMigrationRequired { remaining })
}

fn ensure_control_recipient_metadata_current_read(
    read: &redb::ReadTransaction,
) -> Result<(), StoreError> {
    let remaining = control_recipient_metadata_backfill_count_read(read)?;
    if remaining != 0 {
        return Err(StoreError::ControlRecipientMetadataMigrationRequired { remaining });
    }
    Ok(())
}

fn ensure_control_recipient_metadata_current_write(
    write: &redb::WriteTransaction,
) -> Result<(), StoreError> {
    let remaining = control_recipient_metadata_backfill_count_write(write)?;
    if remaining != 0 {
        return Err(StoreError::ControlRecipientMetadataMigrationRequired { remaining });
    }
    Ok(())
}

fn first_revoked_scope_rekey_recipient_write(
    write: &redb::WriteTransaction,
    recipients: Option<&[NodeId]>,
) -> Result<Option<NodeId>, StoreError> {
    let Some(recipients) = recipients else {
        return Ok(None);
    };
    for recipient in recipients {
        if control_principal_revoked_write(write, *recipient)? {
            return Ok(Some(*recipient));
        }
    }
    Ok(None)
}

struct MetadataCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> MetadataCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], StoreError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata length overflow",
            ))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(StoreError::SemanticInvariant("truncated Event metadata"))?;
        self.position = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, StoreError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().map_err(
            |_| StoreError::SemanticInvariant("invalid Event metadata u16"),
        )?))
    }

    fn u32(&mut self) -> Result<u32, StoreError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(
            |_| StoreError::SemanticInvariant("invalid Event metadata u32"),
        )?))
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().map_err(
            |_| StoreError::SemanticInvariant("invalid Event metadata u64"),
        )?))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        self.take(N)?
            .try_into()
            .map_err(|_| StoreError::SemanticInvariant("invalid Event metadata array"))
    }

    fn short_string(&mut self) -> Result<String, StoreError> {
        let length = usize::from(self.u16()?);
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| StoreError::SemanticInvariant("Event metadata name is not UTF-8"))
    }

    fn finish(self) -> Result<(), StoreError> {
        if self.position != self.bytes.len() {
            return Err(StoreError::SemanticInvariant(
                "Event metadata contains trailing bytes",
            ));
        }
        Ok(())
    }
}

fn parse_transfer_id(table: &'static str, bytes: &[u8]) -> Result<EventTransferId, StoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| StoreError::InvalidStoredIdLength {
            table,
            length: bytes.len(),
        })?;
    Ok(EventTransferId::new(bytes))
}

fn parse_state_transfer_id(
    table: &'static str,
    bytes: &[u8],
) -> Result<StateTransferId, StoreError> {
    Ok(StateTransferId::new(parse_digest32(table, bytes)?))
}

fn parse_state_semantic_id(
    table: &'static str,
    bytes: &[u8],
) -> Result<StateSemanticId, StoreError> {
    Ok(StateSemanticId::new(parse_digest32(table, bytes)?))
}

fn parse_record_transfer_id(
    table: &'static str,
    bytes: &[u8],
) -> Result<RecordTransferId, StoreError> {
    Ok(RecordTransferId::new(parse_digest32(table, bytes)?))
}

fn parse_record_semantic_id(
    table: &'static str,
    bytes: &[u8],
) -> Result<RecordSemanticId, StoreError> {
    Ok(RecordSemanticId::new(parse_digest32(table, bytes)?))
}

fn parse_digest32(table: &'static str, bytes: &[u8]) -> Result<[u8; 32], StoreError> {
    bytes
        .try_into()
        .map_err(|_| StoreError::InvalidStoredIdLength {
            table,
            length: bytes.len(),
        })
}

fn parse_control_transfer_id(
    table: &'static str,
    bytes: &[u8],
) -> Result<ControlTransferId, StoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| StoreError::InvalidStoredIdLength {
            table,
            length: bytes.len(),
        })?;
    Ok(ControlTransferId::new(bytes))
}

fn parse_semantic_id(table: &'static str, bytes: &[u8]) -> Result<EventSemanticId, StoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| StoreError::InvalidStoredIdLength {
            table,
            length: bytes.len(),
        })?;
    Ok(EventSemanticId::new(bytes))
}

fn parse_node_id(table: &'static str, bytes: &[u8]) -> Result<NodeId, StoreError> {
    bytes
        .try_into()
        .map_err(|_| StoreError::InvalidStoredIdLength {
            table,
            length: bytes.len(),
        })
}

fn inspect_control_tables(
    read: &redb::ReadTransaction,
    mission_authority: Option<NodeId>,
) -> Result<Option<ControlStoreStats>, StoreError> {
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let control_tables = [
        CONTROL_RECORDS.name(),
        CONTROL_BYTES.name(),
        CONTROL_SEQUENCE.name(),
        CONTROL_PENDING.name(),
        CONTROL_APPLIED.name(),
        CONTROL_REVOCATIONS.name(),
        CONTROL_SCOPE_EPOCHS.name(),
        CONTROL_RESERVATIONS.name(),
        CONTROL_PUBLICATION_INTENTS.name(),
        CONTROL_HEAD.name(),
    ];
    let present = control_tables
        .iter()
        .filter(|name| table_names.contains(**name))
        .count();
    if present == 0 {
        if table_names.contains(METADATA.name()) {
            let metadata = read.open_table(METADATA)?;
            if metadata.get(CONTROL_ITEM_COUNT)?.is_some()
                || metadata.get(CONTROL_TOTAL_BYTES)?.is_some()
                || metadata
                    .get(CONTROL_PUBLICATION_INTENT_TOTAL_BYTES)?
                    .is_some()
                || metadata.get(CONTROL_REJECTED_SEQUENCE_FENCE)?.is_some()
            {
                return Err(StoreError::ControlInvariant(
                    "mission-control accounting exists without its schema",
                ));
            }
        }
        return Ok(None);
    }
    if present != control_tables.len() {
        return Err(StoreError::ControlInvariant(
            "mission-control schema is incomplete",
        ));
    }

    let records = read.open_table(CONTROL_RECORDS)?;
    let bytes = read.open_table(CONTROL_BYTES)?;
    let sequence = read.open_table(CONTROL_SEQUENCE)?;
    let pending = read.open_table(CONTROL_PENDING)?;
    let applied = read.open_table(CONTROL_APPLIED)?;
    let revocations = read.open_table(CONTROL_REVOCATIONS)?;
    let scope_epochs = read.open_table(CONTROL_SCOPE_EPOCHS)?;
    let reservations = read.open_table(CONTROL_RESERVATIONS)?;
    let publication_intents = read.open_table(CONTROL_PUBLICATION_INTENTS)?;
    let head = read.open_table(CONTROL_HEAD)?;
    let events = read.open_table(EVENTS)?;
    let route_cache = read.open_table(ROUTE_CACHE)?;
    let mut snapshot = ControlAuditSnapshot::default();
    for row in records.iter()? {
        let (key, value) = row?;
        snapshot
            .records
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in bytes.iter()? {
        let (key, value) = row?;
        snapshot
            .bytes
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in sequence.iter()? {
        let (key, value) = row?;
        snapshot
            .sequence
            .insert(key.value(), value.value().to_vec());
    }
    for row in pending.iter()? {
        let (key, value) = row?;
        snapshot.pending.insert(key.value(), value.value().to_vec());
    }
    for row in applied.iter()? {
        let (key, value) = row?;
        snapshot.applied.insert(key.value(), value.value().to_vec());
    }
    for row in revocations.iter()? {
        let (key, value) = row?;
        snapshot
            .revocations
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in scope_epochs.iter()? {
        let (key, value) = row?;
        snapshot
            .scope_epochs
            .insert(key.value().to_owned(), value.value().to_vec());
    }
    for row in reservations.iter()? {
        let (key, value) = row?;
        snapshot
            .reservations
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in publication_intents.iter()? {
        let (key, value) = row?;
        snapshot
            .publication_intents
            .insert(key.value().to_vec(), value.value().to_vec());
    }
    for row in head.iter()? {
        let (key, value) = row?;
        snapshot
            .head
            .insert(key.value().to_owned(), value.value().to_vec());
    }
    snapshot.rejected_sequence_fence = read
        .open_table(METADATA)?
        .get(CONTROL_REJECTED_SEQUENCE_FENCE)?
        .map(|value| value.value());
    for row in events.iter()? {
        let (key, _) = row?;
        snapshot.event_ids.insert(key.value().to_vec());
    }
    for row in route_cache.iter()? {
        let (key, _) = row?;
        snapshot.route_cache_ids.insert(key.value().to_vec());
    }
    let stats = validate_control_snapshot(&snapshot, mission_authority)?;
    let metadata = read.open_table(METADATA)?;
    for (field, reconstructed) in [
        (CONTROL_ITEM_COUNT, stats.controls),
        (CONTROL_TOTAL_BYTES, stats.total_sealed_bytes),
        (
            CONTROL_PUBLICATION_INTENT_TOTAL_BYTES,
            stats.publication_intent_bytes,
        ),
    ] {
        let durable = metadata
            .get(field)?
            .ok_or(StoreError::MissingAccountingMetadata { field })?
            .value();
        if durable != reconstructed {
            return Err(StoreError::AccountingMismatch {
                field,
                durable,
                reconstructed,
            });
        }
    }
    Ok(Some(stats))
}

fn inspect_state_readable(
    read: &redb::ReadTransaction,
) -> Result<(StateStoreStats, StateAuditSnapshot), StoreError> {
    let state_tables = [
        STATES.name(),
        STATE_BYTES.name(),
        STATE_ACCEPTANCE_MARKERS.name(),
        STATE_SEMANTIC_ITEMS.name(),
        STATE_GROUP_VERSIONS.name(),
        STATE_OPERATIONS.name(),
    ];
    if read.list_multimap_tables()?.any(|table| {
        state_tables.contains(&table.name()) || table.name() == STATE_ACCEPTANCE_ORDER.name()
    }) {
        return Err(StoreError::StateInvariant(
            "mission-scoped State schema has the wrong table kind",
        ));
    }
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let present = state_tables
        .iter()
        .filter(|name| table_names.contains(**name))
        .count();
    let metadata = read.open_table(METADATA)?;
    let metadata_presence = [
        metadata.get(STATE_ITEM_COUNT)?.is_some(),
        metadata.get(STATE_TOTAL_BYTES)?.is_some(),
        metadata.get(LAST_STATE_ACCEPTANCE_MARKER)?.is_some(),
        metadata.get(STATE_OPERATION_COUNT)?.is_some(),
        metadata.get(STATE_OPERATION_TOTAL_BYTES)?.is_some(),
    ];
    if present == 0 && metadata_presence.iter().all(|present| !present) {
        if table_names.contains(STATE_ACCEPTANCE_ORDER.name())
            || !state_subscription::state_subscription_schema_wholly_absent_read(read)?
        {
            return Err(StoreError::StateInvariant(
                "mission-scoped State schema group is incomplete",
            ));
        }
        return Ok((StateStoreStats::default(), StateAuditSnapshot::default()));
    }
    if present != state_tables.len() || metadata_presence.iter().any(|present| !present) {
        return Err(StoreError::StateInvariant(
            "mission-scoped State schema group is incomplete",
        ));
    }

    let states = read.open_table(STATES)?;
    let state_bytes = read.open_table(STATE_BYTES)?;
    let state_markers = read.open_table(STATE_ACCEPTANCE_MARKERS)?;
    let acceptance_order_present = table_names.contains(STATE_ACCEPTANCE_ORDER.name());
    if !acceptance_order_present
        && !state_subscription::state_subscription_schema_wholly_absent_read(read)?
    {
        return Err(StoreError::StateInvariant(
            "State acceptance-order index is missing from current schema",
        ));
    }
    let state_acceptance_order = acceptance_order_present
        .then(|| read.open_table(STATE_ACCEPTANCE_ORDER))
        .transpose()?;
    let state_semantic_items = read.open_table(STATE_SEMANTIC_ITEMS)?;
    let state_groups = read.open_table(STATE_GROUP_VERSIONS)?;
    let state_operations = read.open_table(STATE_OPERATIONS)?;
    let events = table_names
        .contains(EVENTS.name())
        .then(|| read.open_table(EVENTS))
        .transpose()?;
    let event_semantic_items = table_names
        .contains(SEMANTIC_ITEMS.name())
        .then(|| read.open_table(SEMANTIC_ITEMS))
        .transpose()?;
    let route_cache = table_names
        .contains(ROUTE_CACHE.name())
        .then(|| read.open_table(ROUTE_CACHE))
        .transpose()?;
    let route_claims = table_names
        .contains(ROUTE_CACHE_CLAIMS.name())
        .then(|| read.open_table(ROUTE_CACHE_CLAIMS))
        .transpose()?;
    let controls = table_names
        .contains(CONTROL_RECORDS.name())
        .then(|| read.open_table(CONTROL_RECORDS))
        .transpose()?;
    let accepted_dots = read.open_table(ACCEPTED_DOTS)?;
    // Mirror writable audit shape so strict inspection is O(claims log claims +
    // States log claims), while the complete route-table audit still runs later.
    let mut route_semantic_ids = std::collections::BTreeSet::<[u8; 32]>::new();
    if let Some(route_claims) = &route_claims {
        for row in route_claims.iter()? {
            let (_, claim) = row?;
            route_semantic_ids
                .insert(*decode_event_metadata(claim.value())?.semantic_id.as_bytes());
        }
    }

    let mut snapshot = StateAuditSnapshot::default();
    let mut marker_values = std::collections::BTreeSet::new();
    let mut expected_groups = std::collections::BTreeMap::<Vec<u8>, StateTransferId>::new();
    let mut group_counts = std::collections::BTreeMap::<Vec<u8>, usize>::new();
    for row in states.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_state_transfer_id("State metadata table", key.value())?;
        let state = decode_state_metadata(value.value())?;
        if state.transfer_id != transfer_id {
            return Err(StoreError::StateInvariant(
                "State metadata transfer identity differs from its table key",
            ));
        }
        if events
            .as_ref()
            .map(|events| events.get(key.value()))
            .transpose()?
            .flatten()
            .is_some()
            || route_cache
                .as_ref()
                .map(|cache| cache.get(key.value()))
                .transpose()?
                .flatten()
                .is_some()
            || controls
                .as_ref()
                .map(|controls| controls.get(key.value()))
                .transpose()?
                .flatten()
                .is_some()
        {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *transfer_id.as_bytes(),
            });
        }
        let sealed = state_bytes
            .get(key.value())?
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing exact source bytes",
            ))?;
        if StateTransferId::new(Sha256::digest(sealed.value()).into()) != transfer_id {
            return Err(StoreError::StateInvariant(
                "State source bytes fail exact transfer identity audit",
            ));
        }
        let marker = state_markers
            .get(key.value())?
            .map(|value| value.value())
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing its acceptance marker",
            ))?;
        if marker == 0 || !marker_values.insert(marker) {
            return Err(StoreError::StateInvariant(
                "State acceptance markers must be nonzero and unique",
            ));
        }
        if let Some(state_acceptance_order) = &state_acceptance_order {
            let ordered_transfer = state_acceptance_order
                .get(marker)?
                .map(|value| parse_state_transfer_id("State acceptance-order table", value.value()))
                .transpose()?
                .ok_or(StoreError::StateInvariant(
                    "State acceptance-order index is missing an accepted State",
                ))?;
            if ordered_transfer != transfer_id {
                return Err(StoreError::StateInvariant(
                    "State acceptance-order index differs from its forward marker",
                ));
            }
        }
        let indexed = state_semantic_items
            .get(state.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_state_transfer_id("State semantic item table", value.value()))
            .transpose()?
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing its semantic item index",
            ))?;
        if indexed != transfer_id {
            return Err(StoreError::StateInvariant(
                "State semantic item index points to another representation",
            ));
        }
        if event_semantic_items
            .as_ref()
            .map(|items| items.get(state.semantic_id.as_bytes().as_slice()))
            .transpose()?
            .flatten()
            .is_some()
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *state.semantic_id.as_bytes(),
            });
        }
        if route_semantic_ids.contains(state.semantic_id.as_bytes()) {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *state.semantic_id.as_bytes(),
            });
        }

        let dot = state.header.stamp.dot;
        let dot_key = accepted_dot_key(dot).to_vec();
        if snapshot
            .expected_dots
            .insert(dot_key.clone(), *state.semantic_id.as_bytes())
            .is_some()
        {
            return Err(StoreError::StateInvariant(
                "multiple States claim one accepted causal dot",
            ));
        }
        let durable_dot = accepted_dots
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
            .ok_or(StoreError::StateInvariant(
                "State metadata is missing its accepted-dot ledger row",
            ))?;
        if durable_dot != *state.semantic_id.as_bytes() {
            return Err(StoreError::StateInvariant(
                "accepted-dot ledger points to another semantic item",
            ));
        }
        let group_prefix = state_group_prefix(
            &state.header.topic,
            &state.header.scope,
            &state.header.logical_key,
        )?;
        let count = group_counts.entry(group_prefix).or_default();
        *count = count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if *count > MAX_STATE_VERSIONS_PER_KEY {
            return Err(StoreError::StateProjectionLimitExceeded {
                current: *count,
                limit: MAX_STATE_VERSIONS_PER_KEY,
            });
        }
        let group_key = state_group_version_key(
            &state.header.topic,
            &state.header.scope,
            &state.header.logical_key,
            state.semantic_id,
        )?;
        expected_groups.insert(group_key, transfer_id);
        snapshot
            .expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        snapshot
            .expected_frontier
            .entry(causal_frontier_key(
                &state.header.topic,
                &state.header.scope,
                dot.publisher,
            )?)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        snapshot
            .domain_publishers
            .entry(event_domain_prefix(
                &state.header.topic,
                &state.header.scope,
            )?)
            .or_default()
            .insert(dot.publisher);
        snapshot.count = snapshot
            .count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        snapshot.total_bytes = snapshot
            .total_bytes
            .checked_add(
                u64::try_from(sealed.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        snapshot.last_marker = snapshot.last_marker.max(marker);
    }
    if snapshot.last_marker != snapshot.count
        || marker_values.iter().copied().ne(1..=snapshot.count)
    {
        return Err(StoreError::StateInvariant(
            "State acceptance markers are not a contiguous allocation history",
        ));
    }
    if state_bytes.len()? != snapshot.count
        || state_markers.len()? != snapshot.count
        || state_semantic_items.len()? != snapshot.count
        || state_groups.len()? != snapshot.count
    {
        return Err(StoreError::StateInvariant(
            "State schema has missing or orphan rows",
        ));
    }
    for row in state_bytes.iter()? {
        let (key, _) = row?;
        if states.get(key.value())?.is_none() {
            return Err(StoreError::StateInvariant("State bytes are orphaned"));
        }
    }
    for row in state_markers.iter()? {
        let (key, _) = row?;
        if states.get(key.value())?.is_none() {
            return Err(StoreError::StateInvariant("State marker is orphaned"));
        }
    }
    if let Some(state_acceptance_order) = &state_acceptance_order {
        if state_acceptance_order.len()? != snapshot.count {
            return Err(StoreError::StateInvariant(
                "State acceptance-order index has missing or orphan rows",
            ));
        }
        for row in state_acceptance_order.iter()? {
            let (marker, transfer) = row?;
            let marker = marker.value();
            if marker == 0 {
                return Err(StoreError::StateInvariant(
                    "State acceptance-order index contains a zero marker",
                ));
            }
            let transfer_id =
                parse_state_transfer_id("State acceptance-order table", transfer.value())?;
            if states.get(transfer_id.as_bytes().as_slice())?.is_none() {
                return Err(StoreError::StateInvariant(
                    "State acceptance-order index points to a missing accepted State",
                ));
            }
            if state_markers
                .get(transfer_id.as_bytes().as_slice())?
                .map(|value| value.value())
                != Some(marker)
            {
                return Err(StoreError::StateInvariant(
                    "State acceptance-order index differs from its forward marker",
                ));
            }
        }
    }
    for row in state_semantic_items.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_state_semantic_id("State semantic item table", key.value())?;
        let transfer_id = parse_state_transfer_id("State semantic item table", value.value())?;
        let encoded =
            states
                .get(transfer_id.as_bytes().as_slice())?
                .ok_or(StoreError::StateInvariant(
                    "State semantic item index points to a missing version",
                ))?;
        if decode_state_metadata(encoded.value())?.semantic_id != semantic_id {
            return Err(StoreError::StateInvariant(
                "State semantic item index differs from metadata",
            ));
        }
    }
    for row in state_groups.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_state_transfer_id("State group index", value.value())?;
        if expected_groups.get(key.value()) != Some(&transfer_id) {
            return Err(StoreError::StateInvariant(
                "State group index contains an orphan or mismatched row",
            ));
        }
    }
    let mut operation_count = 0u64;
    let mut operation_bytes = 0u64;
    for row in state_operations.iter()? {
        let (key, value) = row?;
        StateOperationKey::new(key.value().to_vec())?;
        let record = decode_state_operation_record(value.value())?;
        if states
            .get(record.transfer_id.as_bytes().as_slice())?
            .is_none()
        {
            return Err(StoreError::StateInvariant(
                "State operation points to a missing version",
            ));
        }
        operation_count = operation_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        let row_bytes = key
            .value()
            .len()
            .checked_add(value.value().len())
            .and_then(|length| u64::try_from(length).ok())
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        operation_bytes = operation_bytes
            .checked_add(row_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    if operation_count > MAX_STATE_OPERATIONS || operation_bytes > MAX_STATE_OPERATION_BYTES {
        return Err(StoreError::StateInvariant(
            "State operation usage exceeds its durable safety caps",
        ));
    }
    let stats = StateStoreStats {
        states: snapshot.count,
        acceptance_markers: state_markers.len()?,
        total_sealed_bytes: snapshot.total_bytes,
        last_acceptance_marker: snapshot.last_marker,
        operations: operation_count,
        operation_bytes,
    };
    for (field, reconstructed) in [
        (STATE_ITEM_COUNT, stats.states),
        (STATE_TOTAL_BYTES, stats.total_sealed_bytes),
        (LAST_STATE_ACCEPTANCE_MARKER, stats.last_acceptance_marker),
        (STATE_OPERATION_COUNT, stats.operations),
        (STATE_OPERATION_TOTAL_BYTES, stats.operation_bytes),
    ] {
        let durable = metadata
            .get(field)?
            .ok_or(StoreError::MissingAccountingMetadata { field })?
            .value();
        if durable != reconstructed {
            return Err(StoreError::AccountingMismatch {
                field,
                durable,
                reconstructed,
            });
        }
    }
    Ok((stats, snapshot))
}

fn inspect_record_readable(
    read: &redb::ReadTransaction,
    shared: &mut StateAuditSnapshot,
) -> Result<RecordStoreStats, StoreError> {
    let record_tables = [
        RECORDS.name(),
        RECORD_BYTES.name(),
        RECORD_ACCEPTANCE_MARKERS.name(),
        RECORD_SEMANTIC_ITEMS.name(),
        RECORD_GROUP_VERSIONS.name(),
        RECORD_OPERATIONS.name(),
    ];
    if read.list_multimap_tables()?.any(|table| {
        record_tables.contains(&table.name()) || table.name() == RECORD_ACCEPTANCE_ORDER.name()
    }) {
        return Err(StoreError::RecordInvariant(
            "mission-scoped Record schema has the wrong table kind",
        ));
    }
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let present = record_tables
        .iter()
        .filter(|name| table_names.contains(**name))
        .count();
    let metadata = read.open_table(METADATA)?;
    let metadata_presence = [
        metadata.get(RECORD_ITEM_COUNT)?.is_some(),
        metadata.get(RECORD_TOTAL_BYTES)?.is_some(),
        metadata.get(LAST_RECORD_ACCEPTANCE_MARKER)?.is_some(),
        metadata.get(RECORD_OPERATION_COUNT)?.is_some(),
        metadata.get(RECORD_OPERATION_TOTAL_BYTES)?.is_some(),
    ];
    let acceptance_order_present = table_names.contains(RECORD_ACCEPTANCE_ORDER.name());
    let subscription_schema_absent =
        record_subscription::record_subscription_schema_wholly_absent_read(read)?;
    if present == 0 && metadata_presence.iter().all(|present| !present) {
        if acceptance_order_present || !subscription_schema_absent {
            return Err(StoreError::RecordInvariant(
                "mission-scoped Record schema group is incomplete",
            ));
        }
        return Ok(RecordStoreStats::default());
    }
    if present != record_tables.len() || metadata_presence.iter().any(|present| !present) {
        return Err(StoreError::RecordInvariant(
            "mission-scoped Record schema group is incomplete",
        ));
    }
    match (acceptance_order_present, subscription_schema_absent) {
        (false, true) | (true, false) => {}
        (true, true) => {
            return Err(StoreError::RecordInvariant(
                "Record subscription schema group is incomplete",
            ));
        }
        (false, false) => {
            return Err(StoreError::RecordInvariant(
                "Record acceptance-order index is missing from current schema",
            ));
        }
    }
    let records = read.open_table(RECORDS)?;
    let bytes = read.open_table(RECORD_BYTES)?;
    let markers = read.open_table(RECORD_ACCEPTANCE_MARKERS)?;
    let acceptance_order = acceptance_order_present
        .then(|| read.open_table(RECORD_ACCEPTANCE_ORDER))
        .transpose()?;
    let semantic_items = read.open_table(RECORD_SEMANTIC_ITEMS)?;
    let groups = read.open_table(RECORD_GROUP_VERSIONS)?;
    let operations = read.open_table(RECORD_OPERATIONS)?;
    let accepted_dots = read.open_table(ACCEPTED_DOTS)?;
    let events = table_names
        .contains(EVENTS.name())
        .then(|| read.open_table(EVENTS))
        .transpose()?;
    let states = table_names
        .contains(STATES.name())
        .then(|| read.open_table(STATES))
        .transpose()?;
    let event_items = table_names
        .contains(SEMANTIC_ITEMS.name())
        .then(|| read.open_table(SEMANTIC_ITEMS))
        .transpose()?;
    let state_items = table_names
        .contains(STATE_SEMANTIC_ITEMS.name())
        .then(|| read.open_table(STATE_SEMANTIC_ITEMS))
        .transpose()?;
    let route_cache = table_names
        .contains(ROUTE_CACHE.name())
        .then(|| read.open_table(ROUTE_CACHE))
        .transpose()?;
    let controls = table_names
        .contains(CONTROL_RECORDS.name())
        .then(|| read.open_table(CONTROL_RECORDS))
        .transpose()?;
    let mut route_semantics = std::collections::BTreeSet::new();
    if table_names.contains(ROUTE_CACHE_CLAIMS.name()) {
        for row in read.open_table(ROUTE_CACHE_CLAIMS)?.iter()? {
            let (_, value) = row?;
            route_semantics.insert(*decode_event_metadata(value.value())?.semantic_id.as_bytes());
        }
    }
    let mut count = 0u64;
    let mut total_bytes = 0u64;
    let mut last_marker = 0u64;
    let mut marker_values = std::collections::BTreeSet::new();
    let mut expected_groups = std::collections::BTreeMap::<Vec<u8>, RecordTransferId>::new();
    let mut group_counts = std::collections::BTreeMap::<Vec<u8>, usize>::new();
    for row in records.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_record_transfer_id("Record metadata table", key.value())?;
        let record = decode_record_metadata(value.value())?;
        if record.transfer_id != transfer_id {
            return Err(StoreError::RecordInvariant(
                "Record metadata transfer identity differs from its table key",
            ));
        }
        for present in [
            events
                .as_ref()
                .map(|table| table.get(key.value()))
                .transpose()?
                .flatten()
                .is_some(),
            states
                .as_ref()
                .map(|table| table.get(key.value()))
                .transpose()?
                .flatten()
                .is_some(),
            route_cache
                .as_ref()
                .map(|table| table.get(key.value()))
                .transpose()?
                .flatten()
                .is_some(),
            controls
                .as_ref()
                .map(|table| table.get(key.value()))
                .transpose()?
                .flatten()
                .is_some(),
        ] {
            if present {
                return Err(StoreError::TransferNamespaceCollision {
                    transfer_id: *transfer_id.as_bytes(),
                });
            }
        }
        let sealed = bytes.get(key.value())?.ok_or(StoreError::RecordInvariant(
            "Record metadata is missing exact source bytes",
        ))?;
        if RecordTransferId::new(Sha256::digest(sealed.value()).into()) != transfer_id {
            return Err(StoreError::RecordInvariant(
                "Record source bytes fail exact transfer identity audit",
            ));
        }
        let marker = markers.get(key.value())?.map(|value| value.value()).ok_or(
            StoreError::RecordInvariant("Record metadata is missing its acceptance marker"),
        )?;
        if marker == 0 || !marker_values.insert(marker) {
            return Err(StoreError::RecordInvariant(
                "Record acceptance markers must be nonzero and unique",
            ));
        }
        if let Some(acceptance_order) = &acceptance_order {
            let ordered = acceptance_order
                .get(marker)?
                .map(|value| value.value().to_vec())
                .ok_or(StoreError::RecordInvariant(
                    "Record acceptance-order index is missing an accepted Record",
                ))?;
            if parse_record_transfer_id("Record acceptance-order table", &ordered)? != transfer_id {
                return Err(StoreError::RecordInvariant(
                    "Record acceptance-order index differs from its forward marker",
                ));
            }
        }
        let indexed = semantic_items
            .get(record.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_record_transfer_id("Record semantic item table", value.value()))
            .transpose()?
            .ok_or(StoreError::RecordInvariant(
                "Record metadata is missing its semantic item index",
            ))?;
        if indexed != transfer_id {
            return Err(StoreError::RecordInvariant(
                "Record semantic item index points to another representation",
            ));
        }
        if event_items
            .as_ref()
            .map(|table| table.get(record.semantic_id.as_bytes().as_slice()))
            .transpose()?
            .flatten()
            .is_some()
            || state_items
                .as_ref()
                .map(|table| table.get(record.semantic_id.as_bytes().as_slice()))
                .transpose()?
                .flatten()
                .is_some()
            || route_semantics.contains(record.semantic_id.as_bytes())
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *record.semantic_id.as_bytes(),
            });
        }
        let dot = record.header.stamp.dot;
        let dot_key = accepted_dot_key(dot).to_vec();
        if shared
            .expected_dots
            .insert(dot_key.clone(), *record.semantic_id.as_bytes())
            .is_some()
        {
            return Err(StoreError::RecordInvariant(
                "multiple semantic objects claim one accepted causal dot",
            ));
        }
        let durable_dot = accepted_dots
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
            .ok_or(StoreError::RecordInvariant(
                "Record metadata is missing its accepted-dot ledger row",
            ))?;
        if durable_dot != *record.semantic_id.as_bytes() {
            return Err(StoreError::RecordInvariant(
                "accepted-dot ledger points to another semantic item",
            ));
        }
        let prefix = record_group_prefix(
            &record.header.topic,
            &record.header.scope,
            &record.header.logical_key,
        )?;
        let group_count = group_counts.entry(prefix).or_default();
        *group_count = group_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if *group_count > MAX_RECORD_VERSIONS_PER_KEY {
            return Err(StoreError::RecordProjectionLimitExceeded {
                current: *group_count,
                limit: MAX_RECORD_VERSIONS_PER_KEY,
            });
        }
        let group_key = record_group_version_key(
            &record.header.topic,
            &record.header.scope,
            &record.header.logical_key,
            record.semantic_id,
        )?;
        expected_groups.insert(group_key, transfer_id);
        shared
            .expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        shared
            .expected_frontier
            .entry(causal_frontier_key(
                &record.header.topic,
                &record.header.scope,
                dot.publisher,
            )?)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        shared
            .domain_publishers
            .entry(event_domain_prefix(
                &record.header.topic,
                &record.header.scope,
            )?)
            .or_default()
            .insert(dot.publisher);
        count = count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        total_bytes = total_bytes
            .checked_add(
                u64::try_from(sealed.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        last_marker = last_marker.max(marker);
    }
    if last_marker != count || marker_values.iter().copied().ne(1..=count) {
        return Err(StoreError::RecordInvariant(
            "Record acceptance markers are not a contiguous allocation history",
        ));
    }
    if bytes.len()? != count
        || markers.len()? != count
        || acceptance_order
            .as_ref()
            .map(ReadableTableMetadata::len)
            .transpose()?
            .is_some_and(|ordered| ordered != count)
        || semantic_items.len()? != count
        || groups.len()? != count
    {
        return Err(StoreError::RecordInvariant(
            "Record schema has missing or orphan rows",
        ));
    }
    if let Some(acceptance_order) = &acceptance_order {
        for row in acceptance_order.iter()? {
            let (marker, transfer) = row?;
            if marker.value() == 0 {
                return Err(StoreError::RecordInvariant(
                    "Record acceptance-order index contains a zero marker",
                ));
            }
            let transfer =
                parse_record_transfer_id("Record acceptance-order table", transfer.value())?;
            if records.get(transfer.as_bytes().as_slice())?.is_none()
                || markers
                    .get(transfer.as_bytes().as_slice())?
                    .map(|value| value.value())
                    != Some(marker.value())
            {
                return Err(StoreError::RecordInvariant(
                    "Record acceptance-order index contains an orphan or mismatched row",
                ));
            }
        }
    }
    for row in groups.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_record_transfer_id("Record group index", value.value())?;
        if expected_groups.get(key.value()) != Some(&transfer_id) {
            return Err(StoreError::RecordInvariant(
                "Record group index contains an orphan or mismatched row",
            ));
        }
    }
    let mut operation_count = 0u64;
    let mut operation_bytes = 0u64;
    for row in operations.iter()? {
        let (key, value) = row?;
        RecordOperationKey::new(key.value().to_vec())?;
        let operation = decode_record_operation_record(value.value())?;
        if records
            .get(operation.transfer_id.as_bytes().as_slice())?
            .is_none()
        {
            return Err(StoreError::RecordInvariant(
                "Record operation points to a missing revision",
            ));
        }
        let row_bytes = key
            .value()
            .len()
            .checked_add(value.value().len())
            .and_then(|length| u64::try_from(length).ok())
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        operation_count = operation_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        operation_bytes = operation_bytes
            .checked_add(row_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    if operation_count > MAX_RECORD_OPERATIONS || operation_bytes > MAX_RECORD_OPERATION_BYTES {
        return Err(StoreError::RecordInvariant(
            "Record operation usage exceeds its durable safety caps",
        ));
    }
    let stats = RecordStoreStats {
        records: count,
        acceptance_markers: markers.len()?,
        total_sealed_bytes: total_bytes,
        last_acceptance_marker: last_marker,
        operations: operation_count,
        operation_bytes,
    };
    for (field, reconstructed) in [
        (RECORD_ITEM_COUNT, stats.records),
        (RECORD_TOTAL_BYTES, stats.total_sealed_bytes),
        (LAST_RECORD_ACCEPTANCE_MARKER, stats.last_acceptance_marker),
        (RECORD_OPERATION_COUNT, stats.operations),
        (RECORD_OPERATION_TOTAL_BYTES, stats.operation_bytes),
    ] {
        let durable = metadata
            .get(field)?
            .ok_or(StoreError::MissingAccountingMetadata { field })?
            .value();
        if durable != reconstructed {
            return Err(StoreError::AccountingMismatch {
                field,
                durable,
                reconstructed,
            });
        }
    }
    Ok(stats)
}

fn inspect_semantic_readable(
    read: &redb::ReadTransaction,
) -> Result<
    (
        EventStoreStats,
        StateStoreStats,
        RecordStoreStats,
        BlobStoreStats,
        Option<NodeId>,
    ),
    StoreError,
> {
    let (state_stats, mut state_audit) = inspect_state_readable(read)?;
    let record_stats = inspect_record_readable(read, &mut state_audit)?;
    let blob_stats = blob::inspect_blob_tables_read_with_shared(read, &mut state_audit)?.stats;
    let wrong_multimap_tables = read
        .list_multimap_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if wrong_multimap_tables.contains(EVENT_ACCEPTANCE_ORDER.name()) {
        return Err(StoreError::SemanticInvariant(
            "Event acceptance-order index has the wrong table kind",
        ));
    }
    if wrong_multimap_tables.contains(EVENT_OPERATION_WITNESSES.name()) {
        return Err(StoreError::SemanticInvariant(
            "Event operation-witness index has the wrong table kind",
        ));
    }
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let operation_stats = event_operation::inspect_event_operation_accounting_read(read)?;
    let acceptance_order_present = table_names.contains(EVENT_ACCEPTANCE_ORDER.name());
    let semantic_tables = [
        EVENTS.name(),
        EVENT_BYTES.name(),
        EVENT_ACCEPTANCE_MARKERS.name(),
        SEMANTIC_ITEMS.name(),
        ACCEPTED_DOTS.name(),
        ACCEPTED_EVENTS.name(),
        CAUSAL_FRONTIER.name(),
        PUBLISHER_HIGH_WATER.name(),
        EVENT_HIGH_WATER.name(),
        EVENT_OPERATIONS.name(),
        ROUTE_CACHE.name(),
        ROUTE_CACHE_CLAIMS.name(),
        SEMANTIC_DOMAIN.name(),
    ];
    let present = semantic_tables
        .iter()
        .filter(|name| table_names.contains(**name))
        .count();
    if present == 0 {
        if acceptance_order_present || operation_stats != EventOperationStats::default() {
            return Err(StoreError::SemanticInvariant(
                "mission-scoped Event schema is incomplete",
            ));
        }
        return Ok((
            EventStoreStats::default(),
            state_stats,
            record_stats,
            blob_stats,
            None,
        ));
    }
    if present != semantic_tables.len() {
        return Err(StoreError::SemanticInvariant(
            "mission-scoped Event schema is incomplete",
        ));
    }

    let events = read.open_table(EVENTS)?;
    let event_bytes = read.open_table(EVENT_BYTES)?;
    let event_markers = read.open_table(EVENT_ACCEPTANCE_MARKERS)?;
    let event_acceptance_order = acceptance_order_present
        .then(|| read.open_table(EVENT_ACCEPTANCE_ORDER))
        .transpose()?;
    let semantic_items = read.open_table(SEMANTIC_ITEMS)?;
    let state_semantic_items = table_names
        .contains(STATE_SEMANTIC_ITEMS.name())
        .then(|| read.open_table(STATE_SEMANTIC_ITEMS))
        .transpose()?;
    let accepted_dots = read.open_table(ACCEPTED_DOTS)?;
    let accepted_events = read.open_table(ACCEPTED_EVENTS)?;
    let frontier = read.open_table(CAUSAL_FRONTIER)?;
    let publisher_high_water = read.open_table(PUBLISHER_HIGH_WATER)?;
    let event_high_water = read.open_table(EVENT_HIGH_WATER)?;
    let operations = read.open_table(EVENT_OPERATIONS)?;
    let operation_witnesses = table_names
        .contains(EVENT_OPERATION_WITNESSES.name())
        .then(|| read.open_table(EVENT_OPERATION_WITNESSES))
        .transpose()?;
    let operation_rows = operations.len()?;
    let witness_rows = operation_witnesses
        .as_ref()
        .map(ReadableTableMetadata::len)
        .transpose()?
        .unwrap_or(0);
    if operation_rows > MAX_EVENT_OPERATIONS || witness_rows > operation_rows {
        return Err(StoreError::SemanticInvariant(
            "Event operation or witness table exceeds its bounded cardinality",
        ));
    }
    let route_cache = read.open_table(ROUTE_CACHE)?;
    let route_claims = read.open_table(ROUTE_CACHE_CLAIMS)?;
    let domain = read.open_table(SEMANTIC_DOMAIN)?;
    let metadata = read.open_table(METADATA)?;
    let event_operation_metadata_present = {
        let count = metadata.get(EVENT_OPERATION_COUNT)?.is_some();
        let bytes = metadata.get(EVENT_OPERATION_TOTAL_BYTES)?.is_some();
        if count != bytes {
            return Err(StoreError::SemanticInvariant(
                "Event operation accounting metadata is incomplete",
            ));
        }
        count
    };
    let event_tombstone_operation_metadata_present = {
        let count = metadata.get(EVENT_TOMBSTONE_OPERATION_COUNT)?.is_some();
        let bytes = metadata
            .get(EVENT_TOMBSTONE_OPERATION_TOTAL_BYTES)?
            .is_some();
        if count != bytes {
            return Err(StoreError::SemanticInvariant(
                "Event tombstone-operation accounting metadata is incomplete",
            ));
        }
        count
    };
    let mission_authority = domain
        .get(MISSION_AUTHORITY_ID)?
        .map(|value| parse_node_id("semantic mission authority", value.value()))
        .transpose()?;

    let mut event_count = 0u64;
    let mut event_history_count = 0u64;
    let mut total_sealed_bytes = 0u64;
    let mut last_acceptance_marker = 0u64;
    let mut marker_values = std::collections::BTreeSet::new();
    let mut expected_dots = state_audit.expected_dots;
    let mut expected_positions = std::collections::BTreeMap::<Vec<u8>, EventSemanticId>::new();
    let mut expected_publisher_high = state_audit.expected_publisher_high;
    let mut expected_event_high = std::collections::BTreeMap::<Vec<u8>, u64>::new();
    let mut expected_frontier = state_audit.expected_frontier;
    let historical_frontier = state_audit.historical_frontier;
    let mut domain_publishers = state_audit.domain_publishers;
    for row in events.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_transfer_id("Event metadata table", key.value())?;
        let event = decode_event_metadata(value.value())?;
        if event.transfer_id != transfer_id {
            return Err(StoreError::SemanticInvariant(
                "Event metadata transfer identity differs from its table key",
            ));
        }
        let retirement = custody::retired_event_read(read, transfer_id)?;
        let sealed = event_bytes.get(key.value())?;
        match (&sealed, retirement) {
            (Some(sealed), None)
                if EventTransferId::new(Sha256::digest(sealed.value()).into()) == transfer_id => {}
            (None, Some((semantic_id, _))) if semantic_id == event.semantic_id => {}
            (Some(_), Some(_)) => {
                return Err(StoreError::SemanticInvariant(
                    "retired Event still retains exact source bytes",
                ));
            }
            _ => {
                return Err(StoreError::SemanticInvariant(
                    "Event payload/retirement state differs from its exact identity",
                ));
            }
        }
        let marker = event_markers
            .get(key.value())?
            .map(|value| value.value())
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its acceptance marker",
            ))?;
        if marker == 0 || !marker_values.insert(marker) {
            return Err(StoreError::SemanticInvariant(
                "semantic acceptance markers must be nonzero and unique",
            ));
        }
        if retirement.is_some_and(|(_, retired_marker)| retired_marker != marker) {
            return Err(StoreError::SemanticInvariant(
                "retired Event fence differs from its acceptance marker",
            ));
        }
        if let Some(event_acceptance_order) = &event_acceptance_order {
            let ordered_transfer = event_acceptance_order
                .get(marker)?
                .map(|value| parse_transfer_id("Event acceptance-order table", value.value()))
                .transpose()?
                .ok_or(StoreError::SemanticInvariant(
                    "Event acceptance-order index is missing an accepted Event",
                ))?;
            if ordered_transfer != transfer_id {
                return Err(StoreError::SemanticInvariant(
                    "Event acceptance-order index differs from its forward marker",
                ));
            }
        }
        let indexed = semantic_items
            .get(event.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_transfer_id("semantic item table", value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its semantic item index",
            ))?;
        if indexed != transfer_id {
            return Err(StoreError::SemanticInvariant(
                "semantic item index points to another Event representation",
            ));
        }
        if state_semantic_items
            .as_ref()
            .map(|items| items.get(event.semantic_id.as_bytes().as_slice()))
            .transpose()?
            .flatten()
            .is_some()
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *event.semantic_id.as_bytes(),
            });
        }
        let dot = event.header.stamp.dot;
        let dot_key = accepted_dot_key(dot).to_vec();
        if expected_dots
            .insert(dot_key.clone(), *event.semantic_id.as_bytes())
            .is_some()
        {
            return Err(StoreError::SemanticInvariant(
                "multiple Events claim one accepted causal dot",
            ));
        }
        let dot_semantic = accepted_dots
            .get(dot_key.as_slice())?
            .map(|value| parse_semantic_id("accepted dot table", value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its accepted-dot ledger row",
            ))?;
        if dot_semantic != event.semantic_id {
            return Err(StoreError::SemanticInvariant(
                "accepted-dot ledger points to another semantic item",
            ));
        }
        let sequence = event_sequence(&event.header)?;
        let position = accepted_event_key(
            dot.publisher,
            &event.header.topic,
            &event.header.scope,
            sequence,
        )?;
        if expected_positions
            .insert(position.clone(), event.semantic_id)
            .is_some()
        {
            return Err(StoreError::SemanticInvariant(
                "multiple Events claim one accepted stream position",
            ));
        }
        let position_semantic = accepted_events
            .get(position.as_slice())?
            .map(|value| parse_semantic_id("accepted Event table", value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "Event metadata is missing its accepted-position ledger row",
            ))?;
        if position_semantic != event.semantic_id {
            return Err(StoreError::SemanticInvariant(
                "accepted Event position points to another semantic item",
            ));
        }
        expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        let stream = event_stream_key(dot.publisher, &event.header.topic, &event.header.scope)?;
        expected_event_high
            .entry(stream)
            .and_modify(|current| *current = (*current).max(sequence))
            .or_insert(sequence);
        let frontier_key =
            causal_frontier_key(&event.header.topic, &event.header.scope, dot.publisher)?;
        expected_frontier
            .entry(frontier_key)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        domain_publishers
            .entry(event_domain_prefix(
                &event.header.topic,
                &event.header.scope,
            )?)
            .or_default()
            .insert(dot.publisher);
        event_history_count = event_history_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if let Some(sealed) = sealed {
            event_count = event_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            total_sealed_bytes = total_sealed_bytes
                .checked_add(
                    u64::try_from(sealed.value().len())
                        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
                )
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        }
        last_acceptance_marker = last_acceptance_marker.max(marker);
    }
    if last_acceptance_marker != event_history_count
        || marker_values.iter().copied().ne(1..=event_history_count)
    {
        return Err(StoreError::SemanticInvariant(
            "semantic acceptance markers are not a contiguous allocation history",
        ));
    }
    if domain_publishers
        .values()
        .any(|publishers| publishers.len() > MAX_CAUSAL_CONTEXT_ENTRIES)
    {
        return Err(StoreError::SemanticInvariant(
            "causal frontier exceeds the proven context bound",
        ));
    }
    for row in event_bytes.iter()? {
        let (key, _) = row?;
        parse_transfer_id("semantic Event byte table", key.value())?;
        if events.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "semantic Event bytes are missing metadata",
            ));
        }
    }
    for row in event_markers.iter()? {
        let (key, _) = row?;
        parse_transfer_id("semantic Event marker table", key.value())?;
        if events.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "semantic Event marker is missing metadata",
            ));
        }
    }
    if let Some(event_acceptance_order) = &event_acceptance_order {
        if event_acceptance_order.len()? != event_history_count {
            return Err(StoreError::SemanticInvariant(
                "Event acceptance-order index has missing or orphan rows",
            ));
        }
        for row in event_acceptance_order.iter()? {
            let (marker, transfer) = row?;
            let marker = marker.value();
            if marker == 0 {
                return Err(StoreError::SemanticInvariant(
                    "Event acceptance-order index contains a zero marker",
                ));
            }
            let transfer_id = parse_transfer_id("Event acceptance-order table", transfer.value())?;
            if events.get(transfer_id.as_bytes().as_slice())?.is_none() {
                return Err(StoreError::SemanticInvariant(
                    "Event acceptance-order index points to a missing accepted Event",
                ));
            }
            if event_markers
                .get(transfer_id.as_bytes().as_slice())?
                .map(|value| value.value())
                != Some(marker)
            {
                return Err(StoreError::SemanticInvariant(
                    "Event acceptance-order index differs from its forward marker",
                ));
            }
        }
    }
    for row in semantic_items.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_semantic_id("semantic item table", key.value())?;
        let transfer_id = parse_transfer_id("semantic item table", value.value())?;
        let encoded =
            events
                .get(transfer_id.as_bytes().as_slice())?
                .ok_or(StoreError::SemanticInvariant(
                    "semantic item index points to a missing Event",
                ))?;
        if decode_event_metadata(encoded.value())?.semantic_id != semantic_id {
            return Err(StoreError::SemanticInvariant(
                "semantic item index key differs from Event metadata",
            ));
        }
    }
    if accepted_dots.len()?
        != u64::try_from(expected_dots.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(StoreError::SemanticInvariant(
            "accepted-dot ledger has missing or orphan rows",
        ));
    }
    for row in accepted_dots.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_digest32("accepted dot table", value.value())?;
        if expected_dots.get(key.value()) != Some(&semantic_id) {
            return Err(StoreError::SemanticInvariant(
                "accepted-dot ledger contains an orphan or mismatched row",
            ));
        }
    }
    if accepted_events.len()?
        != u64::try_from(expected_positions.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(StoreError::SemanticInvariant(
            "accepted Event-position ledger has missing or orphan rows",
        ));
    }
    for row in accepted_events.iter()? {
        let (key, value) = row?;
        let semantic_id = parse_semantic_id("accepted Event table", value.value())?;
        if expected_positions.get(key.value()) != Some(&semantic_id) {
            return Err(StoreError::SemanticInvariant(
                "accepted Event-position ledger contains an orphan or mismatched row",
            ));
        }
    }
    audit_publisher_high_water(&publisher_high_water, &expected_publisher_high)?;
    if event_high_water.len()?
        != u64::try_from(expected_event_high.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(StoreError::SemanticInvariant(
            "Event stream high-water contains an orphan, missing, or inflated row",
        ));
    }
    for row in event_high_water.iter()? {
        let (key, value) = row?;
        if value.value() == 0 || expected_event_high.get(key.value()) != Some(&value.value()) {
            return Err(StoreError::SemanticInvariant(
                "Event stream high-water contains an orphan, missing, or inflated row",
            ));
        }
    }
    audit_causal_frontier_with_expired_blob_evidence(
        &frontier,
        &expected_frontier,
        &historical_frontier,
    )?;
    let mut operation_count = 0u64;
    let mut operation_bytes = 0u64;
    let mut tombstone_operation_count = 0u64;
    let mut tombstone_operation_bytes = 0u64;
    let mut witnessed_legacy_targets = std::collections::BTreeSet::new();
    for row in operations.iter()? {
        let (key, value) = row?;
        EventOperationKey::new(key.value().to_vec())?;
        let record = decode_operation_record(value.value())?;
        let witness = operation_witnesses
            .as_ref()
            .map(|witnesses| {
                witnesses
                    .get(record.transfer_id.as_bytes().as_slice())?
                    .map(|value| decode_event_operation_witness(value.value()))
                    .transpose()
            })
            .transpose()?
            .flatten();
        if record.legacy_unbound
            && witness.is_none()
            && event_bytes
                .get(record.transfer_id.as_bytes().as_slice())?
                .is_none()
        {
            return Err(StoreError::SemanticInvariant(
                "unbound legacy Event operation lost its protected payload",
            ));
        }
        let reaction = events
            .get(record.transfer_id.as_bytes().as_slice())?
            .map(|value| decode_event_metadata(value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "Event operation points to a missing Event",
            ))?;
        if record.legacy_unbound {
            if witness.is_some() {
                witnessed_legacy_targets.insert(record.transfer_id);
            }
        } else {
            if witness.is_some_and(|digest| digest != record.payload_digest) {
                return Err(StoreError::SemanticInvariant(
                    "Event operation witness differs from a bound operation",
                ));
            }
            let intent =
                event_operation_intent_from_header(&reaction.header, record.payload_digest);
            if record.intent_digest != event_operation_intent_digest(&intent, record.predecessor)? {
                return Err(StoreError::SemanticInvariant(
                    "Event operation intent differs from retained Event metadata",
                ));
            }
        }
        if let Some(predecessor) = record.predecessor {
            let predecessor_transfer = semantic_items
                .get(predecessor.as_bytes().as_slice())?
                .map(|value| parse_transfer_id("semantic item table", value.value()))
                .transpose()?
                .ok_or(StoreError::SemanticInvariant(
                    "Event operation predecessor is missing",
                ))?;
            let predecessor = events
                .get(predecessor_transfer.as_bytes().as_slice())?
                .map(|value| decode_event_metadata(value.value()))
                .transpose()?
                .ok_or(StoreError::SemanticInvariant(
                    "Event operation predecessor metadata is missing",
                ))?;
            if !reaction
                .header
                .stamp
                .context
                .observes(predecessor.header.stamp.dot)
            {
                return Err(StoreError::SemanticInvariant(
                    "Event operation result does not observe its predecessor",
                ));
            }
        }
        let row_bytes = key
            .value()
            .len()
            .checked_add(value.value().len())
            .and_then(|length| u64::try_from(length).ok())
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        operation_count = operation_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        operation_bytes = operation_bytes
            .checked_add(row_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        if reaction.header.tombstone {
            tombstone_operation_count = tombstone_operation_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            tombstone_operation_bytes = tombstone_operation_bytes
                .checked_add(row_bytes)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        }
    }
    if operation_count > MAX_EVENT_OPERATIONS || operation_bytes > MAX_EVENT_OPERATION_BYTES {
        return Err(StoreError::SemanticInvariant(
            "Event operation usage exceeds its durable safety caps",
        ));
    }
    if let Some(operation_witnesses) = &operation_witnesses {
        if operation_witnesses.len()? > operation_count {
            return Err(StoreError::SemanticInvariant(
                "Event operation witness count exceeds operation authority",
            ));
        }
        for row in operation_witnesses.iter()? {
            let (key, value) = row?;
            let transfer_id = parse_transfer_id("Event operation witness", key.value())?;
            let _ = decode_event_operation_witness(value.value())?;
            if !witnessed_legacy_targets.contains(&transfer_id) {
                return Err(StoreError::SemanticInvariant(
                    "Event operation witness has no legacy operation target",
                ));
            }
        }
    }

    let mut route_count = 0u64;
    let mut route_bytes = 0u64;
    let mut route_semantic_counts = std::collections::BTreeMap::<EventSemanticId, u64>::new();
    for row in route_cache.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_transfer_id("route Event cache", key.value())?;
        if events.get(key.value())?.is_some() {
            return Err(StoreError::SemanticInvariant(
                "one transfer identity exists in semantic and route-cache namespaces",
            ));
        }
        if EventTransferId::new(Sha256::digest(value.value()).into()) != transfer_id {
            return Err(StoreError::SemanticInvariant(
                "route-cache bytes fail exact transfer identity audit",
            ));
        }
        let claim = route_claims
            .get(key.value())?
            .map(|value| decode_event_metadata(value.value()))
            .transpose()?
            .ok_or(StoreError::SemanticInvariant(
                "route-cache bytes are missing their route claim",
            ))?;
        if claim.transfer_id != transfer_id {
            return Err(StoreError::SemanticInvariant(
                "route-cache claim differs from its transfer key",
            ));
        }
        if let Some(accepted) = semantic_items
            .get(claim.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_transfer_id("semantic item table", value.value()))
            .transpose()?
        {
            return Err(StoreError::SemanticRepresentationConflict {
                semantic_id: claim.semantic_id,
                accepted_envelope_id: accepted,
                received_envelope_id: transfer_id,
            });
        }
        let per_semantic = route_semantic_counts.entry(claim.semantic_id).or_default();
        *per_semantic = per_semantic
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if *per_semantic > MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC {
            return Err(StoreError::RouteCacheSemanticRepresentationLimit {
                semantic_id: claim.semantic_id,
                current: *per_semantic,
                limit: MAX_ROUTE_CACHE_REPRESENTATIONS_PER_SEMANTIC,
            });
        }
        route_count = route_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        route_bytes = route_bytes
            .checked_add(
                u64::try_from(value.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    for row in route_claims.iter()? {
        let (key, _) = row?;
        parse_transfer_id("route Event claim table", key.value())?;
        if route_cache.get(key.value())?.is_none() {
            return Err(StoreError::SemanticInvariant(
                "route-cache claim is missing exact source bytes",
            ));
        }
    }
    if route_count > MAX_ROUTE_CACHE_ITEMS || route_bytes > MAX_ROUTE_CACHE_BYTES {
        return Err(StoreError::SemanticInvariant(
            "route-cache durable usage exceeds its configured safety cap",
        ));
    }
    if mission_authority.is_none()
        && (event_count != 0
            || state_stats.states != 0
            || record_stats.records != 0
            || blob_stats.publications != 0
            || blob_stats.variants != 0
            || blob_stats.committed_chunks != 0
            || operation_stats.records_total != 0
            || route_count != 0)
    {
        return Err(StoreError::SemanticInvariant(
            "unbound store contains mission-scoped Event, State, Record, or Blob state",
        ));
    }

    let stats = EventStoreStats {
        events: event_count,
        retiring_events: 0,
        acceptance_markers: event_markers.len()?,
        total_sealed_bytes,
        last_acceptance_marker,
        route_cached: route_count,
        retiring_route_cached: 0,
        route_cached_bytes: route_bytes,
        operation_stats,
    };
    for (field, reconstructed) in [
        (SEMANTIC_ITEM_COUNT, stats.events),
        (SEMANTIC_TOTAL_BYTES, stats.total_sealed_bytes),
        (
            LAST_SEMANTIC_ACCEPTANCE_MARKER,
            stats.last_acceptance_marker,
        ),
        (ROUTE_CACHE_ITEM_COUNT, stats.route_cached),
        (ROUTE_CACHE_TOTAL_BYTES, stats.route_cached_bytes),
        (EVENT_OPERATION_COUNT, operation_count),
        (EVENT_OPERATION_TOTAL_BYTES, operation_bytes),
        (EVENT_TOMBSTONE_OPERATION_COUNT, tombstone_operation_count),
        (
            EVENT_TOMBSTONE_OPERATION_TOTAL_BYTES,
            tombstone_operation_bytes,
        ),
    ] {
        if !event_operation_metadata_present
            && (field == EVENT_OPERATION_COUNT || field == EVENT_OPERATION_TOTAL_BYTES)
        {
            continue;
        }
        if !event_tombstone_operation_metadata_present
            && (field == EVENT_TOMBSTONE_OPERATION_COUNT
                || field == EVENT_TOMBSTONE_OPERATION_TOTAL_BYTES)
        {
            continue;
        }
        let durable = metadata
            .get(field)?
            .ok_or(StoreError::MissingAccountingMetadata { field })?
            .value();
        if durable != reconstructed {
            return Err(StoreError::AccountingMismatch {
                field,
                durable,
                reconstructed,
            });
        }
    }
    Ok((
        stats,
        state_stats,
        record_stats,
        blob_stats,
        mission_authority,
    ))
}

fn event_subscription_stats_read(
    read: &redb::ReadTransaction,
) -> Result<EventSubscriptionStats, StoreError> {
    if read.list_multimap_tables()?.any(|table| {
        table.name() == EVENT_SUBSCRIPTIONS.name()
            || table.name() == EVENT_SUBSCRIPTION_PENDING.name()
            || table.name() == EVENT_DELIVERY_ACKNOWLEDGEMENTS.name()
    }) {
        return Err(StoreError::SemanticInvariant(
            "Event subscription schema has the wrong table kind",
        ));
    }
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let subscription_table_present = table_names.contains(EVENT_SUBSCRIPTIONS.name());
    let pending_table_present = table_names.contains(EVENT_SUBSCRIPTION_PENDING.name());
    let acknowledgement_table_present =
        table_names.contains(EVENT_DELIVERY_ACKNOWLEDGEMENTS.name());
    let metadata = read.open_table(METADATA)?;
    let metadata_presence = [
        metadata.get(EVENT_SUBSCRIPTION_COUNT)?.is_some(),
        metadata.get(EVENT_PENDING_DELIVERY_COUNT)?.is_some(),
        metadata.get(EVENT_SELECTOR_REVISION)?.is_some(),
        metadata.get(EVENT_ACKNOWLEDGEMENT_COUNT)?.is_some(),
    ];
    let present_metadata = metadata_presence.iter().filter(|present| **present).count();
    if !subscription_table_present
        && !pending_table_present
        && !acknowledgement_table_present
        && present_metadata == 0
    {
        return Ok(EventSubscriptionStats::default());
    }
    let exact_legacy_group = subscription_table_present
        && pending_table_present
        && !acknowledgement_table_present
        && metadata_presence[..3].iter().all(|present| *present)
        && !metadata_presence[3];
    let exact_current_group = subscription_table_present
        && pending_table_present
        && acknowledgement_table_present
        && metadata_presence.iter().all(|present| *present);
    if !exact_legacy_group && !exact_current_group {
        return Err(StoreError::SemanticInvariant(
            "Event subscription schema group is incomplete",
        ));
    }

    let subscriptions = read.open_table(EVENT_SUBSCRIPTIONS)?;
    let pending = read.open_table(EVENT_SUBSCRIPTION_PENDING)?;
    let acknowledgement_rows = if acknowledgement_table_present {
        read.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?.len()?
    } else {
        0
    };
    if subscriptions.len()? > MAX_EVENT_SUBSCRIPTIONS
        || pending.len()? > MAX_EVENT_PENDING_DELIVERIES
        || acknowledgement_rows > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS
        || pending
            .len()?
            .checked_add(acknowledgement_rows)
            .ok_or(StoreError::ItemCountAccountingOverflow)?
            > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS
    {
        return Err(StoreError::SemanticInvariant(
            "Event subscription tables exceed their bounded cardinality",
        ));
    }
    let authority = read_mission_binding_read(read)?;
    let last_marker = metadata
        .get(LAST_SEMANTIC_ACCEPTANCE_MARKER)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: LAST_SEMANTIC_ACCEPTANCE_MARKER,
        })?
        .value();
    let mut decoded_subscriptions = std::collections::BTreeMap::new();
    let mut legacy_projections = std::collections::BTreeSet::new();
    for row in subscriptions.iter()? {
        let (key, value) = row?;
        let id = parse_event_subscription_id(key.value())?;
        let record = decode_event_subscription_record(value.value())?;
        numbered_event_operation::require_owner_registered_read(read, &record.owner)?;
        let authority = authority.ok_or(StoreError::SemanticInvariant(
            "unbound store contains Event subscriptions",
        ))?;
        if event_subscription_id(authority, &record.owner, &record.operation_key) != id {
            return Err(StoreError::SemanticInvariant(
                "Event subscription identifier differs from its operation key",
            ));
        }
        if record.discovered_through > last_marker
            || (record.spec.mode == EventSubscriptionMode::Carry && record.discovered_through != 0)
        {
            return Err(StoreError::SemanticInvariant(
                "Event subscription contains an invalid delivery cursor",
            ));
        }
        legacy_projections.insert((
            record.spec.topic.clone(),
            record.spec.scope.clone(),
            record.spec.include_descendant_scopes,
        ));
        decoded_subscriptions.insert(id, record);
    }
    if subscriptions.len()? > MAX_EVENT_SUBSCRIPTIONS {
        return Err(StoreError::SemanticInvariant(
            "Event subscription count exceeds its durable safety cap",
        ));
    }
    let mut pending_semantics = std::collections::BTreeSet::new();
    for row in pending.iter()? {
        let (key, value) = row?;
        let (subscription, marker) = parse_event_pending_delivery_key(key.value())?;
        let record = decode_event_pending_delivery_record(value.value())?;
        let subscription_record =
            decoded_subscriptions
                .get(&subscription)
                .ok_or(StoreError::SemanticInvariant(
                    "pending Event delivery references a missing subscription",
                ))?;
        if subscription_record.spec.mode != EventSubscriptionMode::Consume {
            return Err(StoreError::SemanticInvariant(
                "pending Event delivery references a Carry subscription",
            ));
        }
        match load_event_by_semantic_from_read(read, record.semantic_id)? {
            Some(event)
                if event.acceptance_marker == marker
                    && marker <= subscription_record.discovered_through
                    && subscription_record.spec.matches(&event) => {}
            None if marker <= subscription_record.discovered_through
                && custody::event_pending_retirement_reference_exists_read(
                    read,
                    record.semantic_id,
                    key.value(),
                )? => {}
            Some(_) | None => {
                return Err(StoreError::SemanticInvariant(
                    "pending Event delivery differs from its subscription ledger",
                ));
            }
        }
        if !pending_semantics.insert((subscription, record.semantic_id)) {
            return Err(StoreError::SemanticInvariant(
                "duplicate pending Event semantic delivery",
            ));
        }
    }
    if pending.len()? > MAX_EVENT_PENDING_DELIVERIES {
        return Err(StoreError::SemanticInvariant(
            "pending Event delivery count exceeds its durable safety cap",
        ));
    }
    let acknowledged_deliveries = if acknowledgement_table_present {
        let acknowledgements = read.open_table(EVENT_DELIVERY_ACKNOWLEDGEMENTS)?;
        for row in acknowledgements.iter()? {
            let (key, value) = row?;
            let (subscription, semantic_id) = parse_event_acknowledgement_key(key.value())?;
            let receipt = decode_event_acknowledgement_record(value.value())?;
            let subscription_record =
                decoded_subscriptions
                    .get(&subscription)
                    .ok_or(StoreError::SemanticInvariant(
                        "Event acknowledgement references a missing subscription",
                    ))?;
            if subscription_record.spec.mode != EventSubscriptionMode::Consume {
                return Err(StoreError::SemanticInvariant(
                    "Event acknowledgement references a Carry subscription",
                ));
            }
            match load_event_by_semantic_from_read(read, semantic_id)? {
                Some(event)
                    if receipt.acceptance_marker == event.acceptance_marker
                        && receipt.acceptance_marker <= subscription_record.discovered_through
                        && subscription_record.spec.matches(&event) => {}
                None if receipt.acceptance_marker <= subscription_record.discovered_through
                    && custody::event_acknowledgement_retirement_reference_exists_read(
                        read,
                        semantic_id,
                        key.value(),
                    )? => {}
                Some(_) | None => {
                    return Err(StoreError::SemanticInvariant(
                        "Event acknowledgement differs from its subscription ledger",
                    ));
                }
            }
            if pending_semantics.contains(&(subscription, semantic_id)) {
                return Err(StoreError::SemanticInvariant(
                    "Event delivery is both pending and acknowledged",
                ));
            }
        }
        let count = acknowledgements.len()?;
        if count > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS {
            return Err(StoreError::SemanticInvariant(
                "Event acknowledgement count exceeds its durable safety cap",
            ));
        }
        count
    } else {
        0
    };
    if pending
        .len()?
        .checked_add(acknowledged_deliveries)
        .ok_or(StoreError::ItemCountAccountingOverflow)?
        > MAX_EVENT_ACKNOWLEDGEMENT_RECEIPTS
    {
        return Err(StoreError::SemanticInvariant(
            "combined pending and acknowledged Event delivery count exceeds its durable safety cap",
        ));
    }
    let stats = EventSubscriptionStats {
        subscriptions: subscriptions.len()?,
        pending_deliveries: pending.len()?,
        acknowledged_deliveries,
        selector_revision: metadata
            .get(EVENT_SELECTOR_REVISION)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: EVENT_SELECTOR_REVISION,
            })?
            .value(),
    };
    for (field, reconstructed) in [
        (EVENT_SUBSCRIPTION_COUNT, stats.subscriptions),
        (EVENT_PENDING_DELIVERY_COUNT, stats.pending_deliveries),
        (EVENT_ACKNOWLEDGEMENT_COUNT, stats.acknowledged_deliveries),
    ] {
        if exact_legacy_group && field == EVENT_ACKNOWLEDGEMENT_COUNT {
            continue;
        }
        let durable = metadata
            .get(field)?
            .ok_or(StoreError::MissingAccountingMetadata { field })?
            .value();
        if durable != reconstructed {
            return Err(StoreError::AccountingMismatch {
                field,
                durable,
                reconstructed,
            });
        }
    }
    if exact_legacy_group {
        let expected_revision = u64::try_from(legacy_projections.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
        if stats.selector_revision != expected_revision {
            return Err(StoreError::AccountingMismatch {
                field: EVENT_SELECTOR_REVISION,
                durable: stats.selector_revision,
                reconstructed: expected_revision,
            });
        }
    } else {
        validate_event_selector_generation(stats.selector_revision, stats.subscriptions)?;
    }
    Ok(stats)
}

fn inspect_readable(
    database: &impl ReadableDatabase,
    store_path: &Path,
    backing_identity: StoreBackingIdentity,
) -> Result<StoreInspection, StoreError> {
    let read = database.begin_read()?;
    let zeroization = inspect_zeroization_read(&read)?;
    let items = read.open_table(ITEMS)?;
    let acceptance_markers = read.open_table(ACCEPTANCE_MARKERS)?;
    let metadata = read.open_table(METADATA)?;
    let mut ids = Vec::new();
    let mut reconstructed_items = 0u64;
    let mut reconstructed_payload_bytes = 0u64;

    for row in items.iter()? {
        let (key, value) = row?;
        let id = parse_id("item table", key.value())?;
        if acceptance_markers.get(key.value())?.is_none() {
            return Err(StoreError::MissingAcceptanceMarker { id });
        }
        ids.push(id);
        reconstructed_items = reconstructed_items
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        let length = u64::try_from(value.value().len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        reconstructed_payload_bytes = reconstructed_payload_bytes
            .checked_add(length)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }

    let mut max_acceptance_marker = 0u64;
    for row in acceptance_markers.iter()? {
        let (key, value) = row?;
        let id = parse_id("acceptance-marker table", key.value())?;
        if items.get(key.value())?.is_none() {
            return Err(StoreError::OrphanedAcceptanceMarker { id });
        }
        max_acceptance_marker = max_acceptance_marker.max(value.value());
    }

    let durable_items = metadata
        .get(ITEM_COUNT)?
        .ok_or(StoreError::MissingAccountingMetadata { field: ITEM_COUNT })?
        .value();
    if durable_items != reconstructed_items {
        return Err(StoreError::AccountingMismatch {
            field: ITEM_COUNT,
            durable: durable_items,
            reconstructed: reconstructed_items,
        });
    }
    let durable_payload_bytes = metadata
        .get(TOTAL_PAYLOAD_BYTES)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: TOTAL_PAYLOAD_BYTES,
        })?
        .value();
    if durable_payload_bytes != reconstructed_payload_bytes {
        return Err(StoreError::AccountingMismatch {
            field: TOTAL_PAYLOAD_BYTES,
            durable: durable_payload_bytes,
            reconstructed: reconstructed_payload_bytes,
        });
    }
    let durable_marker = metadata
        .get(LAST_ACCEPTANCE_MARKER)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: LAST_ACCEPTANCE_MARKER,
        })?
        .value();
    if durable_marker != max_acceptance_marker {
        return Err(StoreError::AccountingMismatch {
            field: LAST_ACCEPTANCE_MARKER,
            durable: durable_marker,
            reconstructed: max_acceptance_marker,
        });
    }

    let (mut event_stats, state_stats, record_stats, blob_stats, mission_authority) =
        inspect_semantic_readable(&read)?;
    let _security_profile_policy = inspect_security_profile_policy_read(&read, mission_authority)?;
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if table_names.contains(blob::BLOB_DEPOT_METADATA.name()) {
        let owner_token = blob::depot::depot_owner_token_read(&read)?;
        blob::depot::audit_depot_read(
            &read,
            store_path,
            backing_identity,
            owner_token,
            blob_stats,
        )?;
    }
    let event_subscription_stats = event_subscription_stats_read(&read)?;
    let state_subscription_stats = state_subscription::inspect_state_subscription_tables(&read)?;
    let record_subscription_stats = record_subscription::inspect_record_subscription_tables(&read)?;
    let blob_subscription_stats = blob_subscription::inspect_blob_subscription_tables(&read)?;
    let control_stats = inspect_control_tables(&read, mission_authority)?.unwrap_or_default();
    let bridge_event_stats =
        bridge_event::inspect_bridge_tables_read_transaction(&read, mission_authority)?;
    let aggregate_items = [
        ITEM_COUNT,
        SEMANTIC_ITEM_COUNT,
        EVENT_OPERATION_COUNT,
        STATE_ITEM_COUNT,
        STATE_OPERATION_COUNT,
        RECORD_ITEM_COUNT,
        RECORD_OPERATION_COUNT,
        blob::BLOB_ITEM_COUNT,
        blob::BLOB_OPERATION_COUNT,
        ROUTE_CACHE_ITEM_COUNT,
        CONTROL_ITEM_COUNT,
        bridge_event::BRIDGE_AUTHORIZATION_ITEM_COUNT,
        bridge_event::BRIDGE_EVENT_SOURCE_ITEM_COUNT,
        bridge_event::BRIDGE_EVENT_ROUTE_ITEM_COUNT,
    ]
    .into_iter()
    .try_fold(0u64, |total, field| {
        total
            .checked_add(metadata.get(field)?.map_or(0, |value| value.value()))
            .ok_or(StoreError::ItemCountAccountingOverflow)
    })?;
    numbered_event_operation::audit_numbered_tables_read(&read)?;
    let custody_stats =
        custody::inspect_custody_tables_read(&read, mission_authority, aggregate_items)?;
    numbered_event_operation::audit_numbered_result_authority_read(&read)?;
    let (retiring_events, retiring_route_cached) = custody::retiring_event_counts_read(&read)?;
    event_stats.retiring_events = retiring_events;
    event_stats.retiring_route_cached = retiring_route_cached;

    Ok(StoreInspection {
        inventory: InventorySnapshot::new(ids),
        stats: StoreStats {
            items: reconstructed_items,
            acceptance_markers: acceptance_markers.len()?,
            total_payload_bytes: reconstructed_payload_bytes,
            last_acceptance_marker: durable_marker,
        },
        event_stats,
        state_stats,
        record_stats,
        blob_stats,
        event_subscription_stats,
        state_subscription_stats,
        record_subscription_stats,
        blob_subscription_stats,
        control_stats,
        bridge_event_stats,
        custody_stats,
        mission_authority,
        zeroization,
    })
}

fn parse_id(table: &'static str, bytes: &[u8]) -> Result<ItemId, StoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| StoreError::InvalidStoredIdLength {
            table,
            length: bytes.len(),
        })?;
    Ok(ItemId::new(bytes))
}

#[cfg(test)]
mod tests;
