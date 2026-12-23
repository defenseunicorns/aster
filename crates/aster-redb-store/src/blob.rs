//! Mission-bound Blob publication metadata and crash-safe ciphertext depot.
//!
//! Signed Blob publications live in redb, while potentially large encrypted
//! chunks live below the fixed sibling `blob-depot-v1` directory.  A depot
//! variant is keyed by `(BlobId, content group, content epoch)`, so distinct
//! publishers and priorities may reference the same immutable encrypted
//! content without aliasing their source-authenticated publication identities.
//! Depot limits bound durable import/chunk metadata rows and redb-marked chunk
//! file bytes. They do not claim a bound on unmarked, temporary, or hostile
//! untracked filesystem allocation.

pub(crate) mod deletion;
pub(crate) mod depot;
pub(crate) mod lease;
#[allow(dead_code)] // Lifecycle authority becomes active in Tasks 2-4.
pub(crate) mod lifecycle;
pub mod pack;
pub(crate) mod pack_lifecycle;
pub use pack_lifecycle::Profile5PackReadSession;
#[allow(dead_code)]
pub(crate) mod pressure;
pub mod stream;
pub mod upload;

pub use lifecycle::{
    BlobLifecycleLimits, BlobMaintenanceBudget, BlobMaintenanceCandidate, BlobMaintenanceClass,
    BlobMaintenanceProgress,
};
#[doc(hidden)]
pub use pressure::BlobCapacityRecoveryResult;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use aster_mesh::{
    AuthenticatedBlobCustodySendContextV1, AuthenticatedBlobCustodySendContextV2,
    BlobCustodyClaimV1, BlobCustodyClaimV2, BlobCustodyDirectionV1, BlobCustodyError,
    BlobCustodyTransferId, BlobId, BlobManifest, BlobPublicationStreamId, BlobRouteCommitment,
    BlobStore as CoreBlobStore, ContentVerifiedBlobEnvelope, CurrentBlobLineage,
    MAX_BLOB_CHUNK_SIZE, MAX_BLOB_CHUNKS, MAX_BLOB_MANIFEST_BYTES, MAX_BLOB_MEDIA_TYPE_BYTES,
    MAX_BLOB_SCHEMA_ID_BYTES, SELECTED_BLOB_CHUNK_SIZE as CORE_SELECTED_BLOB_CHUNK_SIZE,
    VerifiedBlobContentCompletion, VerifiedBlobCustodyClaimV1, VerifiedBlobCustodyClaimV2,
    VerifiedBlobStreamPublication, VerifiedBlobStreamPublicationSource, VerifiedBlobTransferPlan,
    local_blob_publication_stream_id,
};
use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, TableHandle};

use super::*;

pub use depot::{AuthenticatedBlobReadDepot, BlobDepot, BlobDepotCompletion};
pub use lease::{BlobLeaseLimitError, BlobLeaseLimits};
pub use stream::BlobStreamResume;
pub use upload::{
    BlobUploadCheckpoint, BlobUploadRequest, BlobUploadReservation, ReceivedProfile5FinitePromotion,
};

pub(crate) const BLOB_PUBLICATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-blob-publications.v1");
pub(crate) const BLOB_BYTES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-blob-bytes.v1");
pub(crate) const BLOB_SEMANTIC_ITEMS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-blob-items.v1");
// Composite `(topic, scope, BlobId, semantic publication id)` keys retain
// every signed publication which references one immutable Blob.
pub(crate) const BLOB_CONTENT_INDEX: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.semantic-blob-content.v1");
pub(crate) const BLOB_ACCEPTANCE_MARKERS: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.semantic-blob-markers.v1");
pub(crate) const BLOB_OPERATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-operations.v1");
pub(crate) const BLOB_UPLOADS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-uploads.v1");
pub(crate) const BLOB_IMPORTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-imports.v1");
pub(crate) const BLOB_CHUNKS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-chunks.v1");
pub(crate) const BLOB_DEPOT_METADATA: TableDefinition<&str, u64> =
    TableDefinition::new("aster.blob-depot-metadata.v1");
// Network staging is intentionally disjoint from application-visible Blob
// publications. A complete, content-verified source remains pending until its
// exact encrypted content has passed the final promotion gate. Carrier rows
// retain only one contiguous prefix for one exact typed kind-2 object.
pub(crate) const BLOB_PENDING_SOURCES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.pending-blob-sources.v1");
pub(crate) const BLOB_CARRIER_PREFIXES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.pending-blob-carrier-prefixes.v1");
pub(crate) const BLOB_NETWORK_METADATA: TableDefinition<&str, u64> =
    TableDefinition::new("aster.blob-network-metadata.v1");
// Peer scheduling metadata is mission-bound and audited, but it is outside
// both ordinary semantic quotas and the network byte/row staging partition.
pub(crate) const BLOB_CARRIER_FETCH_CURSORS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-carrier-fetch-cursors.v1");
// Stored semantic-v8 custody provenance remains readable after profile retirement.
const RETAINED_BLOB_CUSTODY_PROFILE_ID: u16 = 4;

const OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME: &str = "aster.blob-profile5-receipts.v1";
pub(crate) const BLOB_STREAM_RESERVATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-stream-reservations.v2");
pub(crate) const BLOB_STREAM_OPERATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-stream-operations.v2");
pub(crate) const BLOB_STREAM_PUBLICATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-stream-publications.v2");
pub(crate) const BLOB_STREAM_CONFLICTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-stream-conflicts.v2");
pub(crate) const BLOB_STREAM_VARIANTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-stream-variants.v2");
pub(crate) const BLOB_STREAM_RETIREMENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-stream-retirements.v2");

pub(crate) const BLOB_ITEM_COUNT: &str = "semantic_blob_item_count";
pub(crate) const BLOB_TOTAL_BYTES: &str = "semantic_blob_total_bytes";
pub(crate) const LAST_BLOB_ACCEPTANCE_MARKER: &str = "last_semantic_blob_acceptance_marker";
pub(crate) const BLOB_OPERATION_COUNT: &str = "semantic_blob_operation_count";
pub(crate) const BLOB_OPERATION_TOTAL_BYTES: &str = "semantic_blob_operation_total_bytes";

pub(crate) const DEPOT_SCHEMA_VERSION: &str = "schema_version";
pub(crate) const DEPOT_VARIANT_COUNT: &str = "variant_count";
pub(crate) const DEPOT_COMMITTED_CHUNK_COUNT: &str = "committed_chunk_count";
pub(crate) const DEPOT_COMMITTED_FILE_BYTES: &str = "committed_file_bytes";
pub(crate) const DEPOT_RESERVED_FILE_BYTES: &str = "reserved_file_bytes";
pub(crate) const DEPOT_OWNER_TOKEN_0: &str = "owner_token_0";
pub(crate) const DEPOT_OWNER_TOKEN_1: &str = "owner_token_1";
pub(crate) const DEPOT_OWNER_TOKEN_2: &str = "owner_token_2";
pub(crate) const DEPOT_OWNER_TOKEN_3: &str = "owner_token_3";
pub(crate) const DEPOT_OWNER_BINDING_0: &str = "owner_binding_0";
pub(crate) const DEPOT_OWNER_BINDING_1: &str = "owner_binding_1";
pub(crate) const DEPOT_OWNER_BINDING_2: &str = "owner_binding_2";
pub(crate) const DEPOT_OWNER_BINDING_3: &str = "owner_binding_3";
pub(crate) const BLOB_DEPOT_SCHEMA_VERSION: u64 = 2;

const BLOB_NETWORK_SCHEMA_VERSION_FIELD: &str = "schema_version";
const BLOB_NETWORK_STAGING_ROWS: &str = "staging_rows";
const BLOB_NETWORK_STAGING_BYTES: &str = "staging_bytes";
const BLOB_NETWORK_SCHEMA_VERSION: u64 = 1;

const BLOB_METADATA_VERSION_V1: u8 = 1;
const BLOB_METADATA_VERSION_V2: u8 = 2;
const BLOB_METADATA_VERSION: u8 = 3;
const BLOB_OPERATION_VERSION: u8 = 1;
const BLOB_OPERATION_OWNER_KEY_VERSION: u8 = 1;
const BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES: usize = 1 + 2 + 32 + 2;
const BLOB_OPERATION_KEY_SCHEMA_VERSION_FIELD: &str = "semantic_blob_operation_key_schema_version";
const BLOB_OPERATION_KEY_SCHEMA_VERSION: u64 = 1;
const LEGACY_PENDING_BLOB_SOURCE_VERSION: u8 = 1;
const PENDING_BLOB_SOURCE_VERSION_V2: u8 = 2;
const PENDING_BLOB_SOURCE_VERSION: u8 = 3;
const BLOB_CARRIER_PREFIX_VERSION: u8 = 1;
const BLOB_PUBLICATION_INTENT_DOMAIN: &[u8] = b"aster/blob-publication-intent/v1";
const BLOB_FINITE_PUBLICATION_INTENT_DOMAIN: &[u8] = b"aster/blob-publication-intent/v2\0";
const BLOB_VARIANT_DOMAIN: &[u8] = b"aster/blob-depot-variant/v1";
const BLOB_LOCAL_IMPORT_LEASE_DOMAIN: &[u8] = b"aster/blob-local-import-lease/v1";
const BLOB_SOURCE_PROJECTION_DOMAIN: &[u8] = b"aster/blob-source-projection/v1";

/// Selected interoperable Blob chunk size (64 KiB).
pub const SELECTED_BLOB_CHUNK_SIZE: u32 = CORE_SELECTED_BLOB_CHUNK_SIZE;
/// Maximum chunks representable by the selected one-MiB manifest bound.
pub const MAX_SELECTED_BLOB_CHUNKS: u64 = MAX_BLOB_CHUNKS;
/// Maximum byte length of one durable Blob operation key.
pub const MAX_BLOB_OPERATION_KEY_BYTES: usize = 256;
pub(crate) const MAX_BLOB_OPERATION_STORAGE_KEY_BYTES: usize =
    BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES + MAX_BLOB_OPERATION_KEY_BYTES;
/// Maximum durable idempotent Blob operation mappings per store.
pub const MAX_BLOB_OPERATIONS: u64 = 4_096;
/// Maximum aggregate operation-key plus operation-record bytes.
pub const MAX_BLOB_OPERATION_BYTES: u64 = 512 * 1024;
pub(crate) const MAX_BLOB_OWNED_OPERATION_BYTES: u64 =
    MAX_BLOB_OPERATION_BYTES + MAX_BLOB_OPERATIONS * BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES as u64;
const BLOB_ACTIVE_OPERATION_RECORD_BYTES: u64 = 1 + 1 + 1 + 32 + 32;
const BLOB_RETIRED_OPERATION_RECORD_BYTES: u64 = 1 + 2 + 8 + 32 + 32 + 43;
pub(crate) const MAX_BLOB_OPERATION_RETIREMENT_GROWTH_BYTES: u64 =
    BLOB_RETIRED_OPERATION_RECORD_BYTES - BLOB_ACTIVE_OPERATION_RECORD_BYTES;
/// Maximum aggregate durable operation bytes after bounded active aliases are
/// converted to their fixed-size retained retirement records.
#[doc(hidden)]
pub const MAX_BLOB_DURABLE_OPERATION_BYTES: u64 = MAX_BLOB_OWNED_OPERATION_BYTES
    + MAX_BLOB_OPERATIONS * MAX_BLOB_OPERATION_RETIREMENT_GROWTH_BYTES;
/// Maximum signed publications retained for one `(topic, scope, BlobId)` read plan.
pub const MAX_BLOB_PUBLICATIONS_PER_CONTENT: usize = 1_024;
/// Maximum semantic-v8/profile-4 Blob plaintext bytes (64 MiB).
pub const MAX_NETWORK_BLOB_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum semantic-v9/profile-5 Blob plaintext bytes (8 GiB).
pub const MAX_PROFILE5_NETWORK_BLOB_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Maximum exact source-sealed manifest envelope admitted by semantic-v8 (1 MiB).
pub const MAX_BLOB_NETWORK_SOURCE_BYTES: usize = 1024 * 1024;
/// Maximum exact source-sealed manifest envelope admitted by semantic-v9 (16 MiB).
pub const MAX_PROFILE5_BLOB_NETWORK_SOURCE_BYTES: usize = 16 * 1024 * 1024;
/// Exact maximum row count for one atomic policy-invalidation retirement.
///
/// This private runtime integration bound covers one 12-row publication
/// discovery, both maintenance cursors, source authority, ten fixed retirement
/// rows, two operation-accounting rows, nine pressure rows, every globally
/// bounded operation plus owner/resolver/deadline, and every bounded live
/// delivery conversion: old inverse owner, pending row, cursor, v3 primary,
/// order row, and v3 inverse owner.
const MAX_BLOB_POLICY_RETIREMENT_DELIVERY_ROWS: u64 = crate::MAX_BLOB_SUBSCRIPTIONS
    .checked_mul(6)
    .expect("bounded Blob retirement delivery rows fit u64");
const MAX_BLOB_POLICY_RETIREMENT_OPERATION_ROWS: u64 = MAX_BLOB_OPERATIONS
    .checked_mul(4)
    .expect("bounded Blob retirement operation rows fit u64");
const MAX_BLOB_POLICY_RETIREMENT_FIXED_ROWS: u64 = 12u64
    .checked_add(2)
    .expect("bounded Blob retirement maintenance cursor rows fit u64")
    .checked_add(1)
    .expect("bounded Blob retirement source row fits u64")
    .checked_add(10)
    .expect("bounded Blob retirement fixed rows fit u64")
    .checked_add(2)
    .expect("bounded Blob retirement accounting rows fit u64")
    .checked_add(9)
    .expect("bounded Blob retirement pressure rows fit u64");
#[doc(hidden)]
pub const MAX_BLOB_POLICY_RETIREMENT_ROWS: u64 = MAX_BLOB_POLICY_RETIREMENT_FIXED_ROWS
    .checked_add(MAX_BLOB_POLICY_RETIREMENT_OPERATION_ROWS)
    .expect("bounded Blob retirement fixed and operation rows fit u64")
    .checked_add(MAX_BLOB_POLICY_RETIREMENT_DELIVERY_ROWS)
    .expect("bounded Blob retirement row ceiling fits u64");

const MAX_BLOB_LIVE_PUBLICATION_RECORD_BYTES: u64 = 2 // lifecycle wrapper
    + 1 // metadata version
    + 5 * 32 // transfer, semantic, Blob, variant, manifest IDs
    + 1 + 2 * 32 // lineage flag and bindings
    + 1 + 32 + 4 * 8 + 32 // priority, publisher, counters/lengths, route root
    + 2 + aster_profile::MAX_TOPIC_BYTES as u64
    + 2 + aster_profile::MAX_SCOPE_BYTES as u64
    + 4 + aster_profile::MAX_CAUSAL_CONTEXT_ENTRIES as u64 * 40
    + 2 + 55; // lifetime length plus maximal finite network lifetime
const MAX_BLOB_IMPORT_RECORD_BYTES: u64 = 1
    + 3 * 32
    + 8
    + 8
    + 4
    + 8
    + 32
    + 1
    + 32
    + 1
    + 32
    + 2
    + MAX_BLOB_MEDIA_TYPE_BYTES as u64
    + 2
    + MAX_BLOB_SCHEMA_ID_BYTES as u64;
// A selected source Blob has a bounded canonical envelope even when it was
// committed locally rather than admitted through the narrower network cap.
// The maximum is the 44-byte public envelope header, the 256-KiB protected
// route limit, the selected Blob core (maximum encoded Blob header, u64
// payload length, and one-MiB manifest), and the 16-byte content AEAD tag.
const MAX_BLOB_SOURCE_HEADER_BYTES: u64 = 2
    + (2 + aster_profile::MAX_TOPIC_BYTES as u64)
    + (2 + aster_profile::MAX_SCOPE_BYTES as u64)
    + 32
    + 8
    + 4
    + aster_profile::MAX_CAUSAL_CONTEXT_ENTRIES as u64 * 40
    + 1
    + (4 + 32)
    + (1 + 32 + 8 + 32)
    + 1
    + 8
    + 1
    + 8;
const MAX_BLOB_SOURCE_SEALED_BYTES: u64 =
    44 + 256 * 1024 + MAX_BLOB_SOURCE_HEADER_BYTES + 8 + MAX_BLOB_MANIFEST_BYTES + 16;
const MAX_BLOB_POLICY_RETIREMENT_DISCOVERY_BYTES: u64 = 32 + MAX_BLOB_LIVE_PUBLICATION_RECORD_BYTES
        + 32 + MAX_BLOB_IMPORT_RECORD_BYTES
        + 32 + 65 // lineage fence
        + 65 // publication reference
        + 32 + MAX_BLOB_SOURCE_SEALED_BYTES
        + 32 + 8 // acceptance marker
        + 32 + 32 // semantic index
        + (2 + aster_profile::MAX_TOPIC_BYTES as u64
            + 2 + aster_profile::MAX_SCOPE_BYTES as u64
            + 32 + 32) + 32 // content index
        + 40 + 145 // replay fence
        + 40 + 32 // accepted-dot authority
        + 32 + 8 // publisher high-water
        + (2 + aster_profile::MAX_TOPIC_BYTES as u64
            + 2 + aster_profile::MAX_SCOPE_BYTES as u64
            + 32) + 8; // causal frontier
const MAX_BLOB_POLICY_RETIREMENT_ACCOUNTING_BYTES: u64 = ("next_retirement_generation".len() + 8)
    as u64
    + ("retired_publication_rows".len() + 8) as u64
    + ("retirement_resolver_rows".len() + 8) as u64
    + ("deadline_rows".len() + 8) as u64
    + ("operation_owner_rows".len() + 8) as u64
    + ("retired_operation_rows".len() + 8) as u64
    + ("semantic_blob_item_count".len() + 8) as u64
    + ("semantic_blob_total_bytes".len() + 8) as u64
    + ("semantic_blob_operation_total_bytes".len() + 8) as u64;
// One maximum chunk-state row plus the current durable publication root,
// global/content indexes, variant summary/index, and their three durable
// index aliases. Values are empty for every ordered pressure index.
const MAX_BLOB_POLICY_RETIREMENT_PRESSURE_BYTES: u64 = (40 + 186)
    + (32
        + 1
        + 2 * 32
        + 1
        + 8
        + 9
        + 2
        + aster_profile::MAX_TOPIC_BYTES as u64
        + 2
        + aster_profile::MAX_SCOPE_BYTES as u64
        + 32)
    + 2 * 52
    + 2 * (1
        + 32
        + 2
        + aster_profile::MAX_TOPIC_BYTES as u64
        + 2
        + aster_profile::MAX_SCOPE_BYTES as u64
        + 32
        + 51)
    + (32 + 52)
    + 2 * 84;
/// Proven encoded-byte upper bound paired with
/// [`MAX_BLOB_POLICY_RETIREMENT_ROWS`].
///
/// `bytes_examined` charges each unique existing row once at its pre-mutation
/// encoding and each newly inserted resolver/deadline at its canonical
/// encoding. Repeated implementation reads do not multiply the charge.
const MAX_BLOB_POLICY_RETIREMENT_DELIVERY_BYTES: u64 = (64 + 40) // old inverse owner
    + (40 + 49) // content pending row
    + (64 + 41) // content cursor
    + (72 + 26) // v3 retirement primary
    + 80 // v3 order row with empty value
    + (64 + 72); // v3 inverse owner
const MAX_BLOB_POLICY_RETIREMENT_DELIVERIES_BYTES: u64 = crate::MAX_BLOB_SUBSCRIPTIONS
    .checked_mul(MAX_BLOB_POLICY_RETIREMENT_DELIVERY_BYTES)
    .expect("bounded Blob retirement delivery bytes fit u64");
#[doc(hidden)]
pub const MAX_BLOB_POLICY_RETIREMENT_BYTES: u64 = (MAX_BLOB_POLICY_RETIREMENT_DISCOVERY_BYTES
        + 8 + 32 // acceptance-order row
        + 33 + 57 // publication resolver and deadline
        + MAX_BLOB_POLICY_RETIREMENT_ACCOUNTING_BYTES
        + MAX_BLOB_POLICY_RETIREMENT_PRESSURE_BYTES
        + MAX_BLOB_OWNED_OPERATION_BYTES
        + MAX_BLOB_OPERATIONS
            * ((64 + MAX_BLOB_OPERATION_STORAGE_KEY_BYTES as u64)
                + (33 + MAX_BLOB_OPERATION_STORAGE_KEY_BYTES as u64)
                + 57))
    .checked_add(MAX_BLOB_POLICY_RETIREMENT_DELIVERIES_BYTES)
    .expect("bounded Blob retirement byte ceiling fits u64");

fn contact_expiry_retirement_budget(
    limits: BlobLifecycleLimits,
) -> Result<BlobMaintenanceBudget, BlobStoreError> {
    let roots = limits
        .max_publication_rows()
        .checked_add(MAX_BLOB_NETWORK_STAGING_ROWS)
        .ok_or(BlobStoreError::InvalidMaintenanceBudget)?;
    let pressure_rows = roots
        .checked_mul(8)
        .and_then(|rows| rows.checked_add(32))
        .ok_or(BlobStoreError::InvalidMaintenanceBudget)?;
    let pressure_bytes = roots
        .checked_mul(2_048)
        .and_then(|bytes| bytes.checked_add(64 * 1024))
        .ok_or(BlobStoreError::InvalidMaintenanceBudget)?;
    BlobMaintenanceBudget::new(
        MAX_BLOB_POLICY_RETIREMENT_ROWS
            .checked_add(pressure_rows)
            .ok_or(BlobStoreError::InvalidMaintenanceBudget)?,
        1,
        MAX_BLOB_POLICY_RETIREMENT_BYTES
            .checked_add(pressure_bytes)
            .ok_or(BlobStoreError::InvalidMaintenanceBudget)?,
    )
}

/// Conservative complete-unit row ceiling for retiring a maximum-fanout final
/// root and atomically replacing its maximum chunk set with deletion authority.
#[cfg(test)]
const MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS: u64 =
    MAX_BLOB_POLICY_RETIREMENT_ROWS + 2 * MAX_SELECTED_BLOB_CHUNKS + 32;
/// Proven encoded-byte ceiling paired with
/// [`MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS`].
#[cfg(test)]
const MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES: u64 = MAX_BLOB_POLICY_RETIREMENT_BYTES
    + 4 * MAX_BLOB_SOURCE_SEALED_BYTES
    + 2 * MAX_SELECTED_BLOB_CHUNKS * 1024
    + 16 * 1024;
/// Maximum selected 64-KiB chunks in one network Blob.
pub const MAX_NETWORK_BLOB_CHUNKS: u64 = 1_024;
/// Maximum semantic-v9/profile-5 chunks; v8 admission retains the 1,024 cap above.
pub const MAX_PROFILE5_NETWORK_BLOB_CHUNKS: u64 = aster_mesh::MAX_BLOB_CHUNKS;
/// Maximum aggregate pending-source and carrier-prefix rows.
pub const MAX_BLOB_NETWORK_STAGING_ROWS: u64 = 10_000;
/// Maximum aggregate encoded keys and values in network staging (64 MiB).
pub const MAX_BLOB_NETWORK_STAGING_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum accepted bytes in one contiguous carrier append.
pub const MAX_BLOB_NETWORK_RANGE_BYTES: usize = 16 * 1024;
/// Conservative hard bound for one canonical selected kind-2 carrier.
///
/// The stable carrier is a 64-KiB ciphertext chunk plus its fixed fields and
/// bounded Merkle proof. Keeping a 128-KiB store bound leaves format headroom
/// without permitting a source-envelope-sized allocation in this namespace.
pub const MAX_BLOB_NETWORK_CARRIER_BYTES: u64 = 128 * 1024;
/// Maximum authenticated peers with a durable carrier-fetch scheduling cursor.
pub const MAX_BLOB_CARRIER_FETCH_CURSOR_PEERS: usize = 256;
/// Fixed typed kind-2 ObjectID length (`kind || digest`).
pub const BLOB_CARRIER_OBJECT_ID_BYTES: usize = 33;
/// Exact pending carrier-prefix key length (`source transfer || typed ObjectID`).
pub const BLOB_CARRIER_PREFIX_KEY_BYTES: usize = 32 + BLOB_CARRIER_OBJECT_ID_BYTES;
/// Fixed carrier cursor length (`source transfer || typed ObjectID`).
pub const BLOB_CARRIER_FETCH_CURSOR_BYTES: usize = 32 + BLOB_CARRIER_OBJECT_ID_BYTES;
/// Default aggregate active and deletion-owned chunk-file reservation cap (512 MiB).
pub const DEFAULT_MAX_BLOB_DEPOT_BYTES: u64 = 512 * 1024 * 1024;
/// Default aggregate durable chunk-metadata row cap.
///
/// Active plaintext-digest or expected-record staging and deletion-owned chunk
/// rows consume this cap even when no file has become committed.
pub const DEFAULT_MAX_BLOB_DEPOT_CHUNKS: u64 = 100_000;
/// Default aggregate durable epoch-specific import-row cap.
///
/// Every active or deletion-manifest-owned variant consumes this cap.
pub const DEFAULT_MAX_BLOB_DEPOT_VARIANTS: u64 = 4_096;

/// Dedicated durable-admission limits for one mission-bound Blob depot.
///
/// `max_bytes` reserves the canonical chunk-file bytes, including each fixed
/// file header, for active and deletion-manifest-owned expected chunk records;
/// committed files are a subset. `max_chunks` counts active and
/// deletion-manifest-owned durable chunk rows, including digest/expected-record
/// staging with no committed file. `max_variants` counts every active or
/// deletion-manifest-owned variant, public or unpublished. Logical retirement
/// transfers these charges to deletion authority; only successful physical
/// finalization releases them for subsequent admission.
/// These limits intentionally do not bound unmarked, temporary, or hostile
/// untracked filesystem allocation, and reclamation does not provide live
/// retirement, retention expiry, pressure eviction, or finite-TTL semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlobDepotLimits {
    max_bytes: u64,
    max_chunks: u64,
    max_variants: u64,
}

impl BlobDepotLimits {
    /// Conservative selected-profile depot limits.
    pub const DEFAULT: Self = Self {
        max_bytes: DEFAULT_MAX_BLOB_DEPOT_BYTES,
        max_chunks: DEFAULT_MAX_BLOB_DEPOT_CHUNKS,
        max_variants: DEFAULT_MAX_BLOB_DEPOT_VARIANTS,
    };

    /// Constructs nonzero aggregate physical depot limits.
    pub const fn new(
        max_bytes: u64,
        max_chunks: u64,
        max_variants: u64,
    ) -> Result<Self, BlobStoreError> {
        if max_bytes == 0 || max_chunks == 0 || max_variants == 0 {
            return Err(BlobStoreError::InvalidDepotLimits);
        }
        Ok(Self {
            max_bytes,
            max_chunks,
            max_variants,
        })
    }

    /// Maximum bytes reserved by active plus deletion-owned expected records.
    pub const fn max_bytes(self) -> u64 {
        self.max_bytes
    }

    /// Maximum active plus deletion-owned chunk rows, including unfinished staging.
    pub const fn max_chunks(self) -> u64 {
        self.max_chunks
    }

    /// Maximum active plus deletion-owned variants, public or unpublished.
    pub const fn max_variants(self) -> u64 {
        self.max_variants
    }
}

impl Default for BlobDepotLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Blob-specific durable-schema, policy, and depot failures.
#[derive(Debug)]
pub enum BlobStoreError {
    InvalidDepotLimits,
    InvalidLifecycleLimits,
    InvalidMaintenanceBudget,
    InvalidOperationKey {
        length: usize,
    },
    InvalidPublication(&'static str),
    Verification(String),
    OperationConflict,
    NotFound,
    ExpiredOrRetired,
    PublisherRevoked(NodeId),
    KeyEpochStale {
        current: u64,
        received: u64,
    },
    KeyEpochNotActive {
        current: u64,
        received: u64,
    },
    ReservationChanged,
    ReadPlanChanged,
    PublicationLimitExceeded {
        current: usize,
        limit: usize,
    },
    CausalFrontierLimitExceeded {
        current: usize,
        limit: usize,
    },
    OperationLimitExceeded {
        current: u64,
        limit: u64,
    },
    OperationByteLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    DepotByteLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    DepotChunkLimitExceeded {
        current: u64,
        limit: u64,
    },
    DepotVariantLimitExceeded {
        current: u64,
        limit: u64,
    },
    LineageFenceCapacity {
        required_rows: u64,
        required_bytes: u64,
        max_rows: u64,
        max_bytes: u64,
    },
    ReplayFenceCapacity {
        required_rows: u64,
        required_bytes: u64,
        max_rows: u64,
        max_bytes: u64,
    },
    PublicationLifecycleCapacity {
        required_rows: u64,
        max_rows: u64,
    },
    NetworkBlobTooLarge {
        total_len: u64,
        chunk_count: u64,
        max_total_len: u64,
        max_chunks: u64,
    },
    NetworkSourceTooLarge {
        sealed_len: usize,
        limit: usize,
    },
    NetworkStagingRowLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    NetworkStagingByteLimitExceeded {
        current: u64,
        incoming: u64,
        limit: u64,
    },
    InvalidCarrierObjectId,
    InvalidCarrierRange(&'static str),
    PendingSourceMissing,
    PendingSourceConflict,
    CarrierPrefixConflict,
    CarrierCursorPeerLimitExceeded {
        requested: usize,
        limit: usize,
    },
    CarrierCursorInvariant(&'static str),
    PhysicalLineageConflict,
    SourceRepresentationConflict,
    PhysicalLineageMigrationRequired,
    #[doc(hidden)]
    LeaseCapacity,
    #[doc(hidden)]
    VariantDeleting,
    UnsupportedExperimentalBlobStreamSchema,
    UnsupportedLegacyProfile5ReceiptSchema,
    UnsupportedProfile5PackSchema,
    SchemaInvariant(&'static str),
    DepotIntegrity(&'static str),
    CompletionMismatch,
    Io(std::io::Error),
}

impl fmt::Display for BlobStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDepotLimits => formatter.write_str("Blob depot limits must be nonzero"),
            Self::InvalidLifecycleLimits => {
                formatter.write_str("Blob lifecycle limits must be nonzero")
            }
            Self::InvalidMaintenanceBudget => {
                formatter.write_str("Blob maintenance budget bounds must be nonzero")
            }
            Self::InvalidOperationKey { length } => write!(
                formatter,
                "Blob operation key length {length} is outside 1..={MAX_BLOB_OPERATION_KEY_BYTES}"
            ),
            Self::InvalidPublication(reason) => {
                write!(formatter, "invalid Blob publication: {reason}")
            }
            Self::Verification(reason) => write!(formatter, "Blob verification failed: {reason}"),
            Self::OperationConflict => {
                formatter.write_str("Blob operation key is bound to another intent")
            }
            Self::NotFound => formatter.write_str("Blob publication was not found"),
            Self::ExpiredOrRetired => formatter.write_str("Blob publication is expired or retired"),
            Self::PublisherRevoked(publisher) => {
                write!(formatter, "Blob publisher {publisher:?} is revoked")
            }
            Self::KeyEpochStale { current, received } => write!(
                formatter,
                "Blob key epoch {received} is stale; current epoch is {current}"
            ),
            Self::KeyEpochNotActive { current, received } => write!(
                formatter,
                "Blob key epoch {received} is not active; current epoch is {current}"
            ),
            Self::ReservationChanged => {
                formatter.write_str("Blob reservation changed before commit")
            }
            Self::ReadPlanChanged => formatter.write_str("Blob read plan changed before use"),
            Self::UnsupportedExperimentalBlobStreamSchema => formatter.write_str(
                "unsupported experimental Blob stream schema contains durable authority; reset the development depot or reimport Blob data",
            ),
            Self::UnsupportedLegacyProfile5ReceiptSchema => formatter.write_str(
                "unsupported legacy Profile-5 receipt schema; reset the development depot or reimport Blob data",
            ),
            Self::UnsupportedProfile5PackSchema => formatter.write_str(
                "unsupported Profile-5 pack schema; reset the development depot or reimport Blob data",
            ),
            Self::PublicationLimitExceeded { current, limit } => write!(
                formatter,
                "Blob publication set has {current} rows at its {limit}-row limit"
            ),
            Self::CausalFrontierLimitExceeded { current, limit } => write!(
                formatter,
                "Blob causal frontier has {current} publishers at its {limit}-publisher limit"
            ),
            Self::OperationLimitExceeded { current, limit } => write!(
                formatter,
                "Blob operation ledger has {current} rows at its {limit}-row limit"
            ),
            Self::OperationByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "Blob operation ledger has {current} bytes and cannot admit {incoming} bytes under limit {limit}"
            ),
            Self::DepotByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "Blob depot has {current} bytes and cannot admit {incoming} bytes under limit {limit}"
            ),
            Self::DepotChunkLimitExceeded { current, limit } => write!(
                formatter,
                "Blob depot has {current} durable chunk rows at its {limit}-row limit"
            ),
            Self::DepotVariantLimitExceeded { current, limit } => write!(
                formatter,
                "Blob depot has {current} durable import rows at its {limit}-row limit"
            ),
            Self::LineageFenceCapacity {
                required_rows,
                required_bytes,
                max_rows,
                max_bytes,
            } => write!(
                formatter,
                "Blob lineage-fence authority requires {required_rows} rows / {required_bytes} bytes, above configured {max_rows} rows / {max_bytes} bytes"
            ),
            Self::ReplayFenceCapacity {
                required_rows,
                required_bytes,
                max_rows,
                max_bytes,
            } => write!(
                formatter,
                "Blob replay-fence authority requires {required_rows} rows / {required_bytes} bytes, above configured {max_rows} rows / {max_bytes} bytes"
            ),
            Self::PublicationLifecycleCapacity {
                required_rows,
                max_rows,
            } => write!(
                formatter,
                "Blob publication-lifecycle authority requires {required_rows} rows, above configured {max_rows} rows"
            ),
            Self::NetworkBlobTooLarge {
                total_len,
                chunk_count,
                max_total_len,
                max_chunks,
            } => write!(
                formatter,
                "network Blob has {total_len} bytes/{chunk_count} chunks; limits are {max_total_len} bytes/{max_chunks} chunks"
            ),
            Self::NetworkSourceTooLarge { sealed_len, limit } => write!(
                formatter,
                "network Blob source has {sealed_len} sealed bytes; limit is {limit}"
            ),
            Self::NetworkStagingRowLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "Blob network staging has {current} rows and cannot admit {incoming} rows under limit {limit}"
            ),
            Self::NetworkStagingByteLimitExceeded {
                current,
                incoming,
                limit,
            } => write!(
                formatter,
                "Blob network staging has {current} bytes and cannot admit {incoming} bytes under limit {limit}"
            ),
            Self::InvalidCarrierObjectId => {
                formatter.write_str("Blob carrier ObjectID is not an exact typed kind-2 identity")
            }
            Self::InvalidCarrierRange(reason) => {
                write!(formatter, "invalid Blob carrier range: {reason}")
            }
            Self::PendingSourceMissing => {
                formatter.write_str("Blob carrier has no complete verified pending source")
            }
            Self::PendingSourceConflict => {
                formatter.write_str("pending Blob source conflicts with durable staging")
            }
            Self::CarrierPrefixConflict => {
                formatter.write_str("Blob carrier prefix conflicts with durable staging")
            }
            Self::CarrierCursorPeerLimitExceeded { requested, limit } => write!(
                formatter,
                "Blob carrier cursor peer count {requested} exceeds limit {limit}"
            ),
            Self::CarrierCursorInvariant(reason) => {
                write!(formatter, "durable Blob carrier cursor invariant failed: {reason}")
            }
            Self::PhysicalLineageConflict => formatter.write_str(
                "Blob depot variant is bound to different same-epoch physical key lineage; publish at a new epoch",
            ),
            Self::SourceRepresentationConflict => formatter
                .write_str("Blob source representation conflicts with permanent replay authority"),
            Self::PhysicalLineageMigrationRequired => formatter.write_str(
                "legacy Blob depot staging has no unambiguous physical lineage; publish at a new epoch",
            ),
            Self::LeaseCapacity => {
                formatter.write_str("bounded Blob operation lease capacity is exhausted")
            }
            Self::VariantDeleting => formatter.write_str(
                "Blob variant is being reclaimed; retry after reclamation completes",
            ),
            Self::SchemaInvariant(reason) => {
                write!(formatter, "durable Blob schema invariant failed: {reason}")
            }
            Self::DepotIntegrity(reason) => {
                write!(formatter, "Blob depot integrity failed: {reason}")
            }
            Self::CompletionMismatch => {
                formatter.write_str("Blob depot completion does not match the verified publication")
            }
            Self::Io(error) => write!(formatter, "Blob depot I/O failed: {error}"),
        }
    }
}

impl Error for BlobStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for BlobStoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

fn blob_error(error: BlobStoreError) -> StoreError {
    StoreError::Blob(error)
}

fn blob_preflight_decode_error(error: StoreError, reason: &'static str) -> StoreError {
    match error {
        StoreError::SemanticInvariant(_) => blob_error(BlobStoreError::SchemaInvariant(reason)),
        error => error,
    }
}

/// Exact SHA-256 identity of one stable source-sealed Blob manifest envelope.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobTransferId([u8; 32]);

impl BlobTransferId {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Exact stable kind-2 ObjectID accepted by Blob carrier staging.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobCarrierObjectId([u8; BLOB_CARRIER_OBJECT_ID_BYTES]);

impl BlobCarrierObjectId {
    /// Validates the closed typed-object registry tag before constructing an ID.
    pub const fn new(bytes: [u8; BLOB_CARRIER_OBJECT_ID_BYTES]) -> Result<Self, BlobStoreError> {
        if bytes[0] != 2 {
            return Err(BlobStoreError::InvalidCarrierObjectId);
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; BLOB_CARRIER_OBJECT_ID_BYTES] {
        &self.0
    }
}

/// Durable lexicographic carrier-fetch position for one authenticated peer.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobCarrierFetchCursor {
    source: BlobTransferId,
    object: BlobCarrierObjectId,
}

impl BlobCarrierFetchCursor {
    pub const fn new(source: BlobTransferId, object: BlobCarrierObjectId) -> Self {
        Self { source, object }
    }

    pub const fn source(&self) -> BlobTransferId {
        self.source
    }

    pub const fn object(&self) -> BlobCarrierObjectId {
        self.object
    }

    fn encode(self) -> [u8; BLOB_CARRIER_FETCH_CURSOR_BYTES] {
        let mut encoded = [0u8; BLOB_CARRIER_FETCH_CURSOR_BYTES];
        encoded[..32].copy_from_slice(self.source.as_bytes());
        encoded[32..].copy_from_slice(self.object.as_bytes());
        encoded
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let bytes: [u8; BLOB_CARRIER_FETCH_CURSOR_BYTES] = bytes.try_into().map_err(|_| {
            blob_error(BlobStoreError::CarrierCursorInvariant(
                "carrier cursor value has invalid length",
            ))
        })?;
        let source = BlobTransferId::new(bytes[..32].try_into().map_err(|_| {
            blob_error(BlobStoreError::CarrierCursorInvariant(
                "carrier cursor source has invalid length",
            ))
        })?);
        let object = BlobCarrierObjectId::new(bytes[32..].try_into().map_err(|_| {
            blob_error(BlobStoreError::CarrierCursorInvariant(
                "carrier cursor ObjectID has invalid length",
            ))
        })?)
        .map_err(blob_error)?;
        Ok(Self { source, object })
    }
}

/// Durable status of one peer-neutral contiguous carrier prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlobCarrierPrefixStatus {
    source: BlobTransferId,
    object: BlobCarrierObjectId,
    total_len: u64,
    prefix_len: u64,
}

impl BlobCarrierPrefixStatus {
    pub const fn source(&self) -> BlobTransferId {
        self.source
    }

    pub const fn object(&self) -> BlobCarrierObjectId {
        self.object
    }

    pub const fn total_len(&self) -> u64 {
        self.total_len
    }

    pub const fn prefix_len(&self) -> u64 {
        self.prefix_len
    }

    pub const fn complete(&self) -> bool {
        self.prefix_len == self.total_len
    }

    /// Exact next missing range, capped at the selected 16-KiB append bound.
    pub fn exact_complement(&self) -> Option<std::ops::Range<u64>> {
        if self.complete() {
            return None;
        }
        let remaining = self.total_len.checked_sub(self.prefix_len)?;
        let bound = u64::try_from(MAX_BLOB_NETWORK_RANGE_BYTES).ok()?;
        let end = self.prefix_len.checked_add(remaining.min(bound))?;
        Some(self.prefix_len..end)
    }
}

/// Outcome of one idempotent contiguous-prefix append.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobCarrierAppendOutcome {
    Appended(BlobCarrierPrefixStatus),
    Duplicate(BlobCarrierPrefixStatus),
}

/// One exact canonical carrier claim retained with a verified pending source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingBlobCarrier {
    pub object: BlobCarrierObjectId,
    pub total_len: u64,
    pub index: u64,
}

/// Bounded durable projection of one content-verified, not-yet-published source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingBlobSource {
    pub transfer_id: BlobTransferId,
    pub semantic_id: BlobSemanticId,
    pub blob_id: BlobId,
    pub variant_id: BlobVariantId,
    pub manifest_digest: [u8; 32],
    pub route_lineage: [u8; 32],
    pub physical_lineage: [u8; 32],
    pub header: EnvelopeHeader,
    pub sealed: Vec<u8>,
    pub carriers: Vec<PendingBlobCarrier>,
}

/// Exact outcome of settling a finite pending source after a contact boundary
/// observes that its lifetime is no longer transferable.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingBlobLifetimeTransition {
    Missing,
    Indeterminate,
    ExpiredRetired,
}

/// Durable peer-neutral progress for one authenticated pending Blob source.
///
/// This store-layer value retains the existing authenticated source projection
/// so its caller can validate it against process-live capabilities. The selected
/// application projection must redact its route/physical lineages and publisher.
/// Byte counters describe canonical encrypted carriers, not plaintext bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingBlobTransferProgress {
    pub source: BlobSourceProjection,
    pub total_carriers: u64,
    pub durable_carriers: u64,
    pub total_carrier_bytes: u64,
    pub durable_carrier_bytes: u64,
}

/// One internally consistent audited Blob storage and pending-transfer snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobTransferStatusSnapshot {
    pub stats: BlobStoreStats,
    pub pending: Vec<PendingBlobTransferProgress>,
}

/// Outcome of atomically staging one exact source and complete manifest plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobSourceStageOutcome {
    Inserted,
    Duplicate,
}

/// Result of verifying and installing a complete carrier prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobCarrierCommitOutcome {
    Committed,
    Duplicate,
}

/// State-neutral authenticated source claim shared by pending and completed rows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobSourceProjection {
    pub transfer_id: BlobTransferId,
    pub semantic_id: BlobSemanticId,
    pub publisher: NodeId,
    pub topic: Topic,
    pub scope: Scope,
    pub epoch: u64,
    pub sealed_len: u64,
    pub route_lineage: [u8; 32],
    pub physical_lineage: [u8; 32],
    pub manifest_digest: [u8; 32],
    pub blob_id: BlobId,
    pub total_len: u64,
    pub chunk_size: u32,
    pub chunk_count: u64,
    /// Digest of exact durable authenticated metadata plus the sealed length.
    pub metadata_fingerprint: [u8; 32],
}

impl BlobSourceProjection {
    /// Re-derives a durable projection from one exact content-verified source.
    /// Finite retained sources must use the Store-side validator so their
    /// private age and provenance participate in this same fingerprint.
    pub fn matches_verified(
        &self,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
    ) -> Result<bool, StoreError> {
        blob.verify_exact_sealed(sealed)
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        let sealed_len =
            u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        Ok(self == &verified_blob_source_projection(blob, sealed_len, BlobLifetime::Durable)?)
    }
}

/// Durable lifecycle state wrapped around a state-neutral source projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobSourceRetention {
    Pending,
    Completed { acceptance_marker: u64 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedBlobSource {
    pub source: BlobSourceProjection,
    pub retention: BlobSourceRetention,
}

/// Source-authenticated semantic identity of one signed Blob publication.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobSemanticId([u8; 32]);

impl BlobSemanticId {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Physical encrypted-content partition for one Blob content group and epoch.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobVariantId([u8; 32]);

impl BlobVariantId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the exact physical partition for authenticated content metadata.
    pub fn for_content(blob_id: BlobId, content_group: &[u8; 32], epoch: u64) -> Self {
        let mut digest = Sha256::new();
        digest.update(BLOB_VARIANT_DOMAIN);
        digest.update(blob_id.as_bytes());
        digest.update(content_group);
        digest.update(epoch.to_be_bytes());
        Self::from_bytes(digest.finalize().into())
    }
}

/// Derives publication identities from a signed semantic publication binding
/// and the independently authenticated canonical physical pack it references.
pub(crate) fn profile5_publication_identities(
    publication: &VerifiedBlobStreamPublication,
    pack: &pack_lifecycle::BlobPackVariant,
) -> Result<(BlobTransferId, BlobSemanticId, BlobVariantId, Vec<u8>), StoreError> {
    if publication.publication().physical_lineage() != pack.physical_lineage() {
        return Err(blob_error(BlobStoreError::CompletionMismatch));
    }
    profile5_publication_source_identities(
        publication,
        pack.open(),
        pack.authenticated_open(),
        pack.commitment(),
        pack.authenticated_commitment(),
    )
}

fn profile5_publication_source_identities(
    publication: &VerifiedBlobStreamPublication,
    physical_open: &aster_mesh::BlobStreamOpen,
    authenticated_open: &[u8],
    commitment: &aster_mesh::BlobStreamFinalCommitment,
    authenticated_commitment: &[u8],
) -> Result<(BlobTransferId, BlobSemanticId, BlobVariantId, Vec<u8>), StoreError> {
    let semantic = publication.publication();
    let open = semantic.open();
    if semantic.blob_id() != commitment.blob_id()
        || open.total_len() != physical_open.total_len()
        || open.content_epoch() != physical_open.content_epoch()
        || open.metadata() != physical_open.metadata()
        || open.content_group() != physical_open.content_group()
        || commitment.open_digest() != &physical_open.digest()
        || commitment.stream_id() != physical_open.stream_id()
        || commitment.total_len() != physical_open.total_len()
        || commitment.content_epoch() != physical_open.content_epoch()
        || commitment.ttl_ms() != physical_open.ttl_ms()
    {
        return Err(blob_error(BlobStoreError::CompletionMismatch));
    }
    let source = pack_lifecycle::profile5_publication_source_record(
        publication.authenticated_bytes(),
        authenticated_open,
        authenticated_commitment,
    )?;
    Ok((
        BlobTransferId::new(Sha256::digest(&source).into()),
        BlobSemanticId::new(Sha256::digest(publication.authenticated_bytes()).into()),
        BlobVariantId::for_content(
            semantic.blob_id(),
            &open.content_group(),
            open.content_epoch(),
        ),
        source,
    ))
}

fn profile5_publication_session_identities(
    publication: &VerifiedBlobStreamPublication,
    pack: &Profile5PackReadSession,
) -> Result<(BlobTransferId, BlobSemanticId, BlobVariantId, Vec<u8>), StoreError> {
    if publication.publication().physical_lineage() != pack.physical_lineage() {
        return Err(blob_error(BlobStoreError::CompletionMismatch));
    }
    profile5_publication_source_identities(
        publication,
        pack.open(),
        pack.authenticated_open(),
        pack.commitment(),
        pack.authenticated_commitment(),
    )
}

pub(crate) fn blob_variant_id(
    blob_id: BlobId,
    content_group: &[u8; 32],
    epoch: u64,
) -> BlobVariantId {
    BlobVariantId::for_content(blob_id, content_group, epoch)
}

/// Bounded application idempotency key for one local Blob publication.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobOperationKey(Vec<u8>);

impl BlobOperationKey {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, StoreError> {
        let bytes = bytes.into();
        if bytes.is_empty() || bytes.len() > MAX_BLOB_OPERATION_KEY_BYTES {
            return Err(blob_error(BlobStoreError::InvalidOperationKey {
                length: bytes.len(),
            }));
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Exact publisher-qualified owner of one application Blob operation.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobOperationOwner {
    pub publisher: NodeId,
    pub operation: BlobOperationKey,
}

impl BlobOperationOwner {
    pub const fn new(publisher: NodeId, operation: BlobOperationKey) -> Self {
        Self {
            publisher,
            operation,
        }
    }
}

fn blob_operation_owner_key(owner: &BlobOperationOwner) -> Result<Vec<u8>, StoreError> {
    let operation_len = u16::try_from(owner.operation.as_bytes().len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidOperationKey {
            length: owner.operation.as_bytes().len(),
        })
    })?;
    let mut key = Vec::with_capacity(
        BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES + owner.operation.as_bytes().len(),
    );
    key.push(BLOB_OPERATION_OWNER_KEY_VERSION);
    key.extend_from_slice(&32u16.to_be_bytes());
    key.extend_from_slice(&owner.publisher);
    key.extend_from_slice(&operation_len.to_be_bytes());
    key.extend_from_slice(owner.operation.as_bytes());
    Ok(key)
}

fn decode_blob_operation_owner_key(key: &[u8]) -> Result<BlobOperationOwner, StoreError> {
    if key.len() < BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES
        || key.len() > MAX_BLOB_OPERATION_STORAGE_KEY_BYTES
        || key[0] != BLOB_OPERATION_OWNER_KEY_VERSION
        || u16::from_be_bytes(key[1..3].try_into().expect("publisher length bytes")) != 32
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation owner key is not canonical",
        )));
    }
    let publisher: NodeId = key[3..35].try_into().map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation owner publisher is invalid",
        ))
    })?;
    let operation_len = usize::from(u16::from_be_bytes(
        key[35..37].try_into().expect("operation length bytes"),
    ));
    if key.len() != BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES + operation_len {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation owner length is not canonical",
        )));
    }
    let operation = BlobOperationKey::new(key[BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES..].to_vec())?;
    let owner = BlobOperationOwner::new(publisher, operation);
    if blob_operation_owner_key(&owner)? != key {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation owner key does not round-trip canonically",
        )));
    }
    Ok(owner)
}

pub(crate) fn validate_blob_operation_storage_key(key: &[u8]) -> Result<(), StoreError> {
    if decode_blob_operation_owner_key(key).is_ok() {
        return Ok(());
    }
    BlobOperationKey::new(key.to_vec()).map(|_| ())
}

fn blob_operation_owner_for_request(request: &BlobOperationRequest<'_>) -> BlobOperationOwner {
    BlobOperationOwner::new(request.intent.publisher(), request.operation.clone())
}

fn cache_blob_operation_publication_key(
    store: &Store,
    owner_key: &[u8],
    owner: &BlobOperationOwner,
) {
    let publication_id =
        local_blob_publication_stream_id(owner.publisher, owner.operation.as_bytes());
    let mut cache = store
        .blob_operation_publication_keys
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(keys) = cache.as_mut() else {
        return;
    };
    if keys
        .get(publication_id.as_bytes())
        .is_some_and(|existing| existing != owner_key)
        || (keys.len() >= MAX_BLOB_OPERATIONS as usize
            && !keys.contains_key(publication_id.as_bytes()))
    {
        *cache = None;
        return;
    }
    keys.insert(*publication_id.as_bytes(), owner_key.to_vec());
}

fn local_import_staging_target(operation: &BlobOperationKey) -> Result<BlobTransferId, StoreError> {
    let mut digest = Sha256::new();
    digest.update(BLOB_LOCAL_IMPORT_LEASE_DOMAIN);
    digest.update(
        u64::try_from(operation.as_bytes().len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
            .to_be_bytes(),
    );
    digest.update(operation.as_bytes());
    Ok(BlobTransferId::new(digest.finalize().into()))
}

/// Canonical epoch-independent public request identity for Blob publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobPublicationIntent {
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    priority: Priority,
    blob_id: BlobId,
    ttl_ms: Option<u64>,
    digest: [u8; 32],
}

impl BlobPublicationIntent {
    pub fn new(
        publisher: NodeId,
        topic: Topic,
        scope: Scope,
        priority: Priority,
        blob_id: BlobId,
    ) -> Result<Self, StoreError> {
        Self::new_with_ttl(publisher, topic, scope, priority, blob_id, None)
    }

    #[doc(hidden)]
    pub fn new_with_ttl(
        publisher: NodeId,
        topic: Topic,
        scope: Scope,
        priority: Priority,
        blob_id: BlobId,
        ttl_ms: Option<u64>,
    ) -> Result<Self, StoreError> {
        if ttl_ms == Some(0) {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "finite Blob TTL must be positive",
            )));
        }
        let mut intent = Self {
            publisher,
            topic,
            scope,
            priority,
            blob_id,
            ttl_ms,
            digest: [0; 32],
        };
        intent.digest = blob_publication_intent_digest(&intent)?;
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

    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    #[cfg(test)]
    pub(crate) const fn ttl_ms(&self) -> Option<u64> {
        self.ttl_ms
    }

    fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// Exact borrowed inputs for one idempotent Blob publication operation.
pub struct BlobOperationRequest<'a> {
    operation: &'a BlobOperationKey,
    intent: &'a BlobPublicationIntent,
}

impl<'a> BlobOperationRequest<'a> {
    pub const fn new(operation: &'a BlobOperationKey, intent: &'a BlobPublicationIntent) -> Self {
        Self { operation, intent }
    }

    pub const fn operation(&self) -> &BlobOperationKey {
        self.operation
    }

    pub const fn intent(&self) -> &BlobPublicationIntent {
        self.intent
    }
}

// The active retry already owns sealed source bytes; boxing it would add a
// second allocation to every successful idempotency lookup.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BlobOperationRetry {
    Missing,
    Active(StoredBlob),
    Retired(lifecycle::RetirementReason),
}

/// Optimistic Blob publication reservation over shared causal ledgers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobReservation {
    control_policy: ControlPolicySnapshot,
    publisher: NodeId,
    topic: Topic,
    scope: Scope,
    ttl_ms: Option<u64>,
    local_initial_sample: Option<aster_mesh::CustodySample>,
    previous_counter: u64,
    counter: u64,
    context: VersionVector,
    /// True when the counter was durably and exclusively allocated before
    /// publication (Profile-5 stream open). Such a reservation may be
    /// accepted after later counters without rolling publisher high-water
    /// backward.
    durable_counter: bool,
}

struct BlobReservationInputs<'a> {
    publisher: NodeId,
    topic: &'a Topic,
    scope: &'a Scope,
    ttl_ms: Option<u64>,
    local_initial_sample: Option<aster_mesh::CustodySample>,
}

impl BlobReservation {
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

    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    pub const fn ttl_ms(&self) -> Option<u64> {
        self.ttl_ms
    }

    pub const fn initial_custody(&self) -> Option<aster_mesh::CustodySample> {
        self.local_initial_sample
    }

    /// Builds the exact selected Blob manifest-envelope header.
    pub fn header(
        &self,
        priority: Priority,
        route: BlobRouteCommitment,
        manifest_len: u64,
        key_epoch: u64,
    ) -> Result<EnvelopeHeader, StoreError> {
        let header = EnvelopeHeader {
            class: SemanticDataClass::Blob,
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
            logical_key: route.blob_id().as_bytes().to_vec(),
            blob_route: Some(route),
            ttl_ms: self.ttl_ms,
            content_len: manifest_len,
            tombstone: false,
            key_epoch,
        };
        validate_blob_header(&header)?;
        Ok(header)
    }
}

/// One source-authenticated Blob publication and its exact retained envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredBlob {
    pub transfer_id: BlobTransferId,
    pub semantic_id: BlobSemanticId,
    pub blob_id: BlobId,
    pub variant_id: BlobVariantId,
    pub manifest_digest: [u8; 32],
    /// Opaque exact source-route lineage; absent only for legacy metadata-v1.
    pub route_lineage: Option<[u8; 32]>,
    /// Opaque exact physical content lineage; absent only for legacy metadata-v1.
    pub physical_lineage: Option<[u8; 32]>,
    pub header: EnvelopeHeader,
    pub sealed: Vec<u8>,
    pub acceptance_marker: u64,
}

/// Result of one atomic idempotent Blob publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlobOnceOutcome {
    Inserted { blob: StoredBlob },
    BoundExisting { blob: StoredBlob },
    Existing { blob: StoredBlob },
}

impl BlobOnceOutcome {
    pub const fn blob(&self) -> &StoredBlob {
        match self {
            Self::Inserted { blob } | Self::BoundExisting { blob } | Self::Existing { blob } => {
                blob
            }
        }
    }

    pub const fn inserted(&self) -> bool {
        matches!(self, Self::Inserted { .. })
    }
}

/// Structural current-policy disposition in a bounded Blob read plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobPublicationDisposition {
    Current,
    Alternate,
}

/// One projection-only retained publication in an exact read plan.
///
/// Sealed source bytes are deliberately absent. Alternates can be matched to
/// startup-authenticated claims without allocating their envelopes; only the
/// uniquely selected current candidate is exact-loaded for plaintext use.
/// A live page therefore relies on its startup-authenticated alternate claim
/// plus this Store's exclusive-writer immutability and does not rehash every
/// inactive alternate envelope on every page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobReadCandidate {
    projection: BlobSourceProjection,
    acceptance_marker: u64,
    disposition: Option<BlobPublicationDisposition>,
}

impl BlobReadCandidate {
    pub const fn projection(&self) -> &BlobSourceProjection {
        &self.projection
    }

    pub const fn acceptance_marker(&self) -> u64 {
        self.acceptance_marker
    }

    pub const fn disposition(&self) -> Option<BlobPublicationDisposition> {
        self.disposition
    }
}

/// Exact bounded publication set for one immutable Blob under settled policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobReadPlan {
    control_policy: ControlPolicySnapshot,
    topic: Topic,
    scope: Scope,
    blob_id: BlobId,
    candidates: Vec<BlobReadCandidate>,
}

impl BlobReadPlan {
    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control_policy
    }

    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    pub fn candidates(&self) -> &[BlobReadCandidate] {
        &self.candidates
    }

    pub fn current(&self) -> Option<&BlobReadCandidate> {
        self.candidates
            .iter()
            .find(|candidate| candidate.disposition == Some(BlobPublicationDisposition::Current))
    }
}

/// Consistent redb and physical-depot counts for the Blob namespace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlobStoreStats {
    pub publications: u64,
    pub acceptance_markers: u64,
    pub total_sealed_bytes: u64,
    pub last_acceptance_marker: u64,
    pub operations: u64,
    pub operation_bytes: u64,
    pub variants: u64,
    pub finalized_variants: u64,
    pub committed_chunks: u64,
    pub committed_file_bytes: u64,
    /// Exact final file bytes reserved by durable expected chunk records.
    pub reserved_file_bytes: u64,
    pub pending_sources: u64,
    pub carrier_prefixes: u64,
    pub network_staging_bytes: u64,
    pub carrier_fetch_cursors: u64,
    pub lineage_fences: u64,
    pub lineage_fence_bytes: u64,
    pub replay_fences: u64,
    pub replay_fence_bytes: u64,
    pub publication_lifecycle_rows: u64,
    pub variant_references: u64,
}

/// Sanitized durable failure class for background Blob reclamation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BlobGcFailureCategory {
    VariantDirectoryAccess,
    ChunkUnlink,
    ChunkDirectorySync,
    VariantDirectoryRemove,
    DepotDirectorySync,
}

/// Turn-relative state of the earliest durable Blob reclamation retry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum BlobGcRetryState {
    #[default]
    Idle,
    Ready,
    Deferred,
}

/// Audited, path-free local Blob reclamation and lifecycle-capacity status.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlobGcStatus {
    /// Retained file charge of pending manifests through finalization. This can
    /// include files whose physical unlink has already completed durably.
    pub deletion_pending_files: u64,
    /// Retained committed-byte charge through manifest finalization. This can
    /// include bytes for files whose physical unlink has already completed.
    pub deletion_pending_bytes: u64,
    pub retry_attempts: u64,
    pub oldest_pending_age_ms: Option<u64>,
    pub oldest_pending_age_is_lower_bound: bool,
    /// Number of bounded retained publication records awaiting conservative
    /// expiry. This aggregate carries no source, identity, path, or key data.
    pub retained_publication_records: u64,
    /// Number of bounded retained operation records awaiting conservative
    /// expiry. This aggregate carries no source, identity, path, or key data.
    pub retained_operation_records: u64,
    /// Greatest conservative lower-bound age among retained lifecycle rows.
    pub oldest_retirement_age_ms: Option<u64>,
    /// Whether `oldest_retirement_age_ms` is only a lower bound because the
    /// current custody clock cannot extend one or more retained records.
    pub oldest_retirement_age_is_lower_bound: bool,
    pub maintenance_turn: u64,
    pub next_retry_turn: Option<u64>,
    pub retry_state: BlobGcRetryState,
    pub last_failure: Option<BlobGcFailureCategory>,
    pub lineage_fence_rows: u64,
    pub lineage_fence_bytes: u64,
    pub lineage_fence_row_cap: u64,
    pub lineage_fence_byte_cap: u64,
    pub replay_fence_rows: u64,
    pub replay_fence_bytes: u64,
    pub replay_fence_row_cap: u64,
    pub replay_fence_byte_cap: u64,
    pub publication_lifecycle_rows: u64,
    pub publication_lifecycle_row_cap: u64,
}

/// Result of one cursor-neutral, bounded capacity-reclamation attempt.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlobCapacityGcProgress {
    pub rows_examined: u64,
    pub files_examined: u64,
    pub bytes_examined: u64,
    pub manifests_admitted: u64,
    pub manifests_finalized: u64,
}

/// Internal resource partition selected for one admission-recovery pass.
///
/// This is implementation plumbing between the selected node and its local
/// store. It is not a wire, CLI, or application-facing policy surface.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobCapacityGcTarget {
    Depot,
    Operation,
    PublicationLifecycle,
}

struct BlobCapacityPhysicalUnitProgress {
    rows_examined: u64,
    files_examined: u64,
    bytes_examined: u64,
    finalized: bool,
    failed: bool,
    next_position: Option<Vec<u8>>,
}

#[derive(Clone, Copy)]
enum BlobCapacityPhysicalSelection {
    Global,
    Exact(BlobVariantId),
}

enum BlobCapacityPhysicalStep {
    Unit(BlobCapacityPhysicalUnitProgress),
    Continue {
        rows_examined: u64,
        bytes_examined: u64,
        next_position: Option<Vec<u8>>,
    },
    Exhausted {
        rows_examined: u64,
        bytes_examined: u64,
    },
    Blocked {
        rows_examined: u64,
        bytes_examined: u64,
    },
}

enum BlobCapacityAdmissionStep {
    Admitted {
        rows_examined: u64,
        bytes_examined: u64,
        next_position: Vec<u8>,
    },
    Continue {
        rows_examined: u64,
        bytes_examined: u64,
        next_position: Vec<u8>,
    },
    Exhausted {
        rows_examined: u64,
        bytes_examined: u64,
    },
    Blocked {
        rows_examined: u64,
        bytes_examined: u64,
    },
}

const BLOB_CAPACITY_ADMISSION_PAGE_ROWS: u64 = 16;
const BLOB_CAPACITY_ADMISSION_PAGE_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BlobMetadata {
    transfer_id: BlobTransferId,
    semantic_id: BlobSemanticId,
    blob_id: BlobId,
    variant_id: BlobVariantId,
    manifest_digest: [u8; 32],
    route_lineage: Option<[u8; 32]>,
    physical_lineage: Option<[u8; 32]>,
    lifetime: BlobLifetime,
    header: EnvelopeHeader,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BlobFiniteProvenance {
    Local,
    NetworkV1 {
        semantic_version: u16,
        profile_id: u16,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BlobLifetime {
    Durable,
    Finite {
        ttl_ms: u64,
        age: custody::LowerBoundAgeCheckpoint,
        provenance: BlobFiniteProvenance,
    },
}

impl BlobLifetime {
    const fn ttl_ms(self) -> Option<u64> {
        match self {
            Self::Durable => None,
            Self::Finite { ttl_ms, .. } => Some(ttl_ms),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BlobContactEligibility {
    AllVisible,
    DurableOnly,
    CustodyV1,
}

impl BlobContactEligibility {
    const fn admits(self, lifetime: BlobLifetime) -> bool {
        match (self, lifetime) {
            (Self::AllVisible, _)
            | (Self::DurableOnly | Self::CustodyV1, BlobLifetime::Durable) => true,
            (Self::DurableOnly, BlobLifetime::Finite { .. }) => false,
            (
                Self::CustodyV1,
                BlobLifetime::Finite {
                    provenance: BlobFiniteProvenance::Local,
                    ..
                },
            ) => true,
            (
                Self::CustodyV1,
                BlobLifetime::Finite {
                    provenance:
                        BlobFiniteProvenance::NetworkV1 {
                            semantic_version: 8,
                            profile_id,
                        },
                    ..
                },
            ) => profile_id == RETAINED_BLOB_CUSTODY_PROFILE_ID,
            (
                Self::CustodyV1,
                BlobLifetime::Finite {
                    provenance:
                        BlobFiniteProvenance::NetworkV1 {
                            semantic_version: 9,
                            profile_id: 5,
                        },
                    ..
                },
            ) => true,
            (Self::CustodyV1, BlobLifetime::Finite { .. }) => false,
        }
    }
}

/// Private projection of the exact capability fields needed by the
/// store transaction. Production construction consumes the opaque verified
/// capability so decoded claim fields can never authorize network provenance.
struct VerifiedFiniteBlobAdmission {
    source_transfer_id: [u8; 32],
    source_len: u64,
    publication_id: [u8; 32],
    blob_id: BlobId,
    priority: Priority,
    ttl_ms: u64,
    forwarding_age_ms: u64,
    receiver_sample: aster_mesh::CustodySample,
    provenance: BlobFiniteProvenance,
}

#[derive(Clone, Copy)]
struct BlobNetworkSourceLimits {
    total_len: u64,
    source_len: usize,
    chunks: u64,
}

const LEGACY_BLOB_NETWORK_SOURCE_LIMITS: BlobNetworkSourceLimits = BlobNetworkSourceLimits {
    total_len: MAX_NETWORK_BLOB_BYTES,
    source_len: MAX_BLOB_NETWORK_SOURCE_BYTES,
    chunks: MAX_NETWORK_BLOB_CHUNKS,
};
const PROFILE5_BLOB_NETWORK_SOURCE_LIMITS: BlobNetworkSourceLimits = BlobNetworkSourceLimits {
    total_len: MAX_PROFILE5_NETWORK_BLOB_BYTES,
    source_len: MAX_PROFILE5_BLOB_NETWORK_SOURCE_BYTES,
    chunks: MAX_PROFILE5_NETWORK_BLOB_CHUNKS,
};

#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub type BlobFiniteLifetimeEvidence = (u64, u64, Option<aster_mesh::CustodySample>, u64, bool);

/// Opaque one-use authorization to construct one finite Blob custody claim.
///
/// The Store creates this only after transactionally re-reading the exact
/// retained source and durably checkpointing its lower-bound age. It is not
/// cloneable and exposes no constructor from caller-selected age or identity.
#[doc(hidden)]
#[derive(Debug)]
pub struct VerifiedBlobCustodySend {
    context: BlobCustodySendContextFields,
    source_transfer_id: BlobCustodyTransferId,
    source_len: u64,
    publication_id: [u8; 32],
    blob_id: BlobId,
    priority: Priority,
    ttl_ms: u64,
    prior_cumulative_age_ms: u64,
    sender_sample: aster_mesh::CustodySample,
    authenticated_age_ms: u64,
    projection: BlobSourceProjection,
    retention: BlobSourceRetention,
}

/// One-use semantic-v9/profile-5 finite send authorization.
#[doc(hidden)]
#[derive(Debug)]
pub struct VerifiedBlobCustodySendV2 {
    authority: AuthenticatedBlobCustodySendContextV2,
    inner: VerifiedBlobCustodySend,
}

#[derive(Debug, Eq, PartialEq)]
struct BlobCustodySendContextFields {
    semantic_version: u16,
    profile_id: u16,
    session_transcript: [u8; 32],
    exchange_id: u64,
    direction: BlobCustodyDirectionV1,
    finalization_charge_ms: u64,
}

impl From<AuthenticatedBlobCustodySendContextV1> for BlobCustodySendContextFields {
    fn from(context: AuthenticatedBlobCustodySendContextV1) -> Self {
        Self {
            semantic_version: context.semantic_version(),
            profile_id: context.profile_id(),
            session_transcript: context.session_transcript(),
            exchange_id: context.exchange_id(),
            direction: context.direction(),
            finalization_charge_ms: context.finalization_charge_ms(),
        }
    }
}

impl From<&AuthenticatedBlobCustodySendContextV2> for BlobCustodySendContextFields {
    fn from(context: &AuthenticatedBlobCustodySendContextV2) -> Self {
        Self {
            semantic_version: context.context().semantic_version(),
            profile_id: context.context().profile(),
            session_transcript: context.session_transcript(),
            exchange_id: context.exchange_id(),
            direction: context.context().direction(),
            finalization_charge_ms: context.finalization_charge_ms(),
        }
    }
}

/// One-use final carrier check for an already sealed finite Blob source frame.
///
/// This retains the exact Store checkpoint and authenticated conservative age
/// bound. It is deliberately non-`Clone` and is consumed immediately before
/// carrier I/O.
#[doc(hidden)]
#[derive(Debug)]
pub struct PreparedBlobCustodySend {
    context: BlobCustodySendContextFields,
    checkpoint_sample: aster_mesh::CustodySample,
    authenticated_age_ms: u64,
    projection: BlobSourceProjection,
    retention: BlobSourceRetention,
}

impl VerifiedBlobCustodySend {
    /// Consumes the Store authorization to construct one exact claim.
    pub fn into_claim(
        self,
        source: &ContentVerifiedBlobEnvelope,
        exact_source_bytes: &[u8],
    ) -> Result<(BlobCustodyClaimV1, PreparedBlobCustodySend), BlobCustodyError> {
        let Self {
            context,
            source_transfer_id,
            source_len,
            publication_id,
            blob_id,
            priority,
            ttl_ms,
            prior_cumulative_age_ms,
            sender_sample,
            authenticated_age_ms,
            projection,
            retention,
        } = self;
        let claim = BlobCustodyClaimV1::from_authenticated_source(
            context.session_transcript,
            context.exchange_id,
            context.direction,
            source_transfer_id,
            source,
            exact_source_bytes,
            prior_cumulative_age_ms,
            sender_sample,
            context.finalization_charge_ms,
        )?;
        if claim.source_len() != source_len
            || claim.publication_id() != publication_id
            || claim.blob_id() != blob_id
            || claim.priority() != priority
            || claim.ttl_ms() != ttl_ms
            || claim.forwarding_age_ms() != authenticated_age_ms
        {
            return Err(BlobCustodyError::ContextMismatch);
        }
        Ok((
            claim,
            PreparedBlobCustodySend {
                context,
                checkpoint_sample: sender_sample,
                authenticated_age_ms,
                projection,
                retention,
            },
        ))
    }
}

impl VerifiedBlobCustodySendV2 {
    pub fn into_claim(
        self,
        source: &ContentVerifiedBlobEnvelope,
        exact_source_bytes: &[u8],
    ) -> Result<(BlobCustodyClaimV2, PreparedBlobCustodySend), BlobCustodyError> {
        let VerifiedBlobCustodySendV2 { authority, inner } = self;
        let VerifiedBlobCustodySend {
            context,
            source_transfer_id,
            source_len,
            publication_id,
            blob_id,
            priority,
            ttl_ms,
            prior_cumulative_age_ms,
            sender_sample,
            authenticated_age_ms,
            projection,
            retention,
        } = inner;
        let claim = BlobCustodyClaimV2::from_authenticated_source(
            authority,
            source_transfer_id,
            source,
            exact_source_bytes,
            prior_cumulative_age_ms,
            sender_sample,
        )?;
        if claim.source_len() != source_len
            || claim.publication_id() != publication_id
            || claim.blob_id() != blob_id
            || claim.priority() != priority
            || claim.ttl_ms() != ttl_ms
            || claim.forwarding_age_ms() != authenticated_age_ms
        {
            return Err(BlobCustodyError::ContextMismatch);
        }
        Ok((
            claim,
            PreparedBlobCustodySend {
                context,
                checkpoint_sample: sender_sample,
                authenticated_age_ms,
                projection,
                retention,
            },
        ))
    }

    /// Consumes Store-authenticated native Profile-5 source authority without
    /// reconstructing the legacy manifest envelope grammar.
    pub fn into_profile5_claim(
        self,
    ) -> Result<(aster_mesh::BlobCustodyClaimV2, PreparedBlobCustodySend), BlobCustodyError> {
        let VerifiedBlobCustodySendV2 { authority, inner } = self;
        let VerifiedBlobCustodySend {
            context,
            source_transfer_id,
            source_len,
            publication_id,
            blob_id,
            priority,
            ttl_ms,
            prior_cumulative_age_ms,
            sender_sample,
            authenticated_age_ms,
            projection,
            retention,
        } = inner;
        let claim = aster_mesh::BlobCustodyClaimV2::from_authenticated_profile5_source(
            authority,
            source_transfer_id,
            source_len,
            publication_id,
            blob_id,
            priority,
            ttl_ms,
            prior_cumulative_age_ms,
            sender_sample,
        )?;
        if claim.source_len() != source_len
            || claim.publication_id() != publication_id
            || claim.blob_id() != blob_id
            || claim.priority() != priority
            || claim.ttl_ms() != ttl_ms
            || claim.forwarding_age_ms() != authenticated_age_ms
        {
            return Err(BlobCustodyError::ContextMismatch);
        }
        Ok((
            claim,
            PreparedBlobCustodySend {
                context,
                checkpoint_sample: sender_sample,
                authenticated_age_ms,
                projection,
                retention,
            },
        ))
    }
}

impl VerifiedFiniteBlobAdmission {
    fn from_verified(
        verified: VerifiedBlobCustodyClaimV1,
        receiver_sample: aster_mesh::CustodySample,
    ) -> Self {
        Self {
            source_transfer_id: *verified.source_transfer_id().as_bytes(),
            source_len: verified.source_len(),
            publication_id: verified.publication_id(),
            blob_id: verified.blob_id(),
            priority: verified.priority(),
            ttl_ms: verified.ttl_ms(),
            forwarding_age_ms: verified.forwarding_age_ms(),
            receiver_sample,
            provenance: BlobFiniteProvenance::NetworkV1 {
                semantic_version: 8,
                profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
            },
        }
    }

    fn from_verified_v2(
        verified: VerifiedBlobCustodyClaimV2,
        receiver_sample: aster_mesh::CustodySample,
    ) -> Self {
        Self {
            source_transfer_id: *verified.source_transfer_id().as_bytes(),
            source_len: verified.source_len(),
            publication_id: verified.publication_id(),
            blob_id: verified.blob_id(),
            priority: verified.priority(),
            ttl_ms: verified.ttl_ms(),
            forwarding_age_ms: verified.forwarding_age_ms(),
            receiver_sample,
            provenance: BlobFiniteProvenance::NetworkV1 {
                semantic_version: 9,
                profile_id: 5,
            },
        }
    }

    fn from_verified_v2_elapsed(
        verified: VerifiedBlobCustodyClaimV2,
        received_sample: aster_mesh::CustodySample,
        promotion_sample: aster_mesh::CustodySample,
    ) -> Result<Self, StoreError> {
        if received_sample.clock_id != promotion_sample.clock_id
            || promotion_sample.tick_ms < received_sample.tick_ms
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
        let elapsed_ms = promotion_sample.tick_ms - received_sample.tick_ms;
        let forwarding_age_ms = verified
            .forwarding_age_ms()
            .checked_add(elapsed_ms)
            .ok_or_else(|| blob_error(BlobStoreError::ExpiredOrRetired))?;
        Ok(Self {
            source_transfer_id: *verified.source_transfer_id().as_bytes(),
            source_len: verified.source_len(),
            publication_id: verified.publication_id(),
            blob_id: verified.blob_id(),
            priority: verified.priority(),
            ttl_ms: verified.ttl_ms(),
            forwarding_age_ms,
            receiver_sample: promotion_sample,
            provenance: BlobFiniteProvenance::NetworkV1 {
                semantic_version: 9,
                profile_id: 5,
            },
        })
    }

    fn forwarding_age_at(
        &self,
        normalized_sample: aster_mesh::CustodySample,
    ) -> Result<u64, StoreError> {
        if normalized_sample.clock_id != self.receiver_sample.clock_id
            || normalized_sample.tick_ms < self.receiver_sample.tick_ms
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
        self.forwarding_age_ms
            .checked_add(normalized_sample.tick_ms - self.receiver_sample.tick_ms)
            .ok_or_else(|| blob_error(BlobStoreError::ExpiredOrRetired))
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[allow(clippy::too_many_arguments)]
    const fn for_test(
        source_transfer_id: [u8; 32],
        source_len: u64,
        publication_id: [u8; 32],
        blob_id: BlobId,
        priority: Priority,
        ttl_ms: u64,
        forwarding_age_ms: u64,
        receiver_sample: aster_mesh::CustodySample,
    ) -> Self {
        Self {
            source_transfer_id,
            source_len,
            publication_id,
            blob_id,
            priority,
            ttl_ms,
            forwarding_age_ms,
            receiver_sample,
            provenance: BlobFiniteProvenance::NetworkV1 {
                semantic_version: 8,
                profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
            },
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[allow(clippy::too_many_arguments)]
    const fn for_test_with_network_provenance(
        source_transfer_id: [u8; 32],
        source_len: u64,
        publication_id: [u8; 32],
        blob_id: BlobId,
        priority: Priority,
        ttl_ms: u64,
        forwarding_age_ms: u64,
        receiver_sample: aster_mesh::CustodySample,
        semantic_version: u16,
        profile_id: u16,
    ) -> Self {
        Self {
            source_transfer_id,
            source_len,
            publication_id,
            blob_id,
            priority,
            ttl_ms,
            forwarding_age_ms,
            receiver_sample,
            provenance: BlobFiniteProvenance::NetworkV1 {
                semantic_version,
                profile_id,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BlobLifetimeEvaluation {
    Durable,
    FiniteLive {
        age_ms: u64,
        remaining_ms: u64,
        deadline: aster_mesh::CustodySample,
    },
    FiniteIndeterminate {
        age_ms: u64,
        deadline: Option<aster_mesh::CustodySample>,
    },
    FiniteExpired {
        age_ms: u64,
    },
}

fn validate_blob_lifetime(lifetime: BlobLifetime) -> Result<(), StoreError> {
    let BlobLifetime::Finite {
        ttl_ms,
        age,
        provenance,
    } = lifetime
    else {
        return Ok(());
    };
    // Preserve well-formed v8+ network provenance as opaque historical data.
    // Contact authority is deliberately stricter and admits only exact
    // semantic-v8/profile-4 custody; future provenance must remain retainable but
    // non-forwardable by this runtime.
    if ttl_ms == 0
        || age
            .checkpoint
            .is_some_and(|sample| sample.clock_id == [0; 16])
        || (age.checkpoint.is_some() && age.continuity_generation == 0)
        || (age.checkpoint.is_none() && (age.continuity_generation != 0 || !age.continuity_lost))
        || matches!(
            provenance,
            BlobFiniteProvenance::NetworkV1 {
                semantic_version,
                profile_id,
            } if semantic_version < 8 || profile_id == 0
        )
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob lifetime is not canonical",
        )));
    }
    Ok(())
}

fn encode_blob_lifetime(lifetime: BlobLifetime) -> Result<Vec<u8>, StoreError> {
    validate_blob_lifetime(lifetime)?;
    let mut encoded = Vec::new();
    let BlobLifetime::Finite {
        ttl_ms,
        age,
        provenance,
    } = lifetime
    else {
        encoded.push(0);
        return Ok(encoded);
    };
    encoded.push(match provenance {
        BlobFiniteProvenance::Local => 1,
        BlobFiniteProvenance::NetworkV1 { .. } => 2,
    });
    encoded.extend_from_slice(&ttl_ms.to_be_bytes());
    encoded.extend_from_slice(&age.cumulative_age_ms.to_be_bytes());
    encoded.push(u8::from(age.checkpoint.is_some()));
    if let Some(checkpoint) = age.checkpoint {
        encoded.extend_from_slice(&checkpoint.clock_id);
        encoded.extend_from_slice(&checkpoint.tick_ms.to_be_bytes());
    }
    encoded.extend_from_slice(&age.continuity_generation.to_be_bytes());
    encoded.push(u8::from(age.continuity_lost));
    if let BlobFiniteProvenance::NetworkV1 {
        semantic_version,
        profile_id,
    } = provenance
    {
        encoded.extend_from_slice(&semantic_version.to_be_bytes());
        encoded.extend_from_slice(&profile_id.to_be_bytes());
    }
    Ok(encoded)
}

fn decode_blob_lifetime(bytes: &[u8]) -> Result<BlobLifetime, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    let tag = cursor.u8()?;
    if tag == 0 {
        cursor.finish()?;
        return Ok(BlobLifetime::Durable);
    }
    let ttl_ms = cursor.u64()?;
    let cumulative_age_ms = cursor.u64()?;
    let checkpoint = match cursor.u8()? {
        0 => None,
        1 => Some(aster_mesh::CustodySample {
            clock_id: cursor.array()?,
            tick_ms: cursor.u64()?,
        }),
        _ => {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob lifetime has an invalid checkpoint tag",
            )));
        }
    };
    let continuity_generation = cursor.u64()?;
    let continuity_lost = match cursor.u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob lifetime has an invalid continuity tag",
            )));
        }
    };
    let provenance = match tag {
        1 => BlobFiniteProvenance::Local,
        2 => BlobFiniteProvenance::NetworkV1 {
            semantic_version: cursor.u16()?,
            profile_id: cursor.u16()?,
        },
        _ => {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob lifetime has an unknown provenance tag",
            )));
        }
    };
    cursor.finish()?;
    let lifetime = BlobLifetime::Finite {
        ttl_ms,
        age: custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms,
            checkpoint,
            continuity_generation,
            continuity_lost,
        },
        provenance,
    };
    validate_blob_lifetime(lifetime)?;
    Ok(lifetime)
}

pub(crate) fn evaluate_blob_lifetime(
    lifetime: BlobLifetime,
    continuity: Option<custody::LowerBoundContinuity>,
    sample: Option<aster_mesh::CustodySample>,
) -> Result<BlobLifetimeEvaluation, StoreError> {
    validate_blob_lifetime(lifetime)?;
    let BlobLifetime::Finite { ttl_ms, age, .. } = lifetime else {
        return Ok(BlobLifetimeEvaluation::Durable);
    };
    if let (Some(checkpoint), Some(continuity), Some(sample)) = (age.checkpoint, continuity, sample)
        && age.continuity_generation == continuity.generation
        && checkpoint.clock_id == continuity.sample.clock_id
        && checkpoint.clock_id == sample.clock_id
        && sample.tick_ms >= checkpoint.tick_ms
        && age
            .cumulative_age_ms
            .checked_add(sample.tick_ms - checkpoint.tick_ms)
            .is_none()
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob lifetime age arithmetic overflowed",
        )));
    }
    let projected = custody::project_lower_bound_age(age, continuity, sample);
    if projected.cumulative_age_ms >= ttl_ms {
        return Ok(BlobLifetimeEvaluation::FiniteExpired {
            age_ms: projected.cumulative_age_ms,
        });
    }
    let remaining_ms = ttl_ms - projected.cumulative_age_ms;
    // A positive TTL is exact even when its mathematical deadline lies beyond
    // the representable custody-clock domain. Such a deadline is unreachable:
    // at `u64::MAX` the accumulated representable age is still smaller than the
    // requested TTL. Saturating the scheduling hint therefore preserves the
    // lifetime contract without turning a valid publication into a schema
    // failure.
    let deadline = projected
        .checkpoint
        .map(|checkpoint| aster_mesh::CustodySample {
            clock_id: checkpoint.clock_id,
            tick_ms: checkpoint.tick_ms.saturating_add(remaining_ms),
        });
    if projected.continuity_lost {
        return Ok(BlobLifetimeEvaluation::FiniteIndeterminate {
            age_ms: projected.cumulative_age_ms,
            deadline,
        });
    }
    Ok(BlobLifetimeEvaluation::FiniteLive {
        age_ms: projected.cumulative_age_ms,
        remaining_ms,
        deadline: deadline.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "continuous finite Blob lifetime lacks a deadline",
            ))
        })?,
    })
}

fn blob_lifetime_is_visible_read(
    read: &redb::ReadTransaction,
    lifetime: BlobLifetime,
) -> Result<bool, StoreError> {
    let continuity = custody::lower_bound_continuity_read(read)?;
    let sample = continuity.map(|authority| authority.sample);
    Ok(matches!(
        evaluate_blob_lifetime(lifetime, continuity, sample)?,
        BlobLifetimeEvaluation::Durable | BlobLifetimeEvaluation::FiniteLive { .. }
    ))
}

fn blob_lifetime_is_visible_for_contact_read(
    read: &redb::ReadTransaction,
    lifetime: BlobLifetime,
    eligibility: BlobContactEligibility,
) -> Result<bool, StoreError> {
    if !eligibility.admits(lifetime) {
        return Ok(false);
    }
    blob_lifetime_is_visible_read(read, lifetime)
}

fn require_blob_contact_eligibility(
    lifetime: BlobLifetime,
    eligibility: BlobContactEligibility,
) -> Result<(), StoreError> {
    if eligibility.admits(lifetime) {
        Ok(())
    } else {
        Err(blob_error(BlobStoreError::ReadPlanChanged))
    }
}

fn blob_lifetime_is_visible_write(
    write: &redb::WriteTransaction,
    lifetime: BlobLifetime,
) -> Result<bool, StoreError> {
    let continuity = custody::lower_bound_continuity_write(write)?;
    let sample = continuity.map(|authority| authority.sample);
    Ok(matches!(
        evaluate_blob_lifetime(lifetime, continuity, sample)?,
        BlobLifetimeEvaluation::Durable | BlobLifetimeEvaluation::FiniteLive { .. }
    ))
}

fn require_blob_lifetime_visible_read(
    read: &redb::ReadTransaction,
    lifetime: BlobLifetime,
) -> Result<(), StoreError> {
    if blob_lifetime_is_visible_read(read, lifetime)? {
        Ok(())
    } else {
        Err(blob_error(BlobStoreError::ExpiredOrRetired))
    }
}

fn require_blob_lifetime_visible_write(
    write: &redb::WriteTransaction,
    lifetime: BlobLifetime,
) -> Result<(), StoreError> {
    if blob_lifetime_is_visible_write(write, lifetime)? {
        Ok(())
    } else {
        Err(blob_error(BlobStoreError::ExpiredOrRetired))
    }
}

/// Synchronizes both persisted finite-lifetime scanners before an ordinary
/// mutation observes or changes Blob authority.  The transaction either
/// establishes the new fenced pressure pass and invalidates both stale TTL
/// cycles together, or rolls all of that state back with the caller.
fn synchronize_blob_policy_generation_write(
    write: &redb::WriteTransaction,
) -> Result<Option<custody::LowerBoundContinuity>, StoreError> {
    let continuity = custody::lower_bound_continuity_write(write)?;
    if let Some(continuity) = continuity {
        lifecycle::synchronize_ttl_expiry_cycles_write(
            write,
            continuity.generation,
            continuity.sample,
        )?;
    }
    pressure::synchronize_reanchor_state_write(write)?;
    Ok(continuity)
}

#[derive(Clone, Copy)]
struct PolicyGenerationSyncPlan {
    continuity: Option<custody::LowerBoundContinuity>,
    reset_ttl_cycles: bool,
    reset_pressure_reanchor: bool,
}

impl PolicyGenerationSyncPlan {
    const fn needed(self) -> bool {
        self.reset_ttl_cycles || self.reset_pressure_reanchor
    }
}

fn plan_blob_policy_generation_sync_write(
    write: &redb::WriteTransaction,
) -> Result<PolicyGenerationSyncPlan, StoreError> {
    let continuity = custody::lower_bound_continuity_write(write)?;
    let reset_ttl_cycles = match continuity {
        Some(value) => {
            lifecycle::ttl_expiry_cycles_need_sync_write(write, value.generation, value.sample)?
        }
        None => false,
    };
    let reset_pressure_reanchor = pressure::reanchor_state_needs_sync_write(write)?;
    Ok(PolicyGenerationSyncPlan {
        continuity,
        reset_ttl_cycles,
        reset_pressure_reanchor,
    })
}

fn charge_blob_policy_generation_sync_write(
    write: &redb::WriteTransaction,
    plan: PolicyGenerationSyncPlan,
    charge: &mut MaintenanceCharge,
) -> Result<bool, StoreError> {
    if plan.reset_ttl_cycles && !lifecycle::charge_ttl_expiry_sync_state_write(write, charge)? {
        return Ok(false);
    }
    if plan.reset_pressure_reanchor && !pressure::charge_reanchor_sync_state_write(write, charge)? {
        return Ok(false);
    }
    Ok(true)
}

fn apply_blob_policy_generation_sync_write(
    write: &redb::WriteTransaction,
    plan: PolicyGenerationSyncPlan,
) -> Result<(), StoreError> {
    if plan.reset_ttl_cycles {
        let continuity = plan.continuity.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob TTL generation sync lacks continuity",
            ))
        })?;
        lifecycle::synchronize_ttl_expiry_cycles_write(
            write,
            continuity.generation,
            continuity.sample,
        )?;
    }
    if plan.reset_pressure_reanchor {
        pressure::synchronize_reanchor_state_write(write)?;
    }
    Ok(())
}

/// Projects one pending root into the current continuity generation before a
/// progress mutation.  The source row, authenticated binding, TTL deadline,
/// and pressure root/index move atomically.
fn normalize_pending_blob_policy_write(
    write: &redb::WriteTransaction,
    source: BlobTransferId,
    mut pending: PendingBlobSourceRecord,
    limits: BlobLifecycleLimits,
) -> Result<PendingBlobSourceRecord, StoreError> {
    synchronize_blob_policy_generation_write(write)?;
    let old_lifetime = pending.metadata.lifetime;
    let projected = lifecycle::project_lifetime_for_policy_write(write, old_lifetime)?;
    if projected == old_lifetime {
        return Ok(pending);
    }
    lifecycle::replace_policy_ttl_deadline_write(
        write,
        source,
        lifecycle::TtlDeadlineKind::PendingSource,
        Some(old_lifetime),
        Some(projected),
        limits,
    )?;
    pending.metadata.lifetime = projected;
    pending.authenticated_source_binding =
        pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed)?;
    let replacement = encode_pending_blob_source(&pending)?;
    let previous_len = write
        .open_table(BLOB_PENDING_SOURCES)?
        .get(source.as_bytes().as_slice())?
        .map(|value| value.value().len())
        .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
    if replacement.len() != previous_len {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob generation projection changed fixed row accounting",
        )));
    }
    write
        .open_table(BLOB_PENDING_SOURCES)?
        .insert(source.as_bytes().as_slice(), replacement.as_slice())?;
    pressure::rekey_pending_source_lifetime_write(write, source, &pending)?;
    Ok(pending)
}

fn merge_blob_lifetime(
    stored: BlobLifetime,
    incoming: BlobLifetime,
    continuity: Option<custody::LowerBoundContinuity>,
    sample: Option<aster_mesh::CustodySample>,
) -> Result<BlobLifetime, StoreError> {
    match (stored, incoming) {
        (BlobLifetime::Durable, BlobLifetime::Durable) => Ok(BlobLifetime::Durable),
        (
            BlobLifetime::Finite {
                ttl_ms: stored_ttl,
                age: stored_age,
                provenance: stored_provenance,
            },
            BlobLifetime::Finite {
                ttl_ms: incoming_ttl,
                age: incoming_age,
                provenance: incoming_provenance,
            },
        ) if stored_ttl == incoming_ttl && stored_provenance == incoming_provenance => {
            let _ = evaluate_blob_lifetime(stored, continuity, sample)?;
            let projected = custody::project_lower_bound_age(stored_age, continuity, sample);
            let cumulative_age_ms = projected
                .cumulative_age_ms
                .max(incoming_age.cumulative_age_ms);
            let merged = BlobLifetime::Finite {
                ttl_ms: stored_ttl,
                age: custody::LowerBoundAgeCheckpoint {
                    cumulative_age_ms,
                    checkpoint: projected.checkpoint.or(incoming_age.checkpoint),
                    continuity_generation: if projected.checkpoint.is_some() {
                        projected.continuity_generation
                    } else {
                        incoming_age.continuity_generation
                    },
                    continuity_lost: stored_age.continuity_lost
                        || incoming_age.continuity_lost
                        || projected.continuity_lost,
                },
                provenance: stored_provenance,
            };
            validate_blob_lifetime(merged)?;
            Ok(merged)
        }
        _ => Err(blob_error(BlobStoreError::PendingSourceConflict)),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BlobOperationRecord {
    transfer_id: BlobTransferId,
    intent_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingBlobSourceRecord {
    pending_acceptance_order: u64,
    metadata: BlobMetadata,
    route_lineage: [u8; 32],
    physical_lineage: [u8; 32],
    authenticated_source_binding: [u8; 32],
    carriers: Vec<PendingBlobCarrierRecord>,
    sealed: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct PendingBlobCarrierRecord {
    object: BlobCarrierObjectId,
    total_len: u64,
    index: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CompletedBlobRangeSourceSnapshot {
    metadata: BlobMetadata,
    projection: BlobSourceProjection,
    acceptance_marker: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BlobCarrierPrefixRecord {
    source: BlobTransferId,
    total_len: u64,
    prefix: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct BlobNetworkStagingUsage {
    rows: u64,
    bytes: u64,
}

#[cfg(test)]
thread_local! {
    static TEST_BLOB_NETWORK_GLOBAL_AUDITS: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
    static TEST_BLOB_READ_PLAN_ROWS_VISITED: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
    static TEST_BLOB_SOURCE_BYTES_LOADED: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
    static TEST_BLOB_CAPACITY_CONTENT_ROWS_VISITED: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
    static TEST_BLOB_FRONTIER_ROWS_VISITED: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
    static TEST_PENDING_BLOB_SOURCE_ROWS_VISITED: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
    static TEST_BLOB_SCHEMA_MIGRATION_FAULT: std::cell::Cell<u8> = const {
        std::cell::Cell::new(0)
    };
    static TEST_BLOB_ADMISSION_PRE_COMMIT_FAULT: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static TEST_BLOB_DELETE_ADMISSION_PRE_COMMIT_FAULT: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
    static TEST_BLOB_CAPACITY_ADMISSION_PAGES: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
    static TEST_BLOB_OPERATION_EXPIRY_ROWS_VISITED: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
}

#[cfg(test)]
fn reset_blob_operation_expiry_rows_visited_for_test() {
    TEST_BLOB_OPERATION_EXPIRY_ROWS_VISITED.with(|count| count.set(0));
}

#[cfg(test)]
fn blob_operation_expiry_rows_visited_for_test() -> u64 {
    TEST_BLOB_OPERATION_EXPIRY_ROWS_VISITED.with(std::cell::Cell::get)
}

#[cfg(test)]
fn reset_capacity_admission_pages_for_test() {
    TEST_BLOB_CAPACITY_ADMISSION_PAGES.with(|count| count.set(0));
}

#[cfg(test)]
fn take_capacity_admission_pages_for_test() -> u64 {
    TEST_BLOB_CAPACITY_ADMISSION_PAGES.with(std::cell::Cell::get)
}

#[cfg(test)]
fn test_blob_network_global_audits() -> u64 {
    TEST_BLOB_NETWORK_GLOBAL_AUDITS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn test_blob_read_work_counts() -> (u64, u64) {
    (
        TEST_BLOB_READ_PLAN_ROWS_VISITED.with(std::cell::Cell::get),
        TEST_BLOB_SOURCE_BYTES_LOADED.with(std::cell::Cell::get),
    )
}

#[cfg(test)]
fn test_blob_capacity_content_rows_visited() -> u64 {
    TEST_BLOB_CAPACITY_CONTENT_ROWS_VISITED.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn record_test_blob_frontier_row() {
    TEST_BLOB_FRONTIER_ROWS_VISITED.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn test_blob_frontier_rows_visited() -> u64 {
    TEST_BLOB_FRONTIER_ROWS_VISITED.with(std::cell::Cell::get)
}

#[cfg(test)]
fn test_pending_blob_source_rows_visited() -> u64 {
    TEST_PENDING_BLOB_SOURCE_ROWS_VISITED.with(std::cell::Cell::get)
}

#[derive(Default)]
pub(crate) struct BlobAuditSnapshot {
    pub stats: BlobStoreStats,
    pub(crate) deletion_schema_migrated: bool,
}

impl Store {
    fn run_blob_manifest_admission_turn(
        &self,
        cursor: lifecycle::BlobMaintenanceCursor,
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobMaintenanceProgress, StoreError> {
        let read = self.database.begin_read()?;
        if lifecycle::load_maintenance_cursor_read(&read)? != cursor {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob maintenance cursor changed during discovery",
            )));
        }
        let page = bounded_import_maintenance_page_read(&read, cursor.position.as_deref(), budget)?;
        let mut candidate = None;
        let mut candidate_index = None;
        for (index, row) in page.rows.iter().enumerate() {
            if matches!(row.evidence, MaintenanceEvidence::IneligiblePhysical) {
                continue;
            }
            let MaintenanceEvidence::Import(evidence) = &row.evidence else {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob import maintenance row has wrong evidence",
                )));
            };
            let import = maintenance_physical_projection(&row.key, &row.value)?;
            lifecycle::validate_maintenance_lineage_evidence(
                import.physical_lineage,
                self.blob_depot_owner_binding,
                &evidence.lineage,
            )?;
            let manifested =
                deletion::variant_has_deletion_manifest_read(&read, import.variant_id)?;
            if let Some(reference) = evidence.reference.as_ref() {
                validate_reference_root_read(&read, reference, import.variant_id)?;
                if manifested {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob deletion manifest has a live variant reference",
                    )));
                }
                continue;
            }
            if manifested {
                continue;
            }
            let eligible = matches!(
                (cursor.class, import.finalized),
                (BlobMaintenanceClass::UnreferencedLocalImportStaging, false)
                    | (BlobMaintenanceClass::UnreferencedCompletedVariants, true)
            );
            if eligible {
                candidate = Some(BlobManifestAdmissionCandidate {
                    position: row.position.clone(),
                    variant: import.variant_id,
                    import: row.value.clone(),
                    lineage: evidence.lineage.clone(),
                    finalized: import.finalized,
                });
                candidate_index = Some(index);
                break;
            }
        }
        drop(read);

        let Some(candidate) = candidate else {
            let next_position = if let Some(last) = page.rows.last() {
                Some(last.position.as_slice())
            } else if page.complete {
                None
            } else {
                cursor.position.as_deref()
            };
            let write = self.database.begin_write()?;
            enforce_live_write(&write)?;
            lifecycle::require_maintenance_accounting(&write)?;
            if lifecycle::load_maintenance_cursor(&write)? != cursor {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob maintenance cursor changed after discovery",
                )));
            }
            lifecycle::advance_maintenance_cursor(&write, cursor.class, next_position)?;
            write.commit()?;
            return Ok(BlobMaintenanceProgress {
                class: cursor.class,
                rows_examined: page.rows_examined,
                files_examined: 0,
                bytes_examined: page.bytes,
                candidates: Vec::new(),
                class_has_more_work: !page.complete,
                awaiting_later_handler: false,
            });
        };
        let candidate_index = candidate_index.expect("candidate records its page index");

        let _depot_guard = match self.blob_depot_lock.try_write() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                return Ok(manifest_admission_progress(
                    &cursor,
                    &page,
                    candidate_index,
                    candidate.variant,
                    true,
                ));
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(blob_error(BlobStoreError::DepotIntegrity(
                    "depot lock is poisoned",
                )));
            }
        };
        self.require_live()?;
        let target = lease::BlobLeaseTarget::Variant(candidate.variant);
        let snapshot = self
            .blob_lease_registry
            .snapshot(self.blob_depot_owner_binding, target)
            .map_err(lease::store_error)?;
        #[cfg(test)]
        if TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN.get() {
            drop(
                self.blob_lease_registry
                    .acquire(
                        self.blob_depot_owner_binding,
                        target,
                        lease::BlobLeaseKind::InternalChunkWork,
                    )
                    .map_err(lease::store_error)?,
            );
        }

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        lifecycle::require_maintenance_accounting(&write)?;
        if lifecycle::load_maintenance_cursor(&write)? != cursor {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob maintenance cursor changed after discovery",
            )));
        }
        let exact_import = if pack_lifecycle::is_pack_evidence(&candidate.import) {
            pack_lifecycle::encoded_active_write(&write, candidate.variant)?.ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob manifest admission Profile-5 pack disappeared",
                ))
            })?
        } else {
            write
                .open_table(BLOB_IMPORTS)?
                .get(candidate.variant.as_bytes().as_slice())?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob manifest admission import disappeared",
                    ))
                })?
                .value()
                .to_vec()
        };
        if exact_import != candidate.import {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob manifest admission physical variant changed after discovery",
            )));
        }
        let exact_projection =
            maintenance_physical_projection(candidate.variant.as_bytes(), &exact_import)?;
        if exact_projection.variant_id != candidate.variant
            || exact_projection.finalized != candidate.finalized
            || !matches!(
                (cursor.class, exact_projection.finalized),
                (BlobMaintenanceClass::UnreferencedLocalImportStaging, false)
                    | (BlobMaintenanceClass::UnreferencedCompletedVariants, true)
            )
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob manifest admission class changed after discovery",
            )));
        }
        let exact_lineage = write
            .open_table(lifecycle::BLOB_LINEAGE_FENCES)?
            .get(candidate.variant.as_bytes().as_slice())?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob manifest admission lineage fence disappeared",
                ))
            })?
            .value()
            .to_vec();
        if exact_lineage != candidate.lineage {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob manifest admission lineage changed after discovery",
            )));
        }
        lifecycle::validate_maintenance_lineage_evidence(
            exact_projection.physical_lineage,
            self.blob_depot_owner_binding,
            &exact_lineage,
        )?;

        let manifested = deletion::variant_has_deletion_manifest_write(&write, candidate.variant)?;
        // Writable open audits the bidirectional publication/pending-source
        // relation, and every in-process root mutation is mediated by the
        // exact reference table. That exact variant prefix is therefore the
        // bounded admission authority. Operations have no reverse index, but
        // cannot outlive the publication whose exact reference is represented
        // here; startup audit rejects a dangling operation. Do not replace
        // this with an unbounded publication, pending, or operation scan.
        let referenced = variant_has_valid_reference_write(&write, candidate.variant)?;
        if manifested && referenced {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob deletion manifest has a live variant reference",
            )));
        }
        if manifested || referenced {
            lifecycle::advance_maintenance_cursor(
                &write,
                cursor.class,
                Some(candidate.position.as_slice()),
            )?;
            write.commit()?;
            return Ok(BlobMaintenanceProgress {
                class: cursor.class,
                rows_examined: page.rows_examined,
                files_examined: 0,
                bytes_examined: page.bytes,
                candidates: Vec::new(),
                class_has_more_work: !page.complete || candidate_index + 1 < page.rows.len(),
                awaiting_later_handler: false,
            });
        }

        let admission = match self.blob_lease_registry.try_mark_delete_pending(snapshot) {
            Ok(admission) => admission,
            Err(
                lease::BlobLeaseAcquireError::ActiveLeases
                | lease::BlobLeaseAcquireError::GenerationChanged
                | lease::BlobLeaseAcquireError::DeletePending,
            ) => {
                return Ok(manifest_admission_progress(
                    &cursor,
                    &page,
                    candidate_index,
                    candidate.variant,
                    true,
                ));
            }
            Err(error) => return Err(lease::store_error(error)),
        };
        if !deletion::admit_variant_write(
            &write,
            candidate.variant,
            &candidate.import,
            &candidate.lineage,
            self.blob_depot_owner_binding,
            custody_sample,
        )? {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob manifest admission lost its exact candidate",
            )));
        }
        lifecycle::advance_maintenance_cursor(
            &write,
            cursor.class,
            Some(candidate.position.as_slice()),
        )?;
        write.commit()?;
        admission.durable_committed().map_err(lease::store_error)?;
        Ok(manifest_admission_progress(
            &cursor,
            &page,
            candidate_index,
            candidate.variant,
            false,
        ))
    }

    #[cfg(test)]
    fn test_admit_blob_deletion_manifest(&self, variant: BlobVariantId) -> Result<(), StoreError> {
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        let target = lease::BlobLeaseTarget::Variant(variant);
        let snapshot = self
            .blob_lease_registry
            .snapshot(self.blob_depot_owner_binding, target)
            .map_err(lease::store_error)?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let admission = self
            .blob_lease_registry
            .try_mark_delete_pending(snapshot)
            .map_err(lease::store_error)?;
        if let Some(pack) = pack_lifecycle::encoded_active_write(&write, variant)? {
            let lineage = write
                .open_table(lifecycle::BLOB_LINEAGE_FENCES)?
                .get(variant.as_bytes().as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob deletion test lineage is missing",
                    ))
                })?;
            if !deletion::admit_variant_write(
                &write,
                variant,
                &pack,
                &lineage,
                self.blob_depot_owner_binding,
                None,
            )? {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob deletion test pack admission was not applied",
                )));
            }
        } else {
            deletion::move_finalized_variant_to_manifest_for_test(&write, variant)?;
        }
        if TEST_BLOB_DELETE_ADMISSION_PRE_COMMIT_FAULT.get() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "injected Blob delete admission pre-commit failure",
            )));
        }
        write.commit()?;
        admission.durable_committed().map_err(lease::store_error)?;
        Ok(())
    }

    #[cfg(test)]
    fn test_blob_lease_active(&self, variant: BlobVariantId) -> usize {
        self.blob_lease_registry.active_leases(
            self.blob_depot_owner_binding,
            lease::BlobLeaseTarget::Variant(variant),
        )
    }

    #[cfg(test)]
    fn test_blob_staging_lease_active(&self, staging: BlobTransferId) -> usize {
        self.blob_lease_registry.active_leases(
            self.blob_depot_owner_binding,
            lease::BlobLeaseTarget::Staging(staging),
        )
    }

    #[cfg(test)]
    fn test_blob_lease_active_kind(
        &self,
        variant: BlobVariantId,
        kind: lease::BlobLeaseKind,
    ) -> usize {
        self.blob_lease_registry.active_leases_of_kind(
            self.blob_depot_owner_binding,
            lease::BlobLeaseTarget::Variant(variant),
            kind,
        )
    }

    #[cfg(test)]
    fn test_blob_lease_entries(&self) -> usize {
        self.blob_lease_registry.stored_entries()
    }

    #[cfg(test)]
    fn test_blob_lease_watches(&self) -> usize {
        self.blob_lease_registry.active_watches()
    }

    #[cfg(test)]
    fn test_acquire_blob_lease(
        &self,
        variant: BlobVariantId,
        kind: lease::BlobLeaseKind,
    ) -> Result<lease::BlobLeaseGuard, StoreError> {
        self.blob_lease_registry
            .acquire(
                self.blob_depot_owner_binding,
                lease::BlobLeaseTarget::Variant(variant),
                kind,
            )
            .map_err(lease::store_error)
    }

    #[cfg(test)]
    fn set_blob_carrier_range_post_read_gate(
        &self,
        reached: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self
            .blob_carrier_range_post_read_gate
            .lock()
            .expect("Blob carrier-range post-read gate lock") = Some((reached, release));
    }

    #[cfg(test)]
    fn set_blob_carrier_commit_post_snapshot_gate(
        &self,
        reached: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self
            .blob_carrier_commit_post_snapshot_gate
            .lock()
            .expect("Blob carrier-commit post-snapshot gate lock") = Some((reached, release));
    }

    /// Advances the Store-owned Blob custody continuity without exposing its
    /// internal checkpoint representation.
    #[doc(hidden)]
    pub fn observe_blob_custody_sample(
        &self,
        sample: aster_mesh::CustodySample,
    ) -> Result<(), StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        custody::observe_continuity_write(&write, sample)?;
        write.commit()?;
        Ok(())
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn test_observe_blob_custody_sample(
        &self,
        sample: aster_mesh::CustodySample,
    ) -> Result<(), StoreError> {
        self.observe_blob_custody_sample(sample)
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn test_blob_finite_lifetime_evidence(
        &self,
        transfer: BlobTransferId,
    ) -> Result<Option<BlobFiniteLifetimeEvidence>, StoreError> {
        let read = self.database.begin_read()?;
        let metadata = read
            .open_table(BLOB_PUBLICATIONS)?
            .get(transfer.as_bytes().as_slice())?
            .map(|value| decode_blob_metadata(value.value()))
            .transpose()?;
        Ok(metadata.and_then(|metadata| match metadata.lifetime {
            BlobLifetime::Durable => None,
            BlobLifetime::Finite { ttl_ms, age, .. } => Some((
                ttl_ms,
                age.cumulative_age_ms,
                age.checkpoint,
                age.continuity_generation,
                age.continuity_lost,
            )),
        }))
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn test_revoke_blob_publisher_for_reclamation(
        &self,
        publisher: NodeId,
    ) -> Result<(), StoreError> {
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let encoded = encode_revocation_index(authority, 1, ControlTransferId::new([0xee; 32]));
        write
            .open_table(CONTROL_REVOCATIONS)?
            .insert(publisher.as_slice(), encoded.as_slice())?;
        write.commit()?;
        Ok(())
    }

    /// Test-only deterministic fault seam consumed after physical carrier
    /// installation and before logical prefix retirement.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn test_schedule_blob_carrier_post_install_custody_sample(
        &self,
        sample: aster_mesh::CustodySample,
    ) {
        *self
            .blob_carrier_commit_post_install_sample
            .lock()
            .expect("Blob carrier post-install sample lock") = Some(sample);
    }

    /// Returns the dedicated physical limits configured for this handle.
    pub const fn blob_depot_limits(&self) -> BlobDepotLimits {
        self.blob_depot_limits
    }

    /// Acquires the single mission-bound depot adapter used by the generic core engine.
    pub fn blob_depot(&self) -> Result<BlobDepot<'_>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        BlobDepot::open(self)
    }

    /// Acquires a mutation adapter whose canonical admissions may consume only
    /// this Store's exact durable provisional-upload capacity reservation.
    pub fn blob_depot_for_upload(
        &self,
        reservation: &BlobUploadReservation,
    ) -> Result<BlobDepot<'_>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        BlobDepot::open_upload_mutation(self, reservation)
    }

    /// Acquires the owner-bound mutation adapter for one local Blob publish
    /// without a global depot audit.
    ///
    /// Existing roots are opened under the common exclusive depot guard with exact
    /// Store/backing/owner binding. A missing root is created only for a
    /// canonically empty durable Blob namespace.
    pub fn blob_depot_for_local_publish(&self) -> Result<BlobDepot<'_>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        BlobDepot::open_network_mutation(self, true)
    }

    /// Node-internal local-publish seam which acquires a staging lease before
    /// any durable import state is created and hands its opaque lifetime token
    /// back to the node until publication commits or cancels.
    #[doc(hidden)]
    pub fn blob_depot_for_local_publish_with_operation(
        &self,
        operation: &BlobOperationKey,
        audited: bool,
    ) -> Result<(BlobDepot<'_>, impl Sized + use<>), StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let staging = local_import_staging_target(operation)?;
        let mut depot = if audited {
            BlobDepot::open(self)?
        } else {
            BlobDepot::open_network_mutation(self, true)?
        };
        let lease = depot.acquire_local_import_attempt(staging)?;
        Ok((depot, lease))
    }

    /// Mints a completion for one freshly verified local publish without a
    /// global depot audit or publication-row dependency.
    pub fn completed_local_blob(
        &self,
        blob: &ContentVerifiedBlobEnvelope,
        manifest_bytes: &[u8],
    ) -> Result<BlobDepotCompletion, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let mut depot = BlobDepot::open_network_mutation(self, false)?;
        depot.completed_blob(blob, manifest_bytes)
    }

    /// Proves finalized canonical content before the final semantic source is
    /// built by the atomic local-publication transaction.
    pub fn completed_prepared_local_blob(
        &self,
        manifest: &BlobManifest,
        manifest_digest: [u8; 32],
    ) -> Result<BlobDepotCompletion, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let mut depot = BlobDepot::open_network_mutation(self, false)?;
        depot.completed_prepared_blob(manifest, manifest_digest)
    }

    /// Opens only the exact finalized depot variant authorized by `completion`.
    ///
    /// Unlike [`Self::blob_depot`], this page-read path does not perform a
    /// global Blob schema audit, create the depot root, or enter a write
    /// transaction. It acquires a shared depot guard plus an exact variant
    /// lease, rechecks live state and Store/backing/owner binding, and rejects
    /// a stale or foreign nonconstructible completion capability. Finalized
    /// readers may therefore run concurrently while mutation stays exclusive.
    pub fn blob_depot_for_authenticated_read(
        &self,
        completion: &BlobDepotCompletion,
    ) -> Result<AuthenticatedBlobReadDepot<'_>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        BlobDepot::open_authenticated_read(self, completion)
    }

    /// Node-internal full-content verification seam for a still-pending source.
    ///
    /// The returned adapter denies mutation but intentionally consumes no
    /// application-page lease: the caller's durable pending reference and the
    /// adapter's depot lock already exclude lifecycle deletion.
    #[doc(hidden)]
    pub fn blob_depot_for_pending_completion_verification(
        &self,
        source: BlobTransferId,
        completion: &BlobDepotCompletion,
    ) -> Result<AuthenticatedBlobReadDepot<'_>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        BlobDepot::open_authenticated_read_without_lease(self, source, completion)
    }

    /// Mints one exact completion capability for an authenticated pending
    /// network source without opening the unrestricted globally audited depot.
    ///
    /// The common exclusive depot guard is acquired before the pending snapshot. Current
    /// policy, source identity, sealed envelope, transfer plan, owner/backing
    /// binding, import, every committed chunk, and every physical file are
    /// rechecked while the lock remains held. The fixed root must already
    /// exist; this seam never creates it.
    pub fn completed_pending_blob_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        blob: &ContentVerifiedBlobEnvelope,
        manifest_bytes: &[u8],
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<BlobDepotCompletion, StoreError> {
        self.completed_pending_blob_with_eligibility(
            policy,
            source,
            blob,
            manifest_bytes,
            plan,
            BlobContactEligibility::CustodyV1,
        )
    }

    #[doc(hidden)]
    pub fn completed_durable_pending_blob_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        blob: &ContentVerifiedBlobEnvelope,
        manifest_bytes: &[u8],
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<BlobDepotCompletion, StoreError> {
        self.completed_pending_blob_with_eligibility(
            policy,
            source,
            blob,
            manifest_bytes,
            plan,
            BlobContactEligibility::DurableOnly,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn completed_pending_blob_with_eligibility(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        blob: &ContentVerifiedBlobEnvelope,
        manifest_bytes: &[u8],
        plan: &VerifiedBlobTransferPlan,
        eligibility: BlobContactEligibility,
    ) -> Result<BlobDepotCompletion, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let mut depot = BlobDepot::open_network_mutation(self, false)?;
        let read = self.database.begin_read()?;
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?
            .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
        require_blob_contact_eligibility(pending.metadata.lifetime, eligibility)?;
        require_blob_lifetime_visible_read(&read, pending.metadata.lifetime)?;
        require_pending_matches_verified_source(&pending, blob, &pending.sealed)
            .map_err(|_| blob_error(BlobStoreError::CompletionMismatch))?;
        enforce_blob_policy_read(&read, authority, policy, &pending.metadata.header)?;
        require_pending_blob_plan(&pending, plan)?;
        blob.verify_exact_sealed(&pending.sealed)
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        if pending.metadata.transfer_id != source
            || BlobTransferId::new(blob.envelope_id()) != source
            || pending.metadata.semantic_id != BlobSemanticId::new(blob.item_id())
            || pending.metadata.blob_id != blob.blob_id()
            || pending.metadata.manifest_digest != *blob.manifest_digest()
            || pending.route_lineage != *blob.route_lineage().binding()
            || pending.physical_lineage != *blob.physical_lineage().binding()
            || plan.source_envelope().into_bytes() != *source.as_bytes()
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        drop(read);
        depot.completed_blob(blob, manifest_bytes)
    }

    /// Mints one exact completion capability for a retained completed source
    /// without a global Blob audit or root creation.
    ///
    /// This policy-neutral seam is suitable for incremental startup replay:
    /// the caller supplies a source/content-verified envelope, while the Store
    /// rechecks the exact completed projection, acceptance marker, sealed row,
    /// owner/backing binding, finalized import, chunk markers, and files under
    /// the common exclusive depot guard.
    pub fn completed_retained_blob(
        &self,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        manifest_bytes: &[u8],
        sealed: &[u8],
    ) -> Result<BlobDepotCompletion, StoreError> {
        self.completed_retained_blob_with_eligibility(
            projection,
            retention,
            blob,
            manifest_bytes,
            sealed,
            BlobContactEligibility::AllVisible,
            false,
        )
    }

    /// Mints an exact completion capability for a semantic-v8/profile-4
    /// contact only while the retained completed source remains CustodyV1
    /// eligible and lifetime-visible in the same Store read snapshot.
    #[doc(hidden)]
    pub fn custody_v1_completed_retained_blob(
        &self,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        manifest_bytes: &[u8],
        sealed: &[u8],
    ) -> Result<BlobDepotCompletion, StoreError> {
        self.completed_retained_blob_with_eligibility(
            projection,
            retention,
            blob,
            manifest_bytes,
            sealed,
            BlobContactEligibility::CustodyV1,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn completed_retained_blob_with_eligibility(
        &self,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        manifest_bytes: &[u8],
        sealed: &[u8],
        eligibility: BlobContactEligibility,
        strict_contact_outcome: bool,
    ) -> Result<BlobDepotCompletion, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let acceptance_marker = match retention {
            BlobSourceRetention::Completed { acceptance_marker } => acceptance_marker,
            BlobSourceRetention::Pending => {
                return Err(blob_error(BlobStoreError::CompletionMismatch));
            }
        };
        let mut depot = BlobDepot::open_network_mutation(self, false)?;
        let read = self.database.begin_read()?;
        let encoded = read
            .open_table(BLOB_PUBLICATIONS)?
            .get(projection.transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        if strict_contact_outcome
            && lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)?
        {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        let metadata = decode_blob_metadata(&encoded)?;
        if strict_contact_outcome {
            require_blob_contact_eligibility(metadata.lifetime, eligibility)?;
            require_blob_lifetime_visible_read(&read, metadata.lifetime)?;
        }
        let bytes = read.open_table(BLOB_BYTES)?;
        let exact_sealed = bytes
            .get(projection.transfer_id.as_bytes().as_slice())?
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        let marker = read
            .open_table(BLOB_ACCEPTANCE_MARKERS)?
            .get(projection.transfer_id.as_bytes().as_slice())?
            .map(|value| value.value())
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        let sealed_len = u64::try_from(exact_sealed.value().len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let shape = durable_blob_source_shape_read(&read, &metadata, true)?;
        let durable_projection = blob_source_projection(&metadata, sealed_len, shape)?;
        let verified_projection =
            verified_blob_source_projection(blob, sealed_len, metadata.lifetime)?;
        blob.verify_exact_sealed(sealed)
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        if durable_projection != *projection
            || marker != acceptance_marker
            || exact_sealed.value() != sealed
            || BlobTransferId::new(blob.envelope_id()) != projection.transfer_id
            || verified_projection != *projection
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        drop(exact_sealed);
        drop(bytes);
        drop(read);
        depot.completed_blob(blob, manifest_bytes)
    }

    /// Reserves the next Blob publication dot under exact settled policy.
    pub fn reserve_blob_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<BlobReservation, StoreError> {
        self.reserve_blob_with_lifetime_and_sample_policy(
            policy, publisher, topic, scope, None, None,
        )
    }

    #[allow(dead_code)]
    pub(crate) fn reserve_blob_with_lifetime_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        ttl_ms: Option<u64>,
    ) -> Result<BlobReservation, StoreError> {
        self.reserve_blob_with_lifetime_and_sample_policy(
            policy, publisher, topic, scope, ttl_ms, None,
        )
    }

    fn reserve_blob_with_lifetime_and_sample_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        ttl_ms: Option<u64>,
        local_initial_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobReservation, StoreError> {
        if ttl_ms == Some(0) {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "finite Blob TTL must be positive",
            )));
        }
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        if control_principal_revoked_read(&read, publisher)? {
            return Err(blob_error(BlobStoreError::PublisherRevoked(publisher)));
        }
        let previous_counter = read
            .open_table(PUBLISHER_HIGH_WATER)?
            .get(publisher.as_slice())?
            .map_or(0, |value| value.value());
        let counter = previous_counter.checked_add(1).ok_or_else(|| {
            blob_error(BlobStoreError::InvalidPublication(
                "publisher causal counter is exhausted",
            ))
        })?;
        let prefix = event_domain_prefix(topic, scope)?;
        let upper = blob_content_prefix_upper_bound(&prefix)?;
        let frontier = read.open_table(CAUSAL_FRONTIER)?;
        let mut context = VersionVector::default();
        let mut direct_publishers = 0usize;
        for row in frontier.range((
            std::ops::Bound::<&[u8]>::Included(prefix.as_slice()),
            std::ops::Bound::<&[u8]>::Excluded(upper.as_slice()),
        ))? {
            let (key, value) = row?;
            let key = key.value();
            #[cfg(test)]
            record_test_blob_frontier_row();
            if key.len() != prefix.len() + 32 || value.value() == 0 {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "causal frontier contains an invalid Blob-domain row",
                )));
            }
            direct_publishers = direct_publishers
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            if direct_publishers > MAX_CAUSAL_CONTEXT_ENTRIES {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob causal frontier exceeds the proven context bound",
                )));
            }
            let context_publisher: NodeId = key[prefix.len()..].try_into().map_err(|_| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob causal frontier key is invalid",
                ))
            })?;
            context.observe(Dot {
                publisher: context_publisher,
                counter: value.value(),
            });
        }
        if context.counter(&publisher) == 0 && direct_publishers == MAX_CAUSAL_CONTEXT_ENTRIES {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "causal frontier publisher limit reached",
            )));
        }
        Ok(BlobReservation {
            control_policy: *policy,
            publisher,
            topic: topic.clone(),
            scope: scope.clone(),
            ttl_ms,
            local_initial_sample,
            previous_counter,
            counter,
            context,
            durable_counter: false,
        })
    }

    fn reserve_blob_with_lifetime_and_sample_write(
        &self,
        write: &redb::WriteTransaction,
        policy: &ControlPolicySnapshot,
        inputs: BlobReservationInputs<'_>,
    ) -> Result<BlobReservation, StoreError> {
        let BlobReservationInputs {
            publisher,
            topic,
            scope,
            ttl_ms,
            local_initial_sample,
        } = inputs;
        if ttl_ms == Some(0) {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "finite Blob TTL must be positive",
            )));
        }
        let authority = self.require_bound_mission()?;
        require_control_policy_write(write, authority, policy)?;
        if control_principal_revoked_write(write, publisher)? {
            return Err(blob_error(BlobStoreError::PublisherRevoked(publisher)));
        }
        let previous_counter = write
            .open_table(PUBLISHER_HIGH_WATER)?
            .get(publisher.as_slice())?
            .map_or(0, |value| value.value());
        let counter = previous_counter.checked_add(1).ok_or_else(|| {
            blob_error(BlobStoreError::InvalidPublication(
                "publisher causal counter is exhausted",
            ))
        })?;
        let prefix = event_domain_prefix(topic, scope)?;
        let upper = blob_content_prefix_upper_bound(&prefix)?;
        let frontier = write.open_table(CAUSAL_FRONTIER)?;
        let mut context = VersionVector::default();
        let mut direct_publishers = 0usize;
        for row in frontier.range((
            std::ops::Bound::<&[u8]>::Included(prefix.as_slice()),
            std::ops::Bound::<&[u8]>::Excluded(upper.as_slice()),
        ))? {
            let (key, value) = row?;
            let key = key.value();
            if key.len() != prefix.len() + 32 || value.value() == 0 {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "causal frontier contains an invalid Blob-domain row",
                )));
            }
            direct_publishers = direct_publishers
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            if direct_publishers > MAX_CAUSAL_CONTEXT_ENTRIES {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob causal frontier exceeds the proven context bound",
                )));
            }
            let context_publisher: NodeId = key[prefix.len()..].try_into().map_err(|_| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob causal frontier key is invalid",
                ))
            })?;
            context.observe(Dot {
                publisher: context_publisher,
                counter: value.value(),
            });
        }
        if context.counter(&publisher) == 0 && direct_publishers == MAX_CAUSAL_CONTEXT_ENTRIES {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "causal frontier publisher limit reached",
            )));
        }
        Ok(BlobReservation {
            control_policy: *policy,
            publisher,
            topic: topic.clone(),
            scope: scope.clone(),
            ttl_ms,
            local_initial_sample,
            previous_counter,
            counter,
            context,
            durable_counter: false,
        })
    }

    /// Reserves one local publication while binding its trusted initial custody
    /// sample for a later same-transaction finite commit.
    #[doc(hidden)]
    pub fn reserve_local_blob_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publisher: NodeId,
        topic: &Topic,
        scope: &Scope,
        ttl_ms: Option<u64>,
        initial_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobReservation, StoreError> {
        if ttl_ms.is_some() != initial_sample.is_some() {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "local finite Blob reservation requires one initial custody sample",
            )));
        }
        self.reserve_blob_with_lifetime_and_sample_policy(
            policy,
            publisher,
            topic,
            scope,
            ttl_ms,
            initial_sample,
        )
    }

    /// Policy-bound idempotency preflight before allocating a current-epoch variant.
    pub fn blob_for_operation_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobOperationRequest<'_>,
    ) -> Result<Option<StoredBlob>, StoreError> {
        match self.blob_operation_retry_with_policy(policy, request)? {
            BlobOperationRetry::Missing => Ok(None),
            BlobOperationRetry::Active(blob) => Ok(Some(blob)),
            BlobOperationRetry::Retired(_) => Err(blob_error(BlobStoreError::ExpiredOrRetired)),
        }
    }

    /// Resolves one exact publisher-qualified Blob operation under current policy.
    pub fn blob_for_owned_operation_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        owner: &BlobOperationOwner,
        intent: &BlobPublicationIntent,
    ) -> Result<Option<StoredBlob>, StoreError> {
        if owner.publisher != intent.publisher() {
            return Err(blob_error(BlobStoreError::OperationConflict));
        }
        let request = BlobOperationRequest::new(&owner.operation, intent);
        self.blob_for_operation_with_policy(policy, &request)
    }

    /// Resolves the publisher-qualified result before the caller can know the
    /// content-derived intent. The caller must compare every immutable request
    /// field before returning the result.
    pub fn blob_for_owner_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        owner: &BlobOperationOwner,
    ) -> Result<Option<StoredBlob>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        if control_principal_revoked_read(&read, owner.publisher)? {
            return Err(blob_error(BlobStoreError::PublisherRevoked(
                owner.publisher,
            )));
        }
        let owner_key = blob_operation_owner_key(owner)?;
        let encoded = read
            .open_table(BLOB_OPERATIONS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec());
        if let Some(encoded) = encoded.as_deref()
            && lifecycle::operation_record_is_retired(encoded).map_err(blob_error)?
        {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        let transfer = encoded
            .as_deref()
            .map(decode_blob_operation_record)
            .transpose()?
            .map(|record| record.transfer_id);
        transfer
            .map(|transfer| load_blob_from_read(&read, transfer))
            .transpose()
            .map(Option::flatten)
    }

    /// Resolves the canonical publication associated with one stable local
    /// application token, withholding identities outside the exact selector.
    pub fn blob_for_local_publication_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publication_id: BlobPublicationStreamId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<Option<StoredBlob>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let mut cache = self
            .blob_operation_publication_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let operations = read.open_table(BLOB_OPERATIONS)?;
        let publication_key = *publication_id.as_bytes();
        let matched = if let Some(keys) = cache.as_mut() {
            let Some(owner_key) = keys.get(&publication_key).cloned() else {
                return Ok(None);
            };
            let encoded = operations
                .get(owner_key.as_slice())?
                .map(|value| value.value().to_vec());
            let Some(encoded) = encoded else {
                keys.remove(&publication_key);
                return Ok(None);
            };
            let owner = decode_blob_operation_owner_key(&owner_key)?;
            if local_blob_publication_stream_id(owner.publisher, owner.operation.as_bytes())
                != publication_id
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "cached Blob operation publication ID is invalid",
                )));
            }
            Some((owner, encoded))
        } else {
            #[cfg(test)]
            self.blob_operation_publication_scans
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut keys = BTreeMap::new();
            let mut matched = None;
            for row in operations.iter()? {
                let (key, value) = row?;
                let owner = decode_blob_operation_owner_key(key.value())?;
                let row_publication_id =
                    local_blob_publication_stream_id(owner.publisher, owner.operation.as_bytes());
                if keys
                    .insert(*row_publication_id.as_bytes(), key.value().to_vec())
                    .is_some()
                {
                    return Err(blob_error(BlobStoreError::OperationConflict));
                }
                if row_publication_id == publication_id {
                    matched = Some((owner, value.value().to_vec()));
                }
            }
            *cache = Some(keys);
            matched
        };
        drop(operations);
        drop(cache);
        let publications = read.open_table(BLOB_PUBLICATIONS)?;
        if let Some((owner, encoded)) = matched {
            let retired = lifecycle::operation_record_is_retired(&encoded).map_err(blob_error)?;
            let metadata = if retired {
                let Some(metadata) = retired_blob_operation_metadata(
                    &publications,
                    lifecycle::publication_encoding_read(&read)?,
                    &owner,
                    &encoded,
                )?
                else {
                    // Operation and publication retention expire independently.
                    // Without publication metadata, no selector can be proven.
                    return Ok(None);
                };
                metadata
            } else {
                let operation = decode_blob_operation_record(&encoded)?;
                let publication = publications
                    .get(operation.transfer_id.as_bytes().as_slice())?
                    .ok_or_else(|| {
                        blob_error(BlobStoreError::SchemaInvariant(
                            "Blob operation publication is missing",
                        ))
                    })?;
                decode_blob_metadata(publication.value())?
            };
            if &metadata.header.topic != topic || &metadata.header.scope != scope {
                return Ok(None);
            }
            if control_principal_revoked_read(&read, owner.publisher)? {
                return Err(blob_error(BlobStoreError::PublisherRevoked(
                    owner.publisher,
                )));
            }
            if retired {
                return Err(blob_error(BlobStoreError::ExpiredOrRetired));
            }
            return load_blob_from_read(&read, metadata.transfer_id);
        }
        Ok(None)
    }

    pub(crate) fn blob_operation_retry_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobOperationRequest<'_>,
    ) -> Result<BlobOperationRetry, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let owner_key = blob_operation_owner_key(&blob_operation_owner_for_request(request))?;
        let existing_encoded = read
            .open_table(BLOB_OPERATIONS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec());
        if let Some(encoded) = existing_encoded.as_deref()
            && let Some((reason, _, operation_digest, intent_digest, _)) =
                lifecycle::operation_retirement(encoded).map_err(blob_error)?
        {
            if operation_digest != Sha256::digest(&owner_key).as_slice() {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob operation digest differs from its key",
                )));
            }
            return if intent_digest == request.intent.digest() {
                Ok(BlobOperationRetry::Retired(reason))
            } else {
                Err(blob_error(BlobStoreError::OperationConflict))
            };
        }
        if control_principal_revoked_read(&read, request.intent.publisher)? {
            return Err(blob_error(BlobStoreError::PublisherRevoked(
                request.intent.publisher,
            )));
        }
        let existing = existing_encoded
            .as_deref()
            .map(|value| {
                decode_blob_operation_record(value).map_err(|error| {
                    blob_preflight_decode_error(error, "Blob operation row is malformed")
                })
            })
            .transpose()?;
        match existing {
            Some(existing) if existing.intent_digest != request.intent.digest() => {
                Err(blob_error(BlobStoreError::OperationConflict))
            }
            Some(existing) => load_blob_from_read(&read, existing.transfer_id)
                .map_err(|error| {
                    blob_preflight_decode_error(
                        error,
                        "Blob operation publication row is malformed",
                    )
                })?
                .map_or_else(
                    || {
                        Err(blob_error(BlobStoreError::SchemaInvariant(
                            "Blob operation points to a missing publication",
                        )))
                    },
                    |blob| Ok(BlobOperationRetry::Active(blob)),
                ),
            None => Ok(BlobOperationRetry::Missing),
        }
    }

    /// Resolves one operation without treating persisted metadata as live authority.
    pub fn blob_for_operation(
        &self,
        operation: &BlobOperationKey,
    ) -> Result<Option<StoredBlob>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let operations = read.open_table(BLOB_OPERATIONS)?;
        let mut encoded = None;
        for row in operations.iter()? {
            let (key, value) = row?;
            let owner = decode_blob_operation_owner_key(key.value())?;
            if owner.operation != *operation {
                continue;
            }
            if encoded.is_some() {
                return Err(blob_error(BlobStoreError::OperationConflict));
            }
            encoded = Some(value.value().to_vec());
        }
        if let Some(encoded) = encoded.as_deref()
            && lifecycle::operation_record_is_retired(encoded).map_err(blob_error)?
        {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        let transfer = encoded
            .as_deref()
            .map(decode_blob_operation_record)
            .transpose()?
            .map(|record| record.transfer_id);
        transfer
            .map(|transfer| load_blob_from_read(&read, transfer))
            .transpose()
            .map(Option::flatten)
    }

    /// Privileged raw lookup by exact source-envelope transfer identity.
    pub fn get_blob(&self, transfer_id: BlobTransferId) -> Result<Option<StoredBlob>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        load_blob_from_read(&read, transfer_id)
    }

    /// Returns the current finite life of one exact live Blob publication.
    /// `None` means that the publication is durable.
    #[doc(hidden)]
    pub fn blob_remaining_life(
        &self,
        transfer_id: BlobTransferId,
        sample: aster_mesh::CustodySample,
    ) -> Result<Option<u64>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let publications = read.open_table(BLOB_PUBLICATIONS)?;
        let publication = publications
            .get(transfer_id.as_bytes().as_slice())?
            .ok_or_else(|| blob_error(BlobStoreError::NotFound))?;
        if decode_retired_blob_metadata(publication.value())?.is_some() {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        let metadata = decode_blob_metadata(publication.value())?;
        let continuity = custody::lower_bound_continuity_read(&read)?;
        match evaluate_blob_lifetime(metadata.lifetime, continuity, Some(sample))? {
            BlobLifetimeEvaluation::Durable => Ok(None),
            BlobLifetimeEvaluation::FiniteLive { remaining_ms, .. } => Ok(Some(remaining_ms)),
            BlobLifetimeEvaluation::FiniteIndeterminate { .. }
            | BlobLifetimeEvaluation::FiniteExpired { .. } => {
                Err(blob_error(BlobStoreError::ExpiredOrRetired))
            }
        }
    }

    /// Resolves one exact transfer only when its authenticated selector matches.
    pub fn blob_for_transfer_selector(
        &self,
        transfer_id: BlobTransferId,
        topic: &Topic,
        scope: &Scope,
    ) -> Result<Option<StoredBlob>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let publications = read.open_table(BLOB_PUBLICATIONS)?;
        let Some(publication) = publications.get(transfer_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let metadata =
            if let Some((metadata, _)) = decode_retired_blob_metadata(publication.value())? {
                metadata
            } else {
                decode_blob_metadata(publication.value())?
            };
        if &metadata.header.topic != topic || &metadata.header.scope != scope {
            return Ok(None);
        }
        load_blob_from_read(&read, transfer_id)
    }

    /// Privileged raw lookup by source-authenticated semantic publication identity.
    pub fn blob_by_semantic_id(
        &self,
        semantic_id: BlobSemanticId,
    ) -> Result<Option<StoredBlob>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let transfer = read
            .open_table(BLOB_SEMANTIC_ITEMS)?
            .get(semantic_id.as_bytes().as_slice())?
            .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
            .transpose()?;
        transfer
            .map(|transfer| load_blob_from_read(&read, transfer))
            .transpose()
            .map(Option::flatten)
    }

    /// Prepares every retained signed publication for one immutable Blob.
    pub fn prepare_blob_read_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        topic: &Topic,
        scope: &Scope,
        blob_id: BlobId,
    ) -> Result<BlobReadPlan, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        blob_read_plan_read(&read, *policy, topic, scope, blob_id).map_err(|error| {
            blob_preflight_decode_error(error, "Blob read projection row is malformed")
        })
    }

    /// Rechecks exact policy and the complete freshly verified Blob publication set.
    pub fn require_blob_read_plan_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        plan: &BlobReadPlan,
    ) -> Result<(), StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        if policy != plan.control_policy() {
            return Err(blob_error(BlobStoreError::ReadPlanChanged));
        }
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let current =
            blob_read_plan_read(&read, *policy, plan.topic(), plan.scope(), plan.blob_id())?;
        if current != *plan {
            return Err(blob_error(BlobStoreError::ReadPlanChanged));
        }
        Ok(())
    }

    /// Exact-loads one projection-only read candidate under the same settled
    /// policy, cloning only that source's sealed envelope bytes.
    pub fn load_blob_read_candidate_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        candidate: &BlobReadCandidate,
    ) -> Result<StoredBlob, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let stored = load_blob_from_read(&read, candidate.projection.transfer_id)?
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        let encoded = read
            .open_table(BLOB_PUBLICATIONS)?
            .get(candidate.projection.transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        let metadata = decode_blob_metadata(&encoded)?;
        let shape = durable_blob_source_shape_read(&read, &metadata, true)?;
        let sealed_len = u64::try_from(stored.sealed.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        if stored.acceptance_marker != candidate.acceptance_marker
            || blob_source_projection(&metadata, sealed_len, shape)? != candidate.projection
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        Ok(stored)
    }

    /// Returns a typed, disjoint inventory of signed Blob publication transfers.
    pub fn blob_inventory(&self) -> Result<Vec<BlobTransferId>, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let table = read.open_table(BLOB_PUBLICATIONS)?;
        let mut inventory = Vec::with_capacity(
            usize::try_from(table.len()?).map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        );
        for row in table.iter()? {
            let (key, value) = row?;
            if lifecycle::publication_record_is_retired(value.value()).map_err(blob_error)? {
                continue;
            }
            let metadata = decode_blob_metadata(value.value())?;
            if !blob_lifetime_is_visible_read(&read, metadata.lifetime)? {
                continue;
            }
            inventory.push(parse_blob_transfer_id(
                "Blob publication table",
                key.value(),
            )?);
        }
        Ok(inventory)
    }

    /// Returns audited redb counters and verifies every marked depot artifact.
    pub fn blob_stats(&self) -> Result<BlobStoreStats, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let stats = inspect_blob_tables_read(&read)?.stats;
        depot::audit_depot_read(
            &read,
            &self.path,
            self.backing_identity,
            self.blob_depot_owner_token,
            stats,
        )?;
        Ok(stats)
    }

    /// Returns a sanitized audited snapshot of pending exact-manifest
    /// reclamation and the permanent lifecycle authorities it cannot recover.
    pub fn blob_gc_status(
        &self,
        sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobGcStatus, StoreError> {
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let stats = inspect_blob_tables_read(&read)?.stats;
        let lifecycle_usage = lifecycle::inspect_blob_lifecycle_read(&read)?;
        let deletion =
            deletion::audit_blob_deletion_read(&read, Some(self.blob_depot_owner_binding))?;
        let mut retry_attempts = 0u64;
        let mut oldest_pending_age_ms = None;
        let mut oldest_pending_age_is_lower_bound = false;
        let mut oldest_retirement_age_ms = None;
        let mut oldest_retirement_age_is_lower_bound = false;
        let mut observe_retirement_age = |age: lifecycle::RetirementAge| {
            let projection = age.project(sample).map_err(blob_error)?;
            oldest_retirement_age_is_lower_bound |= projection.is_lower_bound;
            match oldest_retirement_age_ms {
                None => oldest_retirement_age_ms = Some(projection.age.cumulative_age_ms()),
                Some(oldest) if projection.age.cumulative_age_ms() > oldest => {
                    oldest_retirement_age_ms = Some(projection.age.cumulative_age_ms());
                }
                Some(_) => {}
            }
            Ok::<(), StoreError>(())
        };
        for row in read.open_table(BLOB_PUBLICATIONS)?.iter()? {
            let (_, value) = row?;
            if let Some((_, _, age)) =
                lifecycle::publication_retirement(value.value()).map_err(blob_error)?
            {
                observe_retirement_age(age)?;
            }
        }
        for row in read.open_table(BLOB_OPERATIONS)?.iter()? {
            let (_, value) = row?;
            if let Some((_, _, _, _, age)) =
                lifecycle::operation_retirement(value.value()).map_err(blob_error)?
            {
                observe_retirement_age(age)?;
            }
        }
        let mut next_retry_turn = None;
        let mut last_failure = None;
        let mut last_failure_order = None;
        for manifest in deletion.manifests.values() {
            retry_attempts = retry_attempts
                .checked_add(u64::from(manifest.retry.attempts))
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            let age = deletion::project_blob_deletion_age_read(&read, manifest.age, sample)?;
            oldest_pending_age_is_lower_bound |= age.continuity_lost;
            match oldest_pending_age_ms {
                None => {
                    oldest_pending_age_ms = Some(age.cumulative_age_ms);
                }
                Some(oldest) if age.cumulative_age_ms > oldest => {
                    oldest_pending_age_ms = Some(age.cumulative_age_ms);
                }
                Some(_) => {}
            }
            if manifest.retry.next_retry_turn != 0
                && next_retry_turn.is_none_or(|turn| manifest.retry.next_retry_turn < turn)
            {
                next_retry_turn = Some(manifest.retry.next_retry_turn);
            }
            if let (Some(failure_turn), Some(category)) =
                (manifest.retry.failure_turn(), manifest.retry.category)
                && last_failure_order.is_none_or(|(turn, variant)| {
                    (failure_turn, manifest.variant_id) > (turn, variant)
                })
            {
                last_failure_order = Some((failure_turn, manifest.variant_id));
                last_failure = Some(match category {
                    deletion::BlobDeletionFailureCategory::VariantDirectoryAccess => {
                        BlobGcFailureCategory::VariantDirectoryAccess
                    }
                    deletion::BlobDeletionFailureCategory::ChunkUnlink => {
                        BlobGcFailureCategory::ChunkUnlink
                    }
                    deletion::BlobDeletionFailureCategory::ChunkDirectorySync => {
                        BlobGcFailureCategory::ChunkDirectorySync
                    }
                    deletion::BlobDeletionFailureCategory::VariantDirectoryRemove => {
                        BlobGcFailureCategory::VariantDirectoryRemove
                    }
                    deletion::BlobDeletionFailureCategory::DepotDirectorySync => {
                        BlobGcFailureCategory::DepotDirectorySync
                    }
                });
            }
        }
        let retry_state = match next_retry_turn {
            None => BlobGcRetryState::Idle,
            Some(turn) if turn <= deletion.stats.maintenance_turn.saturating_add(1) => {
                BlobGcRetryState::Ready
            }
            Some(_) => BlobGcRetryState::Deferred,
        };
        let limits = self.blob_lifecycle_limits;
        Ok(BlobGcStatus {
            deletion_pending_files: deletion.stats.charged_files,
            deletion_pending_bytes: deletion.stats.charged_committed_bytes,
            retry_attempts,
            oldest_pending_age_ms,
            oldest_pending_age_is_lower_bound,
            retained_publication_records: lifecycle_usage.retired_publication_rows,
            retained_operation_records: lifecycle_usage.retired_operation_rows,
            oldest_retirement_age_ms,
            oldest_retirement_age_is_lower_bound,
            maintenance_turn: deletion.stats.maintenance_turn,
            next_retry_turn,
            retry_state,
            last_failure,
            lineage_fence_rows: stats.lineage_fences,
            lineage_fence_bytes: stats.lineage_fence_bytes,
            lineage_fence_row_cap: limits.max_lineage_rows(),
            lineage_fence_byte_cap: limits.max_lineage_bytes(),
            replay_fence_rows: stats.replay_fences,
            replay_fence_bytes: stats.replay_fence_bytes,
            replay_fence_row_cap: limits.max_replay_rows(),
            replay_fence_byte_cap: limits.max_replay_bytes(),
            publication_lifecycle_rows: stats.publication_lifecycle_rows,
            publication_lifecycle_row_cap: limits.max_publication_rows(),
        })
    }

    /// Returns the nearest retained-record deadline in the supplied custody
    /// clock domain for the node runtime's private wake scheduler.
    ///
    /// This is implementation-only coordination between the selected runtime
    /// and its local store. It does not expose a caller-selected lifetime,
    /// trigger maintenance, or alter Blob protocol semantics.
    #[doc(hidden)]
    pub fn nearest_blob_retention_deadline(
        &self,
        current: aster_mesh::CustodySample,
    ) -> Result<Option<aster_mesh::CustodySample>, StoreError> {
        self.require_live()?;
        let read = self.database.begin_read()?;
        let retention = lifecycle::nearest_retention_deadline_read(&read, current.clock_id)?
            .map(|(deadline, _)| deadline);
        let ttl = custody::lower_bound_continuity_read(&read)?
            .filter(|continuity| continuity.sample.clock_id == current.clock_id)
            .map(|continuity| lifecycle::nearest_ttl_deadline_read(&read, continuity))
            .transpose()?
            .flatten();
        Ok(match (retention, ttl) {
            (Some(left), Some(right)) if right.tick_ms < left.tick_ms => Some(right),
            (Some(left), _) => Some(left),
            (None, right) => right,
        })
    }

    /// Atomically stages one complete source-authenticated manifest and its
    /// exact canonical carrier plan without making an application publication.
    pub fn stage_verified_blob_source_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<BlobSourceStageOutcome, StoreError> {
        self.stage_verified_blob_source_with_lifetime_bound(
            policy,
            blob,
            sealed,
            plan,
            None,
            LEGACY_BLOB_NETWORK_SOURCE_LIMITS,
        )
    }

    #[doc(hidden)]
    pub fn stage_verified_profile5_blob_source_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<BlobSourceStageOutcome, StoreError> {
        self.stage_verified_blob_source_with_lifetime_bound(
            policy,
            blob,
            sealed,
            plan,
            None,
            PROFILE5_BLOB_NETWORK_SOURCE_LIMITS,
        )
    }

    /// Store-side finite admission seam. The non-clone verified capability is
    /// consumed so raw decoded claim fields can never authorize provenance.
    ///
    /// A decoded raw claim is deliberately the wrong authority type:
    ///
    /// ```compile_fail
    /// use aster_mesh::{BlobCustodyClaimV1, ContentVerifiedBlobEnvelope, CustodySample,
    ///     VerifiedBlobTransferPlan};
    /// use aster_redb_store::{ControlPolicySnapshot, Store};
    /// fn raw_claim_cannot_stage(
    ///     store: &Store,
    ///     policy: &ControlPolicySnapshot,
    ///     blob: &ContentVerifiedBlobEnvelope,
    ///     sealed: &[u8],
    ///     plan: &VerifiedBlobTransferPlan,
    ///     raw: BlobCustodyClaimV1,
    ///     sample: CustodySample,
    /// ) {
    ///     let _ = store.stage_verified_finite_blob_source_with_policy(
    ///         policy, blob, sealed, plan, raw, sample,
    ///     );
    /// }
    /// ```
    #[doc(hidden)]
    pub fn stage_verified_finite_blob_source_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        plan: &VerifiedBlobTransferPlan,
        verified: VerifiedBlobCustodyClaimV1,
        receiver_sample: aster_mesh::CustodySample,
    ) -> Result<BlobSourceStageOutcome, StoreError> {
        self.stage_verified_blob_source_with_lifetime_bound(
            policy,
            blob,
            sealed,
            plan,
            Some(VerifiedFiniteBlobAdmission::from_verified(
                verified,
                receiver_sample,
            )),
            LEGACY_BLOB_NETWORK_SOURCE_LIMITS,
        )
    }

    /// Semantic-v9/profile-5 finite admission. The authenticated sender age is
    /// imported into this receiver's local monotonic custody continuity; the
    /// sender clock identity is never persisted as local time authority.
    #[doc(hidden)]
    pub fn stage_verified_finite_blob_source_v2_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        plan: &VerifiedBlobTransferPlan,
        verified: VerifiedBlobCustodyClaimV2,
        receiver_sample: aster_mesh::CustodySample,
    ) -> Result<BlobSourceStageOutcome, StoreError> {
        self.stage_verified_blob_source_with_lifetime_bound(
            policy,
            blob,
            sealed,
            plan,
            Some(VerifiedFiniteBlobAdmission::from_verified_v2(
                verified,
                receiver_sample,
            )),
            PROFILE5_BLOB_NETWORK_SOURCE_LIMITS,
        )
    }

    /// Test-fixture-only finite staging seam.
    ///
    /// This cannot mint runtime/contact authority. It derives every immutable
    /// claim field and the positive TTL from an already content-verified exact
    /// source, fixes provenance to semantic-v8 `profile-4`, and delegates
    /// immediately to the production staging transaction.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn test_stage_verified_finite_blob_source_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        plan: &VerifiedBlobTransferPlan,
        forwarding_age_ms: u64,
        receiver_sample: aster_mesh::CustodySample,
    ) -> Result<BlobSourceStageOutcome, StoreError> {
        let ttl_ms = blob.ttl_ms().ok_or_else(|| {
            blob_error(BlobStoreError::InvalidPublication(
                "finite Blob fixture source is missing its signed TTL",
            ))
        })?;
        let admission = VerifiedFiniteBlobAdmission::for_test(
            blob.envelope_id(),
            u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            blob.item_id(),
            blob.blob_id(),
            blob.priority(),
            ttl_ms,
            forwarding_age_ms,
            receiver_sample,
        );
        self.stage_verified_blob_source_with_lifetime_bound(
            policy,
            blob,
            sealed,
            plan,
            Some(admission),
            LEGACY_BLOB_NETWORK_SOURCE_LIMITS,
        )
    }

    /// Test-only staging seam for retained received-provenance filtering.
    ///
    /// Runtime authority cannot call this without the non-default `test-utils`
    /// feature. Immutable source fields and the signed TTL still come from the
    /// exact content-verified source; only the private historical contact
    /// provenance is selected by the fixture.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn test_stage_finite_blob_source_with_network_provenance_for_policy(
        &self,
        policy: &ControlPolicySnapshot,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        plan: &VerifiedBlobTransferPlan,
        forwarding_age_ms: u64,
        receiver_sample: aster_mesh::CustodySample,
        semantic_version: u16,
        profile_id: u16,
    ) -> Result<BlobSourceStageOutcome, StoreError> {
        let ttl_ms = blob.ttl_ms().ok_or_else(|| {
            blob_error(BlobStoreError::InvalidPublication(
                "finite Blob fixture source is missing its signed TTL",
            ))
        })?;
        let admission = VerifiedFiniteBlobAdmission::for_test_with_network_provenance(
            blob.envelope_id(),
            u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            blob.item_id(),
            blob.blob_id(),
            blob.priority(),
            ttl_ms,
            forwarding_age_ms,
            receiver_sample,
            semantic_version,
            profile_id,
        );
        self.stage_verified_blob_source_with_lifetime_bound(
            policy,
            blob,
            sealed,
            plan,
            Some(admission),
            if semantic_version == 9 && profile_id == 5 {
                PROFILE5_BLOB_NETWORK_SOURCE_LIMITS
            } else {
                LEGACY_BLOB_NETWORK_SOURCE_LIMITS
            },
        )
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[allow(
        dead_code,
        reason = "legacy-bound fixture seam is exercised by Store unit tests"
    )]
    fn stage_verified_blob_source_with_lifetime(
        &self,
        policy: &ControlPolicySnapshot,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        plan: &VerifiedBlobTransferPlan,
        finite: Option<VerifiedFiniteBlobAdmission>,
    ) -> Result<BlobSourceStageOutcome, StoreError> {
        self.stage_verified_blob_source_with_lifetime_bound(
            policy,
            blob,
            sealed,
            plan,
            finite,
            LEGACY_BLOB_NETWORK_SOURCE_LIMITS,
        )
    }

    fn stage_verified_blob_source_with_lifetime_bound(
        &self,
        policy: &ControlPolicySnapshot,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        plan: &VerifiedBlobTransferPlan,
        finite: Option<VerifiedFiniteBlobAdmission>,
        limits: BlobNetworkSourceLimits,
    ) -> Result<BlobSourceStageOutcome, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        if sealed.len() > limits.source_len {
            return Err(blob_error(BlobStoreError::NetworkSourceTooLarge {
                sealed_len: sealed.len(),
                limit: limits.source_len,
            }));
        }
        blob.verify_exact_sealed(sealed)
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        blob.verify_exact_manifest(plan.manifest_bytes())
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        if blob.mission_authority_id() != authority
            || plan.source_envelope().into_bytes() != blob.envelope_id()
            || plan.manifest() != blob.manifest()
            || plan.manifest_digest() != blob.manifest_digest()
            || plan.physical_lineage() != blob.physical_lineage()
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
        let manifest = plan.manifest();
        if manifest.total_len() > limits.total_len || manifest.chunk_count() > limits.chunks {
            return Err(blob_error(BlobStoreError::NetworkBlobTooLarge {
                total_len: manifest.total_len(),
                chunk_count: manifest.chunk_count(),
                max_total_len: limits.total_len,
                max_chunks: limits.chunks,
            }));
        }

        let mut carriers = Vec::with_capacity(
            usize::try_from(manifest.chunk_count())
                .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        );
        for index in 0..manifest.chunk_count() {
            let core_id = plan
                .carrier_id(index)
                .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
            let object = BlobCarrierObjectId::new(core_id.wire_bytes()).map_err(blob_error)?;
            let total_len = plan
                .carrier_total_len(object.as_bytes())
                .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
            if total_len == 0 || total_len > MAX_BLOB_NETWORK_CARRIER_BYTES {
                return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                    "authenticated carrier total violates the store bound",
                )));
            }
            carriers.push(PendingBlobCarrierRecord {
                object,
                total_len,
                index,
            });
        }
        carriers.sort_unstable_by_key(|carrier| carrier.object);
        if carriers
            .windows(2)
            .any(|pair| pair[0].object == pair[1].object)
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }

        let header = blob.header().clone();
        validate_blob_header(&header)?;
        let transfer_id = BlobTransferId::new(blob.envelope_id());
        if let Some(verified) = finite.as_ref() {
            if verified.source_transfer_id != *transfer_id.as_bytes()
                || verified.source_len
                    != u64::try_from(sealed.len())
                        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
                || verified.publication_id != blob.item_id()
                || verified.blob_id != blob.blob_id()
                || verified.priority != header.priority
                || header.ttl_ms != Some(verified.ttl_ms)
            {
                return Err(blob_error(BlobStoreError::PendingSourceConflict));
            }
        } else if header.ttl_ms.is_some() {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "finite network Blob requires verified custody authority",
            )));
        }
        let metadata = BlobMetadata {
            transfer_id,
            semantic_id: BlobSemanticId::new(blob.item_id()),
            blob_id: blob.blob_id(),
            variant_id: blob_variant_id(
                blob.blob_id(),
                manifest.content_group(),
                manifest.content_epoch(),
            ),
            manifest_digest: *blob.manifest_digest(),
            route_lineage: Some(*blob.route_lineage().binding()),
            physical_lineage: Some(*blob.physical_lineage().binding()),
            lifetime: BlobLifetime::Durable,
            header,
        };
        let mut pending = PendingBlobSourceRecord {
            pending_acceptance_order: 0,
            metadata,
            route_lineage: *blob.route_lineage().binding(),
            physical_lineage: *blob.physical_lineage().binding(),
            authenticated_source_binding: [0; 32],
            carriers,
            sealed: sealed.to_vec(),
        };
        // Ensure the mission-bound depot root/owner marker exists before the
        // redb import becomes durable, while retaining the single-owner lock.
        let _depot_guard = BlobDepot::open_network_mutation(self, true)?;
        self.require_live()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let admission_continuity = if let Some(verified) = finite.as_ref() {
            let continuity = custody::observe_continuity_write(&write, verified.receiver_sample)?;
            pending.metadata.lifetime = BlobLifetime::Finite {
                ttl_ms: verified.ttl_ms,
                age: custody::LowerBoundAgeCheckpoint {
                    cumulative_age_ms: verified.forwarding_age_ms,
                    checkpoint: Some(continuity.sample()),
                    continuity_generation: continuity.generation(),
                    continuity_lost: false,
                },
                provenance: verified.provenance,
            };
            Some(custody::LowerBoundContinuity {
                generation: continuity.generation(),
                sample: continuity.sample(),
            })
        } else {
            None
        };
        synchronize_blob_policy_generation_write(&write)?;
        pending.metadata.lifetime =
            lifecycle::project_lifetime_for_policy_write(&write, pending.metadata.lifetime)?;
        pending.authenticated_source_binding =
            pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed)?;
        require_pending_matches_verified_source(&pending, blob, sealed)?;
        pressure::require_variant_write(&write, pending.metadata.variant_id)?;
        enforce_blob_policy_write(&write, authority, policy, &pending.metadata.header)?;
        let staging = blob_network_staging_usage_write(&write, authority)?;
        let owner_binding = depot::require_depot_owner_binding_write(
            &write,
            &self.path,
            self.backing_identity,
            self.blob_depot_owner_token,
        )?;
        let replay_fence = blob_replay_fence(&pending.metadata, &pending.sealed)?;
        let candidate_expired = matches!(
            evaluate_blob_lifetime(
                pending.metadata.lifetime,
                admission_continuity,
                finite.as_ref().map(|verified| verified.receiver_sample),
            )?,
            BlobLifetimeEvaluation::FiniteExpired { .. }
        );
        let publication_encoded = write
            .open_table(BLOB_PUBLICATIONS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let publication_retired = publication_encoded
            .as_deref()
            .map(lifecycle::publication_record_is_retired)
            .transpose()
            .map_err(blob_error)?
            .unwrap_or(false);
        if publication_retired {
            if lifecycle::check_replay_fence(&write, replay_fence)?
                != lifecycle::ReplayFenceStatus::Exact
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob publication is missing its replay fence",
                )));
            }
            return Ok(BlobSourceStageOutcome::Duplicate);
        }

        if publication_encoded.is_some() {
            let accepted = load_blob_from_write(&write, transfer_id)?.ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "live Blob publication disappeared during duplicate merge",
                ))
            })?;
            let accepted_encoded = publication_encoded
                .as_ref()
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "accepted Blob publication disappeared during duplicate merge",
                    ))
                })?
                .clone();
            let accepted_metadata = decode_blob_metadata(&accepted_encoded)?;
            if accepted.semantic_id != pending.metadata.semantic_id
                || accepted.blob_id != pending.metadata.blob_id
                || accepted.variant_id != pending.metadata.variant_id
                || accepted.manifest_digest != pending.metadata.manifest_digest
                || accepted.route_lineage != Some(pending.route_lineage)
                || accepted.physical_lineage != Some(pending.physical_lineage)
                || accepted.header != pending.metadata.header
                || accepted.sealed != pending.sealed
            {
                return Err(blob_error(BlobStoreError::PendingSourceConflict));
            }
            let merged = merge_blob_lifetime(
                accepted_metadata.lifetime,
                pending.metadata.lifetime,
                admission_continuity,
                finite.as_ref().map(|verified| verified.receiver_sample),
            )?;
            let merged = lifecycle::project_lifetime_for_policy_write(&write, merged)?;
            let merged_accepted_expired = matches!(
                evaluate_blob_lifetime(
                    merged,
                    admission_continuity,
                    finite.as_ref().map(|verified| verified.receiver_sample),
                )?,
                BlobLifetimeEvaluation::FiniteExpired { .. }
            );
            if merged != accepted_metadata.lifetime {
                lifecycle::replace_policy_ttl_deadline_write(
                    &write,
                    transfer_id,
                    lifecycle::TtlDeadlineKind::LivePublication,
                    Some(accepted_metadata.lifetime),
                    Some(merged),
                    self.blob_lifecycle_limits,
                )?;
                let mut metadata = accepted_metadata;
                metadata.lifetime = merged;
                let payload = encode_blob_metadata(metadata)?;
                let replacement =
                    lifecycle::replace_live_publication_payload(&accepted_encoded, &payload)?;
                write
                    .open_table(BLOB_PUBLICATIONS)?
                    .insert(transfer_id.as_bytes().as_slice(), replacement.as_slice())?;
                pressure::rekey_publication_lifetime_write(&write, transfer_id)?;
            }
            lifecycle::require_lineage_fence(
                &write,
                pending.metadata.variant_id,
                pending.physical_lineage,
                owner_binding,
            )?;
            if lifecycle::check_replay_fence(&write, replay_fence)?
                != lifecycle::ReplayFenceStatus::Exact
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "accepted Blob publication is missing its replay fence",
                )));
            }
            lifecycle::require_publication_row(&write)?;
            lifecycle::require_variant_reference(
                &write,
                pending.metadata.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                transfer_id,
            )?;
            if merged_accepted_expired {
                let mut charge = MaintenanceCharge::new(
                    contact_expiry_retirement_budget(self.blob_lifecycle_limits)
                        .map_err(blob_error)?,
                    0,
                    0,
                );
                let mut remaining_operations = MAX_BLOB_OPERATIONS;
                let retirement = plan_blob_publication_retirement_write(
                    &write,
                    self.blob_lifecycle_limits,
                    transfer_id,
                    lifecycle::RetirementReason::Expired,
                    PublicationPressurePreflight::Required,
                    finite.as_ref().map(|verified| verified.receiver_sample),
                    &mut charge,
                    &mut remaining_operations,
                )?
                .ok_or_else(|| blob_error(BlobStoreError::InvalidMaintenanceBudget))?;
                apply_blob_publication_retirement_plan_write(
                    &write,
                    self.blob_lifecycle_limits,
                    retirement,
                    PublicationPressureApply::RefreshVariant,
                )?;
            }
            write.commit()?;
            return Ok(BlobSourceStageOutcome::Duplicate);
        }
        if lifecycle::check_replay_fence(&write, replay_fence)?
            == lifecycle::ReplayFenceStatus::Exact
        {
            if !lifecycle::expired_replay_causal_fence_matches(
                &write,
                pending.metadata.header.stamp.dot,
                &causal_frontier_key(
                    &pending.metadata.header.topic,
                    &pending.metadata.header.scope,
                    pending.metadata.header.stamp.dot.publisher,
                )?,
            )? {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "retained Blob replay fence is missing its live publication",
                )));
            }
            // The bounded publication may have retired and expired while this
            // permanent exact-source replay authority remains.  Preserve the
            // existing wire duplicate outcome without recreating any source,
            // pending, publication, or operation state.
            return Ok(BlobSourceStageOutcome::Duplicate);
        }
        if transfer_id_exists_outside_blob(&write, transfer_id.as_bytes())? {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *transfer_id.as_bytes(),
            });
        }

        let existing_bytes = write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let existing = existing_bytes
            .as_deref()
            .map(decode_pending_blob_source)
            .transpose()?;
        if candidate_expired && existing.is_none() {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        if let Some(existing) = existing.as_ref() {
            pending.pending_acceptance_order = existing.pending_acceptance_order;
            let merged = merge_blob_lifetime(
                existing.metadata.lifetime,
                pending.metadata.lifetime,
                admission_continuity,
                finite.as_ref().map(|verified| verified.receiver_sample),
            )?;
            pending.metadata.lifetime =
                lifecycle::project_lifetime_for_policy_write(&write, merged)?;
            pending.authenticated_source_binding =
                pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed)?;
            let mut expected = existing.clone();
            expected.metadata.lifetime = merged;
            expected.authenticated_source_binding =
                pending_blob_authenticated_source_binding(&expected.metadata, &expected.sealed)?;
            if expected != pending {
                return Err(blob_error(BlobStoreError::PendingSourceConflict));
            }
        }
        let merged_pending_expired = existing.is_some()
            && matches!(
                evaluate_blob_lifetime(
                    pending.metadata.lifetime,
                    admission_continuity,
                    finite.as_ref().map(|verified| verified.receiver_sample),
                )?,
                BlobLifetimeEvaluation::FiniteExpired { .. }
            );
        if existing.is_some() {
            lifecycle::require_lineage_fence(
                &write,
                pending.metadata.variant_id,
                pending.physical_lineage,
                owner_binding,
            )?;
            lifecycle::require_variant_reference(
                &write,
                pending.metadata.variant_id,
                lifecycle::VariantReferenceOwner::PendingSource,
                transfer_id,
            )?;
        } else {
            lifecycle::ensure_lineage_fence(
                &write,
                self.blob_lifecycle_limits,
                pending.metadata.variant_id,
                pending.physical_lineage,
                owner_binding,
            )?;
        }
        let incoming_rows = u64::from(existing.is_none());
        let incoming_bytes = if existing.is_none() {
            let mut sized = pending.clone();
            sized.pending_acceptance_order = 1;
            staging_entry_bytes(32, encode_pending_blob_source(&sized)?.len())?
        } else {
            0
        };
        require_blob_network_staging_capacity(staging, incoming_rows, incoming_bytes)?;

        depot::stage_verified_plan_write(
            &write,
            self.blob_depot_limits,
            plan,
            limits.total_len,
            limits.chunks,
        )?;
        if existing.is_none() {
            let pending_acceptance_order =
                pressure::allocate_pending_acceptance_order_write(&write)?;
            pending.pending_acceptance_order = pending_acceptance_order;
            lifecycle::replace_policy_ttl_deadline_write(
                &write,
                transfer_id,
                lifecycle::TtlDeadlineKind::PendingSource,
                None,
                Some(pending.metadata.lifetime),
                self.blob_lifecycle_limits,
            )?;
            let encoded = encode_pending_blob_source(&pending)?;
            write
                .open_table(BLOB_PENDING_SOURCES)?
                .insert(transfer_id.as_bytes().as_slice(), encoded.as_slice())?;
            lifecycle::insert_variant_reference(
                &write,
                pending.metadata.variant_id,
                lifecycle::VariantReferenceOwner::PendingSource,
                transfer_id,
            )?;
            update_blob_network_staging_usage(
                &write,
                BlobNetworkStagingUsage {
                    rows: staging
                        .rows
                        .checked_add(1)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?,
                    bytes: staging
                        .bytes
                        .checked_add(incoming_bytes)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?,
                },
            )?;
            pressure::insert_pending_source_write(&write, transfer_id, &pending)?;
        } else {
            lifecycle::replace_policy_ttl_deadline_write(
                &write,
                transfer_id,
                lifecycle::TtlDeadlineKind::PendingSource,
                existing.as_ref().map(|record| record.metadata.lifetime),
                Some(pending.metadata.lifetime),
                self.blob_lifecycle_limits,
            )?;
            let encoded = encode_pending_blob_source(&pending)?;
            let previous_len = existing_bytes.as_ref().map(Vec::len).ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "pending Blob duplicate lost its original accounting",
                ))
            })?;
            if encoded.len() != previous_len {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "pending Blob lifetime update changed fixed row accounting",
                )));
            }
            write
                .open_table(BLOB_PENDING_SOURCES)?
                .insert(transfer_id.as_bytes().as_slice(), encoded.as_slice())?;
            pressure::rekey_pending_source_lifetime_write(&write, transfer_id, &pending)?;
        }
        if merged_pending_expired {
            apply_expired_pending_source_write(
                &write,
                authority,
                owner_binding,
                transfer_id,
                finite.as_ref().map(|verified| verified.receiver_sample),
                self.blob_lifecycle_limits,
                false,
                None,
            )?;
        }
        write.commit()?;
        Ok(if existing.is_some() {
            BlobSourceStageOutcome::Duplicate
        } else {
            BlobSourceStageOutcome::Inserted
        })
    }

    /// Loads one exact verified pending source without granting publication visibility.
    pub fn pending_blob_source(
        &self,
        source: BlobTransferId,
    ) -> Result<Option<PendingBlobSource>, StoreError> {
        self.pending_blob_source_with_eligibility(source, BlobContactEligibility::AllVisible, false)
    }

    /// Persists the exact finite pending-source lifetime transition that made
    /// a custody-v1 stream boundary unavailable. Indeterminate work remains
    /// staged and hidden with its sticky projected checkpoint; proven expiry
    /// atomically retires the pending source and its prefixes.
    #[doc(hidden)]
    pub fn settle_custody_v1_pending_blob_lifetime_unavailability(
        &self,
        source: BlobTransferId,
    ) -> Result<PendingBlobLifetimeTransition, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let pending = write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        let Some(pending) = pending else {
            return Ok(PendingBlobLifetimeTransition::Missing);
        };
        require_blob_contact_eligibility(
            pending.metadata.lifetime,
            BlobContactEligibility::CustodyV1,
        )?;
        let pending = normalize_pending_blob_policy_write(
            &write,
            source,
            pending,
            self.blob_lifecycle_limits,
        )?;
        let continuity = custody::lower_bound_continuity_write(&write)?;
        let sample = continuity.map(|authority| authority.sample);
        let transition =
            match evaluate_blob_lifetime(pending.metadata.lifetime, continuity, sample)? {
                BlobLifetimeEvaluation::FiniteIndeterminate { .. } => {
                    PendingBlobLifetimeTransition::Indeterminate
                }
                BlobLifetimeEvaluation::FiniteExpired { .. } => {
                    apply_expired_pending_source_write(
                        &write,
                        authority,
                        self.blob_depot_owner_binding,
                        source,
                        sample,
                        self.blob_lifecycle_limits,
                        false,
                        None,
                    )?;
                    PendingBlobLifetimeTransition::ExpiredRetired
                }
                BlobLifetimeEvaluation::Durable | BlobLifetimeEvaluation::FiniteLive { .. } => {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "pending Blob lifetime-unavailability settlement remained live",
                    )));
                }
            };
        write.commit()?;
        Ok(transition)
    }

    /// Loads one exact pending source for a legacy durable contact.
    #[doc(hidden)]
    pub fn durable_contact_pending_blob_source(
        &self,
        source: BlobTransferId,
    ) -> Result<Option<PendingBlobSource>, StoreError> {
        self.pending_blob_source_with_eligibility(source, BlobContactEligibility::DurableOnly, true)
    }

    /// Loads one exact pending source for a semantic-v8/profile-4 contact.
    #[doc(hidden)]
    pub fn custody_v1_pending_blob_source(
        &self,
        source: BlobTransferId,
    ) -> Result<Option<PendingBlobSource>, StoreError> {
        self.pending_blob_source_with_eligibility(source, BlobContactEligibility::CustodyV1, true)
    }

    fn pending_blob_source_with_eligibility(
        &self,
        source: BlobTransferId,
        eligibility: BlobContactEligibility,
        strict_contact_outcome: bool,
    ) -> Result<Option<PendingBlobSource>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        let Some(record) = pending else {
            return Ok(None);
        };
        if !eligibility.admits(record.metadata.lifetime) {
            return if strict_contact_outcome {
                Err(blob_error(BlobStoreError::ReadPlanChanged))
            } else {
                Ok(None)
            };
        }
        if !blob_lifetime_is_visible_read(&read, record.metadata.lifetime)? {
            return if strict_contact_outcome {
                Err(blob_error(BlobStoreError::ExpiredOrRetired))
            } else {
                Ok(None)
            };
        }
        Ok(Some(pending_blob_source_projection(record)))
    }

    /// Loads one exact lifecycle-neutral source claim from completed or pending state.
    pub fn blob_source_projection(
        &self,
        source: BlobTransferId,
    ) -> Result<Option<RetainedBlobSource>, StoreError> {
        self.blob_source_projection_with_eligibility(
            source,
            BlobContactEligibility::AllVisible,
            false,
        )
    }

    /// Loads one exact source eligible for an authenticated semantic-v8
    /// semantic-v8 custody contact. Durable and locally originated finite sources
    /// remain eligible; received finite sources must retain exact v8/profile-4
    /// provenance and a currently live lower-bound lifetime.
    #[doc(hidden)]
    pub fn custody_v1_blob_source_projection(
        &self,
        source: BlobTransferId,
    ) -> Result<Option<RetainedBlobSource>, StoreError> {
        self.blob_source_projection_with_eligibility(
            source,
            BlobContactEligibility::CustodyV1,
            true,
        )
    }

    /// Revalidates one retained projection against both its exact Store row
    /// and one content-verified envelope. The retained lifetime (including
    /// finite age and provenance) remains private, but participates in the
    /// exact metadata fingerprint comparison.
    #[doc(hidden)]
    pub fn retained_blob_source_matches_verified(
        &self,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
    ) -> Result<bool, StoreError> {
        self.retained_blob_source_matches_verified_with_eligibility(
            projection,
            retention,
            blob,
            sealed,
            BlobContactEligibility::AllVisible,
            false,
        )
    }

    /// Revalidates one retained projection for an authenticated semantic-v8
    /// semantic-v8 custody contact. Exact provenance and finite lifetime visibility
    /// are checked in the same read snapshot as the retained metadata and
    /// sealed-byte comparison.
    #[doc(hidden)]
    pub fn custody_v1_retained_blob_source_matches_verified(
        &self,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
    ) -> Result<bool, StoreError> {
        self.retained_blob_source_matches_verified_with_eligibility(
            projection,
            retention,
            blob,
            sealed,
            BlobContactEligibility::CustodyV1,
            true,
        )
    }

    fn retained_blob_source_matches_verified_with_eligibility(
        &self,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        eligibility: BlobContactEligibility,
        strict_contact_outcome: bool,
    ) -> Result<bool, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        blob.verify_exact_sealed(sealed)
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        let read = self.database.begin_read()?;
        let completed_record = read
            .open_table(BLOB_PUBLICATIONS)?
            .get(projection.transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let completed = match completed_record.as_deref() {
            Some(record)
                if lifecycle::publication_record_is_retired(record).map_err(blob_error)? =>
            {
                None
            }
            Some(record) => Some(decode_blob_metadata(record)?),
            None => None,
        };
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)?
            .get(projection.transfer_id.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        if completed_record.is_some() && pending.is_some() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob source is simultaneously pending and completed",
            )));
        }
        if completed_record.is_some() && completed.is_none() {
            return if strict_contact_outcome {
                Err(blob_error(BlobStoreError::ExpiredOrRetired))
            } else {
                Ok(false)
            };
        }
        let (metadata, exact_sealed, completed) = match (completed, pending, retention) {
            (Some(metadata), None, BlobSourceRetention::Completed { acceptance_marker }) => {
                let marker = read
                    .open_table(BLOB_ACCEPTANCE_MARKERS)?
                    .get(projection.transfer_id.as_bytes().as_slice())?
                    .map(|value| value.value());
                let exact = read
                    .open_table(BLOB_BYTES)?
                    .get(projection.transfer_id.as_bytes().as_slice())?
                    .map(|value| value.value().to_vec());
                if marker != Some(acceptance_marker) {
                    return Ok(false);
                }
                (metadata, exact, true)
            }
            (None, Some(pending), BlobSourceRetention::Pending) => {
                let exact = Some(pending.sealed.clone());
                (pending.metadata, exact, false)
            }
            _ => return Ok(false),
        };
        if !eligibility.admits(metadata.lifetime) {
            return if strict_contact_outcome {
                Err(blob_error(BlobStoreError::ReadPlanChanged))
            } else {
                Ok(false)
            };
        }
        if strict_contact_outcome && !blob_lifetime_is_visible_read(&read, metadata.lifetime)? {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        let Some(exact_sealed) = exact_sealed else {
            return Ok(false);
        };
        if exact_sealed != sealed {
            return Ok(false);
        }
        let sealed_len =
            u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let shape = durable_blob_source_shape_read(&read, &metadata, completed)?;
        let stored = blob_source_projection(&metadata, sealed_len, shape)?;
        let verified = verified_blob_source_projection(blob, sealed_len, metadata.lifetime)?;
        Ok(stored == *projection && verified == *projection)
    }

    /// Transactionally authorizes one finite source emission.
    ///
    /// The returned capability is one-use and can only construct a claim for
    /// the exact source whose lower-bound age was checkpointed by this write.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_finite_blob_send_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        context: AuthenticatedBlobCustodySendContextV1,
        sender_sample: aster_mesh::CustodySample,
    ) -> Result<Option<VerifiedBlobCustodySend>, StoreError> {
        self.authorize_finite_blob_send_fields(
            policy,
            projection,
            retention,
            Some(blob),
            sealed,
            context.into(),
            sender_sample,
        )
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_finite_blob_send_v2_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        context: AuthenticatedBlobCustodySendContextV2,
        sender_sample: aster_mesh::CustodySample,
    ) -> Result<Option<VerifiedBlobCustodySendV2>, StoreError> {
        let fields = BlobCustodySendContextFields::from(&context);
        self.authorize_finite_blob_send_fields(
            policy,
            projection,
            retention,
            Some(blob),
            sealed,
            fields,
            sender_sample,
        )
        .map(|authorized| {
            authorized.map(|inner| VerifiedBlobCustodySendV2 {
                authority: context,
                inner,
            })
        })
    }

    /// Authorizes finite custody for a lifecycle-owned native Profile-5 pack.
    /// The pack session is a nonconstructible Store capability; the signed
    /// open and commitment must already have been authenticated by the caller.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_finite_profile5_pack_send_v2_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        stored: &StoredBlob,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        publication: &VerifiedBlobStreamPublication,
        pack: &Profile5PackReadSession,
        context: AuthenticatedBlobCustodySendContextV2,
        sender_sample: aster_mesh::CustodySample,
    ) -> Result<Option<VerifiedBlobCustodySendV2>, StoreError> {
        let (transfer_id, semantic_id, variant_id, source) =
            profile5_publication_session_identities(publication, pack)?;
        let open = publication.publication().open();
        let sealed_len = u64::try_from(stored.sealed.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        if stored.sealed != source
            || stored.transfer_id != transfer_id
            || stored.semantic_id != semantic_id
            || stored.variant_id != variant_id
            || projection.transfer_id != transfer_id
            || projection.semantic_id != semantic_id
            || projection.publisher != open.publisher()
            || projection.topic != *open.topic()
            || projection.scope != *open.scope()
            || projection.epoch != open.content_epoch()
            || projection.route_lineage != *open.authorization_digest()
            || projection.physical_lineage != *pack.physical_lineage()
            || projection.blob_id != pack.commitment().blob_id()
            || projection.total_len != open.total_len()
            || projection.chunk_size != aster_mesh::BLOB_STREAM_SEGMENT_BYTES as u32
            || projection.chunk_count != pack.commitment().segment_count()
            || sealed_len != projection.sealed_len
            || Sha256::digest(&stored.sealed).as_slice() != transfer_id.as_bytes()
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
        let fields = BlobCustodySendContextFields::from(&context);
        self.authorize_finite_blob_send_fields(
            policy,
            projection,
            retention,
            None,
            &stored.sealed,
            fields,
            sender_sample,
        )
        .map(|authorized| {
            authorized.map(|inner| VerifiedBlobCustodySendV2 {
                authority: context,
                inner,
            })
        })
    }

    /// Imports a freshly authenticated custody lower bound for an exact
    /// already-promoted native Profile-5 pack. This is the zero-DATA retry
    /// counterpart of receiver-side finite pack promotion.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn admit_existing_finite_profile5_pack_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        stored: &StoredBlob,
        inbound: &VerifiedBlobStreamPublicationSource,
        pack: &Profile5PackReadSession,
        verified: VerifiedBlobCustodyClaimV2,
        received_sample: aster_mesh::CustodySample,
        promotion_sample: aster_mesh::CustodySample,
    ) -> Result<(), StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let admission = VerifiedFiniteBlobAdmission::from_verified_v2_elapsed(
            verified,
            received_sample,
            promotion_sample,
        )?;
        let publication = inbound.publication();
        let (transfer_id, semantic_id, variant_id, source) =
            profile5_publication_session_identities(publication, pack)?;
        let (inbound_transfer_id, inbound_semantic_id, inbound_variant_id, inbound_source) =
            profile5_publication_source_identities(
                publication,
                inbound.physical_open().open(),
                inbound.physical_open().authenticated_bytes(),
                inbound.physical_commitment().commitment(),
                inbound.physical_commitment().authenticated_bytes(),
            )?;
        let open = publication.publication().open();
        let inbound_source_len = u64::try_from(inbound_source.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        if stored.sealed != source
            || stored.transfer_id != transfer_id
            || stored.semantic_id != semantic_id
            || stored.variant_id != variant_id
            || semantic_id != inbound_semantic_id
            || variant_id != inbound_variant_id
            || admission.source_transfer_id != *inbound_transfer_id.as_bytes()
            || admission.source_len != inbound_source_len
            || admission.publication_id != *inbound_semantic_id.as_bytes()
            || admission.blob_id != inbound.physical_commitment().commitment().blob_id()
            || admission.priority != open.priority()
            || open.ttl_ms() != Some(admission.ttl_ms)
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
        if admission.forwarding_age_ms >= admission.ttl_ms {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        require_control_policy_write(&write, authority, policy)?;
        synchronize_blob_policy_generation_write(&write)?;
        let continuity = custody::observe_continuity_write(&write, admission.receiver_sample)?;
        let forwarding_age_ms = admission.forwarding_age_at(continuity.sample())?;
        if forwarding_age_ms >= admission.ttl_ms {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        let encoded = write
            .open_table(BLOB_PUBLICATIONS)?
            .get(transfer_id.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
        if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        let mut metadata = decode_blob_metadata(&encoded)?;
        if metadata.transfer_id != transfer_id
            || metadata.semantic_id != semantic_id
            || metadata.variant_id != variant_id
            || metadata.blob_id != admission.blob_id
            || metadata.header.priority != admission.priority
            || metadata.header.ttl_ms != Some(admission.ttl_ms)
            || metadata.route_lineage != Some(*open.authorization_digest())
            || metadata.physical_lineage != Some(*pack.physical_lineage())
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
        enforce_blob_policy_write(&write, authority, policy, &metadata.header)?;
        let incoming = BlobLifetime::Finite {
            ttl_ms: admission.ttl_ms,
            age: custody::LowerBoundAgeCheckpoint {
                cumulative_age_ms: forwarding_age_ms,
                checkpoint: Some(continuity.sample()),
                continuity_generation: continuity.generation(),
                continuity_lost: false,
            },
            provenance: admission.provenance,
        };
        let merged = lifecycle::project_lifetime_for_policy_write(
            &write,
            merge_blob_lifetime(
                metadata.lifetime,
                incoming,
                Some(custody::LowerBoundContinuity {
                    generation: continuity.generation(),
                    sample: continuity.sample(),
                }),
                Some(continuity.sample()),
            )?,
        )?;
        require_blob_lifetime_visible_write(&write, merged)?;
        if merged != metadata.lifetime {
            lifecycle::replace_policy_ttl_deadline_write(
                &write,
                transfer_id,
                lifecycle::TtlDeadlineKind::LivePublication,
                Some(metadata.lifetime),
                Some(merged),
                self.blob_lifecycle_limits,
            )?;
            metadata.lifetime = merged;
            let payload = encode_blob_metadata(metadata)?;
            let replacement = lifecycle::replace_live_publication_payload(&encoded, &payload)?;
            write
                .open_table(BLOB_PUBLICATIONS)?
                .insert(transfer_id.as_bytes().as_slice(), replacement.as_slice())?;
            pressure::rekey_publication_lifetime_write(&write, transfer_id)?;
        }
        write.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_finite_blob_send_fields(
        &self,
        policy: &ControlPolicySnapshot,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: Option<&ContentVerifiedBlobEnvelope>,
        sealed: &[u8],
        context: BlobCustodySendContextFields,
        sender_sample: aster_mesh::CustodySample,
    ) -> Result<Option<VerifiedBlobCustodySend>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        if !((context.semantic_version == 8
            && context.profile_id == RETAINED_BLOB_CUSTODY_PROFILE_ID)
            || (context.semantic_version == 9 && context.profile_id == 5))
            || context.finalization_charge_ms == 0
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
        let transfer = if let Some(blob) = blob {
            blob.verify_exact_sealed(sealed)
                .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
            BlobTransferId::new(blob.envelope_id())
        } else {
            BlobTransferId::new(Sha256::digest(sealed).into())
        };
        if projection.transfer_id != transfer
            || BlobTransferId::new(Sha256::digest(sealed).into()) != transfer
        {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        require_control_policy_write(&write, authority, policy)?;
        let continuity = custody::observe_continuity_write(&write, sender_sample)?;
        synchronize_blob_policy_generation_write(&write)?;

        let completed_encoded = write
            .open_table(BLOB_PUBLICATIONS)?
            .get(transfer.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let pending_encoded = write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(transfer.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        if completed_encoded.is_some() && pending_encoded.is_some() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob source is simultaneously pending and completed",
            )));
        }

        let (mut metadata, exact_sealed, completed, pending) = match retention {
            BlobSourceRetention::Completed { acceptance_marker } => {
                let encoded = completed_encoded
                    .clone()
                    .ok_or_else(|| blob_error(BlobStoreError::PendingSourceConflict))?;
                if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
                    return Ok(None);
                }
                let marker = write
                    .open_table(BLOB_ACCEPTANCE_MARKERS)?
                    .get(transfer.as_bytes().as_slice())?
                    .map(|value| value.value());
                if marker != Some(acceptance_marker) {
                    return Ok(None);
                }
                let exact = write
                    .open_table(BLOB_BYTES)?
                    .get(transfer.as_bytes().as_slice())?
                    .map(|value| value.value().to_vec())
                    .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
                (decode_blob_metadata(&encoded)?, exact, true, None)
            }
            BlobSourceRetention::Pending => {
                let encoded = pending_encoded
                    .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
                let pending = decode_pending_blob_source(&encoded)?;
                require_pending_authenticated_source_binding(&pending)?;
                (
                    pending.metadata.clone(),
                    pending.sealed.clone(),
                    false,
                    Some((encoded, pending)),
                )
            }
        };
        if exact_sealed != sealed {
            return Ok(None);
        }
        enforce_blob_policy_write(&write, authority, policy, &metadata.header)?;
        let BlobLifetime::Finite {
            ttl_ms, provenance, ..
        } = metadata.lifetime
        else {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "durable Blob cannot mint finite custody authority",
            )));
        };
        match provenance {
            BlobFiniteProvenance::Local => {}
            BlobFiniteProvenance::NetworkV1 {
                semantic_version: 8,
                profile_id,
            } if profile_id == RETAINED_BLOB_CUSTODY_PROFILE_ID => {}
            BlobFiniteProvenance::NetworkV1 {
                semantic_version: 9,
                profile_id: 5,
            } => {}
            BlobFiniteProvenance::NetworkV1 { .. } => {
                return Err(blob_error(BlobStoreError::PendingSourceConflict));
            }
        }
        let physical_lineage = metadata
            .physical_lineage
            .ok_or_else(|| blob_error(BlobStoreError::PhysicalLineageMigrationRequired))?;
        let route = metadata.header.blob_route.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retained Blob source is missing its authenticated route commitment",
            ))
        })?;
        let shape = depot::blob_source_shape_write(
            &write,
            metadata.variant_id,
            metadata.blob_id,
            metadata.header.key_epoch,
            physical_lineage,
            metadata.manifest_digest,
            route.chunk_count(),
            completed,
        )?;
        let sealed_len =
            u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let stored_projection = blob_source_projection(&metadata, sealed_len, shape)?;
        let verified_projection = match blob {
            Some(blob) => verified_blob_source_projection(blob, sealed_len, metadata.lifetime)?,
            None => stored_projection.clone(),
        };
        if stored_projection != *projection || verified_projection != *projection {
            return Ok(None);
        }

        let old_lifetime = metadata.lifetime;
        let projected = lifecycle::project_lifetime_for_policy_write(&write, old_lifetime)?;
        let evaluation = evaluate_blob_lifetime(
            projected,
            Some(custody::LowerBoundContinuity {
                generation: continuity.generation(),
                sample: continuity.sample(),
            }),
            Some(continuity.sample()),
        )?;
        if projected != old_lifetime {
            let kind = if completed {
                lifecycle::TtlDeadlineKind::LivePublication
            } else {
                lifecycle::TtlDeadlineKind::PendingSource
            };
            lifecycle::replace_policy_ttl_deadline_write(
                &write,
                transfer,
                kind,
                Some(old_lifetime),
                Some(projected),
                self.blob_lifecycle_limits,
            )?;
            metadata.lifetime = projected;
            if completed {
                let encoded = completed_encoded.expect("completed source encoded above");
                let payload = encode_blob_metadata(metadata.clone())?;
                let replacement = lifecycle::replace_live_publication_payload(&encoded, &payload)?;
                write
                    .open_table(BLOB_PUBLICATIONS)?
                    .insert(transfer.as_bytes().as_slice(), replacement.as_slice())?;
                pressure::rekey_publication_lifetime_write(&write, transfer)?;
            } else {
                let (old_encoded, mut pending) = pending.expect("pending source decoded above");
                pending.metadata = metadata.clone();
                pending.authenticated_source_binding =
                    pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed)?;
                let replacement = encode_pending_blob_source(&pending)?;
                if replacement.len() != old_encoded.len() {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "finite send checkpoint changed pending row accounting",
                    )));
                }
                write
                    .open_table(BLOB_PENDING_SOURCES)?
                    .insert(transfer.as_bytes().as_slice(), replacement.as_slice())?;
                pressure::rekey_pending_source_lifetime_write(&write, transfer, &pending)?;
            }
        }

        let BlobLifetimeEvaluation::FiniteLive { age_ms, .. } = evaluation else {
            write.commit()?;
            return Ok(None);
        };
        let checkpointed_projection = blob_source_projection(&metadata, sealed_len, shape)?;
        let checkpointed_verified = match blob {
            Some(blob) => verified_blob_source_projection(blob, sealed_len, metadata.lifetime)?,
            None => checkpointed_projection.clone(),
        };
        if checkpointed_projection != checkpointed_verified {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
        let authenticated_age_ms = age_ms
            .checked_add(context.finalization_charge_ms)
            .ok_or_else(|| {
                blob_error(BlobStoreError::InvalidPublication(
                    "finite Blob finalization charge overflowed cumulative age",
                ))
            })?;
        if authenticated_age_ms >= ttl_ms {
            write.commit()?;
            return Ok(None);
        }
        let send = VerifiedBlobCustodySend {
            context,
            source_transfer_id: BlobCustodyTransferId::from_exact_hash(*transfer.as_bytes()),
            source_len: sealed_len,
            publication_id: *projection.semantic_id.as_bytes(),
            blob_id: projection.blob_id,
            priority: metadata.header.priority,
            ttl_ms,
            prior_cumulative_age_ms: age_ms,
            sender_sample: continuity.sample(),
            authenticated_age_ms,
            projection: checkpointed_projection,
            retention,
        };
        write.commit()?;
        Ok(Some(send))
    }

    /// Rechecks one sealed finite source immediately before carrier I/O.
    ///
    /// The prepared capability is consumed. `false` means the sealed frame
    /// must be abandoned without writing any bytes and cannot be retried
    /// without obtaining a fresh authorization and constructing a new claim.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_finite_blob_send_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        prepared: PreparedBlobCustodySend,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        final_sample: aster_mesh::CustodySample,
    ) -> Result<bool, StoreError> {
        let PreparedBlobCustodySend {
            context,
            checkpoint_sample,
            authenticated_age_ms,
            projection,
            retention,
        } = prepared;
        if final_sample.clock_id != checkpoint_sample.clock_id
            || final_sample.tick_ms < checkpoint_sample.tick_ms
        {
            return Ok(false);
        }
        let Some(rechecked) = self.authorize_finite_blob_send_fields(
            policy,
            &projection,
            retention,
            Some(blob),
            sealed,
            context,
            final_sample,
        )?
        else {
            return Ok(false);
        };
        Ok(
            rechecked.sender_sample.clock_id == checkpoint_sample.clock_id
                && rechecked.sender_sample.tick_ms >= checkpoint_sample.tick_ms
                && rechecked.prior_cumulative_age_ms <= authenticated_age_ms,
        )
    }

    /// Rechecks a native Profile-5 finite source immediately before emitting
    /// its custody record.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_finite_profile5_pack_send_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        prepared: PreparedBlobCustodySend,
        stored: &StoredBlob,
        publication: &VerifiedBlobStreamPublication,
        pack: &Profile5PackReadSession,
        final_sample: aster_mesh::CustodySample,
    ) -> Result<bool, StoreError> {
        let PreparedBlobCustodySend {
            context,
            checkpoint_sample,
            authenticated_age_ms,
            projection,
            retention,
        } = prepared;
        if final_sample.clock_id != checkpoint_sample.clock_id
            || final_sample.tick_ms < checkpoint_sample.tick_ms
        {
            return Ok(false);
        }
        let (transfer_id, semantic_id, variant_id, source) =
            profile5_publication_session_identities(publication, pack)?;
        if stored.sealed != source
            || stored.transfer_id != transfer_id
            || stored.semantic_id != semantic_id
            || stored.variant_id != variant_id
            || projection.transfer_id != transfer_id
            || projection.semantic_id != semantic_id
        {
            return Ok(false);
        }
        let Some(rechecked) = self.authorize_finite_blob_send_fields(
            policy,
            &projection,
            retention,
            None,
            &stored.sealed,
            context,
            final_sample,
        )?
        else {
            return Ok(false);
        };
        Ok(
            rechecked.sender_sample.clock_id == checkpoint_sample.clock_id
                && rechecked.sender_sample.tick_ms >= checkpoint_sample.tick_ms
                && rechecked.prior_cumulative_age_ms <= authenticated_age_ms,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn test_authorize_finite_blob_send_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        projection: &BlobSourceProjection,
        retention: BlobSourceRetention,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        sender_sample: aster_mesh::CustodySample,
        session_transcript: [u8; 32],
        exchange_id: u64,
        direction: BlobCustodyDirectionV1,
        finalization_charge_ms: u64,
    ) -> Result<Option<VerifiedBlobCustodySend>, StoreError> {
        self.authorize_finite_blob_send_fields(
            policy,
            projection,
            retention,
            Some(blob),
            sealed,
            BlobCustodySendContextFields {
                semantic_version: 8,
                profile_id: RETAINED_BLOB_CUSTODY_PROFILE_ID,
                session_transcript,
                exchange_id,
                direction,
                finalization_charge_ms,
            },
            sender_sample,
        )
    }

    /// Loads one exact durable-only source claim for legacy contact work.
    #[doc(hidden)]
    pub fn durable_blob_source_projection(
        &self,
        source: BlobTransferId,
    ) -> Result<Option<RetainedBlobSource>, StoreError> {
        self.blob_source_projection_with_eligibility(
            source,
            BlobContactEligibility::DurableOnly,
            false,
        )
    }

    /// Loads one exact durable contact source while distinguishing contact
    /// ineligibility from true row absence.
    #[doc(hidden)]
    pub fn durable_contact_blob_source_projection(
        &self,
        source: BlobTransferId,
    ) -> Result<Option<RetainedBlobSource>, StoreError> {
        self.blob_source_projection_with_eligibility(
            source,
            BlobContactEligibility::DurableOnly,
            true,
        )
    }

    /// Reports whether an exact retained source is present but deliberately
    /// ineligible for a durable-only contact. This raw classification neither
    /// evaluates finite age nor mutates lifecycle state.
    #[doc(hidden)]
    pub fn retained_blob_source_is_contact_ineligible(
        &self,
        source: BlobTransferId,
    ) -> Result<bool, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let completed_record = read
            .open_table(BLOB_PUBLICATIONS)?
            .get(source.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let completed_is_retired = completed_record
            .as_deref()
            .map(lifecycle::publication_record_is_retired)
            .transpose()
            .map_err(blob_error)?
            .unwrap_or(false);
        let completed = completed_record
            .as_deref()
            .filter(|_| !completed_is_retired)
            .map(decode_blob_metadata)
            .transpose()?;
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        if completed_record.is_some() && pending.is_some() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob source is simultaneously pending and completed",
            )));
        }
        Ok(completed
            .map(|metadata| !BlobContactEligibility::DurableOnly.admits(metadata.lifetime))
            .or_else(|| {
                pending.map(|record| {
                    !BlobContactEligibility::DurableOnly.admits(record.metadata.lifetime)
                })
            })
            .unwrap_or(false))
    }

    fn blob_source_projection_with_eligibility(
        &self,
        source: BlobTransferId,
        eligibility: BlobContactEligibility,
        strict_contact_outcome: bool,
    ) -> Result<Option<RetainedBlobSource>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let completed_record = read
            .open_table(BLOB_PUBLICATIONS)?
            .get(source.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let completed_is_retired = completed_record
            .as_deref()
            .map(lifecycle::publication_record_is_retired)
            .transpose()
            .map_err(blob_error)?
            .unwrap_or(false);
        let completed = completed_record
            .as_deref()
            .filter(|_| !completed_is_retired)
            .map(decode_blob_metadata)
            .transpose()?;
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        if completed_record.is_some() && pending.is_some() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob source is simultaneously pending and completed",
            )));
        }
        if completed_is_retired {
            return if strict_contact_outcome {
                Err(blob_error(BlobStoreError::ExpiredOrRetired))
            } else {
                Ok(None)
            };
        }
        if let Some(metadata) = completed {
            if !eligibility.admits(metadata.lifetime) {
                return if strict_contact_outcome {
                    Err(blob_error(BlobStoreError::ReadPlanChanged))
                } else {
                    Ok(None)
                };
            }
            if !blob_lifetime_is_visible_read(&read, metadata.lifetime)? {
                return if strict_contact_outcome {
                    Err(blob_error(BlobStoreError::ExpiredOrRetired))
                } else {
                    Ok(None)
                };
            }
            let sealed_len = read
                .open_table(BLOB_BYTES)?
                .get(source.as_bytes().as_slice())?
                .map(|value| u64::try_from(value.value().len()))
                .transpose()
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "completed Blob source is missing exact bytes",
                    ))
                })?;
            let acceptance_marker = read
                .open_table(BLOB_ACCEPTANCE_MARKERS)?
                .get(source.as_bytes().as_slice())?
                .map(|value| value.value())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "completed Blob source is missing its acceptance marker",
                    ))
                })?;
            let shape = durable_blob_source_shape_read(&read, &metadata, true)?;
            return Ok(Some(RetainedBlobSource {
                source: blob_source_projection(&metadata, sealed_len, shape)?,
                retention: BlobSourceRetention::Completed { acceptance_marker },
            }));
        }
        pending
            .map(|pending| {
                if !eligibility.admits(pending.metadata.lifetime) {
                    return if strict_contact_outcome {
                        Err(blob_error(BlobStoreError::ReadPlanChanged))
                    } else {
                        Ok(None)
                    };
                }
                if !blob_lifetime_is_visible_read(&read, pending.metadata.lifetime)? {
                    return if strict_contact_outcome {
                        Err(blob_error(BlobStoreError::ExpiredOrRetired))
                    } else {
                        Ok(None)
                    };
                }
                let sealed_len = u64::try_from(pending.sealed.len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
                let shape = durable_blob_source_shape_read(&read, &pending.metadata, false)?;
                Ok::<_, StoreError>(Some(RetainedBlobSource {
                    source: blob_source_projection(&pending.metadata, sealed_len, shape)?,
                    retention: BlobSourceRetention::Pending,
                }))
            })
            .transpose()
            .map(Option::flatten)
    }

    /// Visits the bounded retained union from one redb snapshot.
    ///
    /// With a policy, stale epochs and revoked publishers are filtered after
    /// the exact policy is checked. `None` is intended for startup cache rebuild
    /// before control replay and carries no current-authorization assertion.
    pub fn visit_retained_blob_sources(
        &self,
        policy: Option<&ControlPolicySnapshot>,
        visitor: impl FnMut(&RetainedBlobSource),
    ) -> Result<(), StoreError> {
        self.visit_retained_blob_sources_with_eligibility(
            policy,
            BlobContactEligibility::AllVisible,
            visitor,
        )
    }

    /// Visits only durable retained sources for legacy contact authority.
    #[doc(hidden)]
    pub fn visit_durable_retained_blob_sources(
        &self,
        policy: Option<&ControlPolicySnapshot>,
        visitor: impl FnMut(&RetainedBlobSource),
    ) -> Result<(), StoreError> {
        self.visit_retained_blob_sources_with_eligibility(
            policy,
            BlobContactEligibility::DurableOnly,
            visitor,
        )
    }

    /// Visits only sources eligible for an exact semantic-v8/profile-4
    /// custody contact. Unsupported received finite provenance is omitted
    /// before inventory ordering and cache repair.
    #[doc(hidden)]
    pub fn visit_custody_v1_retained_blob_sources(
        &self,
        policy: Option<&ControlPolicySnapshot>,
        visitor: impl FnMut(&RetainedBlobSource),
    ) -> Result<(), StoreError> {
        self.visit_retained_blob_sources_with_eligibility(
            policy,
            BlobContactEligibility::CustodyV1,
            visitor,
        )
    }

    fn visit_retained_blob_sources_with_eligibility(
        &self,
        policy: Option<&ControlPolicySnapshot>,
        eligibility: BlobContactEligibility,
        mut visitor: impl FnMut(&RetainedBlobSource),
    ) -> Result<(), StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        if let Some(policy) = policy {
            require_control_policy_read(&read, authority, policy)?;
        }
        let mut retained = Vec::new();
        let mut seen = BTreeSet::new();
        for row in read.open_table(BLOB_PUBLICATIONS)?.iter()? {
            let (key, value) = row?;
            let source = parse_blob_transfer_id("Blob publication table", key.value())?;
            if lifecycle::publication_record_is_retired(value.value()).map_err(blob_error)? {
                seen.insert(source);
                continue;
            }
            let metadata = decode_blob_metadata(value.value())?;
            // Metadata-v1 remains valid for local reads but has no provider-owned
            // lineages and is therefore deliberately invisible to semantic-v5
            // networking until an explicit authenticated migration succeeds.
            if metadata.route_lineage.is_none() || metadata.physical_lineage.is_none() {
                continue;
            }
            if policy.is_some() && !blob_header_is_current_read(&read, &metadata.header)? {
                continue;
            }
            if !blob_lifetime_is_visible_for_contact_read(&read, metadata.lifetime, eligibility)? {
                continue;
            }
            let sealed_len = read
                .open_table(BLOB_BYTES)?
                .get(key.value())?
                .map(|value| u64::try_from(value.value().len()))
                .transpose()
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "completed Blob source is missing exact bytes",
                    ))
                })?;
            let acceptance_marker = read
                .open_table(BLOB_ACCEPTANCE_MARKERS)?
                .get(key.value())?
                .map(|value| value.value())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "completed Blob source is missing its acceptance marker",
                    ))
                })?;
            seen.insert(source);
            let shape = durable_blob_source_shape_read(&read, &metadata, true)?;
            retained.push(RetainedBlobSource {
                source: blob_source_projection(&metadata, sealed_len, shape)?,
                retention: BlobSourceRetention::Completed { acceptance_marker },
            });
        }
        for row in read.open_table(BLOB_PENDING_SOURCES)?.iter()? {
            let (key, value) = row?;
            let source = parse_blob_transfer_id("pending Blob source table", key.value())?;
            if seen.contains(&source) {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob source is simultaneously pending and completed",
                )));
            }
            let pending = decode_pending_blob_source(value.value())?;
            if policy.is_some() && !blob_header_is_current_read(&read, &pending.metadata.header)? {
                continue;
            }
            if !blob_lifetime_is_visible_for_contact_read(
                &read,
                pending.metadata.lifetime,
                eligibility,
            )? {
                continue;
            }
            let sealed_len = u64::try_from(pending.sealed.len())
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
            let shape = durable_blob_source_shape_read(&read, &pending.metadata, false)?;
            retained.push(RetainedBlobSource {
                source: blob_source_projection(&pending.metadata, sealed_len, shape)?,
                retention: BlobSourceRetention::Pending,
            });
        }
        retained.sort_unstable_by_key(|item| item.source.transfer_id);
        drop(read);
        for item in &retained {
            visitor(item);
        }
        Ok(())
    }

    /// Visits only pending Blob source projections from one redb snapshot.
    ///
    /// This never opens or scans completed publication/source-byte tables. A
    /// supplied policy is checked exactly and filters stale-epoch or revoked
    /// pending publishers; `None` is policy-neutral for cache cleanup before a
    /// caller performs its own authenticated current-lineage decision.
    pub fn visit_pending_blob_sources(
        &self,
        policy: Option<&ControlPolicySnapshot>,
        visitor: impl FnMut(&BlobSourceProjection),
    ) -> Result<(), StoreError> {
        self.visit_pending_blob_sources_with_eligibility(
            policy,
            BlobContactEligibility::AllVisible,
            visitor,
        )
    }

    /// Visits only durable pending sources for legacy contact cleanup.
    #[doc(hidden)]
    pub fn visit_durable_pending_blob_sources(
        &self,
        policy: Option<&ControlPolicySnapshot>,
        visitor: impl FnMut(&BlobSourceProjection),
    ) -> Result<(), StoreError> {
        self.visit_pending_blob_sources_with_eligibility(
            policy,
            BlobContactEligibility::DurableOnly,
            visitor,
        )
    }

    fn visit_pending_blob_sources_with_eligibility(
        &self,
        policy: Option<&ControlPolicySnapshot>,
        eligibility: BlobContactEligibility,
        mut visitor: impl FnMut(&BlobSourceProjection),
    ) -> Result<(), StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        if let Some(policy) = policy {
            require_control_policy_read(&read, authority, policy)?;
        }
        let pending = read.open_table(BLOB_PENDING_SOURCES)?;
        let mut projections = Vec::with_capacity(
            usize::try_from(pending.len()?).map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        );
        for row in pending.iter()? {
            let (_, value) = row?;
            #[cfg(test)]
            TEST_PENDING_BLOB_SOURCE_ROWS_VISITED
                .with(|count| count.set(count.get().saturating_add(1)));
            let pending = decode_pending_blob_source(value.value())?;
            if policy.is_some() && !blob_header_is_current_read(&read, &pending.metadata.header)? {
                continue;
            }
            if !blob_lifetime_is_visible_for_contact_read(
                &read,
                pending.metadata.lifetime,
                eligibility,
            )? {
                continue;
            }
            let sealed_len = u64::try_from(pending.sealed.len())
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
            let shape = durable_blob_source_shape_read(&read, &pending.metadata, false)?;
            projections.push(blob_source_projection(
                &pending.metadata,
                sealed_len,
                shape,
            )?);
        }
        projections.sort_unstable_by_key(|projection| projection.transfer_id);
        drop(pending);
        drop(read);
        for projection in &projections {
            visitor(projection);
        }
        Ok(())
    }

    /// Returns active completed sender projections under one exact policy snapshot.
    pub fn completed_blob_sender_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<Vec<BlobSourceProjection>, StoreError> {
        let mut output = Vec::new();
        self.visit_retained_blob_sources(Some(policy), |item| {
            if matches!(item.retention, BlobSourceRetention::Completed { .. }) {
                output.push(item.source.clone());
            }
        })?;
        Ok(output)
    }

    /// Returns active pending source projections under one exact policy snapshot.
    pub fn pending_blob_source_inventory_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<Vec<BlobSourceProjection>, StoreError> {
        let mut output = Vec::new();
        self.visit_pending_blob_sources(Some(policy), |source| output.push(source.clone()))?;
        Ok(output)
    }

    /// Returns one policy-filtered snapshot of durable pending transfer progress.
    ///
    /// A committed carrier contributes its complete canonical length after its
    /// prefix row has been retired. An uncommitted carrier contributes only its
    /// durable contiguous prefix. The result is ordered by internal transfer
    /// identity without exposing peer-specific fetch cursors.
    pub fn pending_blob_transfer_progress_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
    ) -> Result<BlobTransferStatusSnapshot, StoreError> {
        self.pending_blob_transfer_progress_with_eligibility(
            policy,
            BlobContactEligibility::AllVisible,
        )
    }

    fn pending_blob_transfer_progress_with_eligibility(
        &self,
        policy: &ControlPolicySnapshot,
        eligibility: BlobContactEligibility,
    ) -> Result<BlobTransferStatusSnapshot, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let stats = inspect_blob_tables_read(&read)?.stats;
        depot::audit_depot_read(
            &read,
            &self.path,
            self.backing_identity,
            self.blob_depot_owner_token,
            stats,
        )?;
        let pending = read.open_table(BLOB_PENDING_SOURCES)?;
        let prefixes = read.open_table(BLOB_CARRIER_PREFIXES)?;
        let mut progress = Vec::with_capacity(
            usize::try_from(pending.len()?).map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        );
        for row in pending.iter()? {
            let (_, value) = row?;
            let pending = decode_pending_blob_source(value.value())?;
            if !blob_header_is_current_read(&read, &pending.metadata.header)? {
                continue;
            }
            if !blob_lifetime_is_visible_for_contact_read(
                &read,
                pending.metadata.lifetime,
                eligibility,
            )? {
                continue;
            }
            let sealed_len = u64::try_from(pending.sealed.len())
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
            let shape = durable_blob_source_shape_read(&read, &pending.metadata, false)?;
            let source = blob_source_projection(&pending.metadata, sealed_len, shape)?;
            let mut durable_carriers = 0u64;
            let mut total_carrier_bytes = 0u64;
            let mut durable_carrier_bytes = 0u64;
            for carrier in &pending.carriers {
                total_carrier_bytes = total_carrier_bytes
                    .checked_add(carrier.total_len)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                if depot::pending_chunk_is_committed_read(
                    &read,
                    pending.metadata.variant_id,
                    carrier.index,
                )? {
                    durable_carriers = durable_carriers
                        .checked_add(1)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    durable_carrier_bytes = durable_carrier_bytes
                        .checked_add(carrier.total_len)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                    continue;
                }
                let key = blob_carrier_prefix_key(pending.metadata.transfer_id, carrier.object);
                let prefix_len = prefixes
                    .get(key.as_slice())?
                    .map(|value| decode_blob_carrier_prefix(value.value()))
                    .transpose()?
                    .map(|record| {
                        if record.source != pending.metadata.transfer_id
                            || record.total_len != carrier.total_len
                        {
                            return Err(blob_error(BlobStoreError::CarrierPrefixConflict));
                        }
                        u64::try_from(record.prefix.len())
                            .map_err(|_| StoreError::PayloadByteAccountingOverflow)
                    })
                    .transpose()?
                    .unwrap_or(0);
                durable_carrier_bytes = durable_carrier_bytes
                    .checked_add(prefix_len)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            }
            progress.push(PendingBlobTransferProgress {
                source,
                total_carriers: u64::try_from(pending.carriers.len())
                    .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
                durable_carriers,
                total_carrier_bytes,
                durable_carrier_bytes,
            });
        }
        progress.sort_unstable_by_key(|item| item.source.transfer_id);
        Ok(BlobTransferStatusSnapshot {
            stats,
            pending: progress,
        })
    }

    /// Selects at most one current pending source after `after`, wrapping once.
    ///
    /// Selection is lexicographic by transfer identity and uses one durable
    /// read snapshot. It returns only projection metadata; it never opens the
    /// depot, decrypts content, or finalizes a capacity-deferred source.
    pub fn next_pending_blob_source_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        after: Option<BlobTransferId>,
    ) -> Result<Option<BlobSourceProjection>, StoreError> {
        self.next_pending_blob_source_with_eligibility(
            policy,
            after,
            BlobContactEligibility::CustodyV1,
        )
    }

    /// Selects the next durable pending source while skipping finite rows
    /// before the contact's one-source scheduling bound is consumed.
    #[doc(hidden)]
    pub fn next_durable_pending_blob_source_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        after: Option<BlobTransferId>,
    ) -> Result<Option<BlobSourceProjection>, StoreError> {
        self.next_pending_blob_source_with_eligibility(
            policy,
            after,
            BlobContactEligibility::DurableOnly,
        )
    }

    fn next_pending_blob_source_with_eligibility(
        &self,
        policy: &ControlPolicySnapshot,
        after: Option<BlobTransferId>,
        eligibility: BlobContactEligibility,
    ) -> Result<Option<BlobSourceProjection>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        require_control_policy_read(&read, authority, policy)?;
        let pending = read.open_table(BLOB_PENDING_SOURCES)?;
        if let Some(after) = after {
            let bounds = (
                std::ops::Bound::<&[u8]>::Excluded(after.as_bytes().as_slice()),
                std::ops::Bound::<&[u8]>::Unbounded,
            );
            for row in pending.range(bounds)? {
                let (key, value) = row?;
                if let Some(projection) =
                    current_pending_projection_read(&read, key.value(), value.value(), eligibility)?
                {
                    return Ok(Some(projection));
                }
            }
            for row in pending.iter()? {
                let (key, value) = row?;
                if key.value() > after.as_bytes().as_slice() {
                    break;
                }
                if let Some(projection) =
                    current_pending_projection_read(&read, key.value(), value.value(), eligibility)?
                {
                    return Ok(Some(projection));
                }
            }
            return Ok(None);
        }
        for row in pending.iter()? {
            let (key, value) = row?;
            if let Some(projection) =
                current_pending_projection_read(&read, key.value(), value.value(), eligibility)?
            {
                return Ok(Some(projection));
            }
        }
        Ok(None)
    }

    /// Reads the durable Blob carrier-fetch position for one authenticated peer.
    pub fn blob_carrier_fetch_cursor(
        &self,
        peer: NodeId,
    ) -> Result<Option<BlobCarrierFetchCursor>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        match read_mission_binding_read(&read)? {
            Some(bound) if bound == authority => {}
            Some(bound) => {
                return Err(StoreError::MissionAuthorityMismatch {
                    bound,
                    received: authority,
                });
            }
            None => return Err(StoreError::MissionNotBound),
        }
        read.open_table(BLOB_CARRIER_FETCH_CURSORS)?
            .get(peer.as_slice())?
            .map(|value| BlobCarrierFetchCursor::decode(value.value()))
            .transpose()
    }

    /// Compare-and-set advances one peer's Blob carrier-fetch position.
    ///
    /// The caller owns lexicographic successor and wrap selection. Replaying an
    /// already-current successor is idempotent success; a stale expectation is
    /// a zero-mutation `false` result.
    pub fn compare_and_advance_blob_carrier_fetch_cursor(
        &self,
        peer: NodeId,
        expected: Option<BlobCarrierFetchCursor>,
        new: BlobCarrierFetchCursor,
    ) -> Result<bool, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let cursor_count = blob_carrier_cursor_count_write(&write, authority)?;
        let current = write
            .open_table(BLOB_CARRIER_FETCH_CURSORS)?
            .get(peer.as_slice())?
            .map(|value| BlobCarrierFetchCursor::decode(value.value()))
            .transpose()?;
        if current == Some(new) {
            return Ok(true);
        }
        if current != expected {
            return Ok(false);
        }
        if current.is_none()
            && cursor_count
                >= u64::try_from(MAX_BLOB_CARRIER_FETCH_CURSOR_PEERS)
                    .map_err(|_| StoreError::ItemCountAccountingOverflow)?
        {
            return Err(blob_error(BlobStoreError::CarrierCursorPeerLimitExceeded {
                requested: MAX_BLOB_CARRIER_FETCH_CURSOR_PEERS + 1,
                limit: MAX_BLOB_CARRIER_FETCH_CURSOR_PEERS,
            }));
        }
        let encoded = new.encode();
        write
            .open_table(BLOB_CARRIER_FETCH_CURSORS)?
            .insert(peer.as_slice(), encoded.as_slice())?;
        write.commit()?;
        Ok(true)
    }

    /// Prunes carrier-fetch cursors for peers no longer in authenticated configuration.
    pub fn reconcile_blob_carrier_fetch_cursor_peers(
        &self,
        configured_peers: &[NodeId],
    ) -> Result<(), StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let configured = configured_peers.iter().copied().collect::<BTreeSet<_>>();
        if configured.len() > MAX_BLOB_CARRIER_FETCH_CURSOR_PEERS {
            return Err(blob_error(BlobStoreError::CarrierCursorPeerLimitExceeded {
                requested: configured.len(),
                limit: MAX_BLOB_CARRIER_FETCH_CURSOR_PEERS,
            }));
        }
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        blob_carrier_cursor_count_write(&write, authority)?;
        let stale = {
            let table = write.open_table(BLOB_CARRIER_FETCH_CURSORS)?;
            let mut stale = Vec::new();
            for row in table.iter()? {
                let (key, value) = row?;
                let peer: NodeId = key.value().try_into().map_err(|_| {
                    blob_error(BlobStoreError::CarrierCursorInvariant(
                        "carrier cursor peer key has invalid length",
                    ))
                })?;
                BlobCarrierFetchCursor::decode(value.value())?;
                if !configured.contains(&peer) {
                    stale.push(peer);
                }
            }
            stale
        };
        let mut table = write.open_table(BLOB_CARRIER_FETCH_CURSORS)?;
        for peer in stale {
            table.remove(peer.as_slice())?;
        }
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// Returns exact durable progress for one peer-neutral carrier object.
    pub fn blob_carrier_prefix_status(
        &self,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
    ) -> Result<Option<BlobCarrierPrefixStatus>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        if let Some(pending) = pending.as_ref()
            && !blob_lifetime_is_visible_read(&read, pending.metadata.lifetime)?
        {
            return Ok(None);
        }
        let key = blob_carrier_prefix_key(source, object);
        let record = read
            .open_table(BLOB_CARRIER_PREFIXES)?
            .get(key.as_slice())?
            .map(|value| decode_blob_carrier_prefix(value.value()))
            .transpose()?;
        match record {
            Some(record) if record.source != source => {
                Err(blob_error(BlobStoreError::CarrierPrefixConflict))
            }
            Some(record) => Ok(Some(carrier_prefix_status(object, &record)?)),
            None => Ok(None),
        }
    }

    /// Appends exactly the next missing contiguous carrier range under current policy.
    ///
    /// An exact already-durable subrange is an idempotent duplicate. Partial
    /// overlap, a changed source/total, a gap, or an over-16-KiB append fails
    /// without mutation. The durable receipt boundary is the committed redb
    /// transaction returned by this call.
    pub fn append_blob_carrier_prefix_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        total_len: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<BlobCarrierAppendOutcome, StoreError> {
        self.append_blob_carrier_prefix_with_eligibility(
            policy,
            source,
            object,
            total_len,
            offset,
            bytes,
            BlobContactEligibility::CustodyV1,
        )
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn append_durable_blob_carrier_prefix_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        total_len: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<BlobCarrierAppendOutcome, StoreError> {
        self.append_blob_carrier_prefix_with_eligibility(
            policy,
            source,
            object,
            total_len,
            offset,
            bytes,
            BlobContactEligibility::DurableOnly,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_blob_carrier_prefix_with_eligibility(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        total_len: u64,
        offset: u64,
        bytes: &[u8],
        eligibility: BlobContactEligibility,
    ) -> Result<BlobCarrierAppendOutcome, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        if total_len == 0
            || total_len > MAX_BLOB_NETWORK_CARRIER_BYTES
            || canonical_blob_carrier_range_len(total_len, offset) != Some(bytes.len())
        {
            return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                "range is not the exact canonical 16-KiB carrier complement",
            )));
        }
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        require_control_policy_write(&write, authority, policy)?;
        let staging = blob_network_staging_usage_write(&write, authority)?;
        let pending = write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?
            .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
        require_blob_contact_eligibility(pending.metadata.lifetime, eligibility)?;
        let pending = normalize_pending_blob_policy_write(
            &write,
            source,
            pending,
            self.blob_lifecycle_limits,
        )?;
        require_blob_lifetime_visible_write(&write, pending.metadata.lifetime)?;
        pressure::require_pending_source_write(&write, source, &pending)?;
        pressure::require_variant_write(&write, pending.metadata.variant_id)?;
        if pending.metadata.transfer_id != source
            || write
                .open_table(BLOB_PUBLICATIONS)?
                .get(source.as_bytes().as_slice())?
                .is_some()
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "pending Blob source identity or visibility is inconsistent",
            )));
        }
        enforce_blob_policy_write(&write, authority, policy, &pending.metadata.header)?;
        let expected = pending_blob_carrier(&pending, object)
            .ok_or_else(|| blob_error(BlobStoreError::InvalidCarrierObjectId))?;
        if expected.total_len != total_len {
            return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                "carrier total differs from the authenticated pending plan",
            )));
        }

        let key = blob_carrier_prefix_key(source, object);
        let existing_bytes = write
            .open_table(BLOB_CARRIER_PREFIXES)?
            .get(key.as_slice())?
            .map(|value| value.value().to_vec());
        let existing = existing_bytes
            .as_deref()
            .map(decode_blob_carrier_prefix)
            .transpose()?;
        if let Some(existing) = &existing {
            if existing.source != source || existing.total_len != total_len {
                return Err(blob_error(BlobStoreError::CarrierPrefixConflict));
            }
            let start = usize::try_from(offset).map_err(|_| {
                blob_error(BlobStoreError::InvalidCarrierRange(
                    "offset overflows usize",
                ))
            })?;
            let end = start.checked_add(bytes.len()).ok_or_else(|| {
                blob_error(BlobStoreError::InvalidCarrierRange("range overflows"))
            })?;
            if end <= existing.prefix.len() {
                if existing.prefix.get(start..end) == Some(bytes) {
                    return Ok(BlobCarrierAppendOutcome::Duplicate(carrier_prefix_status(
                        object, existing,
                    )?));
                }
                return Err(blob_error(BlobStoreError::CarrierPrefixConflict));
            }
            if offset
                != u64::try_from(existing.prefix.len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
            {
                return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                    "append is not the exact contiguous complement",
                )));
            }
        } else if offset != 0 {
            return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                "first append must start at byte zero",
            )));
        }

        let mut prefix = existing
            .as_ref()
            .map_or_else(Vec::new, |record| record.prefix.clone());
        prefix.extend_from_slice(bytes);
        let next = BlobCarrierPrefixRecord {
            source,
            total_len,
            prefix,
        };
        let encoded = encode_blob_carrier_prefix(&next)?;
        let old_bytes = existing_bytes
            .as_ref()
            .map(|value| staging_entry_bytes(BLOB_CARRIER_PREFIX_KEY_BYTES, value.len()))
            .transpose()?
            .unwrap_or(0);
        let new_bytes = staging_entry_bytes(BLOB_CARRIER_PREFIX_KEY_BYTES, encoded.len())?;
        let incoming_bytes = new_bytes
            .checked_sub(old_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        let incoming_rows = u64::from(existing.is_none());
        require_blob_network_staging_capacity(staging, incoming_rows, incoming_bytes)?;
        write
            .open_table(BLOB_CARRIER_PREFIXES)?
            .insert(key.as_slice(), encoded.as_slice())?;
        update_blob_network_staging_usage(
            &write,
            BlobNetworkStagingUsage {
                rows: staging
                    .rows
                    .checked_add(incoming_rows)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?,
                bytes: staging
                    .bytes
                    .checked_add(incoming_bytes)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?,
            },
        )?;
        pressure::reconcile_variant_write(&write, pending.metadata.variant_id)?;
        write.commit()?;
        Ok(BlobCarrierAppendOutcome::Appended(carrier_prefix_status(
            object, &next,
        )?))
    }

    /// Reads a complete staged carrier without consuming its durable prefix.
    pub fn complete_blob_carrier_bytes(
        &self,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        if let Some(pending) = pending.as_ref()
            && !blob_lifetime_is_visible_read(&read, pending.metadata.lifetime)?
        {
            return Ok(None);
        }
        let key = blob_carrier_prefix_key(source, object);
        let record = read
            .open_table(BLOB_CARRIER_PREFIXES)?
            .get(key.as_slice())?
            .map(|value| decode_blob_carrier_prefix(value.value()))
            .transpose()?;
        match record {
            Some(record) if record.source != source => {
                Err(blob_error(BlobStoreError::CarrierPrefixConflict))
            }
            Some(record) if u64::try_from(record.prefix.len()).ok() == Some(record.total_len) => {
                Ok(Some(record.prefix))
            }
            Some(_) | None => Ok(None),
        }
    }

    /// Corrupts a test-owned prefix's source binding without changing its size.
    /// Exercises real append and abort coherence failures, not injected results.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-utils"))]
    pub fn test_corrupt_blob_carrier_prefix_source(
        &self,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
    ) -> Result<(), StoreError> {
        let write = self.database.begin_write()?;
        let key = blob_carrier_prefix_key(source, object);
        let mut table = write.open_table(BLOB_CARRIER_PREFIXES)?;
        let encoded = table
            .get(key.as_slice())?
            .expect("test prefix exists")
            .value()
            .to_vec();
        let mut record = decode_blob_carrier_prefix(&encoded)?;
        let mut other = *source.as_bytes();
        other[0] ^= 1;
        record.source = BlobTransferId::new(other);
        let encoded = encode_blob_carrier_prefix(&record)?;
        table.insert(key.as_slice(), encoded.as_slice())?;
        drop(table);
        write.commit()?;
        Ok(())
    }

    /// Atomically clears only one exact carrier object's durable progress.
    ///
    /// A source mismatch cannot delete another source's object. Missing state
    /// is an idempotent no-op suitable for terminal-authentication replay.
    pub fn abort_blob_carrier_prefix(
        &self,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
    ) -> Result<bool, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let staging = blob_network_staging_usage_write(&write, authority)?;
        let key = blob_carrier_prefix_key(source, object);
        let encoded = write
            .open_table(BLOB_CARRIER_PREFIXES)?
            .get(key.as_slice())?
            .map(|value| value.value().to_vec());
        let Some(encoded) = encoded else {
            return Ok(false);
        };
        let record = decode_blob_carrier_prefix(&encoded)?;
        if record.source != source {
            return Err(blob_error(BlobStoreError::CarrierPrefixConflict));
        }
        let pending = write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob carrier prefix is orphaned from its pending source",
                ))
            })?;
        let pending = normalize_pending_blob_policy_write(
            &write,
            source,
            pending,
            self.blob_lifecycle_limits,
        )?;
        pressure::require_pending_source_write(&write, source, &pending)?;
        pressure::require_variant_write(&write, pending.metadata.variant_id)?;
        if pending.metadata.transfer_id != source
            || pending_blob_carrier(&pending, object)
                .is_none_or(|expected| expected.total_len != record.total_len)
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob carrier prefix differs from its authenticated pending source",
            )));
        }
        write
            .open_table(BLOB_CARRIER_PREFIXES)?
            .remove(key.as_slice())?;
        let removed = staging_entry_bytes(BLOB_CARRIER_PREFIX_KEY_BYTES, encoded.len())?;
        update_blob_network_staging_usage(
            &write,
            BlobNetworkStagingUsage {
                rows: staging.rows.checked_sub(1).ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob staging row counter underflows on abort",
                    ))
                })?,
                bytes: staging.bytes.checked_sub(removed).ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob staging byte counter underflows on abort",
                    ))
                })?,
            },
        )?;
        pressure::reconcile_variant_write(&write, pending.metadata.variant_id)?;
        write.commit()?;
        Ok(true)
    }

    /// Atomically removes one exact terminally poisoned pending source and all
    /// of its carrier prefixes.
    ///
    /// Depot import/chunk staging is deliberately retained and remains charged
    /// to the configured physical quotas. That fail-closed choice avoids an
    /// unbounded global reference scan on a contact-triggered abort and
    /// preserves the same-epoch physical-lineage fence. Bounded background
    /// maintenance may later admit the now-unreferenced exact variant to a
    /// durable deletion manifest; the abort itself never deletes depot files.
    pub fn abort_pending_blob_source(&self, source: BlobTransferId) -> Result<bool, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let staging = blob_network_staging_usage_write(&write, authority)?;
        let encoded_pending = write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| value.value().to_vec());
        let Some(encoded_pending) = encoded_pending else {
            return Ok(false);
        };
        let pending = decode_pending_blob_source(&encoded_pending)?;
        if pending.metadata.transfer_id != source {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "pending Blob source key differs from its authenticated identity",
            )));
        }
        synchronize_blob_policy_generation_write(&write)?;
        pressure::require_pending_source_write(&write, source, &pending)?;
        pressure::require_variant_write(&write, pending.metadata.variant_id)?;
        let owner_binding = depot::require_depot_owner_binding_write(
            &write,
            &self.path,
            self.backing_identity,
            self.blob_depot_owner_token,
        )?;
        lifecycle::require_lineage_fence(
            &write,
            pending.metadata.variant_id,
            pending.physical_lineage,
            owner_binding,
        )?;
        lifecycle::remove_variant_reference(
            &write,
            pending.metadata.variant_id,
            lifecycle::VariantReferenceOwner::PendingSource,
            source,
        )?;
        remove_pending_source_rows_write(
            &write,
            staging,
            source,
            &pending,
            self.blob_lifecycle_limits,
        )?;
        pressure::remove_pending_source_write(&write, source, pending.metadata.variant_id)?;
        write.commit()?;
        Ok(true)
    }

    /// Authenticates and installs one complete exact carrier, then retires only
    /// that source/object prefix. A crash after the depot commit but before the
    /// redb retirement is safe: replay observes the exact committed chunk and
    /// completes cleanup idempotently.
    pub fn commit_complete_blob_carrier_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<BlobCarrierCommitOutcome, StoreError> {
        self.commit_complete_blob_carrier_with_eligibility(
            policy,
            source,
            object,
            plan,
            BlobContactEligibility::CustodyV1,
        )
    }

    #[doc(hidden)]
    pub fn commit_complete_durable_blob_carrier_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<BlobCarrierCommitOutcome, StoreError> {
        self.commit_complete_blob_carrier_with_eligibility(
            policy,
            source,
            object,
            plan,
            BlobContactEligibility::DurableOnly,
        )
    }

    fn commit_complete_blob_carrier_with_eligibility(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        plan: &VerifiedBlobTransferPlan,
        eligibility: BlobContactEligibility,
    ) -> Result<BlobCarrierCommitOutcome, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let mut depot = BlobDepot::open_network_mutation(self, false)?;
        let (pending, staged) = {
            let read = self.database.begin_read()?;
            let pending = read
                .open_table(BLOB_PENDING_SOURCES)?
                .get(source.as_bytes().as_slice())?
                .map(|value| decode_pending_blob_source(value.value()))
                .transpose()?
                .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
            require_blob_contact_eligibility(pending.metadata.lifetime, eligibility)?;
            require_blob_lifetime_visible_read(&read, pending.metadata.lifetime)?;
            if pending.metadata.transfer_id != source
                || read
                    .open_table(BLOB_PUBLICATIONS)?
                    .get(source.as_bytes().as_slice())?
                    .is_some()
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "pending Blob source identity or visibility is inconsistent",
                )));
            }
            enforce_blob_policy_read(&read, authority, policy, &pending.metadata.header)?;
            require_pending_blob_plan(&pending, plan)?;
            let expected = pending_blob_carrier(&pending, object)
                .ok_or_else(|| blob_error(BlobStoreError::InvalidCarrierObjectId))?;
            let key = blob_carrier_prefix_key(source, object);
            let staged = read
                .open_table(BLOB_CARRIER_PREFIXES)?
                .get(key.as_slice())?
                .map(|value| decode_blob_carrier_prefix(value.value()))
                .transpose()?;
            if let Some(record) = &staged
                && (record.source != source
                    || record.total_len != expected.total_len
                    || u64::try_from(record.prefix.len()).ok() != Some(record.total_len))
            {
                return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                    "carrier prefix is incomplete or differs from its authenticated plan",
                )));
            }
            (pending, staged)
        };

        let expected = pending_blob_carrier(&pending, object)
            .ok_or_else(|| blob_error(BlobStoreError::InvalidCarrierObjectId))?;
        depot.acquire_internal_chunk_work_lease(pending.metadata.variant_id)?;
        #[cfg(test)]
        if let Some((reached, release)) = self
            .blob_carrier_commit_post_snapshot_gate
            .lock()
            .map_err(|_| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob carrier-commit post-snapshot gate lock is poisoned",
                ))
            })?
            .take()
        {
            reached.send(()).map_err(|_| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob carrier-commit post-snapshot gate observer disappeared",
                ))
            })?;
            release.recv().map_err(|_| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob carrier-commit post-snapshot gate release disappeared",
                ))
            })?;
        }
        CoreBlobStore::begin_blob_with_lineage(
            &mut depot,
            plan.manifest(),
            plan.physical_lineage(),
        )?;
        let already_committed =
            CoreBlobStore::chunk_record(&mut depot, plan.manifest().id(), expected.index)?
                == Some(
                    plan.chunk_records()[usize::try_from(expected.index)
                        .map_err(|_| StoreError::ItemCountAccountingOverflow)?],
                );
        if let Some(staged) = &staged {
            let verified = plan
                .verify_carrier(object.as_bytes(), &staged.prefix)
                .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
            plan.install_verified_carrier(&mut depot, &verified)
                .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        } else if !already_committed {
            return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                "carrier prefix is not complete",
            )));
        }

        let mut all_committed = true;
        for (index, record) in plan.chunk_records().iter().copied().enumerate() {
            let index =
                u64::try_from(index).map_err(|_| StoreError::ItemCountAccountingOverflow)?;
            if CoreBlobStore::chunk_record(&mut depot, plan.manifest().id(), index)? != Some(record)
            {
                all_committed = false;
                break;
            }
        }
        if all_committed {
            CoreBlobStore::finalize_blob(
                &mut depot,
                plan.manifest().id(),
                *plan.manifest_digest(),
            )?;
        }
        if let Some(staged) = staged {
            #[cfg(any(test, feature = "test-utils"))]
            if let Some(sample) = self
                .blob_carrier_commit_post_install_sample
                .lock()
                .map_err(|_| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob carrier post-install sample lock is poisoned",
                    ))
                })?
                .take()
            {
                let observation = self.database.begin_write()?;
                enforce_live_write(&observation)?;
                custody::observe_continuity_write(&observation, sample)?;
                observation.commit()?;
            }
            let write = self.database.begin_write()?;
            enforce_live_write(&write)?;
            let staging = blob_network_staging_usage_write(&write, authority)?;
            let current_pending = write
                .open_table(BLOB_PENDING_SOURCES)?
                .get(source.as_bytes().as_slice())?
                .map(|value| decode_pending_blob_source(value.value()))
                .transpose()?
                .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
            require_blob_contact_eligibility(current_pending.metadata.lifetime, eligibility)?;
            let current_pending = normalize_pending_blob_policy_write(
                &write,
                source,
                current_pending,
                self.blob_lifecycle_limits,
            )?;
            require_blob_lifetime_visible_write(&write, current_pending.metadata.lifetime)?;
            pressure::require_pending_source_write(&write, source, &current_pending)?;
            pressure::require_variant_write(&write, current_pending.metadata.variant_id)?;
            enforce_blob_policy_write(&write, authority, policy, &current_pending.metadata.header)?;
            require_pending_blob_plan(&current_pending, plan)?;
            let key = blob_carrier_prefix_key(source, object);
            let encoded = write
                .open_table(BLOB_CARRIER_PREFIXES)?
                .get(key.as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| blob_error(BlobStoreError::CarrierPrefixConflict))?;
            if decode_blob_carrier_prefix(&encoded)? != staged {
                return Err(blob_error(BlobStoreError::CarrierPrefixConflict));
            }
            write
                .open_table(BLOB_CARRIER_PREFIXES)?
                .remove(key.as_slice())?;
            let removed = staging_entry_bytes(BLOB_CARRIER_PREFIX_KEY_BYTES, encoded.len())?;
            update_blob_network_staging_usage(
                &write,
                BlobNetworkStagingUsage {
                    rows: staging.rows.checked_sub(1).ok_or_else(|| {
                        blob_error(BlobStoreError::SchemaInvariant(
                            "Blob staging row counter underflows on carrier commit",
                        ))
                    })?,
                    bytes: staging.bytes.checked_sub(removed).ok_or_else(|| {
                        blob_error(BlobStoreError::SchemaInvariant(
                            "Blob staging byte counter underflows on carrier commit",
                        ))
                    })?,
                },
            )?;
            pressure::reconcile_variant_write(&write, current_pending.metadata.variant_id)?;
            write.commit()?;
        }
        Ok(if already_committed {
            BlobCarrierCommitOutcome::Duplicate
        } else {
            BlobCarrierCommitOutcome::Committed
        })
    }

    /// Returns exact uncommitted carrier work for one pending source.
    pub fn pending_blob_carrier_work_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<Vec<BlobCarrierPrefixStatus>, StoreError> {
        self.pending_blob_carrier_work_with_eligibility(
            policy,
            source,
            plan,
            BlobContactEligibility::CustodyV1,
        )
    }

    #[doc(hidden)]
    pub fn durable_pending_blob_carrier_work_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<Vec<BlobCarrierPrefixStatus>, StoreError> {
        self.pending_blob_carrier_work_with_eligibility(
            policy,
            source,
            plan,
            BlobContactEligibility::DurableOnly,
        )
    }

    fn pending_blob_carrier_work_with_eligibility(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        plan: &VerifiedBlobTransferPlan,
        eligibility: BlobContactEligibility,
    ) -> Result<Vec<BlobCarrierPrefixStatus>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        let pending = read
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?
            .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
        require_blob_contact_eligibility(pending.metadata.lifetime, eligibility)?;
        require_blob_lifetime_visible_read(&read, pending.metadata.lifetime)?;
        enforce_blob_policy_read(&read, authority, policy, &pending.metadata.header)?;
        require_pending_blob_plan(&pending, plan)?;
        let committed = depot::committed_pending_plan_chunks_read(&read, plan)?;
        let prefixes = read.open_table(BLOB_CARRIER_PREFIXES)?;
        let mut work = Vec::new();
        for carrier in &pending.carriers {
            if committed.contains(&carrier.index) {
                continue;
            }
            let key = blob_carrier_prefix_key(source, carrier.object);
            let status = prefixes
                .get(key.as_slice())?
                .map(|value| decode_blob_carrier_prefix(value.value()))
                .transpose()?
                .map(|record| carrier_prefix_status(carrier.object, &record))
                .transpose()?
                .unwrap_or(BlobCarrierPrefixStatus {
                    source,
                    object: carrier.object,
                    total_len: carrier.total_len,
                    prefix_len: 0,
                });
            work.push(status);
        }
        work.sort_unstable_by_key(|status| status.object);
        Ok(work)
    }

    /// Exact number of carriers still missing from the durable depot.
    pub fn pending_blob_remaining_count_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        source: BlobTransferId,
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<u64, StoreError> {
        u64::try_from(
            self.pending_blob_carrier_work_with_policy(policy, source, plan)?
                .len(),
        )
        .map_err(|_| StoreError::ItemCountAccountingOverflow)
    }

    /// Reads one bounded range only from an accepted, finalized, current source.
    ///
    /// The caller must first authenticate the peer's semantic-v5
    /// `BlobPeerContentProof` through the provider. This store seam separately
    /// rechecks durable policy/revocation/epoch and exact source lineages.
    // The explicit tuple is the authenticated carrier-range claim; grouping it
    // would obscure which fields are independently rechecked at this boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn read_completed_blob_carrier_range_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        completion: &BlobDepotCompletion,
        lineage: &CurrentBlobLineage,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        offset: u64,
        max_bytes: usize,
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<Option<(u64, Vec<u8>)>, StoreError> {
        self.read_completed_blob_carrier_range_with_eligibility(
            policy,
            completion,
            lineage,
            source,
            object,
            offset,
            max_bytes,
            plan,
            BlobContactEligibility::CustodyV1,
        )
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn read_completed_durable_blob_carrier_range_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        completion: &BlobDepotCompletion,
        lineage: &CurrentBlobLineage,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        offset: u64,
        max_bytes: usize,
        plan: &VerifiedBlobTransferPlan,
    ) -> Result<Option<(u64, Vec<u8>)>, StoreError> {
        self.read_completed_blob_carrier_range_with_eligibility(
            policy,
            completion,
            lineage,
            source,
            object,
            offset,
            max_bytes,
            plan,
            BlobContactEligibility::DurableOnly,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_completed_blob_carrier_range_with_eligibility(
        &self,
        policy: &ControlPolicySnapshot,
        completion: &BlobDepotCompletion,
        lineage: &CurrentBlobLineage,
        source: BlobTransferId,
        object: BlobCarrierObjectId,
        offset: u64,
        max_bytes: usize,
        plan: &VerifiedBlobTransferPlan,
        eligibility: BlobContactEligibility,
    ) -> Result<Option<(u64, Vec<u8>)>, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        if max_bytes == 0 || max_bytes > MAX_BLOB_NETWORK_RANGE_BYTES {
            return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                "served range is empty or exceeds the 16-KiB bound",
            )));
        }
        if plan.source_envelope().into_bytes() != *source.as_bytes()
            || lineage.mission_authority_id() != authority
            || lineage.source_envelope().into_bytes() != *source.as_bytes()
            || lineage.blob_id() != plan.manifest().id()
            || lineage.manifest_digest() != plan.manifest_digest()
            || lineage.physical_lineage() != plan.physical_lineage()
            || completion.variant_id()
                != blob_variant_id(
                    plan.manifest().id(),
                    plan.manifest().content_group(),
                    plan.manifest().content_epoch(),
                )
            || completion.blob_id() != plan.manifest().id()
            || completion.content_epoch() != plan.manifest().content_epoch()
            || completion.manifest_digest() != plan.manifest_digest()
            || completion.physical_lineage() != plan.physical_lineage().binding()
            || completion.total_len() != plan.manifest().total_len()
            || completion.chunk_size() != plan.manifest().chunk_size()
            || completion.chunk_count() != plan.manifest().chunk_count()
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let carrier_total = plan
            .carrier_total_len(object.as_bytes())
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        let range_bound = u64::try_from(MAX_BLOB_NETWORK_RANGE_BYTES)
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
        let expected_len = carrier_total
            .checked_sub(offset)
            .filter(|remaining| *remaining > 0)
            .map(|remaining| remaining.min(range_bound));
        if !offset.is_multiple_of(range_bound)
            || expected_len
                != Some(
                    u64::try_from(max_bytes)
                        .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
                )
        {
            return Err(blob_error(BlobStoreError::InvalidCarrierRange(
                "served range is not the canonical output-coupled carrier page",
            )));
        }
        let initial_stored = {
            let read = self.database.begin_read()?;
            require_control_policy_read(&read, authority, policy)?;
            let stored =
                completed_blob_range_source_snapshot_read(&read, source).map_err(|error| {
                    blob_preflight_decode_error(error, "completed Blob range source is malformed")
                })?;
            let Some(stored) = stored else {
                return Ok(None);
            };
            require_blob_contact_eligibility(stored.metadata.lifetime, eligibility)?;
            require_blob_lifetime_visible_read(&read, stored.metadata.lifetime)?;
            enforce_blob_policy_read(&read, authority, policy, &stored.metadata.header)?;
            if stored.metadata.variant_id != completion.variant_id()
                || stored.projection.blob_id != plan.manifest().id()
                || stored.projection.manifest_digest != *plan.manifest_digest()
                || stored.projection.route_lineage != *lineage.route_lineage().binding()
                || stored.projection.physical_lineage != *lineage.physical_lineage().binding()
                || stored.projection.total_len != plan.manifest().total_len()
                || stored.projection.chunk_size != plan.manifest().chunk_size()
                || stored.projection.chunk_count != plan.manifest().chunk_count()
            {
                return Err(blob_error(BlobStoreError::CompletionMismatch));
            }
            stored
        };
        let carrier_index = plan
            .carrier_index(object.as_bytes())
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        let mut depot = BlobDepot::open_authenticated_read_with_kind(
            self,
            completion,
            lease::BlobLeaseKind::CarrierRange,
        )?;
        let _range_lease = depot.owned_lease_guard()?;
        depot.recheck_completion_range(completion, carrier_index, 1)?;
        let range = plan
            .read_carrier_range(&mut depot, object.as_bytes(), offset, max_bytes)
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        drop(depot);
        #[cfg(test)]
        if let Some((reached, release)) = self
            .blob_carrier_range_post_read_gate
            .lock()
            .map_err(|_| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob carrier-range post-read gate lock is poisoned",
                ))
            })?
            .take()
        {
            reached.send(()).map_err(|_| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob carrier-range post-read gate observer disappeared",
                ))
            })?;
            release.recv().map_err(|_| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob carrier-range post-read gate release disappeared",
                ))
            })?;
        }
        let read = self.database.begin_read()?;
        if !completed_blob_range_source_postcheck_read(&read, &initial_stored).map_err(|error| {
            blob_preflight_decode_error(error, "completed Blob range source is malformed")
        })? {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        Ok(Some(range))
    }

    /// Atomically promotes one exact pending network source into ordinary Blob
    /// visibility only after current lineage, physical depot, and freshly
    /// streamed content-authentication proofs all agree.
    pub fn apply_verified_blob_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        plan: &VerifiedBlobTransferPlan,
        lineage: &CurrentBlobLineage,
        depot_completion: &BlobDepotCompletion,
        content_completion: &VerifiedBlobContentCompletion,
    ) -> Result<ApplyOutcome, StoreError> {
        self.apply_verified_blob_with_eligibility(
            policy,
            plan,
            lineage,
            depot_completion,
            content_completion,
            BlobContactEligibility::CustodyV1,
        )
    }

    #[doc(hidden)]
    pub fn apply_verified_durable_blob_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        plan: &VerifiedBlobTransferPlan,
        lineage: &CurrentBlobLineage,
        depot_completion: &BlobDepotCompletion,
        content_completion: &VerifiedBlobContentCompletion,
    ) -> Result<ApplyOutcome, StoreError> {
        self.apply_verified_blob_with_eligibility(
            policy,
            plan,
            lineage,
            depot_completion,
            content_completion,
            BlobContactEligibility::DurableOnly,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_verified_blob_with_eligibility(
        &self,
        policy: &ControlPolicySnapshot,
        plan: &VerifiedBlobTransferPlan,
        lineage: &CurrentBlobLineage,
        depot_completion: &BlobDepotCompletion,
        content_completion: &VerifiedBlobContentCompletion,
        eligibility: BlobContactEligibility,
    ) -> Result<ApplyOutcome, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let source = BlobTransferId::new(plan.source_envelope().into_bytes());
        if lineage.mission_authority_id() != authority
            || lineage.source_envelope().into_bytes() != *source.as_bytes()
            || lineage.blob_id() != plan.manifest().id()
            || lineage.manifest_digest() != plan.manifest_digest()
            || lineage.physical_lineage() != plan.physical_lineage()
            || content_completion.mission_authority_id() != authority
            || content_completion.source_envelope().into_bytes() != *source.as_bytes()
            || content_completion.blob_id() != plan.manifest().id()
            || content_completion.manifest_digest() != plan.manifest_digest()
            || content_completion.physical_lineage() != plan.physical_lineage()
            || content_completion.chunk_count() != plan.manifest().chunk_count()
            || content_completion.plaintext_bytes() != plan.manifest().total_len()
            || content_completion.plaintext_bytes() > MAX_PROFILE5_NETWORK_BLOB_BYTES
            || depot_completion.blob_id != plan.manifest().id()
            || depot_completion.manifest_digest != *plan.manifest_digest()
            || depot_completion.physical_lineage != *plan.physical_lineage().binding()
            || depot_completion.chunk_count != plan.manifest().chunk_count()
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }

        // Capacity-deferred retries must not repeatedly scan an already
        // completed 64-MiB depot. This read-only redb preflight binds the
        // exact pending source, plan, and current policy, then checks every
        // ordinary publication capacity gate. The final write transaction
        // repeats all checks after the physical completion proof.
        {
            let preflight = self.database.begin_read()?;
            require_control_policy_read(&preflight, authority, policy)?;
            let pending = preflight
                .open_table(BLOB_PENDING_SOURCES)?
                .get(source.as_bytes().as_slice())?
                .map(|value| decode_pending_blob_source(value.value()))
                .transpose()?;
            let accepted = preflight
                .open_table(BLOB_PUBLICATIONS)?
                .get(source.as_bytes().as_slice())?
                .is_some();
            if pending.is_none() && !accepted {
                return Err(blob_error(BlobStoreError::PendingSourceMissing));
            }
            if let Some(pending) = pending.as_ref() {
                require_blob_contact_eligibility(pending.metadata.lifetime, eligibility)?;
                let projected = lifecycle::project_lifetime_for_policy_read(
                    &preflight,
                    pending.metadata.lifetime,
                )?;
                require_blob_lifetime_visible_read(&preflight, projected)?;
                require_pending_authenticated_source_binding(pending)?;
                require_pending_blob_plan(pending, plan)?;
                enforce_blob_policy_read(&preflight, authority, policy, &pending.metadata.header)?;
                if pending.metadata.transfer_id != source
                    || pending.metadata.blob_id != plan.manifest().id()
                    || pending.metadata.manifest_digest != *plan.manifest_digest()
                    || pending.metadata.route_lineage != Some(*lineage.route_lineage().binding())
                    || pending.metadata.physical_lineage
                        != Some(*lineage.physical_lineage().binding())
                    || BlobTransferId::new(Sha256::digest(&pending.sealed).into()) != source
                {
                    return Err(blob_error(BlobStoreError::CompletionMismatch));
                }
                if !accepted {
                    require_blob_apply_capacity_read(
                        &preflight,
                        self.limits,
                        &pending.metadata,
                        u64::try_from(pending.sealed.len())
                            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
                    )?;
                }
            }
        }

        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        depot::verify_completion(self, depot_completion)?;

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        let staging = blob_network_staging_usage_write(&write, authority)?;
        let owner_binding = depot::require_depot_owner_binding_write(
            &write,
            &self.path,
            self.backing_identity,
            self.blob_depot_owner_token,
        )?;
        let pending = write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        let pending = match pending {
            Some(pending) => {
                require_blob_contact_eligibility(pending.metadata.lifetime, eligibility)?;
                Some(normalize_pending_blob_policy_write(
                    &write,
                    source,
                    pending,
                    self.blob_lifecycle_limits,
                )?)
            }
            None => {
                synchronize_blob_policy_generation_write(&write)?;
                None
            }
        };
        let accepted = load_blob_from_write(&write, source)?;
        if pending.is_none() && accepted.is_none() {
            return Err(blob_error(BlobStoreError::PendingSourceMissing));
        }
        if let Some(pending) = pending.as_ref() {
            require_blob_lifetime_visible_write(&write, pending.metadata.lifetime)?;
            pressure::require_pending_source_write(&write, source, pending)?;
        } else {
            pressure::require_publication_write(&write, source)?;
        }
        pressure::require_variant_write(
            &write,
            pending.as_ref().map_or_else(
                || accepted.as_ref().expect("accepted branch").variant_id,
                |value| value.metadata.variant_id,
            ),
        )?;

        let (metadata, sealed) = if let Some(pending) = pending.as_ref() {
            // Recheck the authenticated-source projection in the final write
            // transaction immediately before any publication/index mutation.
            require_pending_authenticated_source_binding(pending)?;
            require_pending_blob_plan(pending, plan)?;
            (&pending.metadata, pending.sealed.as_slice())
        } else {
            let accepted = accepted.as_ref().expect("checked pending or accepted");
            let metadata = write
                .open_table(BLOB_PUBLICATIONS)?
                .get(source.as_bytes().as_slice())?
                .map(|value| decode_blob_metadata(value.value()))
                .transpose()?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "completed Blob source lost its metadata",
                    ))
                })?;
            require_blob_contact_eligibility(metadata.lifetime, eligibility)?;
            require_blob_lifetime_visible_write(&write, metadata.lifetime)?;
            // Own the decoded metadata for the remainder of this branch.
            if metadata.transfer_id != accepted.transfer_id {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "completed Blob source identity differs from metadata",
                )));
            }
            // The accepted path is handled below without borrowing this local.
            enforce_blob_policy_write(&write, authority, policy, &metadata.header)?;
            if metadata.route_lineage != Some(*lineage.route_lineage().binding())
                || metadata.physical_lineage != Some(*lineage.physical_lineage().binding())
                || metadata.blob_id != plan.manifest().id()
                || metadata.manifest_digest != *plan.manifest_digest()
                || accepted.sealed.len() > MAX_PROFILE5_BLOB_NETWORK_SOURCE_BYTES
            {
                return Err(blob_error(BlobStoreError::CompletionMismatch));
            }
            let physical_lineage = metadata
                .physical_lineage
                .ok_or_else(|| blob_error(BlobStoreError::PhysicalLineageMigrationRequired))?;
            lifecycle::require_lineage_fence(
                &write,
                metadata.variant_id,
                physical_lineage,
                owner_binding,
            )?;
            if lifecycle::check_replay_fence(
                &write,
                blob_replay_fence(&metadata, &accepted.sealed)?,
            )? != lifecycle::ReplayFenceStatus::Exact
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "accepted Blob publication is missing its replay fence",
                )));
            }
            lifecycle::require_publication_row(&write)?;
            lifecycle::require_variant_reference(
                &write,
                metadata.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                source,
            )?;
            return Ok(ApplyOutcome::Duplicate {
                acceptance_marker: accepted.acceptance_marker,
            });
        };

        enforce_blob_policy_write(&write, authority, policy, &metadata.header)?;
        if metadata.transfer_id != source
            || metadata.blob_id != plan.manifest().id()
            || metadata.manifest_digest != *plan.manifest_digest()
            || metadata.route_lineage != Some(*lineage.route_lineage().binding())
            || metadata.physical_lineage != Some(*lineage.physical_lineage().binding())
            || metadata.physical_lineage != Some(*plan.physical_lineage().binding())
            || BlobTransferId::new(Sha256::digest(sealed).into()) != source
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let physical_lineage = metadata
            .physical_lineage
            .ok_or_else(|| blob_error(BlobStoreError::PhysicalLineageMigrationRequired))?;
        lifecycle::require_lineage_fence(
            &write,
            metadata.variant_id,
            physical_lineage,
            owner_binding,
        )?;
        let replay_fence = blob_replay_fence(metadata, sealed)?;
        let replay_status = lifecycle::check_replay_fence(&write, replay_fence)?;

        if let Some(accepted) = accepted {
            if accepted.semantic_id != metadata.semantic_id
                || accepted.blob_id != metadata.blob_id
                || accepted.variant_id != metadata.variant_id
                || accepted.manifest_digest != metadata.manifest_digest
                || accepted.route_lineage != metadata.route_lineage
                || accepted.physical_lineage != metadata.physical_lineage
                || accepted.header != metadata.header
                || accepted.sealed != sealed
            {
                return Err(blob_error(BlobStoreError::PendingSourceConflict));
            }
            if replay_status != lifecycle::ReplayFenceStatus::Exact {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "accepted Blob publication is missing its replay fence",
                )));
            }
            lifecycle::require_publication_row(&write)?;
            lifecycle::require_variant_reference(
                &write,
                metadata.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                source,
            )?;
            lifecycle::remove_variant_reference(
                &write,
                metadata.variant_id,
                lifecycle::VariantReferenceOwner::PendingSource,
                source,
            )?;
            remove_pending_source_rows_after_ttl_move_write(
                &write,
                staging,
                source,
                pending.as_ref().expect("pending branch"),
                self.blob_lifecycle_limits,
            )?;
            pressure::promote_pending_source_write(&write, source, metadata.variant_id)?;
            write.commit()?;
            return Ok(ApplyOutcome::Duplicate {
                acceptance_marker: accepted.acceptance_marker,
            });
        }
        if replay_status == lifecycle::ReplayFenceStatus::Exact {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "retained Blob replay fence is missing its live publication",
            )));
        }

        if transfer_id_exists_outside_blob(&write, source.as_bytes())? {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *source.as_bytes(),
            });
        }
        if semantic_id_exists_outside_blob(&write, metadata.semantic_id.as_bytes())? {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *metadata.semantic_id.as_bytes(),
            });
        }
        if let Some(existing) = write
            .open_table(BLOB_SEMANTIC_ITEMS)?
            .get(metadata.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
            .transpose()?
        {
            if existing != source {
                return Err(blob_error(BlobStoreError::PendingSourceConflict));
            }
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob semantic index exists without its exact publication",
            )));
        }
        let dot_key = accepted_dot_key(metadata.header.stamp.dot);
        if let Some(existing) = write
            .open_table(ACCEPTED_DOTS)?
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
        {
            if existing != *metadata.semantic_id.as_bytes() {
                return Err(StoreError::CausalEquivocation {
                    publisher: metadata.header.stamp.dot.publisher,
                    counter: metadata.header.stamp.dot.counter,
                });
            }
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "accepted Blob dot is missing its semantic index",
            )));
        }
        ensure_frontier_capacity(
            &write,
            &metadata.header.topic,
            &metadata.header.scope,
            metadata.header.stamp.dot.publisher,
            SemanticDataClass::Blob,
        )?;

        let content_prefix = blob_content_prefix(
            &metadata.header.topic,
            &metadata.header.scope,
            metadata.blob_id,
        )?;
        let content_upper = blob_content_prefix_upper_bound(&content_prefix)?;
        let mut publication_count = 0usize;
        let content = write.open_table(BLOB_CONTENT_INDEX)?;
        for row in content.range((
            std::ops::Bound::<&[u8]>::Included(content_prefix.as_slice()),
            std::ops::Bound::<&[u8]>::Excluded(content_upper.as_slice()),
        ))? {
            let _ = row?;
            #[cfg(test)]
            TEST_BLOB_CAPACITY_CONTENT_ROWS_VISITED
                .with(|count| count.set(count.get().saturating_add(1)));
            publication_count = publication_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            if publication_count >= MAX_BLOB_PUBLICATIONS_PER_CONTENT {
                break;
            }
        }
        drop(content);
        if publication_count >= MAX_BLOB_PUBLICATIONS_PER_CONTENT {
            return Err(blob_error(BlobStoreError::PublicationLimitExceeded {
                current: publication_count,
                limit: MAX_BLOB_PUBLICATIONS_PER_CONTENT,
            }));
        }

        let incoming =
            u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let marker = {
            let mut aggregate = write.open_table(METADATA)?;
            require_ordinary_aggregate_capacity(&write, &aggregate, self.limits, 1, incoming)?;
            let current_items = aggregate
                .get(BLOB_ITEM_COUNT)?
                .map_or(0, |value| value.value());
            let current_bytes = aggregate
                .get(BLOB_TOTAL_BYTES)?
                .map_or(0, |value| value.value());
            let previous_marker = aggregate
                .get(LAST_BLOB_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value());
            let marker = previous_marker
                .checked_add(1)
                .ok_or(StoreError::AcceptanceMarkerExhausted)?;
            aggregate.insert(
                BLOB_ITEM_COUNT,
                current_items
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?,
            )?;
            aggregate.insert(
                BLOB_TOTAL_BYTES,
                current_bytes
                    .checked_add(incoming)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?,
            )?;
            aggregate.insert(LAST_BLOB_ACCEPTANCE_MARKER, marker)?;
            marker
        };
        lifecycle::ensure_replay_fence(&write, self.blob_lifecycle_limits, replay_fence)?;
        lifecycle::admit_publication_row(&write, self.blob_lifecycle_limits)?;
        lifecycle::move_variant_reference(
            &write,
            metadata.variant_id,
            source,
            lifecycle::VariantReferenceOwner::PendingSource,
            lifecycle::VariantReferenceOwner::Publication,
        )?;
        lifecycle::move_policy_ttl_deadline_kind_write(
            &write,
            source,
            metadata.lifetime,
            lifecycle::TtlDeadlineKind::PendingSource,
            lifecycle::TtlDeadlineKind::LivePublication,
        )?;
        let encoded_metadata =
            lifecycle::live_publication_record(&write, &encode_blob_metadata(metadata.clone())?)?;
        write
            .open_table(BLOB_BYTES)?
            .insert(source.as_bytes().as_slice(), sealed)?;
        write
            .open_table(BLOB_ACCEPTANCE_MARKERS)?
            .insert(source.as_bytes().as_slice(), marker)?;
        write
            .open_table(BLOB_ACCEPTANCE_ORDER)?
            .insert(marker, source.as_bytes().as_slice())?;
        write
            .open_table(BLOB_PUBLICATIONS)?
            .insert(source.as_bytes().as_slice(), encoded_metadata.as_slice())?;
        write.open_table(BLOB_SEMANTIC_ITEMS)?.insert(
            metadata.semantic_id.as_bytes().as_slice(),
            source.as_bytes().as_slice(),
        )?;
        let content_key = blob_content_key(
            &metadata.header.topic,
            &metadata.header.scope,
            metadata.blob_id,
            metadata.semantic_id,
        )?;
        write
            .open_table(BLOB_CONTENT_INDEX)?
            .insert(content_key.as_slice(), source.as_bytes().as_slice())?;
        write.open_table(ACCEPTED_DOTS)?.insert(
            dot_key.as_slice(),
            metadata.semantic_id.as_bytes().as_slice(),
        )?;
        update_causal_high_water(
            &write,
            metadata.header.stamp.dot.publisher,
            &metadata.header.topic,
            &metadata.header.scope,
            metadata.header.stamp.dot.counter,
        )?;
        remove_pending_source_rows_after_ttl_move_write(
            &write,
            staging,
            source,
            pending.as_ref().expect("pending branch"),
            self.blob_lifecycle_limits,
        )?;
        pressure::promote_pending_source_write(&write, source, metadata.variant_id)?;
        write.commit()?;
        Ok(ApplyOutcome::Inserted {
            acceptance_marker: marker,
        })
    }

    /// Allocates and commits the final local Blob identity in one canonical transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_prepared_local_blob_once_with_policy<F>(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobOperationRequest<'_>,
        ttl_ms: Option<u64>,
        initial_sample: Option<aster_mesh::CustodySample>,
        precommit_sample: Option<aster_mesh::CustodySample>,
        completion: &BlobDepotCompletion,
        build: F,
    ) -> Result<BlobOnceOutcome, StoreError>
    where
        F: FnOnce(&BlobReservation) -> Result<(ContentVerifiedBlobEnvelope, Vec<u8>), StoreError>,
    {
        if ttl_ms != request.intent.ttl_ms
            || ttl_ms.is_some() != initial_sample.is_some()
            || ttl_ms.is_some() != precommit_sample.is_some()
        {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "local Blob finalization lifetime inputs disagree",
            )));
        }
        self.require_live()?;
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        depot::verify_completion(self, completion)?;

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        synchronize_blob_policy_generation_write(&write)?;
        let authority = self.require_bound_mission()?;
        require_control_policy_write(&write, authority, policy)?;
        let owner_key = blob_operation_owner_key(&blob_operation_owner_for_request(request))?;
        if write
            .open_table(BLOB_OPERATIONS)?
            .get(owner_key.as_slice())?
            .is_some()
        {
            drop(write);
            return match self.blob_operation_retry_with_policy(policy, request)? {
                BlobOperationRetry::Active(blob) => Ok(BlobOnceOutcome::Existing { blob }),
                BlobOperationRetry::Retired(_) => Err(blob_error(BlobStoreError::ExpiredOrRetired)),
                BlobOperationRetry::Missing => Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob operation disappeared during exact retry",
                ))),
            };
        }

        let reservation = self.reserve_blob_with_lifetime_and_sample_write(
            &write,
            policy,
            BlobReservationInputs {
                publisher: request.intent.publisher,
                topic: &request.intent.topic,
                scope: &request.intent.scope,
                ttl_ms,
                local_initial_sample: initial_sample,
            },
        )?;
        let (blob, sealed) = build(&reservation)?;
        let lifetime = match ttl_ms {
            None => BlobLifetime::Durable,
            Some(ttl_ms) => BlobLifetime::Finite {
                ttl_ms,
                age: custody::LowerBoundAgeCheckpoint {
                    cumulative_age_ms: 0,
                    checkpoint: None,
                    continuity_generation: 0,
                    continuity_lost: true,
                },
                provenance: BlobFiniteProvenance::Local,
            },
        };
        let prepared =
            PreparedBlobPublication::from_verified(&blob, &sealed, completion, lifetime)?;
        validate_blob_reservation(&reservation, &prepared)?;
        validate_blob_publication_intent(request.intent, &prepared)?;
        self.commit_prepared_blob_once_with_lifetime_write(
            write,
            policy,
            request,
            &reservation,
            prepared,
            initial_sample.zip(precommit_sample),
            false,
        )
    }

    /// Commits a signed Blob publication only after strong content and depot completion proofs.
    pub fn commit_reserved_blob_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobOperationRequest<'_>,
        reservation: &BlobReservation,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        completion: &BlobDepotCompletion,
    ) -> Result<BlobOnceOutcome, StoreError> {
        self.commit_reserved_blob_once_with_lifetime(
            policy,
            request,
            reservation,
            blob,
            sealed,
            completion,
            BlobLifetime::Durable,
            None,
        )
    }

    /// Commits a locally prepared durable or finite publication. Finite age is
    /// derived only from the reservation's private initial sample and the
    /// trusted pre-commit sample inside the publication transaction.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn commit_reserved_local_blob_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobOperationRequest<'_>,
        reservation: &BlobReservation,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        completion: &BlobDepotCompletion,
        precommit_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobOnceOutcome, StoreError> {
        let lifetime = match reservation.ttl_ms {
            None if precommit_sample.is_none() && reservation.local_initial_sample.is_none() => {
                BlobLifetime::Durable
            }
            Some(ttl_ms) => {
                reservation.local_initial_sample.ok_or_else(|| {
                    blob_error(BlobStoreError::InvalidPublication(
                        "local finite Blob reservation is missing its initial sample",
                    ))
                })?;
                precommit_sample.ok_or_else(|| {
                    blob_error(BlobStoreError::InvalidPublication(
                        "local finite Blob commit is missing its pre-commit sample",
                    ))
                })?;
                BlobLifetime::Finite {
                    ttl_ms,
                    age: custody::LowerBoundAgeCheckpoint {
                        cumulative_age_ms: 0,
                        checkpoint: None,
                        continuity_generation: 0,
                        continuity_lost: true,
                    },
                    provenance: BlobFiniteProvenance::Local,
                }
            }
            _ => {
                return Err(blob_error(BlobStoreError::InvalidPublication(
                    "durable Blob commit received a custody sample",
                )));
            }
        };
        self.commit_reserved_blob_once_with_lifetime(
            policy,
            request,
            reservation,
            blob,
            sealed,
            completion,
            lifetime,
            reservation.local_initial_sample.zip(precommit_sample),
        )
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) fn commit_reserved_local_finite_blob_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobOperationRequest<'_>,
        reservation: &BlobReservation,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        completion: &BlobDepotCompletion,
        age: custody::LowerBoundAgeCheckpoint,
    ) -> Result<BlobOnceOutcome, StoreError> {
        let ttl_ms = reservation.ttl_ms.ok_or_else(|| {
            blob_error(BlobStoreError::InvalidPublication(
                "local finite Blob reservation is missing its TTL",
            ))
        })?;
        self.commit_reserved_blob_once_with_lifetime(
            policy,
            request,
            reservation,
            blob,
            sealed,
            completion,
            BlobLifetime::Finite {
                ttl_ms,
                age,
                provenance: BlobFiniteProvenance::Local,
            },
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_reserved_blob_once_with_lifetime(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobOperationRequest<'_>,
        reservation: &BlobReservation,
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        completion: &BlobDepotCompletion,
        lifetime: BlobLifetime,
        local_samples: Option<(aster_mesh::CustodySample, aster_mesh::CustodySample)>,
    ) -> Result<BlobOnceOutcome, StoreError> {
        self.require_live()?;
        if policy != reservation.control_policy() {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        validate_blob_lifetime(lifetime)?;
        let prepared = PreparedBlobPublication::from_verified(blob, sealed, completion, lifetime)?;
        validate_blob_reservation(reservation, &prepared)?;
        validate_blob_publication_intent(request.intent, &prepared)?;

        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        let read = self.database.begin_read()?;
        deletion::require_variant_available_read(&read, prepared.variant_id)?;
        if local_samples.is_none() {
            require_blob_lifetime_visible_read(&read, lifetime)?;
        }
        drop(read);
        depot::verify_completion(self, completion)?;

        let write = self.database.begin_write()?;
        self.commit_prepared_blob_once_with_lifetime_write(
            write,
            policy,
            request,
            reservation,
            prepared,
            local_samples,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_prepared_blob_once_with_lifetime_write(
        &self,
        write: redb::WriteTransaction,
        policy: &ControlPolicySnapshot,
        request: &BlobOperationRequest<'_>,
        reservation: &BlobReservation,
        mut prepared: PreparedBlobPublication,
        local_samples: Option<(aster_mesh::CustodySample, aster_mesh::CustodySample)>,
        profile5_promotion: bool,
    ) -> Result<BlobOnceOutcome, StoreError> {
        enforce_live_write(&write)?;
        if let Some((initial, final_sample)) = local_samples {
            let continuity = custody::observe_continuity_write(&write, final_sample)?;
            let normalized = continuity.sample();
            let continuous = initial.clock_id == final_sample.clock_id
                && final_sample.tick_ms >= initial.tick_ms
                && normalized.clock_id == initial.clock_id
                && normalized.tick_ms >= initial.tick_ms
                && continuity.sample().clock_id == final_sample.clock_id
                && continuity.sample().tick_ms >= final_sample.tick_ms;
            let ttl_ms = reservation.ttl_ms.expect("finite local reservation");
            let cumulative_age_ms = normalized.tick_ms.checked_sub(initial.tick_ms);
            if !continuous || cumulative_age_ms.is_none_or(|age| age >= ttl_ms) {
                return Err(blob_error(BlobStoreError::ExpiredOrRetired));
            }
            let age = custody::LowerBoundAgeCheckpoint {
                cumulative_age_ms: cumulative_age_ms.expect("checked finite publication age"),
                checkpoint: Some(normalized),
                continuity_generation: continuity.generation(),
                continuity_lost: false,
            };
            prepared.lifetime = BlobLifetime::Finite {
                ttl_ms,
                age,
                provenance: BlobFiniteProvenance::Local,
            };
            validate_blob_lifetime(prepared.lifetime)?;
            let mut metadata = decode_blob_metadata(&prepared.encoded_metadata)?;
            metadata.lifetime = prepared.lifetime;
            prepared.encoded_metadata = encode_blob_metadata(metadata)?;
        }
        synchronize_blob_policy_generation_write(&write)?;
        let projected_lifetime =
            lifecycle::project_lifetime_for_policy_write(&write, prepared.lifetime)?;
        if projected_lifetime != prepared.lifetime {
            let mut metadata = decode_blob_metadata(&prepared.encoded_metadata)?;
            metadata.lifetime = projected_lifetime;
            prepared.encoded_metadata = encode_blob_metadata(metadata)?;
            prepared.lifetime = projected_lifetime;
        }
        deletion::require_variant_available_write(&write, prepared.variant_id)?;
        require_blob_lifetime_visible_write(&write, prepared.lifetime)?;
        enforce_blob_policy_write(&write, prepared.mission_authority, policy, &prepared.header)?;
        let owner_binding = depot::require_depot_owner_binding_write(
            &write,
            &self.path,
            self.backing_identity,
            self.blob_depot_owner_token,
        )?;
        let operation_owner_key =
            blob_operation_owner_key(&blob_operation_owner_for_request(request))?;
        if profile5_promotion {
            upload::bind_profile5_promotion_write(
                &write,
                self,
                operation_owner_key.as_slice(),
                prepared.variant_id,
                owner_binding,
            )?;
        }

        // Current authorization and exact active epoch are rechecked before an
        // operation replay may resolve an older, already committed publication.
        if let Some(existing) = write
            .open_table(BLOB_OPERATIONS)?
            .get(operation_owner_key.as_slice())?
            .map(|value| decode_blob_operation_record(value.value()))
            .transpose()?
        {
            if profile5_promotion {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Profile-5 upload remains after its operation committed",
                )));
            }
            if existing.intent_digest != request.intent.digest() {
                return Err(blob_error(BlobStoreError::OperationConflict));
            }
            let blob = load_blob_from_write(&write, existing.transfer_id)?.ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob operation points to a missing publication",
                ))
            })?;
            require_blob_publication_visible_write(&write, existing.transfer_id)?;
            let physical_lineage = blob
                .physical_lineage
                .ok_or_else(|| blob_error(BlobStoreError::PhysicalLineageMigrationRequired))?;
            lifecycle::require_lineage_fence(
                &write,
                blob.variant_id,
                physical_lineage,
                owner_binding,
            )?;
            let source_len = u64::try_from(blob.sealed.len())
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
            if lifecycle::check_replay_fence(
                &write,
                lifecycle::ReplayFence::new(
                    blob.header.stamp.dot.publisher,
                    blob.header.stamp.dot.counter,
                    blob.semantic_id,
                    blob.transfer_id,
                    source_len,
                    Sha256::digest(&blob.sealed).into(),
                ),
            )? != lifecycle::ReplayFenceStatus::Exact
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob operation publication is missing its replay fence",
                )));
            }
            lifecycle::require_publication_row(&write)?;
            lifecycle::require_variant_reference(
                &write,
                blob.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                blob.transfer_id,
            )?;
            return Ok(BlobOnceOutcome::Existing { blob });
        }

        let replay_fence = lifecycle::ReplayFence::new(
            prepared.header.stamp.dot.publisher,
            prepared.header.stamp.dot.counter,
            prepared.semantic_id,
            prepared.transfer_id,
            u64::try_from(prepared.sealed.len())
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            Sha256::digest(&prepared.sealed).into(),
        );
        let replay_status = lifecycle::check_replay_fence(&write, replay_fence)?;
        lifecycle::require_lineage_fence(
            &write,
            prepared.variant_id,
            prepared.physical_lineage,
            owner_binding,
        )?;

        if transfer_id_exists_outside_blob(&write, prepared.transfer_id.as_bytes())? {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *prepared.transfer_id.as_bytes(),
            });
        }
        if semantic_id_exists_outside_blob(&write, prepared.semantic_id.as_bytes())? {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *prepared.semantic_id.as_bytes(),
            });
        }

        let accepted_representation = {
            let semantic_items = write.open_table(BLOB_SEMANTIC_ITEMS)?;
            semantic_items
                .get(prepared.semantic_id.as_bytes().as_slice())?
                .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
                .transpose()?
        };
        if let Some(accepted) = accepted_representation {
            if accepted != prepared.transfer_id {
                return Err(blob_error(BlobStoreError::SourceRepresentationConflict));
            }
            let stored = load_blob_from_write(&write, accepted)?.ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob semantic item index points to a missing publication",
                ))
            })?;
            require_blob_publication_visible_write(&write, accepted)?;
            if stored.header != prepared.header
                || stored.sealed != prepared.sealed
                || stored.variant_id != prepared.variant_id
                || stored.manifest_digest != prepared.manifest_digest
                || stored.route_lineage != Some(prepared.route_lineage)
                || stored.physical_lineage != Some(prepared.physical_lineage)
            {
                return Err(blob_error(BlobStoreError::SourceRepresentationConflict));
            }
            if replay_status != lifecycle::ReplayFenceStatus::Exact {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "accepted Blob publication is missing its replay fence",
                )));
            }
            lifecycle::require_publication_row(&write)?;
            lifecycle::require_variant_reference(
                &write,
                stored.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                stored.transfer_id,
            )?;
            insert_blob_operation(&write, self.limits, request, prepared.transfer_id)?;
            if profile5_promotion {
                upload::finish_profile5_promotion_write(&write, operation_owner_key.as_slice())?;
            }
            write.commit()?;
            cache_blob_operation_publication_key(
                self,
                &operation_owner_key,
                &blob_operation_owner_for_request(request),
            );
            return Ok(BlobOnceOutcome::BoundExisting { blob: stored });
        }
        if replay_status == lifecycle::ReplayFenceStatus::Exact {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "retained Blob replay fence is missing its live publication",
            )));
        }

        let current_counter = write
            .open_table(PUBLISHER_HIGH_WATER)?
            .get(reservation.publisher.as_slice())?
            .map_or(0, |value| value.value());
        if (!reservation.durable_counter && current_counter != reservation.previous_counter)
            || (reservation.durable_counter && current_counter < reservation.counter)
        {
            return Err(blob_error(BlobStoreError::ReservationChanged));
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
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "accepted Blob dot is missing its semantic index",
            )));
        }
        ensure_frontier_capacity(
            &write,
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.header.stamp.dot.publisher,
            SemanticDataClass::Blob,
        )?;
        if write
            .open_table(BLOB_PUBLICATIONS)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .is_some()
            || write
                .open_table(BLOB_BYTES)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
            || write
                .open_table(BLOB_ACCEPTANCE_MARKERS)?
                .get(prepared.transfer_id.as_bytes().as_slice())?
                .is_some()
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob exact namespace contains an unindexed partial publication",
            )));
        }

        let pending = write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(prepared.transfer_id.as_bytes().as_slice())?
            .map(|value| decode_pending_blob_source(value.value()))
            .transpose()?;
        let pending_staging = if let Some(pending) = pending.as_ref() {
            if pending.metadata.transfer_id != prepared.transfer_id
                || pending.metadata.semantic_id != prepared.semantic_id
                || pending.metadata.blob_id != prepared.blob_id
                || pending.metadata.variant_id != prepared.variant_id
                || pending.metadata.manifest_digest != prepared.manifest_digest
                || pending.metadata.route_lineage != Some(prepared.route_lineage)
                || pending.metadata.physical_lineage != Some(prepared.physical_lineage)
                || pending.metadata.header != prepared.header
                || pending.sealed != prepared.sealed
                || pending.route_lineage != prepared.route_lineage
                || pending.physical_lineage != prepared.physical_lineage
                || (matches!(prepared.lifetime, BlobLifetime::Finite { .. })
                    && pending.metadata.lifetime != prepared.lifetime)
            {
                return Err(blob_error(BlobStoreError::PendingSourceConflict));
            }
            Some(blob_network_staging_usage_write(
                &write,
                prepared.mission_authority,
            )?)
        } else {
            None
        };
        pressure::require_variant_write(&write, prepared.variant_id)?;

        let content_prefix = blob_content_prefix(
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.blob_id,
        )?;
        let content_upper = blob_content_prefix_upper_bound(&content_prefix)?;
        let content = write.open_table(BLOB_CONTENT_INDEX)?;
        let mut publication_count = 0usize;
        for row in content.range((
            std::ops::Bound::<&[u8]>::Included(content_prefix.as_slice()),
            std::ops::Bound::<&[u8]>::Excluded(content_upper.as_slice()),
        ))? {
            let _ = row?;
            #[cfg(test)]
            TEST_BLOB_CAPACITY_CONTENT_ROWS_VISITED
                .with(|count| count.set(count.get().saturating_add(1)));
            publication_count = publication_count
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            if publication_count >= MAX_BLOB_PUBLICATIONS_PER_CONTENT {
                break;
            }
        }
        drop(content);
        if publication_count >= MAX_BLOB_PUBLICATIONS_PER_CONTENT {
            return Err(blob_error(BlobStoreError::PublicationLimitExceeded {
                current: publication_count,
                limit: MAX_BLOB_PUBLICATIONS_PER_CONTENT,
            }));
        }

        let incoming = u64::try_from(prepared.sealed.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        let marker = {
            let mut metadata = write.open_table(METADATA)?;
            require_ordinary_aggregate_capacity(&write, &metadata, self.limits, 1, incoming)?;
            let current_items = metadata
                .get(BLOB_ITEM_COUNT)?
                .map_or(0, |value| value.value());
            let current_bytes = metadata
                .get(BLOB_TOTAL_BYTES)?
                .map_or(0, |value| value.value());
            let previous_marker = metadata
                .get(LAST_BLOB_ACCEPTANCE_MARKER)?
                .map_or(0, |value| value.value());
            let marker = previous_marker
                .checked_add(1)
                .ok_or(StoreError::AcceptanceMarkerExhausted)?;
            metadata.insert(
                BLOB_ITEM_COUNT,
                current_items
                    .checked_add(1)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?,
            )?;
            metadata.insert(
                BLOB_TOTAL_BYTES,
                current_bytes
                    .checked_add(incoming)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?,
            )?;
            metadata.insert(LAST_BLOB_ACCEPTANCE_MARKER, marker)?;
            marker
        };

        lifecycle::ensure_replay_fence(&write, self.blob_lifecycle_limits, replay_fence)?;
        lifecycle::admit_publication_row(&write, self.blob_lifecycle_limits)?;
        if pending.is_some() {
            lifecycle::move_variant_reference(
                &write,
                prepared.variant_id,
                prepared.transfer_id,
                lifecycle::VariantReferenceOwner::PendingSource,
                lifecycle::VariantReferenceOwner::Publication,
            )?;
        } else {
            lifecycle::insert_variant_reference(
                &write,
                prepared.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                prepared.transfer_id,
            )?;
        }
        if pending.is_some() {
            lifecycle::move_policy_ttl_deadline_kind_write(
                &write,
                prepared.transfer_id,
                prepared.lifetime,
                lifecycle::TtlDeadlineKind::PendingSource,
                lifecycle::TtlDeadlineKind::LivePublication,
            )?;
        } else {
            lifecycle::replace_policy_ttl_deadline_write(
                &write,
                prepared.transfer_id,
                lifecycle::TtlDeadlineKind::LivePublication,
                None,
                Some(prepared.lifetime),
                self.blob_lifecycle_limits,
            )?;
        }
        let encoded_metadata =
            lifecycle::live_publication_record(&write, &prepared.encoded_metadata)?;
        write.open_table(BLOB_BYTES)?.insert(
            prepared.transfer_id.as_bytes().as_slice(),
            prepared.sealed.as_slice(),
        )?;
        write
            .open_table(BLOB_ACCEPTANCE_MARKERS)?
            .insert(prepared.transfer_id.as_bytes().as_slice(), marker)?;
        write
            .open_table(BLOB_ACCEPTANCE_ORDER)?
            .insert(marker, prepared.transfer_id.as_bytes().as_slice())?;
        write.open_table(BLOB_PUBLICATIONS)?.insert(
            prepared.transfer_id.as_bytes().as_slice(),
            encoded_metadata.as_slice(),
        )?;
        write.open_table(BLOB_SEMANTIC_ITEMS)?.insert(
            prepared.semantic_id.as_bytes().as_slice(),
            prepared.transfer_id.as_bytes().as_slice(),
        )?;
        let content_key = blob_content_key(
            &prepared.header.topic,
            &prepared.header.scope,
            prepared.blob_id,
            prepared.semantic_id,
        )?;
        write.open_table(BLOB_CONTENT_INDEX)?.insert(
            content_key.as_slice(),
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
        insert_blob_operation(&write, self.limits, request, prepared.transfer_id)?;
        if let Some(pending) = pending.as_ref() {
            remove_pending_source_rows_after_ttl_move_write(
                &write,
                pending_staging.expect("pending source has staging accounting"),
                prepared.transfer_id,
                pending,
                self.blob_lifecycle_limits,
            )?;
        }
        if pending.is_some() {
            pressure::promote_pending_source_write(
                &write,
                prepared.transfer_id,
                prepared.variant_id,
            )?;
        } else {
            pressure::insert_publication_write(&write, prepared.transfer_id)?;
        }
        if profile5_promotion {
            upload::finish_profile5_promotion_write(&write, operation_owner_key.as_slice())?;
        }
        #[cfg(test)]
        if TEST_BLOB_ADMISSION_PRE_COMMIT_FAULT.get() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "injected Blob admission pre-commit failure",
            )));
        }
        write.commit()?;
        cache_blob_operation_publication_key(
            self,
            &operation_owner_key,
            &blob_operation_owner_for_request(request),
        );

        Ok(BlobOnceOutcome::Inserted {
            blob: StoredBlob {
                transfer_id: prepared.transfer_id,
                semantic_id: prepared.semantic_id,
                blob_id: prepared.blob_id,
                variant_id: prepared.variant_id,
                manifest_digest: prepared.manifest_digest,
                route_lineage: Some(prepared.route_lineage),
                physical_lineage: Some(prepared.physical_lineage),
                header: prepared.header,
                sealed: prepared.sealed,
                acceptance_marker: marker,
            },
        })
    }
}

struct PreparedBlobPublication {
    mission_authority: NodeId,
    transfer_id: BlobTransferId,
    semantic_id: BlobSemanticId,
    blob_id: BlobId,
    variant_id: BlobVariantId,
    manifest_digest: [u8; 32],
    route_lineage: [u8; 32],
    physical_lineage: [u8; 32],
    header: EnvelopeHeader,
    lifetime: BlobLifetime,
    sealed: Vec<u8>,
    encoded_metadata: Vec<u8>,
}

impl PreparedBlobPublication {
    fn from_profile5_publication(
        pack: &pack_lifecycle::BlobPackVariant,
        publication: &VerifiedBlobStreamPublication,
        lifetime: BlobLifetime,
    ) -> Result<Self, StoreError> {
        validate_blob_lifetime(lifetime)?;
        let semantic = publication.publication();
        let open = semantic.open();
        let (transfer_id, semantic_id, variant_id, sealed) =
            profile5_publication_identities(publication, pack)?;
        let blob_id = semantic.blob_id();
        let route = BlobRouteCommitment::from_parts(
            blob_id,
            pack.commitment().segment_count(),
            *pack.commitment().ciphertext_root(),
        )
        .map_err(|_| blob_error(BlobStoreError::CompletionMismatch))?;
        let header = EnvelopeHeader {
            class: SemanticDataClass::Blob,
            topic: open.topic().clone(),
            scope: open.scope().clone(),
            priority: open.priority(),
            stamp: CausalStamp {
                dot: Dot {
                    publisher: open.publisher(),
                    counter: open.publisher_counter(),
                },
                context: open.causal_context().clone(),
            },
            event_sequence: None,
            logical_key: blob_id.as_bytes().to_vec(),
            blob_route: Some(route),
            ttl_ms: open.ttl_ms(),
            content_len: u64::try_from(sealed.len())
                .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            tombstone: false,
            key_epoch: open.content_epoch(),
        };
        validate_blob_header(&header)?;
        if header.ttl_ms != lifetime.ttl_ms() {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let manifest_digest = *pack.completion().commitment_digest();
        let route_lineage = *open.authorization_digest();
        let physical_lineage = *semantic.physical_lineage();
        let mission_authority = *open.mission_id();
        let encoded_metadata = encode_blob_metadata(BlobMetadata {
            transfer_id,
            semantic_id,
            blob_id,
            variant_id,
            manifest_digest,
            route_lineage: Some(route_lineage),
            physical_lineage: Some(physical_lineage),
            lifetime,
            header: header.clone(),
        })?;
        Ok(Self {
            mission_authority,
            transfer_id,
            semantic_id,
            blob_id,
            variant_id,
            manifest_digest,
            route_lineage,
            physical_lineage,
            header,
            lifetime,
            sealed,
            encoded_metadata,
        })
    }

    fn from_verified(
        blob: &ContentVerifiedBlobEnvelope,
        sealed: &[u8],
        completion: &BlobDepotCompletion,
        lifetime: BlobLifetime,
    ) -> Result<Self, StoreError> {
        blob.verify_exact_sealed(sealed)
            .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
        let header = blob.header().clone();
        validate_blob_header(&header)?;
        let manifest = blob.manifest();
        let blob_id = manifest.id();
        let route = header.blob_route.ok_or_else(|| {
            blob_error(BlobStoreError::InvalidPublication(
                "authenticated Blob route commitment is missing",
            ))
        })?;
        if route.blob_id() != blob_id
            || route.chunk_count() != manifest.chunk_count()
            || header.key_epoch != manifest.content_epoch()
            || header.content_len != blob.content_len()
            || header.logical_key.as_slice() != blob_id.as_bytes()
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let manifest_digest = *blob.manifest_digest();
        let variant_id =
            blob_variant_id(blob_id, manifest.content_group(), manifest.content_epoch());
        if completion.blob_id != blob_id
            || completion.variant_id != variant_id
            || completion.content_group != *manifest.content_group()
            || completion.epoch != manifest.content_epoch()
            || completion.physical_lineage != *blob.physical_lineage().binding()
            || completion.manifest_digest != manifest_digest
            || completion.chunk_count != manifest.chunk_count()
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let transfer_id = BlobTransferId::new(blob.envelope_id());
        let semantic_id = BlobSemanticId::new(blob.item_id());
        let route_lineage = *blob.route_lineage().binding();
        let physical_lineage = *blob.physical_lineage().binding();
        let encoded_metadata = encode_blob_metadata(BlobMetadata {
            transfer_id,
            semantic_id,
            blob_id,
            variant_id,
            manifest_digest,
            route_lineage: Some(route_lineage),
            physical_lineage: Some(physical_lineage),
            lifetime,
            header: header.clone(),
        })?;
        Ok(Self {
            mission_authority: blob.mission_authority_id(),
            transfer_id,
            semantic_id,
            blob_id,
            variant_id,
            manifest_digest,
            route_lineage,
            physical_lineage,
            header,
            lifetime,
            sealed: sealed.to_vec(),
            encoded_metadata,
        })
    }
}

const MAINTENANCE_PRIMARY_SOURCE_TAG: u8 = 1;
const MAINTENANCE_SECONDARY_SOURCE_TAG: u8 = 2;

#[derive(Debug)]
struct MaintenanceReferenceEvidence {
    key: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Debug)]
struct MaintenancePublicationEvidence {
    physical: MaintenancePhysicalEvidence,
    lineage: Vec<u8>,
    reference: MaintenanceReferenceEvidence,
    source: Vec<u8>,
    marker: u64,
    semantic_index: Vec<u8>,
    content_index: Vec<u8>,
    replay: Vec<u8>,
    accepted_dot: Vec<u8>,
    publisher_high_water: u64,
    causal_frontier: u64,
    conflicting_pending: Option<Vec<u8>>,
}

#[derive(Debug)]
struct MaintenancePendingEvidence {
    import: Vec<u8>,
    lineage: Vec<u8>,
    reference: MaintenanceReferenceEvidence,
    conflicting_publication: Option<Vec<u8>>,
}

#[derive(Debug)]
enum MaintenancePhysicalEvidence {
    LegacyImport(Vec<u8>),
    Profile5Pack(Vec<u8>),
}

#[derive(Debug)]
struct MaintenanceCarrierEvidence {
    pending: Vec<u8>,
    pending_evidence: MaintenancePendingEvidence,
}

#[derive(Debug)]
struct MaintenanceImportEvidence {
    lineage: Vec<u8>,
    reference: Option<MaintenanceReferenceEvidence>,
}

#[derive(Debug)]
enum MaintenanceEvidence {
    Publication(MaintenancePublicationEvidence),
    RetiredPublication,
    Pending(MaintenancePendingEvidence),
    Carrier(MaintenanceCarrierEvidence),
    Import(MaintenanceImportEvidence),
    IneligiblePhysical,
    Operation { publication: Vec<u8> },
    RetiredOperation,
}

#[derive(Debug)]
struct MaintenancePageRow {
    position: Vec<u8>,
    key: Vec<u8>,
    value: Vec<u8>,
    evidence: MaintenanceEvidence,
}

#[derive(Debug)]
struct MaintenancePage {
    rows: Vec<MaintenancePageRow>,
    rows_examined: u64,
    bytes: u64,
    identities: BTreeMap<MaintenanceRowIdentity, usize>,
    complete: bool,
}

fn maintenance_entry_bytes(key: &[u8], value: &[u8]) -> Result<u64, StoreError> {
    key.len()
        .checked_add(value.len())
        .and_then(|length| u64::try_from(length).ok())
        .ok_or(StoreError::PayloadByteAccountingOverflow)
}

#[derive(Clone, Copy)]
enum MaintenanceRowKind {
    Publication,
    Pending,
    Carrier,
    Operation,
}

pub(crate) struct MaintenanceCharge {
    budget: BlobMaintenanceBudget,
    rows: u64,
    bytes: u64,
    identities: BTreeMap<MaintenanceRowIdentity, usize>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct MaintenanceRowIdentity {
    table: String,
    key: Vec<u8>,
}

impl MaintenanceRowIdentity {
    pub(crate) fn new(table: impl Into<String>, key: impl Into<Vec<u8>>) -> Self {
        Self {
            table: table.into(),
            key: key.into(),
        }
    }
}

impl MaintenanceCharge {
    fn new(budget: BlobMaintenanceBudget, rows: u64, bytes: u64) -> Self {
        Self {
            budget,
            rows,
            bytes,
            identities: BTreeMap::new(),
        }
    }

    pub(crate) fn has_capacity_for_row(&self) -> bool {
        self.rows < self.budget.rows && self.bytes < self.budget.bytes
    }

    pub(crate) fn charge(&mut self, key: &[u8], value_len: usize) -> Result<bool, StoreError> {
        self.charge_lengths(key.len(), value_len)
    }

    pub(crate) fn charge_lengths(
        &mut self,
        key_len: usize,
        value_len: usize,
    ) -> Result<bool, StoreError> {
        if self.rows >= self.budget.rows {
            return Ok(false);
        }
        let encoded_bytes = key_len
            .checked_add(value_len)
            .and_then(|length| u64::try_from(length).ok())
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        let next_bytes = self
            .bytes
            .checked_add(encoded_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        if next_bytes > self.budget.bytes {
            return Ok(false);
        }
        self.rows = self
            .rows
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        self.bytes = next_bytes;
        Ok(true)
    }

    /// Charges a concrete table/key authority once. Repeated ownership of the
    /// same row is free only when every plan agrees on its encoded value size;
    /// a contradictory projection is structural corruption, not a budget
    /// outcome.
    pub(crate) fn charge_row(
        &mut self,
        identity: MaintenanceRowIdentity,
        value_len: usize,
    ) -> Result<bool, StoreError> {
        if let Some(previous) = self.identities.get(&identity) {
            if *previous != value_len {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob maintenance plans disagree on one row projection",
                )));
            }
            return Ok(true);
        }
        if !self.charge_lengths(identity.key.len(), value_len)? {
            return Ok(false);
        }
        self.identities.insert(identity, value_len);
        Ok(true)
    }
}

fn pressure_charge_u64_rows(
    charge: &mut MaintenanceCharge,
    table: &'static str,
    fields: &[&str],
) -> Result<bool, StoreError> {
    for field in fields {
        if !charge.charge_row(
            MaintenanceRowIdentity::new(table, field.as_bytes()),
            std::mem::size_of::<u64>(),
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

type PressureDeletionEvidence = (Vec<u8>, Vec<u8>);

fn pressure_deletion_evidence_write(
    write: &redb::WriteTransaction,
    variant: BlobVariantId,
    charge: &mut MaintenanceCharge,
) -> Result<Option<PressureDeletionEvidence>, StoreError> {
    let import_bytes = if let Some(pack) = pack_lifecycle::encoded_active_write(write, variant)? {
        if !charge.charge_row(
            MaintenanceRowIdentity::new(
                pack_lifecycle::BLOB_PROFILE5_PACKS.name(),
                variant.as_bytes(),
            ),
            pack.len(),
        )? {
            return Ok(None);
        }
        pack
    } else {
        let imports = write.open_table(BLOB_IMPORTS)?;
        let import = imports.get(variant.as_bytes().as_slice())?.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "final Blob pressure root lacks physical variant authority",
            ))
        })?;
        if !charge.charge_row(
            MaintenanceRowIdentity::new("aster.blob-imports.v1", variant.as_bytes()),
            import.value().len(),
        )? {
            return Ok(None);
        }
        import.value().to_vec()
    };

    let lineages = write.open_table(lifecycle::BLOB_LINEAGE_FENCES)?;
    let lineage = lineages
        .get(variant.as_bytes().as_slice())?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "final Blob pressure root lacks its lineage fence",
            ))
        })?;
    if !charge.charge_row(
        MaintenanceRowIdentity::new("aster.blob-lineage-fences.v1", variant.as_bytes()),
        lineage.value().len(),
    )? {
        return Ok(None);
    }
    let lineage_bytes = lineage.value().to_vec();
    Ok(Some((import_bytes, lineage_bytes)))
}

fn pressure_charge_depot_owner_binding(charge: &mut MaintenanceCharge) -> Result<bool, StoreError> {
    pressure_charge_u64_rows(
        charge,
        "aster.blob-depot-metadata.v1",
        &[
            DEPOT_OWNER_BINDING_0,
            DEPOT_OWNER_BINDING_1,
            DEPOT_OWNER_BINDING_2,
            DEPOT_OWNER_BINDING_3,
        ],
    )
}

fn capture_required_maintenance_bytes(
    write: &redb::WriteTransaction,
    definition: TableDefinition<&'static [u8], &'static [u8]>,
    key: &[u8],
    missing: &'static str,
    charge: &mut MaintenanceCharge,
) -> Result<Option<Vec<u8>>, StoreError> {
    if charge.rows >= charge.budget.rows {
        return Ok(None);
    }
    let table = write.open_table(definition)?;
    let value = table
        .get(key)?
        .ok_or_else(|| blob_error(BlobStoreError::SchemaInvariant(missing)))?;
    if !charge.charge_row(
        MaintenanceRowIdentity::new(definition.name(), key),
        value.value().len(),
    )? {
        return Ok(None);
    }
    Ok(Some(value.value().to_vec()))
}

fn capture_optional_maintenance_bytes(
    write: &redb::WriteTransaction,
    definition: TableDefinition<&'static [u8], &'static [u8]>,
    key: &[u8],
    charge: &mut MaintenanceCharge,
) -> Result<Result<Option<Vec<u8>>, ()>, StoreError> {
    if charge.rows >= charge.budget.rows || charge.bytes >= charge.budget.bytes {
        return Ok(Err(()));
    }
    let table = write.open_table(definition)?;
    let Some(value) = table.get(key)? else {
        return Ok(Ok(None));
    };
    if !charge.charge_row(
        MaintenanceRowIdentity::new(definition.name(), key),
        value.value().len(),
    )? {
        return Ok(Err(()));
    }
    Ok(Ok(Some(value.value().to_vec())))
}

fn capture_required_maintenance_u64(
    write: &redb::WriteTransaction,
    definition: TableDefinition<&'static [u8], u64>,
    key: &[u8],
    missing: &'static str,
    charge: &mut MaintenanceCharge,
) -> Result<Option<u64>, StoreError> {
    if charge.rows >= charge.budget.rows {
        return Ok(None);
    }
    let table = write.open_table(definition)?;
    let value = table
        .get(key)?
        .ok_or_else(|| blob_error(BlobStoreError::SchemaInvariant(missing)))?;
    if !charge.charge_row(
        MaintenanceRowIdentity::new(definition.name(), key),
        std::mem::size_of::<u64>(),
    )? {
        return Ok(None);
    }
    Ok(Some(value.value()))
}

fn variant_reference_key(
    variant: BlobVariantId,
    owner: lifecycle::VariantReferenceOwner,
    transfer: BlobTransferId,
) -> Vec<u8> {
    let mut key = Vec::with_capacity(65);
    key.extend_from_slice(variant.as_bytes());
    key.extend_from_slice(&owner.encode());
    key.extend_from_slice(transfer.as_bytes());
    key
}

fn capture_exact_maintenance_reference(
    write: &redb::WriteTransaction,
    variant: BlobVariantId,
    owner: lifecycle::VariantReferenceOwner,
    transfer: BlobTransferId,
    charge: &mut MaintenanceCharge,
) -> Result<Option<MaintenanceReferenceEvidence>, StoreError> {
    let key = variant_reference_key(variant, owner, transfer);
    let Some(value) = capture_required_maintenance_bytes(
        write,
        lifecycle::BLOB_VARIANT_REFERENCES,
        &key,
        "Blob lifecycle row is missing its exact variant reference",
        charge,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(MaintenanceReferenceEvidence { key, value }))
}

fn capture_publication_physical_evidence(
    write: &redb::WriteTransaction,
    variant: BlobVariantId,
    charge: &mut MaintenanceCharge,
) -> Result<Option<MaintenancePhysicalEvidence>, StoreError> {
    let key = variant.as_bytes().as_slice();
    let legacy = write
        .open_table(BLOB_IMPORTS)?
        .get(key)?
        .map(|value| value.value().to_vec());
    let pack = write
        .open_table(pack_lifecycle::BLOB_PROFILE5_PACKS)?
        .get(key)?
        .map(|value| value.value().to_vec());
    let (table, value, evidence) = match (legacy, pack) {
        (Some(value), None) => (
            BLOB_IMPORTS.name(),
            value.clone(),
            MaintenancePhysicalEvidence::LegacyImport(value),
        ),
        (None, Some(value)) => (
            pack_lifecycle::BLOB_PROFILE5_PACKS.name(),
            value.clone(),
            MaintenancePhysicalEvidence::Profile5Pack(value),
        ),
        (None, None) => {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "accepted Blob publication is missing its physical variant",
            )));
        }
        (Some(_), Some(_)) => {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "accepted Blob publication has multiple physical variants",
            )));
        }
    };
    if !charge.charge_row(MaintenanceRowIdentity::new(table, key), value.len())? {
        return Ok(None);
    }
    Ok(Some(evidence))
}

fn capture_maintenance_evidence(
    write: &redb::WriteTransaction,
    kind: MaintenanceRowKind,
    key: &[u8],
    value: &[u8],
    charge: &mut MaintenanceCharge,
) -> Result<Option<MaintenanceEvidence>, StoreError> {
    macro_rules! required_bytes {
        ($definition:expr, $key:expr, $missing:literal) => {
            match capture_required_maintenance_bytes(write, $definition, $key, $missing, charge)? {
                Some(value) => value,
                None => return Ok(None),
            }
        };
    }
    macro_rules! required_u64 {
        ($definition:expr, $key:expr, $missing:literal) => {
            match capture_required_maintenance_u64(write, $definition, $key, $missing, charge)? {
                Some(value) => value,
                None => return Ok(None),
            }
        };
    }

    Ok(Some(match kind {
        MaintenanceRowKind::Publication => {
            if lifecycle::publication_record_is_retired(value).map_err(blob_error)? {
                return Ok(Some(MaintenanceEvidence::RetiredPublication));
            }
            let transfer = parse_blob_transfer_id("Blob publication table", key)?;
            let publication = decode_blob_metadata(value)?;
            let conflicting_pending =
                match capture_optional_maintenance_bytes(write, BLOB_PENDING_SOURCES, key, charge)?
                {
                    Ok(value) => value,
                    Err(()) => return Ok(None),
                };
            let variant_key = publication.variant_id.as_bytes().as_slice();
            let physical =
                match capture_publication_physical_evidence(write, publication.variant_id, charge)?
                {
                    Some(value) => value,
                    None => return Ok(None),
                };
            let lineage = required_bytes!(
                lifecycle::BLOB_LINEAGE_FENCES,
                variant_key,
                "accepted Blob publication is missing its lineage fence"
            );
            let reference = match capture_exact_maintenance_reference(
                write,
                publication.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                transfer,
                charge,
            )? {
                Some(value) => value,
                None => return Ok(None),
            };
            let source = required_bytes!(
                BLOB_BYTES,
                key,
                "accepted Blob publication is missing exact source bytes"
            );
            let marker = required_u64!(
                BLOB_ACCEPTANCE_MARKERS,
                key,
                "accepted Blob publication is missing its acceptance marker"
            );
            let semantic_index = required_bytes!(
                BLOB_SEMANTIC_ITEMS,
                publication.semantic_id.as_bytes(),
                "accepted Blob publication is missing its semantic index"
            );
            let content_key = blob_content_key(
                &publication.header.topic,
                &publication.header.scope,
                publication.blob_id,
                publication.semantic_id,
            )?;
            let content_index = required_bytes!(
                BLOB_CONTENT_INDEX,
                content_key.as_slice(),
                "accepted Blob publication is missing its content index"
            );
            let dot_key = accepted_dot_key(publication.header.stamp.dot);
            let replay = required_bytes!(
                lifecycle::BLOB_REPLAY_FENCES,
                dot_key.as_slice(),
                "accepted Blob publication is missing its replay fence"
            );
            let accepted_dot = required_bytes!(
                ACCEPTED_DOTS,
                dot_key.as_slice(),
                "accepted Blob publication is missing its accepted-dot authority"
            );
            let publisher_high_water = required_u64!(
                PUBLISHER_HIGH_WATER,
                publication.header.stamp.dot.publisher.as_slice(),
                "accepted Blob publication is missing its publisher high-water"
            );
            let frontier_key = causal_frontier_key(
                &publication.header.topic,
                &publication.header.scope,
                publication.header.stamp.dot.publisher,
            )?;
            let causal_frontier = required_u64!(
                CAUSAL_FRONTIER,
                frontier_key.as_slice(),
                "accepted Blob publication is missing its causal frontier"
            );
            MaintenanceEvidence::Publication(MaintenancePublicationEvidence {
                physical,
                lineage,
                reference,
                source,
                marker,
                semantic_index,
                content_index,
                replay,
                accepted_dot,
                publisher_high_water,
                causal_frontier,
                conflicting_pending,
            })
        }
        MaintenanceRowKind::Pending => {
            let transfer = parse_blob_transfer_id("pending Blob source table", key)?;
            let pending = decode_pending_blob_source(value)?;
            let conflicting_publication =
                match capture_optional_maintenance_bytes(write, BLOB_PUBLICATIONS, key, charge)? {
                    Ok(value) => value,
                    Err(()) => return Ok(None),
                };
            let variant_key = pending.metadata.variant_id.as_bytes().as_slice();
            let import = required_bytes!(
                BLOB_IMPORTS,
                variant_key,
                "pending Blob source is missing its depot import"
            );
            let lineage = required_bytes!(
                lifecycle::BLOB_LINEAGE_FENCES,
                variant_key,
                "pending Blob source is missing its lineage fence"
            );
            let reference = match capture_exact_maintenance_reference(
                write,
                pending.metadata.variant_id,
                lifecycle::VariantReferenceOwner::PendingSource,
                transfer,
                charge,
            )? {
                Some(value) => value,
                None => return Ok(None),
            };
            MaintenanceEvidence::Pending(MaintenancePendingEvidence {
                import,
                lineage,
                reference,
                conflicting_publication,
            })
        }
        MaintenanceRowKind::Carrier => {
            let (source, _) = parse_blob_carrier_prefix_key(key)?;
            let conflicting_publication = match capture_optional_maintenance_bytes(
                write,
                BLOB_PUBLICATIONS,
                source.as_bytes(),
                charge,
            )? {
                Ok(value) => value,
                Err(()) => return Ok(None),
            };
            let pending = required_bytes!(
                BLOB_PENDING_SOURCES,
                source.as_bytes(),
                "Blob carrier prefix points to a missing pending source"
            );
            let pending_record = decode_pending_blob_source(&pending)?;
            let variant_key = pending_record.metadata.variant_id.as_bytes().as_slice();
            let import = required_bytes!(
                BLOB_IMPORTS,
                variant_key,
                "pending Blob source is missing its depot import"
            );
            let lineage = required_bytes!(
                lifecycle::BLOB_LINEAGE_FENCES,
                variant_key,
                "pending Blob source is missing its lineage fence"
            );
            let reference = match capture_exact_maintenance_reference(
                write,
                pending_record.metadata.variant_id,
                lifecycle::VariantReferenceOwner::PendingSource,
                source,
                charge,
            )? {
                Some(value) => value,
                None => return Ok(None),
            };
            MaintenanceEvidence::Carrier(MaintenanceCarrierEvidence {
                pending,
                pending_evidence: MaintenancePendingEvidence {
                    import,
                    lineage,
                    reference,
                    conflicting_publication,
                },
            })
        }
        MaintenanceRowKind::Operation => {
            if lifecycle::operation_record_is_retired(value).map_err(blob_error)? {
                return Ok(Some(MaintenanceEvidence::RetiredOperation));
            }
            let operation = decode_blob_operation_record(value)?;
            let publication = required_bytes!(
                BLOB_PUBLICATIONS,
                operation.transfer_id.as_bytes(),
                "Blob lifecycle operation points to a missing publication"
            );
            MaintenanceEvidence::Operation { publication }
        }
    }))
}

fn retired_operation_expiry_row_write(
    write: &redb::WriteTransaction,
    operation_digest: [u8; 32],
    sample: aster_mesh::CustodySample,
) -> Result<(Vec<u8>, Vec<u8>), StoreError> {
    let key = lifecycle::retirement_operation_key_write(write, operation_digest)?;
    let value = write
        .open_table(BLOB_OPERATIONS)?
        .get(key.as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation retirement resolver points to a missing operation",
            ))
        })?;
    #[cfg(test)]
    TEST_BLOB_OPERATION_EXPIRY_ROWS_VISITED.with(|count| count.set(count.get().saturating_add(1)));
    let Some((_, _, digest, _, age)) =
        lifecycle::operation_retirement(&value).map_err(blob_error)?
    else {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation retirement resolver points to an active operation",
        )));
    };
    if digest != operation_digest || Sha256::digest(&key).as_slice() != operation_digest {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation retirement resolver names another operation",
        )));
    }
    if !age
        .project(Some(sample))
        .map_err(blob_error)?
        .retention_elapsed
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retention deadline points to an unexpired operation",
        )));
    }
    Ok((key, value))
}

fn expire_retired_operation_write(
    write: &redb::WriteTransaction,
    deadline: aster_mesh::CustodySample,
    operation_digest: [u8; 32],
    sample: aster_mesh::CustodySample,
) -> Result<(u64, u64), StoreError> {
    let (key, value) = retired_operation_expiry_row_write(write, operation_digest, sample)?;
    let operation_count = write
        .open_table(METADATA)?
        .get(BLOB_OPERATION_COUNT)?
        .map(|value| value.value())
        .ok_or(StoreError::MissingAccountingMetadata {
            field: BLOB_OPERATION_COUNT,
        })?;
    let operation_bytes = write
        .open_table(METADATA)?
        .get(BLOB_OPERATION_TOTAL_BYTES)?
        .map(|value| value.value())
        .ok_or(StoreError::MissingAccountingMetadata {
            field: BLOB_OPERATION_TOTAL_BYTES,
        })?;
    let removed_bytes = maintenance_entry_bytes(&key, &value)?;
    let remaining_bytes = operation_bytes.checked_sub(removed_bytes).ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation bytes underflow on retirement expiry",
        ))
    })?;
    write
        .open_table(BLOB_OPERATIONS)?
        .remove(key.as_slice())?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation disappeared during expiry",
            ))
        })?;
    {
        let mut metadata = write.open_table(METADATA)?;
        metadata.insert(
            BLOB_OPERATION_COUNT,
            operation_count.checked_sub(1).ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob operation count underflows on retirement expiry",
                ))
            })?,
        )?;
        metadata.insert(BLOB_OPERATION_TOTAL_BYTES, remaining_bytes)?;
    }
    lifecycle::remove_operation_retirement(write)?;
    lifecycle::remove_retention_deadline(
        write,
        deadline,
        lifecycle::RetentionDeadlineOwner::Operation(operation_digest),
    )?;
    let resolver = lifecycle::remove_retirement_resolver(
        write,
        lifecycle::RetentionDeadlineOwner::Operation(operation_digest),
    )?;
    if resolver != key {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation retirement resolver names another operation",
        )));
    }
    Ok((
        3,
        removed_bytes
            .checked_add(57)
            .and_then(|bytes| bytes.checked_add(33 + u64::try_from(key.len()).ok()?))
            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
    ))
}

/// Computes one retired-operation expiry unit without changing any durable
/// row.  Maintenance budget rejection must happen before the destructive
/// expiry path is entered, not merely before its transaction is committed.
fn retired_operation_expiry_charge_write(
    write: &redb::WriteTransaction,
    operation_digest: [u8; 32],
    sample: aster_mesh::CustodySample,
) -> Result<(u64, u64), StoreError> {
    let (key, value) = retired_operation_expiry_row_write(write, operation_digest, sample)?;
    Ok((
        3,
        maintenance_entry_bytes(&key, &value)?
            .checked_add(57)
            .and_then(|bytes| bytes.checked_add(33 + u64::try_from(key.len()).ok()?))
            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
    ))
}

/// Computes the complete publication expiry charge before its first
/// destructive row removal, including bounded delivery/acknowledgement state.
fn retired_publication_expiry_charge_write(
    write: &redb::WriteTransaction,
    transfer: BlobTransferId,
    sample: aster_mesh::CustodySample,
) -> Result<(u64, u64), StoreError> {
    let encoded = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob retention deadline points to a missing publication",
            ))
        })?;
    let Some((_, _, age)) = lifecycle::publication_retirement(&encoded).map_err(blob_error)? else {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retention deadline points to a live publication",
        )));
    };
    if !age
        .project(Some(sample))
        .map_err(blob_error)?
        .retention_elapsed
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retention deadline points to an unexpired publication",
        )));
    }
    let (publication, _) = decode_retired_blob_metadata(&encoded)?.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "retired Blob publication lacks lookup metadata during expiry",
        ))
    })?;
    let semantic_key = publication.semantic_id.as_bytes().as_slice();
    let content_key = blob_content_key(
        &publication.header.topic,
        &publication.header.scope,
        publication.blob_id,
        publication.semantic_id,
    )?;
    let semantic = write
        .open_table(BLOB_SEMANTIC_ITEMS)?
        .get(semantic_key)?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob publication lacks semantic index during expiry",
            ))
        })?;
    let content = write
        .open_table(BLOB_CONTENT_INDEX)?
        .get(content_key.as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob publication lacks content index during expiry",
            ))
        })?;
    if parse_blob_transfer_id("Blob semantic item table", &semantic)? != transfer
        || parse_blob_transfer_id("Blob content index", &content)? != transfer
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "retired Blob publication expiry lookup index names another source",
        )));
    }
    let (delivery_rows, delivery_bytes) =
        crate::blob_subscription::blob_retirement_delivery_expiry_charge_write(
            write,
            transfer,
            publication.semantic_id,
        )?;
    lifecycle::require_publication_retirement_resolver_write(write, transfer)?;
    Ok((
        6u64.checked_add(delivery_rows)
            .ok_or(StoreError::ItemCountAccountingOverflow)?,
        maintenance_entry_bytes(transfer.as_bytes(), &encoded)?
            .checked_add(maintenance_entry_bytes(semantic_key, &semantic)?)
            .and_then(|bytes| {
                bytes.checked_add(maintenance_entry_bytes(content_key.as_slice(), &content).ok()?)
            })
            .and_then(|bytes| bytes.checked_add(delivery_bytes))
            .and_then(|bytes| bytes.checked_add(57))
            // Permanent expired-replay causal binding: 40-byte dot key plus
            // one fixed 32-byte frontier-key digest.
            .and_then(|bytes| bytes.checked_add(72))
            .and_then(|bytes| bytes.checked_add(33))
            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
    ))
}

fn expire_retired_publication_write(
    write: &redb::WriteTransaction,
    deadline: aster_mesh::CustodySample,
    transfer: BlobTransferId,
    sample: aster_mesh::CustodySample,
) -> Result<(u64, u64), StoreError> {
    let encoded = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob retention deadline points to a missing publication",
            ))
        })?;
    let Some((_, _, age)) = lifecycle::publication_retirement(&encoded).map_err(blob_error)? else {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retention deadline points to a live publication",
        )));
    };
    if !age
        .project(Some(sample))
        .map_err(blob_error)?
        .retention_elapsed
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retention deadline points to an unexpired publication",
        )));
    }
    let (publication, _) = decode_retired_blob_metadata(&encoded)?.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "retired Blob publication lacks lookup metadata during expiry",
        ))
    })?;
    let semantic_key = publication.semantic_id.as_bytes().as_slice();
    let content_key = blob_content_key(
        &publication.header.topic,
        &publication.header.scope,
        publication.blob_id,
        publication.semantic_id,
    )?;
    let semantic = write
        .open_table(BLOB_SEMANTIC_ITEMS)?
        .get(semantic_key)?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob publication lacks semantic index during expiry",
            ))
        })?;
    let content = write
        .open_table(BLOB_CONTENT_INDEX)?
        .get(content_key.as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob publication lacks content index during expiry",
            ))
        })?;
    if parse_blob_transfer_id("Blob semantic item table", &semantic)? != transfer
        || parse_blob_transfer_id("Blob content index", &content)? != transfer
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "retired Blob publication expiry lookup index names another source",
        )));
    }
    lifecycle::record_expired_replay_causal_fence(
        write,
        publication.header.stamp.dot,
        &causal_frontier_key(
            &publication.header.topic,
            &publication.header.scope,
            publication.header.stamp.dot.publisher,
        )?,
    )?;
    let (delivery_rows, delivery_bytes) =
        crate::blob_subscription::expire_blob_retirement_deliveries_write(
            write,
            transfer,
            publication.semantic_id,
        )?;
    write
        .open_table(BLOB_PUBLICATIONS)?
        .remove(transfer.as_bytes().as_slice())?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob publication disappeared during expiry",
            ))
        })?;
    write
        .open_table(BLOB_SEMANTIC_ITEMS)?
        .remove(semantic_key)?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob semantic index disappeared during expiry",
            ))
        })?;
    write
        .open_table(BLOB_CONTENT_INDEX)?
        .remove(content_key.as_slice())?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob content index disappeared during expiry",
            ))
        })?;
    lifecycle::remove_publication_retirement(write)?;
    lifecycle::remove_retention_deadline(
        write,
        deadline,
        lifecycle::RetentionDeadlineOwner::Publication(transfer),
    )?;
    let resolver = lifecycle::remove_retirement_resolver(
        write,
        lifecycle::RetentionDeadlineOwner::Publication(transfer),
    )?;
    if !resolver.is_empty() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication retirement resolver is not canonical",
        )));
    }
    let bytes = maintenance_entry_bytes(transfer.as_bytes(), &encoded)?
        .checked_add(maintenance_entry_bytes(semantic_key, &semantic)?)
        .and_then(|bytes| {
            bytes.checked_add(maintenance_entry_bytes(content_key.as_slice(), &content).ok()?)
        })
        .and_then(|bytes| bytes.checked_add(delivery_bytes))
        .and_then(|bytes| bytes.checked_add(57))
        .and_then(|bytes| bytes.checked_add(72))
        .and_then(|bytes| bytes.checked_add(33))
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    Ok((
        6u64.checked_add(delivery_rows)
            .ok_or(StoreError::ItemCountAccountingOverflow)?,
        bytes,
    ))
}

/// Expires at most one deadline-ordered retirement unit without reading or
/// advancing routine scheduler cursors. Capacity recovery uses this path so a
/// pressure retry cannot steal, reset, or otherwise perturb fair maintenance.
fn expire_one_retirement_record_capacity_write(
    write: &redb::WriteTransaction,
    budget: BlobMaintenanceBudget,
    sample: aster_mesh::CustodySample,
    target: Option<lifecycle::RetentionDeadlineKind>,
) -> Result<Option<BlobMaintenanceProgress>, StoreError> {
    let nearest = match target {
        Some(kind) => {
            lifecycle::nearest_retention_deadline_for_kind_write(write, sample.clock_id, kind)?
        }
        None => lifecycle::nearest_retention_deadline_write(write, sample.clock_id)?,
    };
    let Some((deadline, owner)) = nearest else {
        return Ok(None);
    };
    if deadline.tick_ms > sample.tick_ms {
        return Ok(None);
    }
    let (rows, bytes) = match owner {
        lifecycle::RetentionDeadlineOwner::Publication(transfer) => {
            retired_publication_expiry_charge_write(write, transfer, sample)?
        }
        lifecycle::RetentionDeadlineOwner::Operation(operation_digest) => {
            retired_operation_expiry_charge_write(write, operation_digest, sample)?
        }
    };
    if rows > budget.rows || bytes > budget.bytes {
        return Err(blob_error(BlobStoreError::InvalidMaintenanceBudget));
    }
    let actual = match owner {
        lifecycle::RetentionDeadlineOwner::Publication(transfer) => {
            expire_retired_publication_write(write, deadline, transfer, sample)?
        }
        lifecycle::RetentionDeadlineOwner::Operation(operation_digest) => {
            expire_retired_operation_write(write, deadline, operation_digest, sample)?
        }
    };
    if actual != (rows, bytes) {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retirement expiry charge changed before mutation",
        )));
    }
    Ok(Some(BlobMaintenanceProgress {
        class: BlobMaintenanceClass::ExpiredRetirementRecords,
        rows_examined: rows,
        files_examined: 0,
        bytes_examined: bytes,
        candidates: Vec::new(),
        class_has_more_work: true,
        awaiting_later_handler: false,
    }))
}

fn reanchor_one_retirement_record_write(
    write: &redb::WriteTransaction,
    cursor: &lifecycle::BlobMaintenanceCursor,
    budget: BlobMaintenanceBudget,
    sample: aster_mesh::CustodySample,
) -> Result<Option<BlobMaintenanceProgress>, StoreError> {
    let Some(lifecycle::RetirementResolver {
        position,
        owner,
        value: resolver,
    }) = lifecycle::next_retirement_resolver_write(write, cursor.position.as_deref())?
    else {
        return Ok(None);
    };
    let resolver_len = resolver.len();

    let (record_key, encoded, age) = match owner {
        lifecycle::RetentionDeadlineOwner::Publication(transfer) => {
            if !resolver.is_empty() {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publication retirement resolver is not canonical",
                )));
            }
            let encoded = write
                .open_table(BLOB_PUBLICATIONS)?
                .get(transfer.as_bytes().as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob retention deadline points to a missing publication",
                    ))
                })?;
            let (_, _, age) = lifecycle::publication_retirement(&encoded)
                .map_err(blob_error)?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob retention deadline points to a live publication",
                    ))
                })?;
            (transfer.as_bytes().to_vec(), encoded, age)
        }
        lifecycle::RetentionDeadlineOwner::Operation(operation_digest) => {
            if Sha256::digest(&resolver).as_slice() != operation_digest {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob operation retirement resolver digest differs",
                )));
            }
            let encoded = write
                .open_table(BLOB_OPERATIONS)?
                .get(resolver.as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob retention deadline points to a missing operation",
                    ))
                })?;
            let Some((_, _, digest, _, age)) =
                lifecycle::operation_retirement(&encoded).map_err(blob_error)?
            else {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob retirement resolver points to an active operation",
                )));
            };
            if digest != operation_digest {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob operation retirement resolver names another operation",
                )));
            }
            (resolver, encoded, age)
        }
    };
    let old_deadline = age
        .project(age.checkpoint_sample())
        .map_err(blob_error)?
        .deadline;
    let projection = age.project(Some(sample)).map_err(blob_error)?;
    if projection.retention_elapsed {
        let old_deadline = old_deadline.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "elapsed Blob retirement lacks a durable deadline",
            ))
        })?;
        let (rows, bytes) = match owner {
            lifecycle::RetentionDeadlineOwner::Publication(transfer) => {
                retired_publication_expiry_charge_write(write, transfer, sample)?
            }
            lifecycle::RetentionDeadlineOwner::Operation(operation_digest) => {
                retired_operation_expiry_charge_write(write, operation_digest, sample)?
            }
        };
        if rows > budget.rows || bytes > budget.bytes {
            return Err(blob_error(BlobStoreError::InvalidMaintenanceBudget));
        }
        let actual = match owner {
            lifecycle::RetentionDeadlineOwner::Publication(transfer) => {
                expire_retired_publication_write(write, old_deadline, transfer, sample)?
            }
            lifecycle::RetentionDeadlineOwner::Operation(operation_digest) => {
                expire_retired_operation_write(write, old_deadline, operation_digest, sample)?
            }
        };
        if actual != (rows, bytes) {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob retirement expiry charge changed before mutation",
            )));
        }
        lifecycle::advance_maintenance_cursor(write, cursor.class, Some(&position))?;
        return Ok(Some(BlobMaintenanceProgress {
            class: BlobMaintenanceClass::ExpiredRetirementRecords,
            rows_examined: rows,
            files_examined: 0,
            bytes_examined: bytes,
            candidates: Vec::new(),
            class_has_more_work: true,
            awaiting_later_handler: false,
        }));
    }
    let new_deadline = projection.deadline.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "unexpired Blob retirement projection lacks a durable deadline",
        ))
    })?;
    let reanchored = match owner {
        lifecycle::RetentionDeadlineOwner::Publication(_) => {
            lifecycle::reanchored_retired_publication_record(&encoded, projection.age)?
        }
        lifecycle::RetentionDeadlineOwner::Operation(_) => {
            lifecycle::reanchored_retired_operation_record(&encoded, projection.age)?
        }
    };
    if reanchored.len() != encoded.len() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retirement reanchor changed its fixed record length",
        )));
    }
    let deadline_changed = Some(new_deadline) != old_deadline;
    let (rows, deadline_bytes) = match old_deadline {
        None => (3, 57),
        Some(_) if deadline_changed => (4, 2 * 57),
        Some(_) => (3, 57),
    };
    let bytes = maintenance_entry_bytes(&record_key, &encoded)?
        .checked_add(deadline_bytes)
        .and_then(|bytes| bytes.checked_add(33 + u64::try_from(resolver_len).ok()?))
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if rows > budget.rows || bytes > budget.bytes {
        return Err(blob_error(BlobStoreError::InvalidMaintenanceBudget));
    }
    match owner {
        lifecycle::RetentionDeadlineOwner::Publication(_) => {
            write
                .open_table(BLOB_PUBLICATIONS)?
                .insert(record_key.as_slice(), reanchored.as_slice())?;
        }
        lifecycle::RetentionDeadlineOwner::Operation(_) => {
            write
                .open_table(BLOB_OPERATIONS)?
                .insert(record_key.as_slice(), reanchored.as_slice())?;
        }
    }
    if let Some(old_deadline) = old_deadline {
        lifecycle::replace_retention_deadline(write, old_deadline, new_deadline, owner)?;
    } else {
        lifecycle::insert_reanchored_retention_deadline(write, new_deadline, owner)?;
    }
    lifecycle::advance_maintenance_cursor(write, cursor.class, Some(&position))?;
    Ok(Some(BlobMaintenanceProgress {
        class: BlobMaintenanceClass::ExpiredRetirementRecords,
        rows_examined: rows,
        files_examined: 0,
        bytes_examined: bytes,
        candidates: Vec::new(),
        class_has_more_work: true,
        awaiting_later_handler: false,
    }))
}

fn expire_one_retirement_record_write(
    write: &redb::WriteTransaction,
    cursor: &lifecycle::BlobMaintenanceCursor,
    budget: BlobMaintenanceBudget,
    sample: aster_mesh::CustodySample,
) -> Result<Option<BlobMaintenanceProgress>, StoreError> {
    if let Some(progress) =
        expire_one_retirement_record_capacity_write(write, budget, sample, None)?
    {
        lifecycle::advance_maintenance_cursor(write, cursor.class, None)?;
        return Ok(Some(progress));
    }
    reanchor_one_retirement_record_write(write, cursor, budget, sample)
}

#[allow(clippy::too_many_arguments)]
fn append_maintenance_range<'a>(
    write: &redb::WriteTransaction,
    definition: TableDefinition<&'static [u8], &'static [u8]>,
    kind: MaintenanceRowKind,
    tag: Option<u8>,
    lower: std::ops::Bound<&'a [u8]>,
    upper: std::ops::Bound<&'a [u8]>,
    total_rows: u64,
    rows: &mut Vec<MaintenancePageRow>,
    charge: &mut MaintenanceCharge,
) -> Result<bool, StoreError> {
    let table = write.open_table(definition)?;
    let mut range = table.range((lower, upper))?;
    loop {
        if charge.rows >= charge.budget.rows
            || u64::try_from(rows.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?
                >= total_rows
        {
            return Ok(false);
        }
        let Some(row) = range.next() else {
            return Ok(true);
        };
        let (key, value) = row?;
        if !charge.charge_row(
            MaintenanceRowIdentity::new(definition.name(), key.value()),
            value.value().len(),
        )? {
            return Ok(false);
        }
        let key = key.value().to_vec();
        let value = value.value().to_vec();
        let Some(evidence) = capture_maintenance_evidence(write, kind, &key, &value, charge)?
        else {
            return Ok(false);
        };
        let mut position = Vec::with_capacity(key.len() + usize::from(tag.is_some()));
        if let Some(tag) = tag {
            position.push(tag);
        }
        position.extend_from_slice(&key);
        rows.push(MaintenancePageRow {
            position,
            key,
            value,
            evidence,
        });
    }
}

fn bounded_single_maintenance_page_with_charge(
    write: &redb::WriteTransaction,
    definition: TableDefinition<&'static [u8], &'static [u8]>,
    kind: MaintenanceRowKind,
    after: Option<&[u8]>,
    mut charge: MaintenanceCharge,
) -> Result<MaintenancePage, StoreError> {
    let total_rows = write.open_table(definition)?.len()?;
    let mut rows = Vec::new();
    let first_complete = append_maintenance_range(
        write,
        definition,
        kind,
        None,
        after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded),
        std::ops::Bound::Unbounded,
        total_rows,
        &mut rows,
        &mut charge,
    )?;
    if first_complete
        && u64::try_from(rows.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?
            < total_rows
        && let Some(after) = after
    {
        append_maintenance_range(
            write,
            definition,
            kind,
            None,
            std::ops::Bound::Unbounded,
            std::ops::Bound::Included(after),
            total_rows,
            &mut rows,
            &mut charge,
        )?;
    }
    let examined_rows =
        u64::try_from(rows.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    Ok(MaintenancePage {
        complete: examined_rows == total_rows,
        rows,
        rows_examined: charge.rows,
        bytes: charge.bytes,
        identities: charge.identities,
    })
}

#[cfg(test)]
fn bounded_composite_maintenance_page(
    write: &redb::WriteTransaction,
    primary: TableDefinition<&'static [u8], &'static [u8]>,
    primary_kind: MaintenanceRowKind,
    secondary: TableDefinition<&'static [u8], &'static [u8]>,
    secondary_kind: MaintenanceRowKind,
    after: Option<&[u8]>,
    budget: BlobMaintenanceBudget,
) -> Result<MaintenancePage, StoreError> {
    bounded_composite_maintenance_page_with_source_limit(
        write,
        primary,
        primary_kind,
        secondary,
        secondary_kind,
        after,
        budget,
        u64::MAX,
    )
}

#[allow(clippy::too_many_arguments)]
fn bounded_composite_maintenance_page_with_charge(
    write: &redb::WriteTransaction,
    primary: TableDefinition<&'static [u8], &'static [u8]>,
    primary_kind: MaintenanceRowKind,
    secondary: TableDefinition<&'static [u8], &'static [u8]>,
    secondary_kind: MaintenanceRowKind,
    after: Option<&[u8]>,
    charge: MaintenanceCharge,
) -> Result<MaintenancePage, StoreError> {
    bounded_composite_maintenance_page_with_source_limit_and_charge(
        write,
        primary,
        primary_kind,
        secondary,
        secondary_kind,
        after,
        u64::MAX,
        charge,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn bounded_composite_maintenance_page_with_source_limit(
    write: &redb::WriteTransaction,
    primary: TableDefinition<&'static [u8], &'static [u8]>,
    primary_kind: MaintenanceRowKind,
    secondary: TableDefinition<&'static [u8], &'static [u8]>,
    secondary_kind: MaintenanceRowKind,
    after: Option<&[u8]>,
    budget: BlobMaintenanceBudget,
    source_row_limit: u64,
) -> Result<MaintenancePage, StoreError> {
    bounded_composite_maintenance_page_with_source_limit_and_charge(
        write,
        primary,
        primary_kind,
        secondary,
        secondary_kind,
        after,
        source_row_limit,
        MaintenanceCharge::new(budget, 0, 0),
    )
}

#[allow(clippy::too_many_arguments)]
fn bounded_composite_maintenance_page_with_source_limit_and_charge(
    write: &redb::WriteTransaction,
    primary: TableDefinition<&'static [u8], &'static [u8]>,
    primary_kind: MaintenanceRowKind,
    secondary: TableDefinition<&'static [u8], &'static [u8]>,
    secondary_kind: MaintenanceRowKind,
    after: Option<&[u8]>,
    source_row_limit: u64,
    mut charge: MaintenanceCharge,
) -> Result<MaintenancePage, StoreError> {
    let total_rows = write
        .open_table(primary)?
        .len()?
        .checked_add(write.open_table(secondary)?.len()?)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    let selected_rows = total_rows.min(source_row_limit);
    let mut rows = Vec::new();
    let mut append = |definition, kind, tag, lower, upper| {
        append_maintenance_range(
            write,
            definition,
            kind,
            Some(tag),
            lower,
            upper,
            selected_rows,
            &mut rows,
            &mut charge,
        )
    };
    match after {
        None => {
            if append(
                primary,
                primary_kind,
                MAINTENANCE_PRIMARY_SOURCE_TAG,
                std::ops::Bound::Unbounded,
                std::ops::Bound::Unbounded,
            )? {
                append(
                    secondary,
                    secondary_kind,
                    MAINTENANCE_SECONDARY_SOURCE_TAG,
                    std::ops::Bound::Unbounded,
                    std::ops::Bound::Unbounded,
                )?;
            }
        }
        Some(after) => {
            let (&tag, key) = after.split_first().ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob maintenance composite cursor is empty",
                ))
            })?;
            match tag {
                MAINTENANCE_PRIMARY_SOURCE_TAG => {
                    if append(
                        primary,
                        primary_kind,
                        MAINTENANCE_PRIMARY_SOURCE_TAG,
                        std::ops::Bound::Excluded(key),
                        std::ops::Bound::Unbounded,
                    )? && append(
                        secondary,
                        secondary_kind,
                        MAINTENANCE_SECONDARY_SOURCE_TAG,
                        std::ops::Bound::Unbounded,
                        std::ops::Bound::Unbounded,
                    )? {
                        append(
                            primary,
                            primary_kind,
                            MAINTENANCE_PRIMARY_SOURCE_TAG,
                            std::ops::Bound::Unbounded,
                            std::ops::Bound::Included(key),
                        )?;
                    }
                }
                MAINTENANCE_SECONDARY_SOURCE_TAG => {
                    if append(
                        secondary,
                        secondary_kind,
                        MAINTENANCE_SECONDARY_SOURCE_TAG,
                        std::ops::Bound::Excluded(key),
                        std::ops::Bound::Unbounded,
                    )? && append(
                        primary,
                        primary_kind,
                        MAINTENANCE_PRIMARY_SOURCE_TAG,
                        std::ops::Bound::Unbounded,
                        std::ops::Bound::Unbounded,
                    )? {
                        append(
                            secondary,
                            secondary_kind,
                            MAINTENANCE_SECONDARY_SOURCE_TAG,
                            std::ops::Bound::Unbounded,
                            std::ops::Bound::Included(key),
                        )?;
                    }
                }
                _ => {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob maintenance composite cursor has an unknown source tag",
                    )));
                }
            }
        }
    }
    let examined_rows =
        u64::try_from(rows.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    Ok(MaintenancePage {
        complete: examined_rows == total_rows,
        rows,
        rows_examined: charge.rows,
        bytes: charge.bytes,
        identities: charge.identities,
    })
}

fn validate_maintenance_reference(
    evidence: &MaintenanceReferenceEvidence,
    variant: BlobVariantId,
    owner: lifecycle::VariantReferenceOwner,
    transfer: BlobTransferId,
) -> Result<(), StoreError> {
    if evidence.key != variant_reference_key(variant, owner, transfer) || !evidence.value.is_empty()
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob variant reference is not canonical",
        )));
    }
    Ok(())
}

fn validate_maintenance_publication(
    key: &[u8],
    value: &[u8],
    evidence: &MaintenancePublicationEvidence,
    owner_binding: [u8; 32],
) -> Result<(), StoreError> {
    let transfer = parse_blob_transfer_id("Blob publication table", key)?;
    let publication = decode_blob_metadata(value)?;
    if publication.transfer_id != transfer {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication key differs from its exact metadata",
        )));
    }
    let route = publication.header.blob_route.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "accepted Blob publication is missing its route commitment",
        ))
    })?;
    let physical_lineage = publication.physical_lineage.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "accepted Blob publication is missing authenticated physical lineage",
        ))
    })?;
    match &evidence.physical {
        MaintenancePhysicalEvidence::LegacyImport(import) => {
            depot::audit_publication_import_evidence(
                import,
                publication.variant_id,
                publication.blob_id,
                publication.header.key_epoch,
                publication.manifest_digest,
                route.chunk_count(),
                publication.physical_lineage,
            )?;
        }
        MaintenancePhysicalEvidence::Profile5Pack(pack) => {
            pack_lifecycle::audit_publication_evidence(
                pack,
                publication.variant_id,
                publication.blob_id,
                publication.header.key_epoch,
                publication.manifest_digest,
                route.chunk_count(),
                publication.physical_lineage,
                owner_binding,
            )?;
        }
    }
    lifecycle::validate_maintenance_lineage_evidence(
        physical_lineage,
        owner_binding,
        &evidence.lineage,
    )?;
    validate_maintenance_reference(
        &evidence.reference,
        publication.variant_id,
        lifecycle::VariantReferenceOwner::Publication,
        transfer,
    )?;
    if evidence.marker == 0
        || evidence.conflicting_pending.is_some()
        || BlobTransferId::new(Sha256::digest(&evidence.source).into()) != transfer
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "live Blob publication has contradictory durable roots",
        )));
    }
    let indexed = parse_blob_transfer_id("Blob semantic item table", &evidence.semantic_index)?;
    if indexed != transfer {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "live Blob publication is missing its semantic index",
        )));
    }
    let content = parse_blob_transfer_id("Blob content index", &evidence.content_index)?;
    if content != transfer {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "live Blob publication is missing its content index",
        )));
    }
    let dot = publication.header.stamp.dot;
    let source_len = u64::try_from(evidence.source.len())
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    lifecycle::validate_maintenance_replay_evidence(
        lifecycle::ReplayFence::new(
            dot.publisher,
            dot.counter,
            publication.semantic_id,
            transfer,
            source_len,
            Sha256::digest(&evidence.source).into(),
        ),
        &evidence.replay,
    )?;
    let accepted = parse_digest32("accepted dot table", &evidence.accepted_dot)?;
    if accepted != *publication.semantic_id.as_bytes() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication accepted-dot authority names another semantic item",
        )));
    }
    if evidence.publisher_high_water < dot.counter {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication publisher high-water is missing or behind",
        )));
    }
    if evidence.causal_frontier < dot.counter {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication causal frontier is missing or behind",
        )));
    }
    Ok(())
}

fn validate_maintenance_pending_source(
    key: &[u8],
    value: &[u8],
    evidence: &MaintenancePendingEvidence,
    owner_binding: [u8; 32],
) -> Result<PendingBlobSourceRecord, StoreError> {
    let transfer = parse_blob_transfer_id("pending Blob source table", key)?;
    let pending = decode_pending_blob_source(value)?;
    if pending.metadata.transfer_id != transfer
        || pending.metadata.physical_lineage != Some(pending.physical_lineage)
        || evidence.conflicting_publication.is_some()
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob source has contradictory durable roots",
        )));
    }
    let import = depot::maintenance_import_projection(
        pending.metadata.variant_id.as_bytes(),
        &evidence.import,
    )?;
    if import.variant_id != pending.metadata.variant_id
        || import.physical_lineage != pending.physical_lineage
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob source conflicts with its depot import",
        )));
    }
    lifecycle::validate_maintenance_lineage_evidence(
        pending.physical_lineage,
        owner_binding,
        &evidence.lineage,
    )?;
    validate_maintenance_reference(
        &evidence.reference,
        pending.metadata.variant_id,
        lifecycle::VariantReferenceOwner::PendingSource,
        transfer,
    )?;
    Ok(pending)
}

fn validate_maintenance_carrier_prefix(
    key: &[u8],
    value: &[u8],
    evidence: &MaintenanceCarrierEvidence,
    owner_binding: [u8; 32],
) -> Result<(), StoreError> {
    let key: [u8; BLOB_CARRIER_PREFIX_KEY_BYTES] = key.try_into().map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier-prefix key has an invalid length",
        ))
    })?;
    let source = BlobTransferId::new(key[..32].try_into().expect("fixed source key"));
    let object = BlobCarrierObjectId::new(key[32..].try_into().expect("fixed ObjectID key"))
        .map_err(|_| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob carrier-prefix key has an invalid typed identity",
            ))
        })?;
    let prefix = decode_blob_carrier_prefix(value)?;
    if prefix.source != source {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier-prefix key differs from its source",
        )));
    }
    let pending = validate_maintenance_pending_source(
        source.as_bytes().as_slice(),
        &evidence.pending,
        &evidence.pending_evidence,
        owner_binding,
    )?;
    if !pending
        .carriers
        .iter()
        .any(|carrier| carrier.object == object && carrier.total_len == prefix.total_len)
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier prefix conflicts with its pending source",
        )));
    }
    Ok(())
}

fn validate_maintenance_operation(
    key: &[u8],
    value: &[u8],
    publication: &[u8],
) -> Result<(), StoreError> {
    validate_blob_operation_storage_key(key)?;
    let operation = decode_blob_operation_record(value)?;
    let publication = decode_blob_metadata(publication)?;
    if publication.transfer_id != operation.transfer_id {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob lifecycle operation points to contradictory publication metadata",
        )));
    }
    Ok(())
}

fn capture_any_maintenance_reference_read(
    read: &redb::ReadTransaction,
    variant: BlobVariantId,
    charge: &mut MaintenanceCharge,
) -> Result<Result<Option<MaintenanceReferenceEvidence>, ()>, StoreError> {
    if charge.rows >= charge.budget.rows || charge.bytes >= charge.budget.bytes {
        return Ok(Err(()));
    }
    let references = read.open_table(lifecycle::BLOB_VARIANT_REFERENCES)?;
    let start = variant.as_bytes().as_slice();
    let mut upper = start.to_vec();
    let upper = upper
        .iter_mut()
        .rposition(|byte| *byte != u8::MAX)
        .map(|index| {
            upper[index] += 1;
            upper.truncate(index + 1);
            upper
        });
    let bounds = match upper.as_deref() {
        Some(upper) => (
            std::ops::Bound::Included(start),
            std::ops::Bound::Excluded(upper),
        ),
        None => (std::ops::Bound::Included(start), std::ops::Bound::Unbounded),
    };
    let Some((key, value)) = references.range(bounds)?.next().transpose()? else {
        return Ok(Ok(None));
    };
    if !charge.charge(key.value(), value.value().len())? {
        return Ok(Err(()));
    }
    Ok(Ok(Some(MaintenanceReferenceEvidence {
        key: key.value().to_vec(),
        value: value.value().to_vec(),
    })))
}

#[derive(Clone, Copy)]
struct MaintenancePhysicalProjection {
    variant_id: BlobVariantId,
    physical_lineage: [u8; 32],
    finalized: bool,
}

fn maintenance_physical_projection(
    key: &[u8],
    value: &[u8],
) -> Result<MaintenancePhysicalProjection, StoreError> {
    if pack_lifecycle::is_pack_evidence(value) {
        let projection = pack_lifecycle::deletion_projection(key, value)?;
        Ok(MaintenancePhysicalProjection {
            variant_id: projection.variant_id,
            physical_lineage: projection.physical_lineage,
            finalized: true,
        })
    } else {
        let projection = depot::maintenance_import_projection(key, value)?;
        Ok(MaintenancePhysicalProjection {
            variant_id: projection.variant_id,
            physical_lineage: projection.physical_lineage,
            finalized: projection.finalized,
        })
    }
}

fn capture_import_maintenance_evidence_read(
    read: &redb::ReadTransaction,
    key: &[u8],
    value: &[u8],
    charge: &mut MaintenanceCharge,
) -> Result<Option<MaintenanceEvidence>, StoreError> {
    if pack_lifecycle::is_pack_evidence(value) && !pack_lifecycle::maintenance_eligible(key, value)?
    {
        // Keep the charged row and its position so bounded scans make progress
        // through valid ineligible states, even when a page contains only these.
        return Ok(Some(MaintenanceEvidence::IneligiblePhysical));
    }
    let import = maintenance_physical_projection(key, value)?;
    if let Some(reference) = upload::pending_pack_reference(
        &read.open_table(upload::BLOB_UPLOAD_PACK_REFERENCES)?,
        import.variant_id,
    )? {
        if !charge.charge(&reference, 0)? {
            return Ok(None);
        }
        return Ok(Some(MaintenanceEvidence::IneligiblePhysical));
    }
    let reference = match capture_any_maintenance_reference_read(read, import.variant_id, charge)? {
        Ok(reference) => reference,
        Err(()) => return Ok(None),
    };
    if charge.rows >= charge.budget.rows {
        return Ok(None);
    }
    let lineage = read.open_table(lifecycle::BLOB_LINEAGE_FENCES)?;
    let lineage = lineage
        .get(import.variant_id.as_bytes().as_slice())?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retained Blob physical variant is missing its lineage fence",
            ))
        })?;
    if !charge.charge(import.variant_id.as_bytes(), lineage.value().len())? {
        return Ok(None);
    }
    Ok(Some(MaintenanceEvidence::Import(
        MaintenanceImportEvidence {
            lineage: lineage.value().to_vec(),
            reference,
        },
    )))
}

fn append_import_maintenance_range_read<'a>(
    read: &redb::ReadTransaction,
    lower: std::ops::Bound<&'a [u8]>,
    upper: std::ops::Bound<&'a [u8]>,
    total_rows: u64,
    rows: &mut Vec<MaintenancePageRow>,
    charge: &mut MaintenanceCharge,
) -> Result<bool, StoreError> {
    let imports = read.open_table(BLOB_IMPORTS)?;
    let packs = read.open_table(pack_lifecycle::BLOB_PROFILE5_PACKS)?;
    let mut import_range = imports.range((lower, upper))?;
    let mut pack_range = packs.range((lower, upper))?;
    let mut next_import = import_range
        .next()
        .transpose()?
        .map(|(key, value)| (key.value().to_vec(), value.value().to_vec()));
    let mut next_pack = pack_range
        .next()
        .transpose()?
        .map(|(key, value)| (key.value().to_vec(), value.value().to_vec()));
    loop {
        if charge.rows >= charge.budget.rows
            || u64::try_from(rows.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?
                >= total_rows
        {
            return Ok(false);
        }
        let take_import = match (&next_import, &next_pack) {
            (None, None) => return Ok(true),
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some((import, _)), Some((pack, _))) => match import.cmp(pack) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Equal => {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob physical variant exists in both legacy and Profile-5 tables",
                    )));
                }
            },
        };
        let (key, value) = if take_import {
            let current = next_import.take().expect("selected legacy import");
            next_import = import_range
                .next()
                .transpose()?
                .map(|(key, value)| (key.value().to_vec(), value.value().to_vec()));
            current
        } else {
            let current = next_pack.take().expect("selected Profile-5 pack");
            next_pack = pack_range
                .next()
                .transpose()?
                .map(|(key, value)| (key.value().to_vec(), value.value().to_vec()));
            current
        };
        if !charge.charge(&key, value.len())? {
            return Ok(false);
        }
        let Some(evidence) = capture_import_maintenance_evidence_read(read, &key, &value, charge)?
        else {
            return Ok(false);
        };
        rows.push(MaintenancePageRow {
            position: key.clone(),
            key,
            value,
            evidence,
        });
    }
}

fn bounded_import_maintenance_page_read(
    read: &redb::ReadTransaction,
    after: Option<&[u8]>,
    budget: BlobMaintenanceBudget,
) -> Result<MaintenancePage, StoreError> {
    let total_rows = read
        .open_table(BLOB_IMPORTS)?
        .len()?
        .checked_add(
            read.open_table(pack_lifecycle::BLOB_PROFILE5_PACKS)?
                .len()?,
        )
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    let mut rows = Vec::new();
    let mut charge = MaintenanceCharge::new(budget, 0, 0);
    let first_complete = append_import_maintenance_range_read(
        read,
        after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded),
        std::ops::Bound::Unbounded,
        total_rows,
        &mut rows,
        &mut charge,
    )?;
    if first_complete
        && u64::try_from(rows.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?
            < total_rows
        && let Some(after) = after
    {
        append_import_maintenance_range_read(
            read,
            std::ops::Bound::Unbounded,
            std::ops::Bound::Included(after),
            total_rows,
            &mut rows,
            &mut charge,
        )?;
    }
    let examined_rows =
        u64::try_from(rows.len()).map_err(|_| StoreError::ItemCountAccountingOverflow)?;
    Ok(MaintenancePage {
        complete: examined_rows == total_rows,
        rows,
        rows_examined: charge.rows,
        bytes: charge.bytes,
        identities: charge.identities,
    })
}

fn bounded_capacity_import_page_read(
    read: &redb::ReadTransaction,
    after: Option<&[u8]>,
    budget: BlobMaintenanceBudget,
) -> Result<MaintenancePage, StoreError> {
    let total_rows = read
        .open_table(BLOB_IMPORTS)?
        .len()?
        .checked_add(
            read.open_table(pack_lifecycle::BLOB_PROFILE5_PACKS)?
                .len()?,
        )
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    let mut rows = Vec::new();
    let mut charge = MaintenanceCharge::new(budget, 0, 0);
    let complete = append_import_maintenance_range_read(
        read,
        after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded),
        std::ops::Bound::Unbounded,
        total_rows,
        &mut rows,
        &mut charge,
    )?;
    #[cfg(test)]
    TEST_BLOB_CAPACITY_ADMISSION_PAGES.with(|count| count.set(count.get().saturating_add(1)));
    Ok(MaintenancePage {
        rows,
        rows_examined: charge.rows,
        bytes: charge.bytes,
        identities: charge.identities,
        complete,
    })
}

fn validate_reference_root_read(
    read: &redb::ReadTransaction,
    evidence: &MaintenanceReferenceEvidence,
    variant: BlobVariantId,
) -> Result<(), StoreError> {
    let key: [u8; 65] = evidence.key.as_slice().try_into().map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob variant reference is not canonical",
        ))
    })?;
    if key[..32] != variant.as_bytes()[..] || !evidence.value.is_empty() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob variant reference is not canonical",
        )));
    }
    let owner = lifecycle::VariantReferenceOwner::decode(&key[32..33]).map_err(StoreError::Blob)?;
    let transfer = BlobTransferId::new(key[33..].try_into().expect("fixed transfer key"));
    match owner {
        lifecycle::VariantReferenceOwner::Publication => {
            let publication = read
                .open_table(BLOB_PUBLICATIONS)?
                .get(transfer.as_bytes().as_slice())?
                .map(|value| decode_blob_metadata(value.value()))
                .transpose()?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob publication reference has no exact publication",
                    ))
                })?;
            if publication.transfer_id != transfer || publication.variant_id != variant {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publication reference conflicts with its exact publication",
                )));
            }
        }
        lifecycle::VariantReferenceOwner::PendingSource => {
            let pending = read
                .open_table(BLOB_PENDING_SOURCES)?
                .get(transfer.as_bytes().as_slice())?
                .map(|value| decode_pending_blob_source(value.value()))
                .transpose()?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob pending reference has no exact pending source",
                    ))
                })?;
            if pending.metadata.transfer_id != transfer || pending.metadata.variant_id != variant {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob pending reference conflicts with its exact pending source",
                )));
            }
        }
    }
    Ok(())
}

fn variant_has_valid_reference_write(
    write: &redb::WriteTransaction,
    variant: BlobVariantId,
) -> Result<bool, StoreError> {
    if upload::pack_has_pending_upload_write(write, variant)? {
        return Ok(true);
    }
    let start = variant.as_bytes().as_slice();
    let evidence = {
        let references = write.open_table(lifecycle::BLOB_VARIANT_REFERENCES)?;
        let Some((key, value)) = references.range(start..)?.next().transpose()? else {
            return Ok(false);
        };
        if !key.value().starts_with(start) {
            return Ok(false);
        }
        MaintenanceReferenceEvidence {
            key: key.value().to_vec(),
            value: value.value().to_vec(),
        }
    };
    let key: [u8; 65] = evidence.key.as_slice().try_into().map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob variant reference is not canonical",
        ))
    })?;
    if !evidence.value.is_empty() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob variant reference is not canonical",
        )));
    }
    let owner = lifecycle::VariantReferenceOwner::decode(&key[32..33]).map_err(StoreError::Blob)?;
    let transfer = BlobTransferId::new(key[33..].try_into().expect("fixed transfer key"));
    match owner {
        lifecycle::VariantReferenceOwner::Publication => {
            let publication = write
                .open_table(BLOB_PUBLICATIONS)?
                .get(transfer.as_bytes().as_slice())?
                .map(|value| decode_blob_metadata(value.value()))
                .transpose()?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob publication reference has no exact publication",
                    ))
                })?;
            if publication.transfer_id != transfer || publication.variant_id != variant {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publication reference conflicts with its exact publication",
                )));
            }
        }
        lifecycle::VariantReferenceOwner::PendingSource => {
            let pending = write
                .open_table(BLOB_PENDING_SOURCES)?
                .get(transfer.as_bytes().as_slice())?
                .map(|value| decode_pending_blob_source(value.value()))
                .transpose()?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob pending reference has no exact pending source",
                    ))
                })?;
            if pending.metadata.transfer_id != transfer || pending.metadata.variant_id != variant {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob pending reference conflicts with its exact pending source",
                )));
            }
        }
    }
    Ok(true)
}

#[derive(Debug)]
struct BlobManifestAdmissionCandidate {
    position: Vec<u8>,
    variant: BlobVariantId,
    import: Vec<u8>,
    lineage: Vec<u8>,
    finalized: bool,
}

fn manifest_admission_progress(
    cursor: &lifecycle::BlobMaintenanceCursor,
    page: &MaintenancePage,
    candidate_index: usize,
    variant: BlobVariantId,
    awaiting_later_handler: bool,
) -> BlobMaintenanceProgress {
    let selected = match cursor.class {
        BlobMaintenanceClass::UnreferencedLocalImportStaging => {
            BlobMaintenanceCandidate::UnreferencedLocalImport {
                staging_variant: variant,
            }
        }
        BlobMaintenanceClass::UnreferencedCompletedVariants => {
            BlobMaintenanceCandidate::UnreferencedCompletedVariant { variant }
        }
        _ => unreachable!("manifest admission only runs for import classes"),
    };
    BlobMaintenanceProgress {
        class: cursor.class,
        rows_examined: page.rows_examined,
        files_examined: 0,
        bytes_examined: page.bytes,
        candidates: vec![selected],
        class_has_more_work: awaiting_later_handler
            || !page.complete
            || candidate_index + 1 < page.rows.len(),
        awaiting_later_handler,
    }
}

impl Store {
    fn admit_one_capacity_manifest(
        &self,
        after: Option<&[u8]>,
        rows_budget: u64,
        bytes_budget: u64,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobCapacityAdmissionStep, StoreError> {
        let page_rows = rows_budget.min(BLOB_CAPACITY_ADMISSION_PAGE_ROWS);
        let page_bytes = bytes_budget.min(BLOB_CAPACITY_ADMISSION_PAGE_BYTES);
        let read = self.database.begin_read()?;
        let page = bounded_capacity_import_page_read(
            &read,
            after,
            BlobMaintenanceBudget::new(page_rows, 1, page_bytes)?,
        )?;
        let mut candidates = Vec::new();
        for row in &page.rows {
            if matches!(row.evidence, MaintenanceEvidence::IneligiblePhysical) {
                continue;
            }
            let MaintenanceEvidence::Import(evidence) = &row.evidence else {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob capacity import row has wrong evidence",
                )));
            };
            let projection = maintenance_physical_projection(&row.key, &row.value)?;
            lifecycle::validate_maintenance_lineage_evidence(
                projection.physical_lineage,
                self.blob_depot_owner_binding,
                &evidence.lineage,
            )?;
            let manifested =
                deletion::variant_has_deletion_manifest_read(&read, projection.variant_id)?;
            if let Some(reference) = evidence.reference.as_ref() {
                validate_reference_root_read(&read, reference, projection.variant_id)?;
                if manifested {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob deletion manifest has a live variant reference",
                    )));
                }
                continue;
            }
            if !manifested {
                candidates.push((
                    row.position.clone(),
                    projection.variant_id,
                    row.value.clone(),
                    evidence.lineage.clone(),
                ));
            }
        }
        drop(read);

        for (candidate_position, variant, expected_import, expected_lineage) in candidates {
            let _depot_guard = match self.blob_depot_lock.try_write() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Ok(BlobCapacityAdmissionStep::Blocked {
                        rows_examined: page.rows_examined,
                        bytes_examined: page.bytes,
                    });
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(blob_error(BlobStoreError::DepotIntegrity(
                        "depot lock is poisoned",
                    )));
                }
            };
            let target = lease::BlobLeaseTarget::Variant(variant);
            let snapshot = self
                .blob_lease_registry
                .snapshot(self.blob_depot_owner_binding, target)
                .map_err(lease::store_error)?;
            let write = self.database.begin_write()?;
            enforce_live_write(&write)?;
            if variant_has_valid_reference_write(&write, variant)?
                || deletion::variant_has_deletion_manifest_write(&write, variant)?
            {
                continue;
            }
            let admission = match self.blob_lease_registry.try_mark_delete_pending(snapshot) {
                Ok(admission) => admission,
                Err(
                    lease::BlobLeaseAcquireError::ActiveLeases
                    | lease::BlobLeaseAcquireError::GenerationChanged
                    | lease::BlobLeaseAcquireError::DeletePending,
                ) => continue,
                Err(error) => return Err(lease::store_error(error)),
            };
            if !deletion::admit_variant_write(
                &write,
                variant,
                &expected_import,
                &expected_lineage,
                self.blob_depot_owner_binding,
                custody_sample,
            )? {
                continue;
            }
            write.commit()?;
            admission.durable_committed().map_err(lease::store_error)?;
            return Ok(BlobCapacityAdmissionStep::Admitted {
                rows_examined: page.rows_examined,
                bytes_examined: page.bytes,
                next_position: candidate_position,
            });
        }
        if page.complete {
            return Ok(BlobCapacityAdmissionStep::Exhausted {
                rows_examined: page.rows_examined,
                bytes_examined: page.bytes,
            });
        }
        let Some(last) = page.rows.last() else {
            return Ok(BlobCapacityAdmissionStep::Blocked {
                rows_examined: page.rows_examined,
                bytes_examined: page.bytes,
            });
        };
        Ok(BlobCapacityAdmissionStep::Continue {
            rows_examined: page.rows_examined,
            bytes_examined: page.bytes,
            next_position: last.position.clone(),
        })
    }

    fn run_one_capacity_physical_unit(
        &self,
        selection_scope: BlobCapacityPhysicalSelection,
        position: Option<&[u8]>,
        rows_budget: u64,
        bytes_budget: u64,
    ) -> Result<BlobCapacityPhysicalStep, StoreError> {
        let read = self.database.begin_read()?;
        let selection = match selection_scope {
            BlobCapacityPhysicalSelection::Global => {
                deletion::select_physical_work_read(&read, position, rows_budget, bytes_budget)?
            }
            BlobCapacityPhysicalSelection::Exact(variant) => {
                deletion::select_exact_physical_work_read(
                    &read,
                    variant,
                    position,
                    rows_budget,
                    bytes_budget,
                )?
            }
        };
        drop(read);
        let work = match selection {
            deletion::BlobDeletionSelection::Work(work) => *work,
            deletion::BlobDeletionSelection::Continue {
                position,
                rows_examined,
                bytes_examined,
            } => {
                if matches!(selection_scope, BlobCapacityPhysicalSelection::Global) {
                    self.require_live()?;
                    let write = self.database.begin_write()?;
                    enforce_live_write(&write)?;
                    deletion::advance_blob_deletion_maintenance_turn(&write)?;
                    write.commit()?;
                }
                return Ok(BlobCapacityPhysicalStep::Continue {
                    rows_examined,
                    bytes_examined,
                    next_position: position,
                });
            }
            deletion::BlobDeletionSelection::Complete {
                rows_examined,
                bytes_examined,
            } => {
                if matches!(selection_scope, BlobCapacityPhysicalSelection::Global) {
                    self.require_live()?;
                    let write = self.database.begin_write()?;
                    enforce_live_write(&write)?;
                    deletion::advance_blob_deletion_maintenance_turn(&write)?;
                    write.commit()?;
                }
                return Ok(BlobCapacityPhysicalStep::Exhausted {
                    rows_examined,
                    bytes_examined,
                });
            }
        };
        let _depot_guard = match self.blob_depot_lock.try_write() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                return Ok(BlobCapacityPhysicalStep::Blocked {
                    rows_examined: work.rows_examined,
                    bytes_examined: work.bytes_examined,
                });
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(blob_error(BlobStoreError::DepotIntegrity(
                    "depot lock is poisoned",
                )));
            }
        };
        self.require_live()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        deletion::revalidate_physical_work_write(&write, &work)?;
        let turn = deletion::advance_blob_deletion_maintenance_turn(&write)?;
        write.commit()?;
        let filesystem = match &work.kind {
            deletion::BlobDeletionWorkKind::Chunk(chunk)
            | deletion::BlobDeletionWorkKind::ReconcileUnmarkedChunk(chunk) => {
                depot::delete_manifest_chunk(
                    &self.path,
                    self.backing_identity,
                    self.blob_depot_owner_token,
                    &work.manifest,
                    chunk,
                )
                .map(|bytes| (1u64, bytes))
            }
            deletion::BlobDeletionWorkKind::AdvanceDirectoryPhase => Ok((0, 0)),
            deletion::BlobDeletionWorkKind::RemoveDirectoryAndFinalize => {
                depot::delete_manifest_variant_directory(
                    &self.path,
                    self.backing_identity,
                    self.blob_depot_owner_token,
                    &work.manifest,
                )
                .map(|()| (1, 0))
            }
        };
        let (files, physical_bytes) = match filesystem {
            Ok(progress) => progress,
            Err(depot::ManifestDeletionError {
                retry: Some(category),
                files_examined,
                bytes_examined,
                ..
            }) => {
                let write = self.database.begin_write()?;
                enforce_live_write(&write)?;
                deletion::record_physical_failure_write(&write, &work, turn, category)?;
                write.commit()?;
                return Ok(BlobCapacityPhysicalStep::Unit(
                    BlobCapacityPhysicalUnitProgress {
                        rows_examined: work.rows_examined,
                        files_examined,
                        bytes_examined: work
                            .bytes_examined
                            .checked_add(bytes_examined)
                            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
                        finalized: false,
                        failed: true,
                        next_position: Some(work.position.clone()),
                    },
                ));
            }
            Err(error) => return Err(*error.error),
        };
        let finalized = matches!(
            work.kind,
            deletion::BlobDeletionWorkKind::RemoveDirectoryAndFinalize
        );
        let next_position = match &work.kind {
            deletion::BlobDeletionWorkKind::AdvanceDirectoryPhase => None,
            _ => Some(work.position.clone()),
        };
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        match work.kind {
            deletion::BlobDeletionWorkKind::Chunk(_) => {
                deletion::mark_chunk_deleted_write(&write, &work)?
            }
            deletion::BlobDeletionWorkKind::ReconcileUnmarkedChunk(_) => {
                deletion::mark_unmarked_reconciled_write(&write, &work)?
            }
            deletion::BlobDeletionWorkKind::AdvanceDirectoryPhase => {
                deletion::advance_directory_phase_write(&write, &work)?
            }
            deletion::BlobDeletionWorkKind::RemoveDirectoryAndFinalize => {
                deletion::finalize_manifest_write(&write, &work)?;
                deletion::manifest_finalization_mutation_boundary()?;
            }
        }
        write.commit()?;
        Ok(BlobCapacityPhysicalStep::Unit(
            BlobCapacityPhysicalUnitProgress {
                rows_examined: work.rows_examined,
                files_examined: files,
                bytes_examined: work
                    .bytes_examined
                    .checked_add(physical_bytes)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?,
                finalized,
                failed: false,
                next_position,
            },
        ))
    }

    /// Selects and atomically retires lower-priority work only from the exact
    /// rejected capacity partition. Routine maintenance cursors are untouched.
    pub(crate) fn run_blob_pressure_recovery(
        &self,
        demand: pressure::BlobCapacityRecoveryDemand,
        budget: pressure::BlobPressureRecoveryBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<pressure::BlobCapacityRecoveryResult, StoreError> {
        self.run_blob_pressure_recovery_with_eligibility(
            demand,
            budget,
            custody_sample,
            BlobContactEligibility::AllVisible,
        )
    }

    fn run_blob_pressure_recovery_with_eligibility(
        &self,
        demand: pressure::BlobCapacityRecoveryDemand,
        budget: pressure::BlobPressureRecoveryBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
        eligibility: BlobContactEligibility,
    ) -> Result<pressure::BlobCapacityRecoveryResult, StoreError> {
        self.require_live()?;
        // A durable-only contact must not checkpoint global finite age before
        // it knows whether the selected pressure candidate is contact eligible.
        // Durable eviction does not need a custody sample, so suppress it for
        // the complete contact recovery transaction.
        let custody_sample = match eligibility {
            BlobContactEligibility::AllVisible | BlobContactEligibility::CustodyV1 => {
                custody_sample
            }
            BlobContactEligibility::DurableOnly => None,
        };
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;

        if let Some(sample) = custody_sample {
            let write = self.database.begin_write()?;
            enforce_live_write(&write)?;
            custody::observe_continuity_write(&write, sample)?;
            let generation_sync = plan_blob_policy_generation_sync_write(&write)?;
            let policy_unit = generation_sync.needed();
            let maintenance_budget =
                lifecycle::BlobMaintenanceBudget::new(budget.rows, 1, budget.bytes)?;
            let mut charge = MaintenanceCharge::new(maintenance_budget, 0, 0);
            if policy_unit
                && !charge_blob_policy_generation_sync_write(&write, generation_sync, &mut charge)?
            {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            }
            if policy_unit {
                apply_blob_policy_generation_sync_write(&write, generation_sync)?;
            }
            let pressure_ready = pressure::pressure_ready_write(&write)?;
            write.commit()?;
            if policy_unit || !pressure_ready {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            }
        }

        let read = self.database.begin_read()?;
        let selection = match eligibility {
            BlobContactEligibility::AllVisible | BlobContactEligibility::CustodyV1 => {
                pressure::select_pressure_candidate_read(&read, demand, budget)?
            }
            BlobContactEligibility::DurableOnly => {
                pressure::select_durable_pressure_candidate_read(&read, demand, budget)?
            }
        };
        drop(read);
        if !selection.proven() {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                selection.rows_examined(),
                selection.bytes_examined(),
            ));
        }
        let Some(candidate) = selection.candidate() else {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                selection.rows_examined(),
                selection.bytes_examined(),
            ));
        };
        let transfer = match candidate {
            pressure::PressureCandidate::Publication(transfer) => transfer,
            pressure::PressureCandidate::PendingSource(transfer) => {
                return self.run_blob_pending_pressure_recovery(
                    transfer,
                    demand,
                    budget,
                    selection,
                    custody_sample,
                    eligibility,
                );
            }
            pressure::PressureCandidate::Variant(variant) => {
                return self.run_blob_variant_pressure_recovery(
                    variant,
                    demand,
                    budget,
                    selection,
                    custody_sample,
                    eligibility,
                );
            }
        };

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        if !pressure::pressure_ready_write(&write)? {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                selection.rows_examined(),
                selection.bytes_examined(),
            ));
        }
        let maintenance_budget =
            lifecycle::BlobMaintenanceBudget::new(budget.rows, 1, budget.bytes)?;
        let mut charge = MaintenanceCharge::new(
            maintenance_budget,
            selection.rows_examined(),
            selection.bytes_examined(),
        );
        let publications = write.open_table(BLOB_PUBLICATIONS)?;
        let publication_record = publications
            .get(transfer.as_bytes().as_slice())?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob pressure candidate publication disappeared",
                ))
            })?;
        let encoded_publication = publication_record.value().to_vec();
        drop(publication_record);
        drop(publications);
        let publication_record = encoded_publication;
        if lifecycle::publication_record_is_retired(&publication_record).map_err(blob_error)? {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob pressure candidate is already retired",
            )));
        }
        let publication = decode_blob_metadata(&publication_record)?;
        if !eligibility.admits(publication.lifetime) {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        if publication.transfer_id != transfer
            || publication.header.priority >= demand.incoming_priority()
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob pressure candidate changed after ordered selection",
            )));
        }
        let Some(pressure_snapshot) = plan_pressure_variant_snapshot_write(
            &write,
            publication.variant_id,
            budget.roots,
            &mut charge,
        )?
        else {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        };
        let final_root = pressure_snapshot.references.len() == 1;
        if final_root
            && pressure_snapshot.references[0]
                != (lifecycle::VariantReferenceOwner::Publication, transfer)
        {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        let mut remaining_operations = budget.operations;
        let continuity = custody::lower_bound_continuity_write(&write)?;
        let retirement_sample = custody_sample.or(continuity.map(|value| value.sample));
        let retirement_reason = if matches!(
            evaluate_blob_lifetime(publication.lifetime, continuity, retirement_sample,)?,
            BlobLifetimeEvaluation::FiniteExpired { .. }
        ) {
            lifecycle::RetirementReason::Expired
        } else {
            lifecycle::RetirementReason::Evicted
        };
        let proven_expired = retirement_reason == lifecycle::RetirementReason::Expired;
        if final_root && !proven_expired && budget.deletion_manifests < 1 {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        let Some(retirement_plan) = plan_blob_publication_retirement_write(
            &write,
            self.blob_lifecycle_limits,
            transfer,
            retirement_reason,
            PublicationPressurePreflight::Snapshot(&pressure_snapshot),
            retirement_sample,
            &mut charge,
            &mut remaining_operations,
        )?
        else {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        };
        let deletion_evidence = if final_root && !proven_expired {
            match deletion::bounded_variant_has_deletion_manifest_write(
                &write,
                publication.variant_id,
                &mut charge,
            )? {
                Some(false) => {}
                Some(true) => {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "live Blob pressure root already has deletion authority",
                    )));
                }
                None => {
                    return Ok(pressure::BlobCapacityRecoveryResult::empty(
                        charge.rows,
                        charge.bytes,
                    ));
                }
            }
            let Some((import, lineage)) =
                pressure_deletion_evidence_write(&write, publication.variant_id, &mut charge)?
            else {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            };
            if !pressure_charge_depot_owner_binding(&mut charge)? {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            }
            let owner = depot::require_depot_owner_binding_write(
                &write,
                &self.path,
                self.backing_identity,
                self.blob_depot_owner_token,
            )?;
            let snapshot = self
                .blob_lease_registry
                .snapshot(
                    self.blob_depot_owner_binding,
                    lease::BlobLeaseTarget::Variant(publication.variant_id),
                )
                .map_err(lease::store_error)?;
            #[cfg(test)]
            if TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN.get() {
                drop(
                    self.blob_lease_registry
                        .acquire(
                            self.blob_depot_owner_binding,
                            lease::BlobLeaseTarget::Variant(publication.variant_id),
                            lease::BlobLeaseKind::InternalChunkWork,
                        )
                        .map_err(lease::store_error)?,
                );
            }
            Some((import, lineage, owner, snapshot))
        } else {
            None
        };
        let source_len = write
            .open_table(BLOB_BYTES)?
            .get(transfer.as_bytes().as_slice())?
            .map(|value| u64::try_from(value.value().len()))
            .transpose()
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob pressure candidate is missing source bytes",
                ))
            })?;
        let before_items = write
            .open_table(METADATA)?
            .get(BLOB_ITEM_COUNT)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: BLOB_ITEM_COUNT,
            })?
            .value();
        let before_bytes = write
            .open_table(METADATA)?
            .get(BLOB_TOTAL_BYTES)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: BLOB_TOTAL_BYTES,
            })?
            .value();
        let deletion_evidence = if let Some((import, lineage, owner, snapshot)) = deletion_evidence
        {
            match self.blob_lease_registry.try_mark_delete_pending(snapshot) {
                Ok(admission) => Some((import, lineage, owner, admission)),
                Err(
                    lease::BlobLeaseAcquireError::ActiveLeases
                    | lease::BlobLeaseAcquireError::GenerationChanged
                    | lease::BlobLeaseAcquireError::DeletePending,
                ) => {
                    return Ok(pressure::BlobCapacityRecoveryResult::empty(
                        charge.rows,
                        charge.bytes,
                    ));
                }
                Err(error) => return Err(lease::store_error(error)),
            }
        } else {
            None
        };
        let deletion_plan = if let Some((import, lineage, owner, _)) = &deletion_evidence {
            let Some(plan) = deletion::plan_variant_admission_write(
                &write,
                publication.variant_id,
                import,
                lineage,
                *owner,
                custody_sample,
                Some(&mut charge),
            )?
            else {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            };
            Some(plan)
        } else {
            None
        };
        apply_blob_publication_retirement_plan_write(
            &write,
            self.blob_lifecycle_limits,
            retirement_plan,
            if final_root {
                PublicationPressureApply::RemoveRootOnly
            } else {
                PublicationPressureApply::RefreshVariant
            },
        )?;
        if final_root {
            pressure::remove_drained_variant_write(&write, publication.variant_id)?;
        }
        if let Some(plan) = deletion_plan {
            deletion::apply_variant_admission_plan_write(&write, plan)?;
        }
        let after_items = write
            .open_table(METADATA)?
            .get(BLOB_ITEM_COUNT)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: BLOB_ITEM_COUNT,
            })?
            .value();
        let after_bytes = write
            .open_table(METADATA)?
            .get(BLOB_TOTAL_BYTES)?
            .ok_or(StoreError::MissingAccountingMetadata {
                field: BLOB_TOTAL_BYTES,
            })?
            .value();
        if before_items.checked_sub(after_items) != Some(1)
            || before_bytes.checked_sub(after_bytes) != Some(source_len)
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob pressure recovery disagrees with committed accounting delta",
            )));
        }
        let recovered_units = match demand.partition() {
            pressure::BlobCapacityPartition::AggregateItems
            | pressure::BlobCapacityPartition::ContentPublications(_) => 1,
            pressure::BlobCapacityPartition::AggregateBytes => source_len,
            _ => {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "publication pressure selected for another partition",
                )));
            }
        };
        let deletion_admission = deletion_evidence.map(|(_, _, _, admission)| admission);
        write.commit()?;
        if let Some(admission) = deletion_admission {
            admission.durable_committed().map_err(lease::store_error)?;
        }
        Ok(pressure::BlobCapacityRecoveryResult::recovered(
            vec![transfer],
            recovered_units,
            demand.deficit(),
            charge.rows,
            charge.bytes,
        ))
    }

    /// Internal node bridge used after the caller has exhausted the ordinary
    /// cleanup turn for one typed Blob admission failure. This is deliberately
    /// doc-hidden: partitions, ranking state, and pressure budgets remain store
    /// implementation details.
    #[doc(hidden)]
    pub fn run_blob_pressure_recovery_after_cleanup(
        &self,
        error: &StoreError,
        incoming_priority: Priority,
        content: Option<(&Topic, &Scope, BlobId)>,
        incoming_depot_units: (u64, u64),
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<Option<BlobCapacityRecoveryResult>, StoreError> {
        self.run_blob_pressure_recovery_after_cleanup_with_eligibility(
            error,
            incoming_priority,
            content,
            incoming_depot_units,
            budget,
            custody_sample,
            BlobContactEligibility::AllVisible,
        )
    }

    /// Contact-only pressure recovery. A finite candidate, or a variant with
    /// any finite root, causes clean deferral from the same transaction that
    /// would otherwise retire it.
    #[doc(hidden)]
    pub fn run_durable_blob_pressure_recovery_after_cleanup(
        &self,
        error: &StoreError,
        incoming_priority: Priority,
        content: Option<(&Topic, &Scope, BlobId)>,
        incoming_depot_units: (u64, u64),
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<Option<BlobCapacityRecoveryResult>, StoreError> {
        self.run_blob_pressure_recovery_after_cleanup_with_eligibility(
            error,
            incoming_priority,
            content,
            incoming_depot_units,
            budget,
            custody_sample,
            BlobContactEligibility::DurableOnly,
        )
    }

    /// Custody-v1 contact pressure recovery. Durable and locally originated
    /// finite rows are eligible, while received finite rows must retain the
    /// exact semantic-v8 profile-4 provenance.
    #[doc(hidden)]
    pub fn run_custody_blob_pressure_recovery_after_cleanup(
        &self,
        error: &StoreError,
        incoming_priority: Priority,
        content: Option<(&Topic, &Scope, BlobId)>,
        incoming_depot_units: (u64, u64),
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<Option<BlobCapacityRecoveryResult>, StoreError> {
        self.run_blob_pressure_recovery_after_cleanup_with_eligibility(
            error,
            incoming_priority,
            content,
            incoming_depot_units,
            budget,
            custody_sample,
            BlobContactEligibility::CustodyV1,
        )
    }

    /// Finishes one already-selected depot pressure recovery after the caller
    /// has removed the exact evicted cache claims and released their leases.
    /// This bounded continuation processes only admitted physical deletion
    /// work and never selects or retires another pressure victim.
    #[doc(hidden)]
    pub fn continue_blob_pressure_recovery_after_cache_reconciliation(
        &self,
        mut recovery: BlobCapacityRecoveryResult,
    ) -> Result<BlobCapacityRecoveryResult, StoreError> {
        if recovery.deficit_met() || recovery.evicted_transfer_ids().is_empty() {
            return Ok(recovery);
        }
        let Some(receipt) = recovery.take_physical_recovery_receipt() else {
            return Ok(recovery);
        };
        let progress = self.continue_exact_blob_pressure_physical_recovery(receipt)?;
        let read = self.database.begin_read()?;
        let target_complete =
            !deletion::variant_has_deletion_manifest_read(&read, receipt.variant())?;
        let current = Self::blob_pressure_depot_partition_usage(
            depot::depot_admission_usage_read(&read)?,
            receipt.partition(),
        );
        let released = receipt.baseline().checked_sub(current).ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob pressure physical continuation increased depot usage",
            ))
        })?;
        // A missing authority is not itself proof that this continuation
        // released the measured capacity: an unrelated manifest can finalize
        // after the receipt baseline was captured. Credit the aggregate delta
        // only when this exact bounded continuation observed finalization.
        let verified_released = if progress.manifests_finalized == 1 && target_complete {
            released
        } else {
            recovery.recovered_units()
        };
        recovery.with_physical_recovery(verified_released, receipt.deficit(), progress)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_blob_pressure_recovery_after_cleanup_with_eligibility(
        &self,
        error: &StoreError,
        incoming_priority: Priority,
        content: Option<(&Topic, &Scope, BlobId)>,
        incoming_depot_units: (u64, u64),
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
        eligibility: BlobContactEligibility,
    ) -> Result<Option<BlobCapacityRecoveryResult>, StoreError> {
        let (incoming_depot_chunks, incoming_depot_variants) = incoming_depot_units;
        let mut context = pressure::BlobCapacityRecoveryContext::new(incoming_priority)
            .with_depot_units(incoming_depot_chunks, incoming_depot_variants);
        if let Some((topic, scope, blob_id)) = content {
            context = context.with_content(pressure::PressureContentIdentity::new(
                topic, scope, blob_id,
            )?);
        }
        let Some(demand) = pressure::capacity_recovery_demand(error, context)? else {
            return Ok(None);
        };
        let pressure_budget = pressure::BlobPressureRecoveryBudget::new(
            budget.rows(),
            budget.bytes(),
            budget.rows(),
            budget.rows().min(MAX_BLOB_OPERATIONS),
            budget.files(),
        )
        .map_err(blob_error)?;
        let recovery = match eligibility {
            BlobContactEligibility::AllVisible => {
                self.run_blob_pressure_recovery(demand, pressure_budget, custody_sample)?
            }
            BlobContactEligibility::DurableOnly | BlobContactEligibility::CustodyV1 => self
                .run_blob_pressure_recovery_with_eligibility(
                    demand,
                    pressure_budget,
                    custody_sample,
                    eligibility,
                )?,
        };
        if recovery.deficit_met()
            || recovery.evicted_transfer_ids().is_empty()
            || !matches!(
                demand.partition(),
                pressure::BlobCapacityPartition::DepotBytes
                    | pressure::BlobCapacityPartition::DepotChunks
                    | pressure::BlobCapacityPartition::DepotVariants
            )
        {
            return Ok(Some(recovery));
        }
        let baseline = match error {
            StoreError::Blob(BlobStoreError::DepotByteLimitExceeded { current, .. })
                if demand.partition() == pressure::BlobCapacityPartition::DepotBytes =>
            {
                *current
            }
            StoreError::Blob(BlobStoreError::DepotChunkLimitExceeded { current, .. })
                if demand.partition() == pressure::BlobCapacityPartition::DepotChunks =>
            {
                *current
            }
            StoreError::Blob(BlobStoreError::DepotVariantLimitExceeded { current, .. })
                if demand.partition() == pressure::BlobCapacityPartition::DepotVariants =>
            {
                *current
            }
            _ => {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob depot pressure demand lost its typed capacity baseline",
                )));
            }
        };
        let read = self.database.begin_read()?;
        let current = Self::blob_pressure_depot_partition_usage(
            depot::depot_admission_usage_read(&read)?,
            demand.partition(),
        );
        let released = baseline.checked_sub(current).ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob pressure physical recovery increased depot usage",
            ))
        })?;
        let recovery = recovery.with_physical_recovery(
            released,
            demand.deficit(),
            BlobCapacityGcProgress::default(),
        )?;
        if recovery.deficit_met() {
            Ok(Some(recovery))
        } else {
            Ok(Some(recovery.bind_physical_recovery(baseline, budget)))
        }
    }

    fn blob_pressure_depot_partition_usage(
        usage: depot::DepotAdmissionUsage,
        partition: pressure::BlobCapacityPartition,
    ) -> u64 {
        match partition {
            pressure::BlobCapacityPartition::DepotBytes => usage.reserved_bytes,
            pressure::BlobCapacityPartition::DepotChunks => usage.chunks,
            pressure::BlobCapacityPartition::DepotVariants => usage.variants,
            _ => unreachable!("depot partitions were checked before usage projection"),
        }
    }

    fn continue_exact_blob_pressure_physical_recovery(
        &self,
        receipt: pressure::BlobPressurePhysicalRecoveryReceipt,
    ) -> Result<BlobCapacityGcProgress, StoreError> {
        let mut progress = BlobCapacityGcProgress::default();
        let manifest_position =
            lifecycle::deletion_manifest_cursor_position(receipt.variant()).to_vec();
        let mut position = Some(manifest_position.clone());
        while progress.rows_examined < receipt.remaining_rows()
            && progress.files_examined < receipt.remaining_files()
            && progress.bytes_examined < receipt.remaining_bytes()
        {
            let step = self.run_one_capacity_physical_unit(
                BlobCapacityPhysicalSelection::Exact(receipt.variant()),
                position.as_deref(),
                receipt.remaining_rows() - progress.rows_examined,
                receipt.remaining_bytes() - progress.bytes_examined,
            )?;
            match step {
                BlobCapacityPhysicalStep::Unit(unit) => {
                    progress.rows_examined = progress
                        .rows_examined
                        .checked_add(unit.rows_examined)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    progress.files_examined = progress
                        .files_examined
                        .checked_add(unit.files_examined)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    progress.bytes_examined = progress
                        .bytes_examined
                        .checked_add(unit.bytes_examined)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                    progress.manifests_finalized = progress
                        .manifests_finalized
                        .checked_add(u64::from(unit.finalized))
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    position = unit
                        .next_position
                        .or_else(|| Some(manifest_position.clone()));
                    if unit.finalized || unit.failed {
                        break;
                    }
                }
                BlobCapacityPhysicalStep::Continue {
                    rows_examined,
                    bytes_examined,
                    ..
                }
                | BlobCapacityPhysicalStep::Blocked {
                    rows_examined,
                    bytes_examined,
                }
                | BlobCapacityPhysicalStep::Exhausted {
                    rows_examined,
                    bytes_examined,
                } => {
                    progress.rows_examined = progress
                        .rows_examined
                        .checked_add(rows_examined)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    progress.bytes_examined = progress
                        .bytes_examined
                        .checked_add(bytes_examined)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                    break;
                }
            }
        }
        Ok(progress)
    }

    fn run_blob_pending_pressure_recovery(
        &self,
        transfer: BlobTransferId,
        demand: pressure::BlobCapacityRecoveryDemand,
        budget: pressure::BlobPressureRecoveryBudget,
        selection: pressure::PressureSelection,
        custody_sample: Option<aster_mesh::CustodySample>,
        eligibility: BlobContactEligibility,
    ) -> Result<pressure::BlobCapacityRecoveryResult, StoreError> {
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        if !pressure::pressure_ready_write(&write)? {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                selection.rows_examined(),
                selection.bytes_examined(),
            ));
        }
        let maintenance_budget =
            lifecycle::BlobMaintenanceBudget::new(budget.rows, 1, budget.bytes)?;
        let mut charge = MaintenanceCharge::new(
            maintenance_budget,
            selection.rows_examined(),
            selection.bytes_examined(),
        );
        let Some(removal) = plan_pending_pressure_removal_write(
            &write,
            authority,
            transfer,
            demand,
            budget.roots,
            &mut charge,
        )?
        else {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        };
        let pending = &removal.authority.pending;
        if !eligibility.admits(pending.metadata.lifetime) {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        let final_root = removal.pressure.references.len() == 1;
        if final_root
            && removal.pressure.references[0]
                != (lifecycle::VariantReferenceOwner::PendingSource, transfer)
        {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        let continuity = custody::lower_bound_continuity_write(&write)?;
        let retirement_sample = custody_sample.or(continuity.map(|value| value.sample));
        let proven_expired = matches!(
            evaluate_blob_lifetime(pending.metadata.lifetime, continuity, retirement_sample)?,
            BlobLifetimeEvaluation::FiniteExpired { .. }
        );
        if final_root && !proven_expired && budget.deletion_manifests < 1 {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        let deletion_evidence = if final_root && !proven_expired {
            match deletion::bounded_variant_has_deletion_manifest_write(
                &write,
                pending.metadata.variant_id,
                &mut charge,
            )? {
                Some(false) => {}
                Some(true) => {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "live pending Blob pressure root already has deletion authority",
                    )));
                }
                None => {
                    return Ok(pressure::BlobCapacityRecoveryResult::empty(
                        charge.rows,
                        charge.bytes,
                    ));
                }
            }
            let Some((import, lineage)) =
                pressure_deletion_evidence_write(&write, pending.metadata.variant_id, &mut charge)?
            else {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            };
            if !pressure_charge_depot_owner_binding(&mut charge)? {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            }
            let owner = depot::require_depot_owner_binding_write(
                &write,
                &self.path,
                self.backing_identity,
                self.blob_depot_owner_token,
            )?;
            let snapshot = self
                .blob_lease_registry
                .snapshot(
                    self.blob_depot_owner_binding,
                    lease::BlobLeaseTarget::Variant(pending.metadata.variant_id),
                )
                .map_err(lease::store_error)?;
            #[cfg(test)]
            if TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN.get() {
                drop(
                    self.blob_lease_registry
                        .acquire(
                            self.blob_depot_owner_binding,
                            lease::BlobLeaseTarget::Variant(pending.metadata.variant_id),
                            lease::BlobLeaseKind::InternalChunkWork,
                        )
                        .map_err(lease::store_error)?,
                );
            }
            match self.blob_lease_registry.try_mark_delete_pending(snapshot) {
                Ok(admission) => Some((import, lineage, owner, admission)),
                Err(
                    lease::BlobLeaseAcquireError::ActiveLeases
                    | lease::BlobLeaseAcquireError::GenerationChanged
                    | lease::BlobLeaseAcquireError::DeletePending,
                ) => {
                    return Ok(pressure::BlobCapacityRecoveryResult::empty(
                        charge.rows,
                        charge.bytes,
                    ));
                }
                Err(error) => return Err(lease::store_error(error)),
            }
        } else {
            None
        };

        let deletion_plan = if let Some((import, lineage, owner, _)) = &deletion_evidence {
            let Some(plan) = deletion::plan_variant_admission_write(
                &write,
                pending.metadata.variant_id,
                import,
                lineage,
                *owner,
                custody_sample,
                Some(&mut charge),
            )?
            else {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            };
            Some(plan)
        } else {
            None
        };
        lifecycle::remove_variant_reference(
            &write,
            pending.metadata.variant_id,
            lifecycle::VariantReferenceOwner::PendingSource,
            transfer,
        )?;
        apply_pending_removal_authority_write(
            &write,
            &removal.authority,
            removal.authority.staging_before,
            self.blob_lifecycle_limits,
            true,
        )?;
        if final_root {
            pressure::remove_pending_source_root_write(
                &write,
                transfer,
                pending.metadata.variant_id,
            )?;
            pressure::remove_drained_variant_write(&write, pending.metadata.variant_id)?;
        } else {
            pressure::remove_pending_source_write(&write, transfer, pending.metadata.variant_id)?;
        }
        if let Some(plan) = deletion_plan {
            deletion::apply_variant_admission_plan_write(&write, plan)?;
        }
        let after = blob_network_staging_usage_write(&write, authority)?;
        if removal
            .authority
            .staging_before
            .rows
            .checked_sub(after.rows)
            != Some(removal.authority.removed_rows)
            || removal
                .authority
                .staging_before
                .bytes
                .checked_sub(after.bytes)
                != Some(removal.authority.removed_bytes)
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob pending pressure recovery disagrees with committed accounting delta",
            )));
        }
        let recovered_units = match demand.partition() {
            pressure::BlobCapacityPartition::NetworkStagingRows => removal.authority.removed_rows,
            pressure::BlobCapacityPartition::NetworkStagingBytes => removal.authority.removed_bytes,
            _ => {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "pending Blob pressure selected for another partition",
                )));
            }
        };
        let deletion_admission = deletion_evidence.map(|(_, _, _, admission)| admission);
        write.commit()?;
        if let Some(admission) = deletion_admission {
            admission.durable_committed().map_err(lease::store_error)?;
        }
        Ok(pressure::BlobCapacityRecoveryResult::recovered(
            vec![transfer],
            recovered_units,
            demand.deficit(),
            charge.rows,
            charge.bytes,
        ))
    }

    fn run_blob_variant_pressure_recovery(
        &self,
        variant: BlobVariantId,
        demand: pressure::BlobCapacityRecoveryDemand,
        budget: pressure::BlobPressureRecoveryBudget,
        selection: pressure::PressureSelection,
        custody_sample: Option<aster_mesh::CustodySample>,
        eligibility: BlobContactEligibility,
    ) -> Result<pressure::BlobCapacityRecoveryResult, StoreError> {
        let authority = self.require_bound_mission()?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        if !pressure::pressure_ready_write(&write)? {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                selection.rows_examined(),
                selection.bytes_examined(),
            ));
        }
        let maintenance_budget =
            lifecycle::BlobMaintenanceBudget::new(budget.rows, 1, budget.bytes)?;
        let mut charge = MaintenanceCharge::new(
            maintenance_budget,
            selection.rows_examined(),
            selection.bytes_examined(),
        );
        let before_depot = depot::depot_admission_usage_write(&write)?;
        let Some(pressure_snapshot) =
            plan_pressure_variant_snapshot_write(&write, variant, budget.roots, &mut charge)?
        else {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        };
        if pressure_snapshot.references.is_empty() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob pressure selected an unrooted variant",
            )));
        }
        let has_publications = pressure_snapshot
            .references
            .iter()
            .any(|(owner, _)| *owner == lifecycle::VariantReferenceOwner::Publication);
        let has_pending = pressure_snapshot
            .references
            .iter()
            .any(|(owner, _)| *owner == lifecycle::VariantReferenceOwner::PendingSource);
        let before_staging = if has_pending {
            if !charge_staging_accounting(&mut charge)? {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            }
            Some(blob_network_staging_usage_write(&write, authority)?)
        } else {
            None
        };
        let (before_items, before_bytes) = if has_publications {
            if !pressure_charge_u64_rows(
                &mut charge,
                "aster.metadata.v1",
                &[BLOB_ITEM_COUNT, BLOB_TOTAL_BYTES],
            )? {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            }
            let metadata = write.open_table(METADATA)?;
            let items = metadata
                .get(BLOB_ITEM_COUNT)?
                .ok_or(StoreError::MissingAccountingMetadata {
                    field: BLOB_ITEM_COUNT,
                })?
                .value();
            let bytes = metadata
                .get(BLOB_TOTAL_BYTES)?
                .ok_or(StoreError::MissingAccountingMetadata {
                    field: BLOB_TOTAL_BYTES,
                })?
                .value();
            (Some(items), Some(bytes))
        } else {
            (None, None)
        };
        if !lifecycle::charge_variant_reference_counter(&mut charge)? {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        let mut publication_roots = Vec::new();
        let mut pending_roots = Vec::new();
        let mut all_roots_proven_expired = true;
        let mut remaining_operations = budget.operations;
        let mut publication_bytes = 0u64;
        let mut staging_rows = 0u64;
        let mut staging_bytes = 0u64;
        let continuity = custody::lower_bound_continuity_write(&write)?;
        let retirement_sample = custody_sample.or(continuity.map(|value| value.sample));
        for &(owner, transfer) in &pressure_snapshot.references {
            match owner {
                lifecycle::VariantReferenceOwner::Publication => {
                    let publications = write.open_table(BLOB_PUBLICATIONS)?;
                    let encoded = publications
                        .get(transfer.as_bytes().as_slice())?
                        .ok_or_else(|| {
                            blob_error(BlobStoreError::SchemaInvariant(
                                "Blob variant pressure publication disappeared",
                            ))
                        })?;
                    let publication = decode_blob_metadata(encoded.value())?;
                    drop(encoded);
                    drop(publications);
                    if publication.variant_id != variant
                        || publication.header.priority >= demand.incoming_priority()
                    {
                        return Err(blob_error(BlobStoreError::SchemaInvariant(
                            "Blob variant pressure publication contradicts its summary",
                        )));
                    }
                    if !eligibility.admits(publication.lifetime) {
                        return Ok(pressure::BlobCapacityRecoveryResult::empty(
                            charge.rows,
                            charge.bytes,
                        ));
                    }
                    let proven_expired = matches!(
                        evaluate_blob_lifetime(
                            publication.lifetime,
                            continuity,
                            retirement_sample,
                        )?,
                        BlobLifetimeEvaluation::FiniteExpired { .. }
                    );
                    all_roots_proven_expired &= proven_expired;
                    let Some(retirement_plan) = plan_blob_publication_retirement_write(
                        &write,
                        self.blob_lifecycle_limits,
                        transfer,
                        if proven_expired {
                            lifecycle::RetirementReason::Expired
                        } else {
                            lifecycle::RetirementReason::Evicted
                        },
                        PublicationPressurePreflight::Snapshot(&pressure_snapshot),
                        retirement_sample,
                        &mut charge,
                        &mut remaining_operations,
                    )?
                    else {
                        return Ok(pressure::BlobCapacityRecoveryResult::empty(
                            charge.rows,
                            charge.bytes,
                        ));
                    };
                    let source_len = write
                        .open_table(BLOB_BYTES)?
                        .get(transfer.as_bytes().as_slice())?
                        .map(|value| u64::try_from(value.value().len()))
                        .transpose()
                        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
                        .ok_or_else(|| {
                            blob_error(BlobStoreError::SchemaInvariant(
                                "Blob variant pressure publication lacks source bytes",
                            ))
                        })?;
                    publication_bytes = publication_bytes
                        .checked_add(source_len)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                    publication_roots.push((transfer, retirement_plan));
                }
                lifecycle::VariantReferenceOwner::PendingSource => {
                    let pending_sources = write.open_table(BLOB_PENDING_SOURCES)?;
                    let encoded_guard = pending_sources
                        .get(transfer.as_bytes().as_slice())?
                        .ok_or_else(|| {
                            blob_error(BlobStoreError::SchemaInvariant(
                                "Blob variant pressure pending source disappeared",
                            ))
                        })?;
                    let encoded = encoded_guard.value().to_vec();
                    drop(encoded_guard);
                    drop(pending_sources);
                    let pending = decode_pending_blob_source(&encoded)?;
                    if pending.metadata.variant_id != variant
                        || pending.metadata.header.priority >= demand.incoming_priority()
                    {
                        return Err(blob_error(BlobStoreError::SchemaInvariant(
                            "Blob variant pressure pending source contradicts its summary",
                        )));
                    }
                    if !eligibility.admits(pending.metadata.lifetime) {
                        return Ok(pressure::BlobCapacityRecoveryResult::empty(
                            charge.rows,
                            charge.bytes,
                        ));
                    }
                    all_roots_proven_expired &= matches!(
                        evaluate_blob_lifetime(
                            pending.metadata.lifetime,
                            continuity,
                            retirement_sample,
                        )?,
                        BlobLifetimeEvaluation::FiniteExpired { .. }
                    );
                    let Some(authority_plan) = plan_pending_removal_authority_write(
                        &write,
                        authority,
                        transfer,
                        &pending,
                        &mut charge,
                    )?
                    else {
                        return Ok(pressure::BlobCapacityRecoveryResult::empty(
                            charge.rows,
                            charge.bytes,
                        ));
                    };
                    if !lifecycle::charge_policy_ttl_deadline_write(
                        transfer,
                        lifecycle::TtlDeadlineKind::PendingSource,
                        Some(pending.metadata.lifetime),
                        None,
                        &mut charge,
                    )? {
                        return Ok(pressure::BlobCapacityRecoveryResult::empty(
                            charge.rows,
                            charge.bytes,
                        ));
                    }
                    staging_rows = staging_rows
                        .checked_add(authority_plan.removed_rows)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    staging_bytes = staging_bytes
                        .checked_add(authority_plan.removed_bytes)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                    pending_roots.push(WholeVariantPendingRemovalPlan {
                        transfer,
                        authority: authority_plan,
                    });
                }
            }
        }

        if charge.rows > budget.rows || charge.bytes > budget.bytes {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        if !all_roots_proven_expired && budget.deletion_manifests < 1 {
            return Ok(pressure::BlobCapacityRecoveryResult::empty(
                charge.rows,
                charge.bytes,
            ));
        }
        let deletion_evidence = if all_roots_proven_expired {
            None
        } else {
            match deletion::bounded_variant_has_deletion_manifest_write(
                &write,
                variant,
                &mut charge,
            )? {
                Some(false) => {}
                Some(true) => {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "live Blob pressure variant already has deletion authority",
                    )));
                }
                None => {
                    return Ok(pressure::BlobCapacityRecoveryResult::empty(
                        charge.rows,
                        charge.bytes,
                    ));
                }
            }
            let Some((import, lineage)) =
                pressure_deletion_evidence_write(&write, variant, &mut charge)?
            else {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            };
            if !pressure_charge_depot_owner_binding(&mut charge)? {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            }
            let owner = depot::require_depot_owner_binding_write(
                &write,
                &self.path,
                self.backing_identity,
                self.blob_depot_owner_token,
            )?;
            let snapshot = self
                .blob_lease_registry
                .snapshot(
                    self.blob_depot_owner_binding,
                    lease::BlobLeaseTarget::Variant(variant),
                )
                .map_err(lease::store_error)?;
            #[cfg(test)]
            if TEST_BLOB_MANIFEST_ADMISSION_GENERATION_CHURN.get() {
                drop(
                    self.blob_lease_registry
                        .acquire(
                            self.blob_depot_owner_binding,
                            lease::BlobLeaseTarget::Variant(variant),
                            lease::BlobLeaseKind::InternalChunkWork,
                        )
                        .map_err(lease::store_error)?,
                );
            }
            let deletion_admission =
                match self.blob_lease_registry.try_mark_delete_pending(snapshot) {
                    Ok(admission) => admission,
                    Err(
                        lease::BlobLeaseAcquireError::ActiveLeases
                        | lease::BlobLeaseAcquireError::GenerationChanged
                        | lease::BlobLeaseAcquireError::DeletePending,
                    ) => {
                        return Ok(pressure::BlobCapacityRecoveryResult::empty(
                            charge.rows,
                            charge.bytes,
                        ));
                    }
                    Err(error) => return Err(lease::store_error(error)),
                };

            let Some(deletion_plan) = deletion::plan_variant_admission_write(
                &write,
                variant,
                &import,
                &lineage,
                owner,
                custody_sample,
                Some(&mut charge),
            )?
            else {
                return Ok(pressure::BlobCapacityRecoveryResult::empty(
                    charge.rows,
                    charge.bytes,
                ));
            };
            Some((deletion_plan, deletion_admission))
        };

        let (deletion_plan, deletion_admission) = match deletion_evidence {
            Some((plan, admission)) => (Some(plan), Some(admission)),
            None => (None, None),
        };
        let plan = WholeVariantRetirementPlan {
            pressure: pressure_snapshot,
            publications: publication_roots,
            pending: pending_roots,
            deletion: deletion_plan,
            publication_bytes,
            staging_rows,
            staging_bytes,
        };
        let WholeVariantRetirementPlan {
            pressure,
            publications,
            pending,
            deletion,
            publication_bytes,
            staging_rows,
            staging_bytes,
        } = plan;
        let admitted_physical_manifest = deletion.is_some();
        if pressure.references.len() != publications.len() + pending.len() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "whole-variant retirement plan lost a pressure root",
            )));
        }

        let publication_count = u64::try_from(publications.len())
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?;
        let mut evicted = publications
            .iter()
            .map(|(transfer, _)| *transfer)
            .collect::<Vec<_>>();
        for (_, retirement_plan) in publications {
            apply_blob_publication_retirement_plan_write(
                &write,
                self.blob_lifecycle_limits,
                retirement_plan,
                PublicationPressureApply::RemoveRootOnly,
            )?;
        }
        let mut pending_staging =
            before_staging.unwrap_or(BlobNetworkStagingUsage { rows: 0, bytes: 0 });
        for pending_plan in &pending {
            lifecycle::remove_variant_reference(
                &write,
                variant,
                lifecycle::VariantReferenceOwner::PendingSource,
                pending_plan.transfer,
            )?;
            pending_staging = apply_pending_removal_authority_write(
                &write,
                &pending_plan.authority,
                pending_staging,
                self.blob_lifecycle_limits,
                true,
            )?;
            pressure::remove_pending_source_root_write(&write, pending_plan.transfer, variant)?;
        }
        pressure::remove_drained_variant_write(&write, variant)?;
        if let Some(deletion) = deletion {
            deletion::apply_variant_admission_plan_write(&write, deletion)?;
        }
        let after_depot = depot::depot_admission_usage_write(&write)?;
        let after_staging = if has_pending {
            Some(blob_network_staging_usage_write(&write, authority)?)
        } else {
            None
        };
        let (after_items, after_bytes) = if has_publications {
            let metadata = write.open_table(METADATA)?;
            (
                Some(
                    metadata
                        .get(BLOB_ITEM_COUNT)?
                        .ok_or(StoreError::MissingAccountingMetadata {
                            field: BLOB_ITEM_COUNT,
                        })?
                        .value(),
                ),
                Some(
                    metadata
                        .get(BLOB_TOTAL_BYTES)?
                        .ok_or(StoreError::MissingAccountingMetadata {
                            field: BLOB_TOTAL_BYTES,
                        })?
                        .value(),
                ),
            )
        } else {
            (None, None)
        };
        let publication_delta_matches = match (before_items, after_items, before_bytes, after_bytes)
        {
            (Some(before_items), Some(after_items), Some(before_bytes), Some(after_bytes)) => {
                before_items.checked_sub(after_items) == Some(publication_count)
                    && before_bytes.checked_sub(after_bytes) == Some(publication_bytes)
            }
            (None, None, None, None) => publication_count == 0 && publication_bytes == 0,
            _ => false,
        };
        let staging_delta_matches = match (before_staging, after_staging) {
            (Some(before), Some(after)) => {
                before.rows.checked_sub(after.rows) == Some(staging_rows)
                    && before.bytes.checked_sub(after.bytes) == Some(staging_bytes)
            }
            (None, None) => staging_rows == 0 && staging_bytes == 0,
            _ => false,
        };
        if !publication_delta_matches || !staging_delta_matches {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "whole-variant pressure recovery disagrees with logical accounting delta",
            )));
        }
        let recovered_units = match demand.partition() {
            pressure::BlobCapacityPartition::DepotBytes => before_depot
                .reserved_bytes
                .checked_sub(after_depot.reserved_bytes)
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob pressure increased depot admission bytes",
                    ))
                })?,
            pressure::BlobCapacityPartition::DepotChunks => before_depot
                .chunks
                .checked_sub(after_depot.chunks)
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob pressure increased depot admission chunks",
                    ))
                })?,
            pressure::BlobCapacityPartition::DepotVariants => before_depot
                .variants
                .checked_sub(after_depot.variants)
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob pressure increased depot admission variants",
                    ))
                })?,
            _ => {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "whole-variant pressure selected for another partition",
                )));
            }
        };
        evicted.extend(pending.into_iter().map(|plan| plan.transfer));
        evicted.sort_unstable();
        write.commit()?;
        if let Some(deletion_admission) = deletion_admission {
            deletion_admission
                .durable_committed()
                .map_err(lease::store_error)?;
        }
        if admitted_physical_manifest {
            Ok(
                pressure::BlobCapacityRecoveryResult::recovered_with_physical_candidate(
                    evicted,
                    recovered_units,
                    demand,
                    charge.rows,
                    charge.bytes,
                    variant,
                ),
            )
        } else {
            Ok(pressure::BlobCapacityRecoveryResult::recovered(
                evicted,
                recovered_units,
                demand.deficit(),
                charge.rows,
                charge.bytes,
            ))
        }
    }

    /// Reclaims only already-unreferenced exact variants under independent
    /// bounds. This path never opens the routine maintenance-cursor table.
    #[doc(hidden)]
    pub fn run_blob_capacity_gc(
        &self,
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobCapacityGcProgress, StoreError> {
        self.run_blob_capacity_gc_inner(None, budget, custody_sample)
    }

    /// Runs one cursor-neutral local recovery pass for the exact capacity
    /// partition that rejected admission.
    #[doc(hidden)]
    pub fn run_blob_capacity_gc_for(
        &self,
        target: BlobCapacityGcTarget,
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobCapacityGcProgress, StoreError> {
        self.run_blob_capacity_gc_inner(Some(target), budget, custody_sample)
    }

    /// Contact-only capacity cleanup performs no lifecycle admission or
    /// expiry. It only reclaims already-authorized physical deletion
    /// manifests under the supplied bounds; pressure recovery below may still
    /// retire an exactly revalidated durable candidate.
    #[doc(hidden)]
    pub fn run_durable_blob_capacity_gc_for(
        &self,
        _target: BlobCapacityGcTarget,
        budget: BlobMaintenanceBudget,
        _custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobCapacityGcProgress, StoreError> {
        self.require_live()?;
        let mut progress = BlobCapacityGcProgress::default();
        let mut position = None;
        while progress.rows_examined < budget.rows
            && progress.files_examined < budget.files
            && progress.bytes_examined < budget.bytes
        {
            let step = self.run_one_capacity_physical_unit(
                BlobCapacityPhysicalSelection::Global,
                position.as_deref(),
                budget.rows - progress.rows_examined,
                budget.bytes - progress.bytes_examined,
            )?;
            let (rows, files, bytes) = match &step {
                BlobCapacityPhysicalStep::Unit(unit) => {
                    position = unit.next_position.clone();
                    progress.manifests_finalized = progress
                        .manifests_finalized
                        .checked_add(u64::from(unit.finalized))
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    (unit.rows_examined, unit.files_examined, unit.bytes_examined)
                }
                BlobCapacityPhysicalStep::Continue {
                    rows_examined,
                    bytes_examined,
                    next_position,
                } => {
                    position = next_position.clone();
                    (*rows_examined, 0, *bytes_examined)
                }
                BlobCapacityPhysicalStep::Blocked {
                    rows_examined,
                    bytes_examined,
                }
                | BlobCapacityPhysicalStep::Exhausted {
                    rows_examined,
                    bytes_examined,
                } => (*rows_examined, 0, *bytes_examined),
            };
            progress.rows_examined = progress
                .rows_examined
                .checked_add(rows)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            progress.files_examined = progress
                .files_examined
                .checked_add(files)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            progress.bytes_examined = progress
                .bytes_examined
                .checked_add(bytes)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            match step {
                BlobCapacityPhysicalStep::Unit(_) => std::thread::yield_now(),
                BlobCapacityPhysicalStep::Continue { .. } if rows != 0 || bytes != 0 => {
                    std::thread::yield_now();
                }
                BlobCapacityPhysicalStep::Continue { .. }
                | BlobCapacityPhysicalStep::Blocked { .. }
                | BlobCapacityPhysicalStep::Exhausted { .. } => break,
            }
        }
        Ok(progress)
    }

    fn run_blob_capacity_gc_inner(
        &self,
        target: Option<BlobCapacityGcTarget>,
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobCapacityGcProgress, StoreError> {
        self.require_live()?;
        let mut progress = BlobCapacityGcProgress::default();
        // Admission pressure gets at most one deadline-ordered retained-record
        // expiry pass.  It is deliberately cursor-neutral: the normal
        // six-class routine remains the only owner of its durable scheduler.
        // Continue with any remaining page budget so lifecycle-capacity work
        // cannot intercept the pre-existing physical-capacity recovery path.
        let retirement_target = match target {
            Some(BlobCapacityGcTarget::Depot) => None,
            Some(BlobCapacityGcTarget::Operation) => {
                Some(lifecycle::RetentionDeadlineKind::Operation)
            }
            Some(BlobCapacityGcTarget::PublicationLifecycle) => {
                Some(lifecycle::RetentionDeadlineKind::Publication)
            }
            None => None,
        };
        if target != Some(BlobCapacityGcTarget::Depot)
            && let Some(sample) = custody_sample
        {
            let write = self.database.begin_write()?;
            enforce_live_write(&write)?;
            lifecycle::require_maintenance_accounting(&write)?;
            if let Some(expiry) = expire_one_retirement_record_capacity_write(
                &write,
                budget,
                sample,
                retirement_target,
            )? {
                write.commit()?;
                progress.rows_examined = expiry.rows_examined;
                progress.bytes_examined = expiry.bytes_examined;
            }
        }
        let mut physical_position = None;
        let mut admission_position = None;
        while progress.rows_examined < budget.rows
            && progress.files_examined < budget.files
            && progress.bytes_examined < budget.bytes
        {
            let rows_left = budget.rows - progress.rows_examined;
            let bytes_left = budget.bytes - progress.bytes_examined;
            match self.run_one_capacity_physical_unit(
                BlobCapacityPhysicalSelection::Global,
                physical_position.as_deref(),
                rows_left,
                bytes_left,
            )? {
                BlobCapacityPhysicalStep::Unit(unit) => {
                    physical_position = unit.next_position;
                    progress.rows_examined = progress
                        .rows_examined
                        .checked_add(unit.rows_examined)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    progress.files_examined = progress
                        .files_examined
                        .checked_add(unit.files_examined)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    progress.bytes_examined = progress
                        .bytes_examined
                        .checked_add(unit.bytes_examined)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                    progress.manifests_finalized = progress
                        .manifests_finalized
                        .checked_add(u64::from(unit.finalized))
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    std::thread::yield_now();
                    continue;
                }
                BlobCapacityPhysicalStep::Continue {
                    rows_examined,
                    bytes_examined,
                    next_position,
                } => {
                    physical_position = next_position;
                    progress.rows_examined = progress
                        .rows_examined
                        .checked_add(rows_examined)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    progress.bytes_examined = progress
                        .bytes_examined
                        .checked_add(bytes_examined)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                    if rows_examined == 0 && bytes_examined == 0 {
                        break;
                    }
                    std::thread::yield_now();
                    continue;
                }
                BlobCapacityPhysicalStep::Blocked {
                    rows_examined,
                    bytes_examined,
                } => {
                    progress.rows_examined = progress
                        .rows_examined
                        .checked_add(rows_examined)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    progress.bytes_examined = progress
                        .bytes_examined
                        .checked_add(bytes_examined)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                    break;
                }
                BlobCapacityPhysicalStep::Exhausted {
                    rows_examined,
                    bytes_examined,
                } => {
                    progress.rows_examined = progress
                        .rows_examined
                        .checked_add(rows_examined)
                        .ok_or(StoreError::ItemCountAccountingOverflow)?;
                    progress.bytes_examined = progress
                        .bytes_examined
                        .checked_add(bytes_examined)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                }
            }
            if progress.rows_examined >= budget.rows || progress.bytes_examined >= budget.bytes {
                break;
            }
            loop {
                let rows_left = budget.rows - progress.rows_examined;
                let bytes_left = budget.bytes - progress.bytes_examined;
                let step = self.admit_one_capacity_manifest(
                    admission_position.as_deref(),
                    rows_left,
                    bytes_left,
                    custody_sample,
                )?;
                let (rows, bytes) = match &step {
                    BlobCapacityAdmissionStep::Admitted {
                        rows_examined,
                        bytes_examined,
                        ..
                    }
                    | BlobCapacityAdmissionStep::Continue {
                        rows_examined,
                        bytes_examined,
                        ..
                    }
                    | BlobCapacityAdmissionStep::Exhausted {
                        rows_examined,
                        bytes_examined,
                    }
                    | BlobCapacityAdmissionStep::Blocked {
                        rows_examined,
                        bytes_examined,
                    } => (*rows_examined, *bytes_examined),
                };
                progress.rows_examined = progress
                    .rows_examined
                    .checked_add(rows)
                    .ok_or(StoreError::ItemCountAccountingOverflow)?;
                progress.bytes_examined = progress
                    .bytes_examined
                    .checked_add(bytes)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?;
                match step {
                    BlobCapacityAdmissionStep::Admitted { next_position, .. } => {
                        admission_position = Some(next_position);
                        physical_position = None;
                        progress.manifests_admitted = progress
                            .manifests_admitted
                            .checked_add(1)
                            .ok_or(StoreError::ItemCountAccountingOverflow)?;
                        std::thread::yield_now();
                        break;
                    }
                    BlobCapacityAdmissionStep::Continue { next_position, .. } => {
                        admission_position = Some(next_position);
                        if progress.rows_examined >= budget.rows
                            || progress.bytes_examined >= budget.bytes
                        {
                            return Ok(progress);
                        }
                        std::thread::yield_now();
                    }
                    BlobCapacityAdmissionStep::Exhausted { .. }
                    | BlobCapacityAdmissionStep::Blocked { .. } => return Ok(progress),
                }
            }
        }
        Ok(progress)
    }

    fn run_blob_physical_deletion_turn(
        &self,
        cursor: lifecycle::BlobMaintenanceCursor,
        budget: BlobMaintenanceBudget,
    ) -> Result<BlobMaintenanceProgress, StoreError> {
        let read = self.database.begin_read()?;
        if lifecycle::load_maintenance_cursor_read(&read)? != cursor {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob maintenance cursor changed during deletion discovery",
            )));
        }
        let selection = deletion::select_physical_work_read(
            &read,
            cursor.position.as_deref(),
            budget.rows,
            budget.bytes,
        )?;
        drop(read);

        let work = match selection {
            deletion::BlobDeletionSelection::Work(work) => *work,
            deletion::BlobDeletionSelection::Continue {
                position,
                rows_examined,
                bytes_examined,
            } => {
                let write = self.database.begin_write()?;
                enforce_live_write(&write)?;
                lifecycle::require_maintenance_accounting(&write)?;
                if lifecycle::load_maintenance_cursor(&write)? != cursor {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob maintenance cursor changed after bounded deletion discovery",
                    )));
                }
                deletion::advance_blob_deletion_maintenance_turn(&write)?;
                lifecycle::advance_maintenance_cursor(&write, cursor.class, position.as_deref())?;
                write.commit()?;
                return Ok(BlobMaintenanceProgress {
                    class: cursor.class,
                    rows_examined,
                    files_examined: 0,
                    bytes_examined,
                    candidates: Vec::new(),
                    class_has_more_work: true,
                    awaiting_later_handler: false,
                });
            }
            deletion::BlobDeletionSelection::Complete {
                rows_examined,
                bytes_examined,
            } => {
                let write = self.database.begin_write()?;
                enforce_live_write(&write)?;
                lifecycle::require_maintenance_accounting(&write)?;
                if lifecycle::load_maintenance_cursor(&write)? != cursor {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob maintenance cursor changed after deletion discovery",
                    )));
                }
                deletion::advance_blob_deletion_maintenance_turn(&write)?;
                lifecycle::advance_maintenance_cursor(&write, cursor.class, None)?;
                write.commit()?;
                return Ok(BlobMaintenanceProgress {
                    class: cursor.class,
                    rows_examined,
                    files_examined: 0,
                    bytes_examined,
                    candidates: Vec::new(),
                    class_has_more_work: false,
                    awaiting_later_handler: false,
                });
            }
        };

        let _depot_guard = match self.blob_depot_lock.try_write() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                return Ok(BlobMaintenanceProgress {
                    class: cursor.class,
                    rows_examined: work.rows_examined,
                    files_examined: 0,
                    bytes_examined: work.bytes_examined,
                    candidates: Vec::new(),
                    class_has_more_work: true,
                    awaiting_later_handler: true,
                });
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(blob_error(BlobStoreError::DepotIntegrity(
                    "depot lock is poisoned",
                )));
            }
        };
        self.require_live()?;

        // Short durable revalidation/turn transaction. It is released before
        // the descriptor-relative filesystem unit begins.
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        lifecycle::require_maintenance_accounting(&write)?;
        if lifecycle::load_maintenance_cursor(&write)? != cursor {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob maintenance cursor changed before deletion work",
            )));
        }
        deletion::revalidate_physical_work_write(&write, &work)?;
        let turn = deletion::advance_blob_deletion_maintenance_turn(&write)?;
        write.commit()?;

        let filesystem = match &work.kind {
            deletion::BlobDeletionWorkKind::Chunk(chunk)
            | deletion::BlobDeletionWorkKind::ReconcileUnmarkedChunk(chunk) => {
                depot::delete_manifest_chunk(
                    &self.path,
                    self.backing_identity,
                    self.blob_depot_owner_token,
                    &work.manifest,
                    chunk,
                )
                .map(|bytes| (1u64, bytes))
            }
            deletion::BlobDeletionWorkKind::AdvanceDirectoryPhase => Ok((0, 0)),
            deletion::BlobDeletionWorkKind::RemoveDirectoryAndFinalize => {
                depot::delete_manifest_variant_directory(
                    &self.path,
                    self.backing_identity,
                    self.blob_depot_owner_token,
                    &work.manifest,
                )
                .map(|()| (1, 0))
            }
        };
        let (files_examined, physical_bytes) = match filesystem {
            Ok(progress) => progress,
            Err(depot::ManifestDeletionError {
                retry: Some(category),
                files_examined,
                bytes_examined: physical_bytes,
                ..
            }) => {
                let write = self.database.begin_write()?;
                enforce_live_write(&write)?;
                deletion::record_physical_failure_write(&write, &work, turn, category)?;
                lifecycle::advance_maintenance_cursor(
                    &write,
                    cursor.class,
                    Some(work.position.as_slice()),
                )?;
                write.commit()?;
                return Ok(BlobMaintenanceProgress {
                    class: cursor.class,
                    rows_examined: work.rows_examined,
                    files_examined,
                    bytes_examined: work
                        .bytes_examined
                        .checked_add(physical_bytes)
                        .ok_or(StoreError::PayloadByteAccountingOverflow)?,
                    candidates: Vec::new(),
                    class_has_more_work: true,
                    awaiting_later_handler: false,
                });
            }
            Err(error) => return Err(*error.error),
        };

        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        match work.kind {
            deletion::BlobDeletionWorkKind::Chunk(_) => {
                deletion::mark_chunk_deleted_write(&write, &work)?;
                lifecycle::advance_maintenance_cursor(
                    &write,
                    cursor.class,
                    Some(work.position.as_slice()),
                )?;
            }
            deletion::BlobDeletionWorkKind::ReconcileUnmarkedChunk(_) => {
                deletion::mark_unmarked_reconciled_write(&write, &work)?;
                lifecycle::advance_maintenance_cursor(
                    &write,
                    cursor.class,
                    Some(work.position.as_slice()),
                )?;
            }
            deletion::BlobDeletionWorkKind::AdvanceDirectoryPhase => {
                deletion::advance_directory_phase_write(&write, &work)?;
                lifecycle::advance_maintenance_cursor(&write, cursor.class, None)?;
            }
            deletion::BlobDeletionWorkKind::RemoveDirectoryAndFinalize => {
                deletion::finalize_manifest_write(&write, &work)?;
                lifecycle::advance_maintenance_cursor(
                    &write,
                    cursor.class,
                    Some(work.position.as_slice()),
                )?;
                deletion::manifest_finalization_mutation_boundary()?;
            }
        }
        write.commit()?;
        Ok(BlobMaintenanceProgress {
            class: cursor.class,
            rows_examined: work.rows_examined,
            files_examined,
            bytes_examined: work
                .bytes_examined
                .checked_add(physical_bytes)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?,
            candidates: Vec::new(),
            class_has_more_work: true,
            awaiting_later_handler: false,
        })
    }

    /// Runs one internal, durable, independently bounded maintenance selection
    /// turn.
    #[doc(hidden)]
    pub fn run_blob_maintenance_turn(
        &self,
        budget: BlobMaintenanceBudget,
    ) -> Result<BlobMaintenanceProgress, StoreError> {
        self.run_blob_maintenance_turn_with_sample(budget, None)
    }

    /// Runs one bounded maintenance turn while advancing conservative
    /// monotonic deletion-age continuity from the runtime's mission clock.
    #[doc(hidden)]
    pub fn run_blob_maintenance_turn_with_sample(
        &self,
        budget: BlobMaintenanceBudget,
        custody_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<BlobMaintenanceProgress, StoreError> {
        self.require_live()?;
        if budget.rows == 0 || budget.files == 0 || budget.bytes == 0 {
            return Err(blob_error(BlobStoreError::InvalidMaintenanceBudget));
        }
        let read = self.database.begin_read()?;
        let discovered_cursor = lifecycle::load_maintenance_cursor_read(&read)?;
        let has_uploads = !read.open_table(BLOB_UPLOADS)?.is_empty()?;
        drop(read);
        if let Some(sample) = custody_sample {
            let write = self.database.begin_write()?;
            enforce_live_write(&write)?;
            custody::observe_continuity_write(&write, sample)?;
            let age_progress = deletion::checkpoint_blob_deletion_ages_write(
                &write,
                sample,
                budget.rows,
                budget.bytes,
            )?;
            write.commit()?;
            if age_progress.rows_examined != 0 || age_progress.has_more {
                return Ok(BlobMaintenanceProgress {
                    class: discovered_cursor.class,
                    rows_examined: age_progress.rows_examined,
                    files_examined: 0,
                    bytes_examined: age_progress.bytes_examined,
                    candidates: Vec::new(),
                    class_has_more_work: age_progress.has_more,
                    awaiting_later_handler: false,
                });
            }
        }
        if matches!(
            discovered_cursor.class,
            BlobMaintenanceClass::UnreferencedLocalImportStaging
                | BlobMaintenanceClass::UnreferencedCompletedVariants
        ) {
            return self.run_blob_manifest_admission_turn(
                discovered_cursor,
                budget,
                custody_sample,
            );
        }
        if discovered_cursor.class == BlobMaintenanceClass::ManifestBackedPhysicalDeletion {
            return self.run_blob_physical_deletion_turn(discovered_cursor, budget);
        }
        let upload_pack_root = if discovered_cursor.class
            == BlobMaintenanceClass::ExpiredRetirementRecords
            && has_uploads
        {
            Some(pack::PinnedBlobPackRoot::open(self)?)
        } else {
            None
        };
        // Upload cleanup and writer admission share depot -> redb lock order.
        let _depot_guard = if upload_pack_root.is_some() {
            Some(self.blob_depot_lock.write().map_err(|_| {
                blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned"))
            })?)
        } else {
            None
        };
        let mut write = self.database.begin_write()?;
        if upload_pack_root.is_some() {
            write.set_durability(Durability::Immediate)?;
        }
        enforce_live_write(&write)?;
        lifecycle::require_maintenance_accounting(&write)?;
        let cursor = lifecycle::load_maintenance_cursor(&write)?;
        let generation_sync = plan_blob_policy_generation_sync_write(&write)?;
        if generation_sync.needed() {
            let (mut charge, cursor_fits) =
                begin_policy_maintenance_charge(&write, budget, cursor.class)?;
            if !cursor_fits
                || !charge_blob_policy_generation_sync_write(&write, generation_sync, &mut charge)?
            {
                return Ok(BlobMaintenanceProgress {
                    class: cursor.class,
                    rows_examined: charge.rows,
                    files_examined: 0,
                    bytes_examined: charge.bytes,
                    candidates: Vec::new(),
                    class_has_more_work: true,
                    awaiting_later_handler: false,
                });
            }
            apply_blob_policy_generation_sync_write(&write, generation_sync)?;
            lifecycle::advance_maintenance_cursor(
                &write,
                cursor.class,
                cursor.position.as_deref(),
            )?;
            let progress = BlobMaintenanceProgress {
                class: cursor.class,
                rows_examined: charge.rows,
                files_examined: 0,
                bytes_examined: charge.bytes,
                candidates: Vec::new(),
                class_has_more_work: true,
                awaiting_later_handler: false,
            };
            write.commit()?;
            return Ok(progress);
        }
        let effective_custody_sample = custody_sample
            .or(custody::lower_bound_continuity_write(&write)?.map(|continuity| continuity.sample));
        if cursor.class == BlobMaintenanceClass::ExpiredPublicationsAndPendingSources
            && let Some((rows_examined, bytes_examined, applied)) =
                apply_one_blob_policy_reanchor_write(
                    &write,
                    self.blob_lifecycle_limits,
                    self.mission_authority,
                    self.blob_depot_owner_binding,
                    budget,
                    effective_custody_sample,
                    cursor.class,
                )?
        {
            if !applied {
                return Ok(BlobMaintenanceProgress {
                    class: cursor.class,
                    rows_examined,
                    files_examined: 0,
                    bytes_examined,
                    candidates: Vec::new(),
                    class_has_more_work: true,
                    awaiting_later_handler: false,
                });
            }
            lifecycle::advance_maintenance_cursor(
                &write,
                cursor.class,
                cursor.position.as_deref(),
            )?;
            write.commit()?;
            return Ok(BlobMaintenanceProgress {
                class: cursor.class,
                rows_examined,
                files_examined: 0,
                bytes_examined,
                candidates: Vec::new(),
                class_has_more_work: true,
                awaiting_later_handler: false,
            });
        }
        if cursor.class == BlobMaintenanceClass::ExpiredPublicationsAndPendingSources
            && !pressure::pressure_ready_write(&write)?
        {
            lifecycle::advance_maintenance_cursor(
                &write,
                cursor.class,
                cursor.position.as_deref(),
            )?;
            write.commit()?;
            return Ok(BlobMaintenanceProgress {
                class: cursor.class,
                rows_examined: 0,
                files_examined: 0,
                bytes_examined: 0,
                candidates: Vec::new(),
                class_has_more_work: true,
                awaiting_later_handler: false,
            });
        }
        if cursor.class == BlobMaintenanceClass::ExpiredPublicationsAndPendingSources
            && let Some((rows_examined, bytes_examined, applied)) = apply_one_blob_ttl_expiry_write(
                &write,
                self.blob_lifecycle_limits,
                self.mission_authority,
                self.blob_depot_owner_binding,
                budget,
                cursor.class,
            )?
        {
            if !applied {
                return Ok(BlobMaintenanceProgress {
                    class: cursor.class,
                    rows_examined,
                    files_examined: 0,
                    bytes_examined,
                    candidates: Vec::new(),
                    class_has_more_work: true,
                    awaiting_later_handler: false,
                });
            }
            lifecycle::advance_maintenance_cursor(
                &write,
                cursor.class,
                cursor.position.as_deref(),
            )?;
            write.commit()?;
            return Ok(BlobMaintenanceProgress {
                class: cursor.class,
                rows_examined,
                files_examined: 0,
                bytes_examined,
                candidates: Vec::new(),
                class_has_more_work: true,
                awaiting_later_handler: false,
            });
        }
        if cursor.class == BlobMaintenanceClass::ExpiredRetirementRecords
            && let Some(root) = upload_pack_root.as_ref()
            && let Some((progress, completed)) = self.maintain_terminal_upload_write(
                &write,
                &cursor,
                budget,
                effective_custody_sample,
                root,
            )?
        {
            write.commit()?;
            if let Some(identity) = completed {
                pack::finish_upload_pack_cleanup(root, &identity)
                    .map_err(upload::upload_pack_store_error)?;
            }
            return Ok(progress);
        }
        if cursor.class == BlobMaintenanceClass::ExpiredRetirementRecords
            && let Some(sample) = effective_custody_sample
            && let Some(progress) =
                expire_one_retirement_record_write(&write, &cursor, budget, sample)?
        {
            write.commit()?;
            return Ok(progress);
        }
        let mut page_charge = MaintenanceCharge::new(budget, 0, 0);
        if !lifecycle::charge_maintenance_cursor_write(&write, cursor.class, &mut page_charge)? {
            return Ok(BlobMaintenanceProgress {
                class: cursor.class,
                rows_examined: page_charge.rows,
                files_examined: 0,
                bytes_examined: page_charge.bytes,
                candidates: Vec::new(),
                class_has_more_work: true,
                awaiting_later_handler: false,
            });
        }
        let page = match cursor.class {
            BlobMaintenanceClass::ExpiredPublicationsAndPendingSources => {
                // Policy retirement is one bounded atomic source unit. Do not
                // pre-read later source rows and consume the budget needed to
                // retire the selected maximum-fanout publication.
                bounded_composite_maintenance_page_with_source_limit_and_charge(
                    &write,
                    BLOB_PUBLICATIONS,
                    MaintenanceRowKind::Publication,
                    BLOB_PENDING_SOURCES,
                    MaintenanceRowKind::Pending,
                    cursor.position.as_deref(),
                    1,
                    page_charge,
                )?
            }
            BlobMaintenanceClass::InvalidPendingWork => {
                bounded_composite_maintenance_page_with_charge(
                    &write,
                    BLOB_PENDING_SOURCES,
                    MaintenanceRowKind::Pending,
                    BLOB_CARRIER_PREFIXES,
                    MaintenanceRowKind::Carrier,
                    cursor.position.as_deref(),
                    page_charge,
                )?
            }
            BlobMaintenanceClass::UnreferencedLocalImportStaging
            | BlobMaintenanceClass::UnreferencedCompletedVariants => {
                unreachable!("import maintenance classes use exact manifest admission")
            }
            BlobMaintenanceClass::ExpiredRetirementRecords => {
                bounded_single_maintenance_page_with_charge(
                    &write,
                    BLOB_OPERATIONS,
                    MaintenanceRowKind::Operation,
                    cursor.position.as_deref(),
                    page_charge,
                )?
            }
            BlobMaintenanceClass::ManifestBackedPhysicalDeletion => {
                unreachable!("physical deletion uses descriptor-relative bounded work")
            }
        };

        let mut candidates = Vec::new();
        let mut retired_position = None;
        let mut retirement_charge = None;
        let mut retirement_blocked = None;
        for row in &page.rows {
            match cursor.class {
                BlobMaintenanceClass::ExpiredPublicationsAndPendingSources => match row.position[0]
                {
                    MAINTENANCE_PRIMARY_SOURCE_TAG => match &row.evidence {
                        MaintenanceEvidence::RetiredPublication => {}
                        MaintenanceEvidence::Publication(evidence) => {
                            validate_maintenance_publication(
                                &row.key,
                                &row.value,
                                evidence,
                                self.blob_depot_owner_binding,
                            )?;
                            let publication = decode_blob_metadata(&row.value)?;
                            if !blob_header_is_current_write(&write, &publication.header)? {
                                let transfer =
                                    parse_blob_transfer_id("Blob retirement candidate", &row.key)?;
                                let mut charge = MaintenanceCharge {
                                    budget,
                                    rows: page.rows_examined,
                                    bytes: page.bytes,
                                    identities: page.identities.clone(),
                                };
                                if !lifecycle::charge_maintenance_cursor_write(
                                    &write,
                                    cursor.class,
                                    &mut charge,
                                )? {
                                    retirement_blocked = Some((charge.rows, charge.bytes));
                                    break;
                                }
                                let Some(retirement_plan) =
                                    invalidated_blob_publication_retirement_plan_write(
                                        &write,
                                        self.blob_lifecycle_limits,
                                        transfer,
                                        effective_custody_sample,
                                        &mut charge,
                                    )?
                                else {
                                    retirement_blocked = Some((charge.rows, charge.bytes));
                                    break;
                                };
                                apply_blob_publication_retirement_plan_write(
                                    &write,
                                    self.blob_lifecycle_limits,
                                    retirement_plan,
                                    PublicationPressureApply::RefreshVariant,
                                )?;
                                retired_position = Some(row.position.clone());
                                retirement_charge = Some((charge.rows, charge.bytes));
                                break;
                            }
                        }
                        _ => {
                            return Err(blob_error(BlobStoreError::SchemaInvariant(
                                "Blob publication maintenance row has wrong evidence",
                            )));
                        }
                    },
                    MAINTENANCE_SECONDARY_SOURCE_TAG => {
                        let MaintenanceEvidence::Pending(evidence) = &row.evidence else {
                            return Err(blob_error(BlobStoreError::SchemaInvariant(
                                "Blob pending maintenance row has wrong evidence",
                            )));
                        };
                        validate_maintenance_pending_source(
                            &row.key,
                            &row.value,
                            evidence,
                            self.blob_depot_owner_binding,
                        )?;
                    }
                    _ => unreachable!("bounded composite page emits known tags"),
                },
                BlobMaintenanceClass::InvalidPendingWork => match row.position[0] {
                    MAINTENANCE_PRIMARY_SOURCE_TAG => {
                        let MaintenanceEvidence::Pending(evidence) = &row.evidence else {
                            return Err(blob_error(BlobStoreError::SchemaInvariant(
                                "Blob pending maintenance row has wrong evidence",
                            )));
                        };
                        validate_maintenance_pending_source(
                            &row.key,
                            &row.value,
                            evidence,
                            self.blob_depot_owner_binding,
                        )?;
                    }
                    MAINTENANCE_SECONDARY_SOURCE_TAG => {
                        let MaintenanceEvidence::Carrier(evidence) = &row.evidence else {
                            return Err(blob_error(BlobStoreError::SchemaInvariant(
                                "Blob carrier maintenance row has wrong evidence",
                            )));
                        };
                        validate_maintenance_carrier_prefix(
                            &row.key,
                            &row.value,
                            evidence,
                            self.blob_depot_owner_binding,
                        )?;
                    }
                    _ => unreachable!("bounded composite page emits known tags"),
                },
                BlobMaintenanceClass::UnreferencedLocalImportStaging
                | BlobMaintenanceClass::UnreferencedCompletedVariants => {
                    let MaintenanceEvidence::Import(evidence) = &row.evidence else {
                        return Err(blob_error(BlobStoreError::SchemaInvariant(
                            "Blob import maintenance row has wrong evidence",
                        )));
                    };
                    let import = maintenance_physical_projection(&row.key, &row.value)?;
                    lifecycle::validate_maintenance_lineage_evidence(
                        import.physical_lineage,
                        self.blob_depot_owner_binding,
                        &evidence.lineage,
                    )?;
                    if let Some(reference) = evidence.reference.as_ref() {
                        if reference.key.len() != 65
                            || !reference.key.starts_with(import.variant_id.as_bytes())
                            || !reference.value.is_empty()
                        {
                            return Err(blob_error(BlobStoreError::SchemaInvariant(
                                "Blob variant reference is not canonical",
                            )));
                        }
                        lifecycle::VariantReferenceOwner::decode(&reference.key[32..33])
                            .map_err(StoreError::Blob)?;
                    } else {
                        match (cursor.class, import.finalized) {
                            (BlobMaintenanceClass::UnreferencedLocalImportStaging, false) => {
                                candidates.push(BlobMaintenanceCandidate::UnreferencedLocalImport {
                                    staging_variant: import.variant_id,
                                })
                            }
                            (BlobMaintenanceClass::UnreferencedCompletedVariants, true) => {
                                candidates.push(
                                    BlobMaintenanceCandidate::UnreferencedCompletedVariant {
                                        variant: import.variant_id,
                                    },
                                )
                            }
                            _ => {}
                        }
                    }
                }
                BlobMaintenanceClass::ExpiredRetirementRecords => match &row.evidence {
                    MaintenanceEvidence::Operation { publication } => {
                        validate_maintenance_operation(&row.key, &row.value, publication)?;
                    }
                    MaintenanceEvidence::RetiredOperation => {}
                    _ => {
                        return Err(blob_error(BlobStoreError::SchemaInvariant(
                            "Blob operation maintenance row has wrong evidence",
                        )));
                    }
                },
                BlobMaintenanceClass::ManifestBackedPhysicalDeletion => {}
            }
        }

        let awaiting_later_handler = !candidates.is_empty();
        if let Some((rows_examined, bytes_examined)) = retirement_blocked {
            return Ok(BlobMaintenanceProgress {
                class: cursor.class,
                rows_examined,
                files_examined: 0,
                bytes_examined,
                candidates,
                class_has_more_work: true,
                awaiting_later_handler: false,
            });
        }
        let next_position = if let Some(position) = retired_position.as_deref() {
            Some(position)
        } else if awaiting_later_handler {
            cursor.position.as_deref()
        } else if let Some(last) = page.rows.last() {
            Some(last.position.as_slice())
        } else if page.complete {
            None
        } else {
            cursor.position.as_deref()
        };
        let cursor_charge = if retirement_charge.is_none() {
            let mut charge = MaintenanceCharge {
                budget,
                rows: page.rows_examined,
                bytes: page.bytes,
                identities: page.identities.clone(),
            };
            if !lifecycle::charge_maintenance_cursor_write(&write, cursor.class, &mut charge)? {
                return Ok(BlobMaintenanceProgress {
                    class: cursor.class,
                    rows_examined: charge.rows,
                    files_examined: 0,
                    bytes_examined: charge.bytes,
                    candidates,
                    class_has_more_work: true,
                    awaiting_later_handler: false,
                });
            }
            Some((charge.rows, charge.bytes))
        } else {
            None
        };
        lifecycle::advance_maintenance_cursor(&write, cursor.class, next_position)?;
        let (rows_examined, bytes_examined) = retirement_charge
            .or(cursor_charge)
            .expect("cursor charge is present");
        let progress = BlobMaintenanceProgress {
            class: cursor.class,
            rows_examined,
            files_examined: 0,
            bytes_examined,
            candidates,
            class_has_more_work: !page.complete
                || awaiting_later_handler
                || retired_position.is_some(),
            awaiting_later_handler,
        };
        write.commit()?;
        Ok(progress)
    }
}

fn validate_blob_reservation(
    reservation: &BlobReservation,
    prepared: &PreparedBlobPublication,
) -> Result<(), StoreError> {
    let header = &prepared.header;
    if header.stamp.dot.publisher != reservation.publisher
        || header.stamp.dot.counter != reservation.counter
        || header.topic != reservation.topic
        || header.scope != reservation.scope
        || header.stamp.context != reservation.context
        || header.ttl_ms != reservation.ttl_ms
    {
        return Err(blob_error(BlobStoreError::InvalidPublication(
            "sealed Blob does not match its durable reservation",
        )));
    }
    Ok(())
}

fn validate_blob_publication_intent(
    intent: &BlobPublicationIntent,
    prepared: &PreparedBlobPublication,
) -> Result<(), StoreError> {
    if prepared.header.stamp.dot.publisher != intent.publisher
        || prepared.header.topic != intent.topic
        || prepared.header.scope != intent.scope
        || prepared.header.priority != intent.priority
        || prepared.blob_id != intent.blob_id
        || prepared.header.ttl_ms != intent.ttl_ms
    {
        return Err(blob_error(BlobStoreError::OperationConflict));
    }
    Ok(())
}

fn enforce_blob_policy_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    expected: &ControlPolicySnapshot,
    header: &EnvelopeHeader,
) -> Result<(), StoreError> {
    require_control_policy_write(write, authority, expected)?;
    let publisher = header.stamp.dot.publisher;
    if control_principal_revoked_write(write, publisher)? {
        return Err(blob_error(BlobStoreError::PublisherRevoked(publisher)));
    }
    let current_epoch = write
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(epoch, _)| epoch);
    if header.key_epoch < current_epoch {
        return Err(blob_error(BlobStoreError::KeyEpochStale {
            current: current_epoch,
            received: header.key_epoch,
        }));
    }
    if header.key_epoch > current_epoch {
        return Err(blob_error(BlobStoreError::KeyEpochNotActive {
            current: current_epoch,
            received: header.key_epoch,
        }));
    }
    Ok(())
}

fn enforce_blob_policy_read(
    read: &redb::ReadTransaction,
    authority: NodeId,
    expected: &ControlPolicySnapshot,
    header: &EnvelopeHeader,
) -> Result<(), StoreError> {
    require_control_policy_read(read, authority, expected)?;
    let publisher = header.stamp.dot.publisher;
    if control_principal_revoked_read(read, publisher)? {
        return Err(blob_error(BlobStoreError::PublisherRevoked(publisher)));
    }
    let current_epoch = read
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(epoch, _)| epoch);
    if header.key_epoch < current_epoch {
        return Err(blob_error(BlobStoreError::KeyEpochStale {
            current: current_epoch,
            received: header.key_epoch,
        }));
    }
    if header.key_epoch > current_epoch {
        return Err(blob_error(BlobStoreError::KeyEpochNotActive {
            current: current_epoch,
            received: header.key_epoch,
        }));
    }
    Ok(())
}

fn blob_header_is_current_write(
    write: &redb::WriteTransaction,
    header: &EnvelopeHeader,
) -> Result<bool, StoreError> {
    let current_epoch = write
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(epoch, _)| epoch);
    if header.key_epoch > current_epoch {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "live Blob publication has a future scope epoch",
        )));
    }
    if control_principal_revoked_write(write, header.stamp.dot.publisher)? {
        return Ok(false);
    }
    Ok(header.key_epoch == current_epoch)
}

/// Incrementally preflights the complete unique-row work unit for one
/// policy-invalidation retirement. Rows already captured by the bounded
/// publication page are supplied in `charge`; each additional logical row is
/// admitted before it is validated. Returning `None` leaves the transaction
/// uncommitted and reports every row admitted up to the caller's budget.
struct BlobOperationRetirementPlan {
    key: Vec<u8>,
    key_digest: [u8; 32],
    live: Vec<u8>,
    intent_digest: [u8; 32],
}

struct BlobPublicationRetirementPlan {
    transfer: BlobTransferId,
    live_record: Vec<u8>,
    variant_id: BlobVariantId,
    semantic_id: BlobSemanticId,
    source_len: u64,
    marker: u64,
    reason: lifecycle::RetirementReason,
    age: lifecycle::RetirementAge,
    deadline: Option<aster_mesh::CustodySample>,
    operation_bytes_removed: u64,
    operation_bytes_added: u64,
    operations: Vec<BlobOperationRetirementPlan>,
    deliveries: crate::blob_subscription::BlobDeliveryRetirementPlan,
}

/// Typed proof that the complete pressure authority for one variant was
/// bounded, charged, and found internally consistent in this transaction.
///
/// Passing this proof to the central publication-retirement planner transfers
/// ownership of the pressure rows already charged by the bounded snapshot;
/// callers cannot bypass pressure preflight with an unstructured boolean.
struct PressureVariantSnapshot {
    variant_id: BlobVariantId,
    references: Vec<(lifecycle::VariantReferenceOwner, BlobTransferId)>,
}

/// Complete, already-charged logical removal unit for one pending pressure
/// root. The pressure snapshot owns the pending/ref/prefix/root/index rows;
/// this plan owns only the distinct TTL and shared accounting rows.
struct PendingRemovalPlan {
    pressure: PressureVariantSnapshot,
    authority: PendingRemovalAuthorityPlan,
}

struct WholeVariantPendingRemovalPlan {
    transfer: BlobTransferId,
    authority: PendingRemovalAuthorityPlan,
}

/// Exact pending/source-prefix authority admitted before one bounded removal.
///
/// Pressure progress may legitimately observe a durable chunk and skip its
/// still-retained carrier prefix after a crash between depot and redb cleanup.
/// Removal nevertheless deletes that prefix, so this plan independently
/// captures and charges every present prefix that apply can touch.
struct PendingRemovalAuthorityPlan {
    source: BlobTransferId,
    encoded_pending: Vec<u8>,
    pending: PendingBlobSourceRecord,
    prefixes: Vec<([u8; BLOB_CARRIER_PREFIX_KEY_BYTES], Vec<u8>)>,
    staging_before: BlobNetworkStagingUsage,
    removed_rows: u64,
    removed_bytes: u64,
}

/// One admitted whole-variant mutation. The shared pressure snapshot and
/// deletion plan are owned once; child plans contain only their distinct
/// publication or pending authority.
struct WholeVariantRetirementPlan {
    pressure: PressureVariantSnapshot,
    publications: Vec<(BlobTransferId, BlobPublicationRetirementPlan)>,
    pending: Vec<WholeVariantPendingRemovalPlan>,
    deletion: Option<deletion::BlobDeletionAdmissionPlan>,
    publication_bytes: u64,
    staging_rows: u64,
    staging_bytes: u64,
}

impl PressureVariantSnapshot {
    fn contains(&self, owner: lifecycle::VariantReferenceOwner, transfer: BlobTransferId) -> bool {
        self.references.contains(&(owner, transfer))
    }
}

enum PublicationPressurePreflight<'a> {
    Required,
    Snapshot(&'a PressureVariantSnapshot),
}

fn plan_pressure_variant_snapshot_write(
    write: &redb::WriteTransaction,
    variant_id: BlobVariantId,
    root_limit: u64,
    charge: &mut MaintenanceCharge,
) -> Result<Option<PressureVariantSnapshot>, StoreError> {
    let Some(references) =
        pressure::bounded_variant_references_write(write, variant_id, root_limit, charge)?
    else {
        return Ok(None);
    };
    if !pressure::require_variant_with_references_bounded_write(
        write,
        variant_id,
        &references,
        charge,
    )? {
        return Ok(None);
    }
    Ok(Some(PressureVariantSnapshot {
        variant_id,
        references,
    }))
}

fn plan_pending_pressure_removal_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    transfer: BlobTransferId,
    demand: pressure::BlobCapacityRecoveryDemand,
    root_limit: u64,
    charge: &mut MaintenanceCharge,
) -> Result<Option<PendingRemovalPlan>, StoreError> {
    let encoded = write
        .open_table(BLOB_PENDING_SOURCES)?
        .get(transfer.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob pressure pending candidate disappeared",
            ))
        })?;
    let pending = decode_pending_blob_source(&encoded)?;
    if pending.metadata.transfer_id != transfer
        || pending.metadata.header.priority >= demand.incoming_priority()
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob pressure pending candidate changed after ordered selection",
        )));
    }
    let Some(pressure) = plan_pressure_variant_snapshot_write(
        write,
        pending.metadata.variant_id,
        root_limit,
        charge,
    )?
    else {
        return Ok(None);
    };
    if !pressure.contains(lifecycle::VariantReferenceOwner::PendingSource, transfer) {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob pressure pending candidate lacks its variant reference",
        )));
    }

    let Some(authority) =
        plan_pending_removal_authority_write(write, authority, transfer, &pending, charge)?
    else {
        return Ok(None);
    };
    if !lifecycle::charge_policy_ttl_deadline_write(
        transfer,
        lifecycle::TtlDeadlineKind::PendingSource,
        Some(pending.metadata.lifetime),
        None,
        charge,
    )? || !lifecycle::charge_variant_reference_counter(charge)?
    {
        return Ok(None);
    }
    Ok(Some(PendingRemovalPlan {
        pressure,
        authority,
    }))
}

// One bounded retirement unit carries independent durable authority, budget,
// and operation-cap inputs that must remain explicit at every caller.
#[allow(clippy::too_many_arguments)]
fn plan_blob_publication_retirement_write(
    write: &redb::WriteTransaction,
    limits: BlobLifecycleLimits,
    transfer: BlobTransferId,
    reason: lifecycle::RetirementReason,
    pressure_preflight: PublicationPressurePreflight<'_>,
    custody_sample: Option<aster_mesh::CustodySample>,
    charge: &mut MaintenanceCharge,
    remaining_operations: &mut u64,
) -> Result<Option<BlobPublicationRetirementPlan>, StoreError> {
    fn charged_metadata(
        write: &redb::WriteTransaction,
        field: &'static str,
        charge: &mut MaintenanceCharge,
    ) -> Result<Option<u64>, StoreError> {
        if !charge.charge_row(
            MaintenanceRowIdentity::new("aster.metadata.v1", field.as_bytes()),
            std::mem::size_of::<u64>(),
        )? {
            return Ok(None);
        }
        write
            .open_table(METADATA)?
            .get(field)?
            .map(|value| value.value())
            .ok_or(StoreError::MissingAccountingMetadata { field })
            .map(Some)
    }

    let live_record = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob retirement candidate publication disappeared",
            ))
        })?;
    if lifecycle::publication_record_is_retired(&live_record).map_err(blob_error)? {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retirement charge points to an already-retired publication",
        )));
    }
    let publication = decode_blob_metadata(&live_record)?;
    if publication.transfer_id != transfer {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retirement charge differs from its publication key",
        )));
    }
    let pressure_precharged = match pressure_preflight {
        PublicationPressurePreflight::Required => false,
        PublicationPressurePreflight::Snapshot(snapshot) => {
            if snapshot.variant_id != publication.variant_id
                || !snapshot.contains(lifecycle::VariantReferenceOwner::Publication, transfer)
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob retirement pressure snapshot names another root",
                )));
            }
            true
        }
    };
    if !lifecycle::charge_policy_ttl_deadline_write(
        transfer,
        lifecycle::TtlDeadlineKind::LivePublication,
        Some(publication.lifetime),
        None,
        charge,
    )? || !lifecycle::charge_variant_reference_counter(charge)?
        || (!pressure_precharged
            && !pressure::preflight_policy_root_mutation_write(
                write,
                publication.variant_id,
                lifecycle::VariantReferenceOwner::Publication,
                transfer,
                policy_root_limit(limits)?,
                false,
                charge,
            )?)
    {
        return Ok(None);
    }
    match reason {
        lifecycle::RetirementReason::Invalidated
            if blob_header_is_current_write(write, &publication.header)? =>
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob retirement charge no longer names an invalidated publication",
            )));
        }
        lifecycle::RetirementReason::Invalidated | lifecycle::RetirementReason::Evicted => {}
        lifecycle::RetirementReason::Expired => {
            let continuity = custody::lower_bound_continuity_write(write)?;
            if !matches!(
                evaluate_blob_lifetime(publication.lifetime, continuity, custody_sample)?,
                BlobLifetimeEvaluation::FiniteExpired { .. }
            ) {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob expiry retirement candidate is not provably expired",
                )));
            }
        }
    }
    let source_bytes = write.open_table(BLOB_BYTES)?;
    let source = source_bytes
        .get(transfer.as_bytes().as_slice())?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob retirement candidate is missing source bytes",
            ))
        })?;
    if !charge.charge_row(
        MaintenanceRowIdentity::new("aster.semantic-blob-bytes.v1", transfer.as_bytes()),
        source.value().len(),
    )? {
        return Ok(None);
    }
    let source_len = u64::try_from(source.value().len())
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let marker = write
        .open_table(BLOB_ACCEPTANCE_MARKERS)?
        .get(transfer.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob retirement candidate is missing its acceptance marker",
            ))
        })?;
    if !charge.charge_row(
        MaintenanceRowIdentity::new(
            "aster.semantic-blob-acceptance-order.v1",
            marker.to_be_bytes(),
        ),
        std::mem::size_of::<[u8; 32]>(),
    )? {
        return Ok(None);
    }
    let acceptance_order = write.open_table(crate::blob_subscription::BLOB_ACCEPTANCE_ORDER)?;
    let ordered_transfer = acceptance_order.get(marker)?.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob retirement candidate is missing its acceptance-order row",
        ))
    })?;
    if ordered_transfer.value() != transfer.as_bytes() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retirement acceptance-order row names another publication",
        )));
    }

    let age = match custody_sample {
        Some(sample) => lifecycle::RetirementAge::new(0, sample, limits.retain_for_ms()),
        None => lifecycle::RetirementAge::unknown(limits.retain_for_ms()),
    }
    .map_err(blob_error)?;
    let deadline = age.project(custody_sample).map_err(blob_error)?.deadline;

    if !lifecycle::policy_retirement_authority_charge_write(
        write,
        lifecycle::RetentionDeadlineOwner::Publication(transfer),
        &[],
        deadline,
        charge,
    )? {
        return Ok(None);
    }

    let Some(item_count) = charged_metadata(write, BLOB_ITEM_COUNT, charge)? else {
        return Ok(None);
    };
    let Some(total_bytes) = charged_metadata(write, BLOB_TOTAL_BYTES, charge)? else {
        return Ok(None);
    };
    let Some(operation_bytes_before) = charged_metadata(write, BLOB_OPERATION_TOTAL_BYTES, charge)?
    else {
        return Ok(None);
    };
    let mut operation_bytes_after = operation_bytes_before;
    let mut operation_bytes_removed = 0u64;
    let mut operation_bytes_added = 0u64;
    if item_count == 0 || total_bytes < source_len {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob retirement aggregate accounting cannot cover its publication",
        )));
    }

    let (start, end) = lifecycle::inverse_owner_bounds(transfer);
    let owners = write.open_table(lifecycle::BLOB_OPERATION_OWNERS)?;
    let operations = write.open_table(BLOB_OPERATIONS)?;
    let mut operation_rows = 0u64;
    let mut operation_plans = Vec::new();
    for row in owners.range((
        std::ops::Bound::Included(start.as_slice()),
        std::ops::Bound::Included(end.as_slice()),
    ))? {
        let (owner_key, operation_key) = row?;
        if !charge.charge(owner_key.value(), operation_key.value().len())? {
            return Ok(None);
        }
        if lifecycle::inverse_owner_key(transfer, operation_key.value()).as_slice()
            != owner_key.value()
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation inverse owner is not canonical",
            )));
        }
        operation_rows = operation_rows
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        let Some(next_remaining) = remaining_operations.checked_sub(1) else {
            // The charged plus-one inverse row proves this atomic candidate
            // exceeds the operation dimension without collecting the fan-out.
            return Ok(None);
        };
        *remaining_operations = next_remaining;
        if operation_rows > MAX_BLOB_OPERATIONS {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation inverse-owner fan-out exceeds its structural bound",
            )));
        }
        let active = operations.get(operation_key.value())?.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation owner points to a missing operation",
            ))
        })?;
        if !charge.charge(operation_key.value(), active.value().len())? {
            return Ok(None);
        }
        let operation = decode_blob_operation_record(active.value())?;
        if operation.transfer_id != transfer {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation owner points to another publication",
            )));
        }
        let retired = lifecycle::retired_operation_record(
            reason,
            1,
            Sha256::digest(operation_key.value()).into(),
            operation.intent_digest,
            age,
        );
        operation_bytes_after = operation_bytes_after
            .checked_sub(
                u64::try_from(active.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .and_then(|value| value.checked_add(u64::try_from(retired.len()).ok()?))
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        operation_bytes_removed = operation_bytes_removed
            .checked_add(
                u64::try_from(active.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        operation_bytes_added = operation_bytes_added
            .checked_add(
                u64::try_from(retired.len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        let operation_digest = Sha256::digest(operation_key.value()).into();
        if !lifecycle::policy_retirement_authority_charge_write(
            write,
            lifecycle::RetentionDeadlineOwner::Operation(operation_digest),
            operation_key.value(),
            deadline,
            charge,
        )? {
            return Ok(None);
        }
        operation_plans.push(BlobOperationRetirementPlan {
            key: operation_key.value().to_vec(),
            key_digest: operation_digest,
            live: active.value().to_vec(),
            intent_digest: operation.intent_digest,
        });
    }
    if operation_bytes_after > MAX_BLOB_DURABLE_OPERATION_BYTES {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "retired Blob operation usage exceeds its durable safety cap",
        )));
    }

    if !lifecycle::policy_retirement_accounting_charge_write(
        write,
        limits,
        operation_rows,
        deadline.is_some(),
        charge,
    )? {
        return Ok(None);
    }
    let Some(deliveries) = crate::blob_subscription::plan_blob_delivery_retirement_write(
        write,
        transfer,
        publication.semantic_id,
        reason,
        charge,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(BlobPublicationRetirementPlan {
        transfer,
        live_record,
        variant_id: publication.variant_id,
        semantic_id: publication.semantic_id,
        source_len,
        marker,
        reason,
        age,
        deadline,
        operation_bytes_removed,
        operation_bytes_added,
        operations: operation_plans,
        deliveries,
    }))
}

fn invalidated_blob_publication_retirement_plan_write(
    write: &redb::WriteTransaction,
    limits: BlobLifecycleLimits,
    transfer: BlobTransferId,
    custody_sample: Option<aster_mesh::CustodySample>,
    charge: &mut MaintenanceCharge,
) -> Result<Option<BlobPublicationRetirementPlan>, StoreError> {
    let mut remaining_operations = MAX_BLOB_OPERATIONS;
    plan_blob_publication_retirement_write(
        write,
        limits,
        transfer,
        lifecycle::RetirementReason::Invalidated,
        PublicationPressurePreflight::Required,
        custody_sample,
        charge,
        &mut remaining_operations,
    )
}

#[cfg(test)]
fn invalidated_blob_publication_retirement_charge_write(
    write: &redb::WriteTransaction,
    limits: BlobLifecycleLimits,
    transfer: BlobTransferId,
    custody_sample: Option<aster_mesh::CustodySample>,
    charge: &mut MaintenanceCharge,
) -> Result<bool, StoreError> {
    invalidated_blob_publication_retirement_plan_write(
        write,
        limits,
        transfer,
        custody_sample,
        charge,
    )
    .map(|plan| plan.is_some())
}

fn apply_blob_publication_retirement_plan_write(
    write: &redb::WriteTransaction,
    limits: BlobLifecycleLimits,
    plan: BlobPublicationRetirementPlan,
    pressure_apply: PublicationPressureApply,
) -> Result<(), StoreError> {
    let BlobPublicationRetirementPlan {
        transfer,
        live_record,
        variant_id,
        semantic_id,
        source_len,
        marker,
        reason,
        age,
        deadline,
        operation_bytes_removed,
        operation_bytes_added,
        operations,
        deliveries,
    } = plan;
    let current_publication = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob retirement candidate publication disappeared",
            ))
        })?;
    if current_publication != live_record {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "planned Blob retirement publication changed before apply",
        )));
    }
    lifecycle::replace_policy_ttl_deadline_write(
        write,
        transfer,
        lifecycle::TtlDeadlineKind::LivePublication,
        Some(decode_blob_metadata(&live_record)?.lifetime),
        None,
        limits,
    )?;
    pressure::require_publication_write(write, transfer)?;
    if matches!(pressure_apply, PublicationPressureApply::RefreshVariant) {
        pressure::require_variant_write(write, variant_id)?;
    }
    lifecycle::require_variant_reference(
        write,
        variant_id,
        lifecycle::VariantReferenceOwner::Publication,
        transfer,
    )?;
    let generation = lifecycle::allocate_retirement_generation(write)?;
    crate::blob_subscription::apply_blob_delivery_retirement_plan_write(
        write,
        deliveries,
        semantic_id,
        generation,
    )?;

    let retired_publication =
        lifecycle::retired_publication_record(&live_record, marker, reason, generation, age)?;
    write.open_table(BLOB_PUBLICATIONS)?.insert(
        transfer.as_bytes().as_slice(),
        retired_publication.as_slice(),
    )?;
    let removed_source_len = {
        let mut sources = write.open_table(BLOB_BYTES)?;
        let removed = sources
            .remove(transfer.as_bytes().as_slice())?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob retirement lost exact source bytes",
                ))
            })?;
        u64::try_from(removed.value().len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
    };
    if removed_source_len != source_len {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "planned Blob retirement source bytes changed before apply",
        )));
    }
    let removed_marker = {
        let mut markers = write.open_table(BLOB_ACCEPTANCE_MARKERS)?;
        markers
            .remove(transfer.as_bytes().as_slice())?
            .map(|value| value.value())
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob retirement lost its acceptance marker",
                ))
            })?
    };
    if removed_marker != marker {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "planned Blob retirement marker changed before apply",
        )));
    }
    let removed_order = {
        let mut order = write.open_table(crate::blob_subscription::BLOB_ACCEPTANCE_ORDER)?;
        order
            .remove(marker)?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob retirement lost its acceptance-order row",
                ))
            })?
    };
    if removed_order.as_slice() != transfer.as_bytes() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "planned Blob retirement acceptance order changed before apply",
        )));
    }
    lifecycle::remove_variant_reference(
        write,
        variant_id,
        lifecycle::VariantReferenceOwner::Publication,
        transfer,
    )?;
    lifecycle::record_publication_retirement(write)?;
    lifecycle::insert_retirement_resolver(
        write,
        limits,
        lifecycle::RetentionDeadlineOwner::Publication(transfer),
        None,
    )?;
    if let Some(deadline) = deadline {
        lifecycle::insert_retention_deadline(
            write,
            limits,
            deadline,
            lifecycle::RetentionDeadlineOwner::Publication(transfer),
        )?;
    }

    for operation in operations {
        let current = write
            .open_table(BLOB_OPERATIONS)?
            .get(operation.key.as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "planned Blob operation disappeared before retirement",
                ))
            })?;
        if current != operation.live {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "planned Blob operation changed before retirement",
            )));
        }
        let retired = lifecycle::retired_operation_record(
            reason,
            generation,
            operation.key_digest,
            operation.intent_digest,
            age,
        );
        write
            .open_table(BLOB_OPERATIONS)?
            .insert(operation.key.as_slice(), retired.as_slice())?;
        lifecycle::remove_operation_owner(write, transfer, &operation.key)?;
        lifecycle::record_operation_retirement(write)?;
        lifecycle::insert_retirement_resolver(
            write,
            limits,
            lifecycle::RetentionDeadlineOwner::Operation(operation.key_digest),
            Some(&operation.key),
        )?;
        if let Some(deadline) = deadline {
            lifecycle::insert_retention_deadline(
                write,
                limits,
                deadline,
                lifecycle::RetentionDeadlineOwner::Operation(operation.key_digest),
            )?;
        }
    }
    let mut metadata = write.open_table(METADATA)?;
    let current_items = metadata
        .get(BLOB_ITEM_COUNT)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: BLOB_ITEM_COUNT,
        })?
        .value();
    let current_bytes = metadata
        .get(BLOB_TOTAL_BYTES)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: BLOB_TOTAL_BYTES,
        })?
        .value();
    let current_operation_bytes = metadata
        .get(BLOB_OPERATION_TOTAL_BYTES)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: BLOB_OPERATION_TOTAL_BYTES,
        })?
        .value();
    let operation_bytes_after = current_operation_bytes
        .checked_sub(operation_bytes_removed)
        .and_then(|bytes| bytes.checked_add(operation_bytes_added))
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if operation_bytes_after > MAX_BLOB_DURABLE_OPERATION_BYTES {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "retired Blob operation usage exceeds its durable safety cap",
        )));
    }
    metadata.insert(
        BLOB_ITEM_COUNT,
        current_items.checked_sub(1).ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob item count underflows on retirement",
            ))
        })?,
    )?;
    metadata.insert(
        BLOB_TOTAL_BYTES,
        current_bytes.checked_sub(source_len).ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob byte count underflows on retirement",
            ))
        })?,
    )?;
    metadata.insert(BLOB_OPERATION_TOTAL_BYTES, operation_bytes_after)?;
    drop(metadata);
    match pressure_apply {
        PublicationPressureApply::RefreshVariant => {
            pressure::remove_publication_write(write, transfer, variant_id)?;
        }
        PublicationPressureApply::RemoveRootOnly => {
            pressure::remove_publication_root_write(write, transfer, variant_id)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PublicationPressureApply {
    RefreshVariant,
    /// A parent whole/final-variant plan removes the shared summary/index only
    /// after all child roots have committed.
    RemoveRootOnly,
}

fn blob_header_is_current_read(
    read: &redb::ReadTransaction,
    header: &EnvelopeHeader,
) -> Result<bool, StoreError> {
    if control_principal_revoked_read(read, header.stamp.dot.publisher)? {
        return Ok(false);
    }
    let current_epoch = read
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(header.scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(epoch, _)| epoch);
    Ok(header.key_epoch == current_epoch)
}

fn durable_blob_source_shape_read(
    read: &redb::ReadTransaction,
    metadata: &BlobMetadata,
    completed: bool,
) -> Result<depot::BlobSourceShape, StoreError> {
    let route = metadata.header.blob_route.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "retained Blob source is missing its authenticated route commitment",
        ))
    })?;
    let physical_lineage = metadata
        .physical_lineage
        .ok_or_else(|| blob_error(BlobStoreError::PhysicalLineageMigrationRequired))?;
    depot::blob_source_shape_read(
        read,
        metadata.variant_id,
        metadata.blob_id,
        metadata.header.key_epoch,
        physical_lineage,
        metadata.manifest_digest,
        route.chunk_count(),
        completed,
    )
}

fn require_blob_apply_capacity_read(
    read: &redb::ReadTransaction,
    limits: StoreLimits,
    metadata: &BlobMetadata,
    incoming: u64,
) -> Result<(), StoreError> {
    let frontier_prefix = event_domain_prefix(&metadata.header.topic, &metadata.header.scope)?;
    let frontier_upper = blob_content_prefix_upper_bound(&frontier_prefix)?;
    let frontier = read.open_table(CAUSAL_FRONTIER)?;
    let mut direct_publishers = 0usize;
    let mut incoming_present = false;
    for row in frontier.range((
        std::ops::Bound::<&[u8]>::Included(frontier_prefix.as_slice()),
        std::ops::Bound::<&[u8]>::Excluded(frontier_upper.as_slice()),
    ))? {
        let (key, value) = row?;
        let key = key.value();
        if key.len() != frontier_prefix.len() + 32 || value.value() == 0 {
            return Err(StoreError::SemanticInvariant(
                "causal frontier contains an invalid row",
            ));
        }
        direct_publishers = direct_publishers
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if key[frontier_prefix.len()..] == metadata.header.stamp.dot.publisher {
            incoming_present = true;
        }
    }
    if direct_publishers > MAX_CAUSAL_CONTEXT_ENTRIES {
        return Err(StoreError::SemanticInvariant(
            "causal frontier exceeds the proven context bound",
        ));
    }
    if !incoming_present && direct_publishers == MAX_CAUSAL_CONTEXT_ENTRIES {
        return Err(blob_error(BlobStoreError::CausalFrontierLimitExceeded {
            current: direct_publishers,
            limit: MAX_CAUSAL_CONTEXT_ENTRIES,
        }));
    }

    let content_prefix = blob_content_prefix(
        &metadata.header.topic,
        &metadata.header.scope,
        metadata.blob_id,
    )?;
    let content_upper = blob_content_prefix_upper_bound(&content_prefix)?;
    let content = read.open_table(BLOB_CONTENT_INDEX)?;
    let mut publication_count = 0usize;
    for row in content.range((
        std::ops::Bound::<&[u8]>::Included(content_prefix.as_slice()),
        std::ops::Bound::<&[u8]>::Excluded(content_upper.as_slice()),
    ))? {
        let (_, value) = row?;
        #[cfg(test)]
        TEST_BLOB_CAPACITY_CONTENT_ROWS_VISITED
            .with(|count| count.set(count.get().saturating_add(1)));
        let transfer = parse_blob_transfer_id("Blob content index", value.value())?;
        let publication = read
            .open_table(BLOB_PUBLICATIONS)?
            .get(transfer.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob content index points to a missing publication",
                ))
            })?;
        if lifecycle::publication_record_is_retired(&publication).map_err(blob_error)? {
            continue;
        }
        publication_count = publication_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if publication_count >= MAX_BLOB_PUBLICATIONS_PER_CONTENT {
            break;
        }
    }
    if publication_count >= MAX_BLOB_PUBLICATIONS_PER_CONTENT {
        return Err(blob_error(BlobStoreError::PublicationLimitExceeded {
            current: publication_count,
            limit: MAX_BLOB_PUBLICATIONS_PER_CONTENT,
        }));
    }

    let aggregate = read.open_table(METADATA)?;
    let total = aggregate_usage_read(read, &aggregate)?;
    if total
        .items
        .checked_add(1)
        .ok_or(StoreError::ItemCountAccountingOverflow)?
        > limits.max_items()
    {
        return Err(StoreError::ItemLimitExceeded {
            current: total.items,
            limit: limits.max_items(),
        });
    }
    if total
        .bytes
        .checked_add(incoming)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?
        > limits.max_total_payload_bytes()
    {
        return Err(StoreError::PayloadByteLimitExceeded {
            current: total.bytes,
            incoming,
            limit: limits.max_total_payload_bytes(),
        });
    }
    let control = CustodyUsage {
        items: aggregate
            .get(CONTROL_ITEM_COUNT)?
            .map_or(0, |value| value.value()),
        bytes: aggregate
            .get(CONTROL_TOTAL_BYTES)?
            .map_or(0, |value| value.value())
            .checked_add(
                aggregate
                    .get(CONTROL_PUBLICATION_INTENT_TOTAL_BYTES)?
                    .map_or(0, |value| value.value()),
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
    };
    let tombstone_payload = custody::selected_tombstone_payload_usage_read(read)?;
    let tombstone = CustodyUsage {
        items: tombstone_payload
            .items
            .checked_add(
                aggregate
                    .get(EVENT_TOMBSTONE_OPERATION_COUNT)?
                    .map_or(0, |value| value.value()),
            )
            .ok_or(StoreError::ItemCountAccountingOverflow)?,
        bytes: tombstone_payload
            .bytes
            .checked_add(
                aggregate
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
    let (item_reserve, byte_reserve) = custody::custody_emergency_reserve(limits);
    let max_items = limits
        .max_items()
        .checked_sub(item_reserve)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if ordinary
        .items
        .checked_add(1)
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
        .checked_add(incoming)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?
        > max_bytes
    {
        return Err(StoreError::PayloadByteLimitExceeded {
            current: ordinary.bytes,
            incoming,
            limit: max_bytes,
        });
    }
    Ok(())
}

fn blob_source_projection(
    metadata: &BlobMetadata,
    sealed_len: u64,
    shape: depot::BlobSourceShape,
) -> Result<BlobSourceProjection, StoreError> {
    let route_lineage = metadata
        .route_lineage
        .ok_or_else(|| blob_error(BlobStoreError::PhysicalLineageMigrationRequired))?;
    let physical_lineage = metadata
        .physical_lineage
        .ok_or_else(|| blob_error(BlobStoreError::PhysicalLineageMigrationRequired))?;
    let route = metadata.header.blob_route.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "retained Blob source is missing its authenticated route commitment",
        ))
    })?;
    let expected_chunks = shape
        .total_len
        .checked_add(u64::from(shape.chunk_size).saturating_sub(1))
        .filter(|_| shape.chunk_size != 0)
        .map(|bytes| bytes / u64::from(shape.chunk_size));
    if (shape.chunk_size != SELECTED_BLOB_CHUNK_SIZE
        && shape.chunk_size != aster_mesh::BLOB_STREAM_SEGMENT_BYTES as u32)
        || shape.chunk_count != route.chunk_count()
        || expected_chunks != Some(shape.chunk_count)
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "retained Blob source has a noncanonical durable content shape",
        )));
    }
    let encoded = encode_blob_metadata(metadata.clone())?;
    let mut digest = Sha256::new();
    digest.update(BLOB_SOURCE_PROJECTION_DOMAIN);
    digest.update(&encoded);
    digest.update(sealed_len.to_be_bytes());
    digest.update(shape.total_len.to_be_bytes());
    digest.update(shape.chunk_size.to_be_bytes());
    digest.update(shape.chunk_count.to_be_bytes());
    Ok(BlobSourceProjection {
        transfer_id: metadata.transfer_id,
        semantic_id: metadata.semantic_id,
        publisher: metadata.header.stamp.dot.publisher,
        topic: metadata.header.topic.clone(),
        scope: metadata.header.scope.clone(),
        epoch: metadata.header.key_epoch,
        sealed_len,
        route_lineage,
        physical_lineage,
        manifest_digest: metadata.manifest_digest,
        blob_id: metadata.blob_id,
        total_len: shape.total_len,
        chunk_size: shape.chunk_size,
        chunk_count: shape.chunk_count,
        metadata_fingerprint: digest.finalize().into(),
    })
}

fn verified_blob_source_projection(
    blob: &ContentVerifiedBlobEnvelope,
    sealed_len: u64,
    lifetime: BlobLifetime,
) -> Result<BlobSourceProjection, StoreError> {
    let metadata = BlobMetadata {
        transfer_id: BlobTransferId::new(blob.envelope_id()),
        semantic_id: BlobSemanticId::new(blob.item_id()),
        blob_id: blob.blob_id(),
        variant_id: blob_variant_id(
            blob.blob_id(),
            blob.manifest().content_group(),
            blob.manifest().content_epoch(),
        ),
        manifest_digest: *blob.manifest_digest(),
        route_lineage: Some(*blob.route_lineage().binding()),
        physical_lineage: Some(*blob.physical_lineage().binding()),
        lifetime,
        header: blob.header().clone(),
    };
    blob_source_projection(
        &metadata,
        sealed_len,
        depot::BlobSourceShape {
            total_len: blob.manifest().total_len(),
            chunk_size: blob.manifest().chunk_size(),
            chunk_count: blob.manifest().chunk_count(),
        },
    )
}

fn blob_replay_fence(
    metadata: &BlobMetadata,
    sealed: &[u8],
) -> Result<lifecycle::ReplayFence, StoreError> {
    let source_len =
        u64::try_from(sealed.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let dot = metadata.header.stamp.dot;
    Ok(lifecycle::ReplayFence::new(
        dot.publisher,
        dot.counter,
        metadata.semantic_id,
        metadata.transfer_id,
        source_len,
        Sha256::digest(sealed).into(),
    ))
}

fn insert_blob_operation(
    write: &redb::WriteTransaction,
    limits: StoreLimits,
    request: &BlobOperationRequest<'_>,
    transfer_id: BlobTransferId,
) -> Result<(), StoreError> {
    let owner_key = blob_operation_owner_key(&blob_operation_owner_for_request(request))?;
    let encoded = encode_blob_operation_record(BlobOperationRecord {
        transfer_id,
        intent_digest: request.intent.digest(),
    });
    let encoded = lifecycle::active_operation_record(write, &encoded)?;
    let incoming = owner_key
        .len()
        .checked_add(encoded.len())
        .and_then(|value| u64::try_from(value).ok())
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    let mut metadata = write.open_table(METADATA)?;
    let current_count = metadata
        .get(BLOB_OPERATION_COUNT)?
        .map_or(0, |value| value.value());
    let next_count = current_count
        .checked_add(1)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if next_count > MAX_BLOB_OPERATIONS {
        return Err(blob_error(BlobStoreError::OperationLimitExceeded {
            current: current_count,
            limit: MAX_BLOB_OPERATIONS,
        }));
    }
    let current_bytes = metadata
        .get(BLOB_OPERATION_TOTAL_BYTES)?
        .map_or(0, |value| value.value());
    let next_bytes = current_bytes
        .checked_add(incoming)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    let next_byte_limit = MAX_BLOB_OPERATION_BYTES
        .checked_add(
            next_count
                .checked_mul(BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES as u64)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?,
        )
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if next_bytes > next_byte_limit {
        return Err(blob_error(BlobStoreError::OperationByteLimitExceeded {
            current: current_bytes,
            incoming,
            limit: next_byte_limit,
        }));
    }
    let aggregate_incoming = incoming
        .checked_add(MAX_BLOB_OPERATION_RETIREMENT_GROWTH_BYTES)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    require_ordinary_aggregate_capacity(write, &metadata, limits, 1, aggregate_incoming)?;
    metadata.insert(BLOB_OPERATION_COUNT, next_count)?;
    metadata.insert(BLOB_OPERATION_TOTAL_BYTES, next_bytes)?;
    drop(metadata);
    write
        .open_table(BLOB_OPERATIONS)?
        .insert(owner_key.as_slice(), encoded.as_slice())?;
    lifecycle::insert_operation_owner(write, transfer_id, &owner_key)?;
    Ok(())
}

fn blob_read_plan_read(
    read: &redb::ReadTransaction,
    policy: ControlPolicySnapshot,
    topic: &Topic,
    scope: &Scope,
    blob_id: BlobId,
) -> Result<BlobReadPlan, StoreError> {
    let prefix = blob_content_prefix(topic, scope, blob_id)?;
    let upper = blob_content_prefix_upper_bound(&prefix)?;
    let content = read.open_table(BLOB_CONTENT_INDEX)?;
    let mut rows = Vec::new();
    let mut saw_retired = false;
    for row in content.range((
        std::ops::Bound::<&[u8]>::Included(prefix.as_slice()),
        std::ops::Bound::<&[u8]>::Excluded(upper.as_slice()),
    ))? {
        let (key, value) = row?;
        #[cfg(test)]
        TEST_BLOB_READ_PLAN_ROWS_VISITED.with(|count| count.set(count.get().saturating_add(1)));
        if rows.len() >= MAX_BLOB_PUBLICATIONS_PER_CONTENT {
            return Err(blob_error(BlobStoreError::PublicationLimitExceeded {
                current: rows.len() + 1,
                limit: MAX_BLOB_PUBLICATIONS_PER_CONTENT,
            }));
        }
        let transfer = parse_blob_transfer_id("Blob content index", value.value())?;
        let publication = read
            .open_table(BLOB_PUBLICATIONS)?
            .get(transfer.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob content index points to a missing publication",
                ))
            })?;
        if lifecycle::publication_record_is_retired(&publication).map_err(blob_error)? {
            let (metadata, _) = decode_retired_blob_metadata(&publication)?.ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob publication is missing lookup metadata",
                ))
            })?;
            if metadata.transfer_id != transfer
                || blob_content_key(
                    &metadata.header.topic,
                    &metadata.header.scope,
                    metadata.blob_id,
                    metadata.semantic_id,
                )? != key.value()
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob content lookup disagrees with its publication",
                )));
            }
            saw_retired = true;
            continue;
        }
        let metadata = decode_blob_metadata(&publication)?;
        if !blob_lifetime_is_visible_read(read, metadata.lifetime)? {
            saw_retired = true;
            continue;
        }
        rows.push(blob_read_candidate_projection_read(
            read,
            transfer,
            key.value(),
        )?);
    }
    if rows.is_empty() && saw_retired {
        return Err(blob_error(BlobStoreError::ExpiredOrRetired));
    }
    if rows.is_empty() {
        return Err(blob_error(BlobStoreError::NotFound));
    }
    rows.sort_by_key(|candidate| candidate.projection.semantic_id);
    let current_epoch = read
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()?
        .map_or(1, |(epoch, _)| epoch);
    let mut active = Vec::with_capacity(rows.len());
    for candidate in &rows {
        active.push(
            candidate.projection.epoch == current_epoch
                && !control_principal_revoked_read(read, candidate.projection.publisher)?,
        );
    }
    let selected = rows
        .iter()
        .zip(&active)
        .filter(|(_, active)| **active)
        .map(|(candidate, _)| candidate.projection.semantic_id)
        .max();
    let candidates = rows
        .into_iter()
        .zip(active)
        .map(|(mut candidate, active)| {
            candidate.disposition = if !active {
                None
            } else if Some(candidate.projection.semantic_id) == selected {
                Some(BlobPublicationDisposition::Current)
            } else {
                Some(BlobPublicationDisposition::Alternate)
            };
            candidate
        })
        .collect();
    Ok(BlobReadPlan {
        control_policy: policy,
        topic: topic.clone(),
        scope: scope.clone(),
        blob_id,
        candidates,
    })
}

fn blob_read_candidate_projection_read(
    read: &redb::ReadTransaction,
    transfer_id: BlobTransferId,
    indexed_content_key: &[u8],
) -> Result<BlobReadCandidate, StoreError> {
    let metadata = read
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| decode_blob_metadata(value.value()))
        .transpose()?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob content index points to a missing publication",
            ))
        })?;
    if metadata.transfer_id != transfer_id
        || blob_content_key(
            &metadata.header.topic,
            &metadata.header.scope,
            metadata.blob_id,
            metadata.semantic_id,
        )? != indexed_content_key
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob content index disagrees with its exact publication",
        )));
    }
    let sealed_len = {
        let bytes = read.open_table(BLOB_BYTES)?;
        let sealed = bytes
            .get(transfer_id.as_bytes().as_slice())?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publication is missing exact source bytes",
                ))
            })?;
        u64::try_from(sealed.value().len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
    };
    let acceptance_marker = read
        .open_table(BLOB_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob publication is missing its acceptance marker",
            ))
        })?;
    if acceptance_marker == 0 {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication has an invalid acceptance marker",
        )));
    }
    let shape = durable_blob_source_shape_read(read, &metadata, true)?;
    Ok(BlobReadCandidate {
        projection: blob_source_projection(&metadata, sealed_len, shape)?,
        acceptance_marker,
        disposition: None,
    })
}

fn completed_blob_range_source_snapshot_read(
    read: &redb::ReadTransaction,
    transfer_id: BlobTransferId,
) -> Result<Option<CompletedBlobRangeSourceSnapshot>, StoreError> {
    let Some(encoded) = read
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
    else {
        return Ok(None);
    };
    if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
        return Err(blob_error(BlobStoreError::ExpiredOrRetired));
    }
    let metadata = decode_blob_metadata(&encoded)?;
    if metadata.transfer_id != transfer_id {
        return Err(blob_error(BlobStoreError::CompletionMismatch));
    }
    let sealed_len = {
        let bytes = read.open_table(BLOB_BYTES)?;
        let sealed = bytes
            .get(transfer_id.as_bytes().as_slice())?
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        if BlobTransferId::new(Sha256::digest(sealed.value()).into()) != transfer_id {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        u64::try_from(sealed.value().len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
    };
    let acceptance_marker = read
        .open_table(BLOB_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        .filter(|marker| *marker != 0)
        .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
    let shape = durable_blob_source_shape_read(read, &metadata, true)?;
    Ok(Some(CompletedBlobRangeSourceSnapshot {
        projection: blob_source_projection(&metadata, sealed_len, shape)?,
        metadata,
        acceptance_marker,
    }))
}

fn completed_blob_range_source_postcheck_read(
    read: &redb::ReadTransaction,
    initial: &CompletedBlobRangeSourceSnapshot,
) -> Result<bool, StoreError> {
    let transfer_id = initial.metadata.transfer_id;
    let Some(encoded) = read
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
    else {
        return Ok(false);
    };
    if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
        let Some((acceptance_marker, payload)) =
            lifecycle::retired_publication_payload(&encoded).map_err(blob_error)?
        else {
            return Ok(false);
        };
        return Ok(acceptance_marker == initial.acceptance_marker
            && blob_metadata_immutable_identity_eq(
                &decode_blob_metadata(payload)?,
                &initial.metadata,
            ));
    }
    let Some(current) = completed_blob_range_source_snapshot_read(read, transfer_id)? else {
        return Ok(false);
    };
    Ok(current.acceptance_marker == initial.acceptance_marker
        && blob_source_projection_immutable_identity_eq(&current.projection, &initial.projection)
        && blob_metadata_immutable_identity_eq(&current.metadata, &initial.metadata))
}

fn blob_source_projection_immutable_identity_eq(
    left: &BlobSourceProjection,
    right: &BlobSourceProjection,
) -> bool {
    left.transfer_id == right.transfer_id
        && left.semantic_id == right.semantic_id
        && left.publisher == right.publisher
        && left.topic == right.topic
        && left.scope == right.scope
        && left.epoch == right.epoch
        && left.sealed_len == right.sealed_len
        && left.route_lineage == right.route_lineage
        && left.physical_lineage == right.physical_lineage
        && left.manifest_digest == right.manifest_digest
        && left.blob_id == right.blob_id
        && left.total_len == right.total_len
        && left.chunk_size == right.chunk_size
        && left.chunk_count == right.chunk_count
}

fn blob_metadata_immutable_identity_eq(left: &BlobMetadata, right: &BlobMetadata) -> bool {
    left.transfer_id == right.transfer_id
        && left.semantic_id == right.semantic_id
        && left.blob_id == right.blob_id
        && left.variant_id == right.variant_id
        && left.manifest_digest == right.manifest_digest
        && left.route_lineage == right.route_lineage
        && left.physical_lineage == right.physical_lineage
        && left.header == right.header
}

fn load_blob_from_read(
    read: &redb::ReadTransaction,
    transfer_id: BlobTransferId,
) -> Result<Option<StoredBlob>, StoreError> {
    let encoded = read
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let metadata = match encoded {
        Some(encoded)
            if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? =>
        {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        Some(encoded) => {
            let metadata = decode_blob_metadata(&encoded)?;
            require_blob_lifetime_visible_read(read, metadata.lifetime)?;
            Some(metadata)
        }
        None => None,
    };
    metadata
        .map(|metadata| {
            let sealed = read
                .open_table(BLOB_BYTES)?
                .get(transfer_id.as_bytes().as_slice())?
                .map(|value| {
                    #[cfg(test)]
                    TEST_BLOB_SOURCE_BYTES_LOADED
                        .with(|count| count.set(count.get().saturating_add(1)));
                    value.value().to_vec()
                })
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob publication is missing exact source bytes",
                    ))
                })?;
            let marker = read
                .open_table(BLOB_ACCEPTANCE_MARKERS)?
                .get(transfer_id.as_bytes().as_slice())?
                .map(|value| value.value())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob publication is missing its acceptance marker",
                    ))
                })?;
            Ok(StoredBlob {
                transfer_id,
                semantic_id: metadata.semantic_id,
                blob_id: metadata.blob_id,
                variant_id: metadata.variant_id,
                manifest_digest: metadata.manifest_digest,
                route_lineage: metadata.route_lineage,
                physical_lineage: metadata.physical_lineage,
                header: metadata.header,
                sealed,
                acceptance_marker: marker,
            })
        })
        .transpose()
}

fn load_blob_from_write(
    write: &redb::WriteTransaction,
    transfer_id: BlobTransferId,
) -> Result<Option<StoredBlob>, StoreError> {
    let encoded = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec());
    let metadata = match encoded {
        Some(encoded)
            if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? =>
        {
            return Err(blob_error(BlobStoreError::ExpiredOrRetired));
        }
        Some(encoded) => {
            let metadata = decode_blob_metadata(&encoded)?;
            Some(metadata)
        }
        None => None,
    };
    let blob = metadata
        .map(|metadata| -> Result<StoredBlob, StoreError> {
            let sealed = write
                .open_table(BLOB_BYTES)?
                .get(transfer_id.as_bytes().as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob publication is missing exact source bytes",
                    ))
                })?;
            let marker = write
                .open_table(BLOB_ACCEPTANCE_MARKERS)?
                .get(transfer_id.as_bytes().as_slice())?
                .map(|value| value.value())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob publication is missing its acceptance marker",
                    ))
                })?;
            Ok(StoredBlob {
                transfer_id,
                semantic_id: metadata.semantic_id,
                blob_id: metadata.blob_id,
                variant_id: metadata.variant_id,
                manifest_digest: metadata.manifest_digest,
                route_lineage: metadata.route_lineage,
                physical_lineage: metadata.physical_lineage,
                header: metadata.header,
                sealed,
                acceptance_marker: marker,
            })
        })
        .transpose()?;
    if let Some(blob) = blob.as_ref() {
        require_blob_causal_authority_write(write, blob)?;
    }
    Ok(blob)
}

pub(crate) fn require_blob_publication_visible_write(
    write: &redb::WriteTransaction,
    transfer_id: BlobTransferId,
) -> Result<(), StoreError> {
    let encoded = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob visibility check points to a missing publication",
            ))
        })?;
    if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
        return Err(blob_error(BlobStoreError::ExpiredOrRetired));
    }
    require_blob_lifetime_visible_write(write, decode_blob_metadata(&encoded)?.lifetime)
}

/// Point-checks the exact causal authority required by one live publication.
/// High-water and frontier values may be ahead because later publications
/// advance them, but neither may be absent or behind the publication's dot.
fn require_blob_causal_authority_write(
    write: &redb::WriteTransaction,
    blob: &StoredBlob,
) -> Result<(), StoreError> {
    let dot = blob.header.stamp.dot;
    let dot_key = accepted_dot_key(dot);
    let accepted = write
        .open_table(ACCEPTED_DOTS)?
        .get(dot_key.as_slice())?
        .map(|value| parse_digest32("accepted dot table", value.value()))
        .transpose()?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob publication is missing its accepted-dot authority",
            ))
        })?;
    if accepted != *blob.semantic_id.as_bytes() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication accepted-dot authority names another semantic item",
        )));
    }
    if write
        .open_table(PUBLISHER_HIGH_WATER)?
        .get(dot.publisher.as_slice())?
        .map_or(0, |value| value.value())
        < dot.counter
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication publisher high-water is missing or behind",
        )));
    }
    let frontier_key = causal_frontier_key(
        &blob.header.topic,
        &blob.header.scope,
        blob.header.stamp.dot.publisher,
    )?;
    if write
        .open_table(CAUSAL_FRONTIER)?
        .get(frontier_key.as_slice())?
        .map_or(0, |value| value.value())
        < dot.counter
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication causal frontier is missing or behind",
        )));
    }
    Ok(())
}

/// Compact publication identity used by the durable application-delivery ledger.
///
/// This deliberately excludes source bytes and depot/provider details.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BlobSubscriptionIdentity {
    pub transfer_id: BlobTransferId,
    pub semantic_id: BlobSemanticId,
    pub blob_id: BlobId,
    pub publisher: NodeId,
    pub publisher_counter: u64,
    pub topic: Topic,
    pub scope: Scope,
    pub priority: Priority,
    pub ttl_ms: Option<u64>,
    pub acceptance_marker: u64,
}

fn blob_subscription_identity_from_metadata(
    metadata: &BlobMetadata,
    acceptance_marker: u64,
) -> Result<BlobSubscriptionIdentity, StoreError> {
    if acceptance_marker == 0 {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob subscription identity has a zero acceptance marker",
        )));
    }
    Ok(BlobSubscriptionIdentity {
        transfer_id: metadata.transfer_id,
        semantic_id: metadata.semantic_id,
        blob_id: metadata.blob_id,
        publisher: metadata.header.stamp.dot.publisher,
        publisher_counter: metadata.header.stamp.dot.counter,
        topic: metadata.header.topic.clone(),
        scope: metadata.header.scope.clone(),
        priority: metadata.header.priority,
        ttl_ms: metadata.header.ttl_ms,
        acceptance_marker,
    })
}

pub(crate) fn blob_subscription_identity_for_transfer_write(
    write: &redb::WriteTransaction,
    transfer_id: BlobTransferId,
) -> Result<Option<BlobSubscriptionIdentity>, StoreError> {
    let Some(encoded) = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
    else {
        return Ok(None);
    };
    let retired = decode_retired_blob_metadata(&encoded)?;
    let (metadata, marker) = match retired {
        Some(value) => value,
        None => {
            let metadata = decode_blob_metadata(&encoded)?;
            let marker = write
                .open_table(BLOB_ACCEPTANCE_MARKERS)?
                .get(transfer_id.as_bytes().as_slice())?
                .map(|value| value.value())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob subscription identity is missing its acceptance marker",
                    ))
                })?;
            (metadata, marker)
        }
    };
    if metadata.transfer_id != transfer_id {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob subscription identity differs from its publication key",
        )));
    }
    if write
        .open_table(BLOB_SEMANTIC_ITEMS)?
        .get(metadata.semantic_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .as_deref()
        != Some(transfer_id.as_bytes().as_slice())
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob subscription identity differs from its semantic index",
        )));
    }
    Ok(Some(blob_subscription_identity_from_metadata(
        &metadata, marker,
    )?))
}

pub(crate) fn blob_subscription_identity_write(
    write: &redb::WriteTransaction,
    semantic_id: BlobSemanticId,
) -> Result<Option<BlobSubscriptionIdentity>, StoreError> {
    let transfer = write
        .open_table(BLOB_SEMANTIC_ITEMS)?
        .get(semantic_id.as_bytes().as_slice())?
        .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
        .transpose()?;
    transfer
        .map(|transfer| blob_subscription_identity_for_transfer_write(write, transfer))
        .transpose()
        .map(Option::flatten)
}

pub(crate) fn blob_subscription_retirement_write(
    write: &redb::WriteTransaction,
    transfer_id: BlobTransferId,
) -> Result<Option<(lifecycle::RetirementReason, u64)>, StoreError> {
    write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| {
            lifecycle::publication_retirement(value.value())
                .map_err(blob_error)
                .map(|retirement| retirement.map(|(reason, generation, _)| (reason, generation)))
        })
        .transpose()
        .map(Option::flatten)
}

pub(crate) fn blob_subscription_identity_read(
    read: &redb::ReadTransaction,
    semantic_id: BlobSemanticId,
) -> Result<Option<BlobSubscriptionIdentity>, StoreError> {
    let Some(transfer) = read
        .open_table(BLOB_SEMANTIC_ITEMS)?
        .get(semantic_id.as_bytes().as_slice())?
        .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
        .transpose()?
    else {
        return Ok(None);
    };
    let encoded = read
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob semantic index points to a missing publication",
            ))
        })?;
    let retired = decode_retired_blob_metadata(&encoded)?;
    let (metadata, marker) = match retired {
        Some(value) => value,
        None => {
            let metadata = decode_blob_metadata(&encoded)?;
            let marker = read
                .open_table(BLOB_ACCEPTANCE_MARKERS)?
                .get(transfer.as_bytes().as_slice())?
                .map(|value| value.value())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob subscription identity is missing its acceptance marker",
                    ))
                })?;
            (metadata, marker)
        }
    };
    if metadata.transfer_id != transfer || metadata.semantic_id != semantic_id {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob semantic index differs from its publication",
        )));
    }
    Ok(Some(blob_subscription_identity_from_metadata(
        &metadata, marker,
    )?))
}

pub(crate) fn blob_subscription_retirement_generation_read(
    read: &redb::ReadTransaction,
    transfer_id: BlobTransferId,
) -> Result<Option<u64>, StoreError> {
    read.open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| {
            lifecycle::publication_retirement(value.value())
                .map_err(blob_error)
                .map(|retirement| retirement.map(|(_, generation, _)| generation))
        })
        .transpose()
        .map(Option::flatten)
}

pub(crate) fn blob_subscription_retirement_read(
    read: &redb::ReadTransaction,
    transfer_id: BlobTransferId,
) -> Result<Option<(lifecycle::RetirementReason, u64)>, StoreError> {
    read.open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| {
            lifecycle::publication_retirement(value.value())
                .map_err(blob_error)
                .map(|retirement| retirement.map(|(reason, generation, _)| (reason, generation)))
        })
        .transpose()
        .map(Option::flatten)
}

pub(crate) fn blob_subscription_lifetime_hidden_read(
    read: &redb::ReadTransaction,
    transfer_id: BlobTransferId,
) -> Result<bool, StoreError> {
    let Some(encoded) = read
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
    else {
        return Ok(false);
    };
    if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
        return Ok(false);
    }
    let metadata = decode_blob_metadata(&encoded)?;
    if metadata.transfer_id != transfer_id {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob subscription lifetime lookup differs from its publication key",
        )));
    }
    blob_lifetime_is_visible_read(read, metadata.lifetime).map(|visible| !visible)
}

pub(crate) fn blob_subscription_lifetime_hidden_write(
    write: &redb::WriteTransaction,
    transfer_id: BlobTransferId,
) -> Result<bool, StoreError> {
    let Some(encoded) = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
    else {
        return Ok(false);
    };
    if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
        return Ok(false);
    }
    let metadata = decode_blob_metadata(&encoded)?;
    if metadata.transfer_id != transfer_id {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob subscription lifetime lookup differs from its publication key",
        )));
    }
    blob_lifetime_is_visible_write(write, metadata.lifetime).map(|visible| !visible)
}

pub(crate) fn blob_subscription_projection_read(
    read: &redb::ReadTransaction,
    transfer_id: BlobTransferId,
) -> Result<Option<(BlobSourceProjection, u64)>, StoreError> {
    let Some(encoded) = read
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
    else {
        return Ok(None);
    };
    if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
        return Ok(None);
    }
    let metadata = decode_blob_metadata(&encoded)?;
    if metadata.transfer_id != transfer_id {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob subscription projection differs from its publication key",
        )));
    }
    if !blob_lifetime_is_visible_read(read, metadata.lifetime)? {
        return Ok(None);
    }
    let content_key = blob_content_key(
        &metadata.header.topic,
        &metadata.header.scope,
        metadata.blob_id,
        metadata.semantic_id,
    )?;
    if read
        .open_table(BLOB_CONTENT_INDEX)?
        .get(content_key.as_slice())?
        .map(|value| value.value().to_vec())
        .as_deref()
        != Some(transfer_id.as_bytes().as_slice())
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob subscription projection differs from its content index",
        )));
    }
    let candidate = blob_read_candidate_projection_read(read, transfer_id, &content_key)?;
    Ok(Some((candidate.projection, candidate.acceptance_marker)))
}

pub(crate) fn blob_subscription_projection_matches_write(
    write: &redb::WriteTransaction,
    transfer_id: BlobTransferId,
    acceptance_marker: u64,
    projection: &BlobSourceProjection,
) -> Result<bool, StoreError> {
    let Some(metadata) = write
        .open_table(BLOB_PUBLICATIONS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| decode_blob_metadata(value.value()))
        .transpose()?
    else {
        return Ok(false);
    };
    if metadata.transfer_id != transfer_id {
        return Ok(false);
    }
    if !blob_lifetime_is_visible_write(write, metadata.lifetime)? {
        return Ok(false);
    }
    let Some(sealed_len) = write
        .open_table(BLOB_BYTES)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| u64::try_from(value.value().len()))
        .transpose()
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
    else {
        return Ok(false);
    };
    if write
        .open_table(BLOB_SEMANTIC_ITEMS)?
        .get(metadata.semantic_id.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .as_deref()
        != Some(transfer_id.as_bytes().as_slice())
    {
        return Ok(false);
    }
    let content_key = blob_content_key(
        &metadata.header.topic,
        &metadata.header.scope,
        metadata.blob_id,
        metadata.semantic_id,
    )?;
    if write
        .open_table(BLOB_CONTENT_INDEX)?
        .get(content_key.as_slice())?
        .map(|value| value.value().to_vec())
        .as_deref()
        != Some(transfer_id.as_bytes().as_slice())
    {
        return Ok(false);
    }
    if write
        .open_table(BLOB_ACCEPTANCE_MARKERS)?
        .get(transfer_id.as_bytes().as_slice())?
        .map(|value| value.value())
        != Some(acceptance_marker)
    {
        return Ok(false);
    }
    let route = metadata.header.blob_route.ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "retained Blob source is missing its authenticated route commitment",
        ))
    })?;
    let physical_lineage = metadata
        .physical_lineage
        .ok_or_else(|| blob_error(BlobStoreError::PhysicalLineageMigrationRequired))?;
    let shape = depot::blob_source_shape_write(
        write,
        metadata.variant_id,
        metadata.blob_id,
        metadata.header.key_epoch,
        physical_lineage,
        metadata.manifest_digest,
        route.chunk_count(),
        true,
    )?;
    Ok(blob_source_projection(&metadata, sealed_len, shape)? == *projection)
}

pub(crate) fn blob_subscription_exact_source_matches_write(
    write: &redb::WriteTransaction,
    transfer_id: BlobTransferId,
) -> Result<bool, StoreError> {
    let bytes = write.open_table(BLOB_BYTES)?;
    let Some(sealed) = bytes.get(transfer_id.as_bytes().as_slice())? else {
        return Ok(false);
    };
    Ok(BlobTransferId::new(Sha256::digest(sealed.value()).into()) == transfer_id)
}

fn transfer_id_exists_outside_blob(
    write: &redb::WriteTransaction,
    id: &[u8; 32],
) -> Result<bool, StoreError> {
    Ok(write.open_table(EVENTS)?.get(id.as_slice())?.is_some()
        || write.open_table(STATES)?.get(id.as_slice())?.is_some()
        || write.open_table(RECORDS)?.get(id.as_slice())?.is_some()
        || write.open_table(ROUTE_CACHE)?.get(id.as_slice())?.is_some()
        || write
            .open_table(CONTROL_RECORDS)?
            .get(id.as_slice())?
            .is_some())
}

fn semantic_id_exists_outside_blob(
    write: &redb::WriteTransaction,
    id: &[u8; 32],
) -> Result<bool, StoreError> {
    if write
        .open_table(SEMANTIC_ITEMS)?
        .get(id.as_slice())?
        .is_some()
        || write
            .open_table(STATE_SEMANTIC_ITEMS)?
            .get(id.as_slice())?
            .is_some()
        || write
            .open_table(RECORD_SEMANTIC_ITEMS)?
            .get(id.as_slice())?
            .is_some()
    {
        return Ok(true);
    }
    if custody::retired_route_semantic_exists_write(write, id)? {
        return Ok(true);
    }
    for row in write.open_table(ROUTE_CACHE_CLAIMS)?.iter()? {
        let (_, claim) = row?;
        if decode_event_metadata(claim.value())?.semantic_id.as_bytes() == id {
            return Ok(true);
        }
    }
    Ok(false)
}

fn extend_shared_with_expired_blob_replay_authority<
    R: ReadableTable<&'static [u8], &'static [u8]>,
    A: ReadableTable<&'static [u8], &'static [u8]>,
    H: ReadableTable<&'static [u8], u64>,
>(
    replays: &R,
    accepted_dots: &A,
    publisher_high: &H,
    publication_transfers: &BTreeSet<Vec<u8>>,
    mut causal_fences: BTreeMap<Vec<u8>, [u8; 32]>,
    shared: &mut StateAuditSnapshot,
) -> Result<(), StoreError> {
    for row in replays.iter()? {
        let (key, value) = row?;
        let key = key.value().to_vec();
        if key.len() != 40 {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob replay fence has an invalid publisher-dot key",
            )));
        }
        let fence = lifecycle::ReplayFence::decode(value.value()).map_err(blob_error)?;
        let dot = fence.dot();
        if accepted_dot_key(dot).as_slice() != key.as_slice() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob replay fence key differs from its publisher dot",
            )));
        }
        if publication_transfers.contains(fence.transfer_id().as_bytes().as_slice()) {
            if causal_fences.remove(&key).is_some() {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "live or retained Blob replay fence has expired causal evidence",
                )));
            }
            continue;
        }
        let accepted = accepted_dots
            .get(key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?;
        let Some(causal_hash) = causal_fences.remove(&key) else {
            // Pre-lifecycle standalone replay fences have never represented an
            // accepted Blob publication, so they carry neither shared causal
            // rows nor a retirement-expiry causal binding.  They remain valid
            // permanent source authority.  An accepted dot without the
            // binding, however, is a missing expiry record and fails closed.
            if accepted.is_none() {
                continue;
            }
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "expired Blob replay fence is missing permanent causal evidence",
            )));
        };
        if shared
            .expected_dots
            .insert(key.clone(), *fence.semantic_id().as_bytes())
            .is_some()
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "multiple semantic classes claim one accepted causal dot",
            )));
        }
        let accepted = accepted.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "expired Blob replay fence is missing its accepted-dot row",
            ))
        })?;
        if accepted != *fence.semantic_id().as_bytes() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "expired Blob replay fence accepted-dot authority conflicts",
            )));
        }
        let durable_high = publisher_high
            .get(dot.publisher.as_slice())?
            .map_or(0, |value| value.value());
        if durable_high < dot.counter {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "expired Blob replay fence is ahead of publisher high-water",
            )));
        }
        shared
            .expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        shared
            .historical_frontier
            .entry(causal_hash)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
    }
    if !causal_fences.is_empty() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob expired causal evidence has no matching permanent replay fence",
        )));
    }
    Ok(())
}

pub(crate) fn blob_schema_present_write(
    write: &redb::WriteTransaction,
) -> Result<bool, StoreError> {
    let tables = blob_table_names();
    let stream_tables = stream_blob_table_names();
    let multimap_tables = write
        .list_multimap_tables()?
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    if multimap_tables.contains(OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME) {
        return Err(blob_error(
            BlobStoreError::UnsupportedLegacyProfile5ReceiptSchema,
        ));
    }
    if multimap_tables
        .iter()
        .any(|table| tables.contains(&table.as_str()) || stream_tables.contains(&table.as_str()))
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema has the wrong table kind",
        )));
    }
    let existing = write
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    if existing.contains(OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME) {
        return Err(blob_error(
            BlobStoreError::UnsupportedLegacyProfile5ReceiptSchema,
        ));
    }
    let legacy = legacy_blob_table_names();
    let legacy_present = legacy
        .iter()
        .filter(|table| existing.contains(**table))
        .count();
    let network = network_blob_table_names();
    let network_present = network
        .iter()
        .filter(|table| existing.contains(**table))
        .count();
    let network_current = network_present == network.len();
    let stream_present = stream_tables
        .iter()
        .filter(|table| existing.contains(**table))
        .count();
    let upload_present = existing.contains(BLOB_UPLOADS.name());
    let pack_present = existing.contains(pack_lifecycle::BLOB_PROFILE5_PACKS.name());
    let extension_group_supported = matches!(
        (network_present, upload_present, pack_present),
        (0, false, false) | (4, false, false) | (4, true, true)
    );
    #[cfg(test)]
    let schema_migration_required = stream_present != 0 || !upload_present;
    let metadata = write.open_table(METADATA)?;
    let global = blob_global_metadata_fields();
    let global_present = global
        .iter()
        .map(|field| metadata.get(*field).map(|value| value.is_some()))
        .collect::<Result<Vec<_>, _>>()?;
    drop(metadata);
    if stream_present != 0 && stream_present != stream_tables.len() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema group is incomplete",
        )));
    }
    let stream_complete_empty = if stream_present == stream_tables.len() {
        let empty = write.open_table(BLOB_STREAM_RESERVATIONS)?.len()? == 0
            && write.open_table(BLOB_STREAM_OPERATIONS)?.len()? == 0
            && write.open_table(BLOB_STREAM_PUBLICATIONS)?.len()? == 0
            && write.open_table(BLOB_STREAM_CONFLICTS)?.len()? == 0
            && write.open_table(BLOB_STREAM_VARIANTS)?.len()? == 0
            && write.open_table(BLOB_STREAM_RETIREMENTS)?.len()? == 0;
        if !empty {
            return Err(blob_error(
                BlobStoreError::UnsupportedExperimentalBlobStreamSchema,
            ));
        }
        true
    } else {
        false
    };
    if legacy_present == 0
        && network_present == 0
        && !upload_present
        && !pack_present
        && global_present.iter().all(|present| !present)
        && stream_complete_empty
    {
        lifecycle::require_blob_lifecycle_absent_write(write)?;
        deletion::require_blob_deletion_absent_write(write)?;
        for table in [
            BLOB_STREAM_RESERVATIONS,
            BLOB_STREAM_OPERATIONS,
            BLOB_STREAM_PUBLICATIONS,
            BLOB_STREAM_CONFLICTS,
            BLOB_STREAM_VARIANTS,
            BLOB_STREAM_RETIREMENTS,
        ] {
            if !write.delete_table(table)? {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "experimental Blob stream schema changed during migration",
                )));
            }
        }
        #[cfg(test)]
        if TEST_BLOB_SCHEMA_MIGRATION_FAULT.get() == 1 {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "injected Blob schema cleanup abort",
            )));
        }
        return Ok(false);
    }
    if legacy_present == 0
        && network_present == 0
        && stream_present == 0
        && !upload_present
        && !pack_present
        && global_present.iter().all(|present| !present)
    {
        lifecycle::require_blob_lifecycle_absent_write(write)?;
        deletion::require_blob_deletion_absent_write(write)?;
        return Ok(false);
    }
    if legacy_present != legacy.len()
        || !(network_present == 0 || network_current)
        || !extension_group_supported
        || global_present.iter().any(|present| !present)
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema group is incomplete",
        )));
    }
    if stream_complete_empty {
        for table in [
            BLOB_STREAM_RESERVATIONS,
            BLOB_STREAM_OPERATIONS,
            BLOB_STREAM_PUBLICATIONS,
            BLOB_STREAM_CONFLICTS,
            BLOB_STREAM_VARIANTS,
            BLOB_STREAM_RETIREMENTS,
        ] {
            if !write.delete_table(table)? {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "experimental Blob stream schema changed during migration",
                )));
            }
        }
        #[cfg(test)]
        if TEST_BLOB_SCHEMA_MIGRATION_FAULT.get() == 1 {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "injected Blob schema cleanup abort",
            )));
        }
    }
    if network_present == 0 {
        initialize_blob_network_schema(write)?;
    }
    if !upload_present {
        let _ = write.open_table(BLOB_UPLOADS)?;
    }
    if !pack_present {
        let _ = write.open_table(pack_lifecycle::BLOB_PROFILE5_PACKS)?;
    }
    #[cfg(test)]
    if schema_migration_required && TEST_BLOB_SCHEMA_MIGRATION_FAULT.get() == 2 {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "injected Blob schema extension abort",
        )));
    }
    Ok(true)
}

/// Blob acceptance markers are an allocation high-water, not a count of
/// currently retained or permanent records.  Retiring a record deliberately
/// leaves a gap, so strict audit accepts a durable value ahead of the largest
/// still-retained marker but never behind it.
fn audit_or_initialize_blob_marker_high_water(
    metadata: &mut redb::Table<'_, &str, u64>,
    reconstructed_minimum: u64,
) -> Result<u64, StoreError> {
    let durable = metadata
        .get(LAST_BLOB_ACCEPTANCE_MARKER)?
        .map(|value| value.value());
    match durable {
        Some(durable) if durable < reconstructed_minimum => Err(StoreError::AccountingMismatch {
            field: LAST_BLOB_ACCEPTANCE_MARKER,
            durable,
            reconstructed: reconstructed_minimum,
        }),
        Some(durable) => Ok(durable),
        None => {
            metadata.insert(LAST_BLOB_ACCEPTANCE_MARKER, reconstructed_minimum)?;
            Ok(reconstructed_minimum)
        }
    }
}

type BlobOperationRetirement = (
    lifecycle::RetirementReason,
    u64,
    [u8; 32],
    [u8; 32],
    lifecycle::RetirementAge,
);

struct BlobOperationOwnershipMigration {
    old_key: Vec<u8>,
    new_key: Vec<u8>,
    value: Vec<u8>,
    active_transfer: Option<BlobTransferId>,
    retired: Option<BlobOperationRetirement>,
}

fn blob_intent_digest_for_metadata(metadata: &BlobMetadata) -> Result<[u8; 32], StoreError> {
    BlobPublicationIntent::new_with_ttl(
        metadata.header.stamp.dot.publisher,
        metadata.header.topic.clone(),
        metadata.header.scope.clone(),
        metadata.header.priority,
        metadata.blob_id,
        metadata.header.ttl_ms,
    )
    .map(|intent| intent.digest())
}

fn predecessor_operation_publisher(
    publications: &impl ReadableTable<&'static [u8], &'static [u8]>,
    publication_encoding: lifecycle::PublicationEncodingGeneration,
    value: &[u8],
) -> Result<(NodeId, Option<BlobTransferId>), StoreError> {
    if let Some((reason, generation, _, intent_digest, _)) =
        lifecycle::operation_retirement(value).map_err(blob_error)?
    {
        let matched = predecessor_retired_operation_publisher(
            publications,
            publication_encoding,
            reason,
            generation,
            intent_digest,
        )?;
        return matched.map(|publisher| (publisher, None)).ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation has no exact publication owner",
            ))
        });
    }

    let operation = decode_blob_operation_record(value)?;
    let publication = publications
        .get(operation.transfer_id.as_bytes().as_slice())?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation points to a missing publication",
            ))
        })?;
    if lifecycle::publication_record_is_retired_for_encoding(
        publication.value(),
        publication_encoding,
    )
    .map_err(blob_error)?
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "active Blob operation points to a retired publication",
        )));
    }
    let metadata = decode_blob_metadata_for_encoding(publication.value(), publication_encoding)?;
    if blob_intent_digest_for_metadata(&metadata)? != operation.intent_digest {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation intent differs from its publication",
        )));
    }
    Ok((
        metadata.header.stamp.dot.publisher,
        Some(operation.transfer_id),
    ))
}

fn predecessor_retired_operation_publisher(
    publications: &impl ReadableTable<&'static [u8], &'static [u8]>,
    publication_encoding: lifecycle::PublicationEncodingGeneration,
    reason: lifecycle::RetirementReason,
    generation: u64,
    intent_digest: [u8; 32],
) -> Result<Option<NodeId>, StoreError> {
    let mut matched = None;
    for row in publications.iter()? {
        let (_, publication) = row?;
        let Some((publication_reason, publication_generation, _)) =
            lifecycle::publication_retirement(publication.value()).map_err(blob_error)?
        else {
            continue;
        };
        if publication_reason != reason || publication_generation != generation {
            continue;
        }
        let (metadata, _) =
            decode_retired_blob_metadata_for_encoding(publication.value(), publication_encoding)?
                .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob operation publication lacks exact lookup metadata",
                ))
            })?;
        if blob_intent_digest_for_metadata(&metadata)? != intent_digest {
            continue;
        }
        if matched
            .replace(metadata.header.stamp.dot.publisher)
            .is_some()
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation has ambiguous publication ownership",
            )));
        }
    }
    Ok(matched)
}

fn audit_retired_operation_owner(
    publications: &impl ReadableTable<&'static [u8], &'static [u8]>,
    publication_encoding: lifecycle::PublicationEncodingGeneration,
    owner: &BlobOperationOwner,
    value: &[u8],
) -> Result<(), StoreError> {
    retired_blob_operation_metadata(publications, publication_encoding, owner, value).map(|_| ())
}

/// Resolves only the exact retired publication generation. A same-intent live
/// publication cannot substitute for it, and independently expired evidence
/// is legitimate absence rather than an ownership contradiction.
fn retired_blob_operation_metadata(
    publications: &impl ReadableTable<&'static [u8], &'static [u8]>,
    publication_encoding: lifecycle::PublicationEncodingGeneration,
    owner: &BlobOperationOwner,
    value: &[u8],
) -> Result<Option<BlobMetadata>, StoreError> {
    let (reason, generation, _, intent_digest, _) = lifecycle::operation_retirement(value)
        .map_err(blob_error)?
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation audit received an active operation",
            ))
        })?;
    let mut matched = None;
    for row in publications.iter()? {
        let (_, publication) = row?;
        let Some((publication_reason, publication_generation, _)) =
            lifecycle::publication_retirement(publication.value()).map_err(blob_error)?
        else {
            continue;
        };
        if publication_generation != generation {
            continue;
        }
        let (metadata, _) =
            decode_retired_blob_metadata_for_encoding(publication.value(), publication_encoding)?
                .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob operation publication lacks exact lookup metadata",
                ))
            })?;
        let publication_intent = blob_intent_digest_for_metadata(&metadata)?;
        if publication_reason != reason || publication_intent != intent_digest {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation disagrees with its surviving publication",
            )));
        }
        let publication_publisher = metadata.header.stamp.dot.publisher;
        if owner.publisher != publication_publisher {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation owner differs from its publication publisher",
            )));
        }
        if matched.replace(metadata).is_some() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation has ambiguous publication ownership",
            )));
        }
    }
    if matched.is_some() {
        return Ok(matched);
    }

    // A surviving retirement generation is authoritative. Only in its absence
    // may the independently bound intent reveal contradictory surviving state.
    for row in publications.iter()? {
        let (_, publication) = row?;
        let retirement =
            lifecycle::publication_retirement(publication.value()).map_err(blob_error)?;
        let metadata = if retirement.is_some() {
            decode_retired_blob_metadata_for_encoding(publication.value(), publication_encoding)?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "retired Blob operation publication lacks exact lookup metadata",
                    ))
                })?
                .0
        } else {
            decode_blob_metadata_for_encoding(publication.value(), publication_encoding)?
        };
        if blob_intent_digest_for_metadata(&metadata)? != intent_digest {
            continue;
        }
        if owner.publisher != metadata.header.stamp.dot.publisher {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation owner differs from its publication publisher",
            )));
        }
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "retired Blob operation disagrees with its surviving publication",
        )));
    }
    // Current owner-qualified operation keys remain hash-bound by lifecycle
    // audit after their independently expiring publication evidence is gone.
    Ok(None)
}

fn migrate_blob_operation_ownership_write(
    write: &redb::WriteTransaction,
    publication_encoding: lifecycle::PublicationEncodingGeneration,
) -> Result<(), StoreError> {
    let schema = write
        .open_table(METADATA)?
        .get(BLOB_OPERATION_KEY_SCHEMA_VERSION_FIELD)?
        .map(|value| value.value());
    match schema {
        Some(BLOB_OPERATION_KEY_SCHEMA_VERSION) => {
            for row in write.open_table(BLOB_OPERATIONS)?.iter()? {
                let (key, _) = row?;
                decode_blob_operation_owner_key(key.value())?;
            }
            return Ok(());
        }
        Some(_) => {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation ownership schema version is unknown",
            )));
        }
        None => {}
    }

    let publications = write.open_table(BLOB_PUBLICATIONS)?;
    let operations = write.open_table(BLOB_OPERATIONS)?;
    let old_keys = operations
        .iter()?
        .map(|row| row.map(|(key, _)| key.value().to_vec()))
        .collect::<Result<BTreeSet<_>, redb::StorageError>>()?;
    let mut new_keys = BTreeSet::new();
    let mut migrations = Vec::new();
    let mut operation_bytes = 0u64;
    for row in operations.iter()? {
        let (key, value) = row?;
        let operation = BlobOperationKey::new(key.value().to_vec())?;
        let (publisher, active_transfer) =
            predecessor_operation_publisher(&publications, publication_encoding, value.value())?;
        let owner = BlobOperationOwner::new(publisher, operation);
        let new_key = blob_operation_owner_key(&owner)?;
        if !new_keys.insert(new_key.clone())
            || (old_keys.contains(&new_key) && new_key.as_slice() != key.value())
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation ownership migration is ambiguous",
            )));
        }
        let retired = lifecycle::operation_retirement(value.value()).map_err(blob_error)?;
        let predecessor_digest: [u8; 32] = Sha256::digest(key.value()).into();
        if let Some((_, _, old_digest, _, _)) = retired
            && old_digest != predecessor_digest
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "retired Blob operation digest differs from its predecessor key",
            )));
        }
        operation_bytes = operation_bytes
            .checked_add(
                u64::try_from(new_key.len() + value.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        migrations.push(BlobOperationOwnershipMigration {
            old_key: key.value().to_vec(),
            new_key,
            value: value.value().to_vec(),
            active_transfer,
            retired,
        });
    }
    drop(operations);
    drop(publications);
    if operation_bytes > MAX_BLOB_DURABLE_OPERATION_BYTES {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "owner-qualified Blob operation usage exceeds its durable safety cap",
        )));
    }

    let lifecycle_current = write
        .list_tables()?
        .any(|table| table.name() == lifecycle::BLOB_LIFECYCLE_METADATA.name())
        && write
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)?
            .get("schema_version")?
            .map(|value| value.value())
            == Some(5);
    for migration in &migrations {
        if lifecycle_current {
            if let Some(transfer) = migration.active_transfer {
                lifecycle::remove_operation_owner(write, transfer, &migration.old_key)?;
                lifecycle::insert_operation_owner(write, transfer, &migration.new_key)?;
            } else if let Some((_, _, old_digest, _, age)) = migration.retired {
                let deadline = age
                    .project(age.checkpoint_sample())
                    .map_err(blob_error)?
                    .deadline;
                lifecycle::replace_operation_retirement_authority(
                    write,
                    old_digest,
                    &migration.old_key,
                    Sha256::digest(&migration.new_key).into(),
                    &migration.new_key,
                    deadline,
                )?;
            }
        }
        write
            .open_table(BLOB_OPERATIONS)?
            .remove(migration.old_key.as_slice())?;
    }
    for migration in migrations {
        let value = if let Some((reason, generation, _, intent_digest, age)) = migration.retired {
            lifecycle::retired_operation_record(
                reason,
                generation,
                Sha256::digest(&migration.new_key).into(),
                intent_digest,
                age,
            )
        } else {
            migration.value
        };
        write
            .open_table(BLOB_OPERATIONS)?
            .insert(migration.new_key.as_slice(), value.as_slice())?;
    }
    let mut metadata = write.open_table(METADATA)?;
    metadata.insert(BLOB_OPERATION_TOTAL_BYTES, operation_bytes)?;
    metadata.insert(
        BLOB_OPERATION_KEY_SCHEMA_VERSION_FIELD,
        BLOB_OPERATION_KEY_SCHEMA_VERSION,
    )?;
    Ok(())
}

pub(crate) fn audit_blob_tables_write(
    write: &redb::WriteTransaction,
    shared: &mut StateAuditSnapshot,
) -> Result<BlobAuditSnapshot, StoreError> {
    if !blob_schema_present_write(write)? {
        initialize_blob_schema(write)?;
    }
    pack_lifecycle::audit_write(write)?;
    upload::audit_blob_uploads_write(write)?;
    upload::extend_profile5_reserved_publisher_high_write(
        write,
        &mut shared.expected_publisher_high,
    )?;
    let publication_encoding = lifecycle::publication_encoding_migration_write(write)?;
    migrate_blob_operation_ownership_write(write, publication_encoding)?;
    let deletion_owner_binding = depot::depot_owner_binding_if_present_write(write)?;
    let (deletion_schema_migrated, deletion_audit) =
        deletion::audit_or_migrate_blob_deletion_write(write, deletion_owner_binding)?;
    let publications = write.open_table(BLOB_PUBLICATIONS)?;
    let bytes = write.open_table(BLOB_BYTES)?;
    let markers = write.open_table(BLOB_ACCEPTANCE_MARKERS)?;
    let semantic_items = write.open_table(BLOB_SEMANTIC_ITEMS)?;
    let content = write.open_table(BLOB_CONTENT_INDEX)?;
    let operations = write.open_table(BLOB_OPERATIONS)?;
    let accepted_dots = write.open_table(ACCEPTED_DOTS)?;
    let publisher_high = write.open_table(PUBLISHER_HIGH_WATER)?;
    let frontier = write.open_table(CAUSAL_FRONTIER)?;
    let mut stats = BlobStoreStats::default();
    let mut marker_values = BTreeSet::new();
    let mut expected_content = BTreeMap::new();
    let mut content_counts = BTreeMap::<Vec<u8>, usize>::new();
    let mut retired_publications = 0u64;
    let mut publication_transfers = BTreeSet::new();

    for row in publications.iter()? {
        let (key, value) = row?;
        let transfer_id = parse_blob_transfer_id("Blob publication table", key.value())?;
        publication_transfers.insert(transfer_id.as_bytes().to_vec());
        if transfer_id_exists_outside_blob(write, transfer_id.as_bytes())? {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *transfer_id.as_bytes(),
            });
        }
        if lifecycle::publication_record_is_retired_for_encoding(
            value.value(),
            publication_encoding,
        )
        .map_err(blob_error)?
        {
            let (publication, marker) =
                decode_retired_blob_metadata_for_encoding(value.value(), publication_encoding)?
                    .ok_or_else(|| {
                        blob_error(BlobStoreError::SchemaInvariant(
                            "retired Blob publication is missing lookup metadata",
                        ))
                    })?;
            if publication.transfer_id != transfer_id
                || marker == 0
                || !marker_values.insert(marker)
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob publication lookup metadata is inconsistent",
                )));
            }
            if semantic_id_exists_outside_blob(write, publication.semantic_id.as_bytes())? {
                return Err(StoreError::SemanticNamespaceCollision {
                    semantic_id: *publication.semantic_id.as_bytes(),
                });
            }
            let indexed = semantic_items
                .get(publication.semantic_id.as_bytes().as_slice())?
                .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
                .transpose()?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "retired Blob publication is missing its semantic lookup",
                    ))
                })?;
            if indexed != transfer_id {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob semantic lookup points to another publication",
                )));
            }
            let content_key = blob_content_key(
                &publication.header.topic,
                &publication.header.scope,
                publication.blob_id,
                publication.semantic_id,
            )?;
            if expected_content.insert(content_key, transfer_id).is_some() {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "multiple Blob publications claim one content index key",
                )));
            }
            let dot = publication.header.stamp.dot;
            let dot_key = accepted_dot_key(dot).to_vec();
            if shared
                .expected_dots
                .insert(dot_key.clone(), *publication.semantic_id.as_bytes())
                .is_some()
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "multiple semantic classes claim one accepted causal dot",
                )));
            }
            let accepted = accepted_dots
                .get(dot_key.as_slice())?
                .map(|value| parse_digest32("accepted dot table", value.value()))
                .transpose()?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "retired Blob publication is missing its accepted-dot row",
                    ))
                })?;
            if accepted != *publication.semantic_id.as_bytes() {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "accepted-dot ledger points to another semantic publication",
                )));
            }
            let durable_high = publisher_high
                .get(dot.publisher.as_slice())?
                .map_or(0, |value| value.value());
            if durable_high < dot.counter {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "publisher high-water is behind an accepted Blob dot",
                )));
            }
            shared
                .expected_publisher_high
                .entry(dot.publisher.to_vec())
                .and_modify(|current| *current = (*current).max(dot.counter))
                .or_insert(dot.counter);
            let frontier_key = causal_frontier_key(
                &publication.header.topic,
                &publication.header.scope,
                dot.publisher,
            )?;
            if frontier
                .get(frontier_key.as_slice())?
                .map_or(0, |value| value.value())
                < dot.counter
            {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "causal frontier is behind an accepted Blob dot",
                )));
            }
            shared
                .expected_frontier
                .entry(frontier_key)
                .and_modify(|current| *current = (*current).max(dot.counter))
                .or_insert(dot.counter);
            shared
                .domain_publishers
                .entry(event_domain_prefix(
                    &publication.header.topic,
                    &publication.header.scope,
                )?)
                .or_default()
                .insert(dot.publisher);
            stats.last_acceptance_marker = stats.last_acceptance_marker.max(marker);
            retired_publications = retired_publications
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            continue;
        }
        let publication = decode_blob_metadata_for_encoding(value.value(), publication_encoding)?;
        if publication.transfer_id != transfer_id {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob metadata transfer identity differs from its key",
            )));
        }
        let route = publication.header.blob_route.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "accepted Blob publication is missing its route commitment",
            ))
        })?;
        depot::audit_publication_import_write(
            write,
            publication.variant_id,
            publication.blob_id,
            publication.header.key_epoch,
            publication.manifest_digest,
            route.chunk_count(),
            publication.physical_lineage,
        )?;
        if semantic_id_exists_outside_blob(write, publication.semantic_id.as_bytes())? {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *publication.semantic_id.as_bytes(),
            });
        }
        let exact = bytes.get(key.value())?.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob metadata is missing exact source bytes",
            ))
        })?;
        if BlobTransferId::new(Sha256::digest(exact.value()).into()) != transfer_id {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob source bytes fail exact transfer identity audit",
            )));
        }
        let marker = markers
            .get(key.value())?
            .map(|value| value.value())
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob metadata is missing its acceptance marker",
                ))
            })?;
        if marker == 0 || !marker_values.insert(marker) {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob acceptance markers must be nonzero and unique",
            )));
        }
        let indexed = semantic_items
            .get(publication.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
            .transpose()?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publication is missing its semantic index",
                ))
            })?;
        if indexed != transfer_id {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob semantic index points to another publication",
            )));
        }
        let content_key = blob_content_key(
            &publication.header.topic,
            &publication.header.scope,
            publication.blob_id,
            publication.semantic_id,
        )?;
        if expected_content.insert(content_key, transfer_id).is_some() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "multiple Blob publications claim one content index key",
            )));
        }
        let content_prefix = blob_content_prefix(
            &publication.header.topic,
            &publication.header.scope,
            publication.blob_id,
        )?;
        let content_count = content_counts.entry(content_prefix).or_default();
        *content_count = content_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if *content_count > MAX_BLOB_PUBLICATIONS_PER_CONTENT {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob content publication count exceeds its durable safety cap",
            )));
        }
        let dot = publication.header.stamp.dot;
        let dot_key = accepted_dot_key(dot).to_vec();
        if shared
            .expected_dots
            .insert(dot_key.clone(), *publication.semantic_id.as_bytes())
            .is_some()
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "multiple semantic classes claim one accepted causal dot",
            )));
        }
        let accepted = accepted_dots
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publication is missing its accepted-dot row",
                ))
            })?;
        if accepted != *publication.semantic_id.as_bytes() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "accepted-dot ledger points to another semantic publication",
            )));
        }
        let durable_high = publisher_high
            .get(dot.publisher.as_slice())?
            .map_or(0, |value| value.value());
        if durable_high < dot.counter {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "publisher high-water is behind an accepted Blob dot",
            )));
        }
        shared
            .expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        let frontier_key = causal_frontier_key(
            &publication.header.topic,
            &publication.header.scope,
            dot.publisher,
        )?;
        if frontier
            .get(frontier_key.as_slice())?
            .map_or(0, |value| value.value())
            < dot.counter
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "causal frontier is behind an accepted Blob dot",
            )));
        }
        shared
            .expected_frontier
            .entry(frontier_key)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        shared
            .domain_publishers
            .entry(event_domain_prefix(
                &publication.header.topic,
                &publication.header.scope,
            )?)
            .or_default()
            .insert(dot.publisher);
        stats.publications = stats
            .publications
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        stats.total_sealed_bytes = stats
            .total_sealed_bytes
            .checked_add(
                u64::try_from(exact.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        stats.last_acceptance_marker = stats.last_acceptance_marker.max(marker);
    }
    let lifecycle_table_names = write
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    if write
        .list_multimap_tables()?
        .any(|table| table.name() == lifecycle::BLOB_REPLAY_CAUSAL_FENCES.name())
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob replay causal-fence table has the wrong table kind",
        )));
    }
    if lifecycle_table_names.contains(lifecycle::BLOB_REPLAY_FENCES.name()) {
        let mut causal_fences = BTreeMap::new();
        if lifecycle_table_names.contains(lifecycle::BLOB_REPLAY_CAUSAL_FENCES.name()) {
            for row in write
                .open_table(lifecycle::BLOB_REPLAY_CAUSAL_FENCES)?
                .iter()?
            {
                let (key, value) = row?;
                let digest: [u8; 32] = value.value().try_into().map_err(|_| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob replay causal fence has an invalid digest length",
                    ))
                })?;
                if key.value().len() != 40
                    || causal_fences.insert(key.value().to_vec(), digest).is_some()
                {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob replay causal fence key is not canonical",
                    )));
                }
            }
        }
        let replays = write.open_table(lifecycle::BLOB_REPLAY_FENCES)?;
        extend_shared_with_expired_blob_replay_authority(
            &replays,
            &accepted_dots,
            &publisher_high,
            &publication_transfers,
            causal_fences,
            shared,
        )?;
    }
    let lifecycle_publications = stats
        .publications
        .checked_add(retired_publications)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    stats.acceptance_markers = markers.len()?;
    if bytes.len()? != stats.publications
        || markers.len()? != stats.publications
        || semantic_items.len()? != lifecycle_publications
        || content.len()? != lifecycle_publications
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication schema has missing or orphan rows",
        )));
    }
    for row in content.iter()? {
        let (key, value) = row?;
        let transfer = parse_blob_transfer_id("Blob content index", value.value())?;
        if expected_content.get(key.value()) != Some(&transfer) {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob content index contains an orphan or mismatched row",
            )));
        }
    }
    let mut active_equivalent_operation_bytes = 0u64;
    for row in operations.iter()? {
        let (key, value) = row?;
        let owner = decode_blob_operation_owner_key(key.value())?;
        let retired = lifecycle::operation_record_is_retired(value.value()).map_err(blob_error)?;
        if retired {
            audit_retired_operation_owner(
                &publications,
                publication_encoding,
                &owner,
                value.value(),
            )?;
        }
        if !retired {
            let operation = decode_blob_operation_record(value.value())?;
            let publication = publications
                .get(operation.transfer_id.as_bytes().as_slice())?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob operation points to a missing publication",
                    ))
                })?;
            if lifecycle::publication_record_is_retired(publication.value()).map_err(blob_error)? {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "active Blob operation points to a retired publication",
                )));
            }
            let publication =
                decode_blob_metadata_for_encoding(publication.value(), publication_encoding)?;
            if owner.publisher != publication.header.stamp.dot.publisher {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob operation owner differs from its publication publisher",
                )));
            }
        }
        stats.operations = stats
            .operations
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        let entry_bytes = key
            .value()
            .len()
            .checked_add(value.value().len())
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        stats.operation_bytes = stats
            .operation_bytes
            .checked_add(entry_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        let active_equivalent_entry = if retired {
            entry_bytes
                .checked_sub(MAX_BLOB_OPERATION_RETIREMENT_GROWTH_BYTES)
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "retired Blob operation is shorter than its fixed growth",
                    ))
                })?
        } else {
            entry_bytes
        };
        active_equivalent_operation_bytes = active_equivalent_operation_bytes
            .checked_add(active_equivalent_entry)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    let active_operation_byte_limit = MAX_BLOB_OPERATION_BYTES
        .checked_add(
            stats
                .operations
                .checked_mul(BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES as u64)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?,
        )
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if stats.operations > MAX_BLOB_OPERATIONS
        || active_equivalent_operation_bytes > active_operation_byte_limit
        || stats.operation_bytes > MAX_BLOB_DURABLE_OPERATION_BYTES
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation usage exceeds its durable safety caps",
        )));
    }
    let depot_stats = depot::audit_depot_metadata_write(write, &deletion_audit)?;
    let pack_capacity = pack_lifecycle::active_capacity_usage_write(write)?;
    stats.variants = depot_stats
        .variants
        .checked_add(pack_capacity.variants)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    stats.finalized_variants = depot_stats
        .finalized_variants
        .checked_add(pack_capacity.variants)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    stats.committed_chunks = depot_stats
        .committed_chunks
        .checked_add(pack_capacity.chunks)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    stats.committed_file_bytes = depot_stats
        .committed_file_bytes
        .checked_add(pack_lifecycle::active_committed_file_bytes_write(write)?)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    stats.reserved_file_bytes = depot_stats
        .reserved_file_bytes
        .checked_add(pack_capacity.bytes)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    let network = audit_blob_network_tables_write_with_publications(
        write,
        read_mission_binding(write)?,
        deletion_owner_binding,
        &publications,
        pending_blob_encoding_for_publication_encoding(publication_encoding),
        publication_encoding,
    )?;
    stats.pending_sources = network.pending_sources;
    stats.carrier_prefixes = network.carrier_prefixes;
    stats.network_staging_bytes = network.staging.bytes;
    stats.carrier_fetch_cursors = network.carrier_cursors;
    let mut metadata = write.open_table(METADATA)?;
    audit_or_initialize_counter(&mut metadata, BLOB_ITEM_COUNT, stats.publications)?;
    audit_or_initialize_counter(&mut metadata, BLOB_TOTAL_BYTES, stats.total_sealed_bytes)?;
    stats.last_acceptance_marker =
        audit_or_initialize_blob_marker_high_water(&mut metadata, stats.last_acceptance_marker)?;
    audit_or_initialize_counter(&mut metadata, BLOB_OPERATION_COUNT, stats.operations)?;
    audit_or_initialize_counter(
        &mut metadata,
        BLOB_OPERATION_TOTAL_BYTES,
        stats.operation_bytes,
    )?;
    drop(metadata);
    drop(publications);
    drop(markers);
    Ok(BlobAuditSnapshot {
        stats,
        deletion_schema_migrated,
    })
}

pub(crate) fn inspect_blob_tables_read(
    read: &redb::ReadTransaction,
) -> Result<BlobAuditSnapshot, StoreError> {
    let tables = blob_table_names();
    let stream_tables = stream_blob_table_names();
    let multimap_tables = read
        .list_multimap_tables()?
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    if multimap_tables.contains(OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME) {
        return Err(blob_error(
            BlobStoreError::UnsupportedLegacyProfile5ReceiptSchema,
        ));
    }
    if multimap_tables
        .iter()
        .any(|table| tables.contains(&table.as_str()) || stream_tables.contains(&table.as_str()))
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema has the wrong table kind",
        )));
    }
    let existing = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    if existing.contains(OBSOLETE_PROFILE5_RECEIPT_TABLE_NAME) {
        return Err(blob_error(
            BlobStoreError::UnsupportedLegacyProfile5ReceiptSchema,
        ));
    }
    let legacy = legacy_blob_table_names();
    let legacy_present = legacy
        .iter()
        .filter(|table| existing.contains(**table))
        .count();
    let network = network_blob_table_names();
    let network_present = network
        .iter()
        .filter(|table| existing.contains(**table))
        .count();
    let network_current = network_present == network.len();
    let upload_present = existing.contains(BLOB_UPLOADS.name());
    let pack_present = existing.contains(pack_lifecycle::BLOB_PROFILE5_PACKS.name());
    let extension_group_supported = matches!(
        (network_present, upload_present, pack_present),
        (0, false, false) | (4, false, false) | (4, true, true)
    );
    let stream_present = stream_tables
        .iter()
        .filter(|table| existing.contains(**table))
        .count();
    let metadata = read.open_table(METADATA)?;
    let global = blob_global_metadata_fields();
    let global_present = global
        .iter()
        .map(|field| metadata.get(*field).map(|value| value.is_some()))
        .collect::<Result<Vec<_>, _>>()?;
    let operation_ownership_current = match metadata
        .get(BLOB_OPERATION_KEY_SCHEMA_VERSION_FIELD)?
        .map(|value| value.value())
    {
        Some(BLOB_OPERATION_KEY_SCHEMA_VERSION) => true,
        None => false,
        Some(_) => {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob operation ownership schema version is unknown",
            )));
        }
    };
    if stream_present != 0 && stream_present != stream_tables.len() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema group is incomplete",
        )));
    }
    let stream_complete_empty = if stream_present == stream_tables.len() {
        let empty = read.open_table(BLOB_STREAM_RESERVATIONS)?.len()? == 0
            && read.open_table(BLOB_STREAM_OPERATIONS)?.len()? == 0
            && read.open_table(BLOB_STREAM_PUBLICATIONS)?.len()? == 0
            && read.open_table(BLOB_STREAM_CONFLICTS)?.len()? == 0
            && read.open_table(BLOB_STREAM_VARIANTS)?.len()? == 0
            && read.open_table(BLOB_STREAM_RETIREMENTS)?.len()? == 0;
        if !empty {
            return Err(blob_error(
                BlobStoreError::UnsupportedExperimentalBlobStreamSchema,
            ));
        }
        true
    } else {
        false
    };
    if legacy_present == 0
        && network_present == 0
        && (stream_present == 0 || stream_complete_empty)
        && !upload_present
        && !pack_present
        && global_present.iter().all(|present| !present)
    {
        lifecycle::require_blob_lifecycle_absent_read(read)?;
        deletion::require_blob_deletion_absent_read(read)?;
        return Ok(BlobAuditSnapshot::default());
    }
    if legacy_present != legacy.len()
        || !(network_present == 0 || network_current)
        || !extension_group_supported
        || global_present.iter().any(|present| !present)
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "mission-scoped Blob schema group is incomplete",
        )));
    }
    if !upload_present {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob predecessor schema requires writable Profile-5 extension",
        )));
    }
    drop(metadata);
    pack_lifecycle::audit_read(read)?;
    upload::audit_blob_uploads_read(read)?;
    let deletion_owner_binding = depot::depot_owner_binding_if_present_read(read)?;
    let deletion_audit = deletion::inspect_blob_deletion_read(read, deletion_owner_binding)?;
    let publication_encoding = lifecycle::publication_encoding_migration_read(read)?;

    // The read-only audit uses a temporary shared snapshot and verifies Blob
    // rows directly; the caller later checks the complete shared ledgers after
    // combining Event, State, Record, and Blob expectations.
    let publications = read.open_table(BLOB_PUBLICATIONS)?;
    let bytes = read.open_table(BLOB_BYTES)?;
    let markers = read.open_table(BLOB_ACCEPTANCE_MARKERS)?;
    let semantic = read.open_table(BLOB_SEMANTIC_ITEMS)?;
    let content = read.open_table(BLOB_CONTENT_INDEX)?;
    let operations = read.open_table(BLOB_OPERATIONS)?;
    let mut stats = BlobStoreStats::default();
    let mut marker_values = BTreeSet::new();
    let mut expected_content = BTreeMap::new();
    let mut content_counts = BTreeMap::<Vec<u8>, usize>::new();
    let mut retired_publications = 0u64;
    for row in publications.iter()? {
        let (key, value) = row?;
        let transfer = parse_blob_transfer_id("Blob publication table", key.value())?;
        if lifecycle::publication_record_is_retired_for_encoding(
            value.value(),
            publication_encoding,
        )
        .map_err(blob_error)?
        {
            let (publication, marker) =
                decode_retired_blob_metadata_for_encoding(value.value(), publication_encoding)?
                    .ok_or_else(|| {
                        blob_error(BlobStoreError::SchemaInvariant(
                            "retired Blob publication is missing lookup metadata",
                        ))
                    })?;
            if publication.transfer_id != transfer || !marker_values.insert(marker) {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob publication lookup metadata is inconsistent",
                )));
            }
            let indexed = semantic
                .get(publication.semantic_id.as_bytes().as_slice())?
                .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
                .transpose()?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "retired Blob publication is missing its semantic lookup",
                    ))
                })?;
            if indexed != transfer {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "retired Blob semantic lookup points to another publication",
                )));
            }
            expected_content.insert(
                blob_content_key(
                    &publication.header.topic,
                    &publication.header.scope,
                    publication.blob_id,
                    publication.semantic_id,
                )?,
                transfer,
            );
            stats.last_acceptance_marker = stats.last_acceptance_marker.max(marker);
            retired_publications = retired_publications
                .checked_add(1)
                .ok_or(StoreError::ItemCountAccountingOverflow)?;
            continue;
        }
        let publication = decode_blob_metadata_for_encoding(value.value(), publication_encoding)?;
        if publication.transfer_id != transfer {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob metadata transfer identity differs from its key",
            )));
        }
        let route = publication.header.blob_route.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "accepted Blob publication is missing its route commitment",
            ))
        })?;
        depot::audit_publication_import_read(
            read,
            publication.variant_id,
            publication.blob_id,
            publication.header.key_epoch,
            publication.manifest_digest,
            route.chunk_count(),
            publication.physical_lineage,
        )?;
        let exact = bytes.get(key.value())?.ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob metadata is missing exact source bytes",
            ))
        })?;
        if BlobTransferId::new(Sha256::digest(exact.value()).into()) != transfer {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob source bytes fail exact transfer identity audit",
            )));
        }
        let marker = markers
            .get(key.value())?
            .map(|value| value.value())
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob metadata is missing its acceptance marker",
                ))
            })?;
        if marker == 0 || !marker_values.insert(marker) {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob acceptance markers must be nonzero and unique",
            )));
        }
        let indexed = semantic
            .get(publication.semantic_id.as_bytes().as_slice())?
            .map(|value| parse_blob_transfer_id("Blob semantic item table", value.value()))
            .transpose()?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publication is missing its semantic index",
                ))
            })?;
        if indexed != transfer {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob semantic index points to another publication",
            )));
        }
        expected_content.insert(
            blob_content_key(
                &publication.header.topic,
                &publication.header.scope,
                publication.blob_id,
                publication.semantic_id,
            )?,
            transfer,
        );
        let content_prefix = blob_content_prefix(
            &publication.header.topic,
            &publication.header.scope,
            publication.blob_id,
        )?;
        let content_count = content_counts.entry(content_prefix).or_default();
        *content_count = content_count
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        if *content_count > MAX_BLOB_PUBLICATIONS_PER_CONTENT {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob content publication count exceeds its durable safety cap",
            )));
        }
        stats.publications += 1;
        stats.total_sealed_bytes = stats
            .total_sealed_bytes
            .checked_add(
                u64::try_from(exact.value().len())
                    .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        stats.last_acceptance_marker = stats.last_acceptance_marker.max(marker);
    }
    stats.acceptance_markers = markers.len()?;
    let lifecycle_publications = stats
        .publications
        .checked_add(retired_publications)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if bytes.len()? != stats.publications
        || markers.len()? != stats.publications
        || semantic.len()? != lifecycle_publications
        || content.len()? != lifecycle_publications
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob publication schema has missing, orphan, or noncontiguous rows",
        )));
    }
    for row in content.iter()? {
        let (key, value) = row?;
        let transfer = parse_blob_transfer_id("Blob content index", value.value())?;
        if expected_content.get(key.value()) != Some(&transfer) {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob content index contains an orphan or mismatched row",
            )));
        }
    }
    let mut active_equivalent_operation_bytes = 0u64;
    for row in operations.iter()? {
        let (key, value) = row?;
        let owner = if operation_ownership_current {
            decode_blob_operation_owner_key(key.value())?
        } else {
            let operation = BlobOperationKey::new(key.value().to_vec())?;
            let (publisher, _) = predecessor_operation_publisher(
                &publications,
                publication_encoding,
                value.value(),
            )?;
            BlobOperationOwner::new(publisher, operation)
        };
        let retired = lifecycle::operation_record_is_retired(value.value()).map_err(blob_error)?;
        if retired && operation_ownership_current {
            audit_retired_operation_owner(
                &publications,
                publication_encoding,
                &owner,
                value.value(),
            )?;
        }
        if !retired {
            let operation = decode_blob_operation_record(value.value())?;
            let publication = publications
                .get(operation.transfer_id.as_bytes().as_slice())?
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob operation points to a missing publication",
                    ))
                })?;
            if lifecycle::publication_record_is_retired(publication.value()).map_err(blob_error)? {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "active Blob operation points to a retired publication",
                )));
            }
            let publication =
                decode_blob_metadata_for_encoding(publication.value(), publication_encoding)?;
            if owner.publisher != publication.header.stamp.dot.publisher {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob operation owner differs from its publication publisher",
                )));
            }
        }
        stats.operations += 1;
        let entry_bytes = key
            .value()
            .len()
            .checked_add(value.value().len())
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        stats.operation_bytes = stats
            .operation_bytes
            .checked_add(entry_bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        let active_equivalent_entry = if retired {
            entry_bytes
                .checked_sub(MAX_BLOB_OPERATION_RETIREMENT_GROWTH_BYTES)
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "retired Blob operation is shorter than its fixed growth",
                    ))
                })?
        } else {
            entry_bytes
        };
        active_equivalent_operation_bytes = active_equivalent_operation_bytes
            .checked_add(active_equivalent_entry)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    let active_operation_byte_limit = if operation_ownership_current {
        MAX_BLOB_OPERATION_BYTES
            .checked_add(
                stats
                    .operations
                    .checked_mul(BLOB_OPERATION_OWNER_KEY_PREFIX_BYTES as u64)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?,
            )
            .ok_or(StoreError::PayloadByteAccountingOverflow)?
    } else {
        MAX_BLOB_OPERATION_BYTES
    };
    if stats.operations > MAX_BLOB_OPERATIONS
        || active_equivalent_operation_bytes > active_operation_byte_limit
        || stats.operation_bytes > MAX_BLOB_DURABLE_OPERATION_BYTES
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob operation usage exceeds its durable safety caps",
        )));
    }
    let depot_stats = depot::inspect_depot_metadata_read(read, &deletion_audit)?;
    let pack_capacity = pack_lifecycle::active_capacity_usage_read(read)?;
    stats.variants = depot_stats
        .variants
        .checked_add(pack_capacity.variants)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    stats.finalized_variants = depot_stats
        .finalized_variants
        .checked_add(pack_capacity.variants)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    stats.committed_chunks = depot_stats
        .committed_chunks
        .checked_add(pack_capacity.chunks)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    stats.committed_file_bytes = depot_stats
        .committed_file_bytes
        .checked_add(pack_lifecycle::active_committed_file_bytes_read(read)?)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    stats.reserved_file_bytes = depot_stats
        .reserved_file_bytes
        .checked_add(pack_capacity.bytes)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    if network_current {
        let network = inspect_blob_network_tables_read_with_publications(
            read,
            deletion_owner_binding,
            &publications,
            pending_blob_encoding_for_publication_encoding(publication_encoding),
            publication_encoding,
        )?;
        stats.pending_sources = network.pending_sources;
        stats.carrier_prefixes = network.carrier_prefixes;
        stats.network_staging_bytes = network.staging.bytes;
        stats.carrier_fetch_cursors = network.carrier_cursors;
    }
    let lifecycle_usage = lifecycle::inspect_blob_lifecycle_read(read)?;
    let metadata = read.open_table(METADATA)?;
    let durable_marker = metadata
        .get(LAST_BLOB_ACCEPTANCE_MARKER)?
        .ok_or(StoreError::MissingAccountingMetadata {
            field: LAST_BLOB_ACCEPTANCE_MARKER,
        })?
        .value();
    if durable_marker < stats.last_acceptance_marker {
        return Err(StoreError::AccountingMismatch {
            field: LAST_BLOB_ACCEPTANCE_MARKER,
            durable: durable_marker,
            reconstructed: stats.last_acceptance_marker,
        });
    }
    stats.last_acceptance_marker = durable_marker;
    for (field, reconstructed) in [
        (BLOB_ITEM_COUNT, stats.publications),
        (BLOB_TOTAL_BYTES, stats.total_sealed_bytes),
        (BLOB_OPERATION_COUNT, stats.operations),
        (BLOB_OPERATION_TOTAL_BYTES, stats.operation_bytes),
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
    lifecycle_usage.apply_to_stats(&mut stats);
    drop(publications);
    drop(markers);
    pressure::inspect_pressure_read(read, lifecycle::lifecycle_generation_is_current_read(read)?)?;
    Ok(BlobAuditSnapshot {
        stats,
        deletion_schema_migrated: false,
    })
}

/// Extends the exact shared causal-ledger reconstruction used by strict inspection.
pub(crate) fn inspect_blob_tables_read_with_shared(
    read: &redb::ReadTransaction,
    shared: &mut StateAuditSnapshot,
) -> Result<BlobAuditSnapshot, StoreError> {
    let snapshot = inspect_blob_tables_read(read)?;
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    if table_names.contains(BLOB_UPLOADS.name()) {
        upload::extend_profile5_reserved_publisher_high_read(
            read,
            &mut shared.expected_publisher_high,
        )?;
    }
    if !table_names.contains(BLOB_PUBLICATIONS.name()) {
        return Ok(snapshot);
    }
    let publications = read.open_table(BLOB_PUBLICATIONS)?;
    let publication_encoding = lifecycle::publication_encoding_migration_read(read)?;
    let accepted_dots = table_names
        .contains(ACCEPTED_DOTS.name())
        .then(|| read.open_table(ACCEPTED_DOTS))
        .transpose()?;
    let publisher_high = table_names
        .contains(PUBLISHER_HIGH_WATER.name())
        .then(|| read.open_table(PUBLISHER_HIGH_WATER))
        .transpose()?;
    let frontier = table_names
        .contains(CAUSAL_FRONTIER.name())
        .then(|| read.open_table(CAUSAL_FRONTIER))
        .transpose()?;
    let events = table_names
        .contains(EVENTS.name())
        .then(|| read.open_table(EVENTS))
        .transpose()?;
    let states = table_names
        .contains(STATES.name())
        .then(|| read.open_table(STATES))
        .transpose()?;
    let records = table_names
        .contains(RECORDS.name())
        .then(|| read.open_table(RECORDS))
        .transpose()?;
    let route_cache = table_names
        .contains(ROUTE_CACHE.name())
        .then(|| read.open_table(ROUTE_CACHE))
        .transpose()?;
    let controls = table_names
        .contains(CONTROL_RECORDS.name())
        .then(|| read.open_table(CONTROL_RECORDS))
        .transpose()?;
    let event_semantic = table_names
        .contains(SEMANTIC_ITEMS.name())
        .then(|| read.open_table(SEMANTIC_ITEMS))
        .transpose()?;
    let state_semantic = table_names
        .contains(STATE_SEMANTIC_ITEMS.name())
        .then(|| read.open_table(STATE_SEMANTIC_ITEMS))
        .transpose()?;
    let record_semantic = table_names
        .contains(RECORD_SEMANTIC_ITEMS.name())
        .then(|| read.open_table(RECORD_SEMANTIC_ITEMS))
        .transpose()?;
    let route_semantic_ids = if table_names.contains(ROUTE_CACHE_CLAIMS.name()) {
        read.open_table(ROUTE_CACHE_CLAIMS)?
            .iter()?
            .map(|row| {
                let (_, claim) = row?;
                Ok(*decode_event_metadata(claim.value())?.semantic_id.as_bytes())
            })
            .collect::<Result<BTreeSet<_>, StoreError>>()?
    } else {
        BTreeSet::new()
    };
    let mut publication_transfers = BTreeSet::new();
    for row in publications.iter()? {
        let (key, value) = row?;
        let transfer = parse_blob_transfer_id("Blob publication table", key.value())?;
        publication_transfers.insert(transfer.as_bytes().to_vec());
        if events
            .as_ref()
            .map(|table| table.get(key.value()))
            .transpose()?
            .flatten()
            .is_some()
            || states
                .as_ref()
                .map(|table| table.get(key.value()))
                .transpose()?
                .flatten()
                .is_some()
            || records
                .as_ref()
                .map(|table| table.get(key.value()))
                .transpose()?
                .flatten()
                .is_some()
            || route_cache
                .as_ref()
                .map(|table| table.get(key.value()))
                .transpose()?
                .flatten()
                .is_some()
            || controls
                .as_ref()
                .map(|table| table.get(key.value()))
                .transpose()?
                .flatten()
                .is_some()
        {
            return Err(StoreError::TransferNamespaceCollision {
                transfer_id: *transfer.as_bytes(),
            });
        }
        let publication = if lifecycle::publication_record_is_retired_for_encoding(
            value.value(),
            publication_encoding,
        )
        .map_err(blob_error)?
        {
            decode_retired_blob_metadata_for_encoding(value.value(), publication_encoding)?
                .map(|(publication, _)| publication)
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "retired Blob publication is missing lookup metadata",
                    ))
                })?
        } else {
            decode_blob_metadata_for_encoding(value.value(), publication_encoding)?
        };
        let semantic = publication.semantic_id.as_bytes().as_slice();
        if event_semantic
            .as_ref()
            .map(|table| table.get(semantic))
            .transpose()?
            .flatten()
            .is_some()
            || state_semantic
                .as_ref()
                .map(|table| table.get(semantic))
                .transpose()?
                .flatten()
                .is_some()
            || record_semantic
                .as_ref()
                .map(|table| table.get(semantic))
                .transpose()?
                .flatten()
                .is_some()
            || route_semantic_ids.contains(publication.semantic_id.as_bytes())
        {
            return Err(StoreError::SemanticNamespaceCollision {
                semantic_id: *publication.semantic_id.as_bytes(),
            });
        }
        let dot = publication.header.stamp.dot;
        let dot_key = accepted_dot_key(dot).to_vec();
        if shared
            .expected_dots
            .insert(dot_key.clone(), *publication.semantic_id.as_bytes())
            .is_some()
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "multiple semantic classes claim one accepted causal dot",
            )));
        }
        let accepted = accepted_dots
            .as_ref()
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publications exist without the shared accepted-dot ledger",
                ))
            })?
            .get(dot_key.as_slice())?
            .map(|value| parse_digest32("accepted dot table", value.value()))
            .transpose()?
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publication is missing its accepted-dot row",
                ))
            })?;
        if accepted != *publication.semantic_id.as_bytes() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "accepted-dot ledger points to another semantic publication",
            )));
        }
        if publisher_high
            .as_ref()
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publications exist without the shared publisher high-water ledger",
                ))
            })?
            .get(dot.publisher.as_slice())?
            .map_or(0, |value| value.value())
            < dot.counter
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "publisher high-water is behind an accepted Blob dot",
            )));
        }
        shared
            .expected_publisher_high
            .entry(dot.publisher.to_vec())
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        let frontier_key = causal_frontier_key(
            &publication.header.topic,
            &publication.header.scope,
            dot.publisher,
        )?;
        if frontier
            .as_ref()
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob publications exist without the shared causal frontier",
                ))
            })?
            .get(frontier_key.as_slice())?
            .map_or(0, |value| value.value())
            < dot.counter
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "causal frontier is behind an accepted Blob dot",
            )));
        }
        shared
            .expected_frontier
            .entry(frontier_key)
            .and_modify(|current| *current = (*current).max(dot.counter))
            .or_insert(dot.counter);
        shared
            .domain_publishers
            .entry(event_domain_prefix(
                &publication.header.topic,
                &publication.header.scope,
            )?)
            .or_default()
            .insert(dot.publisher);
    }
    if read
        .list_multimap_tables()?
        .any(|table| table.name() == lifecycle::BLOB_REPLAY_CAUSAL_FENCES.name())
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob replay causal-fence table has the wrong table kind",
        )));
    }
    if table_names.contains(lifecycle::BLOB_REPLAY_FENCES.name()) {
        let mut causal_fences = BTreeMap::new();
        if table_names.contains(lifecycle::BLOB_REPLAY_CAUSAL_FENCES.name()) {
            for row in read
                .open_table(lifecycle::BLOB_REPLAY_CAUSAL_FENCES)?
                .iter()?
            {
                let (key, value) = row?;
                let digest: [u8; 32] = value.value().try_into().map_err(|_| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob replay causal fence has an invalid digest length",
                    ))
                })?;
                if key.value().len() != 40
                    || causal_fences.insert(key.value().to_vec(), digest).is_some()
                {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob replay causal fence key is not canonical",
                    )));
                }
            }
        }
        let replays = read.open_table(lifecycle::BLOB_REPLAY_FENCES)?;
        extend_shared_with_expired_blob_replay_authority(
            &replays,
            accepted_dots.as_ref().ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob replay fences exist without the shared accepted-dot ledger",
                ))
            })?,
            publisher_high.as_ref().ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob replay fences exist without the shared publisher high-water ledger",
                ))
            })?,
            &publication_transfers,
            causal_fences,
            shared,
        )?;
    }
    Ok(snapshot)
}

fn initialize_blob_schema(write: &redb::WriteTransaction) -> Result<(), StoreError> {
    let _ = write.open_table(BLOB_PUBLICATIONS)?;
    let _ = write.open_table(BLOB_BYTES)?;
    let _ = write.open_table(BLOB_SEMANTIC_ITEMS)?;
    let _ = write.open_table(BLOB_CONTENT_INDEX)?;
    let _ = write.open_table(BLOB_ACCEPTANCE_MARKERS)?;
    let _ = write.open_table(BLOB_OPERATIONS)?;
    let _ = write.open_table(BLOB_UPLOADS)?;
    let _ = write.open_table(upload::BLOB_UPLOAD_PACK_REFERENCES)?;
    let _ = write.open_table(pack_lifecycle::BLOB_PROFILE5_PACKS)?;
    let _ = write.open_table(BLOB_IMPORTS)?;
    let _ = write.open_table(BLOB_CHUNKS)?;
    {
        let owner_token = generate_depot_owner_token()?;
        let mut depot = write.open_table(BLOB_DEPOT_METADATA)?;
        depot.insert(DEPOT_SCHEMA_VERSION, BLOB_DEPOT_SCHEMA_VERSION)?;
        depot.insert(DEPOT_VARIANT_COUNT, 0)?;
        depot.insert(DEPOT_COMMITTED_CHUNK_COUNT, 0)?;
        depot.insert(DEPOT_COMMITTED_FILE_BYTES, 0)?;
        depot.insert(DEPOT_RESERVED_FILE_BYTES, 0)?;
        for (field, chunk) in depot_owner_token_fields()
            .into_iter()
            .zip(owner_token.as_chunks::<8>().0)
        {
            depot.insert(field, u64::from_be_bytes(*chunk))?;
        }
    }
    let mut metadata = write.open_table(METADATA)?;
    for field in blob_global_metadata_fields() {
        metadata.insert(field, 0)?;
    }
    metadata.insert(
        BLOB_OPERATION_KEY_SCHEMA_VERSION_FIELD,
        BLOB_OPERATION_KEY_SCHEMA_VERSION,
    )?;
    initialize_blob_network_schema(write)?;
    Ok(())
}

fn initialize_blob_network_schema(write: &redb::WriteTransaction) -> Result<(), StoreError> {
    let _ = write.open_table(BLOB_PENDING_SOURCES)?;
    let _ = write.open_table(BLOB_CARRIER_PREFIXES)?;
    let _ = write.open_table(BLOB_CARRIER_FETCH_CURSORS)?;
    let mut metadata = write.open_table(BLOB_NETWORK_METADATA)?;
    if metadata.get(BLOB_NETWORK_SCHEMA_VERSION_FIELD)?.is_none() {
        metadata.insert(
            BLOB_NETWORK_SCHEMA_VERSION_FIELD,
            BLOB_NETWORK_SCHEMA_VERSION,
        )?;
        metadata.insert(BLOB_NETWORK_STAGING_ROWS, 0)?;
        metadata.insert(BLOB_NETWORK_STAGING_BYTES, 0)?;
    }
    Ok(())
}

fn legacy_blob_table_names() -> [&'static str; 9] {
    [
        BLOB_PUBLICATIONS.name(),
        BLOB_BYTES.name(),
        BLOB_SEMANTIC_ITEMS.name(),
        BLOB_CONTENT_INDEX.name(),
        BLOB_ACCEPTANCE_MARKERS.name(),
        BLOB_OPERATIONS.name(),
        BLOB_IMPORTS.name(),
        BLOB_CHUNKS.name(),
        BLOB_DEPOT_METADATA.name(),
    ]
}

fn network_blob_table_names() -> [&'static str; 4] {
    [
        BLOB_PENDING_SOURCES.name(),
        BLOB_CARRIER_PREFIXES.name(),
        BLOB_NETWORK_METADATA.name(),
        BLOB_CARRIER_FETCH_CURSORS.name(),
    ]
}

fn stream_blob_table_names() -> [&'static str; 6] {
    [
        BLOB_STREAM_RESERVATIONS.name(),
        BLOB_STREAM_OPERATIONS.name(),
        BLOB_STREAM_PUBLICATIONS.name(),
        BLOB_STREAM_CONFLICTS.name(),
        BLOB_STREAM_VARIANTS.name(),
        BLOB_STREAM_RETIREMENTS.name(),
    ]
}

fn blob_table_names() -> [&'static str; 15] {
    let legacy = legacy_blob_table_names();
    let network = network_blob_table_names();
    [
        legacy[0],
        legacy[1],
        legacy[2],
        legacy[3],
        legacy[4],
        legacy[5],
        legacy[6],
        legacy[7],
        legacy[8],
        network[0],
        network[1],
        network[2],
        network[3],
        BLOB_UPLOADS.name(),
        pack_lifecycle::BLOB_PROFILE5_PACKS.name(),
    ]
}

fn blob_global_metadata_fields() -> [&'static str; 5] {
    [
        BLOB_ITEM_COUNT,
        BLOB_TOTAL_BYTES,
        LAST_BLOB_ACCEPTANCE_MARKER,
        BLOB_OPERATION_COUNT,
        BLOB_OPERATION_TOTAL_BYTES,
    ]
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct BlobNetworkAudit {
    pending_sources: u64,
    carrier_prefixes: u64,
    carrier_cursors: u64,
    staging: BlobNetworkStagingUsage,
}

// Audit receives already-open tables so writable/read-only callers cannot
// accidentally reopen a live redb handle while enforcing cross-table links.
#[allow(clippy::too_many_arguments)]
fn audit_blob_network_rows(
    pending: &impl ReadableTable<&'static [u8], &'static [u8]>,
    carriers: &impl ReadableTable<&'static [u8], &'static [u8]>,
    metadata: &impl ReadableTable<&'static str, u64>,
    cursors: &impl ReadableTable<&'static [u8], &'static [u8]>,
    publications: &impl ReadableTable<&'static [u8], &'static [u8]>,
    imports: &impl ReadableTable<&'static [u8], &'static [u8]>,
    chunks: &impl ReadableTable<&'static [u8], &'static [u8]>,
    mission_authority: Option<NodeId>,
    pending_encoding: PendingBlobEncodingGeneration,
) -> Result<BlobNetworkAudit, StoreError> {
    #[cfg(test)]
    TEST_BLOB_NETWORK_GLOBAL_AUDITS.with(|count| count.set(count.get().saturating_add(1)));
    let pending_sources = pending.len()?;
    let carrier_prefixes = carriers.len()?;
    let rows = pending_sources
        .checked_add(carrier_prefixes)
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    if rows > MAX_BLOB_NETWORK_STAGING_ROWS {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob network staging exceeds its row cap",
        )));
    }
    let mut bytes = 0u64;
    let mut sources = BTreeMap::new();
    for row in pending.iter()? {
        let (key, value) = row?;
        let source = parse_blob_transfer_id("pending Blob source table", key.value())?;
        let record = decode_pending_blob_source_for_encoding(value.value(), pending_encoding)?;
        let Some(route) = record.metadata.header.blob_route else {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "pending Blob source key or network profile is inconsistent",
            )));
        };
        if record.metadata.transfer_id != source
            || route.chunk_count() > MAX_PROFILE5_NETWORK_BLOB_CHUNKS
            || (route.chunk_count() == 0
                && (!record.carriers.is_empty() || record.metadata.header.blob_route.is_none()))
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "pending Blob source key or network profile is inconsistent",
            )));
        }
        if publications.get(key.value())?.is_some() {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob source is simultaneously pending and completed",
            )));
        }
        depot::audit_pending_network_plan(
            imports,
            chunks,
            source,
            record.metadata.variant_id,
            record.metadata.blob_id,
            record.metadata.header.key_epoch,
            record.metadata.manifest_digest,
            record.physical_lineage,
            route,
            &record.carriers,
        )?;
        sources.insert(source, record);
        bytes = bytes
            .checked_add(staging_entry_bytes(key.value().len(), value.value().len())?)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    for row in carriers.iter()? {
        let (key, value) = row?;
        let (source, object) = parse_blob_carrier_prefix_key(key.value())?;
        let record = decode_blob_carrier_prefix(value.value())?;
        if record.source != source {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob carrier prefix key differs from its exact source",
            )));
        }
        let Some(pending) = sources.get(&source) else {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob carrier prefix is orphaned from its pending source",
            )));
        };
        if pending_blob_carrier(pending, object)
            .is_none_or(|expected| expected.total_len != record.total_len)
        {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob carrier prefix is not a member of its authenticated pending plan",
            )));
        }
        bytes = bytes
            .checked_add(staging_entry_bytes(key.value().len(), value.value().len())?)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
    }
    if bytes > MAX_BLOB_NETWORK_STAGING_BYTES {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob network staging exceeds its byte cap",
        )));
    }
    if metadata.len()? != 3
        || metadata
            .get(BLOB_NETWORK_SCHEMA_VERSION_FIELD)?
            .map(|value| value.value())
            != Some(BLOB_NETWORK_SCHEMA_VERSION)
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob network metadata schema is incomplete or unknown",
        )));
    }
    let durable_rows = metadata
        .get(BLOB_NETWORK_STAGING_ROWS)?
        .map(|value| value.value())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob network row counter is missing",
            ))
        })?;
    let durable_bytes = metadata
        .get(BLOB_NETWORK_STAGING_BYTES)?
        .map(|value| value.value())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob network byte counter is missing",
            ))
        })?;
    if durable_rows != rows || durable_bytes != bytes {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob network staging counters disagree with exact rows",
        )));
    }

    let carrier_cursors = cursors.len()?;
    if carrier_cursors
        > u64::try_from(MAX_BLOB_CARRIER_FETCH_CURSOR_PEERS)
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(blob_error(BlobStoreError::CarrierCursorInvariant(
            "carrier cursor table exceeds its peer bound",
        )));
    }
    if carrier_cursors != 0 && mission_authority.is_none() {
        return Err(blob_error(BlobStoreError::CarrierCursorInvariant(
            "unbound store contains Blob carrier cursors",
        )));
    }
    for row in cursors.iter()? {
        let (key, value) = row?;
        let _: NodeId = key.value().try_into().map_err(|_| {
            blob_error(BlobStoreError::CarrierCursorInvariant(
                "carrier cursor peer key has invalid length",
            ))
        })?;
        BlobCarrierFetchCursor::decode(value.value())?;
    }
    if rows != 0 && mission_authority.is_none() {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "unbound store contains Blob network staging",
        )));
    }
    Ok(BlobNetworkAudit {
        pending_sources,
        carrier_prefixes,
        carrier_cursors,
        staging: BlobNetworkStagingUsage { rows, bytes },
    })
}

fn audit_blob_network_tables_write_with_publications(
    write: &redb::WriteTransaction,
    mission_authority: Option<NodeId>,
    _owner_binding: Option<[u8; 32]>,
    publications: &impl ReadableTable<&'static [u8], &'static [u8]>,
    pending_encoding: PendingBlobEncodingGeneration,
    _publication_encoding: lifecycle::PublicationEncodingGeneration,
) -> Result<BlobNetworkAudit, StoreError> {
    let pending = write.open_table(BLOB_PENDING_SOURCES)?;
    let carriers = write.open_table(BLOB_CARRIER_PREFIXES)?;
    let metadata = write.open_table(BLOB_NETWORK_METADATA)?;
    let cursors = write.open_table(BLOB_CARRIER_FETCH_CURSORS)?;
    let imports = write.open_table(BLOB_IMPORTS)?;
    let chunks = write.open_table(BLOB_CHUNKS)?;
    let audit = audit_blob_network_rows(
        &pending,
        &carriers,
        &metadata,
        &cursors,
        publications,
        &imports,
        &chunks,
        mission_authority,
        pending_encoding,
    )?;
    Ok(audit)
}

fn inspect_blob_network_tables_read_with_publications(
    read: &redb::ReadTransaction,
    _owner_binding: Option<[u8; 32]>,
    publications: &impl ReadableTable<&'static [u8], &'static [u8]>,
    pending_encoding: PendingBlobEncodingGeneration,
    _publication_encoding: lifecycle::PublicationEncodingGeneration,
) -> Result<BlobNetworkAudit, StoreError> {
    let pending = read.open_table(BLOB_PENDING_SOURCES)?;
    let carriers = read.open_table(BLOB_CARRIER_PREFIXES)?;
    let metadata = read.open_table(BLOB_NETWORK_METADATA)?;
    let cursors = read.open_table(BLOB_CARRIER_FETCH_CURSORS)?;
    let imports = read.open_table(BLOB_IMPORTS)?;
    let chunks = read.open_table(BLOB_CHUNKS)?;
    let audit = audit_blob_network_rows(
        &pending,
        &carriers,
        &metadata,
        &cursors,
        publications,
        &imports,
        &chunks,
        read_mission_binding_read(read)?,
        pending_encoding,
    )?;
    Ok(audit)
}

/// Rechecks only the durable authority and aggregate staging counters needed
/// by one exact network mutation. A full row audit is performed when the Store
/// opens; every hot mutation subsequently updates these counters atomically
/// with its touched rows.
fn blob_network_staging_usage_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
) -> Result<BlobNetworkStagingUsage, StoreError> {
    match read_mission_binding(write)? {
        Some(bound) if bound == authority => {}
        Some(bound) => {
            return Err(StoreError::MissionAuthorityMismatch {
                bound,
                received: authority,
            });
        }
        None => return Err(StoreError::MissionNotBound),
    }
    let metadata = write.open_table(BLOB_NETWORK_METADATA)?;
    if metadata.len()? != 3
        || metadata
            .get(BLOB_NETWORK_SCHEMA_VERSION_FIELD)?
            .map(|value| value.value())
            != Some(BLOB_NETWORK_SCHEMA_VERSION)
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob network metadata schema is incomplete or unknown",
        )));
    }
    let rows = metadata
        .get(BLOB_NETWORK_STAGING_ROWS)?
        .map(|value| value.value())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob network row counter is missing",
            ))
        })?;
    let bytes = metadata
        .get(BLOB_NETWORK_STAGING_BYTES)?
        .map(|value| value.value())
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob network byte counter is missing",
            ))
        })?;
    if rows > MAX_BLOB_NETWORK_STAGING_ROWS || bytes > MAX_BLOB_NETWORK_STAGING_BYTES {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob network staging counters exceed their durable caps",
        )));
    }
    Ok(BlobNetworkStagingUsage { rows, bytes })
}

fn blob_carrier_cursor_count_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
) -> Result<u64, StoreError> {
    match read_mission_binding(write)? {
        Some(bound) if bound == authority => {}
        Some(bound) => {
            return Err(StoreError::MissionAuthorityMismatch {
                bound,
                received: authority,
            });
        }
        None => return Err(StoreError::MissionNotBound),
    }
    let count = write.open_table(BLOB_CARRIER_FETCH_CURSORS)?.len()?;
    if count
        > u64::try_from(MAX_BLOB_CARRIER_FETCH_CURSOR_PEERS)
            .map_err(|_| StoreError::ItemCountAccountingOverflow)?
    {
        return Err(blob_error(BlobStoreError::CarrierCursorInvariant(
            "carrier cursor table exceeds its peer bound",
        )));
    }
    Ok(count)
}

pub(crate) const fn depot_owner_token_fields() -> [&'static str; 4] {
    [
        DEPOT_OWNER_TOKEN_0,
        DEPOT_OWNER_TOKEN_1,
        DEPOT_OWNER_TOKEN_2,
        DEPOT_OWNER_TOKEN_3,
    ]
}

pub(crate) const fn depot_owner_binding_fields() -> [&'static str; 4] {
    [
        DEPOT_OWNER_BINDING_0,
        DEPOT_OWNER_BINDING_1,
        DEPOT_OWNER_BINDING_2,
        DEPOT_OWNER_BINDING_3,
    ]
}

fn generate_depot_owner_token() -> Result<[u8; 32], StoreError> {
    // An all-zero token is reserved as structurally invalid. Retry a bounded
    // number of independent OS draws so initialization can never commit a
    // token that the next audit must reject.
    for _ in 0..4 {
        let mut token = [0u8; 32];
        getrandom::fill(&mut token).map_err(|_| {
            blob_error(BlobStoreError::DepotIntegrity(
                "operating-system entropy is unavailable for the Blob depot owner token",
            ))
        })?;
        if token != [0; 32] {
            return Ok(token);
        }
    }
    Err(blob_error(BlobStoreError::DepotIntegrity(
        "operating-system entropy returned an invalid Blob depot owner token",
    )))
}

fn validate_blob_header(header: &EnvelopeHeader) -> Result<(), StoreError> {
    let route = header.blob_route.ok_or_else(|| {
        blob_error(BlobStoreError::InvalidPublication(
            "Blob route commitment is missing",
        ))
    })?;
    if header.class != SemanticDataClass::Blob
        || header.event_sequence.is_some()
        || header.ttl_ms == Some(0)
        || header.tombstone
        || header.content_len == 0
        || header.content_len > MAX_BLOB_MANIFEST_BYTES
        || header.key_epoch == 0
        || route.chunk_count() > MAX_SELECTED_BLOB_CHUNKS
        || header.logical_key.as_slice() != route.blob_id().as_bytes()
        || header.stamp.dot.counter == 0
        || header.stamp.context.len() > MAX_CAUSAL_CONTEXT_ENTRIES
        || header
            .stamp
            .context
            .iter()
            .any(|(_, counter)| *counter == 0)
        || header.stamp.context.counter(&header.stamp.dot.publisher) >= header.stamp.dot.counter
    {
        return Err(blob_error(BlobStoreError::InvalidPublication(
            "authenticated Blob header violates the selected profile",
        )));
    }
    Ok(())
}

fn encode_blob_metadata(metadata: BlobMetadata) -> Result<Vec<u8>, StoreError> {
    validate_blob_header(&metadata.header)?;
    validate_blob_lifetime(metadata.lifetime)?;
    if metadata.header.ttl_ms != metadata.lifetime.ttl_ms() {
        return Err(blob_error(BlobStoreError::InvalidPublication(
            "Blob header TTL differs from its lifetime authority",
        )));
    }
    let route = metadata.header.blob_route.ok_or_else(|| {
        blob_error(BlobStoreError::InvalidPublication(
            "Blob route commitment is missing",
        ))
    })?;
    if route.blob_id() != metadata.blob_id {
        return Err(blob_error(BlobStoreError::InvalidPublication(
            "Blob metadata identity differs from its route commitment",
        )));
    }
    if metadata.route_lineage.is_some() != metadata.physical_lineage.is_some()
        || metadata
            .route_lineage
            .is_some_and(|lineage| lineage == [0; 32])
        || metadata
            .physical_lineage
            .is_some_and(|lineage| lineage == [0; 32])
    {
        return Err(blob_error(BlobStoreError::InvalidPublication(
            "Blob metadata has an incomplete or invalid lineage binding",
        )));
    }
    let mut output = Vec::new();
    output.push(BLOB_METADATA_VERSION);
    output.extend_from_slice(metadata.transfer_id.as_bytes());
    output.extend_from_slice(metadata.semantic_id.as_bytes());
    output.extend_from_slice(metadata.blob_id.as_bytes());
    output.extend_from_slice(metadata.variant_id.as_bytes());
    output.extend_from_slice(&metadata.manifest_digest);
    output.push(u8::from(metadata.route_lineage.is_some()));
    if let (Some(route_lineage), Some(physical_lineage)) =
        (metadata.route_lineage, metadata.physical_lineage)
    {
        output.extend_from_slice(&route_lineage);
        output.extend_from_slice(&physical_lineage);
    }
    let lifetime = encode_blob_lifetime(metadata.lifetime)?;
    let lifetime_len = u16::try_from(lifetime.len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "Blob lifetime encoding exceeds its bound",
        ))
    })?;
    output.extend_from_slice(&lifetime_len.to_be_bytes());
    output.extend_from_slice(&lifetime);
    output.push(metadata.header.priority as u8);
    output.extend_from_slice(&metadata.header.stamp.dot.publisher);
    output.extend_from_slice(&metadata.header.stamp.dot.counter.to_be_bytes());
    output.extend_from_slice(&metadata.header.content_len.to_be_bytes());
    output.extend_from_slice(&metadata.header.key_epoch.to_be_bytes());
    output.extend_from_slice(&route.chunk_count().to_be_bytes());
    output.extend_from_slice(route.root());
    push_short_bytes(&mut output, metadata.header.topic.as_str().as_bytes())?;
    push_short_bytes(&mut output, metadata.header.scope.as_str().as_bytes())?;
    let context_len = u32::try_from(metadata.header.stamp.context.len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "causal context exceeds durable encoding bound",
        ))
    })?;
    output.extend_from_slice(&context_len.to_be_bytes());
    for (publisher, counter) in metadata.header.stamp.context.iter() {
        output.extend_from_slice(publisher);
        output.extend_from_slice(&counter.to_be_bytes());
    }
    Ok(output)
}

pub(crate) fn decode_blob_metadata(bytes: &[u8]) -> Result<BlobMetadata, StoreError> {
    let bytes = lifecycle::publication_payload(bytes).map_err(blob_error)?;
    let mut cursor = MetadataCursor::new(bytes);
    let version = cursor.u8()?;
    if !matches!(
        version,
        BLOB_METADATA_VERSION_V1 | BLOB_METADATA_VERSION_V2 | BLOB_METADATA_VERSION
    ) {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "unknown Blob metadata encoding version",
        )));
    }
    let transfer_id = BlobTransferId::new(cursor.array()?);
    let semantic_id = BlobSemanticId::new(cursor.array()?);
    let blob_id = BlobId::from_bytes(cursor.array()?);
    let variant_id = BlobVariantId::from_bytes(cursor.array()?);
    let manifest_digest = cursor.array()?;
    let (route_lineage, physical_lineage) = if version == BLOB_METADATA_VERSION_V1 {
        (None, None)
    } else {
        match cursor.u8()? {
            0 => (None, None),
            1 => {
                let route: [u8; 32] = cursor.array()?;
                let physical: [u8; 32] = cursor.array()?;
                if route == [0; 32] || physical == [0; 32] {
                    return Err(blob_error(BlobStoreError::SchemaInvariant(
                        "Blob metadata has an invalid lineage binding",
                    )));
                }
                (Some(route), Some(physical))
            }
            _ => {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob metadata has an invalid lineage flag",
                )));
            }
        }
    };
    let lifetime = if version == BLOB_METADATA_VERSION {
        let length = usize::from(cursor.u16()?);
        decode_blob_lifetime(cursor.take(length)?)?
    } else {
        BlobLifetime::Durable
    };
    let priority = Priority::from_wire(cursor.u8()?).ok_or_else(|| {
        blob_error(BlobStoreError::SchemaInvariant(
            "unknown authenticated Blob priority",
        ))
    })?;
    let publisher = cursor.array()?;
    let counter = cursor.u64()?;
    let content_len = cursor.u64()?;
    let key_epoch = cursor.u64()?;
    let chunk_count = cursor.u64()?;
    let root = cursor.array()?;
    let topic = Topic::new(cursor.short_string()?).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "invalid Blob topic encoding",
        ))
    })?;
    let scope = Scope::new(cursor.short_string()?).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "invalid Blob scope encoding",
        ))
    })?;
    let context_len = usize::try_from(cursor.u32()?).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "invalid Blob causal context length",
        ))
    })?;
    if context_len > MAX_CAUSAL_CONTEXT_ENTRIES {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob causal context exceeds its bound",
        )));
    }
    let mut context = VersionVector::default();
    for _ in 0..context_len {
        let context_publisher = cursor.array()?;
        let context_counter = cursor.u64()?;
        if context_counter == 0 || context.counter(&context_publisher) != 0 {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob causal context is not canonical",
            )));
        }
        context.observe(Dot {
            publisher: context_publisher,
            counter: context_counter,
        });
    }
    cursor.finish()?;
    let route = BlobRouteCommitment::from_parts(blob_id, chunk_count, root).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "invalid Blob route commitment encoding",
        ))
    })?;
    let header = EnvelopeHeader {
        class: SemanticDataClass::Blob,
        topic,
        scope,
        priority,
        stamp: CausalStamp {
            dot: Dot { publisher, counter },
            context,
        },
        event_sequence: None,
        logical_key: blob_id.as_bytes().to_vec(),
        blob_route: Some(route),
        ttl_ms: lifetime.ttl_ms(),
        content_len,
        tombstone: false,
        key_epoch,
    };
    validate_blob_header(&header).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "decoded Blob metadata is internally inconsistent",
        ))
    })?;
    Ok(BlobMetadata {
        transfer_id,
        semantic_id,
        blob_id,
        variant_id,
        manifest_digest,
        route_lineage,
        physical_lineage,
        lifetime,
        header,
    })
}

fn decode_blob_metadata_for_encoding(
    bytes: &[u8],
    generation: lifecycle::PublicationEncodingGeneration,
) -> Result<BlobMetadata, StoreError> {
    let payload =
        lifecycle::publication_payload_for_encoding(bytes, generation).map_err(blob_error)?;
    decode_blob_metadata(payload)
}

fn decode_retired_blob_metadata(bytes: &[u8]) -> Result<Option<(BlobMetadata, u64)>, StoreError> {
    lifecycle::retired_publication_payload(bytes)
        .map_err(blob_error)?
        .map(|(marker, payload)| decode_blob_metadata(payload).map(|metadata| (metadata, marker)))
        .transpose()
}

fn decode_retired_blob_metadata_for_encoding(
    bytes: &[u8],
    generation: lifecycle::PublicationEncodingGeneration,
) -> Result<Option<(BlobMetadata, u64)>, StoreError> {
    let Some((marker, payload)) =
        lifecycle::retired_publication_payload(bytes).map_err(blob_error)?
    else {
        return Ok(None);
    };
    let version_is_valid = match generation {
        lifecycle::PublicationEncodingGeneration::LifecycleV2OrV3 => {
            matches!(payload.first(), Some(1 | 2))
        }
        lifecycle::PublicationEncodingGeneration::Current => payload.first().copied() == Some(3),
        lifecycle::PublicationEncodingGeneration::RawPredecessor
        | lifecycle::PublicationEncodingGeneration::RawCurrent
        | lifecycle::PublicationEncodingGeneration::LifecycleV1 => false,
    };
    if !version_is_valid {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "retired Blob publication payload contradicts its lifecycle schema",
        )));
    }
    decode_blob_metadata(payload).map(|metadata| Some((metadata, marker)))
}

const PENDING_BLOB_AUTHENTICATED_SOURCE_DOMAIN: &[u8] =
    b"aster/store/blob/pending-authenticated-source/v1";

fn pending_blob_authenticated_source_binding(
    metadata: &BlobMetadata,
    sealed: &[u8],
) -> Result<[u8; 32], StoreError> {
    let encoded_metadata = encode_blob_metadata(metadata.clone())?;
    let mut digest = Sha256::new();
    digest.update(PENDING_BLOB_AUTHENTICATED_SOURCE_DOMAIN);
    digest.update(metadata.transfer_id.as_bytes());
    digest.update(Sha256::digest(sealed));
    digest.update(
        u64::try_from(sealed.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
            .to_be_bytes(),
    );
    digest.update(
        u64::try_from(encoded_metadata.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?
            .to_be_bytes(),
    );
    digest.update(&encoded_metadata);
    Ok(digest.finalize().into())
}

fn require_pending_authenticated_source_binding(
    pending: &PendingBlobSourceRecord,
) -> Result<(), StoreError> {
    if pending.authenticated_source_binding
        != pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed)?
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob metadata differs from its authenticated source binding",
        )));
    }
    Ok(())
}

fn require_pending_matches_verified_source(
    pending: &PendingBlobSourceRecord,
    blob: &ContentVerifiedBlobEnvelope,
    sealed: &[u8],
) -> Result<(), StoreError> {
    blob.verify_exact_sealed(sealed)
        .map_err(|error| blob_error(BlobStoreError::Verification(error.to_string())))?;
    let manifest = blob.manifest();
    if pending.sealed != sealed
        || pending.metadata.transfer_id != BlobTransferId::new(blob.envelope_id())
        || pending.metadata.semantic_id != BlobSemanticId::new(blob.item_id())
        || pending.metadata.blob_id != blob.blob_id()
        || pending.metadata.variant_id
            != blob_variant_id(
                blob.blob_id(),
                manifest.content_group(),
                manifest.content_epoch(),
            )
        || pending.metadata.manifest_digest != *blob.manifest_digest()
        || pending.metadata.route_lineage != Some(*blob.route_lineage().binding())
        || pending.metadata.physical_lineage != Some(*blob.physical_lineage().binding())
        || pending.metadata.header != *blob.header()
        || pending.route_lineage != *blob.route_lineage().binding()
        || pending.physical_lineage != *blob.physical_lineage().binding()
    {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    require_pending_authenticated_source_binding(pending)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingBlobEncodingGeneration {
    Predecessor,
    Current,
}

fn pending_blob_encoding_for_publication_encoding(
    generation: lifecycle::PublicationEncodingGeneration,
) -> PendingBlobEncodingGeneration {
    match generation {
        lifecycle::PublicationEncodingGeneration::Current
        | lifecycle::PublicationEncodingGeneration::RawCurrent => {
            PendingBlobEncodingGeneration::Current
        }
        lifecycle::PublicationEncodingGeneration::RawPredecessor
        | lifecycle::PublicationEncodingGeneration::LifecycleV1
        | lifecycle::PublicationEncodingGeneration::LifecycleV2OrV3 => {
            PendingBlobEncodingGeneration::Predecessor
        }
    }
}

fn encode_pending_blob_source(record: &PendingBlobSourceRecord) -> Result<Vec<u8>, StoreError> {
    if record.pending_acceptance_order == 0
        || record.route_lineage == [0; 32]
        || record.physical_lineage == [0; 32]
        || record.metadata.route_lineage != Some(record.route_lineage)
        || record.metadata.physical_lineage != Some(record.physical_lineage)
        || BlobTransferId::new(Sha256::digest(&record.sealed).into()) != record.metadata.transfer_id
        || record.sealed.len() > MAX_PROFILE5_BLOB_NETWORK_SOURCE_BYTES
        || u64::try_from(record.carriers.len()).ok()
            != record
                .metadata
                .header
                .blob_route
                .map(|route| route.chunk_count())
        || record
            .carriers
            .windows(2)
            .any(|pair| pair[0].object >= pair[1].object)
        || record.carriers.iter().any(|carrier| {
            carrier.total_len == 0
                || carrier.total_len > MAX_BLOB_NETWORK_CARRIER_BYTES
                || carrier.index >= record.carriers.len() as u64
        })
        || record
            .carriers
            .iter()
            .map(|carrier| carrier.index)
            .collect::<BTreeSet<_>>()
            .len()
            != record.carriers.len()
    {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    require_pending_authenticated_source_binding(record)?;
    let metadata = encode_blob_metadata(record.metadata.clone())?;
    let metadata_len = u32::try_from(metadata.len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "pending Blob metadata exceeds its encoding bound",
        ))
    })?;
    let carrier_count = u32::try_from(record.carriers.len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "pending Blob carrier count exceeds its encoding bound",
        ))
    })?;
    let mut encoded = Vec::with_capacity(
        1usize
            .checked_add(72)
            .and_then(|value| value.checked_add(32 + 4))
            .and_then(|value| value.checked_add(metadata.len()))
            .and_then(|value| value.checked_add(4))
            .and_then(|value| {
                value.checked_add(
                    record
                        .carriers
                        .len()
                        .checked_mul(BLOB_CARRIER_OBJECT_ID_BYTES + 16)?,
                )
            })
            .and_then(|value| value.checked_add(record.sealed.len()))
            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
    );
    encoded.push(PENDING_BLOB_SOURCE_VERSION);
    encoded.extend_from_slice(&record.pending_acceptance_order.to_be_bytes());
    encoded.extend_from_slice(&record.route_lineage);
    encoded.extend_from_slice(&record.physical_lineage);
    encoded.extend_from_slice(&metadata_len.to_be_bytes());
    encoded.extend_from_slice(&metadata);
    encoded.extend_from_slice(&record.authenticated_source_binding);
    encoded.extend_from_slice(&carrier_count.to_be_bytes());
    for carrier in &record.carriers {
        encoded.extend_from_slice(carrier.object.as_bytes());
        encoded.extend_from_slice(&carrier.total_len.to_be_bytes());
        encoded.extend_from_slice(&carrier.index.to_be_bytes());
    }
    encoded.extend_from_slice(&record.sealed);
    Ok(encoded)
}

fn decode_pending_blob_source(bytes: &[u8]) -> Result<PendingBlobSourceRecord, StoreError> {
    decode_pending_blob_source_for_encoding(bytes, PendingBlobEncodingGeneration::Current)
}

fn decode_pending_blob_source_for_encoding(
    bytes: &[u8],
    generation: PendingBlobEncodingGeneration,
) -> Result<PendingBlobSourceRecord, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    let version = cursor.u8()?;
    let pending_acceptance_order = match (generation, version) {
        (PendingBlobEncodingGeneration::Predecessor, LEGACY_PENDING_BLOB_SOURCE_VERSION) => 0,
        (PendingBlobEncodingGeneration::Predecessor, PENDING_BLOB_SOURCE_VERSION_V2)
        | (PendingBlobEncodingGeneration::Current, PENDING_BLOB_SOURCE_VERSION) => {
            let order = cursor.u64()?;
            if order == 0 {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "pending Blob source has a zero acceptance order",
                )));
            }
            order
        }
        _ => {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "pending Blob source encoding contradicts its lifecycle schema",
            )));
        }
    };
    let route_lineage = cursor.array()?;
    let physical_lineage = cursor.array()?;
    if route_lineage == [0; 32] || physical_lineage == [0; 32] {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob source has an invalid lineage binding",
        )));
    }
    let metadata_len = usize::try_from(cursor.u32()?).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob metadata length overflows",
        ))
    })?;
    let metadata_bytes = cursor.take(metadata_len)?;
    let expected_metadata_version = match generation {
        PendingBlobEncodingGeneration::Predecessor => BLOB_METADATA_VERSION_V2,
        PendingBlobEncodingGeneration::Current => BLOB_METADATA_VERSION,
    };
    if metadata_bytes.first().copied() != Some(expected_metadata_version) {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob metadata encoding contradicts its lifecycle schema",
        )));
    }
    let metadata = decode_blob_metadata(metadata_bytes)?;
    if metadata.route_lineage != Some(route_lineage)
        || metadata.physical_lineage != Some(physical_lineage)
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob source metadata differs from its lineage binding",
        )));
    }
    let authenticated_source_binding = if generation == PendingBlobEncodingGeneration::Current {
        cursor.array()?
    } else {
        [0; 32]
    };
    let carrier_count = usize::try_from(cursor.u32()?).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob carrier count overflows",
        ))
    })?;
    if carrier_count > usize::try_from(MAX_PROFILE5_NETWORK_BLOB_CHUNKS).unwrap_or(usize::MAX)
        || u64::try_from(carrier_count).ok()
            != metadata.header.blob_route.map(|route| route.chunk_count())
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob carrier count differs from its route",
        )));
    }
    let mut carriers = Vec::with_capacity(carrier_count);
    for _ in 0..carrier_count {
        let object = BlobCarrierObjectId::new(cursor.array()?).map_err(|_| {
            blob_error(BlobStoreError::SchemaInvariant(
                "pending Blob carrier has an invalid typed identity",
            ))
        })?;
        let total_len = cursor.u64()?;
        let index = cursor.u64()?;
        if total_len == 0 || total_len > MAX_BLOB_NETWORK_CARRIER_BYTES {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "pending Blob carrier total violates its bound",
            )));
        }
        carriers.push(PendingBlobCarrierRecord {
            object,
            total_len,
            index,
        });
    }
    if carriers
        .windows(2)
        .any(|pair| pair[0].object >= pair[1].object)
        || carriers
            .iter()
            .any(|carrier| carrier.index >= carrier_count as u64)
        || carriers
            .iter()
            .map(|carrier| carrier.index)
            .collect::<BTreeSet<_>>()
            .len()
            != carriers.len()
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob carriers are not canonical and unique",
        )));
    }
    let sealed = cursor.take(cursor.remaining())?.to_vec();
    cursor.finish()?;
    if sealed.is_empty()
        || sealed.len() > MAX_PROFILE5_BLOB_NETWORK_SOURCE_BYTES
        || BlobTransferId::new(Sha256::digest(&sealed).into()) != metadata.transfer_id
    {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob source fails its exact transfer identity",
        )));
    }
    let mut pending = PendingBlobSourceRecord {
        pending_acceptance_order,
        metadata,
        route_lineage,
        physical_lineage,
        authenticated_source_binding,
        carriers,
        sealed,
    };
    if generation == PendingBlobEncodingGeneration::Predecessor {
        pending.authenticated_source_binding =
            pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed)?;
    }
    require_pending_authenticated_source_binding(&pending)?;
    Ok(pending)
}

fn current_pending_projection_read(
    read: &redb::ReadTransaction,
    key: &[u8],
    value: &[u8],
    eligibility: BlobContactEligibility,
) -> Result<Option<BlobSourceProjection>, StoreError> {
    let source = parse_blob_transfer_id("pending Blob source table", key)?;
    let pending = decode_pending_blob_source(value)?;
    if pending.metadata.transfer_id != source {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob source key differs from its exact metadata",
        )));
    }
    if !blob_header_is_current_read(read, &pending.metadata.header)? {
        return Ok(None);
    }
    if !blob_lifetime_is_visible_for_contact_read(read, pending.metadata.lifetime, eligibility)? {
        return Ok(None);
    }
    let sealed_len = u64::try_from(pending.sealed.len())
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    let shape = durable_blob_source_shape_read(read, &pending.metadata, false)?;
    Ok(Some(blob_source_projection(
        &pending.metadata,
        sealed_len,
        shape,
    )?))
}

fn encode_blob_carrier_prefix(record: &BlobCarrierPrefixRecord) -> Result<Vec<u8>, StoreError> {
    let prefix_len = u64::try_from(record.prefix.len()).ok();
    let range_bound = u64::try_from(MAX_BLOB_NETWORK_RANGE_BYTES)
        .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
    if record.total_len == 0
        || record.total_len > MAX_BLOB_NETWORK_CARRIER_BYTES
        || record.prefix.is_empty()
        || prefix_len.is_none_or(|length| {
            length > record.total_len || (length < record.total_len && length % range_bound != 0)
        })
    {
        return Err(blob_error(BlobStoreError::InvalidCarrierRange(
            "durable prefix is neither aligned partial progress nor an exact complete tail",
        )));
    }
    let prefix_len = u32::try_from(record.prefix.len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidCarrierRange(
            "durable prefix length overflows",
        ))
    })?;
    let mut encoded = Vec::with_capacity(
        1usize
            .checked_add(32 + 8 + 4)
            .and_then(|value| value.checked_add(record.prefix.len()))
            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
    );
    encoded.push(BLOB_CARRIER_PREFIX_VERSION);
    encoded.extend_from_slice(record.source.as_bytes());
    encoded.extend_from_slice(&record.total_len.to_be_bytes());
    encoded.extend_from_slice(&prefix_len.to_be_bytes());
    encoded.extend_from_slice(&record.prefix);
    Ok(encoded)
}

fn decode_blob_carrier_prefix(bytes: &[u8]) -> Result<BlobCarrierPrefixRecord, StoreError> {
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != BLOB_CARRIER_PREFIX_VERSION {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "unknown Blob carrier-prefix encoding version",
        )));
    }
    let source = BlobTransferId::new(cursor.array()?);
    let total_len = cursor.u64()?;
    let prefix_len = usize::try_from(cursor.u32()?).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier-prefix length overflows",
        ))
    })?;
    let prefix = cursor.take(prefix_len)?.to_vec();
    cursor.finish()?;
    let record = BlobCarrierPrefixRecord {
        source,
        total_len,
        prefix,
    };
    encode_blob_carrier_prefix(&record).map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier-prefix row violates its durable bound",
        ))
    })?;
    Ok(record)
}

fn canonical_blob_carrier_range_len(total_len: u64, offset: u64) -> Option<usize> {
    let bound = u64::try_from(MAX_BLOB_NETWORK_RANGE_BYTES).ok()?;
    if total_len == 0 || offset >= total_len || !offset.is_multiple_of(bound) {
        return None;
    }
    usize::try_from((total_len - offset).min(bound)).ok()
}

fn staging_entry_bytes(key_len: usize, value_len: usize) -> Result<u64, StoreError> {
    key_len
        .checked_add(value_len)
        .and_then(|value| u64::try_from(value).ok())
        .ok_or(StoreError::PayloadByteAccountingOverflow)
}

fn blob_carrier_prefix_key(
    source: BlobTransferId,
    object: BlobCarrierObjectId,
) -> [u8; BLOB_CARRIER_PREFIX_KEY_BYTES] {
    let mut key = [0u8; BLOB_CARRIER_PREFIX_KEY_BYTES];
    key[..32].copy_from_slice(source.as_bytes());
    key[32..].copy_from_slice(object.as_bytes());
    key
}

fn parse_blob_carrier_prefix_key(
    bytes: &[u8],
) -> Result<(BlobTransferId, BlobCarrierObjectId), StoreError> {
    let bytes: [u8; BLOB_CARRIER_PREFIX_KEY_BYTES] = bytes.try_into().map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier-prefix key has invalid length",
        ))
    })?;
    let source = BlobTransferId::new(bytes[..32].try_into().map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier-prefix source key has invalid length",
        ))
    })?);
    let object = BlobCarrierObjectId::new(bytes[32..].try_into().map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier-prefix ObjectID key has invalid length",
        ))
    })?)
    .map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob carrier-prefix key has an invalid kind",
        ))
    })?;
    Ok((source, object))
}

fn pending_blob_carrier(
    source: &PendingBlobSourceRecord,
    object: BlobCarrierObjectId,
) -> Option<PendingBlobCarrierRecord> {
    source
        .carriers
        .binary_search_by_key(&object, |carrier| carrier.object)
        .ok()
        .map(|index| source.carriers[index])
}

fn pending_blob_source_projection(record: PendingBlobSourceRecord) -> PendingBlobSource {
    PendingBlobSource {
        transfer_id: record.metadata.transfer_id,
        semantic_id: record.metadata.semantic_id,
        blob_id: record.metadata.blob_id,
        variant_id: record.metadata.variant_id,
        manifest_digest: record.metadata.manifest_digest,
        route_lineage: record.route_lineage,
        physical_lineage: record.physical_lineage,
        header: record.metadata.header,
        sealed: record.sealed,
        carriers: record
            .carriers
            .into_iter()
            .map(|carrier| PendingBlobCarrier {
                object: carrier.object,
                total_len: carrier.total_len,
                index: carrier.index,
            })
            .collect(),
    }
}

fn plan_pending_removal_authority_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    source: BlobTransferId,
    expected: &PendingBlobSourceRecord,
    charge: &mut MaintenanceCharge,
) -> Result<Option<PendingRemovalAuthorityPlan>, StoreError> {
    if !charge_staging_accounting(charge)? {
        return Ok(None);
    }
    let staging_before = blob_network_staging_usage_write(write, authority)?;
    let encoded_pending = write
        .open_table(BLOB_PENDING_SOURCES)?
        .get(source.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
    if !charge.charge_row(
        MaintenanceRowIdentity::new("aster.pending-blob-sources.v1", source.as_bytes()),
        encoded_pending.len(),
    )? {
        return Ok(None);
    }
    let pending = decode_pending_blob_source(&encoded_pending)?;
    if pending != *expected || pending.metadata.transfer_id != source {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    let mut prefixes = Vec::with_capacity(pending.carriers.len());
    let mut removed_rows = 1u64;
    let mut removed_bytes = staging_entry_bytes(32, encoded_pending.len())?;
    for carrier in &pending.carriers {
        let key = blob_carrier_prefix_key(source, carrier.object);
        let encoded = write
            .open_table(BLOB_CARRIER_PREFIXES)?
            .get(key.as_slice())?
            .map(|value| value.value().to_vec());
        let Some(encoded) = encoded else {
            continue;
        };
        if !charge.charge_row(
            MaintenanceRowIdentity::new("aster.pending-blob-carrier-prefixes.v1", key.as_slice()),
            encoded.len(),
        )? {
            return Ok(None);
        }
        let prefix = decode_blob_carrier_prefix(&encoded)?;
        if prefix.source != source || prefix.total_len != carrier.total_len {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "Blob carrier prefix differs from its authenticated pending source",
            )));
        }
        removed_rows = removed_rows
            .checked_add(1)
            .ok_or(StoreError::ItemCountAccountingOverflow)?;
        removed_bytes = removed_bytes
            .checked_add(staging_entry_bytes(key.len(), encoded.len())?)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?;
        prefixes.push((key, encoded));
    }
    Ok(Some(PendingRemovalAuthorityPlan {
        source,
        encoded_pending,
        pending,
        prefixes,
        staging_before,
        removed_rows,
        removed_bytes,
    }))
}

fn apply_pending_removal_authority_write(
    write: &redb::WriteTransaction,
    plan: &PendingRemovalAuthorityPlan,
    staging: BlobNetworkStagingUsage,
    limits: BlobLifecycleLimits,
    remove_ttl_deadline: bool,
) -> Result<BlobNetworkStagingUsage, StoreError> {
    let current = write
        .open_table(BLOB_PENDING_SOURCES)?
        .get(plan.source.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
    if current != plan.encoded_pending {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    if remove_ttl_deadline {
        lifecycle::replace_policy_ttl_deadline_write(
            write,
            plan.source,
            lifecycle::TtlDeadlineKind::PendingSource,
            Some(plan.pending.metadata.lifetime),
            None,
            limits,
        )?;
    }
    for (key, expected) in &plan.prefixes {
        let current = write
            .open_table(BLOB_CARRIER_PREFIXES)?
            .get(key.as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "planned Blob carrier prefix disappeared before removal",
                ))
            })?;
        if current != *expected {
            return Err(blob_error(BlobStoreError::SchemaInvariant(
                "planned Blob carrier prefix changed before removal",
            )));
        }
    }
    write
        .open_table(BLOB_PENDING_SOURCES)?
        .remove(plan.source.as_bytes().as_slice())?;
    {
        let mut prefixes = write.open_table(BLOB_CARRIER_PREFIXES)?;
        for (key, _) in &plan.prefixes {
            prefixes.remove(key.as_slice())?;
        }
    }
    let after = BlobNetworkStagingUsage {
        rows: staging.rows.checked_sub(plan.removed_rows).ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob staging row counter underflows on source removal",
            ))
        })?,
        bytes: staging
            .bytes
            .checked_sub(plan.removed_bytes)
            .ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob staging byte counter underflows on source removal",
                ))
            })?,
    };
    update_blob_network_staging_usage(write, after)?;
    Ok(after)
}

fn remove_pending_source_rows_write(
    write: &redb::WriteTransaction,
    staging: BlobNetworkStagingUsage,
    source: BlobTransferId,
    expected: &PendingBlobSourceRecord,
    limits: BlobLifecycleLimits,
) -> Result<(), StoreError> {
    remove_pending_source_rows_write_inner(write, staging, source, expected, limits, true)
}

fn remove_pending_source_rows_after_ttl_move_write(
    write: &redb::WriteTransaction,
    staging: BlobNetworkStagingUsage,
    source: BlobTransferId,
    expected: &PendingBlobSourceRecord,
    limits: BlobLifecycleLimits,
) -> Result<(), StoreError> {
    remove_pending_source_rows_write_inner(write, staging, source, expected, limits, false)
}

fn remove_pending_source_rows_write_inner(
    write: &redb::WriteTransaction,
    staging: BlobNetworkStagingUsage,
    source: BlobTransferId,
    expected: &PendingBlobSourceRecord,
    limits: BlobLifecycleLimits,
    remove_ttl_deadline: bool,
) -> Result<(), StoreError> {
    let encoded_pending = write
        .open_table(BLOB_PENDING_SOURCES)?
        .get(source.as_bytes().as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
    if decode_pending_blob_source(&encoded_pending)? != *expected {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    if expected.metadata.transfer_id != source {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    if remove_ttl_deadline {
        lifecycle::replace_policy_ttl_deadline_write(
            write,
            source,
            lifecycle::TtlDeadlineKind::PendingSource,
            Some(expected.metadata.lifetime),
            None,
            limits,
        )?;
    }
    let mut prefix_rows = Vec::with_capacity(expected.carriers.len());
    let mut removed_bytes = staging_entry_bytes(32, encoded_pending.len())?;
    for carrier in &expected.carriers {
        let key = blob_carrier_prefix_key(source, carrier.object);
        let encoded = write
            .open_table(BLOB_CARRIER_PREFIXES)?
            .get(key.as_slice())?
            .map(|value| value.value().to_vec());
        if let Some(encoded) = encoded {
            let record = decode_blob_carrier_prefix(&encoded)?;
            if record.source != source || record.total_len != carrier.total_len {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob carrier prefix differs from its authenticated pending source",
                )));
            }
            removed_bytes = removed_bytes
                .checked_add(staging_entry_bytes(key.len(), encoded.len())?)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?;
            prefix_rows.push(key);
        }
    }
    write
        .open_table(BLOB_PENDING_SOURCES)?
        .remove(source.as_bytes().as_slice())?;
    {
        let mut prefixes = write.open_table(BLOB_CARRIER_PREFIXES)?;
        for key in &prefix_rows {
            prefixes.remove(key.as_slice())?;
        }
    }
    let removed_rows = 1u64
        .checked_add(
            u64::try_from(prefix_rows.len())
                .map_err(|_| StoreError::ItemCountAccountingOverflow)?,
        )
        .ok_or(StoreError::ItemCountAccountingOverflow)?;
    update_blob_network_staging_usage(
        write,
        BlobNetworkStagingUsage {
            rows: staging.rows.checked_sub(removed_rows).ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob staging row counter underflows on source removal",
                ))
            })?,
            bytes: staging.bytes.checked_sub(removed_bytes).ok_or_else(|| {
                blob_error(BlobStoreError::SchemaInvariant(
                    "Blob staging byte counter underflows on source removal",
                ))
            })?,
        },
    )
}

#[allow(
    dead_code,
    reason = "the inactive lifecycle-v5 expiry selector activates this production transaction seam"
)]
// The expiry apply seam keeps mission, depot, continuity, limits, and the
// optional precharged removal authority explicit for atomic validation.
#[allow(clippy::too_many_arguments)]
fn apply_expired_pending_source_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    depot_owner_binding: [u8; 32],
    source: BlobTransferId,
    custody_sample: Option<aster_mesh::CustodySample>,
    limits: BlobLifecycleLimits,
    variant_prevalidated: bool,
    removal_plan: Option<&PendingRemovalAuthorityPlan>,
) -> Result<(), StoreError> {
    let encoded_pending = match removal_plan {
        Some(plan) if plan.source == source => plan.encoded_pending.clone(),
        Some(_) => return Err(blob_error(BlobStoreError::PendingSourceConflict)),
        None => write
            .open_table(BLOB_PENDING_SOURCES)?
            .get(source.as_bytes().as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?,
    };
    let pending = match removal_plan {
        Some(plan) => plan.pending.clone(),
        None => decode_pending_blob_source(&encoded_pending)?,
    };
    if pending.metadata.transfer_id != source {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "pending Blob source key differs from its authenticated identity",
        )));
    }
    let continuity = custody::lower_bound_continuity_write(write)?;
    if !matches!(
        evaluate_blob_lifetime(pending.metadata.lifetime, continuity, custody_sample)?,
        BlobLifetimeEvaluation::FiniteExpired { .. }
    ) {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "Blob pending expiry candidate is not provably expired",
        )));
    }
    let staging = removal_plan.map_or_else(
        || blob_network_staging_usage_write(write, authority),
        |plan| Ok(plan.staging_before),
    )?;
    pressure::require_pending_source_write(write, source, &pending)?;
    if !variant_prevalidated {
        pressure::require_variant_write(write, pending.metadata.variant_id)?;
    }
    lifecycle::require_lineage_fence(
        write,
        pending.metadata.variant_id,
        pending.physical_lineage,
        depot_owner_binding,
    )?;
    lifecycle::remove_variant_reference(
        write,
        pending.metadata.variant_id,
        lifecycle::VariantReferenceOwner::PendingSource,
        source,
    )?;
    if let Some(plan) = removal_plan {
        apply_pending_removal_authority_write(write, plan, staging, limits, true)?;
    } else {
        remove_pending_source_rows_write(write, staging, source, &pending, limits)?;
    }
    pressure::remove_pending_source_write(write, source, pending.metadata.variant_id)
}

fn policy_root_limit(limits: BlobLifecycleLimits) -> Result<u64, StoreError> {
    limits
        .max_publication_rows()
        .checked_add(MAX_BLOB_NETWORK_STAGING_ROWS)
        .ok_or(StoreError::ItemCountAccountingOverflow)
}

fn charge_staging_accounting(charge: &mut MaintenanceCharge) -> Result<bool, StoreError> {
    for field in [
        BLOB_NETWORK_SCHEMA_VERSION_FIELD,
        BLOB_NETWORK_STAGING_ROWS,
        BLOB_NETWORK_STAGING_BYTES,
    ] {
        if !charge.charge_row(
            MaintenanceRowIdentity::new("aster.blob-network-metadata.v1", field.as_bytes()),
            std::mem::size_of::<u64>(),
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn begin_policy_maintenance_charge(
    write: &redb::WriteTransaction,
    budget: BlobMaintenanceBudget,
    maintenance_class: lifecycle::BlobMaintenanceClass,
) -> Result<(MaintenanceCharge, bool), StoreError> {
    let mut charge = MaintenanceCharge::new(budget, 0, 0);
    if !lifecycle::charge_maintenance_cursor_write(write, maintenance_class, &mut charge)? {
        return Ok((charge, false));
    }
    Ok((charge, true))
}

fn apply_one_blob_policy_reanchor_write(
    write: &redb::WriteTransaction,
    limits: BlobLifecycleLimits,
    authority: Option<NodeId>,
    depot_owner_binding: [u8; 32],
    budget: BlobMaintenanceBudget,
    custody_sample: Option<aster_mesh::CustodySample>,
    maintenance_class: lifecycle::BlobMaintenanceClass,
) -> Result<Option<(u64, u64, bool)>, StoreError> {
    let Some(turn) = pressure::plan_reanchor_turn_write(write)? else {
        return Ok(None);
    };
    let Some(transfer) = turn.transfer else {
        let (mut charge, cursor_fits) =
            begin_policy_maintenance_charge(write, budget, maintenance_class)?;
        if !cursor_fits || !pressure::charge_reanchor_turn_write(write, turn, &mut charge)? {
            return Ok(Some((charge.rows, charge.bytes, false)));
        }
        pressure::finish_reanchor_turn_write(write, turn)?;
        return Ok(Some((charge.rows, charge.bytes, true)));
    };
    match turn.root {
        pressure::PressureReanchorRoot::Publication => {
            let encoded = write
                .open_table(BLOB_PUBLICATIONS)?
                .get(transfer.as_bytes().as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob pressure reanchor publication disappeared",
                    ))
                })?;
            if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob pressure reanchor selected a retired publication",
                )));
            }
            let mut metadata = decode_blob_metadata(&encoded)?;
            let old_lifetime = metadata.lifetime;
            let projected = lifecycle::project_lifetime_for_policy_write(write, old_lifetime)?;
            let continuity = custody::lower_bound_continuity_write(write)?;
            let expired = matches!(
                evaluate_blob_lifetime(projected, continuity, custody_sample)?,
                BlobLifetimeEvaluation::FiniteExpired { .. }
            );
            let (mut charge, cursor_fits) =
                begin_policy_maintenance_charge(write, budget, maintenance_class)?;
            if !cursor_fits
                || !pressure::charge_reanchor_turn_write(write, turn, &mut charge)?
                || !charge.charge_row(
                    MaintenanceRowIdentity::new(
                        "aster.semantic-blob-publications.v1",
                        transfer.as_bytes(),
                    ),
                    encoded.len(),
                )?
                || (!expired
                    && projected != old_lifetime
                    && (!pressure::preflight_policy_root_mutation_write(
                        write,
                        metadata.variant_id,
                        lifecycle::VariantReferenceOwner::Publication,
                        transfer,
                        policy_root_limit(limits)?,
                        true,
                        &mut charge,
                    )? || !lifecycle::charge_policy_ttl_deadline_write(
                        transfer,
                        lifecycle::TtlDeadlineKind::LivePublication,
                        Some(old_lifetime),
                        Some(projected),
                        &mut charge,
                    )?))
            {
                return Ok(Some((charge.rows, charge.bytes, false)));
            }
            if expired {
                let mut operations = MAX_BLOB_OPERATIONS;
                let Some(plan) = plan_blob_publication_retirement_write(
                    write,
                    limits,
                    transfer,
                    lifecycle::RetirementReason::Expired,
                    PublicationPressurePreflight::Required,
                    custody_sample,
                    &mut charge,
                    &mut operations,
                )?
                else {
                    return Ok(Some((charge.rows, charge.bytes, false)));
                };
                apply_blob_publication_retirement_plan_write(
                    write,
                    limits,
                    plan,
                    PublicationPressureApply::RefreshVariant,
                )?;
                pressure::finish_reanchor_turn_write(write, turn)?;
                return Ok(Some((charge.rows, charge.bytes, true)));
            }
            if projected != old_lifetime {
                lifecycle::replace_policy_ttl_deadline_write(
                    write,
                    transfer,
                    lifecycle::TtlDeadlineKind::LivePublication,
                    Some(old_lifetime),
                    Some(projected),
                    limits,
                )?;
                metadata.lifetime = projected;
                let payload = encode_blob_metadata(metadata)?;
                let replacement = lifecycle::replace_live_publication_payload(&encoded, &payload)?;
                write
                    .open_table(BLOB_PUBLICATIONS)?
                    .insert(transfer.as_bytes().as_slice(), replacement.as_slice())?;
                pressure::rekey_publication_lifetime_write(write, transfer)?;
            }
            pressure::finish_reanchor_turn_write(write, turn)?;
            Ok(Some((charge.rows, charge.bytes, true)))
        }
        pressure::PressureReanchorRoot::Pending => {
            let authority = authority.ok_or(StoreError::MissionNotBound)?;
            let encoded = write
                .open_table(BLOB_PENDING_SOURCES)?
                .get(transfer.as_bytes().as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| blob_error(BlobStoreError::PendingSourceMissing))?;
            let mut pending = decode_pending_blob_source(&encoded)?;
            let old_lifetime = pending.metadata.lifetime;
            let projected = lifecycle::project_lifetime_for_policy_write(write, old_lifetime)?;
            let continuity = custody::lower_bound_continuity_write(write)?;
            let expired = matches!(
                evaluate_blob_lifetime(projected, continuity, custody_sample)?,
                BlobLifetimeEvaluation::FiniteExpired { .. }
            );
            let (mut charge, cursor_fits) =
                begin_policy_maintenance_charge(write, budget, maintenance_class)?;
            if !cursor_fits
                || !pressure::charge_reanchor_turn_write(write, turn, &mut charge)?
                || !charge.charge_row(
                    MaintenanceRowIdentity::new(
                        "aster.pending-blob-sources.v1",
                        transfer.as_bytes(),
                    ),
                    encoded.len(),
                )?
                || !pressure::preflight_policy_root_mutation_write(
                    write,
                    pending.metadata.variant_id,
                    lifecycle::VariantReferenceOwner::PendingSource,
                    transfer,
                    policy_root_limit(limits)?,
                    !expired && projected != old_lifetime,
                    &mut charge,
                )?
                || !lifecycle::charge_policy_ttl_deadline_write(
                    transfer,
                    lifecycle::TtlDeadlineKind::PendingSource,
                    Some(old_lifetime),
                    (!expired).then_some(projected),
                    &mut charge,
                )?
                || (!expired
                    && projected != old_lifetime
                    && !charge_staging_accounting(&mut charge)?)
                || (expired
                    && (!lifecycle::charge_variant_reference_counter(&mut charge)?
                        || !lifecycle::charge_lineage_fence_authority_write(
                            write,
                            pending.metadata.variant_id,
                            &mut charge,
                        )?))
            {
                return Ok(Some((charge.rows, charge.bytes, false)));
            }
            let removal_plan = if expired {
                let Some(plan) = plan_pending_removal_authority_write(
                    write,
                    authority,
                    transfer,
                    &pending,
                    &mut charge,
                )?
                else {
                    return Ok(Some((charge.rows, charge.bytes, false)));
                };
                Some(plan)
            } else {
                None
            };
            if expired {
                apply_expired_pending_source_write(
                    write,
                    authority,
                    depot_owner_binding,
                    transfer,
                    custody_sample,
                    limits,
                    true,
                    removal_plan.as_ref(),
                )?;
            } else if projected != old_lifetime {
                lifecycle::replace_policy_ttl_deadline_write(
                    write,
                    transfer,
                    lifecycle::TtlDeadlineKind::PendingSource,
                    Some(old_lifetime),
                    Some(projected),
                    limits,
                )?;
                pending.metadata.lifetime = projected;
                pending.authenticated_source_binding =
                    pending_blob_authenticated_source_binding(&pending.metadata, &pending.sealed)?;
                let replacement = encode_pending_blob_source(&pending)?;
                let old_bytes = staging_entry_bytes(32, encoded.len())?;
                let new_bytes = staging_entry_bytes(32, replacement.len())?;
                write
                    .open_table(BLOB_PENDING_SOURCES)?
                    .insert(transfer.as_bytes().as_slice(), replacement.as_slice())?;
                let usage = blob_network_staging_usage_write(write, authority)?;
                update_blob_network_staging_usage(
                    write,
                    BlobNetworkStagingUsage {
                        rows: usage.rows,
                        bytes: usage
                            .bytes
                            .checked_sub(old_bytes)
                            .and_then(|value| value.checked_add(new_bytes))
                            .ok_or(StoreError::PayloadByteAccountingOverflow)?,
                    },
                )?;
                pressure::rekey_pending_source_lifetime_write(write, transfer, &pending)?;
            }
            pressure::finish_reanchor_turn_write(write, turn)?;
            Ok(Some((charge.rows, charge.bytes, true)))
        }
    }
}

fn apply_one_blob_ttl_expiry_write(
    write: &redb::WriteTransaction,
    limits: BlobLifecycleLimits,
    authority: Option<NodeId>,
    depot_owner_binding: [u8; 32],
    budget: BlobMaintenanceBudget,
    maintenance_class: lifecycle::BlobMaintenanceClass,
) -> Result<Option<(u64, u64, bool)>, StoreError> {
    let Some(continuity) = custody::lower_bound_continuity_write(write)? else {
        return Ok(None);
    };
    let Some(turn) =
        lifecycle::plan_ttl_expiry_turn_write(write, continuity.generation, continuity.sample)?
    else {
        return Ok(None);
    };
    let Some(deadline) = turn.deadline else {
        let (mut charge, cursor_fits) =
            begin_policy_maintenance_charge(write, budget, maintenance_class)?;
        if !cursor_fits || !lifecycle::charge_ttl_expiry_turn_write(write, turn, &mut charge)? {
            return Ok(Some((charge.rows, charge.bytes, false)));
        }
        lifecycle::finish_ttl_expiry_turn_write(write, turn)?;
        return Ok(Some((charge.rows, charge.bytes, true)));
    };
    match deadline.kind {
        lifecycle::TtlDeadlineKind::LivePublication => {
            let encoded = write
                .open_table(BLOB_PUBLICATIONS)?
                .get(deadline.transfer.as_bytes().as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob TTL deadline points to a missing publication",
                    ))
                })?;
            if lifecycle::publication_record_is_retired(&encoded).map_err(blob_error)? {
                return Err(blob_error(BlobStoreError::SchemaInvariant(
                    "Blob TTL deadline points to a retired publication",
                )));
            }
            let (mut charge, cursor_fits) =
                begin_policy_maintenance_charge(write, budget, maintenance_class)?;
            if !cursor_fits || !lifecycle::charge_ttl_expiry_turn_write(write, turn, &mut charge)? {
                return Ok(Some((charge.rows, charge.bytes, false)));
            }
            let mut operations = MAX_BLOB_OPERATIONS;
            let Some(plan) = plan_blob_publication_retirement_write(
                write,
                limits,
                deadline.transfer,
                lifecycle::RetirementReason::Expired,
                PublicationPressurePreflight::Required,
                Some(continuity.sample),
                &mut charge,
                &mut operations,
            )?
            else {
                return Ok(Some((charge.rows, charge.bytes, false)));
            };
            apply_blob_publication_retirement_plan_write(
                write,
                limits,
                plan,
                PublicationPressureApply::RefreshVariant,
            )?;
            lifecycle::finish_ttl_expiry_turn_write(write, turn)?;
            Ok(Some((charge.rows, charge.bytes, true)))
        }
        lifecycle::TtlDeadlineKind::PendingSource => {
            let authority = authority.ok_or(StoreError::MissionNotBound)?;
            let encoded = write
                .open_table(BLOB_PENDING_SOURCES)?
                .get(deadline.transfer.as_bytes().as_slice())?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| {
                    blob_error(BlobStoreError::SchemaInvariant(
                        "Blob TTL deadline points to a missing pending source",
                    ))
                })?;
            let pending = decode_pending_blob_source(&encoded)?;
            let (mut charge, cursor_fits) =
                begin_policy_maintenance_charge(write, budget, maintenance_class)?;
            if !cursor_fits
                || !lifecycle::charge_ttl_expiry_turn_write(write, turn, &mut charge)?
                || !pressure::preflight_policy_root_mutation_write(
                    write,
                    pending.metadata.variant_id,
                    lifecycle::VariantReferenceOwner::PendingSource,
                    deadline.transfer,
                    policy_root_limit(limits)?,
                    false,
                    &mut charge,
                )?
                || !lifecycle::charge_policy_ttl_deadline_write(
                    deadline.transfer,
                    lifecycle::TtlDeadlineKind::PendingSource,
                    Some(pending.metadata.lifetime),
                    None,
                    &mut charge,
                )?
                || !lifecycle::charge_variant_reference_counter(&mut charge)?
                || !lifecycle::charge_lineage_fence_authority_write(
                    write,
                    pending.metadata.variant_id,
                    &mut charge,
                )?
            {
                return Ok(Some((charge.rows, charge.bytes, false)));
            }
            let Some(removal_plan) = plan_pending_removal_authority_write(
                write,
                authority,
                deadline.transfer,
                &pending,
                &mut charge,
            )?
            else {
                return Ok(Some((charge.rows, charge.bytes, false)));
            };
            apply_expired_pending_source_write(
                write,
                authority,
                depot_owner_binding,
                deadline.transfer,
                Some(continuity.sample),
                limits,
                true,
                Some(&removal_plan),
            )?;
            lifecycle::finish_ttl_expiry_turn_write(write, turn)?;
            Ok(Some((charge.rows, charge.bytes, true)))
        }
    }
}

fn require_pending_blob_plan(
    pending: &PendingBlobSourceRecord,
    plan: &VerifiedBlobTransferPlan,
) -> Result<(), StoreError> {
    if plan.source_envelope().into_bytes() != *pending.metadata.transfer_id.as_bytes()
        || plan.manifest().id() != pending.metadata.blob_id
        || *plan.manifest_digest() != pending.metadata.manifest_digest
        || *plan.physical_lineage().binding() != pending.physical_lineage
        || blob_variant_id(
            plan.manifest().id(),
            plan.manifest().content_group(),
            plan.manifest().content_epoch(),
        ) != pending.metadata.variant_id
        || plan.manifest().chunk_count() as usize != pending.carriers.len()
    {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    for carrier in &pending.carriers {
        let index = plan
            .carrier_index(carrier.object.as_bytes())
            .map_err(|_| blob_error(BlobStoreError::PendingSourceConflict))?;
        let total_len = plan
            .carrier_total_len(carrier.object.as_bytes())
            .map_err(|_| blob_error(BlobStoreError::PendingSourceConflict))?;
        if index != carrier.index || total_len != carrier.total_len {
            return Err(blob_error(BlobStoreError::PendingSourceConflict));
        }
    }
    Ok(())
}

fn carrier_prefix_status(
    object: BlobCarrierObjectId,
    record: &BlobCarrierPrefixRecord,
) -> Result<BlobCarrierPrefixStatus, StoreError> {
    Ok(BlobCarrierPrefixStatus {
        source: record.source,
        object,
        total_len: record.total_len,
        prefix_len: u64::try_from(record.prefix.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?,
    })
}

fn require_blob_network_staging_capacity(
    current: BlobNetworkStagingUsage,
    incoming_rows: u64,
    incoming_bytes: u64,
) -> Result<(), StoreError> {
    if current
        .rows
        .checked_add(incoming_rows)
        .ok_or(StoreError::ItemCountAccountingOverflow)?
        > MAX_BLOB_NETWORK_STAGING_ROWS
    {
        return Err(blob_error(BlobStoreError::NetworkStagingRowLimitExceeded {
            current: current.rows,
            incoming: incoming_rows,
            limit: MAX_BLOB_NETWORK_STAGING_ROWS,
        }));
    }
    if current
        .bytes
        .checked_add(incoming_bytes)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?
        > MAX_BLOB_NETWORK_STAGING_BYTES
    {
        return Err(blob_error(
            BlobStoreError::NetworkStagingByteLimitExceeded {
                current: current.bytes,
                incoming: incoming_bytes,
                limit: MAX_BLOB_NETWORK_STAGING_BYTES,
            },
        ));
    }
    Ok(())
}

fn update_blob_network_staging_usage(
    write: &redb::WriteTransaction,
    usage: BlobNetworkStagingUsage,
) -> Result<(), StoreError> {
    let mut metadata = write.open_table(BLOB_NETWORK_METADATA)?;
    metadata.insert(BLOB_NETWORK_STAGING_ROWS, usage.rows)?;
    metadata.insert(BLOB_NETWORK_STAGING_BYTES, usage.bytes)?;
    Ok(())
}

fn encode_blob_operation_record(record: BlobOperationRecord) -> Vec<u8> {
    let mut output = Vec::with_capacity(65);
    output.push(BLOB_OPERATION_VERSION);
    output.extend_from_slice(record.transfer_id.as_bytes());
    output.extend_from_slice(&record.intent_digest);
    output
}

fn decode_blob_operation_record(bytes: &[u8]) -> Result<BlobOperationRecord, StoreError> {
    let bytes = lifecycle::operation_payload(bytes).map_err(blob_error)?;
    let mut cursor = MetadataCursor::new(bytes);
    if cursor.u8()? != BLOB_OPERATION_VERSION {
        return Err(blob_error(BlobStoreError::SchemaInvariant(
            "unknown Blob operation encoding version",
        )));
    }
    let record = BlobOperationRecord {
        transfer_id: BlobTransferId::new(cursor.array()?),
        intent_digest: cursor.array()?,
    };
    cursor.finish()?;
    Ok(record)
}

fn blob_publication_intent_digest(intent: &BlobPublicationIntent) -> Result<[u8; 32], StoreError> {
    let topic_len = u16::try_from(intent.topic.as_str().len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "topic exceeds intent encoding bound",
        ))
    })?;
    let scope_len = u16::try_from(intent.scope.as_str().len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "scope exceeds intent encoding bound",
        ))
    })?;
    let mut digest = Sha256::new();
    if intent.ttl_ms.is_some() {
        digest.update(BLOB_FINITE_PUBLICATION_INTENT_DOMAIN);
        digest.update([1]);
    } else {
        digest.update(BLOB_PUBLICATION_INTENT_DOMAIN);
    }
    digest.update(intent.publisher);
    digest.update(topic_len.to_be_bytes());
    digest.update(intent.topic.as_str().as_bytes());
    digest.update(scope_len.to_be_bytes());
    digest.update(intent.scope.as_str().as_bytes());
    digest.update([intent.priority as u8]);
    digest.update(intent.blob_id.as_bytes());
    if let Some(ttl_ms) = intent.ttl_ms {
        digest.update(ttl_ms.to_be_bytes());
    }
    Ok(digest.finalize().into())
}

fn blob_content_prefix(
    topic: &Topic,
    scope: &Scope,
    blob_id: BlobId,
) -> Result<Vec<u8>, StoreError> {
    let topic_len = u16::try_from(topic.as_str().len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "topic exceeds content-index encoding bound",
        ))
    })?;
    let scope_len = u16::try_from(scope.as_str().len()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "scope exceeds content-index encoding bound",
        ))
    })?;
    let mut output = Vec::with_capacity(2 + topic.as_str().len() + 2 + scope.as_str().len() + 32);
    output.extend_from_slice(&topic_len.to_be_bytes());
    output.extend_from_slice(topic.as_str().as_bytes());
    output.extend_from_slice(&scope_len.to_be_bytes());
    output.extend_from_slice(scope.as_str().as_bytes());
    output.extend_from_slice(blob_id.as_bytes());
    Ok(output)
}

fn blob_content_prefix_upper_bound(prefix: &[u8]) -> Result<Vec<u8>, StoreError> {
    let mut upper = prefix.to_vec();
    let index = upper
        .iter()
        .rposition(|byte| *byte != u8::MAX)
        .ok_or_else(|| {
            blob_error(BlobStoreError::SchemaInvariant(
                "Blob content-index prefix has no finite successor",
            ))
        })?;
    upper[index] = upper[index]
        .checked_add(1)
        .expect("successor byte was checked below u8::MAX");
    upper.truncate(index + 1);
    Ok(upper)
}

fn blob_content_key(
    topic: &Topic,
    scope: &Scope,
    blob_id: BlobId,
    semantic_id: BlobSemanticId,
) -> Result<Vec<u8>, StoreError> {
    let mut key = blob_content_prefix(topic, scope, blob_id)?;
    key.extend_from_slice(semantic_id.as_bytes());
    Ok(key)
}

fn parse_blob_transfer_id(
    _table: &'static str,
    bytes: &[u8],
) -> Result<BlobTransferId, StoreError> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        blob_error(BlobStoreError::SchemaInvariant(
            "Blob transfer identifier has invalid length",
        ))
    })?;
    Ok(BlobTransferId::new(bytes))
}

#[cfg(any(test, feature = "test-utils"))]
fn blob_database_digest_read_for_test(read: &redb::ReadTransaction) -> [u8; 32] {
    let mut digest = Sha256::new();
    macro_rules! bytes_table {
        ($definition:expr) => {
            for row in read
                .open_table($definition)
                .expect("Blob digest bytes table")
                .iter()
                .expect("Blob digest bytes rows")
            {
                let (key, value) = row.expect("Blob digest bytes row");
                digest.update(
                    u64::try_from(key.value().len())
                        .expect("Blob digest key length")
                        .to_be_bytes(),
                );
                digest.update(key.value());
                digest.update(
                    u64::try_from(value.value().len())
                        .expect("Blob digest value length")
                        .to_be_bytes(),
                );
                digest.update(value.value());
            }
        };
    }
    macro_rules! byte_u64_table {
        ($definition:expr) => {
            for row in read
                .open_table($definition)
                .expect("Blob digest byte/u64 table")
                .iter()
                .expect("Blob digest byte/u64 rows")
            {
                let (key, value) = row.expect("Blob digest byte/u64 row");
                digest.update(
                    u64::try_from(key.value().len())
                        .expect("Blob digest key length")
                        .to_be_bytes(),
                );
                digest.update(key.value());
                digest.update(value.value().to_be_bytes());
            }
        };
    }
    bytes_table!(BLOB_PUBLICATIONS);
    bytes_table!(BLOB_BYTES);
    bytes_table!(BLOB_SEMANTIC_ITEMS);
    bytes_table!(BLOB_CONTENT_INDEX);
    bytes_table!(BLOB_OPERATIONS);
    bytes_table!(BLOB_IMPORTS);
    bytes_table!(BLOB_CHUNKS);
    bytes_table!(BLOB_PENDING_SOURCES);
    bytes_table!(BLOB_CARRIER_PREFIXES);
    bytes_table!(BLOB_CARRIER_FETCH_CURSORS);
    bytes_table!(ACCEPTED_DOTS);
    byte_u64_table!(BLOB_ACCEPTANCE_MARKERS);
    byte_u64_table!(PUBLISHER_HIGH_WATER);
    byte_u64_table!(CAUSAL_FRONTIER);
    for row in read
        .open_table(BLOB_DEPOT_METADATA)
        .expect("Blob depot digest metadata")
        .iter()
        .expect("Blob depot digest rows")
    {
        let (key, value) = row.expect("Blob depot digest row");
        digest.update(key.value().as_bytes());
        digest.update(value.value().to_be_bytes());
    }
    for row in read
        .open_table(BLOB_NETWORK_METADATA)
        .expect("Blob digest network metadata")
        .iter()
        .expect("Blob digest network rows")
    {
        let (key, value) = row.expect("Blob digest network row");
        digest.update(key.value().as_bytes());
        digest.update(value.value().to_be_bytes());
    }
    for field in blob_global_metadata_fields() {
        digest.update(field.as_bytes());
        digest.update(
            read.open_table(METADATA)
                .expect("Blob digest global metadata")
                .get(field)
                .expect("Blob digest global read")
                .map_or(u64::MAX, |value| value.value())
                .to_be_bytes(),
        );
    }
    digest.finalize().into()
}

#[cfg(any(test, feature = "test-utils"))]
fn blob_current_admission_digest_read_for_test(
    read: &redb::ReadTransaction,
    include_maintenance_cursors: bool,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(blob_database_digest_read_for_test(read));
    let table_names = read
        .list_tables()
        .expect("Blob logical digest table names")
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    macro_rules! bytes_table {
        ($definition:expr) => {
            for row in read
                .open_table($definition)
                .expect("Blob digest bytes table")
                .iter()
                .expect("Blob digest bytes rows")
            {
                let (key, value) = row.expect("Blob digest bytes row");
                digest.update(
                    u64::try_from(key.value().len())
                        .expect("Blob digest key length")
                        .to_be_bytes(),
                );
                digest.update(key.value());
                digest.update(
                    u64::try_from(value.value().len())
                        .expect("Blob digest value length")
                        .to_be_bytes(),
                );
                digest.update(value.value());
            }
        };
    }
    for row in read
        .open_table(BLOB_ACCEPTANCE_ORDER)
        .expect("Blob acceptance-order table")
        .iter()
        .expect("Blob acceptance-order rows")
    {
        let (key, value) = row.expect("Blob acceptance-order row");
        digest.update(key.value().to_be_bytes());
        digest.update(value.value());
    }
    for definition in [
        lifecycle::BLOB_VARIANT_REFERENCES,
        lifecycle::BLOB_LINEAGE_FENCES,
        lifecycle::BLOB_REPLAY_FENCES,
        lifecycle::BLOB_OPERATION_OWNERS,
        lifecycle::BLOB_DELIVERY_OWNERS,
        lifecycle::BLOB_RETENTION_DEADLINES,
        lifecycle::BLOB_TTL_DEADLINES,
        lifecycle::BLOB_RETIREMENT_RESOLVERS,
        pressure::BLOB_PRESSURE_PUBLICATION_ROOTS,
        pressure::BLOB_PRESSURE_PENDING_ROOTS,
        pressure::BLOB_PRESSURE_VARIANT_SUMMARIES,
        pressure::BLOB_PRESSURE_PUBLICATIONS,
        pressure::BLOB_PRESSURE_CONTENT_PUBLICATIONS,
        pressure::BLOB_PRESSURE_DURABLE_PUBLICATIONS,
        pressure::BLOB_PRESSURE_DURABLE_CONTENT_PUBLICATIONS,
    ] {
        bytes_table!(definition);
    }
    let replay_causal_present = table_names.contains(lifecycle::BLOB_REPLAY_CAUSAL_FENCES.name());
    digest.update(lifecycle::BLOB_REPLAY_CAUSAL_FENCES.name().as_bytes());
    digest.update([u8::from(replay_causal_present)]);
    if replay_causal_present {
        bytes_table!(lifecycle::BLOB_REPLAY_CAUSAL_FENCES);
    }
    bytes_table!(pressure::BLOB_PRESSURE_PENDING_SOURCES);
    bytes_table!(pressure::BLOB_PRESSURE_VARIANTS);
    bytes_table!(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES);
    bytes_table!(pressure::BLOB_PRESSURE_DURABLE_VARIANTS);
    for definition in [
        lifecycle::BLOB_TTL_EXPIRY_CURSORS,
        pressure::BLOB_PRESSURE_REANCHOR_CURSORS,
    ] {
        for row in read
            .open_table(definition)
            .expect("Blob logical digest cursor table")
            .iter()
            .expect("Blob logical digest cursor rows")
        {
            let (key, value) = row.expect("Blob logical digest cursor row");
            digest.update([key.value()]);
            digest.update(value.value());
        }
    }
    for definition in [
        lifecycle::BLOB_LIFECYCLE_METADATA,
        pressure::BLOB_PRESSURE_METADATA,
    ] {
        for row in read
            .open_table(definition)
            .expect("Blob logical digest metadata table")
            .iter()
            .expect("Blob logical digest metadata rows")
        {
            let (key, value) = row.expect("Blob logical digest metadata row");
            digest.update(key.value().as_bytes());
            digest.update(value.value().to_be_bytes());
        }
    }
    if include_maintenance_cursors {
        for row in read
            .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("Blob lifecycle cursor table")
            .iter()
            .expect("Blob lifecycle cursor rows")
        {
            let (key, value) = row.expect("Blob lifecycle cursor row");
            digest.update([key.value()]);
            digest.update(value.value());
        }
    }
    digest.finalize().into()
}

#[cfg(any(test, feature = "test-utils"))]
fn blob_complete_logical_digest_for_test(
    store: &Store,
    exclude_deletion_turn: bool,
    exclude_maintenance_cursors: bool,
) -> [u8; 32] {
    fn field(digest: &mut Sha256, label: &[u8], key: &[u8], value: &[u8]) {
        for bytes in [label, key, value] {
            digest.update(
                u64::try_from(bytes.len())
                    .expect("complete Blob digest field length")
                    .to_be_bytes(),
            );
            digest.update(bytes);
        }
    }

    let read = store
        .database
        .begin_read()
        .expect("complete Blob logical digest read");
    let mut digest = Sha256::new();
    field(
        &mut digest,
        b"base-blob-state",
        b"",
        &blob_current_admission_digest_read_for_test(&read, false),
    );
    for key in [
        BLOB_SUBSCRIPTION_COUNT,
        BLOB_PENDING_DELIVERY_COUNT,
        BLOB_ACKNOWLEDGEMENT_COUNT,
        BLOB_DELIVERY_CURSOR_COUNT,
        BLOB_SELECTOR_GENERATION,
        BLOB_RETIREMENT_DELIVERY_COUNT,
        BLOB_RETIREMENT_DELIVERY_ORDER_COUNT,
        BLOB_RETIREMENT_ACKNOWLEDGEMENT_COUNT,
        BLOB_RETIREMENT_DELIVERY_OWNER_COUNT,
    ] {
        let value = read
            .open_table(METADATA)
            .expect("complete Blob global metadata")
            .get(key)
            .expect("complete Blob global metadata read")
            .map_or(u64::MAX, |value| value.value());
        field(
            &mut digest,
            b"subscription-metadata",
            key.as_bytes(),
            &value.to_be_bytes(),
        );
    }
    for (label, definition) in [
        (b"subscriptions".as_slice(), BLOB_SUBSCRIPTIONS),
        (
            b"subscription-pending".as_slice(),
            BLOB_SUBSCRIPTION_PENDING,
        ),
        (
            b"delivery-acknowledgements".as_slice(),
            BLOB_DELIVERY_ACKNOWLEDGEMENTS,
        ),
        (b"delivery-cursors".as_slice(), BLOB_DELIVERY_CURSORS),
        (
            b"retirement-deliveries".as_slice(),
            BLOB_RETIREMENT_DELIVERIES,
        ),
        (
            b"retirement-delivery-order".as_slice(),
            BLOB_RETIREMENT_DELIVERY_ORDER,
        ),
        (
            b"retirement-acknowledgements".as_slice(),
            BLOB_RETIREMENT_ACKNOWLEDGEMENTS,
        ),
        (
            b"retirement-delivery-owners".as_slice(),
            BLOB_RETIREMENT_DELIVERY_OWNERS,
        ),
        (
            b"deletion-manifests".as_slice(),
            deletion::BLOB_DELETION_MANIFESTS,
        ),
        (
            b"deletion-chunks".as_slice(),
            deletion::BLOB_DELETION_CHUNKS,
        ),
    ] {
        for row in read
            .open_table(definition)
            .expect("complete Blob bytes table")
            .iter()
            .expect("complete Blob bytes rows")
        {
            let (key, value) = row.expect("complete Blob bytes row");
            field(&mut digest, label, key.value(), value.value());
        }
    }
    for row in read
        .open_table(deletion::BLOB_DELETION_METADATA)
        .expect("complete Blob deletion metadata table")
        .iter()
        .expect("complete Blob deletion metadata rows")
    {
        let (key, value) = row.expect("complete Blob deletion metadata row");
        if exclude_deletion_turn && key.value() == deletion::BLOB_DELETION_MAINTENANCE_TURN {
            continue;
        }
        field(
            &mut digest,
            b"deletion-metadata",
            key.value().as_bytes(),
            &value.value().to_be_bytes(),
        );
    }
    if !exclude_maintenance_cursors {
        for row in read
            .open_table(lifecycle::BLOB_MAINTENANCE_CURSORS)
            .expect("complete Blob maintenance cursors")
            .iter()
            .expect("complete Blob maintenance cursor rows")
        {
            let (key, value) = row.expect("complete Blob maintenance cursor row");
            field(
                &mut digest,
                b"maintenance-cursors",
                &[key.value()],
                value.value(),
            );
        }
    }
    for row in read
        .open_table(deletion::BLOB_DELETION_CONTINUITY)
        .expect("complete Blob deletion continuity")
        .iter()
        .expect("complete Blob deletion continuity rows")
    {
        let (key, value) = row.expect("complete Blob deletion continuity row");
        field(
            &mut digest,
            b"deletion-continuity",
            &[key.value()],
            value.value(),
        );
    }
    digest.finalize().into()
}

#[cfg(any(test, feature = "test-utils"))]
impl Store {
    /// Test-only digest of exact Blob logical state.
    ///
    /// Periodic maintenance position and deletion-turn counters are excluded;
    /// source, pending, carrier-prefix, carrier/transfer cursors, pressure,
    /// lifecycle, subscription, retirement, and deletion authority are bound.
    #[doc(hidden)]
    pub fn test_blob_logical_digest(&self) -> [u8; 32] {
        blob_complete_logical_digest_for_test(self, true, true)
    }
}

#[cfg(test)]
#[path = "tests/blob/mod.rs"]
mod tests;
