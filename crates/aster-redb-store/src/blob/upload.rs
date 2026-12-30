//! Durable provisional application-Blob upload authority.

use super::pack::{
    BlobPackCheckpoint, BlobPackCompletion, BlobPackError, BlobPackIdentity, BlobPackReader,
    PinnedBlobPackRoot, remove_upload_pack,
};
use super::{
    BLOB_OPERATIONS, BLOB_PUBLICATIONS, BlobOperationOwner, BlobReservation, BlobReservationInputs,
    BlobStoreError, BlobTransferId, PUBLISHER_HIGH_WATER, Store, blob_error,
    blob_operation_owner_key, decode_blob_metadata, decode_blob_operation_record,
    synchronize_blob_policy_generation_write,
};
use crate::{
    CONTROL_SCOPE_EPOCHS, ControlPolicySnapshot, Priority, Scope, StoreError, Topic,
    control_principal_revoked_write, decode_scope_epoch_index, enforce_live_write,
    require_control_policy_write,
};
use aster_mesh::{
    BlobManifest, BlobMetadata, BlobPublicationStreamId, BlobStreamFinalCommitment,
    BlobStreamLineage, BlobStreamOpen, NodeId, VerifiedBlobCustodyClaimV2,
    VerifiedBlobStreamFinalCommitment, VerifiedBlobStreamOpen, VerifiedBlobStreamPublication,
    VerifiedBlobStreamPublicationSource, local_blob_publication_stream_id,
};
use redb::{Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableHandle};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UploadFaultPoint {
    CheckpointBeforeCommit,
    ReservationIntentSynced,
    ReservationPackSynced,
}

#[cfg(test)]
static TEST_UPLOAD_FAULTS: std::sync::Mutex<Vec<(std::path::PathBuf, UploadFaultPoint)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn inject_test_fault(store: &Store, point: UploadFaultPoint) {
    TEST_UPLOAD_FAULTS
        .lock()
        .expect("upload test fault lock")
        .push((store.path.clone(), point));
}

#[cfg(test)]
fn maybe_inject_test_fault(store: &Store, point: UploadFaultPoint) -> Result<(), StoreError> {
    let mut faults = TEST_UPLOAD_FAULTS.lock().map_err(|_| schema_error())?;
    if let Some(index) = faults
        .iter()
        .position(|(path, expected)| path == &store.path && *expected == point)
    {
        faults.swap_remove(index);
        return Err(blob_error(BlobStoreError::Io(std::io::Error::other(
            "injected upload projection crash boundary",
        ))));
    }
    Ok(())
}

// Derived reverse index, bounded by MAX_UPLOADS. BLOB_UPLOADS remains the
// durable authority; writable open builds this index for older stores and
// audits existing indexes exactly. No pack or upload encoding changes.
pub(super) const BLOB_UPLOAD_PACK_REFERENCES: redb::TableDefinition<&[u8], &[u8]> =
    redb::TableDefinition::new("aster.blob-upload-pack-references.v1");

fn pending_pack_reference_key(
    owner: &[u8],
    upload: &DurableBlobUpload,
) -> Result<Option<Vec<u8>>, StoreError> {
    let Some(completion) = upload
        .profile5_completion
        .as_ref()
        .filter(|c| c.reuses_existing_pack())
    else {
        return Ok(None);
    };
    let open = &upload
        .profile5_open
        .as_ref()
        .ok_or_else(schema_error)?
        .pack_open;
    let variant = super::blob_variant_id(
        completion.commitment.blob_id(),
        &open.content_group(),
        open.content_epoch(),
    );
    let mut key = variant.as_bytes().to_vec();
    key.extend_from_slice(owner);
    Ok(Some(key))
}

fn remove_pending_pack_reference_write(
    write: &redb::WriteTransaction,
    owner: &[u8],
    upload: &DurableBlobUpload,
) -> Result<(), StoreError> {
    if let Some(key) = pending_pack_reference_key(owner, upload)? {
        // Recovery runs before the startup audit rebuilds this derived index
        // for an older store. Do not create an incomplete index while removing
        // an interrupted upload; the audit will derive all surviving roots.
        if !write
            .list_tables()?
            .any(|table| table.name() == BLOB_UPLOAD_PACK_REFERENCES.name())
        {
            return Ok(());
        }
        write
            .open_table(BLOB_UPLOAD_PACK_REFERENCES)?
            .remove(key.as_slice())?;
    }
    Ok(())
}

fn expected_pending_pack_references(
    uploads: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<std::collections::BTreeSet<Vec<u8>>, StoreError> {
    let mut expected = std::collections::BTreeSet::new();
    for row in uploads.iter()? {
        let (owner, value) = row?;
        let upload = DurableBlobUpload::decode(Arc::new(()), value.value())?;
        if let Some(key) = pending_pack_reference_key(owner.value(), &upload)? {
            expected.insert(key);
        }
    }
    Ok(expected)
}

fn audit_pending_pack_references(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    expected: std::collections::BTreeSet<Vec<u8>>,
) -> Result<(), StoreError> {
    let mut actual = std::collections::BTreeSet::new();
    for row in table.iter()? {
        let (key, value) = row?;
        if !value.value().is_empty() {
            return Err(schema_error());
        }
        actual.insert(key.value().to_vec());
    }
    if actual != expected {
        return Err(schema_error());
    }
    Ok(())
}

pub(super) fn pending_pack_reference(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    variant: super::BlobVariantId,
) -> Result<Option<Vec<u8>>, StoreError> {
    let Some((key, value)) = table
        .range(variant.as_bytes().as_slice()..)?
        .next()
        .transpose()?
    else {
        return Ok(None);
    };
    if !key.value().starts_with(variant.as_bytes()) {
        return Ok(None);
    }
    if !value.value().is_empty() {
        return Err(schema_error());
    }
    super::decode_blob_operation_owner_key(&key.value()[32..])?;
    Ok(Some(key.value().to_vec()))
}

pub(super) fn pack_has_pending_upload_write(
    write: &redb::WriteTransaction,
    variant: super::BlobVariantId,
) -> Result<bool, StoreError> {
    Ok(pending_pack_reference(&write.open_table(BLOB_UPLOAD_PACK_REFERENCES)?, variant)?.is_some())
}

const UPLOAD_MAGIC: &[u8; 8] = b"ASTRUP01";
const LEGACY_UPLOAD_VERSION: u8 = 1;
const UPLOAD_VERSION: u8 = 2;
const PROFILE5_UPLOAD_VERSION: u8 = 5;
const UPLOAD_ID_DOMAIN: &[u8] = b"aster/blob-upload-id/v1\0";
const UPLOAD_REQUEST_DOMAIN: &[u8] = b"aster/blob-upload-request/v1\0";
const MAX_UPLOADS: u64 = super::MAX_BLOB_OPERATIONS;
/// Receiver-local idle retention for an authenticated remote upload.
///
/// Thirty days matches the selected offline-resume tolerance. Durable
/// checkpoint progress refreshes this lease; continuity loss restarts the full
/// interval instead of manufacturing elapsed time across clock domains.
const RECEIVED_PROFILE5_UPLOAD_IDLE_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

enum Profile5PromotionLifetime {
    Local(Option<aster_mesh::CustodySample>),
    NetworkDurable,
    Network(super::VerifiedFiniteBlobAdmission),
}

/// Authenticated finite-lifetime authority for one received Profile-5 pack
/// promotion. Keeping the verified claim and both receiver-local samples
/// together prevents call sites from reordering lifetime inputs.
#[doc(hidden)]
pub struct ReceivedProfile5FinitePromotion {
    verified: VerifiedBlobCustodyClaimV2,
    received_sample: aster_mesh::CustodySample,
    promotion_sample: aster_mesh::CustodySample,
}

impl ReceivedProfile5FinitePromotion {
    pub const fn new(
        verified: VerifiedBlobCustodyClaimV2,
        received_sample: aster_mesh::CustodySample,
        promotion_sample: aster_mesh::CustodySample,
    ) -> Self {
        Self {
            verified,
            received_sample,
            promotion_sample,
        }
    }
}

type Profile5OpenBuilder<'a> = dyn FnMut(&BlobReservation, Option<&DurableProfile5Open>) -> Result<DurableProfile5Open, StoreError>
    + 'a;
type Profile5Reservation<'a> = (
    Option<aster_mesh::CustodySample>,
    Option<BlobReservation>,
    &'a mut Profile5OpenBuilder<'a>,
);

fn profile5_upload_capacity(total_len: u64) -> Result<BlobUploadCapacity, StoreError> {
    let segments = total_len
        .checked_add(aster_mesh::BLOB_STREAM_SEGMENT_BYTES as u64 - 1)
        .ok_or(StoreError::PayloadByteAccountingOverflow)?
        / aster_mesh::BLOB_STREAM_SEGMENT_BYTES as u64;
    Ok(BlobUploadCapacity {
        bytes: super::pack::reserved_upload_pack_bytes(total_len)?,
        chunks: segments,
        variants: 1,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobUploadRequest {
    pub owner: BlobOperationOwner,
    pub topic: Topic,
    pub scope: Scope,
    pub priority: Priority,
    pub ttl_ms: Option<u64>,
    pub media_type: Option<String>,
    pub schema_id: Vec<u8>,
    pub total_len: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct BlobUploadCapacity {
    pub(super) bytes: u64,
    pub(super) chunks: u64,
    pub(super) variants: u64,
}

impl BlobUploadCapacity {
    pub(super) fn checked_add(self, other: Self) -> Result<Self, StoreError> {
        Ok(Self {
            bytes: self
                .bytes
                .checked_add(other.bytes)
                .ok_or(StoreError::PayloadByteAccountingOverflow)?,
            chunks: self
                .chunks
                .checked_add(other.chunks)
                .ok_or(StoreError::ItemCountAccountingOverflow)?,
            variants: self
                .variants
                .checked_add(other.variants)
                .ok_or(StoreError::ItemCountAccountingOverflow)?,
        })
    }

    fn checked_sub(self, other: Self) -> Result<Self, StoreError> {
        Ok(Self {
            bytes: self
                .bytes
                .checked_sub(other.bytes)
                .ok_or_else(schema_error)?,
            chunks: self
                .chunks
                .checked_sub(other.chunks)
                .ok_or_else(schema_error)?,
            variants: self
                .variants
                .checked_sub(other.variants)
                .ok_or_else(schema_error)?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct BlobUploadReservation {
    request: BlobUploadRequest,
    control_policy: ControlPolicySnapshot,
    content_epoch: u64,
    request_digest: [u8; 32],
    upload_id: BlobPublicationStreamId,
    pack_identity: BlobPackIdentity,
    staging_charge_bytes: u64,
    conversion_overhead_bytes: u64,
    total_capacity: BlobUploadCapacity,
    authority: Arc<()>,
}

impl PartialEq for BlobUploadReservation {
    fn eq(&self, other: &Self) -> bool {
        self.request == other.request
            && self.control_policy == other.control_policy
            && self.content_epoch == other.content_epoch
            && self.request_digest == other.request_digest
            && self.upload_id == other.upload_id
            && self.pack_identity == other.pack_identity
            && self.staging_charge_bytes == other.staging_charge_bytes
            && self.conversion_overhead_bytes == other.conversion_overhead_bytes
            && self.total_capacity == other.total_capacity
    }
}

impl Eq for BlobUploadReservation {}

impl BlobUploadReservation {
    pub const fn request(&self) -> &BlobUploadRequest {
        &self.request
    }

    pub const fn control_policy(&self) -> &ControlPolicySnapshot {
        &self.control_policy
    }

    pub const fn content_epoch(&self) -> u64 {
        self.content_epoch
    }

    pub const fn staging_charge_bytes(&self) -> u64 {
        self.staging_charge_bytes
    }

    pub const fn conversion_overhead_bytes(&self) -> u64 {
        self.conversion_overhead_bytes
    }

    pub const fn reserved_bytes(&self) -> u64 {
        self.total_capacity.bytes
    }

    pub const fn reserved_chunks(&self) -> u64 {
        self.total_capacity.chunks
    }

    pub const fn reserved_variants(&self) -> u64 {
        self.total_capacity.variants
    }

    pub const fn pack_identity(&self) -> BlobPackIdentity {
        self.pack_identity
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobUploadCheckpoint {
    durable: Option<BlobPackCheckpoint>,
    profile5_completion: Option<BlobProfile5UploadCompletion>,
    consumed: BlobUploadCapacity,
    remaining: BlobUploadCapacity,
}

/// Durable, exact authenticated finish authority for a completed provisional
/// Profile-5 upload. It remains invisible until the lifecycle promotion
/// transaction consumes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobProfile5UploadCompletion {
    candidate_pack: BlobPackCompletion,
    pack: BlobPackCompletion,
    commitment: BlobStreamFinalCommitment,
    authenticated_commitment: Vec<u8>,
}

impl BlobProfile5UploadCompletion {
    pub const fn candidate_pack(&self) -> &BlobPackCompletion {
        &self.candidate_pack
    }

    pub const fn pack(&self) -> &BlobPackCompletion {
        &self.pack
    }

    pub const fn commitment(&self) -> &BlobStreamFinalCommitment {
        &self.commitment
    }

    pub fn authenticated_commitment(&self) -> &[u8] {
        &self.authenticated_commitment
    }

    pub fn reuses_existing_pack(&self) -> bool {
        self.candidate_pack != self.pack
    }
}

impl BlobUploadCheckpoint {
    /// Exact pack journal state projected durably into redb, if any.
    pub const fn durable_pack_checkpoint(&self) -> Option<&BlobPackCheckpoint> {
        self.durable.as_ref()
    }

    pub const fn profile5_completion(&self) -> Option<&BlobProfile5UploadCompletion> {
        self.profile5_completion.as_ref()
    }

    pub fn generation(&self) -> u64 {
        self.durable
            .as_ref()
            .map_or(0, BlobPackCheckpoint::generation)
    }

    pub fn durable_pack_len(&self) -> u64 {
        self.durable
            .as_ref()
            .map_or(0, BlobPackCheckpoint::pack_len)
    }

    pub fn durable_plaintext_offset(&self) -> u64 {
        self.durable
            .as_ref()
            .map_or(0, BlobPackCheckpoint::plaintext_offset)
    }

    pub const fn credit_consumed_bytes(&self) -> u64 {
        self.consumed.bytes
    }

    pub const fn credit_consumed_chunks(&self) -> u64 {
        self.consumed.chunks
    }

    pub const fn credit_consumed_variants(&self) -> u64 {
        self.consumed.variants
    }

    pub const fn credit_remaining_bytes(&self) -> u64 {
        self.remaining.bytes
    }

    pub const fn credit_remaining_chunks(&self) -> u64 {
        self.remaining.chunks
    }

    pub const fn credit_remaining_variants(&self) -> u64 {
        self.remaining.variants
    }
}

#[derive(Clone, Debug)]
pub(super) struct BlobUploadCreditClaim {
    owner_key: Vec<u8>,
    request_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReceivedUploadIdleAnchor {
    continuity_generation: u64,
    sample: aster_mesh::CustodySample,
    checkpoint_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Profile5UploadExpiryAuthority {
    Local {
        continuity_generation: u64,
    },
    Received {
        anchor: Option<ReceivedUploadIdleAnchor>,
    },
}

impl Profile5UploadExpiryAuthority {
    fn encode(self, output: &mut Vec<u8>) {
        match self {
            Self::Local {
                continuity_generation,
            } => {
                output.extend_from_slice(&[0, 1]);
                output.extend_from_slice(&continuity_generation.to_be_bytes());
                output.extend_from_slice(&[0; 16]);
                output.extend_from_slice(&0_u64.to_be_bytes());
                output.extend_from_slice(&0_u64.to_be_bytes());
            }
            Self::Received { anchor } => {
                output.push(1);
                match anchor {
                    None => {
                        output.push(0);
                        output.extend_from_slice(&0_u64.to_be_bytes());
                        output.extend_from_slice(&[0; 16]);
                        output.extend_from_slice(&0_u64.to_be_bytes());
                        output.extend_from_slice(&0_u64.to_be_bytes());
                    }
                    Some(anchor) => {
                        output.push(1);
                        output.extend_from_slice(&anchor.continuity_generation.to_be_bytes());
                        output.extend_from_slice(&anchor.sample.clock_id);
                        output.extend_from_slice(&anchor.sample.tick_ms.to_be_bytes());
                        output.extend_from_slice(&anchor.checkpoint_generation.to_be_bytes());
                    }
                }
            }
        }
    }

    fn decode(cursor: &mut UploadCursor<'_>) -> Result<Self, StoreError> {
        let kind = cursor.u8()?;
        let initialized = cursor.u8()?;
        let continuity_generation = cursor.u64()?;
        let clock_id = cursor.array()?;
        let tick_ms = cursor.u64()?;
        let checkpoint_generation = cursor.u64()?;
        match (kind, initialized) {
            (0, 1) if clock_id == [0; 16] && tick_ms == 0 && checkpoint_generation == 0 => {
                Ok(Self::Local {
                    continuity_generation,
                })
            }
            (1, 0)
                if continuity_generation == 0
                    && clock_id == [0; 16]
                    && tick_ms == 0
                    && checkpoint_generation == 0 =>
            {
                Ok(Self::Received { anchor: None })
            }
            (1, 1) if continuity_generation != 0 => Ok(Self::Received {
                anchor: Some(ReceivedUploadIdleAnchor {
                    continuity_generation,
                    sample: aster_mesh::CustodySample { clock_id, tick_ms },
                    checkpoint_generation,
                }),
            }),
            _ => Err(schema_error()),
        }
    }
}

#[derive(Clone, Debug)]
struct DurableBlobUpload {
    format_version: u8,
    reservation: BlobUploadReservation,
    checkpoint: Option<BlobPackCheckpoint>,
    consumed: BlobUploadCapacity,
    bound_variant: Option<super::BlobVariantId>,
    profile5_open: Option<DurableProfile5Open>,
    profile5_completion: Option<BlobProfile5UploadCompletion>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DurableProfile5Open {
    /// Semantic publication authority: owner, dot, policy, priority, and TTL.
    open: BlobStreamOpen,
    /// Signed OPEN for local uploads; signed publication for received uploads.
    authenticated: Vec<u8>,
    /// Physical pack authority used for checkpoints, DATA, FINISH, and decrypt.
    pack_open: BlobStreamOpen,
    pack_authenticated: Vec<u8>,
    authenticated_is_publication: bool,
    expiry_authority: Profile5UploadExpiryAuthority,
}

impl DurableProfile5Open {
    fn has_same_authority(&self, other: &Self) -> bool {
        self.open == other.open
            && self.authenticated == other.authenticated
            && self.pack_open == other.pack_open
            && self.pack_authenticated == other.pack_authenticated
            && self.authenticated_is_publication == other.authenticated_is_publication
    }
}

impl DurableBlobUpload {
    fn remaining(&self) -> Result<BlobUploadCapacity, StoreError> {
        self.reservation.total_capacity.checked_sub(self.consumed)
    }

    fn projection(&self) -> Result<BlobUploadCheckpoint, StoreError> {
        Ok(BlobUploadCheckpoint {
            durable: self.checkpoint.clone(),
            profile5_completion: self.profile5_completion.clone(),
            consumed: self.consumed,
            remaining: self.remaining()?,
        })
    }

    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let owner_key = blob_operation_owner_key(&self.reservation.request.owner)?;
        let topic = self.reservation.request.topic.as_str().as_bytes();
        let scope = self.reservation.request.scope.as_str().as_bytes();
        let media = self
            .reservation
            .request
            .media_type
            .as_deref()
            .map(str::as_bytes);
        let checkpoint = self
            .checkpoint
            .as_ref()
            .map(BlobPackCheckpoint::encode)
            .unwrap_or_default();
        let mut output = Vec::new();
        output.extend_from_slice(UPLOAD_MAGIC);
        output.push(self.format_version);
        push_u16_bytes(&mut output, &owner_key)?;
        output.extend_from_slice(&self.reservation.control_policy.authority());
        match self.reservation.control_policy.head() {
            None => output.push(0),
            Some((revision, transfer)) => {
                output.push(1);
                output.extend_from_slice(&revision.to_be_bytes());
                output.extend_from_slice(transfer.as_bytes());
            }
        }
        output.extend_from_slice(&self.reservation.content_epoch.to_be_bytes());
        output.push(self.reservation.request.priority as u8);
        match self.reservation.request.ttl_ms {
            None => output.push(0),
            Some(ttl) => {
                output.push(1);
                output.extend_from_slice(&ttl.to_be_bytes());
            }
        }
        push_u16_bytes(&mut output, topic)?;
        push_u16_bytes(&mut output, scope)?;
        match media {
            None => output.extend_from_slice(&u16::MAX.to_be_bytes()),
            Some(media) => push_u16_bytes(&mut output, media)?,
        }
        push_u16_bytes(&mut output, &self.reservation.request.schema_id)?;
        output.extend_from_slice(&self.reservation.request.total_len.to_be_bytes());
        output.extend_from_slice(&self.reservation.request_digest);
        output.extend_from_slice(self.reservation.upload_id.as_bytes());
        output.extend_from_slice(&self.reservation.staging_charge_bytes.to_be_bytes());
        output.extend_from_slice(&self.reservation.conversion_overhead_bytes.to_be_bytes());
        encode_capacity(&mut output, self.reservation.total_capacity);
        encode_capacity(&mut output, self.consumed);
        match self.bound_variant {
            None => output.push(0),
            Some(variant) => {
                output.push(1);
                output.extend_from_slice(variant.as_bytes());
            }
        }
        if self.format_version == PROFILE5_UPLOAD_VERSION {
            let profile5 = self.profile5_open.as_ref().ok_or_else(schema_error)?;
            let open = profile5.open.encode();
            let open_len = u32::try_from(open.len()).map_err(|_| schema_error())?;
            let authenticated_len =
                u32::try_from(profile5.authenticated.len()).map_err(|_| schema_error())?;
            output.extend_from_slice(&open_len.to_be_bytes());
            output.extend_from_slice(&open);
            output.extend_from_slice(&authenticated_len.to_be_bytes());
            output.extend_from_slice(&profile5.authenticated);
            let pack_open = profile5.pack_open.encode();
            let pack_open_len = u32::try_from(pack_open.len()).map_err(|_| schema_error())?;
            let pack_authenticated_len =
                u32::try_from(profile5.pack_authenticated.len()).map_err(|_| schema_error())?;
            output.extend_from_slice(&pack_open_len.to_be_bytes());
            output.extend_from_slice(&pack_open);
            output.extend_from_slice(&pack_authenticated_len.to_be_bytes());
            output.extend_from_slice(&profile5.pack_authenticated);
            output.push(u8::from(profile5.authenticated_is_publication));
            profile5.expiry_authority.encode(&mut output);
            match &self.profile5_completion {
                None => output.push(0),
                Some(completion) => {
                    output.push(1);
                    let commitment = completion.commitment.encode();
                    let candidate_pack = completion
                        .candidate_pack
                        .encode()
                        .map_err(upload_pack_store_error)?;
                    let pack = completion.pack.encode().map_err(upload_pack_store_error)?;
                    for bytes in [
                        commitment.as_slice(),
                        completion.authenticated_commitment.as_slice(),
                        candidate_pack.as_slice(),
                        pack.as_slice(),
                    ] {
                        let len = u32::try_from(bytes.len())
                            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
                        output.extend_from_slice(&len.to_be_bytes());
                        output.extend_from_slice(bytes);
                    }
                }
            }
        } else if self.profile5_open.is_some() || self.profile5_completion.is_some() {
            return Err(schema_error());
        }
        let checkpoint_len = u32::try_from(checkpoint.len())
            .map_err(|_| StoreError::PayloadByteAccountingOverflow)?;
        output.extend_from_slice(&checkpoint_len.to_be_bytes());
        output.extend_from_slice(&checkpoint);
        Ok(output)
    }

    fn decode(authority_capability: Arc<()>, encoded: &[u8]) -> Result<Self, StoreError> {
        let mut cursor = UploadCursor::new(encoded);
        if cursor.take(8)? != UPLOAD_MAGIC {
            return Err(schema_error());
        }
        let format_version = cursor.u8()?;
        if format_version != LEGACY_UPLOAD_VERSION
            && format_version != UPLOAD_VERSION
            && format_version != PROFILE5_UPLOAD_VERSION
        {
            return Err(schema_error());
        }
        let owner_key = cursor.short()?.to_vec();
        let owner = super::decode_blob_operation_owner_key(&owner_key)?;
        let authority = cursor.array()?;
        let head = match cursor.u8()? {
            0 => None,
            1 => Some((
                cursor.u64()?,
                crate::ControlTransferId::new(cursor.array()?),
            )),
            _ => return Err(schema_error()),
        };
        let control_policy = ControlPolicySnapshot { authority, head };
        let content_epoch = cursor.u64()?;
        let priority = Priority::from_wire(cursor.u8()?).ok_or_else(schema_error)?;
        let ttl_ms = match cursor.u8()? {
            0 => None,
            1 => Some(cursor.u64()?),
            _ => return Err(schema_error()),
        };
        let topic = Topic::new(std::str::from_utf8(cursor.short()?).map_err(|_| schema_error())?)
            .map_err(|_| schema_error())?;
        let scope = Scope::new(std::str::from_utf8(cursor.short()?).map_err(|_| schema_error())?)
            .map_err(|_| schema_error())?;
        let media_len = cursor.u16()?;
        let media_type = if media_len == u16::MAX {
            None
        } else {
            Some(
                std::str::from_utf8(cursor.take(usize::from(media_len))?)
                    .map_err(|_| schema_error())?
                    .to_owned(),
            )
        };
        let schema_id = cursor.short()?.to_vec();
        let total_len = cursor.u64()?;
        let request_digest = cursor.array()?;
        let upload_id =
            BlobPublicationStreamId::from_bytes(cursor.array()?).map_err(|_| schema_error())?;
        let staging_charge_bytes = cursor.u64()?;
        let conversion_overhead_bytes = cursor.u64()?;
        let total_capacity = decode_capacity(&mut cursor)?;
        let consumed = decode_capacity(&mut cursor)?;
        let bound_variant = match cursor.u8()? {
            0 => None,
            1 => Some(super::BlobVariantId::from_bytes(cursor.array()?)),
            _ => return Err(schema_error()),
        };
        let (profile5_open, profile5_completion) = if format_version == PROFILE5_UPLOAD_VERSION {
            let open_len = usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
            let open =
                BlobStreamOpen::decode(cursor.take(open_len)?).map_err(|_| schema_error())?;
            let authenticated_len = usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
            let authenticated = cursor.take(authenticated_len)?.to_vec();
            if authenticated.is_empty() {
                return Err(schema_error());
            }
            let pack_open_len = usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
            let pack_open =
                BlobStreamOpen::decode(cursor.take(pack_open_len)?).map_err(|_| schema_error())?;
            let pack_authenticated_len =
                usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
            let pack_authenticated = cursor.take(pack_authenticated_len)?.to_vec();
            if pack_authenticated.is_empty() {
                return Err(schema_error());
            }
            let authenticated_is_publication = match cursor.u8()? {
                0 => false,
                1 => true,
                _ => return Err(schema_error()),
            };
            let expiry_authority = Profile5UploadExpiryAuthority::decode(&mut cursor)?;
            let profile5_open = DurableProfile5Open {
                open,
                authenticated,
                pack_open,
                pack_authenticated,
                authenticated_is_publication,
                expiry_authority,
            };
            let completion = match cursor.u8()? {
                0 => None,
                1 => {
                    let commitment_len =
                        usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
                    let commitment =
                        BlobStreamFinalCommitment::decode(cursor.take(commitment_len)?)
                            .map_err(|_| schema_error())?;
                    let authenticated_len =
                        usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
                    let authenticated_commitment = cursor.take(authenticated_len)?.to_vec();
                    let candidate_pack_len =
                        usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
                    let candidate_pack = BlobPackCompletion::decode(
                        cursor.take(candidate_pack_len)?,
                        Arc::clone(&authority_capability),
                    )
                    .map_err(upload_pack_store_error)?;
                    let pack_len = usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
                    let pack = BlobPackCompletion::decode(
                        cursor.take(pack_len)?,
                        Arc::clone(&authority_capability),
                    )
                    .map_err(upload_pack_store_error)?;
                    if authenticated_commitment.is_empty() {
                        return Err(schema_error());
                    }
                    Some(BlobProfile5UploadCompletion {
                        candidate_pack,
                        pack,
                        commitment,
                        authenticated_commitment,
                    })
                }
                _ => return Err(schema_error()),
            };
            (Some(profile5_open), completion)
        } else {
            (None, None)
        };
        let checkpoint_len = usize::try_from(cursor.u32()?).map_err(|_| schema_error())?;
        let mut checkpoint = if checkpoint_len == 0 {
            None
        } else {
            Some(
                BlobPackCheckpoint::decode(cursor.take(checkpoint_len)?)
                    .map_err(|_| schema_error())?,
            )
        };
        if let Some(checkpoint) = checkpoint.as_mut() {
            checkpoint.bind_authority(Arc::clone(&authority_capability));
        }
        cursor.finish()?;
        let request = BlobUploadRequest {
            owner,
            topic,
            scope,
            priority,
            ttl_ms,
            media_type,
            schema_id,
            total_len,
        };
        validate_request(&request)?;
        if let Some(profile5) = profile5_open.as_ref() {
            validate_profile5_open_shape(&request, &control_policy, content_epoch, &profile5.open)?;
            let expiry_shape_valid = match (
                profile5.authenticated_is_publication,
                profile5.expiry_authority,
            ) {
                (
                    false,
                    Profile5UploadExpiryAuthority::Local {
                        continuity_generation,
                    },
                ) => request.ttl_ms.is_some() == (continuity_generation != 0),
                (true, Profile5UploadExpiryAuthority::Received { anchor }) => {
                    anchor.is_none_or(|anchor| {
                        anchor.checkpoint_generation
                            <= checkpoint
                                .as_ref()
                                .map_or(0, BlobPackCheckpoint::generation)
                    })
                }
                _ => false,
            };
            if profile5.pack_open.total_len() != profile5.open.total_len()
                || profile5.pack_open.content_epoch() != profile5.open.content_epoch()
                || profile5.pack_open.metadata() != profile5.open.metadata()
                || profile5.pack_open.content_group() != profile5.open.content_group()
                || (!profile5.authenticated_is_publication
                    && (profile5.pack_open != profile5.open
                        || profile5.pack_authenticated != profile5.authenticated))
                || !expiry_shape_valid
            {
                return Err(schema_error());
            }
        }
        let (expected_capacity, expected_staging, expected_conversion) =
            if format_version == LEGACY_UPLOAD_VERSION {
                (
                    super::depot::legacy_blob_upload_capacity(total_len)?,
                    super::depot::legacy_blob_upload_staging_charge(total_len)?,
                    super::depot::blob_upload_conversion_overhead(total_len)?,
                )
            } else if format_version == PROFILE5_UPLOAD_VERSION {
                let capacity = profile5_upload_capacity(total_len)?;
                (capacity, capacity.bytes, 0)
            } else {
                (
                    super::depot::blob_upload_capacity(total_len)?,
                    super::depot::blob_upload_staging_charge(total_len)?,
                    super::depot::blob_upload_conversion_overhead(total_len)?,
                )
            };
        let pack_identity = profile5_open.as_ref().map_or_else(
            || BlobPackIdentity::new(upload_id, request_digest, total_len),
            |profile5| {
                BlobPackIdentity::new(
                    profile5.pack_open.stream_id(),
                    profile5.pack_open.digest(),
                    total_len,
                )
            },
        );
        if request_digest_for(&request)? != request_digest
            || upload_id_for(&request.owner, request_digest)? != upload_id
            || staging_charge_bytes != expected_staging
            || conversion_overhead_bytes != expected_conversion
            || total_capacity != expected_capacity
            || consumed.checked_add(total_capacity.checked_sub(consumed)?)? != total_capacity
            || checkpoint.as_ref().is_some_and(|checkpoint| {
                checkpoint.upload_id() != pack_identity.upload_id()
                    || checkpoint.request_digest() != pack_identity.request_digest()
                    || checkpoint.total_len() != pack_identity.total_len()
            })
            || profile5_completion.as_ref().is_some_and(|completion| {
                let Some(profile5) = profile5_open.as_ref() else {
                    return true;
                };
                let Some(checkpoint) = checkpoint.as_ref() else {
                    return true;
                };
                completion.commitment.open_digest() != &profile5.pack_open.digest()
                    || completion.commitment.stream_id() != profile5.pack_open.stream_id()
                    || completion.commitment.total_len() != profile5.pack_open.total_len()
                    || completion.commitment.segment_count() != checkpoint.next_index()
                    || completion.commitment.plaintext_root()
                        != completion.candidate_pack.plaintext_root()
                    || completion.commitment.ciphertext_root()
                        != completion.candidate_pack.ciphertext_root()
                    || completion.commitment.blob_id() != completion.candidate_pack.blob_id()
                    || completion.candidate_pack.checkpoint() != checkpoint
                    || completion.candidate_pack.identity() != pack_identity
                    || Sha256::digest(completion.commitment.encode()).as_slice()
                        != completion.candidate_pack.commitment_digest()
                    || Sha256::digest(&completion.authenticated_commitment).as_slice()
                        != completion.candidate_pack.authenticated_commitment_digest()
                    || completion.pack.blob_id() != completion.commitment.blob_id()
            })
        {
            return Err(schema_error());
        }
        Ok(Self {
            format_version,
            reservation: BlobUploadReservation {
                request,
                control_policy,
                content_epoch,
                request_digest,
                upload_id,
                pack_identity,
                staging_charge_bytes,
                conversion_overhead_bytes,
                total_capacity,
                authority: authority_capability,
            },
            checkpoint,
            consumed,
            bound_variant,
            profile5_open,
            profile5_completion,
        })
    }
}

fn validate_request(request: &BlobUploadRequest) -> Result<(), StoreError> {
    if request.ttl_ms == Some(0) {
        return Err(blob_error(BlobStoreError::InvalidPublication(
            "finite Blob TTL must be positive",
        )));
    }
    BlobMetadata::new(request.media_type.clone(), request.schema_id.clone()).map_err(|_| {
        blob_error(BlobStoreError::InvalidPublication(
            "invalid Blob upload metadata",
        ))
    })?;
    super::depot::blob_upload_capacity(request.total_len)?;
    Ok(())
}

fn request_digest_for(request: &BlobUploadRequest) -> Result<[u8; 32], StoreError> {
    let owner_key = blob_operation_owner_key(&request.owner)?;
    let mut digest = Sha256::new();
    digest.update(UPLOAD_REQUEST_DOMAIN);
    digest.update((owner_key.len() as u64).to_be_bytes());
    digest.update(&owner_key);
    digest.update((request.topic.as_str().len() as u64).to_be_bytes());
    digest.update(request.topic.as_str().as_bytes());
    digest.update((request.scope.as_str().len() as u64).to_be_bytes());
    digest.update(request.scope.as_str().as_bytes());
    digest.update([request.priority as u8]);
    match request.ttl_ms {
        None => digest.update([0]),
        Some(ttl) => {
            digest.update([1]);
            digest.update(ttl.to_be_bytes());
        }
    }
    match request.media_type.as_deref() {
        None => digest.update(u64::MAX.to_be_bytes()),
        Some(media) => {
            digest.update((media.len() as u64).to_be_bytes());
            digest.update(media.as_bytes());
        }
    }
    digest.update((request.schema_id.len() as u64).to_be_bytes());
    digest.update(&request.schema_id);
    digest.update(request.total_len.to_be_bytes());
    Ok(digest.finalize().into())
}

fn upload_id_for(
    owner: &BlobOperationOwner,
    request_digest: [u8; 32],
) -> Result<BlobPublicationStreamId, StoreError> {
    let owner_key = blob_operation_owner_key(owner)?;
    let mut digest = Sha256::new();
    digest.update(UPLOAD_ID_DOMAIN);
    digest.update((owner_key.len() as u64).to_be_bytes());
    digest.update(owner_key);
    digest.update(request_digest);
    BlobPublicationStreamId::from_bytes(digest.finalize().into()).map_err(|_| schema_error())
}

fn current_scope_epoch_write(
    write: &redb::WriteTransaction,
    scope: &Scope,
) -> Result<u64, StoreError> {
    write
        .open_table(CONTROL_SCOPE_EPOCHS)?
        .get(scope.as_str())?
        .map(|value| decode_scope_epoch_index(value.value()))
        .transpose()
        .map(|value| value.map_or(1, |(epoch, _)| epoch))
}

fn require_upload_policy_write(
    write: &redb::WriteTransaction,
    authority: NodeId,
    policy: &ControlPolicySnapshot,
    request: &BlobUploadRequest,
    expected_epoch: Option<u64>,
) -> Result<u64, StoreError> {
    require_control_policy_write(write, authority, policy)?;
    if request.owner.publisher == [0; 32] {
        return Err(blob_error(BlobStoreError::InvalidPublication(
            "Blob upload publisher is invalid",
        )));
    }
    if control_principal_revoked_write(write, request.owner.publisher)? {
        return Err(blob_error(BlobStoreError::PublisherRevoked(
            request.owner.publisher,
        )));
    }
    let epoch = current_scope_epoch_write(write, &request.scope)?;
    if expected_epoch.is_some_and(|expected| expected != epoch) {
        return Err(blob_error(BlobStoreError::KeyEpochStale {
            current: epoch,
            received: expected_epoch.expect("checked"),
        }));
    }
    Ok(epoch)
}

fn profile5_reservation_from_open(
    policy: &ControlPolicySnapshot,
    request: &BlobUploadRequest,
    initial_custody: Option<aster_mesh::CustodySample>,
    open: &BlobStreamOpen,
) -> Result<BlobReservation, StoreError> {
    if open.publisher_counter() == 0 {
        return Err(schema_error());
    }
    Ok(BlobReservation {
        control_policy: *policy,
        publisher: request.owner.publisher,
        topic: request.topic.clone(),
        scope: request.scope.clone(),
        ttl_ms: request.ttl_ms,
        local_initial_sample: initial_custody,
        previous_counter: open.publisher_counter() - 1,
        counter: open.publisher_counter(),
        context: open.causal_context().clone(),
        durable_counter: true,
    })
}

fn validate_profile5_open_shape(
    request: &BlobUploadRequest,
    policy: &ControlPolicySnapshot,
    content_epoch: u64,
    open: &BlobStreamOpen,
) -> Result<(), StoreError> {
    let metadata = BlobMetadata::new(request.media_type.clone(), request.schema_id.clone())
        .map_err(|_| schema_error())?;
    let expected_stream = local_blob_publication_stream_id(
        request.owner.publisher,
        request.owner.operation.as_bytes(),
    );
    let policy_revision = policy.head().map_or(1, |(revision, _)| revision);
    if open.stream_id() != expected_stream
        || open.publisher() != request.owner.publisher
        || open.operation_key() != request.owner.operation.as_bytes()
        || open.mission_id() != &policy.authority()
        || open.topic() != &request.topic
        || open.scope() != &request.scope
        || open.metadata() != &metadata
        || open.priority() != request.priority
        || open.ttl_ms() != request.ttl_ms
        || open.ttl_ms().is_some() != open.initial_custody().is_some()
        || open.total_len() != request.total_len
        || open.content_epoch() != content_epoch
        || open.policy_revision() != policy_revision
    {
        return Err(schema_error());
    }
    Ok(())
}

fn validate_durable_profile5_authority(
    request: &BlobUploadRequest,
    policy: &ControlPolicySnapshot,
    content_epoch: u64,
    reservation: &BlobReservation,
    durable: &DurableProfile5Open,
) -> Result<(), StoreError> {
    validate_profile5_open_shape(request, policy, content_epoch, &durable.open)?;
    if durable.authenticated.is_empty()
        || durable.pack_authenticated.is_empty()
        || durable.open.publisher_counter() != reservation.counter()
        || durable.open.causal_context() != reservation.context()
        || durable.open.initial_custody() != reservation.initial_custody()
        || durable.pack_open.total_len() != durable.open.total_len()
        || durable.pack_open.content_epoch() != durable.open.content_epoch()
        || durable.pack_open.metadata() != durable.open.metadata()
        || durable.pack_open.content_group() != durable.open.content_group()
        || (!durable.authenticated_is_publication
            && (durable.pack_open != durable.open
                || durable.pack_authenticated != durable.authenticated))
    {
        return Err(blob_error(BlobStoreError::OperationConflict));
    }
    Ok(())
}

fn reservation_for_store(store: &Store, upload: &DurableBlobUpload) -> BlobUploadReservation {
    let mut reservation = upload.reservation.clone();
    reservation.authority = Arc::clone(&store.blob_completion_authority);
    reservation
}

fn blob_upload_by_publication_id_read(
    store: &Store,
    authority: Arc<()>,
    publication_id: BlobPublicationStreamId,
) -> Result<(redb::ReadTransaction, Option<DurableBlobUpload>), StoreError> {
    let publication_key = *publication_id.as_bytes();
    let mut cache = store
        .blob_upload_publication_keys
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let read = store.database.begin_read()?;
    if let Some(keys) = cache.as_mut() {
        let Some(owner_key) = keys.get(&publication_key).cloned() else {
            return Ok((read, None));
        };
        let encoded = read
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec());
        let Some(encoded) = encoded else {
            keys.remove(&publication_key);
            return Ok((read, None));
        };
        let upload = DurableBlobUpload::decode(authority, &encoded)?;
        let owner = &upload.reservation.request.owner;
        if local_blob_publication_stream_id(owner.publisher, owner.operation.as_bytes())
            != publication_id
        {
            return Err(schema_error());
        }
        return Ok((read, Some(upload)));
    }

    #[cfg(test)]
    store
        .blob_upload_publication_scans
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut keys = std::collections::BTreeMap::new();
    let mut matched = None;
    for row in read.open_table(super::BLOB_UPLOADS)?.iter()? {
        let (owner_key, value) = row?;
        let upload = DurableBlobUpload::decode(Arc::clone(&authority), value.value())?;
        let owner = &upload.reservation.request.owner;
        let row_publication_id =
            local_blob_publication_stream_id(owner.publisher, owner.operation.as_bytes());
        if keys
            .insert(*row_publication_id.as_bytes(), owner_key.value().to_vec())
            .is_some()
        {
            return Err(schema_error());
        }
        if row_publication_id == publication_id {
            matched = Some(upload);
        }
    }
    *cache = Some(keys);
    Ok((read, matched))
}

fn cache_blob_upload_publication_key(store: &Store, owner_key: &[u8], owner: &BlobOperationOwner) {
    let publication_id =
        local_blob_publication_stream_id(owner.publisher, owner.operation.as_bytes());
    let mut cache = store
        .blob_upload_publication_keys
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(keys) = cache.as_mut() else {
        return;
    };
    if keys
        .get(publication_id.as_bytes())
        .is_some_and(|existing| existing != owner_key)
        || (keys.len() >= MAX_UPLOADS as usize && !keys.contains_key(publication_id.as_bytes()))
    {
        *cache = None;
        return;
    }
    keys.insert(*publication_id.as_bytes(), owner_key.to_vec());
}

fn validate_reservation_capability(
    store: &Store,
    reservation: &BlobUploadReservation,
) -> Result<Vec<u8>, StoreError> {
    if !Arc::ptr_eq(&reservation.authority, &store.blob_completion_authority) {
        return Err(blob_error(BlobStoreError::ReservationChanged));
    }
    blob_operation_owner_key(&reservation.request.owner)
}

pub(super) fn upload_credit_claim(
    store: &Store,
    reservation: &BlobUploadReservation,
) -> Result<BlobUploadCreditClaim, StoreError> {
    Ok(BlobUploadCreditClaim {
        owner_key: validate_reservation_capability(store, reservation)?,
        request_digest: reservation.request_digest,
    })
}

pub(super) fn upload_capacity_usage_write(
    write: &redb::WriteTransaction,
) -> Result<BlobUploadCapacity, StoreError> {
    upload_capacity_usage_table(&write.open_table(super::BLOB_UPLOADS)?)
}

pub(super) fn upload_capacity_usage_read(
    read: &redb::ReadTransaction,
) -> Result<BlobUploadCapacity, StoreError> {
    if !read
        .list_tables()?
        .any(|table| table.name() == super::BLOB_UPLOADS.name())
    {
        return Ok(BlobUploadCapacity::default());
    }
    upload_capacity_usage_table(&read.open_table(super::BLOB_UPLOADS)?)
}

pub(super) fn upload_pack_expectations_write(
    write: &redb::WriteTransaction,
) -> Result<Vec<super::pack::ExpectedBlobUploadPack>, StoreError> {
    upload_pack_expectations_table(&write.open_table(super::BLOB_UPLOADS)?)
}

pub(super) fn upload_pack_expectations_read(
    read: &redb::ReadTransaction,
) -> Result<Vec<super::pack::ExpectedBlobUploadPack>, StoreError> {
    if !read
        .list_tables()?
        .any(|table| table.name() == super::BLOB_UPLOADS.name())
    {
        return Ok(Vec::new());
    }
    upload_pack_expectations_table(&read.open_table(super::BLOB_UPLOADS)?)
}

fn upload_pack_expectations_table(
    uploads: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<Vec<super::pack::ExpectedBlobUploadPack>, StoreError> {
    uploads
        .iter()?
        .map(|row| {
            let (_, value) = row?;
            let upload = DurableBlobUpload::decode(Arc::new(()), value.value())?;
            let discard_candidate = upload
                .profile5_completion
                .as_ref()
                .is_some_and(BlobProfile5UploadCompletion::reuses_existing_pack);
            Ok(super::pack::ExpectedBlobUploadPack {
                identity: upload.reservation.pack_identity(),
                checkpoint: upload.checkpoint,
                may_be_absent: discard_candidate,
                discard_candidate,
            })
        })
        .collect()
}

pub(super) fn finish_upload_cleanups_write(
    write: &redb::WriteTransaction,
    completed: &[BlobPackIdentity],
) -> Result<(), StoreError> {
    if completed.is_empty() {
        return Ok(());
    }
    let completed = completed
        .iter()
        .map(|identity| *identity.upload_id().as_bytes())
        .collect::<std::collections::BTreeSet<_>>();
    let mut remove = Vec::new();
    {
        let uploads = write.open_table(super::BLOB_UPLOADS)?;
        for row in uploads.iter()? {
            let (key, value) = row?;
            let upload = DurableBlobUpload::decode(Arc::new(()), value.value())?;
            if completed.contains(upload.reservation.pack_identity().upload_id().as_bytes()) {
                remove.push((key.value().to_vec(), upload));
            }
        }
    }
    if remove.len() != completed.len() {
        return Err(schema_error());
    }
    let mut uploads = write.open_table(super::BLOB_UPLOADS)?;
    for (key, upload) in remove {
        remove_profile5_pack_write(write, &upload)?;
        remove_pending_pack_reference_write(write, &key, &upload)?;
        uploads.remove(key.as_slice())?;
    }
    Ok(())
}

fn remove_profile5_pack_write(
    write: &redb::WriteTransaction,
    upload: &DurableBlobUpload,
) -> Result<(), StoreError> {
    let Some(completion) = upload.profile5_completion.as_ref() else {
        return Ok(());
    };
    if completion.reuses_existing_pack() {
        return Ok(());
    }
    let open = upload.profile5_open.as_ref().ok_or_else(schema_error)?;
    let variant = super::blob_variant_id(
        completion.commitment.blob_id(),
        &open.pack_open.content_group(),
        open.pack_open.content_epoch(),
    );
    super::pack_lifecycle::remove_provisional_write(write, variant, &completion.pack)
}

fn upload_capacity_usage_table(
    uploads: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<BlobUploadCapacity, StoreError> {
    let mut usage = BlobUploadCapacity::default();
    for row in uploads.iter()? {
        let (_, value) = row?;
        usage = usage
            .checked_add(DurableBlobUpload::decode(Arc::new(()), value.value())?.remaining()?)?;
    }
    Ok(usage)
}

pub(super) fn bind_and_consume_upload_credit_write(
    write: &redb::WriteTransaction,
    store: &Store,
    claim: &BlobUploadCreditClaim,
    variant: super::BlobVariantId,
    manifest: Option<&BlobManifest>,
    consume: BlobUploadCapacity,
) -> Result<(), StoreError> {
    let encoded = write
        .open_table(super::BLOB_UPLOADS)?
        .get(claim.owner_key.as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| blob_error(BlobStoreError::ReservationChanged))?;
    let mut upload =
        DurableBlobUpload::decode(Arc::clone(&store.blob_completion_authority), &encoded)?;
    require_upload_policy_write(
        write,
        store.require_bound_mission()?,
        &upload.reservation.control_policy,
        &upload.reservation.request,
        Some(upload.reservation.content_epoch),
    )?;
    if let Some(manifest) = manifest {
        let expected_metadata = BlobMetadata::new(
            upload.reservation.request.media_type.clone(),
            upload.reservation.request.schema_id.clone(),
        )
        .map_err(|_| schema_error())?;
        if manifest.total_len() != upload.reservation.request.total_len
            || manifest.content_epoch() != upload.reservation.content_epoch
            || manifest.metadata() != &expected_metadata
        {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
    } else if upload.bound_variant.is_none() {
        return Err(blob_error(BlobStoreError::ReservationChanged));
    }
    if upload.reservation.request_digest != claim.request_digest
        || upload.bound_variant.is_some_and(|bound| bound != variant)
        || upload.remaining()?.checked_sub(consume).is_err()
    {
        return Err(blob_error(BlobStoreError::ReservationChanged));
    }
    upload.bound_variant = Some(variant);
    upload.consumed = upload.consumed.checked_add(consume)?;
    write
        .open_table(super::BLOB_UPLOADS)?
        .insert(claim.owner_key.as_slice(), upload.encode()?.as_slice())?;
    Ok(())
}

pub(super) fn bind_upload_credit_to_existing_write(
    write: &redb::WriteTransaction,
    store: &Store,
    claim: &BlobUploadCreditClaim,
    variant: super::BlobVariantId,
    manifest: &BlobManifest,
) -> Result<(), StoreError> {
    let encoded = write
        .open_table(super::BLOB_UPLOADS)?
        .get(claim.owner_key.as_slice())?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| blob_error(BlobStoreError::ReservationChanged))?;
    let mut upload =
        DurableBlobUpload::decode(Arc::clone(&store.blob_completion_authority), &encoded)?;
    require_upload_policy_write(
        write,
        store.require_bound_mission()?,
        &upload.reservation.control_policy,
        &upload.reservation.request,
        Some(upload.reservation.content_epoch),
    )?;
    let expected_metadata = BlobMetadata::new(
        upload.reservation.request.media_type.clone(),
        upload.reservation.request.schema_id.clone(),
    )
    .map_err(|_| schema_error())?;
    if upload.reservation.request_digest != claim.request_digest
        || upload.bound_variant.is_some_and(|bound| bound != variant)
        || manifest.total_len() != upload.reservation.request.total_len
        || manifest.content_epoch() != upload.reservation.content_epoch
        || manifest.metadata() != &expected_metadata
    {
        return Err(blob_error(BlobStoreError::ReservationChanged));
    }
    let reconstructed = super::depot::reconstruct_upload_capacity_write(
        write,
        variant,
        upload.reservation.request.total_len,
        upload.reservation.content_epoch,
        upload.reservation.request.media_type.as_deref(),
        &upload.reservation.request.schema_id,
    )?;
    let additional = reconstructed.checked_sub(upload.consumed)?;
    upload.remaining()?.checked_sub(additional)?;
    upload.bound_variant = Some(variant);
    upload.consumed = reconstructed;
    write
        .open_table(super::BLOB_UPLOADS)?
        .insert(claim.owner_key.as_slice(), upload.encode()?.as_slice())?;
    Ok(())
}

pub(super) fn bind_profile5_promotion_write(
    write: &redb::WriteTransaction,
    store: &Store,
    owner_key: &[u8],
    variant: super::BlobVariantId,
    owner_binding: [u8; 32],
) -> Result<(), StoreError> {
    let encoded = write
        .open_table(super::BLOB_UPLOADS)?
        .get(owner_key)?
        .map(|value| value.value().to_vec())
        .ok_or_else(|| blob_error(BlobStoreError::ReservationChanged))?;
    let mut upload =
        DurableBlobUpload::decode(Arc::clone(&store.blob_completion_authority), &encoded)?;
    let profile5 = upload.profile5_open.as_ref().ok_or_else(schema_error)?;
    let completion = upload
        .profile5_completion
        .as_ref()
        .ok_or_else(schema_error)?;
    let expected_variant = super::blob_variant_id(
        completion.commitment.blob_id(),
        &profile5.pack_open.content_group(),
        profile5.pack_open.content_epoch(),
    );
    if variant != expected_variant
        || upload.bound_variant.is_some_and(|bound| bound != variant)
        || upload.consumed != BlobUploadCapacity::default()
    {
        return Err(blob_error(BlobStoreError::ReservationChanged));
    }
    let pack = super::pack_lifecycle::load_write(
        write,
        variant,
        Arc::clone(&store.blob_completion_authority),
    )?
    .ok_or_else(schema_error)?;
    if pack.owner_binding() != &owner_binding
        || pack.completion() != &completion.pack
        || (!completion.reuses_existing_pack() && pack.open() != &profile5.pack_open)
    {
        return Err(blob_error(BlobStoreError::CompletionMismatch));
    }
    super::lifecycle::ensure_lineage_fence(
        write,
        store.blob_lifecycle_limits,
        variant,
        *pack.physical_lineage(),
        owner_binding,
    )?;
    let capacity = super::pack_lifecycle::promote_write(
        write,
        variant,
        &completion.pack,
        Arc::clone(&store.blob_completion_authority),
    )?;
    if capacity != upload.reservation.total_capacity {
        return Err(schema_error());
    }
    upload.bound_variant = Some(variant);
    upload.consumed = capacity;
    write
        .open_table(super::BLOB_UPLOADS)?
        .insert(owner_key, upload.encode()?.as_slice())?;
    Ok(())
}

pub(super) fn finish_profile5_promotion_write(
    write: &redb::WriteTransaction,
    owner_key: &[u8],
) -> Result<(), StoreError> {
    let encoded = write
        .open_table(super::BLOB_UPLOADS)?
        .get(owner_key)?
        .map(|value| value.value().to_vec())
        .ok_or_else(schema_error)?;
    let upload = DurableBlobUpload::decode(Arc::new(()), &encoded)?;
    if upload.profile5_completion.is_none()
        || upload.bound_variant.is_none()
        || upload.consumed != upload.reservation.total_capacity
    {
        return Err(schema_error());
    }
    remove_pending_pack_reference_write(write, owner_key, &upload)?;
    write.open_table(super::BLOB_UPLOADS)?.remove(owner_key)?;
    Ok(())
}

pub(super) fn audit_blob_uploads_write(write: &redb::WriteTransaction) -> Result<(), StoreError> {
    let uploads = write.open_table(super::BLOB_UPLOADS)?;
    if uploads.len()? > MAX_UPLOADS {
        return Err(schema_error());
    }
    for row in uploads.iter()? {
        let (key, value) = row?;
        let upload = DurableBlobUpload::decode(Arc::new(()), value.value())?;
        if key.value() != blob_operation_owner_key(&upload.reservation.request.owner)? {
            return Err(schema_error());
        }
        let reconstructed = match upload.bound_variant {
            Some(variant) => {
                match super::pack_lifecycle::reconstruct_capacity_write(write, variant)? {
                    Some(capacity) => capacity,
                    None => super::depot::reconstruct_upload_capacity_write(
                        write,
                        variant,
                        upload.reservation.request.total_len,
                        upload.reservation.content_epoch,
                        upload.reservation.request.media_type.as_deref(),
                        &upload.reservation.request.schema_id,
                    )?,
                }
            }
            None => BlobUploadCapacity::default(),
        };
        if upload.consumed != reconstructed {
            return Err(schema_error());
        }
        if let Some(profile5) = upload.profile5_open.as_ref() {
            let high_water = write
                .open_table(PUBLISHER_HIGH_WATER)?
                .get(upload.reservation.request.owner.publisher.as_slice())?
                .map_or(0, |value| value.value());
            if high_water < profile5.open.publisher_counter() {
                return Err(schema_error());
            }
            if let Some(completion) = upload.profile5_completion.as_ref() {
                let variant = super::blob_variant_id(
                    completion.commitment.blob_id(),
                    &profile5.pack_open.content_group(),
                    profile5.pack_open.content_epoch(),
                );
                let pack = super::pack_lifecycle::load_write(write, variant, Arc::new(()))?
                    .ok_or_else(schema_error)?;
                if (completion.reuses_existing_pack() && !pack.lifecycle_owned())
                    || pack.completion() != &completion.pack
                    || pack.commitment().blob_id() != completion.commitment.blob_id()
                    || pack.open().content_group() != profile5.pack_open.content_group()
                    || pack.open().content_epoch() != profile5.pack_open.content_epoch()
                    || pack.open().total_len() != profile5.pack_open.total_len()
                    || pack.open().metadata() != profile5.pack_open.metadata()
                    || (!completion.reuses_existing_pack()
                        && (pack.open() != &profile5.pack_open
                            || pack.authenticated_open() != profile5.pack_authenticated
                            || pack.commitment() != &completion.commitment
                            || pack.authenticated_commitment()
                                != completion.authenticated_commitment))
                {
                    return Err(schema_error());
                }
            }
        }
        if let Some(operation) = write.open_table(BLOB_OPERATIONS)?.get(key.value())? {
            let operation = decode_blob_operation_record(operation.value())?;
            let publication = write
                .open_table(BLOB_PUBLICATIONS)?
                .get(operation.transfer_id.as_bytes().as_slice())?
                .map(|value| decode_blob_metadata(value.value()))
                .transpose()?
                .ok_or_else(schema_error)?;
            if upload.bound_variant != Some(publication.variant_id) {
                return Err(schema_error());
            }
        }
    }
    let expected = expected_pending_pack_references(&uploads)?;
    let present = write
        .list_tables()?
        .any(|table| table.name() == BLOB_UPLOAD_PACK_REFERENCES.name());
    let mut references = write.open_table(BLOB_UPLOAD_PACK_REFERENCES)?;
    if present {
        audit_pending_pack_references(&references, expected)?;
    } else {
        for key in expected {
            references.insert(key.as_slice(), &[][..])?;
        }
    }
    Ok(())
}

pub(super) fn audit_blob_uploads_read(read: &redb::ReadTransaction) -> Result<(), StoreError> {
    let uploads = read.open_table(super::BLOB_UPLOADS)?;
    if uploads.len()? > MAX_UPLOADS {
        return Err(schema_error());
    }
    for row in uploads.iter()? {
        let (key, value) = row?;
        let upload = DurableBlobUpload::decode(Arc::new(()), value.value())?;
        if key.value() != blob_operation_owner_key(&upload.reservation.request.owner)? {
            return Err(schema_error());
        }
        let reconstructed = match upload.bound_variant {
            Some(variant) => match super::pack_lifecycle::reconstruct_capacity_read(read, variant)?
            {
                Some(capacity) => capacity,
                None => super::depot::reconstruct_upload_capacity_read(
                    read,
                    variant,
                    upload.reservation.request.total_len,
                    upload.reservation.content_epoch,
                    upload.reservation.request.media_type.as_deref(),
                    &upload.reservation.request.schema_id,
                )?,
            },
            None => BlobUploadCapacity::default(),
        };
        if upload.consumed != reconstructed {
            return Err(schema_error());
        }
        if let Some(profile5) = upload.profile5_open.as_ref() {
            let high_water = read
                .open_table(PUBLISHER_HIGH_WATER)?
                .get(upload.reservation.request.owner.publisher.as_slice())?
                .map_or(0, |value| value.value());
            if high_water < profile5.open.publisher_counter() {
                return Err(schema_error());
            }
            if let Some(completion) = upload.profile5_completion.as_ref() {
                let variant = super::blob_variant_id(
                    completion.commitment.blob_id(),
                    &profile5.pack_open.content_group(),
                    profile5.pack_open.content_epoch(),
                );
                let pack = super::pack_lifecycle::load_read(read, variant, Arc::new(()))?
                    .ok_or_else(schema_error)?;
                if (completion.reuses_existing_pack() && !pack.lifecycle_owned())
                    || pack.completion() != &completion.pack
                    || pack.commitment().blob_id() != completion.commitment.blob_id()
                    || pack.open().content_group() != profile5.pack_open.content_group()
                    || pack.open().content_epoch() != profile5.pack_open.content_epoch()
                    || pack.open().total_len() != profile5.pack_open.total_len()
                    || pack.open().metadata() != profile5.pack_open.metadata()
                    || (!completion.reuses_existing_pack()
                        && (pack.open() != &profile5.pack_open
                            || pack.authenticated_open() != profile5.pack_authenticated
                            || pack.commitment() != &completion.commitment
                            || pack.authenticated_commitment()
                                != completion.authenticated_commitment))
                {
                    return Err(schema_error());
                }
            }
        }
        if let Some(operation) = read.open_table(BLOB_OPERATIONS)?.get(key.value())? {
            let operation = decode_blob_operation_record(operation.value())?;
            let publication = read
                .open_table(BLOB_PUBLICATIONS)?
                .get(operation.transfer_id.as_bytes().as_slice())?
                .map(|value| decode_blob_metadata(value.value()))
                .transpose()?
                .ok_or_else(schema_error)?;
            if upload.bound_variant != Some(publication.variant_id) {
                return Err(schema_error());
            }
        }
    }
    if read
        .list_tables()?
        .any(|table| table.name() == BLOB_UPLOAD_PACK_REFERENCES.name())
    {
        audit_pending_pack_references(
            &read.open_table(BLOB_UPLOAD_PACK_REFERENCES)?,
            expected_pending_pack_references(&uploads)?,
        )?;
    }
    Ok(())
}

pub(super) fn extend_profile5_reserved_publisher_high_write(
    write: &redb::WriteTransaction,
    expected: &mut std::collections::BTreeMap<Vec<u8>, u64>,
) -> Result<(), StoreError> {
    extend_profile5_reserved_publisher_high(&write.open_table(super::BLOB_UPLOADS)?, expected)
}

pub(super) fn extend_profile5_reserved_publisher_high_read(
    read: &redb::ReadTransaction,
    expected: &mut std::collections::BTreeMap<Vec<u8>, u64>,
) -> Result<(), StoreError> {
    extend_profile5_reserved_publisher_high(&read.open_table(super::BLOB_UPLOADS)?, expected)
}

fn extend_profile5_reserved_publisher_high(
    uploads: &impl ReadableTable<&'static [u8], &'static [u8]>,
    expected: &mut std::collections::BTreeMap<Vec<u8>, u64>,
) -> Result<(), StoreError> {
    for row in uploads.iter()? {
        let (_, value) = row?;
        let upload = DurableBlobUpload::decode(Arc::new(()), value.value())?;
        if let Some(profile5) = upload.profile5_open {
            expected
                .entry(upload.reservation.request.owner.publisher.to_vec())
                .and_modify(|current| *current = (*current).max(profile5.open.publisher_counter()))
                .or_insert(profile5.open.publisher_counter());
        }
    }
    Ok(())
}

fn received_profile5_lifetime_write(
    write: &redb::WriteTransaction,
    publication: &VerifiedBlobStreamPublication,
    source: &[u8],
    admission: super::VerifiedFiniteBlobAdmission,
) -> Result<super::BlobLifetime, StoreError> {
    let open = publication.publication().open();
    if admission.source_transfer_id
        != *BlobTransferId::new(Sha256::digest(source).into()).as_bytes()
        || admission.source_len
            != u64::try_from(source.len()).map_err(|_| StoreError::PayloadByteAccountingOverflow)?
        || admission.publication_id.as_slice()
            != Sha256::digest(publication.authenticated_bytes()).as_slice()
        || admission.blob_id != publication.publication().blob_id()
        || admission.priority != open.priority()
        || open.ttl_ms() != Some(admission.ttl_ms)
    {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    let origin_age_ms = match (
        open.initial_custody(),
        publication.publication().final_custody(),
    ) {
        (Some(initial), Some(final_sample))
            if initial.clock_id == final_sample.clock_id
                && final_sample.tick_ms >= initial.tick_ms =>
        {
            final_sample.tick_ms - initial.tick_ms
        }
        _ => return Err(blob_error(BlobStoreError::PendingSourceConflict)),
    };
    if admission.forwarding_age_ms < origin_age_ms {
        return Err(blob_error(BlobStoreError::PendingSourceConflict));
    }
    if admission.forwarding_age_ms >= admission.ttl_ms {
        return Err(blob_error(BlobStoreError::ExpiredOrRetired));
    }
    let continuity = super::custody::observe_continuity_write(write, admission.receiver_sample)?;
    let forwarding_age_ms = admission.forwarding_age_at(continuity.sample())?;
    if forwarding_age_ms >= admission.ttl_ms {
        return Err(blob_error(BlobStoreError::ExpiredOrRetired));
    }
    Ok(super::BlobLifetime::Finite {
        ttl_ms: admission.ttl_ms,
        age: super::custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: forwarding_age_ms,
            checkpoint: Some(continuity.sample()),
            continuity_generation: continuity.generation(),
            continuity_lost: false,
        },
        provenance: admission.provenance,
    })
}

impl Store {
    pub fn reserve_blob_upload_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobUploadRequest,
    ) -> Result<(BlobUploadReservation, BlobUploadCheckpoint), StoreError> {
        let (reservation, checkpoint, profile5_open) =
            self.reserve_blob_upload_with_policy_impl(policy, request, None)?;
        debug_assert!(profile5_open.is_none());
        Ok((reservation, checkpoint))
    }

    /// Reserves the exact authenticated Profile-5 open and its publisher dot
    /// together with the provisional pack. The dot is exclusive immediately,
    /// but remains absent from accepted-dot/frontier/publication indexes until
    /// final atomic promotion.
    pub fn reserve_profile5_upload_with_policy<F>(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobUploadRequest,
        initial_custody: Option<aster_mesh::CustodySample>,
        build: F,
    ) -> Result<
        (
            BlobUploadReservation,
            BlobUploadCheckpoint,
            VerifiedBlobStreamOpen,
        ),
        StoreError,
    >
    where
        F: FnOnce(
            &BlobReservation,
            Option<&[u8]>,
        ) -> Result<(VerifiedBlobStreamOpen, Vec<u8>), StoreError>,
    {
        if request.ttl_ms.is_some() != initial_custody.is_some() {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "Profile-5 finite upload requires one initial custody sample",
            )));
        }
        let mut build = Some(build);
        let mut returned = None;
        let mut adapter = |reservation: &BlobReservation,
                           existing: Option<&DurableProfile5Open>| {
            let (verified, authenticated) = build
                .take()
                .expect("Profile-5 open builder is called exactly once")(
                reservation,
                existing.map(|durable| durable.authenticated.as_slice()),
            )?;
            if existing.is_some_and(|durable| durable.authenticated_is_publication) {
                return Err(blob_error(BlobStoreError::OperationConflict));
            }
            returned = Some(verified.clone());
            Ok(DurableProfile5Open {
                open: verified.open().clone(),
                authenticated: authenticated.clone(),
                pack_open: verified.open().clone(),
                pack_authenticated: authenticated,
                authenticated_is_publication: false,
                expiry_authority: existing.map_or(
                    Profile5UploadExpiryAuthority::Local {
                        continuity_generation: 0,
                    },
                    |durable| durable.expiry_authority,
                ),
            })
        };
        let (reservation, checkpoint, durable) = self.reserve_blob_upload_with_policy_impl(
            policy,
            request,
            Some((initial_custody, None, &mut adapter)),
        )?;
        debug_assert!(durable.is_some());
        Ok((
            reservation,
            checkpoint,
            returned.expect("Profile-5 reservation returns an authenticated open"),
        ))
    }

    /// Reserves a receiver-side pack for an already authenticated remote
    /// Profile-5 open. The exact publisher dot/open bytes become durable and
    /// retryable before DATA admission; no local identity is minted.
    pub fn reserve_received_profile5_upload_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        publication: &VerifiedBlobStreamPublication,
        physical_open: &VerifiedBlobStreamOpen,
    ) -> Result<
        (
            BlobUploadReservation,
            BlobUploadCheckpoint,
            VerifiedBlobStreamOpen,
        ),
        StoreError,
    > {
        let open = publication.publication().open();
        let request = BlobUploadRequest {
            owner: super::BlobOperationOwner::new(
                open.publisher(),
                super::BlobOperationKey::new(open.operation_key().to_vec())?,
            ),
            topic: open.topic().clone(),
            scope: open.scope().clone(),
            priority: open.priority(),
            ttl_ms: open.ttl_ms(),
            media_type: open.metadata().media_type().map(str::to_owned),
            schema_id: open.metadata().schema_id().to_vec(),
            total_len: open.total_len(),
        };
        let durable = DurableProfile5Open {
            open: open.clone(),
            authenticated: publication.authenticated_bytes().to_vec(),
            pack_open: physical_open.open().clone(),
            pack_authenticated: physical_open.authenticated_bytes().to_vec(),
            authenticated_is_publication: true,
            expiry_authority: Profile5UploadExpiryAuthority::Received { anchor: None },
        };
        let authenticated_reservation =
            profile5_reservation_from_open(policy, &request, open.initial_custody(), open)?;
        let mut adapter = |reservation: &BlobReservation,
                           existing: Option<&DurableProfile5Open>| {
            if reservation.counter() != open.publisher_counter()
                || reservation.context() != open.causal_context()
                || reservation.initial_custody() != open.initial_custody()
                || existing.is_some_and(|existing| !existing.has_same_authority(&durable))
            {
                return Err(blob_error(BlobStoreError::OperationConflict));
            }
            Ok(existing.cloned().unwrap_or_else(|| durable.clone()))
        };
        let (reservation, checkpoint, restored) = self.reserve_blob_upload_with_policy_impl(
            policy,
            &request,
            Some((
                open.initial_custody(),
                Some(authenticated_reservation),
                &mut adapter,
            )),
        )?;
        let restored = restored.expect("received Profile-5 reservation returns durable authority");
        if !restored.has_same_authority(&durable)
            || !matches!(
                restored.expiry_authority,
                Profile5UploadExpiryAuthority::Received { .. }
            )
        {
            return Err(blob_error(BlobStoreError::OperationConflict));
        }
        Ok((reservation, checkpoint, physical_open.clone()))
    }

    fn reserve_blob_upload_with_policy_impl(
        &self,
        policy: &ControlPolicySnapshot,
        request: &BlobUploadRequest,
        mut profile5: Option<Profile5Reservation<'_>>,
    ) -> Result<
        (
            BlobUploadReservation,
            BlobUploadCheckpoint,
            Option<DurableProfile5Open>,
        ),
        StoreError,
    > {
        self.require_live()?;
        validate_request(request)?;
        let authority = self.require_bound_mission()?;
        if request.owner.publisher == [0; 32] {
            return Err(blob_error(BlobStoreError::InvalidPublication(
                "Blob upload publisher is invalid",
            )));
        }
        let owner_key = blob_operation_owner_key(&request.owner)?;
        let request_digest = request_digest_for(request)?;
        let (total_capacity, staging_charge_bytes, conversion_overhead_bytes) =
            if profile5.is_some() {
                let capacity = profile5_upload_capacity(request.total_len)?;
                (capacity, capacity.bytes, 0)
            } else {
                (
                    super::depot::blob_upload_capacity(request.total_len)?,
                    super::depot::blob_upload_staging_charge(request.total_len)?,
                    super::depot::blob_upload_conversion_overhead(request.total_len)?,
                )
            };
        let pack_root = PinnedBlobPackRoot::open(self)?;
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        synchronize_blob_policy_generation_write(&write)?;
        let content_epoch = require_upload_policy_write(&write, authority, policy, request, None)?;
        let existing_encoded = {
            let uploads = write.open_table(super::BLOB_UPLOADS)?;
            uploads
                .get(owner_key.as_slice())?
                .map(|value| value.value().to_vec())
        };
        if let Some(encoded) = existing_encoded {
            let mut existing =
                DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), &encoded)?;
            require_upload_not_cleaning(&pack_root, &existing.reservation.pack_identity())?;
            if existing.reservation.request != *request
                || existing.reservation.request_digest != request_digest
            {
                return Err(blob_error(BlobStoreError::OperationConflict));
            }
            if existing.reservation.control_policy != *policy {
                return Err(blob_error(BlobStoreError::ReservationChanged));
            }
            if existing.format_version == LEGACY_UPLOAD_VERSION {
                let upgraded_capacity = super::depot::blob_upload_capacity(request.total_len)?;
                let upgraded_staging = super::depot::blob_upload_staging_charge(request.total_len)?;
                let additional = upgraded_capacity
                    .bytes
                    .checked_sub(existing.reservation.total_capacity.bytes)
                    .ok_or_else(schema_error)?;
                let current = super::depot::depot_admission_usage_write(&write)?;
                if current
                    .reserved_bytes
                    .checked_add(additional)
                    .ok_or(StoreError::PayloadByteAccountingOverflow)?
                    > self.blob_depot_limits.max_bytes()
                {
                    return Err(blob_error(BlobStoreError::DepotByteLimitExceeded {
                        current: current.reserved_bytes,
                        incoming: additional,
                        limit: self.blob_depot_limits.max_bytes(),
                    }));
                }
                existing.format_version = UPLOAD_VERSION;
                existing.reservation.staging_charge_bytes = upgraded_staging;
                existing.reservation.total_capacity = upgraded_capacity;
                write
                    .open_table(super::BLOB_UPLOADS)?
                    .insert(owner_key.as_slice(), existing.encode()?.as_slice())?;
                write.commit()?;
            }
            let verified = if let Some((_, _, build)) = profile5.as_mut() {
                if existing.format_version != PROFILE5_UPLOAD_VERSION {
                    return Err(blob_error(BlobStoreError::OperationConflict));
                }
                let durable = existing.profile5_open.as_ref().ok_or_else(schema_error)?;
                // A retry observes a later clock sample, but the reservation
                // must retain the initial sample authenticated by its OPEN.
                // Promotion separately checks current custody and expiry.
                let semantic = profile5_reservation_from_open(
                    policy,
                    request,
                    durable.open.initial_custody(),
                    &durable.open,
                )?;
                let restored = build(&semantic, Some(durable))?;
                validate_durable_profile5_authority(
                    request,
                    policy,
                    content_epoch,
                    &semantic,
                    &restored,
                )?;
                if &restored != durable {
                    return Err(blob_error(BlobStoreError::OperationConflict));
                }
                Some(restored)
            } else {
                None
            };
            return Ok((
                reservation_for_store(self, &existing),
                existing.projection()?,
                verified,
            ));
        }
        if write
            .open_table(BLOB_OPERATIONS)?
            .get(owner_key.as_slice())?
            .is_some()
        {
            return Err(blob_error(BlobStoreError::OperationConflict));
        }
        super::lifecycle::require_publication_reservation_capacity(
            &write,
            self.blob_lifecycle_limits,
        )?;
        let current = super::depot::depot_admission_usage_write(&write)?;
        let rows = write.open_table(super::BLOB_UPLOADS)?.len()?;
        if rows >= MAX_UPLOADS {
            return Err(blob_error(BlobStoreError::DepotVariantLimitExceeded {
                current: rows,
                limit: MAX_UPLOADS,
            }));
        }
        if current
            .reserved_bytes
            .checked_add(total_capacity.bytes)
            .ok_or(StoreError::PayloadByteAccountingOverflow)?
            > self.blob_depot_limits.max_bytes()
        {
            return Err(blob_error(BlobStoreError::DepotByteLimitExceeded {
                current: current.reserved_bytes,
                incoming: total_capacity.bytes,
                limit: self.blob_depot_limits.max_bytes(),
            }));
        }
        if current
            .chunks
            .checked_add(total_capacity.chunks)
            .ok_or(StoreError::ItemCountAccountingOverflow)?
            > self.blob_depot_limits.max_chunks()
        {
            return Err(blob_error(BlobStoreError::DepotChunkLimitExceeded {
                current: current.chunks,
                limit: self.blob_depot_limits.max_chunks(),
            }));
        }
        if current
            .variants
            .checked_add(total_capacity.variants)
            .ok_or(StoreError::ItemCountAccountingOverflow)?
            > self.blob_depot_limits.max_variants()
        {
            return Err(blob_error(BlobStoreError::DepotVariantLimitExceeded {
                current: current.variants,
                limit: self.blob_depot_limits.max_variants(),
            }));
        }
        let upload_id = upload_id_for(&request.owner, request_digest)?;
        let mut reservation = BlobUploadReservation {
            request: request.clone(),
            control_policy: *policy,
            content_epoch,
            request_digest,
            upload_id,
            pack_identity: BlobPackIdentity::new(upload_id, request_digest, request.total_len),
            staging_charge_bytes,
            conversion_overhead_bytes,
            total_capacity,
            authority: Arc::clone(&self.blob_completion_authority),
        };
        let (format_version, profile5_open, verified) =
            if let Some((initial_custody, authenticated_reservation, build)) = profile5.as_mut() {
                let local_continuity = if authenticated_reservation.is_none() {
                    (*initial_custody)
                        .map(|sample| crate::custody::observe_continuity_write(&write, sample))
                        .transpose()?
                } else {
                    None
                };
                let mut semantic = if let Some(authenticated) = authenticated_reservation.as_ref() {
                    authenticated.clone()
                } else {
                    self.reserve_blob_with_lifetime_and_sample_write(
                        &write,
                        policy,
                        BlobReservationInputs {
                            publisher: request.owner.publisher,
                            topic: &request.topic,
                            scope: &request.scope,
                            ttl_ms: request.ttl_ms,
                            local_initial_sample: *initial_custody,
                        },
                    )?
                };
                semantic.durable_counter = true;
                let publisher_high = write
                    .open_table(PUBLISHER_HIGH_WATER)?
                    .get(request.owner.publisher.as_slice())?
                    .map_or(0, |value| value.value())
                    .max(semantic.counter());
                write
                    .open_table(PUBLISHER_HIGH_WATER)?
                    .insert(request.owner.publisher.as_slice(), publisher_high)?;
                let mut durable = build(&semantic, None)?;
                durable.expiry_authority = if authenticated_reservation.is_some() {
                    Profile5UploadExpiryAuthority::Received { anchor: None }
                } else {
                    let continuity_generation = match (*initial_custody, local_continuity) {
                        (None, None) => 0,
                        (Some(initial), Some(continuity))
                            if continuity.sample().clock_id == initial.clock_id
                                && continuity.sample().tick_ms >= initial.tick_ms =>
                        {
                            continuity.generation()
                        }
                        _ => return Err(schema_error()),
                    };
                    Profile5UploadExpiryAuthority::Local {
                        continuity_generation,
                    }
                };
                validate_durable_profile5_authority(
                    request,
                    policy,
                    content_epoch,
                    &semantic,
                    &durable,
                )?;
                reservation.pack_identity = BlobPackIdentity::new(
                    durable.pack_open.stream_id(),
                    durable.pack_open.digest(),
                    request.total_len,
                );
                (
                    PROFILE5_UPLOAD_VERSION,
                    Some(durable.clone()),
                    Some(durable),
                )
            } else {
                (UPLOAD_VERSION, None, None)
            };
        let upload = DurableBlobUpload {
            format_version,
            reservation: reservation.clone(),
            checkpoint: None,
            consumed: BlobUploadCapacity::default(),
            bound_variant: None,
            profile5_open,
            profile5_completion: None,
        };
        // Physical directories may already be gone after interrupted cleanup
        // or completed content reuse. The durable upload still owns its stream
        // ID until its row is removed; another semantic owner must not reuse it.
        if super::pack_lifecycle::owns_physical_id_write(&write, reservation.pack_identity)? {
            return Err(blob_error(BlobStoreError::OperationConflict));
        }
        for row in write.open_table(super::BLOB_UPLOADS)?.iter()? {
            let (_, value) = row?;
            let existing = DurableBlobUpload::decode(Arc::new(()), value.value())?;
            if existing.reservation.pack_identity.upload_id()
                == reservation.pack_identity.upload_id()
            {
                return Err(blob_error(BlobStoreError::OperationConflict));
            }
        }
        // A previous crash may have committed removal of this deterministic
        // upload while leaving only its physical cleanup tombstone.  The row
        // absence checked above makes removing that tombstone safe before the
        // same immutable request creates a new pack.
        super::pack::finish_upload_pack_cleanup(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)?;
        super::pack::stage_upload_pack_reservation(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)?;
        #[cfg(test)]
        maybe_inject_test_fault(self, UploadFaultPoint::ReservationIntentSynced)?;
        drop(
            super::pack::BlobPackWriter::create_upload_pinned(
                &pack_root,
                &reservation.pack_identity(),
            )
            .map_err(upload_pack_store_error)?,
        );
        #[cfg(test)]
        maybe_inject_test_fault(self, UploadFaultPoint::ReservationPackSynced)?;
        write
            .open_table(super::BLOB_UPLOADS)?
            .insert(owner_key.as_slice(), upload.encode()?.as_slice())?;
        write.commit()?;
        cache_blob_upload_publication_key(self, &owner_key, &request.owner);
        super::pack::finish_upload_pack_reservation(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)?;
        Ok((reservation, upload.projection()?, verified))
    }

    /// Acquires exclusive physical ownership only while the supplied durable
    /// projection is still current. The write transaction serializes validation
    /// with checkpoint publication; the pack lock then excludes other writers.
    /// A delayed retry must refresh its reservation instead of truncating bytes
    /// already acknowledged by a previous attempt.
    pub fn open_blob_upload_writer(
        &self,
        reservation: &BlobUploadReservation,
        expected: &BlobUploadCheckpoint,
    ) -> Result<super::pack::BlobPackWriter, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let owner_key = validate_reservation_capability(self, reservation)?;
        let root = PinnedBlobPackRoot::open(self)?;
        let _depot_guard = self
            .blob_depot_lock
            .read()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        let write = self.database.begin_write()?;
        enforce_live_write(&write)?;
        require_upload_not_cleaning(&root, &reservation.pack_identity())?;
        let encoded = write
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| blob_error(BlobStoreError::ReservationChanged))?;
        let upload =
            DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), &encoded)?;
        if reservation_for_store(self, &upload) != *reservation
            || upload.projection()? != *expected
            || upload.profile5_completion.is_some()
        {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        super::pack::BlobPackWriter::open_projected_upload_pinned(
            &root,
            &reservation.pack_identity(),
            upload.checkpoint.as_ref(),
        )
        .map_err(upload_pack_store_error)
    }

    pub fn checkpoint_blob_upload(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &BlobUploadReservation,
        expected: BlobUploadCheckpoint,
        durable: BlobPackCheckpoint,
    ) -> Result<BlobUploadCheckpoint, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let owner_key = validate_reservation_capability(self, reservation)?;
        let root = PinnedBlobPackRoot::open(self)?;
        let _depot_guard = self
            .blob_depot_lock
            .read()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        synchronize_blob_policy_generation_write(&write)?;
        if reservation.control_policy != *policy {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        require_upload_policy_write(
            &write,
            authority,
            policy,
            &reservation.request,
            Some(reservation.content_epoch),
        )?;
        require_upload_not_cleaning(&root, &reservation.pack_identity())?;
        let encoded = write
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| blob_error(BlobStoreError::ReservationChanged))?;
        let mut upload =
            DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), &encoded)?;
        if reservation_for_store(self, &upload) != *reservation
            || upload.projection()? != expected
            || durable.upload_id() != reservation.pack_identity.upload_id()
            || durable.request_digest() != reservation.pack_identity.request_digest()
            || durable.total_len() != reservation.pack_identity.total_len()
            || !durable.is_bound_to(&self.blob_completion_authority)
        {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        match BlobPackReader::open_projected_upload_pinned(
            &root,
            &reservation.pack_identity(),
            &durable,
        ) {
            Ok(reader) => drop(reader),
            Err(BlobPackError::Invalid(_)) => {
                return Err(blob_error(BlobStoreError::ReservationChanged));
            }
            Err(error) => return Err(upload_pack_store_error(error)),
        }
        if let Some(current) = upload.checkpoint.as_ref() {
            if current == &durable {
                return upload.projection();
            }
            if durable.generation()
                != current
                    .generation()
                    .checked_add(1)
                    .ok_or_else(schema_error)?
                || durable.next_index() < current.next_index()
                || durable.plaintext_offset() < current.plaintext_offset()
                || durable.pack_len() < current.pack_len()
            {
                return Err(blob_error(BlobStoreError::ReservationChanged));
            }
        }
        upload.checkpoint = Some(durable);
        let projection = upload.projection()?;
        write
            .open_table(super::BLOB_UPLOADS)?
            .insert(owner_key.as_slice(), upload.encode()?.as_slice())?;
        #[cfg(test)]
        maybe_inject_test_fault(self, UploadFaultPoint::CheckpointBeforeCommit)?;
        write.commit()?;
        Ok(projection)
    }

    /// Installs the authenticated final commitment for the exact completed
    /// Profile-5 upload pack. The pack remains provisional and invisible; a
    /// later lifecycle transaction promotes this same physical representation.
    pub fn complete_profile5_upload_pack(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &BlobUploadReservation,
        expected: BlobUploadCheckpoint,
        completion: BlobPackCompletion,
        commitment: &VerifiedBlobStreamFinalCommitment,
        lineage: BlobStreamLineage,
    ) -> Result<BlobUploadCheckpoint, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let owner_key = validate_reservation_capability(self, reservation)?;
        if !completion.is_bound_to(&self.blob_completion_authority) {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let pack_root = PinnedBlobPackRoot::open(self)?;
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        synchronize_blob_policy_generation_write(&write)?;
        if reservation.control_policy != *policy {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        require_upload_policy_write(
            &write,
            authority,
            policy,
            &reservation.request,
            Some(reservation.content_epoch),
        )?;
        let encoded = write
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| blob_error(BlobStoreError::ReservationChanged))?;
        require_upload_not_cleaning(&pack_root, &reservation.pack_identity())?;
        let mut upload =
            DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), &encoded)?;
        if reservation_for_store(self, &upload) != *reservation {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        drop(
            BlobPackReader::open_completed_upload_pinned(&pack_root, &completion)
                .map_err(upload_pack_store_error)?,
        );
        let profile5 = upload.profile5_open.as_ref().ok_or_else(schema_error)?;
        let final_commitment = commitment.commitment();
        let durable = upload
            .checkpoint
            .as_ref()
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        let mut candidate = BlobProfile5UploadCompletion {
            candidate_pack: completion.clone(),
            pack: completion,
            commitment: final_commitment.clone(),
            authenticated_commitment: commitment.authenticated_bytes().to_vec(),
        };
        if upload.projection()? != expected
            || candidate.authenticated_commitment.is_empty()
            || candidate.candidate_pack.identity() != reservation.pack_identity
            || candidate.candidate_pack.checkpoint() != durable
            || final_commitment.open_digest() != &profile5.pack_open.digest()
            || final_commitment.stream_id() != profile5.pack_open.stream_id()
            || final_commitment.total_len() != profile5.pack_open.total_len()
            || final_commitment.content_epoch() != profile5.pack_open.content_epoch()
            || final_commitment.ttl_ms() != profile5.pack_open.ttl_ms()
            || final_commitment.segment_count() != durable.next_index()
            || durable.plaintext_offset() != profile5.pack_open.total_len()
            || final_commitment.plaintext_root() != candidate.candidate_pack.plaintext_root()
            || final_commitment.ciphertext_root() != candidate.candidate_pack.ciphertext_root()
            || final_commitment.blob_id() != candidate.candidate_pack.blob_id()
            || Sha256::digest(final_commitment.encode()).as_slice()
                != candidate.candidate_pack.commitment_digest()
            || Sha256::digest(&candidate.authenticated_commitment).as_slice()
                != candidate.candidate_pack.authenticated_commitment_digest()
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let owner_binding = super::depot::require_depot_owner_binding_write(
            &write,
            &self.path,
            self.backing_identity,
            self.blob_depot_owner_token,
        )?;
        let pack = super::pack_lifecycle::BlobPackVariant::new(
            lineage.route(),
            lineage.physical(),
            owner_binding,
            profile5.pack_open.clone(),
            profile5.pack_authenticated.clone(),
            final_commitment.clone(),
            candidate.authenticated_commitment.clone(),
            candidate.candidate_pack.clone(),
            reservation.total_capacity,
            Arc::clone(&self.blob_completion_authority),
        )?;
        let existing = super::pack_lifecycle::load_write(
            &write,
            pack.variant_id(),
            Arc::clone(&self.blob_completion_authority),
        )?;
        let reused = if let Some(existing) = existing {
            if !existing.lifecycle_owned()
                || existing.physical_lineage() != pack.physical_lineage()
                || existing.commitment().blob_id() != final_commitment.blob_id()
                || existing.open().content_group() != profile5.pack_open.content_group()
                || existing.open().content_epoch() != profile5.pack_open.content_epoch()
                || existing.open().total_len() != profile5.pack_open.total_len()
                || existing.open().metadata() != profile5.pack_open.metadata()
            {
                return Err(blob_error(BlobStoreError::PhysicalLineageConflict));
            }
            candidate.pack = existing.completion().clone();
            true
        } else {
            super::pack_lifecycle::insert_write(&write, &pack)?;
            false
        };
        if upload
            .profile5_completion
            .as_ref()
            .is_some_and(|existing| existing != &candidate)
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        upload.profile5_completion = Some(candidate);
        if let Some(key) = pending_pack_reference_key(&owner_key, &upload)? {
            write
                .open_table(BLOB_UPLOAD_PACK_REFERENCES)?
                .insert(key.as_slice(), &[][..])?;
        }
        let projection = upload.projection()?;
        write
            .open_table(super::BLOB_UPLOADS)?
            .insert(owner_key.as_slice(), upload.encode()?.as_slice())?;
        write.commit()?;
        if reused {
            // The committed reuse completion authorizes candidate removal.
            // An upload-cleanup marker would instead authorize recovery to
            // delete the still-pending semantic publication and its reservation.
            remove_upload_pack(&pack_root, &reservation.pack_identity())
                .map_err(upload_pack_store_error)?;
        }
        Ok(projection)
    }

    /// Returns the physical lineage selected for a completed semantic
    /// publication. Exact physical bytes remain nested transfer authority and
    /// are deliberately not part of the semantic publication binding.
    pub fn profile5_upload_publication_binding(
        &self,
        reservation: &BlobUploadReservation,
        expected: &BlobUploadCheckpoint,
    ) -> Result<[u8; 32], StoreError> {
        self.require_live()?;
        let owner_key = validate_reservation_capability(self, reservation)?;
        let read = self.database.begin_read()?;
        let encoded = read
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec())
            .ok_or_else(|| blob_error(BlobStoreError::ReservationChanged))?;
        let upload =
            DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), &encoded)?;
        if reservation_for_store(self, &upload) != *reservation || upload.projection()? != *expected
        {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        let profile5 = upload.profile5_open.as_ref().ok_or_else(schema_error)?;
        let completion = upload
            .profile5_completion
            .as_ref()
            .ok_or_else(schema_error)?;
        let variant = super::blob_variant_id(
            completion.commitment.blob_id(),
            &profile5.pack_open.content_group(),
            profile5.pack_open.content_epoch(),
        );
        let pack = super::pack_lifecycle::load_read(
            &read,
            variant,
            Arc::clone(&self.blob_completion_authority),
        )?
        .ok_or_else(schema_error)?;
        Ok(*pack.physical_lineage())
    }

    pub fn resume_blob_upload(
        &self,
        owner: &BlobOperationOwner,
    ) -> Result<Option<(BlobUploadReservation, BlobUploadCheckpoint)>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let owner_key = blob_operation_owner_key(owner)?;
        let read = self.database.begin_read()?;
        let encoded = read
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec());
        encoded
            .map(|encoded| {
                let upload = DurableBlobUpload::decode(
                    Arc::clone(&self.blob_completion_authority),
                    &encoded,
                )?;
                Ok((reservation_for_store(self, &upload), upload.projection()?))
            })
            .transpose()
    }

    /// Resolves one in-progress upload by its stable local application token.
    /// The bounded upload table remains the sole durable provisional authority.
    pub fn resume_blob_upload_by_publication_id(
        &self,
        publication_id: BlobPublicationStreamId,
    ) -> Result<Option<(BlobUploadReservation, BlobUploadCheckpoint)>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let (_, upload) = blob_upload_by_publication_id_read(
            self,
            Arc::clone(&self.blob_completion_authority),
            publication_id,
        )?;
        upload
            .map(|upload| Ok((reservation_for_store(self, &upload), upload.projection()?)))
            .transpose()
    }

    /// Resolves active progress and finite local life from one upload snapshot.
    #[doc(hidden)]
    pub fn resume_blob_upload_progress_by_publication_id(
        &self,
        publication_id: BlobPublicationStreamId,
        sample: aster_mesh::CustodySample,
    ) -> Result<Option<(BlobUploadReservation, BlobUploadCheckpoint, Option<u64>)>, StoreError>
    {
        self.require_live()?;
        self.require_bound_mission()?;
        let (read, upload) = blob_upload_by_publication_id_read(
            self,
            Arc::clone(&self.blob_completion_authority),
            publication_id,
        )?;
        let Some(upload) = upload else {
            return Ok(None);
        };
        let continuity = crate::custody::lower_bound_continuity_read(&read)?;
        let remaining_life_ms = match upload.profile5_open.as_ref() {
            Some(profile5) if !profile5.authenticated_is_publication => {
                let Some(ttl_ms) = profile5.open.ttl_ms() else {
                    return Ok(Some((
                        reservation_for_store(self, &upload),
                        upload.projection()?,
                        None,
                    )));
                };
                let Some(initial) = profile5.open.initial_custody() else {
                    return Err(schema_error());
                };
                let Profile5UploadExpiryAuthority::Local {
                    continuity_generation,
                } = profile5.expiry_authority
                else {
                    return Err(schema_error());
                };
                let Some(continuity) = continuity else {
                    return Err(blob_error(BlobStoreError::ExpiredOrRetired));
                };
                if continuity.generation != continuity_generation
                    || continuity.sample.clock_id != initial.clock_id
                    || sample.clock_id != initial.clock_id
                {
                    return Err(blob_error(BlobStoreError::ExpiredOrRetired));
                }
                let current_tick = continuity.sample.tick_ms.max(sample.tick_ms);
                let age_ms = current_tick
                    .checked_sub(initial.tick_ms)
                    .ok_or_else(schema_error)?;
                ttl_ms
                    .checked_sub(age_ms)
                    .filter(|remaining| *remaining > 0)
                    .map(Some)
                    .ok_or_else(|| blob_error(BlobStoreError::ExpiredOrRetired))?
            }
            _ => None,
        };
        Ok(Some((
            reservation_for_store(self, &upload),
            upload.projection()?,
            remaining_life_ms,
        )))
    }

    pub fn commit_profile5_publication_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &BlobUploadReservation,
        expected: &BlobUploadCheckpoint,
        publication: &VerifiedBlobStreamPublication,
        precommit_sample: Option<aster_mesh::CustodySample>,
    ) -> Result<super::BlobOnceOutcome, StoreError> {
        self.commit_profile5_upload_once_with_lifetime(
            policy,
            reservation,
            expected,
            publication,
            Profile5PromotionLifetime::Local(precommit_sample),
        )
    }

    /// Promotes a received finite native pack using only authenticated v9
    /// custody authority and a receiver-local monotonic clock sample.
    #[doc(hidden)]
    pub fn commit_received_profile5_upload_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &BlobUploadReservation,
        expected: &BlobUploadCheckpoint,
        publication: &VerifiedBlobStreamPublication,
        lifetime: ReceivedProfile5FinitePromotion,
    ) -> Result<super::BlobOnceOutcome, StoreError> {
        self.commit_profile5_upload_once_with_lifetime(
            policy,
            reservation,
            expected,
            publication,
            Profile5PromotionLifetime::Network(
                super::VerifiedFiniteBlobAdmission::from_verified_v2_elapsed(
                    lifetime.verified,
                    lifetime.received_sample,
                    lifetime.promotion_sample,
                )?,
            ),
        )
    }

    /// Promotes a received durable native pack using its authenticated remote
    /// semantic publication. Unlike local publication, the remote dot and
    /// causal context were reserved from the signed OPEN rather than allocated
    /// by this store.
    #[doc(hidden)]
    pub fn commit_received_durable_profile5_upload_once_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &BlobUploadReservation,
        expected: &BlobUploadCheckpoint,
        publication: &VerifiedBlobStreamPublication,
    ) -> Result<super::BlobOnceOutcome, StoreError> {
        self.commit_profile5_upload_once_with_lifetime(
            policy,
            reservation,
            expected,
            publication,
            Profile5PromotionLifetime::NetworkDurable,
        )
    }

    fn commit_profile5_upload_once_with_lifetime(
        &self,
        policy: &ControlPolicySnapshot,
        reservation: &BlobUploadReservation,
        expected: &BlobUploadCheckpoint,
        publication: &VerifiedBlobStreamPublication,
        lifetime_authority: Profile5PromotionLifetime,
    ) -> Result<super::BlobOnceOutcome, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        let owner_key = validate_reservation_capability(self, reservation)?;
        let lifetime_shape_matches = match &lifetime_authority {
            Profile5PromotionLifetime::Local(precommit_sample) => {
                reservation.request.ttl_ms.is_some() == precommit_sample.is_some()
            }
            Profile5PromotionLifetime::NetworkDurable => reservation.request.ttl_ms.is_none(),
            Profile5PromotionLifetime::Network(admission) => {
                reservation.request.ttl_ms == Some(admission.ttl_ms)
            }
        };
        if reservation.control_policy != *policy || !lifetime_shape_matches {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        let completion = expected
            .profile5_completion()
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        let pack_root = PinnedBlobPackRoot::open(self)?;
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        synchronize_blob_policy_generation_write(&write)?;
        require_upload_policy_write(
            &write,
            authority,
            policy,
            &reservation.request,
            Some(reservation.content_epoch),
        )?;
        let encoded = write
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec());
        let Some(encoded) = encoded else {
            drop(write);
            let blob = self
                .blob_for_owner_with_policy(policy, &reservation.request.owner)?
                .ok_or_else(|| blob_error(BlobStoreError::ReservationChanged))?;
            let read = self.database.begin_read()?;
            let pack = super::pack_lifecycle::load_read(
                &read,
                blob.variant_id,
                Arc::clone(&self.blob_completion_authority),
            )?
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
            let (transfer_id, semantic_id, variant_id, expected_source) =
                super::profile5_publication_identities(publication, &pack)?;
            if blob.transfer_id != transfer_id
                || blob.semantic_id != semantic_id
                || blob.variant_id != variant_id
            {
                return Err(blob_error(BlobStoreError::OperationConflict));
            }
            if pack.completion() != completion.pack()
                || blob.blob_id != completion.commitment().blob_id()
                || blob.header.stamp.dot.publisher != reservation.request.owner.publisher
                || blob.header.topic != reservation.request.topic
                || blob.header.scope != reservation.request.scope
                || blob.header.priority != reservation.request.priority
                || blob.header.ttl_ms != reservation.request.ttl_ms
                || blob.header.key_epoch != reservation.content_epoch
                || pack.open().total_len() != reservation.request.total_len
                || pack.open().metadata()
                    != &BlobMetadata::new(
                        reservation.request.media_type.clone(),
                        reservation.request.schema_id.clone(),
                    )
                    .map_err(|_| schema_error())?
                || blob.sealed != expected_source
            {
                return Err(blob_error(BlobStoreError::OperationConflict));
            }
            drop(
                BlobPackReader::open_completed_upload_pinned(&pack_root, completion.pack())
                    .map_err(upload_pack_store_error)?,
            );
            return Ok(super::BlobOnceOutcome::Existing { blob });
        };
        require_upload_not_cleaning(&pack_root, &reservation.pack_identity())?;
        let upload =
            DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), &encoded)?;
        if reservation_for_store(self, &upload) != *reservation || upload.projection()? != *expected
        {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        drop(
            BlobPackReader::open_completed_upload_pinned(&pack_root, completion.pack())
                .map_err(upload_pack_store_error)?,
        );
        let profile5 = upload.profile5_open.as_ref().ok_or_else(schema_error)?;
        match &lifetime_authority {
            Profile5PromotionLifetime::Local(precommit_sample) => {
                if profile5.authenticated_is_publication
                    || publication.publication().open() != &profile5.open
                    || publication.publication().final_custody() != *precommit_sample
                {
                    return Err(blob_error(BlobStoreError::CompletionMismatch));
                }
            }
            Profile5PromotionLifetime::NetworkDurable => {
                if !profile5.authenticated_is_publication
                    || publication.authenticated_bytes() != profile5.authenticated
                {
                    return Err(blob_error(BlobStoreError::CompletionMismatch));
                }
            }
            Profile5PromotionLifetime::Network(_) => {
                if !profile5.authenticated_is_publication
                    || publication.authenticated_bytes() != profile5.authenticated
                {
                    return Err(blob_error(BlobStoreError::CompletionMismatch));
                }
            }
        }
        let blob_reservation = profile5_reservation_from_open(
            policy,
            &reservation.request,
            profile5.open.initial_custody(),
            &profile5.open,
        )?;
        let variant = super::blob_variant_id(
            completion.commitment().blob_id(),
            &profile5.pack_open.content_group(),
            profile5.pack_open.content_epoch(),
        );
        let pack = super::pack_lifecycle::load_write(
            &write,
            variant,
            Arc::clone(&self.blob_completion_authority),
        )?
        .ok_or_else(schema_error)?;
        if pack.completion() != completion.pack()
            || completion.reuses_existing_pack() != pack.lifecycle_owned()
            || (!completion.reuses_existing_pack() && pack.open() != &profile5.pack_open)
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let (lifetime, local_samples) = match lifetime_authority {
            Profile5PromotionLifetime::Local(precommit_sample) => {
                let lifetime = match profile5.open.ttl_ms() {
                    None => super::BlobLifetime::Durable,
                    Some(ttl_ms) => super::BlobLifetime::Finite {
                        ttl_ms,
                        age: super::custody::LowerBoundAgeCheckpoint {
                            cumulative_age_ms: 0,
                            checkpoint: None,
                            continuity_generation: 0,
                            continuity_lost: true,
                        },
                        provenance: super::BlobFiniteProvenance::Local,
                    },
                };
                (
                    lifetime,
                    profile5.open.initial_custody().zip(precommit_sample),
                )
            }
            Profile5PromotionLifetime::NetworkDurable => (super::BlobLifetime::Durable, None),
            Profile5PromotionLifetime::Network(admission) => {
                let (_, _, _, source) = super::profile5_publication_source_identities(
                    publication,
                    &profile5.pack_open,
                    &profile5.pack_authenticated,
                    completion.commitment(),
                    completion.authenticated_commitment(),
                )?;
                (
                    received_profile5_lifetime_write(&write, publication, &source, admission)?,
                    None,
                )
            }
        };
        if publication.publication().open() != &profile5.open
            || publication.publication().blob_id() != completion.commitment().blob_id()
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let prepared = super::PreparedBlobPublication::from_profile5_publication(
            &pack,
            publication,
            lifetime,
        )?;
        let intent = super::BlobPublicationIntent::new_with_ttl(
            reservation.request.owner.publisher,
            reservation.request.topic.clone(),
            reservation.request.scope.clone(),
            reservation.request.priority,
            completion.commitment().blob_id(),
            reservation.request.ttl_ms,
        )?;
        let request =
            super::BlobOperationRequest::new(&reservation.request.owner.operation, &intent);
        super::validate_blob_reservation(&blob_reservation, &prepared)?;
        super::validate_blob_publication_intent(&intent, &prepared)?;
        self.commit_prepared_blob_once_with_lifetime_write(
            write,
            policy,
            &request,
            &blob_reservation,
            prepared,
            local_samples,
            true,
        )
    }

    /// Accepts a new received publication using an already retained, leased
    /// native pack. No duplicate upload, file, or capacity reservation is made.
    #[doc(hidden)]
    pub fn commit_received_existing_profile5_pack_with_policy(
        &self,
        policy: &ControlPolicySnapshot,
        inbound: &VerifiedBlobStreamPublicationSource,
        retained: &super::Profile5PackReadSession,
        finite: Option<ReceivedProfile5FinitePromotion>,
    ) -> Result<super::BlobOnceOutcome, StoreError> {
        self.require_live()?;
        let authority = self.require_bound_mission()?;
        if !retained.is_bound_to(&self.blob_completion_authority) {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let publication = inbound.publication();
        let open = publication.publication().open();
        let request = BlobUploadRequest {
            owner: super::BlobOperationOwner::new(
                open.publisher(),
                super::BlobOperationKey::new(open.operation_key().to_vec())?,
            ),
            topic: open.topic().clone(),
            scope: open.scope().clone(),
            priority: open.priority(),
            ttl_ms: open.ttl_ms(),
            media_type: open.metadata().media_type().map(str::to_owned),
            schema_id: open.metadata().schema_id().to_vec(),
            total_len: open.total_len(),
        };
        validate_request(&request)?;
        let owner_key = blob_operation_owner_key(&request.owner)?;
        let (_, _, variant, source) = super::profile5_publication_source_identities(
            publication,
            inbound.physical_open().open(),
            inbound.physical_open().authenticated_bytes(),
            inbound.physical_commitment().commitment(),
            inbound.physical_commitment().authenticated_bytes(),
        )?;
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let epoch = require_upload_policy_write(
            &write,
            authority,
            policy,
            &request,
            Some(open.content_epoch()),
        )?;
        validate_profile5_open_shape(&request, policy, epoch, open)?;
        if write
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .is_some()
        {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        let pack = super::pack_lifecycle::load_write(
            &write,
            variant,
            Arc::clone(&self.blob_completion_authority),
        )?
        .ok_or_else(|| blob_error(BlobStoreError::NotFound))?;
        if !pack.lifecycle_owned()
            || pack.open() != retained.open()
            || pack.authenticated_open() != retained.authenticated_open()
            || pack.commitment() != retained.commitment()
            || pack.authenticated_commitment() != retained.authenticated_commitment()
            || pack.physical_lineage() != retained.physical_lineage()
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        let lifetime = match (open.ttl_ms(), finite) {
            (None, None) => super::BlobLifetime::Durable,
            (Some(_), Some(finite)) => received_profile5_lifetime_write(
                &write,
                publication,
                &source,
                super::VerifiedFiniteBlobAdmission::from_verified_v2_elapsed(
                    finite.verified,
                    finite.received_sample,
                    finite.promotion_sample,
                )?,
            )?,
            _ => return Err(blob_error(BlobStoreError::CompletionMismatch)),
        };
        let prepared = super::PreparedBlobPublication::from_profile5_publication(
            &pack,
            publication,
            lifetime,
        )?;
        if let Some(existing) = write
            .open_table(BLOB_OPERATIONS)?
            .get(owner_key.as_slice())?
            .map(|value| decode_blob_operation_record(value.value()))
            .transpose()?
            && existing.transfer_id != prepared.transfer_id
        {
            return Err(blob_error(BlobStoreError::OperationConflict));
        }
        let intent = super::BlobPublicationIntent::new_with_ttl(
            open.publisher(),
            open.topic().clone(),
            open.scope().clone(),
            open.priority(),
            publication.publication().blob_id(),
            open.ttl_ms(),
        )?;
        let operation = super::BlobOperationRequest::new(&request.owner.operation, &intent);
        let reservation =
            profile5_reservation_from_open(policy, &request, open.initial_custody(), open)?;
        super::validate_blob_reservation(&reservation, &prepared)?;
        super::validate_blob_publication_intent(&intent, &prepared)?;
        let high_water = write
            .open_table(PUBLISHER_HIGH_WATER)?
            .get(open.publisher().as_slice())?
            .map_or(0, |value| value.value())
            .max(open.publisher_counter());
        write
            .open_table(PUBLISHER_HIGH_WATER)?
            .insert(open.publisher().as_slice(), high_water)?;
        self.commit_prepared_blob_once_with_lifetime_write(
            write,
            policy,
            &operation,
            &reservation,
            prepared,
            None,
            false,
        )
    }

    pub fn complete_blob_upload(
        &self,
        reservation: &BlobUploadReservation,
        publication: BlobTransferId,
    ) -> Result<(), StoreError> {
        self.require_live()?;
        let owner_key = validate_reservation_capability(self, reservation)?;
        let pack_root = PinnedBlobPackRoot::open(self)?;
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let encoded = write
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec());
        let Some(encoded) = encoded else {
            let operation = write
                .open_table(BLOB_OPERATIONS)?
                .get(owner_key.as_slice())?
                .map(|value| decode_blob_operation_record(value.value()))
                .transpose()?;
            return if operation.is_some_and(|operation| operation.transfer_id == publication) {
                super::pack::finish_upload_pack_cleanup(&pack_root, &reservation.pack_identity())
                    .map_err(upload_pack_store_error)
            } else {
                Err(blob_error(BlobStoreError::ReservationChanged))
            };
        };
        let upload =
            DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), &encoded)?;
        if reservation_for_store(self, &upload) != *reservation {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        let operation = write
            .open_table(BLOB_OPERATIONS)?
            .get(owner_key.as_slice())?
            .map(|value| decode_blob_operation_record(value.value()))
            .transpose()?
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        let metadata = write
            .open_table(BLOB_PUBLICATIONS)?
            .get(publication.as_bytes().as_slice())?
            .map(|value| decode_blob_metadata(value.value()))
            .transpose()?
            .ok_or_else(|| blob_error(BlobStoreError::CompletionMismatch))?;
        if operation.transfer_id != publication
            || metadata.header.stamp.dot.publisher != reservation.request.owner.publisher
            || metadata.header.topic != reservation.request.topic
            || metadata.header.scope != reservation.request.scope
            || metadata.header.priority != reservation.request.priority
            || metadata.header.ttl_ms != reservation.request.ttl_ms
            || metadata.header.key_epoch != reservation.content_epoch
            || upload.bound_variant != Some(metadata.variant_id)
        {
            return Err(blob_error(BlobStoreError::CompletionMismatch));
        }
        super::pack::stage_upload_pack_cleanup(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)?;
        remove_upload_pack(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)?;
        remove_profile5_pack_write(&write, &upload)?;
        remove_pending_pack_reference_write(&write, &owner_key, &upload)?;
        write
            .open_table(super::BLOB_UPLOADS)?
            .remove(owner_key.as_slice())?;
        write.commit()?;
        super::pack::finish_upload_pack_cleanup(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)
    }

    /// Shares the existing class cursor with operation and retirement-resolver
    /// keys. Cyclic ordering includes all three tables, so persistent retired
    /// records cannot starve unpublished uploads. No cursor encoding changes.
    pub(super) fn maintain_terminal_upload_write(
        &self,
        write: &redb::WriteTransaction,
        cursor: &super::lifecycle::BlobMaintenanceCursor,
        budget: super::lifecycle::BlobMaintenanceBudget,
        sample: Option<aster_mesh::CustodySample>,
        root: &PinnedBlobPackRoot,
    ) -> Result<
        Option<(
            super::lifecycle::BlobMaintenanceProgress,
            Option<BlobPackIdentity>,
        )>,
        StoreError,
    > {
        use super::lifecycle::{self, BlobMaintenanceProgress};
        use super::{MaintenanceCharge, MaintenanceRowIdentity};
        use std::ops::Bound::{Excluded, Unbounded};
        if write.open_table(super::BLOB_UPLOADS)?.is_empty()? {
            return Ok(None);
        }
        let mut charge = MaintenanceCharge::new(budget, 0, 0);
        let progress = |charge: &MaintenanceCharge, files| BlobMaintenanceProgress {
            class: cursor.class,
            rows_examined: charge.rows,
            files_examined: files,
            bytes_examined: charge.bytes,
            candidates: Vec::new(),
            class_has_more_work: true,
            awaiting_later_handler: false,
        };
        if !lifecycle::charge_maintenance_cursor_write(write, cursor.class, &mut charge)? {
            return Ok(Some((progress(&charge, 0), None)));
        }
        let definitions = [
            super::BLOB_UPLOADS,
            BLOB_OPERATIONS,
            lifecycle::BLOB_RETIREMENT_RESOLVERS,
        ];
        let mut candidates = Vec::new();
        for (kind, definition) in definitions.into_iter().enumerate() {
            if !charge.has_capacity_for_row() {
                return Ok(Some((progress(&charge, 0), None)));
            }
            let table = write.open_table(definition)?;
            let next = match cursor.position.as_deref() {
                Some(after) => table
                    .range((Excluded(after), Unbounded))?
                    .next()
                    .transpose()?,
                None => table.iter()?.next().transpose()?,
            };
            let row = match next {
                Some(row) => Some(row),
                None => table.iter()?.next().transpose()?,
            };
            if let Some((key, value)) = row {
                if !charge.charge_row(
                    MaintenanceRowIdentity::new(definition.name(), key.value()),
                    value.value().len(),
                )? {
                    return Ok(Some((progress(&charge, 0), None)));
                }
                candidates.push((kind, key.value().to_vec(), value.value().to_vec()));
            }
        }
        let rank = |key: &[u8]| cursor.position.as_deref().is_some_and(|after| key <= after);
        let (_, selected, _) = candidates
            .iter()
            .min_by(|a, b| (rank(&a.1), &a.1).cmp(&(rank(&b.1), &b.1)))
            .ok_or_else(schema_error)?;
        if candidates
            .iter()
            .any(|(kind, key, _)| *kind == 2 && key == selected)
            && let Some(sample) = sample
        {
            let remaining = super::lifecycle::BlobMaintenanceBudget::new(
                budget.rows.saturating_sub(charge.rows),
                budget.files,
                budget.bytes.saturating_sub(charge.bytes),
            );
            let Ok(remaining) = remaining else {
                return Ok(Some((progress(&charge, 0), None)));
            };
            match super::expire_one_retirement_record_write(write, cursor, remaining, sample) {
                Ok(Some(mut retired)) => {
                    retired.rows_examined += charge.rows;
                    retired.bytes_examined += charge.bytes;
                    return Ok(Some((retired, None)));
                }
                Err(StoreError::Blob(BlobStoreError::InvalidMaintenanceBudget)) => {
                    return Ok(Some((progress(&charge, 0), None)));
                }
                Err(error) => return Err(error),
                Ok(None) => {}
            }
        }
        // A publication and its still-owned upload may have the same key.
        // Validate both in this unit before advancing beyond the shared key.
        if let Some((_, key, value)) = candidates
            .iter()
            .find(|(kind, key, _)| *kind == 1 && key == selected)
        {
            let Some(evidence) = super::capture_maintenance_evidence(
                write,
                super::MaintenanceRowKind::Operation,
                key,
                value,
                &mut charge,
            )?
            else {
                return Ok(Some((progress(&charge, 0), None)));
            };
            match evidence {
                super::MaintenanceEvidence::Operation { publication } => {
                    super::validate_maintenance_operation(key, value, &publication)?
                }
                super::MaintenanceEvidence::RetiredOperation => {}
                _ => return Err(schema_error()),
            }
        }
        let mut files = 0;
        let mut finished = None;
        if let Some((_, key, value)) = candidates
            .iter()
            .find(|(kind, key, _)| *kind == 0 && key == selected)
        {
            let mut upload =
                DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), value)?;
            if blob_operation_owner_key(&upload.reservation.request.owner)? != *key {
                return Err(schema_error());
            }
            if let Some(value) = write
                .open_table(crate::custody::CUSTODY_CONTINUITY)?
                .get("clock")?
                && !charge.charge_row(
                    MaintenanceRowIdentity::new(
                        crate::custody::CUSTODY_CONTINUITY.name(),
                        b"clock",
                    ),
                    value.value().len(),
                )?
            {
                return Ok(Some((progress(&charge, 0), None)));
            }
            let continuity = crate::custody::lower_bound_continuity_write(write)?;
            let checkpoint_generation = upload
                .checkpoint
                .as_ref()
                .map_or(0, BlobPackCheckpoint::generation);
            let mut refreshed_idle_anchor = false;
            let terminal = upload.profile5_open.as_mut().is_some_and(|open| {
                match &mut open.expiry_authority {
                    Profile5UploadExpiryAuthority::Local {
                        continuity_generation,
                    } => open
                        .open
                        .ttl_ms()
                        .zip(open.open.initial_custody())
                        .zip(continuity)
                        .is_some_and(|((ttl, initial), current)| {
                            current.generation == *continuity_generation
                                && current.sample.clock_id == initial.clock_id
                                && current
                                    .sample
                                    .tick_ms
                                    .checked_sub(initial.tick_ms)
                                    .is_some_and(|age| age >= ttl)
                        }),
                    Profile5UploadExpiryAuthority::Received { anchor } => {
                        let Some(current) = continuity else {
                            return false;
                        };
                        match anchor {
                            Some(anchor)
                                if anchor.continuity_generation == current.generation
                                    && anchor.sample.clock_id == current.sample.clock_id
                                    && anchor.checkpoint_generation == checkpoint_generation =>
                            {
                                current
                                    .sample
                                    .tick_ms
                                    .checked_sub(anchor.sample.tick_ms)
                                    .is_some_and(|idle| {
                                        idle >= RECEIVED_PROFILE5_UPLOAD_IDLE_RETENTION_MS
                                    })
                            }
                            _ => {
                                *anchor = Some(ReceivedUploadIdleAnchor {
                                    continuity_generation: current.generation,
                                    sample: current.sample,
                                    checkpoint_generation,
                                });
                                refreshed_idle_anchor = true;
                                false
                            }
                        }
                    }
                }
            });
            if refreshed_idle_anchor {
                write
                    .open_table(super::BLOB_UPLOADS)?
                    .insert(key.as_slice(), upload.encode()?.as_slice())?;
            }
            // Physical marker checks are bounded even when no sample is available;
            // a previously staged cleanup must converge independently of the clock.
            if !charge.charge_lengths(0, 1024)? {
                return Ok(Some((progress(&charge, 0), None)));
            }
            let identity = upload.reservation.pack_identity();
            let started = super::pack::upload_cleanup_started(root, &identity)
                .map_err(upload_pack_store_error)?;
            if terminal || started {
                if let Some(completion) = upload.profile5_completion.as_ref() {
                    let open = upload.profile5_open.as_ref().ok_or_else(schema_error)?;
                    let variant = super::blob_variant_id(
                        completion.commitment().blob_id(),
                        &open.pack_open.content_group(),
                        open.pack_open.content_epoch(),
                    );
                    let table = write.open_table(super::pack_lifecycle::BLOB_PROFILE5_PACKS)?;
                    let value = table
                        .get(variant.as_bytes().as_slice())?
                        .ok_or_else(schema_error)?;
                    if !charge.charge_row(
                        MaintenanceRowIdentity::new(
                            super::pack_lifecycle::BLOB_PROFILE5_PACKS.name(),
                            variant.as_bytes(),
                        ),
                        value.value().len(),
                    )? {
                        return Ok(Some((progress(&charge, 0), None)));
                    }
                    drop(value);
                    drop(table);
                    let pack = super::pack_lifecycle::load_write(
                        write,
                        variant,
                        Arc::clone(&self.blob_completion_authority),
                    )?
                    .ok_or_else(schema_error)?;
                    if pack.completion() != completion.pack()
                        || completion.reuses_existing_pack() != pack.lifecycle_owned()
                        || (!completion.reuses_existing_pack() && pack.open() != &open.pack_open)
                    {
                        return Err(schema_error());
                    }
                    if let Some(reference) = pending_pack_reference_key(key, &upload)? {
                        let table = write.open_table(BLOB_UPLOAD_PACK_REFERENCES)?;
                        let value = table.get(reference.as_slice())?.ok_or_else(schema_error)?;
                        if !value.value().is_empty() {
                            return Err(schema_error());
                        }
                        if !charge.charge_row(
                            MaintenanceRowIdentity::new(
                                BLOB_UPLOAD_PACK_REFERENCES.name(),
                                reference.as_slice(),
                            ),
                            value.value().len(),
                        )? {
                            return Ok(Some((progress(&charge, 0), None)));
                        }
                    }
                }
                let (examined, complete) =
                    super::pack::remove_upload_pack_maintenance_unit(root, &identity)
                        .map_err(upload_pack_store_error)?;
                files = examined;
                if complete {
                    remove_profile5_pack_write(write, &upload)?;
                    remove_pending_pack_reference_write(write, key, &upload)?;
                    write
                        .open_table(super::BLOB_UPLOADS)?
                        .remove(key.as_slice())?;
                    finished = Some(identity);
                }
            }
        }
        lifecycle::advance_maintenance_cursor(write, cursor.class, Some(selected))?;
        Ok(Some((progress(&charge, files), finished)))
    }

    pub fn abort_blob_upload(
        &self,
        reservation: &BlobUploadReservation,
    ) -> Result<bool, StoreError> {
        self.require_live()?;
        let owner_key = validate_reservation_capability(self, reservation)?;
        let pack_root = PinnedBlobPackRoot::open(self)?;
        let _depot_guard = self
            .blob_depot_lock
            .write()
            .map_err(|_| blob_error(BlobStoreError::DepotIntegrity("depot lock is poisoned")))?;
        self.require_live()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let encoded = write
            .open_table(super::BLOB_UPLOADS)?
            .get(owner_key.as_slice())?
            .map(|value| value.value().to_vec());
        let Some(encoded) = encoded else {
            super::pack::finish_upload_pack_cleanup(&pack_root, &reservation.pack_identity())
                .map_err(upload_pack_store_error)?;
            return Ok(false);
        };
        let upload =
            DurableBlobUpload::decode(Arc::clone(&self.blob_completion_authority), &encoded)?;
        if reservation_for_store(self, &upload) != *reservation {
            return Err(blob_error(BlobStoreError::ReservationChanged));
        }
        super::pack::stage_upload_pack_cleanup(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)?;
        remove_upload_pack(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)?;
        remove_profile5_pack_write(&write, &upload)?;
        remove_pending_pack_reference_write(&write, &owner_key, &upload)?;
        write
            .open_table(super::BLOB_UPLOADS)?
            .remove(owner_key.as_slice())?;
        write.commit()?;
        super::pack::finish_upload_pack_cleanup(&pack_root, &reservation.pack_identity())
            .map_err(upload_pack_store_error)?;
        Ok(true)
    }
}

fn encode_capacity(output: &mut Vec<u8>, capacity: BlobUploadCapacity) {
    output.extend_from_slice(&capacity.bytes.to_be_bytes());
    output.extend_from_slice(&capacity.chunks.to_be_bytes());
    output.extend_from_slice(&capacity.variants.to_be_bytes());
}

fn decode_capacity(cursor: &mut UploadCursor<'_>) -> Result<BlobUploadCapacity, StoreError> {
    Ok(BlobUploadCapacity {
        bytes: cursor.u64()?,
        chunks: cursor.u64()?,
        variants: cursor.u64()?,
    })
}

fn push_u16_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), StoreError> {
    let len = u16::try_from(bytes.len()).map_err(|_| schema_error())?;
    output.extend_from_slice(&len.to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

struct UploadCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> UploadCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], StoreError> {
        let end = self.offset.checked_add(len).ok_or_else(schema_error)?;
        let value = self.bytes.get(self.offset..end).ok_or_else(schema_error)?;
        self.offset = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        self.take(N)?.try_into().map_err(|_| schema_error())
    }

    fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, StoreError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, StoreError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn short(&mut self) -> Result<&'a [u8], StoreError> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn finish(self) -> Result<(), StoreError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(schema_error())
        }
    }
}

fn schema_error() -> StoreError {
    blob_error(BlobStoreError::SchemaInvariant(
        "provisional Blob upload row is malformed",
    ))
}

fn require_upload_not_cleaning(
    root: &PinnedBlobPackRoot,
    identity: &BlobPackIdentity,
) -> Result<(), StoreError> {
    if super::pack::upload_cleanup_started(root, identity).map_err(upload_pack_store_error)? {
        return Err(blob_error(BlobStoreError::ExpiredOrRetired));
    }
    Ok(())
}

pub(super) fn upload_pack_store_error(error: BlobPackError) -> StoreError {
    match error {
        BlobPackError::Store(error) => error,
        BlobPackError::Io(error) => blob_error(BlobStoreError::Io(error)),
        BlobPackError::Invalid(message) => blob_error(BlobStoreError::DepotIntegrity(message)),
    }
}

#[cfg(test)]
#[path = "../tests/blob/upload/mod.rs"]
mod tests;
