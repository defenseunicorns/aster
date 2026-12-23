use std::panic::{AssertUnwindSafe, catch_unwind};

use super::*;
use crate::blob::{BlobTransferId, BlobVariantId};

fn owner() -> [u8; 32] {
    [0x51; 32]
}

fn variant(seed: u8) -> BlobLeaseTarget {
    BlobLeaseTarget::Variant(BlobVariantId::from_bytes([seed; 32]))
}

fn staging(seed: u8) -> BlobLeaseTarget {
    BlobLeaseTarget::Staging(BlobTransferId::new([seed; 32]))
}

fn registry() -> BlobLifecycleLeaseRegistry {
    BlobLifecycleLeaseRegistry::new(BlobLeaseLimits::new(2, 2, 2).expect("bounded lease limits"))
}

#[test]
fn blob_lease_snapshot_blocks_manifest_admission_until_release() {
    let registry = registry();
    let target = variant(1);
    let lease = registry
        .acquire(owner(), target, BlobLeaseKind::InternalChunkWork)
        .expect("work lease");
    let active = registry.snapshot(owner(), target).expect("active snapshot");
    assert!(matches!(
        registry.try_mark_delete_pending(active),
        Err(BlobLeaseAcquireError::ActiveLeases)
    ));

    drop(lease);
    let released = registry
        .snapshot(owner(), target)
        .expect("released snapshot");
    let admission = registry
        .try_mark_delete_pending(released)
        .expect("deletion wins after release");
    assert!(matches!(
        registry.acquire(owner(), target, BlobLeaseKind::ApplicationPageRead),
        Err(BlobLeaseAcquireError::DeletePending)
    ));
    admission
        .durable_committed()
        .expect("durable authority replaces provisional fence");
}

#[test]
fn blob_admission_and_delete_pending_race_has_exactly_one_winner() {
    let registry = registry();
    let target = variant(0x31);
    let snapshot = registry.snapshot(owner(), target).expect("snapshot");
    let start = Arc::new(std::sync::Barrier::new(3));
    let release = Arc::new(std::sync::Barrier::new(2));
    let (acquired_send, acquired_receive) = std::sync::mpsc::sync_channel(1);
    let (delete_send, delete_receive) = std::sync::mpsc::sync_channel(1);

    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            let lease = registry.acquire(owner(), target, BlobLeaseKind::InternalChunkWork);
            acquired_send
                .send(lease.is_ok())
                .expect("report lease contender");
            if let Ok(lease) = lease {
                release.wait();
                drop(lease);
            }
        });
        scope.spawn(|| {
            start.wait();
            let result = registry.try_mark_delete_pending(snapshot);
            delete_send
                .send(result.is_ok())
                .expect("report deletion contender");
            if let Ok(admission) = result {
                release.wait();
                drop(admission);
            }
        });
        start.wait();
        let acquired = acquired_receive.recv().expect("lease result");
        let deleted = delete_receive.recv().expect("delete result");
        assert_ne!(acquired, deleted, "exactly one contender must win");
        if acquired || deleted {
            release.wait();
        }
    });
}

#[test]
fn blob_lease_cancel_and_panic_release_capacity_and_entries() {
    let registry = registry();
    let target = variant(2);
    let cancelled = registry
        .acquire(owner(), target, BlobLeaseKind::LocalImport)
        .expect("cancelled lease");
    drop(cancelled);
    assert_eq!(registry.stored_entries(), 0);

    let unwind = catch_unwind(AssertUnwindSafe({
        let registry = registry.clone();
        move || {
            let _guard = registry
                .acquire(owner(), target, BlobLeaseKind::LocalImport)
                .expect("panic lease");
            panic!("simulated cancellation unwind");
        }
    }));
    assert!(unwind.is_err());
    assert_eq!(registry.active_leases(owner(), target), 0);
    assert_eq!(registry.stored_entries(), 0);
}

#[test]
fn blob_lease_acquire_release_between_snapshot_and_admission_changes_generation() {
    let registry = registry();
    let target = variant(0x20);
    let before = registry.snapshot(owner(), target).expect("snapshot");

    drop(
        registry
            .acquire(owner(), target, BlobLeaseKind::InternalChunkWork)
            .expect("intervening lease"),
    );

    assert!(matches!(
        registry.try_mark_delete_pending(before),
        Err(BlobLeaseAcquireError::GenerationChanged)
    ));
}

#[test]
fn blob_lease_rebind_into_watched_target_changes_exact_generation() {
    let registry = registry();
    let target = variant(0x24);
    let before = registry.snapshot(owner(), target).expect("target snapshot");
    let mut lease = registry
        .acquire(owner(), staging(0x25), BlobLeaseKind::LocalImport)
        .expect("staging lease");

    lease
        .rebind_target(target)
        .expect("rebind into exact watched variant");

    assert!(matches!(
        registry.try_mark_delete_pending(before),
        Err(BlobLeaseAcquireError::GenerationChanged)
    ));
    drop(lease);
    assert_eq!(registry.stored_entries(), 0);
}

#[test]
fn blob_lease_snapshot_ignores_unrelated_activity() {
    let registry = registry();
    let target = variant(0x21);
    let before = registry.snapshot(owner(), target).expect("snapshot");

    let unrelated = registry
        .acquire(owner(), staging(0x22), BlobLeaseKind::CarrierRange)
        .expect("unrelated lease");
    drop(unrelated);
    let admission = registry
        .try_mark_delete_pending(before)
        .expect("unrelated churn cannot invalidate exact target");
    drop(admission);
}

#[test]
fn blob_lease_registry_is_bounded_across_exact_variant_and_staging_targets() {
    let registry = BlobLifecycleLeaseRegistry::new(
        BlobLeaseLimits::new(1, 1, 1).expect("one lease per class"),
    );
    let page = registry
        .acquire(owner(), variant(3), BlobLeaseKind::ApplicationPageRead)
        .expect("application page");
    assert!(matches!(
        registry.acquire(owner(), variant(4), BlobLeaseKind::ApplicationPageRead),
        Err(BlobLeaseAcquireError::Capacity)
    ));
    let carrier = registry
        .acquire(owner(), staging(3), BlobLeaseKind::CarrierRange)
        .expect("carrier lease");
    let worker = registry
        .acquire(owner(), staging(4), BlobLeaseKind::InternalChunkWork)
        .expect("worker lease");
    assert_eq!(registry.total_active(), 3);
    drop((page, carrier, worker));
    assert_eq!(registry.total_active(), 0);
    assert_eq!(registry.stored_entries(), 0);
}

#[test]
fn blob_lease_registry_does_not_retain_unique_inactive_targets() {
    let registry = registry();
    for seed in 0..10_000u64 {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&seed.to_be_bytes());
        drop(
            registry
                .acquire(
                    owner(),
                    BlobLeaseTarget::Variant(BlobVariantId::from_bytes(bytes)),
                    BlobLeaseKind::ApplicationPageRead,
                )
                .expect("sequential bounded page lease"),
        );
    }
    assert_eq!(registry.total_active(), 0);
    assert_eq!(registry.stored_entries(), 0);
}

#[test]
fn blob_delete_candidate_watch_stays_charged_through_provisional_admission() {
    let registry = registry();
    let active = registry
        .acquire(owner(), variant(0x60), BlobLeaseKind::ApplicationPageRead)
        .expect("unrelated active lease");
    let watched = registry
        .snapshot(owner(), variant(0x61))
        .expect("first exact watch");
    assert_eq!(registry.active_watches(), 1);
    let admission = registry
        .try_mark_delete_pending(watched)
        .expect("provisional admission");
    assert_eq!(registry.active_watches(), 1);
    assert!(registry.stored_entries() <= registry.total_active() + 1);
    assert!(matches!(
        registry.snapshot(owner(), variant(0x62)),
        Err(BlobLeaseAcquireError::Capacity)
    ));

    drop(admission);
    assert_eq!(registry.active_watches(), 0);
    assert_eq!(registry.stored_entries(), registry.total_active());
    let committed = registry
        .snapshot(owner(), variant(0x62))
        .and_then(|snapshot| registry.try_mark_delete_pending(snapshot))
        .expect("rollback releases watch slot");
    assert_eq!(registry.active_watches(), 1);
    committed
        .durable_committed()
        .expect("durable commit releases watch slot");
    assert_eq!(registry.active_watches(), 0);
    drop(active);
    assert_eq!(registry.stored_entries(), 0);
    drop(
        registry
            .snapshot(owner(), variant(0x63))
            .expect("commit releases watch slot"),
    );
    assert_eq!(registry.active_watches(), 0);
    assert_eq!(registry.stored_entries(), 0);
}

#[test]
fn blob_delete_admission_drop_restores_target_before_image() {
    let registry = registry();
    let target = variant(0x23);
    let before = registry.snapshot(owner(), target).expect("snapshot");
    let admission = registry
        .try_mark_delete_pending(before)
        .expect("provisional admission");
    assert!(matches!(
        registry.acquire(owner(), target, BlobLeaseKind::ApplicationPageRead),
        Err(BlobLeaseAcquireError::DeletePending)
    ));
    drop(admission);
    assert_eq!(registry.stored_entries(), 0);
    drop(
        registry
            .acquire(owner(), target, BlobLeaseKind::ApplicationPageRead)
            .expect("rollback restores acquisition"),
    );
}

#[test]
fn blob_lease_kind_counts_are_exact_per_target_and_class() {
    let registry = registry();
    let first = variant(0x41);
    let second = variant(0x42);
    let first_page = registry
        .acquire(owner(), first, BlobLeaseKind::ApplicationPageRead)
        .expect("first page");
    let second_page = registry
        .acquire(owner(), second, BlobLeaseKind::ApplicationPageRead)
        .expect("second page");

    assert_eq!(
        registry.active_leases_of_kind(owner(), first, BlobLeaseKind::ApplicationPageRead),
        1
    );
    assert_eq!(
        registry.active_leases_of_kind(owner(), second, BlobLeaseKind::ApplicationPageRead),
        1
    );
    assert_eq!(
        registry.active_leases_of_kind(owner(), first, BlobLeaseKind::CarrierRange),
        0
    );

    drop((first_page, second_page));
}

#[test]
fn blob_import_lease_precedes_staging_and_survives_until_commit_or_cancel() {
    let registry = registry();
    let target = variant(5);
    let lease = registry
        .acquire(owner(), target, BlobLeaseKind::LocalImport)
        .expect("lease before durable staging");
    assert_eq!(registry.active_leases(owner(), target), 1);
    let during = registry.snapshot(owner(), target).expect("snapshot");
    assert!(matches!(
        registry.try_mark_delete_pending(during),
        Err(BlobLeaseAcquireError::ActiveLeases)
    ));
    drop(lease);
    assert_eq!(registry.active_leases(owner(), target), 0);
}
