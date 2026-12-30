use super::*;

#[test]
fn upload_reopen_discards_torn_unprojected_pack_tails() {
    // Audit must stop at durable progress; the next append may have torn at
    // either its length prefix or ciphertext, before any new checkpoint.
    for projected in [false, true] {
        for tail in [&[0][..], &[0, 0, 0][..], &[0, 0, 0, 64, 1, 2][..]] {
            let fixture = fixture("torn-pack-tail", 0x61, BlobDepotLimits::DEFAULT);
            let request = request(&fixture, b"torn-pack-tail", 2_097_152);
            let policy = fixture.store.control_policy_snapshot().expect("policy");
            let (reservation, initial) = fixture
                .store
                .reserve_blob_upload_with_policy(&policy, &request)
                .expect("reserve");
            let identity = reservation.pack_identity();
            let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
            let checkpoint = if projected {
                let mut writer =
                    BlobPackWriter::open_projected_upload_pinned(&root, &identity, None)
                        .expect("initial writer");
                let sealer = BlobStreamSegmentSealer::from_test_key(
                    *identity.upload_id().as_bytes(),
                    *identity.request_digest(),
                    reservation.content_epoch(),
                    [0x91; 32],
                    [0x92; 12],
                );
                let (segment, leaves) = sealer
                    .seal(
                        BlobStreamPlainPartition::new(
                            *identity.upload_id().as_bytes(),
                            *identity.request_digest(),
                            reservation.content_epoch(),
                            0,
                            0,
                            request.total_len,
                            vec![0x5a; aster_mesh::BLOB_STREAM_SEGMENT_BYTES],
                        )
                        .expect("first full partition"),
                    )
                    .expect("seal first segment");
                writer
                    .append(&segment, leaves)
                    .expect("append first segment");
                let durable = writer.checkpoint().expect("sync first segment");
                fixture
                    .store
                    .checkpoint_blob_upload(&policy, &reservation, initial, durable)
                    .expect("project first segment")
            } else {
                initial
            };
            let pack_path = root.test_upload_path(&identity);
            let data_path = pack_path.join("segments.pack");
            let prefix = fs::read(&data_path).expect("committed prefix");
            let mut data = OpenOptions::new()
                .append(true)
                .open(&data_path)
                .expect("pack");
            data.write_all(tail).expect("torn append");
            data.sync_all().expect("sync torn tail");
            drop(data);
            drop(root);
            let authority = fixture.publisher.mission_authority_id();
            drop(fixture.store);
            let before = upload_artifact_snapshot(&pack_path);
            Store::inspect_existing(fixture.root.database())
                .expect("read-only audit ignores unprojected torn tail");
            assert_eq!(upload_artifact_snapshot(&pack_path), before);
            let reopened = Store::open_for_mission(fixture.root.database(), authority)
                .expect("torn unprojected append cannot prevent reopen");
            let (resumed, exact) = reopened
                .resume_blob_upload(&request.owner)
                .expect("resume")
                .expect("durable upload remains");
            assert_eq!(
                exact, checkpoint,
                "tail cannot invent acknowledged progress"
            );
            let root = PinnedBlobPackRoot::open(&reopened).expect("reopened root");
            let writer = BlobPackWriter::open_projected_upload_pinned(
                &root,
                &resumed.pack_identity(),
                exact.durable_pack_checkpoint(),
            )
            .expect("resume truncates only unprojected tail");
            assert_eq!(
                writer.plaintext_offset(),
                checkpoint.durable_plaintext_offset()
            );
            assert_eq!(fs::read(data_path).expect("resumed pack"), prefix);
        }
    }
}

fn empty_upload_pack_directory(path: &Path) {
    for entry in fs::read_dir(path).expect("pack entries") {
        fs::remove_file(entry.expect("entry").path()).expect("unlink pack artifact");
    }
    fs::File::open(path)
        .expect("directory")
        .sync_all()
        .expect("sync empty directory");
}

#[test]
fn upload_reopen_recovers_empty_cleanup_directory() {
    let fixture = fixture("empty-cleanup-directory", 0x62, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"empty-cleanup-directory", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, _) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve");
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let identity = reservation.pack_identity();
    let pack_path = root.test_upload_path(&identity);
    crate::blob::pack::stage_upload_pack_cleanup(&root, &identity)
        .expect("durable abort cleanup intent");
    // Crash after the last synced unlink, before rmdir/row removal.
    empty_upload_pack_directory(&pack_path);
    drop(root);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let before = upload_pack_tree_snapshot(&fixture.root);
    Store::inspect_existing(fixture.root.database()).expect("inspect cleanup gap");
    assert_eq!(upload_pack_tree_snapshot(&fixture.root), before);
    let reopened = Store::open_for_mission(fixture.root.database(), authority)
        .expect("exact cleanup intent recovers empty directory");
    assert!(!pack_path.exists());
    assert!(
        reopened
            .resume_blob_upload(&request.owner)
            .expect("resume")
            .is_none()
    );
    assert_eq!(
        cleanup_marker_count(&upload_pack_root_snapshot(&fixture.root)),
        0
    );
    reopened
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("same operation can reserve a fresh pack after completed abort");
}

#[test]
fn upload_reopen_recovers_empty_reservation_directory() {
    let fixture = fixture(
        "empty-reservation-directory",
        0x63,
        BlobDepotLimits::DEFAULT,
    );
    let request = request(&fixture, b"empty-reservation-directory", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    inject_test_fault(&fixture.store, UploadFaultPoint::ReservationPackSynced);
    fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect_err("crash before upload row commits");
    let digest = request_digest_for(&request).expect("request digest");
    let identity = BlobPackIdentity::new(
        upload_id_for(&request.owner, digest).expect("upload ID"),
        digest,
        request.total_len,
    );
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let pack_path = root.test_upload_path(&identity);
    // Same physical state as a crash after mkdir and before marker install.
    empty_upload_pack_directory(&pack_path);
    drop(root);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let before = upload_pack_tree_snapshot(&fixture.root);
    Store::inspect_existing(fixture.root.database()).expect("inspect reservation gap");
    assert_eq!(upload_pack_tree_snapshot(&fixture.root), before);
    let reopened = Store::open_for_mission(fixture.root.database(), authority)
        .expect("exact reservation intent recovers empty directory");
    assert!(!pack_path.exists());
    let (reservation, _) = reopened
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reservation retry succeeds");
    assert_eq!(reservation.pack_identity(), identity);
}

#[test]
fn upload_reopen_accepts_empty_lifecycle_deletion_directory() {
    let fixture = fixture("empty-lifecycle-directory", 0x65, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"empty-lifecycle-directory", 1_024);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, initial, open) = reserve_profile5(&fixture, &request);
    let completed = complete_profile5_pack(&fixture, &policy, &reservation, initial, &open, 0x5a);
    let publication = profile5_publication(&fixture, &open, &completed);
    let outcome = fixture
        .store
        .commit_profile5_publication_once_with_policy(
            &policy,
            &reservation,
            &completed,
            &publication,
            publication.publication().final_custody(),
        )
        .expect("promote native pack");
    let variant = outcome.blob().variant_id;
    let budget = crate::blob::lifecycle::BlobMaintenanceBudget::new(256, 8, 32 * 1024 * 1024)
        .expect("maintenance budget");
    for turn in 0..64 {
        fixture
            .store
            .run_blob_maintenance_turn_with_sample(
                budget,
                (turn == 0).then_some(CustodySample {
                    clock_id: [0x31; 16],
                    tick_ms: 100_100,
                }),
            )
            .expect("retire finite publication");
        if matches!(
            fixture
                .store
                .blob_for_owner_with_policy(&policy, &request.owner),
            Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
        ) {
            break;
        }
    }
    fixture
        .store
        .test_admit_blob_deletion_manifest(variant)
        .expect("admit native pack deletion");
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let pack_path = root.test_upload_path(&reservation.pack_identity());
    empty_upload_pack_directory(&pack_path);
    drop(root);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    let before = upload_pack_tree_snapshot(&fixture.root);
    Store::inspect_existing(fixture.root.database()).expect("inspect lifecycle deletion gap");
    assert_eq!(upload_pack_tree_snapshot(&fixture.root), before);
    let reopened = Store::open_for_mission(fixture.root.database(), authority)
        .expect("durable deletion manifest authorizes empty pack directory");
    // Deletion keeps its exact durable evidence until maintenance finalizes.
    let report = reopened
        .run_blob_capacity_gc(budget, None)
        .expect("finish physical deletion");
    assert_eq!(report.manifests_finalized, 1);
    assert!(!pack_path.exists());
}

#[test]
fn upload_reopen_rejects_unauthorized_markerless_directories() {
    for damage in [
        "no-authority",
        "wrong-cleanup",
        "wrong-reservation",
        "foreign-file",
        "live-reservation",
    ] {
        let fixture = fixture(damage, 0x64, BlobDepotLimits::DEFAULT);
        let request = request(&fixture, damage.as_bytes(), 1_024);
        let policy = fixture.store.control_policy_snapshot().expect("policy");
        let (reservation, _) = fixture
            .store
            .reserve_blob_upload_with_policy(&policy, &request)
            .expect("reserve");
        let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
        let identity = reservation.pack_identity();
        let pack_path = root.test_upload_path(&identity);
        empty_upload_pack_directory(&pack_path);
        match damage {
            "no-authority" => {}
            "wrong-cleanup" => {
                let wrong =
                    BlobPackIdentity::new(identity.upload_id(), [0x99; 32], request.total_len);
                crate::blob::pack::stage_upload_pack_cleanup(&root, &wrong).expect("wrong cleanup");
            }
            "wrong-reservation" => {
                let wrong =
                    BlobPackIdentity::new(identity.upload_id(), [0x99; 32], request.total_len);
                crate::blob::pack::stage_upload_pack_reservation(&root, &wrong)
                    .expect("wrong reservation");
            }
            "foreign-file" => {
                crate::blob::pack::stage_upload_pack_cleanup(&root, &identity).expect("cleanup");
                fs::write(pack_path.join("foreign"), b"preserve").expect("foreign file");
            }
            "live-reservation" => {
                crate::blob::pack::stage_upload_pack_reservation(&root, &identity)
                    .expect("reservation");
            }
            _ => unreachable!(),
        }
        drop(root);
        let authority = fixture.publisher.mission_authority_id();
        drop(fixture.store);
        let before = upload_pack_tree_snapshot(&fixture.root);
        assert!(
            Store::inspect_existing(fixture.root.database()).is_err(),
            "{damage}"
        );
        assert!(
            Store::open_for_mission(fixture.root.database(), authority).is_err(),
            "{damage}"
        );
        assert_eq!(upload_pack_tree_snapshot(&fixture.root), before, "{damage}");
    }
}

#[test]
fn upload_pack_audit_is_bidirectional_exact_and_non_mutating() {
    for damage in [
        "absent-directory",
        "missing-marker",
        "missing-journals",
        "truncated-data",
        "replaced-data",
        "checkpoint-mismatch",
    ] {
        let fixture = fixture(
            &format!("pack-audit-{damage}"),
            0x48,
            BlobDepotLimits::DEFAULT,
        );
        let plaintext = vec![0x5a; 4_096];
        let request = request(&fixture, damage.as_bytes(), plaintext.len() as u64);
        let policy = fixture.store.control_policy_snapshot().expect("policy");
        let (reservation, initial) = fixture
            .store
            .reserve_blob_upload_with_policy(&policy, &request)
            .expect("reserve audited upload");
        let durable = append_real_upload_pack(&fixture, &reservation, &plaintext);
        fixture
            .store
            .checkpoint_blob_upload(&policy, &reservation, initial, durable.clone())
            .expect("project audited upload checkpoint");
        let pack_root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
        let pack_path = pack_root.test_upload_path(&reservation.pack_identity());
        drop(pack_root);
        let authority = fixture.publisher.mission_authority_id();
        drop(fixture.store);

        match damage {
            "absent-directory" => fs::remove_dir_all(&pack_path).expect("remove upload pack"),
            "missing-marker" => {
                fs::remove_file(pack_path.join(".aster-upload-v1")).expect("remove upload marker")
            }
            "missing-journals" => {
                for name in ["checkpoint.0", "checkpoint.1"] {
                    if pack_path.join(name).exists() {
                        fs::remove_file(pack_path.join(name)).expect("remove checkpoint");
                    }
                }
            }
            "truncated-data" => OpenOptions::new()
                .write(true)
                .open(pack_path.join("segments.pack"))
                .expect("open pack for truncation")
                .set_len(durable.pack_len() - 1)
                .expect("truncate pack"),
            "replaced-data" => {
                let mut pack = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(pack_path.join("segments.pack"))
                    .expect("open pack for replacement");
                let ciphertext_offset = crate::blob::pack::PACK_HEADER_LEN
                    + 4
                    + (BLOB_STREAM_SEGMENT_ENCODED_OVERHEAD_BYTES - 16) as u64;
                pack.seek(SeekFrom::Start(ciphertext_offset))
                    .expect("seek first ciphertext byte");
                let mut byte = [0];
                pack.read_exact(&mut byte).expect("read ciphertext byte");
                byte[0] ^= 0x80;
                pack.seek(SeekFrom::Start(ciphertext_offset))
                    .expect("rewind ciphertext byte");
                pack.write_all(&byte).expect("replace ciphertext byte");
                pack.sync_all().expect("sync replacement");
            }
            "checkpoint-mismatch" => {
                let projected = if durable.generation().is_multiple_of(2) {
                    "checkpoint.0"
                } else {
                    "checkpoint.1"
                };
                fs::remove_file(pack_path.join(projected))
                    .expect("remove exact projected checkpoint");
            }
            _ => unreachable!(),
        }
        let before = upload_artifact_snapshot(&pack_path);
        let database_before = fs::read(fixture.root.database()).expect("database bytes");
        assert!(
            Store::inspect_existing(fixture.root.database()).is_err(),
            "{damage}"
        );
        assert_eq!(upload_artifact_snapshot(&pack_path), before, "{damage} RO");
        assert_eq!(
            fs::read(fixture.root.database()).expect("database after RO"),
            database_before,
            "{damage} RO database"
        );
        assert!(
            Store::open_for_mission(fixture.root.database(), authority).is_err(),
            "{damage}"
        );
        assert_eq!(upload_artifact_snapshot(&pack_path), before, "{damage} RW");
    }
}

#[test]
fn upload_restart_restores_exact_request_and_checkpoint() {
    // Break caught: reconstructing an upload from current policy loses its
    // immutable request or advances beyond the store-projected journal.
    let mut fixture = fixture("restart", 0x31, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"restart-owner", 4_096);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, initial) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    assert_eq!(reservation.request(), &request);
    assert_eq!(reservation.control_policy(), &policy);
    assert_eq!(reservation.content_epoch(), 1);
    assert!(reservation.staging_charge_bytes() > request.total_len);
    assert!(reservation.conversion_overhead_bytes() > 0);
    assert_eq!(
        reservation.reserved_bytes(),
        reservation
            .staging_charge_bytes()
            .checked_add(request.total_len)
            .and_then(|value| value.checked_add(reservation.conversion_overhead_bytes()))
            .expect("bounded upload charge")
    );
    assert_eq!(initial.credit_consumed_bytes(), 0);
    assert_eq!(
        initial.credit_remaining_bytes(),
        reservation.reserved_bytes()
    );

    let pack_root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    let mut writer = BlobPackWriter::open_projected_upload_pinned(
        &pack_root,
        &reservation.pack_identity(),
        None,
    )
    .expect("open initial upload pack");
    let durable = writer.checkpoint().expect("durable pack checkpoint");

    // The journal may lead redb, but restart must not invent that progress.
    drop(writer);
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("reopen before projection");
    let (restarted, checkpoint) = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("resume before projection")
        .expect("upload remains");
    assert_eq!(restarted.request(), &request);
    assert_eq!(checkpoint, initial);

    assert!(
        fixture
            .store
            .checkpoint_blob_upload(&policy, &restarted, checkpoint.clone(), durable)
            .is_err(),
        "pre-restart checkpoint capability must not cross Stores"
    );
    let pack_root = PinnedBlobPackRoot::open(&fixture.store).expect("reopened pack root");
    let mut writer = BlobPackWriter::open_projected_upload_pinned(
        &pack_root,
        &restarted.pack_identity(),
        checkpoint.durable_pack_checkpoint(),
    )
    .expect("restore exact projected pack");
    let durable = writer.checkpoint().expect("rebound durable checkpoint");
    let projected = fixture
        .store
        .checkpoint_blob_upload(&policy, &restarted, checkpoint, durable.clone())
        .expect("project durable checkpoint");
    assert_eq!(projected.generation(), durable.generation());
    assert_eq!(projected.durable_pack_len(), durable.pack_len());

    drop(writer);
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("reopen projected upload");
    let (restarted, exact) = fixture
        .store
        .resume_blob_upload(&request.owner)
        .expect("resume projected")
        .expect("upload remains projected");
    assert_eq!(restarted.request(), &request);
    assert_eq!(restarted.control_policy(), &policy);
    assert_eq!(exact, projected);
    let pack_root = PinnedBlobPackRoot::open(&fixture.store).expect("reopen pack root");
    let writer = BlobPackWriter::open_projected_upload_pinned(
        &pack_root,
        &restarted.pack_identity(),
        exact.durable_pack_checkpoint(),
    )
    .expect("reopen exact projected pack");
    assert_eq!(writer.next_index(), durable.next_index());
    assert_eq!(writer.plaintext_offset(), durable.plaintext_offset());
}

#[test]
fn store_reopen_accepts_and_new_upload_recreates_torn_unprojected_sidecar() {
    let mut fixture = fixture("torn-unprojected-sidecar", 0x2e, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"torn-unprojected-sidecar", 4_096);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, checkpoint) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    let upload_name = reservation
        .pack_identity()
        .upload_id()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let sidecar = fixture
        .root
        .0
        .join("blob-depot-v1")
        .join("stream-packs-v2")
        .join(upload_name)
        .join("canonical-digests-v1.bin");
    fs::write(&sidecar, b"ASTR").expect("write torn final-name sidecar");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))
            .expect("make torn artifact private");
    }
    let authority = fixture.publisher.mission_authority_id();
    drop(fixture.store);
    fixture.store = Store::open_for_mission(fixture.root.database(), authority)
        .expect("unprojected torn sidecar cannot prevent Store reopen");
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    drop(
        crate::blob::pack::BlobUploadDigestWriter::open_projected_upload_pinned(
            &root,
            &reservation.pack_identity(),
            checkpoint.durable_pack_checkpoint(),
        )
        .expect("new upload recreates torn sidecar atomically"),
    );
    assert_eq!(
        fs::metadata(sidecar).expect("recreated sidecar").len(),
        crate::blob::pack::UPLOAD_DIGEST_HEADER_LEN
    );
}

#[cfg(unix)]
#[test]
fn digest_sidecar_enforces_the_documented_local_private_boundary() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

    let fixture = fixture("digest-private-boundary", 0x2d, BlobDepotLimits::DEFAULT);
    let request = request(&fixture, b"digest-private-boundary", 4_096);
    let policy = fixture.store.control_policy_snapshot().expect("policy");
    let (reservation, checkpoint) = fixture
        .store
        .reserve_blob_upload_with_policy(&policy, &request)
        .expect("reserve upload");
    let root = PinnedBlobPackRoot::open(&fixture.store).expect("pack root");
    drop(
        crate::blob::pack::BlobUploadDigestWriter::open_projected_upload_pinned(
            &root,
            &reservation.pack_identity(),
            checkpoint.durable_pack_checkpoint(),
        )
        .expect("create sidecar"),
    );
    let upload_name = reservation
        .pack_identity()
        .upload_id()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let sidecar = fixture
        .root
        .0
        .join("blob-depot-v1")
        .join("stream-packs-v2")
        .join(upload_name)
        .join("canonical-digests-v1.bin");
    let metadata = fs::metadata(&sidecar).expect("sidecar metadata");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(metadata.nlink(), 1);

    let target = fixture.root.0.join("digest-sidecar-target");
    fs::write(
        &target,
        vec![0_u8; crate::blob::pack::UPLOAD_DIGEST_HEADER_LEN as usize],
    )
    .expect("symlink target");
    fs::remove_file(&sidecar).expect("remove sidecar");
    symlink(&target, &sidecar).expect("install hostile symlink");
    assert!(
        crate::blob::pack::BlobUploadDigestWriter::open_projected_upload_pinned(
            &root,
            &reservation.pack_identity(),
            checkpoint.durable_pack_checkpoint(),
        )
        .is_err(),
        "O_NOFOLLOW must reject a sidecar symlink even without a projection"
    );
}
