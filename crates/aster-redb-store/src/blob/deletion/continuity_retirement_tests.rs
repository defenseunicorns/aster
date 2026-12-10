use super::*;
use crate::Store;
use redb::ReadableDatabase;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "aster-continuity-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn sample(clock: u8, tick_ms: u64) -> CustodySample {
    CustodySample {
        clock_id: [clock; 16],
        tick_ms,
    }
}

#[derive(Debug, PartialEq)]
struct DeletionImage {
    metadata: Vec<(String, u64)>,
    continuity: Vec<(u8, Vec<u8>)>,
    manifests: Vec<(Vec<u8>, Vec<u8>)>,
    chunks: Vec<(Vec<u8>, Vec<u8>)>,
}

fn deletion_image(read: &redb::ReadTransaction) -> DeletionImage {
    DeletionImage {
        metadata: read
            .open_table(BLOB_DELETION_METADATA)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (key.value().to_owned(), value.value())
            })
            .collect(),
        continuity: read
            .open_table(BLOB_DELETION_CONTINUITY)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (key.value(), value.value().to_vec())
            })
            .collect(),
        manifests: read
            .open_table(BLOB_DELETION_MANIFESTS)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (key.value().to_vec(), value.value().to_vec())
            })
            .collect(),
        chunks: read
            .open_table(BLOB_DELETION_CHUNKS)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (key.value().to_vec(), value.value().to_vec())
            })
            .collect(),
    }
}

fn rejected<T>(result: Result<T, StoreError>) -> bool {
    matches!(
        result,
        Err(StoreError::Blob(BlobStoreError::SchemaInvariant(_)))
    )
}

#[test]
fn retired_records_reject_without_repair() {
    let directory = TestDirectory::new();
    let mut outcomes = Vec::new();
    for (version, length) in [(1u8, 33usize), (2, 34), (3, 35)] {
        // Complete minimal historical records, not truncated current records.
        let mut encoded = vec![0; length];
        encoded[0] = version;
        encoded[1..9].copy_from_slice(&7u64.to_be_bytes());
        encoded[9..25].fill(0x11);
        encoded[25..33].copy_from_slice(&100u64.to_be_bytes());
        let path = directory.0.join(format!("{version}.redb"));
        let store = Store::open(&path).unwrap();
        let write = store.database.begin_write().unwrap();
        write
            .open_table(BLOB_DELETION_CONTINUITY)
            .unwrap()
            .insert(CONTINUITY_KEY, encoded.as_slice())
            .unwrap();
        write
            .open_table(BLOB_DELETION_METADATA)
            .unwrap()
            .insert(BLOB_DELETION_MAINTENANCE_TURN, 17)
            .unwrap();
        write.commit().unwrap();
        let before = deletion_image(&store.database.begin_read().unwrap());
        let read_rejected = rejected(audit_blob_deletion_read(
            &store.database.begin_read().unwrap(),
            None,
        ));
        let write = store.database.begin_write().unwrap();
        let write_rejected = rejected(audit_blob_deletion_write(&write, None));
        let observation_rejected = rejected(observe_blob_deletion_continuity_write(
            &write,
            sample(0x11, 110),
        ));
        let checkpoint_rejected = rejected(checkpoint_blob_deletion_ages_write(
            &write,
            sample(0x11, 120),
            1,
            1024,
        ));
        if write_rejected && observation_rejected && checkpoint_rejected {
            // Even a caller committing after rejection must not persist a repair.
            write.commit().unwrap();
        } else {
            write.abort().unwrap();
        }
        assert_eq!(
            deletion_image(&store.database.begin_read().unwrap()),
            before
        );
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        let inspection_rejected = rejected(Store::inspect_existing(&path));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let reopen_rejected = rejected(Store::open(&path));
        let database = redb::Builder::new().open_read_only(&path).unwrap();
        assert_eq!(deletion_image(&database.begin_read().unwrap()), before);
        outcomes.push((
            version,
            [
                read_rejected,
                write_rejected,
                observation_rejected,
                checkpoint_rejected,
                inspection_rejected,
                reopen_rejected,
            ],
        ));
    }
    assert_eq!(
        outcomes,
        vec![(1, [true; 6]), (2, [true; 6]), (3, [true; 6])]
    );
}

#[test]
fn current_store_reopens_and_continues_observation() {
    let directory = TestDirectory::new();
    let path = directory.0.join("current.redb");
    let store = Store::open(&path).unwrap();
    let write = store.database.begin_write().unwrap();
    assert_eq!(
        observe_blob_deletion_continuity_write(&write, sample(1, 100)).unwrap(),
        BlobDeletionContinuity {
            generation: 1,
            last_sample: sample(1, 100)
        }
    );
    write.commit().unwrap();
    let image = deletion_image(&store.database.begin_read().unwrap());
    assert_eq!(image.continuity[0].1[0], 4);
    assert_eq!(image.continuity[0].1.len(), 43);
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    Store::inspect_existing(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let store = Store::open(&path).unwrap();
    let write = store.database.begin_write().unwrap();
    assert_eq!(
        observe_blob_deletion_continuity_write(&write, sample(1, 140)).unwrap(),
        BlobDeletionContinuity {
            generation: 1,
            last_sample: sample(1, 140)
        }
    );
    assert_eq!(
        checkpoint_blob_deletion_ages_write(&write, sample(1, 150), 1, 1024).unwrap(),
        BlobDeletionAgeMaintenanceProgress::default()
    );
    assert_eq!(
        audit_blob_deletion_write(&write, None).unwrap(),
        BlobDeletionAudit::default()
    );
    write.commit().unwrap();
    let read = store.database.begin_read().unwrap();
    assert_eq!(
        audit_blob_deletion_read(&read, None).unwrap(),
        BlobDeletionAudit::default()
    );
    assert_eq!(
        decode_continuity_state(&deletion_image(&read).continuity[0].1).unwrap(),
        BlobDeletionContinuityState {
            current: BlobDeletionContinuity {
                generation: 1,
                last_sample: sample(1, 150)
            },
            transition: None,
            pending: None,
            deferred: 0,
        }
    );
}

#[test]
fn current_full_state_resumes_bounded_checkpointing() {
    let directory = TestDirectory::new();
    let path = directory.0.join("resume.redb");
    let database = redb::Database::create(&path).unwrap();
    let mut manifests: Vec<_> = [1u8, 2, 3]
        .into_iter()
        .map(|id| {
            let blob_id = BlobId::from_bytes([id; 32]);
            BlobDeletionManifest {
                variant_id: BlobVariantId::for_content(blob_id, &[8; 32], 1),
                blob_id,
                content_group: [8; 32],
                epoch: 1,
                physical_lineage: [9; 32],
                owner_binding: [10; 32],
                lineage_fence: super::super::lifecycle::LineageFence::new([9; 32], [10; 32])
                    .encode()
                    .to_vec(),
                original_import: vec![0],
                finalized_root: None,
                phase: BlobDeletionPhase::DirectoryDeletePending,
                retry: BlobDeletionRetry::default(),
                age: BlobDeletionAge {
                    cumulative_age_ms: 0,
                    checkpoint: None,
                    continuity_generation: 0,
                    continuity_lost: false,
                },
                totals: BlobDeletionTotals {
                    chunks: 0,
                    queued: 0,
                    deleted: 0,
                    charged_variants: 1,
                    charged_files: 0,
                    charged_reserved_bytes: 0,
                    charged_committed_bytes: 0,
                },
                chunks: Vec::new(),
            }
        })
        .collect();
    manifests.sort_by_key(|manifest| manifest.variant_id);
    manifests[0].age = BlobDeletionAge {
        cumulative_age_ms: 27,
        checkpoint: Some(sample(2, 20)),
        continuity_generation: 2,
        continuity_lost: true,
    };
    manifests[1].age = BlobDeletionAge {
        cumulative_age_ms: 7,
        checkpoint: Some(sample(1, 100)),
        continuity_generation: 1,
        continuity_lost: false,
    };
    manifests[2].age = BlobDeletionAge {
        cumulative_age_ms: 0,
        checkpoint: None,
        continuity_generation: 3,
        continuity_lost: true,
    };
    let initial = BlobDeletionContinuityState {
        current: BlobDeletionContinuity {
            generation: 2,
            last_sample: sample(2, 20),
        },
        transition: Some(BlobDeletionContinuityTransition {
            previous: BlobDeletionContinuity {
                generation: 1,
                last_sample: sample(1, 110),
            },
            anchor: sample(2, 10),
            after: Some(manifests[0].variant_id),
            remaining: 1,
        }),
        pending: Some(BlobDeletionPendingContinuity {
            current: BlobDeletionContinuity {
                generation: 3,
                last_sample: sample(3, 30),
            },
            anchor: sample(3, 5),
            remaining: 2,
        }),
        deferred: 1,
    };
    let encoded = encode_continuity_state(initial).unwrap();
    assert_eq!(encoded[0], 4);
    assert_eq!(encoded.len(), 204);
    assert_eq!(decode_continuity_state(&encoded).unwrap(), initial);
    let write = database.begin_write().unwrap();
    // This fixture exercises private checkpoint seams, not whole-store audit.
    write.open_table(BLOB_DELETION_METADATA).unwrap();
    write.open_table(BLOB_DELETION_CHUNKS).unwrap();
    for manifest in &manifests {
        write
            .open_table(BLOB_DELETION_MANIFESTS)
            .unwrap()
            .insert(
                manifest.variant_id.as_bytes().as_slice(),
                encode_manifest_record(manifest).unwrap().as_slice(),
            )
            .unwrap();
    }
    store_blob_deletion_continuity_state(&write, initial).unwrap();
    write.commit().unwrap();
    let before = deletion_image(&database.begin_read().unwrap());
    drop(database);
    let database = redb::Database::open(&path).unwrap();
    assert_eq!(deletion_image(&database.begin_read().unwrap()), before);
    let promoted = BlobDeletionContinuityState {
        current: BlobDeletionContinuity {
            generation: 3,
            last_sample: sample(3, 40),
        },
        transition: Some(BlobDeletionContinuityTransition {
            previous: initial.current,
            anchor: sample(3, 5),
            after: None,
            remaining: 2,
        }),
        pending: None,
        deferred: 1,
    };
    let row_bytes = 32 + encode_manifest_record(&manifests[1]).unwrap().len() as u64;
    for commit in [false, true] {
        let write = database.begin_write().unwrap();
        assert_eq!(
            checkpoint_blob_deletion_ages_write(&write, sample(3, 40), 1, row_bytes).unwrap(),
            BlobDeletionAgeMaintenanceProgress {
                rows_examined: 1,
                bytes_examined: row_bytes,
                has_more: true
            }
        );
        assert_eq!(
            blob_deletion_continuity_state_write(&write).unwrap(),
            Some(promoted)
        );
        let table = write.open_table(BLOB_DELETION_MANIFESTS).unwrap();
        for (index, manifest) in manifests.iter().enumerate() {
            let mut expected = manifest.clone();
            if index == 1 {
                expected.age = manifests[0].age;
            }
            assert_eq!(
                table
                    .get(manifest.variant_id.as_bytes().as_slice())
                    .unwrap()
                    .unwrap()
                    .value(),
                encode_manifest_record(&expected).unwrap()
            );
        }
        drop(table);
        if commit {
            write.commit().unwrap();
        } else {
            write.abort().unwrap();
            assert_eq!(deletion_image(&database.begin_read().unwrap()), before);
        }
    }
    drop(database);
    let database = redb::Database::open(&path).unwrap();
    let write = database.begin_write().unwrap();
    assert_eq!(
        blob_deletion_continuity_state_write(&write).unwrap(),
        Some(promoted)
    );
    write.abort().unwrap();
    for (index, manifest) in manifests.iter_mut().take(2).enumerate() {
        let write = database.begin_write().unwrap();
        assert_eq!(
            checkpoint_blob_deletion_ages_write(&write, sample(3, 40), 1, row_bytes).unwrap(),
            BlobDeletionAgeMaintenanceProgress {
                rows_examined: 1,
                bytes_examined: row_bytes,
                has_more: index == 0
            }
        );
        let expected = BlobDeletionContinuityState {
            transition: if index == 0 {
                Some(BlobDeletionContinuityTransition {
                    after: Some(manifest.variant_id),
                    remaining: 1,
                    ..promoted.transition.unwrap()
                })
            } else {
                None
            },
            ..promoted
        };
        assert_eq!(
            blob_deletion_continuity_state_write(&write).unwrap(),
            Some(expected)
        );
        manifest.age = BlobDeletionAge {
            cumulative_age_ms: 62,
            checkpoint: Some(sample(3, 40)),
            continuity_generation: 3,
            continuity_lost: true,
        };
        write.commit().unwrap();
    }
    let read = database.begin_read().unwrap();
    let image = deletion_image(&read);
    assert_eq!(image.manifests.len(), manifests.len());
    for ((_, encoded), expected) in image.manifests.iter().zip(&manifests) {
        assert_eq!(encoded, &encode_manifest_record(expected).unwrap());
    }
}

#[test]
fn current_record_requires_complete_encoding() {
    let current = BlobDeletionContinuity {
        generation: 2,
        last_sample: sample(0x82, 9),
    };
    let state = BlobDeletionContinuityState {
        current,
        transition: Some(BlobDeletionContinuityTransition {
            previous: BlobDeletionContinuity {
                generation: 1,
                last_sample: sample(0x81, 40),
            },
            anchor: sample(0x82, 3),
            after: Some(BlobVariantId::from_bytes([0x55; 32])),
            remaining: 2,
        }),
        pending: Some(BlobDeletionPendingContinuity {
            current: BlobDeletionContinuity {
                generation: 3,
                last_sample: sample(0x83, 17),
            },
            anchor: sample(0x83, 11),
            remaining: 4,
        }),
        deferred: 5,
    };
    let encoded = encode_continuity_state(state).unwrap();
    assert_eq!(encoded[0], 4);
    assert_eq!(decode_continuity_state(&encoded).unwrap(), state);
    assert!(rejected(decode_continuity_state(
        &encoded[..encoded.len() - 1]
    )));
    let mut trailing = encoded;
    trailing.push(0);
    assert!(rejected(decode_continuity_state(&trailing)));
}
