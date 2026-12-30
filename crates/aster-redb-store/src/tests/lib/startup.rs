use super::*;

#[test]
fn numbered_startup_recovers_unclean_stores_but_preserves_unclean_legacy_bytes() {
    const CHILD_PATH: &str = "ASTER_NUMBERED_PREFLIGHT_CHILD_PATH";
    const CHILD_LEGACY: &str = "ASTER_NUMBERED_PREFLIGHT_CHILD_LEGACY";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let store = Store::open_numbered_for_mission(
            PathBuf::from(path),
            StoreLimits::default(),
            BlobDepotLimits::DEFAULT,
            EventOperationLimits::DEFAULT,
            [1; 32],
        )
        .unwrap();
        let write = store.database.begin_write().unwrap();
        if std::env::var_os(CHILD_LEGACY).is_some() {
            write
                .open_table(event_operation::EVENT_OPERATION_LEDGER_V3)
                .unwrap()
                .insert(b"old-key".as_slice(), b"old-value".as_slice())
                .unwrap();
        } else {
            write
                .open_table(METADATA)
                .unwrap()
                .insert("unclean_publication_fixture", 1)
                .unwrap();
        }
        write.commit().unwrap();
        std::process::exit(0); // deliberately skip redb's clean-close allocator receipt
    }
    for legacy in [false, true] {
        let file = TestFile::new("unclean-numbered-preflight");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", "tests::startup::numbered_startup_recovers_unclean_stores_but_preserves_unclean_legacy_bytes", "--nocapture"]).env(CHILD_PATH, &file.0);
        if legacy {
            child.env(CHILD_LEGACY, "1");
        }
        assert!(child.status().unwrap().success());
        let before = std::fs::read(&file.0).unwrap();
        assert!(matches!(
            redb::Builder::new().open_read_only(&file.0),
            Err(redb::DatabaseError::RepairAborted)
        ));
        let result = Store::require_numbered_publication_compatible(&file.0);
        if legacy {
            assert!(matches!(
                result,
                Err(StoreError::NumberedEventOperation(
                    NumberedEventOperationError::LegacyStoreRequiresFreshState
                ))
            ));
        } else {
            result.unwrap();
        }
        assert_eq!(
            std::fs::read(&file.0).unwrap(),
            before,
            "preflight must never repair the original"
        );
        if !legacy {
            let store = Store::open_numbered_for_mission(
                &file.0,
                StoreLimits::default(),
                BlobDepotLimits::DEFAULT,
                EventOperationLimits::DEFAULT,
                [1; 32],
            )
            .unwrap();
            assert_eq!(
                store.numbered_event_operation_stats().unwrap(),
                NumberedEventOperationStats::default()
            );
        }
    }
}

#[test]
fn numbered_startup_refuses_every_nonempty_legacy_table_without_mutation() {
    for definition in [
        EVENT_OPERATIONS,
        EVENT_OPERATION_WITNESSES,
        event_operation::EVENT_OPERATION_LEDGER_V3,
        event_operation::ACTIVE_OPERATION_BY_EVENT_V1,
    ] {
        let file = TestFile::new("legacy-numbered-startup-refusal");
        let database = redb::Database::create(&file.0).unwrap();
        let write = database.begin_write().unwrap();
        write
            .open_table(definition)
            .unwrap()
            .insert(b"historical-key".as_slice(), b"historical-value".as_slice())
            .unwrap();
        write.commit().unwrap();
        drop(database);
        let before = std::fs::read(&file.0).unwrap();
        assert!(matches!(
            Store::require_numbered_publication_compatible(&file.0),
            Err(StoreError::NumberedEventOperation(
                NumberedEventOperationError::LegacyStoreRequiresFreshState
            ))
        ));
        assert!(matches!(
            Store::open_numbered_for_mission(
                &file.0,
                StoreLimits::default(),
                BlobDepotLimits::DEFAULT,
                EventOperationLimits::DEFAULT,
                [1; 32]
            ),
            Err(StoreError::NumberedEventOperation(
                NumberedEventOperationError::LegacyStoreRequiresFreshState
            ))
        ));
        assert!(matches!(
            Store::open_numbered_with_all_limits_and_blob_lease_limits_for_mission(
                &file.0,
                StoreLimits::default(),
                BlobDepotLimits::DEFAULT,
                EventOperationLimits::DEFAULT,
                BlobLifecycleLimits::default(),
                BlobLeaseLimits::new(2, 3, 4).unwrap(),
                [1; 32]
            ),
            Err(StoreError::NumberedEventOperation(
                NumberedEventOperationError::LegacyStoreRequiresFreshState
            ))
        ));
        assert_eq!(std::fs::read(&file.0).unwrap(), before);
    }
    let absent = TestFile::new("absent-numbered-startup-preflight");
    Store::require_numbered_publication_compatible(&absent.0).unwrap();
    assert!(!absent.0.exists());
    let empty = TestFile::new("empty-numbered-startup-preflight");
    let store = Store::open(&empty.0).unwrap();
    drop(store);
    let before = std::fs::read(&empty.0).unwrap();
    Store::require_numbered_publication_compatible(&empty.0).unwrap();
    assert_eq!(std::fs::read(&empty.0).unwrap(), before);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn process_writer_lock_rejects_second_exact_backing_before_redb_open() {
    let file = TestFile::new("process-writer-lock");
    let first = open_or_create_store_backing(&file.0).expect("first exact backing");
    let _lock = acquire_process_writer_lock(&first.file).expect("first process writer lock");
    first.file.set_len(1).expect("nonempty exact backing");
    let second = open_existing_store_backing(&file.0).expect("second exact backing");

    assert_eq!(first.identity, second.identity);
    assert!(matches!(
        acquire_process_writer_lock(&second.file),
        Err(StoreError::StoreInUse)
    ));
}

#[cfg(unix)]
#[test]
fn writable_store_opens_reject_unsafe_or_ambiguous_backing_files() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let target = TestFile::new("zeroization-backing-policy-target");
    let alias = TestFile::new("zeroization-backing-policy-hardlink");
    let symlink = TestFile::new("zeroization-backing-policy-symlink");
    let services = event_services(0xdb);
    {
        let store = Store::open_for_mission(&target.0, services.authority).expect("policy target");
        let metadata = std::fs::metadata(&target.0).expect("path metadata");
        assert_eq!(
            store.backing_identity().unix_device_inode(),
            Some((metadata.dev(), metadata.ino()))
        );
    }

    std::os::unix::fs::symlink(&target.0, &symlink.0).expect("store symlink");
    assert!(matches!(
        Store::open_for_zeroization(&symlink.0),
        Err(StoreError::StorePath(_))
    ));

    std::fs::hard_link(&target.0, &alias.0).expect("store hard link");
    assert!(matches!(
        Store::open_for_zeroization(&target.0),
        Err(StoreError::StoreBackingInvariant(
            "backing handle must have exactly one filesystem link"
        ))
    ));
    std::fs::remove_file(&alias.0).expect("remove hard link");

    let original_permissions = std::fs::metadata(&target.0)
        .expect("target metadata")
        .permissions();
    let mut writable_permissions = original_permissions.clone();
    writable_permissions.set_mode(original_permissions.mode() | 0o020);
    std::fs::set_permissions(&target.0, writable_permissions).expect("group writable");
    assert!(matches!(
        Store::open_for_zeroization(&target.0),
        Err(StoreError::StoreBackingInvariant(
            "backing handle is group- or world-writable"
        ))
    ));
    std::fs::set_permissions(&target.0, original_permissions).expect("restore permissions");
}

#[test]
fn existing_empty_file_is_never_initialized_by_exact_file_writer_opens() {
    let file = TestFile::new("zeroization-existing-empty");
    std::fs::File::create(&file.0).expect("create empty file");

    assert!(Store::open(&file.0).is_err());
    assert!(matches!(
        Store::recover_zeroization_state(&file.0),
        Err(StoreError::StoreBackingInvariant(
            "existing backing file is empty"
        ))
    ));
    assert!(matches!(
        Store::open_for_zeroization(&file.0),
        Err(StoreError::StoreBackingInvariant(
            "existing backing file is empty"
        ))
    ));
    assert_eq!(
        std::fs::metadata(&file.0).expect("empty metadata").len(),
        0,
        "writer helpers must not let create_file initialize a pre-existing empty file"
    );
}

#[cfg(unix)]
#[test]
fn every_writable_open_requires_parent_barrier_before_store_or_terminal_use() {
    let created = TestFile::new("new-store-parent-sync-observe");
    let created_path = std::path::absolute(&created.0).expect("absolute created path");
    {
        let mut hook = PARENT_SYNC_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *hook = Some(ParentSyncTestHook {
            path: created_path.clone(),
            action: ParentSyncTestAction::Observe,
            invocations: 0,
        });
    }
    let store = Store::open(&created.0).expect("exclusive-new store after parent barrier");
    drop(store);
    {
        let hook = PARENT_SYNC_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            hook.as_ref().expect("observe hook").invocations,
            1,
            "exclusive-new initialization must invoke exactly one parent barrier"
        );
    }
    let store = Store::open(&created.0).expect("existing store reopen");
    drop(store);
    {
        let hook = PARENT_SYNC_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            hook.as_ref().expect("observe hook").invocations,
            2,
            "an existing writable reopen must repeat the exact parent barrier"
        );
    }

    let failed = TestFile::new("new-store-parent-sync-fail");
    let failed_path = std::path::absolute(&failed.0).expect("absolute failed path");
    {
        let mut hook = PARENT_SYNC_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *hook = Some(ParentSyncTestHook {
            path: failed_path,
            action: ParentSyncTestAction::Fail,
            invocations: 0,
        });
    }
    assert!(matches!(
        Store::open(&failed.0),
        Err(StoreError::StorePath(ref error))
            if error.to_string()
                == "injected new-store parent synchronization failure"
    ));
    {
        let hook = PARENT_SYNC_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(hook.as_ref().expect("failure hook").invocations, 1);
    }
    let database = redb::Builder::new()
        .open_read_only(&failed.0)
        .expect("initialized redb after rejected parent barrier");
    let read = database.begin_read().expect("read rejected creation");
    assert_eq!(
        read.list_tables().expect("regular tables").count(),
        0,
        "parent-sync failure must precede every Aster application table"
    );
    assert_eq!(
        read.list_multimap_tables()
            .expect("multimap tables")
            .count(),
        0,
        "parent-sync failure must precede every Aster application table"
    );
    drop(read);
    drop(database);
    {
        let mut hook = PARENT_SYNC_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hook.as_mut().expect("failure hook").action = ParentSyncTestAction::Observe;
    }
    let services = event_services(0xdd);
    let mut store = Store::open_for_mission(&failed.0, services.authority)
        .expect("existing retry after successful parent barrier");
    {
        let hook = PARENT_SYNC_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            hook.as_ref().expect("retry hook").invocations,
            2,
            "retry must pass a real parent barrier before returning a usable Store"
        );
    }
    let intent = ZeroizationIntent::new(
        b"parent-barrier mission descriptor".to_vec(),
        b"parent-barrier identity descriptor".to_vec(),
    )
    .expect("intent");
    assert_eq!(
        store.begin_zeroization(&intent).expect("terminal marker"),
        BeginZeroizationOutcome::EnteredCleanupPending
    );
    drop(store);
    assert_eq!(
        Store::inspect_zeroization_state(&failed.0)
            .expect("terminal status after successful retry barrier")
            .state(),
        StoreZeroizationState::CleanupPending
    );
    *PARENT_SYNC_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}
