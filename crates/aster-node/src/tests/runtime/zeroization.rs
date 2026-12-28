use super::*;

#[cfg(unix)]
#[test]
fn android_zeroization_control_stays_in_the_app_owned_state_parent() {
    use std::os::unix::ffi::OsStrExt as _;

    let state = Path::new("/data/user/0/org.defenseunicorns.aster.btlering1/files/aster-state");
    let directory = android_local_zeroization_control_directory_path(state)
        .expect("Android app-owned control directory");

    assert_eq!(
        directory,
        PathBuf::from("/data/user/0/org.defenseunicorns.aster.btlering1/files/.az")
    );
    let socket = local_zeroization_socket_path(&directory, u64::MAX, u64::MAX);
    assert!(
        socket.as_os_str().as_bytes().len() < 108,
        "Android filesystem Unix socket path exceeds sun_path"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn local_zeroization_socket_is_owner_only_and_exact_state_bound() {
    let state = root("local-zeroization-control");
    fs::create_dir_all(&state).expect("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state");
    let store_path = state.join(STORE_FILE);
    fs::write(&store_path, b"exact-store-identity").expect("store identity file");
    fs::set_permissions(&store_path, fs::Permissions::from_mode(0o600))
        .expect("owner-only store identity file");
    let mission_path = state.join("mission.bundle");
    fs::write(&mission_path, b"bounded-test-secret").expect("mission artifact");
    fs::set_permissions(&mission_path, fs::Permissions::from_mode(0o600))
        .expect("owner-only mission permissions");

    let control = LocalZeroizationControl::bind(&state, &store_path).expect("bind control");
    let socket_metadata = fs::symlink_metadata(&control.socket_path).expect("socket metadata");
    assert!(socket_metadata.file_type().is_socket());
    assert_eq!(socket_metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(socket_metadata.uid(), rustix::process::geteuid().as_raw());

    let server = tokio::spawn(async move {
        let request = control.accept().await.expect("same-owner request");
        assert_eq!(
            request.binding.mission.canonical_path,
            fs::canonicalize(&mission_path).expect("canonical mission")
        );
        request.respond("ASTER-ZEROIZE-LOCAL-OK").await
    });
    let response = request_live_zeroization(
        &state,
        &state.join("mission.bundle"),
        Duration::from_secs(5),
    )
    .await
    .expect("request")
    .expect("live response");
    assert_eq!(response, "ASTER-ZEROIZE-LOCAL-OK");
    server.await.expect("server task").expect("server response");
    fs::remove_dir_all(state).expect("cleanup state");
}

#[cfg(unix)]
#[tokio::test]
async fn local_zeroization_integrity_failure_stops_accept_loop() {
    let state = root("local-zeroization-integrity-failure");
    fs::create_dir_all(&state).expect("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state");
    let store_path = state.join(STORE_FILE);
    fs::write(&store_path, b"exact-store-identity").expect("store identity file");
    fs::set_permissions(&store_path, fs::Permissions::from_mode(0o600))
        .expect("owner-only store identity file");
    let control = LocalZeroizationControl::bind(&state, &store_path).expect("bind control");
    let socket_path = control.socket_path.clone();
    let displaced_socket = socket_path.with_extension("sock.displaced");

    let (sender, mut receiver) = mpsc::channel(1);
    let task = tokio::spawn(run_local_zeroization_accept_loop(control, sender, None));
    sleep(LOCAL_ZEROIZATION_INTEGRITY_INTERVAL + Duration::from_millis(50)).await;
    fs::rename(&socket_path, &displaced_socket).expect("displace socket after accept began");
    let failure = timeout(Duration::from_secs(2), receiver.recv())
        .await
        .expect("integrity failure deadline")
        .expect("one integrity failure");
    let error = match failure {
        Err(error) => error,
        Ok(_) => panic!("replaced store accepted a local zeroization request"),
    };
    assert!(error.is_integrity_failure());
    let _ = error.into_node_error();
    let closed = timeout(Duration::from_secs(2), receiver.recv())
        .await
        .expect("accept loop closure deadline");
    assert!(
        closed.is_none(),
        "integrity failure was reported more than once"
    );
    task.await.expect("accept loop task");
    fs::remove_file(displaced_socket).expect("remove displaced socket");
    fs::remove_dir_all(state).expect("cleanup state");
}

#[cfg(unix)]
#[tokio::test]
async fn local_zeroization_directory_permission_loss_stops_accept_loop() {
    struct RestoreOwnerOnlyMode(PathBuf);

    impl Drop for RestoreOwnerOnlyMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    let temporary_root = fs::canonicalize("/tmp").expect("canonical temporary root");
    let state = temporary_root.join(format!("aster-zdir-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&state);
    fs::create_dir_all(&state).expect("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state");
    let store_path = state.join(STORE_FILE);
    fs::write(&store_path, b"exact-store-identity").expect("store identity file");
    fs::set_permissions(&store_path, fs::Permissions::from_mode(0o600))
        .expect("owner-only store identity file");
    let control_directory = state.join("control");
    let control =
        LocalZeroizationControl::bind_in_control_directory(&state, &store_path, &control_directory)
            .expect("bind isolated control");
    let socket_path = control.socket_path.clone();
    let directory_path = control.control_directory.canonical_path.clone();
    let _restore_mode = RestoreOwnerOnlyMode(directory_path.clone());

    let (sender, mut receiver) = mpsc::channel(1);
    let task = tokio::spawn(run_local_zeroization_accept_loop(control, sender, None));
    sleep(LOCAL_ZEROIZATION_INTEGRITY_INTERVAL + Duration::from_millis(50)).await;
    fs::set_permissions(&directory_path, fs::Permissions::from_mode(0o750))
        .expect("make control directory unsafe after accept began");
    let failure = timeout(Duration::from_secs(2), receiver.recv())
        .await
        .expect("directory integrity failure deadline")
        .expect("one directory integrity failure");
    let error = match failure {
        Err(error) => error,
        Ok(_) => panic!("unsafe control directory accepted a zeroization request"),
    };
    assert!(error.is_integrity_failure());
    let _ = error.into_node_error();
    let closed = timeout(Duration::from_secs(2), receiver.recv())
        .await
        .expect("accept loop closure deadline");
    assert!(
        closed.is_none(),
        "directory integrity failure was reported more than once"
    );
    task.await.expect("accept loop task");
    fs::set_permissions(&directory_path, fs::Permissions::from_mode(0o700))
        .expect("restore owner-only control directory");
    assert!(!socket_path.exists(), "control drop retained its socket");
    fs::remove_dir_all(state).expect("cleanup state");
}

#[cfg(unix)]
#[tokio::test]
async fn zeroization_waits_for_live_socket_during_writer_startup_window() {
    let root = root("zeroization-live-socket-startup-window");
    let state = root.join("state");
    let mission_path = root.join("mission.bundle");
    fs::create_dir_all(&state).expect("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state");
    persist_zeroization_test_mission(&mission_path, 0xb6);
    let mission = UnprotectedReferenceMission::load(&mission_path).expect("mission");
    let mission_authority = mission.mission_authority_id();
    let store_path = state.join(STORE_FILE);

    let zeroize_state = state.clone();
    let zeroize_mission = mission_path.clone();
    let zeroize_task = tokio::spawn(async move {
        zeroize_node(&zeroize_state, &zeroize_mission, Duration::from_secs(3)).await
    });

    // Match the CLI's real startup ordering: main has retained the mission
    // artifact before run_node creates redb, then redb is writer-open
    // before the carrier identity and local control socket exist.
    sleep(LOCAL_ZEROIZATION_INTEGRITY_INTERVAL).await;
    let store = Store::open_for_mission(&store_path, mission_authority).expect("live writer");
    let identity = NodeIdentity::load_or_create(&state).expect("live identity");
    sleep(LOCAL_ZEROIZATION_INTEGRITY_INTERVAL).await;
    let control = LocalZeroizationControl::bind(&state, &store_path).expect("late bind");
    let server = tokio::spawn(async move {
        let request = control.accept().await.expect("late live request");
        request
            .respond("ASTER-ZEROIZE-LOCAL-ERROR startup-window-test")
            .await
    });

    let error = timeout(Duration::from_secs(3), zeroize_task)
        .await
        .expect("zeroization discovery deadline")
        .expect("zeroization task")
        .expect_err("test live endpoint deliberately rejects cleanup");
    assert!(
        error.to_string().contains("startup-window-test"),
        "late live endpoint was not reached: {error}"
    );
    server.await.expect("server task").expect("server response");
    drop(identity);
    drop(store);
    drop(mission);
    fs::remove_dir_all(root).expect("cleanup root");
}

#[cfg(unix)]
#[tokio::test]
async fn hardlinked_store_alias_fails_before_zeroization_or_node_bind() {
    let root = root("zeroization-hardlinked-store-alias");
    let first_state = root.join("first-state");
    let aliased_state = root.join("aliased-state");
    let first_mission_path = root.join("first.bundle");
    let aliased_mission_path = root.join("aliased.bundle");
    fs::create_dir_all(&first_state).expect("first state");
    fs::create_dir_all(&aliased_state).expect("aliased state");
    for state in [&first_state, &aliased_state] {
        fs::set_permissions(state, fs::Permissions::from_mode(0o700)).expect("owner-only state");
    }

    let access = ProvisioningAccess::member(
        Scope::new("test/zeroization-hardlink").expect("scope"),
        vec![1],
        vec![Topic::new("zeroization-hardlink").expect("topic")],
    )
    .expect("access");
    let mut provisioner = ReferenceProvisioner::from_seed([0xb7; 32]).expect("provisioner");
    let first_bytes = provisioner
        .issue_node(std::slice::from_ref(&access))
        .expect("first bundle")
        .to_bytes()
        .expect("encode first bundle");
    let aliased_bytes = provisioner
        .issue_node(std::slice::from_ref(&access))
        .expect("aliased bundle")
        .to_bytes()
        .expect("encode aliased bundle");
    let first_mission = UnprotectedReferenceMission::persist(&first_mission_path, first_bytes)
        .expect("persist first mission");
    let mission_authority = first_mission.mission_authority_id();
    drop(first_mission);
    drop(
        UnprotectedReferenceMission::persist(&aliased_mission_path, aliased_bytes)
            .expect("persist aliased mission"),
    );
    drop(NodeIdentity::load_or_create(&first_state).expect("first identity"));
    let aliased_identity = NodeIdentity::load_or_create(&aliased_state).expect("aliased identity");
    let aliased_identity_path = aliased_identity.path().to_path_buf();
    drop(aliased_identity);

    let first_store_path = first_state.join(STORE_FILE);
    drop(Store::open_for_mission(&first_store_path, mission_authority).expect("first store"));
    let aliased_store_path = aliased_state.join(STORE_FILE);
    fs::hard_link(&first_store_path, &aliased_store_path).expect("hardlink exact store");
    let store_before = fs::read(&first_store_path).expect("store before rejection");
    let mission_before = fs::read(&aliased_mission_path).expect("mission before rejection");
    let identity_before = fs::read(&aliased_identity_path).expect("identity before rejection");

    let zeroize_error = zeroize_node(
        &aliased_state,
        &aliased_mission_path,
        Duration::from_secs(1),
    )
    .await
    .expect_err("hardlinked store must reject zeroization");
    assert!(
        zeroize_error.to_string().contains("uniquely linked"),
        "unexpected hardlink rejection: {zeroize_error}"
    );
    assert_eq!(
        Store::inspect_zeroization_state(&first_store_path)
            .expect("inspect shared store")
            .state(),
        StoreZeroizationState::Live
    );
    assert_eq!(
        fs::read(&first_store_path).expect("store retained"),
        store_before
    );
    assert_eq!(
        fs::read(&aliased_mission_path).expect("mission retained"),
        mission_before
    );
    assert_eq!(
        fs::read(&aliased_identity_path).expect("identity retained"),
        identity_before
    );

    let mission = UnprotectedReferenceMission::load(&aliased_mission_path).expect("load mission");
    let node_error = run_node(NodeConfig {
        state: aliased_state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: Some(Duration::from_millis(10)),
        application: NodeApplication::Relay,
    })
    .await
    .expect_err("hardlinked store must reject node bind");
    assert!(
        node_error.to_string().contains("uniquely linked"),
        "unexpected node hardlink rejection: {node_error}"
    );
    assert_eq!(
        fs::read(&first_store_path).expect("store retained"),
        store_before
    );
    assert_eq!(
        fs::read(&aliased_mission_path).expect("mission retained"),
        mission_before
    );
    assert_eq!(
        fs::read(&aliased_identity_path).expect("identity retained"),
        identity_before
    );
    fs::remove_dir_all(root).expect("cleanup root");
}

#[cfg(unix)]
#[tokio::test]
async fn live_store_replacement_before_marker_preserves_both_artifacts() {
    let root = root("zeroization-live-store-replacement");
    let state = root.join("state");
    let mission_path = root.join("mission.bundle");
    fs::create_dir_all(&state).expect("state");
    persist_zeroization_test_mission(&mission_path, 0xb8);
    let mission = UnprotectedReferenceMission::load(&mission_path).expect("mission");
    let mission_authority = mission.mission_authority_id();
    let identity = NodeIdentity::load_or_create(&state).expect("identity");
    let identity_path = identity.path().to_path_buf();
    let store_path = state.join(STORE_FILE);
    let store =
        Arc::new(Store::open_for_mission(&store_path, mission_authority).expect("live store"));
    store.require_process_exclusive_lock().expect("store lock");
    let expected_store = local_store_identity(&store_path).expect("exact store identity");
    let prepared_mission = mission
        .prepare_software_erasure()
        .expect("prepare mission erasure");
    let prepared_identity = identity
        .prepare_software_erasure()
        .expect("prepare identity erasure");
    let plan = PreparedSoftwareZeroization {
        intent: ZeroizationIntent::new(
            prepared_mission.target().to_bytes(),
            prepared_identity.target().to_bytes(),
        )
        .expect("intent"),
        mission_authority,
        store_identity: Some(expected_store),
        mission: prepared_mission,
        identity: prepared_identity,
    };
    let mission_before = fs::read(&mission_path).expect("mission before replacement");
    let identity_before = fs::read(&identity_path).expect("identity before replacement");

    let displaced_store = state.join("mesh.displaced.redb");
    fs::rename(&store_path, &displaced_store).expect("displace live store pathname");
    drop(
        Store::open_for_mission(&store_path, mission_authority)
            .expect("safe unique replacement store"),
    );
    let error = finish_live_zeroization(store, plan, &state, &mission_path)
        .expect_err("replacement must fail before marker");
    assert!(
        error
            .to_string()
            .contains("changed after exact-state validation"),
        "unexpected replacement rejection: {error}"
    );
    assert_eq!(
        Store::inspect_zeroization_state(&displaced_store)
            .expect("original store status")
            .state(),
        StoreZeroizationState::Live
    );
    assert_eq!(
        Store::inspect_zeroization_state(&store_path)
            .expect("replacement store status")
            .state(),
        StoreZeroizationState::Live
    );
    assert_eq!(
        fs::read(&mission_path).expect("mission retained"),
        mission_before
    );
    assert_eq!(
        fs::read(&identity_path).expect("identity retained"),
        identity_before
    );
    drop(mission);
    drop(identity);
    fs::remove_dir_all(root).expect("cleanup root");
}

#[cfg(unix)]
#[tokio::test]
async fn swapped_cleanup_handle_cannot_hide_behind_restored_store_path() {
    let root = root("zeroization-cleanup-handle-swap-back");
    let state = root.join("state");
    let mission_path = root.join("mission.bundle");
    fs::create_dir_all(&state).expect("state");
    persist_zeroization_test_mission(&mission_path, 0xb9);
    let mission = UnprotectedReferenceMission::load(&mission_path).expect("mission");
    let mission_authority = mission.mission_authority_id();
    drop(mission);
    let identity = NodeIdentity::load_or_create(&state).expect("identity");
    let identity_path = identity.path().to_path_buf();
    drop(identity);
    let mission_before = fs::read(&mission_path).expect("mission before swap");
    let identity_before = fs::read(&identity_path).expect("identity before swap");

    let store_path = state.join(STORE_FILE);
    drop(Store::open_for_mission(&store_path, mission_authority).expect("original store"));
    let expected_store = local_store_identity(&store_path).expect("original identity");
    let displaced_original = state.join("mesh.original.redb");
    fs::rename(&store_path, &displaced_original).expect("displace original store");
    drop(Store::open_for_mission(&store_path, mission_authority).expect("replacement store"));
    let cleanup = Store::open_for_zeroization(&store_path).expect("open replacement cleanup");
    assert_ne!(
        cleanup.backing_identity().unix_device_inode(),
        Some(expected_store)
    );

    let displaced_replacement = state.join("mesh.replacement.redb");
    fs::rename(&store_path, &displaced_replacement).expect("retain replacement store");
    fs::rename(&displaced_original, &store_path).expect("restore original pathname");
    require_local_store_identity(&store_path, expected_store)
        .expect("pathname-only check is intentionally fooled");
    let error = require_store_backing_identity(cleanup.backing_identity(), expected_store)
        .expect_err("opened replacement handle must remain distinguishable");
    assert!(error.to_string().contains("opened store handle differs"));
    drop(cleanup);

    assert_eq!(
        Store::inspect_zeroization_state(&store_path)
            .expect("original status")
            .state(),
        StoreZeroizationState::Live
    );
    assert_eq!(
        Store::inspect_zeroization_state(&displaced_replacement)
            .expect("replacement status")
            .state(),
        StoreZeroizationState::Live
    );
    assert_eq!(
        fs::read(&mission_path).expect("mission retained"),
        mission_before
    );
    assert_eq!(
        fs::read(&identity_path).expect("identity retained"),
        identity_before
    );
    fs::remove_dir_all(root).expect("cleanup root");
}

#[cfg(unix)]
#[tokio::test]
async fn live_zeroization_closes_every_application_admission_before_erasure() {
    use crate::application::{
        ApplicationErrorKind, BlobPublishRequest, BlobReadPageRequest, BlobReadRequest,
        EventPublishRequest, RecordQuery, StateQuery,
    };

    let root = root("zeroize-live-selected-event-actor");
    let state = root.join("state");
    let mission_path = root.join("mission.bundle");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
        .expect("owner-only state");
    let blob_source = root.join("zeroized-live-blob.bin");
    let blob_bytes = (0..(aster_mesh::SELECTED_BLOB_CHUNK_SIZE as usize + 37))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(&blob_source, &blob_bytes).expect("zeroization Blob source");
    persist_zeroization_test_mission(&mission_path, 0xbd);
    let mission = UnprotectedReferenceMission::load(&mission_path).expect("mission");
    let running = start_node(NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("start live node");
    let automatic = running.automatic_event_transports();
    let selected = running.selected_events();
    let selected_state = running.selected_state();
    let selected_records = running.selected_records();
    let selected_blobs = running.selected_blobs();
    selected
        .publish(EventPublishRequest {
            operation_key: b"zeroization-live-event".to_vec(),
            predecessor: None,
            topic: Topic::new("zeroization").expect("topic"),
            scope: Scope::new("test/zeroization").expect("scope"),
            priority: Priority::Priority,
            logical_key: b"preserved".to_vec(),
            payload: b"preserved through terminal cleanup".to_vec(),
            tombstone: false,
        })
        .await
        .expect("publish before zeroization");
    let published_blob = selected_blobs
        .publish(
            BlobPublishRequest {
                operation_key: b"zeroization-live-blob".to_vec(),
                topic: Topic::new("zeroization").expect("topic"),
                scope: Scope::new("test/zeroization").expect("scope"),
                priority: Priority::Priority,
                media_type: Some("application/octet-stream".into()),
                schema_id: b"zeroization/blob-v1".to_vec(),
            },
            File::open(&blob_source).expect("open zeroization Blob source"),
        )
        .await
        .expect("publish Blob before zeroization");

    let zeroized = zeroize_node(&state, &mission_path, Duration::from_secs(5))
        .await
        .expect("live zeroization");
    assert_eq!(zeroized.state, SoftwareZeroizationState::Complete);
    assert!(
        automatic
            .register_paired(EventAdapterSnapshot::new(
                crate::EventTransportKind::BLE_L2CAP_V1,
                0,
                crate::EventAdapterState::Unavailable,
                true,
                1,
            ))
            .is_none(),
        "terminal actor closes retained automatic adapter admission"
    );
    assert!(
        automatic.replace_eligibility(Vec::new()).is_none(),
        "terminal actor closes retained automatic roster admission"
    );
    let receipt = running.wait().await.expect("zeroized actor completion");
    assert_eq!(receipt.events, 1);
    assert_eq!(receipt.blobs, 1);
    assert_eq!(receipt.blob_acceptance_markers, 1);
    assert_eq!(receipt.blob_last_acceptance_marker, 1);
    assert_eq!(receipt.blob_operations, 1);
    assert_eq!(receipt.blob_variants, 1);
    assert_eq!(receipt.blob_finalized_variants, 1);
    assert_eq!(
        receipt.blob_committed_chunks,
        blob_bytes
            .len()
            .div_ceil(aster_mesh::BLOB_STREAM_SEGMENT_BYTES) as u64
    );
    assert!(receipt.blob_committed_file_bytes >= blob_bytes.len() as u64);
    assert!(
        receipt.blob_reserved_file_bytes >= receipt.blob_committed_file_bytes,
        "Profile-5 quota retains its conservative fixed pack reservation"
    );
    assert_eq!(receipt.pending_blobs, 0);
    assert_eq!(receipt.blob_carrier_prefixes, 0);
    assert_eq!(receipt.blob_carrier_fetch_cursors, 0);
    assert_eq!(receipt.blob_network_staging_bytes, 0);
    assert_eq!(receipt.blob_ranges_fetched, 0);
    assert_eq!(receipt.blob_bytes_fetched, 0);
    assert_eq!(receipt.blob_remaining, 0);
    assert_eq!(receipt.blob_deferred, 0);
    assert_eq!(
        selected
            .status()
            .await
            .expect_err("terminal actor rejects retained application handle")
            .kind(),
        ApplicationErrorKind::StateUnavailable
    );
    let state_error = selected_state
        .query(StateQuery {
            topic: Topic::new("zeroization").expect("topic"),
            scope: Scope::new("test/zeroization").expect("scope"),
            logical_key: b"closed-state".to_vec(),
            include_recoverable_versions: false,
        })
        .await
        .expect_err("zeroized actor rejects retained State handle");
    assert_eq!(state_error.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(state_error.operation(), "state query");
    let record_error = selected_records
        .query(RecordQuery {
            topic: Topic::new("zeroization").expect("topic"),
            scope: Scope::new("test/zeroization").expect("scope"),
            logical_key: b"closed-record".to_vec(),
            include_superseded_versions: false,
        })
        .await
        .expect_err("zeroized actor rejects retained Record handle");
    assert_eq!(record_error.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(record_error.operation(), "record query");
    let blob_error = selected_blobs
        .read_page(BlobReadPageRequest {
            blob: BlobReadRequest {
                id: published_blob.id,
                topic: Topic::new("zeroization").expect("topic"),
                scope: Scope::new("test/zeroization").expect("scope"),
            },
            offset: 0,
            max_bytes: 1,
        })
        .await
        .expect_err("zeroized actor rejects retained Blob handle");
    assert_eq!(blob_error.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(blob_error.operation(), "blob read page");
    let stopped = inspect_store(&state).expect("inspect zeroized Blob accounting");
    assert_eq!(receipt.blobs, stopped.blobs);
    assert_eq!(
        receipt.blob_acceptance_markers,
        stopped.blob_acceptance_markers
    );
    assert_eq!(
        receipt.blob_last_acceptance_marker,
        stopped.blob_last_acceptance_marker
    );
    assert_eq!(receipt.blob_sealed_bytes, stopped.blob_sealed_bytes);
    assert_eq!(receipt.blob_operations, stopped.blob_operations);
    assert_eq!(receipt.blob_operation_bytes, stopped.blob_operation_bytes);
    assert_eq!(receipt.blob_variants, stopped.blob_variants);
    assert_eq!(
        receipt.blob_finalized_variants,
        stopped.blob_finalized_variants
    );
    assert_eq!(receipt.blob_committed_chunks, stopped.blob_committed_chunks);
    assert_eq!(
        receipt.blob_committed_file_bytes,
        stopped.blob_committed_file_bytes
    );
    assert_eq!(
        receipt.blob_reserved_file_bytes,
        stopped.blob_reserved_file_bytes
    );
    assert_eq!(receipt.pending_blobs, stopped.pending_blobs);
    assert_eq!(receipt.blob_carrier_prefixes, stopped.blob_carrier_prefixes);
    assert_eq!(
        receipt.blob_carrier_fetch_cursors,
        stopped.blob_carrier_fetch_cursors
    );
    assert_eq!(
        receipt.blob_network_staging_bytes,
        stopped.blob_network_staging_bytes
    );
    assert_eq!(
        Store::inspect_zeroization_state(state.join(STORE_FILE))
            .expect("terminal state")
            .state(),
        StoreZeroizationState::Complete
    );
    fs::remove_dir_all(root).expect("cleanup terminal live actor state");
}

#[cfg(unix)]
#[tokio::test]
async fn queued_live_zeroization_outranks_elapsed_deadline_and_joined_blob_fatal() {
    use crate::application::ApplicationErrorKind;

    struct ReleaseOnDrop(Option<oneshot::Sender<()>>);

    impl ReleaseOnDrop {
        fn release(mut self) {
            if let Some(release) = self.0.take() {
                let _ = release.send(());
            }
        }
    }

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            if let Some(release) = self.0.take() {
                let _ = release.send(());
            }
        }
    }

    let root = root("queued-zeroization-outranks-run-for");
    let state = root.join("state");
    let mission_path = root.join("mission.bundle");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
        .expect("owner-only state");
    persist_zeroization_test_mission(&mission_path, 0xbe);
    let mission = UnprotectedReferenceMission::load(&mission_path).expect("mission");
    let identity = mission.identity();
    let mission_authority = mission.mission_authority_id();
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let selected = SelectedEventHandle::new(
        application_sender.clone(),
        application_admission.clone(),
        identity,
        mission_authority,
    );
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready_sender, before_loop_ready_receiver) = oneshot::channel();
    let (before_loop_release_sender, before_loop_release_receiver) = oneshot::channel();
    let release = ReleaseOnDrop(Some(before_loop_release_sender));
    let (zeroization_queued_sender, zeroization_queued_receiver) = oneshot::channel();
    let run_for = Duration::from_millis(50);
    let actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission,
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_secs(60),
            run_for: Some(run_for),
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        Arc::new(LiveEmissionPolicy::new(EventEmissionPolicy::Normal)),
        NodeActorChannels {
            handle_sigint: true,
            iroh_transport_enabled: true,
            prepared_iroh_port: None,
            deferred_iroh_port: None,
            prebind_ready: None,
            automatic_event_transports: None,
            #[cfg(unix)]
            embedded_zeroization: None,
            automatic_iroh_event_peer: None,
            automatic_iroh_event_registration: None,
            application_receiver,
            blob_policy_receiver: mpsc::channel(1).1,
            application_admission: application_admission.clone(),
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver,
            ordered_event_contact_receiver: mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY).1,
            shutdown_receiver,
            ready: ready_sender,
            contact_activity: Arc::new(ContactActivityProbe::default()),
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: false,
                policy_lease: None,
                before_loop_ready: before_loop_ready_sender,
                before_loop_release: before_loop_release_receiver,
                zeroization_queued: zeroization_queued_sender,
                blob_worker_fatal_on_shutdown: true,
                blob_maintenance_gate: None,
                event_operation_audit: None,
                blob_final_read_gate: None,
                outbound_contact: None,
                contact_lifecycle: None,
                initial_peer_contact_activity: Vec::new(),
                event_group_execution_gate: None,
            }),
        },
    ));
    timeout(Duration::from_secs(5), ready_receiver)
        .await
        .expect("actor readiness deadline")
        .expect("actor readiness");
    timeout(Duration::from_secs(5), before_loop_ready_receiver)
        .await
        .expect("pre-select gate deadline")
        .expect("pre-select gate readiness");

    let zeroize_state = state.clone();
    let zeroize_mission = mission_path.clone();
    let zeroization = tokio::spawn(async move {
        zeroize_node(&zeroize_state, &zeroize_mission, Duration::from_secs(5)).await
    });
    timeout(Duration::from_secs(5), zeroization_queued_receiver)
        .await
        .expect("zeroization queue deadline")
        .expect("zeroization entered the actor queue");
    sleep(run_for + Duration::from_millis(100)).await;
    release.release();

    let zeroized = timeout(Duration::from_secs(5), zeroization)
        .await
        .expect("live zeroization response deadline")
        .expect("zeroization task")
        .expect("queued live zeroization receives explicit success");
    assert!(zeroized.live_request);
    assert_eq!(zeroized.state, SoftwareZeroizationState::Complete);
    assert!(zeroized.mission_destroyed && zeroized.identity_destroyed);
    assert_eq!(
        zeroized.mission_pathname,
        SoftwareZeroizationPathState::RetainedZeroLength
    );
    assert_eq!(
        zeroized.identity_pathname,
        SoftwareZeroizationPathState::RetainedZeroLength
    );
    let receipt = timeout(Duration::from_secs(5), actor)
        .await
        .expect("zeroized actor completion deadline")
        .expect("actor task")
        .expect("actor takes its zeroized terminal path");
    assert_eq!(receipt.contacts, 0);
    assert_eq!(receipt.contact_errors, 0);
    assert!(!application_admission.load(Ordering::Acquire));
    let closed = selected
        .status()
        .await
        .expect_err("zeroized actor closes retained application admission");
    assert_eq!(closed.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(closed.operation(), "status");
    assert_eq!(
        Store::inspect_zeroization_state(state.join(STORE_FILE))
            .expect("terminal store state")
            .state(),
        StoreZeroizationState::Complete
    );
    assert_eq!(
        fs::metadata(&mission_path)
            .expect("mission tombstone")
            .len(),
        0
    );

    drop(selected);
    drop(application_sender);
    drop(shutdown_sender);
    fs::remove_dir_all(root).expect("cleanup zeroization/deadline race state");
}

#[cfg(unix)]
#[tokio::test]
async fn init_only_state_is_bound_terminally_before_secret_erasure() {
    let state = root("zeroize-init-only");
    fs::create_dir_all(&state).expect("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state");
    let identity = NodeIdentity::load_or_create(&state).expect("identity");
    let identity_path = identity.path().to_path_buf();
    drop(identity);
    let mission_path = state.join("mission.bundle");
    persist_zeroization_test_mission(&mission_path, 0xa1);
    assert!(!state.join(STORE_FILE).exists());

    let receipt = zeroize_node(&state, &mission_path, Duration::from_secs(2))
        .await
        .expect("zeroize initialized state");
    assert_eq!(receipt.state, SoftwareZeroizationState::Complete);
    assert!(receipt.mission_destroyed && receipt.identity_destroyed);
    assert_eq!(
        receipt.mission_pathname,
        SoftwareZeroizationPathState::RetainedZeroLength
    );
    assert_eq!(
        receipt.identity_pathname,
        SoftwareZeroizationPathState::RetainedZeroLength
    );
    assert_eq!(
        fs::metadata(&mission_path)
            .expect("mission tombstone")
            .len(),
        0
    );
    assert_eq!(
        fs::metadata(&identity_path)
            .expect("identity tombstone")
            .len(),
        0
    );
    let status = Store::inspect_zeroization_state(state.join(STORE_FILE)).expect("status");
    assert_eq!(status.state(), StoreZeroizationState::Complete);
    assert!(status.mission_authority().is_some());
    fs::remove_dir_all(state).expect("cleanup state");
}

#[cfg(unix)]
#[tokio::test]
async fn wrong_valid_mission_authority_cannot_mark_or_erase_any_artifact() {
    let state = root("zeroize-wrong-authority");
    fs::create_dir_all(&state).expect("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state");
    let identity = NodeIdentity::load_or_create(&state).expect("identity");
    let identity_path = identity.path().to_path_buf();
    drop(identity);
    let correct_path = state.join("correct.bundle");
    let wrong_path = state.join("wrong.bundle");
    persist_zeroization_test_mission(&correct_path, 0xa2);
    let wrong_identity = persist_zeroization_test_mission(&wrong_path, 0xb2);
    let correct = UnprotectedReferenceMission::load(&correct_path).expect("correct mission");
    assert_ne!(correct.identity(), wrong_identity);
    let store = Store::open_for_mission(state.join(STORE_FILE), correct.mission_authority_id())
        .expect("bound store");
    drop(store);
    drop(correct);
    let opaque_id = ItemId::new([0xb3; 32]);
    assert!(put_opaque(&state, opaque_id, b"wrong-authority-preserved-row").expect("put row"));
    let store_path = state.join(STORE_FILE);
    let store_before = fs::read(&store_path).expect("store bytes before rejection");
    let store_mtime_before = fs::metadata(&store_path)
        .expect("store metadata before rejection")
        .modified()
        .expect("store mtime before rejection");
    let correct_before = fs::read(&correct_path).expect("correct bytes");
    let wrong_before = fs::read(&wrong_path).expect("wrong bytes");
    let identity_before = fs::read(&identity_path).expect("identity bytes");

    let error = zeroize_node(&state, &wrong_path, Duration::from_secs(2))
        .await
        .expect_err("wrong authority must fail");
    assert!(matches!(
        error,
        NodeError::Store(StoreError::MissionAuthorityMismatch { .. })
    ));
    assert_eq!(
        fs::read(&correct_path).expect("correct retained"),
        correct_before
    );
    assert_eq!(fs::read(&wrong_path).expect("wrong retained"), wrong_before);
    assert_eq!(
        fs::read(&identity_path).expect("identity retained"),
        identity_before
    );
    assert_eq!(
        fs::read(&store_path).expect("store bytes after rejection"),
        store_before
    );
    assert_eq!(
        fs::metadata(&store_path)
            .expect("store metadata after rejection")
            .modified()
            .expect("store mtime after rejection"),
        store_mtime_before
    );
    let status = Store::inspect_zeroization_state(&store_path).expect("status");
    assert_eq!(status.state(), StoreZeroizationState::Live);
    assert!(status.intent().is_none());
    let preserved = inspect_store(&state).expect("preserved logical state");
    assert_eq!(preserved.items, 1);
    assert_eq!(preserved.ids, vec![opaque_id]);
    fs::remove_dir_all(state).expect("cleanup state");
}

#[cfg(unix)]
#[tokio::test]
async fn stopped_zeroization_preserves_rows_and_replays_idempotently() {
    let state = root("zeroize-preserves-rows");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .expect("owner-only state");
    let identity = NodeIdentity::load_or_create(&state).expect("identity");
    drop(identity);
    let mission_path = state.join("mission.bundle");
    persist_zeroization_test_mission(&mission_path, 0xa3);
    let opaque_id = ItemId::new([0xd3; 32]);
    assert!(put_opaque(&state, opaque_id, b"preserved-row").expect("put row"));

    let first = zeroize_node(&state, &mission_path, Duration::from_secs(2))
        .await
        .expect("first zeroization");
    assert_eq!(first.preserved.items, 1);
    assert_eq!(first.preserved.acceptance_markers, 1);
    assert_eq!(first.preserved.ids, vec![opaque_id]);
    assert_eq!(
        first.preserved.zeroization,
        SoftwareZeroizationState::Complete
    );

    let replay = zeroize_node(&state, &mission_path, Duration::from_secs(2))
        .await
        .expect("idempotent replay");
    assert_eq!(replay.state, SoftwareZeroizationState::Complete);
    assert_eq!(replay.preserved.items, 1);
    assert_eq!(replay.preserved.ids, vec![opaque_id]);
    fs::remove_dir_all(state).expect("cleanup state");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_zeroization_crash_resumes_symlinked_identity_from_stable_target() {
    use std::os::unix::fs::symlink;

    const CHILD: &str = "ASTER_TEST_LIVE_ZEROIZATION_CRASH_CHILD";
    const STATE: &str = "ASTER_TEST_LIVE_ZEROIZATION_CRASH_STATE";
    const AUTHORITY: &str = "ASTER_TEST_LIVE_ZEROIZATION_CRASH_AUTHORITY";
    const MISSION: &str = "ASTER_TEST_LIVE_ZEROIZATION_CRASH_MISSION";

    if std::env::var_os(CHILD).is_some_and(|value| value == "1") {
        let configured = PathBuf::from(std::env::var_os(STATE).expect("child state"));
        let authority = PathBuf::from(std::env::var_os(AUTHORITY).expect("child authority"));
        let mission_path = PathBuf::from(std::env::var_os(MISSION).expect("child mission"));
        let mission = UnprotectedReferenceMission::load(&mission_path).expect("child mission load");
        let node = start_node(NodeConfig {
            state: configured.clone(),
            bind: "127.0.0.1:0".parse().expect("child bind"),
            mission,
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_millis(50),
            run_for: None,
            application: NodeApplication::Relay,
        })
        .await
        .expect("child production node startup");
        assert!(node.state_root().starts_with("/proc/self/fd/"));
        match zeroize_node(&authority, &mission_path, Duration::from_secs(5)).await {
            Ok(receipt) => {
                panic!("crash hook did not terminate the child process: {receipt:?}")
            }
            Err(error) => panic!("live zeroization did not reach crash hook: {error}"),
        }
    }

    let fixture = root("live-zeroization-stable-crash-target");
    let target = fixture.join("target");
    let configured = fixture.join("configured-link");
    let mission_path = fixture.join("mission.bundle");
    fs::create_dir_all(&fixture).expect("fixture root");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&target)
        .expect("state target");
    symlink(&target, &configured).expect("accepted configured state symlink");
    persist_zeroization_test_mission(&mission_path, 0xc7);

    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .arg("runtime::tests::zeroization::live_zeroization_crash_resumes_symlinked_identity_from_stable_target")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD, "1")
        .env(STATE, &configured)
        .env(AUTHORITY, &target)
        .env(MISSION, &mission_path)
        .env("ASTER_TEST_CRASH_AFTER_MISSION_ERASURE", "1")
        .output()
        .expect("run crash-boundary child");
    assert_eq!(
        output.status.code(),
        Some(87),
        "child did not exit at the durable boundary\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let store_path = target.join(STORE_FILE);
    let cleanup = Store::open_for_zeroization(&store_path).expect("open terminal cleanup");
    let intent = cleanup
        .zeroization_intent()
        .expect("durable terminal intent");
    let identity_target = decode_zeroization_target(
        intent,
        ZeroizationArtifact::CarrierIdentity,
        SoftwareSecretArtifact::CarrierIdentity,
    )
    .expect("decode durable identity target");
    assert_eq!(identity_target.path(), target.join("identity.key"));
    assert!(
        !identity_target.path().starts_with("/proc/self/fd/"),
        "durable intent must not retain one process's descriptor namespace"
    );
    assert_eq!(
        cleanup.zeroization_state(),
        StoreZeroizationState::MissionDestroyed
    );
    drop(cleanup);
    assert_eq!(
        fs::metadata(&mission_path)
            .expect("mission tombstone")
            .len(),
        0
    );
    assert_eq!(
        fs::metadata(target.join("identity.key"))
            .expect("pending identity")
            .len(),
        32
    );

    let resumed = zeroize_node(&target, &mission_path, Duration::from_secs(5))
        .await
        .expect("new process authority resumes exact terminal cleanup");
    assert_eq!(resumed.state, SoftwareZeroizationState::Complete);
    assert!(resumed.mission_destroyed && resumed.identity_destroyed);
    assert_eq!(
        fs::metadata(target.join("identity.key"))
            .expect("identity tombstone")
            .len(),
        0
    );
    fs::remove_dir_all(fixture).expect("cleanup fixture");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn production_startup_pins_state_before_store_identity_and_zeroization_open() {
    use std::os::unix::fs::symlink;

    let fixture = root("pinned-state-root-production");
    let configured = fixture.join("fresh");
    let config = |state: PathBuf| NodeConfig {
        state,
        bind: "127.0.0.1:0".parse().expect("bind"),
        mission: test_mission(),
        peers: Vec::new(),
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_millis(50),
        run_for: None,
        application: NodeApplication::Relay,
    };

    let fresh = start_node(config(configured.clone()))
        .await
        .expect("fresh absent state root starts");
    assert!(configured.is_dir());
    assert_eq!(
        fs::metadata(fresh.state_root()).unwrap().ino(),
        fs::metadata(&configured).unwrap().ino()
    );
    fresh.shutdown().await.expect("fresh node shutdown");

    let target = fixture.join("target");
    let configured_link = fixture.join("linked");
    let moved = fixture.join("moved-after-pin");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&target)
        .expect("symlink target");
    symlink(&target, &configured_link).expect("configured symlink");
    let hook_target = target.clone();
    let hook_moved = moved.clone();
    install_pinned_state_root_test_hook(configured_link.clone(), move |authority| {
        let pinned_inode = fs::metadata(authority).expect("pinned authority").ino();
        fs::rename(&hook_target, &hook_moved).expect("rename pinned directory");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&hook_target)
            .expect("replacement directory");
        assert_eq!(
            fs::metadata(authority).expect("authority after swap").ino(),
            pinned_inode
        );
        assert_ne!(
            fs::metadata(&hook_target).expect("replacement").ino(),
            pinned_inode
        );
    });

    let node = start_node(config(configured_link))
        .await
        .expect("accepted symlink remains pinned through downstream opens");
    let pinned_inode = fs::metadata(node.state_root()).unwrap().ino();
    assert_eq!(pinned_inode, fs::metadata(&moved).unwrap().ino());
    assert_ne!(pinned_inode, fs::metadata(&target).unwrap().ino());
    assert!(moved.join(STORE_FILE).is_file());
    assert!(moved.join("identity.key").is_file());
    assert!(fs::read_dir(&target).unwrap().next().is_none());
    node.shutdown().await.expect("pinned node shutdown");
    fs::remove_dir_all(fixture).expect("cleanup fixture");
}

#[cfg(unix)]
#[test]
fn pinned_state_root_opens_publication_journal_without_ancestor_access() {
    struct RestoreOwnerOnlyMode(PathBuf);

    impl Drop for RestoreOwnerOnlyMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    let fixture = root("pinned-state-root-publication-journal");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&fixture)
        .expect("publication journal fixture");
    let state = fixture.join("state");
    let pinned = pin_node_state_root(&state).expect("pin publication journal state root");
    let restore_mode = RestoreOwnerOnlyMode(fixture.clone());
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o000))
        .expect("make state ancestor unavailable");

    let journal = pinned
        .open_or_initialize_publication_journal(
            Path::new("publication-journal.redb"),
            b"pinned-state-root-test",
        )
        .expect("open publication journal through pinned state directory");

    drop(journal);
    drop(restore_mode);
    assert!(state.join("publication-journal.redb").is_file());
    fs::remove_dir_all(fixture).expect("cleanup publication journal fixture");
}
