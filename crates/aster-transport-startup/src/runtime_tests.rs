#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(all(feature = "linux-btle", target_os = "linux"))]
use std::sync::{Arc, atomic::AtomicBool};
use std::{
    fs,
    net::UdpSocket,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::time::timeout;

#[cfg(feature = "nearby-discovery")]
use aster_node::MissionNearbyPeer;
use aster_node::{
    AuthorizedEventRoster, AuthorizedEventRoute, EventCarrierConstraint, EventEmissionPolicy,
    EventTransportKind, MissionExpectedPeer, MutableSourceInterests, NodeApplication, NodeConfig,
    NodeIdentity, NodeOperatorOutputPolicy, SelectedForwardingConfig, TransportNeutralNodeConfig,
    application::{
        EventClientContext, EventClientId, EventOperationSequence, EventPublishOptions,
        NumberedEventPublishRequest, Priority, Scope, Topic,
    },
    begin_externally_supervised_transport_neutral_node,
    begin_supervised_node_with_pending_iroh_event_peer,
    mission::UnprotectedReferenceMission,
};

use crate::{AsterRuntimeConfig, IrohStartup, start_aster_runtime};
use crate::{
    cleanup::CleanupQuarantine,
    runtime::StartingAsterRuntime,
    test_support::{CleanupGate, ExecutorFaults},
};

fn iroh_startup(state: &PathBuf, peer_mission_id: [u8; 32]) -> IrohStartup {
    let _ = state;
    IrohStartup::new(
        aster_iroh::IrohEndpointStartupConfig {
            endpoint: aster_iroh::EndpointConfig::direct(([127, 0, 0, 1], 0).into()),
            pinned_relay: None,
            relay_only: false,
        },
        vec![MissionExpectedPeer {
            carrier: aster_iroh::ExpectedPeer {
                id: aster_iroh::SecretKey::generate().public(),
                address: ([127, 0, 0, 1], 9).into(),
            },
            mission: peer_mission_id,
        }],
        SelectedForwardingConfig::default(),
        peer_mission_id,
    )
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
use crate::btle::{BtleAttemptSchedule, LinuxBtleStartup};

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
fn btle_startup(
    local_mission_id: [u8; 32],
    local_mission_authority_id: [u8; 32],
    peer_mission_id: [u8; 32],
) -> LinuxBtleStartup {
    use std::time::Instant;

    use aster_ble_linux::{
        AutomaticRosteredSupervisorConfig, ContactLimits, ControllerAdmissionPolicy,
        ControllerProbeLimits, DiscoveryCredential, DiscoveryGeneration, DiscoverySecret,
        LeasedDiscoveryCredentialSet, RING1_MAXIMUM_DEADLINE, RING1_MAXIMUM_EXCHANGE_BYTES,
        RING1_MAXIMUM_FRAME_BYTES, RosteredDiscoveryConfig,
    };

    let credentials = LeasedDiscoveryCredentialSet::new(
        DiscoveryCredential::new(
            DiscoveryGeneration::new(1).expect("discovery generation"),
            DiscoverySecret::new([0x42; 32]).expect("discovery secret"),
        ),
        None,
        Instant::now() + Duration::from_secs(60),
    )
    .expect("leased discovery credentials");
    LinuxBtleStartup::new(
        AutomaticRosteredSupervisorConfig {
            controller_policy: ControllerAdmissionPolicy::default(),
            controller_probe_limits: ControllerProbeLimits::new(
                Duration::from_millis(50),
                Duration::from_millis(100),
                Duration::from_millis(250),
            ),
            discovery: RosteredDiscoveryConfig { credentials },
            local_mission_id,
            local_mission_authority_id,
            peer_mission_id,
            contact_cadence: Duration::from_secs(60),
            contact_limits: ContactLimits {
                maximum_frame_bytes: RING1_MAXIMUM_FRAME_BYTES,
                maximum_exchange_bytes: RING1_MAXIMUM_EXCHANGE_BYTES,
                open_timeout: Duration::from_secs(1),
                operation_timeout: RING1_MAXIMUM_DEADLINE,
            },
        }
        .validate()
        .expect("validated automatic Linux BTLE config"),
        BtleAttemptSchedule::new(Duration::from_secs(60)).expect("BTLE schedule"),
        101,
    )
}

fn test_state(label: &str) -> PathBuf {
    static NEXT_STATE: AtomicU64 = AtomicU64::new(1);
    let state = std::env::temp_dir().join(format!(
        "aster-runtime-{label}-{}-{}",
        std::process::id(),
        NEXT_STATE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&state).expect("create runtime test state");
    #[cfg(unix)]
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
        .expect("owner-only runtime test state");
    state
}

fn node_config(state: PathBuf) -> TransportNeutralNodeConfig {
    TransportNeutralNodeConfig {
        state,
        mission: UnprotectedReferenceMission::from_bytes(
            include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle")
                .to_vec(),
        )
        .expect("test mission"),
        mutable_interests: MutableSourceInterests::default(),
        sync_interval: Duration::from_secs(60),
        run_for: None,
        application: NodeApplication::Relay,
    }
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[test]
fn shutdown_error_reports_confirmed_retirement_separately_from_cleanup_custody() {
    assert!(
        crate::AsterRuntimeShutdownError::LinuxBtle(
            crate::btle::LinuxBtleStartupError::Configuration,
        )
        .retirement_is_confirmed()
    );
    assert!(
        !crate::AsterRuntimeShutdownError::LinuxBtle(crate::btle::LinuxBtleStartupError::Cleanup,)
            .retirement_is_confirmed()
    );
    assert!(!crate::AsterRuntimeShutdownError::RetirementUnconfirmed.retirement_is_confirmed());
    assert!(!crate::AsterRuntimeShutdownError::CleanupLease.retirement_is_confirmed());
}

async fn publication_client(
    events: &aster_node::application::SelectedEventHandle,
) -> EventClientContext {
    let client_id = EventClientId::new(b"runtime-test-publisher".to_vec()).expect("client id");
    let snapshot = events
        .begin_publication_session(client_id.clone(), 0, vec![0x51; 32])
        .await
        .expect("begin publication session");
    events
        .complete_publication_recovery(
            client_id.clone(),
            snapshot.session,
            snapshot.snapshot_revision,
        )
        .await
        .expect("complete publication recovery");
    EventClientContext {
        client_id,
        session: snapshot.session,
    }
}

#[tokio::test]
async fn cleanup_reservation_precedes_identity_creation() {
    let quarantine = CleanupQuarantine::isolated(1);
    let held_gate = CleanupGate::pending();
    let held = StartingAsterRuntime::for_test(&quarantine, held_gate.clone())
        .expect("occupy the only cleanup reservation");
    let state = test_state("capacity-before-identity");
    let peer = [0x81; 32];
    let carrier = aster_iroh::SecretKey::generate().public();
    let iroh = IrohStartup::new(
        aster_iroh::IrohEndpointStartupConfig {
            endpoint: aster_iroh::EndpointConfig::direct(([127, 0, 0, 1], 0).into()),
            pinned_relay: None,
            relay_only: false,
        },
        vec![MissionExpectedPeer {
            carrier: aster_iroh::ExpectedPeer {
                id: carrier,
                address: ([127, 0, 0, 1], 9).into(),
            },
            mission: peer,
        }],
        SelectedForwardingConfig::default(),
        peer,
    );

    let result = crate::runtime::start_aster_runtime_with_quarantine(
        AsterRuntimeConfig {
            node: node_config(state.clone()),
            authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer,
                transport: EventTransportKind::IROH_QUIC_V1,
                carrier: EventCarrierConstraint::Authenticated(aster_node::StableCarrierId::new(
                    *carrier.as_bytes(),
                )),
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("create exact Iroh route"),
            iroh: Some(iroh),
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            btle: None,
        },
        &quarantine,
    )
    .await;

    assert!(matches!(
        result,
        Err(crate::AsterRuntimeStartupError::CleanupCapacity)
    ));
    assert!(
        !state.join("identity.key").exists(),
        "identity creation is external acquisition and must follow reservation"
    );
    drop(held);
    held_gate.wait_for_attempts(1);
    held_gate.set(crate::test_support::CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    fs::remove_dir_all(state).expect("capacity-order test cleanup");
}

#[tokio::test]
async fn cancellation_before_startup_commit_rolls_back_reserved_generation() {
    // Break caught: a terminal signal observed during construction must not
    // finish transport admission or abandon the reserved aggregate.
    let quarantine = CleanupQuarantine::isolated(1);
    let state = test_state("cancel-before-commit");
    let cancellation = crate::runtime::StartupCancellation::new();
    cancellation.cancel();

    let result = crate::runtime::start_aster_runtime_with_quarantine_and_cancellation(
        AsterRuntimeConfig {
            node: node_config(state.clone()),
            authorized_events: AuthorizedEventRoster::try_new([]).expect("empty roster"),
            iroh: None,
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            btle: None,
        },
        &quarantine,
        cancellation,
    )
    .await;

    assert!(matches!(
        result,
        Err(crate::AsterRuntimeStartupError::Cancelled)
    ));
    quarantine.assert_counts_for_test(1, 0, 0);
    fs::remove_dir_all(state).expect("cancelled startup test cleanup");
}

#[test]
fn cancellation_waits_for_an_active_startup_commit() {
    let cancellation = crate::runtime::StartupCancellation::new();
    let (entered, at_commit) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let commit = std::thread::spawn({
        let cancellation = cancellation.clone();
        move || {
            cancellation.commit((), |_| {
                entered.send(()).expect("announce startup commit");
                released.recv().expect("release startup commit");
            })
        }
    });
    at_commit.recv().expect("startup commit entered");

    let (cancelling, cancel_started) = std::sync::mpsc::channel();
    let (cancelled, cancel_finished) = std::sync::mpsc::channel();
    let cancel = std::thread::spawn({
        let cancellation = cancellation.clone();
        move || {
            cancelling.send(()).expect("announce cancellation attempt");
            cancellation.cancel();
            cancelled
                .send(())
                .expect("announce cancellation completion");
        }
    });
    cancel_started.recv().expect("cancellation attempt started");
    assert!(
        cancel_finished
            .recv_timeout(std::time::Duration::from_millis(20))
            .is_err(),
        "cancellation cannot cross an active commit"
    );

    release.send(()).expect("release startup commit");
    assert!(commit.join().expect("startup commit task").is_ok());
    cancel_finished.recv().expect("cancellation completes");
    cancel.join().expect("cancellation task");
    assert!(cancellation.commit((), |_| ()).is_err());
}

#[tokio::test]
async fn route_preflight_precedes_cleanup_reservation() {
    let quarantine = CleanupQuarantine::isolated(1);
    let held_gate = CleanupGate::pending();
    let held = StartingAsterRuntime::for_test(&quarantine, held_gate.clone())
        .expect("occupy the cleanup reservation");
    let state = test_state("route-preflight-before-capacity");
    let peer = [0x80; 32];
    let result = crate::runtime::start_aster_runtime_with_quarantine(
        AsterRuntimeConfig {
            node: node_config(state.clone()),
            authorized_events: AuthorizedEventRoster::try_new([]).expect("create empty roster"),
            iroh: Some(iroh_startup(&state, peer)),
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            btle: None,
        },
        &quarantine,
    )
    .await;

    assert!(matches!(
        result,
        Err(crate::AsterRuntimeStartupError::EventRoutes(
            aster_node::EventRouteAuthorizationError::EligibilityRejected
        ))
    ));
    drop(held);
    held_gate.wait_for_attempts(1);
    held_gate.set(crate::test_support::CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    fs::remove_dir_all(state).expect("remove route-preflight state");
}

#[cfg(feature = "nearby-discovery")]
#[tokio::test]
async fn coordinated_iroh_rejects_nearby_discovery_before_cleanup_reservation() {
    let quarantine = CleanupQuarantine::isolated(1);
    let held_gate = CleanupGate::pending();
    let held = StartingAsterRuntime::for_test(&quarantine, held_gate.clone())
        .expect("occupy the cleanup reservation");
    let state = test_state("nearby-before-capacity");
    let peer = [0x7e; 32];
    let mut iroh = iroh_startup(&state, peer);
    let carrier = iroh.peers[0].carrier.id;
    iroh.forwarding = iroh
        .forwarding
        .with_nearby_discovery(
            vec![MissionNearbyPeer {
                carrier,
                mission: peer,
            }],
            Duration::from_secs(1),
        )
        .expect("configure nearby discovery");

    let result = crate::runtime::start_aster_runtime_with_quarantine(
        AsterRuntimeConfig {
            node: node_config(state.clone()),
            authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer,
                transport: EventTransportKind::IROH_QUIC_V1,
                carrier: EventCarrierConstraint::Authenticated(aster_node::StableCarrierId::new(
                    *carrier.as_bytes(),
                )),
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("create exact Iroh route"),
            iroh: Some(iroh),
            #[cfg(all(feature = "linux-btle", target_os = "linux"))]
            btle: None,
        },
        &quarantine,
    )
    .await;

    assert!(matches!(
        result,
        Err(crate::AsterRuntimeStartupError::Iroh(
            crate::iroh::IrohStartupError::Configuration(
                "nearby discovery is not supported for coordinated Iroh Event startup"
            )
        ))
    ));
    drop(held);
    held_gate.wait_for_attempts(1);
    held_gate.set(crate::test_support::CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    fs::remove_dir_all(state).expect("remove nearby-preflight state");
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn zero_btle_priority_fails_before_cleanup_reservation() {
    let quarantine = CleanupQuarantine::isolated(1);
    let held_gate = CleanupGate::pending();
    let held = StartingAsterRuntime::for_test(&quarantine, held_gate.clone())
        .expect("occupy the cleanup reservation");
    let state = test_state("zero-priority-before-capacity");
    let node = node_config(state.clone());
    let peer = [0x7f; 32];
    let mut btle = btle_startup(
        node.mission.identity(),
        node.mission.mission_authority_id(),
        peer,
    );
    btle.configured_priority = 0;

    let result = crate::runtime::start_aster_runtime_with_quarantine(
        AsterRuntimeConfig {
            node,
            authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer,
                transport: EventTransportKind::BLE_L2CAP_V1,
                carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("create exact BTLE route"),
            iroh: None,
            btle: Some(btle),
        },
        &quarantine,
    )
    .await;

    assert!(matches!(
        result,
        Err(crate::AsterRuntimeStartupError::LinuxBtle(
            crate::btle::LinuxBtleStartupError::Configuration
        ))
    ));
    drop(held);
    held_gate.wait_for_attempts(1);
    held_gate.set(crate::test_support::CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    fs::remove_dir_all(state).expect("remove zero-priority state");
}

#[tokio::test]
async fn no_transport_runtime_commits_and_accepts_durable_event_publication() {
    let state = test_state("no-transport");
    let runtime = start_aster_runtime(AsterRuntimeConfig {
        node: node_config(state.clone()),
        authorized_events: AuthorizedEventRoster::try_new([]).expect("empty roster is valid"),
        iroh: None,
        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        btle: None,
    })
    .await
    .expect("no transport is a valid running runtime");

    assert!(
        !runtime.node().open_transport_admission(),
        "startup must already have committed admission exactly once"
    );
    let events = runtime.node().selected_events();
    let client = publication_client(&events).await;
    let published = events
        .publish_numbered(
            NumberedEventPublishRequest {
                client_id: client.client_id,
                session: client.session,
                sequence: EventOperationSequence::new(1).expect("operation sequence"),
                predecessor: None,
                topic: Topic::new("chat.events").expect("topic"),
                scope: Scope::new("mission/team/alpha").expect("scope"),
                priority: Priority::Priority,
                logical_key: b"offline-durable-event".to_vec(),
                payload: b"persist without a currently available transport".to_vec(),
                tombstone: false,
            },
            EventPublishOptions::durable(),
        )
        .await
        .expect("durable publication must not depend on transport availability");
    assert!(published.inserted);

    runtime.shutdown().await.expect("runtime shutdown");
    fs::remove_dir_all(state).expect("runtime test cleanup");
}

#[tokio::test]
async fn coordinated_event_peer_allows_other_configured_iroh_peer() {
    let state = test_state("coordinated-event-with-other-iroh-peer");
    let selected_peer = [0x91; 32];
    let other_peer = [0x92; 32];
    let selected_carrier = aster_iroh::SecretKey::generate().public();
    let runtime = start_aster_runtime(AsterRuntimeConfig {
        node: node_config(state.clone()),
        authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer: selected_peer,
            transport: EventTransportKind::IROH_QUIC_V1,
            carrier: EventCarrierConstraint::Authenticated(aster_node::StableCarrierId::new(
                *selected_carrier.as_bytes(),
            )),
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("create coordinated Event roster"),
        iroh: Some(IrohStartup::new(
            aster_iroh::IrohEndpointStartupConfig {
                endpoint: aster_iroh::EndpointConfig::direct(([127, 0, 0, 1], 0).into()),
                pinned_relay: None,
                relay_only: false,
            },
            vec![
                MissionExpectedPeer {
                    carrier: aster_iroh::ExpectedPeer {
                        id: selected_carrier,
                        address: ([127, 0, 0, 1], 9).into(),
                    },
                    mission: selected_peer,
                },
                MissionExpectedPeer {
                    carrier: aster_iroh::ExpectedPeer {
                        id: aster_iroh::SecretKey::generate().public(),
                        address: ([127, 0, 0, 1], 10).into(),
                    },
                    mission: other_peer,
                },
            ],
            SelectedForwardingConfig::default(),
            selected_peer,
        )),
        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        btle: None,
    })
    .await
    .expect("start coordinated Event runtime");

    runtime
        .shutdown()
        .await
        .expect("stop coordinated Event runtime");
    fs::remove_dir_all(state).expect("remove coordinated Event state");
}

#[tokio::test]
async fn transport_neutral_node_enters_custody_before_readiness_wait() {
    let state = test_state("pending-transport-neutral");
    let mut pending = begin_externally_supervised_transport_neutral_node(
        node_config(state.clone()),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .expect("pending node custody is returned synchronously");

    pending
        .wait_until_ready()
        .await
        .expect("pending transport-neutral node readiness");
    let running = pending
        .into_running()
        .expect("ready transport-neutral node");
    running.shutdown().await.expect("pending node shutdown");
    fs::remove_dir_all(state).expect("pending transport-neutral cleanup");
}

#[tokio::test]
async fn pending_node_shutdown_reports_actor_startup_failure() {
    let root = test_state("pending-node-error");
    let invalid_state = root.join("not-a-directory");
    fs::write(&invalid_state, b"invalid node state root").expect("invalid state fixture");
    let pending = begin_externally_supervised_transport_neutral_node(
        node_config(invalid_state),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .expect("pending custody precedes actor startup");

    assert!(
        pending.shutdown().await.is_err(),
        "pending shutdown must preserve the node actor's startup error"
    );
    fs::remove_dir_all(root).expect("pending error cleanup");
}

#[tokio::test]
async fn pending_iroh_identity_is_compared_inside_the_pinned_node_actor() {
    let state = test_state("pending-iroh-identity-mismatch");
    let local_identity = NodeIdentity::load_or_create(&state).expect("local identity");
    let expected_local_endpoint = aster_iroh::SecretKey::generate().public();
    assert_ne!(local_identity.id(), expected_local_endpoint);
    drop(local_identity);
    let peer = [0x77; 32];
    let startup = iroh_startup(&state, peer);
    let mut pending = begin_supervised_node_with_pending_iroh_event_peer(
        startup
            .into_node_config(node_config(state.clone()))
            .expect("prepare Iroh startup")
            .node,
        SelectedForwardingConfig::default(),
        NodeOperatorOutputPolicy::CustomerSafe,
        peer,
        expected_local_endpoint,
    )
    .expect("pending node custody");

    let error = pending
        .wait_until_ready_for_port()
        .await
        .expect_err("mismatched public identity must fail before endpoint bind");
    assert!(
        matches!(error, aster_node::NodeError::Configuration(_)),
        "unexpected pending identity error: {error:?}"
    );
    pending
        .shutdown()
        .await
        .expect("failed actor custody consumed");
    fs::remove_dir_all(state).expect("identity mismatch cleanup");
}

#[tokio::test]
async fn retirement_closes_application_admission_before_cleanup_wait() {
    let state = test_state("retirement-closes-admission");
    let pending = begin_externally_supervised_transport_neutral_node(
        node_config(state.clone()),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .expect("pending node");
    let cleanup = CleanupGate::pending();
    let mut starting =
        StartingAsterRuntime::for_test(&CleanupQuarantine::isolated(1), cleanup.clone())
            .expect("cleanup reservation");
    let mut pending = pending;
    pending.wait_until_ready().await.expect("node readiness");
    let node = pending.into_running().expect("running node");
    let events = node.selected_events();
    starting.install_node_for_test(node);
    let runtime = starting.commit();

    let shutdown = tokio::spawn(runtime.shutdown());
    tokio::task::yield_now().await;
    cleanup.wait_for_attempts(1);

    let result = events
        .begin_publication_session(
            EventClientId::new(b"retiring-runtime".to_vec()).expect("client id"),
            0,
            vec![0x71; 32],
        )
        .await;
    assert!(
        result.is_err(),
        "retirement must close application admission"
    );

    cleanup.set(crate::test_support::CleanupOutcome::Confirmed);
    shutdown
        .await
        .expect("shutdown task")
        .expect("runtime shutdown");
    fs::remove_dir_all(state).expect("retirement test cleanup");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_closes_application_admission_before_quarantine_dispatch() {
    let state = test_state("drop-closes-admission");
    let pending = begin_externally_supervised_transport_neutral_node(
        node_config(state.clone()),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .expect("pending node");
    let faults = ExecutorFaults::default();
    faults.pause_dispatch();
    let quarantine = CleanupQuarantine::isolated_with_faults(1, 1, faults.clone());
    let mut starting = StartingAsterRuntime::for_test(&quarantine, CleanupGate::confirmed())
        .expect("cleanup reservation");
    let mut pending = pending;
    pending.wait_until_ready().await.expect("node readiness");
    let node = pending.into_running().expect("running node");
    let events = node.selected_events();
    starting.install_node_for_test(node);

    drop(starting.commit());

    let result = events
        .begin_publication_session(
            EventClientId::new(b"dropped-runtime".to_vec()).expect("client id"),
            0,
            vec![0x72; 32],
        )
        .await;
    assert!(
        result.is_err(),
        "dropping the aggregate must synchronously close application admission"
    );

    faults.resume_dispatch();
    quarantine.wait_until_vacant_for_test();
    fs::remove_dir_all(state).expect("drop admission test cleanup");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_closes_pending_node_admission_before_quarantine_dispatch() {
    let state = test_state("drop-closes-pending-admission");
    let mut pending = begin_externally_supervised_transport_neutral_node(
        node_config(state.clone()),
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .expect("pending node");
    pending.wait_until_ready().await.expect("node readiness");
    let events = pending.selected_events_for_test();
    let faults = ExecutorFaults::default();
    faults.pause_dispatch();
    let quarantine = CleanupQuarantine::isolated_with_faults(1, 1, faults.clone());
    let mut starting = StartingAsterRuntime::for_test(&quarantine, CleanupGate::confirmed())
        .expect("cleanup reservation");
    starting.install_pending_node_for_test(pending);

    drop(starting.commit());

    let result = events
        .begin_publication_session(
            EventClientId::new(b"dropped-pending-runtime".to_vec()).expect("client id"),
            0,
            vec![0x73; 32],
        )
        .await;
    assert!(
        result.is_err(),
        "dropping the aggregate must synchronously close pending-node admission"
    );

    faults.resume_dispatch();
    quarantine.wait_until_vacant_for_test();
    fs::remove_dir_all(state).expect("drop pending admission test cleanup");
}

#[tokio::test]
async fn iroh_only_runtime_retains_owner_and_secure_event_route() {
    let state = test_state("iroh-only");
    let peer = [0xd1; 32];
    let iroh = iroh_startup(&state, peer);
    let runtime = start_aster_runtime(AsterRuntimeConfig {
        node: node_config(state.clone()),
        authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::IROH_QUIC_V1,
            carrier: EventCarrierConstraint::Authenticated(aster_node::StableCarrierId::new(
                *iroh.peers[0].carrier.id.as_bytes(),
            )),
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("valid Iroh-only roster"),
        iroh: Some(iroh),
        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        btle: None,
    })
    .await
    .expect("Iroh-only runtime");

    runtime
        .iroh_port()
        .expect("concrete non-owning Iroh port")
        .validate_live()
        .expect("aggregate retains sole Iroh owner");
    assert_eq!(runtime.node().automatic_iroh_event_peer(), Some(peer));
    assert!(!runtime.node().open_transport_admission());

    runtime
        .shutdown()
        .await
        .expect("Iroh-only runtime shutdown");
    fs::remove_dir_all(state).expect("Iroh-only test cleanup");
}

#[tokio::test]
async fn pending_node_reaches_custody_milestone_before_endpoint_bind() {
    let state = test_state("pending-before-bind");
    let peer = [0xb1; 32];
    let iroh = iroh_startup(&state, peer);
    let bind = UdpSocket::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("occupy deferred Iroh address");
    let address = bind.local_addr().expect("deferred Iroh address");
    let node = node_config(state.clone());
    let secret = NodeIdentity::load_or_create(&state)
        .expect("create local Iroh identity")
        .secret()
        .expect("load local Iroh secret");
    let expected_local_endpoint = secret.public();
    let mut pending = begin_supervised_node_with_pending_iroh_event_peer(
        NodeConfig {
            state: node.state,
            bind: address,
            mission: node.mission,
            peers: iroh.peers,
            mutable_interests: node.mutable_interests,
            sync_interval: node.sync_interval,
            run_for: node.run_for,
            application: node.application,
        },
        iroh.forwarding,
        NodeOperatorOutputPolicy::CustomerSafe,
        peer,
        expected_local_endpoint,
    )
    .expect("pending node enters cleanup custody synchronously");
    timeout(Duration::from_secs(2), pending.wait_until_ready_for_port())
        .await
        .expect("node reaches pre-bind milestone")
        .expect("node validates before external endpoint acquisition");

    drop(bind);
    let (owner, port) = aster_iroh::bind_owned(
        secret,
        aster_iroh::IrohEndpointStartupConfig {
            endpoint: aster_iroh::EndpointConfig::direct(address),
            pinned_relay: None,
            relay_only: false,
        },
    )
    .await
    .expect("bind only after pending node milestone");
    pending
        .supply_port_in_place(port)
        .await
        .expect("port supply completes node startup");
    let running = pending
        .into_running()
        .expect("supplied node converts without another await");
    assert!(
        running.open_transport_admission(),
        "one-shot port supply returns the node with admission still closed"
    );
    assert!(!running.open_transport_admission());

    running.shutdown().await.expect("pending node shutdown");
    owner.shutdown().await.expect("pending endpoint shutdown");
    fs::remove_dir_all(state).expect("pending node test cleanup");
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn mismatched_btle_local_authority_fails_before_node_or_radio_acquisition() {
    let state = test_state("btle-local-authority-rejected");
    let node = node_config(state.clone());
    let local = node.mission.identity();
    let authority = node.mission.mission_authority_id();
    let peer = [0x82; 32];
    let btle = btle_startup([0x83; 32], authority, peer);

    let error = match start_aster_runtime(AsterRuntimeConfig {
        node,
        authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::BLE_L2CAP_V1,
            carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("valid BTLE route"),
        iroh: None,
        btle: Some(btle),
    })
    .await
    {
        Ok(runtime) => {
            runtime
                .shutdown()
                .await
                .expect("unexpected runtime shutdown");
            panic!("mismatched BTLE local mission started")
        }
        Err(error) => error,
    };

    assert_ne!(local, [0x83; 32]);
    assert!(matches!(
        error,
        crate::AsterRuntimeStartupError::LinuxBtle(crate::btle::LinuxBtleStartupError::Authority)
    ));
    assert!(
        !state.join("identity.key").exists(),
        "authority rejection precedes node and radio acquisition"
    );
    fs::remove_dir_all(state).expect("BTLE local authority test cleanup");
}

#[tokio::test]
async fn occupied_iroh_bind_rolls_back_already_owned_pending_node() {
    let state = test_state("iroh-bind-rollback");
    let peer = [0xa3; 32];
    let mut iroh = iroh_startup(&state, peer);
    let carrier = *iroh.peers[0].carrier.id.as_bytes();
    let blocker = UdpSocket::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("occupy Iroh bind address");
    let address = blocker.local_addr().expect("occupied Iroh address");
    iroh.endpoint.endpoint.bind = address;

    let error = match start_aster_runtime(AsterRuntimeConfig {
        node: node_config(state.clone()),
        authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::IROH_QUIC_V1,
            carrier: EventCarrierConstraint::Authenticated(aster_node::StableCarrierId::new(
                carrier,
            )),
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("valid occupied-bind roster"),
        iroh: Some(iroh),
        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        btle: None,
    })
    .await
    {
        Ok(runtime) => {
            runtime
                .shutdown()
                .await
                .expect("unexpected runtime shutdown");
            panic!("occupied Iroh address unexpectedly bound")
        }
        Err(error) => error,
    };
    assert!(matches!(error, crate::AsterRuntimeStartupError::Iroh(_)));
    drop(blocker);

    let runtime = start_aster_runtime(AsterRuntimeConfig {
        node: node_config(state.clone()),
        authorized_events: AuthorizedEventRoster::try_new([]).expect("empty roster"),
        iroh: None,
        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        btle: None,
    })
    .await
    .expect("startup error returns only after pending node rollback is confirmed");
    runtime
        .shutdown()
        .await
        .expect("post-rollback runtime shutdown");
    fs::remove_dir_all(state).expect("bind rollback cleanup");
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn btle_only_runtime_retains_unavailable_owner_under_node_authority() {
    let state = test_state("btle-only");
    let node = node_config(state.clone());
    let local = node.mission.identity();
    let authority = node.mission.mission_authority_id();
    let peer = [0xfe; 32];
    let runtime = start_aster_runtime(AsterRuntimeConfig {
        node,
        authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::BLE_L2CAP_V1,
            carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("valid BLE-only roster"),
        iroh: None,
        btle: Some(btle_startup(local, authority, peer)),
    })
    .await
    .expect("hardware-unavailable BTLE owner remains a valid runtime");

    assert!(
        runtime.linux_btle().is_some(),
        "hardware absence keeps the concrete adapter owner alive"
    );
    assert!(!runtime.node().open_transport_admission());

    runtime
        .shutdown()
        .await
        .expect("BTLE-only runtime shutdown");
    fs::remove_dir_all(state).expect("BTLE-only test cleanup");
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn operational_btle_unavailable_does_not_signal_software_fault() {
    // Break caught: treating adapter Unavailable as owner loss would rebuild a
    // healthy aggregate instead of leaving adapter recovery inside the owner.
    let state = test_state("btle-unavailable-not-fault");
    let node = node_config(state.clone());
    let local = node.mission.identity();
    let authority = node.mission.mission_authority_id();
    let peer = [0xfd; 32];
    let mut runtime = start_aster_runtime(AsterRuntimeConfig {
        node,
        authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::BLE_L2CAP_V1,
            carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("valid BLE-only roster"),
        iroh: None,
        btle: Some(btle_startup(local, authority, peer)),
    })
    .await
    .expect("hardware-unavailable BTLE owner remains live");

    assert!(
        timeout(
            Duration::from_millis(100),
            runtime.wait_for_software_fault()
        )
        .await
        .is_err(),
        "operational Unavailable must not look like owner loss"
    );

    runtime.shutdown().await.expect("runtime shutdown");
    fs::remove_dir_all(state).expect("BTLE software-fault test cleanup");
}

#[tokio::test]
async fn unexpected_node_owner_exit_signals_software_fault() {
    // Break caught: an application status request is not a terminal owner
    // signal and can hide or invent aggregate reconstruction events.
    let state = test_state("node-owner-exit-fault");
    let mut runtime = start_aster_runtime(AsterRuntimeConfig {
        node: node_config(state.clone()),
        authorized_events: AuthorizedEventRoster::try_new([]).expect("empty roster"),
        iroh: None,
        #[cfg(all(feature = "linux-btle", target_os = "linux"))]
        btle: None,
    })
    .await
    .expect("node runtime");

    runtime.inject_node_owner_exit_for_test();
    timeout(Duration::from_secs(2), runtime.wait_for_software_fault())
        .await
        .expect("terminal node owner reaches aggregate monitor");

    let _ = runtime.shutdown().await;
    fs::remove_dir_all(state).expect("node owner-exit test cleanup");
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn unexpected_btle_owner_exit_signals_software_fault() {
    // Break caught: a terminal aggregate owner could otherwise leave the
    // agent waiting forever with a runtime that cannot recover internally.
    let state = test_state("btle-owner-exit-fault");
    let node = node_config(state.clone());
    let local = node.mission.identity();
    let authority = node.mission.mission_authority_id();
    let peer = [0xfc; 32];
    let mut runtime = start_aster_runtime(AsterRuntimeConfig {
        node,
        authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::BLE_L2CAP_V1,
            carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("valid BLE-only roster"),
        iroh: None,
        btle: Some(btle_startup(local, authority, peer)),
    })
    .await
    .expect("BTLE runtime");

    runtime.inject_linux_btle_owner_exit_for_test();
    timeout(Duration::from_secs(2), runtime.wait_for_software_fault())
        .await
        .expect("terminal owner reaches borrowed aggregate monitor");

    runtime.shutdown().await.expect("runtime shutdown");
    fs::remove_dir_all(state).expect("BTLE owner-exit test cleanup");
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn btle_credential_authority_is_retained_until_aggregate_retirement() {
    struct AuthorityProbe(Arc<AtomicBool>);

    impl Drop for AuthorityProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let state = test_state("btle-authority-custody");
    let node = node_config(state.clone());
    let local = node.mission.identity();
    let authority = node.mission.mission_authority_id();
    let peer = [0xfb; 32];
    let dropped = Arc::new(AtomicBool::new(false));
    let btle = btle_startup(local, authority, peer)
        .with_credential_authority(AuthorityProbe(Arc::clone(&dropped)));
    let runtime = start_aster_runtime(AsterRuntimeConfig {
        node,
        authorized_events: AuthorizedEventRoster::try_new([AuthorizedEventRoute {
            peer,
            transport: EventTransportKind::BLE_L2CAP_V1,
            carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
            emission: EventEmissionPolicy::Normal,
        }])
        .expect("valid BLE-only roster"),
        iroh: None,
        btle: Some(btle),
    })
    .await
    .expect("BTLE runtime");

    assert!(!dropped.load(Ordering::Acquire));
    runtime.shutdown().await.expect("runtime shutdown");
    assert!(dropped.load(Ordering::Acquire));
    fs::remove_dir_all(state).expect("BTLE authority custody test cleanup");
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn unconfirmed_cleanup_retains_btle_authority_in_outer_quarantine() {
    struct AuthorityProbe(Arc<AtomicBool>);

    impl Drop for AuthorityProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let quarantine = CleanupQuarantine::isolated(1);
    let cleanup = CleanupGate::unconfirmed();
    let dropped = Arc::new(AtomicBool::new(false));
    let mut starting = StartingAsterRuntime::for_test(&quarantine, cleanup.clone())
        .expect("reserve aggregate cleanup");
    starting.install_btle_credential_authority_for_test(AuthorityProbe(Arc::clone(&dropped)));
    let runtime = starting.commit();

    assert!(runtime.shutdown().await.is_err());
    quarantine.wait_for_counts_for_test(0, 0, 1);
    assert!(
        !dropped.load(Ordering::Acquire),
        "unconfirmed platform cleanup retains exact credential authority"
    );

    cleanup.set(crate::test_support::CleanupOutcome::Confirmed);
    quarantine.wait_until_vacant_for_test();
    assert!(dropped.load(Ordering::Acquire));
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn combined_runtime_consumes_two_routes_for_one_semantic_peer() {
    let state = test_state("combined");
    let node = node_config(state.clone());
    let local = node.mission.identity();
    let authority = node.mission.mission_authority_id();
    let peer = [0xc2; 32];
    let iroh = iroh_startup(&state, peer);
    let carrier = *iroh.peers[0].carrier.id.as_bytes();
    let runtime = start_aster_runtime(AsterRuntimeConfig {
        node,
        authorized_events: AuthorizedEventRoster::try_new([
            AuthorizedEventRoute {
                peer,
                transport: EventTransportKind::IROH_QUIC_V1,
                carrier: EventCarrierConstraint::Authenticated(aster_node::StableCarrierId::new(
                    carrier,
                )),
                emission: EventEmissionPolicy::Normal,
            },
            AuthorizedEventRoute {
                peer,
                transport: EventTransportKind::BLE_L2CAP_V1,
                carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                emission: EventEmissionPolicy::Normal,
            },
        ])
        .expect("same peer may have one exact route per transport"),
        iroh: Some(iroh),
        btle: Some(btle_startup(local, authority, peer)),
    })
    .await
    .expect("combined runtime");

    assert!(runtime.linux_btle().is_some(), "combined BTLE owner");
    assert_eq!(
        peer,
        runtime
            .node()
            .automatic_iroh_event_peer()
            .expect("Iroh peer"),
        "both route capabilities share one node-owned semantic peer"
    );
    runtime
        .iroh_port()
        .expect("combined Iroh owner")
        .validate_live()
        .expect("combined Iroh owner remains live");
    assert!(!runtime.node().open_transport_admission());

    runtime.shutdown().await.expect("combined runtime shutdown");
    fs::remove_dir_all(state).expect("combined test cleanup");
}

#[cfg(all(feature = "linux-btle", target_os = "linux"))]
#[tokio::test]
async fn combined_runtime_accepts_distinct_validated_transport_peers() {
    // Break caught: the composition layer must not invent a same-peer rule
    // when validated agent policy names independent Iroh and BTLE peers.
    let state = test_state("combined-distinct-peers");
    let node = node_config(state.clone());
    let local = node.mission.identity();
    let authority = node.mission.mission_authority_id();
    let iroh_peer = [0xc3; 32];
    let btle_peer = [0xc4; 32];
    let iroh = iroh_startup(&state, iroh_peer);
    let carrier = *iroh.peers[0].carrier.id.as_bytes();
    let runtime = start_aster_runtime(AsterRuntimeConfig {
        node,
        authorized_events: AuthorizedEventRoster::try_new([
            AuthorizedEventRoute {
                peer: iroh_peer,
                transport: EventTransportKind::IROH_QUIC_V1,
                carrier: EventCarrierConstraint::Authenticated(aster_node::StableCarrierId::new(
                    carrier,
                )),
                emission: EventEmissionPolicy::Normal,
            },
            AuthorizedEventRoute {
                peer: btle_peer,
                transport: EventTransportKind::BLE_L2CAP_V1,
                carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                emission: EventEmissionPolicy::Normal,
            },
        ])
        .expect("distinct transport peers"),
        iroh: Some(iroh),
        btle: Some(btle_startup(local, authority, btle_peer)),
    })
    .await
    .expect("combined distinct-peer runtime");

    runtime.shutdown().await.expect("combined runtime shutdown");
    fs::remove_dir_all(state).expect("combined distinct-peer cleanup");
}
