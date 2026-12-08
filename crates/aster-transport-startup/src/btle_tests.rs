use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use aster_contact::{
    CarrierPeerEvidence, ChannelBindingCapability, ContactError, ContactErrorKind, ContactFuture,
    ContactPreflight, ContactRequestHandler, OrderedContact, StableCarrierId, TransientLocator,
};
use aster_node::{
    AuthorizedEventRoster, AuthorizedEventRoute, AutomaticEventAttemptOutcome, ContactReason,
    EventCarrierConstraint, EventEmissionPolicy, EventRouteAuthorizationError, EventTransportKind,
    MutableSourceInterests, NodeApplication, NodeOperatorOutputPolicy, OrderedEventContactRole,
    TransportNeutralNodeConfig, mission::UnprotectedReferenceMission,
    start_externally_supervised_transport_neutral_node,
};

use crate::btle::{
    LinuxBtleCoordinator, LinuxBtleNodeContact, LinuxBtleStartupError,
    attach_linux_btle_event_route, commit_linux_btle_transport_admission,
};
use aster_ble_linux::{FixedRole, LinuxBtleCarrierContact as _, LinuxBtleCarrierContactOperation};

fn test_state(label: &str) -> PathBuf {
    static NEXT_STATE: AtomicU64 = AtomicU64::new(1);
    let state = std::env::temp_dir().join(format!(
        "aster-transport-startup-btle-{label}-{}-{}",
        std::process::id(),
        NEXT_STATE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&state).expect("create BTLE startup test state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
        .expect("owner-only BTLE startup test state");
    state
}

async fn test_node(label: &str) -> (PathBuf, aster_node::RunningNode) {
    let state = test_state(label);
    let mission = UnprotectedReferenceMission::from_bytes(
        include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle").to_vec(),
    )
    .expect("test mission");
    let node = start_externally_supervised_transport_neutral_node(
        TransportNeutralNodeConfig {
            state: state.clone(),
            mission,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("transport-neutral test node");
    (state, node)
}

async fn test_supervised_node(label: &str) -> (PathBuf, aster_node::RunningNode) {
    let state = test_state(label);
    let mission = UnprotectedReferenceMission::from_bytes(
        include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle").to_vec(),
    )
    .expect("test mission");
    let node = start_externally_supervised_transport_neutral_node(
        TransportNeutralNodeConfig {
            state: state.clone(),
            mission,
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        NodeOperatorOutputPolicy::CustomerSafe,
    )
    .await
    .expect("externally supervised transport-neutral test node");
    (state, node)
}

struct FailingOrderedContact;

impl FailingOrderedContact {
    fn failure<T>() -> ContactFuture<'static, T> {
        Box::pin(async {
            Err(ContactError::new(
                ContactErrorKind::Transport,
                "synthetic contact failure",
            ))
        })
    }
}

impl OrderedContact for FailingOrderedContact {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        CarrierPeerEvidence::UnauthenticatedLocator {
            transient_locator: TransientLocator::new(vec![0x45]).expect("test locator"),
        }
    }

    fn max_frame_bytes(&self) -> usize {
        4096
    }

    fn request_with_total_limit<'a>(
        &'a self,
        _request: &'a [u8],
        _total_limit: usize,
    ) -> ContactFuture<'a, Vec<u8>> {
        Self::failure()
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        _request: &'a [u8],
        _total_limit: usize,
        _before_write: ContactPreflight<'a>,
    ) -> ContactFuture<'a, Vec<u8>> {
        Self::failure()
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        _total_limit: usize,
        _handler: ContactRequestHandler<'a>,
    ) -> ContactFuture<'a, bool> {
        Self::failure()
    }

    fn finish_as_initiator(&self) -> ContactFuture<'_, ()> {
        Self::failure()
    }

    fn finish_as_responder(&self) -> ContactFuture<'_, ()> {
        Self::failure()
    }

    fn close(&self) {}
}

fn authorized_btle_route(
    node: &aster_node::RunningNode,
    peer: [u8; 32],
) -> aster_node::AuthorizedEventAdapterPort {
    let capability = node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer,
                transport: EventTransportKind::BLE_L2CAP_V1,
                carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("valid BTLE route roster"),
        )
        .expect("node-issued BTLE capability")
        .pop()
        .expect("BTLE capability");
    attach_linux_btle_event_route(
        node,
        capability,
        TransientLocator::new(vec![0x40]).expect("bounded transient locator"),
    )
    .expect("attach node-authorized BTLE route")
}

#[tokio::test]
async fn linux_btle_attachment_uses_only_exact_node_issued_route_authority() {
    let (state, node) = test_node("route-authority").await;
    let peer = [0x61; 32];
    let mut capabilities = node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([
                AuthorizedEventRoute {
                    peer,
                    transport: EventTransportKind::BLE_L2CAP_V1,
                    carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                    emission: EventEmissionPolicy::Normal,
                },
                AuthorizedEventRoute {
                    peer: [0x62; 32],
                    transport: EventTransportKind::IROH_QUIC_V1,
                    carrier: EventCarrierConstraint::Authenticated(StableCarrierId::new(
                        [0x71; 32],
                    )),
                    emission: EventEmissionPolicy::Normal,
                },
                AuthorizedEventRoute {
                    peer: [0x63; 32],
                    transport: EventTransportKind::IROH_QUIC_V1,
                    carrier: EventCarrierConstraint::Authenticated(StableCarrierId::new(
                        [0x72; 32],
                    )),
                    emission: EventEmissionPolicy::Normal,
                },
            ])
            .expect("valid Event route roster"),
        )
        .expect("node-issued route capabilities");
    let bridge_wrong_transport = capabilities.pop().expect("bridge Iroh capability");
    let wrong_carrier = capabilities.pop().expect("helper Iroh capability");
    let btle = capabilities.pop().expect("BTLE capability");

    let port = attach_linux_btle_event_route(
        &node,
        btle,
        TransientLocator::new(vec![0x41]).expect("bounded transient locator"),
    )
    .expect("attach node-authorized BTLE route");
    assert_eq!(port.transport_kind(), EventTransportKind::BLE_L2CAP_V1);
    assert_eq!(port.mission_peer_expectation().mission_id(), peer);

    assert!(matches!(
        attach_linux_btle_event_route(
            &node,
            wrong_carrier,
            TransientLocator::new(vec![0x42]).expect("bounded transient locator"),
        ),
        Err(EventRouteAuthorizationError::CarrierEvidenceMismatch)
    ));
    let iroh = node
        .attach_event_route(
            bridge_wrong_transport,
            CarrierPeerEvidence::AuthenticatedCarrier {
                stable_carrier_id: StableCarrierId::new([0x72; 32]),
                channel_binding: ChannelBindingCapability::Derivable,
            },
        )
        .expect("attach node-authorized Iroh route");
    assert!(commit_linux_btle_transport_admission(&node).is_ok());
    assert!(matches!(
        LinuxBtleNodeContact::new(Arc::new(iroh)),
        Err(LinuxBtleStartupError::Authority)
    ));

    node.close_transport_admission();
    assert_eq!(
        port.run_scheduled_attempt().await,
        AutomaticEventAttemptOutcome::AdmissionClosed,
        "closing admission must revoke the attached route authority"
    );
    drop(port);
    node.shutdown().await.expect("BTLE startup test shutdown");
    fs::remove_dir_all(state).expect("BTLE startup test cleanup");
}

#[tokio::test]
async fn linux_btle_attachment_rejects_route_after_transport_admission_closes() {
    let (state, node) = test_node("closed-admission").await;
    let capability = node
        .authorize_event_routes(
            AuthorizedEventRoster::try_new([AuthorizedEventRoute {
                peer: [0x63; 32],
                transport: EventTransportKind::BLE_L2CAP_V1,
                carrier: EventCarrierConstraint::MissionAuthenticatedLocator,
                emission: EventEmissionPolicy::Normal,
            }])
            .expect("valid BTLE route roster"),
        )
        .expect("node-issued BTLE capability")
        .pop()
        .expect("BTLE capability");

    node.close_transport_admission();
    assert!(matches!(
        attach_linux_btle_event_route(
            &node,
            capability,
            TransientLocator::new(vec![0x43]).expect("bounded transient locator"),
        ),
        Err(EventRouteAuthorizationError::AdmissionClosed)
    ));

    node.shutdown().await.expect("BTLE startup test shutdown");
    fs::remove_dir_all(state).expect("BTLE startup test cleanup");
}

#[tokio::test]
async fn supervised_btle_startup_opens_admission_only_at_final_commit() {
    let (state, node) = test_supervised_node("admission-commit").await;
    let route = authorized_btle_route(&node, [0x66; 32]);
    let contact: Arc<dyn OrderedContact> = Arc::new(FailingOrderedContact);

    let before_commit = route
        .run_contact(OrderedEventContactRole::Responder, Arc::clone(&contact))
        .await
        .expect_err("supervised startup must begin admission-closed");
    assert_eq!(before_commit.reason(), ContactReason::AdmissionBusy);

    commit_linux_btle_transport_admission(&node).expect("commit composed BTLE startup");
    let after_commit = route
        .run_contact(OrderedEventContactRole::Responder, contact)
        .await
        .expect_err("synthetic contact must fail after admission opens");
    assert_ne!(after_commit.reason(), ContactReason::AdmissionBusy);

    node.close_transport_admission();
    node.shutdown().await.expect("BTLE startup test shutdown");
    fs::remove_dir_all(state).expect("BTLE startup test cleanup");
}

#[tokio::test]
async fn node_bridge_maps_node_contact_outcomes_into_carrier_operations() {
    let (state, node) = test_node("node-outcome-mapping").await;
    let route = Arc::new(authorized_btle_route(&node, [0x68; 32]));
    commit_linux_btle_transport_admission(&node).expect("commit test transport admission");
    let bridge = LinuxBtleNodeContact::new(route).expect("node-owned BTLE bridge");
    let contact: Arc<dyn OrderedContact> = Arc::new(FailingOrderedContact);

    assert_eq!(
        bridge.run(FixedRole::Initiator, contact).await,
        LinuxBtleCarrierContactOperation::ReopenAfterBackoff,
        "the startup bridge, not the carrier adapter, owns node outcome mapping"
    );

    node.close_transport_admission();
    node.shutdown().await.expect("BTLE startup test shutdown");
    fs::remove_dir_all(state).expect("BTLE startup test cleanup");
}

#[tokio::test]
async fn coordinator_keeps_one_bounded_attempt_and_revokes_registration_on_owner_loss() {
    use aster_ble_linux::{BtleAvailability, test_support::automatic_carrier_test_channel};

    let (state, node) = test_node("bounded-attempt-and-revocation").await;
    let route = std::sync::Arc::new(authorized_btle_route(&node, [0x64; 32]));
    let (mut driver, carrier) = automatic_carrier_test_channel(BtleAvailability::Available);
    let coordinator = LinuxBtleCoordinator::start(
        carrier,
        route.clone(),
        10,
        aster_ble_linux::FixedRole::Initiator,
    )
    .expect("start authorized BTLE coordinator");
    commit_linux_btle_transport_admission(&node).expect("commit test transport admission");
    let first_route = route.clone();
    let first = tokio::spawn(async move { first_route.run_scheduled_attempt().await });
    let request = tokio::time::timeout(Duration::from_secs(1), driver.recv_outbound())
        .await
        .expect("bounded attempt deadline")
        .expect("one outbound carrier request");
    let second_route = route.clone();
    let second = tokio::spawn(async move { second_route.run_scheduled_attempt().await });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), driver.recv_outbound())
            .await
            .is_err(),
        "a second carrier request must remain backpressured while one attempt is active"
    );
    drop(request);
    drop(driver);
    let _ = tokio::time::timeout(Duration::from_secs(1), first)
        .await
        .expect("first attempt completion");
    let _ = tokio::time::timeout(Duration::from_secs(1), second)
        .await
        .expect("backpressured attempt completion");

    let mut completion = coordinator.completion();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !*completion.borrow_and_update() {
            completion.changed().await.expect("coordinator completion");
        }
    })
    .await
    .expect("owner-loss completion deadline");

    assert!(matches!(
        route.register_paired(aster_node::EventAdapterSnapshot::new(
            EventTransportKind::BLE_L2CAP_V1,
            0,
            aster_node::EventAdapterState::Unavailable,
            true,
            10,
        )),
        Err(EventRouteAuthorizationError::AdmissionClosed)
    ));

    coordinator.shutdown().await.expect("coordinator shutdown");
    node.close_transport_admission();
    node.shutdown().await.expect("BTLE startup test shutdown");
    fs::remove_dir_all(state).expect("BTLE startup test cleanup");
}

#[tokio::test]
async fn listener_role_never_publishes_false_outbound_availability() {
    use aster_ble_linux::{
        BtleAvailability, FixedRole, test_support::automatic_carrier_test_channel,
    };

    let (state, node) = test_node("listener-no-outbound").await;
    let route = Arc::new(authorized_btle_route(&node, [0x67; 32]));
    let (mut driver, carrier) = automatic_carrier_test_channel(BtleAvailability::Available);
    let coordinator =
        LinuxBtleCoordinator::start(carrier, Arc::clone(&route), 10, FixedRole::Listener)
            .expect("start listener BTLE coordinator");
    commit_linux_btle_transport_admission(&node).expect("commit test transport admission");

    assert!(
        tokio::time::timeout(Duration::from_millis(50), route.run_scheduled_attempt())
            .await
            .is_err(),
        "listener registration must stay unavailable for outbound selection"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), driver.recv_outbound())
            .await
            .is_err(),
        "listener role must not request an outbound carrier"
    );

    coordinator.shutdown().await.expect("coordinator shutdown");
    drop(driver);
    node.close_transport_admission();
    node.shutdown().await.expect("BTLE startup test shutdown");
    fs::remove_dir_all(state).expect("BTLE startup test cleanup");
}
