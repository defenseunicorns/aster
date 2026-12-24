use super::*;

#[tokio::test]
async fn live_selected_state_and_record_are_durable_idempotent_and_close_admission() {
    use crate::application::{
        ApplicationErrorKind, MAX_SELECTED_RECORD_DELIVERIES,
        MAX_SELECTED_RECORD_SUBSCRIPTION_SCAN, MAX_SELECTED_STATE_DELIVERIES,
        MAX_SELECTED_STATE_SUBSCRIPTION_SCAN, RecordAcknowledgement, RecordPollRequest,
        RecordPublishRequest, RecordQuery, RecordSubscriptionRequest, RecordUnsubscribe,
        StateAcknowledgement, StatePollRequest, StatePublishRequest, StateQuery,
        StateSubscriptionRequest, StateUnsubscribe,
    };

    let state = root("live-selected-mutable-actor");
    let scope = Scope::new("test/runtime").expect("scope");
    let topic = Topic::new("opaque").expect("topic");
    let state_key = b"live-state".to_vec();
    let record_key = b"live-record".to_vec();
    let mission = test_mission();
    let restart_mission = mission.clone();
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
    .expect("start live selected mutable actor");
    let selected_state = running.selected_state();
    let selected_records = running.selected_records();
    assert_eq!(selected_state.identity(), selected_records.identity());
    assert_eq!(
        selected_state.mission_authority(),
        selected_records.mission_authority()
    );

    let state_request = StatePublishRequest {
        operation_key: b"runtime-live-state-publish".to_vec(),
        topic: topic.clone(),
        scope: scope.clone(),
        priority: Priority::Priority,
        logical_key: state_key.clone(),
        payload: b"live State payload".to_vec(),
        tombstone: false,
    };
    let published_state = selected_state
        .publish(state_request.clone())
        .await
        .expect("publish State while live");
    assert!(published_state.inserted);
    let retried_state = selected_state
        .publish(state_request.clone())
        .await
        .expect("retry exact live State publication");
    assert!(!retried_state.inserted);
    assert_eq!(retried_state.id, published_state.id);
    assert_eq!(
        retried_state.acceptance_marker,
        published_state.acceptance_marker
    );
    let mut conflicting_state = state_request;
    conflicting_state.payload = b"changed State payload".to_vec();
    assert_eq!(
        selected_state
            .publish(conflicting_state)
            .await
            .expect_err("changed State operation key must fail")
            .kind(),
        ApplicationErrorKind::Conflict
    );

    let record_request = RecordPublishRequest {
        operation_key: b"runtime-live-record-publish".to_vec(),
        topic: topic.clone(),
        scope: scope.clone(),
        priority: Priority::Priority,
        logical_key: record_key.clone(),
        payload: b"live Record payload".to_vec(),
        tombstone: false,
    };
    let published_record = selected_records
        .publish(record_request.clone())
        .await
        .expect("publish Record while live");
    assert!(published_record.inserted);
    let retried_record = selected_records
        .publish(record_request.clone())
        .await
        .expect("retry exact live Record publication");
    assert!(!retried_record.inserted);
    assert_eq!(retried_record.id, published_record.id);
    assert_eq!(
        retried_record.acceptance_marker,
        published_record.acceptance_marker
    );
    assert!(
        published_record.publisher_counter > published_state.publisher_counter,
        "State and Record publications share one causal frontier"
    );
    let mut conflicting_record = record_request;
    conflicting_record.payload = b"changed Record payload".to_vec();
    assert_eq!(
        selected_records
            .publish(conflicting_record)
            .await
            .expect_err("changed Record operation key must fail")
            .kind(),
        ApplicationErrorKind::Conflict
    );

    let state_query = StateQuery {
        topic: topic.clone(),
        scope: scope.clone(),
        logical_key: state_key,
        include_recoverable_versions: true,
    };
    let state_projection = selected_state
        .query(state_query.clone())
        .await
        .expect("query State while live");
    let current_state = state_projection.current.expect("current live State");
    assert_eq!(current_state.id, published_state.id);
    assert_eq!(current_state.payload, b"live State payload");
    assert!(state_projection.recoverable.is_empty());

    let state_subscription = selected_state
        .subscribe(StateSubscriptionRequest {
            operation_key: b"runtime-live-state-subscription".to_vec(),
            topic: state_query.topic.clone(),
            scope: state_query.scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("subscribe to retained State while live");
    assert!(state_subscription.inserted);
    let state_delivery = selected_state
        .poll(StatePollRequest {
            subscription: state_subscription.id,
            delivery_limit: MAX_SELECTED_STATE_DELIVERIES,
            scan_limit: MAX_SELECTED_STATE_SUBSCRIPTION_SCAN,
        })
        .await
        .expect("poll State through live actor");
    assert_eq!(state_delivery.deliveries.len(), 1);
    assert_eq!(state_delivery.deliveries[0].state.id, published_state.id);
    assert_eq!(state_delivery.deliveries[0].attempt, 1);
    let state_delivery_token = state_delivery.deliveries[0].token;
    assert_eq!(
        selected_state
            .acknowledge(
                state_subscription.id,
                published_state.id,
                state_delivery_token,
            )
            .await
            .expect("acknowledge State through live actor"),
        StateAcknowledgement::Acknowledged
    );
    assert_eq!(
        selected_state
            .acknowledge(
                state_subscription.id,
                published_state.id,
                state_delivery_token,
            )
            .await
            .expect("repeat State acknowledgement through live actor"),
        StateAcknowledgement::AlreadyAcknowledged
    );
    let state_status = selected_state
        .delivery_status()
        .await
        .expect("State delivery status through live actor");
    assert_eq!(state_status.subscriptions, 1);
    assert_eq!(state_status.pending_deliveries, 0);
    assert_eq!(state_status.acknowledged_deliveries, 1);
    assert_eq!(state_status.delivery_cursors, 1);
    assert_eq!(state_status.selector_generation, 1);

    let record_query = RecordQuery {
        topic,
        scope,
        logical_key: record_key,
        include_superseded_versions: true,
    };
    let record_projection = selected_records
        .query(record_query.clone())
        .await
        .expect("query Record while live");
    let current_record = record_projection.current.expect("current live Record");
    assert_eq!(current_record.id, published_record.id);
    assert_eq!(current_record.payload, b"live Record payload");
    assert!(record_projection.concurrent.is_empty());
    assert!(record_projection.superseded.is_empty());
    assert!(record_projection.conflict.is_none());

    let record_subscription = selected_records
        .subscribe(RecordSubscriptionRequest {
            operation_key: b"runtime-live-record-subscription".to_vec(),
            topic: record_query.topic.clone(),
            scope: record_query.scope.clone(),
            include_descendant_scopes: false,
        })
        .await
        .expect("subscribe to retained Record while live");
    assert!(record_subscription.inserted);
    let record_delivery = selected_records
        .poll(RecordPollRequest {
            subscription: record_subscription.id,
            delivery_limit: MAX_SELECTED_RECORD_DELIVERIES,
            scan_limit: MAX_SELECTED_RECORD_SUBSCRIPTION_SCAN,
        })
        .await
        .expect("poll Record through live actor");
    assert_eq!(record_delivery.deliveries.len(), 1);
    assert_eq!(
        record_delivery.deliveries[0]
            .projection
            .current
            .as_ref()
            .map(|item| item.id),
        Some(published_record.id)
    );
    assert!(
        record_delivery.deliveries[0]
            .projection
            .concurrent
            .is_empty()
    );
    assert!(record_delivery.deliveries[0].projection.conflict.is_none());
    assert_eq!(record_delivery.deliveries[0].attempt, 1);
    let record_projection_id = record_delivery.deliveries[0].projection_id;
    let record_delivery_token = record_delivery.deliveries[0].token;
    assert_eq!(
        selected_records
            .acknowledge(
                record_subscription.id,
                record_projection_id,
                record_delivery_token,
            )
            .await
            .expect("acknowledge Record through live actor"),
        RecordAcknowledgement::Acknowledged
    );
    assert_eq!(
        selected_records
            .acknowledge(
                record_subscription.id,
                record_projection_id,
                record_delivery_token,
            )
            .await
            .expect("repeat Record acknowledgement through live actor"),
        RecordAcknowledgement::AlreadyAcknowledged
    );
    let record_status = selected_records
        .delivery_status()
        .await
        .expect("Record delivery status through live actor");
    assert_eq!(record_status.subscriptions, 1);
    assert_eq!(record_status.pending_deliveries, 0);
    assert_eq!(record_status.acknowledged_deliveries, 1);
    assert_eq!(record_status.delivery_cursors, 1);
    assert_eq!(record_status.selector_generation, 1);

    let retained_state = selected_state.clone();
    let retained_records = selected_records.clone();
    let receipt = running.shutdown().await.expect("graceful mutable shutdown");
    assert_eq!(receipt.contacts, 0);
    assert_eq!(receipt.contact_errors, 0);
    let state_closed = retained_state
        .query(state_query.clone())
        .await
        .expect_err("closed actor rejects retained State handle");
    assert_eq!(state_closed.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(state_closed.operation(), "state query");
    let state_poll_closed = retained_state
        .poll(StatePollRequest {
            subscription: state_subscription.id,
            delivery_limit: MAX_SELECTED_STATE_DELIVERIES,
            scan_limit: MAX_SELECTED_STATE_SUBSCRIPTION_SCAN,
        })
        .await
        .expect_err("closed actor rejects retained State subscription handle");
    assert_eq!(
        state_poll_closed.kind(),
        ApplicationErrorKind::StateUnavailable
    );
    assert_eq!(state_poll_closed.operation(), "state poll");
    let state_status_closed = retained_state
        .delivery_status()
        .await
        .expect_err("closed actor rejects retained State delivery status");
    assert_eq!(
        state_status_closed.kind(),
        ApplicationErrorKind::StateUnavailable
    );
    assert_eq!(state_status_closed.operation(), "state delivery status");
    let record_closed = retained_records
        .query(record_query.clone())
        .await
        .expect_err("closed actor rejects retained Record handle");
    assert_eq!(record_closed.kind(), ApplicationErrorKind::StateUnavailable);
    assert_eq!(record_closed.operation(), "record query");
    let record_poll_closed = retained_records
        .poll(RecordPollRequest {
            subscription: record_subscription.id,
            delivery_limit: MAX_SELECTED_RECORD_DELIVERIES,
            scan_limit: MAX_SELECTED_RECORD_SUBSCRIPTION_SCAN,
        })
        .await
        .expect_err("closed actor rejects retained Record subscription handle");
    assert_eq!(
        record_poll_closed.kind(),
        ApplicationErrorKind::StateUnavailable
    );
    assert_eq!(record_poll_closed.operation(), "record poll");
    let record_status_closed = retained_records
        .delivery_status()
        .await
        .expect_err("closed actor rejects retained Record delivery status");
    assert_eq!(
        record_status_closed.kind(),
        ApplicationErrorKind::StateUnavailable
    );
    assert_eq!(record_status_closed.operation(), "record delivery status");

    let reopened = start_node(NodeConfig {
        state: state.clone(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        mission: restart_mission,
        peers: Vec::new(),
        mutable_interests: Default::default(),
        sync_interval: Duration::from_millis(10),
        run_for: None,
        application: NodeApplication::Relay,
    })
    .await
    .expect("restart live selected mutable actor");
    assert_eq!(
        reopened
            .selected_state()
            .query(state_query)
            .await
            .expect("query State after restart")
            .current
            .expect("retained State after restart")
            .id,
        published_state.id
    );
    let reopened_state_handle = reopened.selected_state();
    let reopened_state_status = reopened_state_handle
        .delivery_status()
        .await
        .expect("State delivery status survives live restart");
    assert_eq!(reopened_state_status.subscriptions, 1);
    assert_eq!(reopened_state_status.pending_deliveries, 0);
    assert_eq!(reopened_state_status.acknowledged_deliveries, 1);
    assert_eq!(reopened_state_status.delivery_cursors, 1);
    assert_eq!(reopened_state_status.selector_generation, 1);
    assert!(
        reopened_state_handle
            .poll(StatePollRequest {
                subscription: state_subscription.id,
                delivery_limit: MAX_SELECTED_STATE_DELIVERIES,
                scan_limit: MAX_SELECTED_STATE_SUBSCRIPTION_SCAN,
            })
            .await
            .expect("acknowledged State subscription survives restart")
            .deliveries
            .is_empty()
    );
    assert_eq!(
        reopened_state_handle
            .unsubscribe(state_subscription.id)
            .await
            .expect("unsubscribe State through live actor"),
        StateUnsubscribe::Removed
    );
    assert_eq!(
        reopened_state_handle
            .unsubscribe(state_subscription.id)
            .await
            .expect("repeat State unsubscribe through live actor"),
        StateUnsubscribe::AlreadyAbsent
    );
    let reopened_record_handle = reopened.selected_records();
    let reopened_record_status = reopened_record_handle
        .delivery_status()
        .await
        .expect("Record delivery status survives live restart");
    assert_eq!(reopened_record_status.subscriptions, 1);
    assert_eq!(reopened_record_status.pending_deliveries, 0);
    assert_eq!(reopened_record_status.acknowledged_deliveries, 1);
    assert_eq!(reopened_record_status.delivery_cursors, 1);
    assert_eq!(reopened_record_status.selector_generation, 1);
    assert_eq!(
        reopened_record_handle
            .query(record_query)
            .await
            .expect("query Record after restart")
            .current
            .expect("retained Record after restart")
            .id,
        published_record.id
    );
    assert!(
        reopened_record_handle
            .poll(RecordPollRequest {
                subscription: record_subscription.id,
                delivery_limit: MAX_SELECTED_RECORD_DELIVERIES,
                scan_limit: MAX_SELECTED_RECORD_SUBSCRIPTION_SCAN,
            })
            .await
            .expect("acknowledged Record subscription survives restart")
            .deliveries
            .is_empty()
    );
    assert_eq!(
        reopened_record_handle
            .unsubscribe(record_subscription.id)
            .await
            .expect("unsubscribe Record through live actor"),
        RecordUnsubscribe::Removed
    );
    assert_eq!(
        reopened_record_handle
            .unsubscribe(record_subscription.id)
            .await
            .expect("repeat Record unsubscribe through live actor"),
        RecordUnsubscribe::AlreadyAbsent
    );
    reopened.shutdown().await.expect("shutdown reopened actor");
    fs::remove_dir_all(state).expect("cleanup live mutable actor state");
}

struct LiveMutableConvergenceFixture {
    root: PathBuf,
    left_state: PathBuf,
    right_state: PathBuf,
    left_mission: IssuedMission,
    right_mission: IssuedMission,
    topic: Topic,
    scope: Scope,
}

#[derive(Clone, Copy)]
enum MutableFixtureSide {
    Left,
    Right,
}

const LIVE_MUTABLE_CONVERGENCE_STALL: Duration = Duration::from_secs(15);

const LIVE_MUTABLE_CONVERGENCE_CAP: Duration = Duration::from_secs(20);

impl LiveMutableConvergenceFixture {
    fn new(label: &str) -> Self {
        let root = root(label);
        let left_state = root.join("left");
        let right_state = root.join("right");
        for state in [&left_state, &right_state] {
            fs::create_dir_all(state).expect("mutable convergence state");
            #[cfg(unix)]
            fs::set_permissions(state, fs::Permissions::from_mode(0o700))
                .expect("owner-only mutable convergence state");
        }
        let mut issued = issue_missions(2);
        let right_mission = issued.pop().expect("right mission");
        let left_mission = issued.pop().expect("left mission");
        Self {
            root,
            left_state,
            right_state,
            left_mission,
            right_mission,
            topic: Topic::new("opaque").expect("mutable convergence topic"),
            scope: Scope::new("test/runtime-contact").expect("mutable convergence scope"),
        }
    }

    async fn start_peerless(&self, side: MutableFixtureSide) -> RunningNode {
        let (state, mission) = match side {
            MutableFixtureSide::Left => (&self.left_state, &self.left_mission),
            MutableFixtureSide::Right => (&self.right_state, &self.right_mission),
        };
        start_node(NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: mission.credentials.clone(),
            peers: Vec::new(),
            mutable_interests: Default::default(),
            sync_interval: Duration::from_millis(10),
            run_for: None,
            application: NodeApplication::Relay,
        })
        .await
        .expect("start peerless mutable convergence node")
    }

    fn state_interests(&self) -> MutableSourceInterests {
        MutableSourceInterests::new(
            vec![SourceInterestSelector::new(
                self.topic.clone(),
                self.scope.clone(),
                false,
            )],
            Vec::new(),
        )
    }

    fn record_interests(&self) -> MutableSourceInterests {
        MutableSourceInterests::new(
            Vec::new(),
            vec![SourceInterestSelector::new(
                self.topic.clone(),
                self.scope.clone(),
                false,
            )],
        )
    }

    fn seed_disconnected_state_siblings(
        &self,
        state_key: &[u8],
    ) -> (
        crate::application::StatePublishResult,
        crate::application::StatePublishResult,
    ) {
        use crate::application::StatePublishRequest;

        let mut left = reopened_state_node(&self.left_state, &self.left_mission.credentials);
        let mut right = reopened_state_node(&self.right_state, &self.right_mission.credentials);
        let left_publication = left
            .publish(StatePublishRequest {
                operation_key: b"left-disconnected-state".to_vec(),
                topic: self.topic.clone(),
                scope: self.scope.clone(),
                priority: Priority::Priority,
                logical_key: state_key.to_vec(),
                payload: b"left State".to_vec(),
                tombstone: false,
            })
            .expect("seed left disconnected State");
        let right_publication = right
            .publish(StatePublishRequest {
                operation_key: b"right-disconnected-state".to_vec(),
                topic: self.topic.clone(),
                scope: self.scope.clone(),
                priority: Priority::Priority,
                logical_key: state_key.to_vec(),
                payload: b"right State".to_vec(),
                tombstone: false,
            })
            .expect("seed right disconnected State");
        assert_ne!(left_publication.id, right_publication.id);
        (left_publication, right_publication)
    }

    fn seed_disconnected_record_siblings(
        &self,
        record_key: &[u8],
    ) -> (
        crate::application::RecordPublishResult,
        crate::application::RecordPublishResult,
    ) {
        use crate::application::RecordPublishRequest;

        let mut left = reopened_record_node(&self.left_state, &self.left_mission.credentials);
        let mut right = reopened_record_node(&self.right_state, &self.right_mission.credentials);
        let left_publication = left
            .publish(RecordPublishRequest {
                operation_key: b"left-disconnected-record".to_vec(),
                topic: self.topic.clone(),
                scope: self.scope.clone(),
                priority: Priority::Priority,
                logical_key: record_key.to_vec(),
                payload: b"left Record".to_vec(),
                tombstone: false,
            })
            .expect("seed left disconnected Record");
        let right_publication = right
            .publish(RecordPublishRequest {
                operation_key: b"right-disconnected-record".to_vec(),
                topic: self.topic.clone(),
                scope: self.scope.clone(),
                priority: Priority::Priority,
                logical_key: record_key.to_vec(),
                payload: b"right Record".to_vec(),
                tombstone: false,
            })
            .expect("seed right disconnected Record");
        assert_ne!(left_publication.id, right_publication.id);
        drop((left, right));
        self.copy_record_source(
            &self.left_state,
            left_publication.id,
            &self.right_state,
            &self.right_mission.credentials,
        );
        self.copy_record_source(
            &self.right_state,
            right_publication.id,
            &self.left_state,
            &self.left_mission.credentials,
        );
        (left_publication, right_publication)
    }

    fn copy_record_source(
        &self,
        source_state: &Path,
        source: crate::application::RecordId,
        destination_state: &Path,
        destination_mission: &UnprotectedReferenceMission,
    ) {
        let authority = destination_mission.mission_authority_id();
        let source_store = Store::open_for_mission(source_state.join(STORE_FILE), authority)
            .expect("open Record conflict source store");
        let sealed = source_store
            .record_by_semantic_id(aster_redb_store::RecordSemanticId::new(*source.as_bytes()))
            .expect("read Record conflict source")
            .expect("retained Record conflict source")
            .sealed;
        drop(source_store);

        let destination_store =
            Store::open_for_mission(destination_state.join(STORE_FILE), authority)
                .expect("open Record conflict destination store");
        let policy = destination_store
            .control_policy_snapshot()
            .expect("Record conflict destination policy");
        let mut verifier = ReferenceEnvelopeSealer::open(
            destination_mission
                .fresh_bundle()
                .expect("fresh Record conflict destination mission"),
        )
        .expect("open Record conflict destination verifier");
        let route = verifier
            .verify_record(&sealed)
            .expect("verify copied Record route");
        let record = match verifier
            .verify_record_content(route, &sealed)
            .expect("verify copied Record content")
        {
            RecordContentVerification::ContentVerified { record, .. } => record,
            RecordContentVerification::RouteOnly(_) => {
                panic!("Record conflict destination has content access")
            }
        };
        assert!(
            destination_store
                .apply_verified_record_with_policy(&policy, &record, &sealed)
                .expect("apply copied Record source")
                .inserted()
        );
    }

    fn carrier_ids(&self) -> (aster_iroh::EndpointId, aster_iroh::EndpointId) {
        let left = NodeIdentity::load_or_create(&self.left_state)
            .expect("left mutable convergence carrier")
            .id();
        let right = NodeIdentity::load_or_create(&self.right_state)
            .expect("right mutable convergence carrier")
            .id();
        (left, right)
    }

    fn reopen_record(&self, side: MutableFixtureSide) -> SelectedRecordNode {
        match side {
            MutableFixtureSide::Left => {
                reopened_record_node(&self.left_state, &self.left_mission.credentials)
            }
            MutableFixtureSide::Right => {
                reopened_record_node(&self.right_state, &self.right_mission.credentials)
            }
        }
    }

    async fn start_connected(
        &self,
        interests: MutableSourceInterests,
    ) -> (RunningNode, RunningNode) {
        let (left_carrier, right_carrier) = self.carrier_ids();
        let placeholder = SocketAddr::from(([127, 0, 0, 1], 0));
        let left = NodeConfig {
            state: self.left_state.clone(),
            bind: placeholder,
            mission: self.left_mission.credentials.clone(),
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: right_carrier,
                    address: placeholder,
                },
                mission: self.right_mission.identity,
            }],
            mutable_interests: interests.clone(),
            sync_interval: Duration::from_millis(20),
            run_for: None,
            application: NodeApplication::Relay,
        };
        let right = NodeConfig {
            state: self.right_state.clone(),
            bind: placeholder,
            mission: self.right_mission.credentials.clone(),
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: left_carrier,
                    address: placeholder,
                },
                mission: self.left_mission.identity,
            }],
            mutable_interests: interests,
            sync_interval: Duration::from_millis(20),
            run_for: None,
            application: NodeApplication::Relay,
        };
        start_test_pair(left, right, left_carrier, right_carrier).await
    }
}

impl Drop for LiveMutableConvergenceFixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.root) {
            if error.kind() == std::io::ErrorKind::NotFound || std::thread::panicking() {
                return;
            }
            panic!("cleanup live mutable convergence state: {error}");
        }
    }
}

async fn assert_healthy_live_contacts(
    events: &crate::application::SelectedEventHandle,
    minimum: u64,
    label: &str,
) {
    wait_for_authenticated_contacts(events, minimum, label).await;
    let status = events.status().await.expect("live contact status");
    assert_eq!(
        status.failed_contact_attempts, 0,
        "{label} recorded a failed contact"
    );
}

fn reopened_state_node(state: &Path, mission: &UnprotectedReferenceMission) -> SelectedStateNode {
    let store = Arc::new(
        Store::open_for_mission(state.join(STORE_FILE), mission.mission_authority_id())
            .expect("reopen State convergence store"),
    );
    let verifier_head = store.control_head().expect("reopened State control head");
    let StartupEventVerification {
        verifier,
        historical_verifier,
        cache,
        policy: _,
    } = open_startup_event_verifier_and_cache(&store, mission)
        .expect("reopen authenticated State application");
    SelectedStateNode::from_runtime(
        mission.clone(),
        store,
        verifier,
        historical_verifier,
        verifier_head,
        cache,
    )
}

fn reopened_record_node(state: &Path, mission: &UnprotectedReferenceMission) -> SelectedRecordNode {
    let store = Arc::new(
        Store::open_for_mission(state.join(STORE_FILE), mission.mission_authority_id())
            .expect("reopen Record convergence store"),
    );
    let verifier_head = store.control_head().expect("reopened Record control head");
    let StartupEventVerification {
        verifier,
        historical_verifier,
        cache,
        policy: _,
    } = open_startup_event_verifier_and_cache(&store, mission)
        .expect("reopen authenticated Record application");
    SelectedRecordNode::from_runtime(
        mission.clone(),
        store,
        verifier,
        historical_verifier,
        verifier_head,
        cache,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_mutable_handles_converge_disconnected_state_and_restart() {
    use crate::application::{
        ApplicationErrorKind, StateProjection, StateQuery, StateVersionDisposition,
    };

    let fixture = LiveMutableConvergenceFixture::new("live-state-disconnected-convergence");
    let state_key = b"disconnected-state".to_vec();
    let (left_publication, right_publication) =
        fixture.seed_disconnected_state_siblings(&state_key);
    let expected_current = left_publication.id.max(right_publication.id);
    let expected_concurrent = left_publication.id.min(right_publication.id);

    let query = StateQuery {
        topic: fixture.topic.clone(),
        scope: fixture.scope.clone(),
        logical_key: state_key,
        include_recoverable_versions: true,
    };
    let (left, right) = fixture.start_connected(fixture.state_interests()).await;
    let left_state = left.selected_state();
    let right_state = right.selected_state();
    let (left_projection, right_projection) = convergence_test::wait(
        "live State convergence",
        LIVE_MUTABLE_CONVERGENCE_STALL,
        LIVE_MUTABLE_CONVERGENCE_CAP,
        || async {
            let left_projection = match left_state.query(query.clone()).await {
                Ok(projection) => Some(projection),
                Err(error) if error.kind() == ApplicationErrorKind::PolicyUnsettled => None,
                Err(error) => panic!("live left State query: {error}"),
            };
            let right_projection = match right_state.query(query.clone()).await {
                Ok(projection) => Some(projection),
                Err(error) if error.kind() == ApplicationErrorKind::PolicyUnsettled => None,
                Err(error) => panic!("live right State query: {error}"),
            };
            let (Some(left_projection), Some(right_projection)) =
                (left_projection, right_projection)
            else {
                return (
                    [false; 4],
                    None,
                    "startup policy is not settled on both nodes".to_owned(),
                );
            };
            let contains = |projection: &StateProjection, id| {
                projection
                    .current
                    .iter()
                    .chain(&projection.recoverable)
                    .any(|item| item.id == id)
            };
            let milestones = [
                contains(&left_projection, left_publication.id),
                contains(&left_projection, right_publication.id),
                contains(&right_projection, left_publication.id),
                contains(&right_projection, right_publication.id),
            ];
            let exact = |projection: &StateProjection| {
                projection
                    .current
                    .as_ref()
                    .is_some_and(|item| item.id == expected_current)
                    && projection.recoverable.len() == 1
                    && projection.recoverable[0].id == expected_concurrent
            };
            (
                milestones,
                (exact(&left_projection) && exact(&right_projection))
                    .then_some((left_projection, right_projection)),
                format!("versions={milestones:?}"),
            )
        },
    )
    .await;
    assert_healthy_live_contacts(&left.selected_events(), 1, "left State convergence").await;
    assert_healthy_live_contacts(&right.selected_events(), 1, "right State convergence").await;
    for projection in [left_projection, right_projection] {
        let current = projection.current.expect("current State after contact");
        assert_eq!(current.id, expected_current);
        assert_eq!(current.disposition, StateVersionDisposition::Current);
        assert_eq!(projection.recoverable.len(), 1);
        assert_eq!(projection.recoverable[0].id, expected_concurrent);
        assert_eq!(
            projection.recoverable[0].disposition,
            StateVersionDisposition::Concurrent
        );
    }
    let (left_receipt, right_receipt) = tokio::join!(left.shutdown(), right.shutdown());
    assert_direct_contact_receipt(left_receipt, "left State convergence");
    assert_direct_contact_receipt(right_receipt, "right State convergence");

    let reopened = fixture.start_peerless(MutableFixtureSide::Right).await;
    let projection = reopened
        .selected_state()
        .query(query)
        .await
        .expect("right converged State after restart");
    assert_eq!(
        projection.current.expect("current State after restart").id,
        expected_current
    );
    assert_eq!(projection.recoverable.len(), 1);
    assert_eq!(projection.recoverable[0].id, expected_concurrent);
    assert_eq!(
        reopened
            .shutdown()
            .await
            .expect("State restart shutdown")
            .contacts,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_mutable_handles_resolve_propagate_and_restart_record() {
    use crate::application::{
        ApplicationErrorKind, RecordProjection, RecordQuery, RecordResolveRequest,
        RecordVersionDisposition,
    };

    let fixture = LiveMutableConvergenceFixture::new("live-record-resolution-propagation");
    let record_key = b"resolved-record-propagation".to_vec();
    let (left_publication, right_publication) =
        fixture.seed_disconnected_record_siblings(&record_key);
    let expected_siblings = vec![left_publication.id, right_publication.id]
        .into_iter()
        .collect::<BTreeSet<_>>();
    let query = RecordQuery {
        topic: fixture.topic.clone(),
        scope: fixture.scope.clone(),
        logical_key: record_key,
        include_superseded_versions: true,
    };
    let (left_carrier, right_carrier) = fixture.carrier_ids();
    let resolver_is_left = left_carrier < right_carrier;
    let resolver_side = if resolver_is_left {
        MutableFixtureSide::Left
    } else {
        MutableFixtureSide::Right
    };
    let destination_side = if resolver_is_left {
        MutableFixtureSide::Right
    } else {
        MutableFixtureSide::Left
    };

    let mut resolver = fixture.reopen_record(resolver_side);
    let conflict = resolver
        .query(query.clone())
        .expect("query seeded Record conflict")
        .conflict
        .expect("seeded Record conflict");
    assert_eq!(
        conflict.siblings.iter().copied().collect::<BTreeSet<_>>(),
        expected_siblings
    );
    let resolution = RecordResolveRequest {
        operation_key: b"propagate-resolved-record".to_vec(),
        resolution_guard: conflict.resolution_guard,
        priority: Priority::Immediate,
        payload: b"propagated resolved Record".to_vec(),
        tombstone: false,
    };
    let rejected = resolver
        .publish(crate::application::RecordPublishRequest {
            operation_key: b"ordinary-publish-cannot-hide-conflict".to_vec(),
            topic: query.topic.clone(),
            scope: query.scope.clone(),
            priority: Priority::Priority,
            logical_key: query.logical_key.clone(),
            payload: b"must not replace disconnected siblings".to_vec(),
            tombstone: false,
        })
        .expect_err("ordinary Record publication must not hide a conflict");
    assert_eq!(rejected.kind(), ApplicationErrorKind::Conflict);
    assert_eq!(rejected.operation(), "record publish");
    let resolved = resolver
        .resolve(resolution.clone())
        .expect("resolve seeded Record");
    assert!(resolved.inserted);
    let exact_retry = resolver
        .resolve(resolution.clone())
        .expect("retry exact Record resolution");
    assert!(!exact_retry.inserted);
    assert_eq!(exact_retry.id, resolved.id);
    drop(resolver);

    let (left, right) = fixture.start_connected(fixture.record_interests()).await;
    let left_records = left.selected_records();
    let right_records = right.selected_records();
    let (left_projection, right_projection) = convergence_test::wait(
        "live resolved Record propagation",
        LIVE_MUTABLE_CONVERGENCE_STALL,
        LIVE_MUTABLE_CONVERGENCE_CAP,
        || async {
            // Live ingestion can invalidate the exact Record plan between
            // prepare and recheck; the selected API reports that race as
            // Conflict. The bounded convergence probe retries only that
            // race and startup policy settlement.
            let left_projection = match left_records.query(query.clone()).await {
                Ok(projection) => Some(projection),
                Err(error)
                    if matches!(
                        error.kind(),
                        ApplicationErrorKind::PolicyUnsettled | ApplicationErrorKind::Conflict
                    ) =>
                {
                    None
                }
                Err(error) => panic!("live left resolved Record query: {error}"),
            };
            let right_projection = match right_records.query(query.clone()).await {
                Ok(projection) => Some(projection),
                Err(error)
                    if matches!(
                        error.kind(),
                        ApplicationErrorKind::PolicyUnsettled | ApplicationErrorKind::Conflict
                    ) =>
                {
                    None
                }
                Err(error) => panic!("live right resolved Record query: {error}"),
            };
            let (Some(left_projection), Some(right_projection)) =
                (left_projection, right_projection)
            else {
                return (
                    [false; 2],
                    None,
                    "live Record projection changed or startup policy is unsettled".to_owned(),
                );
            };
            let exact = |projection: &RecordProjection| {
                projection
                    .current
                    .as_ref()
                    .is_some_and(|item| item.id == resolved.id)
                    && projection.conflict.is_none()
                    && projection.superseded.len() == 2
            };
            let milestones = [exact(&left_projection), exact(&right_projection)];
            (
                milestones,
                milestones
                    .into_iter()
                    .all(|complete| complete)
                    .then_some((left_projection, right_projection)),
                format!("resolved={milestones:?}"),
            )
        },
    )
    .await;
    // Resolution convergence plus a completed authenticated contact on
    // each node is this test's stopping point. Shut down before checking
    // the retained projections. Aggregate contact-error accounting and the
    // completion/admission race are tracked separately in
    // https://github.com/defenseunicorns/aster/issues/116.
    let left_events = left.selected_events();
    let right_events = right.selected_events();
    tokio::join!(
        wait_for_authenticated_contacts(&left_events, 1, "left Record resolution"),
        wait_for_authenticated_contacts(&right_events, 1, "right Record resolution"),
    );
    let (left_receipt, right_receipt) = tokio::join!(left.shutdown(), right.shutdown());
    let left_receipt = left_receipt.expect("left Record resolution shutdown");
    let right_receipt = right_receipt.expect("right Record resolution shutdown");
    assert_successful_direct_contact_receipt(&left_receipt, "left Record resolution");
    assert_successful_direct_contact_receipt(&right_receipt, "right Record resolution");
    for projection in [left_projection, right_projection] {
        assert_eq!(
            projection
                .current
                .expect("resolved current after contact")
                .id,
            resolved.id
        );
        assert!(projection.conflict.is_none());
        assert_eq!(projection.superseded.len(), 2);
        assert!(
            projection
                .superseded
                .iter()
                .all(|item| item.disposition == RecordVersionDisposition::Superseded)
        );
        assert_eq!(
            projection
                .superseded
                .iter()
                .map(|item| item.id)
                .collect::<BTreeSet<_>>(),
            expected_siblings
        );
    }
    let mut destination = fixture.reopen_record(destination_side);
    let destination_projection = destination
        .query(query)
        .expect("query propagated Record after destination restart");
    assert_eq!(
        destination_projection
            .current
            .expect("resolved destination current after restart")
            .id,
        resolved.id
    );
    assert!(destination_projection.conflict.is_none());
    assert_eq!(destination_projection.superseded.len(), 2);
    drop(destination);
    let mut resolver_reopened = fixture.reopen_record(resolver_side);
    let restarted_retry = resolver_reopened
        .resolve(resolution)
        .expect("retry exact Record resolution after restart");
    assert!(!restarted_retry.inserted);
    assert_eq!(restarted_retry.id, resolved.id);
    drop(resolver_reopened);
}
