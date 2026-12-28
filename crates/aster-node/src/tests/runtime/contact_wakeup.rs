use super::*;

#[test]
fn contact_election_prefers_lower_identity_then_bounds_higher_fallback() {
    let first = expected_peer(901, 29_901).carrier.id;
    let second = expected_peer(902, 29_902).carrier.id;
    let (lower, higher) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    let started = Instant::now();
    let fallback_delay = non_preferred_contact_fallback_delay(Duration::from_secs(5));
    assert_eq!(fallback_delay, Duration::from_secs(15));
    assert_eq!(
        non_preferred_contact_fallback_delay(Duration::from_millis(20)),
        MIN_NON_PREFERRED_CONTACT_FALLBACK_DELAY,
    );
    let just_before_fallback = started
        .checked_add(fallback_delay - Duration::from_nanos(1))
        .expect("bounded fallback instant");
    let fallback = started
        .checked_add(fallback_delay)
        .expect("fallback instant");

    assert!(contact_initiation_is_due(
        lower,
        higher,
        started,
        started,
        fallback_delay,
    ));
    assert!(!contact_initiation_is_due(
        higher,
        lower,
        started,
        just_before_fallback,
        fallback_delay,
    ));
    assert!(contact_initiation_is_due(
        higher,
        lower,
        started,
        fallback,
        fallback_delay,
    ));
    assert_eq!(
        inbound_contact_collision(lower, higher),
        InboundContactCollision::KeepPreferredOutbound,
    );
    assert_eq!(
        inbound_contact_collision(higher, lower),
        InboundContactCollision::YieldFallbackOutbound,
    );
    assert!(!EventEmissionPolicy::ReceiveOnly.permits_contact_initiation());
}

fn wake_test_endpoint() -> EndpointId {
    aster_iroh::SecretKey::generate().public()
}

#[tokio::test]
async fn inbound_admission_rejects_overlap_but_allows_completed_uncollected_contact() {
    let peer = wake_test_endpoint();
    let release = Arc::new(tokio::sync::Notify::new());
    let mut inbound = JoinSet::new();
    let task = inbound.spawn({
        let release = release.clone();
        async move {
            release.notified().await;
            (
                peer,
                Err::<CompletedPeerContact, _>(NodeError::Protocol("fixture completion".into())),
            )
        }
    });
    let mut active = BTreeMap::from([(peer, (task.id(), task))]);

    assert!(inbound_peer_contact_active(&active, peer));
    release.notify_one();
    timeout(Duration::from_secs(1), async {
        while inbound_peer_contact_active(&active, peer) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("contact worker completion deadline");
    assert_eq!(inbound.len(), 1, "completed worker must remain uncollected");
    assert!(!inbound_peer_contact_active(&active, peer));

    let completed_task = active.get(&peer).expect("completed contact tracked").0;
    let replacement = inbound.spawn(std::future::pending::<(
        EndpointId,
        Result<CompletedPeerContact, NodeError>,
    )>());
    let previous = active.insert(peer, (replacement.id(), replacement.clone()));
    assert!(previous.is_some_and(|(_, task)| task.is_finished()));
    assert!(!clear_inbound_peer_if_current(
        &mut active,
        peer,
        completed_task
    ));
    assert!(inbound_peer_contact_active(&active, peer));

    let (task_id, _) = inbound
        .join_next_with_id()
        .await
        .expect("completed contact")
        .expect("contact task");
    assert_eq!(task_id, completed_task);
    replacement.abort();
    let cancelled = inbound
        .join_next_with_id()
        .await
        .expect("cancelled replacement");
    assert!(cancelled.is_err_and(|error| error.is_cancelled()));
    assert!(clear_inbound_peer_if_current(
        &mut active,
        peer,
        replacement.id()
    ));
    assert!(active.is_empty());
}

#[test]
fn event_contact_wake_forced_only_preserves_unlaunched_peers_and_drains_past_cap() {
    // Break caught: one global boolean is cleared after the first scheduler
    // turn, losing peers skipped because the 16-contact cap was full.
    let peers = (0..(MAX_OUTBOUND_CONTACTS + 4))
        .map(|_| wake_test_endpoint())
        .collect::<BTreeSet<_>>();
    let mut wake = EventContactWakeState::default();
    wake.arm_event(peers.iter().copied());

    assert_eq!(wake.contact_cause(), Some(EventContactCause::ForcedOnly));
    let first_turn = peers
        .iter()
        .copied()
        .filter(|peer| wake.considers(*peer, EventContactCause::ForcedOnly))
        .take(MAX_OUTBOUND_CONTACTS)
        .collect::<Vec<_>>();
    for peer in &first_turn {
        assert!(wake.launched(*peer, EventContactCause::ForcedOnly));
    }
    assert_eq!(wake.pending_peer_count(), 4);
    assert_eq!(wake.contact_cause(), Some(EventContactCause::ForcedOnly));

    for peer in peers.difference(&first_turn.into_iter().collect()) {
        assert!(wake.launched(*peer, EventContactCause::ForcedOnly));
    }
    assert_eq!(wake.pending_peer_count(), 0);
    assert_eq!(wake.contact_cause(), None, "completion must not self-arm");
}

#[test]
fn event_contact_wake_normal_cause_considers_all_and_prelaunch_bursts_coalesce() {
    // Break caught: a global forced bit cannot distinguish a normal tick,
    // which may consider all peers, from a forced-only drain.
    let pending = wake_test_endpoint();
    let ordinary = wake_test_endpoint();
    let mut wake = EventContactWakeState::default();
    wake.arm_event_except([pending, ordinary], ordinary);
    wake.arm_event([pending]);
    assert_eq!(wake.pending_peer_count(), 1);
    wake.arm_normal_contact();

    assert_eq!(wake.contact_cause(), Some(EventContactCause::Normal));
    assert!(wake.considers(pending, EventContactCause::Normal));
    assert!(wake.considers(ordinary, EventContactCause::Normal));
    assert!(wake.launched(pending, EventContactCause::Normal));
    assert_eq!(wake.contact_cause(), None);

    let mut carrying_only = EventContactWakeState::default();
    carrying_only.arm_event_except([ordinary], ordinary);
    assert!(!carrying_only.is_peerless());
    assert_eq!(carrying_only.contact_cause(), None);
}

#[test]
fn event_contact_wake_normal_cause_survives_prelaunch_blockers_until_launch() {
    // Break caught: consuming the normal cause before the scheduling loop
    // loses discovery/policy work when the contact cap is already full, a
    // candidate is inbound-active, or the same peer is already outbound.
    let peer = wake_test_endpoint();
    let mut wake = EventContactWakeState::default();
    wake.arm_normal_contact();

    let first_attempt = wake
        .contact_cause_for(EventEmissionPolicy::Normal)
        .expect("normal contact cause");
    assert_eq!(first_attempt, EventContactCause::Normal);
    assert_eq!(
        wake.contact_cause_for(EventEmissionPolicy::Normal),
        Some(EventContactCause::Normal),
        "a pre-launch contact-cap/busy skip must retain the normal cause"
    );
    assert!(wake.should_schedule_after_terminal(EventEmissionPolicy::Normal));

    assert!(!wake.launched(peer, first_attempt));
    assert_eq!(wake.contact_cause_for(EventEmissionPolicy::Normal), None);
    assert!(!wake.should_schedule_after_terminal(EventEmissionPolicy::Normal));
}

#[test]
fn event_contact_wake_policy_relaxation_retries_after_older_contact_terminal() {
    // Break caught: a strict policy relaxation can race an outbound
    // contact holding the older snapshot. The scheduling turn observes
    // that peer as busy, so its normal cause must survive until the older
    // contact terminates with EmissionPolicyChanged and schedules retry.
    let peer = wake_test_endpoint();
    let mut wake = EventContactWakeState::default();
    wake.arm_normal_contact();

    assert_eq!(
        wake.contact_cause_for(EventEmissionPolicy::at_least(Priority::Priority)),
        Some(EventContactCause::Normal)
    );
    // No launch: the peer is already present in outbound_peers with an
    // older emission snapshot.
    assert!(wake.should_schedule_after_terminal(EventEmissionPolicy::at_least(Priority::Priority)));

    let retry = wake
        .contact_cause_for(EventEmissionPolicy::at_least(Priority::Priority))
        .expect("normal cause retained for terminal retry");
    assert!(!wake.launched(peer, retry));
    assert!(
        !wake.should_schedule_after_terminal(EventEmissionPolicy::at_least(Priority::Priority))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn event_insertion_actor_terminal_paths_rearm_inbound_contacts() {
    for scenario in [
        ActorContactTerminalScenario::Success,
        ActorContactTerminalScenario::OrdinaryError,
        ActorContactTerminalScenario::FinishError,
        ActorContactTerminalScenario::Timeout,
        ActorContactTerminalScenario::Panic,
    ] {
        let observation =
            run_event_insertion_actor_terminal_case(ActorContactDirection::Inbound, scenario).await;
        assert_actor_terminal_rearmed(observation, scenario);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn event_insertion_actor_terminal_paths_rearm_outbound_contacts() {
    for scenario in [
        ActorContactTerminalScenario::Success,
        ActorContactTerminalScenario::OrdinaryError,
        ActorContactTerminalScenario::FinishError,
        ActorContactTerminalScenario::Timeout,
        ActorContactTerminalScenario::Panic,
        ActorContactTerminalScenario::CollisionCancellation,
    ] {
        let observation =
            run_event_insertion_actor_terminal_case(ActorContactDirection::Outbound, scenario)
                .await;
        assert_actor_terminal_rearmed(observation, scenario);
    }
}

#[test]
fn event_contact_wake_policy_retry_bypasses_fallback_for_exact_peer_once() {
    // Break caught: the terminal handler refreshes peer activity before
    // rescheduling retained normal work. A higher-ID local node then fails
    // the ordinary fallback election even though the older-snapshot
    // contact ended with EmissionPolicyChanged.
    let mut identities = [
        wake_test_endpoint(),
        wake_test_endpoint(),
        wake_test_endpoint(),
    ];
    identities.sort();
    let [peer, unrelated_peer, local] = identities;
    let now = Instant::now();
    let fallback = Duration::from_secs(60);
    let mut wake = EventContactWakeState::default();
    wake.arm_policy_relaxation([peer]);

    let cause = wake
        .contact_cause_for(EventEmissionPolicy::Normal)
        .expect("strict-relaxation contact cause");
    assert!(event_contact_candidate_is_due(
        &wake, local, peer, cause, now, now, fallback,
    ));
    assert!(!event_contact_candidate_is_due(
        &wake,
        local,
        unrelated_peer,
        cause,
        now,
        now,
        fallback,
    ));

    // The actor observes `peer` in outbound_peers and does not launch.
    // Its EmissionPolicyChanged terminal edge must retain and reschedule
    // the exact override despite the freshly stamped activity time.
    assert!(wake.should_schedule_after_terminal(EventEmissionPolicy::Normal));
    let retry = wake
        .contact_cause_for(EventEmissionPolicy::Normal)
        .expect("terminal policy retry");
    assert!(event_contact_candidate_is_due(
        &wake, local, peer, retry, now, now, fallback,
    ));
    assert!(!wake.launched(peer, retry));
    assert!(!wake.should_schedule_after_terminal(EventEmissionPolicy::Normal));

    // The override is launch-consumed. Later unrelated normal work for the
    // same higher-ID node remains gated by the ordinary fallback delay.
    wake.arm_normal_contact();
    let ordinary = wake
        .contact_cause_for(EventEmissionPolicy::Normal)
        .expect("ordinary normal cause");
    assert!(!event_contact_candidate_is_due(
        &wake, local, peer, ordinary, now, now, fallback,
    ));
}

#[test]
fn event_contact_wake_restores_only_policy_invalidated_forced_launches() {
    // Break caught: blindly restoring every failed launch creates a
    // self-arming redial loop; dropping policy-invalidated work loses it.
    let peer = wake_test_endpoint();
    let mut wake = EventContactWakeState::default();
    wake.arm_event([peer]);
    assert_eq!(wake.contact_cause(), Some(EventContactCause::ForcedOnly));
    assert!(wake.launched(peer, EventContactCause::ForcedOnly));
    wake.restore_for_policy_change(
        ContactPeer::Configured(ConfiguredPeer {
            carrier: peer,
            mission: [0x91; 32],
            locator: PeerLocator::Direct(SocketAddr::from(([127, 0, 0, 1], 9))),
        }),
        true,
        &BTreeSet::new(),
    );
    assert_eq!(wake.pending_peer_count(), 1);
    assert_eq!(
        wake.contact_cause_for(EventEmissionPolicy::ReceiveOnly),
        None,
        "ReceiveOnly must retain forced work without initiating"
    );
    assert_eq!(wake.pending_peer_count(), 1);
    assert_eq!(
        wake.contact_cause_for(EventEmissionPolicy::at_least(Priority::Flash)),
        Some(EventContactCause::ForcedOnly),
        "a tightening-aborted launch retries under the latest initiating snapshot"
    );
    assert!(wake.launched(peer, EventContactCause::ForcedOnly));
    assert_eq!(wake.contact_cause(), None);
}

#[test]
fn event_contact_wake_policy_partial_order_is_exact() {
    // Break caught: treating every revision as a wake turns tightening and
    // equivalent Normal/AtLeast(Routine) changes into needless contacts.
    let policies = [
        EventEmissionPolicy::ReceiveOnly,
        EventEmissionPolicy::at_least(Priority::Flash),
        EventEmissionPolicy::at_least(Priority::Immediate),
        EventEmissionPolicy::at_least(Priority::Priority),
        EventEmissionPolicy::at_least(Priority::Routine),
        EventEmissionPolicy::Normal,
    ];
    for previous in policies {
        for current in policies {
            let expected = match (previous, current) {
                (EventEmissionPolicy::ReceiveOnly, next) => next.permits_contact_initiation(),
                (EventEmissionPolicy::AtLeast(old), EventEmissionPolicy::AtLeast(new)) => {
                    (new as u8) < (old as u8)
                }
                (EventEmissionPolicy::AtLeast(old), EventEmissionPolicy::Normal) => {
                    old != Priority::Routine
                }
                _ => false,
            };
            assert_eq!(
                event_policy_strictly_relaxes(previous, current),
                expected,
                "previous={previous:?} current={current:?}"
            );
        }
    }
}

#[tokio::test]
async fn event_contact_wake_policy_updates_coalesce_to_latest_snapshot() {
    // Break caught: policy mutation had no actor notification, so retained
    // ReceiveOnly Event work waited for the next periodic tick.
    let live = LiveEmissionPolicy::new(EventEmissionPolicy::ReceiveOnly);
    let mut updates = live.subscribe();
    let first = live
        .update(EventEmissionPolicy::at_least(Priority::Immediate))
        .expect("first policy update");
    let latest = live
        .update(EventEmissionPolicy::at_least(Priority::Routine))
        .expect("latest policy update");
    let same = live
        .update(EventEmissionPolicy::at_least(Priority::Routine))
        .expect("same policy update");

    assert!(first.changed);
    assert!(latest.changed);
    assert!(!same.changed);
    updates.changed().await.expect("coalesced policy update");
    assert_eq!(*updates.borrow_and_update(), latest.snapshot);
    assert_eq!(
        live.snapshot().expect("latest live snapshot"),
        latest.snapshot
    );
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_event_contact_wake_seen_identity_is_silent_without_peerless_work() {
    // Break caught: reopening a discovery window rearmed the same
    // continuously advertised identity once per window.
    let peer = wake_test_endpoint();
    let mut candidates = BTreeSet::from([peer]);
    let mut wake = EventContactWakeState::default();
    assert!(wake.discovered(peer, &candidates).normal_armed);
    assert_eq!(wake.contact_cause(), Some(EventContactCause::Normal));
    wake.discovery_window_closed();
    candidates.clear();
    candidates.insert(peer);

    let rediscovered = wake.discovered(peer, &candidates);
    assert!(!rediscovered.normal_armed);
    assert!(!rediscovered.forced_armed);
    assert_eq!(wake.contact_cause(), None);
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_event_contact_wake_expiry_preserves_undispatched_candidate_work() {
    // Break caught: expiring an automatic candidate that had pending Event
    // work erased the pending identity without converting the work back to
    // the peerless marker, so same-ID rediscovery remained silent forever.
    let peer = wake_test_endpoint();
    let mut candidates = BTreeSet::from([peer]);
    let mut wake = EventContactWakeState::default();
    assert!(wake.discovered(peer, &candidates).normal_armed);
    assert_eq!(wake.contact_cause(), Some(EventContactCause::Normal));
    wake.arm_event([peer]);

    candidates.clear();
    assert!(!wake.discovery_expired(peer, &candidates));
    assert!(wake.is_peerless());
    candidates.insert(peer);
    assert!(wake.discovered(peer, &candidates).forced_armed);
    assert_eq!(wake.forced_discovery(), Some(peer));
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_event_contact_wake_peerless_override_survives_expiry_and_saturation() {
    // Break caught: identity deduplication or its 256-entry saturation can
    // strand newly published peerless Event work.
    let mut wake = EventContactWakeState::default();
    let mut candidates = BTreeSet::new();
    for _ in 0..MAX_CONFIGURED_PEERS {
        let peer = wake_test_endpoint();
        candidates.clear();
        candidates.insert(peer);
        assert!(wake.discovered(peer, &candidates).normal_armed);
        let _ = wake.contact_cause();
        wake.discovery_window_closed();
    }
    assert_eq!(wake.seen_discovery_count(), MAX_CONFIGURED_PEERS);

    let saturated = wake_test_endpoint();
    candidates.clear();
    candidates.insert(saturated);
    let no_work = wake.discovered(saturated, &candidates);
    assert!(!no_work.normal_armed);
    assert!(no_work.saturated);

    wake.arm_event(std::iter::empty());
    let override_arm = wake.discovered(saturated, &candidates);
    assert!(override_arm.forced_armed);
    assert_eq!(wake.forced_discovery(), Some(saturated));

    candidates.clear();
    assert!(!wake.discovery_expired(saturated, &candidates));
    assert!(wake.is_peerless());
    assert_eq!(wake.forced_discovery(), None);
    candidates.insert(saturated);
    assert!(wake.discovered(saturated, &candidates).forced_armed);
}

#[cfg(feature = "nearby-discovery")]
#[test]
fn nearby_event_contact_wake_reselects_deterministically_and_stop_clears_automatic_state() {
    // Break caught: expiry of the selected candidate cleared the only
    // forced edge even when another current candidate was available.
    let a = wake_test_endpoint();
    let b = wake_test_endpoint();
    let (first, second) = if a < b { (a, b) } else { (b, a) };
    let mut candidates = BTreeSet::from([first]);
    let mut wake = EventContactWakeState::default();
    wake.arm_event(std::iter::empty());
    assert!(wake.discovered(first, &candidates).forced_armed);
    candidates.insert(second);
    let _ = wake.discovered(second, &candidates);

    candidates.remove(&first);
    assert!(wake.discovery_expired(first, &candidates));
    assert_eq!(wake.forced_discovery(), Some(second));
    wake.arm_event([second]);
    wake.arm_policy_relaxation([second]);
    wake.stop_discovery();
    assert_eq!(wake.forced_discovery(), None);
    assert_eq!(wake.seen_discovery_count(), 0);
    assert_eq!(wake.pending_peer_count(), 0);
    assert!(!wake.is_peerless());
    assert_eq!(wake.contact_cause(), None);
}

#[cfg(unix)]
async fn run_event_insertion_actor_terminal_case(
    direction: ActorContactDirection,
    scenario: ActorContactTerminalScenario,
) -> ActorContactTerminalObservation {
    let label = format!("event-insertion-{direction:?}-{scenario:?}").to_ascii_lowercase();
    let state = root(&label);
    fs::create_dir_all(&state).expect("actor terminal state");
    let local_id = NodeIdentity::load_or_create(&state)
        .expect("actor terminal local identity")
        .id();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
        .expect("owner-only actor terminal state");
    let carrying_secret = loop {
        let candidate = aster_iroh::SecretKey::generate();
        if scenario != ActorContactTerminalScenario::CollisionCancellation
            || candidate.public() < local_id
        {
            break candidate;
        }
    };
    let carrying_peer = carrying_secret.public();
    let eligible_secret = loop {
        let candidate = aster_iroh::SecretKey::generate();
        if candidate.public() != carrying_peer && candidate.public() != local_id {
            break candidate;
        }
    };
    let eligible_peer = eligible_secret.public();
    let mut missions = issue_missions(3);
    let local_mission = missions.remove(0);
    let carrying_mission = missions.remove(0);
    let eligible_mission = missions.remove(0);
    let sync_interval = Duration::from_secs(60);
    let old_activity = Instant::now()
        .checked_sub(non_preferred_contact_fallback_delay(sync_interval) + Duration::from_secs(1))
        .expect("actor terminal old activity");
    let (observations, mut observed) = mpsc::unbounded_channel();
    let lifecycle = ActorContactLifecycleTestHook {
        direction,
        scenario,
        carrying_peer,
        eligible_peer,
        observations,
    };
    let forwarding = SelectedForwardingConfig::default().with_emission_policy(
        if direction == ActorContactDirection::Inbound {
            EventEmissionPolicy::ReceiveOnly
        } else {
            EventEmissionPolicy::Normal
        },
    );
    let emission_policy = Arc::new(LiveEmissionPolicy::new(forwarding.emission_policy()));
    let (_application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let contact_activity = Arc::new(ContactActivityProbe::default());
    let mut actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: local_mission.credentials,
            peers: vec![
                MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: carrying_peer,
                        address: SocketAddr::from(([127, 0, 0, 1], 9)),
                    },
                    mission: carrying_mission.identity,
                },
                MissionExpectedPeer {
                    carrier: ExpectedPeer {
                        id: eligible_peer,
                        address: SocketAddr::from(([127, 0, 0, 1], 10)),
                    },
                    mission: eligible_mission.identity,
                },
            ],
            mutable_interests: MutableSourceInterests::default(),
            sync_interval,
            run_for: None,
            application: NodeApplication::Relay,
        },
        forwarding,
        emission_policy,
        NodeActorChannels {
            handle_sigint: false,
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
            application_admission,
            transport_admission: Arc::new(TransportAdmission::open()),
            control_receiver,
            ordered_event_contact_receiver: mpsc::channel(ORDERED_EVENT_CONTACT_CAPACITY).1,
            shutdown_receiver,
            ready: ready_sender,
            contact_activity,
            test_control: Some(RunNodeActorTestControl {
                allow_legacy_publication_fixture: false,
                policy_lease: None,
                event_operation_audit: None,
                before_loop_ready,
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                outbound_contact: None,
                contact_lifecycle: Some(lifecycle),
                initial_peer_contact_activity: vec![
                    (carrying_peer, old_activity),
                    (eligible_peer, old_activity),
                ],
            }),
        },
    ));
    let ready = match timeout(Duration::from_secs(10), ready_receiver).await {
        Ok(Ok(ready)) => ready,
        _ => {
            let outcome = (&mut actor).await;
            panic!("actor terminal readiness failed: {outcome:?}");
        }
    };
    timeout(Duration::from_secs(5), before_loop_reached)
        .await
        .expect("actor terminal pre-loop deadline")
        .expect("actor terminal pre-loop gate");
    before_loop_release
        .send(())
        .expect("release actor terminal loop");

    let mut carrier_endpoint = None;
    let mut carrier_connection = None;
    if direction == ActorContactDirection::Inbound {
        let endpoint = Endpoint::bind(
            carrying_secret.clone(),
            EndpointConfig::direct("127.0.0.1:0".parse().expect("carrier bind")),
        )
        .await
        .expect("bind inbound test carrier");
        let actor_address = ready
            .bound_sockets
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .expect("actor terminal IPv4 socket");
        let connection = endpoint
            .connect(ExpectedPeer {
                id: local_id,
                address: actor_address,
            })
            .await
            .expect("connect inbound test carrier");
        carrier_connection = Some(connection);
        carrier_endpoint = Some(endpoint);
    }

    loop {
        let observation = timeout(Duration::from_secs(5), observed.recv())
            .await
            .expect("actor terminal launch deadline")
            .expect("actor terminal launch observation");
        if matches!(
            observation,
            ActorContactLifecycleObservation::Launched { peer, .. }
                if peer == carrying_peer
        ) {
            break;
        }
    }

    if scenario == ActorContactTerminalScenario::CollisionCancellation {
        let endpoint = Endpoint::bind(
            carrying_secret,
            EndpointConfig::direct("127.0.0.1:0".parse().expect("collision carrier bind")),
        )
        .await
        .expect("bind collision carrier");
        let actor_address = ready
            .bound_sockets
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .expect("collision actor IPv4 socket");
        let connection = endpoint
            .connect(ExpectedPeer {
                id: local_id,
                address: actor_address,
            })
            .await
            .expect("connect collision carrier");
        carrier_connection = Some(connection);
        carrier_endpoint = Some(endpoint);
    }

    let terminal = loop {
        let observation = timeout(Duration::from_secs(5), observed.recv())
            .await
            .expect("actor terminal completion deadline")
            .expect("actor terminal completion observation");
        if let ActorContactLifecycleObservation::Terminal(observation) = observation {
            break observation;
        }
    };

    shutdown_sender
        .send(())
        .await
        .expect("request actor terminal shutdown");
    timeout(Duration::from_secs(10), actor)
        .await
        .expect("actor terminal shutdown deadline")
        .expect("actor terminal task")
        .expect("clean actor terminal shutdown");
    drop(carrier_connection);
    if let Some(endpoint) = carrier_endpoint {
        endpoint.close().await;
    }
    fs::remove_dir_all(state).expect("cleanup actor terminal state");
    terminal
}

#[cfg(unix)]
fn assert_actor_terminal_rearmed(
    observation: ActorContactTerminalObservation,
    scenario: ActorContactTerminalScenario,
) {
    assert!(
        observation.metadata_present,
        "{scenario:?} lost task metadata"
    );
    assert!(
        observation.metadata_removed,
        "{scenario:?} retained terminal task metadata"
    );
    assert!(
        observation.tracker_set,
        "{scenario:?} did not preserve the contact-local Event tracker"
    );
    assert!(
        !observation.carrying_peer_pending,
        "{scenario:?} rearmed the carrying peer"
    );
    assert!(
        observation.eligible_peer_pending,
        "{scenario:?} failed to arm the eligible other peer"
    );
    assert_eq!(
        observation.join_panicked,
        scenario == ActorContactTerminalScenario::Panic
    );
    assert_eq!(
        observation.join_cancelled,
        scenario == ActorContactTerminalScenario::CollisionCancellation
    );
    assert_eq!(
        observation.collision_cancelled,
        scenario == ActorContactTerminalScenario::CollisionCancellation
    );
}

#[cfg(unix)]
#[tokio::test]
async fn higher_id_actor_relaunches_policy_changed_contact_before_fallback_or_tick() {
    // Break caught: a strict live-policy relaxation races an outbound
    // contact holding the older snapshot. The actor first observes the
    // peer as outbound-active, then the failed task's terminal edge must
    // stamp fresh activity, retain the exact retry, and bypass only that
    // peer's higher-ID fallback on the next scheduler turn.
    let state = root("higher-id-policy-contact-retry");
    fs::create_dir_all(&state).expect("actor state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only actor state");
    let local_id = NodeIdentity::load_or_create(&state)
        .expect("local carrier identity")
        .id();
    let peer_id = (0..1_024)
        .find_map(|_| {
            let candidate = aster_iroh::SecretKey::generate().public();
            (candidate < local_id).then_some(candidate)
        })
        .expect("generate a carrier identity below the local identity");
    assert!(local_id > peer_id, "test requires higher-ID local carrier");

    let mut missions = issue_missions(2);
    let peer_mission = missions.pop().expect("peer mission");
    let local_mission = missions.pop().expect("local mission");
    let sync_interval = Duration::from_secs(60);
    let fallback_delay = non_preferred_contact_fallback_delay(sync_interval);
    let initial_activity = Instant::now()
        .checked_sub(fallback_delay + Duration::from_secs(1))
        .expect("old peer activity instant");

    let (observations_sender, mut observations_receiver) = mpsc::unbounded_channel();
    let (contact_results_sender, contact_results_receiver) = mpsc::unbounded_channel();
    let contact_hook = ActorOutboundContactTestHook {
        observations: observations_sender,
        results: Arc::new(tokio::sync::Mutex::new(contact_results_receiver)),
    };
    let (application_sender, application_receiver) = mpsc::channel(APPLICATION_COMMAND_CAPACITY);
    let application_admission = Arc::new(AtomicBool::new(true));
    let (_control_sender, control_receiver) = mpsc::channel(CONTROL_COMMAND_CAPACITY);
    let (shutdown_sender, shutdown_receiver) = mpsc::channel(1);
    let (ready_sender, ready_receiver) = oneshot::channel();
    let (before_loop_ready, before_loop_reached) = oneshot::channel();
    let (before_loop_release, release_loop) = oneshot::channel();
    let (zeroization_queued, _zeroization_observer) = oneshot::channel();
    let initial_policy = EventEmissionPolicy::at_least(Priority::Flash);
    let forwarding = SelectedForwardingConfig::default().with_emission_policy(initial_policy);
    let emission_policy = Arc::new(LiveEmissionPolicy::new(initial_policy));
    let mut actor = tokio::spawn(run_node_actor_inner(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: local_mission.credentials,
            peers: vec![MissionExpectedPeer {
                carrier: ExpectedPeer {
                    id: peer_id,
                    address: SocketAddr::from(([127, 0, 0, 1], 9)),
                },
                mission: peer_mission.identity,
            }],
            mutable_interests: MutableSourceInterests::default(),
            sync_interval,
            run_for: None,
            application: NodeApplication::Relay,
        },
        forwarding,
        emission_policy.clone(),
        NodeActorChannels {
            handle_sigint: false,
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
                event_operation_audit: None,
                before_loop_ready,
                before_loop_release: release_loop,
                zeroization_queued,
                blob_worker_fatal_on_shutdown: false,
                blob_maintenance_gate: None,
                blob_final_read_gate: None,
                event_group_execution_gate: None,
                outbound_contact: Some(contact_hook),
                contact_lifecycle: None,
                initial_peer_contact_activity: vec![(peer_id, initial_activity)],
            }),
        },
    ));
    match timeout(Duration::from_secs(10), ready_receiver).await {
        Ok(Ok(_)) => {}
        _ => {
            let outcome = (&mut actor).await;
            panic!("actor readiness failed; actor outcome: {outcome:?}");
        }
    }
    timeout(Duration::from_secs(5), before_loop_reached)
        .await
        .expect("pre-loop gate deadline")
        .expect("pre-loop gate");
    before_loop_release.send(()).expect("release actor loop");

    let first = timeout(Duration::from_secs(5), observations_receiver.recv())
        .await
        .expect("initial higher-ID contact deadline")
        .expect("initial contact observation");
    let first_launch = match first {
        ActorOutboundContactObservation::Launched {
            peer,
            previous_activity,
            launched_at,
        } => {
            assert_eq!(peer, peer_id);
            assert_eq!(previous_activity, initial_activity);
            launched_at
        }
        observation => panic!("expected initial contact launch, got {observation:?}"),
    };

    emission_policy
        .update(EventEmissionPolicy::Normal)
        .expect("strictly relax live emission policy");
    let duplicate = timeout(Duration::from_secs(5), observations_receiver.recv())
        .await
        .expect("duplicate-suppression deadline")
        .expect("duplicate-suppression observation");
    assert!(
        matches!(
            duplicate,
            ActorOutboundContactObservation::DuplicateSuppressed { peer }
                if peer == peer_id
        ),
        "strict relaxation must reach the actor election and suppress the active peer: {duplicate:?}"
    );

    let released_at = Instant::now();
    assert!(released_at >= first_launch);
    contact_results_sender
        .send(NodeError::EmissionPolicyChanged)
        .expect("release older-policy contact with exact terminal error");
    let second = timeout(Duration::from_secs(2), observations_receiver.recv())
        .await
        .expect("policy retry must launch before fallback and periodic tick")
        .expect("policy retry launch observation");
    match second {
        ActorOutboundContactObservation::Launched {
            peer,
            previous_activity,
            launched_at,
        } => {
            assert_eq!(peer, peer_id);
            assert!(
                previous_activity >= released_at,
                "terminal handling must stamp activity after the contact result is released"
            );
            let retry_delay = launched_at.saturating_duration_since(released_at);
            assert!(retry_delay < sync_interval);
            assert!(retry_delay < fallback_delay);
        }
        observation => panic!("expected policy retry launch, got {observation:?}"),
    }

    shutdown_sender
        .send(())
        .await
        .expect("request actor shutdown");
    let receipt = timeout(Duration::from_secs(10), actor)
        .await
        .expect("actor shutdown deadline")
        .expect("actor task")
        .expect("clean actor shutdown");
    assert_eq!(receipt.contact_errors, 1);
    assert!(!application_admission.load(Ordering::Acquire));

    drop(application_sender);
    fs::remove_dir_all(state).expect("cleanup actor state");
}
