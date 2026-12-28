use super::*;

#[test]
fn customer_safe_output_suppresses_every_legacy_selected_node_record_class() {
    // Break caught: allowing any selected-node receipt class through the
    // customer policy can disclose paths, peers, providers, or errors next
    // to the agent's fixed-field lifecycle records.
    let (output, captured) = captured_node_output(NodeOperatorOutputPolicy::CustomerSafe);
    for record in [
        "READY state=/state-path-canary peer=peer-canary",
        "STOP state=/state-path-canary peer=peer-canary",
        "CONTACT status=error error=provider-error-canary",
        "DISCOVERY carrier_peer=peer-canary",
        "ZEROIZE error=provider-error-canary",
        "APPLICATION publisher=peer-canary",
        "BRIDGE source_id=event-canary",
        "BRIDGE_INIT route=event-canary",
        "BRIDGE_RESTORE route=event-canary",
        "BRIDGE_DELIVERY route=event-canary",
    ] {
        output.stdout(format_args!("{record}"));
        output.stderr(format_args!("{record}"));
    }

    assert!(captured.records().is_empty());
}

#[test]
fn legacy_output_is_the_byte_preserving_default() {
    // Break caught: changing the default used by start_node or
    // start_node_with_forwarding would silently break established receipt
    // consumers even if the opt-in customer mode remained safe.
    let (output, captured) = captured_node_output(NodeOperatorOutputPolicy::default());
    output.stdout(format_args!("READY selected=true state=legacy-state"));
    output.stderr(format_args!(
        "CONTACT direction=out status=error error=legacy-error"
    ));
    output.stdout(format_args!("STOP lifecycle=complete contacts=0"));

    assert_eq!(
        NodeOperatorOutputPolicy::default(),
        NodeOperatorOutputPolicy::Legacy
    );
    assert_eq!(
        captured.records(),
        vec![
            (
                NodeOutputStream::Stdout,
                "READY selected=true state=legacy-state".to_owned(),
            ),
            (
                NodeOutputStream::Stderr,
                "CONTACT direction=out status=error error=legacy-error".to_owned(),
            ),
            (
                NodeOutputStream::Stdout,
                "STOP lifecycle=complete contacts=0".to_owned(),
            ),
        ]
    );
}

#[tokio::test]
async fn customer_safe_selected_node_start_and_stop_emit_no_legacy_receipts() {
    // Break caught: ignoring the selected customer policy during actor
    // startup routes READY/STOP and the state-path canary to its sink.
    let state = root("customer-safe-state-path-canary");
    fs::create_dir_all(&state).expect("state root");
    #[cfg(unix)]
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state root");
    let (output, captured) = captured_node_output(NodeOperatorOutputPolicy::CustomerSafe);
    let running = start_node_with_forwarding_output(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: test_mission(),
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        output,
    )
    .await
    .expect("start customer-safe selected node");
    running.shutdown().await.expect("stop customer-safe node");

    assert!(captured.records().is_empty());
    fs::remove_dir_all(state).expect("cleanup customer-safe state");
}

#[tokio::test]
async fn selected_node_ready_and_stop_report_current_blob_profiles() {
    // Break caught: operator lifecycle diagnostics describing Blob as only
    // the v7/v8 profile-4 path after semantic-v9/profile-5 became current.
    let state = root("current-blob-profile-lifecycle-diagnostics");
    fs::create_dir_all(&state).expect("state root");
    #[cfg(unix)]
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("owner-only state root");
    let (output, captured) = captured_node_output(NodeOperatorOutputPolicy::Legacy);
    let running = start_node_with_forwarding_output(
        NodeConfig {
            state: state.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            mission: test_mission(),
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        },
        SelectedForwardingConfig::default(),
        output,
    )
    .await
    .expect("start selected node");
    running.shutdown().await.expect("stop selected node");

    let records = captured.records();
    let ready = records
        .iter()
        .find_map(|(stream, record)| {
            (*stream == NodeOutputStream::Stdout && record.starts_with("READY selected=true"))
                .then_some(record)
        })
        .expect("READY lifecycle diagnostic");
    let stop = records
        .iter()
        .find_map(|(stream, record)| {
            (*stream == NodeOutputStream::Stdout && record.starts_with("STOP lifecycle=complete"))
                .then_some(record)
        })
        .expect("STOP lifecycle diagnostic");
    let current = "reconciliation_classes=event,state,record,blob-v9-profile5";
    assert!(ready.contains(current), "stale READY diagnostic: {ready}");
    assert!(stop.contains(current), "stale STOP diagnostic: {stop}");
    assert!(!ready.contains("blob-v7-v8-profile4"));
    assert!(!stop.contains("blob-v7-v8-profile4"));

    fs::remove_dir_all(state).expect("cleanup selected node state");
}
