use super::*;

#[test]
fn line_topology_has_no_unregistered_end_to_end_edge() {
    assert_eq!(neighbors(0, 4), vec![1]);
    assert_eq!(neighbors(1, 4), vec![0, 2]);
    assert_eq!(neighbors(3, 4), vec![2]);
}

#[test]
fn demo_watchdog_scales_with_line_diameter() {
    assert_eq!(demo_run_seconds(1), 7);
    assert_eq!(demo_run_seconds(3), 9);
    assert_eq!(demo_run_seconds(8), 14);
    assert_eq!(demo_run_seconds(32), 38);
}

#[test]
fn demo_phase_completion_requires_every_process_receipt() {
    let active = [0, 1].into_iter().collect();
    let applications = [NodeApplication::PingEmitter, NodeApplication::Relay];
    let mut outputs = BTreeMap::from([
        (
            0,
            DemoPhaseOutput {
                stdout: "READY selected=true\nAPPLICATION status=emitted kind=ping\nCONTACT direction=out status=pass\n".into(),
                stderr: String::new(),
            },
        ),
        (
            1,
            DemoPhaseOutput {
                stdout: "READY selected=true\nCONTACT direction=in status=pass\n".into(),
                stderr: String::new(),
            },
        ),
    ]);

    assert!(demo_process_receipts_complete(
        &active,
        &applications,
        None,
        &outputs
    ));
    outputs.get_mut(&1).expect("node one output").stdout.clear();
    assert!(!demo_process_receipts_complete(
        &active,
        &applications,
        None,
        &outputs
    ));
    outputs.get_mut(&1).expect("node one output").stdout = "READY selected=true\n".into();
    assert!(!demo_process_receipts_complete(
        &active,
        &applications,
        None,
        &outputs
    ));
    outputs.get_mut(&1).expect("node one output").stdout =
        "READY selected=true\nCONTACT direction=in status=pass\n".into();
    outputs.get_mut(&0).expect("node zero output").stdout = "READY selected=true\n".into();
    assert!(!demo_process_receipts_complete(
        &active,
        &applications,
        None,
        &outputs
    ));
}

#[test]
fn denied_demo_phase_requires_expected_revocation_before_stop_and_after_watchdog() {
    let active = [0, 1].into_iter().collect();
    let applications = [NodeApplication::Relay, NodeApplication::PingEmitter];
    let expected = DemoDeniedContact {
        rejecting_node: 0,
        revoked_carrier: aster_iroh::SecretKey::from_bytes(&[1; 32]).public(),
        revoked_mission: [2; 32],
    };
    let other_carrier = aster_iroh::SecretKey::from_bytes(&[3; 32]).public();
    let receipt = |direction: &str, carrier: EndpointId, mission: NodeId| {
        format!(
            "CONTACT direction={direction} carrier_peer={carrier} status=error error=mission%20principal%20{}%20is%20durably%20revoked\n",
            format_node_id(mission),
        )
    };
    let state = root("demo-denied-contact");
    let logs = state.join("logs");
    fs::create_dir_all(&logs).expect("create denial logs");
    let check = |outputs: &BTreeMap<usize, DemoPhaseOutput>, complete: bool| {
        assert_eq!(
            demo_process_receipts_complete(&active, &applications, Some(&expected), outputs),
            complete,
            "early completion must require the expected revocation"
        );
        for (node, output) in outputs {
            fs::write(logs.join(format!("denied-node-{node}.log")), &output.stdout)
                .expect("write stdout");
            fs::write(logs.join(format!("denied-node-{node}.err")), &output.stderr)
                .expect("write stderr");
        }
        assert_eq!(
            require_denied_mesh_contact(&state, "denied", &active, &expected).is_ok(),
            complete,
            "watchdog completion must enforce the same revocation evidence"
        );
    };
    let mut outputs = BTreeMap::from([
        (
            0,
            DemoPhaseOutput {
                stdout: "READY selected=true\n".into(),
                stderr: String::new(),
            },
        ),
        (
            1,
            DemoPhaseOutput {
                stdout: "READY selected=true\nAPPLICATION status=existing kind=ping\n".into(),
                stderr: String::new(),
            },
        ),
    ]);

    check(&outputs, false);
    for unrelated in [
        "CONTACT direction=in status=error error=accept_task_stopped\n".into(),
        format!(
            "CONTACT direction=out carrier_peer={} status=error error=connection_refused\n",
            expected.revoked_carrier
        ),
        receipt("in", other_carrier, expected.revoked_mission),
        receipt("out", expected.revoked_carrier, [4; 32]),
    ] {
        outputs.get_mut(&0).expect("rejecting node").stderr = unrelated;
        check(&outputs, false);
    }
    outputs.get_mut(&0).expect("rejecting node").stderr.clear();
    outputs.get_mut(&1).expect("captured node").stderr =
        receipt("in", expected.revoked_carrier, expected.revoked_mission);
    check(&outputs, false);
    outputs.get_mut(&1).expect("captured node").stderr.clear();
    for direction in ["in", "out"] {
        outputs.get_mut(&0).expect("rejecting node").stderr = receipt(
            direction,
            expected.revoked_carrier,
            expected.revoked_mission,
        );
        check(&outputs, true);
    }
    outputs
        .get_mut(&1)
        .expect("captured node")
        .stdout
        .push_str("CONTACT direction=out status=pass\n");
    check(&outputs, false);
    fs::remove_dir_all(state).expect("remove denial logs");
}
