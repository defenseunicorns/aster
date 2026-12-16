use std::{
    fs::OpenOptions,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const TOKEN: &str = "asterctl-test-token-00000000000000";

fn cli(args: &[&str]) -> Output {
    let child = Command::new(env!("CARGO_BIN_EXE_asterctl"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_cli(child)
}

fn wait_for_cli(mut child: Child) -> Output {
    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("asterctl did not terminate within 15 seconds");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

type CapturedRequest = (String, Vec<u8>);

fn serve(
    address: IpAddr,
    status: &str,
    content_type: &str,
    body: &[u8],
    delay: Duration,
) -> (
    SocketAddr,
    mpsc::Receiver<CapturedRequest>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind((address, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let body = body.to_vec();
    let (sender, receiver) = mpsc::channel();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut connection = loop {
            match listener.accept() {
                Ok((connection, _)) => break connection,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("no client request: {e}"),
            }
        };
        // Accepted sockets inherit nonblocking mode on macOS/BSD.
        connection.set_nonblocking(false).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        connection
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8];
            connection.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
            assert!(request.len() <= 8192);
        }
        let request = String::from_utf8(request).unwrap();
        let content_length = request
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(name, value)| {
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let mut request_body = vec![0; content_length];
        connection.read_exact(&mut request_body).unwrap();
        sender.send((request, request_body)).unwrap();
        thread::sleep(delay);
        // The client may close early after its deadline or a response limit.
        let _ = connection.write_all(reply.as_bytes());
        let _ = connection.write_all(&body);
    });
    (address, receiver, server)
}

struct TokenFile(PathBuf);
impl TokenFile {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "asterctl-cli-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        writeln!(options.open(&path).unwrap(), "{TOKEN}").unwrap();
        Self(path)
    }
}
impl Drop for TokenFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn help_needs_neither_token_nor_agent() {
    let output = cli(&["--help"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
}

#[test]
fn blob_interests_commands_use_authenticated_public_rpc() {
    for (words, procedure, response, expected) in [
        (
            vec!["list"],
            "GetBlobInterests",
            vec![
                0x0a, 17, 0x0a, 6, b'i', b'm', b'a', b'g', b'e', b's', 0x12, 7, b'm', b'i', b's',
                b's', b'i', b'o', b'n',
            ],
            vec![("images", "mission")],
        ),
        (
            vec!["set", "images@mission"],
            "SetBlobInterests",
            vec![],
            vec![("images", "mission")],
        ),
        (vec!["clear"], "SetBlobInterests", vec![], vec![]),
    ] {
        let (address, requests, server) = serve(
            Ipv4Addr::LOCALHOST.into(),
            "200 OK",
            "application/proto",
            &response,
            Duration::ZERO,
        );
        let port = address.port().to_string();
        let mut args = vec![
            "--json",
            "--token",
            TOKEN,
            "--port",
            &port,
            "blob",
            "interests",
        ];
        args.extend(words);
        let output = cli(&args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let (request, body) = requests.recv_timeout(Duration::from_secs(5)).unwrap();
        use buffa::Message;
        if procedure == "GetBlobInterests" {
            aster_agent::proto::aster::application::v1alpha1::GetBlobInterestsRequest::decode_from_slice(&body).unwrap();
        } else {
            let request = aster_agent::proto::aster::application::v1alpha1::SetBlobInterestsRequest::decode_from_slice(&body).unwrap();
            let actual: Vec<_> = request
                .interests
                .iter()
                .map(|i| (i.topic.as_str(), i.scope.as_str()))
                .collect();
            assert_eq!(actual, expected);
        }
        let actual: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            actual,
            serde_json::json!({"interests": expected.iter().map(|(topic, scope)| serde_json::json!({"topic": topic, "scope": scope})).collect::<Vec<_>>()})
        );
        assert!(request.contains(&format!("AsterApplicationService/{procedure}")));
        assert!(
            request
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {TOKEN}"))
        );
        server.join().unwrap();
    }
}

#[test]
fn blob_status_missing_snapshot_succeeds_over_public_rpc() {
    let mut body = vec![0x0a, 32];
    body.extend([1_u8; 32]);
    body.extend([0x10, 1]);
    let (address, requests, server) = serve(
        Ipv4Addr::LOCALHOST.into(),
        "200 OK",
        "application/proto",
        &body,
        Duration::ZERO,
    );
    let output = cli(&[
        "blob",
        "status",
        "--token",
        TOKEN,
        "--port",
        &address.port().to_string(),
        "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "--topic=imagery.maps",
        "--scope=mission/team/alpha",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("State:") && text.contains("Missing"),
        "{text}"
    );
    let (request, _) = requests.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(request.starts_with(
        "POST /aster.application.v1alpha1.AsterApplicationService/InspectBlobPublication HTTP/1.1\r\n"
    ));
    server.join().unwrap();
}

#[test]
fn remote_blob_status_writes_local_then_final_ndjson() {
    use aster_agent::proto::aster::application::v1alpha1 as api;
    use buffa::Message as _;

    let body = api::InspectBlobPublicationResponse {
        publication_id: vec![1; 32],
        phase: api::BlobPublicationPhase::Available.into(),
        blob_id: Some(vec![2; 32]),
        remote_progress: buffa::MessageField::some(api::BlobRemoteProgressView {
            request_accepted: true,
            effective_request_ttl_ms: 5_000,
            state: api::BlobRemoteProgressState::Complete.into(),
            reporters: vec![api::BlobRemoteProgressReporter {
                receiver_id: vec![3; 32],
                percent: 100,
                state: api::BlobRemoteProgressReporterState::Complete.into(),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    }
    .encode_to_vec();
    let (address, requests, server) = serve(
        Ipv4Addr::LOCALHOST.into(),
        "200 OK",
        "application/proto",
        &body,
        Duration::ZERO,
    );
    let output = cli(&[
        "blob",
        "status",
        "--json",
        "--token",
        TOKEN,
        "--port",
        &address.port().to_string(),
        "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "--topic=imagery.maps",
        "--scope=mission/team/alpha",
        "--remote-progress",
        "--remote-progress-ttl-ms=5000",
        "--remote-progress-timeout=2",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let records = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["recordType"], "localStatus");
    assert_eq!(records[1]["recordType"], "remoteProgress");
    assert_eq!(records[1]["state"], "complete");
    requests.recv_timeout(Duration::from_secs(1)).unwrap();
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn remote_wait_writes_one_terminal_view_to_stdout() {
    use aster_agent::proto::aster::application::v1alpha1 as api;
    use buffa::Message as _;

    let body = api::InspectBlobPublicationResponse {
        publication_id: vec![1; 32],
        phase: api::BlobPublicationPhase::Available.into(),
        blob_id: Some(vec![2; 32]),
        remote_progress: buffa::MessageField::some(api::BlobRemoteProgressView {
            request_accepted: true,
            effective_request_ttl_ms: 5_000,
            state: api::BlobRemoteProgressState::Expired.into(),
            ..Default::default()
        }),
        ..Default::default()
    }
    .encode_to_vec();
    let (address, requests, server) = serve(
        Ipv4Addr::LOCALHOST.into(),
        "200 OK",
        "application/proto",
        &body,
        Duration::ZERO,
    );
    let child = Command::new(env!("CARGO_BIN_EXE_asterctl"))
        .args([
            "blob",
            "status",
            "--json",
            "--token",
            TOKEN,
            "--port",
            &address.port().to_string(),
            "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "--topic=imagery.maps",
            "--scope=mission/team/alpha",
            "--remote-progress",
            "--remote-progress-ttl-ms=5000",
            "--wait",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let signal = Command::new("kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .expect("stop asterctl");
    assert!(signal.success());
    let output = wait_for_cli(child);
    assert_eq!(output.status.code(), Some(130));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stdout_records = stdout
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(stdout_records.len(), 2);
    assert_eq!(stdout_records[0]["recordType"], "localStatus");
    assert_eq!(stdout_records[1]["recordType"], "remoteProgress");
    assert_eq!(stdout_records[1]["state"], "expired");
    assert!(!output.stderr.is_empty());
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn remote_wait_stopped_during_first_request_writes_a_terminal_record() {
    let (address, requests, server) = serve(
        Ipv4Addr::LOCALHOST.into(),
        "200 OK",
        "application/proto",
        &[],
        Duration::from_secs(2),
    );
    let child = Command::new(env!("CARGO_BIN_EXE_asterctl"))
        .args([
            "blob",
            "status",
            "--json",
            "--token",
            TOKEN,
            "--port",
            &address.port().to_string(),
            "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "--topic=imagery.maps",
            "--scope=mission/team/alpha",
            "--remote-progress",
            "--remote-progress-ttl-ms=5000",
            "--wait",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    requests.recv_timeout(Duration::from_secs(1)).unwrap();
    let signal = Command::new("kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .expect("stop asterctl");
    assert!(signal.success());
    let output = wait_for_cli(child);

    assert_eq!(output.status.code(), Some(130));
    assert!(output.stderr.is_empty());
    let records = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["recordType"], "remoteProgress");
    assert_eq!(records[0]["state"], "unavailable");
    assert_eq!(records[0]["reason"], "progress-unavailable");
    server.join().unwrap();
}

#[test]
fn durable_status_without_request_life_keeps_local_status() {
    let mut body = vec![0x0a, 32];
    body.extend([1_u8; 32]);
    body.extend([0x10, 5, 0x4a, 32]);
    body.extend([2_u8; 32]);
    let (address, requests, server) = serve(
        Ipv4Addr::LOCALHOST.into(),
        "200 OK",
        "application/proto",
        &body,
        Duration::ZERO,
    );
    let output = cli(&[
        "blob",
        "status",
        "--json",
        "--token",
        TOKEN,
        "--port",
        &address.port().to_string(),
        "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "--topic=imagery.maps",
        "--scope=mission/team/alpha",
        "--remote-progress",
    ]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let records = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["recordType"], "localStatus");
    assert_eq!(records[0]["phase"], "BLOB_PUBLICATION_PHASE_AVAILABLE");
    assert_eq!(records[1]["recordType"], "remoteProgress");
    assert_eq!(records[1]["state"], "unavailable");
    requests.recv_timeout(Duration::from_secs(1)).unwrap();
    server.join().unwrap();
}

#[test]
fn remote_status_shows_each_receiver_and_the_average() {
    use aster_agent::proto::aster::application::v1alpha1 as api;
    use buffa::Message as _;

    let body = api::InspectBlobPublicationResponse {
        publication_id: vec![1; 32],
        phase: api::BlobPublicationPhase::Available.into(),
        blob_id: Some(vec![2; 32]),
        remote_progress: buffa::MessageField::some(api::BlobRemoteProgressView {
            request_accepted: true,
            effective_request_ttl_ms: 5_000,
            state: api::BlobRemoteProgressState::Active.into(),
            reporters: vec![
                api::BlobRemoteProgressReporter {
                    receiver_id: vec![1; 32],
                    percent: 20,
                    state: api::BlobRemoteProgressReporterState::Active.into(),
                    ..Default::default()
                },
                api::BlobRemoteProgressReporter {
                    receiver_id: vec![2; 32],
                    percent: 61,
                    state: api::BlobRemoteProgressReporterState::AttemptEnded.into(),
                    reason: Some(api::BlobRemoteProgressReason::Transport.into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }),
        ..Default::default()
    }
    .encode_to_vec();
    let (address, requests, server) = serve(
        Ipv4Addr::LOCALHOST.into(),
        "200 OK",
        "application/proto",
        &body,
        Duration::ZERO,
    );
    let output = cli(&[
        "blob",
        "status",
        "--json",
        "--token",
        TOKEN,
        "--port",
        &address.port().to_string(),
        "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "--topic=imagery.maps",
        "--scope=mission/team/alpha",
        "--remote-progress",
        "--remote-progress-ttl-ms=5000",
        "--remote-progress-timeout=1",
    ]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let records = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1]["state"], "timed-out");
    assert_eq!(records[1]["reporterCount"], 2);
    assert_eq!(records[1]["reporterAveragePercent"], 40.5);
    assert_eq!(
        records[1]["reporters"][0]["label"],
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
    );
    assert_eq!(
        records[1]["reporters"][1]["label"],
        "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
    );
    requests.recv_timeout(Duration::from_secs(1)).unwrap();
    server.join().unwrap();
}

#[test]
fn bad_arguments_fail_on_stderr_without_echoing_credentials() {
    for args in [
        vec![],
        vec!["status"],
        vec!["status", "--token", "invalid-secret"],
        vec!["--token", TOKEN, "status", "--port", "invalid"],
        vec!["status", "--token", TOKEN, "--token-file", "ignored"],
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(!error.is_empty());
        assert!(!error.contains(TOKEN));
        assert!(!error.contains("invalid-secret"));
    }
}

#[test]
fn explicit_and_default_status_use_get_status_with_both_token_sources_and_ip_versions() {
    // Independent protobuf fixture: identity=aabb, sync=OFFLINE,
    // authenticated_contacts=uint64::MAX, present empty capacity messages.
    let body = [
        0x0a, 2, 0xaa, 0xbb, 0x18, 1, 0x20, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        1, 0x52, 0, 0x5a, 0,
    ];
    for (host, json, explicit) in [
        ("127.0.0.1", false, true),
        ("::1", true, true),
        ("127.0.0.1", false, false),
        ("::1", true, false),
    ] {
        let (address, requests, server) = serve(
            host.parse().unwrap(),
            "200 OK",
            "application/proto",
            &body,
            Duration::ZERO,
        );
        let port = address.port().to_string();
        let file = TokenFile::new();
        let mut args = vec!["--host", host, "--port", &port];
        if explicit {
            args.push("status");
        }
        if json {
            args.extend(["--json", "--token-file", file.0.to_str().unwrap()]);
        } else {
            args.extend(["-t", TOKEN]);
        }
        let output = cli(&args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        let request = requests
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .0
            .to_ascii_lowercase();
        assert!(request.starts_with(
            "post /aster.application.v1alpha1.asterapplicationservice/getstatus http/1.1\r\n"
        ));
        assert!(request.contains(&format!("authorization: bearer {TOKEN}\r\n")));
        assert!(request.contains("content-type: application/proto\r\n"));
        assert!(request.contains("connect-timeout-ms:"));
        server.join().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains(TOKEN));
        if json {
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["identity"], "qrs=");
            assert_eq!(value["sync"], "SYNC_STATUS_OFFLINE");
            assert_eq!(value["authenticatedContacts"], "18446744073709551615");
            assert_eq!(
                value["publishOperationCapacity"]["estimatedSecondsToExhaustion"],
                "0"
            );
            assert_eq!(value["deliveryCapacity"]["profileSaturated"], false);
        } else {
            assert!(text.starts_with("NODE:\n  Identity:                qrs=\n"));
            assert!(text.contains("  Authenticated contacts:  18,446,744,073,709,551,615\n"));
            assert!(text.contains("  Estimated exhaustion:    0 s\n"));
            assert!(text.contains("  Profile saturated:       No\n"));
        }
    }
}

#[test]
fn rpc_errors_do_not_echo_server_messages_and_malformed_responses_do_not_print_status() {
    let message = format!(r#"{{"code":"unauthenticated","message":"echoed-secret: {TOKEN}"}}"#);
    for (status, content_type, body, expected) in [
        (
            "401 Unauthorized",
            "application/json",
            message.as_bytes(),
            "unauthenticated",
        ),
        (
            "200 OK",
            "application/proto",
            &[0x0a, 0xff][..],
            "GetStatus failed",
        ),
    ] {
        let (address, requests, server) = serve(
            Ipv4Addr::LOCALHOST.into(),
            status,
            content_type,
            body,
            Duration::ZERO,
        );
        let output = cli(&[
            "status",
            "--token",
            TOKEN,
            "-p",
            &address.port().to_string(),
        ]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains(TOKEN));
        assert!(!error.contains("echoed-secret"));
        requests.recv_timeout(Duration::from_secs(1)).unwrap();
        server.join().unwrap();
    }
}

#[test]
fn unreachable_agent_and_unreadable_token_fail_without_status_output() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    drop(listener);
    for args in [
        vec!["status", "--token", TOKEN, "--port", &port],
        vec!["status", "--token-file", "/does-not-exist/asterctl-token"],
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
        assert!(!String::from_utf8(output.stderr).unwrap().contains(TOKEN));
    }
}

#[test]
fn stalled_agent_is_bounded_by_the_request_deadline() {
    let (address, requests, server) = serve(
        Ipv4Addr::LOCALHOST.into(),
        "200 OK",
        "application/proto",
        &[],
        Duration::from_secs(2),
    );
    let output = cli(&[
        "--timeout=1",
        "status",
        "-t",
        TOKEN,
        "-p",
        &address.port().to_string(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("deadline_exceeded")
    );
    requests.recv_timeout(Duration::from_secs(1)).unwrap();
    server.join().unwrap();
}

#[test]
fn timeout_before_command_sets_the_rpc_deadline_without_changing_output() {
    let (address, requests, server) = serve(
        Ipv4Addr::LOCALHOST.into(),
        "200 OK",
        "application/proto",
        &[],
        Duration::ZERO,
    );
    let output = cli(&[
        "--token",
        TOKEN,
        "--timeout=20",
        "--port",
        &address.port().to_string(),
        "status",
        "--json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let _: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let request = requests
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .0
        .to_ascii_lowercase();
    let milliseconds: u64 = request
        .lines()
        .find_map(|line| line.strip_prefix("connect-timeout-ms: "))
        .unwrap()
        .parse()
        .unwrap();
    assert!((19_000..=20_000).contains(&milliseconds), "{milliseconds}");
    server.join().unwrap();
}

#[test]
fn non_loopback_is_rejected_before_loading_credentials_or_payload() {
    for command in [
        vec!["status"],
        vec!["publish"],
        vec!["blob", "publish"],
        vec!["blob", "read"],
        vec!["blob", "status"],
        vec!["query"],
        vec!["subscribe"],
    ] {
        let mut args = command;
        args.extend([
            "--host",
            "192.0.2.1",
            "--token-file",
            "/nonexistent/asterctl-review-token",
        ]);
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("host must be a loopback")
        );
        assert!(output.stdout.is_empty());
    }
}
