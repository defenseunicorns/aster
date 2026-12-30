use std::{fs, path::PathBuf, process::Command};

use aster_agent::sdk::PublicationJournal;

struct Fixture(PathBuf, std::net::TcpListener);
impl Fixture {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "asterctl-defaults-{:032x}",
            u128::from_ne_bytes(random)
        ));
        fs::create_dir(&path).unwrap();
        Self(path, std::net::TcpListener::bind("127.0.0.1:0").unwrap())
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_asterctl"));
        cmd.env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("HOME", &self.0);
        cmd
    }
    // Keep the endpoint reserved without serving RPC; inspect state after timeout.
    fn ordinary(&self) -> Command {
        let mut command = self.command();
        command.args([
            "--token",
            "automatic-identity-test-token-00000",
            "--port",
            &self.1.local_addr().unwrap().port().to_string(),
            "--timeout",
            "1",
            "client-status",
        ]);
        command
    }
    fn id_path(&self) -> PathBuf {
        self.0.join("data/aster/asterctl/client-id")
    }
    fn journal(&self, id: &str, endpoint: &str) -> PathBuf {
        self.0
            .join("data/aster/asterctl")
            .join(id)
            .join(endpoint)
            .join("journal.redb")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn missing_default_token_fails_before_network_io() {
    let f = Fixture::new();
    f.1.set_nonblocking(true).unwrap();
    let port = f.1.local_addr().unwrap().port().to_string();
    for args in [
        vec![],
        vec!["status"],
        vec!["subscriptions"],
        vec![
            "unsubscribe",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        ],
    ] {
        let output = f
            .command()
            .args(["--port", &port])
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
        assert_eq!(
            f.1.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn default_identity_publishes_and_reconstructs_lost_state() {
    use std::{
        io::{Read, Write},
        time::{Duration, Instant},
    };

    use aster_agent::proto::aster::application::v1alpha1 as api;
    use buffa::Message;
    let f = Fixture::new();
    let keys = f.0.join("data/aster/keys");
    fs::create_dir_all(&keys).unwrap();
    fs::write(
        keys.join("api-token"),
        b"automatic-identity-test-token-00000",
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let state_root = f.0.join("data");
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ids = Vec::new();
        for phase in 0..8 {
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("RPC accept: {e}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                headers.push(byte[0]);
                assert!(headers.len() < 16384);
            }
            let headers = String::from_utf8(headers).unwrap().to_ascii_lowercase();
            assert!(
                headers.contains("authorization: bearer automatic-identity-test-token-00000\r\n")
            );
            let size: usize = headers
                .lines()
                .find_map(|s| s.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            assert!(size < 100_000);
            let mut body = vec![0; size];
            socket.read_exact(&mut body).unwrap();
            let reply = match phase {
                0 => {
                    ids.push(
                        api::BeginEventPublicationSessionRequest::decode_from_slice(&body)
                            .unwrap()
                            .client_id,
                    );
                    api::BeginEventPublicationSessionResponse {
                        session: 1,
                        snapshot_revision: 1,
                        ..Default::default()
                    }
                    .encode_to_vec()
                }
                1 => api::CompleteEventPublicationRecoveryResponse::default().encode_to_vec(),
                2 => {
                    let request =
                        api::PublishNumberedEventRequest::decode_from_slice(&body).unwrap();
                    ids.push(request.client_id);
                    assert_eq!(request.payload, b"persist-me");
                    assert_eq!(request.operation_sequence, 1);
                    api::PublishNumberedEventResponse {
                        result: api::CommittedPublicationResult {
                            operation_sequence: 1,
                            receipt: api::CommittedEventReceipt {
                                event_id: vec![1; 32],
                                transfer_id: vec![2; 32],
                                acceptance_marker: 1,
                                ..Default::default()
                            }
                            .into(),
                            content: api::CommittedContentStatus::Available.into(),
                            ..Default::default()
                        }
                        .into(),
                        inserted: true,
                        ..Default::default()
                    }
                    .encode_to_vec()
                }
                3 | 7 => {
                    let request =
                        api::GetEventClientStatusRequest::decode_from_slice(&body).unwrap();
                    assert_eq!(
                        request.observed_session,
                        Some(if phase == 3 { 1 } else { 2 })
                    );
                    ids.push(request.client_id);
                    api::GetEventClientStatusResponse::default().encode_to_vec()
                }
                4 => {
                    let request =
                        api::GetEventClientStatusRequest::decode_from_slice(&body).unwrap();
                    assert_eq!(request.observed_session, None);
                    let id = String::from_utf8(request.client_id.clone()).unwrap();
                    let directory = state_root.join("aster/asterctl").join(id).join(format!(
                        "127.0.0.1_{}",
                        listener.local_addr().unwrap().port()
                    ));
                    assert!(!directory.join("journal.redb").exists());
                    ids.push(request.client_id);
                    api::GetEventClientStatusResponse {
                        disposition: api::EventClientDisposition::Current.into(),
                        current_session: Some(1),
                        ..Default::default()
                    }
                    .encode_to_vec()
                }
                5 => {
                    let request =
                        api::BeginEventPublicationSessionRequest::decode_from_slice(&body).unwrap();
                    assert_eq!(request.expected_session, 1);
                    ids.push(request.client_id);
                    api::BeginEventPublicationSessionResponse {
                        session: 2,
                        snapshot_revision: 2,
                        allocated_through: 1,
                        outstanding: vec![api::CommittedPublicationResult {
                            operation_sequence: 1,
                            receipt: api::CommittedEventReceipt {
                                event_id: vec![1; 32],
                                transfer_id: vec![2; 32],
                                acceptance_marker: 1,
                                ..Default::default()
                            }
                            .into(),
                            content: api::CommittedContentStatus::Available.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec()
                }
                6 => api::CompleteEventPublicationRecoveryResponse::default().encode_to_vec(),
                _ => unreachable!(),
            };
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len()).unwrap();
            socket.write_all(&reply).unwrap();
        }
        ids
    });
    let run = |args: &[&str]| {
        f.command()
            .args(["--port", &port, "--timeout", "2"])
            .args(args)
            .output()
            .unwrap()
    };
    let published = run(&[
        "publish",
        "--topic",
        "example",
        "--scope",
        "test",
        "persist-me",
    ]);
    assert!(
        published.status.success(),
        "{}",
        String::from_utf8_lossy(&published.stderr)
    );
    assert!(
        run(&["publication-show", "--sequence", "1"])
            .status
            .success()
    );
    assert!(run(&["client-status"]).status.success());
    let id = fs::read_to_string(f.id_path()).unwrap();
    fs::remove_dir_all(f.0.join("data/aster/asterctl").join(id.trim())).unwrap();
    let reconstructed = run(&["publication-reconstruct"]);
    assert!(
        reconstructed.status.success(),
        "{}",
        String::from_utf8_lossy(&reconstructed.stderr)
    );
    assert_eq!(fs::read_to_string(f.id_path()).unwrap(), id);
    assert!(run(&["client-status"]).status.success());
    drop(
        PublicationJournal::open(
            f.journal(id.trim(), &format!("127.0.0.1_{port}")),
            id.trim().as_bytes(),
        )
        .unwrap(),
    );
    for observed in server.join().unwrap() {
        assert_eq!(observed, id.trim().as_bytes());
    }
}

#[test]
fn overrides_preserve_arbitrary_ids_without_touching_default_identity() {
    let f = Fixture::new();
    fs::create_dir_all(f.id_path().parent().unwrap()).unwrap();
    fs::write(f.id_path(), b"existing-invalid-id").unwrap();
    let explicit = f.0.join("explicit.redb");
    let id = "../arbitrary/ї";
    assert!(
        !f.ordinary()
            .args(["--client-id", id, "--journal"])
            .arg(&explicit)
            .output()
            .unwrap()
            .status
            .success()
    );
    drop(PublicationJournal::open(explicit, id.as_bytes()).unwrap());
    assert!(
        !f.ordinary()
            .args(["--client-id", id])
            .output()
            .unwrap()
            .status
            .success()
    );
    let encoded = format!(
        "id-{}",
        id.as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    drop(
        PublicationJournal::open(
            f.journal(
                &encoded,
                &format!("127.0.0.1_{}", f.1.local_addr().unwrap().port()),
            ),
            id.as_bytes(),
        )
        .unwrap(),
    );
    assert_eq!(fs::read(f.id_path()).unwrap(), b"existing-invalid-id");
}

#[test]
fn refuses_existing_empty_or_corrupt_identity_and_journal() {
    for bytes in [
        b"".as_slice(),
        b"not-a-uuid",
        b"00000000-0000-1000-8000-000000000000\n",
    ] {
        let f = Fixture::new();
        fs::create_dir_all(f.id_path().parent().unwrap()).unwrap();
        fs::write(f.id_path(), bytes).unwrap();
        assert!(!f.ordinary().output().unwrap().status.success());
        assert_eq!(fs::read(f.id_path()).unwrap(), bytes);
        assert!(!f.0.join("state").exists());
    }
    for bytes in [b"".as_slice(), b"not-a-journal"] {
        let f = Fixture::new();
        let id = "00000000-0000-4000-8000-000000000000";
        let path = f.journal(
            id,
            &format!("127.0.0.1_{}", f.1.local_addr().unwrap().port()),
        );
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        assert!(
            !f.command()
                .args([
                    "--token",
                    "automatic-identity-test-token-00000",
                    "--port",
                    &f.1.local_addr().unwrap().port().to_string(),
                    "publish",
                    "--client-id",
                    id,
                    "--topic",
                    "example",
                    "--scope",
                    "test",
                    "payload"
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert!(!f.id_path().exists());
    }
}

#[test]
fn recovery_does_not_initialize_missing_state() {
    let id = "00000000-0000-4000-8000-000000000000";
    for action in [
        "publication-recover",
        "publication-reconstruct",
        "publication-show",
        "publication-retry",
        "publication-abandon",
        "publication-ack",
    ] {
        for override_path in [false, true] {
            let f = Fixture::new();
            let explicit = f.0.join("missing-parent/missing.redb");
            let mut command = f.command();
            command.args([
                "--token",
                "automatic-identity-test-token-00000",
                "--port",
                &f.1.local_addr().unwrap().port().to_string(),
                "--timeout",
                "1",
                action,
                "--client-id",
                id,
            ]);
            if override_path {
                command.arg("--journal").arg(&explicit);
            }
            if !["publication-recover", "publication-reconstruct"].contains(&action) {
                command.args(["--sequence", "1"]);
            }
            assert!(!command.output().unwrap().status.success());
            assert!(!explicit.exists());
            assert!(!explicit.parent().unwrap().exists());
            let journal = f.journal(
                id,
                &format!("127.0.0.1_{}", f.1.local_addr().unwrap().port()),
            );
            assert!(!journal.exists());
            assert_eq!(
                journal.parent().unwrap().exists(),
                action == "publication-reconstruct" && !override_path
            );
            assert!(!f.id_path().exists());
        }
    }
}

#[cfg(unix)]
#[test]
fn automatic_state_root_can_be_a_directory_alias() {
    let f = Fixture::new();
    let real = f.0.join("real-state");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, f.0.join("data")).unwrap();
    assert!(!f.ordinary().output().unwrap().status.success());
    let id = fs::read_to_string(f.id_path()).unwrap();
    drop(
        PublicationJournal::open(
            real.join("aster/asterctl").join(id.trim()).join(format!(
                "127.0.0.1_{}/journal.redb",
                f.1.local_addr().unwrap().port()
            )),
            id.trim().as_bytes(),
        )
        .unwrap(),
    );
}

#[cfg(unix)]
#[test]
fn default_identity_allows_an_existing_traversal_only_ancestor() {
    use std::os::unix::fs::PermissionsExt;

    let f = Fixture::new();
    let ancestor = f.0.join("traverse-only");
    let data = ancestor.join("data");
    fs::create_dir_all(&data).unwrap();
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o111)).unwrap();
    if fs::File::open(&ancestor).is_ok() {
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("permission scenario unavailable: process can read execute-only directories");
        return;
    }
    // The SDK requires readable journal ancestors; this case exercises the
    // saved client ID under a traversal-only ancestor with an explicit journal.
    let journal = f.0.join("explicit.redb");
    let output = f
        .ordinary()
        .env("XDG_DATA_HOME", &data)
        .arg("--journal")
        .arg(&journal)
        .output();
    // Restore traversal permissions before assertions or fixture cleanup.
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700)).unwrap();
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1));
    let id = fs::read_to_string(data.join("aster/asterctl/client-id"))
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
    drop(PublicationJournal::open(journal, id.trim().as_bytes()).unwrap());
}

#[test]
fn home_fallback_keeps_the_same_uuid() {
    let f = Fixture::new();
    let mut command = f.ordinary();
    command
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME");
    assert!(!command.output().unwrap().status.success());
    let id = fs::read_to_string(f.0.join(".local/share/aster/asterctl/client-id")).unwrap();
    drop(
        PublicationJournal::open(
            f.0.join(".local/share/aster/asterctl")
                .join(id.trim())
                .join(format!(
                    "127.0.0.1_{}/journal.redb",
                    f.1.local_addr().unwrap().port()
                )),
            id.trim().as_bytes(),
        )
        .unwrap(),
    );
}

#[test]
fn simultaneous_initialization_uses_one_identity_without_replacing_journal() {
    let f = Fixture::new();
    let mut children = (0..4)
        .map(|_| f.ordinary().spawn().unwrap())
        .collect::<Vec<_>>();
    let successes = children
        .iter_mut()
        .filter_map(|child| child.wait().unwrap().success().then_some(()))
        .count();
    assert_eq!(successes, 0);
    let id = fs::read_to_string(f.id_path()).unwrap();
    drop(
        PublicationJournal::open(
            f.journal(
                id.trim(),
                &format!("127.0.0.1_{}", f.1.local_addr().unwrap().port()),
            ),
            id.trim().as_bytes(),
        )
        .unwrap(),
    );
}

#[cfg(unix)]
#[test]
fn lock_wait_reports_progress_then_continues_or_cancels() {
    use std::{
        io::{BufRead, BufReader},
        os::unix::{fs::OpenOptionsExt, process::ExitStatusExt},
        process::Stdio,
        sync::mpsc,
        time::{Duration, Instant},
    };

    for identity_lock in [false, true] {
        for cancel in [false, true] {
            let f = Fixture::new();
            let id = "00000000-0000-4000-8000-000000000000";
            let journal = f.journal(
                id,
                &format!("127.0.0.1_{}", f.1.local_addr().unwrap().port()),
            );
            let lock_path = if identity_lock {
                fs::create_dir_all(f.id_path().parent().unwrap()).unwrap();
                fs::write(f.id_path(), format!("{id}\n")).unwrap();
                f.id_path().with_file_name("client-id.lock")
            } else {
                fs::create_dir_all(journal.parent().unwrap()).unwrap();
                journal.with_file_name("journal.lock")
            };
            let lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&lock_path)
                .unwrap();
            lock.lock().unwrap();
            let mut command = f.ordinary();
            if !identity_lock {
                command.args(["--client-id", id]);
            }
            let mut child = command
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let stderr = child.stderr.take().unwrap();
            let (sender, receiver) = mpsc::channel();
            let reader = std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines() {
                    if sender.send(line.unwrap()).is_err() {
                        break;
                    }
                }
            });
            // Observe progress without fixing the diagnostic's wording.
            let first = receiver.recv_timeout(Duration::from_secs(4));
            let second = receiver.recv_timeout(Duration::from_secs(3));
            let waiting = child.try_wait().unwrap().is_none() && !journal.exists();
            if cancel {
                assert!(
                    Command::new("kill")
                        .args(["-INT", "--", &child.id().to_string()])
                        .status()
                        .unwrap()
                        .success()
                );
            } else {
                drop(lock);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    reader.join().unwrap();
                    panic!("lock waiter did not finish");
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            reader.join().unwrap();
            assert!(first.is_ok_and(|line| !line.is_empty()));
            assert!(second.is_ok_and(|line| !line.is_empty()));
            assert!(waiting);
            assert!(lock_path.exists());
            if cancel {
                assert_eq!(status.signal(), Some(libc::SIGINT));
                assert!(!journal.exists());
            } else {
                // The fixture times out at RPC only after opening the journal.
                assert_eq!(status.code(), Some(1));
                drop(PublicationJournal::open(&journal, id.as_bytes()).unwrap());
            }
        }
    }
}

#[test]
fn rejected_payload_does_not_create_defaults() {
    let f = Fixture::new();
    let output = f
        .command()
        .args([
            "--token",
            "automatic-identity-test-token-00000",
            "publish",
            "--topic",
            "example",
            "--scope",
            "test",
            &"x".repeat(65537),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!f.0.join("data").exists());
    assert!(!f.0.join("state").exists());
}

#[test]
fn ordinary_publication_initializes_defaults_before_connecting() {
    let f = Fixture::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    // A listening socket without a service bounds failure to the RPC timeout.
    let output = f
        .command()
        .args([
            "--token",
            "automatic-identity-test-token-00000",
            "--port",
            &port,
            "--timeout",
            "1",
            "publish",
            "--topic",
            "example",
            "--scope",
            "test",
            "payload",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let id = fs::read_to_string(f.id_path()).unwrap();
    drop(
        PublicationJournal::open(
            f.journal(id.trim(), &format!("127.0.0.1_{port}")),
            id.trim().as_bytes(),
        )
        .unwrap(),
    );
}

#[test]
fn initializes_persistent_uuid_and_endpoint_scoped_journal() {
    let f = Fixture::new();
    assert!(!f.ordinary().status().unwrap().success());
    let text = fs::read_to_string(f.id_path()).unwrap();
    let id = text.trim_end_matches('\n');
    assert_eq!(id.len(), 36);
    assert_eq!(&id[14..15], "4");
    assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    for (i, c) in id.bytes().enumerate() {
        assert!(if [8, 13, 18, 23].contains(&i) {
            c == b'-'
        } else {
            c.is_ascii_hexdigit()
        });
    }
    drop(
        PublicationJournal::open(
            f.journal(
                id,
                &format!("127.0.0.1_{}", f.1.local_addr().unwrap().port()),
            ),
            id.as_bytes(),
        )
        .unwrap(),
    );
    assert!(
        !f.ordinary()
            .args(["--host", "127.0.0.2"])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read_to_string(f.id_path()).unwrap(), text);
    drop(
        PublicationJournal::open(
            f.journal(
                id,
                &format!("127.0.0.2_{}", f.1.local_addr().unwrap().port()),
            ),
            id.as_bytes(),
        )
        .unwrap(),
    );
}
