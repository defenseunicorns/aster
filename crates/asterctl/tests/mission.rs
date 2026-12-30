use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
    time::{Duration, Instant},
};

use aster_agent::proto::aster::application::v1alpha1 as api;
use buffa::Message;

#[test]
fn mission_list_projects_authenticated_status() {
    for loaded in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                if let Ok((stream, _)) = listener.accept() {
                    break stream;
                }
                assert!(Instant::now() < deadline, "CLI did not call API");
                std::thread::sleep(Duration::from_millis(10));
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
                assert!(request.len() < 8192);
            }
            let header = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(header.starts_with(
                "post /aster.application.v1alpha1.asterapplicationservice/getstatus "
            ));
            assert!(
                header
                    .lines()
                    .any(|line| line == "authorization: bearer 0123456789abcdef0123456789abcdef")
            );
            let response = api::GetStatusResponse {
                identity: if loaded { vec![1; 32] } else { vec![] },
                mission_authority: if loaded { vec![2; 32] } else { vec![] },
                ..Default::default()
            }
            .encode_to_vec();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).unwrap();
            stream.write_all(&response).unwrap();
        });
        let output = Command::new(env!("CARGO_BIN_EXE_asterctl"))
            .args([
                "--token",
                "0123456789abcdef0123456789abcdef",
                "--port",
                &port.to_string(),
                "--json",
                "mission",
                "list",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rows: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), usize::from(loaded));
        if loaded {
            assert_eq!(
                rows[0]["mission_authority"],
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
            );
        }
        server.join().unwrap();
    }
}
