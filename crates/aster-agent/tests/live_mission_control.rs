#![cfg(all(feature = "server", feature = "client"))]

use aster_agent::{BoundAgent, ClientToken};
use aster_mesh::{ProvisioningAccess, ReferenceProvisioner, Scope, Topic};
use aster_node::{
    MutableSourceInterests, NodeApplication, NodeConfig, mission::UnprotectedReferenceMission,
    start_node,
};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};

const TOKEN: &str = "live-mission-control-test-token-0001";

struct State(PathBuf);
impl State {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "aster-live-control-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn call(
    address: std::net::SocketAddr,
    method: &str,
    body: Value,
    authorized: bool,
) -> (http::StatusCode, Value) {
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    let task = tokio::spawn(connection);
    let mut request = http::Request::post(format!(
        "/aster.application.v1alpha1.AsterApplicationService/{method}"
    ))
    .header("Host", address.to_string())
    .header("Content-Type", "application/json")
    .header("Connect-Protocol-Version", "1");
    if authorized {
        request = request.header("Authorization", format!("Bearer {TOKEN}"));
    }
    let response = sender
        .send_request(
            request
                .body(Full::new(Bytes::from(body.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    task.abort();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_revocation_auth_retry_and_restart() {
    control_case(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_rekey_auth_retry_and_restart() {
    control_case(true).await;
}

async fn control_case(rekey: bool) {
    let state = State::new();
    let access = ProvisioningAccess::member(
        Scope::new("mission/team").unwrap(),
        vec![1],
        vec![Topic::new("reports").unwrap()],
    )
    .unwrap();
    let mut issuer = ReferenceProvisioner::from_seed([0x39; 32]).unwrap();
    let authority = issuer
        .issue_control_authority(std::slice::from_ref(&access))
        .unwrap()
        .to_bytes()
        .unwrap();
    let ordinary = issuer.issue_node(&[access]).unwrap().to_bytes().unwrap();
    let victim = UnprotectedReferenceMission::from_bytes(ordinary.clone())
        .unwrap()
        .identity();
    let relay = issuer
        .issue_node(&[
            ProvisioningAccess::relay(Scope::new("mission/team").unwrap(), vec![1]).unwrap(),
        ])
        .unwrap();
    let relay = UnprotectedReferenceMission::from_bytes(relay.to_bytes().unwrap())
        .unwrap()
        .identity();
    let reader = issuer
        .issue_node(&[ProvisioningAccess::content_only(
            Scope::new("mission/team").unwrap(),
            vec![1],
            vec![Topic::new("reports").unwrap()],
        )
        .unwrap()])
        .unwrap();
    let reader = UnprotectedReferenceMission::from_bytes(reader.to_bytes().unwrap())
        .unwrap()
        .identity();
    // JSON bytes use Base64. This fixture's subject is encoded through a local helper.
    let subject = base64(&victim);
    let authority_id = UnprotectedReferenceMission::from_bytes(authority.clone())
        .unwrap()
        .identity();
    let request = if rekey {
        json!({"signedPublicRegistry": base64(&issuer.export_rekey_registry().unwrap()),
            "minimumRegistryGeneration": "1", "scope": "mission/team", "epoch": "2",
            "recipients": [{"node": base64(&authority_id), "routeAccess": true, "readableTopics": ["reports"]},
                {"node": base64(&relay), "routeAccess": true},
                {"node": base64(&reader), "routeAccess": false, "readableTopics": ["reports"]}]})
    } else {
        json!({"subject": subject, "generation": "1"})
    };
    let method = if rekey {
        "PublishScopeRekey"
    } else {
        "PublishRevocation"
    };
    let mut first_id = Value::Null;
    for (index, bundle) in [authority.clone(), authority, ordinary]
        .into_iter()
        .enumerate()
    {
        let node = start_node(NodeConfig {
            state: state
                .0
                .join(if index == 2 { "ordinary" } else { "authority" }),
            bind: "127.0.0.1:0".parse().unwrap(),
            mission: UnprotectedReferenceMission::from_bytes(bundle).unwrap(),
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_secs(60),
            run_for: None,
            application: NodeApplication::Relay,
        })
        .await
        .unwrap();
        let agent = BoundAgent::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = agent.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(agent.with_controls(node.selected_controls()).serve(
            node.selected_events(),
            ClientToken::from_bytes(TOKEN.as_bytes().to_vec()).unwrap(),
            stopped,
        ));
        let denied = call(address, method, request.clone(), false).await;
        assert_eq!(denied.0, http::StatusCode::UNAUTHORIZED);
        if index == 0 {
            let mut malformed = request.clone();
            malformed[if rekey { "epoch" } else { "generation" }] = json!("0");
            assert_eq!(
                call(address, method, malformed, true).await.0,
                http::StatusCode::BAD_REQUEST
            );
            if rekey {
                let mut stale_registry = request.clone();
                stale_registry["minimumRegistryGeneration"] = json!("18446744073709551615");
                assert!(
                    !call(address, method, stale_registry, true)
                        .await
                        .0
                        .is_success()
                );
                let mut duplicate = request.clone();
                duplicate["recipients"]
                    .as_array_mut()
                    .unwrap()
                    .push(request["recipients"][0].clone());
                assert_eq!(
                    call(address, method, duplicate, true).await.0,
                    http::StatusCode::BAD_REQUEST
                );
            }
        }
        let result = call(address, method, request.clone(), true).await;
        if index == 2 {
            assert_eq!(result.0, http::StatusCode::FORBIDDEN);
        } else {
            assert_eq!(result.0, http::StatusCode::OK, "{result:?}");
            assert_eq!(result.1["emitted"].as_bool().unwrap_or(false), index == 0);
            if index == 0 {
                first_id = result.1["transferId"].clone();
                assert!(first_id.is_string());
            }
            assert_eq!(result.1["transferId"], first_id);
            if rekey {
                use aster_node::application::{
                    EventClientId, EventOperationSequence, EventPublishOptions,
                    NumberedEventPublishRequest,
                };
                let events = node.selected_events();
                let client_id =
                    EventClientId::new(format!("rekey-refresh-{index}").into_bytes()).unwrap();
                let snapshot = events
                    .begin_publication_session(client_id.clone(), 0, vec![0x19; 32])
                    .await
                    .unwrap();
                events
                    .complete_publication_recovery(
                        client_id.clone(),
                        snapshot.session,
                        snapshot.snapshot_revision,
                    )
                    .await
                    .unwrap();
                let _published = events
                    .publish_numbered(
                        NumberedEventPublishRequest {
                            client_id,
                            session: snapshot.session,
                            sequence: EventOperationSequence::new(1).unwrap(),
                            predecessor: None,
                            topic: Topic::new("reports").unwrap(),
                            scope: Scope::new("mission/team").unwrap(),
                            priority: aster_node::application::Priority::Immediate,
                            logical_key: b"live-control".to_vec(),
                            payload: b"after-rekey".to_vec(),
                            tombstone: false,
                        },
                        EventPublishOptions::default(),
                    )
                    .await
                    .unwrap();
            }
            let retry = call(address, method, request.clone(), true).await;
            assert_eq!(retry.0, http::StatusCode::OK);
            assert_eq!(retry.1["transferId"], first_id);
            assert!(!retry.1["emitted"].as_bool().unwrap_or(false));
        }
        let report = node.shutdown().await.unwrap();
        let closed = call(address, method, request.clone(), true).await;
        assert_eq!(closed.0, http::StatusCode::SERVICE_UNAVAILABLE);
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(report.controls, if index == 2 { 0 } else { 1 });
    }
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            result.push(if i > chunk.len() {
                '='
            } else {
                ALPHABET[((value >> shift) & 63) as usize] as char
            });
        }
    }
    result
}
