//! Process-local application agent for a running Aster node.
//!
//! The crate contains focused process facilities for bounded serving,
//! credentials, health, lifecycle, and supervision. The selected customer MVP
//! statically composes crate-private Event and Blob application modules over
//! the running node's selected handles; it does not provide runtime module
//! selection, a plugin ABI, another durable authority, or a second service
//! executable.

#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

#[cfg_attr(not(any(test, feature = "server")), allow(dead_code))]
mod blob_progress;
#[cfg(any(test, feature = "server"))]
mod blob_service;
pub mod config;
pub mod credentials;
pub mod error;
#[cfg(any(test, feature = "server"))]
mod event_service;
pub mod health;
pub mod lifecycle;
#[cfg(feature = "server")]
pub mod runtime;
#[cfg(feature = "client")]
pub mod sdk;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
mod wire_error;

pub use credentials::ClientToken;
pub use error::{PublicOperation, connect_application_error, public_error};

#[cfg(feature = "server")]
use aster_node::application::{SelectedBlobHandle, SelectedEventHandle};

/// Generated, repository-owned application protocol.
///
/// See the crate-level examples for authenticated Aster usage. The generator's
/// ignored snippets contain placeholders, including a response `name` field
/// that does not exist in `GetStatusResponse`.
pub mod proto {
    connectrpc::include_generated!();
}

use proto::aster::application::v1alpha1 as api;

/// Maximum accepted request body and decoded protobuf message size.
pub const MAX_AGENT_MESSAGE_BYTES: usize = 1024 * 1024;
/// Maximum protobuf element-memory budget for one decode.
pub const MAX_AGENT_ELEMENT_MEMORY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum encoded protobuf response before protocol-specific framing.
pub const MAX_AGENT_RESPONSE_PROTO_BYTES: u32 = 2 * 1024 * 1024;
/// Stable maximum payload carried by one Blob RPC frame or read response.
pub const BLOB_RPC_FRAME_BYTES: usize = 512 * 1024;
/// Minimum accepted delay following any delivered or caught-up streaming poll.
pub const MIN_STREAM_BACKOFF_MS: u32 = 100;
/// Maximum accepted delay following any delivered or caught-up streaming poll.
pub const MAX_STREAM_BACKOFF_MS: u32 = 60_000;

/// Development/migration compatibility entry point that delegates to the same
/// bounded server and crate-private Event module as the customer runtime.
#[cfg(feature = "server")]
pub struct BoundAgent {
    server: server::BoundAgent,
    controls: Option<aster_node::control_admin::SelectedControlHandle>,
}

#[cfg(feature = "server")]
impl BoundAgent {
    /// Binds a plaintext listener. Non-loopback addresses fail closed.
    pub async fn bind(
        address: std::net::SocketAddr,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if !address.ip().is_loopback() {
            return Err("the plaintext Aster agent may bind only to a loopback address".into());
        }
        Ok(Self {
            server: server::BoundAgent::bind(address).await?,
            controls: None,
        })
    }

    /// Enables mission control operations for this running node generation.
    pub fn with_controls(
        mut self,
        controls: aster_node::control_admin::SelectedControlHandle,
    ) -> Self {
        self.controls = Some(controls);
        self
    }

    /// Returns the exact address selected by the operating system.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.server.local_addr().map_err(std::io::Error::other)
    }

    /// Serves until shutdown, closing active streams before transport drain.
    pub async fn serve(
        self,
        events: SelectedEventHandle,
        token: ClientToken,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let service = event_service::application_service(
            events,
            aster_node::EventEmissionPolicy::Normal,
            None,
            shutdown.clone(),
            self.controls.clone(),
        );
        self.serve_service(service, token, shutdown).await
    }

    /// Serves the Event and Blob routes from one running node authority.
    pub fn serve_with_blobs(
        self,
        events: SelectedEventHandle,
        blobs: SelectedBlobHandle,
        state_root: std::path::PathBuf,
        token: ClientToken,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<
        impl std::future::Future<Output = Result<(), Box<dyn std::error::Error + Send + Sync>>> + Send,
        std::io::Error,
    > {
        Ok(async move {
            let progress = blob_progress::spawn_progress(
                events.clone(),
                blobs.clone(),
                config::BlobProgressConfig::default(),
            );
            let service = event_service::application_service_with_blobs_and_progress(
                events,
                blobs,
                state_root,
                aster_node::EventEmissionPolicy::Normal,
                None,
                shutdown.clone(),
                Some(progress.handle()),
                self.controls.clone(),
            )?;
            let result = self.serve_service(service, token, shutdown).await;
            progress.shutdown().await;
            result
        })
    }

    async fn serve_service(
        self,
        service: connectrpc::ConnectRpcService<connectrpc::Router>,
        token: ClientToken,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let status = lifecycle::ServiceStatus::starting();
        status.transition(lifecycle::LifecycleState::Ready)?;
        let reloadable = credentials::ReloadableClientToken::new(token);
        let (stop_send, stop_receive) = tokio::sync::watch::channel(server::ServerStop::Run);
        let stop_status = status.clone();
        let stop_task = tokio::spawn(async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
            let _ = stop_status.transition(lifecycle::LifecycleState::Draining);
            let _ = stop_send.send(server::ServerStop::Drain);
        });
        let result = self
            .server
            .serve(
                service,
                reloadable,
                status,
                config::AgentLimits::default(),
                stop_receive,
            )
            .await;
        stop_task.abort();
        result.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::Message as _;

    #[test]
    fn plaintext_listener_rejects_non_loopback_before_binding() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let error = runtime
            .block_on(BoundAgent::bind("0.0.0.0:0".parse().expect("address")))
            .err()
            .expect("non-loopback must fail");
        assert!(error.to_string().contains("loopback"));
    }

    #[test]
    fn client_token_is_exact_and_url_safe() {
        let token = ClientToken::from_bytes(b"0123456789abcdef-._~ABCDEFGHIJKL".to_vec())
            .expect("valid token");
        assert!(token.authorizes(Some(b"Bearer 0123456789abcdef-._~ABCDEFGHIJKL")));
        assert!(!token.authorizes(Some(b"Bearer 0123456789abcdef-._~ABCDEFGHIJKM")));
        assert!(!token.authorizes(Some(b"0123456789abcdef-._~ABCDEFGHIJKL")));
        assert!(ClientToken::from_bytes(vec![b'a'; 31]).is_err());
        assert!(ClientToken::from_bytes(vec![b'a'; 257]).is_err());
        assert!(ClientToken::from_bytes(vec![b' '; 32]).is_err());
    }

    #[test]
    fn numbered_recovery_size_calculation_matches_final_protobuf_wire_shape() {
        use aster_redb_store::{
            CommittedEventContent, CommittedEventReceipt, CustodyRetirementReason,
            EventOperationSequence, EventPublicationSession, EventRecoverySnapshot,
            EventSemanticId, EventTransferId, NumberedEventResult, recovery_snapshot_proto_len,
        };

        let store_result = NumberedEventResult {
            sequence: EventOperationSequence::new(u64::MAX).expect("sequence"),
            receipt: CommittedEventReceipt {
                transfer_id: EventTransferId::new([0xff; 32]),
                semantic_id: EventSemanticId::new([0xfe; 32]),
                acceptance_marker: u64::MAX,
            },
            content: CommittedEventContent::Retired(CustodyRetirementReason::Expired),
        };
        let snapshot = EventRecoverySnapshot {
            session: EventPublicationSession::new(u64::MAX).expect("session"),
            allocated_through: u64::MAX,
            snapshot_revision: u64::MAX,
            outstanding: vec![store_result; 4_096],
        };
        let wire_result = api::CommittedPublicationResult {
            operation_sequence: u64::MAX,
            receipt: buffa::MessageField::some(api::CommittedEventReceipt {
                transfer_id: vec![0xff; 32],
                event_id: vec![0xfe; 32],
                acceptance_marker: u64::MAX,
                ..Default::default()
            }),
            content: api::CommittedContentStatus::Retired.into(),
            retirement_reason: Some(api::RetirementReason::Expired.into()),
            ..Default::default()
        };
        let response = api::BeginEventPublicationSessionResponse {
            session: u64::MAX,
            allocated_through: u64::MAX,
            snapshot_revision: u64::MAX,
            outstanding: vec![wire_result; 4_096],
            ..Default::default()
        };
        assert_eq!(
            recovery_snapshot_proto_len(&snapshot),
            response.encoded_len() as usize
        );
        assert!(response.encoded_len() <= MAX_AGENT_RESPONSE_PROTO_BYTES);
    }

    #[cfg(unix)]
    #[test]
    fn client_token_file_must_be_owner_only_and_not_a_symlink() {
        use std::os::unix::{fs::PermissionsExt as _, fs::symlink};

        let root = std::env::temp_dir().join(format!(
            "aster-agent-token-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir(&root).expect("create token test root");
        let path = root.join("token");
        std::fs::write(&path, b"0123456789abcdef0123456789abcdef\n").expect("write token fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
            .expect("set broad fixture mode");
        assert!(ClientToken::load(&path).is_err());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("set owner-only fixture mode");
        assert!(ClientToken::load(&path).is_ok());
        let link = root.join("token-link");
        symlink(&path, &link).expect("create token symlink");
        assert!(ClientToken::load(&link).is_err());

        std::fs::remove_dir_all(root).expect("remove token test root");
    }
}
