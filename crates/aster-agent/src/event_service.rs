use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use aster_node::EventEmissionPolicy;
use aster_node::application::{
    AuthenticatedPeerStatus, BlobCapacityStatus, CommittedEventContent,
    ContactSyncStatus as NodeContactSyncStatus, EventAcknowledgement, EventClientContext,
    EventClientDisposition, EventClientId, EventDelivery as NodeEventDelivery,
    EventGap as NodeEventGap, EventGapQuery, EventId, EventItem, EventOperationAbandonment,
    EventOperationAuditState, EventOperationCapacityWarning, EventOperationLedgerMode,
    EventOperationSequence, EventPollRequest, EventPublicationSession, EventPublishOptions,
    EventQuery, EventResultAcknowledgement, EventSubscriptionId, EventSubscriptionRequest,
    EventSyncStatus as NodeEventSyncStatus, EventUnsubscribe, NumberedEventPublishRequest,
    NumberedEventResult, PeerAuthorization as NodePeerAuthorization, Priority as NodePriority,
    Scope, SelectedBlobHandle, SelectedEventHandle, SelectedEventStatus, Topic,
};
use aster_redb_store::{CustodyRetirementReason, MAX_EVENT_PENDING_DELIVERIES};
use connectrpc::{
    ConnectError, ErrorCode, RequestContext, Response, ServiceRequest, ServiceResult, ServiceStream,
};
use futures::StreamExt as _;

use crate::{
    MAX_AGENT_RESPONSE_PROTO_BYTES, MAX_STREAM_BACKOFF_MS, MIN_STREAM_BACKOFF_MS, api,
    blob_progress::BlobProgressHandle,
    blob_service::BlobConnectService,
    credentials::CredentialGeneration,
    error::{
        PublicOperation, connect_application_error, public_application_error_detail, public_error,
        public_error_detail,
    },
};

use api::AsterApplicationServiceExt as _;

const APPLICATION_SERVICE_NAME: &str = api::ASTER_APPLICATION_SERVICE_SERVICE_NAME;
const PROFILE_EVENT_OPERATION_WARNING: u64 = 512;
const PROFILE_EVENT_OPERATION_BOUNDARY: u64 = 1_024;
const PROFILE_EVENT_PENDING_DELIVERY_BOUNDARY: u64 = 256;
const PUBLISH_EVENTS_WINDOW: usize = 8;

/// High-level ConnectRPC service backed by the running node's sole authority.
#[derive(Clone)]
pub(crate) struct AsterConnectService {
    events: SelectedEventHandle,
    blobs: Option<BlobConnectService>,
    controls: Option<aster_node::control_admin::SelectedControlHandle>,
    configured_emission_policy: EventEmissionPolicy,
    credential_generation: Option<CredentialGeneration>,
    shutdown: tokio::sync::watch::Receiver<bool>,
}

impl AsterConnectService {
    /// Creates a service over one live Event handle.
    pub(crate) fn new(
        events: SelectedEventHandle,
        configured_emission_policy: EventEmissionPolicy,
        credential_generation: Option<CredentialGeneration>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Self {
        Self {
            events,
            blobs: None,
            controls: None,
            configured_emission_policy,
            credential_generation,
            shutdown,
        }
    }

    fn with_controls(
        mut self,
        controls: Option<aster_node::control_admin::SelectedControlHandle>,
    ) -> Self {
        self.controls = controls;
        self
    }

    /// Adds the running node's live Blob authority and validated state root.
    pub(crate) fn with_blobs(
        mut self,
        blobs: SelectedBlobHandle,
        state_root: &Path,
        progress: Option<BlobProgressHandle>,
    ) -> std::io::Result<Self> {
        self.blobs = Some(BlobConnectService::new(blobs, state_root)?.with_progress(progress));
        Ok(self)
    }

    /// Builds the protocol router without exposing node internals.
    pub(crate) fn router(self) -> connectrpc::Router {
        Arc::new(self).register(connectrpc::Router::new())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn application_service_with_blobs_and_progress(
    events: SelectedEventHandle,
    blobs: SelectedBlobHandle,
    state_root: PathBuf,
    configured_emission_policy: EventEmissionPolicy,
    credential_generation: Option<CredentialGeneration>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    progress: Option<BlobProgressHandle>,
    controls: Option<aster_node::control_admin::SelectedControlHandle>,
) -> std::io::Result<connectrpc::ConnectRpcService<connectrpc::Router>> {
    Ok(configured_service(
        AsterConnectService::new(
            events,
            configured_emission_policy,
            credential_generation,
            shutdown,
        )
        .with_controls(controls)
        .with_blobs(blobs, &state_root, progress)?
        .router(),
    ))
}

pub(crate) fn application_service(
    events: SelectedEventHandle,
    configured_emission_policy: EventEmissionPolicy,
    credential_generation: Option<CredentialGeneration>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    controls: Option<aster_node::control_admin::SelectedControlHandle>,
) -> connectrpc::ConnectRpcService<connectrpc::Router> {
    configured_service(
        AsterConnectService::new(
            events,
            configured_emission_policy,
            credential_generation,
            shutdown,
        )
        .with_controls(controls)
        .router(),
    )
}

pub(crate) fn configured_service(
    router: connectrpc::Router,
) -> connectrpc::ConnectRpcService<connectrpc::Router> {
    let limits = connectrpc::Limits::default()
        .with_max_request_body_size(crate::MAX_AGENT_MESSAGE_BYTES)
        .with_max_message_size(crate::MAX_AGENT_MESSAGE_BYTES)
        .with_element_memory_limit(crate::MAX_AGENT_ELEMENT_MEMORY_BYTES);
    // Large resumable streams must be able to outlive the ordinary RPC
    // default. Admission and in-flight quotas remain bounded, and callers must
    // explicitly request the longer whole-attempt window.
    let deadline = connectrpc::DeadlinePolicy::new()
        .with_min(Duration::from_millis(10))
        .with_max(Duration::from_secs(15 * 60))
        .with_default_timeout(Duration::from_secs(10))
        .with_enforce_on_streams(true);
    connectrpc::ConnectRpcService::new(router)
        .with_limits(limits)
        .with_deadline_policy(deadline)
}

fn rejection_handler<Req, Res>() -> impl connectrpc::BidiStreamingHandler<Req, Res, Item = Res>
where
    Req: buffa::Message + connectrpc::codec::JsonDeserialize + Send + 'static,
    Res: buffa::Message + connectrpc::codec::JsonSerialize + Send + 'static,
{
    connectrpc::bidi_streaming_handler_fn(|_ctx, _requests: connectrpc::ServiceStream<Req>| async {
        Err::<connectrpc::Response<connectrpc::ServiceStream<Res>>, _>(ConnectError::internal(
            "request rejected",
        ))
    })
}

/// Builds shape-compatible rejection routes. Every route is deliberately
/// registered as bidirectional streaming so gRPC and gRPC-Web can reach the
/// first interceptor with an empty replacement body; that interceptor always
/// rejects before this fallback handler can run.
pub(crate) fn rejection_router() -> connectrpc::Router {
    connectrpc::Router::new()
        .route_bidi_stream(APPLICATION_SERVICE_NAME, "PublishScopeRekey", rejection_handler::<api::PublishScopeRekeyRequest, api::PublishScopeRekeyResponse>())
        .route_bidi_stream(APPLICATION_SERVICE_NAME, "PublishRevocation", rejection_handler::<api::PublishRevocationRequest, api::PublishRevocationResponse>())
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "GetStatus",
            rejection_handler::<api::GetStatusRequest, api::GetStatusResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "InspectBlobPublication",
            rejection_handler::<
                api::InspectBlobPublicationRequest,
                api::InspectBlobPublicationResponse,
            >(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "BeginEventPublicationSession",
            rejection_handler::<
                api::BeginEventPublicationSessionRequest,
                api::BeginEventPublicationSessionResponse,
            >(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "CompleteEventPublicationRecovery",
            rejection_handler::<
                api::CompleteEventPublicationRecoveryRequest,
                api::CompleteEventPublicationRecoveryResponse,
            >(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "PublishNumberedEvents",
            rejection_handler::<api::PublishNumberedEventsRequest, api::PublishNumberedEventsResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "PublishNumberedEvent",
            rejection_handler::<api::PublishNumberedEventRequest, api::PublishNumberedEventResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "AbandonEventPublication",
            rejection_handler::<
                api::AbandonEventPublicationRequest,
                api::AbandonEventPublicationResponse,
            >(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "AcknowledgeEventPublicationResult",
            rejection_handler::<
                api::AcknowledgeEventPublicationResultRequest,
                api::AcknowledgeEventPublicationResultResponse,
            >(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "QueryEvents",
            rejection_handler::<api::QueryEventsRequest, api::QueryEventsResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "CreateEventSubscription",
            rejection_handler::<
                api::CreateEventSubscriptionRequest,
                api::CreateEventSubscriptionResponse,
            >(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "GetEventClientStatus",
            rejection_handler::<api::GetEventClientStatusRequest, api::GetEventClientStatusResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "ListEventSubscriptions",
            rejection_handler::<api::ListEventSubscriptionsRequest, api::ListEventSubscriptionsResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "PollEvents",
            rejection_handler::<api::PollEventsRequest, api::PollEventsResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "StreamEvents",
            rejection_handler::<api::StreamEventsRequest, api::StreamEventsResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "AcknowledgeEvent",
            rejection_handler::<api::AcknowledgeEventRequest, api::AcknowledgeEventResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "DeleteEventSubscription",
            rejection_handler::<
                api::DeleteEventSubscriptionRequest,
                api::DeleteEventSubscriptionResponse,
            >(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "QueryEventGaps",
            rejection_handler::<api::QueryEventGapsRequest, api::QueryEventGapsResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "PublishBlob",
            rejection_handler::<api::PublishBlobRequest, api::PublishBlobResponse>(),
        )
        .route_bidi_stream(
            APPLICATION_SERVICE_NAME,
            "ReadBlob",
            rejection_handler::<api::ReadBlobRequest, api::ReadBlobResponse>(),
        )
}

#[allow(refining_impl_trait)]
impl api::AsterApplicationService for AsterConnectService {
    async fn publish_revocation(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::PublishRevocationRequest>,
    ) -> ServiceResult<api::PublishRevocationResponse> {
        use aster_node::control_admin::RevocationRequest;
        let operation = PublicOperation::PublishRevocation;
        let invalid = || {
            public_error(
                ErrorCode::InvalidArgument,
                api::PublicErrorReason::MalformedInput,
                operation,
                false,
                None,
            )
        };
        let subject = request.subject.try_into().map_err(|_| invalid())?;
        let generation = std::num::NonZeroU64::new(request.generation).ok_or_else(invalid)?;
        let controls = self.controls.as_ref().ok_or_else(|| {
            public_error(
                ErrorCode::Unavailable,
                api::PublicErrorReason::StateUnavailable,
                operation,
                true,
                None,
            )
        })?;
        let receipt = controls
            .publish_revocation(RevocationRequest::new(subject, generation))
            .await
            .map_err(|error| crate::error::connect_control_admin_error(error, operation))?;
        bounded_response(
            api::PublishRevocationResponse {
                transfer_id: receipt.transfer_id.as_bytes().to_vec(),
                sequence: receipt.sequence,
                emitted: receipt.emitted,
                activated: receipt.activated as u64,
                ..Default::default()
            },
            operation,
        )
    }

    async fn publish_scope_rekey(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::PublishScopeRekeyRequest>,
    ) -> ServiceResult<api::PublishScopeRekeyResponse> {
        use aster_mesh::ScopeRekeyRecipient;
        use aster_node::control_admin::{RegistryGenerationWitness, ScopeRekeyRequest};
        let operation = PublicOperation::PublishScopeRekey;
        let invalid = || {
            public_error(
                ErrorCode::InvalidArgument,
                api::PublicErrorReason::MalformedInput,
                operation,
                false,
                None,
            )
        };
        let request = request.to_owned_message();
        let scope = Scope::new(request.scope).map_err(|_| invalid())?;
        let epoch = std::num::NonZeroU64::new(request.epoch).ok_or_else(invalid)?;
        let witness = RegistryGenerationWitness::try_from(request.minimum_registry_generation)
            .map_err(|_| invalid())?;
        let recipients = request
            .recipients
            .into_iter()
            .map(|recipient| {
                let node = recipient
                    .node
                    .as_slice()
                    .try_into()
                    .map_err(|_| invalid())?;
                let topics = recipient
                    .readable_topics
                    .into_iter()
                    .map(Topic::new)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| invalid())?;
                if recipient.route_access && topics.is_empty() {
                    Ok(ScopeRekeyRecipient::route_only(node))
                } else if recipient.route_access {
                    ScopeRekeyRecipient::member(node, topics).map_err(|_| invalid())
                } else {
                    ScopeRekeyRecipient::content_only(node, topics).map_err(|_| invalid())
                }
            })
            .collect::<Result<Vec<_>, ConnectError>>()?;
        let request = ScopeRekeyRequest::new(
            request.signed_public_registry,
            witness,
            scope,
            epoch,
            recipients,
        )
        .map_err(|error| crate::error::connect_control_admin_error(error, operation))?;
        let controls = self.controls.as_ref().ok_or_else(|| {
            public_error(
                ErrorCode::Unavailable,
                api::PublicErrorReason::StateUnavailable,
                operation,
                true,
                None,
            )
        })?;
        let receipt = controls
            .publish_scope_rekey(request)
            .await
            .map_err(|error| crate::error::connect_control_admin_error(error, operation))?;
        bounded_response(
            api::PublishScopeRekeyResponse {
                transfer_id: receipt.transfer_id.as_bytes().to_vec(),
                sequence: receipt.sequence,
                emitted: receipt.emitted,
                activated: receipt.activated as u64,
                ..Default::default()
            },
            operation,
        )
    }

    async fn get_status(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, api::GetStatusRequest>,
    ) -> ServiceResult<api::GetStatusResponse> {
        let status = self
            .events
            .status()
            .await
            .map_err(connect_application_error)?;
        let blob_capacity = match &self.blobs {
            Some(blobs) => Some(blobs.capacity_status().await.map_err(|error| {
                crate::error::connect_blob_application_error(error, PublicOperation::GetStatus)
            })?),
            None => None,
        };
        bounded_response(
            status_response(
                self.events.identity(),
                self.events.mission_authority(),
                self.configured_emission_policy,
                self.credential_generation,
                status,
                blob_capacity,
            ),
            PublicOperation::GetStatus,
        )
    }

    async fn get_blob_interests(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, api::GetBlobInterestsRequest>,
    ) -> ServiceResult<api::GetBlobInterestsResponse> {
        let blobs = self.blobs.as_ref().ok_or_else(|| {
            public_error(
                ErrorCode::FailedPrecondition,
                api::PublicErrorReason::FailedPrecondition,
                PublicOperation::GetBlobInterests,
                false,
                None,
            )
        })?;
        blobs.get_interests().await
    }

    async fn set_blob_interests(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::SetBlobInterestsRequest>,
    ) -> ServiceResult<api::SetBlobInterestsResponse> {
        let blobs = self.blobs.as_ref().ok_or_else(|| {
            public_error(
                ErrorCode::FailedPrecondition,
                api::PublicErrorReason::FailedPrecondition,
                PublicOperation::SetBlobInterests,
                false,
                None,
            )
        })?;
        blobs.set_interests(request.to_owned_message()).await
    }

    async fn inspect_blob_publication(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::InspectBlobPublicationRequest>,
    ) -> ServiceResult<api::InspectBlobPublicationResponse> {
        let blobs = self.blobs.as_ref().ok_or_else(|| {
            public_error(
                ErrorCode::FailedPrecondition,
                api::PublicErrorReason::FailedPrecondition,
                PublicOperation::InspectBlobPublication,
                false,
                None,
            )
        })?;
        blobs.inspect(request.to_owned_message()).await
    }

    async fn publish_blob(
        &self,
        ctx: RequestContext,
        requests: connectrpc::InboundStream<api::PublishBlobRequest>,
    ) -> ServiceResult<ServiceStream<api::PublishBlobResponse>> {
        let blobs = self.blobs.as_ref().ok_or_else(|| {
            public_error(
                ErrorCode::FailedPrecondition,
                api::PublicErrorReason::FailedPrecondition,
                PublicOperation::PublishBlob,
                false,
                None,
            )
        })?;
        blobs.publish(ctx, requests).await
    }

    async fn read_blob(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::ReadBlobRequest>,
    ) -> ServiceResult<ServiceStream<api::ReadBlobResponse>> {
        let blobs = self.blobs.as_ref().ok_or_else(|| {
            public_error(
                ErrorCode::FailedPrecondition,
                api::PublicErrorReason::FailedPrecondition,
                PublicOperation::ReadBlob,
                false,
                None,
            )
        })?;
        blobs.read(request.to_owned_message()).await
    }

    async fn publish_numbered_events(
        &self,
        ctx: RequestContext,
        requests: connectrpc::InboundStream<api::PublishNumberedEventsRequest>,
    ) -> ServiceResult<ServiceStream<api::PublishNumberedEventsResponse>> {
        if ctx.protocol() == Some(connectrpc::Protocol::GrpcWeb) {
            return Err(public_error(
                ErrorCode::Unimplemented,
                api::PublicErrorReason::UnsupportedValue,
                PublicOperation::PublishNumberedEvents,
                false,
                None,
            ));
        }
        let events = self.events.clone();
        let responses = requests
            .map(move |request| {
                let events = events.clone();
                async move {
                    let request = request?.to_owned_message();
                    let response = match numbered_stream_publication_request(request) {
                        Ok((request, options)) => {
                            match events.publish_numbered(request, options).await {
                                Ok(published) => api::PublishNumberedEventsResponse {
                                    outcome: Some(
                                        api::publish_numbered_events_response::Outcome::Published(
                                            Box::new(api::PublishNumberedEventResponse {
                                                result: numbered_result_message(published.result)
                                                    .into(),
                                                inserted: published.inserted,
                                                ..Default::default()
                                            }),
                                        ),
                                    ),
                                    ..Default::default()
                                },
                                Err(error) => api::PublishNumberedEventsResponse {
                                    outcome: Some(
                                        api::publish_numbered_events_response::Outcome::Failure(
                                            Box::new(public_application_error_detail(
                                                error,
                                                PublicOperation::PublishNumberedEvents,
                                            )),
                                        ),
                                    ),
                                    ..Default::default()
                                },
                            }
                        }
                        Err(failure) => api::PublishNumberedEventsResponse {
                            outcome: Some(api::publish_numbered_events_response::Outcome::Failure(
                                Box::new(failure),
                            )),
                            ..Default::default()
                        },
                    };
                    bounded_message(response, PublicOperation::PublishNumberedEvents)
                }
            })
            .buffered(PUBLISH_EVENTS_WINDOW);
        Response::stream_ok(responses)
    }

    async fn begin_event_publication_session(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::BeginEventPublicationSessionRequest>,
    ) -> ServiceResult<api::BeginEventPublicationSessionResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::BeginEventPublicationSession;
        let snapshot = self
            .events
            .begin_publication_session(
                parse_client_id(request.client_id, operation)?,
                request.expected_session,
                request.claim_nonce,
            )
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::BeginEventPublicationSessionResponse {
                session: snapshot.session.get(),
                allocated_through: snapshot.allocated_through,
                snapshot_revision: snapshot.snapshot_revision,
                outstanding: snapshot
                    .outstanding
                    .into_iter()
                    .map(numbered_result_message)
                    .collect(),
                ..Default::default()
            },
            operation,
        )
    }

    async fn complete_event_publication_recovery(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::CompleteEventPublicationRecoveryRequest>,
    ) -> ServiceResult<api::CompleteEventPublicationRecoveryResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::CompleteEventPublicationRecovery;
        self.events
            .complete_publication_recovery(
                parse_client_id(request.client_id, operation)?,
                parse_publication_session(request.session, operation)?,
                request.snapshot_revision,
            )
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::CompleteEventPublicationRecoveryResponse::default(),
            operation,
        )
    }

    async fn publish_numbered_event(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::PublishNumberedEventRequest>,
    ) -> ServiceResult<api::PublishNumberedEventResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::PublishNumberedEvent;
        let options = publish_options(&request)?;
        let outcome = self
            .events
            .publish_numbered(
                NumberedEventPublishRequest {
                    client_id: parse_client_id(request.client_id, operation)?,
                    session: parse_publication_session(request.session, operation)?,
                    sequence: parse_operation_sequence(request.operation_sequence, operation)?,
                    predecessor: request
                        .predecessor_id
                        .map(|value| parse_event_id(&value, operation))
                        .transpose()?,
                    topic: parse_topic(request.topic, operation)?,
                    scope: parse_scope(request.scope, operation)?,
                    priority: parse_priority(request.priority, operation)?,
                    logical_key: request.logical_key,
                    payload: request.payload,
                    tombstone: request.tombstone,
                },
                options,
            )
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::PublishNumberedEventResponse {
                result: numbered_result_message(outcome.result).into(),
                inserted: outcome.inserted,
                ..Default::default()
            },
            operation,
        )
    }

    async fn abandon_event_publication(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::AbandonEventPublicationRequest>,
    ) -> ServiceResult<api::AbandonEventPublicationResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::AbandonEventPublication;
        let outcome = self
            .events
            .abandon_publication(
                parse_client_id(request.client_id, operation)?,
                parse_publication_session(request.session, operation)?,
                parse_operation_sequence(request.operation_sequence, operation)?,
            )
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::AbandonEventPublicationResponse {
                already_abandoned: matches!(outcome, EventOperationAbandonment::AlreadyAbandoned),
                ..Default::default()
            },
            operation,
        )
    }

    async fn acknowledge_event_publication_result(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::AcknowledgeEventPublicationResultRequest>,
    ) -> ServiceResult<api::AcknowledgeEventPublicationResultResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::AcknowledgeEventPublicationResult;
        let outcome = self
            .events
            .acknowledge_publication_result(
                parse_client_id(request.client_id, operation)?,
                parse_publication_session(request.session, operation)?,
                parse_operation_sequence(request.operation_sequence, operation)?,
            )
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::AcknowledgeEventPublicationResultResponse {
                already_acknowledged: matches!(
                    outcome,
                    EventResultAcknowledgement::AlreadyAcknowledged
                ),
                ..Default::default()
            },
            operation,
        )
    }

    async fn query_events(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::QueryEventsRequest>,
    ) -> ServiceResult<api::QueryEventsResponse> {
        let page = self
            .events
            .query(query_request(request.to_owned_message())?)
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::QueryEventsResponse {
                events: page.items.into_iter().map(event_message).collect(),
                scanned_through: page.scanned_through,
                has_more: page.has_more,
                ..Default::default()
            },
            PublicOperation::QueryEvents,
        )
    }

    async fn list_event_subscriptions(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, api::ListEventSubscriptionsRequest>,
    ) -> ServiceResult<api::ListEventSubscriptionsResponse> {
        let subscriptions = self
            .events
            .list_subscriptions()
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::ListEventSubscriptionsResponse {
                subscriptions: subscriptions
                    .into_iter()
                    .map(|row| api::EventSubscription {
                        owner_client_id: row.owner.as_bytes().to_vec(),
                        subscription_id: row.id.as_bytes().to_vec(),
                        topic: row.topic.as_str().to_owned(),
                        scope: row.scope.as_str().to_owned(),
                        include_descendant_scopes: row.include_descendant_scopes,
                        operation_key: row.operation_key,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            },
            PublicOperation::ListEventSubscriptions,
        )
    }

    async fn get_event_client_status(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::GetEventClientStatusRequest>,
    ) -> ServiceResult<api::GetEventClientStatusResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::GetEventClientStatus;
        let client = parse_client_id(request.client_id, operation)?;
        let observed_session = request
            .observed_session
            .map(|session| parse_publication_session(session, operation))
            .transpose()?;
        let status = self
            .events
            .client_status(client, observed_session)
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::GetEventClientStatusResponse {
                current_session: status.current_session.map(EventPublicationSession::get),
                disposition: match status.disposition {
                    EventClientDisposition::Unregistered => {
                        api::EventClientDisposition::Unregistered
                    }
                    EventClientDisposition::Retired => api::EventClientDisposition::Retired,
                    EventClientDisposition::Current => api::EventClientDisposition::Current,
                    EventClientDisposition::Fenced => api::EventClientDisposition::Fenced,
                    EventClientDisposition::RecoveryRequired => {
                        api::EventClientDisposition::RecoveryRequired
                    }
                }
                .into(),
                subscriptions: status.subscriptions,
                pending_deliveries: status.pending_deliveries,
                acknowledged_deliveries: status.acknowledged_deliveries,
                ownership_metadata_bytes: status.ownership_metadata_bytes,
                ..Default::default()
            },
            operation,
        )
    }

    async fn create_event_subscription(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::CreateEventSubscriptionRequest>,
    ) -> ServiceResult<api::CreateEventSubscriptionResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::CreateEventSubscription;
        let subscription = self
            .events
            .subscribe(EventSubscriptionRequest {
                client: parse_client_context(request.client.as_option(), operation)?,
                operation_key: request.operation_key,
                topic: parse_topic(request.topic, operation)?,
                scope: parse_scope(request.scope, operation)?,
                include_descendant_scopes: request.include_descendant_scopes,
            })
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::CreateEventSubscriptionResponse {
                subscription_id: subscription.id.as_bytes().to_vec(),
                inserted: subscription.inserted,
                ..Default::default()
            },
            operation,
        )
    }

    async fn poll_events(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::PollEventsRequest>,
    ) -> ServiceResult<api::PollEventsResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::PollEvents;
        let page = self
            .events
            .poll(poll_request(
                parse_client_context(request.client.as_option(), operation)?,
                request.subscription_id,
                request.delivery_limit,
                request.scan_limit,
                operation,
            )?)
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::PollEventsResponse {
                deliveries: page.deliveries.into_iter().map(delivery_message).collect(),
                has_more: page.has_more,
                ..Default::default()
            },
            operation,
        )
    }

    async fn stream_events(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::StreamEventsRequest>,
    ) -> ServiceResult<ServiceStream<api::StreamEventsResponse>> {
        let request = request.to_owned_message();
        let operation = PublicOperation::StreamEvents;
        if !(MIN_STREAM_BACKOFF_MS..=MAX_STREAM_BACKOFF_MS).contains(&request.poll_backoff_ms) {
            return Err(public_error(
                ErrorCode::InvalidArgument,
                api::PublicErrorReason::UnsupportedValue,
                operation,
                false,
                None,
            ));
        }
        let poll = poll_request(
            parse_client_context(request.client.as_option(), operation)?,
            request.subscription_id,
            request.delivery_limit,
            request.scan_limit,
            operation,
        )?;
        self.events
            .require_client_context(poll.client.clone())
            .await
            .map_err(connect_application_error)?;
        let state = EventStreamState {
            client: poll.client,
            events: self.events.clone(),
            subscription: poll.subscription,
            delivery_limit: poll.delivery_limit,
            scan_limit: poll.scan_limit,
            backoff: Duration::from_millis(u64::from(request.poll_backoff_ms)),
            pending: VecDeque::new(),
            backoff_before_poll: false,
            shutdown: self.shutdown.clone(),
            stopped: false,
        };
        Response::stream_ok(futures::stream::unfold(state, next_stream_delivery))
    }

    async fn acknowledge_event(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::AcknowledgeEventRequest>,
    ) -> ServiceResult<api::AcknowledgeEventResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::AcknowledgeEvent;
        let result = self
            .events
            .acknowledge(
                parse_client_context(request.client.as_option(), operation)?,
                parse_subscription_id(&request.subscription_id, operation)?,
                parse_event_id(&request.event_id, operation)?,
            )
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::AcknowledgeEventResponse {
                already_acknowledged: matches!(result, EventAcknowledgement::AlreadyAcknowledged),
                ..Default::default()
            },
            operation,
        )
    }

    async fn delete_event_subscription(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::DeleteEventSubscriptionRequest>,
    ) -> ServiceResult<api::DeleteEventSubscriptionResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::DeleteEventSubscription;
        let result = self
            .events
            .unsubscribe(
                parse_client_context(request.client.as_option(), operation)?,
                parse_subscription_id(&request.subscription_id, operation)?,
            )
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::DeleteEventSubscriptionResponse {
                already_absent: matches!(result, EventUnsubscribe::AlreadyAbsent),
                ..Default::default()
            },
            operation,
        )
    }

    async fn query_event_gaps(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, api::QueryEventGapsRequest>,
    ) -> ServiceResult<api::QueryEventGapsResponse> {
        let request = request.to_owned_message();
        let operation = PublicOperation::QueryEventGaps;
        let page = self
            .events
            .gaps(EventGapQuery {
                publisher: parse_node_id(&request.publisher, operation)?,
                topic: parse_topic(request.topic, operation)?,
                scope: parse_scope(request.scope, operation)?,
                after_sequence: request.after_sequence,
                scan_limit: parse_limit(request.scan_limit, operation)?,
            })
            .await
            .map_err(connect_application_error)?;
        bounded_response(
            api::QueryEventGapsResponse {
                gaps: page.gaps.into_iter().map(gap_message).collect(),
                scanned_through_sequence: page.scanned_through_sequence,
                has_more: page.has_more,
                ..Default::default()
            },
            operation,
        )
    }
}

struct EventStreamState {
    client: EventClientContext,
    events: SelectedEventHandle,
    subscription: EventSubscriptionId,
    delivery_limit: usize,
    scan_limit: usize,
    backoff: Duration,
    pending: VecDeque<NodeEventDelivery>,
    backoff_before_poll: bool,
    shutdown: tokio::sync::watch::Receiver<bool>,
    stopped: bool,
}

async fn next_stream_delivery(
    mut state: EventStreamState,
) -> Option<(
    Result<api::StreamEventsResponse, ConnectError>,
    EventStreamState,
)> {
    loop {
        if state.stopped || *state.shutdown.borrow() {
            return None;
        }
        if !state.pending.is_empty() {
            // Linearization point: a delivery authorized here may already be
            // in flight when takeover commits. Later checks must fence it.
            if let Err(error) = state
                .events
                .require_client_context(state.client.clone())
                .await
            {
                state.pending.clear();
                state.stopped = true;
                return Some((Err(connect_application_error(error)), state));
            }
        }
        if let Some(mut delivery) = state.pending.pop_front() {
            // A slow stream can retain a polled page beyond its Events' TTL.
            // Reopen the exact finite Event through the actor's current policy
            // and custody checks immediately before exposing each message.
            if delivery.event.ttl_ms.is_some() {
                let query = EventQuery {
                    after_acceptance_marker: delivery.event.acceptance_marker - 1,
                    limit: 1,
                    ..EventQuery::default()
                };
                match state.events.query(query).await {
                    Ok(page) => {
                        let Some(event) = page
                            .items
                            .into_iter()
                            .find(|event| event.id == delivery.event.id)
                        else {
                            continue;
                        };
                        delivery.event = event;
                    }
                    Err(error) => {
                        state.stopped = true;
                        return Some((Err(connect_application_error(error)), state));
                    }
                }
            }
            return Some((
                bounded_message(
                    stream_delivery_message(delivery),
                    PublicOperation::StreamEvents,
                ),
                state,
            ));
        }
        if state.backoff_before_poll {
            tokio::select! {
                () = tokio::time::sleep(state.backoff) => {
                    state.backoff_before_poll = false;
                }
                changed = state.shutdown.changed() => {
                    if changed.is_err() || *state.shutdown.borrow() {
                        return None;
                    }
                    continue;
                }
            }
        }

        let poll = state.events.poll(EventPollRequest {
            client: state.client.clone(),
            subscription: state.subscription,
            delivery_limit: state.delivery_limit,
            scan_limit: state.scan_limit,
        });
        let page = tokio::select! {
            result = poll => result,
            changed = state.shutdown.changed() => {
                if changed.is_err() || *state.shutdown.borrow() {
                    return None;
                }
                continue;
            }
        };
        match page {
            Ok(page) if !page.deliveries.is_empty() => {
                state.pending = page.deliveries.into();
                state.backoff_before_poll = true;
            }
            Ok(page) if page.has_more => tokio::task::yield_now().await,
            Ok(_) => state.backoff_before_poll = true,
            Err(error) => {
                state.stopped = true;
                return Some((Err(connect_application_error(error)), state));
            }
        }
    }
}

fn publish_options(
    request: &api::PublishNumberedEventRequest,
) -> Result<EventPublishOptions, ConnectError> {
    match request.ttl_ms {
        None => Ok(EventPublishOptions::durable()),
        Some(_) if request.tombstone => Err(malformed_input(PublicOperation::PublishNumberedEvent)),
        Some(ttl_ms) => {
            EventPublishOptions::finite_ttl_ms(ttl_ms).map_err(connect_application_error)
        }
    }
}

fn numbered_stream_publication_request(
    request: api::PublishNumberedEventsRequest,
) -> Result<(NumberedEventPublishRequest, EventPublishOptions), api::PublicErrorDetail> {
    let operation = PublicOperation::PublishNumberedEvents;
    let malformed = || {
        public_error_detail(
            api::PublicErrorReason::MalformedInput,
            operation,
            false,
            None,
        )
    };
    let unsupported = || {
        public_error_detail(
            api::PublicErrorReason::UnsupportedValue,
            operation,
            false,
            None,
        )
    };
    let request = request.publication.into_option().ok_or_else(malformed)?;
    let options = match request.ttl_ms {
        None => EventPublishOptions::durable(),
        Some(_) if request.tombstone => return Err(malformed()),
        Some(ttl_ms) => EventPublishOptions::finite_ttl_ms(ttl_ms).map_err(|_| malformed())?,
    };
    let predecessor = request
        .predecessor_id
        .as_deref()
        .map(|value| {
            value
                .try_into()
                .map(EventId::from_bytes)
                .map_err(|_| malformed())
        })
        .transpose()?;
    let priority = match request.priority.as_known() {
        Some(api::Priority::Routine) => NodePriority::Routine,
        Some(api::Priority::Priority) => NodePriority::Priority,
        Some(api::Priority::Immediate) => NodePriority::Immediate,
        Some(api::Priority::Flash) => NodePriority::Flash,
        Some(api::Priority::Unspecified) | None => return Err(unsupported()),
    };
    Ok((
        NumberedEventPublishRequest {
            client_id: EventClientId::new(request.client_id).map_err(|_| malformed())?,
            session: EventPublicationSession::new(request.session).map_err(|_| malformed())?,
            sequence: EventOperationSequence::new(request.operation_sequence)
                .map_err(|_| malformed())?,
            predecessor,
            topic: Topic::new(request.topic).map_err(|_| malformed())?,
            scope: Scope::new(request.scope).map_err(|_| malformed())?,
            priority,
            logical_key: request.logical_key,
            payload: request.payload,
            tombstone: request.tombstone,
        },
        options,
    ))
}

fn query_request(request: api::QueryEventsRequest) -> Result<EventQuery, ConnectError> {
    let operation = PublicOperation::QueryEvents;
    Ok(EventQuery {
        publisher: request
            .publisher
            .as_deref()
            .map(|value| parse_node_id(value, operation))
            .transpose()?,
        topic: request
            .topic
            .map(|value| parse_topic(value, operation))
            .transpose()?,
        scope: request
            .scope
            .map(|value| parse_scope(value, operation))
            .transpose()?,
        include_descendant_scopes: request.include_descendant_scopes,
        logical_key: request.logical_key,
        maximum_payload_bytes: None,
        after_acceptance_marker: request.after_acceptance_marker,
        before_acceptance_marker: request.before_acceptance_marker,
        limit: parse_limit(request.limit, operation)?,
    })
}

fn poll_request(
    client: EventClientContext,
    subscription_id: Vec<u8>,
    delivery_limit: u32,
    scan_limit: u32,
    operation: PublicOperation,
) -> Result<EventPollRequest, ConnectError> {
    Ok(EventPollRequest {
        client,
        subscription: parse_subscription_id(&subscription_id, operation)?,
        delivery_limit: parse_limit(delivery_limit, operation)?,
        scan_limit: parse_limit(scan_limit, operation)?,
    })
}

fn event_message(event: EventItem) -> api::Event {
    api::Event {
        id: event.id.as_bytes().to_vec(),
        publisher: event.publisher.to_vec(),
        publisher_counter: event.publisher_counter,
        event_sequence: event.event_sequence,
        topic: event.topic.as_str().to_owned(),
        scope: event.scope.as_str().to_owned(),
        priority: priority_message(event.priority).into(),
        logical_key: event.logical_key,
        payload: event.payload,
        tombstone: event.tombstone,
        acceptance_marker: event.acceptance_marker,
        ttl_ms: event.ttl_ms,
        ..Default::default()
    }
}

fn numbered_result_message(result: NumberedEventResult) -> api::CommittedPublicationResult {
    let (content, retirement_reason) = match result.content {
        CommittedEventContent::Available => (api::CommittedContentStatus::Available, None),
        CommittedEventContent::Retired(reason) => (
            api::CommittedContentStatus::Retired,
            Some(match reason {
                CustodyRetirementReason::Expired => api::RetirementReason::Expired.into(),
                CustodyRetirementReason::QuotaPressure => {
                    api::RetirementReason::QuotaPressure.into()
                }
            }),
        ),
    };
    api::CommittedPublicationResult {
        operation_sequence: result.sequence.get(),
        receipt: api::CommittedEventReceipt {
            transfer_id: result.receipt.transfer_id.as_bytes().to_vec(),
            event_id: result.receipt.semantic_id.as_bytes().to_vec(),
            acceptance_marker: result.receipt.acceptance_marker,
            ..Default::default()
        }
        .into(),
        content: content.into(),
        retirement_reason,
        ..Default::default()
    }
}

fn delivery_message(delivery: NodeEventDelivery) -> api::EventDelivery {
    api::EventDelivery {
        event: event_message(delivery.event).into(),
        attempt: delivery.attempt,
        ..Default::default()
    }
}

fn stream_delivery_message(delivery: NodeEventDelivery) -> api::StreamEventsResponse {
    api::StreamEventsResponse {
        event: event_message(delivery.event).into(),
        attempt: delivery.attempt,
        ..Default::default()
    }
}

fn gap_message(gap: NodeEventGap) -> api::EventGap {
    api::EventGap {
        publisher: gap.publisher.to_vec(),
        topic: gap.topic.as_str().to_owned(),
        scope: gap.scope.as_str().to_owned(),
        start_sequence: gap.start_sequence,
        end_sequence: gap.end_sequence,
        ..Default::default()
    }
}

fn status_response(
    identity: [u8; 32],
    mission_authority: [u8; 32],
    configured_emission_policy: EventEmissionPolicy,
    credential_generation: Option<CredentialGeneration>,
    status: SelectedEventStatus,
    blob_capacity: Option<BlobCapacityStatus>,
) -> api::GetStatusResponse {
    let operations = status.event_operation_capacity;
    let profile_remaining = PROFILE_EVENT_OPERATION_BOUNDARY.saturating_sub(operations.rows);
    api::GetStatusResponse {
        identity: identity.to_vec(),
        mission_authority: mission_authority.to_vec(),
        sync: sync_status_message(status.sync).into(),
        authenticated_contacts: status.authenticated_contacts,
        failed_contact_attempts: status.failed_contact_attempts,
        peers: status.peers.into_iter().map(peer_status_message).collect(),
        configured_emission_mode: emission_mode_message(configured_emission_policy).into(),
        effective_emission_mode: emission_mode_message(status.emission_policy).into(),
        store_capacity: api::StoreCapacityStatus {
            items: status.store_usage.items,
            item_limit: status.store_limits.max_items(),
            payload_bytes: status.store_usage.payload_bytes,
            payload_byte_limit: status.store_limits.max_total_payload_bytes(),
            ..Default::default()
        }
        .into(),
        publish_operation_capacity: api::PublishOperationCapacityStatus {
            rows: operations.rows,
            bytes: operations.logical_bytes,
            row_hard_limit: operations.limits.max_records(),
            byte_hard_limit: operations.limits.max_logical_bytes(),
            profile_boundary: PROFILE_EVENT_OPERATION_BOUNDARY,
            profile_remaining,
            profile_warning: operations.rows >= PROFILE_EVENT_OPERATION_WARNING,
            profile_exhausted: operations.rows >= PROFILE_EVENT_OPERATION_BOUNDARY,
            active_rows: operations.stats.records_active,
            retired_rows: operations.stats.records_retired,
            reverse_rows: operations.stats.reverse_rows,
            ordinary_remaining: operations.ordinary_remaining,
            emergency_remaining: operations.emergency_remaining,
            rolling_accept_rate: status.event_operation_rolling_accept_rate,
            estimated_seconds_to_exhaustion: status.event_operation_estimated_seconds_to_exhaustion,
            warning_state: match operations.warning {
                EventOperationCapacityWarning::Ok => api::OperationCapacityWarning::Ok,
                EventOperationCapacityWarning::Warning => api::OperationCapacityWarning::Warning,
                EventOperationCapacityWarning::Critical => api::OperationCapacityWarning::Critical,
                EventOperationCapacityWarning::Exhausted => {
                    api::OperationCapacityWarning::Exhausted
                }
            }
            .into(),
            audit: api::OperationLedgerAuditStatus {
                state: match status.event_operation_audit.state {
                    EventOperationAuditState::Pending => api::OperationLedgerAudit::Pending,
                    EventOperationAuditState::Running => api::OperationLedgerAudit::Running,
                    EventOperationAuditState::Complete => api::OperationLedgerAudit::Complete,
                    EventOperationAuditState::Failed => api::OperationLedgerAudit::Failed,
                }
                .into(),
                scanned: status.event_operation_audit.scanned,
                total: status.event_operation_audit.total,
                ..Default::default()
            }
            .into(),
            ledger_mode: match operations.mode {
                EventOperationLedgerMode::Legacy => api::PublishOperationLedgerMode::Legacy,
                EventOperationLedgerMode::Numbered => api::PublishOperationLedgerMode::Numbered,
            }
            .into(),
            numbered_clients: operations.numbered_stats.clients,
            numbered_outstanding_results: operations.numbered_stats.outstanding_results,
            numbered_reverse_rows: operations.numbered_stats.reverse_edges,
            ..Default::default()
        }
        .into(),
        delivery_capacity: api::DeliveryCapacityStatus {
            pending: status.pending_deliveries,
            profile_boundary: PROFILE_EVENT_PENDING_DELIVERY_BOUNDARY,
            profile_saturated: status.pending_deliveries >= PROFILE_EVENT_PENDING_DELIVERY_BOUNDARY,
            hard_limit: MAX_EVENT_PENDING_DELIVERIES,
            ..Default::default()
        }
        .into(),
        credential_generation: credential_generation
            .map(|generation| generation.as_bytes().to_vec())
            .unwrap_or_default(),
        blob_capacity: blob_capacity.map(blob_capacity_message).into(),
        ..Default::default()
    }
}

fn blob_capacity_message(status: BlobCapacityStatus) -> api::BlobCapacityStatus {
    api::BlobCapacityStatus {
        reserved_bytes: status.reserved_bytes,
        byte_limit: status.byte_limit,
        variants: status.variants,
        variant_limit: status.variant_limit,
        expected_chunks: status.expected_chunks,
        chunk_limit: status.chunk_limit,
        pending_sources: status.pending_sources,
        network_staging_bytes: status.network_staging_bytes,
        bytes_exhausted: status.bytes_exhausted,
        variants_exhausted: status.variants_exhausted,
        chunks_exhausted: status.chunks_exhausted,
        ..Default::default()
    }
}

fn emission_mode_message(policy: EventEmissionPolicy) -> api::EmissionMode {
    match policy {
        EventEmissionPolicy::Normal => api::EmissionMode::Normal,
        EventEmissionPolicy::ReceiveOnly => api::EmissionMode::ReceiveOnly,
        EventEmissionPolicy::AtLeast(_) => api::EmissionMode::Unspecified,
    }
}

fn peer_status_message(status: AuthenticatedPeerStatus) -> api::PeerStatus {
    let authorization = match status.authorization {
        NodePeerAuthorization::Active => api::PeerAuthorization::Active,
        NodePeerAuthorization::Revoked => api::PeerAuthorization::Revoked,
    };
    let last_contact = match status.last_contact {
        NodeContactSyncStatus::CompleteForLastNegotiatedContact => {
            api::ContactStatus::CompleteForLastNegotiatedContact
        }
        NodeContactSyncStatus::WorkRemained => api::ContactStatus::WorkRemained,
        NodeContactSyncStatus::PolicyChangedSinceContact => {
            api::ContactStatus::PolicyChangedSinceContact
        }
    };
    api::PeerStatus {
        peer: status.peer.to_vec(),
        authorization: authorization.into(),
        authenticated_contacts: status.contacts,
        last_contact: last_contact.into(),
        ..Default::default()
    }
}

fn sync_status_message(status: NodeEventSyncStatus) -> api::SyncStatus {
    match status {
        NodeEventSyncStatus::Offline => api::SyncStatus::Offline,
        NodeEventSyncStatus::NoActiveConfiguredPeers => api::SyncStatus::NoActiveConfiguredPeers,
        NodeEventSyncStatus::AwaitingAuthenticatedContact => {
            api::SyncStatus::AwaitingAuthenticatedContact
        }
        NodeEventSyncStatus::LastContactComplete => api::SyncStatus::LastContactComplete,
        NodeEventSyncStatus::WorkRemained => api::SyncStatus::WorkRemained,
        NodeEventSyncStatus::PolicyChangedSinceContact => {
            api::SyncStatus::PolicyChangedSinceContact
        }
    }
}

fn parse_priority(
    value: buffa::EnumValue<api::Priority>,
    operation: PublicOperation,
) -> Result<NodePriority, ConnectError> {
    match value.as_known() {
        Some(api::Priority::Routine) => Ok(NodePriority::Routine),
        Some(api::Priority::Priority) => Ok(NodePriority::Priority),
        Some(api::Priority::Immediate) => Ok(NodePriority::Immediate),
        Some(api::Priority::Flash) => Ok(NodePriority::Flash),
        Some(api::Priority::Unspecified) | None => Err(public_error(
            ErrorCode::InvalidArgument,
            api::PublicErrorReason::UnsupportedValue,
            operation,
            false,
            None,
        )),
    }
}

fn priority_message(priority: NodePriority) -> api::Priority {
    match priority {
        NodePriority::Routine => api::Priority::Routine,
        NodePriority::Priority => api::Priority::Priority,
        NodePriority::Immediate => api::Priority::Immediate,
        NodePriority::Flash => api::Priority::Flash,
    }
}

fn malformed_input(operation: PublicOperation) -> ConnectError {
    public_error(
        ErrorCode::InvalidArgument,
        api::PublicErrorReason::MalformedInput,
        operation,
        false,
        None,
    )
}

fn parse_topic(value: String, operation: PublicOperation) -> Result<Topic, ConnectError> {
    Topic::new(value).map_err(|_| malformed_input(operation))
}

fn parse_scope(value: String, operation: PublicOperation) -> Result<Scope, ConnectError> {
    Scope::new(value).map_err(|_| malformed_input(operation))
}

fn parse_limit(value: u32, operation: PublicOperation) -> Result<usize, ConnectError> {
    usize::try_from(value).map_err(|_| malformed_input(operation))
}

fn parse_node_id(value: &[u8], operation: PublicOperation) -> Result<[u8; 32], ConnectError> {
    value.try_into().map_err(|_| malformed_input(operation))
}

fn parse_event_id(value: &[u8], operation: PublicOperation) -> Result<EventId, ConnectError> {
    parse_node_id(value, operation).map(EventId::from_bytes)
}

fn parse_client_id(
    value: Vec<u8>,
    operation: PublicOperation,
) -> Result<EventClientId, ConnectError> {
    EventClientId::new(value).map_err(|_| malformed_input(operation))
}

fn parse_publication_session(
    value: u64,
    operation: PublicOperation,
) -> Result<EventPublicationSession, ConnectError> {
    EventPublicationSession::new(value).map_err(|_| malformed_input(operation))
}

fn parse_operation_sequence(
    value: u64,
    operation: PublicOperation,
) -> Result<EventOperationSequence, ConnectError> {
    EventOperationSequence::new(value).map_err(|_| malformed_input(operation))
}

fn parse_subscription_id(
    value: &[u8],
    operation: PublicOperation,
) -> Result<EventSubscriptionId, ConnectError> {
    parse_node_id(value, operation).map(EventSubscriptionId::from_bytes)
}

fn bounded_response<M: buffa::Message>(message: M, operation: PublicOperation) -> ServiceResult<M> {
    Response::ok(bounded_message(message, operation)?)
}

fn bounded_message<M: buffa::Message>(
    message: M,
    operation: PublicOperation,
) -> Result<M, ConnectError> {
    let encoded = message.try_encoded_len().map_err(|_| {
        public_error(
            ErrorCode::ResourceExhausted,
            api::PublicErrorReason::ResourceExhaustion,
            operation,
            true,
            None,
        )
    })?;
    if encoded > MAX_AGENT_RESPONSE_PROTO_BYTES {
        return Err(public_error(
            ErrorCode::ResourceExhausted,
            api::PublicErrorReason::ResourceExhaustion,
            operation,
            true,
            None,
        ));
    }
    Ok(message)
}

fn parse_client_context(
    context: Option<&api::EventClientContext>,
    operation: PublicOperation,
) -> Result<EventClientContext, ConnectError> {
    let context = context.ok_or_else(|| {
        public_error(
            ErrorCode::InvalidArgument,
            api::PublicErrorReason::MalformedInput,
            operation,
            false,
            None,
        )
    })?;
    Ok(EventClientContext {
        client_id: parse_client_id(context.client_id.clone(), operation)?,
        session: parse_publication_session(context.session, operation)?,
    })
}

#[cfg(test)]
mod tests {
    #[cfg(all(feature = "client", feature = "server", unix))]
    use std::os::unix::fs::PermissionsExt as _;
    #[cfg(all(feature = "client", feature = "server"))]
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    use buffa::Message as _;
    use connectrpc::{ConnectError, ErrorCode};
    #[cfg(all(feature = "client", feature = "server"))]
    use connectrpc::{
        Protocol,
        client::{ClientConfig, Http2Connection, HttpClient},
    };

    #[cfg(all(feature = "client", feature = "server"))]
    use aster_node::mission::UnprotectedReferenceMission;
    #[cfg(all(feature = "client", feature = "server"))]
    use aster_node::{MutableSourceInterests, NodeApplication, NodeConfig, start_node};
    use aster_redb_store::{AggregateStoreUsage, StoreLimits};

    use super::*;
    #[cfg(all(feature = "client", feature = "server"))]
    use crate::sdk::{NumberedEventSdk, PublicationJournal};
    #[cfg(all(feature = "client", feature = "server"))]
    use crate::{BoundAgent, ClientToken};
    use crate::{api, error::PublicOperation};

    #[cfg(all(feature = "client", feature = "server"))]
    const TEST_TOKEN: &[u8] = b"public-error-protocol-test-token";
    #[cfg(all(feature = "client", feature = "server"))]
    static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

    #[cfg(all(feature = "client", feature = "server"))]
    struct TestState(PathBuf);

    #[cfg(all(feature = "client", feature = "server"))]
    impl TestState {
        fn new() -> Self {
            let sequence = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .expect("canonical temporary directory")
                .join(format!(
                    "aster-agent-public-errors-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).expect("create isolated state root");
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("protect isolated state root");
            Self(path)
        }
    }

    #[cfg(all(feature = "client", feature = "server"))]
    impl Drop for TestState {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(all(feature = "client", feature = "server", not(target_os = "linux")))]
    #[tokio::test]
    async fn platform_compat_combined_handler_keeps_event_and_blob_paths_live() {
        use buffa::view::HasMessageView as _;

        let state = TestState::new();
        let mission = UnprotectedReferenceMission::from_bytes(
            include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle")
                .to_vec(),
        )
        .expect("test mission");
        let node = start_node(NodeConfig {
            state: state.0.clone(),
            bind: "127.0.0.1:0".parse().expect("mesh bind"),
            mission,
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_millis(50),
            run_for: None,
            application: NodeApplication::Relay,
        })
        .await
        .expect("production node startup");
        let (_shutdown, shutdown) = tokio::sync::watch::channel(false);
        let service = AsterConnectService::new(
            node.selected_events(),
            EventEmissionPolicy::Normal,
            None,
            shutdown,
        )
        .with_blobs(node.selected_blobs(), node.state_root(), None)
        .expect("construct combined service without Linux staging");

        let status_message = api::GetStatusRequest::default();
        let status_body = bytes::Bytes::from(status_message.encode_to_vec());
        let status_view = api::GetStatusRequest::decode_view(&status_body).expect("status view");
        let status_request = ServiceRequest::from_parts(&status_view, &status_body);
        let status = api::AsterApplicationService::get_status(
            &service,
            RequestContext::default(),
            status_request,
        )
        .await
        .expect("combined status handler");
        assert_eq!(status.body.identity.len(), 32);

        let begin_message = api::BeginEventPublicationSessionRequest {
            client_id: b"non-linux-handler-event".to_vec(),
            claim_nonce: {
                let mut nonce = vec![0_u8; 32];
                getrandom::fill(&mut nonce).expect("session claim");
                nonce
            },
            ..Default::default()
        };
        let begin_body = bytes::Bytes::from(begin_message.encode_to_vec());
        let begin_view = api::BeginEventPublicationSessionRequest::decode_view(&begin_body)
            .expect("begin session view");
        let session = api::AsterApplicationService::begin_event_publication_session(
            &service,
            RequestContext::default(),
            ServiceRequest::from_parts(&begin_view, &begin_body),
        )
        .await
        .expect("begin publication session");
        let recovery_message = api::CompleteEventPublicationRecoveryRequest {
            client_id: begin_message.client_id.clone(),
            session: session.body.session,
            snapshot_revision: session.body.snapshot_revision,
            ..Default::default()
        };
        let recovery_body = bytes::Bytes::from(recovery_message.encode_to_vec());
        let recovery_view =
            api::CompleteEventPublicationRecoveryRequest::decode_view(&recovery_body)
                .expect("recovery view");
        api::AsterApplicationService::complete_event_publication_recovery(
            &service,
            RequestContext::default(),
            ServiceRequest::from_parts(&recovery_view, &recovery_body),
        )
        .await
        .expect("complete publication recovery");
        let event_message = api::PublishNumberedEventRequest {
            client_id: begin_message.client_id,
            session: session.body.session,
            operation_sequence: 1,
            topic: "chat.events".to_owned(),
            scope: "mission/team/alpha".to_owned(),
            priority: api::Priority::Routine.into(),
            logical_key: b"non-linux".to_vec(),
            payload: b"event remains live".to_vec(),
            ..Default::default()
        };
        let event_body = bytes::Bytes::from(event_message.encode_to_vec());
        let event_view =
            api::PublishNumberedEventRequest::decode_view(&event_body).expect("event view");
        let event_request = ServiceRequest::from_parts(&event_view, &event_body);
        let event = api::AsterApplicationService::publish_numbered_event(
            &service,
            RequestContext::default(),
            event_request,
        )
        .await
        .expect("combined Event handler");
        assert!(event.body.inserted);

        let payload = b"cross-platform Blob".to_vec();
        let frames = [
            api::PublishBlobRequest {
                frame: Some(api::publish_blob_request::Frame::Metadata(Box::new(
                    api::PublishBlobMetadata {
                        operation_key: b"non-linux-handler-blob".to_vec(),
                        topic: "chat.events".to_owned(),
                        scope: "mission/team/alpha".to_owned(),
                        priority: api::Priority::Routine.into(),
                        total_len: payload.len() as u64,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
            api::PublishBlobRequest {
                frame: Some(api::publish_blob_request::Frame::Data(Box::new(
                    api::PublishBlobData {
                        offset: 0,
                        bytes: payload,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
            api::PublishBlobRequest {
                frame: Some(api::publish_blob_request::Frame::Finish(Box::default())),
                ..Default::default()
            },
        ];
        let inbound: connectrpc::InboundStream<api::PublishBlobRequest> =
            Box::pin(futures::stream::iter(frames.into_iter().map(|frame| {
                Ok(connectrpc::StreamMessage::from_message(&frame))
            })));
        let mut responses = api::AsterApplicationService::publish_blob(
            &service,
            RequestContext::default(),
            inbound,
        )
        .await
        .expect("cross-platform Blob handler")
        .body;
        let complete = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(response) = responses.next().await {
                let response = response.expect("Blob response");
                if let Some(api::publish_blob_response::Frame::Complete(complete)) = response.frame
                {
                    return *complete;
                }
            }
            panic!("Blob response stream ended before completion");
        })
        .await
        .expect("cross-platform Blob publication timeout");
        assert_eq!(complete.total_len, b"cross-platform Blob".len() as u64);

        node.shutdown().await.expect("node shutdown");
    }

    fn decode_base64(value: &str) -> Vec<u8> {
        fn sextet(byte: u8) -> u8 {
            match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("invalid base64 fixture"),
            }
        }

        let mut decoded = Vec::new();
        for chunk in value.as_bytes().chunks(4) {
            let a = sextet(chunk[0]);
            let b = sextet(chunk[1]);
            decoded.push((a << 2) | (b >> 4));
            if chunk.len() > 2 && chunk[2] != b'=' {
                let c = sextet(chunk[2]);
                decoded.push((b << 4) | (c >> 2));
                if chunk.len() > 3 && chunk[3] != b'=' {
                    decoded.push((c << 6) | sextet(chunk[3]));
                }
            }
        }
        decoded
    }

    fn assert_public_detail(
        error: &ConnectError,
        expected_type_url: &str,
        code: ErrorCode,
        reason: api::PublicErrorReason,
        operation: &str,
        retryable: bool,
    ) {
        assert_eq!(error.code, code);
        assert_eq!(error.details.len(), 1);
        let detail = &error.details[0];
        assert_eq!(detail.type_url, expected_type_url);
        assert!(detail.debug.is_none());
        let wire = decode_base64(detail.value.as_deref().expect("encoded detail"));
        let decoded =
            api::PublicErrorDetail::decode_from_slice(&wire).expect("valid public detail");
        assert_eq!(decoded.reason, reason);
        assert_eq!(decoded.operation, operation);
        assert_eq!(decoded.retryable, retryable);
        assert_eq!(decoded.retry_delay_ms, None);
    }

    #[cfg(all(feature = "client", feature = "server", target_os = "linux"))]
    #[tokio::test]
    async fn slow_stream_discards_expired_buffered_event() {
        let state = TestState::new();
        let mission = UnprotectedReferenceMission::from_bytes(
            include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle")
                .to_vec(),
        )
        .unwrap();
        let node = start_node(NodeConfig {
            state: state.0.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            mission,
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_millis(50),
            run_for: None,
            application: NodeApplication::Relay,
        })
        .await
        .unwrap();
        let events = node.selected_events();
        use aster_node::publication_journal::{Backend, Intent, Journal};
        let path = state.0.join("slow-stream-publication.redb");
        Journal::initialize(&path, b"slow-stream-fixture").unwrap();
        let mut journal = Journal::open(&path, b"slow-stream-fixture").unwrap();
        let mut backend = Backend::Live(&events);
        journal.recover(&mut backend).await.unwrap();
        let subscription = events
            .subscribe(EventSubscriptionRequest {
                client: journal.client_context().unwrap(),
                operation_key: b"slow-stream-subscription".to_vec(),
                topic: Topic::new("chat.events").unwrap(),
                scope: Scope::new("mission/team/alpha").unwrap(),
                include_descendant_scopes: false,
            })
            .await
            .unwrap();
        let mut publication = Intent {
            predecessor: None,
            topic: "chat.events".to_owned(),
            scope: "mission/team/alpha".to_owned(),
            priority: NodePriority::Routine as u8,
            logical_key: b"message".to_vec(),
            payload: b"finite".to_vec(),
            tombstone: false,
            ttl_ms: Some(2_000),
        };
        journal
            .publish(&mut backend, publication.clone())
            .await
            .unwrap();
        journal.acknowledge(&mut backend).await.unwrap();
        publication.ttl_ms = None;
        publication.payload = b"durable".to_vec();
        let durable = journal
            .publish_metadata(&mut backend, publication)
            .await
            .unwrap();
        let page = events
            .poll(EventPollRequest {
                client: journal.client_context().unwrap(),
                subscription: subscription.id,
                delivery_limit: 8,
                scan_limit: 8,
            })
            .await
            .unwrap();
        assert_eq!(page.deliveries.len(), 2);
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let stream = EventStreamState {
            client: journal.client_context().unwrap(),
            events,
            subscription: subscription.id,
            delivery_limit: 8,
            scan_limit: 8,
            backoff: Duration::from_millis(100),
            pending: page.deliveries.into(),
            backoff_before_poll: false,
            shutdown,
            stopped: false,
        };
        tokio::time::sleep(Duration::from_millis(2_050)).await;
        let (message, _) = next_stream_delivery(stream).await.unwrap();
        assert_eq!(
            message.unwrap().event.as_option().unwrap().id,
            durable.id.as_bytes()
        );
        node.shutdown().await.unwrap();
    }

    #[cfg(all(feature = "client", feature = "server"))]
    #[tokio::test]
    async fn takeover_fences_buffered_stream_items_and_empty_poll_backoff() {
        use aster_node::publication_journal::{Backend, Intent, Journal};
        let state = TestState::new();
        let mission = UnprotectedReferenceMission::from_bytes(
            include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle")
                .to_vec(),
        )
        .unwrap();
        let node = start_node(NodeConfig {
            state: state.0.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            mission,
            peers: Vec::new(),
            mutable_interests: MutableSourceInterests::default(),
            sync_interval: Duration::from_millis(50),
            run_for: None,
            application: NodeApplication::Relay,
        })
        .await
        .unwrap();
        let events = node.selected_events();
        let path = state.0.join("stream-owner.redb");
        Journal::initialize(&path, b"stream-owner").unwrap();
        let mut journal = Journal::open(&path, b"stream-owner").unwrap();
        let mut backend = Backend::Live(&events);
        journal.recover(&mut backend).await.unwrap();
        let old = journal.client_context().unwrap();
        let subscription = events
            .subscribe(EventSubscriptionRequest {
                client: old.clone(),
                operation_key: b"feed".to_vec(),
                topic: Topic::new("chat.events").unwrap(),
                scope: Scope::new("mission/team/alpha").unwrap(),
                include_descendant_scopes: false,
            })
            .await
            .unwrap();
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            journal
                .publish(
                    &mut backend,
                    Intent {
                        predecessor: None,
                        topic: "chat.events".into(),
                        scope: "mission/team/alpha".into(),
                        priority: NodePriority::Routine as u8,
                        logical_key: b"message".to_vec(),
                        payload: payload.to_vec(),
                        tombstone: false,
                        ttl_ms: None,
                    },
                )
                .await
                .unwrap();
            journal.acknowledge(&mut backend).await.unwrap();
        }
        let page = events
            .poll(EventPollRequest {
                client: old.clone(),
                subscription: subscription.id,
                delivery_limit: 8,
                scan_limit: 8,
            })
            .await
            .unwrap();
        assert_eq!(page.deliveries.len(), 2);
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let stream = EventStreamState {
            client: old.clone(),
            events: events.clone(),
            subscription: subscription.id,
            delivery_limit: 8,
            scan_limit: 8,
            backoff: Duration::from_millis(1),
            pending: page.deliveries.into(),
            backoff_before_poll: false,
            shutdown: shutdown.clone(),
            stopped: false,
        };
        let (first, stream) = next_stream_delivery(stream).await.unwrap();
        assert!(first.is_ok());
        let mut nonce = vec![0; 32];
        getrandom::fill(&mut nonce).unwrap();
        let takeover = events
            .begin_publication_session(old.client_id.clone(), old.session.get(), nonce)
            .await
            .unwrap();
        let before = events
            .client_status(old.client_id.clone(), Some(old.session))
            .await
            .unwrap();
        assert_eq!(
            before.disposition,
            aster_node::application::EventClientDisposition::Fenced
        );
        let (second, stream) = next_stream_delivery(stream).await.unwrap();
        assert_eq!(second.unwrap_err().code, ErrorCode::Aborted);
        assert!(stream.pending.is_empty());
        assert!(next_stream_delivery(stream).await.is_none());
        assert_eq!(
            events
                .client_status(old.client_id.clone(), Some(old.session))
                .await
                .unwrap(),
            before
        );
        let empty = EventStreamState {
            client: old.clone(),
            events: events.clone(),
            subscription: subscription.id,
            delivery_limit: 8,
            scan_limit: 8,
            backoff: Duration::from_millis(1),
            pending: VecDeque::new(),
            backoff_before_poll: true,
            shutdown,
            stopped: false,
        };
        assert_eq!(
            next_stream_delivery(empty)
                .await
                .unwrap()
                .0
                .unwrap_err()
                .code,
            ErrorCode::Aborted
        );
        assert_eq!(
            events
                .query(EventQuery::default())
                .await
                .unwrap()
                .items
                .len(),
            2
        );
        events
            .complete_publication_recovery(
                old.client_id.clone(),
                takeover.session,
                takeover.snapshot_revision,
            )
            .await
            .unwrap();
        let current = aster_node::application::EventClientContext {
            client_id: old.client_id,
            session: takeover.session,
        };
        let resumed = events
            .poll(EventPollRequest {
                client: current,
                subscription: subscription.id,
                delivery_limit: 8,
                scan_limit: 8,
            })
            .await
            .unwrap();
        assert_eq!(resumed.deliveries.len(), 2);
        assert!(
            resumed
                .deliveries
                .iter()
                .all(|delivery| delivery.attempt == 2)
        );
        node.shutdown().await.unwrap();
    }

    #[test]
    fn ttl_options_preserve_presence_and_reject_zero_and_finite_tombstones() {
        let mut request = api::PublishNumberedEventRequest::default();
        assert_eq!(publish_options(&request).unwrap().ttl_ms(), None);
        request.ttl_ms = Some(0);
        assert_eq!(
            publish_options(&request).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        request.ttl_ms = Some(u64::MAX);
        assert_eq!(publish_options(&request).unwrap().ttl_ms(), Some(u64::MAX));
        let encoded = request.encode_to_vec();
        let decoded = api::PublishNumberedEventRequest::decode_from_slice(&encoded).unwrap();
        assert_eq!(decoded.ttl_ms, request.ttl_ms);
        request.tombstone = true;
        assert_eq!(
            publish_options(&request).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn parser_failures_use_closed_operations_and_never_echo_rejected_values() {
        let invalid_topic = "customer secret topic";
        let topic_error = parse_topic(
            invalid_topic.to_owned(),
            PublicOperation::PublishNumberedEvent,
        )
        .expect_err("non-canonical topic");
        assert_public_detail(
            &topic_error,
            "aster.application.v1alpha1.PublicErrorDetail",
            ErrorCode::InvalidArgument,
            api::PublicErrorReason::MalformedInput,
            "publish_numbered_event",
            false,
        );
        assert!(!format!("{topic_error:?}").contains(invalid_topic));

        let priority_error = parse_priority(
            buffa::EnumValue::Unknown(71),
            PublicOperation::PublishNumberedEvent,
        )
        .expect_err("unsupported priority");
        assert_public_detail(
            &priority_error,
            "aster.application.v1alpha1.PublicErrorDetail",
            ErrorCode::InvalidArgument,
            api::PublicErrorReason::UnsupportedValue,
            "publish_numbered_event",
            false,
        );

        let identifier_error = parse_event_id(&[0x5a; 31], PublicOperation::AcknowledgeEvent)
            .expect_err("short identifier");
        assert_public_detail(
            &identifier_error,
            "aster.application.v1alpha1.PublicErrorDetail",
            ErrorCode::InvalidArgument,
            api::PublicErrorReason::MalformedInput,
            "acknowledge_event",
            false,
        );
    }

    #[test]
    fn subscription_listing_maximum_fits_response_budget_and_oversize_fails_closed() {
        use buffa::Message as _;
        let row = api::EventSubscription {
            owner_client_id: vec![0xff; aster_redb_store::MAX_EVENT_CLIENT_ID_BYTES],
            subscription_id: vec![0xff; 32],
            topic: "t".repeat(aster_profile::MAX_TOPIC_BYTES),
            scope: "s".repeat(aster_profile::MAX_SCOPE_BYTES),
            include_descendant_scopes: true,
            operation_key: vec![0xff; aster_redb_store::MAX_EVENT_SUBSCRIPTION_KEY_BYTES],
            ..Default::default()
        };
        let maximum = api::ListEventSubscriptionsResponse {
            subscriptions: vec![row.clone(); aster_redb_store::MAX_EVENT_SUBSCRIPTIONS as usize],
            ..Default::default()
        };
        assert!(maximum.try_encoded_len().unwrap() <= crate::MAX_AGENT_RESPONSE_PROTO_BYTES);
        bounded_message(maximum, PublicOperation::ListEventSubscriptions).unwrap();
        let error = bounded_message(
            api::ListEventSubscriptionsResponse {
                subscriptions: vec![api::EventSubscription {
                    operation_key: vec![0; crate::MAX_AGENT_RESPONSE_PROTO_BYTES as usize],
                    ..row
                }],
                ..Default::default()
            },
            PublicOperation::ListEventSubscriptions,
        )
        .unwrap_err();
        assert_public_detail(
            &error,
            "aster.application.v1alpha1.PublicErrorDetail",
            ErrorCode::ResourceExhausted,
            api::PublicErrorReason::ResourceExhaustion,
            "list_event_subscriptions",
            true,
        );
    }

    #[test]
    fn response_limit_uses_the_resource_exhaustion_contract() {
        let error = bounded_message(
            api::QueryEventsResponse {
                events: vec![api::Event {
                    payload: vec![0; crate::MAX_AGENT_RESPONSE_PROTO_BYTES as usize],
                    ..Default::default()
                }],
                ..Default::default()
            },
            PublicOperation::QueryEvents,
        )
        .expect_err("response budget must include protobuf framing");
        assert_public_detail(
            &error,
            "aster.application.v1alpha1.PublicErrorDetail",
            ErrorCode::ResourceExhausted,
            api::PublicErrorReason::ResourceExhaustion,
            "query_events",
            true,
        );
    }

    #[test]
    fn status_reports_configured_effective_mode_and_capacity_headroom() {
        let response = status_response(
            [0x11; 32],
            [0x22; 32],
            EventEmissionPolicy::Normal,
            None,
            SelectedEventStatus {
                event_operation_audit: Default::default(),
                sync: NodeEventSyncStatus::Offline,
                authenticated_contacts: 0,
                failed_contact_attempts: 0,
                peers: Vec::new(),
                emission_policy: EventEmissionPolicy::ReceiveOnly,
                store_usage: AggregateStoreUsage::default(),
                store_limits: StoreLimits::new(10_000, 64 * 1024 * 1024).expect("limits"),
                event_operation_capacity:
                    aster_node::application::EventOperationCapacity::from_legacy_inspection(
                        Default::default(),
                        aster_redb_store::EventOperationLimits::DEFAULT,
                    ),
                event_operation_rolling_accept_rate: 0.0,
                event_operation_estimated_seconds_to_exhaustion: 0,
                pending_deliveries: 0,
            },
            Some(BlobCapacityStatus {
                reserved_bytes: 11,
                byte_limit: 100,
                variants: 2,
                variant_limit: 10,
                expected_chunks: 3,
                chunk_limit: 20,
                pending_sources: 4,
                network_staging_bytes: 5,
                bytes_exhausted: false,
                variants_exhausted: false,
                chunks_exhausted: false,
            }),
        );

        assert_eq!(response.configured_emission_mode, api::EmissionMode::Normal);
        assert_eq!(
            response.effective_emission_mode,
            api::EmissionMode::ReceiveOnly
        );
        assert_eq!(
            response.store_capacity.as_option(),
            Some(&api::StoreCapacityStatus {
                items: 0,
                item_limit: 10_000,
                payload_bytes: 0,
                payload_byte_limit: 64 * 1024 * 1024,
                ..Default::default()
            })
        );
        assert_eq!(
            response.blob_capacity.as_option(),
            Some(&api::BlobCapacityStatus {
                reserved_bytes: 11,
                byte_limit: 100,
                variants: 2,
                variant_limit: 10,
                expected_chunks: 3,
                chunk_limit: 20,
                pending_sources: 4,
                network_staging_bytes: 5,
                ..Default::default()
            })
        );
        assert_eq!(
            response.publish_operation_capacity.as_option(),
            Some(&api::PublishOperationCapacityStatus {
                rows: 0,
                bytes: 0,
                row_hard_limit: 1_000_000,
                byte_hard_limit: 201_326_592,
                profile_boundary: 1_024,
                profile_remaining: 1_024,
                profile_warning: false,
                profile_exhausted: false,
                ordinary_remaining: 990_000,
                emergency_remaining: 10_000,
                warning_state: api::OperationCapacityWarning::Ok.into(),
                ledger_mode: api::PublishOperationLedgerMode::Legacy.into(),
                audit: api::OperationLedgerAuditStatus {
                    state: api::OperationLedgerAudit::Pending.into(),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
        );
        assert_eq!(
            response.delivery_capacity.as_option(),
            Some(&api::DeliveryCapacityStatus {
                pending: 0,
                profile_boundary: 256,
                profile_saturated: false,
                hard_limit: 262_144,
                ..Default::default()
            })
        );
    }

    #[test]
    fn status_reports_ledger_health_and_all_audit_states_without_changing_approved_profile() {
        use aster_node::application::{
            EventOperationAuditStatus, EventOperationCapacity, EventOperationLimits,
            EventOperationStats,
        };
        for (rows, state, scanned, total, expected_state, expected_warning, expected_exhausted) in [
            (
                511,
                EventOperationAuditState::Pending,
                0,
                0,
                api::OperationLedgerAudit::Pending,
                false,
                false,
            ),
            (
                512,
                EventOperationAuditState::Running,
                12,
                520,
                api::OperationLedgerAudit::Running,
                true,
                false,
            ),
            (
                1_023,
                EventOperationAuditState::Complete,
                1_030,
                1_030,
                api::OperationLedgerAudit::Complete,
                true,
                false,
            ),
            (
                1_024,
                EventOperationAuditState::Failed,
                40,
                1_031,
                api::OperationLedgerAudit::Failed,
                true,
                true,
            ),
        ] {
            let response = status_response(
                [0x11; 32],
                [0x22; 32],
                EventEmissionPolicy::Normal,
                None,
                SelectedEventStatus {
                    event_operation_audit: EventOperationAuditStatus {
                        state,
                        scanned,
                        total,
                    },
                    sync: NodeEventSyncStatus::Offline,
                    authenticated_contacts: 0,
                    failed_contact_attempts: 0,
                    peers: Vec::new(),
                    emission_policy: EventEmissionPolicy::Normal,
                    store_usage: AggregateStoreUsage::default(),
                    store_limits: StoreLimits::default(),
                    event_operation_capacity: EventOperationCapacity::from_legacy_inspection(
                        EventOperationStats {
                            records_total: rows,
                            records_active: 7,
                            records_retired: rows - 7,
                            reverse_rows: 7,
                            logical_bytes: 7 * 162 + (rows - 7) * 67,
                        },
                        EventOperationLimits::new(2_000, 400_000, 100).unwrap(),
                    ),
                    event_operation_rolling_accept_rate: 1.5,
                    event_operation_estimated_seconds_to_exhaustion: 123,
                    pending_deliveries: 0,
                },
                None,
            );
            let operations = response.publish_operation_capacity.as_option().unwrap();
            assert_eq!(
                (
                    operations.rows,
                    operations.active_rows,
                    operations.retired_rows,
                    operations.reverse_rows
                ),
                (rows, 7, rows - 7, 7)
            );
            assert_eq!(operations.bytes, 7 * 162 + (rows - 7) * 67);
            assert_eq!(
                (operations.row_hard_limit, operations.byte_hard_limit),
                (2_000, 400_000)
            );
            assert_eq!(operations.profile_boundary, 1_024);
            assert_eq!(operations.profile_remaining, 1_024 - rows);
            assert_eq!(
                (operations.profile_warning, operations.profile_exhausted),
                (expected_warning, expected_exhausted)
            );
            assert_eq!(
                (
                    operations.ordinary_remaining,
                    operations.emergency_remaining
                ),
                (1_900 - rows, 100)
            );
            assert_eq!(operations.warning_state, api::OperationCapacityWarning::Ok);
            assert_eq!(
                operations.ledger_mode,
                api::PublishOperationLedgerMode::Legacy
            );
            assert_eq!(
                (
                    operations.rolling_accept_rate,
                    operations.estimated_seconds_to_exhaustion
                ),
                (1.5, 123)
            );
            let audit = operations.audit.as_option().unwrap();
            assert_eq!(audit.state, expected_state);
            assert_eq!((audit.scanned, audit.total), (scanned, total));
        }
    }

    #[cfg(all(feature = "client", feature = "server"))]
    #[test]
    fn publish_events_preserves_order_and_keeps_item_failures_in_band_over_http2() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let state = TestState::new();
            let mission = UnprotectedReferenceMission::from_bytes(
                include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle")
                    .to_vec(),
            )
            .expect("load disposable public test mission");
            let node = start_node(NodeConfig {
                state: state.0.clone(),
                bind: "127.0.0.1:0".parse().expect("mesh bind"),
                mission,
                peers: Vec::new(),
                mutable_interests: MutableSourceInterests::default(),
                sync_interval: Duration::from_millis(50),
                run_for: None,
                application: NodeApplication::Relay,
            })
            .await
            .expect("start real selected node");

            let agent = BoundAgent::bind("127.0.0.1:0".parse().expect("agent bind"))
                .await
                .expect("bind agent");
            let address = agent.local_addr().expect("agent address");
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let token = ClientToken::from_bytes(TEST_TOKEN.to_vec()).expect("valid test token");
            let server = tokio::spawn(agent.serve(node.selected_events(), token, shutdown_rx));
            let base_uri = format!("http://{address}");

            for (protocol_index, protocol) in
                [Protocol::Connect, Protocol::Grpc].into_iter().enumerate()
            {
                let transport =
                    Http2Connection::connect_plaintext(base_uri.parse().expect("HTTP/2 URI"))
                        .await
                        .expect("connect HTTP/2 transport")
                        .shared(8);
                let client = api::AsterApplicationServiceClient::new(
                    transport,
                    ClientConfig::new(base_uri.parse().expect("client URI"))
                        .with_protocol(protocol)
                        .with_default_header(
                            "authorization",
                            format!("Bearer {}", String::from_utf8_lossy(TEST_TOKEN)),
                        ),
                );
                let publication_client = format!("http2-fixture-{protocol_index}").into_bytes();
                let snapshot = client
                    .begin_event_publication_session(api::BeginEventPublicationSessionRequest {
                        client_id: publication_client.clone(),
                        expected_session: 0,
                        claim_nonce: b"initial-fixture-claim".to_vec(),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_owned();
                client
                    .complete_event_publication_recovery(
                        api::CompleteEventPublicationRecoveryRequest {
                            client_id: publication_client.clone(),
                            session: snapshot.session,
                            snapshot_revision: snapshot.snapshot_revision,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                let mut stream = client
                    .publish_numbered_events()
                    .await
                    .expect("open publication stream");
                let valid = |suffix: u8| api::PublishNumberedEventsRequest {
                    publication: api::PublishNumberedEventRequest {
                        client_id: publication_client.clone(),
                        session: snapshot.session,
                        operation_sequence: u64::from(suffix),
                        topic: "chat.events".to_owned(),
                        scope: "mission/team/alpha".to_owned(),
                        priority: api::Priority::Routine.into(),
                        logical_key: vec![suffix],
                        payload: vec![suffix],
                        ..Default::default()
                    }
                    .into(),
                    ..Default::default()
                };
                stream.send(valid(1)).await.expect("send first publication");
                stream
                    .send(api::PublishNumberedEventsRequest {
                        publication: api::PublishNumberedEventRequest {
                            client_id: publication_client.clone(),
                            session: snapshot.session,
                            operation_sequence: 2,
                            topic: "non canonical secret topic".to_owned(),
                            scope: "mission/team/alpha".to_owned(),
                            priority: api::Priority::Routine.into(),
                            payload: b"must-not-be-echoed".to_vec(),
                            ..Default::default()
                        }
                        .into(),
                        ..Default::default()
                    })
                    .await
                    .expect("send malformed publication");
                stream
                    .send(api::PublishNumberedEventsRequest {
                        publication: api::PublishNumberedEventRequest {
                            client_id: publication_client.clone(),
                            session: snapshot.session,
                            operation_sequence: 1,
                            topic: "chat.events".to_owned(),
                            scope: "mission/team/alpha".to_owned(),
                            priority: api::Priority::Routine.into(),
                            logical_key: vec![1],
                            payload: b"changed intent".to_vec(),
                            ..Default::default()
                        }
                        .into(),
                        ..Default::default()
                    })
                    .await
                    .expect("send conflicting publication");
                stream
                    .send(valid(2))
                    .await
                    .expect("send trailing publication");
                stream.close_send();

                let first = stream
                    .message::<api::PublishNumberedEventsResponse>()
                    .await
                    .expect("first response")
                    .expect("first item")
                    .to_owned_message();
                let second = stream
                    .message::<api::PublishNumberedEventsResponse>()
                    .await
                    .expect("second response")
                    .expect("second item")
                    .to_owned_message();
                let third = stream
                    .message::<api::PublishNumberedEventsResponse>()
                    .await
                    .expect("third response")
                    .expect("third item")
                    .to_owned_message();
                let fourth = stream
                    .message::<api::PublishNumberedEventsResponse>()
                    .await
                    .expect("fourth response")
                    .expect("fourth item")
                    .to_owned_message();
                assert!(
                    matches!(
                        first.outcome,
                        Some(api::publish_numbered_events_response::Outcome::Published(_))
                    ),
                    "first response: {first:?}"
                );
                let failure = match second.outcome {
                    Some(api::publish_numbered_events_response::Outcome::Failure(failure)) => {
                        failure
                    }
                    other => panic!("expected ordered in-band failure, got {other:?}"),
                };
                assert_eq!(failure.reason, api::PublicErrorReason::MalformedInput);
                assert_eq!(failure.operation, "publish_numbered_events");
                assert!(!failure.retryable);
                assert!(!format!("{failure:?}").contains("must-not-be-echoed"));
                let conflict = match third.outcome {
                    Some(api::publish_numbered_events_response::Outcome::Failure(failure)) => {
                        failure
                    }
                    other => panic!("expected ordered conflict failure, got {other:?}"),
                };
                assert_eq!(
                    conflict.reason,
                    api::PublicErrorReason::OperationKeyConflict
                );
                assert_eq!(conflict.operation, "publish_numbered_events");
                assert!(!conflict.retryable);
                assert!(matches!(
                    fourth.outcome,
                    Some(api::publish_numbered_events_response::Outcome::Published(_))
                ));
                assert!(
                    stream
                        .message::<api::PublishNumberedEventsResponse>()
                        .await
                        .expect("clean stream completion")
                        .is_none()
                );
            }

            let sdk_transport =
                Http2Connection::connect_plaintext(base_uri.parse().expect("SDK HTTP/2 URI"))
                    .await
                    .expect("connect SDK HTTP/2 transport")
                    .shared(8);
            let sdk_client = api::AsterApplicationServiceClient::new(
                sdk_transport,
                ClientConfig::new(base_uri.parse().expect("SDK client URI"))
                    .with_protocol(Protocol::Connect)
                    .with_default_header(
                        "authorization",
                        format!("Bearer {}", String::from_utf8_lossy(TEST_TOKEN)),
                    ),
            );
            let journal_path = state.0.join("sdk-publication.redb");
            PublicationJournal::initialize(&journal_path, b"http2-sdk-fixture").unwrap();
            let sdk =
                NumberedEventSdk::open(sdk_client, &journal_path, b"http2-sdk-fixture").unwrap();
            sdk.recover().await.unwrap();
            let sequences = (0_u8..8)
                .map(|suffix| {
                    sdk.journal_publication(api::PublishNumberedEventRequest {
                        topic: "chat.events".to_owned(),
                        scope: "mission/team/alpha".to_owned(),
                        priority: api::Priority::Routine.into(),
                        logical_key: vec![suffix],
                        payload: vec![suffix],
                        ..Default::default()
                    })
                    .unwrap()
                })
                .collect::<Vec<_>>();
            let sdk_results = sdk.publish_journaled_pipeline(&sequences, 2).await.unwrap();
            assert_eq!(sdk_results.len(), PUBLISH_EVENTS_WINDOW);

            let grpc_web_client = api::AsterApplicationServiceClient::new(
                HttpClient::plaintext(),
                ClientConfig::new(base_uri.parse().expect("gRPC-Web client URI"))
                    .with_protocol(Protocol::GrpcWeb)
                    .with_default_header(
                        "authorization",
                        format!("Bearer {}", String::from_utf8_lossy(TEST_TOKEN)),
                    ),
            );
            let mut grpc_web_stream = grpc_web_client
                .publish_numbered_events()
                .await
                .expect("gRPC-Web call initializes lazily");
            let rejected_publication = api::PublishNumberedEventRequest {
                client_id: b"web-fixture".to_vec(),
                session: 1,
                operation_sequence: 1,
                topic: "chat.events".to_owned(),
                scope: "mission/team/alpha".to_owned(),
                priority: api::Priority::Routine.into(),
                logical_key: b"rejected-then-fallback".to_vec(),
                payload: b"same publication".to_vec(),
                ..Default::default()
            };
            grpc_web_stream
                .send(api::PublishNumberedEventsRequest {
                    publication: rejected_publication.clone().into(),
                    ..Default::default()
                })
                .await
                .expect("buffer rejected gRPC-Web request");
            grpc_web_stream.close_send();
            let grpc_web_error = grpc_web_stream
                .message::<api::PublishNumberedEventsResponse>()
                .await
                .expect_err("gRPC-Web request streaming must fail closed");
            assert_eq!(grpc_web_error.code, ErrorCode::Unimplemented);

            let web_id = b"web-fixture".to_vec();
            let snapshot = grpc_web_client
                .begin_event_publication_session(api::BeginEventPublicationSessionRequest {
                    client_id: web_id.clone(),
                    claim_nonce: b"initial-web-claim".to_vec(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_owned();
            grpc_web_client
                .complete_event_publication_recovery(api::CompleteEventPublicationRecoveryRequest {
                    client_id: web_id.clone(),
                    session: snapshot.session,
                    snapshot_revision: snapshot.snapshot_revision,
                    ..Default::default()
                })
                .await
                .unwrap();
            for suffix in 0_u8..8 {
                let result = grpc_web_client
                    .publish_numbered_event(api::PublishNumberedEventRequest {
                        client_id: web_id.clone(),
                        session: snapshot.session,
                        operation_sequence: u64::from(suffix) + 1,
                        topic: "chat.events".to_owned(),
                        scope: "mission/team/alpha".to_owned(),
                        priority: api::Priority::Routine.into(),
                        logical_key: vec![suffix],
                        payload: vec![suffix],
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_owned();
                assert!(result.inserted);
            }

            shutdown_tx.send(true).expect("request agent shutdown");
            tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("agent shutdown timeout")
                .expect("agent task")
                .expect("agent serve");
            node.shutdown().await.expect("node shutdown");
        });
    }

    #[cfg(all(feature = "client", feature = "server"))]
    #[test]
    fn public_detail_decodes_after_connect_grpc_and_grpc_web_transport() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let state = TestState::new();
            let mission = UnprotectedReferenceMission::from_bytes(
                include_bytes!("../../../bindings/testdata/non-production-provisioning.bundle")
                    .to_vec(),
            )
            .expect("load disposable public test mission");
            let node = start_node(NodeConfig {
                state: state.0.clone(),
                bind: "127.0.0.1:0".parse().expect("mesh bind"),
                mission,
                peers: Vec::new(),
                mutable_interests: MutableSourceInterests::default(),
                sync_interval: Duration::from_millis(50),
                run_for: None,
                application: NodeApplication::Relay,
            })
            .await
            .expect("start real selected node");

            let agent = BoundAgent::bind("127.0.0.1:0".parse().expect("agent bind"))
                .await
                .expect("bind agent");
            let address = agent.local_addr().expect("agent address");
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let token = ClientToken::from_bytes(TEST_TOKEN.to_vec()).expect("valid test token");
            let server = tokio::spawn(agent.serve(node.selected_events(), token, shutdown_rx));
            let base_uri = format!("http://{address}");

            for (protocol, expected_type_url) in [
                (
                    Protocol::Connect,
                    <api::PublicErrorDetail as buffa::MessageName>::FULL_NAME,
                ),
                (Protocol::GrpcWeb, api::PublicErrorDetail::TYPE_URL),
            ] {
                let client = api::AsterApplicationServiceClient::new(
                    HttpClient::plaintext(),
                    ClientConfig::new(base_uri.parse().expect("client URI"))
                        .with_protocol(protocol)
                        .with_default_header(
                            "authorization",
                            format!("Bearer {}", String::from_utf8_lossy(TEST_TOKEN)),
                        ),
                );
                let error = client
                    .publish_numbered_event(api::PublishNumberedEventRequest {
                        client_id: b"error-fixture".to_vec(),
                        session: 1,
                        operation_sequence: 1,
                        topic: "transport canary topic".to_owned(),
                        scope: "mission/team/alpha".to_owned(),
                        priority: api::Priority::Routine.into(),
                        ..Default::default()
                    })
                    .await
                    .expect_err("malformed topic must fail");
                assert_public_detail(
                    &error,
                    expected_type_url,
                    ErrorCode::InvalidArgument,
                    api::PublicErrorReason::MalformedInput,
                    "publish_numbered_event",
                    false,
                );
                assert!(!format!("{error:?}").contains("transport canary topic"));
            }

            let grpc =
                Http2Connection::connect_plaintext(base_uri.parse().expect("gRPC transport URI"))
                    .await
                    .expect("connect gRPC HTTP/2 transport")
                    .shared(8);
            let grpc_client = api::AsterApplicationServiceClient::new(
                grpc,
                ClientConfig::new(base_uri.parse().expect("gRPC client URI"))
                    .with_protocol(Protocol::Grpc)
                    .with_default_header(
                        "authorization",
                        format!("Bearer {}", String::from_utf8_lossy(TEST_TOKEN)),
                    ),
            );
            let error = grpc_client
                .publish_numbered_event(api::PublishNumberedEventRequest {
                    client_id: b"error-fixture".to_vec(),
                    session: 1,
                    operation_sequence: 1,
                    topic: "transport canary topic".to_owned(),
                    scope: "mission/team/alpha".to_owned(),
                    priority: api::Priority::Routine.into(),
                    ..Default::default()
                })
                .await
                .expect_err("malformed topic must fail");
            assert_public_detail(
                &error,
                api::PublicErrorDetail::TYPE_URL,
                ErrorCode::InvalidArgument,
                api::PublicErrorReason::MalformedInput,
                "publish_numbered_event",
                false,
            );
            assert!(!format!("{error:?}").contains("transport canary topic"));

            shutdown_tx.send(true).expect("request agent shutdown");
            tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("agent shutdown timeout")
                .expect("agent task")
                .expect("agent serve");
            node.shutdown().await.expect("node shutdown");
        });
    }
}
