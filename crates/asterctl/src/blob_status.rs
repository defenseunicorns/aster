use crate::{api, auth::Token, client, remote_progress, validation};
use std::{future::Future, net::SocketAddr, time::Duration};

pub const HELP: &str = "Usage: asterctl (--token TOKEN | --token-file PATH) [OPTIONS] blob status
                --publication-id ID --topic TOPIC --scope SCOPE [OPTIONS]

Inspect local Blob state. Use remote progress to request receiver save progress.

OPTIONS:
      --publication-id ID  Publication ID as Base64-encoded 32 bytes (required)
      --topic TOPIC        Exact Blob topic (required)
      --scope SCOPE        Exact Blob scope (required)
      --wait               Wait for local state, or keep remote progress until stopped
      --poll-ms N          Poll interval, 100–60000 ms (default: 1000; requires --wait)
      --remote-progress    Request receiver progress
      --remote-progress-interval N Request interval, 1–60 seconds (default: 1)
      --remote-progress-ttl-ms N   Request life, 100–86400000 ms
      --remote-progress-timeout N  Stop after 1–86400 seconds
      --help               Show this help

See asterctl --help for global options.
Without --remote-progress, status stays local and creates no progress traffic.
A durable Blob needs --remote-progress-ttl-ms for remote progress.
Remote progress uses normal Event topic aster.blob-progress.v1.
The mission must grant this topic. Each agent needs one normal subscription for it.
Remote progress stops on receiver completion or timeout. --wait retries and stops only on Ctrl-C.
If no receiver reports, the command waits for the full timeout.
Remote timeout, including no reports, exits successfully.
Early completion needs at least one reporter and all reporters at 100%.
The receiver view is bounded. Extra receiver reports can make the command wait for the timeout.
The global timeout bounds request acceptance. The remote timeout starts after acceptance.
The remote timeout defaults to the global timeout. Do not use it with --wait.
Remote options require --remote-progress. --poll-ms is for local wait only.
Run remote status against the agent that published the Blob.
Human live progress uses stderr. Final output uses stdout.
Remote JSON uses NDJSON.
";

const DEFAULT_POLL_MS: u64 = 1_000;
#[derive(Debug, PartialEq)]
pub struct Status {
    publication_id: Vec<u8>,
    topic: String,
    scope: String,
    wait: bool,
    poll_ms: u64,
    poll_explicit: bool,
    remote_progress: remote_progress::Selection,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            publication_id: Vec::new(),
            topic: String::new(),
            scope: String::new(),
            wait: false,
            poll_ms: DEFAULT_POLL_MS,
            poll_explicit: false,
            remote_progress: remote_progress::Selection::default(),
        }
    }
}

impl Status {
    pub fn set_option(&mut self, name: &str, value: String) -> Result<(), &'static str> {
        match name {
            "--publication-id" => {
                let publication_id = validation::identity(&value)
                    .filter(|bytes| bytes.iter().any(|byte| *byte != 0))
                    .ok_or("publication ID must be a nonzero Base64-encoded 32-byte ID")?;
                self.publication_id = publication_id;
            }
            "--topic" => {
                validation::topic(&value)?;
                self.topic = value;
            }
            "--scope" => {
                validation::scope(&value)?;
                self.scope = value;
            }
            "--poll-ms" => {
                self.poll_ms = value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit())
                    .then(|| value.parse::<u64>().ok())
                    .flatten()
                    .filter(|value| (100..=60_000).contains(value))
                    .ok_or("poll interval must be an integer from 100 to 60000 milliseconds")?;
                self.poll_explicit = true;
            }
            "--remote-progress-interval"
            | "--remote-progress-ttl-ms"
            | "--remote-progress-timeout" => self.remote_progress.set_option(name, &value)?,
            _ => unreachable!("Blob status option"),
        }
        Ok(())
    }

    pub fn set_wait(&mut self) {
        self.wait = true;
    }

    pub fn set_remote_progress(&mut self) {
        self.remote_progress.request();
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.publication_id.is_empty() {
            return Err("--publication-id is required; see blob status --help");
        }
        if self.topic.is_empty() {
            return Err("--topic is required; see blob status --help");
        }
        if self.scope.is_empty() {
            return Err("--scope is required; see blob status --help");
        }
        if self.poll_explicit && !self.wait {
            return Err("--poll-ms requires --wait");
        }
        if self.remote_progress.requested() && self.poll_explicit {
            return Err("--poll-ms is not valid with --remote-progress");
        }
        self.remote_progress.validate(self.wait)?;
        Ok(())
    }

    pub fn into_parts(
        self,
    ) -> (
        api::InspectBlobPublicationRequest,
        bool,
        Duration,
        Option<Duration>,
    ) {
        let remote_progress_request =
            self.remote_progress
                .requested()
                .then(|| api::BlobRemoteProgressRequest {
                    interval_ms: self.remote_progress.interval_ms(),
                    ttl_ms: self.remote_progress.ttl_ms(),
                    ..Default::default()
                });
        (
            api::InspectBlobPublicationRequest {
                publication_id: self.publication_id,
                topic: self.topic,
                scope: self.scope,
                remote_progress_request: remote_progress_request.into(),
                include_remote_progress: self.remote_progress.requested(),
                ..Default::default()
            },
            self.wait,
            if self.remote_progress.requested() {
                self.remote_progress.interval()
            } else {
                Duration::from_millis(self.poll_ms)
            },
            self.remote_progress.timeout(),
        )
    }
}

#[derive(Debug)]
pub struct Error {
    message: String,
    last: Option<Box<api::InspectBlobPublicationResponse>>,
    stopped: bool,
}

impl Error {
    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn last(&self) -> Option<&api::InspectBlobPublicationResponse> {
        self.last.as_deref()
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    fn stopped() -> Self {
        Self {
            message: String::new(),
            last: None,
            stopped: true,
        }
    }
}

pub async fn run(
    address: SocketAddr,
    token: &Token,
    request: api::InspectBlobPublicationRequest,
    wait: bool,
    poll: Duration,
    timeout: Duration,
) -> Result<api::InspectBlobPublicationResponse, Error> {
    let client = client::query_client(address, token, timeout);
    wait_with_deadline(
        move || {
            let client = client.clone();
            let request = request.clone();
            async move { client::inspect_blob_publication(&client, request).await }
        },
        wait,
        poll,
        timeout,
    )
    .await
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteOutcome {
    Complete,
    TimedOut,
    Expired,
    Unavailable,
    Stopped,
}

pub struct RemoteRun {
    pub response: api::InspectBlobPublicationResponse,
    pub outcome: RemoteOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RemoteOptions {
    pub wait: bool,
    pub poll: Duration,
    pub per_rpc_timeout: Duration,
    pub timeout: Option<Duration>,
}

fn renewal_deadline(started_at: tokio::time::Instant, ttl_ms: u64) -> tokio::time::Instant {
    started_at + Duration::from_millis(ttl_ms.max(2) / 2)
}

pub async fn run_remote_with_updates<Observe>(
    address: SocketAddr,
    token: &Token,
    request: api::InspectBlobPublicationRequest,
    options: RemoteOptions,
    observe: Observe,
) -> Result<RemoteRun, Error>
where
    Observe: FnMut(&api::InspectBlobPublicationResponse) -> Result<(), String>,
{
    let client = client::query_client(address, token, options.per_rpc_timeout);
    collect_remote(
        request,
        options,
        move |request| {
            let client = client.clone();
            async move { client::inspect_blob_publication(&client, request).await }
        },
        observe,
        async {
            let _ = tokio::signal::ctrl_c().await;
        },
    )
    .await
}

async fn collect_remote<Inspect, InspectFuture, Observe, Stop>(
    mut request: api::InspectBlobPublicationRequest,
    options: RemoteOptions,
    mut inspect: Inspect,
    mut observe: Observe,
    stop: Stop,
) -> Result<RemoteRun, Error>
where
    Inspect: FnMut(api::InspectBlobPublicationRequest) -> InspectFuture,
    InspectFuture: Future<Output = Result<api::InspectBlobPublicationResponse, String>>,
    Observe: FnMut(&api::InspectBlobPublicationResponse) -> Result<(), String>,
    Stop: Future<Output = ()>,
{
    let renewal_request = request.remote_progress_request.as_option().cloned();
    tokio::pin!(stop);
    let (mut response, initial_request_started_at) = loop {
        let request_started_at = tokio::time::Instant::now();
        let call = tokio::time::timeout(options.per_rpc_timeout, inspect(request.clone()));
        tokio::pin!(call);
        let result = if options.wait {
            tokio::select! {
                result = &mut call => result,
                () = &mut stop => return Err(Error::stopped()),
            }
        } else {
            call.await
        };
        match result {
            Ok(Ok(response)) => break (response, request_started_at),
            Ok(Err(message)) if !options.wait => {
                return Err(Error {
                    message,
                    last: None,
                    stopped: false,
                });
            }
            Err(_) if !options.wait => {
                return Err(Error {
                    message: "InspectBlobPublication deadline exceeded".to_owned(),
                    last: None,
                    stopped: false,
                });
            }
            Ok(Err(_)) | Err(_) => {
                tokio::select! {
                    () = tokio::time::sleep(options.poll) => {}
                    () = &mut stop => return Err(Error::stopped()),
                }
            }
        }
    };
    if !options.wait {
        let Some(initial) = response.remote_progress.as_option() else {
            return Ok(RemoteRun {
                response,
                outcome: RemoteOutcome::Unavailable,
            });
        };
        if let Some(outcome) = terminal_remote_outcome(&response, false)
            && (!initial.request_accepted || outcome == RemoteOutcome::Complete)
        {
            return Ok(RemoteRun { response, outcome });
        }
    }
    observe(&response).map_err(|message| Error {
        message,
        last: Some(Box::new(response.clone())),
        stopped: false,
    })?;
    let deadline = (!options.wait)
        .then(|| tokio::time::Instant::now() + options.timeout.unwrap_or(options.per_rpc_timeout));
    let mut renewal_at = options.wait.then(|| {
        response
            .remote_progress
            .as_option()
            .map_or_else(tokio::time::Instant::now, |progress| {
                if progress.request_accepted {
                    renewal_deadline(
                        initial_request_started_at,
                        progress.effective_request_ttl_ms,
                    )
                } else {
                    tokio::time::Instant::now() + options.poll
                }
            })
    });
    request.remote_progress_request = buffa::MessageField::none();
    request.include_remote_progress = true;
    loop {
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return Ok(RemoteRun {
                response,
                outcome: RemoteOutcome::TimedOut,
            });
        }
        let now = tokio::time::Instant::now();
        let mut delay = options.poll;
        if let Some(deadline) = deadline {
            delay = delay.min(deadline.saturating_duration_since(now));
        }
        if let Some(renewal_at) = renewal_at {
            delay = delay.min(renewal_at.saturating_duration_since(now));
        }
        if options.wait {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = &mut stop => {
                    return Ok(RemoteRun { response, outcome: RemoteOutcome::Stopped });
                }
            }
        } else {
            tokio::time::sleep(delay).await;
        }
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return Ok(RemoteRun {
                response,
                outcome: RemoteOutcome::TimedOut,
            });
        }
        let renewing = renewal_at.is_some_and(|due| tokio::time::Instant::now() >= due);
        request.remote_progress_request = if renewing {
            renewal_request.clone().into()
        } else {
            buffa::MessageField::none()
        };
        let call_timeout = deadline.map_or(options.per_rpc_timeout, |deadline| {
            options
                .per_rpc_timeout
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()))
        });
        let request_started_at = tokio::time::Instant::now();
        let call = tokio::time::timeout(call_timeout, inspect(request.clone()));
        tokio::pin!(call);
        let call_result = if options.wait {
            tokio::select! {
                result = &mut call => result,
                () = &mut stop => {
                    return Ok(RemoteRun { response, outcome: RemoteOutcome::Stopped });
                }
            }
        } else {
            call.await
        };
        let next = match call_result {
            Ok(Ok(next)) => next,
            Ok(Err(_)) | Err(_) => {
                if options.wait && renewing {
                    renewal_at = Some(tokio::time::Instant::now() + options.poll);
                }
                continue;
            }
        };
        let changed = response.remote_progress != next.remote_progress;
        response = next;
        if renewing {
            let progress = response.remote_progress.as_option();
            if progress.is_none_or(|progress| !progress.request_accepted) {
                if options.wait {
                    renewal_at = Some(tokio::time::Instant::now() + options.poll);
                } else {
                    return Ok(RemoteRun {
                        response,
                        outcome: RemoteOutcome::Unavailable,
                    });
                }
            } else if let Some(progress) = progress {
                renewal_at = Some(renewal_deadline(
                    request_started_at,
                    progress.effective_request_ttl_ms,
                ));
            }
        }
        if !options.wait
            && remote_outcome(&response).is_some_and(|outcome| outcome == RemoteOutcome::Complete)
        {
            return Ok(RemoteRun {
                response,
                outcome: RemoteOutcome::Complete,
            });
        }
        if changed {
            observe(&response).map_err(|message| Error {
                message,
                last: Some(Box::new(response.clone())),
                stopped: false,
            })?;
        }
    }
}

fn terminal_remote_outcome(
    response: &api::InspectBlobPublicationResponse,
    wait: bool,
) -> Option<RemoteOutcome> {
    (!wait).then(|| remote_outcome(response)).flatten()
}

fn remote_outcome(response: &api::InspectBlobPublicationResponse) -> Option<RemoteOutcome> {
    match response
        .remote_progress
        .as_option()
        .and_then(|progress| progress.state.as_known())
    {
        Some(api::BlobRemoteProgressState::Active) => None,
        Some(api::BlobRemoteProgressState::Complete) => Some(RemoteOutcome::Complete),
        Some(api::BlobRemoteProgressState::Expired) => Some(RemoteOutcome::Expired),
        Some(api::BlobRemoteProgressState::Unavailable) | None => Some(RemoteOutcome::Unavailable),
        Some(api::BlobRemoteProgressState::Unspecified) => Some(RemoteOutcome::Unavailable),
    }
}

async fn wait_with_deadline<Inspect, InspectFuture>(
    mut inspect: Inspect,
    wait: bool,
    poll: Duration,
    timeout: Duration,
) -> Result<api::InspectBlobPublicationResponse, Error>
where
    Inspect: FnMut() -> InspectFuture,
    InspectFuture: Future<Output = Result<api::InspectBlobPublicationResponse, String>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = None;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(deadline_error(last));
        }
        let response = tokio::time::timeout(remaining, inspect())
            .await
            .map_err(|_| deadline_error(last.clone()))?
            .map_err(|message| Error {
                message,
                last: last.clone().map(Box::new),
                stopped: false,
            })?;
        if last
            .as_ref()
            .is_some_and(|previous| !progress_is_monotonic(previous, &response))
        {
            return Err(Error {
                message: "InspectBlobPublication failed: status regressed or totals changed"
                    .to_owned(),
                last: last.map(Box::new),
                stopped: false,
            });
        }
        let phase = response.phase.as_known().expect("validated phase");
        last = Some(response.clone());
        if !wait || phase == api::BlobPublicationPhase::Available {
            return Ok(response);
        }
        if phase == api::BlobPublicationPhase::ExpiredOrRetired {
            return Err(Error {
                message: "Blob publication expired or was retired".to_owned(),
                last: last.map(Box::new),
                stopped: false,
            });
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(deadline_error(last));
        }
        tokio::time::sleep(poll.min(remaining)).await;
    }
}

fn progress_is_monotonic(
    previous: &api::InspectBlobPublicationResponse,
    current: &api::InspectBlobPublicationResponse,
) -> bool {
    if previous.publication_id != current.publication_id {
        return false;
    }
    let previous_phase = previous.phase.as_known().expect("validated phase");
    let current_phase = current.phase.as_known().expect("validated phase");
    if matches!(current_phase, api::BlobPublicationPhase::ExpiredOrRetired) {
        return true;
    }
    if previous_phase == api::BlobPublicationPhase::Missing {
        return true;
    }
    previous.plaintext_total_bytes == current.plaintext_total_bytes
        && previous.transfer_total_bytes == current.transfer_total_bytes
        && previous.total_units == current.total_units
        && previous.durable_plaintext_bytes <= current.durable_plaintext_bytes
        && previous.durable_transfer_bytes <= current.durable_transfer_bytes
        && previous.durable_units <= current.durable_units
        && phase_rank(previous_phase) <= phase_rank(current_phase)
}

const fn phase_rank(phase: api::BlobPublicationPhase) -> u8 {
    match phase {
        api::BlobPublicationPhase::Unspecified => 0,
        api::BlobPublicationPhase::Missing => 1,
        api::BlobPublicationPhase::AwaitingData => 2,
        api::BlobPublicationPhase::Receiving => 3,
        api::BlobPublicationPhase::ReadyToFinalize => 4,
        api::BlobPublicationPhase::Available => 5,
        api::BlobPublicationPhase::ExpiredOrRetired => 6,
    }
}

fn deadline_error(last: Option<api::InspectBlobPublicationResponse>) -> Error {
    let final_state = last
        .as_ref()
        .and_then(|response| response.phase.as_known())
        .map_or("none", phase_name);
    Error {
        message: format!(
            "InspectBlobPublication deadline exceeded; final observed state: {final_state}"
        ),
        last: last.map(Box::new),
        stopped: false,
    }
}

fn phase_name(phase: api::BlobPublicationPhase) -> &'static str {
    match phase {
        api::BlobPublicationPhase::Unspecified => "unspecified",
        api::BlobPublicationPhase::Missing => "missing",
        api::BlobPublicationPhase::AwaitingData => "awaiting-data",
        api::BlobPublicationPhase::Receiving => "receiving",
        api::BlobPublicationPhase::ReadyToFinalize => "ready-to-finalize",
        api::BlobPublicationPhase::Available => "available",
        api::BlobPublicationPhase::ExpiredOrRetired => "expired-or-retired",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    fn response(phase: api::BlobPublicationPhase) -> api::InspectBlobPublicationResponse {
        api::InspectBlobPublicationResponse {
            publication_id: vec![1; 32],
            phase: phase.into(),
            blob_id: (phase == api::BlobPublicationPhase::Available).then(|| vec![2; 32]),
            ..Default::default()
        }
    }

    fn remote_response(
        state: api::BlobRemoteProgressState,
        request_accepted: bool,
        ttl_ms: u64,
    ) -> api::InspectBlobPublicationResponse {
        api::InspectBlobPublicationResponse {
            publication_id: vec![1; 32],
            phase: api::BlobPublicationPhase::Available.into(),
            remote_progress: buffa::MessageField::some(api::BlobRemoteProgressView {
                request_accepted,
                effective_request_ttl_ms: ttl_ms,
                state: state.into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn remote_request() -> api::InspectBlobPublicationRequest {
        api::InspectBlobPublicationRequest {
            publication_id: vec![1; 32],
            topic: "payload".to_owned(),
            scope: "mission/data".to_owned(),
            remote_progress_request: buffa::MessageField::some(api::BlobRemoteProgressRequest {
                interval_ms: 100,
                ttl_ms: Some(1_000),
                ..Default::default()
            }),
            include_remote_progress: true,
            ..Default::default()
        }
    }

    fn remote_options(wait: bool, timeout: Option<Duration>) -> RemoteOptions {
        RemoteOptions {
            wait,
            poll: Duration::from_millis(100),
            per_rpc_timeout: Duration::from_secs(1),
            timeout,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn remote_timeout_keeps_the_last_known_view() {
        let result = collect_remote(
            remote_request(),
            remote_options(false, Some(Duration::from_millis(250))),
            |request| async move {
                Ok(remote_response(
                    api::BlobRemoteProgressState::Active,
                    request.remote_progress_request.is_set(),
                    1_000,
                ))
            },
            |_| Ok(()),
            std::future::pending(),
        )
        .await
        .expect("timeout result");

        assert_eq!(result.outcome, RemoteOutcome::TimedOut);
        assert!(result.response.remote_progress.is_set());
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_request_reads_the_current_view_until_complete() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = collect_remote(
            remote_request(),
            remote_options(false, Some(Duration::from_millis(250))),
            {
                let calls = Arc::clone(&calls);
                move |_| {
                    let call = calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        Ok(remote_response(
                            if call == 0 {
                                api::BlobRemoteProgressState::Active
                            } else {
                                api::BlobRemoteProgressState::Complete
                            },
                            false,
                            0,
                        ))
                    }
                }
            },
            |_| Ok(()),
            std::future::pending(),
        )
        .await
        .expect("completed result");

        assert_eq!(result.outcome, RemoteOutcome::Complete);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn accepted_remote_request_waits_until_timeout_after_progress_expires() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = collect_remote(
            remote_request(),
            remote_options(false, Some(Duration::from_millis(250))),
            {
                let calls = Arc::clone(&calls);
                move |request| {
                    let call = calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        Ok(remote_response(
                            if call == 0 {
                                api::BlobRemoteProgressState::Active
                            } else {
                                api::BlobRemoteProgressState::Expired
                            },
                            request.remote_progress_request.is_set(),
                            1_000,
                        ))
                    }
                }
            },
            |_| Ok(()),
            std::future::pending(),
        )
        .await
        .expect("timeout result");

        assert_eq!(result.outcome, RemoteOutcome::TimedOut);
        assert!(calls.load(Ordering::Relaxed) >= 3);
    }

    #[tokio::test(start_paused = true)]
    async fn accepted_initial_expired_view_waits_until_timeout() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = collect_remote(
            remote_request(),
            remote_options(false, Some(Duration::from_millis(250))),
            {
                let calls = Arc::clone(&calls);
                move |_| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    async {
                        Ok(remote_response(
                            api::BlobRemoteProgressState::Expired,
                            true,
                            1_000,
                        ))
                    }
                }
            },
            |_| Ok(()),
            std::future::pending(),
        )
        .await
        .expect("timeout result");

        assert_eq!(result.outcome, RemoteOutcome::TimedOut);
        assert!(calls.load(Ordering::Relaxed) >= 3);
    }

    #[tokio::test(start_paused = true)]
    async fn remote_request_retries_temporary_rpc_errors_until_complete() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = collect_remote(
            remote_request(),
            remote_options(false, Some(Duration::from_millis(350))),
            {
                let calls = Arc::clone(&calls);
                move |request| {
                    let call = calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        match call {
                            0 => Ok(remote_response(
                                api::BlobRemoteProgressState::Active,
                                request.remote_progress_request.is_set(),
                                1_000,
                            )),
                            1 => Err("temporary".to_owned()),
                            _ => Ok(remote_response(
                                api::BlobRemoteProgressState::Complete,
                                false,
                                1_000,
                            )),
                        }
                    }
                }
            },
            |_| Ok(()),
            std::future::pending(),
        )
        .await
        .expect("completed result");

        assert_eq!(result.outcome, RemoteOutcome::Complete);
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn remote_wait_renews_at_request_end_and_stops_on_user_request() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let result = collect_remote(
            remote_request(),
            remote_options(true, None),
            {
                let requests = Arc::clone(&requests);
                move |request| {
                    requests
                        .lock()
                        .unwrap()
                        .push(request.remote_progress_request.is_set());
                    async move {
                        Ok(remote_response(
                            api::BlobRemoteProgressState::Active,
                            request.remote_progress_request.is_set(),
                            400,
                        ))
                    }
                }
            },
            |_| Ok(()),
            tokio::time::sleep(Duration::from_millis(450)),
        )
        .await
        .expect("stopped result");

        assert_eq!(result.outcome, RemoteOutcome::Stopped);
        let requests = requests.lock().unwrap();
        assert!(requests.len() >= 3);
        assert!(requests[0]);
        assert!(requests[1..].iter().any(|renewal| *renewal));
    }

    #[tokio::test(start_paused = true)]
    async fn remote_wait_renews_before_request_expiry() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let result = collect_remote(
            remote_request(),
            remote_options(true, None),
            {
                let requests = Arc::clone(&requests);
                move |request| {
                    requests
                        .lock()
                        .unwrap()
                        .push(request.remote_progress_request.is_set());
                    async move {
                        Ok(remote_response(
                            api::BlobRemoteProgressState::Active,
                            request.remote_progress_request.is_set(),
                            400,
                        ))
                    }
                }
            },
            |_| Ok(()),
            tokio::time::sleep(Duration::from_millis(250)),
        )
        .await
        .expect("stopped result");

        assert_eq!(result.outcome, RemoteOutcome::Stopped);
        let requests = requests.lock().unwrap();
        assert!(requests[0]);
        assert!(requests[1..].iter().any(|renewal| *renewal));
    }

    #[tokio::test(start_paused = true)]
    async fn remote_wait_renewal_includes_request_delay() {
        let calls = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let result = collect_remote(
            remote_request(),
            remote_options(true, None),
            {
                let calls = Arc::clone(&calls);
                let requests = Arc::clone(&requests);
                move |request| {
                    let call = calls.fetch_add(1, Ordering::Relaxed);
                    requests
                        .lock()
                        .unwrap()
                        .push(request.remote_progress_request.is_set());
                    async move {
                        if call == 0 {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                        }
                        Ok(remote_response(
                            api::BlobRemoteProgressState::Active,
                            request.remote_progress_request.is_set(),
                            400,
                        ))
                    }
                }
            },
            |_| Ok(()),
            tokio::time::sleep(Duration::from_millis(650)),
        )
        .await
        .expect("stopped result");

        assert_eq!(result.outcome, RemoteOutcome::Stopped);
        let requests = requests.lock().unwrap();
        assert!(requests[0]);
        assert!(requests[1..].iter().any(|renewal| *renewal));
    }

    #[tokio::test(start_paused = true)]
    async fn remote_wait_retries_rpc_errors_until_user_stop() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = collect_remote(
            remote_request(),
            remote_options(true, None),
            {
                let calls = Arc::clone(&calls);
                move |request| {
                    let call = calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        if call < 2 {
                            Err("temporary".to_owned())
                        } else {
                            Ok(remote_response(
                                api::BlobRemoteProgressState::Active,
                                request.remote_progress_request.is_set(),
                                400,
                            ))
                        }
                    }
                }
            },
            |_| Ok(()),
            tokio::time::sleep(Duration::from_millis(350)),
        )
        .await
        .expect("stopped result");

        assert_eq!(result.outcome, RemoteOutcome::Stopped);
        assert!(calls.load(Ordering::Relaxed) >= 3);
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_initial_wait_request_retries_after_poll_interval() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let result = collect_remote(
            remote_request(),
            remote_options(true, None),
            {
                let calls = Arc::clone(&calls);
                move |_| {
                    calls.lock().unwrap().push(tokio::time::Instant::now());
                    async {
                        Ok(remote_response(
                            api::BlobRemoteProgressState::Active,
                            false,
                            0,
                        ))
                    }
                }
            },
            |_| Ok(()),
            tokio::time::sleep(Duration::from_millis(250)),
        )
        .await
        .expect("stopped result");

        assert_eq!(result.outcome, RemoteOutcome::Stopped);
        let calls = calls.lock().unwrap();
        assert!(calls.len() >= 3);
        for pair in calls.windows(2) {
            assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(100));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_renewal_waits_for_the_poll_interval() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let result = collect_remote(
            remote_request(),
            remote_options(true, None),
            {
                let calls = Arc::clone(&calls);
                move |request| {
                    let call = {
                        let mut calls = calls.lock().unwrap();
                        let call = calls.len();
                        calls.push(tokio::time::Instant::now());
                        call
                    };
                    async move {
                        if call == 0 {
                            Ok(remote_response(
                                api::BlobRemoteProgressState::Active,
                                request.remote_progress_request.is_set(),
                                100,
                            ))
                        } else {
                            Err("temporary".to_owned())
                        }
                    }
                }
            },
            |_| Ok(()),
            tokio::time::sleep(Duration::from_millis(350)),
        )
        .await
        .expect("stopped result");

        assert_eq!(result.outcome, RemoteOutcome::Stopped);
        let calls = calls.lock().unwrap();
        assert!(calls.len() >= 3);
        for pair in calls[1..].windows(2) {
            assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(100));
        }
    }

    #[test]
    fn terminal_outcomes_follow_wait_mode() {
        assert_eq!(
            terminal_remote_outcome(
                &remote_response(api::BlobRemoteProgressState::Complete, true, 1_000),
                true,
            ),
            None,
        );
        assert_eq!(
            terminal_remote_outcome(
                &remote_response(api::BlobRemoteProgressState::Complete, true, 1_000),
                false,
            ),
            Some(RemoteOutcome::Complete),
        );
        assert_eq!(
            terminal_remote_outcome(
                &remote_response(api::BlobRemoteProgressState::Expired, false, 0),
                true,
            ),
            None,
        );
    }

    #[test]
    fn wait_retirement_stops_without_another_poll() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(Mutex::new(VecDeque::from([
            response(api::BlobPublicationPhase::Receiving),
            response(api::BlobPublicationPhase::ExpiredOrRetired),
            response(api::BlobPublicationPhase::Available),
        ])));
        let result = runtime.block_on(wait_with_deadline(
            {
                let calls = Arc::clone(&calls);
                let responses = Arc::clone(&responses);
                move || {
                    calls.fetch_add(1, Ordering::Relaxed);
                    let response = responses.lock().unwrap().pop_front().unwrap();
                    async move { Ok(response) }
                }
            },
            true,
            Duration::from_millis(1),
            Duration::from_secs(1),
        ));
        let error = result.expect_err("retirement must be terminal");
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(
            error.last().unwrap().phase,
            api::BlobPublicationPhase::ExpiredOrRetired
        );
    }

    #[test]
    fn wait_deadline_contains_final_state() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let result = runtime.block_on(wait_with_deadline(
            {
                let calls = Arc::clone(&calls);
                move || {
                    let call = calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        if call == 0 {
                            Ok(response(api::BlobPublicationPhase::Receiving))
                        } else {
                            std::future::pending().await
                        }
                    }
                }
            },
            true,
            Duration::from_millis(1),
            Duration::from_millis(20),
        ));
        let error = result.expect_err("global deadline must stop polling");
        assert!(error.message().contains("final observed state: receiving"));
        assert_eq!(
            error.last().unwrap().phase,
            api::BlobPublicationPhase::Receiving
        );
    }

    #[test]
    fn wait_rejects_counter_regression_and_changed_totals() {
        let previous = api::InspectBlobPublicationResponse {
            publication_id: vec![1; 32],
            phase: api::BlobPublicationPhase::Receiving.into(),
            plaintext_total_bytes: 100,
            durable_plaintext_bytes: 50,
            transfer_total_bytes: 120,
            durable_transfer_bytes: 60,
            total_units: 10,
            durable_units: 5,
            ..Default::default()
        };
        assert!(!progress_is_monotonic(
            &previous,
            &api::InspectBlobPublicationResponse {
                durable_plaintext_bytes: 49,
                ..previous.clone()
            }
        ));
        assert!(!progress_is_monotonic(
            &previous,
            &api::InspectBlobPublicationResponse {
                plaintext_total_bytes: 101,
                ..previous.clone()
            }
        ));
        assert!(progress_is_monotonic(
            &previous,
            &api::InspectBlobPublicationResponse {
                phase: api::BlobPublicationPhase::ReadyToFinalize.into(),
                durable_plaintext_bytes: 100,
                durable_transfer_bytes: 120,
                durable_units: 10,
                ..previous.clone()
            }
        ));
    }
}
