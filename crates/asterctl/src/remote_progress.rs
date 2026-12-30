use std::{future::Future, net::SocketAddr, time::Duration};

use crate::{api, auth::Token, client};

const DEFAULT_INTERVAL_SECONDS: u32 = 1;

#[derive(Debug, PartialEq)]
pub(crate) struct Selection {
    requested: bool,
    interval_seconds: u32,
    interval_explicit: bool,
    ttl_ms: Option<u64>,
    timeout: Option<Duration>,
}

impl Default for Selection {
    fn default() -> Self {
        Self {
            requested: false,
            interval_seconds: DEFAULT_INTERVAL_SECONDS,
            interval_explicit: false,
            ttl_ms: None,
            timeout: None,
        }
    }
}

impl Selection {
    pub(crate) fn set_option(&mut self, name: &str, value: &str) -> Result<(), &'static str> {
        match name {
            "--remote-progress-interval" => {
                self.interval_seconds = parse_range(
                    value,
                    1,
                    60,
                    "remote progress interval must be an integer from 1 to 60 seconds",
                )? as u32;
                self.interval_explicit = true;
            }
            "--remote-progress-ttl-ms" => {
                self.ttl_ms = Some(parse_range(
                    value,
                    100,
                    86_400_000,
                    "remote progress TTL must be an integer from 100 to 86400000 milliseconds",
                )?);
            }
            "--remote-progress-timeout" => {
                self.timeout = Some(Duration::from_secs(parse_range(
                    value,
                    1,
                    86_400,
                    "remote progress timeout must be an integer from 1 to 86400 seconds",
                )?));
            }
            _ => unreachable!("remote progress option"),
        }
        Ok(())
    }

    pub(crate) fn request(&mut self) {
        self.requested = true;
    }

    pub(crate) fn validate(&self, wait: bool) -> Result<(), &'static str> {
        if !self.requested
            && (self.interval_explicit || self.ttl_ms.is_some() || self.timeout.is_some())
        {
            return Err("remote progress options require --remote-progress");
        }
        if self.requested && wait && self.timeout.is_some() {
            return Err("--remote-progress-timeout is not valid with --wait");
        }
        Ok(())
    }

    pub(crate) const fn requested(&self) -> bool {
        self.requested
    }

    pub(crate) const fn interval_ms(&self) -> u32 {
        self.interval_seconds * 1_000
    }

    pub(crate) fn interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.interval_seconds))
    }

    pub(crate) const fn ttl_ms(&self) -> Option<u64> {
        self.ttl_ms
    }

    pub(crate) const fn timeout(&self) -> Option<Duration> {
        self.timeout
    }
}

#[derive(Debug)]
pub(crate) struct Error {
    message: String,
    stopped: bool,
}

impl Error {
    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    pub(crate) const fn is_stopped(&self) -> bool {
        self.stopped
    }

    fn stopped() -> Self {
        Self {
            message: String::new(),
            stopped: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Complete,
    TimedOut,
    Expired,
    Unavailable,
    Stopped,
}

pub(crate) struct Run {
    pub(crate) response: api::InspectBlobPublicationResponse,
    pub(crate) outcome: Outcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Options {
    pub(crate) wait: bool,
    pub(crate) poll: Duration,
    pub(crate) per_rpc_timeout: Duration,
    pub(crate) timeout: Option<Duration>,
}

fn renewal_deadline(started_at: tokio::time::Instant, ttl_ms: u64) -> tokio::time::Instant {
    started_at + Duration::from_millis(ttl_ms.max(2) / 2)
}

pub(crate) async fn run_with_updates<Observe>(
    address: SocketAddr,
    token: &Token,
    request: api::InspectBlobPublicationRequest,
    options: Options,
    observe: Observe,
) -> Result<Run, Error>
where
    Observe: FnMut(&api::InspectBlobPublicationResponse) -> Result<(), String>,
{
    let client = client::query_client(address, token, options.per_rpc_timeout);
    collect(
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

pub(crate) async fn collect<Inspect, InspectFuture, Observe, Stop>(
    mut request: api::InspectBlobPublicationRequest,
    options: Options,
    mut inspect: Inspect,
    mut observe: Observe,
    stop: Stop,
) -> Result<Run, Error>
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
                    stopped: false,
                });
            }
            Err(_) if !options.wait => {
                return Err(Error {
                    message: "InspectBlobPublication deadline exceeded".to_owned(),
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
            return Ok(Run {
                response,
                outcome: Outcome::Unavailable,
            });
        };
        if let Some(outcome) = terminal_outcome(&response, false)
            && (!initial.request_accepted || outcome == Outcome::Complete)
        {
            return Ok(Run { response, outcome });
        }
    }
    observe(&response).map_err(|message| Error {
        message,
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
            return Ok(Run {
                response,
                outcome: Outcome::TimedOut,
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
                    return Ok(Run { response, outcome: Outcome::Stopped });
                }
            }
        } else {
            tokio::time::sleep(delay).await;
        }
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return Ok(Run {
                response,
                outcome: Outcome::TimedOut,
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
                    return Ok(Run { response, outcome: Outcome::Stopped });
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
                    return Ok(Run {
                        response,
                        outcome: Outcome::Unavailable,
                    });
                }
            } else if let Some(progress) = progress {
                renewal_at = Some(renewal_deadline(
                    request_started_at,
                    progress.effective_request_ttl_ms,
                ));
            }
        }
        if !options.wait && outcome(&response).is_some_and(|outcome| outcome == Outcome::Complete) {
            return Ok(Run {
                response,
                outcome: Outcome::Complete,
            });
        }
        if changed {
            observe(&response).map_err(|message| Error {
                message,
                stopped: false,
            })?;
        }
    }
}

pub(crate) fn terminal_outcome(
    response: &api::InspectBlobPublicationResponse,
    wait: bool,
) -> Option<Outcome> {
    (!wait).then(|| outcome(response)).flatten()
}

fn outcome(response: &api::InspectBlobPublicationResponse) -> Option<Outcome> {
    match response
        .remote_progress
        .as_option()
        .and_then(|progress| progress.state.as_known())
    {
        Some(api::BlobRemoteProgressState::Active) => None,
        Some(api::BlobRemoteProgressState::Complete) => Some(Outcome::Complete),
        Some(api::BlobRemoteProgressState::Expired) => Some(Outcome::Expired),
        Some(api::BlobRemoteProgressState::Unavailable) | None => Some(Outcome::Unavailable),
        Some(api::BlobRemoteProgressState::Unspecified) => Some(Outcome::Unavailable),
    }
}

fn parse_range(
    value: &str,
    minimum: u64,
    maximum: u64,
    error: &'static str,
) -> Result<u64, &'static str> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse::<u64>().ok())
        .flatten()
        .filter(|value| (minimum..=maximum).contains(value))
        .ok_or(error)
}
