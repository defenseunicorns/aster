use std::sync::Arc;

use aster_node::application::{BlobStreamPublicationId, EventId, Scope, Topic};
use tokio::{
    sync::{Mutex, Semaphore, oneshot},
    task::JoinHandle,
    time::{Duration, Instant},
};

use super::{
    PROGRESS_TOPIC, ProgressMessage, ProgressReason, ProgressReport, ProgressRequest,
    ProgressState, ReporterCollection, decode_progress_message, encode_progress_report,
    encode_progress_request, report_logical_key, request_logical_key,
};

fn publication_id(byte: u8) -> BlobStreamPublicationId {
    BlobStreamPublicationId::from_bytes([byte; 32]).expect("publication ID")
}

#[tokio::test]
async fn detached_request_work_survives_waiter_cancellation() {
    let request_permit = Arc::new(Semaphore::new(1));
    let request_tasks = Arc::new(Mutex::new(Vec::<JoinHandle<()>>::new()));
    let waiter_tasks = Arc::clone(&request_tasks);
    let (started_send, started_receive) = oneshot::channel();
    let (release_send, release_receive) = oneshot::channel();
    let (finished_send, finished_receive) = oneshot::channel();
    let waiter = tokio::spawn(async move {
        super::finish_progress_request(&request_permit, &waiter_tasks, async move {
            let _ = started_send.send(());
            let _ = release_receive.await;
            let _ = finished_send.send(());
            Ok::<_, super::ProgressRequestError>(())
        })
        .await
    });

    started_receive.await.expect("request work started");
    waiter.abort();
    let _ = release_send.send(());
    tokio::time::timeout(Duration::from_secs(1), finished_receive)
        .await
        .expect("request work did not stop with its waiter")
        .expect("request work finished");
    let tasks = std::mem::take(&mut *request_tasks.lock().await);
    for task in tasks {
        task.await.expect("tracked request task");
    }
}

#[tokio::test]
async fn concurrent_request_does_not_wait() {
    let request_permit = Arc::new(Semaphore::new(1));
    let request_tasks = Arc::new(Mutex::new(Vec::<JoinHandle<()>>::new()));
    let first_permit = Arc::clone(&request_permit);
    let first_tasks = Arc::clone(&request_tasks);
    let (started_send, started_receive) = oneshot::channel();
    let (release_send, release_receive) = oneshot::channel();
    let first = tokio::spawn(async move {
        super::finish_progress_request(&first_permit, &first_tasks, async move {
            let _ = started_send.send(());
            let _ = release_receive.await;
            Ok::<_, super::ProgressRequestError>(())
        })
        .await
    });
    started_receive.await.expect("first request started");

    assert_eq!(
        super::finish_progress_request(&request_permit, &request_tasks, async { Ok(()) }).await,
        Err(super::ProgressRequestError::Busy)
    );
    let _ = release_send.send(());
    assert_eq!(first.await.expect("first waiter"), Ok(()));
}

#[tokio::test]
async fn stopped_progress_rejects_new_request_work() {
    let request_permit = Arc::new(Semaphore::new(1));
    request_permit.close();
    let request_tasks = Mutex::new(Vec::<JoinHandle<()>>::new());

    assert_eq!(
        super::finish_progress_request(&request_permit, &request_tasks, async { Ok(()) }).await,
        Err(super::ProgressRequestError::Unavailable)
    );
    assert!(request_tasks.lock().await.is_empty());
}

#[tokio::test]
async fn source_summary_reads_the_current_memory_view() {
    let now = Instant::now();
    let selector = super::PublicationSelector {
        publication_id: publication_id(0x31),
        topic: Topic::new("blob.data").expect("topic"),
        scope: Scope::new("mission/data").expect("scope"),
    };
    let mut reporters = ReporterCollection::new(1);
    assert!(reporters.apply(
        [0x41; 32],
        1,
        ProgressReport {
            percent: 40,
            state: ProgressState::Active,
            reason: None,
        },
        now + Duration::from_secs(1),
    ));
    let mut state = super::RuntimeState {
        source_folds: vec![super::SourceFold {
            selector: selector.clone(),
            request_id: EventId::from_bytes([0x51; 32]),
            request_ttl_ms: 1_000,
            deadline: now + Duration::from_secs(1),
            reporters,
        }],
        ..super::RuntimeState::default()
    };

    let summary = state.source_summary(&selector, now);

    assert_eq!(summary.reporters.len(), 1);
    assert_eq!(summary.reporters[0].percent, 40);
}

#[tokio::test]
async fn source_fold_publication_does_not_hold_runtime_state() {
    let state = Mutex::new(super::RuntimeState {
        event_cursor: Some(10),
        ..super::RuntimeState::default()
    });
    let selector = super::PublicationSelector {
        publication_id: publication_id(0x31),
        topic: Topic::new("blob.data").expect("topic"),
        scope: Scope::new("mission/data").expect("scope"),
    };
    let (started_send, started_receive) = oneshot::channel();
    let (release_send, release_receive) = oneshot::channel();
    let publication = super::publish_source_fold(
        &state,
        1,
        selector,
        Instant::now() + Duration::from_secs(1),
        || async move {
            let _ = started_send.send(());
            let _ = release_receive.await;
            Ok(super::PublishedEvent {
                id: EventId::from_bytes([0x51; 32]),
                acceptance_marker: 1,
                ttl_ms: 1_000,
            })
        },
    );
    let inspect = async {
        started_receive.await.expect("publication started");
        let runtime_state = tokio::time::timeout(Duration::from_secs(1), state.lock())
            .await
            .expect("runtime state was held during publication");
        drop(runtime_state);
        let _ = release_send.send(());
    };

    let (published, ()) = tokio::join!(publication, inspect);
    assert!(published.is_ok());
    let state = state.lock().await;
    assert_eq!(state.source_folds.len(), 1);
    assert_eq!(state.event_cursor, Some(1));
}

#[tokio::test]
async fn source_fold_renewal_keeps_last_known_reporters() {
    let now = Instant::now();
    let selector = super::PublicationSelector {
        publication_id: publication_id(0x31),
        topic: Topic::new("blob.data").expect("topic"),
        scope: Scope::new("mission/data").expect("scope"),
    };
    let mut reporters = ReporterCollection::new(1);
    assert!(reporters.apply(
        [0x41; 32],
        1,
        ProgressReport {
            percent: 40,
            state: ProgressState::Active,
            reason: None,
        },
        now + Duration::from_secs(10),
    ));
    let state = Mutex::new(super::RuntimeState {
        event_cursor: Some(10),
        source_folds: vec![super::SourceFold {
            selector: selector.clone(),
            request_id: EventId::from_bytes([0x51; 32]),
            request_ttl_ms: 1_000,
            deadline: now + Duration::from_secs(10),
            reporters,
        }],
        ..super::RuntimeState::default()
    });

    super::publish_source_fold(
        &state,
        1,
        selector.clone(),
        now + Duration::from_secs(20),
        || async {
            Ok(super::PublishedEvent {
                id: EventId::from_bytes([0x52; 32]),
                acceptance_marker: 11,
                ttl_ms: 2_000,
            })
        },
    )
    .await
    .expect("renew progress request");

    let mut state = state.lock().await;
    assert_eq!(state.source_folds.len(), 1);
    assert_eq!(
        state.source_folds[0].request_id,
        EventId::from_bytes([0x52; 32])
    );
    let summary = state.source_summary(&selector, now);
    assert_eq!(summary.reporters.len(), 1);
    assert_eq!(summary.reporters[0].percent, 40);
}

#[test]
fn normal_event_payload_and_keys_are_small_and_fixed() {
    let publication = publication_id(0x31);
    let topic = Topic::new("blob.data").expect("topic");
    let payload = encode_progress_request(1_000, publication, &topic).expect("request");
    assert_eq!(PROGRESS_TOPIC, "aster.blob-progress.v1");
    assert_eq!(request_logical_key(publication), publication.as_bytes());
    assert_eq!(
        decode_progress_message(&payload).expect("decode request"),
        ProgressMessage::Request(ProgressRequest {
            interval_ms: 1_000,
            publication_id: publication,
            topic,
        })
    );

    let request_id = EventId::from_bytes([0x72; 32]);
    assert_eq!(report_logical_key(request_id), request_id.as_bytes());
    let report = ProgressReport {
        percent: 42,
        state: ProgressState::AttemptEnded,
        reason: Some(ProgressReason::Transport),
    };
    let payload = encode_progress_report(report).expect("report");
    assert_eq!(
        decode_progress_message(&payload).expect("decode report"),
        ProgressMessage::Report(report)
    );
}

#[test]
fn report_fold_keeps_each_receivers_latest_monotonic_value() {
    let mut reporters = ReporterCollection::new(2);
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let active = ProgressReport {
        percent: 20,
        state: ProgressState::Active,
        reason: None,
    };
    let later = ProgressReport {
        percent: 60,
        state: ProgressState::Active,
        reason: None,
    };
    assert!(reporters.apply([1; 32], 1, active, deadline));
    assert!(reporters.apply([2; 32], 1, active, deadline));
    assert!(!reporters.apply([1; 32], 1, later, deadline));
    assert!(reporters.apply([1; 32], 2, later, deadline));
    assert!(!reporters.apply([1; 32], 3, active, deadline));
    assert_eq!(
        reporters.view(now),
        vec![
            super::ReporterView {
                identity: [1; 32],
                percent: 60,
                state: ProgressState::Active,
                reason: None,
            },
            super::ReporterView {
                identity: [2; 32],
                percent: 20,
                state: ProgressState::Active,
                reason: None,
            },
        ]
    );
}

#[test]
fn report_fold_removes_expired_rows() {
    let mut reporters = ReporterCollection::new(1);
    let now = Instant::now();
    assert!(reporters.apply(
        [1; 32],
        1,
        ProgressReport {
            percent: 100,
            state: ProgressState::Complete,
            reason: None,
        },
        now + Duration::from_millis(1),
    ));
    assert!(reporters.view(now + Duration::from_millis(1)).is_empty());

    assert!(reporters.apply(
        [2; 32],
        1,
        ProgressReport {
            percent: 10,
            state: ProgressState::Active,
            reason: None,
        },
        now + Duration::from_secs(1),
    ));
}

#[test]
fn report_fold_marks_live_overflow() {
    let mut reporters = ReporterCollection::new(1);
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let complete = ProgressReport {
        percent: 100,
        state: ProgressState::Complete,
        reason: None,
    };
    let active = ProgressReport {
        percent: 10,
        state: ProgressState::Active,
        reason: None,
    };

    assert!(reporters.apply([1; 32], 1, complete, deadline));
    assert!(!reporters.apply([2; 32], 1, active, deadline));
    assert!(reporters.is_saturated(now));
    assert!(!reporters.is_saturated(deadline));
}

#[test]
fn delayed_old_request_does_not_replace_new_request() {
    let now = Instant::now();
    let selector = super::PublicationSelector {
        publication_id: publication_id(0x31),
        topic: Topic::new("blob.data").unwrap(),
        scope: Scope::new("mission/data").unwrap(),
    };
    let request = |sequence, id| super::ReceiverRequest {
        source: [1; 32],
        source_confirmed: false,
        selector: selector.clone(),
        request_id: EventId::from_bytes([id; 32]),
        sequence,
        deadline: now + Duration::from_secs(1),
        interval: Duration::from_millis(100),
        next_due: now,
        last_report: None,
    };
    let mut state = super::RuntimeState::default();
    state.accept_receiver_request(request(2, 2), 1, now);
    state.accept_receiver_request(request(1, 1), 1, now);

    assert_eq!(state.receiver_requests[0].sequence, 2);
    assert_eq!(
        state.receiver_requests[0].request_id,
        EventId::from_bytes([2; 32])
    );
}

#[test]
fn one_source_cannot_block_another_at_receiver_capacity() {
    let now = Instant::now();
    let request = |source, publication, sequence| super::ReceiverRequest {
        source: [source; 32],
        source_confirmed: false,
        selector: super::PublicationSelector {
            publication_id: publication_id(publication),
            topic: Topic::new("blob.data").unwrap(),
            scope: Scope::new("mission/data").unwrap(),
        },
        request_id: EventId::from_bytes([publication; 32]),
        sequence,
        deadline: now + Duration::from_secs(1),
        interval: Duration::from_millis(100),
        next_due: now,
        last_report: None,
    };
    let mut state = super::RuntimeState::default();

    state.accept_receiver_request(request(1, 1, 1), 2, now);
    state.accept_receiver_request(request(1, 2, 2), 2, now);
    state.accept_receiver_request(request(2, 3, 1), 2, now);

    assert_eq!(state.receiver_requests.len(), 2);
    for publication in [2, 3] {
        assert!(
            state
                .receiver_requests
                .iter()
                .any(|request| request.selector.publication_id == publication_id(publication))
        );
    }
}

#[test]
fn confirmed_source_can_track_more_than_one_request() {
    let now = Instant::now();
    let request = |publication, sequence| super::ReceiverRequest {
        source: [1; 32],
        source_confirmed: false,
        selector: super::PublicationSelector {
            publication_id: publication_id(publication),
            topic: Topic::new("blob.data").unwrap(),
            scope: Scope::new("mission/data").unwrap(),
        },
        request_id: EventId::from_bytes([publication; 32]),
        sequence,
        deadline: now + Duration::from_secs(1),
        interval: Duration::from_millis(100),
        next_due: now,
        last_report: None,
    };
    let mut state = super::RuntimeState::default();

    state.accept_receiver_request(request(1, 1), 2, now);
    state.receiver_requests[0].source_confirmed = true;
    state.accept_receiver_request(request(2, 2), 2, now);

    assert_eq!(state.receiver_requests.len(), 2);
}

#[test]
fn receiver_capacity_is_fair_across_confirmed_sources() {
    let now = Instant::now();
    let request = |source, publication, sequence| super::ReceiverRequest {
        source: [source; 32],
        source_confirmed: false,
        selector: super::PublicationSelector {
            publication_id: publication_id(publication),
            topic: Topic::new("blob.data").unwrap(),
            scope: Scope::new("mission/data").unwrap(),
        },
        request_id: EventId::from_bytes([publication; 32]),
        sequence,
        deadline: now + Duration::from_secs(1),
        interval: Duration::from_millis(100),
        next_due: now,
        last_report: None,
    };
    let mut state = super::RuntimeState::default();

    state.accept_receiver_request(request(1, 1, 1), 2, now);
    state.receiver_requests[0].source_confirmed = true;
    state.accept_receiver_request(request(1, 2, 2), 2, now);
    state.receiver_requests[1].source_confirmed = true;
    state.accept_receiver_request(request(2, 3, 1), 2, now);

    assert_eq!(state.receiver_requests.len(), 2);
    assert!(
        state
            .receiver_requests
            .iter()
            .any(|request| request.selector.publication_id == publication_id(3))
    );
}

#[test]
fn receiver_capacity_replaces_an_unconfirmed_request_first() {
    let now = Instant::now();
    let request = |source, publication, sequence| super::ReceiverRequest {
        source: [source; 32],
        source_confirmed: false,
        selector: super::PublicationSelector {
            publication_id: publication_id(publication),
            topic: Topic::new("blob.data").unwrap(),
            scope: Scope::new("mission/data").unwrap(),
        },
        request_id: EventId::from_bytes([publication; 32]),
        sequence,
        deadline: now + Duration::from_secs(1),
        interval: Duration::from_millis(100),
        next_due: now,
        last_report: None,
    };
    let mut state = super::RuntimeState::default();

    state.accept_receiver_request(request(1, 1, 1), 3, now);
    state.receiver_requests[0].source_confirmed = true;
    state.accept_receiver_request(request(1, 2, 2), 3, now);
    state.receiver_requests[1].source_confirmed = true;
    state.accept_receiver_request(request(2, 3, 1), 3, now);
    state.accept_receiver_request(request(3, 4, 1), 3, now);

    for publication in [1, 2, 4] {
        assert!(
            state
                .receiver_requests
                .iter()
                .any(|request| request.selector.publication_id == publication_id(publication))
        );
    }
}

#[test]
fn only_available_state_can_report_one_hundred_percent() {
    for report in [
        ProgressReport {
            percent: 100,
            state: ProgressState::Active,
            reason: None,
        },
        ProgressReport {
            percent: 100,
            state: ProgressState::AttemptEnded,
            reason: Some(ProgressReason::Transport),
        },
        ProgressReport {
            percent: 99,
            state: ProgressState::Complete,
            reason: None,
        },
    ] {
        assert!(encode_progress_report(report).is_err());
    }
    assert!(
        encode_progress_report(ProgressReport {
            percent: 100,
            state: ProgressState::Complete,
            reason: None,
        })
        .is_ok()
    );
}
