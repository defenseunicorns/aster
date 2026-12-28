use super::*;

#[tokio::test(start_paused = true)]
async fn cancelled_actor_join_wait_keeps_the_exact_join_handle() {
    let release = Arc::new(tokio::sync::Notify::new());
    let task_release = release.clone();
    let mut task = tokio::spawn(async move {
        task_release.notified().await;
        Err(NodeError::Protocol("injected actor failure".into()))
    });

    assert!(
        timeout(Duration::from_millis(1), await_node_actor_task(&mut task))
            .await
            .is_err(),
        "the first join wait must be cancelled"
    );
    assert!(
        !task.is_finished(),
        "cancellation must not detach the actor"
    );

    release.notify_one();
    assert!(matches!(
        await_node_actor_task(&mut task).await,
        Err(NodeError::Protocol(message)) if message == "injected actor failure"
    ));
}

#[tokio::test(start_paused = true)]
async fn authenticated_profile5_progress_extends_contact_lifetime() {
    let started = tokio::time::Instant::now();
    let result = with_authenticated_contact_progress_deadline(async {
        for _ in 0..4 {
            sleep(CONTACT_DEADLINE - Duration::from_secs(1)).await;
            record_authenticated_contact_progress();
        }
        "complete"
    })
    .await;

    assert_eq!(result, Ok("complete"));
    assert!(started.elapsed() > CONTACT_DEADLINE * 3);
}

#[tokio::test(start_paused = true)]
async fn authenticated_frame_accounting_extends_contact_lifetime() {
    let started = tokio::time::Instant::now();
    let result = with_authenticated_contact_progress_deadline(async {
        let mut receipt = PeerReceipt::default();
        for _ in 0..4 {
            sleep(CONTACT_DEADLINE - Duration::from_secs(1)).await;
            account(&mut receipt, 1, 1).expect("authenticated frame accounting");
        }
        receipt.protected_frames
    })
    .await;

    assert_eq!(result, Ok(8));
    assert!(started.elapsed() > CONTACT_DEADLINE * 3);
}

#[tokio::test(start_paused = true)]
async fn contact_without_authenticated_progress_retains_bounded_deadline() {
    let started = tokio::time::Instant::now();
    let result = with_authenticated_contact_progress_deadline(std::future::pending::<()>()).await;

    assert_eq!(result, Err(()));
    assert_eq!(started.elapsed(), CONTACT_DEADLINE);
}
