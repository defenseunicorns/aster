use super::*;

fn interest(topic: &str) -> BlobReceiveInterest {
    BlobReceiveInterest::new(Topic::new(topic).unwrap(), Scope::new("mission").unwrap())
}

#[tokio::test]
async fn switch_signals_only_removed_receives_and_waits_for_last_worker() {
    let policy = BlobReceivePolicy::default();
    policy
        .switch(vec![interest("images"), interest("maps")])
        .await;
    let images = policy
        .register(interest("images").topic(), interest("images").scope())
        .unwrap();
    let maps = policy
        .register(interest("maps").topic(), interest("maps").scope())
        .unwrap();
    let worker = Arc::clone(&images);
    let task = tokio::spawn({
        let policy = policy.clone();
        async move { policy.switch(vec![interest("maps")]).await }
    });
    images.cancelled().await;
    assert!(!maps.is_cancelled());
    assert!(
        policy
            .register(interest("images").topic(), interest("images").scope())
            .is_none()
    );
    drop(images);
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    drop(worker);
    task.await.unwrap();
    assert!(!maps.is_cancelled());
}
#[tokio::test]
async fn pending_network_work_quiesces_without_waiting_and_cannot_start_storage() {
    let policy = BlobReceivePolicy::default();
    policy.switch(vec![interest("images")]).await;
    let receive = policy
        .register_pending(interest("images").topic(), interest("images").scope())
        .unwrap();
    policy.switch(Vec::new()).await;
    assert!(receive.is_cancelled());
    assert!(!receive.begin_storage());
    let cancelled_transport = Arc::new(std::sync::atomic::AtomicBool::new(false));
    receive.attach_transport({
        let cancelled = cancelled_transport.clone();
        Arc::new(move || {
            cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        })
    });
    assert!(cancelled_transport.load(std::sync::atomic::Ordering::SeqCst));
    policy.switch(vec![interest("images")]).await;
    assert!(
        !receive.begin_storage(),
        "retry cannot revive an old cancelled offer"
    );
    let retry = policy
        .register_pending(interest("images").topic(), interest("images").scope())
        .unwrap();
    assert!(retry.begin_storage());
    drop(retry);
}

#[tokio::test]
async fn failed_persistence_preserves_live_policy_and_active_receive() {
    let path = std::env::temp_dir().join(format!("aster270-unbound-{}.redb", std::process::id()));
    let store = Arc::new(Store::open(&path).unwrap());
    let policy = BlobReceivePolicy::default();
    policy.switch(vec![interest("images")]).await;
    let receive = policy
        .register(interest("images").topic(), interest("images").scope())
        .unwrap();
    assert!(policy.replace(store.clone(), Vec::new()).await.is_err());
    assert!(!receive.is_cancelled());
    assert_eq!(policy.snapshot(), vec![interest("images")]);
    drop(receive);
    drop(store);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn update_queue_survives_dropped_waiter_failure_retry_and_restart() {
    let path = std::env::temp_dir().join(format!(
        "aster270-policy-{}-{}.redb",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = Arc::new(Store::open_for_mission(&path, [31; 32]).unwrap());
    let policy = BlobReceivePolicy::load(&store).unwrap();
    assert!(policy.snapshot().is_empty());
    let (tx, rx) = mpsc::channel(8);
    let task = tokio::spawn(run(policy.clone(), Arc::clone(&store), rx));
    let (response, dropped) = tokio::sync::oneshot::channel();
    tx.send(SelectedBlobCommand::SetInterests {
        interests: vec![interest("images")],
        response,
    })
    .await
    .unwrap();
    drop(dropped);
    let (response, read) = tokio::sync::oneshot::channel();
    tx.send(SelectedBlobCommand::GetInterests { response })
        .await
        .unwrap();
    assert_eq!(read.await.unwrap().unwrap(), vec![interest("images")]);
    let active = policy
        .register(interest("images").topic(), interest("images").scope())
        .unwrap();
    for replacement in [
        vec![interest("images"), interest("images")],
        (0..257).map(|i| interest(&format!("t{i}"))).collect(),
    ] {
        let (response, read) = tokio::sync::oneshot::channel();
        tx.send(SelectedBlobCommand::SetInterests {
            interests: replacement,
            response,
        })
        .await
        .unwrap();
        assert!(read.await.unwrap().is_err());
        assert!(!active.is_cancelled());
        assert_eq!(
            store.blob_receive_interests().unwrap(),
            vec![interest("images")]
        );
    }
    drop(active);
    let mut waiters = Vec::new();
    for interests in [vec![interest("maps")], vec![interest("maps")], Vec::new()] {
        let (response, read) = tokio::sync::oneshot::channel();
        tx.send(SelectedBlobCommand::SetInterests {
            interests,
            response,
        })
        .await
        .unwrap();
        waiters.push(read);
    }
    for waiter in waiters {
        waiter.await.unwrap().unwrap();
    }
    drop(tx);
    task.await.unwrap();
    assert!(policy.snapshot().is_empty());
    drop(store);
    let reopened = Store::open_for_mission(&path, [31; 32]).unwrap();
    assert!(
        BlobReceivePolicy::load(&reopened)
            .unwrap()
            .snapshot()
            .is_empty()
    );
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}
