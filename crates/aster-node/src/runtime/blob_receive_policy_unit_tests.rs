use super::*;

fn interest(topic: &str) -> BlobReceiveInterest {
    BlobReceiveInterest::new(Topic::new(topic).unwrap(), Scope::new("mission").unwrap())
}

#[tokio::test]
async fn failed_persistence_preserves_live_policy() {
    let path = std::env::temp_dir().join(format!("aster270-unbound-{}.redb", std::process::id()));
    let store = Arc::new(Store::open(&path).unwrap());
    let policy = BlobReceivePolicy::default();
    *policy.0.lock().unwrap() = vec![interest("images")];
    assert!(policy.replace(store.clone(), Vec::new()).await.is_err());
    assert_eq!(policy.snapshot(), vec![interest("images")]);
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
    let (_shutdown, stopping) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(run(policy.clone(), Arc::clone(&store), rx, stopping));
    let (response, dropped) = tokio::sync::oneshot::channel();
    tx.send(BlobReceivePolicyCommand::SetInterests {
        interests: vec![interest("images")],
        response,
    })
    .await
    .unwrap();
    drop(dropped);
    let (response, read) = tokio::sync::oneshot::channel();
    tx.send(BlobReceivePolicyCommand::GetInterests { response })
        .await
        .unwrap();
    assert_eq!(read.await.unwrap().unwrap(), vec![interest("images")]);
    for replacement in [
        vec![interest("images"), interest("images")],
        (0..257).map(|i| interest(&format!("t{i}"))).collect(),
    ] {
        let (response, read) = tokio::sync::oneshot::channel();
        tx.send(BlobReceivePolicyCommand::SetInterests {
            interests: replacement,
            response,
        })
        .await
        .unwrap();
        assert!(read.await.unwrap().is_err());
        assert_eq!(
            store.blob_receive_interests().unwrap(),
            vec![interest("images")]
        );
    }
    let mut waiters = Vec::new();
    for interests in [vec![interest("maps")], vec![interest("maps")], Vec::new()] {
        let (response, read) = tokio::sync::oneshot::channel();
        tx.send(BlobReceivePolicyCommand::SetInterests {
            interests,
            response,
        })
        .await
        .unwrap();
        waiters.push(read);
    }
    // Shutdown closes ingress but completes every accepted operation, even
    // while application handles still retain their senders.
    _shutdown.send(()).unwrap();
    for waiter in waiters {
        waiter.await.unwrap().unwrap();
    }
    task.await.unwrap();
    assert!(tx.is_closed());
    drop(tx);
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
