use super::*;

fn interest(topic: &str, scope: &str) -> BlobReceiveInterest {
    BlobReceiveInterest::new(Topic::new(topic).unwrap(), Scope::new(scope).unwrap())
}

#[test]
fn blob_receive_interests_survive_abrupt_exit_after_commit() {
    const CHILD_PATH: &str = "ASTER_BLOB_INTERESTS_COMMIT_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let store = Store::open_for_mission(PathBuf::from(path), [31; 32]).unwrap();
        store
            .replace_blob_receive_interests(&[interest("images", "mission/a")])
            .unwrap();
        std::process::exit(0);
    }
    let file = TestFile::new("blob-receive-interests-crash");
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::blob_receive_interests::blob_receive_interests_survive_abrupt_exit_after_commit"])
        .env(CHILD_PATH, &file.0)
        .status().unwrap();
    assert!(child.success());
    let store = Store::open_for_mission(&file.0, [31; 32]).unwrap();
    assert_eq!(
        store.blob_receive_interests().unwrap(),
        vec![interest("images", "mission/a")]
    );
}

#[test]
fn blob_receive_interests_concurrent_replacements_are_complete_snapshots() {
    let file = TestFile::new("blob-receive-interest-concurrency");
    let store = Store::open_for_mission(&file.0, [31; 32]).unwrap();
    let a = vec![
        interest("images", "mission/a"),
        interest("maps", "mission/a"),
    ];
    let b = vec![
        interest("images", "mission/b"),
        interest("maps", "mission/b"),
    ];
    store.replace_blob_receive_interests(&a).unwrap();
    std::thread::scope(|scope| {
        for replacement in [&a, &b] {
            let store = &store;
            scope.spawn(move || {
                for _ in 0..20 {
                    store.replace_blob_receive_interests(replacement).unwrap();
                }
            });
        }
        for _ in 0..100 {
            let snapshot = store.blob_receive_interests().unwrap();
            assert!(snapshot == a || snapshot == b);
        }
    });
    let snapshot = store.blob_receive_interests().unwrap();
    assert!(snapshot == a || snapshot == b);
    drop(store);
    let store = Store::open_for_mission(&file.0, [31; 32]).unwrap();
    assert_eq!(store.blob_receive_interests().unwrap(), snapshot);
}

#[test]
fn blob_receive_interests_require_a_bound_mission() {
    let file = TestFile::new("blob-receive-interest-unbound");
    let store = Store::open(&file.0).unwrap();
    assert!(matches!(
        store.blob_receive_interests(),
        Err(StoreError::MissionNotBound)
    ));
    assert!(matches!(
        store.replace_blob_receive_interests(&[]),
        Err(StoreError::MissionNotBound)
    ));
}

#[test]
fn blob_receive_interests_reject_wrong_table_kind() {
    let file = TestFile::new("blob-receive-interest-table-kind");
    let store = Store::open_for_mission(&file.0, [31; 32]).unwrap();
    let write = store.database.begin_write().unwrap();
    write
        .open_multimap_table(redb::MultimapTableDefinition::<u8, &[u8]>::new(
            "aster.blob-receive-interests.v1",
        ))
        .unwrap();
    write.commit().unwrap();
    assert!(matches!(
        store.blob_receive_interests(),
        Err(StoreError::BlobReceiveInterests(_))
    ));
    assert!(matches!(
        store.replace_blob_receive_interests(&[]),
        Err(StoreError::BlobReceiveInterests(_))
    ));
}

#[test]
fn blob_receive_interests_reject_corruption_without_repair() {
    const TABLE: TableDefinition<u8, &[u8]> =
        TableDefinition::new("aster.blob-receive-interests.v1");
    for corruption in 0..5 {
        let file = TestFile::new("blob-receive-interest-corruption");
        let store = Store::open_for_mission(&file.0, [31; 32]).unwrap();
        store
            .replace_blob_receive_interests(&[interest("images", "mission")])
            .unwrap();
        let write = store.database.begin_write().unwrap();
        {
            let mut table = write.open_table(TABLE).unwrap();
            let mut bytes = table.get(0).unwrap().unwrap().value().to_vec();
            match corruption {
                0 => {
                    bytes[0] ^= 1;
                }
                1 => {
                    bytes.pop();
                }
                2 => {
                    let duplicate = bytes[32..].to_vec();
                    bytes.extend_from_slice(&duplicate);
                }
                3 => {
                    table.insert(1, bytes.as_slice()).unwrap();
                }
                4 => {
                    table.remove(0).unwrap();
                }
                _ => unreachable!(),
            }
            if corruption != 4 {
                table.insert(0, bytes.as_slice()).unwrap();
            }
        }
        write.commit().unwrap();
        assert!(matches!(
            store.blob_receive_interests(),
            Err(StoreError::BlobReceiveInterests(_))
        ));
        assert!(matches!(
            store.replace_blob_receive_interests(&[]),
            Err(StoreError::BlobReceiveInterests(_))
        ));
        assert!(matches!(
            store.blob_receive_interests(),
            Err(StoreError::BlobReceiveInterests(_))
        ));
    }
}

#[test]
fn blob_receive_interests_validate_before_replacement() {
    let file = TestFile::new("blob-receive-interest-validation");
    let store = Store::open_for_mission(&file.0, [31; 32]).unwrap();
    let saved = vec![interest("images", "mission/a")];
    store.replace_blob_receive_interests(&saved).unwrap();
    let duplicate = vec![saved[0].clone(), saved[0].clone()];
    assert!(matches!(
        store.replace_blob_receive_interests(&duplicate),
        Err(StoreError::BlobReceiveInterests(_))
    ));
    assert_eq!(store.blob_receive_interests().unwrap(), saved);
    let oversized = (0..=MAX_BLOB_RECEIVE_INTERESTS)
        .map(|i| interest(&format!("topic{i}"), "mission"))
        .collect::<Vec<_>>();
    assert!(matches!(
        store.replace_blob_receive_interests(&oversized),
        Err(StoreError::BlobReceiveInterests(_))
    ));
    assert_eq!(store.blob_receive_interests().unwrap(), saved);
    let mut maximum = oversized[..MAX_BLOB_RECEIVE_INTERESTS].to_vec();
    maximum.sort_unstable();
    let mut reversed = maximum.clone();
    reversed.reverse();
    store.replace_blob_receive_interests(&reversed).unwrap();
    assert_eq!(store.blob_receive_interests().unwrap(), maximum);
}

#[test]
fn blob_receive_interests_replace_retry_clear_and_restart() {
    let file = TestFile::new("blob-receive-interests");
    let authority = [31; 32];
    let store = Store::open_for_mission(&file.0, authority).unwrap();
    assert!(store.blob_receive_interests().unwrap().is_empty());
    let first = vec![interest("images", "mission/a"), interest("maps", "mission")];
    store.replace_blob_receive_interests(&first).unwrap();
    assert_eq!(store.blob_receive_interests().unwrap(), first);
    store.replace_blob_receive_interests(&first).unwrap();
    assert_eq!(store.blob_receive_interests().unwrap(), first);
    drop(store);
    let store = Store::open_for_mission(&file.0, authority).unwrap();
    assert_eq!(store.blob_receive_interests().unwrap(), first);
    let replacement = vec![interest("images", "mission/b")];
    store.replace_blob_receive_interests(&replacement).unwrap();
    assert_eq!(store.blob_receive_interests().unwrap(), replacement);
    store.replace_blob_receive_interests(&[]).unwrap();
    drop(store);
    let store = Store::open_for_mission(&file.0, authority).unwrap();
    assert!(store.blob_receive_interests().unwrap().is_empty());
}
