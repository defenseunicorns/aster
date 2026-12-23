use super::*;

#[test]
fn blob_policy_invalidation_retires_pending_delivery_but_preserves_completed_ack() {
    // Break caught: removing or leaving an outstanding content delivery
    // during retirement either loses the typed result or exposes bytes.
    let root = BlobTestRoot::new("policy-retirement-delivery");
    let mut services = blob_services(0xe3);
    let plaintext = b"delivery retirement is metadata only".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("delivery retirement store");
    let stored = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"delivery-retirement-operation",
    )
    .0;
    let policy = store.control_policy_snapshot().expect("delivery policy");
    let spec = BlobSubscriptionSpec {
        topic: blob_topic(),
        scope: blob_scope(),
        include_descendant_scopes: false,
    };
    let pending_subscription = store
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"pending-retirement".to_vec()).expect("pending key"),
            spec.clone(),
        )
        .expect("pending subscription");
    let pending_plan = store
        .prepare_blob_subscription_poll_with_policy(&policy, pending_subscription.id, 1, 8)
        .expect("pending plan");
    let pending_page = store
        .commit_blob_subscription_poll_with_policy(
            &policy,
            &pending_plan,
            &all_blob_subscription_candidates_deliverable(&pending_plan),
        )
        .expect("pending page");
    let pending = pending_page.deliveries[0].clone();

    let acknowledged_subscription = store
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"acknowledged-retirement".to_vec())
                .expect("acknowledged key"),
            spec,
        )
        .expect("acknowledged subscription");
    let acknowledged_plan = store
        .prepare_blob_subscription_poll_with_policy(&policy, acknowledged_subscription.id, 1, 8)
        .expect("acknowledged plan");
    let acknowledged_page = store
        .commit_blob_subscription_poll_with_policy(
            &policy,
            &acknowledged_plan,
            &all_blob_subscription_candidates_deliverable(&acknowledged_plan),
        )
        .expect("acknowledged page");
    let acknowledged = acknowledged_page.deliveries[0].clone();
    assert_eq!(
        store
            .acknowledge_blob_delivery_with_policy(
                &policy,
                acknowledged_subscription.id,
                stored.semantic_id,
                acknowledged.token,
            )
            .expect("complete acknowledgement"),
        BlobDeliveryAck::Acknowledged
    );

    let write = store
        .database
        .begin_write()
        .expect("delivery revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe3; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("delivery revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke delivery publisher");
    write.commit().expect("commit delivery revocation");
    drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        Some(CustodySample {
            clock_id: [0xe4; 16],
            tick_ms: 100,
        }),
        |store| retired_publication_age_for_test(store, stored.transfer_id).is_some(),
    )
    .expect("retire delivered publication");

    let poll = store
        .prepare_blob_subscription_poll_with_policy(&policy, pending_subscription.id, 1, 8)
        .expect("post-retirement poll");
    assert!(poll.candidates().is_empty());
    assert!(matches!(
        store.acknowledge_blob_delivery_with_policy(
            &policy,
            pending_subscription.id,
            stored.semantic_id,
            pending.token,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert_eq!(
        store
            .acknowledge_blob_delivery_with_policy(
                &policy,
                acknowledged_subscription.id,
                stored.semantic_id,
                acknowledged.token,
            )
            .expect("completed acknowledgement survives"),
        BlobDeliveryAck::AlreadyAcknowledged
    );
    let write = store
        .database
        .begin_write()
        .expect("remove synthetic delivery revocation before reopen");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("delivery revocations")
        .remove(services.publisher.identity().as_slice())
        .expect("remove synthetic delivery revocation");
    write
        .commit()
        .expect("commit synthetic delivery revocation removal");
    drop(store);

    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen retired delivery state");
    assert!(matches!(
        reopened.acknowledge_blob_delivery_with_policy(
            &policy,
            pending_subscription.id,
            stored.semantic_id,
            pending.token,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));
    assert_eq!(
        reopened
            .acknowledge_blob_delivery_with_policy(
                &policy,
                acknowledged_subscription.id,
                stored.semantic_id,
                acknowledged.token,
            )
            .expect("completed acknowledgement survives reopen"),
        BlobDeliveryAck::AlreadyAcknowledged
    );
}

#[test]
fn blob_retirement_delivery_v3_poll_ack_and_expiry_matrix() {
    // Production mutations caught: retirement must not reuse content-token
    // dispatch, expose attempt-1 seed state, acknowledge a future/cross-
    // binding token, or retain notice/receipt authority after evidence GC.
    let root = BlobTestRoot::new("retirement-delivery-v3-matrix");
    let mut services = blob_services(0xc3);
    let plaintext = b"retirement notice has no content authority".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store =
        Store::open_for_mission(&root.database, services.authority).expect("retirement-v3 store");
    let stored = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"retirement-v3-operation",
    )
    .0;
    let policy = store
        .control_policy_snapshot()
        .expect("retirement-v3 policy");
    let subscription = store
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"retirement-v3-subscription".to_vec())
                .expect("retirement-v3 key"),
            BlobSubscriptionSpec {
                topic: blob_topic(),
                scope: blob_scope(),
                include_descendant_scopes: false,
            },
        )
        .expect("retirement-v3 subscription");
    let content_plan = store
        .prepare_blob_subscription_poll_with_policy(&policy, subscription.id, 1, 8)
        .expect("retirement-v3 content plan");
    let content = store
        .commit_blob_subscription_poll_with_policy(
            &policy,
            &content_plan,
            &all_blob_subscription_candidates_deliverable(&content_plan),
        )
        .expect("retirement-v3 content delivery")
        .deliveries
        .remove(0);
    let removable_subscription = store
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"retirement-v3-removable".to_vec())
                .expect("removable subscription key"),
            BlobSubscriptionSpec {
                topic: blob_topic(),
                scope: blob_scope(),
                include_descendant_scopes: false,
            },
        )
        .expect("removable retirement subscription");
    let removable_plan = store
        .prepare_blob_subscription_poll_with_policy(&policy, removable_subscription.id, 1, 8)
        .expect("removable content plan");
    store
        .commit_blob_subscription_poll_with_policy(
            &policy,
            &removable_plan,
            &all_blob_subscription_candidates_deliverable(&removable_plan),
        )
        .expect("removable content delivery");

    let write = store
        .database
        .begin_write()
        .expect("retirement-v3 revocation");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xc3; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("retirement-v3 revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke retirement-v3 publisher");
    write.commit().expect("commit retirement-v3 revocation");
    let retired_at = CustodySample {
        clock_id: [0xc4; 16],
        tick_ms: 100,
    };
    {
        let write = store
            .database
            .begin_write()
            .expect("corrupt retirement subtype accounting");
        write
            .open_table(METADATA)
            .expect("retirement subtype metadata")
            .insert(BLOB_RETIREMENT_DELIVERY_COUNT, 1)
            .expect("corrupt retirement delivery count");
        write.commit().expect("commit subtype corruption");
    }
    assert!(matches!(
        drive_maintenance_class_until(
            &store,
            lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
            Some(retired_at),
            |_| false,
        ),
        Err(StoreError::AccountingMismatch {
            field: BLOB_RETIREMENT_DELIVERY_COUNT,
            durable: 1,
            reconstructed: 0,
        })
    ));
    assert!(
        store
            .get_blob(stored.transfer_id)
            .expect("failed retirement lookup")
            .is_some()
    );
    {
        let write = store
            .database
            .begin_write()
            .expect("repair test-only retirement subtype accounting");
        write
            .open_table(METADATA)
            .expect("retirement subtype metadata")
            .insert(BLOB_RETIREMENT_DELIVERY_COUNT, 0)
            .expect("restore retirement delivery count");
        write.commit().expect("commit subtype restoration");
    }
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    store
        .run_blob_maintenance_turn_with_sample(maintenance_budget(128), Some(retired_at))
        .expect("retire retirement-v3 publication");
    let retirement_generation = {
        let read = store
            .database
            .begin_read()
            .expect("retirement generation read");
        blob_subscription_retirement_generation_read(&read, stored.transfer_id)
            .expect("retirement generation")
            .expect("retired publication")
    };
    drop(store);

    // Recreate the accepted embedded-v2 predecessor exactly. Read-only
    // inspection must stay byte-stable; the next writable open migrates
    // the seed attempt, order row, and inverse owner atomically to v3.
    {
        let database = Database::open(&root.database).expect("retirement predecessor database");
        let write = database
            .begin_write()
            .expect("retirement predecessor write");
        for table in [
            BLOB_RETIREMENT_DELIVERIES,
            BLOB_RETIREMENT_DELIVERY_ORDER,
            BLOB_RETIREMENT_ACKNOWLEDGEMENTS,
            BLOB_RETIREMENT_DELIVERY_OWNERS,
        ] {
            write
                .delete_table(table)
                .expect("delete v3 retirement table");
        }
        let mut retired = Vec::with_capacity(41);
        retired.push(2);
        retired.extend_from_slice(stored.semantic_id.as_bytes());
        retired.extend_from_slice(&retirement_generation.to_be_bytes());
        let mut cursor = vec![1];
        cursor.extend_from_slice(&stored.acceptance_marker.to_be_bytes());
        cursor.extend_from_slice(&1u64.to_be_bytes());
        cursor.extend_from_slice(&1u64.to_be_bytes());
        cursor.extend_from_slice(&0u64.to_be_bytes());
        cursor.extend_from_slice(&0u64.to_be_bytes());
        for subscription_id in [subscription.id, removable_subscription.id] {
            let mut pending_key = [0u8; 40];
            pending_key[..32].copy_from_slice(subscription_id.as_bytes());
            pending_key[32..].copy_from_slice(&stored.acceptance_marker.to_be_bytes());
            write
                .open_table(BLOB_SUBSCRIPTION_PENDING)
                .expect("predecessor pending")
                .insert(pending_key.as_slice(), retired.as_slice())
                .expect("insert predecessor retired delivery");
            let mut cursor_key = [0u8; 64];
            cursor_key[..32].copy_from_slice(subscription_id.as_bytes());
            cursor_key[32..].copy_from_slice(stored.semantic_id.as_bytes());
            write
                .open_table(BLOB_DELIVERY_CURSORS)
                .expect("predecessor cursors")
                .insert(cursor_key.as_slice(), cursor.as_slice())
                .expect("insert predecessor cursor");
            lifecycle::insert_delivery_owner(&write, stored.transfer_id, &pending_key)
                .expect("insert predecessor delivery owner");
        }
        write
            .open_table(CONTROL_REVOCATIONS)
            .expect("predecessor revocations")
            .remove(services.publisher.identity().as_slice())
            .expect("remove synthetic revocation before strict inspection");
        {
            let mut metadata = write.open_table(METADATA).expect("predecessor metadata");
            metadata
                .insert(BLOB_DELIVERY_CURSOR_COUNT, 2)
                .expect("restore predecessor cursor count");
            for field in [
                BLOB_RETIREMENT_DELIVERY_COUNT,
                BLOB_RETIREMENT_DELIVERY_ORDER_COUNT,
                BLOB_RETIREMENT_ACKNOWLEDGEMENT_COUNT,
                BLOB_RETIREMENT_DELIVERY_OWNER_COUNT,
            ] {
                metadata
                    .remove(field)
                    .expect("remove v3 retirement counter");
            }
        }
        write.commit().expect("commit retirement predecessor");
    }
    let predecessor_digest = blob_database_digest(&root.database);
    let inspected = Store::inspect_existing(&root.database)
        .expect("read-only inspect embedded-v2 retirement predecessor");
    assert_eq!(inspected.blob_subscription_stats.pending_deliveries, 2);
    assert_eq!(blob_database_digest(&root.database), predecessor_digest);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("atomically migrate embedded-v2 retirement delivery");
    assert_eq!(
        store
            .blob_subscription_stats()
            .expect("audited migrated retirement stats")
            .pending_deliveries,
        2
    );
    let mut content_key = [0u8; 64];
    content_key[..32].copy_from_slice(subscription.id.as_bytes());
    content_key[32..].copy_from_slice(stored.semantic_id.as_bytes());
    let mut content_receipt = vec![1];
    content_receipt.extend_from_slice(&stored.acceptance_marker.to_be_bytes());
    content_receipt.extend_from_slice(&1u64.to_be_bytes());
    content_receipt.extend_from_slice(&1u64.to_be_bytes());
    let mut content_cursor = vec![1];
    content_cursor.extend_from_slice(&stored.acceptance_marker.to_be_bytes());
    content_cursor.extend_from_slice(&1u64.to_be_bytes());
    content_cursor.extend_from_slice(&1u64.to_be_bytes());
    content_cursor.extend_from_slice(&1u64.to_be_bytes());
    content_cursor.extend_from_slice(&1u64.to_be_bytes());
    {
        let write = store
            .database
            .begin_write()
            .expect("cross-family corruption write");
        write
            .open_table(BLOB_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("content acknowledgements")
            .insert(content_key.as_slice(), content_receipt.as_slice())
            .expect("insert content receipt beside v3 primary");
        write
            .open_table(BLOB_DELIVERY_CURSORS)
            .expect("content cursors")
            .insert(content_key.as_slice(), content_cursor.as_slice())
            .expect("insert content cursor beside v3 primary");
        let mut metadata = write.open_table(METADATA).expect("cross-family metadata");
        metadata
            .insert(BLOB_ACKNOWLEDGEMENT_COUNT, 1)
            .expect("account content receipt");
        metadata
            .insert(BLOB_DELIVERY_CURSOR_COUNT, 1)
            .expect("account content cursor");
        drop(metadata);
        write.commit().expect("commit cross-family corruption");
    }
    assert!(matches!(
        store.blob_subscription_stats(),
        Err(StoreError::BlobInvariant(
            "Blob delivery identity exists in both content and retirement ledgers"
        ))
    ));
    {
        let write = store
            .database
            .begin_write()
            .expect("write-audit cross-family corruption");
        assert!(matches!(
            crate::blob_subscription::audit_blob_subscription_tables(&write),
            Err(StoreError::BlobInvariant(
                "Blob delivery identity exists in both content and retirement ledgers"
            ))
        ));
    }
    {
        let write = store
            .database
            .begin_write()
            .expect("repair cross-family test corruption");
        write
            .open_table(BLOB_DELIVERY_ACKNOWLEDGEMENTS)
            .expect("content acknowledgements")
            .remove(content_key.as_slice())
            .expect("remove contradictory content receipt");
        write
            .open_table(BLOB_DELIVERY_CURSORS)
            .expect("content cursors")
            .remove(content_key.as_slice())
            .expect("remove contradictory content cursor");
        let mut metadata = write.open_table(METADATA).expect("cross-family metadata");
        metadata
            .insert(BLOB_ACKNOWLEDGEMENT_COUNT, 0)
            .expect("restore content receipt count");
        metadata
            .insert(BLOB_DELIVERY_CURSOR_COUNT, 0)
            .expect("restore content cursor count");
        drop(metadata);
        write.commit().expect("commit cross-family repair");
    }
    assert!(
        store
            .remove_blob_subscription_with_policy(&policy, removable_subscription.id)
            .expect("remove subscription with retirement notice")
            .removed
    );
    assert_eq!(
        store
            .blob_subscription_stats()
            .expect("audited post-removal retirement stats")
            .pending_deliveries,
        1
    );
    assert!(matches!(
        store.acknowledge_blob_delivery_with_policy(
            &policy,
            subscription.id,
            stored.semantic_id,
            content.token,
        ),
        Err(StoreError::Blob(BlobStoreError::ExpiredOrRetired))
    ));

    let plan = store
        .prepare_blob_retirement_poll_with_policy(&policy, subscription.id, 1)
        .expect("prepare first retirement notice");
    let first = store
        .commit_blob_retirement_poll_with_policy(&policy, &plan)
        .expect("commit first retirement notice")
        .deliveries
        .remove(0);
    assert_eq!(first.semantic_id, stored.semantic_id);
    assert_eq!(first.acceptance_marker, stored.acceptance_marker);
    assert_eq!(first.reason, lifecycle::RetirementReason::Invalidated);
    assert_eq!(first.attempt, 2);
    assert_eq!(first.token.as_bytes()[0], 2);
    assert!(matches!(
        store.acknowledge_blob_delivery_with_policy(
            &policy,
            subscription.id,
            stored.semantic_id,
            first.token,
        ),
        Err(StoreError::InvalidBlobDeliveryToken)
    ));
    assert!(matches!(
        store.acknowledge_blob_retirement_with_policy(
            &policy,
            subscription.id,
            stored.semantic_id,
            content.token,
        ),
        Err(StoreError::InvalidBlobDeliveryToken)
    ));

    let before_invalid = blob_complete_logical_digest(&store);
    let seed = crate::blob_subscription::blob_retirement_delivery_token(
        subscription.id,
        stored.semantic_id,
        first.subscription_incarnation,
        first.retirement_generation,
        1,
    );
    assert!(
        store
            .acknowledge_blob_retirement_with_policy(
                &policy,
                subscription.id,
                stored.semantic_id,
                seed,
            )
            .is_err()
    );
    assert_eq!(blob_complete_logical_digest(&store), before_invalid);

    let second_plan = store
        .prepare_blob_retirement_poll_with_policy(&policy, subscription.id, 1)
        .expect("prepare second retirement notice");
    let second = store
        .commit_blob_retirement_poll_with_policy(&policy, &second_plan)
        .expect("commit second retirement notice")
        .deliveries
        .remove(0);
    assert_eq!(second.attempt, 3);
    assert_eq!(second.retirement_generation, first.retirement_generation);
    assert_eq!(
        store
            .acknowledge_blob_retirement_with_policy(
                &policy,
                subscription.id,
                stored.semantic_id,
                first.token,
            )
            .expect("acknowledge earlier issued retirement attempt"),
        BlobDeliveryAck::Acknowledged
    );
    assert_eq!(
        store
            .acknowledge_blob_retirement_with_policy(
                &policy,
                subscription.id,
                stored.semantic_id,
                first.token,
            )
            .expect("retry issued retirement attempt"),
        BlobDeliveryAck::AlreadyAcknowledged
    );
    let future = crate::blob_subscription::blob_retirement_delivery_token(
        subscription.id,
        stored.semantic_id,
        first.subscription_incarnation,
        first.retirement_generation,
        4,
    );
    let before_future = blob_complete_logical_digest(&store);
    assert!(
        store
            .acknowledge_blob_retirement_with_policy(
                &policy,
                subscription.id,
                stored.semantic_id,
                future,
            )
            .is_err()
    );
    assert_eq!(blob_complete_logical_digest(&store), before_future);
    assert!(
        store
            .acknowledge_blob_retirement_with_policy(
                &policy,
                BlobSubscriptionId::from_bytes([0xff; 32]),
                stored.semantic_id,
                first.token,
            )
            .is_err()
    );

    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(128),
            Some(CustodySample {
                clock_id: retired_at.clock_id,
                tick_ms: retired_at.tick_ms + lifecycle::DEFAULT_BLOB_RETIREMENT_RETENTION_MS,
            }),
        )
        .expect("expire retirement-v3 evidence");
    let empty_plan = store
        .prepare_blob_retirement_poll_with_policy(&policy, subscription.id, 1)
        .expect("prepare after retirement evidence expiry");
    assert!(
        store
            .commit_blob_retirement_poll_with_policy(&policy, &empty_plan)
            .expect("commit empty retirement poll")
            .deliveries
            .is_empty()
    );
    assert!(matches!(
        store.acknowledge_blob_retirement_with_policy(
            &policy,
            subscription.id,
            stored.semantic_id,
            first.token,
        ),
        Err(StoreError::BlobDeliveryNotFound)
    ));
}

#[test]
fn blob_publication_retirement_expiry_removes_delivery_and_acknowledgement_state() {
    // Production mutation caught: deleting only a retired publication
    // leaves delivery-ledger rows pointing at an identity that is now
    // correctly NotFound.
    let root = BlobTestRoot::new("retirement-expiry-delivery-ledger");
    let mut services = blob_services(0xe4);
    let plaintext = b"retirement expiry clears delivery ledger state".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("retirement delivery expiry store");
    let stored = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"retirement-expiry-delivery-operation",
    )
    .0;
    let policy = store
        .control_policy_snapshot()
        .expect("retirement delivery policy");
    let spec = BlobSubscriptionSpec {
        topic: blob_topic(),
        scope: blob_scope(),
        include_descendant_scopes: false,
    };
    let pending_subscription = store
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"expiry-pending-delivery".to_vec())
                .expect("pending subscription key"),
            spec.clone(),
        )
        .expect("pending subscription");
    let pending_plan = store
        .prepare_blob_subscription_poll_with_policy(&policy, pending_subscription.id, 1, 8)
        .expect("pending poll plan");
    let pending = store
        .commit_blob_subscription_poll_with_policy(
            &policy,
            &pending_plan,
            &all_blob_subscription_candidates_deliverable(&pending_plan),
        )
        .expect("pending delivery")
        .deliveries
        .remove(0);

    let acknowledged_subscription = store
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"expiry-acknowledged-delivery".to_vec())
                .expect("acknowledged subscription key"),
            spec,
        )
        .expect("acknowledged subscription");
    let acknowledged_plan = store
        .prepare_blob_subscription_poll_with_policy(&policy, acknowledged_subscription.id, 1, 8)
        .expect("acknowledged poll plan");
    let acknowledged = store
        .commit_blob_subscription_poll_with_policy(
            &policy,
            &acknowledged_plan,
            &all_blob_subscription_candidates_deliverable(&acknowledged_plan),
        )
        .expect("acknowledged delivery")
        .deliveries
        .remove(0);
    assert_eq!(
        store
            .acknowledge_blob_delivery_with_policy(
                &policy,
                acknowledged_subscription.id,
                stored.semantic_id,
                acknowledged.token,
            )
            .expect("acknowledge delivery"),
        BlobDeliveryAck::Acknowledged
    );

    let write = store
        .database
        .begin_write()
        .expect("delivery expiry revocation write");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe4; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("delivery expiry revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke delivery expiry publisher");
    write.commit().expect("commit delivery expiry revocation");

    let clock_id = [0xe5; 16];
    let retired_at = CustodySample {
        clock_id,
        tick_ms: 100,
    };
    drive_maintenance_class_until(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
        Some(retired_at),
        |store| retired_publication_age_for_test(store, stored.transfer_id).is_some(),
    )
    .expect("retire delivery publication");
    // This fixture has one pending delivery plus its inverse owner row,
    // one acknowledgement, and one cursor per subscription. Together
    // with the compact publication/index/deadline rows, a short budget
    // must reject the entire expiry unit before the first removal.
    let before_short_expiry = blob_complete_logical_digest(&store);
    let write = store
        .database
        .begin_write()
        .expect("delivery-ledger budget write");
    let cursor = lifecycle::BlobMaintenanceCursor {
        class: lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
        position: None,
    };
    assert!(matches!(
        expire_one_retirement_record_write(
            &write,
            &cursor,
            BlobMaintenanceBudget::new(8, 1, u64::MAX)
                .expect("short delivery-ledger expiry budget"),
            CustodySample {
                clock_id,
                tick_ms: retired_at.tick_ms + 3_888_000_000,
            },
        ),
        Err(StoreError::Blob(BlobStoreError::InvalidMaintenanceBudget))
    ));
    assert!(
        write
            .open_table(BLOB_PUBLICATIONS)
            .expect("publication after short delivery-ledger budget")
            .get(stored.transfer_id.as_bytes().as_slice())
            .expect("publication lookup after short delivery-ledger budget")
            .is_some()
    );
    assert_eq!(
        write
            .open_table(crate::blob_subscription::BLOB_SUBSCRIPTION_PENDING)
            .expect("content deliveries after short budget")
            .len()
            .expect("content delivery count after short budget"),
        0,
        "publication retirement already converted content delivery authority"
    );
    assert_eq!(
        write
            .open_table(crate::blob_subscription::BLOB_RETIREMENT_DELIVERIES)
            .expect("retirement deliveries after short budget")
            .len()
            .expect("retirement delivery count after short budget"),
        1
    );
    drop(write);
    assert_eq!(
        blob_complete_logical_digest(&store),
        before_short_expiry,
        "a rejected delivery-ledger expiry unit must be byte-identical"
    );
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    let expiry = store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(64),
            Some(CustodySample {
                clock_id,
                tick_ms: retired_at.tick_ms + 3_888_000_000,
            }),
        )
        .expect("expire retired publication");
    assert_eq!(
        expiry.rows_examined, 13,
        "publication expiry charges bounded subscription examination, its causal-fence insertion, and every removed row"
    );

    assert_eq!(
        store.get_blob(stored.transfer_id).expect("expired lookup"),
        None
    );
    // Expiry removes the bounded publication and delivery state, never its
    // permanent replay/causal authority.  These direct durable checks make
    // the following reopen failure distinguish an audit reconstruction
    // defect from a missing-evidence mutation.
    let read = store.database.begin_read().expect("expiry evidence read");
    let dot = stored.header.stamp.dot;
    let dot_key = accepted_dot_key(dot);
    assert_eq!(
        read.open_table(ACCEPTED_DOTS)
            .expect("accepted dots")
            .get(dot_key.as_slice())
            .expect("accepted dot lookup")
            .map(|value| value.value().to_vec()),
        Some(stored.semantic_id.as_bytes().to_vec())
    );
    assert!(
        read.open_table(lifecycle::BLOB_REPLAY_FENCES)
            .expect("replay fences")
            .get(dot_key.as_slice())
            .expect("replay fence lookup")
            .is_some()
    );
    assert!(
        read.open_table(PUBLISHER_HIGH_WATER)
            .expect("publisher high water")
            .get(dot.publisher.as_slice())
            .expect("publisher high-water lookup")
            .map_or(0, |value| value.value())
            >= dot.counter
    );
    let frontier_key =
        causal_frontier_key(&stored.header.topic, &stored.header.scope, dot.publisher)
            .expect("frontier key");
    assert!(
        read.open_table(CAUSAL_FRONTIER)
            .expect("causal frontier")
            .get(frontier_key.as_slice())
            .expect("causal frontier lookup")
            .map_or(0, |value| value.value())
            >= dot.counter
    );
    drop(read);
    assert_eq!(
        store
            .blob_subscription_stats()
            .expect("delivery ledger after retirement expiry"),
        BlobSubscriptionStats {
            subscriptions: 2,
            pending_deliveries: 0,
            acknowledged_deliveries: 0,
            delivery_cursors: 0,
            selector_generation: 2,
        }
    );
    for (subscription, token) in [
        (pending_subscription.id, pending.token),
        (acknowledged_subscription.id, acknowledged.token),
    ] {
        assert!(matches!(
            store.acknowledge_blob_delivery_with_policy(
                &policy,
                subscription,
                stored.semantic_id,
                token,
            ),
            Err(StoreError::BlobDeliveryNotFound)
        ));
    }
    let write = store
        .database
        .begin_write()
        .expect("remove synthetic expiry revocation");
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("delivery expiry revocations")
        .remove(services.publisher.identity().as_slice())
        .expect("remove delivery expiry revocation");
    write
        .commit()
        .expect("commit synthetic expiry revocation removal");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredRetirementRecords,
    );
    store
        .run_blob_maintenance_turn_with_sample(
            maintenance_budget(64),
            Some(CustodySample {
                clock_id,
                tick_ms: retired_at.tick_ms + 3_888_000_000,
            }),
        )
        .expect("expire publication-owned operation settlement");
    drop(store);
    let reopened = Store::open_for_mission(&root.database, services.authority)
        .expect("reopen after retirement expiry");
    assert_eq!(
        reopened
            .get_blob(stored.transfer_id)
            .expect("reopened expired lookup"),
        None
    );
    assert_eq!(
        reopened
            .blob_subscription_stats()
            .expect("reopened delivery ledger"),
        BlobSubscriptionStats {
            subscriptions: 2,
            pending_deliveries: 0,
            acknowledged_deliveries: 0,
            delivery_cursors: 0,
            selector_generation: 2,
        }
    );
}

#[test]
fn blob_acknowledgement_rejects_coexisting_retired_delivery() {
    // Production mutation caught: returning the retired lifecycle outcome
    // before checking a completed receipt masks contradictory ledger state.
    let root = BlobTestRoot::new("acknowledgement-retired-contradiction");
    let mut services = blob_services(0xe8);
    let plaintext = b"completed receipt cannot coexist with retired delivery".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("acknowledgement contradiction store");
    let stored = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"acknowledgement-contradiction-operation",
    )
    .0;
    let policy = store
        .control_policy_snapshot()
        .expect("acknowledgement contradiction policy");
    let subscription = store
        .create_blob_subscription_with_policy(
            &policy,
            &BlobSubscriptionKey::new(b"acknowledgement-contradiction".to_vec())
                .expect("acknowledgement contradiction key"),
            BlobSubscriptionSpec {
                topic: blob_topic(),
                scope: blob_scope(),
                include_descendant_scopes: false,
            },
        )
        .expect("acknowledgement contradiction subscription");
    let plan = store
        .prepare_blob_subscription_poll_with_policy(&policy, subscription.id, 1, 8)
        .expect("acknowledgement contradiction plan");
    let page = store
        .commit_blob_subscription_poll_with_policy(
            &policy,
            &plan,
            &all_blob_subscription_candidates_deliverable(&plan),
        )
        .expect("acknowledgement contradiction page");
    let delivery = page.deliveries[0].clone();
    assert_eq!(
        store
            .acknowledge_blob_delivery_with_policy(
                &policy,
                subscription.id,
                stored.semantic_id,
                delivery.token,
            )
            .expect("complete contradiction receipt"),
        BlobDeliveryAck::Acknowledged
    );

    let write = store
        .database
        .begin_write()
        .expect("acknowledgement contradiction revocation");
    let encoded =
        encode_revocation_index(services.authority, 1, ControlTransferId::new([0xe8; 32]));
    write
        .open_table(CONTROL_REVOCATIONS)
        .expect("acknowledgement contradiction revocations")
        .insert(services.publisher.identity().as_slice(), encoded.as_slice())
        .expect("revoke acknowledgement contradiction publisher");
    write
        .commit()
        .expect("commit acknowledgement contradiction revocation");
    set_maintenance_next_class(
        &store,
        lifecycle::BlobMaintenanceClass::ExpiredPublicationsAndPendingSources,
    );
    store
        .run_blob_maintenance_turn(maintenance_budget(64))
        .expect("retire acknowledgement contradiction publication");

    let write = store
        .database
        .begin_write()
        .expect("insert retired delivery contradiction");
    let retirement_generation = write
        .open_table(BLOB_PUBLICATIONS)
        .expect("retired publications")
        .get(stored.transfer_id.as_bytes().as_slice())
        .expect("retired publication lookup")
        .map(|record| lifecycle::publication_retirement(record.value()))
        .transpose()
        .expect("decode retired publication")
        .flatten()
        .expect("retired publication state")
        .1;
    let marker = stored.acceptance_marker;
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(subscription.id.as_bytes());
    key[32..].copy_from_slice(&marker.to_be_bytes());
    let mut retired = Vec::with_capacity(41);
    retired.push(2);
    retired.extend_from_slice(stored.semantic_id.as_bytes());
    retired.extend_from_slice(&retirement_generation.to_be_bytes());
    write
        .open_table(BLOB_SUBSCRIPTION_PENDING)
        .expect("pending deliveries")
        .insert(key.as_slice(), retired.as_slice())
        .expect("insert retired delivery beside receipt");
    lifecycle::insert_delivery_owner(&write, stored.transfer_id, key.as_slice())
        .expect("index contradictory retired delivery canonically");
    let mut metadata = write.open_table(METADATA).expect("delivery accounting");
    let pending = metadata
        .get(crate::blob_subscription::BLOB_PENDING_DELIVERY_COUNT)
        .expect("pending delivery accounting lookup")
        .expect("pending delivery accounting")
        .value();
    metadata
        .insert(
            crate::blob_subscription::BLOB_PENDING_DELIVERY_COUNT,
            pending.checked_add(1).expect("pending delivery count"),
        )
        .expect("increment contradictory pending delivery accounting");
    drop(metadata);
    write
        .commit()
        .expect("commit retired delivery contradiction");

    assert!(matches!(
        store.blob_subscription_stats(),
        Err(StoreError::BlobInvariant(
            "current Blob subscription ledger contains predecessor retirement state"
        ))
    ));
    assert!(matches!(
        store.acknowledge_blob_delivery_with_policy(
            &policy,
            subscription.id,
            stored.semantic_id,
            delivery.token,
        ),
        Err(StoreError::BlobInvariant(
            "Blob delivery is both retired and acknowledged"
        ))
    ));
}
