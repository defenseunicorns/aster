use super::*;

fn pressure_database_digest(path: &Path) -> [u8; 32] {
    let database = redb::Builder::new()
        .open_read_only(path)
        .expect("read pressure database");
    let read = database.begin_read().expect("pressure digest read");
    let mut digest = Sha256::new();
    let tables = read
        .list_tables()
        .expect("pressure digest table names")
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    for table in pressure::pressure_table_names_for_test() {
        digest.update(table.as_bytes());
        digest.update([u8::from(tables.contains(table))]);
    }
    for table in [
        pressure::BLOB_PRESSURE_PUBLICATION_ROOTS,
        pressure::BLOB_PRESSURE_PENDING_ROOTS,
        pressure::BLOB_PRESSURE_VARIANT_SUMMARIES,
        pressure::BLOB_PRESSURE_PUBLICATIONS,
        pressure::BLOB_PRESSURE_CONTENT_PUBLICATIONS,
    ] {
        if tables.contains(table.name()) {
            for row in read
                .open_table(table)
                .expect("pressure digest table")
                .iter()
                .expect("pressure digest rows")
            {
                let (key, value) = row.expect("pressure digest row");
                digest.update(key.value());
                digest.update(value.value());
            }
        }
    }
    if tables.contains(pressure::BLOB_PRESSURE_PENDING_SOURCES.name()) {
        for row in read
            .open_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
            .expect("pending pressure digest table")
            .iter()
            .expect("pending pressure digest rows")
        {
            let (key, value) = row.expect("pending pressure digest row");
            digest.update(key.value());
            digest.update(value.value());
        }
    }
    if tables.contains(pressure::BLOB_PRESSURE_VARIANTS.name()) {
        for row in read
            .open_table(pressure::BLOB_PRESSURE_VARIANTS)
            .expect("variant pressure digest table")
            .iter()
            .expect("variant pressure digest rows")
        {
            let (key, value) = row.expect("variant pressure digest row");
            digest.update(key.value());
            digest.update(value.value());
        }
    }
    if tables.contains(pressure::BLOB_PRESSURE_METADATA.name()) {
        for row in read
            .open_table(pressure::BLOB_PRESSURE_METADATA)
            .expect("pressure metadata")
            .iter()
            .expect("pressure metadata rows")
        {
            let (key, value) = row.expect("pressure metadata row");
            digest.update(key.value().as_bytes());
            digest.update(value.value().to_be_bytes());
        }
    }
    if tables.contains(pressure::BLOB_PRESSURE_REANCHOR_CURSORS.name()) {
        for row in read
            .open_table(pressure::BLOB_PRESSURE_REANCHOR_CURSORS)
            .expect("pressure reanchor cursor table")
            .iter()
            .expect("pressure reanchor cursor rows")
        {
            let (key, value) = row.expect("pressure reanchor cursor row");
            digest.update([key.value()]);
            digest.update(value.value());
        }
    }
    for table in [
        pressure::BLOB_PRESSURE_DURABLE_PUBLICATIONS,
        pressure::BLOB_PRESSURE_DURABLE_CONTENT_PUBLICATIONS,
    ] {
        if tables.contains(table.name()) {
            for row in read
                .open_table(table)
                .expect("durable pressure digest table")
                .iter()
                .expect("durable pressure digest rows")
            {
                let (key, value) = row.expect("durable pressure digest row");
                digest.update(key.value());
                digest.update(value.value());
            }
        }
    }
    if tables.contains(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES.name()) {
        for row in read
            .open_table(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES)
            .expect("durable pending pressure digest table")
            .iter()
            .expect("durable pending pressure digest rows")
        {
            let (key, value) = row.expect("durable pending pressure digest row");
            digest.update(key.value());
            digest.update(value.value());
        }
    }
    if tables.contains(pressure::BLOB_PRESSURE_DURABLE_VARIANTS.name()) {
        for row in read
            .open_table(pressure::BLOB_PRESSURE_DURABLE_VARIANTS)
            .expect("durable variant pressure digest table")
            .iter()
            .expect("durable variant pressure digest rows")
        {
            let (key, value) = row.expect("durable variant pressure digest row");
            digest.update(key.value());
            digest.update(value.value());
        }
    }
    digest.finalize().into()
}

fn retain_durable_pressure_tables_for_test(path: &Path, retained: u8) {
    let database = Database::open(path).expect("raw durable pressure layout database");
    let write = database
        .begin_write()
        .expect("durable pressure layout write");
    if retained & 0b0001 == 0 {
        write
            .delete_table(pressure::BLOB_PRESSURE_DURABLE_PUBLICATIONS)
            .expect("delete durable publication index");
    }
    if retained & 0b0010 == 0 {
        write
            .delete_table(pressure::BLOB_PRESSURE_DURABLE_CONTENT_PUBLICATIONS)
            .expect("delete durable content-publication index");
    }
    if retained & 0b0100 == 0 {
        write
            .delete_table(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES)
            .expect("delete durable pending-source index");
    }
    if retained & 0b1000 == 0 {
        write
            .delete_table(pressure::BLOB_PRESSURE_DURABLE_VARIANTS)
            .expect("delete durable variant index");
    }
    write.commit().expect("commit durable pressure layout");
}

fn rewrite_pressure_v5_as_pre_task5_for_test(path: &Path) {
    const FINITE_ROOT_MASK: u64 = 1 << 63;

    let database = Database::open(path).expect("raw pre-Task-5 pressure-v5 database");
    let write = database
        .begin_write()
        .expect("pre-Task-5 pressure-v5 write");

    let summaries = {
        let table = write
            .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .expect("current pressure variant summaries");
        table
            .iter()
            .expect("current pressure variant summary rows")
            .map(|row| {
                let (key, value) = row.expect("current pressure variant summary row");
                let mut value = value.value().to_vec();
                let encoded_roots = u64::from_be_bytes(
                    value[27..35]
                        .try_into()
                        .expect("pressure variant summary root count"),
                );
                value[27..35].copy_from_slice(&(encoded_roots & !FINITE_ROOT_MASK).to_be_bytes());
                (key.value().to_vec(), value)
            })
            .collect::<Vec<_>>()
    };
    {
        let mut table = write
            .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .expect("pre-Task-5 pressure variant summaries");
        for (key, value) in summaries {
            table
                .insert(key.as_slice(), value.as_slice())
                .expect("rewrite raw pre-Task-5 variant summary");
        }
    }

    let variants = {
        let table = write
            .open_table(pressure::BLOB_PRESSURE_VARIANTS)
            .expect("current pressure variants");
        table
            .iter()
            .expect("current pressure variant rows")
            .map(|row| {
                let (key, value) = row.expect("current pressure variant row");
                let mut key = key.value();
                let encoded_roots = u64::from_be_bytes(
                    key[68..76]
                        .try_into()
                        .expect("pressure variant index root count"),
                );
                key[68..76].copy_from_slice(&(encoded_roots & !FINITE_ROOT_MASK).to_be_bytes());
                (key, value.value().to_vec())
            })
            .collect::<Vec<_>>()
    };
    {
        let mut table = write
            .open_table(pressure::BLOB_PRESSURE_VARIANTS)
            .expect("pre-Task-5 pressure variants");
        let keys = table
            .iter()
            .expect("pre-Task-5 pressure variant keys")
            .map(|row| row.expect("pre-Task-5 pressure variant key").0.value())
            .collect::<Vec<_>>();
        for key in keys {
            table
                .remove(&key)
                .expect("remove current pressure variant index");
        }
        for (key, value) in variants {
            table
                .insert(&key, value.as_slice())
                .expect("insert raw pre-Task-5 pressure variant index");
        }
    }

    write
        .delete_table(pressure::BLOB_PRESSURE_DURABLE_PUBLICATIONS)
        .expect("delete pre-Task-5 durable publication index");
    write
        .delete_table(pressure::BLOB_PRESSURE_DURABLE_CONTENT_PUBLICATIONS)
        .expect("delete pre-Task-5 durable content-publication index");
    write
        .delete_table(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES)
        .expect("delete pre-Task-5 durable pending-source index");
    write
        .delete_table(pressure::BLOB_PRESSURE_DURABLE_VARIANTS)
        .expect("delete pre-Task-5 durable variant index");
    write
        .commit()
        .expect("commit genuine pre-Task-5 pressure-v5 layout");
}

fn strip_blob_pressure_schema_for_test(path: &Path) {
    let database = Database::open(path).expect("raw pressure predecessor database");
    let write = database.begin_write().expect("pressure predecessor write");
    write
        .delete_table(pressure::BLOB_PRESSURE_METADATA)
        .expect("delete pressure metadata");
    for table in [
        pressure::BLOB_PRESSURE_PUBLICATION_ROOTS,
        pressure::BLOB_PRESSURE_PENDING_ROOTS,
        pressure::BLOB_PRESSURE_VARIANT_SUMMARIES,
        pressure::BLOB_PRESSURE_PUBLICATIONS,
        pressure::BLOB_PRESSURE_CONTENT_PUBLICATIONS,
    ] {
        write.delete_table(table).expect("delete pressure table");
    }
    write
        .delete_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
        .expect("delete pending pressure table");
    write
        .delete_table(pressure::BLOB_PRESSURE_VARIANTS)
        .expect("delete variant pressure table");
    for table in [
        pressure::BLOB_PRESSURE_DURABLE_PUBLICATIONS,
        pressure::BLOB_PRESSURE_DURABLE_CONTENT_PUBLICATIONS,
    ] {
        write
            .delete_table(table)
            .expect("delete durable pressure table");
    }
    write
        .delete_table(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES)
        .expect("delete durable pending pressure table");
    write
        .delete_table(pressure::BLOB_PRESSURE_DURABLE_VARIANTS)
        .expect("delete durable variant pressure table");
    write
        .delete_table(pressure::BLOB_PRESSURE_REANCHOR_CURSORS)
        .expect("delete pressure reanchor cursors");
    write.commit().expect("commit pressure predecessor");
}

#[test]
fn blob_pressure_schema_requires_writable_atomic_idempotent_migration() {
    let root = BlobTestRoot::new("pressure-schema-migration");
    drop(Store::open(&root.database).expect("current pressure schema"));
    downgrade_blob_lifecycle_to_v3_for_test(&root.database);
    strip_blob_pressure_schema_for_test(&root.database);

    assert_blob_schema_invariant(
        &Store::inspect_existing(&root.database)
            .expect_err("read-only predecessor must not migrate"),
    );
    pressure::TEST_PRESSURE_MIGRATION_FAULT.set(true);
    let interrupted = match Store::open(&root.database) {
        Ok(_) => panic!("interrupted migration must roll back"),
        Err(error) => error,
    };
    assert_blob_schema_invariant(&interrupted);
    pressure::TEST_PRESSURE_MIGRATION_FAULT.set(false);
    let database = redb::Builder::new()
        .open_read_only(&root.database)
        .expect("read rolled-back predecessor");
    let tables = database
        .begin_read()
        .expect("rolled-back predecessor read")
        .list_tables()
        .expect("rolled-back predecessor tables")
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    assert!(!tables.contains(pressure::BLOB_PRESSURE_METADATA.name()));

    drop(database);
    drop(Store::open(&root.database).expect("writable pressure migration"));
    let first = pressure_database_digest(&root.database);
    Store::inspect_existing(&root.database).expect("inspect migrated pressure schema");
    drop(Store::open(&root.database).expect("idempotent pressure reopen"));
    assert_eq!(pressure_database_digest(&root.database), first);
}

#[test]
fn blob_pressure_writable_migration_rebuilds_previous_expiry_order() {
    let root = BlobTestRoot::new("pressure-expiry-order-migration");
    let mut services = blob_services(0xd7);
    let plaintext = b"previous pressure expiry order".to_vec();
    let prepared = prepared_blob(&plaintext);
    let store = Store::open_for_mission(&root.database, services.authority)
        .expect("previous expiry-order store");
    let (publication, _, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"previous-expiry-order",
    );
    drop(store);
    downgrade_blob_lifecycle_to_v3_for_test(&root.database);
    let database = Database::open(&root.database).unwrap();
    let write = database.begin_write().unwrap();
    write
        .open_table(pressure::BLOB_PRESSURE_METADATA)
        .unwrap()
        .insert("schema_version", 2)
        .unwrap();
    write.commit().unwrap();
    drop(database);
    let predecessor = blob_database_digest(&root.database);
    Store::inspect_existing(&root.database)
        .expect("read-only previous order is audited without migration");
    assert_eq!(blob_database_digest(&root.database), predecessor);
    drop(
        Store::open_for_mission(&root.database, services.authority)
            .expect("writable previous order rebuild"),
    );
    Store::inspect_existing(&root.database).expect("inspect rebuilt expiry order");
    let database = Database::open(&root.database).unwrap();
    let read = database.begin_read().unwrap();
    assert_eq!(
        read.open_table(pressure::BLOB_PRESSURE_METADATA)
            .unwrap()
            .get("schema_version")
            .unwrap()
            .unwrap()
            .value(),
        5
    );
    let summary = pressure::decode_variant_summary(
        read.open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap()
            .get(publication.variant_id.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value(),
    )
    .unwrap();
    assert!(!summary.has_finite_roots);
    let indexed = read
        .open_table(pressure::BLOB_PRESSURE_VARIANTS)
        .unwrap()
        .iter()
        .unwrap()
        .find_map(|row| {
            let (key, _) = row.unwrap();
            let (candidate, variant) = pressure::decode_variant_index_key(&key.value()).unwrap();
            (variant == publication.variant_id).then_some(candidate)
        })
        .expect("migrated finite variant index");
    assert_eq!(indexed, summary);
}

#[test]
fn finite_pressure_v2_and_v4_audit_then_migrate_to_current_indexes() {
    for (label, pressure_version) in [("finite-pressure-v2", 2), ("finite-pressure-v4", 4)] {
        let root = BlobTestRoot::new(label);
        let mut services = blob_services(pressure_version as u8);
        let plaintext = format!("{label} migration fixture").into_bytes();
        let prepared = prepared_blob(&plaintext);
        let store = Store::open_for_mission(&root.database, services.authority)
            .expect("finite pressure predecessor store");
        let (publication, operation, _) = publish_blob(
            &store,
            &mut services,
            &prepared,
            &plaintext,
            1,
            label.as_bytes(),
        );
        rewrite_live_blob_as_finite_for_retirement_test(
            &store,
            &publication,
            Some(&operation),
            50_000,
            100,
            CustodySample {
                clock_id: [pressure_version as u8; 16],
                tick_ms: 10_000,
            },
        );
        drop(store);

        if pressure_version == 2 {
            downgrade_blob_policy_to_v4_for_test(&root.database);
            let database = Database::open(&root.database).unwrap();
            let write = database.begin_write().unwrap();
            write
                .open_table(pressure::BLOB_PRESSURE_METADATA)
                .unwrap()
                .insert(pressure::PRESSURE_SCHEMA_VERSION_FIELD, 2)
                .unwrap();
            write.commit().unwrap();
        } else {
            downgrade_blob_policy_to_v4_for_test(&root.database);
        }

        let database = Database::open(&root.database).unwrap();
        let read = database.begin_read().unwrap();
        let encoded = read
            .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap()
            .get(publication.variant_id.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        assert_eq!(encoded[27] & 0x80, 0, "historical count must be raw");
        assert!(
            !pressure::decode_variant_summary(&encoded)
                .unwrap()
                .has_finite_roots,
            "historical generations must not decode a v5 aggregate"
        );
        drop(read);
        drop(database);

        let predecessor = blob_database_digest(&root.database);
        Store::inspect_existing(&root.database).expect("read-only finite predecessor audit");
        assert_eq!(blob_database_digest(&root.database), predecessor);

        drop(
            Store::open_for_mission(&root.database, services.authority)
                .expect("writable finite pressure migration"),
        );
        Store::inspect_existing(&root.database).expect("inspect migrated finite pressure");
        let database = Database::open(&root.database).unwrap();
        let read = database.begin_read().unwrap();
        let encoded = read
            .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap()
            .get(publication.variant_id.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        assert_ne!(encoded[27] & 0x80, 0, "v5 aggregate must mark finite roots");
        assert!(
            pressure::decode_variant_summary(&encoded)
                .unwrap()
                .has_finite_roots
        );
        assert!(
            read.open_table(pressure::BLOB_PRESSURE_DURABLE_PUBLICATIONS)
                .unwrap()
                .iter()
                .unwrap()
                .next()
                .is_none()
        );
        assert!(
            read.open_table(pressure::BLOB_PRESSURE_DURABLE_VARIANTS)
                .unwrap()
                .iter()
                .unwrap()
                .next()
                .is_none()
        );
        drop(read);
        drop(database);
        let migrated = pressure_database_digest(&root.database);
        drop(Store::open(&root.database).expect("idempotent finite pressure reopen"));
        assert_eq!(pressure_database_digest(&root.database), migrated);
    }
}

#[test]
fn exact_old_v5_pressure_layout_audits_then_populates_only_durable_indexes() {
    let target_root = BlobTestRoot::new("pressure-old-v5-upgrade-target");
    let source_root = BlobTestRoot::new("pressure-old-v5-upgrade-source");
    let mut services = blob_services(0x65);
    let mut pending_services = blob_services(0x65);
    assert_eq!(services.authority, pending_services.authority);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("old-v5 source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("old-v5 target store");

    let durable_plaintext = b"old-v5 durable publication".to_vec();
    let durable_prepared = prepared_blob(&durable_plaintext);
    let (durable_publication, _, _) = publish_blob(
        &target,
        &mut services,
        &durable_prepared,
        &durable_plaintext,
        1,
        b"old-v5-durable-publication",
    );

    let finite_only_plaintext = b"old-v5 finite-only publication".to_vec();
    let finite_only_prepared = prepared_blob(&finite_only_plaintext);
    let (finite_only_publication, finite_only_operation, _) = publish_blob(
        &target,
        &mut services,
        &finite_only_prepared,
        &finite_only_plaintext,
        1,
        b"old-v5-finite-only-publication",
    );

    let mixed_plaintext = b"old-v5 mixed finite and durable variant".to_vec();
    let mixed_prepared = prepared_blob(&mixed_plaintext);
    let (finite_publication, finite_operation, _) = publish_blob(
        &target,
        &mut services,
        &mixed_prepared,
        &mixed_plaintext,
        1,
        b"old-v5-finite-publication",
    );
    let (mixed_durable_publication, _, _) = publish_blob(
        &target,
        &mut services,
        &mixed_prepared,
        &mixed_plaintext,
        1,
        b"old-v5-mixed-durable-publication",
    );
    assert_eq!(
        finite_publication.variant_id,
        mixed_durable_publication.variant_id
    );
    let checkpoint = CustodySample {
        clock_id: [0x65; 16],
        tick_ms: 10_000,
    };
    rewrite_live_blob_as_finite_for_retirement_test(
        &target,
        &finite_only_publication,
        Some(&finite_only_operation),
        50_000,
        100,
        checkpoint,
    );
    rewrite_live_blob_as_finite_for_retirement_test(
        &target,
        &finite_publication,
        Some(&finite_operation),
        50_000,
        100,
        checkpoint,
    );

    let finite_pending_plaintext = b"old-v5 finite pending source".to_vec();
    let finite_pending_prepared = prepared_blob(&finite_pending_plaintext);
    let finite_pending_proof = prepare_blob_proof_with_lifetime(
        &source,
        &mut pending_services,
        &finite_pending_prepared,
        &finite_pending_plaintext,
        1,
        Priority::Immediate,
        Some(50_000),
    );
    let finite_pending_plan = finite_pending_proof
        .blob
        .transfer_plan(&finite_pending_proof.manifest_bytes)
        .expect("old-v5 finite pending plan");
    let finite_pending = BlobTransferId::new(finite_pending_proof.blob.envelope_id());
    let policy = target.control_policy_snapshot().expect("old-v5 policy");
    assert_eq!(
        target
            .test_stage_verified_finite_blob_source_with_policy(
                &policy,
                &finite_pending_proof.blob,
                &finite_pending_proof.sealed,
                &finite_pending_plan,
                100,
                checkpoint,
            )
            .expect("stage old-v5 finite pending source"),
        BlobSourceStageOutcome::Inserted
    );

    let durable_pending_plaintext = b"old-v5 durable pending source".to_vec();
    let durable_pending_prepared = prepared_blob(&durable_pending_plaintext);
    let durable_pending_proof = prepare_blob_proof(
        &source,
        &mut pending_services,
        &durable_pending_prepared,
        &durable_pending_plaintext,
        1,
    );
    let durable_pending_plan = durable_pending_proof
        .blob
        .transfer_plan(&durable_pending_proof.manifest_bytes)
        .expect("old-v5 durable pending plan");
    let durable_pending = BlobTransferId::new(durable_pending_proof.blob.envelope_id());
    assert_eq!(
        target
            .stage_verified_blob_source_with_lifetime(
                &policy,
                &durable_pending_proof.blob,
                &durable_pending_proof.sealed,
                &durable_pending_plan,
                None,
            )
            .expect("stage old-v5 durable pending source"),
        BlobSourceStageOutcome::Inserted
    );
    drop(target);
    drop(source);

    let database = Database::open(&target_root.database).unwrap();
    let read = database.begin_read().unwrap();
    let durable_publication_transfers = BTreeSet::from([
        durable_publication.transfer_id,
        mixed_durable_publication.transfer_id,
    ]);
    let expected_publications = read
        .open_table(pressure::BLOB_PRESSURE_PUBLICATIONS)
        .unwrap()
        .iter()
        .unwrap()
        .filter_map(|row| {
            let (key, _) = row.unwrap();
            let candidate = pressure::decode_publication_key(key.value()).unwrap();
            durable_publication_transfers
                .contains(&candidate.transfer_id)
                .then(|| key.value().to_vec())
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(expected_publications.len(), 2);
    let expected_content_publications = read
        .open_table(pressure::BLOB_PRESSURE_CONTENT_PUBLICATIONS)
        .unwrap()
        .iter()
        .unwrap()
        .filter_map(|row| {
            let (key, _) = row.unwrap();
            let candidate = pressure::decode_content_publication_key(key.value()).unwrap();
            durable_publication_transfers
                .contains(&candidate.publication.transfer_id)
                .then(|| key.value().to_vec())
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(expected_content_publications.len(), 2);
    let expected_pending = read
        .open_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
        .unwrap()
        .iter()
        .unwrap()
        .find_map(|row| {
            let (key, _) = row.unwrap();
            let candidate = pressure::decode_pending_index_key(&key.value()).unwrap();
            (candidate.transfer_id == durable_pending).then_some(key.value())
        })
        .expect("durable pending canonical key");
    let finite_pending_variant = pressure::decode_pending_root(
        read.open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap()
            .get(finite_pending.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value(),
    )
    .unwrap()
    .variant_id;
    let durable_pending_variant = pressure::decode_pending_root(
        read.open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
            .unwrap()
            .get(durable_pending.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value(),
    )
    .unwrap()
    .variant_id;
    let durable_variants =
        BTreeSet::from([durable_publication.variant_id, durable_pending_variant]);
    let expected_variants = read
        .open_table(pressure::BLOB_PRESSURE_VARIANTS)
        .unwrap()
        .iter()
        .unwrap()
        .filter_map(|row| {
            let (key, _) = row.unwrap();
            let (_, variant) = pressure::decode_variant_index_key(&key.value()).unwrap();
            durable_variants.contains(&variant).then_some(key.value())
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(expected_variants.len(), 2);
    assert_ne!(finite_pending, durable_pending);
    drop(read);
    drop(database);

    rewrite_pressure_v5_as_pre_task5_for_test(&target_root.database);
    let database = Database::open(&target_root.database).unwrap();
    let read = database.begin_read().unwrap();
    for (variant, expected_publication_roots) in [
        (finite_only_publication.variant_id, 1),
        (finite_publication.variant_id, 2),
        (finite_pending_variant, 0),
    ] {
        let summary_bytes = read
            .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap()
            .get(variant.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        let raw_publication_roots = u64::from_be_bytes(summary_bytes[27..35].try_into().unwrap());
        assert_eq!(
            raw_publication_roots, expected_publication_roots,
            "pre-Task-5 v5 summary stores the raw publication-root count"
        );
        assert_eq!(
            raw_publication_roots & (1 << 63),
            0,
            "pre-Task-5 v5 summary has no finite-root aggregate"
        );
        assert!(
            !pressure::decode_variant_summary(&summary_bytes)
                .unwrap()
                .has_finite_roots
        );
        let variant_key = read
            .open_table(pressure::BLOB_PRESSURE_VARIANTS)
            .unwrap()
            .iter()
            .unwrap()
            .find_map(|row| {
                let (key, _) = row.unwrap();
                let (_, indexed_variant) =
                    pressure::decode_variant_index_key(&key.value()).unwrap();
                (indexed_variant == variant).then_some(key.value())
            })
            .expect("pre-Task-5 v5 variant index");
        assert_eq!(
            u64::from_be_bytes(variant_key[68..76].try_into().unwrap()),
            expected_publication_roots,
            "pre-Task-5 v5 index stores the raw publication-root count"
        );
    }
    drop(read);
    drop(database);
    let old_v5 = pressure_database_digest(&target_root.database);
    Store::inspect_existing(&target_root.database)
        .expect("read-only exact old-v5 audit without durable tables");
    assert_eq!(pressure_database_digest(&target_root.database), old_v5);

    pressure::TEST_PRESSURE_MIGRATION_FAULT.set(true);
    let interrupted = match Store::open_for_mission(&target_root.database, services.authority) {
        Ok(_) => panic!("interrupted exact old-v5 upgrade must roll back"),
        Err(error) => error,
    };
    assert_blob_schema_invariant(&interrupted);
    pressure::TEST_PRESSURE_MIGRATION_FAULT.set(false);
    assert_eq!(
        pressure_database_digest(&target_root.database),
        old_v5,
        "old-v5 canonical bytes and table layout roll back atomically"
    );
    Store::inspect_existing(&target_root.database)
        .expect("rolled-back exact old-v5 image remains byte-exact and auditable");

    drop(
        Store::open_for_mission(&target_root.database, services.authority)
            .expect("writable exact old-v5 durable-index upgrade"),
    );
    Store::inspect_existing(&target_root.database).expect("post-upgrade current-v5 full audit");
    let database = Database::open(&target_root.database).unwrap();
    let read = database.begin_read().unwrap();
    for variant in [
        finite_only_publication.variant_id,
        finite_publication.variant_id,
        finite_pending_variant,
    ] {
        let summary_bytes = read
            .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
            .unwrap()
            .get(variant.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        assert_ne!(
            u64::from_be_bytes(summary_bytes[27..35].try_into().unwrap()) & (1 << 63),
            0,
            "current v5 summary restores the finite-root aggregate"
        );
        assert!(
            pressure::decode_variant_summary(&summary_bytes)
                .unwrap()
                .has_finite_roots
        );
        let variant_key = read
            .open_table(pressure::BLOB_PRESSURE_VARIANTS)
            .unwrap()
            .iter()
            .unwrap()
            .find_map(|row| {
                let (key, _) = row.unwrap();
                let (summary, indexed_variant) =
                    pressure::decode_variant_index_key(&key.value()).unwrap();
                (indexed_variant == variant).then_some((key.value(), summary))
            })
            .expect("current v5 finite variant index");
        assert_ne!(
            u64::from_be_bytes(variant_key.0[68..76].try_into().unwrap()) & (1 << 63),
            0,
            "current v5 index restores the finite-root aggregate"
        );
        assert!(variant_key.1.has_finite_roots);
    }
    let actual_publications = read
        .open_table(pressure::BLOB_PRESSURE_DURABLE_PUBLICATIONS)
        .unwrap()
        .iter()
        .unwrap()
        .map(|row| row.unwrap().0.value().to_vec())
        .collect::<BTreeSet<_>>();
    let actual_content_publications = read
        .open_table(pressure::BLOB_PRESSURE_DURABLE_CONTENT_PUBLICATIONS)
        .unwrap()
        .iter()
        .unwrap()
        .map(|row| row.unwrap().0.value().to_vec())
        .collect::<BTreeSet<_>>();
    let actual_pending = read
        .open_table(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES)
        .unwrap()
        .iter()
        .unwrap()
        .map(|row| row.unwrap().0.value())
        .collect::<BTreeSet<_>>();
    let actual_variants = read
        .open_table(pressure::BLOB_PRESSURE_DURABLE_VARIANTS)
        .unwrap()
        .iter()
        .unwrap()
        .map(|row| row.unwrap().0.value())
        .collect::<BTreeSet<_>>();
    assert_eq!(actual_publications, expected_publications);
    assert_eq!(actual_content_publications, expected_content_publications);
    assert_eq!(actual_pending, BTreeSet::from([expected_pending]));
    assert_eq!(actual_variants, expected_variants);
    drop(read);
    drop(database);
    let upgraded = pressure_database_digest(&target_root.database);
    drop(Store::open(&target_root.database).expect("idempotent current-v5 reopen"));
    assert_eq!(pressure_database_digest(&target_root.database), upgraded);
}

#[test]
fn blob_pressure_schema_rejects_partial_current_without_repair() {
    let root = BlobTestRoot::new("pressure-schema-partial");
    drop(Store::open(&root.database).expect("current pressure schema"));
    let database = Database::open(&root.database).expect("partial pressure database");
    let write = database.begin_write().expect("partial pressure write");
    write
        .delete_table(pressure::BLOB_PRESSURE_VARIANTS)
        .expect("delete one pressure table");
    write.commit().expect("commit partial pressure schema");
    drop(database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&root.database)
            .expect_err("read-only partial pressure schema must fail"),
    );
    let writable = match Store::open(&root.database) {
        Ok(_) => panic!("writable partial pressure schema must fail"),
        Err(error) => error,
    };
    assert_blob_schema_invariant(&writable);

    let missing_old_v5 = BlobTestRoot::new("pressure-old-v5-missing-canonical");
    drop(Store::open(&missing_old_v5.database).expect("create current pressure schema"));
    rewrite_pressure_v5_as_pre_task5_for_test(&missing_old_v5.database);
    let database = Database::open(&missing_old_v5.database).unwrap();
    let write = database.begin_write().unwrap();
    write
        .delete_table(pressure::BLOB_PRESSURE_VARIANTS)
        .expect("delete old-v5 canonical variant table");
    write.commit().unwrap();
    drop(database);
    let before = pressure_database_digest(&missing_old_v5.database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&missing_old_v5.database)
            .expect_err("old-v5 layout missing a canonical table must fail read-only"),
    );
    let writable = Store::open(&missing_old_v5.database)
        .err()
        .expect("old-v5 layout missing a canonical table must fail writable");
    assert_blob_schema_invariant(&writable);
    assert_eq!(pressure_database_digest(&missing_old_v5.database), before);

    for retained in 1..0b1111 {
        let partial = BlobTestRoot::new(&format!("partial-durable-pressure-{retained:04b}"));
        drop(Store::open(&partial.database).expect("create complete current pressure schema"));
        retain_durable_pressure_tables_for_test(&partial.database, retained);
        let before = pressure_database_digest(&partial.database);
        assert_blob_schema_invariant(
            &Store::inspect_existing(&partial.database)
                .expect_err("partial durable-only table set must fail read-only"),
        );
        let writable = Store::open(&partial.database)
            .err()
            .expect("partial durable-only table set must fail writable");
        assert_blob_schema_invariant(&writable);
        assert_eq!(
            pressure_database_digest(&partial.database),
            before,
            "partial durable-only table set must not be repaired"
        );
    }

    for (label, lifecycle_version, pressure_version) in
        [("current-old", 4, 3), ("old-current", 3, 4)]
    {
        let mixed = BlobTestRoot::new(label);
        drop(Store::open(&mixed.database).expect("create complete current schema"));
        let database = Database::open(&mixed.database).expect("mixed-schema database");
        let write = database.begin_write().expect("mixed-schema write");
        write
            .open_table(lifecycle::BLOB_LIFECYCLE_METADATA)
            .expect("lifecycle metadata")
            .insert("schema_version", lifecycle_version)
            .expect("set lifecycle generation");
        write
            .open_table(pressure::BLOB_PRESSURE_METADATA)
            .expect("pressure metadata")
            .insert(pressure::PRESSURE_SCHEMA_VERSION_FIELD, pressure_version)
            .expect("set pressure generation");
        write.commit().expect("commit mixed schema");
        drop(database);
        let before = blob_database_digest(&mixed.database);
        assert_blob_schema_invariant(
            &Store::inspect_existing(&mixed.database)
                .expect_err("read-only mixed schema must fail closed"),
        );
        let writable = Store::open(&mixed.database)
            .err()
            .expect("writable mixed schema must fail closed");
        assert_blob_schema_invariant(&writable);
        assert_eq!(
            blob_database_digest(&mixed.database),
            before,
            "mixed schema must remain byte-identical"
        );
    }
}

#[test]
fn blob_pressure_audit_rejects_orphaned_index_rows_without_repair() {
    let root = BlobTestRoot::new("pressure-orphan-index");
    drop(Store::open(&root.database).expect("current pressure schema"));
    let database = Database::open(&root.database).expect("pressure corruption database");
    let write = database.begin_write().expect("pressure corruption write");
    write
        .open_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
        .expect("pending pressure index")
        .insert(&[1u8; 68], &[] as &[u8])
        .expect("insert orphan pressure index");
    write.commit().expect("commit pressure corruption");
    drop(database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&root.database)
            .expect_err("read-only pressure audit must reject orphan index"),
    );
    let writable = match Store::open(&root.database) {
        Ok(_) => panic!("writable pressure audit must not repair orphan index"),
        Err(error) => error,
    };
    assert_blob_schema_invariant(&writable);

    let old_v5_corrupt = BlobTestRoot::new("pressure-old-v5-canonical-corruption");
    drop(Store::open(&old_v5_corrupt.database).expect("current old-v5 source schema"));
    let database = Database::open(&old_v5_corrupt.database).unwrap();
    let write = database.begin_write().unwrap();
    write
        .open_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
        .unwrap()
        .insert(&[3u8; 68], &[] as &[u8])
        .unwrap();
    write.commit().unwrap();
    drop(database);
    rewrite_pressure_v5_as_pre_task5_for_test(&old_v5_corrupt.database);
    let before = pressure_database_digest(&old_v5_corrupt.database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&old_v5_corrupt.database)
            .expect_err("corrupt old-v5 canonical image must fail read-only"),
    );
    let writable = Store::open(&old_v5_corrupt.database)
        .err()
        .expect("corrupt old-v5 canonical image must fail before upgrade");
    assert_blob_schema_invariant(&writable);
    assert_eq!(pressure_database_digest(&old_v5_corrupt.database), before);

    let durable_root = BlobTestRoot::new("pressure-orphan-durable-index");
    drop(Store::open(&durable_root.database).expect("current durable pressure schema"));
    let database = Database::open(&durable_root.database).unwrap();
    let write = database.begin_write().unwrap();
    write
        .open_table(pressure::BLOB_PRESSURE_DURABLE_PENDING_SOURCES)
        .unwrap()
        .insert(&[2u8; 68], &[] as &[u8])
        .unwrap();
    write.commit().unwrap();
    drop(database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&durable_root.database)
            .expect_err("orphan durable-only pressure index must fail the audit"),
    );
    let writable = match Store::open(&durable_root.database) {
        Ok(_) => panic!("writable audit must not repair an orphan durable-only index"),
        Err(error) => error,
    };
    assert_blob_schema_invariant(&writable);

    // The aggregate and index can agree with each other while lying about
    // the authoritative roots.  The full audit must still reject that
    // corruption rather than admitting the variant to durable selection.
    let aggregate_root = BlobTestRoot::new("pressure-finite-root-aggregate-corruption");
    let mut services = blob_services(0xd4);
    let store = Store::open_for_mission(&aggregate_root.database, services.authority)
        .expect("aggregate corruption store");
    let plaintext = b"finite root aggregate audit".to_vec();
    let prepared = prepared_blob(&plaintext);
    let (publication, operation, _) = publish_blob(
        &store,
        &mut services,
        &prepared,
        &plaintext,
        1,
        b"finite-root-aggregate-audit",
    );
    rewrite_live_blob_as_finite_for_retirement_test(
        &store,
        &publication,
        Some(&operation),
        50_000,
        100,
        CustodySample {
            clock_id: [0xd4; 16],
            tick_ms: 10_000,
        },
    );
    drop(store);

    let database = Database::open(&aggregate_root.database).unwrap();
    let write = database.begin_write().unwrap();
    let encoded = write
        .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
        .unwrap()
        .get(publication.variant_id.as_bytes().as_slice())
        .unwrap()
        .unwrap()
        .value()
        .to_vec();
    let summary = pressure::decode_variant_summary(&encoded).unwrap();
    assert!(summary.has_finite_roots);
    let old_key = write
        .open_table(pressure::BLOB_PRESSURE_VARIANTS)
        .unwrap()
        .iter()
        .unwrap()
        .find_map(|row| {
            let (key, _) = row.unwrap();
            let key = key.value();
            let (_, variant) = pressure::decode_variant_index_key(&key).unwrap();
            (variant == publication.variant_id).then_some(key)
        })
        .expect("finite aggregate index key");
    write
        .open_table(pressure::BLOB_PRESSURE_VARIANTS)
        .unwrap()
        .remove(&old_key)
        .unwrap()
        .expect("finite aggregate index");
    let contradictory = pressure::PressureVariantSummary {
        has_finite_roots: false,
        ..summary
    };
    let encoded = pressure::encode_variant_summary(contradictory);
    write
        .open_table(pressure::BLOB_PRESSURE_VARIANT_SUMMARIES)
        .unwrap()
        .insert(
            publication.variant_id.as_bytes().as_slice(),
            encoded.as_slice(),
        )
        .unwrap();
    let mut key = old_key;
    key[68] &= 0x7f;
    write
        .open_table(pressure::BLOB_PRESSURE_VARIANTS)
        .unwrap()
        .insert(&key, &[] as &[u8])
        .unwrap();
    write.commit().unwrap();
    drop(database);
    assert_blob_schema_invariant(
        &Store::inspect_existing(&aggregate_root.database)
            .expect_err("root-contradictory aggregate must fail the pressure audit"),
    );
}

#[test]
fn blob_pressure_equivalent_fraction_index_substitution_fails_closed_without_repair() {
    let source_root = BlobTestRoot::new("pressure-equivalent-fraction-source");
    let target_root = BlobTestRoot::new("pressure-equivalent-fraction-target");
    let mut services = blob_services(0xd5);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("equivalent-fraction source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("equivalent-fraction target store");
    let policy = target
        .control_policy_snapshot()
        .expect("equivalent-fraction policy");
    let plaintext = vec![0x51; SELECTED_BLOB_CHUNK_SIZE as usize + 13];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("equivalent-fraction plan");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage equivalent-fraction source");

    let read = target
        .database
        .begin_read()
        .expect("read canonical pressure root");
    let encoded_root = read
        .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
        .expect("pending pressure roots")
        .get(transfer.as_bytes().as_slice())
        .expect("read pending pressure root")
        .expect("pending pressure root exists")
        .value()
        .to_vec();
    drop(read);
    let root = pressure::decode_pending_root(&encoded_root).expect("decode pending root");
    let canonical = pressure::encode_pending_index_key(root.clone(), transfer);
    let equivalent = pressure::encode_pending_index_key(
        pressure::PressurePendingRoot {
            completion: pressure::PressureFraction::new(
                root.completion
                    .numerator()
                    .checked_mul(2)
                    .expect("small numerator"),
                root.completion
                    .denominator()
                    .checked_mul(2)
                    .expect("small denominator"),
            )
            .expect("equivalent completion"),
            ..root
        },
        transfer,
    );
    assert_ne!(canonical, equivalent);
    let write = target
        .database
        .begin_write()
        .expect("substitute equivalent pressure key");
    let mut pending = write
        .open_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
        .expect("pending pressure index");
    pending
        .remove(&canonical)
        .expect("remove canonical pressure key")
        .expect("canonical pressure key exists");
    pending
        .insert(&equivalent, &[] as &[u8])
        .expect("insert equivalent pressure key");
    drop(pending);
    write.commit().expect("commit equivalent key substitution");

    let mut source_depot = source.blob_depot().expect("source transfer depot");
    CoreBlobStore::begin_blob_with_lineage(
        &mut source_depot,
        plan.manifest(),
        plan.physical_lineage(),
    )
    .expect("activate source transfer plan");
    let carrier = plan
        .build_carrier(&mut source_depot, 0)
        .expect("build first transfer carrier");
    let object =
        BlobCarrierObjectId::new(carrier.object_id().wire_bytes()).expect("typed first carrier");
    let total_len = u64::try_from(carrier.bytes().len()).expect("carrier length");
    assert_blob_schema_invariant(
        &target
            .append_blob_carrier_prefix_with_policy(
                &policy,
                transfer,
                object,
                total_len,
                0,
                &carrier.bytes()[..carrier.bytes().len().min(MAX_BLOB_NETWORK_RANGE_BYTES)],
            )
            .expect_err("equivalent fraction substitution must fail before mutation"),
    );
    let read = target
        .database
        .begin_read()
        .expect("read rejected equivalent key");
    let stored = read
        .open_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
        .expect("pending pressure index")
        .iter()
        .expect("pending pressure keys")
        .map(|row| row.expect("pending pressure row").0.value())
        .collect::<Vec<_>>();
    assert!(stored.contains(&equivalent));
    assert!(!stored.contains(&canonical));
    drop(read);
    drop(target);

    assert_blob_schema_invariant(
        &Store::inspect_existing(&target_root.database)
            .expect_err("read-only audit must reject equivalent fraction substitution"),
    );
    let writable = match Store::open_for_mission(&target_root.database, services.authority) {
        Ok(_) => panic!("writable audit must not repair equivalent fraction substitution"),
        Err(error) => error,
    };
    assert_blob_schema_invariant(&writable);
    let database = redb::Builder::new()
        .open_read_only(&target_root.database)
        .expect("read unrepaired equivalent key");
    let read = database.begin_read().expect("unrepaired pressure read");
    let stored = read
        .open_table(pressure::BLOB_PRESSURE_PENDING_SOURCES)
        .expect("unrepaired pending pressure index")
        .iter()
        .expect("unrepaired pending pressure keys")
        .map(|row| row.expect("unrepaired pending pressure row").0.value())
        .collect::<Vec<_>>();
    assert!(stored.contains(&equivalent));
    assert!(!stored.contains(&canonical));
}

#[test]
fn blob_pressure_migration_preflights_pending_order_growth_against_staging_cap() {
    let source_root = BlobTestRoot::new("pressure-cap-source");
    let target_root = BlobTestRoot::new("pressure-cap-target");
    let mut services = blob_services(0xd6);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("pressure-cap source store");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("pressure-cap target store");
    let plaintext = vec![0x61; 4_103];
    let prepared = prepared_blob(&plaintext);
    let proof = prepare_blob_proof(&source, &mut services, &prepared, &plaintext, 1);
    let plan = proof
        .blob
        .transfer_plan(&proof.manifest_bytes)
        .expect("pressure-cap plan");
    let policy = target
        .control_policy_snapshot()
        .expect("pressure-cap policy");
    target
        .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, &plan)
        .expect("stage pressure-cap source");
    let transfer = BlobTransferId::new(proof.blob.envelope_id());
    drop(target);
    downgrade_blob_lifecycle_to_v3_for_test(&target_root.database);

    let exact_legacy_bytes = {
        let database = Database::open(&target_root.database).expect("pressure-cap database");
        let write = database
            .begin_write()
            .expect("pressure-cap predecessor write");
        let mut pending = write
            .open_table(BLOB_PENDING_SOURCES)
            .expect("pressure-cap pending sources");
        let current = pending
            .get(transfer.as_bytes().as_slice())
            .expect("read pressure-cap pending source")
            .expect("pressure-cap pending source exists")
            .value()
            .to_vec();
        let mut legacy = Vec::with_capacity(current.len() - 8);
        legacy.push(LEGACY_PENDING_BLOB_SOURCE_VERSION);
        legacy.extend_from_slice(&current[9..]);
        pending
            .insert(transfer.as_bytes().as_slice(), legacy.as_slice())
            .expect("write pressure-cap legacy source");
        drop(pending);
        let mut metadata = write
            .open_table(BLOB_NETWORK_METADATA)
            .expect("pressure-cap network metadata");
        let exact = metadata
            .get(BLOB_NETWORK_STAGING_BYTES)
            .expect("read pressure-cap staging bytes")
            .expect("pressure-cap staging bytes exist")
            .value()
            .checked_sub(8)
            .expect("legacy pending source is eight bytes smaller");
        metadata
            .insert(BLOB_NETWORK_STAGING_BYTES, exact)
            .expect("store exact pressure-cap legacy bytes");
        drop(metadata);
        write.commit().expect("commit pressure-cap predecessor");
        exact
    };
    strip_blob_pressure_schema_for_test(&target_root.database);

    let database = Database::open(&target_root.database).expect("open pressure-cap boundary");
    let boundary = MAX_BLOB_NETWORK_STAGING_BYTES - 7;
    let write = database.begin_write().expect("set pressure-cap boundary");
    write
        .open_table(BLOB_NETWORK_METADATA)
        .expect("pressure-cap metadata")
        .insert(BLOB_NETWORK_STAGING_BYTES, boundary)
        .expect("store pressure-cap boundary");
    write.commit().expect("commit pressure-cap boundary");

    let write = database
        .begin_write()
        .expect("attempt pressure-cap migration");
    let error = pressure::audit_or_migrate_pressure_write(&write)
        .expect_err("pending-order growth beyond staging cap must fail before mutation");
    assert!(matches!(
        error,
        StoreError::Blob(BlobStoreError::NetworkStagingByteLimitExceeded {
            current,
            incoming: 8,
            limit: MAX_BLOB_NETWORK_STAGING_BYTES,
        }) if current == boundary
    ));
    drop(write);

    let read = database
        .begin_read()
        .expect("read rolled-back pressure-cap state");
    assert_eq!(
        read.open_table(BLOB_NETWORK_METADATA)
            .expect("rolled-back pressure-cap metadata")
            .get(BLOB_NETWORK_STAGING_BYTES)
            .expect("read rolled-back pressure-cap bytes")
            .expect("rolled-back pressure-cap bytes exist")
            .value(),
        boundary
    );
    let legacy = read
        .open_table(BLOB_PENDING_SOURCES)
        .expect("rolled-back pressure-cap pending sources")
        .get(transfer.as_bytes().as_slice())
        .expect("read rolled-back pending source")
        .expect("rolled-back pending source exists")
        .value()
        .to_vec();
    assert_eq!(legacy[0], LEGACY_PENDING_BLOB_SOURCE_VERSION);
    assert!(
        !read
            .list_tables()
            .expect("rolled-back pressure-cap tables")
            .any(|table| table.name() == pressure::BLOB_PRESSURE_METADATA.name())
    );
    drop(read);

    let write = database
        .begin_write()
        .expect("restore exact legacy byte count");
    write
        .open_table(BLOB_NETWORK_METADATA)
        .expect("restore pressure-cap metadata")
        .insert(BLOB_NETWORK_STAGING_BYTES, exact_legacy_bytes)
        .expect("restore exact legacy bytes");
    write.commit().expect("commit exact legacy bytes");
    drop(database);

    drop(
        Store::open_for_mission(&target_root.database, services.authority)
            .expect("retry pressure migration after restoring capacity"),
    );
    Store::inspect_existing(&target_root.database)
        .expect("reopen successfully migrated pressure-cap store");
}

#[test]
fn blob_pressure_migration_orders_legacy_pending_sources_by_transfer_identity() {
    let source_root = BlobTestRoot::new("pressure-order-source");
    let target_root = BlobTestRoot::new("pressure-order-target");
    let mut services = blob_services(0xd4);
    let source = Store::open_for_mission(&source_root.database, services.authority)
        .expect("pressure order source");
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("pressure order target");
    let first_plaintext = vec![0x41; 4_097];
    let second_plaintext = vec![0x42; 4_099];
    let first_prepared = prepared_blob(&first_plaintext);
    let second_prepared = prepared_blob(&second_plaintext);
    let first = prepare_blob_proof(&source, &mut services, &first_prepared, &first_plaintext, 1);
    let second = prepare_blob_proof(
        &source,
        &mut services,
        &second_prepared,
        &second_plaintext,
        1,
    );
    let first_plan = first
        .blob
        .transfer_plan(&first.manifest_bytes)
        .expect("first pressure plan");
    let second_plan = second
        .blob
        .transfer_plan(&second.manifest_bytes)
        .expect("second pressure plan");
    let policy = target.control_policy_snapshot().expect("pressure policy");
    let mut sources = [
        (
            BlobTransferId::new(first.blob.envelope_id()),
            &first,
            &first_plan,
        ),
        (
            BlobTransferId::new(second.blob.envelope_id()),
            &second,
            &second_plan,
        ),
    ];
    sources.sort_unstable_by_key(|(transfer, _, _)| *transfer);
    for (_, proof, plan) in sources.iter().rev() {
        assert_eq!(
            target
                .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, plan,)
                .expect("stage pressure source"),
            BlobSourceStageOutcome::Inserted
        );
    }
    drop(target);
    downgrade_blob_lifecycle_to_v3_for_test(&target_root.database);
    {
        let database = Database::open(&target_root.database).expect("legacy pending database");
        let write = database.begin_write().expect("legacy pending write");
        let mut table = write
            .open_table(BLOB_PENDING_SOURCES)
            .expect("legacy pending sources");
        for (transfer, _, _) in &sources {
            let current = table
                .get(transfer.as_bytes().as_slice())
                .expect("read current pending source")
                .expect("current pending source exists")
                .value()
                .to_vec();
            let mut legacy = Vec::with_capacity(current.len() - 8);
            legacy.push(LEGACY_PENDING_BLOB_SOURCE_VERSION);
            legacy.extend_from_slice(&current[9..]);
            table
                .insert(transfer.as_bytes().as_slice(), legacy.as_slice())
                .expect("write legacy pending source");
        }
        drop(table);
        let mut metadata = write
            .open_table(BLOB_NETWORK_METADATA)
            .expect("legacy network metadata");
        let staging_bytes = metadata
            .get(BLOB_NETWORK_STAGING_BYTES)
            .expect("read legacy staging bytes")
            .expect("legacy staging bytes exist")
            .value();
        metadata
            .insert(
                BLOB_NETWORK_STAGING_BYTES,
                staging_bytes
                    .checked_sub(8 * u64::try_from(sources.len()).expect("small source count"))
                    .expect("legacy encoding shrinks staging rows"),
            )
            .expect("adjust legacy staging bytes");
        drop(metadata);
        write.commit().expect("commit legacy pending sources");
    }
    strip_blob_pressure_schema_for_test(&target_root.database);
    assert!(
        Store::inspect_existing(&target_root.database).is_err(),
        "legacy pending pressure state needs writable migration"
    );
    let target = Store::open_for_mission(&target_root.database, services.authority)
        .expect("migrate pending pressure orders");
    let read = target.database.begin_read().expect("read pending orders");
    let roots = read
        .open_table(pressure::BLOB_PRESSURE_PENDING_ROOTS)
        .expect("pending pressure roots");
    let authoritative = read
        .open_table(BLOB_PENDING_SOURCES)
        .expect("authoritative pending sources");
    for (index, (transfer, _, _)) in sources.iter().enumerate() {
        let expected_order = u64::try_from(index + 1).expect("small order");
        let encoded = roots
            .get(transfer.as_bytes().as_slice())
            .expect("read pending pressure root")
            .expect("pending pressure root exists");
        assert_eq!(
            pressure::decode_pending_root(encoded.value())
                .expect("decode pending pressure root")
                .acceptance_order,
            expected_order
        );
        assert_eq!(
            decode_pending_blob_source(
                authoritative
                    .get(transfer.as_bytes().as_slice())
                    .expect("read authoritative pending source")
                    .expect("authoritative pending source exists")
                    .value(),
            )
            .expect("decode authoritative pending source")
            .pending_acceptance_order,
            expected_order,
        );
    }
    let metadata = read
        .open_table(pressure::BLOB_PRESSURE_METADATA)
        .expect("pressure metadata");
    assert_eq!(
        metadata
            .get(pressure::NEXT_PENDING_ACCEPTANCE_ORDER)
            .expect("read next pending order")
            .expect("next pending order exists")
            .value(),
        3
    );
    drop(metadata);
    drop(authoritative);
    drop(roots);
    drop(read);

    let (_, proof, plan) = &sources[0];
    assert_eq!(
        target
            .stage_verified_blob_source_with_policy(&policy, &proof.blob, &proof.sealed, plan,)
            .expect("retry migrated pending source"),
        BlobSourceStageOutcome::Duplicate
    );

    let migrated_eviction = target
        .run_blob_pressure_recovery(
            pressure::BlobCapacityRecoveryDemand::new(
                pressure::BlobCapacityPartition::NetworkStagingRows,
                Priority::Flash,
                1,
            )
            .unwrap(),
            pressure::BlobPressureRecoveryBudget::new(
                MAX_BLOB_PRESSURE_FINAL_ROOT_ROWS,
                MAX_BLOB_PRESSURE_FINAL_ROOT_BYTES,
                1,
                1,
                1,
            )
            .unwrap(),
            None,
        )
        .expect("evict oldest migrated pending source");
    assert_eq!(migrated_eviction.evicted_transfer_ids(), &[sources[0].0]);
    assert!(target.pending_blob_source(sources[0].0).unwrap().is_none());
    assert!(target.pending_blob_source(sources[1].0).unwrap().is_some());

    let write = target
        .database
        .begin_write()
        .expect("seed pending-order overflow");
    write
        .open_table(pressure::BLOB_PRESSURE_METADATA)
        .expect("pressure metadata")
        .insert(pressure::NEXT_PENDING_ACCEPTANCE_ORDER, u64::MAX)
        .expect("set pending-order overflow");
    write.commit().expect("commit pending-order overflow");
    let overflow_plaintext = vec![0x43; 4_101];
    let overflow_prepared = prepared_blob(&overflow_plaintext);
    let overflow = prepare_blob_proof(
        &source,
        &mut services,
        &overflow_prepared,
        &overflow_plaintext,
        1,
    );
    let overflow_plan = overflow
        .blob
        .transfer_plan(&overflow.manifest_bytes)
        .expect("overflow pressure plan");
    let overflow_transfer = BlobTransferId::new(overflow.blob.envelope_id());
    assert_blob_schema_invariant(
        &target
            .stage_verified_blob_source_with_policy(
                &policy,
                &overflow.blob,
                &overflow.sealed,
                &overflow_plan,
            )
            .expect_err("pending-order overflow must reject before commit"),
    );
    assert!(
        target
            .pending_blob_source(overflow_transfer)
            .expect("overflow source lookup")
            .is_none()
    );
    drop(target);
    Store::inspect_existing(&target_root.database).expect("retry retains migrated pressure order");
}
