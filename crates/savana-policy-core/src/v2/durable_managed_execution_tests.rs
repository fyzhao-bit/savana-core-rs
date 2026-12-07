use super::*;

fn read(f: &Fixture, p: &KernelPreparedDispatchV2) -> ManagedExecutionSnapshotV04 {
    f.store
        .managed_execution_snapshot_v04(
            task(),
            p.preparation().execution_nonce(),
            p.preparation().dispatch_core_digest(),
        )
        .unwrap()
}
fn prepared() -> (Fixture, Input, KernelPreparedDispatchV2) {
    let mut f = Fixture::build(true);
    f.activate().unwrap();
    let mut input = f.input(40, 1, 1);
    let key = f.managed_keys[0];
    attach(&f, &mut input, key);
    let p = f.prepare(&input).unwrap();
    (f, input, p)
}
fn table_json(f: &Fixture) -> serde_json::Value {
    serde_json::from_slice(&f.store.snapshot.continuations.encode().unwrap()).unwrap()
}
fn with_json(f: &Fixture, json: serde_json::Value) -> DurableG4SnapshotV2 {
    let mut s = f.store.snapshot.clone();
    s.continuations = serde_json::from_value(json).unwrap();
    s
}

#[test]
fn managed_execution_fails_atomically_on_original_quota_and_commit_failure() {
    let mut f = Fixture::build(true);
    f.activate().unwrap();
    let key = f.managed_keys[0];
    let mut a = f.input(40, 1, 1);
    attach(&f, &mut a, key);
    let before = f.store.snapshot.continuations.encode().unwrap();
    let head = f.store.current_head;
    f.store
        .set_before_next_commit_hook_for_test(|| Err(G4Error::DurableStateIo));
    assert!(matches!(f.prepare(&a), Err(G4Error::DurableStateIo)));
    assert_eq!(f.store.snapshot.continuations.encode().unwrap(), before);
    assert_eq!(f.store.current_head, head);
    assert_eq!(f.store.snapshot.payload_schema, 7);
    assert!(!f.store.snapshot.continuations.has_execution_snapshots());
    f.prepare_at(&a, now(), 1).unwrap();
    let mut b = f.input(41, 2, 1);
    let key = f.managed_keys[1];
    attach(&f, &mut b, key);
    let before = f.store.snapshot.continuations.encode().unwrap();
    let head = f.store.current_head;
    assert!(f.prepare_at(&b, now(), 1).is_err());
    assert_eq!(f.store.snapshot.continuations.encode().unwrap(), before);
    assert_eq!(f.store.current_head, head);
    assert_eq!(f.usage(), (1, 4));
}

#[test]
fn managed_execution_snapshot_tampering_and_missing_required_pin_fail_restore() {
    let (f, _, _) = prepared();
    for change in 0..12 {
        let mut json = table_json(&f);
        let d = &mut json["records"][0]["dispatch"];
        match change {
            0 => {
                d["records"][0].as_object_mut().unwrap().remove("snapshot");
            }
            1 => d["snapshot_start"] = 1.into(),
            2 => {
                d.as_object_mut().unwrap().remove("snapshot_start");
            }
            3 => d["records"][0]["snapshot"]["body"]["execution"][0] = 99.into(),
            4 => d["records"][0]["snapshot"]["body"]["request_binding"][0] = 99.into(),
            5 => d["records"][0]["snapshot"]["body"]["source_policy"][0] = 99.into(),
            6 => d["records"][0]["snapshot"]["body"]["dispatch_policy"][0] = 99.into(),
            7 => d["records"][0]["snapshot"]["body"]["action_content"][0] = 99.into(),
            8 => d["records"][0]["snapshot"]["body"]["revision"] = 2.into(),
            9 => d["records"][0]["snapshot"]["body"]["resource"]["object"][0] = 99.into(),
            10 => d["records"][0]["snapshot"]["body"]["content"][0] = 99.into(),
            _ => d["records"][0]["snapshot"]["body"]["label"] = "forged label".into(),
        }
        assert!(
            validate_snapshot(&with_json(&f, json)).is_err(),
            "case {change}"
        );
    }
    let mut snapshot = f.store.snapshot.clone();
    snapshot.payload_schema = 7;
    assert!(validate_snapshot(&snapshot).is_err());
}

#[test]
fn managed_execution_matching_current_revision_rechecks_bytes_even_with_rehashed_pin() {
    let (f, _, _) = prepared();
    let mut json = table_json(&f);
    let mut pin: crate::v2::managed_execution::StoredManagedExecutionSnapshotV04 =
        serde_json::from_value(json["records"][0]["dispatch"]["records"][0]["snapshot"].clone())
            .unwrap();
    pin.body.content = b"not source content".to_vec();
    let pin =
        crate::v2::managed_execution::StoredManagedExecutionSnapshotV04::new(pin.body).unwrap();
    json["records"][0]["dispatch"]["records"][0]["snapshot"] = serde_json::to_value(pin).unwrap();
    assert!(validate_snapshot(&with_json(&f, json)).is_err());
}

// Build an authentic old-layout fixture using the private writer, not a public
// downgrade API. Old code stored admitted facts/charges but no input snapshots.
fn emulate_schema7_writer(f: &mut Fixture) {
    let mut json = table_json(f);
    let d = &mut json["records"][0]["dispatch"];
    d.as_object_mut().unwrap().remove("snapshot_start");
    for a in d["records"].as_array_mut().unwrap() {
        a.as_object_mut().unwrap().remove("snapshot");
    }
    let mut old = with_json(f, json);
    old.payload_schema = 7;
    validate_snapshot(&old).unwrap();
    f.store.snapshot.payload_schema = 7;
    f.store.commit(old).unwrap();
}

#[test]
fn managed_execution_legacy_history_is_never_backfilled_and_new_suffix_is_pinned() {
    let (mut f, a, p) = prepared();
    emulate_schema7_writer(&mut f);
    let key = f.managed_keys[0];
    f.store
        .update_managed_resource_v04(key, 1, Some(("changed", b"not original")), now())
        .unwrap();
    let mut f = f.reopen();
    let head = f.store.current_head;
    assert!(f
        .store
        .managed_execution_snapshot_v04(
            task(),
            p.preparation().execution_nonce(),
            p.preparation().dispatch_core_digest()
        )
        .is_err());
    assert_eq!(
        f.prepare(&a).unwrap().preparation().kind(),
        DispatchPreparationKindV2::Replay
    );
    assert_eq!(f.store.current_head, head);
    assert_eq!(f.store.snapshot.payload_schema, 7);
    let mut b = f.input(41, 2, 1);
    let key = f.managed_keys[1];
    attach(&f, &mut b, key);
    let q = f.prepare(&b).unwrap();
    assert_eq!(
        table_json(&f)["records"][0]["dispatch"]["snapshot_start"],
        1
    );
    assert_eq!(f.store.snapshot.payload_schema, 8);
    assert_eq!(f.usage(), (2, 8));
    let f = f.reopen();
    assert_eq!(read(&f, &q).content(), b"private initial bytes");
    assert!(f
        .store
        .managed_execution_snapshot_v04(
            task(),
            p.preparation().execution_nonce(),
            p.preparation().dispatch_core_digest()
        )
        .is_err());
}

#[test]
fn managed_execution_external_sources_keep_old_format_and_have_no_snapshot() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    let mut input = f.input(40, 1, 1);
    f.attach(&mut input, 50);
    let p = f.prepare(&input).unwrap();
    assert_eq!(f.store.snapshot.payload_schema, 6);
    assert!(!f.store.snapshot.continuations.has_execution_snapshots());
    let json = table_json(&f);
    assert!(json["records"][0]["dispatch"]
        .get("snapshot_start")
        .is_none());
    assert!(json["records"][0]["dispatch"]["records"][0]
        .get("snapshot")
        .is_none());
    assert!(f
        .store
        .managed_execution_snapshot_v04(
            task(),
            p.preparation().execution_nonce(),
            p.preparation().dispatch_core_digest()
        )
        .is_err());
    let f = f.reopen();
    assert_eq!(f.usage(), (1, 4));
}

#[test]
fn managed_execution_snapshot_constructor_is_bounded_and_closed() {
    let (f, _, _) = prepared();
    let json = table_json(&f);
    let body = &json["records"][0]["dispatch"]["records"][0]["snapshot"]["body"];
    for change in 0..5 {
        let mut b: crate::v2::managed_execution::SnapshotBody =
            serde_json::from_value(body.clone()).unwrap();
        match change {
            0 => b.content = vec![1; 32769],
            1 => b.label = "a".repeat(257),
            2 => b.label = "bad\nlabel".into(),
            3 => b.revision = 0,
            _ => b.execution = [0; 32],
        }
        assert!(crate::v2::managed_execution::StoredManagedExecutionSnapshotV04::new(b).is_err());
    }
    let mut unknown = body.clone();
    unknown["outbound_allowed"] = true.into();
    assert!(serde_json::from_value::<crate::v2::managed_execution::SnapshotBody>(unknown).is_err());
}

#[test]
fn managed_execution_rollback_cannot_remove_pin_and_restore_unspent_budget() {
    let mut f = Fixture::build(true);
    f.activate().unwrap();
    let path = f.dir.path().join(STATE_FILE_NAME);
    let before = std::fs::read(&path).unwrap();
    let key = f.managed_keys[0];
    let mut input = f.input(40, 1, 1);
    attach(&f, &mut input, key);
    let p = f.prepare(&input).unwrap();
    assert_eq!(read(&f, &p).content(), b"private initial bytes");
    let anchor = f.anchor.clone();
    drop(f.store);
    // Deliberately restore a genuine old encrypted file, not a forged plaintext.
    std::fs::write(&path, before).unwrap();
    assert!(matches!(
        DurableG4StateV2::open_for_test_in_namespace(
            &path,
            [0x81; 32],
            anchor,
            DurableStateNamespaceV2::new_for_test(2, 0x54)
        ),
        Err(G4Error::DurableStateRollback)
    ));
}
