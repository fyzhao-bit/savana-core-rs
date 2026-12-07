use savana_openclaw_release::{ReleaseReservationStore, ReservationError, VerifiedReleaseRequest};
use std::fs;
use tempfile::tempdir;

const GOLDEN_HEX: &str = include_str!("fixtures/provider-request-v2.hex");

fn golden() -> VerifiedReleaseRequest {
    let text = GOLDEN_HEX.trim().as_bytes();
    let bytes = text
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("valid golden hex digit"),
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect::<Vec<_>>();
    VerifiedReleaseRequest::decode(&bytes).unwrap()
}

#[test]
fn legacy_claimed_journal_is_readable_without_creating_new_legacy_authority() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("release.cbor");
    let store = ReleaseReservationStore::open(&path).unwrap();
    let reservation = store.reserve([0x41; 32], 10, 100).unwrap();
    let saved = fs::read(&path).unwrap();
    let mut d = minicbor::Decoder::new(&saved);
    d.array().unwrap();
    d.u16().unwrap();
    d.u64().unwrap();
    d.array().unwrap();
    d.u8().unwrap();
    let id = d.bytes().unwrap().to_vec();
    drop(store);
    // Encode the historical arity/tag directly; never use the new claim path.
    let old = golden();
    let mut e = minicbor::Encoder::new(Vec::new());
    e.array(4)
        .unwrap()
        .u16(1)
        .unwrap()
        .u64(2)
        .unwrap()
        .array(13)
        .unwrap()
        .u8(2)
        .unwrap()
        .bytes(&id)
        .unwrap()
        .bytes(&[0x41; 32])
        .unwrap()
        .u64(100)
        .unwrap()
        .str(old.canonical_url())
        .unwrap()
        .bytes(old.tls_identity_pin())
        .unwrap()
        .bytes(old.execution_nonce())
        .unwrap()
        .bytes(old.dispatch_core_digest())
        .unwrap()
        .bytes(old.dispatch_subject_digest())
        .unwrap()
        .bytes(old.credential_free_request_digest())
        .unwrap()
        .bytes(old.payload_digest())
        .unwrap()
        .bytes(old.wire_digest())
        .unwrap()
        .bytes(old.payload())
        .unwrap()
        .array(0)
        .unwrap();
    let legacy = e.into_writer();
    fs::write(&path, &legacy).unwrap();
    let reopened = ReleaseReservationStore::open(&path).unwrap();
    assert_eq!(
        reopened.read_delivery(&reservation).unwrap().payload(),
        old.payload()
    );
    assert_eq!(fs::read(&path).unwrap(), legacy); // opening never rewrites history
    reopened.complete_delivery(&reservation).unwrap();
    reopened.reserve([0x42; 32], 12, 100).unwrap();
    assert!(reopened.claim_next(13, golden()).is_err());
}

#[test]
fn timeout_and_indeterminate_seal_durably() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("release.cbor");
    let store = ReleaseReservationStore::open(&path).unwrap();
    store.reserve([0x51; 32], 10, 20).unwrap();
    assert_eq!(
        store.claim_next(21, golden()).unwrap_err(),
        ReservationError::Expired
    );
    drop(store);
    assert!(ReleaseReservationStore::open(&path)
        .unwrap()
        .is_sealed()
        .unwrap());

    ReleaseReservationStore::open(&path)
        .unwrap()
        .reconcile_after_operator_review()
        .unwrap();
    let store = ReleaseReservationStore::open(&path).unwrap();
    let reservation = store.reserve([0x52; 32], 30, 40).unwrap();
    store.seal_indeterminate(&reservation).unwrap();
    drop(store);
    assert!(ReleaseReservationStore::open(&path)
        .unwrap()
        .is_sealed()
        .unwrap());
}
