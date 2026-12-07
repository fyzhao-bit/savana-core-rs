use ed25519_dalek::SigningKey;
use savana_kernel_protocol::v2::{derive_ed25519_key_id_v2, Digest32V2};
use savana_policy_core::v2::{
    InstallerOrMdmVerifierV2, OperationalTrustRootPurposeV2, OperationalTrustRootSetItemV2,
    OperationalTrustRootSetV2,
};

fn digest(byte: u8) -> Digest32V2 {
    Digest32V2::new([byte; 32])
}

fn root(purpose: OperationalTrustRootPurposeV2, byte: u8) -> OperationalTrustRootSetItemV2 {
    OperationalTrustRootSetItemV2::new(
        purpose,
        SigningKey::from_bytes(&[byte; 32])
            .verifying_key()
            .to_bytes(),
        1,
        10,
        90,
    )
    .unwrap()
}

fn sort_roots(items: &mut [OperationalTrustRootSetItemV2]) {
    items.sort_by_key(|item| {
        (
            item.purpose().tag(),
            *item.key_id().as_bytes(),
            item.key_epoch(),
        )
    });
}

#[test]
fn operational_root_sets_reject_wrong_purpose_key_reuse_and_chain_forks() {
    let installer = SigningKey::from_bytes(&[10; 32]);
    let deployment_only = vec![root(
        OperationalTrustRootPurposeV2::DeploymentAuthorization,
        11,
    )];
    assert!(OperationalTrustRootSetV2::new_deployment_signed_for_test(
        digest(12),
        1,
        None,
        deployment_only,
        5,
        100,
        &installer,
        1,
    )
    .is_err());

    let shared_key = SigningKey::from_bytes(&[13; 32]).verifying_key().to_bytes();
    let mut reused = vec![
        OperationalTrustRootSetItemV2::new(
            OperationalTrustRootPurposeV2::DeploymentAuthorization,
            shared_key,
            1,
            10,
            90,
        )
        .unwrap(),
        OperationalTrustRootSetItemV2::new(
            OperationalTrustRootPurposeV2::RollbackAuthorization,
            shared_key,
            2,
            10,
            90,
        )
        .unwrap(),
    ];
    sort_roots(&mut reused);
    assert!(OperationalTrustRootSetV2::new_deployment_signed_for_test(
        digest(12),
        1,
        None,
        reused,
        5,
        100,
        &installer,
        1,
    )
    .is_err());

    let mut first_members = vec![
        root(OperationalTrustRootPurposeV2::DeploymentAuthorization, 14),
        root(OperationalTrustRootPurposeV2::RollbackAuthorization, 15),
    ];
    sort_roots(&mut first_members);
    let first = OperationalTrustRootSetV2::new_deployment_signed_for_test(
        digest(16),
        1,
        None,
        first_members.clone(),
        5,
        100,
        &installer,
        1,
    )
    .unwrap();
    let second = OperationalTrustRootSetV2::new_deployment_signed_for_test(
        digest(16),
        2,
        Some(first.signed_digest()),
        first_members,
        5,
        100,
        &installer,
        1,
    )
    .unwrap();
    second.validate_predecessor(Some(&first)).unwrap();
    assert!(second.validate_predecessor(None).is_err());

    let mut mutated = second.canonical_bytes().to_vec();
    *mutated.last_mut().unwrap() ^= 1;
    let verifier = InstallerOrMdmVerifierV2::new(
        derive_ed25519_key_id_v2(installer.verifying_key().to_bytes()),
        1,
        installer.verifying_key().to_bytes(),
    )
    .unwrap();
    assert!(OperationalTrustRootSetV2::from_canonical_bytes(&mutated, &verifier).is_err());
}
