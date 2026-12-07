use ed25519_dalek::VerifyingKey;
#[cfg(any(test, feature = "test-support"))]
#[allow(unused_imports)] // used only by tests or by another platform's build
use ed25519_dalek::{Signer as _, SigningKey};
use savana_kernel_protocol::v2::{derive_ed25519_key_id_v2, Digest32V2, Ed25519KeyIdV2, Nonce32V2};

use super::{DeploymentControlErrorV2, DeploymentTransactionIntentV2};

#[derive(Clone)]
#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
pub struct DeploymentAuthorizationVerifierV2 {
    key_id: Ed25519KeyIdV2,
    key_epoch: u64,
    verifying_key: VerifyingKey,
}

impl std::fmt::Debug for DeploymentAuthorizationVerifierV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeploymentAuthorizationVerifierV2")
            .field("key_id", &self.key_id)
            .field("key_epoch", &self.key_epoch)
            .finish_non_exhaustive()
    }
}

impl DeploymentAuthorizationVerifierV2 {
    pub fn new(
        key_id: Ed25519KeyIdV2,
        key_epoch: u64,
        public_key: [u8; 32],
    ) -> Result<Self, DeploymentControlErrorV2> {
        if key_epoch == 0
            || is_zero(key_id.as_bytes())
            || derive_ed25519_key_id_v2(public_key) != key_id
        {
            return Err(DeploymentControlErrorV2::InvalidDeploymentTransaction);
        }
        let verifying_key = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| DeploymentControlErrorV2::InvalidDeploymentTransaction)?;
        Ok(Self {
            key_id,
            key_epoch,
            verifying_key,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPhaseHighWaterV2 {
    tag: u16,
    values: [Digest32V2; 21],
    canonical_bytes: Vec<u8>,
}

impl RecoveryPhaseHighWaterV2 {
    pub const fn tag(&self) -> u16 {
        self.tag
    }

    pub const fn values(&self) -> &[Digest32V2; 21] {
        &self.values
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RollbackGrantV2 {
    canonical_bytes: Vec<u8>,
    grant_id: Digest32V2,
    transaction_id: Nonce32V2,
    transaction_intent_digest: Digest32V2,
    installation_id: Digest32V2,
    installation_epoch: u64,
    expected_pre_active_manifest_digest: Digest32V2,
    attempted_manifest_digest: Digest32V2,
    recovery_target_digest: Digest32V2,
    phase_highwater: RecoveryPhaseHighWaterV2,
    expected_install_identity_profile_signed_digest: Digest32V2,
    issued_at_unix_ms: u64,
    not_before_unix_ms: u64,
    arm_expires_at_unix_ms: u64,
    rollback_support_until_unix_ms: u64,
    maximum_cutover_duration_ns: u64,
    maximum_boot_recovery_duration_ns: u64,
    signer_key_id: Ed25519KeyIdV2,
    signer_key_epoch: u64,
}

impl std::fmt::Debug for RollbackGrantV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RollbackGrantV2")
            .field("grant_id", &self.grant_id)
            .field("installation_epoch", &self.installation_epoch)
            .field(
                "rollback_support_until_unix_ms",
                &self.rollback_support_until_unix_ms,
            )
            .finish_non_exhaustive()
    }
}

impl RollbackGrantV2 {
    pub const fn grant_id(&self) -> Digest32V2 {
        self.grant_id
    }

    pub const fn transaction_id(&self) -> Nonce32V2 {
        self.transaction_id
    }

    pub const fn transaction_intent_digest(&self) -> Digest32V2 {
        self.transaction_intent_digest
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DeploymentTransactionV2 {
    canonical_bytes: Vec<u8>,
    intent: DeploymentTransactionIntentV2,
    rollback_grant: RollbackGrantV2,
    transaction_payload_digest: Digest32V2,
    authorization_key_id: Ed25519KeyIdV2,
    authorization_key_epoch: u64,
}

/// Bounded, non-authoritative key selection metadata parsed before signature
/// verification. Callers may use it only to select exact members from an
/// already authenticated deployment trust-root set, then must run the full
/// transaction decoder with those verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeploymentAuthorizationKeyRefsV2 {
    rollback_key_id: Ed25519KeyIdV2,
    rollback_key_epoch: u64,
    transaction_key_id: Ed25519KeyIdV2,
    transaction_key_epoch: u64,
    authorization_time_unix_ms: u64,
}

impl DeploymentAuthorizationKeyRefsV2 {
    pub const fn rollback_key_id(self) -> Ed25519KeyIdV2 {
        self.rollback_key_id
    }

    pub const fn rollback_key_epoch(self) -> u64 {
        self.rollback_key_epoch
    }

    pub const fn transaction_key_id(self) -> Ed25519KeyIdV2 {
        self.transaction_key_id
    }

    pub const fn transaction_key_epoch(self) -> u64 {
        self.transaction_key_epoch
    }

    pub const fn authorization_time_unix_ms(self) -> u64 {
        self.authorization_time_unix_ms
    }
}

impl std::fmt::Debug for DeploymentTransactionV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeploymentTransactionV2")
            .field("transaction_id", &self.intent.transaction_id())
            .field("intent_digest", &self.intent.intent_digest())
            .field(
                "transaction_payload_digest",
                &self.transaction_payload_digest,
            )
            .finish_non_exhaustive()
    }
}

impl DeploymentTransactionV2 {
    pub const fn intent(&self) -> &DeploymentTransactionIntentV2 {
        &self.intent
    }

    pub const fn rollback_grant(&self) -> &RollbackGrantV2 {
        &self.rollback_grant
    }

    pub const fn transaction_payload_digest(&self) -> Digest32V2 {
        self.transaction_payload_digest
    }

    pub const fn authorization_key_id(&self) -> Ed25519KeyIdV2 {
        self.authorization_key_id
    }

    pub const fn authorization_key_epoch(&self) -> u64 {
        self.authorization_key_epoch
    }
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}
