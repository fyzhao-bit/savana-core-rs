use ed25519_dalek::VerifyingKey;
#[cfg(any(test, feature = "test-support"))]
#[allow(unused_imports)] // used only by tests or by another platform's build
use ed25519_dalek::{Signer as _, SigningKey};
use savana_kernel_protocol::v2::{derive_ed25519_key_id_v2, Digest32V2, Ed25519KeyIdV2, Nonce32V2};

use super::{DeploymentControlErrorV2, DeploymentLedgerProjectionV2};

const HIGHEST_EVER_DOMAIN_COUNT_V2: usize = 29;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ClosedSecurityDomainV2 {
    BinaryRelease = 1,
    Policy = 2,
    Registry = 3,
    Ontology = 4,
    ModelSet = 5,
    ResourceProfile = 6,
    DestinationProjection = 7,
    DisplayProjection = 8,
    ValidatorSet = 9,
    GrammarSchema = 10,
    ProtocolLock = 11,
    ServiceIdentityLock = 12,
    ApprovalLock = 13,
    JarvisArtifact = 14,
    EgressPolicySet = 15,
    ExecutorConnectorRegistry = 16,
    ExecutorKeyLock = 17,
    PlannerLock = 18,
    CompletionEvidenceTrustPolicy = 19,
    ServiceUnitSet = 20,
    SocketOrXpcUnitSet = 21,
    ServiceStoreProjectionSet = 22,
    SandboxProfileSet = 23,
    EntitlementProfileSet = 24,
    CodeIntegrityLock = 25,
    DeploymentTrustRootSet = 26,
    ActivationTrustRootSet = 27,
    ReleaseTrustRootSet = 28,
    DeclassificationTrustRootSet = 29,
}

impl ClosedSecurityDomainV2 {
    pub const fn tag(self) -> u16 {
        self as u16
    }

    pub const fn index(self) -> usize {
        self.tag() as usize - 1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighWaterEntryV2 {
    sequence: u64,
    content_digest: Digest32V2,
    key_epoch: u64,
}

impl HighWaterEntryV2 {
    pub const fn content_digest(self) -> Digest32V2 {
        self.content_digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighestEverV2 {
    entries: [HighWaterEntryV2; HIGHEST_EVER_DOMAIN_COUNT_V2],
}

impl HighestEverV2 {
    pub const fn entry(&self, domain: ClosedSecurityDomainV2) -> HighWaterEntryV2 {
        self.entries[domain.index()]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum RollbackOriginPhaseV2 {
    Armed = 1,
    Quiesced = 2,
    Installed = 3,
    Verified = 4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapBridgeRestoreProvenanceV2 {
    bridge_genesis_ledger_record_signed_digest: Digest32V2,
    failed_transaction_id: Nonce32V2,
    recovery_grant_id: Digest32V2,
    restore_origin_phase: RollbackOriginPhaseV2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapBridgeActivationV2 {
    maintenance_intent_signed_digest: Digest32V2,
    bridge_manifest_digest: Digest32V2,
    premaintenance_runtime_manifest_digest: Digest32V2,
    previous_installation_epoch: u64,
    previous_epoch_last_ledger_record_signed_digest: Digest32V2,
    previous_epoch_last_ledger_record_payload_digest: Digest32V2,
    restore_provenance: Option<BootstrapBridgeRestoreProvenanceV2>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveActivationV2 {
    Normal,
    ConsumedRollback {
        failed_transaction_id: Nonce32V2,
        rollback_grant_id: Digest32V2,
    },
    BootstrapBridge(Box<BootstrapBridgeActivationV2>),
}

impl ActiveActivationV2 {}

#[derive(Debug, Clone)]
#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
pub struct DeploymentActivationVerifierV2 {
    installation_id: Digest32V2,
    key_id: Ed25519KeyIdV2,
    key_epoch: u64,
    verifying_key: VerifyingKey,
}

impl DeploymentActivationVerifierV2 {
    pub fn new(
        installation_id: Digest32V2,
        key_id: Ed25519KeyIdV2,
        key_epoch: u64,
        public_key: [u8; 32],
    ) -> Result<Self, DeploymentControlErrorV2> {
        if is_zero(installation_id.as_bytes())
            || key_epoch == 0
            || is_zero(key_id.as_bytes())
            || derive_ed25519_key_id_v2(public_key) != key_id
        {
            return Err(DeploymentControlErrorV2::ActivationKeyMismatch);
        }
        let verifying_key = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| DeploymentControlErrorV2::ActivationKeyMismatch)?;
        Ok(Self {
            installation_id,
            key_id,
            key_epoch,
            verifying_key,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentLedgerRecordV2 {
    canonical_bytes: Vec<u8>,
    signed_record_digest: Digest32V2,
    projection: DeploymentLedgerProjectionV2,
    written_at_unix_ms: u64,
    active_manifest_digest: Digest32V2,
    active_activation: ActiveActivationV2,
    install_identity_profile_signed_digest: Digest32V2,
    bootstrap_tcb_lock_digest: Digest32V2,
    highest_ever: HighestEverV2,
    rollback_origin_phase: Option<RollbackOriginPhaseV2>,
}

impl DeploymentLedgerRecordV2 {
    pub const fn signed_record_digest(&self) -> Digest32V2 {
        self.signed_record_digest
    }

    pub const fn highest_ever(&self) -> &HighestEverV2 {
        &self.highest_ever
    }

    pub const fn bootstrap_tcb_lock_digest(&self) -> Digest32V2 {
        self.bootstrap_tcb_lock_digest
    }

    pub const fn rollback_origin_phase(&self) -> Option<RollbackOriginPhaseV2> {
        self.rollback_origin_phase
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
pub struct SignedLedgerSlotV2 {
    canonical_bytes: Vec<u8>,
}

impl SignedLedgerSlotV2 {}

fn is_zero<const N: usize>(bytes: &[u8; N]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}
