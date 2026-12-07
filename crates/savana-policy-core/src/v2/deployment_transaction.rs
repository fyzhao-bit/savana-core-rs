use savana_kernel_protocol::v2::{Digest32V2, Nonce32V2};

#[cfg(any(test, feature = "test-support"))]
#[allow(unused_imports)] // used only by tests or by another platform's build
use ed25519_dalek::{Signer as _, SigningKey};
#[cfg(any(test, feature = "test-support"))]
#[allow(unused_imports)] // used only by tests or by another platform's build
use savana_kernel_protocol::v2::derive_ed25519_key_id_v2;

use super::{DeploymentOwnerClaimV2, DeploymentPhaseV2};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum ClosedDurableDeploymentStepV2 {
    TransactionAuthenticated = 1,
    StagingTreeVerified = 2,
    DesiredManifestVerified = 3,
    RecoveryTargetVerified = 4,
    PlansVerified = 5,
    StoreCompatibilityVerified = 6,
    GrantPrearmed = 7,
    ExclusiveEffectGateAcquired = 8,
    OsEffectDenyInstalled = 9,
    EffectWorkSetFrozen = 10,
    ArmedTransitionReady = 11,
    RoleJournalsReconciled = 12,
    ServicesQuiesced = 13,
    DesiredArtifactsInstalled = 14,
    CandidateVerified = 15,
    GrantBurnReady = 16,
    CommitTransitionReady = 17,
    RollbackGrantConsumeReady = 18,
    RollbackArtifactsInstalled = 19,
    RollbackReadinessVerified = 20,
    RollbackTransitionReady = 21,
    BridgeRestoreGrantConsumeReady = 22,
    BridgeClosureRestored = 23,
    BridgeRestoreIntegrityVerified = 24,
    BridgeRestoreTransitionReady = 25,
}

impl ClosedDurableDeploymentStepV2 {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableDeploymentEvidenceRefV2 {
    StoreCompatibility(Digest32V2),
    NativeControlMeasurementSet(Digest32V2),
    FrozenEffectWorkSet(Digest32V2),
    RoleJournalReconciliation(Digest32V2),
    VerificationEvidence(Digest32V2),
    RollbackVerificationEvidence(Digest32V2),
    RecoveryRollbackReadinessEvidence(Digest32V2),
    BootstrapBridgeRestoreIntegrity(Digest32V2),
    DeploymentFailure(Digest32V2),
}

impl DurableDeploymentEvidenceRefV2 {
    pub const fn tag(self) -> u16 {
        match self {
            Self::StoreCompatibility(_) => 1,
            Self::NativeControlMeasurementSet(_) => 2,
            Self::FrozenEffectWorkSet(_) => 3,
            Self::RoleJournalReconciliation(_) => 4,
            Self::VerificationEvidence(_) => 5,
            Self::RollbackVerificationEvidence(_) => 6,
            Self::RecoveryRollbackReadinessEvidence(_) => 7,
            Self::BootstrapBridgeRestoreIntegrity(_) => 8,
            Self::DeploymentFailure(_) => 9,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableDeploymentTransactionRecordV2 {
    canonical_bytes: Vec<u8>,
    signed_digest: Digest32V2,
    installation_id: Digest32V2,
    installation_epoch: u64,
    transaction_id: Nonce32V2,
    core_signed_digest: Digest32V2,
    head_sequence: u64,
    previous_head_digest: Option<Digest32V2>,
    expected_previous_ledger_record_digest: Digest32V2,
    expected_previous_ledger_generation: u64,
    target_phase: DeploymentPhaseV2,
    completed_steps: Vec<ClosedDurableDeploymentStepV2>,
    evidence_refs: Vec<DurableDeploymentEvidenceRefV2>,
    owner: DeploymentOwnerClaimV2,
    watchdog_deadline_monotonic_ns: u64,
    written_at_unix_ms: u64,
}

impl DurableDeploymentTransactionRecordV2 {
    pub const fn core_signed_digest(&self) -> Digest32V2 {
        self.core_signed_digest
    }

    pub const fn head_sequence(&self) -> u64 {
        self.head_sequence
    }

    pub const fn transaction_id(&self) -> Nonce32V2 {
        self.transaction_id
    }

    pub const fn previous_head_digest(&self) -> Option<Digest32V2> {
        self.previous_head_digest
    }

    pub const fn target_phase(&self) -> DeploymentPhaseV2 {
        self.target_phase
    }

    pub const fn expected_previous_ledger_record_digest(&self) -> Digest32V2 {
        self.expected_previous_ledger_record_digest
    }

    pub const fn expected_previous_ledger_generation(&self) -> u64 {
        self.expected_previous_ledger_generation
    }

    pub const fn owner(&self) -> DeploymentOwnerClaimV2 {
        self.owner
    }

    pub fn completed_steps(&self) -> &[ClosedDurableDeploymentStepV2] {
        &self.completed_steps
    }

    pub fn evidence_refs(&self) -> &[DurableDeploymentEvidenceRefV2] {
        &self.evidence_refs
    }
}
