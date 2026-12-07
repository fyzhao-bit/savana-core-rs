use savana_kernel_protocol::v2::{Digest32V2, Nonce32V2};

use super::{ActiveActivationV2, ArtifactIdentityV2, DeploymentPhaseV2, PlatformLockV2};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedPreStateV2 {
    canonical_bytes: Vec<u8>,
    ledger_generation: u64,
    ledger_record_payload_digest: Digest32V2,
    phase: DeploymentPhaseV2,
    active_activation: ActiveActivationV2,
    effects_fenced: bool,
    active_manifest_digest: Digest32V2,
    highest_ever_digest: Digest32V2,
    install_identity_profile_signed_digest: Digest32V2,
    deploy_helper_identity: ArtifactIdentityV2,
    deploy_watchdog_identity: ArtifactIdentityV2,
    deployment_trust_root_set_digest: Digest32V2,
    activation_trust_root_set_digest: Digest32V2,
    release_trust_root_set_digest: Digest32V2,
    declassification_trust_root_set_digest: Digest32V2,
    bootstrap_slot_closure_digest: Digest32V2,
    installation_epoch: u64,
    effect_fence_epoch: u64,
}

impl ExpectedPreStateV2 {
    pub const fn ledger_generation(&self) -> u64 {
        self.ledger_generation
    }

    pub const fn ledger_record_payload_digest(&self) -> Digest32V2 {
        self.ledger_record_payload_digest
    }

    pub const fn highest_ever_digest(&self) -> Digest32V2 {
        self.highest_ever_digest
    }

    pub const fn deploy_helper_identity(&self) -> &ArtifactIdentityV2 {
        &self.deploy_helper_identity
    }

    pub const fn deploy_watchdog_identity(&self) -> &ArtifactIdentityV2 {
        &self.deploy_watchdog_identity
    }

    pub const fn deployment_trust_root_set_digest(&self) -> Digest32V2 {
        self.deployment_trust_root_set_digest
    }

    pub const fn activation_trust_root_set_digest(&self) -> Digest32V2 {
        self.activation_trust_root_set_digest
    }

    pub const fn declassification_trust_root_set_digest(&self) -> Digest32V2 {
        self.declassification_trust_root_set_digest
    }

    pub const fn bootstrap_slot_closure_digest(&self) -> Digest32V2 {
        self.bootstrap_slot_closure_digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeploymentRecoveryTargetV2 {
    NormalRollbackManifest {
        rollback_manifest_digest: Digest32V2,
        canonical_bytes: Vec<u8>,
        digest: Digest32V2,
    },
    BootstrapBridgeRestore {
        bridge_manifest_digest: Digest32V2,
        maintenance_intent_signed_digest: Digest32V2,
        bridge_genesis_ledger_record_signed_digest: Digest32V2,
        bootstrap_slot_closure_digest: Digest32V2,
        premaintenance_runtime_manifest_digest: Digest32V2,
        canonical_bytes: Vec<u8>,
        digest: Digest32V2,
    },
}

impl DeploymentRecoveryTargetV2 {
    pub const fn tag(&self) -> u16 {
        match self {
            Self::NormalRollbackManifest { .. } => 1,
            Self::BootstrapBridgeRestore { .. } => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentTransactionIntentMaterialV2 {
    pub transaction_id: Nonce32V2,
    pub installation_id: Digest32V2,
    pub target_platform: PlatformLockV2,
    pub evidence_trust_policy_digest: Digest32V2,
    pub evidence_layer_limits_digest: Digest32V2,
    pub source_evidence_digest: Digest32V2,
    pub artifact_evidence_digest: Digest32V2,
    pub created_at_unix_ms: u64,
    pub not_before_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub maximum_prepare_duration_ns: u64,
    pub maximum_cutover_duration_ns: u64,
    pub maximum_boot_recovery_duration_ns: u64,
    pub maximum_clock_skew_ns: u64,
    pub expected_pre_state: ExpectedPreStateV2,
    pub staging_tree_digest: Digest32V2,
    pub desired_manifest_digest: Digest32V2,
    pub recovery_target: DeploymentRecoveryTargetV2,
    pub migration_plan_digest: Digest32V2,
    pub artifact_install_plan_digest: Digest32V2,
    pub service_transition_plan_digest: Digest32V2,
    pub isolated_e2e_plan_digest: Digest32V2,
    pub evidence_contract_digest: Digest32V2,
    pub protected_acceptance_plan_digest: Digest32V2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentTransactionIntentV2 {
    canonical_bytes: Vec<u8>,
    material: DeploymentTransactionIntentMaterialV2,
    intent_digest: Digest32V2,
}

impl DeploymentTransactionIntentV2 {
    pub const fn material(&self) -> &DeploymentTransactionIntentMaterialV2 {
        &self.material
    }

    pub const fn transaction_id(&self) -> Nonce32V2 {
        self.material.transaction_id
    }

    pub const fn expected_pre_state(&self) -> &ExpectedPreStateV2 {
        &self.material.expected_pre_state
    }

    pub const fn recovery_target(&self) -> &DeploymentRecoveryTargetV2 {
        &self.material.recovery_target
    }

    pub const fn intent_digest(&self) -> Digest32V2 {
        self.intent_digest
    }
}

impl DeploymentTransactionIntentMaterialV2 {}
