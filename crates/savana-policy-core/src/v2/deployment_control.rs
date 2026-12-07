use savana_kernel_protocol::v2::{Digest32V2, Nonce32V2};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeploymentControlErrorV2 {
    #[error("the deployment phase transition is not in the closed graph")]
    IllegalPhaseTransition,
    #[error("the deployment ledger link is malformed")]
    InvalidLedgerRecord,
    #[error("the deployment ledger slots conflict")]
    LedgerConflict,
    #[error("the deployment ledger slots equivocate at one generation")]
    LedgerEquivocation,
    #[error("the deployment fence transition is invalid")]
    FenceTransitionMismatch,
    #[error("the rollback grant transition is invalid")]
    RollbackGrantMismatch,
    #[error("the deployment transaction binding changed")]
    TransactionBindingMismatch,
    #[error("the current deployment owner heartbeat is still live")]
    HeartbeatLive,
    #[error("the current deployment owner heartbeat has expired")]
    HeartbeatExpired,
    #[error("the observed deployment owner identity does not match")]
    OwnerIdentityMismatch,
    #[error("the deployment owner generation overflowed")]
    OwnerGenerationOverflow,
    #[error("the deployment ledger CBOR is not canonical")]
    NonCanonicalLedgerEncoding,
    #[error("the deployment activation key does not match")]
    ActivationKeyMismatch,
    #[error("the deployment installation identity or epoch does not match")]
    InstallationTupleMismatch,
    #[error("the deployment activation signature is invalid")]
    InvalidActivationSignature,
    #[error("the deployment ledger payload digest does not match")]
    LedgerPayloadDigestMismatch,
    #[error("the deployment ledger slot is invalid")]
    InvalidLedgerSlot,
    #[error("the deployment ledger slot checksum does not match")]
    LedgerSlotChecksumMismatch,
    #[error("the native rollback authority is unavailable")]
    NativeRollbackAuthorityUnavailable,
    #[error("the native rollback authority generation conflicts with the signed ledger")]
    NativeRollbackGenerationMismatch,
    #[error("the deployment ledger durable filesystem is unsafe or unavailable")]
    DeploymentLedgerIo,
    #[error("the fixed deployment mutex is busy, replaced, or unavailable")]
    DeploymentMutexUnavailable,
    #[error("the deployment highest-ever vector regressed or equivocated")]
    HighestEverMismatch,
    #[error("the durable deployment transaction head is malformed")]
    InvalidDurableDeploymentHead,
    #[error(
        "the durable deployment transaction head does not extend the exact completed-step prefix"
    )]
    DurableHeadPrefixMismatch,
    #[error("the durable deployment transaction head drops or conflicts with durable evidence")]
    DurableHeadEvidenceMismatch,
    #[error("the durable deployment transaction owner progression is invalid")]
    DurableHeadOwnerMismatch,
    #[error("the durable deployment transaction store is unsafe or unavailable")]
    DeploymentTransactionIo,
    #[error("the evidence GC checkpoint is malformed or unauthenticated")]
    InvalidEvidenceGcCheckpoint,
    #[error("the compacted transaction provenance does not bind the exact aborted chain")]
    InvalidCompactedTransactionProvenance,
    #[error("the evidence GC checkpoint store is unsafe or unavailable")]
    EvidenceGcCheckpointIo,
    #[error("the installation evidence envelope is malformed or unauthenticated")]
    InvalidInstallationEvidenceEnvelope,
    #[error("the installation evidence store is unsafe, discontinuous, or unavailable")]
    InstallationEvidenceIo,
    #[error("the deployment failure evidence is malformed or does not prove a fenced failure")]
    InvalidDeploymentFailureEvidence,
    #[error("the store compatibility attestation is malformed or unauthenticated")]
    InvalidStoreCompatibilityAttestation,
    #[error("the deployment transaction intent or authorization is malformed")]
    InvalidDeploymentTransaction,
    #[error("the deployment verification evidence is malformed or unauthenticated")]
    InvalidVerificationEvidence,
    #[error("the deployment commit attestation is malformed or unauthenticated")]
    InvalidCommitAttestation,
    #[error("the deployment rollback verification evidence is malformed or unauthenticated")]
    InvalidRollbackVerificationEvidence,
    #[error("the deployment recovery rollback readiness evidence is malformed or unauthenticated")]
    InvalidRecoveryRollbackReadinessEvidence,
    #[error("the deployment rollback terminal attestation is malformed or unauthenticated")]
    InvalidRollbackVerificationAttestation,
    #[error("the deployment transition audit is malformed or does not bind one exact transition")]
    InvalidTransitionAudit,
    #[error("the deployment runtime evidence is malformed, incomplete, or ambiguous")]
    InvalidDeploymentRuntimeEvidence,
    #[error("the deployment auxiliary evidence store is unsafe or unavailable")]
    DeploymentAuxiliaryEvidenceIo,
    #[error("the operational trust-root set is malformed or unauthenticated")]
    InvalidOperationalTrustRootSet,
    #[error("the declassification rule set is malformed or unauthenticated")]
    InvalidDeclassificationRuleSet,
    #[error("the deployment plan is malformed, incomplete, or outside the closed vocabulary")]
    InvalidDeploymentPlan,
    #[error("the deployment plan exceeds the compiled hard limits")]
    DeploymentPlanLimitExceeded,
    #[error("the deployment file tree is empty or malformed")]
    InvalidDeploymentTree,
    #[error("the deployment file tree exceeds the compiled hard limits")]
    DeploymentTreeLimitExceeded,
    #[error("the deployment artifact identity is malformed or outside the closed vocabulary")]
    InvalidArtifactIdentity,
    #[error("the security-state manifest is malformed, ambiguous, or unauthenticated")]
    InvalidSecurityStateManifest,
    #[error("the native non-exportable deployment signing authority is unavailable")]
    NativeSigningAuthorityUnavailable,
    #[error("the deployment active state changed outside its exact terminal transition")]
    ActiveStateMismatch,
    #[error("the rollback origin does not match the exact recovery source phase")]
    RollbackOriginMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum DeploymentPhaseV2 {
    Idle = 1,
    Prepared = 2,
    Armed = 3,
    Quiesced = 4,
    Installed = 5,
    Verified = 6,
    Committed = 7,
    Aborted = 8,
    RollbackPrepared = 9,
    RollbackInstalled = 10,
    RollbackVerified = 11,
    RolledBack = 12,
    FailedSafe = 13,
    BootstrapBridge = 14,
    BridgeRestorePrepared = 15,
    BridgeRestoreInstalled = 16,
    BridgeRestoreVerified = 17,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RollbackGrantStateV2 {
    None = 0,
    Prearmed = 1,
    Consuming = 2,
    Consumed = 3,
    Burned = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum DeploymentBranchV2 {
    Normal = 1,
    BootstrapBridgeRestore = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeploymentTransitionV2 {
    branch: DeploymentBranchV2,
    from: DeploymentPhaseV2,
    to: DeploymentPhaseV2,
}

impl DeploymentTransitionV2 {
    pub const fn branch(self) -> DeploymentBranchV2 {
        self.branch
    }

    pub const fn from(self) -> DeploymentPhaseV2 {
        self.from
    }

    pub const fn to(self) -> DeploymentPhaseV2 {
        self.to
    }
}

/// The security-relevant projection used only after the complete signed
/// deployment record has been authenticated. It deliberately carries no
/// signing or ledger-write capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentLedgerProjectionV2 {
    installation_id: Digest32V2,
    installation_epoch: u64,
    generation: u64,
    previous_record_digest: Digest32V2,
    record_payload_digest: Digest32V2,
    phase: DeploymentPhaseV2,
    transaction_id: Option<Nonce32V2>,
    effects_fenced: bool,
    effect_fence_epoch: u64,
    rollback_grant_state: RollbackGrantStateV2,
    transaction_head_digest: Option<Digest32V2>,
}

impl DeploymentLedgerProjectionV2 {
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn previous_record_digest(&self) -> Digest32V2 {
        self.previous_record_digest
    }

    pub const fn transaction_id(&self) -> Option<Nonce32V2> {
        self.transaction_id
    }

    pub const fn transaction_head_digest(&self) -> Option<Digest32V2> {
        self.transaction_head_digest
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum LedgerSlotIdV2 {
    A = 1,
    B = 2,
}

/// A slot produced by the canonical slot decoder after checksum, activation
/// signature, installation tuple, and duplicated header verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLedgerSlotV2 {
    slot_id: LedgerSlotIdV2,
    record: DeploymentLedgerProjectionV2,
    record_bytes: Vec<u8>,
    authenticated_record: Option<super::deployment_ledger::DeploymentLedgerRecordV2>,
}

impl VerifiedLedgerSlotV2 {
    pub const fn slot_id(&self) -> LedgerSlotIdV2 {
        self.slot_id
    }

    pub const fn record(&self) -> &DeploymentLedgerProjectionV2 {
        &self.record
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeploymentOwnerIdentityV2 {
    boot_id: Digest32V2,
    pid: u64,
    process_start_identity: u64,
    executable_identity_digest: Digest32V2,
}

impl DeploymentOwnerIdentityV2 {
    pub const fn boot_id(self) -> Digest32V2 {
        self.boot_id
    }

    pub const fn pid(self) -> u64 {
        self.pid
    }

    pub const fn process_start_identity(self) -> u64 {
        self.process_start_identity
    }

    pub const fn executable_identity_digest(self) -> Digest32V2 {
        self.executable_identity_digest
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum DeploymentOwnerRoleV2 {
    Helper = 1,
    Watchdog = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeploymentOwnerClaimV2 {
    transaction_id: Nonce32V2,
    owner_role: DeploymentOwnerRoleV2,
    identity: DeploymentOwnerIdentityV2,
    operation_nonce: Nonce32V2,
    heartbeat_generation: u64,
    heartbeat_deadline_monotonic_ns: u64,
}

impl DeploymentOwnerClaimV2 {
    pub const fn owner_role(self) -> DeploymentOwnerRoleV2 {
        self.owner_role
    }

    pub const fn transaction_id(self) -> Nonce32V2 {
        self.transaction_id
    }

    pub const fn identity(self) -> DeploymentOwnerIdentityV2 {
        self.identity
    }

    pub const fn operation_nonce(self) -> Nonce32V2 {
        self.operation_nonce
    }

    pub const fn heartbeat_generation(self) -> u64 {
        self.heartbeat_generation
    }

    pub const fn heartbeat_deadline_monotonic_ns(self) -> u64 {
        self.heartbeat_deadline_monotonic_ns
    }
}
