use savana_kernel_protocol::v2::{Digest32V2, Ed25519KeyIdV2, Nonce32V2};

use super::ArtifactIdentityV2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum ClosedVerificationDigestFieldV2 {
    EvidenceTrustPolicy = 1,
    EvidenceLayerLimits = 2,
    SourceEvidence = 3,
    ArtifactEvidence = 4,
    InstallationId = 5,
    TransactionIntent = 6,
    TransactionPayload = 7,
    InstalledManifest = 8,
    HighestEver = 9,
    RecoveryTarget = 10,
    RollbackGrant = 11,
    SourceLock = 12,
    ProtocolLock = 13,
    BinaryClosure = 14,
    SecurityState = 15,
    PlatformClosure = 16,
    InstallIdentityProfile = 17,
    StoreCompatibilityAttestation = 18,
    NativeControlMeasurementSet = 19,
    EffectFenceResult = 20,
    IsolatedE2eResult = 21,
    ProtectedAcceptanceResult = 22,
    ServiceReadinessResult = 23,
    RollbackExerciseResult = 24,
    LegacyAbsenceResult = 25,
    CanonicalVectorResult = 26,
    NegativeTestResult = 27,
    EvidenceContract = 28,
}

impl ClosedVerificationDigestFieldV2 {}

#[derive(Clone, PartialEq, Eq)]
pub struct VerificationEvidenceV2 {
    canonical_bytes: Vec<u8>,
    digests: [Digest32V2; 28],
    installation_epoch: u64,
    transaction_id: Nonce32V2,
    installed_ledger_generation: u64,
    installed_effect_fence_epoch: u64,
    verified_at_unix_ms: u64,
    helper_identity: ArtifactIdentityV2,
    watchdog_identity: ArtifactIdentityV2,
    activation_key_id: Ed25519KeyIdV2,
    payload_digest: Digest32V2,
}

impl std::fmt::Debug for VerificationEvidenceV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerificationEvidenceV2")
            .field(
                "installed_ledger_generation",
                &self.installed_ledger_generation,
            )
            .field("verified_at_unix_ms", &self.verified_at_unix_ms)
            .field("payload_digest", &self.payload_digest)
            .finish_non_exhaustive()
    }
}

impl VerificationEvidenceV2 {
    pub const fn transaction_id(&self) -> Nonce32V2 {
        self.transaction_id
    }

    pub const fn installed_ledger_generation(&self) -> u64 {
        self.installed_ledger_generation
    }

    pub const fn installed_effect_fence_epoch(&self) -> u64 {
        self.installed_effect_fence_epoch
    }

    pub const fn verified_at_unix_ms(&self) -> u64 {
        self.verified_at_unix_ms
    }

    pub const fn helper_identity(&self) -> &ArtifactIdentityV2 {
        &self.helper_identity
    }

    pub const fn watchdog_identity(&self) -> &ArtifactIdentityV2 {
        &self.watchdog_identity
    }
}
