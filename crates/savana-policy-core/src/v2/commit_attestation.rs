use savana_kernel_protocol::v2::{Digest32V2, Ed25519KeyIdV2, Nonce32V2};

use super::PlatformLockV2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum ClosedCommitDigestFieldV2 {
    EvidenceTrustPolicy = 1,
    EvidenceLayerLimits = 2,
    SourceEvidence = 3,
    ArtifactEvidence = 4,
    InstallationId = 5,
    TransactionIntent = 6,
    TransactionPayload = 7,
    VerificationEvidence = 8,
    CommittedRecordPayload = 9,
    CommittedManifest = 10,
    CommittedHighestEver = 11,
    RollbackGrant = 12,
    SourceLock = 13,
    ProtocolLock = 14,
    PlatformClosure = 15,
    InstallationEpochAttestation = 16,
}

impl ClosedCommitDigestFieldV2 {}

#[derive(Clone, PartialEq, Eq)]
pub struct CommitAttestationV2 {
    canonical_bytes: Vec<u8>,
    digests: [Digest32V2; 16],
    installation_epoch: u64,
    platform: PlatformLockV2,
    transaction_id: Nonce32V2,
    committed_ledger_generation: u64,
    committed_effect_fence_epoch: u64,
    committed_at_unix_ms: u64,
    activation_key_id: Ed25519KeyIdV2,
    payload_digest: Digest32V2,
}

impl std::fmt::Debug for CommitAttestationV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CommitAttestationV2")
            .field(
                "committed_ledger_generation",
                &self.committed_ledger_generation,
            )
            .field("committed_at_unix_ms", &self.committed_at_unix_ms)
            .field("payload_digest", &self.payload_digest)
            .finish_non_exhaustive()
    }
}

impl CommitAttestationV2 {
    pub const fn platform(&self) -> &PlatformLockV2 {
        &self.platform
    }

    pub const fn transaction_id(&self) -> Nonce32V2 {
        self.transaction_id
    }

    pub const fn committed_ledger_generation(&self) -> u64 {
        self.committed_ledger_generation
    }

    pub const fn committed_effect_fence_epoch(&self) -> u64 {
        self.committed_effect_fence_epoch
    }

    pub const fn committed_at_unix_ms(&self) -> u64 {
        self.committed_at_unix_ms
    }
}
