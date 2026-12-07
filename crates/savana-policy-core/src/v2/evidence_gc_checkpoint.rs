use savana_kernel_protocol::v2::{Digest32V2, Ed25519KeyIdV2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceGcWindowV2 {
    pruned_prefix_last_digest: Digest32V2,
    retained_first_digest: Digest32V2,
    retained_last_digest: Digest32V2,
    retained_count: u64,
    gc_policy_digest: Digest32V2,
    completed_at_unix_ms: u64,
}

impl EvidenceGcWindowV2 {
    pub const fn pruned_prefix_last_digest(self) -> Digest32V2 {
        self.pruned_prefix_last_digest
    }

    pub const fn retained_first_digest(self) -> Digest32V2 {
        self.retained_first_digest
    }

    pub const fn retained_last_digest(self) -> Digest32V2 {
        self.retained_last_digest
    }

    pub const fn retained_count(self) -> u64 {
        self.retained_count
    }

    pub const fn gc_policy_digest(self) -> Digest32V2 {
        self.gc_policy_digest
    }

    pub const fn completed_at_unix_ms(self) -> u64 {
        self.completed_at_unix_ms
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactedTransactionProvenanceV2 {
    None,
    Aborted {
        aborted_ledger_record_digest: Digest32V2,
        transaction_core_signed_digest: Digest32V2,
        final_transaction_head_signed_digest: Digest32V2,
        predecessor_chain_digest: Digest32V2,
    },
}

impl CompactedTransactionProvenanceV2 {
    pub const fn aborted_ledger_record_digest(self) -> Option<Digest32V2> {
        match self {
            Self::None => None,
            Self::Aborted {
                aborted_ledger_record_digest,
                ..
            } => Some(aborted_ledger_record_digest),
        }
    }

    pub const fn transaction_core_signed_digest(self) -> Option<Digest32V2> {
        match self {
            Self::None => None,
            Self::Aborted {
                transaction_core_signed_digest,
                ..
            } => Some(transaction_core_signed_digest),
        }
    }

    pub const fn final_transaction_head_signed_digest(self) -> Option<Digest32V2> {
        match self {
            Self::None => None,
            Self::Aborted {
                final_transaction_head_signed_digest,
                ..
            } => Some(final_transaction_head_signed_digest),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceGcCheckpointV2 {
    canonical_bytes: Vec<u8>,
    payload_digest: Digest32V2,
    installation_id: Digest32V2,
    installation_epoch: u64,
    window: EvidenceGcWindowV2,
    compacted_transaction_provenance: CompactedTransactionProvenanceV2,
    activation_key_id: Ed25519KeyIdV2,
}

impl EvidenceGcCheckpointV2 {
    pub const fn window(&self) -> EvidenceGcWindowV2 {
        self.window
    }

    pub const fn compacted_transaction_provenance(&self) -> CompactedTransactionProvenanceV2 {
        self.compacted_transaction_provenance
    }
}
