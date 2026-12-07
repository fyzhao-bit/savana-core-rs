use ed25519_dalek::VerifyingKey;
use savana_kernel_protocol::v2::{
    BootIdV2, Digest32V2, DurableTaskIdV2, Ed25519KeyIdV2, Ed25519SignatureV2, PublicTaskStatusV2,
    ServiceIdentityV2, UnixMillisV2,
};
use sha2::{Digest as _, Sha256};

use super::{is_zero, AgentTaskErrorV2};

const AUTHORITY_BINDING_DOMAIN: &[u8] = b"SAVANA_KERNEL_AGENT_TASK_AUTHORITY_BINDING_V2\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelTaskStatementV2 {
    Preparation {
        installation_id: Digest32V2,
        active_state_manifest_digest: Digest32V2,
        deployment_generation: u64,
        protocol_abi_digest: Digest32V2,
        agentd_identity: ServiceIdentityV2,
        machine_boot_id: BootIdV2,
        jarvis_control_client_boot_id: BootIdV2,
        agentd_server_boot_id: BootIdV2,
        kerneld_server_boot_id: BootIdV2,
        durable_task_id: DurableTaskIdV2,
        correlation_digest: Digest32V2,
        kernel_bootstrap_binding_digest: Digest32V2,
        task_logical_expires_at: UnixMillisV2,
        status_retain_until: UnixMillisV2,
    },
    Status {
        installation_id: Digest32V2,
        active_state_manifest_digest: Digest32V2,
        deployment_generation: u64,
        protocol_abi_digest: Digest32V2,
        agentd_identity: ServiceIdentityV2,
        agentd_server_boot_id: BootIdV2,
        kerneld_server_boot_id: BootIdV2,
        durable_task_id: DurableTaskIdV2,
        correlation_digest: Digest32V2,
        status: PublicTaskStatusV2,
        public_state_revision: u64,
    },
    Cancellation {
        installation_id: Digest32V2,
        active_state_manifest_digest: Digest32V2,
        deployment_generation: u64,
        protocol_abi_digest: Digest32V2,
        agentd_identity: ServiceIdentityV2,
        agentd_server_boot_id: BootIdV2,
        kerneld_server_boot_id: BootIdV2,
        durable_task_id: DurableTaskIdV2,
        correlation_digest: Digest32V2,
        cancellation_commit_digest: Digest32V2,
    },
}

impl KernelTaskStatementV2 {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedKernelTaskStatementV2 {
    statement: KernelTaskStatementV2,
    key_id: Ed25519KeyIdV2,
    signature: Ed25519SignatureV2,
}

impl SignedKernelTaskStatementV2 {
    pub const fn statement(self) -> KernelTaskStatementV2 {
        self.statement
    }
}

#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
pub struct KernelTaskAuthorityVerifierV2 {
    installation_id: Digest32V2,
    active_state_manifest_digest: Digest32V2,
    deployment_generation: u64,
    protocol_abi_digest: Digest32V2,
    agentd_identity: ServiceIdentityV2,
    current_agentd_boot_id: BootIdV2,
    current_kerneld_boot_id: BootIdV2,
    key_id: Ed25519KeyIdV2,
    authority_binding_digest: Digest32V2,
    verifying_key: VerifyingKey,
}

impl std::fmt::Debug for KernelTaskAuthorityVerifierV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KernelTaskAuthorityVerifierV2")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl KernelTaskAuthorityVerifierV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn from_verified_deployment(
        installation_id: Digest32V2,
        active_state_manifest_digest: Digest32V2,
        deployment_generation: u64,
        protocol_abi_digest: Digest32V2,
        agentd_identity: ServiceIdentityV2,
        current_agentd_boot_id: BootIdV2,
        current_kerneld_boot_id: BootIdV2,
        key_id: Ed25519KeyIdV2,
        public_key: [u8; 32],
    ) -> Result<Self, AgentTaskErrorV2> {
        if any_zero(&[
            installation_id.as_bytes(),
            active_state_manifest_digest.as_bytes(),
            protocol_abi_digest.as_bytes(),
            agentd_identity.as_bytes(),
            current_agentd_boot_id.as_bytes(),
            current_kerneld_boot_id.as_bytes(),
            key_id.as_bytes(),
            &public_key,
        ]) || deployment_generation == 0
        {
            return Err(AgentTaskErrorV2::InvalidInput);
        }
        let verifying_key =
            VerifyingKey::from_bytes(&public_key).map_err(|_| AgentTaskErrorV2::InvalidInput)?;
        let authority_binding_digest = kernel_task_authority_binding_digest(key_id, &public_key);
        Ok(Self {
            installation_id,
            active_state_manifest_digest,
            deployment_generation,
            protocol_abi_digest,
            agentd_identity,
            current_agentd_boot_id,
            current_kerneld_boot_id,
            key_id,
            authority_binding_digest,
            verifying_key,
        })
    }
}

fn any_zero(values: &[&[u8; 32]]) -> bool {
    values.iter().any(|value| is_zero(value))
}

pub(super) fn kernel_task_authority_binding_digest(
    key_id: Ed25519KeyIdV2,
    public_key: &[u8; 32],
) -> Digest32V2 {
    let mut hasher = Sha256::new();
    hasher.update(AUTHORITY_BINDING_DOMAIN);
    hasher.update(key_id.as_bytes());
    hasher.update(public_key);
    Digest32V2::new(hasher.finalize().into())
}
