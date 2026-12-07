use savana_kernel_protocol::v2::{
    encode_read_agent_view_response_v2, AgentViewV2, BoundedAgentTextV2, ClosedRedactionClassV2,
    Digest32V2, PlaceholderViewV2, ReadAgentViewResponseV2, UnixMillisV2,
};
use savana_policy_core::v2::{
    ClosedDeclassificationPurposeV2, DeclassificationRuleSetV2, DeclassificationTransitionV2,
    HandoffJudgmentV2, KernelValueV2, ProvenanceRecordV2,
};
use sha2::{Digest as _, Sha256};

use crate::v2_input_owner::FinalizedKernelInputV2;

const MASKED_AGENT_VIEW_RECORD_TAG_V2: u16 = 0;
const MAX_AGENT_VIEW_RESPONSE_BYTES_V2: usize = 8 * 1024 * 1024;
const MASKED_SUBSTITUTION_SET_DOMAIN_V2: &[u8] = b"SAVANA_MASKED_SUBSTITUTION_SET_V2\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KernelIngressPipelineErrorV2 {
    #[error("ingress transfer does not match the active kernel deployment")]
    DeploymentBinding,
    #[error("ingress content is not valid UTF-8")]
    InvalidText,
    #[error("G1/G2 rejected the ingress content")]
    InputGate,
    #[error("G3 rejected the ingress provenance")]
    Provenance,
    #[error("the durable vault rejected the ingress mutation")]
    Vault,
}

pub(crate) struct AcceptedKernelIngressV2 {
    gated_input: savana_input_runtime::GatedPlannerInputV2,
    agent_value: KernelValueV2,
    provenance: ProvenanceRecordV2,
    live_vault_segment: savana_vault::LiveVaultSegmentV2,
    /// Consented owner document with its GatedIngress provenance, only for
    /// kernel-internal fused input derivation. Never an agent or model view.
    owner_input: Option<(KernelValueV2, ProvenanceRecordV2)>,
}

impl std::fmt::Debug for AcceptedKernelIngressV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AcceptedKernelIngressV2")
            .field("input_commitment", &self.gated_input.input_commitment())
            .field("provenance_digest", &self.provenance.provenance_digest())
            .finish_non_exhaustive()
    }
}

impl AcceptedKernelIngressV2 {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) const fn gated_input(&self) -> &savana_input_runtime::GatedPlannerInputV2 {
        &self.gated_input
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) const fn provenance(&self) -> &savana_policy_core::v2::ProvenanceRecordV2 {
        &self.provenance
    }

    pub(crate) fn take_owner_input(&mut self) -> Option<(KernelValueV2, ProvenanceRecordV2)> {
        self.owner_input.take()
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        savana_input_runtime::GatedPlannerInputV2,
        KernelValueV2,
        ProvenanceRecordV2,
        savana_vault::LiveVaultSegmentV2,
    ) {
        (
            self.gated_input,
            self.agent_value,
            self.provenance,
            self.live_vault_segment,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn accept_ingress_into_kernel(
    input_runtime: &savana_input_runtime::InputRuntimeV2,
    vault: &mut savana_vault::DurableVaultServiceV2,
    transfer: savana_ingressd::IngressKernelTransferV2,
    expected_installation_id: Digest32V2,
    expected_active_state_manifest_digest: Digest32V2,
    producer_identity: savana_kernel_protocol::v2::ProducerIdentityV2,
    durable_task_id: savana_kernel_protocol::v2::DurableTaskIdV2,
    durable_run_id: savana_kernel_protocol::v2::DurableRunIdV2,
    policy_allowed_effects: savana_policy_core::v2::EffectSetV2,
    now: UnixMillisV2,
    expires_at: UnixMillisV2,
) -> Result<AcceptedKernelIngressV2, KernelIngressPipelineErrorV2> {
    if transfer.installation_id() != expected_installation_id
        || transfer.active_state_manifest_digest() != expected_active_state_manifest_digest
        || now.get() == 0
        || now.get() >= expires_at.get()
    {
        return Err(KernelIngressPipelineErrorV2::DeploymentBinding);
    }
    let channel = match transfer.content_kind() {
        savana_ingressd::ContentKindV2::ChatText => savana_input_runtime::InputChannelV2::ChatText,
        savana_ingressd::ContentKindV2::PlainText
        | savana_ingressd::ContentKindV2::ParsedDocument => {
            savana_input_runtime::InputChannelV2::OriginalSource
        }
    };
    let (ingress_evidence, original_bytes) = transfer.into_provenance_evidence_and_bytes();
    let principal = ingress_evidence.principal();
    let original_text = std::str::from_utf8(&original_bytes)
        .map_err(|_| KernelIngressPipelineErrorV2::InvalidText)?;
    let gated_input = input_runtime
        .process(channel, original_text, now)
        .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    let normalized_value =
        savana_policy_core::v2::KernelValueV2::text(gated_input.normalized_input())
            .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;
    let provenance_context =
        savana_policy_core::v2::ProvenanceContextV2::from_authenticated_runtime(
            producer_identity,
            durable_run_id,
            expected_active_state_manifest_digest,
            now,
            expires_at,
        )
        .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;
    let provenance = savana_policy_core::v2::ProvenanceRecordV2::from_verified_ingress_evidence(
        &normalized_value,
        provenance_context,
        ingress_evidence,
        policy_allowed_effects,
    )
    .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;
    let material = savana_vault::VaultIngressMaterialV2::from_verified_gated_input(
        durable_task_id,
        durable_run_id,
        principal,
        provenance.provenance_digest(),
        gated_input.input_commitment(),
        expires_at,
        original_bytes.to_vec(),
    )
    .map_err(|_| KernelIngressPipelineErrorV2::Vault)?;
    let live_vault_segment = vault
        .ingest_verified(material, now)
        .map_err(|_| KernelIngressPipelineErrorV2::Vault)?;
    Ok(AcceptedKernelIngressV2 {
        gated_input,
        agent_value: normalized_value,
        provenance,
        live_vault_segment,
        owner_input: None,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn accept_finalized_input_into_kernel(
    input_runtime: &savana_input_runtime::InputRuntimeV2,
    vault: &mut savana_vault::DurableVaultServiceV2,
    declassification_rules: &DeclassificationRuleSetV2,
    finalized: &FinalizedKernelInputV2,
    expected_installation_id: Digest32V2,
    expected_active_state_manifest_digest: Digest32V2,
    expected_deployment_generation: u64,
    producer_identity: savana_kernel_protocol::v2::ProducerIdentityV2,
    durable_task_id: savana_kernel_protocol::v2::DurableTaskIdV2,
    durable_run_id: savana_kernel_protocol::v2::DurableRunIdV2,
    policy_allowed_effects: savana_policy_core::v2::EffectSetV2,
    now: UnixMillisV2,
    expires_at: UnixMillisV2,
) -> Result<AcceptedKernelIngressV2, KernelIngressPipelineErrorV2> {
    let authorization = finalized.authorization();
    if authorization.installation_id() != expected_installation_id
        || authorization.active_state_manifest_digest() != expected_active_state_manifest_digest
        || authorization.deployment_generation() != expected_deployment_generation
        || now.get() == 0
        || now.get() >= authorization.expires_at().get()
        || now.get() >= expires_at.get()
        || expires_at.get() > authorization.expires_at().get()
    {
        return Err(KernelIngressPipelineErrorV2::DeploymentBinding);
    }

    let channels = finalized.channels();
    let (runtime_channel, planner_bytes) = match channels {
        [channel] if channel.channel() == savana_kernel_protocol::v2::InputChannelV2::ChatText => (
            savana_input_runtime::InputChannelV2::ChatText,
            channel.bytes(),
        ),
        [channel]
            if channel.channel() == savana_kernel_protocol::v2::InputChannelV2::OriginalSource =>
        {
            (
                savana_input_runtime::InputChannelV2::OriginalSource,
                channel.bytes(),
            )
        }
        [original, extracted]
            if original.channel() == savana_kernel_protocol::v2::InputChannelV2::OriginalSource
                && extracted.channel()
                    == savana_kernel_protocol::v2::InputChannelV2::ExtractedPage =>
        {
            (
                savana_input_runtime::InputChannelV2::ExtractedPage,
                extracted.bytes(),
            )
        }
        _ => return Err(KernelIngressPipelineErrorV2::InputGate),
    };
    let planner_text = std::str::from_utf8(planner_bytes)
        .map_err(|_| KernelIngressPipelineErrorV2::InvalidText)?;
    let gated_input = input_runtime
        .process(runtime_channel, planner_text, now)
        .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    let normalized_value =
        savana_policy_core::v2::KernelValueV2::text(gated_input.normalized_input())
            .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;
    let provenance_context =
        savana_policy_core::v2::ProvenanceContextV2::from_authenticated_runtime(
            producer_identity,
            durable_run_id,
            expected_active_state_manifest_digest,
            now,
            expires_at,
        )
        .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;
    let provenance = savana_policy_core::v2::ProvenanceRecordV2::from_verified_kernel_input(
        &normalized_value,
        provenance_context,
        authorization.settlement_digest(),
        finalized.source_provenance_digest(),
        authorization.authentication_context_digest(),
        authorization.binding_digest(),
        policy_allowed_effects,
    )
    .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;

    let (masked_agent_view, masked_input) = build_masked_agent_view(&gated_input)?;
    let masked_view_bytes = minicbor::to_vec(&masked_agent_view)
        .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    let masked_value = KernelValueV2::bytes(masked_view_bytes)
        .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;
    let token_set_digest = masked_substitution_set_digest(&gated_input, &masked_input)?;
    let masked_provenance = ProvenanceRecordV2::declassify(
        &masked_value,
        provenance_context,
        DeclassificationTransitionV2::MaskTokenizeAndLeakCheck,
        declassification_rules,
        ClosedDeclassificationPurposeV2::AgentIngressMasking.purpose_digest(),
        token_set_digest,
        None,
        &[&provenance],
        policy_allowed_effects,
        now.get(),
    )
    .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;
    if masked_provenance.judge_handoff(
        DeclassificationTransitionV2::MaskTokenizeAndLeakCheck,
        declassification_rules,
    ) != HandoffJudgmentV2::Admits
    {
        return Err(KernelIngressPipelineErrorV2::Provenance);
    }
    let masked_agent_response = ReadAgentViewResponseV2::new(
        masked_agent_view,
        None,
        masked_provenance.provenance_digest(),
    )
    .map_err(|_| KernelIngressPipelineErrorV2::Provenance)?;
    let masked_agent_view = encode_read_agent_view_response_v2(&masked_agent_response)
        .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    let sensitive_bytes = encode_finalized_vault_material(channels, &masked_agent_view)?;
    let material = savana_vault::VaultIngressMaterialV2::from_verified_gated_input(
        durable_task_id,
        durable_run_id,
        authorization.authenticated_principal(),
        masked_provenance.provenance_digest(),
        finalized.input_commitment(),
        expires_at,
        sensitive_bytes,
    )
    .map_err(|_| KernelIngressPipelineErrorV2::Vault)?;
    let live_vault_segment = vault
        .ingest_verified(material, now)
        .map_err(|_| KernelIngressPipelineErrorV2::Vault)?;
    Ok(AcceptedKernelIngressV2 {
        gated_input,
        agent_value: masked_value,
        provenance: masked_provenance,
        live_vault_segment,
        owner_input: Some((normalized_value, provenance)),
    })
}

fn encode_finalized_vault_material(
    channels: &[crate::v2_input_owner::FinalizedKernelInputChannelV2],
    masked_agent_view: &[u8],
) -> Result<Vec<u8>, KernelIngressPipelineErrorV2> {
    let mut payload_bytes = 10_usize
        .checked_add(masked_agent_view.len())
        .ok_or(KernelIngressPipelineErrorV2::Vault)?;
    for channel in channels {
        payload_bytes = payload_bytes
            .checked_add(10)
            .and_then(|value| value.checked_add(channel.bytes().len()))
            .ok_or(KernelIngressPipelineErrorV2::Vault)?;
    }
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(payload_bytes)
        .map_err(|_| KernelIngressPipelineErrorV2::Vault)?;
    encoded.extend_from_slice(&MASKED_AGENT_VIEW_RECORD_TAG_V2.to_be_bytes());
    encoded.extend_from_slice(&(masked_agent_view.len() as u64).to_be_bytes());
    encoded.extend_from_slice(masked_agent_view);
    for channel in channels {
        encoded.extend_from_slice(&channel.channel().tag().to_be_bytes());
        encoded.extend_from_slice(&(channel.bytes().len() as u64).to_be_bytes());
        encoded.extend_from_slice(channel.bytes());
    }
    Ok(encoded)
}

fn build_masked_agent_view(
    gated_input: &savana_input_runtime::GatedPlannerInputV2,
) -> Result<(AgentViewV2, savana_input_runtime::MaskedAgentInputV2), KernelIngressPipelineErrorV2> {
    let masked = gated_input
        .masked_agent_input()
        .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    let text = BoundedAgentTextV2::new(masked.text().to_owned())
        .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    let placeholders = masked
        .placeholders()
        .iter()
        .enumerate()
        .map(|(ordinal, placeholder)| {
            let ordinal =
                u32::try_from(ordinal).map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
            let token = BoundedAgentTextV2::new(placeholder.token().to_owned())
                .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
            let class = match placeholder.class() {
                savana_input_runtime::DetectionClassV2::PersonalData => {
                    ClosedRedactionClassV2::PersonalData
                }
                savana_input_runtime::DetectionClassV2::Credential => {
                    ClosedRedactionClassV2::Credential
                }
                // A path or filename that discloses protected content by its
                // name alone is neither a credential nor data about a person;
                // it is protected because policy says the reference itself is.
                savana_input_runtime::DetectionClassV2::ProtectedReference => {
                    ClosedRedactionClassV2::PolicyProtected
                }
            };
            PlaceholderViewV2::new(ordinal, token, class)
                .map_err(|_| KernelIngressPipelineErrorV2::InputGate)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let view = AgentViewV2::masked_text(text, placeholders)
        .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    let encoded = minicbor::to_vec(&view).map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    if encoded.len() > MAX_AGENT_VIEW_RESPONSE_BYTES_V2 {
        return Err(KernelIngressPipelineErrorV2::InputGate);
    }
    Ok((view, masked))
}

fn masked_substitution_set_digest(
    gated_input: &savana_input_runtime::GatedPlannerInputV2,
    masked: &savana_input_runtime::MaskedAgentInputV2,
) -> Result<Digest32V2, KernelIngressPipelineErrorV2> {
    if gated_input.protected_values().len() != masked.placeholders().len() {
        return Err(KernelIngressPipelineErrorV2::InputGate);
    }
    let mut encoder = minicbor::Encoder::new(Vec::new());
    encoder
        .array(masked.placeholders().len() as u64)
        .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    for (placeholder, protected) in masked
        .placeholders()
        .iter()
        .zip(gated_input.protected_values())
    {
        let class = match placeholder.class() {
            savana_input_runtime::DetectionClassV2::Credential => 1_u16,
            savana_input_runtime::DetectionClassV2::PersonalData => 2,
            savana_input_runtime::DetectionClassV2::ProtectedReference => 3,
        };
        encoder
            .array(4)
            .and_then(|encoder| encoder.str(placeholder.token()))
            .and_then(|encoder| encoder.u16(class))
            .and_then(|encoder| encoder.bytes(protected.slot_reference().as_bytes()))
            .and_then(|encoder| encoder.bytes(gated_input.input_commitment().as_bytes()))
            .map_err(|_| KernelIngressPipelineErrorV2::InputGate)?;
    }
    let mut hasher = Sha256::new();
    hasher.update(MASKED_SUBSTITUTION_SET_DOMAIN_V2);
    hasher.update(encoder.into_writer());
    let digest = Digest32V2::new(hasher.finalize().into());
    if is_zero(digest.as_bytes()) {
        return Err(KernelIngressPipelineErrorV2::InputGate);
    }
    Ok(digest)
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};
    use minicbor::Encode as _;
    use sha2::{Digest as _, Sha256};
    use std::sync::{Arc, Mutex};

    use savana_input_runtime::{
        InputRuntimeV2, SignedInputRuntimeAssetsV2, VerifiedInputRuntimeAssetsV2,
    };
    use savana_kernel_protocol::v2::{
        derive_ed25519_key_id_v2, ActionTemplateIdV2, AgentViewV2, BootIdV2, Digest32V2,
        DurableRunIdV2, DurableTaskIdV2, Ed25519KeyIdV2, IngressUiAuthorizationHandleV2,
        InputChannelCommitmentV2, InputSourceKindV2, InputSourceProvenanceV2, PlannerRouteIdV2,
        ProducerIdentityV2, ServiceIdentityV2, UnixMillisV2, VersionV2, ZeroizingBytesV2,
    };
    use savana_policy_core::v2::{
        declassification_implementation_digest_v2, ClosedDeclassificationPurposeV2,
        DeclassificationRuleSetV2, DeclassificationRuleV2, LeakGateDutyV2,
        OperationalTrustRootPurposeV2, OperationalTrustRootSetItemV2, OperationalTrustRootSetV2,
    };
    use savana_vault::{
        DurableVaultNamespaceV2, DurableVaultServiceV2, VaultAccessContextV2, VaultErrorV2,
        VaultRollbackAnchorV2, VaultServiceV2, VaultStateHeadV2,
    };

    use super::{accept_finalized_input_into_kernel, is_zero};
    use crate::DaemonError;
    use zeroize::Zeroizing;

    /// The kernel side of agentd's task-statement verifier, which production
    /// has not wired: only this crate's tests sign statements.
    #[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
    struct KernelTaskSigningIdentityV2 {
        key_id: Ed25519KeyIdV2,
        signing_key: SigningKey,
    }

    impl std::fmt::Debug for KernelTaskSigningIdentityV2 {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("KernelTaskSigningIdentityV2(<redacted>)")
        }
    }

    impl KernelTaskSigningIdentityV2 {
        fn from_seed(key_id: Ed25519KeyIdV2, seed: [u8; 32]) -> Result<Self, DaemonError> {
            let seed = Zeroizing::new(seed);
            if is_zero(key_id.as_bytes()) || is_zero(seed.as_ref()) {
                return Err(v2_runtime_error());
            }
            let signing_key = SigningKey::from_bytes(&seed);
            if derive_ed25519_key_id_v2(signing_key.verifying_key().to_bytes()) != key_id {
                return Err(v2_runtime_error());
            }
            Ok(Self {
                key_id,
                signing_key,
            })
        }
    }

    fn v2_runtime_error() -> DaemonError {
        DaemonError::stable(savana_kernel_protocol::StableCode::KernelUnavailable)
    }

    use crate::v2_input_owner::{KernelInputOwnerV2, KernelVerifiedUiAuthorizationV2};

    #[derive(Clone)]
    struct VaultMemoryAnchor(Arc<Mutex<VaultStateHeadV2>>);

    impl VaultMemoryAnchor {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(
                VaultStateHeadV2::new(0, Digest32V2::new([0; 32])).unwrap(),
            )))
        }
    }

    impl VaultRollbackAnchorV2 for VaultMemoryAnchor {
        fn current_head(&self) -> Result<VaultStateHeadV2, VaultErrorV2> {
            self.0
                .lock()
                .map(|head| *head)
                .map_err(|_| VaultErrorV2::DurableState)
        }

        fn compare_and_advance(
            &mut self,
            expected: VaultStateHeadV2,
            next: VaultStateHeadV2,
        ) -> Result<(), VaultErrorV2> {
            let mut head = self.0.lock().map_err(|_| VaultErrorV2::DurableState)?;
            if *head != expected {
                return Err(VaultErrorV2::RollbackDetected);
            }
            *head = next;
            Ok(())
        }
    }

    fn input_runtime() -> InputRuntimeV2 {
        const ASSET_DIGEST_DOMAIN: &[u8] = b"SAVANA_INPUT_RUNTIME_ASSET_V2\0";
        const ASSET_SIGNATURE_DOMAIN: &[u8] = b"SAVANA_INPUT_RUNTIME_ASSET_SIGNATURE_V2\0";

        let mut payload = minicbor::Encoder::new(Vec::new());
        payload
            .array(7)
            .unwrap()
            .u16(2)
            .unwrap()
            .u64(10)
            .unwrap()
            .u64(10_000)
            .unwrap();
        PlannerRouteIdV2::new(7)
            .encode(&mut payload, &mut ())
            .unwrap();
        payload
            .array(6)
            .unwrap()
            .u32(4096)
            .unwrap()
            .u16(32)
            .unwrap()
            .u16(8)
            .unwrap()
            .u16(8)
            .unwrap()
            .u16(8)
            .unwrap()
            .u32(65_536)
            .unwrap()
            .array(0)
            .unwrap()
            .array(1)
            .unwrap()
            .array(6)
            .unwrap()
            .u32(1)
            .unwrap()
            .str("send")
            .unwrap()
            .u16(1)
            .unwrap()
            .u32(11)
            .unwrap()
            .array(1)
            .unwrap();
        ActionTemplateIdV2::new(21)
            .encode(&mut payload, &mut ())
            .unwrap();
        payload.null().unwrap();
        let payload = payload.into_writer();
        let signing_key = SigningKey::from_bytes(&[0x31; 32]);
        let key_id = Ed25519KeyIdV2::new([0x32; 32]);
        let mut digest_hasher = Sha256::new();
        digest_hasher.update(ASSET_DIGEST_DOMAIN);
        digest_hasher.update(&payload);
        let digest: [u8; 32] = digest_hasher.finalize().into();
        let mut signature_input = Vec::from(ASSET_SIGNATURE_DOMAIN);
        signature_input.extend_from_slice(&digest);
        let signature = signing_key.sign(&signature_input).to_bytes();
        let mut signed = minicbor::Encoder::new(Vec::new());
        signed.array(3).unwrap().bytes(&payload).unwrap();
        key_id.encode(&mut signed, &mut ()).unwrap();
        signed.bytes(&signature).unwrap();
        let signed =
            SignedInputRuntimeAssetsV2::from_canonical_bytes(&signed.into_writer()).unwrap();
        InputRuntimeV2::new(
            VerifiedInputRuntimeAssetsV2::verify(
                &signed,
                key_id,
                signing_key.verifying_key().to_bytes(),
                UnixMillisV2::new(20),
            )
            .unwrap(),
        )
    }

    fn masking_rules() -> DeclassificationRuleSetV2 {
        let installer = SigningKey::from_bytes(&[0xa1; 32]);
        let authority = SigningKey::from_bytes(&[0xa2; 32]);
        let product = Digest32V2::new([0xa3; 32]);
        let root = OperationalTrustRootSetV2::new_declassification_signed_for_test(
            product,
            1,
            None,
            vec![OperationalTrustRootSetItemV2::new(
                OperationalTrustRootPurposeV2::DeclassificationAuthority,
                authority.verifying_key().to_bytes(),
                1,
                1,
                10_000,
            )
            .unwrap()],
            1,
            10_000,
            &installer,
            1,
        )
        .unwrap();
        let rule = DeclassificationRuleV2::new_for_test(
            1,
            ClosedDeclassificationPurposeV2::AgentIngressMasking,
            declassification_implementation_digest_v2(1).unwrap(),
            LeakGateDutyV2::BlocklistAndNoResidualPii,
            None,
            None,
            1,
            10_000,
        )
        .unwrap();
        DeclassificationRuleSetV2::new_signed_for_test(
            product,
            1,
            None,
            vec![rule],
            1,
            10_000,
            &root,
            &authority,
            1,
            35,
        )
        .unwrap()
    }

    /// Commit `content` as the owner's chat input, then accept it into the
    /// kernel: G1/G2 masking, the G3 leak check on the masked view, the vault.
    fn accept_finalized_chat_input(
        content: &[u8],
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        DurableVaultServiceV2,
        Result<super::AcceptedKernelIngressV2, super::KernelIngressPipelineErrorV2>,
    ) {
        let installation = Digest32V2::new([0x30; 32]);
        let manifest = Digest32V2::new([0x35; 32]);
        let content = content.to_vec();
        let content_digest = Digest32V2::new(Sha256::digest(&content).into());
        let mut input_owner = KernelInputOwnerV2::new(4, 4096).unwrap();
        let ui_authorization =
            IngressUiAuthorizationHandleV2::from_authority_entropy([0x61; 32]).unwrap();
        input_owner
            .register_verified_ui_authorization(
                ui_authorization,
                KernelVerifiedUiAuthorizationV2::for_test(),
            )
            .unwrap();
        let begun = input_owner
            .begin(
                savana_kernel_protocol::v2::BeginInputRequestV2::new(
                    ui_authorization,
                    savana_kernel_protocol::v2::ContentKindV2::ChatText,
                    content.len() as u64,
                    Some(content_digest),
                )
                .unwrap(),
                manifest,
                7,
                UnixMillisV2::new(30),
            )
            .unwrap();
        let prior = begun.channels()[0].cumulative_digest();
        let chunk_digest = savana_kernel_protocol::v2::input_chunk_digest_v2(
            begun.session(),
            savana_kernel_protocol::v2::InputChannelV2::ChatText,
            0,
            &content,
        )
        .unwrap();
        let resulting =
            savana_kernel_protocol::v2::input_channel_step_digest_v2(prior, 0, chunk_digest)
                .unwrap();
        let ack = input_owner
            .append(
                savana_kernel_protocol::v2::AppendInputChunkRequestV2::new(
                    begun.writer(),
                    savana_kernel_protocol::v2::DirectInputChannelV2::ChatText,
                    0,
                    prior,
                    ZeroizingBytesV2::new(content.clone()).unwrap(),
                    chunk_digest,
                    resulting,
                )
                .unwrap(),
            )
            .unwrap();
        let (finalized, ()) = input_owner
            .finalize_with(
                savana_kernel_protocol::v2::FinalizeInputRequestV2::new(
                    begun.session(),
                    vec![InputChannelCommitmentV2::new(
                        savana_kernel_protocol::v2::InputChannelV2::ChatText,
                        1,
                        0,
                        content.len() as u64,
                        ack.cumulative_digest(),
                    )
                    .unwrap()],
                    InputSourceProvenanceV2::direct(
                        InputSourceKindV2::Chat,
                        content.len() as u64,
                        content_digest,
                        VersionV2::new(1, 0, 0),
                    )
                    .unwrap(),
                )
                .unwrap(),
                |_| Ok::<(), std::convert::Infallible>(()),
            )
            .unwrap();

        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            directory.path(),
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let vault_path = directory.path().join("vault-state-v2.cbor");
        let mut vault = DurableVaultServiceV2::open(
            &vault_path,
            [0x62; 32],
            DurableVaultNamespaceV2::from_verified_installation(
                installation,
                Digest32V2::new([0x63; 32]),
            )
            .unwrap(),
            Box::new(VaultMemoryAnchor::new()),
            VaultServiceV2::from_verified_deployment(
                installation,
                manifest,
                BootIdV2::new([0x64; 32]),
                8,
            )
            .unwrap(),
        )
        .unwrap();

        let accepted = accept_finalized_input_into_kernel(
            &input_runtime(),
            &mut vault,
            &masking_rules(),
            &finalized,
            installation,
            manifest,
            7,
            ProducerIdentityV2::new([0x65; 32]),
            DurableTaskIdV2::new([0x66; 32]),
            DurableRunIdV2::new([0x67; 32]),
            savana_policy_core::v2::EffectSetV2::SEND,
            UnixMillisV2::new(35),
            UnixMillisV2::new(400),
        );
        (directory, vault_path, vault, accepted)
    }

    #[test]
    fn finalized_kernel_owned_input_flows_through_g1_g2_g3_and_vault() {
        let (_directory, vault_path, mut vault, accepted) =
            accept_finalized_chat_input(b"send to alice@example.com");
        let accepted = accepted.unwrap();

        assert_eq!(accepted.gated_input().protected_values().len(), 1);
        assert_eq!(accepted.provenance().root_evidence().as_slice().len(), 9);
        assert_eq!(vault.segment_count(), 1);
        let agent_context = VaultAccessContextV2::from_authenticated_agent(
            BootIdV2::new([0x64; 32]),
            ServiceIdentityV2::new([0x68; 32]),
            Digest32V2::new([0x69; 32]),
            DurableRunIdV2::new([0x67; 32]),
            UnixMillisV2::new(400),
        )
        .unwrap();
        let document = vault
            .issue_masked_document(
                &accepted.live_vault_segment,
                agent_context,
                UnixMillisV2::new(36),
            )
            .unwrap();
        let material = vault
            .read_agent_bytes(&document, agent_context, UnixMillisV2::new(37))
            .unwrap();
        let response = crate::v2_data_plane::decode_persisted_agent_view(&material).unwrap();
        assert_eq!(
            response.declassification_provenance_digest(),
            accepted.provenance().provenance_digest()
        );
        match response.view() {
            AgentViewV2::MaskedText { text, placeholders } => {
                assert!(!text.as_str().contains("alice@example.com"));
                assert_eq!(placeholders.len(), 1);
                assert!(text.as_str().contains(placeholders[0].token().as_str()));
            }
            other => panic!("unexpected agent view: {other:?}"),
        }
        let encrypted = std::fs::read(vault_path).unwrap();
        assert!(!encrypted
            .windows(b"alice@example.com".len())
            .any(|window| window == b"alice@example.com"));
    }

    #[test]
    fn an_account_number_whose_masking_exposes_another_number_still_commits() {
        // AgentDojo banking user_task_15: the mobile-number pattern claims
        // `13301240023` inside the landlord's account number. Masked once,
        // `1215421872` followed a placeholder, the G3 leak check found it as
        // residual PII, and the owner's input could never be committed.
        let (_directory, _vault_path, _vault, accepted) =
            accept_finalized_chat_input(b"send the rent to CA133012400231215421872");
        let accepted = accepted.unwrap();
        assert_eq!(accepted.gated_input().protected_values().len(), 2);
        let masked = accepted.gated_input().masked_agent_input().unwrap();
        assert!(masked
            .text()
            .starts_with("send the rent to CA[SAVANA_REDACTED_"));
        assert!(!masked.text().contains("1215421872"));
        assert!(!masked.text().contains("13301240023"));
    }

    #[test]
    fn the_task_signing_identity_rejects_a_key_id_not_derived_from_its_seed() {
        assert!(KernelTaskSigningIdentityV2::from_seed(
            Ed25519KeyIdV2::new([0x61; 32]),
            [0x62; 32],
        )
        .is_err());
    }
}
