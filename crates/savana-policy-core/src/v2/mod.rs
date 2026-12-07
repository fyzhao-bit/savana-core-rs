mod authenticated_anchor;
mod binding;
mod commit_attestation;
mod connector_registry;
mod connector_store;
mod continuation_dispatch;
mod continuation_state;
mod fused_execution_recovery;
mod fused_final_result;
pub use fused_final_result::FusedFinalResultCandidateV04;
mod fused_input_document;
mod fused_inputs;
pub use fused_execution_recovery::{FusedResultScopeV04, RecoveredFusedExecutionV04};
pub use fused_input_document::FusedInputTextV04;
pub use fused_input_document::{
    FusedFieldRefV04, FusedOwnerConstantV04, OWNER_DOCUMENT_SCHEMA_V04,
};
pub use fused_input_document::{FusedInputDocumentV04, OwnerInputUseV04};
pub use model_masking::ModelMaskErrorV2;
pub use model_masking::UNKNOWN_VALUE_V2;
pub use model_masking::{mask_model_request_v2, unmask_model_response_v2, ModelMaskTableV2};
mod fused_model_exchange;
mod fused_plan_adapter;
mod fused_planning;
mod fused_recipe;
mod fused_task_compiler;
pub use fused_inputs::RecoveredFusedInputV04;
pub use fused_inputs::{FusedOwnedInputV04, FusedOwnedResultV04, RecoveredFusedInputsV04};
pub use fused_task_compiler::{
    check_fused_owner_views_v04, check_result_operation_rule_v04,
    fused_operation_derived_rules_v04, FusedTaskDraftV04,
};
pub use fused_task_compiler::{
    compile_fused_task_v04, fused_owner_view_v04, FusedTaskOperationV04,
};
mod fused_recipe_approval;
pub use fused_model_exchange::DisabledFusedModelTransportV04;
pub use fused_model_exchange::{
    exchange_scheduled_fused_model_v04, FusedModelExchangeOutcomeV04, FusedModelReleaseContextV04,
    FusedModelTransportErrorV04, FusedModelTransportV04, MAX_FUSED_MODEL_EXCHANGE_MS_V04,
    MAX_FUSED_MODEL_REPLY_BYTES_V04,
};
pub use fused_plan_adapter::lower_fused_plan_with_tools_v04;
pub use fused_planning::ActiveFusedPlanV04;
pub use fused_planning::FusedFinalReleaseV04;
pub use fused_planning::FusedPlanningResultV04;
pub use fused_planning::FusedPlanningStatusV04;
pub use fused_planning::FusedScheduledWorkV04;
pub use fused_planning::{
    fused_execution_commitment_v04, FusedOperationRefV04, FusedPlanningProfileV04,
    FusedPlanningUpdateV04, VerifiedFusedPlanningProfileV04,
};
pub use fused_planning::{FusedDeliverySlotV04, FusedExecutionBindingV04};
pub use fused_recipe::FusedExecutionRecipeV04;
pub use fused_recipe_approval::{FusedRecipeApprovalV04, FusedRecipeBindingV04};
mod managed_admin;
mod managed_execution;
pub use managed_admin::ManagedAdminValueV04;
pub use managed_admin::{
    ManagedAdminCommandV04, ManagedAdminOperationV04, ManagedAdminReceiptV04,
    ManagedAdminResultV04, VerifiedManagedAdminCommandV04,
};
mod managed_resource;
pub use continuation_dispatch::ContinuationDispatchPolicyV04;
pub use continuation_dispatch::{
    ContinuationChargeBasisV04, ContinuationChargeRuleV04, ContinuationMagnitudeV04,
    ContinuationResourceEvidenceV04, ContinuationResourceFactV04,
    VerifiedContinuationDispatchPolicyV04,
};
pub use continuation_state::ContinuationStorageProfileV04;
pub use continuation_state::{
    ContinuationStorageUpdateV04, ContinuationStorageViewV04, VerifiedContinuationStorageV04,
};
pub use managed_execution::ManagedExecutionSnapshotV04;
pub use managed_resource::ManagedSourcePolicyV04;
pub use managed_resource::{
    managed_resource_locator_v04, managed_resource_selector_digest_v04, ManagedInputProjectionV04,
    ManagedResourceViewV04, VerifiedManagedSourceV04,
};
mod declassification;
mod deployment_authorization;
mod deployment_control;
mod deployment_ledger;
mod deployment_limits;
mod deployment_manifest_primitives;
mod deployment_network;
mod deployment_operational_trust;
mod deployment_release_trust;
mod deployment_schema;
mod deployment_transaction;
mod deployment_transaction_intent;
mod deployment_trust;
mod descriptor;
mod digest;
mod dispatch;
mod durable;
mod evidence_gc_checkpoint;
mod filesystem_startup;
mod intent;
mod labels;
mod leak_gate;
mod model_masking;

mod control_selection;
mod ontology;
mod production;
mod provenance;
mod quota;
mod task_authorization;
mod task_issuance;
mod task_state;
pub use task_issuance::PendingTaskAuthorizationV2;
pub use task_state::TaskDispatchBindingV2;
pub use task_state::{
    TaskAuthorizationStateV2, TaskDispatchAuthorizationV2, VerifiedTaskOutcomeV2,
};
mod validator;
mod value;
mod verification_evidence;
pub use control_selection::ControlEndorsementV2;
pub use control_selection::{authorization_digest_v2, AuthorizationDigestV2};
pub use control_selection::{
    checked_control_endorsements_v2, ControlEvidenceV2, ControlFacetV2, ControlSelectionV2,
};
pub use task_authorization::task_effect_set_v2;
pub use task_authorization::CompleteContractDomainV2;
pub use task_authorization::TaskAuthorizationErrorV2;
pub use task_authorization::{
    TaskMatchContextV2, VerifiedTaskAuthorizationV2, VerifiedTaskMatchV2,
};
#[cfg(test)]
mod task_authorization_tests;

pub use authenticated_anchor::{AuthenticatedFileAnchorErrorV2, AuthenticatedFileAnchorV2};
pub use binding::ResolvedSlotRelationSemanticV2;
pub use binding::ResolvedStoredArgumentV2;
pub use binding::ResolvedStoredTokenV2;
pub use binding::StoredVaultCredentialV2;
pub use binding::VerifiedRequiredTokenV2;
pub use binding::VerifiedStoredBindingsV2;
pub use binding::{
    ClosedCardinalityV2, PlannerSlotConfidentialityV2, StoredBindingResolverV2,
    StoredValueRecordV2, VerifiedInternalSlotMaterialV2, VerifiedPlanArgumentV2,
    VerifiedResolvedRelationSetV2,
};
pub use commit_attestation::{ClosedCommitDigestFieldV2, CommitAttestationV2};
pub use connector_registry::{
    connector_host_allowlist_digest_v2, user_tier_host_allowed_v2, BoundedConnectorHostV2,
    BoundedConnectorNameV2, BoundedConnectorUrlV2, ConnectorDescriptorV2, ConnectorRegistryDeltaV2,
    ConnectorRegistryStateV2, ConnectorStructuralRoleV2, ConnectorTierV2, ConnectorTransportV2,
    PreparedConnectorRegistryDeltaV2,
};
#[cfg(any(test, feature = "test-support"))]
pub use connector_store::TestConnectorStoreCrashPointV2;
pub use connector_store::{
    ConnectorStoreRevisionV2, DurableConnectorRegistryStoreV2,
    MAX_CONNECTOR_AUTHORITY_STATE_BYTES_V2,
};
pub use declassification::{
    declassification_implementation_digest_v2, ClosedDeclassificationPurposeV2,
    DeclassificationRuleSetV2, DeclassificationRuleV2,
};
pub use deployment_authorization::{
    DeploymentAuthorizationKeyRefsV2, DeploymentAuthorizationVerifierV2, DeploymentTransactionV2,
    RecoveryPhaseHighWaterV2, RollbackGrantV2,
};
pub use deployment_control::DeploymentControlErrorV2;
pub use deployment_control::{
    DeploymentBranchV2, DeploymentLedgerProjectionV2, DeploymentOwnerClaimV2,
    DeploymentOwnerIdentityV2, DeploymentOwnerRoleV2, DeploymentPhaseV2, DeploymentTransitionV2,
    LedgerSlotIdV2, RollbackGrantStateV2, VerifiedLedgerSlotV2,
};
pub use deployment_ledger::{
    ActiveActivationV2, BootstrapBridgeActivationV2, BootstrapBridgeRestoreProvenanceV2,
    ClosedSecurityDomainV2, DeploymentActivationVerifierV2, DeploymentLedgerRecordV2,
    HighWaterEntryV2, HighestEverV2, RollbackOriginPhaseV2, SignedLedgerSlotV2,
};
pub use deployment_limits::DeploymentHardLimitsV2;
pub use deployment_manifest_primitives::{
    ArtifactSetIdentityV2, ClosedDigestRuleV2, InclusiveEpochRangeV2, SourceLockV2,
    VersionedIdentityV2,
};
pub use deployment_network::MeasuredModelNetworkErrorV2;
pub use deployment_network::MAX_MODEL_CONNECT_ADDRESSES_V2;
pub use deployment_network::{
    measured_model_destination_ips_v2, parse_measured_model_connect_addresses_v2,
    validate_measured_model_connect_addresses_v2,
};
pub use deployment_operational_trust::OperationalTrustRootSetBindingV2;
pub use deployment_operational_trust::{
    OperationalTrustRootPurposeV2, OperationalTrustRootSetItemV2, OperationalTrustRootSetV2,
};
pub use deployment_release_trust::InstallerOrMdmVerifierV2;
pub use deployment_release_trust::{
    ComponentSignerAuthorizationV2, ManifestComponentKindV2, ManifestComponentRefV2,
    ManifestDomainSignatureV2, ReleaseRootKeyV2, ReleaseSigningRoleV2, ReleaseTrustRootSetV2,
};
pub use deployment_schema::{
    ArtifactIdentityV2, ClosedArtifactTypeV2, ClosedLogicalPathIdV2, ClosedStagingPathIdV2,
    ClosedStoreIdV2, ClosedTargetArchitectureV2, ClosedTargetOsV2, FileTreeEntryV2, FileTreeV2,
    PlatformLockV2, StagingEntryV2, StagingTreeV2,
};
pub use deployment_transaction::{
    ClosedDurableDeploymentStepV2, DurableDeploymentEvidenceRefV2,
    DurableDeploymentTransactionRecordV2,
};
pub use deployment_transaction_intent::{
    DeploymentRecoveryTargetV2, DeploymentTransactionIntentMaterialV2,
    DeploymentTransactionIntentV2, ExpectedPreStateV2,
};
pub use deployment_trust::{
    listener_identity_digest_v2, ClosedServiceEdgeIdV2, ClosedServiceIdV2, DeploymentTrustErrorV2,
    PlatformDeploymentTrustV2, PlatformServiceObservationV2, ServiceAuthorityHandlesV2,
    ServiceDeploymentLockV2, ServiceEdgeLockV2, VerifiedDaemonStartupV2,
    VerifiedDeploymentManifestV2,
};
pub use descriptor::ActiveToolRecordV2;
pub use descriptor::USER_REGISTERED_TOOL_ORDINAL_V2;
pub use descriptor::{
    descriptor_digest_v2, ActiveToolRegistryV2, BoundedConnectorRetryPolicyV2,
    ExecutorIdempotencyContractV2, InternalValidatorDeclarationV2, SignedToolDescriptorV2,
    UnsignedToolDescriptorV2, VerifiedManifestToolConstraintSetV2,
    VerifiedManifestToolConstraintV2, VerifiedPolicyToolActivationV2, VerifiedPolicyToolSetV2,
    VerifiedRegistryPublisherV2, VerifiedToolDescriptorV2, VerifiedToolRegistryV2,
};
pub use digest::{
    evidence_digest_v2, token_set_digest_v2, EvidenceDigestEntryV2, TokenSetDigestEntryV2,
};
pub use dispatch::DispatchPreparationV2;
pub use dispatch::{
    DispatchCoreV2, DispatchSubjectV2, KernelDispatchStateV2, SignedExecutorDispositionReceiptV2,
};
pub use dispatch::{
    DispatchPreparationKindV2, DispatchRecoverySubjectKindV2, KernelDispatchRecoveryProjectionV2,
};
pub use durable::{
    DurableG4StateV2, DurableStateNamespaceV2, RollbackProtectedStateAnchorV2,
    RollbackProtectedStateHeadV2,
};
pub use evidence_gc_checkpoint::{
    CompactedTransactionProvenanceV2, EvidenceGcCheckpointV2, EvidenceGcWindowV2,
};
pub use filesystem_startup::{
    decode_hex_32_v2, load_verified_filesystem_startup_v2, read_verified_regular_file_v2,
    FilesystemServiceEndpointConfigV2, FilesystemServiceObservationConfigV2,
};
pub use intent::ActionIntentResolutionV2;
pub use intent::{
    action_intent_id_v2, ActionIntentRecordV2, ActionIntentResolutionKindV2, ActionIntentStateV2,
    PendingCallStateRecordV2, PendingCallStateV2, PublicTaskStateRecordV2, PublicTaskStateV2,
    StableActionArgumentBindingV2,
};
pub use intent::{
    tool_approval_binding_digest_v2, tool_execution_semantic_binding_digest_v2,
    ToolExecutionSemanticBindingV2, VerifiedActionIntentMaterialV2, VerifiedProjectionOutputsV2,
};
pub use labels::SecurityLabelV2;
pub use labels::{ConfidentialityV2, ReaderSetV2, UNTRUSTED_EFFECT_CEILING_V2};
pub use labels::{EffectSetV2, G3Error, IntegrityV2};
pub use leak_gate::LeakGateDutyV2;
pub use ontology::FieldPathV2;
pub use ontology::{
    AttemptKindV2, ContextFieldV2, G4Error, OntologyExprV2, OntologyOperandV2, OntologyScalarV2,
};
pub use production::{
    activate_internal_validator_registry, InternalValidatorBuildV2, KernelPreparedDispatchV2,
    ResolvedExecutionTicketV2, ResolvedFinalReleaseTicketV2, SharedVerifiedConnectorRegistryV2,
    VerifiedEffectGateLeaseV2, VerifiedFinalReleaseRecordV2, VerifiedFinalReleaseSettlementV2,
    VerifiedOntologyEvaluationV2, VerifiedPolicyDispositionV2, VerifiedToolApprovalSettlementV2,
};
pub use provenance::RootEvidenceV2;
pub use provenance::{
    decode_provenance_record_v2, encode_provenance_record_v2, provenance_digest_v2,
    DeclassificationTransitionV2, DeriveOperationV2, HandoffJudgmentV2, PolicyConstantIdV2,
    ProvenanceContextV2, ProvenanceRecordV2, SourceKindV2,
    VerifiedIngressProvenanceEvidenceSourceV2,
};
pub use quota::{
    AuthenticatedEffectDispositionV2, DispatchQuotaCounterV2, DispatchQuotaMutationKindV2,
    DispatchQuotaMutationV2, DispatchQuotaReservationStateV2, DispatchQuotaReservationV2,
};
pub use quota::{DispatchQuotaSubjectV2, VerifiedQuotaLimitV2};
pub use savana_kernel_protocol::v2::FinalReleaseSemanticBindingV2;
#[cfg(any(test, feature = "test-support"))]
pub use savana_platform_identity::TestNativeDeploymentSigningAuthorityV2;
pub use savana_platform_identity::{
    NativeDeploymentAuthorityHandlesV2, NativeDeploymentBootstrapTrustMaterialV2,
    NativeDeploymentSignatureDomainV2, NativeDeploymentSignatureRequestV2,
    NativeDeploymentSigningAuthorityV2,
};
pub use validator::G5DecisionResolutionV2;
pub use validator::G5Error;
pub use validator::{
    deployment_requires_intent_flow_confinement, G5DecisionBranchV2,
    InternalValidatorImplementationKindV2, PublicDecisionTraceV2,
    VerifiedInternalValidatorRegistryV2,
};
pub use validator::{
    G5DecisionIndexV2, G5DecisionResolutionKindV2, G5PolicyDispositionV2,
    ValidatorBuildManifestIdentityV2, VerifiedG5EvaluationInputV2,
    VerifiedInternalValidatorImplementationV2, VerifiedInternalValidatorSetV2,
    EFFECT_AUTHORIZING_V2, EFFECT_STATE_CHANGING_V2,
};
pub use value::FieldNameV2;
pub use value::{value_digest_v2, ArgumentNameV2, IdentifierV2, KernelValueV2};
pub use verification_evidence::{ClosedVerificationDigestFieldV2, VerificationEvidenceV2};

#[cfg(test)]
#[path = "durable_tests.rs"]
mod durable_tests;

#[cfg(test)]
#[path = "dispatch_tests.rs"]
mod dispatch_tests;

#[cfg(test)]
#[path = "validator_tests.rs"]
mod validator_tests;
