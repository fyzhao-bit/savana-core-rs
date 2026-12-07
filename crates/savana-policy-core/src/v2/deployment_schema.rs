use savana_kernel_protocol::v2::Digest32V2;

macro_rules! closed_u16_enum {
    (
        $(#[$meta:meta])*
        $visibility:vis enum $name:ident {
            $($variant:ident = $tag:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u16)]
        $visibility enum $name {
            $($variant = $tag),+
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub const fn from_tag(tag: u16) -> Option<Self> {
                match tag {
                    $($tag => Some(Self::$variant),)+
                    _ => None,
                }
            }

            pub const fn tag(self) -> u16 {
                self as u16
            }
        }
    };
}

closed_u16_enum! {
    /// Complete V2 persistent-store registry. No string or caller-selected ID is accepted.
    pub enum ClosedStoreIdV2 {
        KerneldVault = 1,
        KerneldProvenance = 2,
        KerneldReplay = 3,
        KerneldDispatch = 4,
        KerneldResult = 5,
        KerneldAudit = 6,
        ApprovaldWebAuthnCounter = 7,
        ApprovaldEnrollment = 8,
        ApprovaldRevocation = 9,
        ApprovaldSettlement = 10,
        ApprovaldReplay = 11,
        ExecdNonce = 12,
        ExecdEncryptedResult = 13,
        ExecdAcknowledgement = 14,
        ExecdConnectorJournal = 15,
        AgentdRecovery = 16,
        DeploymentLedger = 17,
        DeploymentEvidence = 18
    }
}

closed_u16_enum! {
    /// Platform-neutral logical installation roles resolved by the native path table.
    pub enum ClosedLogicalPathIdV2 {
        InstallationRootDirectory = 1,
        ExecutableRootDirectory = 2,
        ConfigurationRootDirectory = 3,
        ServiceDefinitionRootDirectory = 4,
        SandboxProfileRootDirectory = 5,
        JarvisExecutable = 6,
        AgentdExecutable = 7,
        IngressdExecutable = 8,
        KerneldExecutable = 9,
        ApprovaldExecutable = 10,
        ExecdExecutable = 11,
        ApprovalctlExecutable = 12,
        WorkerSandboxExecutable = 13,
        ParserWorkerExecutable = 14,
        ConnectorWorkerExecutable = 15,
        AgentdConfig = 16,
        IngressdConfig = 17,
        KerneldConfig = 18,
        ApprovaldConfig = 19,
        ExecdConfig = 20,
        KerneldServiceDefinition = 21,
        KerneldAgentEndpointDefinition = 22,
        KerneldIngressEndpointDefinition = 23,
        AgentdServiceDefinition = 24,
        AgentdControlEndpointDefinition = 25,
        AgentdJarvisHttpEndpointDefinition = 26,
        AgentdAgentHttpEndpointDefinition = 27,
        IngressdServiceDefinition = 28,
        IngressdHttpEndpointDefinition = 29,
        ApprovaldServiceDefinition = 30,
        ApprovaldAgentEndpointDefinition = 31,
        ApprovaldIngressEndpointDefinition = 32,
        ApprovaldAdminEndpointDefinition = 33,
        ApprovaldHttpEndpointDefinition = 34,
        ExecdServiceDefinition = 35,
        ExecdEndpointDefinition = 36,
        KernelTargetDefinition = 37,
        ParserSandboxProfile = 38,
        ConnectorNoNetworkSandboxProfile = 39,
        ConnectorCredentialAbsenceProfile = 40,
        DeployHelperExecutable = 41,
        DeployWatchdogExecutable = 42,
        DeployRecoveryExecutable = 43,
        LedgerVerifierExecutable = 44,
        DeploymentTrustRootSet = 45,
        ActivationTrustRootSet = 46,
        ReleaseTrustRootSet = 47,
        BootstrapActiveSelector = 48,
        BootstrapSlotClosure = 49,
        InstallationIdentityProfile = 50,
        LedgerGenesis = 51
    }
}

impl ClosedLogicalPathIdV2 {}

closed_u16_enum! {
    /// Exact staging roles. Bootstrap-owned installation paths intentionally have no variant.
    pub enum ClosedStagingPathIdV2 {
        MigrationPlan = 1,
        ArtifactInstallPlan = 2,
        ServiceTransitionPlan = 3,
        IsolatedE2EPlan = 4,
        EvidenceContract = 5,
        ProtectedAcceptancePlan = 6,
        ArtifactPayloadRoot = 7,
        JarvisExecutable = 10,
        AgentdExecutable = 11,
        IngressdExecutable = 12,
        KerneldExecutable = 13,
        ApprovaldExecutable = 14,
        ExecdExecutable = 15,
        ApprovalctlExecutable = 16,
        WorkerSandboxExecutable = 17,
        ParserWorkerExecutable = 18,
        ConnectorWorkerExecutable = 19,
        AgentdConfig = 20,
        IngressdConfig = 21,
        KerneldConfig = 22,
        ApprovaldConfig = 23,
        ExecdConfig = 24,
        KerneldServiceDefinition = 25,
        KerneldAgentEndpointDefinition = 26,
        KerneldIngressEndpointDefinition = 27,
        AgentdServiceDefinition = 28,
        AgentdControlEndpointDefinition = 29,
        AgentdJarvisHttpEndpointDefinition = 30,
        AgentdAgentHttpEndpointDefinition = 31,
        IngressdServiceDefinition = 32,
        IngressdHttpEndpointDefinition = 33,
        ApprovaldServiceDefinition = 34,
        ApprovaldAgentEndpointDefinition = 35,
        ApprovaldIngressEndpointDefinition = 36,
        ApprovaldAdminEndpointDefinition = 37,
        ApprovaldHttpEndpointDefinition = 38,
        ExecdServiceDefinition = 39,
        ExecdEndpointDefinition = 40,
        KernelTargetDefinition = 41,
        ParserSandboxProfile = 42,
        ConnectorNoNetworkSandboxProfile = 43,
        ConnectorCredentialAbsenceProfile = 44
    }
}

impl ClosedStagingPathIdV2 {}

closed_u16_enum! {
    pub enum ClosedArtifactTypeV2 {
        ControlShell = 1,
        Daemon = 2,
        CommandLineTool = 3,
        Worker = 4,
        Configuration = 5,
        ServiceDefinition = 6,
        EndpointDefinition = 7,
        SandboxProfile = 8,
        EntitlementProfile = 9,
        StaticAsset = 10,
        ModelArtifact = 11,
        RootHelper = 12,
        Watchdog = 13,
        RecoveryTool = 14,
        LedgerVerifier = 15
    }
}

closed_u16_enum! {
    pub enum ClosedTargetOsV2 {
        Linux = 1,
        MacOs = 2
    }
}

closed_u16_enum! {
    pub enum ClosedTargetArchitectureV2 {
        X86_64 = 1,
        Aarch64 = 2
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformLockV2 {
    canonical_bytes: Vec<u8>,
    target_os: ClosedTargetOsV2,
    target_architecture: ClosedTargetArchitectureV2,
    os_release_identity_digest: Digest32V2,
    kernel_abi_digest: Digest32V2,
    service_manager_identity_digest: Digest32V2,
    filesystem_capabilities_digest: Digest32V2,
    native_sandbox_capabilities_digest: Digest32V2,
    digest: Digest32V2,
}

impl PlatformLockV2 {
    pub const fn os_release_identity_digest(&self) -> Digest32V2 {
        self.os_release_identity_digest
    }

    pub const fn kernel_abi_digest(&self) -> Digest32V2 {
        self.kernel_abi_digest
    }

    pub const fn service_manager_identity_digest(&self) -> Digest32V2 {
        self.service_manager_identity_digest
    }

    pub const fn filesystem_capabilities_digest(&self) -> Digest32V2 {
        self.filesystem_capabilities_digest
    }

    pub const fn native_sandbox_capabilities_digest(&self) -> Digest32V2 {
        self.native_sandbox_capabilities_digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactIdentityV2 {
    canonical_bytes: Vec<u8>,
    artifact_type: ClosedArtifactTypeV2,
    target_os: ClosedTargetOsV2,
    target_architecture: ClosedTargetArchitectureV2,
    byte_length: u64,
    sha256: Digest32V2,
    platform_code_identity_digest: Digest32V2,
    execution_profile_digest: Digest32V2,
    identity_digest: Digest32V2,
}

impl ArtifactIdentityV2 {
    pub const fn artifact_type(&self) -> ClosedArtifactTypeV2 {
        self.artifact_type
    }

    pub const fn byte_length(&self) -> u64 {
        self.byte_length
    }

    pub const fn platform_code_identity_digest(&self) -> Digest32V2 {
        self.platform_code_identity_digest
    }

    pub const fn execution_profile_digest(&self) -> Digest32V2 {
        self.execution_profile_digest
    }

    pub const fn identity_digest(&self) -> Digest32V2 {
        self.identity_digest
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
enum FileTreeEntryKindV2 {
    Directory = 1,
    RegularFile = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTreeEntryV2 {
    logical_path_id: ClosedLogicalPathIdV2,
    parent_logical_path_id: Option<ClosedLogicalPathIdV2>,
    entry_kind: FileTreeEntryKindV2,
    mode: u32,
    acl_digest: Digest32V2,
    xattr_digest: Digest32V2,
    artifact_identity: Option<ArtifactIdentityV2>,
}

impl FileTreeEntryV2 {
    pub const fn parent_logical_path_id(&self) -> Option<ClosedLogicalPathIdV2> {
        self.parent_logical_path_id
    }

    pub const fn mode(&self) -> u32 {
        self.mode
    }

    pub fn artifact_identity(&self) -> Option<&ArtifactIdentityV2> {
        self.artifact_identity.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTreeV2 {
    canonical_bytes: Vec<u8>,
    entries: Vec<FileTreeEntryV2>,
    merkle_root: Digest32V2,
}

impl FileTreeV2 {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
enum StagingEntryKindV2 {
    Directory = 1,
    RegularFile = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingEntryV2 {
    logical_path_id: ClosedStagingPathIdV2,
    entry_kind: StagingEntryKindV2,
    size: u64,
    sha256: Digest32V2,
    mode: u32,
    acl_digest: Digest32V2,
    xattr_digest: Digest32V2,
}

impl StagingEntryV2 {
    pub const fn size(&self) -> u64 {
        self.size
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingTreeV2 {
    canonical_bytes: Vec<u8>,
    entries: Vec<StagingEntryV2>,
    merkle_root: Digest32V2,
    total_bytes: u64,
}

impl StagingTreeV2 {
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}
