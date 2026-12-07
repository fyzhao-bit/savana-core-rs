//! The native (hardware-backed) rollback anchor is not available on this
//! platform, so a kernel built without the file-backed integration profile
//! stops at startup instead of trusting a file.
use crate::v2_agent_durable::{
    KernelAgentAuthorityRollbackAnchorV2, KernelAgentAuthorityStateHeadV2,
};
use savana_kernel_protocol::StableCode;
use savana_policy_core::v2::{
    G4Error, RollbackProtectedStateAnchorV2, RollbackProtectedStateHeadV2,
};
use savana_vault::{VaultErrorV2, VaultRollbackAnchorV2, VaultStateHeadV2};

/// Uninhabited: no value of this type can exist.
pub(crate) enum NativeRollbackAnchorV2 {}

impl NativeRollbackAnchorV2 {
    pub(crate) fn open() -> Result<Self, StableCode> {
        Err(StableCode::KernelUnavailable)
    }
}
impl RollbackProtectedStateAnchorV2 for NativeRollbackAnchorV2 {
    fn current_head(&self) -> Result<RollbackProtectedStateHeadV2, G4Error> {
        match *self {}
    }
    fn compare_and_advance(
        &mut self,
        _: RollbackProtectedStateHeadV2,
        _: RollbackProtectedStateHeadV2,
    ) -> Result<(), G4Error> {
        match *self {}
    }
}
impl VaultRollbackAnchorV2 for NativeRollbackAnchorV2 {
    fn current_head(&self) -> Result<VaultStateHeadV2, VaultErrorV2> {
        match *self {}
    }
    fn compare_and_advance(
        &mut self,
        _: VaultStateHeadV2,
        _: VaultStateHeadV2,
    ) -> Result<(), VaultErrorV2> {
        match *self {}
    }
}
impl KernelAgentAuthorityRollbackAnchorV2 for NativeRollbackAnchorV2 {
    fn current_head(&self) -> Result<KernelAgentAuthorityStateHeadV2, ()> {
        match *self {}
    }
    fn compare_and_advance(
        &mut self,
        _: KernelAgentAuthorityStateHeadV2,
        _: KernelAgentAuthorityStateHeadV2,
    ) -> Result<(), ()> {
        match *self {}
    }
}
