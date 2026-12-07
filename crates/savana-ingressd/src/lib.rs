#![forbid(unsafe_code)]

#[cfg(all(feature = "macos-development-authority", not(debug_assertions)))]
compile_error!("macos-development-authority is forbidden in release builds");

use std::fmt;

use hmac::{Hmac, Mac as _};
use savana_kernel_protocol::v2::{
    BootIdV2, Digest32V2, Nonce32V2, PrincipalIdV2, ServiceIdentityV2, UnixMillisV2,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

mod browser_authority;
mod daemon;
mod kernel_client;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod protocol_parser;
pub use browser_authority::{
    IngressBrowserAuthorityErrorV2, IngressBrowserAuthorityV2, PreparedBrowserAuthenticationV2,
};
pub use daemon::run;
pub use daemon::IngressdDaemonErrorV2;
pub use kernel_client::IngressKernelClientErrorV2;
pub use kernel_client::SuiteOneIngressKernelClientV2;

/// Private executable entry point for the installed one-job parser worker.
///
/// This is public only so the package's fixed worker binary can call into the
/// library. It is not part of the ingress service API.
#[doc(hidden)]
pub fn run_parser_worker_stdio_v2() -> Result<(), &'static str> {
    protocol_parser::run_protocol_parser_worker_stdio_v2()
}

const TAB_CAPABILITY_DOMAIN: &[u8] = b"SAVANA_INGRESS_TAB_CAPABILITY_V2\0";
const FINALIZED_CAPABILITY_DOMAIN: &[u8] = b"SAVANA_FINALIZED_INGRESS_CAPABILITY_V2\0";
const CAPABILITY_DERIVATION_DOMAIN: &[u8] = b"SAVANA_INGRESS_CAPABILITY_DERIVATION_V2\0";
const REQUEST_DOMAIN: &[u8] = b"SAVANA_INGRESS_BROWSER_REQUEST_V2\0";
const MAX_REPLAY_RECORDS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IngressErrorV2 {
    #[error("ingress input is invalid")]
    InvalidInput,
    #[error("ingress capability is invalid or belongs to another context")]
    InvalidCapability,
    #[error("ingress object expired")]
    Expired,
    #[error("ingress request nonce was reused with different bytes")]
    IdempotencyConflict,
    #[error("ingress chunk sequence is not the exact next sequence")]
    InvalidSequence,
    #[error("ingress content digest or declared length does not match")]
    DigestMismatch,
    #[error("parsed input requires verified parser evidence")]
    ParserEvidenceRequired,
    #[error("ingress session failed closed")]
    FailedClosed,
    #[error("ingress object was already consumed")]
    AlreadyConsumed,
    #[error("ingress state conflicts with the requested transition")]
    StateConflict,
    #[error("ingress allocation or entropy failed")]
    AllocationFailure,
    #[error("ingress clock moved below its accepted floor")]
    ClockRollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentKindV2 {
    ChatText,
    PlainText,
    ParsedDocument,
}

impl ContentKindV2 {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IngressPublicStateV2 {
    AwaitingBegin,
    Receiving,
    Finalized,
    Transferred,
    Aborted,
    Expired,
    FailedClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
enum IngressStateV2 {
    AwaitingBegin,
    Receiving,
    Finalized,
    Transferred,
    Aborted,
    Expired,
    FailedClosed,
}

impl IngressStateV2 {
    const fn terminal(self) -> bool {
        matches!(
            self,
            Self::Transferred | Self::Aborted | Self::Expired | Self::FailedClosed
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngressBrowserContextV2 {
    ingressd_boot_id: BootIdV2,
    peer_identity_digest: Digest32V2,
    expires_at: UnixMillisV2,
}

impl IngressBrowserContextV2 {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedIngressUiAuthorizationV2 {
    principal: PrincipalIdV2,
    authentication_context_digest: Digest32V2,
    tab_binding_digest: Digest32V2,
    expires_at: UnixMillisV2,
}

impl VerifiedIngressUiAuthorizationV2 {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedKernelIngressReceiverV2 {
    kernel_boot_id: BootIdV2,
    kernel_identity: ServiceIdentityV2,
    expires_at: UnixMillisV2,
}

impl AuthenticatedKernelIngressReceiverV2 {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IngressTabSessionCapabilityV2 {
    token: [u8; 32],
    tab_internal_id: Digest32V2,
}

impl fmt::Debug for IngressTabSessionCapabilityV2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IngressTabSessionCapabilityV2(<opaque>)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FinalizedIngressV2 {
    token: [u8; 32],
    session_internal_id: Digest32V2,
}

impl fmt::Debug for FinalizedIngressV2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FinalizedIngressV2(<opaque>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngressBeginAckV2 {
    next_sequence: u32,
}

impl IngressBeginAckV2 {
    pub const fn next_sequence(self) -> u32 {
        self.next_sequence
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngressAppendAckV2 {
    acknowledged_sequence: u32,
    cumulative_digest: Digest32V2,
}

impl IngressAppendAckV2 {
    pub const fn acknowledged_sequence(self) -> u32 {
        self.acknowledged_sequence
    }
}

pub struct IngressKernelTransferV2 {
    installation_id: Digest32V2,
    active_state_manifest_digest: Digest32V2,
    principal: PrincipalIdV2,
    authentication_context_digest: Digest32V2,
    tab_binding_digest: Digest32V2,
    content_kind: ContentKindV2,
    declared_content_digest: Digest32V2,
    cumulative_digest: Digest32V2,
    content: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedIngressProvenanceEvidenceV2 {
    installation_id: Digest32V2,
    active_state_manifest_digest: Digest32V2,
    principal: PrincipalIdV2,
    authentication_context_digest: Digest32V2,
    tab_binding_digest: Digest32V2,
    content_kind: ContentKindV2,
    declared_content_digest: Digest32V2,
    cumulative_digest: Digest32V2,
}

impl VerifiedIngressProvenanceEvidenceV2 {
    pub const fn principal(self) -> PrincipalIdV2 {
        self.principal
    }

    pub const fn authentication_context_digest(self) -> Digest32V2 {
        self.authentication_context_digest
    }

    pub const fn tab_binding_digest(self) -> Digest32V2 {
        self.tab_binding_digest
    }

    pub const fn content_kind(self) -> ContentKindV2 {
        self.content_kind
    }

    pub const fn declared_content_digest(self) -> Digest32V2 {
        self.declared_content_digest
    }
}

impl savana_policy_core::v2::VerifiedIngressProvenanceEvidenceSourceV2
    for VerifiedIngressProvenanceEvidenceV2
{
    fn active_state_manifest_digest_v2(&self) -> Digest32V2 {
        self.active_state_manifest_digest
    }

    fn authentication_context_digest_v2(&self) -> Digest32V2 {
        self.authentication_context_digest
    }

    fn declared_content_digest_v2(&self) -> Digest32V2 {
        self.declared_content_digest
    }

    fn tab_binding_digest_v2(&self) -> Digest32V2 {
        self.tab_binding_digest
    }
}

impl fmt::Debug for IngressKernelTransferV2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IngressKernelTransferV2")
            .field("content_kind", &self.content_kind)
            .field("encoded_len", &self.content.len())
            .finish_non_exhaustive()
    }
}

impl IngressKernelTransferV2 {
    pub const fn installation_id(&self) -> Digest32V2 {
        self.installation_id
    }

    pub const fn active_state_manifest_digest(&self) -> Digest32V2 {
        self.active_state_manifest_digest
    }

    pub const fn principal(&self) -> PrincipalIdV2 {
        self.principal
    }

    pub const fn authentication_context_digest(&self) -> Digest32V2 {
        self.authentication_context_digest
    }

    pub const fn tab_binding_digest(&self) -> Digest32V2 {
        self.tab_binding_digest
    }

    pub const fn content_kind(&self) -> ContentKindV2 {
        self.content_kind
    }

    pub const fn declared_content_digest(&self) -> Digest32V2 {
        self.declared_content_digest
    }

    pub const fn cumulative_digest(&self) -> Digest32V2 {
        self.cumulative_digest
    }

    pub fn into_zeroizing_bytes(self) -> Zeroizing<Vec<u8>> {
        self.content
    }

    pub fn into_provenance_evidence_and_bytes(
        self,
    ) -> (VerifiedIngressProvenanceEvidenceV2, Zeroizing<Vec<u8>>) {
        (
            VerifiedIngressProvenanceEvidenceV2 {
                installation_id: self.installation_id,
                active_state_manifest_digest: self.active_state_manifest_digest,
                principal: self.principal,
                authentication_context_digest: self.authentication_context_digest,
                tab_binding_digest: self.tab_binding_digest,
                content_kind: self.content_kind,
                declared_content_digest: self.declared_content_digest,
                cumulative_digest: self.cumulative_digest,
            },
            self.content,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
enum ReplayResponseV2 {
    Begun(IngressBeginAckV2),
    Appended(IngressAppendAckV2),
    Finalized(FinalizedIngressV2),
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplayRecordV2 {
    request_nonce: Nonce32V2,
    request_digest: Digest32V2,
    response: ReplayResponseV2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChunkRecordV2 {
    sequence: u32,
    start: usize,
    length: usize,
    chunk_digest: Digest32V2,
    cumulative_digest: Digest32V2,
}

#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
struct IngressTabRecordV2 {
    capability_digest: Digest32V2,
    tab_internal_id: Digest32V2,
    browser_context: IngressBrowserContextV2,
    principal: PrincipalIdV2,
    authentication_context_digest: Digest32V2,
    tab_binding_digest: Digest32V2,
    authorization_expires_at: UnixMillisV2,
    state: IngressStateV2,
    session_internal_id: Option<Digest32V2>,
    content_kind: Option<ContentKindV2>,
    declared_total_bytes: Option<u64>,
    begin_declared_content_digest: Option<Digest32V2>,
    cumulative_digest: Option<Digest32V2>,
    finalized_content_digest: Option<Digest32V2>,
    finalized_capability_digest: Option<Digest32V2>,
    next_sequence: u32,
    content: Zeroizing<Vec<u8>>,
    chunks: Vec<ChunkRecordV2>,
    replay: Vec<ReplayRecordV2>,
}

impl fmt::Debug for IngressTabRecordV2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IngressTabRecordV2")
            .field("state", &self.state)
            .field("content_kind", &self.content_kind)
            .field("encoded_len", &self.content.len())
            .field("next_sequence", &self.next_sequence)
            .finish_non_exhaustive()
    }
}

#[allow(dead_code)] // parts of this type lost their last reader in the dead-code pass
pub struct IngressServiceV2 {
    installation_id: Digest32V2,
    active_state_manifest_digest: Digest32V2,
    ingressd_boot_id: BootIdV2,
    ingressd_identity: ServiceIdentityV2,
    expected_kernel_boot_id: BootIdV2,
    expected_kernel_identity: ServiceIdentityV2,
    maximum_sessions: usize,
    maximum_input_bytes: usize,
    accepted_time_floor_ms: u64,
    capability_key: Zeroizing<[u8; 32]>,
    consumed_authorizations: Vec<Digest32V2>,
    tabs: Vec<IngressTabRecordV2>,
}

impl fmt::Debug for IngressServiceV2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IngressServiceV2")
            .field("ingressd_identity", &self.ingressd_identity)
            .field("tab_count", &self.tabs.len())
            .field("accepted_time_floor_ms", &self.accepted_time_floor_ms)
            .finish_non_exhaustive()
    }
}

impl IngressServiceV2 {
    pub fn finalize(
        &mut self,
        tab: &IngressTabSessionCapabilityV2,
        browser_context: IngressBrowserContextV2,
        client_request_nonce: Nonce32V2,
        declared_content_digest: Digest32V2,
        now: UnixMillisV2,
    ) -> Result<FinalizedIngressV2, IngressErrorV2> {
        self.accept_time(now)?;
        if is_zero(client_request_nonce.as_bytes()) || is_zero(declared_content_digest.as_bytes()) {
            return Err(IngressErrorV2::InvalidInput);
        }
        let request_digest = domain_hash_many(
            REQUEST_DOMAIN,
            &[b"finalize", declared_content_digest.as_bytes()],
        );
        let index = self.resolve_tab(tab, browser_context, now)?;
        if let Some(response) = replay_lookup(
            &self.tabs[index].replay,
            client_request_nonce,
            request_digest,
        )? {
            return match response {
                ReplayResponseV2::Finalized(value) => Ok(value),
                _ => Err(IngressErrorV2::IdempotencyConflict),
            };
        }
        let record = &mut self.tabs[index];
        if record.state == IngressStateV2::FailedClosed {
            return Err(IngressErrorV2::FailedClosed);
        }
        if record.state != IngressStateV2::Receiving {
            return Err(IngressErrorV2::StateConflict);
        }
        if record.content_kind == Some(ContentKindV2::ParsedDocument) {
            return Err(IngressErrorV2::ParserEvidenceRequired);
        }
        let actual_digest = Digest32V2::new(Sha256::digest(record.content.as_slice()).into());
        let declared_total = record
            .declared_total_bytes
            .ok_or(IngressErrorV2::FailedClosed)?;
        if record.content.is_empty()
            || record.content.len() as u64 != declared_total
            || actual_digest != declared_content_digest
            || record
                .begin_declared_content_digest
                .is_some_and(|digest| digest != actual_digest)
        {
            fail_closed(record);
            return Err(IngressErrorV2::DigestMismatch);
        }
        let session_internal_id = record
            .session_internal_id
            .ok_or(IngressErrorV2::FailedClosed)?;
        let token = derive_capability(
            &self.capability_key,
            FINALIZED_CAPABILITY_DOMAIN,
            self.installation_id,
            self.ingressd_boot_id,
            session_internal_id,
            actual_digest,
        )?;
        let finalized = FinalizedIngressV2 {
            token,
            session_internal_id,
        };
        record.finalized_content_digest = Some(actual_digest);
        record.finalized_capability_digest = Some(capability_digest(
            FINALIZED_CAPABILITY_DOMAIN,
            self.installation_id,
            self.ingressd_boot_id,
            &token,
        ));
        record.state = IngressStateV2::Finalized;
        push_replay(
            record,
            ReplayRecordV2 {
                request_nonce: client_request_nonce,
                request_digest,
                response: ReplayResponseV2::Finalized(finalized),
            },
        )?;
        Ok(finalized)
    }

    fn accept_time(&mut self, now: UnixMillisV2) -> Result<(), IngressErrorV2> {
        if now.get() == 0 || now.get() < self.accepted_time_floor_ms {
            return Err(IngressErrorV2::ClockRollback);
        }
        self.accepted_time_floor_ms = now.get();
        Ok(())
    }

    fn validate_browser_context(
        &self,
        browser_context: IngressBrowserContextV2,
        now: UnixMillisV2,
    ) -> Result<(), IngressErrorV2> {
        if browser_context.ingressd_boot_id != self.ingressd_boot_id
            || now.get() >= browser_context.expires_at.get()
        {
            return Err(IngressErrorV2::InvalidCapability);
        }
        Ok(())
    }

    fn resolve_tab(
        &mut self,
        tab: &IngressTabSessionCapabilityV2,
        browser_context: IngressBrowserContextV2,
        now: UnixMillisV2,
    ) -> Result<usize, IngressErrorV2> {
        self.validate_browser_context(browser_context, now)?;
        let capability_digest = capability_digest(
            TAB_CAPABILITY_DOMAIN,
            self.installation_id,
            self.ingressd_boot_id,
            &tab.token,
        );
        let index = self
            .tabs
            .iter()
            .position(|record| {
                record.capability_digest == capability_digest
                    && record.tab_internal_id == tab.tab_internal_id
                    && record.browser_context == browser_context
            })
            .ok_or(IngressErrorV2::InvalidCapability)?;
        expire_if_needed(&mut self.tabs[index], now);
        if self.tabs[index].state == IngressStateV2::Expired {
            return Err(IngressErrorV2::Expired);
        }
        Ok(index)
    }
}

fn replay_lookup(
    records: &[ReplayRecordV2],
    request_nonce: Nonce32V2,
    request_digest: Digest32V2,
) -> Result<Option<ReplayResponseV2>, IngressErrorV2> {
    let Some(record) = records
        .iter()
        .find(|record| record.request_nonce == request_nonce)
    else {
        return Ok(None);
    };
    if record.request_digest != request_digest {
        return Err(IngressErrorV2::IdempotencyConflict);
    }
    Ok(Some(record.response))
}

fn push_replay(
    record: &mut IngressTabRecordV2,
    replay: ReplayRecordV2,
) -> Result<(), IngressErrorV2> {
    if record.replay.len() >= MAX_REPLAY_RECORDS {
        fail_closed(record);
        return Err(IngressErrorV2::FailedClosed);
    }
    record
        .replay
        .try_reserve(1)
        .map_err(|_| IngressErrorV2::AllocationFailure)?;
    record.replay.push(replay);
    Ok(())
}

fn capability_digest(
    domain: &[u8],
    installation_id: Digest32V2,
    boot_id: BootIdV2,
    token: &[u8; 32],
) -> Digest32V2 {
    domain_hash_many(
        domain,
        &[installation_id.as_bytes(), boot_id.as_bytes(), token],
    )
}

fn derive_capability(
    key: &[u8; 32],
    kind: &[u8],
    installation_id: Digest32V2,
    boot_id: BootIdV2,
    stable_id: Digest32V2,
    binding_digest: Digest32V2,
) -> Result<[u8; 32], IngressErrorV2> {
    let mut mac =
        <Hmac<Sha256>>::new_from_slice(key).map_err(|_| IngressErrorV2::AllocationFailure)?;
    mac.update(CAPABILITY_DERIVATION_DOMAIN);
    mac.update(kind);
    mac.update(installation_id.as_bytes());
    mac.update(boot_id.as_bytes());
    mac.update(stable_id.as_bytes());
    mac.update(binding_digest.as_bytes());
    let token: [u8; 32] = mac.finalize().into_bytes().into();
    if token == [0; 32] {
        return Err(IngressErrorV2::AllocationFailure);
    }
    Ok(token)
}

fn domain_hash_many(domain: &[u8], fields: &[&[u8]]) -> Digest32V2 {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for field in fields {
        hasher.update(field);
    }
    Digest32V2::new(hasher.finalize().into())
}

fn expire_if_needed(record: &mut IngressTabRecordV2, now: UnixMillisV2) {
    let expires_at = record
        .authorization_expires_at
        .get()
        .min(record.browser_context.expires_at.get());
    if now.get() >= expires_at && !record.state.terminal() {
        record.state = IngressStateV2::Expired;
        clear_content(record);
    }
}

fn fail_closed(record: &mut IngressTabRecordV2) {
    record.state = IngressStateV2::FailedClosed;
    clear_content(record);
}

fn clear_content(record: &mut IngressTabRecordV2) {
    record.content = Zeroizing::new(Vec::new());
    record.chunks.clear();
}

fn is_zero(bytes: &[u8; 32]) -> bool {
    bytes == &[0; 32]
}
