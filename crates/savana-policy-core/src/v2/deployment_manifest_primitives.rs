use savana_kernel_protocol::v2::{Digest32V2, Ed25519KeyIdV2};
use sha2::{Digest as _, Sha256};

use super::{
    ArtifactIdentityV2, ClosedSecurityDomainV2, DeploymentControlErrorV2, DeploymentHardLimitsV2,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLockV2 {
    canonical_bytes: Vec<u8>,
    exact_ten_crate_source_digest: Digest32V2,
    cargo_lock_digest: Digest32V2,
    build_toolchain_digest: Digest32V2,
    reproducible_build_recipe_digest: Digest32V2,
    sbom_digest: Digest32V2,
    digest: Digest32V2,
}

impl SourceLockV2 {
    pub const fn exact_ten_crate_source_digest(&self) -> Digest32V2 {
        self.exact_ten_crate_source_digest
    }

    pub const fn cargo_lock_digest(&self) -> Digest32V2 {
        self.cargo_lock_digest
    }

    pub const fn build_toolchain_digest(&self) -> Digest32V2 {
        self.build_toolchain_digest
    }

    pub const fn reproducible_build_recipe_digest(&self) -> Digest32V2 {
        self.reproducible_build_recipe_digest
    }

    pub const fn sbom_digest(&self) -> Digest32V2 {
        self.sbom_digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedIdentityV2 {
    canonical_bytes: Vec<u8>,
    domain: ClosedSecurityDomainV2,
    sequence: u64,
    content_digest: Digest32V2,
    signer_key_id: Ed25519KeyIdV2,
    signer_key_epoch: u64,
    not_before_unix_ms: u64,
    not_after_unix_ms: u64,
}

impl VersionedIdentityV2 {
    pub const fn domain(&self) -> ClosedSecurityDomainV2 {
        self.domain
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub const fn content_digest(&self) -> Digest32V2 {
        self.content_digest
    }

    pub const fn signer_key_id(&self) -> Ed25519KeyIdV2 {
        self.signer_key_id
    }

    pub const fn signer_key_epoch(&self) -> u64 {
        self.signer_key_epoch
    }

    pub const fn not_before_unix_ms(&self) -> u64 {
        self.not_before_unix_ms
    }

    pub const fn not_after_unix_ms(&self) -> u64 {
        self.not_after_unix_ms
    }
}

/// Exact closed range used by persistent-store compatibility declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InclusiveEpochRangeV2 {
    minimum: u64,
    maximum: u64,
    canonical_bytes: [u8; 19],
    canonical_length: usize,
}

impl InclusiveEpochRangeV2 {
    pub const fn minimum(self) -> u64 {
        self.minimum
    }

    pub const fn maximum(self) -> u64 {
        self.maximum
    }
}

/// V2 deliberately has one post-migration state rule; no algorithm selection is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ClosedDigestRuleV2 {
    ExactCanonicalState = 1,
}

impl ClosedDigestRuleV2 {
    pub const fn tag(self) -> u16 {
        self as u16
    }
}

/// A nonempty, identity-sorted set of exact worker artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactSetIdentityV2 {
    canonical_bytes: Vec<u8>,
    artifacts: Vec<ArtifactIdentityV2>,
    digest: Digest32V2,
}

impl ArtifactSetIdentityV2 {
    pub fn artifacts(&self) -> &[ArtifactIdentityV2] {
        &self.artifacts
    }
}

pub(super) fn decode_nested<T>(
    decoder: &mut minicbor::Decoder<'_>,
    decode: impl FnOnce(&[u8]) -> Result<T, DeploymentControlErrorV2>,
) -> Result<T, DeploymentControlErrorV2> {
    let start = decoder.position();
    decoder
        .skip()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    decode(
        decoder
            .input()
            .get(start..decoder.position())
            .ok_or(DeploymentControlErrorV2::InvalidSecurityStateManifest)?,
    )
}

pub(super) fn expect_array(
    decoder: &mut minicbor::Decoder<'_>,
    expected: u64,
) -> Result<(), DeploymentControlErrorV2> {
    if decoder
        .array()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?
        != Some(expected)
    {
        return Err(DeploymentControlErrorV2::InvalidSecurityStateManifest);
    }
    Ok(())
}

pub(super) fn decode_bounded_array_length(
    decoder: &mut minicbor::Decoder<'_>,
    maximum: u64,
) -> Result<usize, DeploymentControlErrorV2> {
    let count = decoder
        .array()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?
        .ok_or(DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    if count > maximum {
        return Err(DeploymentControlErrorV2::InvalidSecurityStateManifest);
    }
    usize::try_from(count).map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)
}

pub(super) fn decode_u16(
    decoder: &mut minicbor::Decoder<'_>,
) -> Result<u16, DeploymentControlErrorV2> {
    decoder
        .u16()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)
}

pub(super) fn decode_u64(
    decoder: &mut minicbor::Decoder<'_>,
) -> Result<u64, DeploymentControlErrorV2> {
    decoder
        .u64()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)
}

pub(super) fn decode_digest(
    decoder: &mut minicbor::Decoder<'_>,
) -> Result<Digest32V2, DeploymentControlErrorV2> {
    let bytes = decoder
        .bytes()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    Ok(Digest32V2::new(bytes))
}

pub(super) fn decode_key_id(
    decoder: &mut minicbor::Decoder<'_>,
) -> Result<Ed25519KeyIdV2, DeploymentControlErrorV2> {
    let bytes = decoder
        .bytes()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    Ok(Ed25519KeyIdV2::new(bytes))
}

pub(super) fn require_eof(
    decoder: &minicbor::Decoder<'_>,
    bytes: &[u8],
) -> Result<(), DeploymentControlErrorV2> {
    if decoder.position() != bytes.len() {
        return Err(DeploymentControlErrorV2::InvalidSecurityStateManifest);
    }
    Ok(())
}

pub(super) fn require_canonical(
    canonical: &[u8],
    original: &[u8],
) -> Result<(), DeploymentControlErrorV2> {
    if canonical != original {
        return Err(DeploymentControlErrorV2::NonCanonicalLedgerEncoding);
    }
    Ok(())
}

pub(super) fn check_manifest_object_size(bytes: &[u8]) -> Result<(), DeploymentControlErrorV2> {
    let maximum = usize::try_from(DeploymentHardLimitsV2::compiled().max_manifest_bytes())
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(DeploymentControlErrorV2::InvalidSecurityStateManifest);
    }
    Ok(())
}

pub(super) fn hash_domain(domain: &[u8], bytes: &[u8]) -> Digest32V2 {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    Digest32V2::new(hash.finalize().into())
}

pub(super) fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}
