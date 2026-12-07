use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(any(
    test,
    feature = "test-support",
    feature = "macos-development-authority"
))]
use ed25519_dalek::{Signer as _, SigningKey};
use savana_kernel_protocol::v2::{
    derive_ed25519_key_id_v2, Digest32V2, Ed25519KeyIdV2, Ed25519SignatureV2,
};
use sha2::{Digest as _, Sha256};

use super::deployment_manifest_primitives::{
    decode_key_id, decode_u16, decode_u64, expect_array, is_zero,
};
use super::DeploymentControlErrorV2;

const DOMAIN_SIGNATURE_FIELDS_V2: u64 = 4;
const DOMAIN_SIGNATURE_INPUT_V2: &[u8] = b"savana.domain-signature.v2\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum ReleaseSigningRoleV2 {
    ManifestComponent = 1,
    ManifestRelease = 2,
    ProductRelease = 3,
    CompletionEvidenceTrustPolicy = 4,
}

impl ReleaseSigningRoleV2 {
    pub const fn tag(self) -> u16 {
        self as u16
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum ManifestComponentKindV2 {
    BinaryArtifact = 1,
    SecurityDomainObject = 2,
    PlatformDomainObject = 3,
    BootstrapArtifact = 4,
}

impl ManifestComponentKindV2 {
    pub const fn tag(self) -> u16 {
        self as u16
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestComponentRefV2 {
    kind: ManifestComponentKindV2,
    component_identity_digest: Digest32V2,
}

impl ManifestComponentRefV2 {
    pub const fn component_identity_digest(self) -> Digest32V2 {
        self.component_identity_digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRootKeyV2 {
    role: ReleaseSigningRoleV2,
    public_key: [u8; 32],
    key_id: Ed25519KeyIdV2,
    key_epoch: u64,
    not_before_unix_ms: u64,
    not_after_unix_ms: u64,
}

impl ReleaseRootKeyV2 {
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    pub const fn not_before_unix_ms(&self) -> u64 {
        self.not_before_unix_ms
    }

    pub const fn not_after_unix_ms(&self) -> u64 {
        self.not_after_unix_ms
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentSignerAuthorizationV2 {
    authorization_id: Digest32V2,
    component: ManifestComponentRefV2,
    signer_key_id: Ed25519KeyIdV2,
    signer_key_epoch: u64,
}

impl ComponentSignerAuthorizationV2 {
    pub const fn authorization_id(self) -> Digest32V2 {
        self.authorization_id
    }

    pub const fn component(self) -> ManifestComponentRefV2 {
        self.component
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestDomainSignatureV2 {
    domain_tag: u16,
    signer_key_id: Ed25519KeyIdV2,
    signer_key_epoch: u64,
    signature: Ed25519SignatureV2,
}

impl ManifestDomainSignatureV2 {
    pub(crate) const fn empty_for_decode() -> Self {
        Self {
            domain_tag: 0,
            signer_key_id: Ed25519KeyIdV2::new([0; 32]),
            signer_key_epoch: 0,
            signature: Ed25519SignatureV2::new([0; 64]),
        }
    }

    pub const fn domain_tag(self) -> u16 {
        self.domain_tag
    }

    pub const fn signer_key_id(self) -> Ed25519KeyIdV2 {
        self.signer_key_id
    }

    pub const fn signer_key_epoch(self) -> u64 {
        self.signer_key_epoch
    }

    pub const fn signature(self) -> Ed25519SignatureV2 {
        self.signature
    }

    #[cfg(any(
        test,
        feature = "test-support",
        feature = "macos-development-authority"
    ))]
    pub fn sign_for_test(
        domain_tag: u16,
        domain: &[u8],
        payload_digest: Digest32V2,
        signing_key: &SigningKey,
        key_epoch: u64,
    ) -> Self {
        let key_id = derive_ed25519_key_id_v2(signing_key.verifying_key().to_bytes());
        let input = domain_signature_input(domain_tag, domain, payload_digest);
        Self {
            domain_tag,
            signer_key_id: key_id,
            signer_key_epoch: key_epoch,
            signature: Ed25519SignatureV2::new(signing_key.sign(&input).to_bytes()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallerOrMdmVerifierV2 {
    key_id: Ed25519KeyIdV2,
    key_epoch: u64,
    verifying_key: VerifyingKey,
}

impl InstallerOrMdmVerifierV2 {
    pub fn new(
        key_id: Ed25519KeyIdV2,
        key_epoch: u64,
        public_key: [u8; 32],
    ) -> Result<Self, DeploymentControlErrorV2> {
        if key_epoch == 0
            || derive_ed25519_key_id_v2(public_key) != key_id
            || is_zero(key_id.as_bytes())
        {
            return Err(DeploymentControlErrorV2::InvalidSecurityStateManifest);
        }
        Ok(Self {
            key_id,
            key_epoch,
            verifying_key: VerifyingKey::from_bytes(&public_key)
                .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?,
        })
    }

    pub const fn key_id(&self) -> Ed25519KeyIdV2 {
        self.key_id
    }

    pub const fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    pub(crate) fn verify_operational_root_signature(
        &self,
        signature: ManifestDomainSignatureV2,
        domain_tag: u16,
        domain: &[u8],
        payload_digest: Digest32V2,
    ) -> Result<(), DeploymentControlErrorV2> {
        verify_domain_signature(
            &self.verifying_key,
            self.key_id,
            self.key_epoch,
            signature,
            domain_tag,
            domain,
            payload_digest,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseTrustRootSetV2 {
    canonical_bytes: Vec<u8>,
    product_family_digest: Digest32V2,
    root_set_sequence: u64,
    previous_signed_digest: Option<Digest32V2>,
    roots: Vec<ReleaseRootKeyV2>,
    component_authorizations: Vec<ComponentSignerAuthorizationV2>,
    release_trust_root_set_digest: Digest32V2,
    not_before_unix_ms: u64,
    not_after_unix_ms: u64,
    payload_digest: Digest32V2,
    signed_digest: Digest32V2,
    installer_signature: ManifestDomainSignatureV2,
}

impl ReleaseTrustRootSetV2 {
    pub fn roots(&self) -> &[ReleaseRootKeyV2] {
        &self.roots
    }

    pub fn component_authorizations(&self) -> &[ComponentSignerAuthorizationV2] {
        &self.component_authorizations
    }
}

impl ReleaseTrustRootSetV2 {
    pub const fn product_family_digest(&self) -> Digest32V2 {
        self.product_family_digest
    }
}

pub(crate) fn decode_domain_signature(
    decoder: &mut minicbor::Decoder<'_>,
) -> Result<ManifestDomainSignatureV2, DeploymentControlErrorV2> {
    expect_array(decoder, DOMAIN_SIGNATURE_FIELDS_V2)?;
    let domain_tag = decode_u16(decoder)?;
    let signer_key_id = decode_key_id(decoder)?;
    let signer_key_epoch = decode_u64(decoder)?;
    let signature = decoder
        .bytes()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)?;
    Ok(ManifestDomainSignatureV2 {
        domain_tag,
        signer_key_id,
        signer_key_epoch,
        signature: Ed25519SignatureV2::new(signature),
    })
}

pub(crate) fn encode_domain_signature(
    encoder: &mut minicbor::Encoder<Vec<u8>>,
    signature: ManifestDomainSignatureV2,
) -> Result<(), DeploymentControlErrorV2> {
    encoder
        .array(DOMAIN_SIGNATURE_FIELDS_V2)
        .and_then(|encoder| encoder.u16(signature.domain_tag))
        .and_then(|encoder| encoder.bytes(signature.signer_key_id.as_bytes()))
        .and_then(|encoder| encoder.u64(signature.signer_key_epoch))
        .and_then(|encoder| encoder.bytes(signature.signature.as_bytes()))
        .map(|_| ())
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)
}

#[allow(clippy::too_many_arguments)]
fn verify_domain_signature(
    verifying_key: &VerifyingKey,
    expected_key_id: Ed25519KeyIdV2,
    expected_key_epoch: u64,
    signature: ManifestDomainSignatureV2,
    expected_domain_tag: u16,
    expected_domain: &[u8],
    digest: Digest32V2,
) -> Result<(), DeploymentControlErrorV2> {
    if signature.domain_tag != expected_domain_tag
        || signature.signer_key_id != expected_key_id
        || signature.signer_key_epoch != expected_key_epoch
        || is_zero(signature.signature.as_bytes())
    {
        return Err(DeploymentControlErrorV2::InvalidSecurityStateManifest);
    }
    let input = domain_signature_input(expected_domain_tag, expected_domain, digest);
    verifying_key
        .verify_strict(
            &input,
            &Signature::from_bytes(signature.signature.as_bytes()),
        )
        .map_err(|_| DeploymentControlErrorV2::InvalidSecurityStateManifest)
}

fn domain_signature_input(tag: u16, domain: &[u8], digest: Digest32V2) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DOMAIN_SIGNATURE_INPUT_V2);
    hash.update(tag.to_be_bytes());
    hash.update(domain);
    hash.update(digest.as_bytes());
    hash.finalize().into()
}
