//! Signed model/tool/artifact provenance and reproducible-build verification.

//!
//! Manifests bind exact bytes, source revision, toolchain and build recipe.
//! Reproducibility requires independent trusted builders to sign attestations
//! for the same artifact digest and build inputs; a self-asserted boolean is
//! never accepted as proof.

pub mod github_bridge;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use sha2::{Digest, Sha256};

const MANIFEST_DOMAIN: &[u8] = b"KALKI-ARTIFACT-MANIFEST-V1\0";
const ATTESTATION_DOMAIN: &[u8] = b"KALKI-BUILD-ATTESTATION-V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ArtifactKind {
    WasmModule = 1,
    ModelWeights = 2,
    Tool = 3,
    ContainerImage = 4,
    BuildRecipe = 5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactManifest {
    pub subject: String,
    pub version: String,
    pub kind: ArtifactKind,
    pub source_revision: String,
    pub artifact_digest: [u8; 32],
    pub toolchain_digest: [u8; 32],
    pub build_recipe_digest: [u8; 32],
    /// Optional OCI SHA-256 digest, in canonical `sha256:<64 lowercase hex>` form.
    pub oci_digest: Option<String>,
    pub signer_id: String,
}

impl ArtifactManifest {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ProvenanceError> {
        validate_text(&self.subject)?;
        validate_text(&self.version)?;
        validate_text(&self.source_revision)?;
        validate_text(&self.signer_id)?;
        let mut out = Vec::new();
        out.extend_from_slice(MANIFEST_DOMAIN);
        put_string(&mut out, &self.subject)?;
        put_string(&mut out, &self.version)?;
        out.push(self.kind as u8);
        put_string(&mut out, &self.source_revision)?;
        out.extend_from_slice(&self.artifact_digest);
        out.extend_from_slice(&self.toolchain_digest);
        out.extend_from_slice(&self.build_recipe_digest);
        match &self.oci_digest {
            Some(value) => {
                validate_oci_digest(value)?;
                out.push(1);
                put_string(&mut out, value)?;
            }
            None => out.push(0),
        }
        put_string(&mut out, &self.signer_id)?;
        Ok(out)
    }

    pub fn sign(&self, key: &SigningKey) -> Result<[u8; 64], ProvenanceError> {
        Ok(key.sign(&self.canonical_bytes()?).to_bytes())
    }

    pub fn verify(
        &self,
        signature: &[u8; 64],
        trusted_signers: &BTreeMap<String, VerifyingKey>,
    ) -> Result<(), ProvenanceError> {
        let key = trusted_signers.get(&self.signer_id).ok_or(ProvenanceError::UnknownSigner)?;
        key.verify(&self.canonical_bytes()?, &Signature::from_bytes(signature))
            .map_err(|_| ProvenanceError::InvalidSignature)
    }

    pub fn verify_artifact_bytes(&self, bytes: &[u8]) -> Result<(), ProvenanceError> {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if digest != self.artifact_digest {
            return Err(ProvenanceError::ArtifactDigestMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderAttestation {
    pub builder_id: String,
    pub source_revision: String,
    pub artifact_digest: [u8; 32],
    pub toolchain_digest: [u8; 32],
    pub build_recipe_digest: [u8; 32],
    pub environment_digest: [u8; 32],
}

impl BuilderAttestation {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ProvenanceError> {
        validate_text(&self.builder_id)?;
        validate_text(&self.source_revision)?;
        let mut out = Vec::new();
        out.extend_from_slice(ATTESTATION_DOMAIN);
        put_string(&mut out, &self.builder_id)?;
        put_string(&mut out, &self.source_revision)?;
        out.extend_from_slice(&self.artifact_digest);
        out.extend_from_slice(&self.toolchain_digest);
        out.extend_from_slice(&self.build_recipe_digest);
        out.extend_from_slice(&self.environment_digest);
        Ok(out)
    }

    pub fn sign(&self, key: &SigningKey) -> Result<[u8; 64], ProvenanceError> {
        Ok(key.sign(&self.canonical_bytes()?).to_bytes())
    }
}

#[derive(Debug, Clone)]
pub struct SignedBuilderAttestation {
    pub attestation: BuilderAttestation,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceError {
    EmptyField,
    FieldTooLong,
    InvalidOciDigest,
    UnknownSigner,
    InvalidSignature,
    ArtifactDigestMismatch,
    InsufficientIndependentBuilders,
    DuplicateBuilder,
    DuplicateBuilderKey,
    AttestationMismatch,
    InvalidQuorum,
}

fn validate_text(value: &str) -> Result<(), ProvenanceError> {
    if value.trim().is_empty() { return Err(ProvenanceError::EmptyField); }
    if value.len() > 4096 { return Err(ProvenanceError::FieldTooLong); }
    Ok(())
}

fn validate_oci_digest(value: &str) -> Result<(), ProvenanceError> {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return Err(ProvenanceError::InvalidOciDigest);
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err(ProvenanceError::InvalidOciDigest);
    }
    Ok(())
}

fn put_string(out: &mut Vec<u8>, value: &str) -> Result<(), ProvenanceError> {
    validate_text(value)?;
    let length = u32::try_from(value.len()).map_err(|_| ProvenanceError::FieldTooLong)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Requires a quorum of at least two independently identified trusted builders.
/// All attestations must bind the same source revision, artifact, toolchain and
/// build recipe. Environment digests are preserved as distinct evidence.
pub fn verify_reproducible_build(
    manifest: &ArtifactManifest,
    attestations: &[SignedBuilderAttestation],
    trusted_builders: &BTreeMap<String, VerifyingKey>,
    minimum_builders: usize,
) -> Result<BTreeSet<String>, ProvenanceError> {
    if minimum_builders < 2 || attestations.len() < minimum_builders {
        return Err(ProvenanceError::InsufficientIndependentBuilders);
    }
    let mut seen = BTreeSet::new();
    let mut seen_public_keys = BTreeSet::new();
    let mut environments = BTreeSet::new();
    for signed in attestations {
        let attestation = &signed.attestation;
        if !seen.insert(attestation.builder_id.clone()) {
            return Err(ProvenanceError::DuplicateBuilder);
        }
        let key = trusted_builders.get(&attestation.builder_id)
            .ok_or(ProvenanceError::UnknownSigner)?;
        if !seen_public_keys.insert(key.to_bytes()) {
            return Err(ProvenanceError::DuplicateBuilderKey);
        }
        key.verify(
            &attestation.canonical_bytes()?,
            &Signature::from_bytes(&signed.signature),
        ).map_err(|_| ProvenanceError::InvalidSignature)?;

        if attestation.source_revision != manifest.source_revision
            || attestation.artifact_digest != manifest.artifact_digest
            || attestation.toolchain_digest != manifest.toolchain_digest
            || attestation.build_recipe_digest != manifest.build_recipe_digest
        {
            return Err(ProvenanceError::AttestationMismatch);
        }
        environments.insert(attestation.environment_digest);
    }
    if seen.len() < minimum_builders {
        return Err(ProvenanceError::InsufficientIndependentBuilders);
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }

    fn manifest(bytes: &[u8]) -> ArtifactManifest {
        ArtifactManifest {
            subject: "kalki.router".into(),
            version: "2026.12.22".into(),
            kind: ArtifactKind::WasmModule,
            source_revision: "0123456789abcdef".into(),
            artifact_digest: Sha256::digest(bytes).into(),
            toolchain_digest: [2; 32],
            build_recipe_digest: [3; 32],
            oci_digest: Some(format!("sha256:{}", "a".repeat(64))),
            signer_id: "release".into(),
        }
    }

    #[test]
    fn signed_manifest_binds_exact_artifact_and_canonical_oci_digest() {
        let bytes = b"exact wasm bytes";
        let release = key(1);
        let m = manifest(bytes);
        let signature = m.sign(&release).unwrap();
        let trust = BTreeMap::from([("release".into(), release.verifying_key())]);
        assert!(m.verify(&signature, &trust).is_ok());
        assert!(m.verify_artifact_bytes(bytes).is_ok());
        assert_eq!(m.verify_artifact_bytes(b"mutated"), Err(ProvenanceError::ArtifactDigestMismatch));
        assert_eq!(m.verify(&signature, &BTreeMap::new()), Err(ProvenanceError::UnknownSigner));
    }

    #[test]
    fn rejects_noncanonical_oci_digest() {
        let mut m = manifest(b"x");
        m.oci_digest = Some("sha256:ABC".into());
        assert_eq!(m.canonical_bytes(), Err(ProvenanceError::InvalidOciDigest));
    }

    #[test]
    fn reproducibility_requires_two_distinct_trusted_builders() {
        let bytes = b"reproducible artifact";
        let m = manifest(bytes);
        let a = key(10);
        let b = key(11);
        let make = |id: &str, env: u8, signing: &SigningKey| {
            let attestation = BuilderAttestation {
                builder_id: id.into(),
                source_revision: m.source_revision.clone(),
                artifact_digest: m.artifact_digest,
                toolchain_digest: m.toolchain_digest,
                build_recipe_digest: m.build_recipe_digest,
                environment_digest: [env; 32],
            };
            SignedBuilderAttestation {
                signature: attestation.sign(signing).unwrap(),
                attestation,
            }
        };
        let attestations = vec![make("builder-a", 4, &a), make("builder-b", 5, &b)];
        let trust = BTreeMap::from([
            ("builder-a".into(), a.verifying_key()),
            ("builder-b".into(), b.verifying_key()),
        ]);
        let verified = verify_reproducible_build(&m, &attestations, &trust, 2).unwrap();
        assert_eq!(verified.len(), 2);
        assert_eq!(verify_reproducible_build(&m, &attestations[..1], &trust, 2),
            Err(ProvenanceError::InsufficientIndependentBuilders));
    }

    #[test]
    fn rejects_duplicate_builder_and_mismatched_build_inputs() {
        let m = manifest(b"artifact");
        let a = key(20);
        let attestation = BuilderAttestation {
            builder_id: "builder-a".into(),
            source_revision: m.source_revision.clone(),
            artifact_digest: m.artifact_digest,
            toolchain_digest: m.toolchain_digest,
            build_recipe_digest: m.build_recipe_digest,
            environment_digest: [1; 32],
        };
        let signed = SignedBuilderAttestation {
            signature: attestation.sign(&a).unwrap(), attestation: attestation.clone(),
        };
        let trust = BTreeMap::from([("builder-a".into(), a.verifying_key())]);
        assert_eq!(verify_reproducible_build(&m, &[signed.clone(), signed.clone()], &trust, 2),
            Err(ProvenanceError::DuplicateBuilder));
        let b = key(21);
        let mut altered = attestation;
        altered.builder_id = "builder-b".into();
        altered.toolchain_digest = [9; 32];
        let signed_altered = SignedBuilderAttestation {
            signature: altered.sign(&b).unwrap(), attestation: altered,
        };
        let two_builder_trust = BTreeMap::from([
            ("builder-a".into(), a.verifying_key()),
            ("builder-b".into(), b.verifying_key()),
        ]);
        assert_eq!(verify_reproducible_build(&m, &[signed.clone(), signed_altered],
            &two_builder_trust, 2), Err(ProvenanceError::AttestationMismatch));
        let same_key_trust = BTreeMap::from([
            ("builder-a".into(), a.verifying_key()),
            ("builder-b".into(), a.verifying_key()),
        ]);
        let mut b_attestation = signed.attestation.clone();
        b_attestation.builder_id = "builder-b".into();
        let b_signed = SignedBuilderAttestation {
            signature: b_attestation.sign(&a).unwrap(), attestation: b_attestation,
        };
        assert_eq!(verify_reproducible_build(&m, &[signed, b_signed], &same_key_trust, 2),
            Err(ProvenanceError::DuplicateBuilderKey));
    }
}
