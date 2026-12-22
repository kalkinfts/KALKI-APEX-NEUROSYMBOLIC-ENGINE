# Signed artifact provenance and reproducible builds

`kalki-provenance` provides the PCAS provenance layer for Wasm modules, model
weights, tools, container images and build recipes.

- A signed manifest binds subject/version/kind, source revision, SHA-256 artifact
  digest, toolchain digest, build-recipe digest and optional canonical OCI
  `sha256:<digest>`.
- Manifest signatures are Ed25519 and verified against an explicit trusted
  signer registry.
- Build attestations bind a builder identity to the exact source, artifact,
  toolchain and build recipe. Reproducibility requires at least two distinct
  trusted builders to sign matching artifact and build-input digests.
- Builder environment digests are retained independently as evidence; they
  need not be identical, allowing independent build environments to be
  compared while the output digest remains exact.

This crate verifies supplied build attestations. It does not itself execute
Nix, BuildKit, OCI builds, fetch model weights, or operate a remote builder.
Those are adapters that must emit the signed attestations consumed here.
