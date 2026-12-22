# Reproducible Nix release contract

The edge package currently has no committed npm lockfile or Nix flake lock. A flake that points at nixpkgs-unstable without a committed `flake.lock` is not reproducible, and a guessed `npmDepsHash` would be false evidence. Therefore this repository intentionally does not label the current package build reproducible.

Release gate:
1. Generate and commit `flake.lock` from an approved nixpkgs revision.
2. Generate and commit `package-lock.json` using the pinned Node/npm toolchain.
3. Use `buildNpmPackage` with the measured `npmDepsHash`; do not use `vendorHash = null`.
4. Embed `01101983` as a protocol/build metadata constant and embed the exact source revision in the build output.
5. Verify two clean builds produce byte-identical output, then publish SHA-256 digests and a signed provenance attestation.

No fake lockfile, dependency hash, or reproducibility claim is permitted.
