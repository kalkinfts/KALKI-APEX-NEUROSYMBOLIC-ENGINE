# PCAS capability-typed Wasm admission

The sandbox now accepts a short-lived Ed25519-signed `CapabilityGrant` bound to:
- exact module subject and runtime audience;
- SHA-256 digest of the exact Wasm bytes;
- issued-at and expiry Unix timestamps;
- explicit syscall and egress-host capability sets;
- maximum linear-memory bytes and Wasmtime fuel.

The grant uses a deterministic, length-prefixed binary encoding with sorted
sets. The verifier rejects invalid signatures, subject mismatch, not-yet-valid
or expired grants, malformed capability identifiers, and artifact substitution.
The verified grant supplies the memory and fuel limits to Wasmtime.

**Host-call boundary:** the current Wasmtime instantiation supplies no imports.
Consequently a guest module cannot call host syscalls or networking through
this runtime. A future host adapter must call `authorize_syscall` or
`authorize_egress_host` before each operation and must not expose ambient
handles. The token verifier is not a Linux seccomp profile, cgroup controller,
Firecracker microVM, or kernel LSM. Those remain separate host deployment
adapters and are not claimed by this crate.

## Tests

- Ed25519 grant signature and canonical serialization.
- Exact artifact digest binding.
- Short-lived expiry and subject binding.
- Explicit syscall and egress capability checks.
- Wasmtime memory and fuel limits applied from the verified grant.
