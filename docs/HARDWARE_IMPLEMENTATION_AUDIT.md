# Hardware and execution-path implementation audit

The proposed CXL/MPK/DCAP/RDMA snippets are architectural sketches, not drop-in
production code. Do not enable a hardware backend until each item below is
implemented and tested on its target platform.

## AST policy and merge

- A Tree-sitter syntax tree is a concrete syntax representation, not proof of
  semantic equivalence. The sample merges only top-level named items and can
  lose attributes, visibility, module declarations, imports, comments, and
  unnamed items. It also treats deletion ambiguously and can silently omit a
  key in conflicting delete/modify cases.
- Parse and validate the base, left and right trees; surface parser errors
  instead of unwrap/panic. Use language-specific grammars and an explicit
  allowlist of node kinds and calls. Macro text-prefix exceptions are not a
  security policy.
- Reject unsafe constructs at the language/IR boundary, then enforce runtime
  capabilities in Wasmtime. AST filtering alone cannot prove deterministic
  behavior or prevent native side effects.

## Intel DCAP

- Bind against the exact Intel QVL header and ABI for the selected release;
  verify enum discriminants, struct layout, calling convention and quote-size
  bounds. Do not guess status values or pass arbitrary opaque pointers.
- A successful QVL return code is not the complete trust decision. Enforce
  quote verification result, collateral freshness, TCB status, accepted
  advisories, QE identity, expected measurement, debug policy, signer/product
  identity, quote type (TDX versus SGX), and an explicit expiry/revocation
  policy.
- Quote verification does not itself authorize an RDMA QP. Bind the attested
  identity to a mutually authenticated session and short-lived, scoped QP
  credentials; re-check revocation and policy on reconnect.

## CXL Device-DAX and MPK

- Device-DAX mapping size, alignment, NUMA placement, region configuration and
  persistence behavior are device/kernel-specific. A 2 MiB allocator alignment
  does not create or guarantee HugeTLB pages.
- pkey_mprotect applies to virtual mappings and CPU access checks for the
  current thread's PKRU state. It is not a DMA firewall, a remote-host access
  control, or protection from privileged kernel code. RDMA devices may access
  registered memory without consulting the CPU's PKRU register.
- pkey_set changes thread-local permissions. Every write path, exception path,
  callback and thread must restore permissions safely; avoid a shared mutable
  pkey policy that assumes all threads have the same PKRU state.
- _mm_clwb is an instruction with CPU/compiler/platform prerequisites. Include
  the proper intrinsics header, feature-gate it at runtime, and define the
  actual persistence domain. Cache-line writeback plus sfence is not a generic
  CXL durability guarantee.

## RDMA transport

- ibv_reg_mr may reject Device-DAX memory unless the NIC, driver and kernel
  support that memory type and DMA path. Registration success alone does not
  prove peer-to-peer PCIe routing or bypass of host DRAM.
- A connected QP requires the full RESET -> INIT -> RTR -> RTS state machine,
  exchange and validation of QP number/PSN/LID-or-GID/MTU, and port/GID selection.
- Validate local offsets, length, integer narrowing, remote address overflow,
  remote permissions, rkey lifetime and memory-region bounds before posting.
- RDMA_WRITE_WITH_IMM requires a remote receive WR to consume the immediate
  notification. Poll and validate send/receive completions, error status and
  remote generation/hash before treating data as committed.
- RDMA and CPU caches are not universally coherent for every platform/path.
  Specify flush/invalidate/fence requirements for the exact HCA, CPU, CXL
  topology and memory type; do not claim kernel bypass means cache bypass.

## QEMU and Soft-RoCE

- The supplied launcher references an LSA backing file that must be created
  with the exact requested size before QEMU starts. Confirm QEMU's CXL
  command-line syntax against the installed version and check the guest's
  CXL region/decoder/namespace state before expecting /dev/dax0.0.
- Soft-RoCE validates verbs software paths; it does not emulate a physical
  ConnectX NIC, CXL peer-to-peer DMA, Intel DCAP hardware quote, or CXL
  coherency. Label results as software integration tests only.

## Capability gates

Use explicit runtime capabilities such as cxl_dax, mpk, dcap_sgx, dcap_tdx,
ibverbs, peer_memory, and soft_roce. A backend must report unavailable rather
than silently substituting a weaker mechanism. The default portable build must
not require Intel DCAP, libibverbs, CXL hardware or privileged kernel modules.
