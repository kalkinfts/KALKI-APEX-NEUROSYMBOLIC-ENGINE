# Aether-Forge foundation

Aether-Forge is an experimental deterministic branch-analysis foundation. It
does not replace Git, GitHub merge queues, or CI. It adds immutable AST-edit
operation sets, isolated WebAssembly guest execution, and an authenticated
WebRTC signaling relay.

## Operation-set CRDT

Each edit has an actor, counter, causal parent IDs, AST path, and JSON value or
deletion marker. Its ID is SHA-256 over canonical JSON. Joining operation sets
is set union. Peers must validate identical operation content and causal
dependencies. Concurrent maximal operations on the same path are reported as
conflicts. A resolution is a new operation with all conflicting IDs in its
causal parent set. This does not parse arbitrary language ASTs or prove
semantic equivalence of a chosen resolution.

## Wasmtime boundary

The native runtime pins Wasmtime 51.0.2 and executes a module exporting memory and converge: () -> i32.
It provides no WASI or host imports, meters guest fuel, limits linear memory to one memory per store, caps tables and instances,
canonicalizes NaNs, explicitly disables Wasm threads and both SIMD proposals in the engine configuration, and hashes exported linear memory
with BLAKE3. The hash excludes globals, tables, and host state. Determinism is
scoped to the pinned Wasmtime version, configuration, target, and guest module;
this is not a cross-version or cross-architecture proof. Module compilation
time is not hard real-time bounded.

## Signaling boundary

The WebSocket relay accepts bounded room names and JSON message types offer,
answer, ice, and leave. It uses a shared bearer token, bounded room count,
bounded message size, and bounded broadcast queues. Native clients send the
token in the Authorization header. Browser clients offer both aether-forge.v1
and aether-forge.bearer.<base64url-token> as WebSocket subprotocols; the server
selects only aether-forge.v1, so the credential is not echoed in the response.
Use TLS (wss://); never put the token in the URL. The token is shared by the
service and is not a per-peer identity. The relay broadcasts to all peers in a
room, including the sender. It does not create WebRTC connections, provide
TURN/STUN, persist messages, authenticate individual peers, or offer high
availability. Add identity, room authorization, rate limiting, monitoring, and
abuse controls before public exposure.

Browser client example:

    const socket = new WebSocket("wss://host.example/signal/team-room", [
      "aether-forge.v1",
      "aether-forge.bearer." + token
    ]);

Run with AETHER_SIGNALING_TOKEN set to an unpadded base64url encoding of at
least 32 random bytes (at least 43 characters):
cargo run -p aether-signaling

## Native library

Build with cargo build --manifest-path crates/aether-core/Cargo.toml --release.
Convert WAT guests with WABT (wat2wasm) before passing a binary module to the C
example. The shared library is target/release/libaether_core.so on Linux,
libaether_core.dylib on macOS, or aether_core.dll on Windows. Include
crates/aether-core/include/aether.h. The library embeds Wasmtime and has a
substantial native build footprint.

## Not implemented or claimed

No GitHub merge-queue integration, dependency build cache, automatic CI skip,
general AST parser/rewriter, semantic merge proof, WebRTC DataChannel transport,
STUN/TURN, durable signaling store, peer identity, multi-region failover,
sub-50ms integration guarantee, measured CI reduction, or distributed
convergence benchmark.
