# APEX Q16.16 WebGPU kernel — v0.1

## Implemented
- Dependency-free Rust reference arithmetic in `crates/apex-q16`.
- Signed Q16.16 multiply uses an exact signed i64 product, arithmetic right shift (floor toward negative infinity), then i32 two's-complement wrapping.
- Matrix multiplication has an explicitly specified sequential accumulation order.
- WGSL kernel uses four 16-bit limbs to construct a 64-bit product from 32-bit operations, including safe magnitude handling for `i32::MIN`.
- WGSL and Rust share the same arithmetic contract and row-major matrix layout.

## Important corrections to the proposed design
1. A sequential accumulation loop is deterministic; it is not a binary-tree reduction. This implementation specifies sequential order. A tree reduction would be a different versioned contract.
2. Signed Q16.16 multiplication must specify negative rounding. This contract uses arithmetic-floor rescaling, not sign-times-unsigned-truncation.
3. The original WGSL `abs(i32::MIN)` path is not safe. This kernel computes unsigned magnitude using two's-complement bit operations.
4. Fixed-point arithmetic guarantees reproducibility only for this defined integer kernel and exact inputs. It does not by itself prove the model graph, weights, dispatch, or host-side preprocessing correct.

## Not claimed
- No WebGPU browser/device execution has been run by this repository change.
- No cross-vendor GPU conformance result is claimed yet.
- No Poseidon2 permutation, SNARK/zkVM proof, or FRI/KZG commitment is implemented here.
- No libp2p transport or BFT finality is implemented here.

## Next verification gates
1. Compile/validate WGSL with a pinned Naga or Tint version in CI.
2. Run the shader on at least two independent WebGPU implementations and compare output bytes against the Rust reference.
3. Add deterministic activation functions only after defining integer approximation tables and error bounds.
4. Integrate a real, parameter-audited Poseidon2 implementation and an actual proof backend.
5. Add authenticated membership, epoch-bound voting and a formally specified BFT protocol before describing gossip as consensus.
