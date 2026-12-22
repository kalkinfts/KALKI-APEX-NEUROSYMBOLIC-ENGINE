# Q16.48 attention-score reference gate

The `apex-lattice` crate now contains a scalar Q16.48 dot-product and scaled attention-score reference in `src/attention.rs`.

Contract:
- products are accumulated in checked signed i128 Q32.96 space;
- one arithmetic right shift by 48 converts the completed dot product to Q16.48;
- optional scaling performs one further checked Q16.48 multiply;
- negative shifts use floor semantics;
- shape mismatch and accumulator/result overflow return errors.

This is an attention-score primitive only. It does not implement softmax, causal/padding masks, rotary embeddings, KV cache, tensor-core acceleration, fused attention, CUDA execution, or distributed attention. Any future CUDA kernel must match this reference bit-for-bit over its supported input domain.
