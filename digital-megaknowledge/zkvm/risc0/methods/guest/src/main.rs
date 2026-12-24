#![no_main]

use kalki_zkvm_core::{BatchInput, BatchOutput, EPOCH_DST, MAX_FRAMES, TRANSITION_VERSION};
use risc0_zkvm::guest::env;
use sha3::{Digest, Sha3_256};

fn main() {
    let input: BatchInput = env::read();
    assert_eq!(input.epoch_dst, EPOCH_DST, "wrong protocol epoch domain");
    assert_eq!(input.transition_version, TRANSITION_VERSION, "unsupported transition version");
    assert!(!input.frames.is_empty() && input.frames.len() <= MAX_FRAMES, "invalid frame count");

    let mut input_hasher = Sha3_256::new();
    input_hasher.update(b"KALKI-ZKVM-INPUT-BATCH-V1\0");
    input_hasher.update(input.epoch_dst.to_be_bytes());
    assert_ne!(input.chain_id, [0; 32], "zero chain ID");
    assert_ne!(input.validator_set_hash, [0; 32], "zero validator-set hash");
    assert!(input.block_height > 0 && input.proposal_nonce > 0, "invalid proposal height/nonce");
    input_hasher.update(input.transition_version.to_be_bytes());
    input_hasher.update(input.chain_id);
    input_hasher.update(input.validator_set_hash);
    input_hasher.update(input.block_height.to_be_bytes());
    input_hasher.update(input.proposal_nonce.to_be_bytes());
    input_hasher.update(input.previous_state_root);

    let mut state_hasher = Sha3_256::new();
    state_hasher.update(b"KALKI-ZKVM-STATE-ROOT-V1\0");
    state_hasher.update(input.previous_state_root);
    state_hasher.update(input.epoch_dst.to_be_bytes());
    state_hasher.update(input.transition_version.to_be_bytes());
    state_hasher.update(input.chain_id);
    state_hasher.update(input.validator_set_hash);
    state_hasher.update(input.block_height.to_be_bytes());
    state_hasher.update(input.proposal_nonce.to_be_bytes());

    // Replay protection is per source, not a single global sequence counter.
    // Frames must be sorted by (source_id, sequence) to make batch order unique.
    let mut accumulator = 0_i128;
    let mut previous_order: Option<(u64, u64)> = None;

    for frame in &input.frames {
        assert_eq!(frame.epoch_dst, EPOCH_DST, "frame epoch mismatch");
        let order = (frame.source_id, frame.sequence);
        if let Some(previous) = previous_order {
            assert!(order > previous, "frames are not strictly canonically ordered");
        }
        previous_order = Some(order);
        accumulator = accumulator.checked_add(frame.metric_fixed_point as i128)
            .expect("fixed-point accumulator overflow");

        let encoded_source = frame.source_id.to_be_bytes();
        let encoded_sequence = frame.sequence.to_be_bytes();
        let encoded_metric = frame.metric_fixed_point.to_be_bytes();
        input_hasher.update(encoded_source);
        input_hasher.update(encoded_sequence);
        input_hasher.update(encoded_metric);
        state_hasher.update(encoded_source);
        state_hasher.update(encoded_sequence);
        state_hasher.update(encoded_metric);
    }

    let input_digest: [u8; 32] = input_hasher.finalize().into();
    state_hasher.update(accumulator.to_be_bytes());
    state_hasher.update((input.frames.len() as u64).to_be_bytes());
    let new_state_root: [u8; 32] = state_hasher.finalize().into();

    let output = BatchOutput {
        epoch_dst: input.epoch_dst,
        transition_version: input.transition_version,
        chain_id: input.chain_id,
        validator_set_hash: input.validator_set_hash,
        block_height: input.block_height,
        proposal_nonce: input.proposal_nonce,
        previous_state_root: input.previous_state_root,
        input_digest,
        new_state_root,
        metric_accumulator: accumulator,
        frame_count: input.frames.len() as u32,
    };
    env::commit(&output);
}
