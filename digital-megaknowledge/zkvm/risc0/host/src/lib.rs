use anyhow::{ensure, Context, Result};
use kalki_risc0_methods::{KALKI_ZKVM_GUEST_ELF, KALKI_ZKVM_GUEST_ID};
use kalki_zkvm_core::{BatchInput, BatchOutput, EPOCH_DST, MAX_FRAMES, TRANSITION_VERSION};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts, Receipt, VerifierContext};
use sha3::{Digest, Sha3_256};

pub struct ProvedBatch {
    pub output: BatchOutput,
    /// SHA3-256 of the exact public journal bytes; bind this into the proposal.
    pub public_inputs_hash: [u8; 32],
    pub receipt: Receipt,
}

/// Generate a Groth16-compressed receipt and verify it locally before returning.
/// Real proving requires the RISC Zero toolchain and Groth16 prover assets.
pub fn prove_batch(input: &BatchInput) -> Result<ProvedBatch> {
    ensure!(input.epoch_dst == EPOCH_DST, "wrong epoch domain");
    ensure!(input.transition_version == TRANSITION_VERSION, "unsupported transition version");
    ensure!(input.chain_id != [0; 32] && input.validator_set_hash != [0; 32], "missing chain or validator-set domain");
    ensure!(input.block_height > 0 && input.proposal_nonce > 0, "invalid block height or proposal nonce");
    ensure!(!input.frames.is_empty() && input.frames.len() <= MAX_FRAMES, "invalid frame count");
    ensure!(input.frames.windows(2).all(|w| {
        (w[0].source_id, w[0].sequence) < (w[1].source_id, w[1].sequence)
    }), "input frames must be strictly sorted by source and sequence");

    let env = ExecutorEnv::builder().write(input).context("serialize zkVM input")?.build()
        .context("build zkVM execution environment")?;
    let prover = default_prover();
    let prove_info = prover.prove_with_ctx(
        env,
        &VerifierContext::default(),
        KALKI_ZKVM_GUEST_ELF,
        &ProverOpts::groth16(),
    ).context("execute guest and produce Groth16 receipt")?;

    let receipt = prove_info.receipt;
    receipt.verify(KALKI_ZKVM_GUEST_ID).context("verify Groth16 receipt against pinned guest ID")?;
    let output: BatchOutput = receipt.journal.decode().context("decode public journal")?;
    ensure!(output.epoch_dst == input.epoch_dst, "journal epoch mismatch");
    ensure!(output.transition_version == input.transition_version, "journal transition version mismatch");
    ensure!(output.chain_id == input.chain_id, "journal chain ID mismatch");
    ensure!(output.validator_set_hash == input.validator_set_hash, "journal validator-set hash mismatch");
    ensure!(output.block_height == input.block_height, "journal block height mismatch");
    ensure!(output.proposal_nonce == input.proposal_nonce, "journal proposal nonce mismatch");
    ensure!(output.previous_state_root == input.previous_state_root, "journal predecessor root mismatch");
    ensure!(output.frame_count as usize == input.frames.len(), "journal frame count mismatch");
    let mut journal_hasher = Sha3_256::new();
    journal_hasher.update(b\"KALKI-ZKVM-PUBLIC-JOURNAL-V1\\0\");
    journal_hasher.update(&receipt.journal.bytes);
    let public_inputs_hash: [u8; 32] = journal_hasher.finalize().into();
    Ok(ProvedBatch { output, public_inputs_hash, receipt })
}
