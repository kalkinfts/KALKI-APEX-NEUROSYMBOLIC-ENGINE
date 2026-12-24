use serde::{Deserialize, Serialize};

pub const EPOCH_DST: u64 = 0x0110_1983;
pub const TRANSITION_VERSION: u32 = 1;
pub const MAX_FRAMES: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservationFrame {
    pub epoch_dst: u64,
    pub source_id: u64,
    pub sequence: u64,
    /// Signed Q32.32 fixed-point sample. No floating-point operations are used.
    pub metric_fixed_point: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchInput {
    pub epoch_dst: u64,
    pub transition_version: u32,
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub block_height: u64,
    pub proposal_nonce: u64,
    pub previous_state_root: [u8; 32],
    pub frames: Vec<ObservationFrame>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchOutput {
    pub epoch_dst: u64,
    pub transition_version: u32,
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub block_height: u64,
    pub proposal_nonce: u64,
    pub previous_state_root: [u8; 32],
    pub input_digest: [u8; 32],
    pub new_state_root: [u8; 32],
    pub metric_accumulator: i128,
    pub frame_count: u32,
}
