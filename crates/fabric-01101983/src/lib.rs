//! Runtime boundary for the 01101983 distributed execution fabric.
pub mod attestation;
pub mod dsse;
pub mod dust_recovery;
pub mod governance;
pub mod ingress;
pub mod mesh;
pub mod network_sim;
pub mod oidc;
pub mod signer;
pub mod snapshot;
pub mod sync;
pub mod transport;
pub mod wal;
pub mod wasm_executor;

pub const PROTOCOL_DOMAIN: &str = "01101983";
pub const MAX_FRAME_BYTES: usize = 1_048_576;
pub const PARTITION_COUNT: usize = 16;
