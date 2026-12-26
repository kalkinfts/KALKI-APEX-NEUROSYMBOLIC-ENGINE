//! Runtime boundary for the 01101983 distributed execution fabric.
//! The existing utopia-01101983 crate remains the bounded Datalog evaluator.
pub mod attestation;
pub mod governance;
pub mod ingress;
pub mod oidc;
pub mod signer;
pub mod sync;
pub mod transport;
pub mod wal;

pub const PROTOCOL_DOMAIN: &str = "01101983";
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
pub const PARTITION_COUNT: usize = 16;
