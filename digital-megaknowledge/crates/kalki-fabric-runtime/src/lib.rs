//! KALKI 01101983 distributed execution support.
//! Transport authentication, fault simulation and logical inference are isolated.
//! This crate does not implement BFT consensus, UCAN authorization or key management.
pub mod identity;
pub mod simulation;
pub mod transport;
pub mod rules;
pub mod wal;
pub mod snapshot;
pub mod governance;
pub mod anti_entropy;
pub mod checkpoint;
pub const PROTOCOL_ID: u64 = 1_101_983;
