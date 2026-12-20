//! `faultline` — deterministic Raft consensus simulator, crash-consistent WAL
//! engine, exact Wing-Gong linearizability checker, and interactive trace explorer.
//!
//! Pure standard-library Rust with zero external dependencies.

pub mod linearizability;
pub mod prng;
pub mod raft;
pub mod report;
pub mod sim;
pub mod wal;
