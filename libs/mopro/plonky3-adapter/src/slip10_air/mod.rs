//! Ed25519 seed-expansion bridge for the corrected private chain.
//!
//! Private mode receives the final SLIP-0010 child seed and a SHA-512
//! compression, then sends 32 indexed clamped expanded-digest scalar bytes.
//! The explicit legacy public component mode retains raw-child clamping.

pub mod air;
pub mod columns;
pub mod generation;

#[cfg(test)]
mod tests;
