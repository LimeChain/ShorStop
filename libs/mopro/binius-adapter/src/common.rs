//! Shared infrastructure for Binius circuit adapters.
//!
//! Every adapter module (check_42, sha512, ... pbkdf2, bip32, etc.) shares
//! the same setup: build the circuit, set up SHA-256 + B128 prover/verifier,
//! prove with a transcript, finalize. This module factors out the boilerplate
//! so each layer's file contains only the gadget-specific logic.

use binius_core::Word;
use binius_core::constraint_system::ConstraintSystem;
use binius_hash::{ParallelCompressionAdaptor, StdCompression, StdDigest};
use binius_prover::{OptimalPackedB128, zk_config::ZKProver};
use binius_verifier::zk_config::ZKVerifier;

/// SHA-256 + B128 ZK verifier. Spartan-wrapped Binius64 — produces proofs
/// whose transcript is simulatable from public inputs alone, so the witness
/// (mnemonic / seed / privkey) leaks no information.
pub type StdVerifier = ZKVerifier<StdDigest, StdCompression>;
/// SHA-256 + B128 ZK prover, paired with `StdVerifier`.
pub type StdProver =
    ZKProver<OptimalPackedB128, ParallelCompressionAdaptor<StdCompression>, StdDigest>;

/// Inverse rate of FRI used across all adapters. `log_inv_rate = 1` is the
/// fastest option that still meets reasonable soundness for the PoC; bump
/// for production deployments.
pub const LOG_INV_RATE: usize = 1;

#[derive(Debug, thiserror::Error)]
pub enum BiniusError {
    #[error("setup error: {0}")]
    Setup(String),
    #[error("prove error: {0}")]
    Prove(String),
    #[error("verify error: {0}")]
    Verify(String),
}

#[cfg(test)]
fn setup_stage_start(name: &str) -> std::time::Instant {
    eprintln!("[binius] stage_{name}_start");
    std::time::Instant::now()
}

#[cfg(test)]
fn setup_stage_complete(name: &str, started: std::time::Instant) {
    use std::io::Write;
    println!(
        "stage_{name}_seconds={:.6}",
        started.elapsed().as_secs_f64()
    );
    let _ = std::io::stdout().flush();
}

/// Build a `(verifier, prover)` pair for a given constraint system. Both
/// share the SHA-256 compression. The verifier is consumed by the prover's
/// constructor (the prover's API takes a verifier instance because they
/// share key material) — but we clone the verifier first so the caller can
/// use both.
pub fn setup_prover_and_verifier(
    cs: ConstraintSystem,
) -> Result<(StdVerifier, StdProver), BiniusError> {
    let parallel_compression = ParallelCompressionAdaptor::new(StdCompression::default());
    let compression = parallel_compression.compression().clone();

    #[cfg(test)]
    let stage_started = setup_stage_start("zk_verifier_setup");
    let verifier: StdVerifier = ZKVerifier::setup(cs, LOG_INV_RATE, compression)
        .map_err(|e| BiniusError::Setup(format!("{e:?}")))?;
    #[cfg(test)]
    setup_stage_complete("zk_verifier_setup", stage_started);
    #[cfg(test)]
    let stage_started = setup_stage_start("zk_prover_setup");
    let prover: StdProver = ZKProver::setup(verifier.clone(), parallel_compression)
        .map_err(|e| BiniusError::Setup(format!("{e:?}")))?;
    #[cfg(test)]
    setup_stage_complete("zk_prover_setup", stage_started);
    Ok((verifier, prover))
}

/// Build a verifier-only setup. Mirrors `setup_prover_and_verifier` but
/// skips the prover construction — used on the verify side where the
/// prover is irrelevant.
pub fn setup_verifier_only(cs: ConstraintSystem) -> Result<StdVerifier, BiniusError> {
    let parallel_compression = ParallelCompressionAdaptor::new(StdCompression::default());
    let compression = parallel_compression.compression().clone();
    #[cfg(test)]
    let stage_started = setup_stage_start("zk_verifier_only_setup");
    let verifier = ZKVerifier::setup(cs, LOG_INV_RATE, compression)
        .map_err(|e| BiniusError::Setup(format!("{e:?}")))?;
    #[cfg(test)]
    setup_stage_complete("zk_verifier_only_setup", stage_started);
    Ok(verifier)
}

/// Pack a byte slice into N big-endian u64 words, zero-padding on the right.
/// Big-endian matches the wire convention of Binius's SHA / HMAC gadgets.
pub fn bytes_to_big_endian_words<const N: usize>(bytes: &[u8]) -> [u64; N] {
    assert!(
        bytes.len() <= N * 8,
        "input {} bytes exceeds {} ({} words)",
        bytes.len(),
        N * 8,
        N
    );
    let mut output = [0u64; N];
    for (i, word) in output.iter_mut().enumerate() {
        let start = i * 8;
        if start >= bytes.len() {
            break;
        }
        let mut chunk = [0u8; 8];
        let end = (start + 8).min(bytes.len());
        chunk[..end - start].copy_from_slice(&bytes[start..end]);
        *word = u64::from_be_bytes(chunk);
    }
    output
}

/// Reconstruct the public section of the value vector from the constraint
/// system layout + caller-supplied inout values.
///
/// The public section in Binius is `[constants..., padding, inouts..., padding]`
/// with total length `offset_witness` (a power of two, ≥ MIN_WORDS_PER_SEGMENT).
/// Constants live at indices `[0, n_const)`, inouts live at indices
/// `[offset_inout, offset_inout + n_inout)`. Both prover and verifier
/// reconstruct this identically — no public-input bundling means the
/// verifier doesn't trust the prover for layout.
pub fn build_public_section(cs: &ConstraintSystem, inouts: &[u64]) -> Vec<Word> {
    let layout = &cs.value_vec_layout;
    assert_eq!(
        inouts.len(),
        layout.n_inout,
        "caller provided {} inouts, circuit declares {}",
        inouts.len(),
        layout.n_inout,
    );

    let mut public = vec![Word::ZERO; layout.offset_witness];
    for (i, c) in cs.constants.iter().enumerate() {
        public[i] = *c;
    }
    for (i, v) in inouts.iter().enumerate() {
        public[layout.offset_inout + i] = Word(*v);
    }
    public
}
