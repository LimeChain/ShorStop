//! Pure Keccak-256 ZK roundtrip — no other gadgets in the circuit.
//!
//! Used solely as an apples-to-apples memory/time benchmark against
//! Plonky3's `p3-keccak-air` (one Keccak-f permutation per "n=1"
//! invocation). NOT part of the BIP-39 recovery pipeline; the recovery
//! flow's Keccak is composed inside `eth_address.rs`.
//!
//! Witness:  `message` (≤ MAX_LEN_BYTES, zero-padded)
//! Public:   `len_bytes`, `digest` (32 B as 4 LE u64 wires)

use binius_circuits::keccak::Keccak256;
use binius_core::Word;
use binius_core::constraint_system::ConstraintSystem;
use binius_frontend::CircuitBuilder;
use binius_verifier::config::StdChallenger;
use binius_verifier::transcript::{ProverTranscript, VerifierTranscript};

use crate::common::{
    BiniusError, build_public_section, setup_prover_and_verifier, setup_verifier_only,
};

/// 64-byte message — ≤ rate (136 B), so exactly one Keccak-f permutation.
/// Matches the message size used inside `eth_address` (uncompressed pubkey).
const MAX_LEN_BYTES: usize = 64;
const MESSAGE_WORDS: usize = MAX_LEN_BYTES / 8;
const DIGEST_WORDS: usize = 4;

struct BuiltCircuit {
    circuit: binius_frontend::Circuit,
    gadget: Keccak256,
}

fn build() -> (ConstraintSystem, BuiltCircuit) {
    let b = CircuitBuilder::new();

    let len_bytes = b.add_inout();
    let digest: [binius_frontend::Wire; DIGEST_WORDS] = std::array::from_fn(|_| b.add_inout());
    let message: Vec<binius_frontend::Wire> =
        (0..MESSAGE_WORDS).map(|_| b.add_witness()).collect();

    let gadget = Keccak256::new(&b, len_bytes, digest, message);

    let circuit = b.build();
    let cs = circuit.constraint_system().clone();
    (cs, BuiltCircuit { circuit, gadget })
}

pub fn prove_keccak(message: &[u8]) -> Result<Vec<u8>, BiniusError> {
    if message.len() > MAX_LEN_BYTES {
        return Err(BiniusError::Prove(format!(
            "message {} B exceeds MAX_LEN_BYTES {}",
            message.len(),
            MAX_LEN_BYTES
        )));
    }

    let (cs, built) = build();
    let (_v, prover) = setup_prover_and_verifier(cs)?;

    let digest_bytes: [u8; 32] = {
        use sha3::Digest;
        sha3::Keccak256::digest(message).into()
    };

    let mut filler = built.circuit.new_witness_filler();
    built.gadget.populate_len_bytes(&mut filler, message.len());
    built.gadget.populate_message(&mut filler, message);
    built.gadget.populate_digest(&mut filler, digest_bytes);

    built
        .circuit
        .populate_wire_witness(&mut filler)
        .map_err(|e| BiniusError::Prove(format!("{e:?}")))?;
    let witness = filler.into_value_vec();

    let challenger = StdChallenger::default();
    let mut transcript = ProverTranscript::new(challenger);
    prover
        .prove(witness, rand::rng(), &mut transcript)
        .map_err(|e| BiniusError::Prove(format!("{e:?}")))?;
    Ok(transcript.finalize())
}

pub fn verify_keccak(
    proof_bytes: &[u8],
    len_bytes: u64,
    expected_digest: &[u8; 32],
) -> Result<bool, BiniusError> {
    if len_bytes as usize > MAX_LEN_BYTES {
        return Err(BiniusError::Verify(format!(
            "claimed len {} exceeds MAX_LEN_BYTES {}",
            len_bytes, MAX_LEN_BYTES
        )));
    }

    let (cs, _) = build();

    // Inout order: [len_bytes, digest[0..4]]. Each digest wire is LE u64
    // matching Keccak256::populate_digest.
    let mut inouts = Vec::with_capacity(1 + DIGEST_WORDS);
    inouts.push(len_bytes);
    for chunk in expected_digest.chunks(8) {
        inouts.push(u64::from_le_bytes(chunk.try_into().unwrap()));
    }

    let public = build_public_section(&cs, &inouts);
    let verifier = setup_verifier_only(cs)?;

    let challenger = StdChallenger::default();
    let mut transcript = VerifierTranscript::new(challenger, proof_bytes.to_vec());
    match verifier.verify(&public, &mut transcript) {
        Ok(()) => match transcript.finalize() {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        },
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(msg: &[u8]) -> [u8; 32] {
        use sha3::Digest;
        sha3::Keccak256::digest(msg).into()
    }

    #[test]
    #[ignore]
    fn keccak_zk_roundtrip_64b() {
        let msg = [0xab; 64];
        let proof = prove_keccak(&msg).unwrap();
        let expected = reference(&msg);
        assert!(verify_keccak(&proof, 64, &expected).unwrap());
    }
}
