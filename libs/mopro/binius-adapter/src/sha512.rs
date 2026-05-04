//! Layer 1 — SHA-512 of a private message, with the digest as a public input.
//!
//! Witness:
//!   - `message` (≤ MAX_LEN_BYTES bytes, zero-padded to MAX_LEN_BYTES in the
//!     witness vector but only the first `len_bytes` are hashed)
//! Public inputs:
//!   - `len_bytes` (the actual byte length of the message)
//!   - `digest` (the expected SHA-512 digest, 8 × u64 in big-endian order)
//!
//! Statement: "I know a `message` of length `len_bytes` ≤ MAX_LEN_BYTES whose
//! SHA-512 hash equals `digest`."
//!
//! The MAX_LEN_BYTES bound is set at circuit-build time. 128 bytes covers
//! later layers' worst case (a 24-word BIP-39 mnemonic NFKD-normalized is
//! ~190 bytes, so we'll bump this to 256 when we get to PBKDF2 — for the
//! Layer 1 smoke test 128 is plenty).

use binius_circuits::sha512::Sha512;
use binius_core::Word;
use binius_core::constraint_system::ConstraintSystem;
use binius_frontend::CircuitBuilder;
use binius_verifier::config::StdChallenger;
use binius_verifier::transcript::{ProverTranscript, VerifierTranscript};

use crate::common::{
    BiniusError, build_public_section, setup_prover_and_verifier, setup_verifier_only,
};

const MAX_LEN_BYTES: usize = 128;
const MESSAGE_WORDS: usize = MAX_LEN_BYTES / 8; // 16

struct BuiltCircuit {
    circuit: binius_frontend::Circuit,
    gadget: Sha512,
}

fn build() -> (ConstraintSystem, BuiltCircuit) {
    let builder = CircuitBuilder::new();

    // Public inputs: len_bytes first, then the 8 digest wires. Order matters
    // because `build_public_section` places inouts in declaration order.
    let len_bytes = builder.add_inout();
    let digest: [binius_frontend::Wire; 8] = std::array::from_fn(|_| builder.add_inout());

    // Private witness: 16 wires of 8 bytes each = 128 bytes max message.
    let message: Vec<binius_frontend::Wire> =
        (0..MESSAGE_WORDS).map(|_| builder.add_witness()).collect();

    let gadget = Sha512::new(&builder, len_bytes, digest, message);

    let circuit = builder.build();
    let cs = circuit.constraint_system().clone();
    (cs, BuiltCircuit { circuit, gadget })
}

/// Prove that `message` hashes to its SHA-512 digest. Returns the serialized
/// proof transcript bytes. The caller must observe `message.len() ≤ MAX_LEN_BYTES`.
pub fn prove_sha512(message: &[u8]) -> Result<Vec<u8>, BiniusError> {
    if message.len() > MAX_LEN_BYTES {
        return Err(BiniusError::Prove(format!(
            "message length {} exceeds MAX_LEN_BYTES {}",
            message.len(),
            MAX_LEN_BYTES
        )));
    }

    let (cs, built) = build();
    let (_verifier, prover) = setup_prover_and_verifier(cs)?;

    // Compute the reference digest out-of-circuit. The circuit will assert
    // that hashing `message` produces this same digest.
    let digest_bytes: [u8; 64] = {
        use sha2::Digest;
        let mut hasher = sha2::Sha512::new();
        hasher.update(message);
        hasher.finalize().into()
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

/// Verify a proof produced by `prove_sha512`. Reconstructs the public
/// section from `len_bytes` and `expected_digest` independently — never
/// trusts any data the prover bundles.
pub fn verify_sha512(
    proof_bytes: &[u8],
    len_bytes: u64,
    expected_digest: &[u8; 64],
) -> Result<bool, BiniusError> {
    if len_bytes as usize > MAX_LEN_BYTES {
        return Err(BiniusError::Verify(format!(
            "claimed len {} exceeds MAX_LEN_BYTES {}",
            len_bytes, MAX_LEN_BYTES
        )));
    }

    let (cs, _built) = build();

    // Inout order matches build(): [len_bytes, digest[0], ..., digest[7]].
    // Each digest word is the big-endian u64 of 8 consecutive digest bytes,
    // matching `Sha512::populate_digest`'s convention.
    let mut inouts = Vec::with_capacity(9);
    inouts.push(len_bytes);
    for chunk in expected_digest.chunks(8) {
        inouts.push(u64::from_be_bytes(chunk.try_into().unwrap()));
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
    use sha2::Digest;

    fn reference_digest(msg: &[u8]) -> [u8; 64] {
        let mut h = sha2::Sha512::new();
        h.update(msg);
        h.finalize().into()
    }

    #[test]
    fn sha512_roundtrip_short() {
        let msg = b"abc";
        let proof = prove_sha512(msg).unwrap();
        let expected = reference_digest(msg);
        assert!(verify_sha512(&proof, 3, &expected).unwrap());
    }

    #[test]
    fn sha512_rejects_wrong_digest() {
        let msg = b"abc";
        let proof = prove_sha512(msg).unwrap();
        let mut wrong = reference_digest(msg);
        wrong[0] ^= 1;
        assert!(!verify_sha512(&proof, 3, &wrong).unwrap());
    }

    #[test]
    fn sha512_rejects_wrong_len() {
        let msg = b"abc";
        let proof = prove_sha512(msg).unwrap();
        let expected = reference_digest(msg);
        assert!(!verify_sha512(&proof, 4, &expected).unwrap());
    }

    #[test]
    fn sha512_roundtrip_empty() {
        let msg: &[u8] = b"";
        let proof = prove_sha512(msg).unwrap();
        let expected = reference_digest(msg);
        assert!(verify_sha512(&proof, 0, &expected).unwrap());
    }

    #[test]
    fn sha512_roundtrip_max_len() {
        let msg = vec![0xab; MAX_LEN_BYTES];
        let proof = prove_sha512(&msg).unwrap();
        let expected = reference_digest(&msg);
        assert!(verify_sha512(&proof, MAX_LEN_BYTES as u64, &expected).unwrap());
    }

    #[test]
    fn sha512_rejects_oversized_message() {
        let msg = vec![0u8; MAX_LEN_BYTES + 1];
        assert!(matches!(prove_sha512(&msg), Err(BiniusError::Prove(_))));
    }

    #[test]
    fn public_section_matches_witness_public() {
        let msg = b"abc";
        let (cs, built) = build();
        let digest = reference_digest(msg);

        let mut filler = built.circuit.new_witness_filler();
        built.gadget.populate_len_bytes(&mut filler, msg.len());
        built.gadget.populate_message(&mut filler, msg);
        built.gadget.populate_digest(&mut filler, digest);
        built.circuit.populate_wire_witness(&mut filler).unwrap();
        let witness = filler.into_value_vec();
        let from_witness: Vec<Word> = witness.public().to_vec();

        let mut inouts = vec![msg.len() as u64];
        for chunk in digest.chunks(8) {
            inouts.push(u64::from_be_bytes(chunk.try_into().unwrap()));
        }
        let reconstructed = build_public_section(&cs, &inouts);

        assert_eq!(from_witness, reconstructed);
    }
}
