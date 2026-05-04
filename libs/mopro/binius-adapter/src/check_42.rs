//! Layer 0 — trivial smoke-test circuit. Asserts that a public input and
//! a private witness both equal the constant 42. Useful as the simplest
//! prove → verify roundtrip through the FFI; not part of the BIP-39 path.

use binius_core::Word;
use binius_core::constraint_system::ConstraintSystem;
use binius_frontend::CircuitBuilder;
use binius_verifier::config::StdChallenger;
use binius_verifier::transcript::{ProverTranscript, VerifierTranscript};

use crate::common::{
    BiniusError, build_public_section, setup_prover_and_verifier, setup_verifier_only,
};

const SECRET: u64 = 42;

struct BuiltCircuit {
    circuit: binius_frontend::Circuit,
    input: binius_frontend::Wire,
    witness_wire: binius_frontend::Wire,
}

fn build() -> (ConstraintSystem, BuiltCircuit) {
    let builder = CircuitBuilder::new();

    let input = builder.add_inout();
    let witness_wire = builder.add_witness();
    let secret = builder.add_constant(Word(SECRET));

    builder.assert_eq("input_eq_secret", input, secret);
    builder.assert_eq("witness_eq_secret", witness_wire, secret);

    let circuit = builder.build();
    let cs = circuit.constraint_system().clone();
    (
        cs,
        BuiltCircuit {
            circuit,
            input,
            witness_wire,
        },
    )
}

/// Prove "I know a u64 equal to 42, and the public input is also 42".
pub fn prove_check_42(claimed_input: u64) -> Result<Vec<u8>, BiniusError> {
    let (cs, built) = build();
    let (_verifier, prover) = setup_prover_and_verifier(cs)?;

    let mut filler = built.circuit.new_witness_filler();
    filler[built.input] = Word(claimed_input);
    filler[built.witness_wire] = Word(SECRET);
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

pub fn verify_check_42(proof_bytes: &[u8], claimed_input: u64) -> Result<bool, BiniusError> {
    let (cs, _built) = build();
    let public = build_public_section(&cs, &[claimed_input]);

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

    #[test]
    fn check_42_roundtrip() {
        let proof = prove_check_42(42).unwrap();
        assert!(verify_check_42(&proof, 42).unwrap());
        assert!(!verify_check_42(&proof, 43).unwrap());
    }

    #[test]
    fn rejects_wrong_claim() {
        let result = prove_check_42(43);
        assert!(result.is_err());
    }

    #[test]
    fn public_section_matches_witness_public() {
        let (cs, built) = build();
        let mut filler = built.circuit.new_witness_filler();
        filler[built.input] = Word(42);
        filler[built.witness_wire] = Word(42);
        built.circuit.populate_wire_witness(&mut filler).unwrap();
        let witness = filler.into_value_vec();
        let from_witness: Vec<Word> = witness.public().to_vec();

        let reconstructed = build_public_section(&cs, &[42]);
        assert_eq!(from_witness, reconstructed);
    }
}
