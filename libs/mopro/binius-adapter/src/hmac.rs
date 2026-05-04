//! Layer 2 — HMAC-SHA512 of a private (key, message) pair, with the MAC as
//! a public input. Statement: "I know `key` and a 32-byte `message` such
//! that HMAC-SHA512(key, message) == mac".

use binius_circuits::hmac::hmac_sha512_fixed;
use binius_core::Word;
use binius_core::constraint_system::ConstraintSystem;
use binius_frontend::{CircuitBuilder, Wire};
use binius_verifier::config::StdChallenger;
use binius_verifier::transcript::{ProverTranscript, VerifierTranscript};

use crate::common::{
    BiniusError, build_public_section, bytes_to_big_endian_words, setup_prover_and_verifier,
    setup_verifier_only,
};

const BYTES_PER_WIRE: usize = 8;

const KEY_MAX_BYTES: usize = 128; // HMAC-SHA512 block size
const MESSAGE_BYTES: usize = 32;
const MAC_BYTES: usize = 64; // SHA-512 output

const KEY_WIRE_COUNT: usize = KEY_MAX_BYTES / BYTES_PER_WIRE; // 16
const MESSAGE_WIRE_COUNT: usize = MESSAGE_BYTES / BYTES_PER_WIRE; // 4
const MAC_WIRE_COUNT: usize = MAC_BYTES / BYTES_PER_WIRE; // 8

struct BuiltCircuit {
    circuit: binius_frontend::Circuit,
    key_wires: [Wire; KEY_WIRE_COUNT],
    message_wires: [Wire; MESSAGE_WIRE_COUNT],
    mac_wires: [Wire; MAC_WIRE_COUNT],
}

fn build() -> (ConstraintSystem, BuiltCircuit) {
    let mut builder = CircuitBuilder::new();

    let mac_wires: [Wire; MAC_WIRE_COUNT] = std::array::from_fn(|_| builder.add_inout());
    let key_wires: [Wire; KEY_WIRE_COUNT] = std::array::from_fn(|_| builder.add_witness());
    let message_wires: [Wire; MESSAGE_WIRE_COUNT] =
        std::array::from_fn(|_| builder.add_witness());

    let computed_mac =
        hmac_sha512_fixed(&mut builder, &key_wires, &message_wires, MESSAGE_BYTES);
    for index in 0..MAC_WIRE_COUNT {
        builder.assert_eq("hmac_mac_eq", computed_mac[index], mac_wires[index]);
    }

    let circuit = builder.build();
    let constraint_system = circuit.constraint_system().clone();
    (
        constraint_system,
        BuiltCircuit {
            circuit,
            key_wires,
            message_wires,
            mac_wires,
        },
    )
}

fn reference_mac(key: &[u8], message: &[u8]) -> [u8; MAC_BYTES] {
    use hmac::{Hmac, Mac};
    let mut hmac =
        Hmac::<sha2::Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    hmac.update(message);
    hmac.finalize().into_bytes().into()
}

/// Errors if `key.len() > 128` or `message.len() != 32`.
pub fn prove_hmac_sha512(key: &[u8], message: &[u8]) -> Result<Vec<u8>, BiniusError> {
    if key.len() > KEY_MAX_BYTES {
        return Err(BiniusError::Prove(format!(
            "key length {} exceeds KEY_MAX_BYTES {}",
            key.len(),
            KEY_MAX_BYTES
        )));
    }
    if message.len() != MESSAGE_BYTES {
        return Err(BiniusError::Prove(format!(
            "message length {} must equal MESSAGE_BYTES {}",
            message.len(),
            MESSAGE_BYTES
        )));
    }

    let (constraint_system, built) = build();
    let (_verifier, prover) = setup_prover_and_verifier(constraint_system)?;

    let key_words = bytes_to_big_endian_words::<KEY_WIRE_COUNT>(key);
    let message_words = bytes_to_big_endian_words::<MESSAGE_WIRE_COUNT>(message);
    let mac_words =
        bytes_to_big_endian_words::<MAC_WIRE_COUNT>(&reference_mac(key, message));

    let mut filler = built.circuit.new_witness_filler();
    for (wire, word) in built.key_wires.iter().zip(key_words) {
        filler[*wire] = Word(word);
    }
    for (wire, word) in built.message_wires.iter().zip(message_words) {
        filler[*wire] = Word(word);
    }
    for (wire, word) in built.mac_wires.iter().zip(mac_words) {
        filler[*wire] = Word(word);
    }

    built
        .circuit
        .populate_wire_witness(&mut filler)
        .map_err(|error| BiniusError::Prove(format!("{error:?}")))?;
    let witness = filler.into_value_vec();

    let challenger = StdChallenger::default();
    let mut transcript = ProverTranscript::new(challenger);
    prover
        .prove(witness, rand::rng(), &mut transcript)
        .map_err(|error| BiniusError::Prove(format!("{error:?}")))?;
    Ok(transcript.finalize())
}

pub fn verify_hmac_sha512(
    proof_bytes: &[u8],
    expected_mac: &[u8; MAC_BYTES],
) -> Result<bool, BiniusError> {
    let (constraint_system, _built) = build();
    let mac_inouts = bytes_to_big_endian_words::<MAC_WIRE_COUNT>(expected_mac).to_vec();
    let public_section = build_public_section(&constraint_system, &mac_inouts);

    let verifier = setup_verifier_only(constraint_system)?;
    let challenger = StdChallenger::default();
    let mut transcript = VerifierTranscript::new(challenger, proof_bytes.to_vec());

    match verifier.verify(&public_section, &mut transcript) {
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

    fn fixed_message() -> [u8; MESSAGE_BYTES] {
        let mut bytes = [0u8; MESSAGE_BYTES];
        bytes[..30].copy_from_slice(b"the quick brown fox jumps over");
        bytes
    }

    #[test]
    fn hmac_roundtrip_short_key() {
        let key = b"key";
        let message = fixed_message();
        let proof = prove_hmac_sha512(key, &message).unwrap();
        let expected = reference_mac(key, &message);
        assert!(verify_hmac_sha512(&proof, &expected).unwrap());
    }

    /// Run via:
    ///     cargo test -p binius-adapter print_dev_screen_mac -- --ignored --nocapture
    /// Paste the printed hex into `apps/mobile/shor-stop/src/app/(app)/(tabs)/proofs/dev.tsx`
    /// as `HMAC_EXPECTED_HEX`.
    #[test]
    #[ignore]
    fn print_dev_screen_mac() {
        let key = b"key";
        let message = fixed_message();
        let mac = reference_mac(key, &message);
        let mac_hex: String = mac.iter().map(|byte| format!("{byte:02x}")).collect();
        println!(
            "HMAC-SHA512(key=\"key\", message=\"{}\") = {mac_hex}",
            String::from_utf8_lossy(&message[..30]),
        );
    }

    #[test]
    fn hmac_roundtrip_block_size_key() {
        let key = vec![0x42u8; KEY_MAX_BYTES];
        let message = fixed_message();
        let proof = prove_hmac_sha512(&key, &message).unwrap();
        let expected = reference_mac(&key, &message);
        assert!(verify_hmac_sha512(&proof, &expected).unwrap());
    }

    #[test]
    fn hmac_rejects_wrong_mac() {
        let key = b"key";
        let message = fixed_message();
        let proof = prove_hmac_sha512(key, &message).unwrap();
        let mut wrong = reference_mac(key, &message);
        wrong[0] ^= 1;
        assert!(!verify_hmac_sha512(&proof, &wrong).unwrap());
    }

    #[test]
    fn hmac_rejects_oversized_key() {
        let key = vec![0u8; KEY_MAX_BYTES + 1];
        let message = fixed_message();
        assert!(matches!(
            prove_hmac_sha512(&key, &message),
            Err(BiniusError::Prove(_))
        ));
    }

    #[test]
    fn hmac_rejects_wrong_message_length() {
        let key = b"key";
        let short = vec![0u8; MESSAGE_BYTES - 1];
        assert!(matches!(
            prove_hmac_sha512(key, &short),
            Err(BiniusError::Prove(_))
        ));
    }

    #[test]
    fn public_section_matches_witness_public() {
        let key = b"key";
        let message = fixed_message();
        let mac = reference_mac(key, &message);

        let (constraint_system, built) = build();
        let mut filler = built.circuit.new_witness_filler();
        let key_words = bytes_to_big_endian_words::<KEY_WIRE_COUNT>(key);
        let message_words = bytes_to_big_endian_words::<MESSAGE_WIRE_COUNT>(&message);
        let mac_words = bytes_to_big_endian_words::<MAC_WIRE_COUNT>(&mac);
        for (wire, word) in built.key_wires.iter().zip(key_words) {
            filler[*wire] = Word(word);
        }
        for (wire, word) in built.message_wires.iter().zip(message_words) {
            filler[*wire] = Word(word);
        }
        for (wire, word) in built.mac_wires.iter().zip(mac_words) {
            filler[*wire] = Word(word);
        }
        built.circuit.populate_wire_witness(&mut filler).unwrap();
        let witness = filler.into_value_vec();
        let from_witness: Vec<Word> = witness.public().to_vec();

        let reconstructed = build_public_section(&constraint_system, &mac_words);
        assert_eq!(from_witness, reconstructed);
    }
}
