//! Legacy Layer 7 benchmark: BIP-39 mnemonic to m/44'/60'/0' address.
//! Use `ethereum` for the standard five-level Ethereum path and context binding.
//!
//! Witness:  password / mnemonic (≤ 128 B)
//! Public:   ETH address (20 B, last bytes of Keccak-256(pubkey))
//!
//! Pipeline (all inside one Binius circuit):
//!   L3  PBKDF2-HMAC-SHA512(password, "mnemonic", 2048) → 64-B seed
//!   L4  BIP-32 hardened m/44'/60'/0' → 32-B child privkey
//!   L5  secp256k1 scalar_mul(privkey, G) → 64-B uncompressed pubkey
//!   L6  Keccak-256(pubkey) → take last 20 B → ETH address
//!
//! Produces a single succinct proof attesting to the entire chain:
//! "I know a BIP-39 password whose Ethereum-derived address is X".

use binius_core::Word;
use binius_core::constraint_system::ConstraintSystem;
use binius_frontend::{CircuitBuilder, Wire};
use binius_verifier::config::StdChallenger;
use binius_verifier::transcript::{ProverTranscript, VerifierTranscript};

use crate::bip32::{COIN_TYPE_ETHEREUM, bip32_subcircuit, reference_child_privkey};
use crate::common::{
    BiniusError, build_public_section, bytes_to_big_endian_words, setup_prover_and_verifier,
    setup_verifier_only,
};
use crate::eth_address::{
    ETH_ADDRESS_BYTES, ETH_ADDRESS_WIRE_COUNT, EthAddressSubcircuit, address_to_inouts,
    eth_address_subcircuit, pubkey_bytes, reference_eth_address,
};
use crate::pbkdf2::{pbkdf2_subcircuit, reference_pbkdf2};

const PASSWORD_MAX_BYTES: usize = 128;
const PASSWORD_WIRE_COUNT: usize = 16; // 128 B / 8 B per wire — must match pbkdf2.rs
const SEED_WIRE_COUNT: usize = 8; // 64 B PBKDF2 output → 8 BE u64 wires
const BIP39_ITERATIONS: usize = 2048; // BIP-39 spec

struct BuiltCircuit {
    circuit: binius_frontend::Circuit,
    password_wires: [Wire; PASSWORD_WIRE_COUNT],
    eth_address_wires: [Wire; ETH_ADDRESS_WIRE_COUNT],
    // Owns the Keccak gadget — its `padded_message` and `digest` are free
    // witnesses that must be filled at prove time. See the gotcha section
    // in MoproSetup.md for why this is not auto-populated.
    keccak: binius_circuits::keccak::Keccak256,
}

fn build() -> (ConstraintSystem, BuiltCircuit) {
    let b = CircuitBuilder::new();

    // Public: 20-byte ETH address as 3 LE u64 wires (high 4 B of wire 0 unused).
    let eth_address_wires: [Wire; ETH_ADDRESS_WIRE_COUNT] = std::array::from_fn(|_| b.add_inout());

    // Witness: BIP-39 password / mnemonic (≤ 128 B = 16 BE u64 wires).
    let password_wires: [Wire; PASSWORD_WIRE_COUNT] = std::array::from_fn(|_| b.add_witness());

    // L3 → L4 → L5+L6, all gate-derived (no intermediate inout/witness).
    let seed_wires: [Wire; SEED_WIRE_COUNT] = {
        let sub = b.subcircuit("L3_pbkdf2");
        pbkdf2_subcircuit(&sub, &password_wires, BIP39_ITERATIONS)
    };
    let privkey_bignum = {
        let mut sub = b.subcircuit("L4_bip32");
        bip32_subcircuit(&mut sub, &seed_wires, COIN_TYPE_ETHEREUM)
    };
    let EthAddressSubcircuit {
        address_wires,
        keccak,
    } = {
        let sub = b.subcircuit("L5_L6_eth_address");
        eth_address_subcircuit(&sub, &privkey_bignum)
    };

    for i in 0..ETH_ADDRESS_WIRE_COUNT {
        b.assert_eq(
            format!("eth_addr_{i}"),
            address_wires[i],
            eth_address_wires[i],
        );
    }

    let circuit = b.build();
    let constraint_system = circuit.constraint_system().clone();
    (
        constraint_system,
        BuiltCircuit {
            circuit,
            password_wires,
            eth_address_wires,
            keccak,
        },
    )
}

/// Reference: chain the per-layer reference fns. Used both by tests and by
/// the prover to compute the public output + the Keccak hint.
pub fn reference_mnemonic_to_address(password: &[u8]) -> [u8; ETH_ADDRESS_BYTES] {
    let seed = reference_pbkdf2(password, BIP39_ITERATIONS as u32);
    let privkey = reference_child_privkey(&seed, COIN_TYPE_ETHEREUM);
    reference_eth_address(&privkey)
}

pub fn prove_mnemonic_to_address(password: &[u8]) -> Result<Vec<u8>, BiniusError> {
    if password.len() > PASSWORD_MAX_BYTES {
        return Err(BiniusError::Prove(format!(
            "password {} B exceeds {}",
            password.len(),
            PASSWORD_MAX_BYTES,
        )));
    }

    let (constraint_system, built) = build();
    let (_verifier, prover) = setup_prover_and_verifier(constraint_system)?;

    // Reference computation outside the circuit. We need:
    //   - the public ETH address (binds to the inout wires)
    //   - the uncompressed pubkey bytes (Keccak `padded_message` hint)
    //   - the Keccak digest (Keccak `digest` hint)
    let seed = reference_pbkdf2(password, BIP39_ITERATIONS as u32);
    let privkey = reference_child_privkey(&seed, COIN_TYPE_ETHEREUM);
    let address = reference_eth_address(&privkey);
    let pubkey = pubkey_bytes(&privkey);
    let keccak_hash: [u8; 32] = {
        use sha3::Digest;
        sha3::Keccak256::digest(pubkey).into()
    };

    let password_words = bytes_to_big_endian_words::<PASSWORD_WIRE_COUNT>(password);
    let address_inouts = address_to_inouts(&address);

    let mut filler = built.circuit.new_witness_filler();
    for (wire, word) in built.password_wires.iter().zip(password_words) {
        filler[*wire] = Word(word);
    }
    for (wire, val) in built.eth_address_wires.iter().zip(address_inouts) {
        filler[*wire] = Word(val);
    }
    built.keccak.populate_message(&mut filler, &pubkey);
    built.keccak.populate_digest(&mut filler, keccak_hash);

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

pub fn verify_mnemonic_to_address(
    proof_bytes: &[u8],
    expected_address: &[u8; ETH_ADDRESS_BYTES],
) -> Result<bool, BiniusError> {
    let (constraint_system, _) = build();
    let address_inouts = address_to_inouts(expected_address).to_vec();
    let public_section = build_public_section(&constraint_system, &address_inouts);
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

    const TEST_PASSWORD: &[u8] = b"password";

    #[test]
    fn reference_chain_matches_per_layer_composition() {
        // The composed reference must produce the same bytes as chaining the
        // per-layer references manually — guards against silent drift if any
        // layer changes its byte encoding.
        let direct = reference_mnemonic_to_address(TEST_PASSWORD);
        let seed = reference_pbkdf2(TEST_PASSWORD, BIP39_ITERATIONS as u32);
        let privkey = reference_child_privkey(&seed, COIN_TYPE_ETHEREUM);
        let manual = reference_eth_address(&privkey);
        assert_eq!(direct, manual);
        assert_ne!(direct, [0u8; 20]);
    }

    /// Full end-to-end ZK roundtrip: BIP-39 password → ETH address in one
    /// proof. PBKDF2 c=2048 dominates prove time. Run with:
    ///   cargo test -p binius-adapter mnemonic_to_address_zk_roundtrip --release -- --nocapture
    #[test]
    #[ignore = "expensive full c=2048 proof; run explicitly with a resource bound"]
    fn mnemonic_to_address_zk_roundtrip() {
        eprintln!(
            "[mnemonic_to_address] proving (PBKDF2 c={BIP39_ITERATIONS} + BIP-32 + scalar_mul + Keccak)..."
        );
        let proof = prove_mnemonic_to_address(TEST_PASSWORD).expect("prove");
        eprintln!("[mnemonic_to_address] proof {} bytes", proof.len());
        let expected = reference_mnemonic_to_address(TEST_PASSWORD);
        eprintln!(
            "[mnemonic_to_address] verifying against address {:x?}",
            &expected
        );
        assert!(verify_mnemonic_to_address(&proof, &expected).expect("verify ok"));
        eprintln!("[mnemonic_to_address] verified ✓");
    }

    #[test]
    fn rejects_oversized_password() {
        let long = vec![0u8; PASSWORD_MAX_BYTES + 1];
        assert!(matches!(
            prove_mnemonic_to_address(&long),
            Err(BiniusError::Prove(_))
        ));
    }
}
