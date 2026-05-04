//! Layer 3 — PBKDF2-HMAC-SHA512, BIP-39 salt, optimized circuit.
//!
//! Witness:  password (≤ 128 B)
//! Public:   seed (64 B)
//!
//! ## Optimization: precompute the SHA-512 first-block states
//!
//! Naive PBKDF2 calls `hmac_sha512_fixed` c times with the same key. Each
//! HMAC invocation runs:
//!   inner: SHA512(key⊕ipad || message)   →  2 Compress blocks
//!   outer: SHA512(key⊕opad || inner_mac) →  2 Compress blocks
//! Total: c × 4 Compress gadgets.
//!
//! The FIRST block of both the inner and outer hash (key⊕ipad, key⊕opad)
//! is IDENTICAL across all c iterations because the key never changes.
//! Instead of repeating those two Compress calls c times, we compute them
//! once and share the resulting `state_out` wires across all iterations.
//!
//! Compress count: naive = c×4, optimized = 2 + c×2 ≈ 50% reduction.
//!
//! BIP-39 salt is the literal ASCII string "mnemonic" (no passphrase).

use binius_circuits::sha512::{Compress, State};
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
const PASSWORD_MAX_BYTES: usize = 128;
const PASSWORD_WIRE_COUNT: usize = PASSWORD_MAX_BYTES / BYTES_PER_WIRE;
const SEED_BYTES: usize = 64;
const SEED_WIRE_COUNT: usize = SEED_BYTES / BYTES_PER_WIRE;

const BIP39_SALT: &[u8] = b"mnemonic";

// HMAC key XOR constants (each byte repeated 8 times for a u64 word).
const IPAD: u64 = u64::from_le_bytes([0x36; 8]);
const OPAD: u64 = u64::from_le_bytes([0x5C; 8]);

// ── SHA-512 block-2 constants ─────────────────────────────────────────────
//
// U_1 inner hash: SHA512(key⊕ipad || salt||INT(1))
//   total = 128 + 12 = 140 bytes → 2 SHA-512 blocks.
//   Block 2 carries the 12-byte message + SHA-512 padding for 140-byte input.
//   All 16 words of block 2 are CONSTANTS (the message itself is fixed).
//
//   "mnemonic" → big-endian u64: 0x6d6e656d_6f6e6963
//   INT(1)     → [0x00,0x00,0x00,0x01] in the next 4 bytes, then 0x80 padding.
//   Length     → 140 × 8 = 1120 bits = 0x0000_0000_0000_0460
const U1_INNER_BLOCK2: [u64; 16] = {
    let salt: u64 = u64::from_be_bytes([b'm', b'n', b'e', b'm', b'o', b'n', b'i', b'c']);
    // INT(1) occupies the high 4 bytes of word 1; 0x80 padding starts at byte 4.
    let idx_and_pad: u64 = u64::from_be_bytes([0x00, 0x00, 0x00, 0x01, 0x80, 0x00, 0x00, 0x00]);
    [
        salt, idx_and_pad,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0,            // high 64 bits of bit-length
        0x0000_0000_0000_0460, // low 64 bits: 1120
    ]
};

// For iterations j ≥ 2, the inner hash is SHA512(key⊕ipad || U_{j-1})
// and the outer hash is SHA512(key⊕opad || inner_mac).
// Both have the same structure: 128 + 64 = 192 bytes → 2 blocks.
// Block 2 = [variable_64_bytes, SHA-512 padding for 192-byte input].
// The padding part (words 8-15) is constant.
//   0x80_00...00 then zeros then length 192×8 = 1536 = 0x600.
const PAD_AFTER_64_BYTES: [u64; 8] = [
    0x8000_0000_0000_0000, // 0x80 as first byte
    0, 0, 0, 0, 0,
    0,            // high 64 bits of bit-length
    0x0000_0000_0000_0600, // low 64 bits: 1536
];

// ── Circuit helpers ───────────────────────────────────────────────────────

/// Build a 16-word Compress block where the first 8 words are circuit wires
/// and the last 8 words are the constant SHA-512 padding for a 192-byte input.
fn block2_with_64_byte_prefix(builder: &CircuitBuilder, prefix: [Wire; 8]) -> [Wire; 16] {
    let mut block = [builder.add_constant(Word::ZERO); 16];
    for i in 0..8 {
        block[i] = prefix[i];
    }
    for (i, &pad) in PAD_AFTER_64_BYTES.iter().enumerate() {
        block[8 + i] = builder.add_constant(Word(pad));
    }
    block
}

struct BuiltCircuit {
    circuit: binius_frontend::Circuit,
    password_wires: [Wire; PASSWORD_WIRE_COUNT],
    seed_wires: [Wire; SEED_WIRE_COUNT],
}

/// PBKDF2-HMAC-SHA512 sub-circuit: given password wires and an iteration
/// count, return the 64-byte derived seed as 8 big-endian SHA-512 output
/// wires. No inout/witness allocation — the caller decides which wires
/// are public/private. Used standalone by `build()` and as the front of
/// the L7 compose pipeline.
pub(crate) fn pbkdf2_subcircuit(
    builder: &CircuitBuilder,
    password_wires: &[Wire; PASSWORD_WIRE_COUNT],
    iterations: usize,
) -> [Wire; SEED_WIRE_COUNT] {
    assert!(iterations >= 1);

    // ── Key precomputation (once, shared across all iterations) ──────────
    let ipad_word = builder.add_constant(Word(IPAD));
    let opad_word = builder.add_constant(Word(OPAD));
    let zero = builder.add_constant(Word::ZERO);

    // Zero-pad password to 16 words (HMAC block size).
    let mut padded_key: Vec<Wire> = password_wires.to_vec();
    padded_key.resize(16, zero);

    let key_xor_ipad: [Wire; 16] =
        std::array::from_fn(|i| builder.bxor(padded_key[i], ipad_word));
    let key_xor_opad: [Wire; 16] =
        std::array::from_fn(|i| builder.bxor(padded_key[i], opad_word));

    // ── Precompute block-1 SHA-512 states (the constant halves of HMAC) ──
    // inner_pre_state = compress(IV, key⊕ipad): same for all iterations.
    let inner_b1 = Compress::new(builder, State::iv(builder), key_xor_ipad);
    let inner_pre_state = inner_b1.state_out.clone();

    // outer_pre_state = compress(IV, key⊕opad): same for all iterations.
    let outer_b1 = Compress::new(builder, State::iv(builder), key_xor_opad);
    let outer_pre_state = outer_b1.state_out.clone();

    // ── U_1 = HMAC(password, "mnemonic" || INT(1)) ───────────────────────
    // Block 2 of U_1's inner hash is fully constant (the message is fixed).
    let u1_inner_b2: [Wire; 16] =
        std::array::from_fn(|i| builder.add_constant(Word(U1_INNER_BLOCK2[i])));
    let u1_inner = Compress::new(builder, inner_pre_state.clone(), u1_inner_b2);
    let u1_inner_hash = u1_inner.state_out.0;

    let u1_outer_b2 = block2_with_64_byte_prefix(builder, u1_inner_hash);
    let u1_outer = Compress::new(builder, outer_pre_state.clone(), u1_outer_b2);
    let u1 = u1_outer.state_out.0;

    // ── T_1 = U_1 ⊕ U_2 ⊕ … ⊕ U_c ──────────────────────────────────────
    let mut accumulator = u1;
    let mut u_prev = u1;

    for j in 1..iterations {
        let b = builder.subcircuit(format!("iter[{j}]"));
        // U_j inner: block 2 = U_{j-1} (64 bytes) + constant padding.
        let inner_b2 = block2_with_64_byte_prefix(&b, u_prev);
        let uj_inner = Compress::new(&b, inner_pre_state.clone(), inner_b2);
        let uj_inner_hash = uj_inner.state_out.0;

        // U_j outer: block 2 = inner_hash (64 bytes) + constant padding.
        let outer_b2 = block2_with_64_byte_prefix(&b, uj_inner_hash);
        let uj_outer = Compress::new(&b, outer_pre_state.clone(), outer_b2);
        let u_j = uj_outer.state_out.0;

        accumulator = std::array::from_fn(|i| b.bxor(accumulator[i], u_j[i]));
        u_prev = u_j;
    }

    accumulator
}

fn build(iterations: usize) -> (ConstraintSystem, BuiltCircuit) {
    let builder = CircuitBuilder::new();

    let seed_wires: [Wire; SEED_WIRE_COUNT] = std::array::from_fn(|_| builder.add_inout());
    let password_wires: [Wire; PASSWORD_WIRE_COUNT] =
        std::array::from_fn(|_| builder.add_witness());

    let derived = pbkdf2_subcircuit(&builder, &password_wires, iterations);

    for i in 0..SEED_WIRE_COUNT {
        builder.assert_eq("pbkdf2_seed_eq", derived[i], seed_wires[i]);
    }

    let circuit = builder.build();
    let constraint_system = circuit.constraint_system().clone();
    (constraint_system, BuiltCircuit { circuit, password_wires, seed_wires })
}

pub fn reference_pbkdf2(password: &[u8], iterations: u32) -> [u8; SEED_BYTES] {
    let mut seed = [0u8; SEED_BYTES];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(password, BIP39_SALT, iterations, &mut seed);
    seed
}

pub fn prove_pbkdf2(password: &[u8], iterations: usize) -> Result<Vec<u8>, BiniusError> {
    if password.len() > PASSWORD_MAX_BYTES {
        return Err(BiniusError::Prove(format!(
            "password {} B exceeds PASSWORD_MAX_BYTES {}",
            password.len(),
            PASSWORD_MAX_BYTES
        )));
    }

    let (constraint_system, built) = build(iterations);
    let (_verifier, prover) = setup_prover_and_verifier(constraint_system)?;

    let seed = reference_pbkdf2(password, iterations as u32);
    let password_words = bytes_to_big_endian_words::<PASSWORD_WIRE_COUNT>(password);
    let seed_words = bytes_to_big_endian_words::<SEED_WIRE_COUNT>(&seed);

    let mut filler = built.circuit.new_witness_filler();
    for (wire, word) in built.password_wires.iter().zip(password_words) {
        filler[*wire] = Word(word);
    }
    for (wire, word) in built.seed_wires.iter().zip(seed_words) {
        filler[*wire] = Word(word);
    }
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

pub fn verify_pbkdf2(
    proof_bytes: &[u8],
    iterations: usize,
    expected_seed: &[u8; SEED_BYTES],
) -> Result<bool, BiniusError> {
    let (constraint_system, _) = build(iterations);
    let seed_inouts = bytes_to_big_endian_words::<SEED_WIRE_COUNT>(expected_seed).to_vec();
    let public_section = build_public_section(&constraint_system, &seed_inouts);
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
    fn pbkdf2_roundtrip_1_iteration() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 1).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 1);
        assert!(verify_pbkdf2(&proof, 1, &seed).unwrap());
    }

    #[test]
    fn pbkdf2_rejects_wrong_seed() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 1).unwrap();
        let mut wrong = reference_pbkdf2(TEST_PASSWORD, 1);
        wrong[0] ^= 1;
        assert!(!verify_pbkdf2(&proof, 1, &wrong).unwrap());
    }

    #[test]
    fn pbkdf2_rejects_oversized_password() {
        let long = vec![0u8; PASSWORD_MAX_BYTES + 1];
        assert!(matches!(prove_pbkdf2(&long, 1), Err(BiniusError::Prove(_))));
    }

    #[test]
    fn pbkdf2_roundtrip_4_iterations() {
        // Validates the loop: computes 4 HMAC rounds and XOR-reduces them.
        let proof = prove_pbkdf2(TEST_PASSWORD, 4).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 4);
        assert!(verify_pbkdf2(&proof, 4, &seed).unwrap());
    }

    /// Iteration-scaling sweep for memory benchmarks. Ignored by default.
    /// Run individually under `/usr/bin/time -l` to capture peak RSS at
    /// each iteration count — see MoproSetup.md "Per-layer memory budget".
    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_1() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 1).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 1);
        assert!(verify_pbkdf2(&proof, 1, &seed).unwrap());
    }

    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_2() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 2).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 2);
        assert!(verify_pbkdf2(&proof, 2, &seed).unwrap());
    }

    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_4() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 4).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 4);
        assert!(verify_pbkdf2(&proof, 4, &seed).unwrap());
    }

    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_8() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 8).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 8);
        assert!(verify_pbkdf2(&proof, 8, &seed).unwrap());
    }

    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_16() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 16).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 16);
        assert!(verify_pbkdf2(&proof, 16, &seed).unwrap());
    }

    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_64() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 64).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 64);
        assert!(verify_pbkdf2(&proof, 64, &seed).unwrap());
    }

    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_256() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 256).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 256);
        assert!(verify_pbkdf2(&proof, 256, &seed).unwrap());
    }

    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_1024() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 1024).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 1024);
        assert!(verify_pbkdf2(&proof, 1024, &seed).unwrap());
    }

    #[test]
    #[ignore]
    fn pbkdf2_zk_roundtrip_2048() {
        let proof = prove_pbkdf2(TEST_PASSWORD, 2048).unwrap();
        let seed = reference_pbkdf2(TEST_PASSWORD, 2048);
        assert!(verify_pbkdf2(&proof, 2048, &seed).unwrap());
    }

    /// Print reference seeds for the dev-screen hex constant.
    /// cargo test -p binius-adapter print_pbkdf2_reference -- --ignored --nocapture
    #[test]
    #[ignore]
    fn print_pbkdf2_reference() {
        for c in [1u32, 4, 16] {
            let seed = reference_pbkdf2(TEST_PASSWORD, c);
            let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
            println!("PBKDF2(password='password', salt='mnemonic', c={c}) = {hex}");
        }
    }
}
