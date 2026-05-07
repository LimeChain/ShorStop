//! End-to-end `prove_batch` / `verify_batch` test for
//! [`Pbkdf2HmacAir`] paired with `Sha512Air` (the bus sender) and
//! `HmacKeyschedAir` (the AIR that produces the `ipad_state` /
//! `opad_state` PVs that PBKDF2 consumes as PV inputs).
//!
//! Strategy: instantiate PBKDF2 with a small `num_iterations` (= 2)
//! to keep prove/verify cycles fast. The constraint shape is identical
//! to the production `c = 2048` instance — only the row count
//! changes — so a green test at `c = 2` validates the AIR's
//! correctness for any `c`.
//!
//! Cross-check: a hand-rolled reference PBKDF2-HMAC-SHA512 (built on
//! top of the `sha2` dev-dep) computes the expected `U_i` digests for
//! the same `(key, salt+INT(1), c)` inputs, and we assert the AIR's
//! generator matches before running prove/verify.

#![cfg(test)]

use p3_air::{Air, AirBuilder, BaseAir};
use p3_batch_stark::{prove_batch, verify_batch, ProverData, StarkInstance};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_lookup::lookup_traits::Lookup;
use p3_lookup::LookupAir;
use p3_matrix::dense::RowMajorMatrix;
use sha2::{Digest, Sha512};

use crate::hmac_air::keysched::{
    generate_keysched_witness, public_values as keysched_public_values, HmacKeyschedAir,
    KEYSCHED_TRACE_HEIGHT,
};
use crate::hmac_air::pbkdf2_hmac::{
    bip39_salt_plus_int1, generate_pbkdf2_hmac_witness, Pbkdf2HmacAir, FIRST_ITER_MSG_BYTE_LEN,
};
use crate::sha512_air::air::Sha512Air;
use crate::sha512_air::columns::NUM_SHA512_COLS;
use crate::sha512_air::constants::{BLOCK_WORDS, SHA512_IV, STATE_WORDS};
use crate::sha512_air::generation::{
    fill_row_u64, generate_trace as generate_sha512_trace, h_out_bytes_be,
};
use crate::{make_config, Val};

// ── Test-local BatchedAir enum (Sha512 + HmacKeysched + Pbkdf2Hmac) ───
//
// Phase 5 will add a production `BatchedAir` enum that wraps every
// AIR. Until then, each integration test gets its own slice variant
// to avoid polluting production code with in-progress entries.

#[derive(Clone)]
enum Pbkdf2BatchedAir {
    Sha512(Sha512Air),
    HmacKeysched(HmacKeyschedAir),
    Pbkdf2Hmac(Pbkdf2HmacAir),
}

impl<F: PrimeCharacteristicRing + Clone + Send + Sync> BaseAir<F> for Pbkdf2BatchedAir {
    fn width(&self) -> usize {
        match self {
            Self::Sha512(inner) => <Sha512Air as BaseAir<F>>::width(inner),
            Self::HmacKeysched(inner) => <HmacKeyschedAir as BaseAir<F>>::width(inner),
            Self::Pbkdf2Hmac(inner) => <Pbkdf2HmacAir as BaseAir<F>>::width(inner),
        }
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Sha512(inner) => <Sha512Air as BaseAir<F>>::max_constraint_degree(inner),
            Self::HmacKeysched(inner) => {
                <HmacKeyschedAir as BaseAir<F>>::max_constraint_degree(inner)
            }
            Self::Pbkdf2Hmac(inner) => {
                <Pbkdf2HmacAir as BaseAir<F>>::max_constraint_degree(inner)
            }
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Self::Sha512(inner) => <Sha512Air as BaseAir<F>>::preprocessed_trace(inner),
            Self::HmacKeysched(inner) => {
                <HmacKeyschedAir as BaseAir<F>>::preprocessed_trace(inner)
            }
            Self::Pbkdf2Hmac(inner) => {
                <Pbkdf2HmacAir as BaseAir<F>>::preprocessed_trace(inner)
            }
        }
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Sha512(inner) => {
                <Sha512Air as BaseAir<F>>::preprocessed_next_row_columns(inner)
            }
            Self::HmacKeysched(inner) => {
                <HmacKeyschedAir as BaseAir<F>>::preprocessed_next_row_columns(inner)
            }
            Self::Pbkdf2Hmac(inner) => {
                <Pbkdf2HmacAir as BaseAir<F>>::preprocessed_next_row_columns(inner)
            }
        }
    }

    fn num_public_values(&self) -> usize {
        match self {
            Self::Sha512(inner) => <Sha512Air as BaseAir<F>>::num_public_values(inner),
            Self::HmacKeysched(inner) => {
                <HmacKeyschedAir as BaseAir<F>>::num_public_values(inner)
            }
            Self::Pbkdf2Hmac(inner) => {
                <Pbkdf2HmacAir as BaseAir<F>>::num_public_values(inner)
            }
        }
    }
}

impl<AB: AirBuilder> Air<AB> for Pbkdf2BatchedAir
where
    AB::F: Clone + Send + Sync,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Sha512(inner) => <Sha512Air as Air<AB>>::eval(inner, builder),
            Self::HmacKeysched(inner) => <HmacKeyschedAir as Air<AB>>::eval(inner, builder),
            Self::Pbkdf2Hmac(inner) => <Pbkdf2HmacAir as Air<AB>>::eval(inner, builder),
        }
    }
}

impl<F: Field> LookupAir<F> for Pbkdf2BatchedAir {
    fn add_lookup_columns(&mut self) -> Vec<usize> {
        match self {
            Self::Sha512(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::HmacKeysched(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::Pbkdf2Hmac(inner) => LookupAir::<F>::add_lookup_columns(inner),
        }
    }

    fn get_lookups(&mut self) -> Vec<Lookup<F>> {
        match self {
            Self::Sha512(inner) => LookupAir::<F>::get_lookups(inner),
            Self::HmacKeysched(inner) => LookupAir::<F>::get_lookups(inner),
            Self::Pbkdf2Hmac(inner) => LookupAir::<F>::get_lookups(inner),
        }
    }
}

// ── Reference PBKDF2-HMAC-SHA512 (sha2 backend) ────────────────────────

/// Reference HMAC-SHA512: `SHA512((K' ⊕ opad) || SHA512((K' ⊕ ipad) || msg))`.
/// `K'` = `K` zero-padded to 128 bytes (short-key path).
fn reference_hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    assert!(key.len() <= 128, "long-key path not used in tests");
    let mut key_padded = [0u8; 128];
    key_padded[..key.len()].copy_from_slice(key);

    let mut ipad_block = [0u8; 128];
    let mut opad_block = [0u8; 128];
    for i in 0..128 {
        ipad_block[i] = key_padded[i] ^ 0x36;
        opad_block[i] = key_padded[i] ^ 0x5C;
    }

    let mut inner_hasher = Sha512::new();
    inner_hasher.update(ipad_block);
    inner_hasher.update(message);
    let inner_digest = inner_hasher.finalize();

    let mut outer_hasher = Sha512::new();
    outer_hasher.update(opad_block);
    outer_hasher.update(&inner_digest);
    let outer_digest = outer_hasher.finalize();

    let mut output = [0u8; 64];
    output.copy_from_slice(&outer_digest);
    output
}

/// Reference PBKDF2-HMAC-SHA512: returns the ordered `(U_1, …, U_c)`
/// digest sequence (the Phase-3 orchestrator XOR-folds these into the
/// final seed). For BIP-39 the salt is `"mnemonic" || passphrase`,
/// concatenated with `INT(1)` here as the v1 spec assumes empty
/// passphrase.
fn reference_pbkdf2_u_chain(
    key: &[u8],
    salt_plus_int1: &[u8; FIRST_ITER_MSG_BYTE_LEN],
    iterations: usize,
) -> Vec<[u8; 64]> {
    let mut chain: Vec<[u8; 64]> = Vec::with_capacity(iterations);
    chain.push(reference_hmac_sha512(key, salt_plus_int1));
    for i in 1..iterations {
        let next_u = reference_hmac_sha512(key, &chain[i - 1]);
        chain.push(next_u);
    }
    chain
}

// ── ext_log_height helpers ────────────────────────────────────────────

/// Compute `log2(real_height) + 1` (the +1 is the is_zk hiding
/// extension; see `ed25519_air::prove_verify_tests`).
const fn ext_log_for(real_height: usize) -> usize {
    let mut log = 0;
    let mut x = real_height;
    while x > 1 {
        x >>= 1;
        log += 1;
    }
    log + 1
}

// ── The positive test ─────────────────────────────────────────────────

const TEST_NUM_ITERATIONS: usize = 2;

/// Honest prove + verify over `[Sha512Air, HmacKeyschedAir,
/// Pbkdf2HmacAir]`. The keyschedule's `ipad_state` / `opad_state` PVs
/// match the PBKDF2 PV inputs (same vector passed to both); the
/// SHA-512 sender provides 2 (keysched) + 4 (pbkdf2) = 6 compressions
/// on the bus.
#[test]
fn pbkdf2_hmac_paired_with_sha512_and_keysched_passes_verify() {
    let key: &[u8] = b"test-pbkdf2-key";
    let salt_plus_int1 = bip39_salt_plus_int1();

    // Off-circuit reference PBKDF2 chain — what the trace MUST produce.
    let expected_u_chain =
        reference_pbkdf2_u_chain(key, &salt_plus_int1, TEST_NUM_ITERATIONS);

    // Build keysched witness (gives us ipad_state / opad_state words).
    let keysched_witness = generate_keysched_witness::<Val>(key);
    let keysched_pv = keysched_public_values(&keysched_witness);

    // Recover the u64 ipad/opad state words from the keysched witness's
    // public values for use by the PBKDF2 trace generator. The
    // packed-PV format is 16-bit-limbs-low-first per word.
    let read_state_from_pv = |pv_offset: usize| -> [u64; STATE_WORDS] {
        let mut state = [0u64; STATE_WORDS];
        for word_index in 0..STATE_WORDS {
            let mut word_value: u64 = 0;
            for limb_index in 0..4 {
                let limb_field = keysched_pv[pv_offset + word_index * 4 + limb_index];
                let limb_u32 = limb_field.as_canonical_u32();
                debug_assert!(limb_u32 < (1 << 16));
                word_value |= (limb_u32 as u64) << (limb_index * 16);
            }
            state[word_index] = word_value;
        }
        state
    };
    let ipad_state_words = read_state_from_pv(0);
    let opad_state_words = read_state_from_pv(STATE_WORDS * 4);

    let pbkdf2_witness = generate_pbkdf2_hmac_witness::<Val>(
        TEST_NUM_ITERATIONS,
        ipad_state_words,
        opad_state_words,
        &salt_plus_int1,
    );
    assert_eq!(
        pbkdf2_witness.u_digests, expected_u_chain,
        "PBKDF2 trace generator's U-chain must match reference HMAC chain"
    );

    // Build the SHA-512 sender's input set: 2 keysched compressions +
    // 2 × num_iterations PBKDF2 compressions.
    let sha_inputs = build_sha512_inputs_for_full_chain(
        key,
        &salt_plus_int1,
        ipad_state_words,
        opad_state_words,
        &expected_u_chain,
    );
    let total_sha_compressions = sha_inputs.len();
    let sha_trace = generate_sha512_trace::<Val>(&sha_inputs);

    // Wire the three AIRs into one batched proof.
    let mut airs = [
        Pbkdf2BatchedAir::Sha512(Sha512Air::new(total_sha_compressions)),
        Pbkdf2BatchedAir::HmacKeysched(HmacKeyschedAir::default()),
        Pbkdf2BatchedAir::Pbkdf2Hmac(Pbkdf2HmacAir::new(TEST_NUM_ITERATIONS)),
    ];

    let sha_real_height = total_sha_compressions.next_power_of_two();
    let pbkdf2_height = 2 * TEST_NUM_ITERATIONS;
    let ext_log_heights = [
        ext_log_for(sha_real_height),
        ext_log_for(KEYSCHED_TRACE_HEIGHT),
        ext_log_for(pbkdf2_height),
    ];

    let config = make_config();
    let prover_data =
        ProverData::from_airs_and_degrees(&config, &mut airs, &ext_log_heights);
    let traces = [&sha_trace, &keysched_witness.trace, &pbkdf2_witness.trace];
    let public_values_per_instance = [
        Vec::<Val>::new(),
        keysched_pv.clone(),
        pbkdf2_witness.public_values.clone(),
    ];

    let common = &prover_data.common;
    let instances =
        StarkInstance::new_multiple(&airs, &traces, &public_values_per_instance, common);
    let proof = prove_batch(&config, &instances, &prover_data);

    let public_values_for_verify =
        vec![Vec::<Val>::new(), keysched_pv, pbkdf2_witness.public_values];
    verify_batch(&config, &airs, &proof, &public_values_for_verify, common)
        .expect("honest PBKDF2 chain must pass batched verify");
}

/// Build the full ordered `(h_in, block)` input list for the SHA-512
/// sender: first the two keysched compressions
/// `(IV, K' ⊕ ipad)` and `(IV, K' ⊕ opad)`, then the `2 × c`
/// PBKDF2 compressions in row order.
fn build_sha512_inputs_for_full_chain(
    key: &[u8],
    salt_plus_int1: &[u8; FIRST_ITER_MSG_BYTE_LEN],
    ipad_state_words: [u64; STATE_WORDS],
    opad_state_words: [u64; STATE_WORDS],
    u_chain: &[[u8; 64]],
) -> Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> {
    let mut inputs: Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> = Vec::new();

    // (1) Keysched compressions.
    let mut key_padded = [0u8; 128];
    key_padded[..key.len()].copy_from_slice(key);
    let mut ipad_block_bytes = [0u8; 128];
    let mut opad_block_bytes = [0u8; 128];
    for i in 0..128 {
        ipad_block_bytes[i] = key_padded[i] ^ 0x36;
        opad_block_bytes[i] = key_padded[i] ^ 0x5C;
    }
    inputs.push((SHA512_IV, bytes_128_to_words(&ipad_block_bytes)));
    inputs.push((SHA512_IV, bytes_128_to_words(&opad_block_bytes)));

    // (2) PBKDF2 compressions, in row order.
    for iter_index in 0..u_chain.len() {
        // Inner row: msg = salt+INT(1) for iter 0, U_{iter_index} for iter > 0.
        let inner_msg: Vec<u8> = if iter_index == 0 {
            salt_plus_int1.to_vec()
        } else {
            u_chain[iter_index - 1].to_vec()
        };
        let inner_block_bytes = sha512_pad_single_block_bytes(&inner_msg, 128);
        inputs.push((ipad_state_words, bytes_128_to_words(&inner_block_bytes)));

        // Outer row: msg = inner row's h_out = inner SHA-512 digest =
        // an intermediate value, NOT the U_i. We need to reconstruct it.
        // Easiest: compute it via the same reference path the AIR does.
        let inner_digest =
            reference_inner_compression(ipad_state_words, &inner_block_bytes);
        let outer_block_bytes = sha512_pad_single_block_bytes(&inner_digest, 128);
        inputs.push((opad_state_words, bytes_128_to_words(&outer_block_bytes)));
    }

    inputs
}

/// SHA-512 single-block padding for the FINAL block of an input that
/// has `prior_block_bytes` bytes already consumed by previous
/// (already-compressed) blocks. The length suffix encodes the full
/// `prior_block_bytes + msg.len()` byte count (FIPS 180-4 §5.1.2).
fn sha512_pad_single_block_bytes(msg: &[u8], prior_block_bytes: usize) -> [u8; 128] {
    assert!(msg.len() <= 111);
    assert!(prior_block_bytes % 128 == 0);
    let mut block = [0u8; 128];
    block[..msg.len()].copy_from_slice(msg);
    block[msg.len()] = 0x80;
    let bit_len = ((prior_block_bytes + msg.len()) as u128) * 8;
    block[112..128].copy_from_slice(&bit_len.to_be_bytes());
    block
}

fn bytes_128_to_words(bytes: &[u8; 128]) -> [u64; BLOCK_WORDS] {
    let mut words = [0u64; BLOCK_WORDS];
    for word_index in 0..BLOCK_WORDS {
        let mut word_bytes = [0u8; 8];
        word_bytes.copy_from_slice(&bytes[word_index * 8..(word_index + 1) * 8]);
        words[word_index] = u64::from_be_bytes(word_bytes);
    }
    words
}

/// Compute one SHA-512 compression off-circuit using the existing
/// reference path (`fill_row_u64` + `h_out_bytes_be`).
fn reference_inner_compression(
    h_in_words: [u64; STATE_WORDS],
    block_bytes: &[u8; 128],
) -> [u8; 64] {
    let block_words = bytes_128_to_words(block_bytes);
    let mut row = vec![0u64; NUM_SHA512_COLS];
    fill_row_u64(h_in_words, block_words, &mut row);
    h_out_bytes_be(&row)
}

// ── Smaller positive sanity test ──────────────────────────────────────

/// Trace-generator-only sanity: with `c = 1`, `U_1 = HMAC(K, salt+INT(1))`,
/// and that's exactly what the PBKDF2 generator's outer row should
/// produce as `h_out`.
#[test]
fn pbkdf2_witness_u1_matches_reference_hmac() {
    let key: &[u8] = b"abc";
    let salt_plus_int1 = bip39_salt_plus_int1();

    let keysched = generate_keysched_witness::<Val>(key);
    let read_state_from_pv = |pv_offset: usize| -> [u64; STATE_WORDS] {
        let pv = keysched_public_values(&keysched);
        let mut state = [0u64; STATE_WORDS];
        for word_index in 0..STATE_WORDS {
            let mut word_value: u64 = 0;
            for limb_index in 0..4 {
                let limb_u32 =
                    pv[pv_offset + word_index * 4 + limb_index].as_canonical_u32();
                word_value |= (limb_u32 as u64) << (limb_index * 16);
            }
            state[word_index] = word_value;
        }
        state
    };
    let ipad_state_words = read_state_from_pv(0);
    let opad_state_words = read_state_from_pv(STATE_WORDS * 4);

    let witness = generate_pbkdf2_hmac_witness::<Val>(
        1,
        ipad_state_words,
        opad_state_words,
        &salt_plus_int1,
    );

    let expected_u1 = reference_hmac_sha512(key, &salt_plus_int1);
    assert_eq!(witness.u_digests.len(), 1);
    assert_eq!(
        witness.u_digests[0], expected_u1,
        "PBKDF2 generator's U_1 must equal reference HMAC(K, salt||INT(1))"
    );
}
