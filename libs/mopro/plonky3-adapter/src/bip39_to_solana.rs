//! High-level entry point for the BIP-39 → Solana chain proof.
//!
//! This is what an external caller of the library uses. Two functions:
//!
//!   - [`prove`] — given a BIP-39 mnemonic (UTF-8 bytes), produce a
//!     STARK proof of "I know a mnemonic whose Solana address for
//!     path m/44'/501'/0'/0' is `A`", along with the proven address.
//!   - [`verify`] — validate a proof and return the verified address.
//!
//! Internally this wires the 10-instance `prove_batch` slice described in
//! `docs/pipeline-spec.md` §3.1. The proof binds the chain end-to-end
//! (mnemonic → PBKDF2 seed → SLIP-0010 priv → Ed25519 pubkey =
//! address); see the chain of constraints listed in
//! `bench_split::pbkdf2_split_prove_2048`'s docstring for the
//! soundness inventory.
//!
//! The versioned artifact contains the public address, destination, blockhash,
//! derivation metadata, and native proof bytes.
//! Verifier setup independently reconstructs the canonical public preprocessing.

use crate::compact_seed_sha::CompactSeedShaAir;
use crate::lookup_compat::Lookup;
use crate::lookup_compat::LookupAir;
use p3_air::{Air, BaseAir};
use p3_batch_stark::{prove_batch, verify_batch, BatchProof, ProverData, StarkInstance};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_lookup::InteractionSymbolicBuilder;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use serde::{Deserialize, Serialize};

use crate::bip39_to_solana_air::air::Bip39ToSolanaAir;
use crate::bip39_to_solana_air::generation::generate_bip39_to_solana_witness;
use crate::ed25519_air::air::Ed25519Air;
use crate::ed25519_air::constants::NUM_ROWS_PER_SCALAR_MUL;
use crate::ed25519_air::prove_verify_helpers::build_private_inputs as build_ed25519_inputs;
use crate::hmac_air::keysched::{
    generate_keysched_witness, public_values as keysched_public_values, HmacKeyschedAir,
};
use crate::hmac_air::pbkdf2_hmac::{
    bip39_salt_plus_int1, generate_pbkdf2_hmac_witness, Pbkdf2HmacAir, BIP39_DEFAULT_ITERATIONS,
};
use crate::hmac_air::slip10_hmac::{
    generate_slip10_hmac_trace, Slip10CompressionInput, Slip10HmacAir, NONMASTER_MSG_BYTE_LEN,
    NUM_PATH_INDEX_BE_BYTES, NUM_REAL_SLIP10_ROWS,
};
use crate::pbkdf2_air::air::Pbkdf2Air;
use crate::pbkdf2_air::generation::generate_pbkdf2_air_witness;
use crate::range_check_u16_air::air::RangeCheckU16Air;
use crate::range_check_u16_air::constants::TABLE_HEIGHT;
use crate::sha512_air::air::Sha512Air;
use crate::sha512_air::columns::NUM_SHA512_COLS;
use crate::sha512_air::constants::{BLOCK_WORDS, SHA512_IV, STATE_WORDS};
use crate::sha512_air::generation::{
    fill_row_u64, generate_trace as generate_sha512_trace, h_out_bytes_be,
};
use crate::slip10_air::air::Slip10Air;
use crate::slip10_air::generation::{
    expansion_compression_input, generate_slip10_air_witness_private,
};
use crate::{make_config, make_public_preprocessing_config, Cfg, Plonky3Error, Val};

const KEYSCHED_SHA_COMPRESSIONS: usize = 2;
const SLIP10_SHA_COMPRESSIONS: usize = NUM_REAL_SLIP10_ROWS + 1;
const SMALL_SHA_COMPRESSIONS: usize = KEYSCHED_SHA_COMPRESSIONS + SLIP10_SHA_COMPRESSIONS;

const ED25519_SEED_KEY: &[u8] = b"ed25519 seed";

/// SLIP-0010 hardening bit (`| 0x80000000`). Every BIP-44 / SLIP-0010
/// path index for Ed25519 must have this bit set.
const HARDENED_BIT: u32 = 0x8000_0000;

/// BIP-44 `purpose'` index, the leading SLIP-0010 derivation step.
const BIP44_PURPOSE: u32 = HARDENED_BIT | 44;

/// BIP-44 `coin_type'` index for Solana. This wrapper is Solana-
/// specific; a sibling wrapper for another chain would pick a
/// different value (e.g. `60` for Ethereum) and a different curve.
const SOLANA_COIN_TYPE: u32 = HARDENED_BIT | 501;

/// Assemble the 4-step path indices for a Solana derivation. The
/// caller supplies the unhardened account / change numbers; this
/// function applies the SLIP-0010 hardening bit.
pub(crate) const fn solana_path_indices(account_index: u32, change_index: u32) -> [u32; 4] {
    [
        BIP44_PURPOSE,
        SOLANA_COIN_TYPE,
        HARDENED_BIT | account_index,
        HARDENED_BIT | change_index,
    ]
}

/// Encode a 32-bit path index as 4 big-endian byte cells in the
/// configured field. Used to build Slip10HmacAir's public-value slots
/// for `purpose'` and `coin_type'`.
fn path_index_to_be_byte_pv(index: u32) -> [Val; NUM_PATH_INDEX_BE_BYTES] {
    let be_bytes = index.to_be_bytes();
    let mut out = [Val::ZERO; NUM_PATH_INDEX_BE_BYTES];
    for (slot, byte) in out.iter_mut().zip(be_bytes.iter()) {
        *slot = Val::from_u32(*byte as u32);
    }
    out
}

const fn ext_log_for(real_height: usize) -> usize {
    let mut log = 0;
    let mut x = real_height;
    while x > 1 {
        x >>= 1;
        log += 1;
    }
    log + 1
}

const ARTIFACT_MAGIC: [u8; 8] = *b"SHORSTOP";
// Versions 2 through 7 identify earlier profiles; version 8 is the
// unoptimized masked-terminal profile. This combined circuit retains upstream
// 62b2503's masked-terminal engine but has an incompatible circuit layout.
const ARTIFACT_VERSION: u32 = 9;
const PROOF_ENGINE_VERSION: u32 = 801;

/// Versioned public statement and opaque native proof.
#[derive(Serialize, Deserialize)]
pub struct Bip39ToSolanaArtifact {
    magic: [u8; 8],
    artifact_version: u32,
    proof_engine_version: u32,
    num_iterations: u32,
    account_index: u32,
    change_index: u32,
    address: [u8; 32],
    pq_destination: [u8; 32],
    recent_blockhash: [u8; 32],
    proof_bytes: Vec<u8>,
}

/// Enum wrapping the 9 AIR types used by the chain. Required for
/// `prove_batch` (homogeneous slice). Each variant delegates every
/// `BaseAir`/`Air`/`LookupAir` method to its inner AIR.
#[derive(Clone)]
pub enum ChainAir {
    Sha512(Sha512Air),
    CompactSeedSha(CompactSeedShaAir),
    HmacKeysched(HmacKeyschedAir),
    Pbkdf2Hmac(Pbkdf2HmacAir),
    Pbkdf2(Pbkdf2Air),
    Slip10Hmac(Slip10HmacAir),
    Slip10(Slip10Air),
    Ed25519(Ed25519Air),
    RangeCheckU16(RangeCheckU16Air),
    Bip39ToSolana(Bip39ToSolanaAir),
}

impl<F: PrimeCharacteristicRing + Clone + Send + Sync> BaseAir<F> for ChainAir {
    fn width(&self) -> usize {
        match self {
            Self::Sha512(x) => <Sha512Air as BaseAir<F>>::width(x),
            Self::CompactSeedSha(x) => <CompactSeedShaAir as BaseAir<F>>::width(x),
            Self::HmacKeysched(x) => <HmacKeyschedAir as BaseAir<F>>::width(x),
            Self::Pbkdf2Hmac(x) => <Pbkdf2HmacAir as BaseAir<F>>::width(x),
            Self::Pbkdf2(x) => <Pbkdf2Air as BaseAir<F>>::width(x),
            Self::Slip10Hmac(x) => <Slip10HmacAir as BaseAir<F>>::width(x),
            Self::Slip10(x) => <Slip10Air as BaseAir<F>>::width(x),
            Self::Ed25519(x) => <Ed25519Air as BaseAir<F>>::width(x),
            Self::RangeCheckU16(x) => <RangeCheckU16Air as BaseAir<F>>::width(x),
            Self::Bip39ToSolana(x) => <Bip39ToSolanaAir as BaseAir<F>>::width(x),
        }
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Sha512(x) => <Sha512Air as BaseAir<F>>::main_next_row_columns(x),
            Self::CompactSeedSha(x) => <CompactSeedShaAir as BaseAir<F>>::main_next_row_columns(x),
            Self::HmacKeysched(x) => <HmacKeyschedAir as BaseAir<F>>::main_next_row_columns(x),
            Self::Pbkdf2Hmac(x) => <Pbkdf2HmacAir as BaseAir<F>>::main_next_row_columns(x),
            Self::Pbkdf2(x) => <Pbkdf2Air as BaseAir<F>>::main_next_row_columns(x),
            Self::Slip10Hmac(x) => <Slip10HmacAir as BaseAir<F>>::main_next_row_columns(x),
            Self::Slip10(x) => <Slip10Air as BaseAir<F>>::main_next_row_columns(x),
            Self::Ed25519(x) => <Ed25519Air as BaseAir<F>>::main_next_row_columns(x),
            Self::RangeCheckU16(x) => <RangeCheckU16Air as BaseAir<F>>::main_next_row_columns(x),
            Self::Bip39ToSolana(x) => <Bip39ToSolanaAir as BaseAir<F>>::main_next_row_columns(x),
        }
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Sha512(x) => <Sha512Air as BaseAir<F>>::max_constraint_degree(x),
            Self::CompactSeedSha(x) => <CompactSeedShaAir as BaseAir<F>>::max_constraint_degree(x),
            Self::HmacKeysched(x) => <HmacKeyschedAir as BaseAir<F>>::max_constraint_degree(x),
            Self::Pbkdf2Hmac(x) => <Pbkdf2HmacAir as BaseAir<F>>::max_constraint_degree(x),
            Self::Pbkdf2(x) => <Pbkdf2Air as BaseAir<F>>::max_constraint_degree(x),
            Self::Slip10Hmac(x) => <Slip10HmacAir as BaseAir<F>>::max_constraint_degree(x),
            Self::Slip10(x) => <Slip10Air as BaseAir<F>>::max_constraint_degree(x),
            Self::Ed25519(x) => <Ed25519Air as BaseAir<F>>::max_constraint_degree(x),
            Self::RangeCheckU16(x) => <RangeCheckU16Air as BaseAir<F>>::max_constraint_degree(x),
            Self::Bip39ToSolana(x) => <Bip39ToSolanaAir as BaseAir<F>>::max_constraint_degree(x),
        }
    }
    fn preprocessed_width(&self) -> usize {
        match self {
            Self::Sha512(x) => <Sha512Air as BaseAir<F>>::preprocessed_width(x),
            Self::CompactSeedSha(x) => <CompactSeedShaAir as BaseAir<F>>::preprocessed_width(x),
            Self::HmacKeysched(x) => <HmacKeyschedAir as BaseAir<F>>::preprocessed_width(x),
            Self::Pbkdf2Hmac(x) => <Pbkdf2HmacAir as BaseAir<F>>::preprocessed_width(x),
            Self::Pbkdf2(x) => <Pbkdf2Air as BaseAir<F>>::preprocessed_width(x),
            Self::Slip10Hmac(x) => <Slip10HmacAir as BaseAir<F>>::preprocessed_width(x),
            Self::Slip10(x) => <Slip10Air as BaseAir<F>>::preprocessed_width(x),
            Self::Ed25519(x) => <Ed25519Air as BaseAir<F>>::preprocessed_width(x),
            Self::RangeCheckU16(x) => <RangeCheckU16Air as BaseAir<F>>::preprocessed_width(x),
            Self::Bip39ToSolana(x) => <Bip39ToSolanaAir as BaseAir<F>>::preprocessed_width(x),
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Self::Sha512(x) => <Sha512Air as BaseAir<F>>::preprocessed_trace(x),
            Self::CompactSeedSha(x) => <CompactSeedShaAir as BaseAir<F>>::preprocessed_trace(x),
            Self::HmacKeysched(x) => <HmacKeyschedAir as BaseAir<F>>::preprocessed_trace(x),
            Self::Pbkdf2Hmac(x) => <Pbkdf2HmacAir as BaseAir<F>>::preprocessed_trace(x),
            Self::Pbkdf2(x) => <Pbkdf2Air as BaseAir<F>>::preprocessed_trace(x),
            Self::Slip10Hmac(x) => <Slip10HmacAir as BaseAir<F>>::preprocessed_trace(x),
            Self::Slip10(x) => <Slip10Air as BaseAir<F>>::preprocessed_trace(x),
            Self::Ed25519(x) => <Ed25519Air as BaseAir<F>>::preprocessed_trace(x),
            Self::RangeCheckU16(x) => <RangeCheckU16Air as BaseAir<F>>::preprocessed_trace(x),
            Self::Bip39ToSolana(x) => <Bip39ToSolanaAir as BaseAir<F>>::preprocessed_trace(x),
        }
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Sha512(x) => <Sha512Air as BaseAir<F>>::preprocessed_next_row_columns(x),
            Self::CompactSeedSha(x) => {
                <CompactSeedShaAir as BaseAir<F>>::preprocessed_next_row_columns(x)
            }
            Self::HmacKeysched(x) => {
                <HmacKeyschedAir as BaseAir<F>>::preprocessed_next_row_columns(x)
            }
            Self::Pbkdf2Hmac(x) => <Pbkdf2HmacAir as BaseAir<F>>::preprocessed_next_row_columns(x),
            Self::Pbkdf2(x) => <Pbkdf2Air as BaseAir<F>>::preprocessed_next_row_columns(x),
            Self::Slip10Hmac(x) => <Slip10HmacAir as BaseAir<F>>::preprocessed_next_row_columns(x),
            Self::Slip10(x) => <Slip10Air as BaseAir<F>>::preprocessed_next_row_columns(x),
            Self::Ed25519(x) => <Ed25519Air as BaseAir<F>>::preprocessed_next_row_columns(x),
            Self::RangeCheckU16(x) => {
                <RangeCheckU16Air as BaseAir<F>>::preprocessed_next_row_columns(x)
            }
            Self::Bip39ToSolana(x) => {
                <Bip39ToSolanaAir as BaseAir<F>>::preprocessed_next_row_columns(x)
            }
        }
    }
    fn num_public_values(&self) -> usize {
        match self {
            Self::Sha512(x) => <Sha512Air as BaseAir<F>>::num_public_values(x),
            Self::CompactSeedSha(x) => <CompactSeedShaAir as BaseAir<F>>::num_public_values(x),
            Self::HmacKeysched(x) => <HmacKeyschedAir as BaseAir<F>>::num_public_values(x),
            Self::Pbkdf2Hmac(x) => <Pbkdf2HmacAir as BaseAir<F>>::num_public_values(x),
            Self::Pbkdf2(x) => <Pbkdf2Air as BaseAir<F>>::num_public_values(x),
            Self::Slip10Hmac(x) => <Slip10HmacAir as BaseAir<F>>::num_public_values(x),
            Self::Slip10(x) => <Slip10Air as BaseAir<F>>::num_public_values(x),
            Self::Ed25519(x) => <Ed25519Air as BaseAir<F>>::num_public_values(x),
            Self::RangeCheckU16(x) => <RangeCheckU16Air as BaseAir<F>>::num_public_values(x),
            Self::Bip39ToSolana(x) => <Bip39ToSolanaAir as BaseAir<F>>::num_public_values(x),
        }
    }
}

impl<AB: p3_lookup::InteractionBuilder> Air<AB> for ChainAir
where
    AB::F: Field + Clone + Send + Sync,
{
    fn eval(&self, b: &mut AB) {
        crate::lookup_compat::eval_lookups(self, b);
        match self {
            Self::Sha512(x) => <Sha512Air as Air<AB>>::eval(x, b),
            Self::CompactSeedSha(x) => <CompactSeedShaAir as Air<AB>>::eval(x, b),
            Self::HmacKeysched(x) => <HmacKeyschedAir as Air<AB>>::eval(x, b),
            Self::Pbkdf2Hmac(x) => <Pbkdf2HmacAir as Air<AB>>::eval(x, b),
            Self::Pbkdf2(x) => <Pbkdf2Air as Air<AB>>::eval(x, b),
            Self::Slip10Hmac(x) => <Slip10HmacAir as Air<AB>>::eval(x, b),
            Self::Slip10(x) => <Slip10Air as Air<AB>>::eval(x, b),
            Self::Ed25519(x) => <Ed25519Air as Air<AB>>::eval(x, b),
            Self::RangeCheckU16(x) => <RangeCheckU16Air as Air<AB>>::eval(x, b),
            Self::Bip39ToSolana(x) => <Bip39ToSolanaAir as Air<AB>>::eval(x, b),
        }
    }
}

impl<F: Field> LookupAir<F> for ChainAir {
    fn add_lookup_columns(&mut self) -> Vec<usize> {
        match self {
            Self::Sha512(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::CompactSeedSha(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::HmacKeysched(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::Pbkdf2Hmac(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::Pbkdf2(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::Slip10Hmac(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::Slip10(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::Ed25519(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::RangeCheckU16(x) => LookupAir::<F>::add_lookup_columns(x),
            Self::Bip39ToSolana(x) => LookupAir::<F>::add_lookup_columns(x),
        }
    }
    fn get_lookups(&mut self) -> Vec<Lookup<F>> {
        match self {
            Self::Sha512(x) => LookupAir::<F>::get_lookups(x),
            Self::CompactSeedSha(x) => LookupAir::<F>::get_lookups(x),
            Self::HmacKeysched(x) => LookupAir::<F>::get_lookups(x),
            Self::Pbkdf2Hmac(x) => LookupAir::<F>::get_lookups(x),
            Self::Pbkdf2(x) => LookupAir::<F>::get_lookups(x),
            Self::Slip10Hmac(x) => LookupAir::<F>::get_lookups(x),
            Self::Slip10(x) => LookupAir::<F>::get_lookups(x),
            Self::Ed25519(x) => LookupAir::<F>::get_lookups(x),
            Self::RangeCheckU16(x) => LookupAir::<F>::get_lookups(x),
            Self::Bip39ToSolana(x) => LookupAir::<F>::get_lookups(x),
        }
    }
}

// ─── Off-circuit chain builders ─────────────────────────────────────────

fn compress_off_circuit(h_in: [u64; STATE_WORDS], block_bytes: &[u8; 128]) -> [u8; 64] {
    let block_words = bytes_128_to_words(block_bytes);
    let mut row = vec![0u64; NUM_SHA512_COLS];
    fill_row_u64(h_in, block_words, &mut row);
    h_out_bytes_be(&row)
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

fn sha512_pad_for_hmac(msg: &[u8]) -> [u8; 128] {
    assert!(msg.len() <= 111);
    let mut block = [0u8; 128];
    block[..msg.len()].copy_from_slice(msg);
    block[msg.len()] = 0x80;
    let bit_len = ((128 + msg.len()) as u128) * 8;
    block[112..128].copy_from_slice(&bit_len.to_be_bytes());
    block
}

fn build_sha512_inputs_for_pbkdf2_only(
    salt_plus_int1: &[u8; 12],
    ipad_state_words: [u64; STATE_WORDS],
    opad_state_words: [u64; STATE_WORDS],
    u_chain: &[[u8; 64]],
) -> Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> {
    let mut inputs = Vec::with_capacity(2 * u_chain.len());
    for iter_index in 0..u_chain.len() {
        let inner_msg: Vec<u8> = if iter_index == 0 {
            salt_plus_int1.to_vec()
        } else {
            u_chain[iter_index - 1].to_vec()
        };
        let inner_block_bytes = sha512_pad_for_hmac(&inner_msg);
        inputs.push((ipad_state_words, bytes_128_to_words(&inner_block_bytes)));

        let inner_digest = compress_off_circuit(ipad_state_words, &inner_block_bytes);
        let outer_block_bytes = sha512_pad_for_hmac(&inner_digest);
        inputs.push((opad_state_words, bytes_128_to_words(&outer_block_bytes)));
    }
    inputs
}

fn build_sha512_inputs_for_keysched(key: &[u8]) -> Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> {
    let mut key_padded = [0u8; 128];
    key_padded[..key.len()].copy_from_slice(key);
    let mut ipad_block_bytes = [0u8; 128];
    let mut opad_block_bytes = [0u8; 128];
    for i in 0..128 {
        ipad_block_bytes[i] = key_padded[i] ^ 0x36;
        opad_block_bytes[i] = key_padded[i] ^ 0x5C;
    }
    vec![
        (SHA512_IV, bytes_128_to_words(&ipad_block_bytes)),
        (SHA512_IV, bytes_128_to_words(&opad_block_bytes)),
    ]
}

fn slip10_build_step(key: &[u8], msg: &[u8]) -> [Slip10CompressionInput; 4] {
    let mut key_padded = [0u8; 128];
    key_padded[..key.len()].copy_from_slice(key);

    let mut ipad_block_bytes = [0u8; 128];
    let mut opad_block_bytes = [0u8; 128];
    for i in 0..128 {
        ipad_block_bytes[i] = key_padded[i] ^ 0x36;
        opad_block_bytes[i] = key_padded[i] ^ 0x5C;
    }

    let ipad_state_bytes = compress_off_circuit(SHA512_IV, &ipad_block_bytes);
    let mut ipad_state_words = [0u64; STATE_WORDS];
    for i in 0..STATE_WORDS {
        let mut w = [0u8; 8];
        w.copy_from_slice(&ipad_state_bytes[i * 8..(i + 1) * 8]);
        ipad_state_words[i] = u64::from_be_bytes(w);
    }
    let opad_state_bytes = compress_off_circuit(SHA512_IV, &opad_block_bytes);
    let mut opad_state_words = [0u64; STATE_WORDS];
    for i in 0..STATE_WORDS {
        let mut w = [0u8; 8];
        w.copy_from_slice(&opad_state_bytes[i * 8..(i + 1) * 8]);
        opad_state_words[i] = u64::from_be_bytes(w);
    }

    let inner_msg_block = sha512_pad_for_hmac(msg);
    let inner_digest_bytes = compress_off_circuit(ipad_state_words, &inner_msg_block);

    let outer_msg_block = sha512_pad_for_hmac(&inner_digest_bytes);
    let outer_digest_bytes = compress_off_circuit(opad_state_words, &outer_msg_block);

    // [ipad_pre, inner, opad_pre, outer] per Slip10HmacAir's
    // post-soundness-refactor row layout.
    [
        Slip10CompressionInput {
            h_in_words: SHA512_IV,
            block_bytes: ipad_block_bytes,
            h_out_bytes: ipad_state_bytes,
        },
        Slip10CompressionInput {
            h_in_words: ipad_state_words,
            block_bytes: inner_msg_block,
            h_out_bytes: inner_digest_bytes,
        },
        Slip10CompressionInput {
            h_in_words: SHA512_IV,
            block_bytes: opad_block_bytes,
            h_out_bytes: opad_state_bytes,
        },
        Slip10CompressionInput {
            h_in_words: opad_state_words,
            block_bytes: outer_msg_block,
            h_out_bytes: outer_digest_bytes,
        },
    ]
}

pub(crate) fn build_slip10_chain(
    seed: &[u8; 64],
    path_indices: [u32; 4],
) -> (
    [Slip10CompressionInput; NUM_REAL_SLIP10_ROWS],
    [[u8; 128]; 5],
) {
    let mut step_keys: [[u8; 128]; 5] = [[0u8; 128]; 5];
    step_keys[0][..ED25519_SEED_KEY.len()].copy_from_slice(ED25519_SEED_KEY);

    let master = slip10_build_step(ED25519_SEED_KEY, seed);
    let mut all: Vec<Slip10CompressionInput> = master.to_vec();
    let mut current_output = master[3].h_out_bytes;

    for (path_step_idx, &index_be_value) in path_indices.iter().enumerate() {
        let prev_chain: [u8; 32] = current_output[32..64].try_into().unwrap();
        let prev_priv: [u8; 32] = current_output[0..32].try_into().unwrap();
        step_keys[path_step_idx + 1][..32].copy_from_slice(&prev_chain);
        let mut step_msg = Vec::with_capacity(NONMASTER_MSG_BYTE_LEN);
        step_msg.push(0x00);
        step_msg.extend_from_slice(&prev_priv);
        step_msg.extend_from_slice(&index_be_value.to_be_bytes());
        let step = slip10_build_step(&prev_chain, &step_msg);
        current_output = step[3].h_out_bytes;
        all.extend_from_slice(&step);
    }

    let mut out = [Slip10CompressionInput {
        h_in_words: SHA512_IV,
        block_bytes: [0u8; 128],
        h_out_bytes: [0u8; 64],
    }; NUM_REAL_SLIP10_ROWS];
    out.copy_from_slice(&all);
    (out, step_keys)
}

pub(crate) fn build_sha512_inputs_for_slip10(
    chain: &[Slip10CompressionInput; NUM_REAL_SLIP10_ROWS],
) -> Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> {
    chain
        .iter()
        .map(|input| (input.h_in_words, bytes_128_to_words(&input.block_bytes)))
        .collect()
}

// ─── Public API ─────────────────────────────────────────────────────────

/// Produce a STARK proof that the caller knows a BIP-39 mnemonic
/// whose Solana address (Ed25519 public key, base58-encoded
/// off-circuit) for the standard derivation path `m/44'/501'/0'/0'`
/// is the address embedded in the proof.
///
/// `mnemonic_bytes` is the **UTF-8-encoded mnemonic** — typically the
/// joined-words form (12 or 24 words separated by single spaces).
/// v1 supports any mnemonic byte length ≤ 128 (covers 12-word
/// mnemonics fully; 24-word mnemonics need the long-key path, spec
/// §1.1, not yet wired).
///
/// Returns the postcard-encoded [`Bip39ToSolanaArtifact`]. The proven
/// address is embedded inside; use [`verify`] to extract and validate it.
pub fn prove(
    mnemonic_bytes: &[u8],
    pq_destination_address: &[u8; 32],
    recent_blockhash: &[u8; 32],
    account_index: u32,
    change_index: u32,
) -> Result<Vec<u8>, Plonky3Error> {
    prove_with_iterations(
        mnemonic_bytes,
        pq_destination_address,
        recent_blockhash,
        account_index,
        change_index,
        BIP39_DEFAULT_ITERATIONS,
    )
}

/// Implementation backing [`prove`], parameterized by PBKDF2 iteration
/// count so tests can run the full chain at a small `c` (e.g. 1) in
/// ~1 s. **Production callers must use [`prove`]** with the hard-
/// coded BIP-39 `c = 2048`.
///
/// `account_index` and `change_index` are raw u32s; this wrapper
/// applies SLIP-0010 hardening (`| 0x80000000`) internally before
/// feeding them into the derivation. Pass `0, 0` to recover the
/// default Solana wallet account at `m/44'/501'/0'/0'`.
pub fn prove_with_iterations(
    mnemonic_bytes: &[u8],
    pq_destination_address: &[u8; 32],
    recent_blockhash: &[u8; 32],
    account_index: u32,
    change_index: u32,
    num_iterations: usize,
) -> Result<Vec<u8>, Plonky3Error> {
    prove_inner(
        mnemonic_bytes,
        pq_destination_address,
        recent_blockhash,
        account_index,
        change_index,
        num_iterations,
        ProverOverrides::default(),
    )
}

#[derive(Default)]
struct ProverOverrides<'a> {
    scalar: Option<&'a [u8; 32]>,
    #[cfg(test)]
    boundary: Option<BoundaryMutation>,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BoundaryMutation {
    KeyState,
    KeyRole,
    Seed,
    Child,
    Digest,
}

fn prove_inner(
    mnemonic_bytes: &[u8],
    pq_destination_address: &[u8; 32],
    recent_blockhash: &[u8; 32],
    account_index: u32,
    change_index: u32,
    num_iterations: usize,
    overrides: ProverOverrides<'_>,
) -> Result<Vec<u8>, Plonky3Error> {
    #[cfg(test)]
    let stage_start = std::time::Instant::now();
    if mnemonic_bytes.len() > 128 {
        return Err(Plonky3Error::Input(format!(
            "mnemonic too long: {} bytes (v1 max = 128, see spec §1.1)",
            mnemonic_bytes.len()
        )));
    }
    if !(1..=BIP39_DEFAULT_ITERATIONS).contains(&num_iterations)
        || account_index >= HARDENED_BIT
        || change_index >= HARDENED_BIT
    {
        return Err(Plonky3Error::Input(
            "iterations must be 1..=2048 and path indices must be below 2^31".to_string(),
        ));
    }

    let salt_plus_int1 = bip39_salt_plus_int1();

    // Keysched: ipad_state / opad_state = SHA512(IV, K' ⊕ {ipad, opad}).
    let keysched = generate_keysched_witness::<Val>(mnemonic_bytes);
    let keysched_pv = keysched_public_values(&keysched);

    let read_state_from_pv = |pv: &[Val], pv_offset: usize| -> [u64; STATE_WORDS] {
        let mut state = [0u64; STATE_WORDS];
        for word_index in 0..STATE_WORDS {
            let mut word_value: u64 = 0;
            for limb_index in 0..4 {
                let limb_u32 = pv[pv_offset + word_index * 4 + limb_index].as_canonical_u32();
                word_value |= (limb_u32 as u64) << (limb_index * 16);
            }
            state[word_index] = word_value;
        }
        state
    };
    #[allow(unused_mut)]
    let mut ipad_state_words = read_state_from_pv(&keysched_pv, 0);
    #[allow(unused_mut)]
    let mut opad_state_words = read_state_from_pv(&keysched_pv, STATE_WORDS * 4);
    #[cfg(test)]
    match overrides.boundary {
        Some(BoundaryMutation::KeyState) => ipad_state_words[0] ^= 1,
        Some(BoundaryMutation::KeyRole) => {
            std::mem::swap(&mut ipad_state_words, &mut opad_state_words)
        }
        _ => {}
    }

    // PBKDF2 2048-iteration chain.
    let pbkdf2 = generate_pbkdf2_hmac_witness::<Val>(
        num_iterations,
        ipad_state_words,
        opad_state_words,
        &salt_plus_int1,
    );

    // XOR-fold all U_i into the 64-byte seed.
    let pbkdf2_orchestrator = generate_pbkdf2_air_witness::<Val>(&pbkdf2.u_digests);

    let mut seed_bytes = [0u8; 64];
    for word_index in 0..STATE_WORDS {
        let mut word: u64 = 0;
        for limb_index in 0..4 {
            let limb_field = pbkdf2_orchestrator.seed_packed[word_index * 4 + limb_index];
            let limb_u32 = limb_field.as_canonical_u32();
            word |= (limb_u32 as u64) << (limb_index * 16);
        }
        let bytes = word.to_be_bytes();
        seed_bytes[word_index * 8..(word_index + 1) * 8].copy_from_slice(&bytes);
    }

    #[cfg(test)]
    if overrides.boundary == Some(BoundaryMutation::Seed) {
        seed_bytes[0] ^= 1;
    }
    let path_indices = solana_path_indices(account_index, change_index);
    let (slip10_chain, slip10_step_keys) = build_slip10_chain(&seed_bytes, path_indices);
    let slip10_trace = generate_slip10_hmac_trace::<Val>(slip10_chain, slip10_step_keys);

    #[allow(unused_mut)]
    let mut last_priv: [u8; 32] = slip10_chain[NUM_REAL_SLIP10_ROWS - 1].h_out_bytes[0..32]
        .try_into()
        .expect("32-byte priv slice");
    #[cfg(test)]
    if overrides.boundary == Some(BoundaryMutation::Child) {
        last_priv[0] ^= 1;
    }
    #[allow(unused_mut)]
    let mut slip10_air_witness = generate_slip10_air_witness_private::<Val>(&last_priv);
    #[cfg(test)]
    if overrides.boundary == Some(BoundaryMutation::Digest) {
        use crate::slip10_air::columns::{Slip10AirCols, NUM_SLIP10_AIR_COLS};
        use core::borrow::BorrowMut;
        let cols: &mut Slip10AirCols<Val> =
            slip10_air_witness.trace.values[..NUM_SLIP10_AIR_COLS].borrow_mut();
        let bit = &mut cols.expanded_digest_bits[crate::private_links::digest_bit_index(7, 0)];
        *bit = Val::ONE - *bit;
        let byte = slip10_air_witness.priv_packed[7].as_canonical_u32() ^ 1;
        slip10_air_witness.priv_packed[7] = Val::from_u32(byte);
    }

    // The expansion AIR supplies clamp(SHA512(child_seed)[0..32]).
    let clamped_scalar: [u8; 32] = slip10_air_witness
        .priv_packed
        .iter()
        .map(|v| u8::try_from(v.as_canonical_u32()).expect("scalar byte"))
        .collect::<Vec<_>>()
        .try_into()
        .expect("32 scalar bytes");
    let ed25519_inputs = build_ed25519_inputs(overrides.scalar.unwrap_or(&clamped_scalar));
    let (x_affine, y_affine) = ed25519_inputs.final_accumulator.to_affine();
    let solana_address_bytes = crate::solana_address::encode(x_affine.limbs(), y_affine.limbs())
        .map_err(|e| Plonky3Error::Prove(e.to_string()))?;
    let bip39_to_solana_witness = generate_bip39_to_solana_witness::<Val>(
        &solana_address_bytes,
        pq_destination_address,
        recent_blockhash,
    );

    // Keep the large PBKDF2 sender separate; merge only the 23 small compressions.
    // The small sender pads once to the minimum committed height of 256.
    let sha_pbkdf2_inputs = build_sha512_inputs_for_pbkdf2_only(
        &salt_plus_int1,
        ipad_state_words,
        opad_state_words,
        &pbkdf2.u_digests,
    );
    let sha_pbkdf2_trace = generate_sha512_trace::<Val>(&sha_pbkdf2_inputs);

    let mut sha_small_inputs = build_sha512_inputs_for_keysched(mnemonic_bytes);
    sha_small_inputs.extend(build_sha512_inputs_for_slip10(&slip10_chain));
    sha_small_inputs.push(expansion_compression_input(&last_priv));
    assert_eq!(sha_small_inputs.len(), SMALL_SHA_COMPRESSIONS);
    let sha_small_trace = generate_sha512_trace::<Val>(&sha_small_inputs);

    let airs = private_chain_airs(num_iterations);
    let ext_log_heights = chain_ext_log_heights(num_iterations)?;
    #[cfg(test)]
    let setup_start = {
        println!(
            "stage_witness_seconds={:.6}",
            stage_start.elapsed().as_secs_f64()
        );
        std::time::Instant::now()
    };
    let prover_data = build_public_prover_data(&airs, &ext_log_heights)?;
    #[cfg(test)]
    println!(
        "stage_public_setup_seconds={:.6}",
        setup_start.elapsed().as_secs_f64()
    );
    // Only public preprocessing data crosses from deterministic setup.
    // Every private commitment and PCS mask uses fresh independent entropy.
    let config = make_config();

    let traces = [
        &sha_pbkdf2_trace,
        &sha_small_trace,
        &keysched.trace,
        &pbkdf2.trace,
        &pbkdf2_orchestrator.trace,
        &slip10_trace,
        &slip10_air_witness.trace,
        &ed25519_inputs.ed25519_trace,
        &ed25519_inputs.range_check_trace,
        &bip39_to_solana_witness.trace,
    ];

    let public_values_per_instance = public_values_for_statement(
        &solana_address_bytes,
        pq_destination_address,
        recent_blockhash,
        account_index,
        change_index,
    )?;
    check_instance_layout(
        &airs,
        &traces,
        &public_values_per_instance,
        &ext_log_heights,
    )?;
    let instances = StarkInstance::new_multiple(&airs, &traces, &public_values_per_instance);
    #[cfg(test)]
    let prove_start = std::time::Instant::now();
    let proof = prove_batch(&config, &instances, &prover_data)
        .map_err(|e| Plonky3Error::Prove(format!("{e:?}")))?;

    #[cfg(test)]
    let serialization_start = {
        println!(
            "stage_prove_batch_seconds={:.6}",
            prove_start.elapsed().as_secs_f64()
        );
        std::time::Instant::now()
    };

    let proof_bytes =
        postcard::to_allocvec(&proof).map_err(|e| Plonky3Error::Encode(e.to_string()))?;
    let artifact = Bip39ToSolanaArtifact {
        magic: ARTIFACT_MAGIC,
        artifact_version: ARTIFACT_VERSION,
        proof_engine_version: PROOF_ENGINE_VERSION,
        num_iterations: num_iterations as u32,
        account_index,
        change_index,
        address: solana_address_bytes,
        pq_destination: *pq_destination_address,
        recent_blockhash: *recent_blockhash,
        proof_bytes,
    };
    let encoded = postcard::to_allocvec(&artifact).map_err(|e| Plonky3Error::Encode(e.to_string()));
    #[cfg(test)]
    println!(
        "stage_serialization_seconds={:.6}",
        serialization_start.elapsed().as_secs_f64()
    );
    encoded
}

/// Native setup pins both the public root and the engine's lookup packing.
/// The deterministic configuration must never commit a private witness.
pub(crate) fn build_public_prover_data<A>(
    airs: &[A],
    ext_log_heights: &[usize],
) -> Result<ProverData<Cfg>, Plonky3Error>
where
    A: Air<InteractionSymbolicBuilder<Val, crate::Challenge>>,
{
    if airs.len() != ext_log_heights.len() {
        return Err(Plonky3Error::Setup(
            "public setup instance count mismatch".into(),
        ));
    }
    for (i, (air, &ext_db)) in airs.iter().zip(ext_log_heights).enumerate() {
        if ext_db >= usize::BITS as usize {
            return Err(Plonky3Error::Setup(format!(
                "invalid public setup degree at instance {i}"
            )));
        }
        let base_height = ext_db
            .checked_sub(1)
            .and_then(|bits| 1usize.checked_shl(u32::try_from(bits).ok()?))
            .ok_or_else(|| {
                Plonky3Error::Setup(format!("invalid public setup degree at instance {i}"))
            })?;
        let width = air.preprocessed_width();
        match air.preprocessed_trace() {
            Some(matrix)
                if width != matrix.width() || (width != 0 && matrix.height() != base_height) =>
            {
                return Err(Plonky3Error::Setup(format!(
                    "public setup layout mismatch at instance {i}"
                )));
            }
            None if width != 0 => {
                return Err(Plonky3Error::Setup(format!(
                    "missing preprocessing at instance {i}"
                )));
            }
            _ => {}
        }
    }
    ProverData::from_airs_and_degrees(&make_public_preprocessing_config(), airs, ext_log_heights)
        .map_err(|e| Plonky3Error::Setup(format!("public preprocessing setup failed: {e:?}")))
}

/// Test-only comparison demonstrates that modified tables cannot replace canonical setup.
#[cfg(test)]
fn check_preprocessed_commitment(
    common: &p3_batch_stark::CommonData<Cfg>,
    claimed: &[u8],
) -> Result<(), Plonky3Error> {
    let preprocessed = common
        .preprocessed
        .as_ref()
        .ok_or_else(|| Plonky3Error::Decode("missing canonical preprocessing".into()))?;
    let canonical = postcard::to_allocvec(&preprocessed.commitment)
        .map_err(|e| Plonky3Error::Encode(e.to_string()))?;
    if canonical != claimed {
        return Err(Plonky3Error::Decode(
            "noncanonical preprocessing commitment".into(),
        ));
    }
    Ok(())
}

/// Verify a [`prove`]-produced proof and return the proven 32-byte
/// Solana address, PQ destination address, and recent blockhash on success.
///
/// The address is the **canonical Ed25519 public-key form** (32 bytes).
/// To get the base58 address string a Solana wallet displays, the
/// caller should base58-encode these 32 bytes off-circuit. The verify
/// path does NOT do the base58 encoding because encoding is invertible
/// and verifier-side trivial.
pub fn verify(artifact_bytes: &[u8]) -> Result<([u8; 32], [u8; 32], [u8; 32]), Plonky3Error> {
    verify_with_iterations(artifact_bytes, BIP39_DEFAULT_ITERATIONS)
}

/// Explicit reduced-iteration verifier for component measurements and tests.
pub fn verify_with_iterations(
    artifact_bytes: &[u8],
    expected_c: usize,
) -> Result<([u8; 32], [u8; 32], [u8; 32]), Plonky3Error> {
    #[cfg(test)]
    let decode_start = std::time::Instant::now();
    if !(1..=BIP39_DEFAULT_ITERATIONS).contains(&expected_c) {
        return Err(Plonky3Error::Decode(
            "invalid expected iteration count".into(),
        ));
    }
    let (artifact, trailing): (Bip39ToSolanaArtifact, _) =
        postcard::take_from_bytes(artifact_bytes)
            .map_err(|e| Plonky3Error::Decode(e.to_string()))?;
    if !trailing.is_empty()
        || artifact.magic != ARTIFACT_MAGIC
        || artifact.artifact_version != ARTIFACT_VERSION
        || artifact.proof_engine_version != PROOF_ENGINE_VERSION
        || artifact.num_iterations as usize != expected_c
        || artifact.account_index >= HARDENED_BIT
        || artifact.change_index >= HARDENED_BIT
    {
        return Err(Plonky3Error::Decode(
            "invalid artifact header, profile, or path".into(),
        ));
    }
    // Validate the complete public statement before AIR construction or setup.
    let public_values = public_values_for_statement(
        &artifact.address,
        &artifact.pq_destination,
        &artifact.recent_blockhash,
        artifact.account_index,
        artifact.change_index,
    )?;
    let (proof, trailing): (BatchProof<Cfg>, _) = postcard::take_from_bytes(&artifact.proof_bytes)
        .map_err(|e| Plonky3Error::Decode(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(Plonky3Error::Decode("trailing proof data".into()));
    }
    #[cfg(test)]
    let setup_start = {
        println!(
            "stage_decode_seconds={:.6}",
            decode_start.elapsed().as_secs_f64()
        );
        std::time::Instant::now()
    };
    let airs = private_chain_airs(expected_c);
    let heights = chain_ext_log_heights(expected_c)?;
    let common = build_public_prover_data(&airs, &heights)?.common;
    #[cfg(test)]
    let verify_start = {
        println!(
            "stage_verifier_public_setup_seconds={:.6}",
            setup_start.elapsed().as_secs_f64()
        );
        std::time::Instant::now()
    };
    verify_batch(&make_config(), &airs, &proof, &public_values, &common)
        .map_err(|e| Plonky3Error::Verify(format!("verify_batch rejected: {e:?}")))?;
    #[cfg(test)]
    println!(
        "stage_verify_batch_seconds={:.6}",
        verify_start.elapsed().as_secs_f64()
    );
    Ok((
        artifact.address,
        artifact.pq_destination,
        artifact.recent_blockhash,
    ))
}

fn private_chain_airs(c: usize) -> [ChainAir; 10] {
    let airs = [
        ChainAir::Sha512(Sha512Air::new(2 * c)),
        ChainAir::Sha512(Sha512Air::new(SMALL_SHA_COMPRESSIONS)),
        ChainAir::HmacKeysched(HmacKeyschedAir::new_private()),
        ChainAir::Pbkdf2Hmac(Pbkdf2HmacAir::new_private(c)),
        ChainAir::Pbkdf2(Pbkdf2Air::new_private(c)),
        ChainAir::Slip10Hmac(Slip10HmacAir::new_private()),
        ChainAir::Slip10(Slip10Air::new_private()),
        ChainAir::Ed25519(Ed25519Air::new_private()),
        ChainAir::RangeCheckU16(RangeCheckU16Air::default()),
        ChainAir::Bip39ToSolana(Bip39ToSolanaAir),
    ];
    let expected = [0, 0, 0, 0, 0, 16, 0, 64, 0, 96];
    for (air, count) in airs.iter().zip(expected) {
        assert_eq!(<ChainAir as BaseAir<Val>>::num_public_values(air), count);
    }
    airs
}

fn chain_ext_log_heights(c: usize) -> Result<[usize; 10], Plonky3Error> {
    let rows = [
        2 * c,
        SMALL_SHA_COMPRESSIONS,
        2,
        2 * c,
        c,
        20,
        1,
        256,
        65536,
        1,
    ];
    let mut heights = [0; 10];
    for (height, real) in heights.iter_mut().zip(rows) {
        *height = crate::chain_layout::degree_bits(real)
            .map_err(|e| Plonky3Error::Prove(e.into()))?
            .1;
    }
    Ok(heights)
}

fn public_values_for_statement(
    address: &[u8; 32],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    account: u32,
    change: u32,
) -> Result<[Vec<Val>; 10], Plonky3Error> {
    let (x, y) =
        crate::solana_address::decode(address).map_err(|e| Plonky3Error::Decode(e.to_string()))?;
    let byte_fields = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|&b| Val::from_u32(b as u32))
            .collect::<Vec<_>>()
    };
    let path = solana_path_indices(account, change);
    let path_pv = path
        .into_iter()
        .flat_map(|i| path_index_to_be_byte_pv(i))
        .collect();
    let ed_pv = x
        .iter()
        .chain(y.iter())
        .map(|&b| Val::from_u32(b as u32))
        .collect();
    let composition_pv = byte_fields(
        &[
            address.as_slice(),
            destination.as_slice(),
            blockhash.as_slice(),
        ]
        .concat(),
    );
    Ok([
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        path_pv,
        vec![],
        ed_pv,
        vec![],
        composition_pv,
    ])
}

fn check_instance_layout(
    airs: &[ChainAir],
    traces: &[&RowMajorMatrix<Val>],
    pvs: &[Vec<Val>],
    heights: &[usize],
) -> Result<(), Plonky3Error> {
    if airs.len() != 10 || traces.len() != 10 || pvs.len() != 10 || heights.len() != 10 {
        return Err(Plonky3Error::Prove("chain instance count mismatch".into()));
    }
    for (i, (((air, trace), pv), degree)) in
        airs.iter().zip(traces).zip(pvs).zip(heights).enumerate()
    {
        let n = 1usize << (degree - 1);
        if trace.height() != n
            || trace.width() != <ChainAir as BaseAir<Val>>::width(air)
            || pv.len() != <ChainAir as BaseAir<Val>>::num_public_values(air)
            || n < 2 * (78 + 4 * 2)
        {
            return Err(Plonky3Error::Prove(format!(
                "main/public layout mismatch at instance {i}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_preprocessing_is_reproducible_and_native_packed() {
        let airs = [
            ChainAir::Ed25519(Ed25519Air::default()),
            ChainAir::RangeCheckU16(RangeCheckU16Air::default()),
        ];
        let heights = [
            ext_log_for(NUM_ROWS_PER_SCALAR_MUL),
            ext_log_for(TABLE_HEIGHT),
        ];
        let first = build_public_prover_data(&airs, &heights).unwrap();
        let second = build_public_prover_data(&airs, &heights).unwrap();
        let root =
            postcard::to_allocvec(&first.common.preprocessed.as_ref().unwrap().commitment).unwrap();
        check_preprocessed_commitment(&second.common, &root).unwrap();
        assert_eq!(
            postcard::to_allocvec(&first.common.lookups).unwrap(),
            postcard::to_allocvec(&second.common.lookups).unwrap(),
        );
        let unpacked = p3_lookup::Lookups::<Val>::from_air::<crate::Challenge, _>(&airs[0])
            .expect("canonical AIR lookup tuple widths");
        assert!(
            second.common.lookups[0].len() < unpacked.len(),
            "fixture must exercise same-bus packing"
        );
        let mut corrupted = root;
        corrupted[0] ^= 1;
        assert!(check_preprocessed_commitment(&second.common, &corrupted).is_err());
    }

    // Capture real public matrices while allowing adversarial table edits without
    // changing any production AIR. These tests exercise the root acceptance gate,
    // not a full pipeline proof (small legacy shards still need the padding slice).
    #[derive(Clone)]
    struct PublicTableFixture(RowMajorMatrix<Val>);

    impl BaseAir<Val> for PublicTableFixture {
        fn width(&self) -> usize {
            1
        }
        fn preprocessed_width(&self) -> usize {
            self.0.width()
        }
        fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Val>> {
            Some(self.0.clone())
        }
        fn max_constraint_degree(&self) -> Option<usize> {
            Some(2)
        }
    }

    impl<AB: p3_air::AirBuilder<F = Val>> Air<AB> for PublicTableFixture {
        fn eval(&self, _builder: &mut AB) {}
    }

    #[test]
    fn canonical_verifier_rejects_changed_selectors_basepoint_and_range_table() {
        let fixtures =
            [
                PublicTableFixture(
                    <Ed25519Air as BaseAir<Val>>::preprocessed_trace(&Ed25519Air::default())
                        .unwrap(),
                ),
                PublicTableFixture(
                    <RangeCheckU16Air as BaseAir<Val>>::preprocessed_trace(
                        &RangeCheckU16Air::default(),
                    )
                    .unwrap(),
                ),
            ];
        let heights = [
            ext_log_for(NUM_ROWS_PER_SCALAR_MUL),
            ext_log_for(TABLE_HEIGHT),
        ];
        let honest = build_public_prover_data(&fixtures, &heights).unwrap();
        // Ed25519's row-zero is_clamped selector and first fixed-base limb,
        // followed by the range table's zero entry.
        for (instance, cell) in [(0, 0), (0, 3), (1, 0)] {
            let mut altered = fixtures.clone();
            altered[instance].0.values[cell] += Val::ONE;
            let adversarial = build_public_prover_data(&altered, &heights).unwrap();
            let claimed = postcard::to_allocvec(
                &adversarial.common.preprocessed.as_ref().unwrap().commitment,
            )
            .unwrap();
            assert!(
                check_preprocessed_commitment(&honest.common, &claimed).is_err(),
                "altered public table must not override the honest canonical root"
            );
        }
    }

    #[test]
    fn private_configs_use_fresh_salt_streams() {
        let fixture = [PublicTableFixture(RowMajorMatrix::new(
            vec![Val::ZERO; 256],
            1,
        ))];
        let heights = [ext_log_for(256)];
        let first = ProverData::from_airs_and_degrees(&make_config(), &fixture, &heights).unwrap();
        let second = ProverData::from_airs_and_degrees(&make_config(), &fixture, &heights).unwrap();
        let root = |data: &ProverData<Cfg>| {
            postcard::to_allocvec(&data.common.preprocessed.as_ref().unwrap().commitment).unwrap()
        };
        assert_ne!(
            root(&first),
            root(&second),
            "fresh private configurations must not reuse MMCS salt streams"
        );
    }

    #[test]
    fn public_setup_rejects_layout_mismatch_without_panicking() {
        let fixture = [PublicTableFixture(RowMajorMatrix::new(
            vec![Val::ZERO; 256],
            1,
        ))];
        assert!(build_public_prover_data(&fixture, &[]).is_err());
        assert!(build_public_prover_data(&fixture, &[0]).is_err());
        assert!(build_public_prover_data(&fixture, &[usize::BITS as usize]).is_err());
        assert!(build_public_prover_data(&fixture, &[ext_log_for(512)]).is_err());
    }

    /// End-to-end round-trip at PBKDF2 `c = 1` (so it runs in a couple
    /// seconds). The constraint shape is identical to the production
    /// `c = 2048` instance; only the trace heights for PBKDF2 +
    /// SHA-512 PBKDF2 sender shrink. Validates that the canonical
    /// `prove` / `verify` API works end-to-end for the default
    /// `m/44'/501'/0'/0'` account.
    #[test]
    #[ignore = "expensive full-chain proof; run explicitly after resource gate"]
    fn prove_verify_round_trip_short_mnemonic() {
        let mnemonic: &[u8] = b"abc-test-mnemonic";
        let pq_dest = [0x11; 32];
        let blockhash = [0x22; 32];
        let artifact_bytes = prove_with_iterations(mnemonic, &pq_dest, &blockhash, 0, 0, 1)
            .expect("prove must succeed for short mnemonic");
        let (address, proven_pq_dest, proven_blockhash) =
            verify_with_iterations(&artifact_bytes, 1)
                .expect("verify of an honest prover-produced artifact must succeed");
        // Sanity: 32-byte address is non-zero (an honest scalar mult
        // of a non-zero scalar against the Ed25519 base produces a
        // non-identity point — its y_A would only be all-zero by
        // astronomical coincidence).
        let any_nonzero = address.iter().any(|&b| b != 0);
        assert!(
            any_nonzero,
            "proven Solana address is all zeros (suspicious)"
        );
        assert_eq!(proven_pq_dest, pq_dest);
        assert_eq!(proven_blockhash, blockhash);
    }

    /// Same round-trip as `prove_verify_round_trip_short_mnemonic`, but
    /// derives a non-default account / change pair (`m/44'/501'/5'/2'`).
    /// Confirms the path-index plumbing actually varies the proven
    /// address and that committed `account'` / `change'` bytes reach
    /// the verifier intact.
    #[test]
    #[ignore = "expensive full-chain proof; run explicitly after resource gate"]
    fn prove_verify_round_trip_non_default_account_change() {
        let mnemonic: &[u8] = b"abc-test-mnemonic";
        let pq_dest = [0x11; 32];
        let blockhash = [0x22; 32];

        let default_artifact = prove_with_iterations(mnemonic, &pq_dest, &blockhash, 0, 0, 1)
            .expect("prove must succeed for default account");
        let (default_address, _, _) = verify_with_iterations(&default_artifact, 1)
            .expect("verify default-account artifact must succeed");

        let varied_artifact = prove_with_iterations(mnemonic, &pq_dest, &blockhash, 5, 2, 1)
            .expect("prove must succeed for account=5 change=2");
        let (varied_address, proven_pq_dest, proven_blockhash) =
            verify_with_iterations(&varied_artifact, 1)
                .expect("verify non-default-account artifact must succeed");

        assert_eq!(proven_pq_dest, pq_dest);
        assert_eq!(proven_blockhash, blockhash);
        assert_ne!(
            default_address, varied_address,
            "different (account', change') must derive a different address"
        );
    }

    /// Tampering with the proof bytes must cause `verify` to fail.
    #[test]
    #[ignore = "expensive full-chain proof; run explicitly after resource gate"]
    fn verify_rejects_corrupted_proof_bytes() {
        let mnemonic: &[u8] = b"tamper-test-mnemonic";
        let artifact_bytes = prove_with_iterations(mnemonic, &[0; 32], &[0; 32], 0, 0, 1)
            .expect("prove must succeed");

        // Postcard-decode, flip a byte in the inner proof, re-encode.
        let mut artifact: Bip39ToSolanaArtifact = postcard::from_bytes(&artifact_bytes).unwrap();
        let mid = artifact.proof_bytes.len() / 2;
        artifact.proof_bytes[mid] ^= 0xFF;
        let bad_bytes = postcard::to_allocvec(&artifact).unwrap();

        let result = verify_with_iterations(&bad_bytes, 1);
        assert!(
            result.is_err(),
            "corrupted proof must be rejected; got {:?}",
            result
        );
    }
}

#[cfg(test)]
mod corrected_tests {
    use super::*;
    use crate::corrected_fixture_data::FIXTURES;
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};
    use sha2::{Digest, Sha512};

    // This reference never calls adapter hashes, witnesses, or address helpers.
    fn hmac(key: &[u8], message: &[u8]) -> [u8; 64] {
        let mut padded = [0u8; 128];
        assert!(key.len() <= padded.len());
        padded[..key.len()].copy_from_slice(key);
        let mut inner = Sha512::new();
        inner.update(padded.map(|b| b ^ 0x36));
        inner.update(message);
        let mut outer = Sha512::new();
        outer.update(padded.map(|b| b ^ 0x5c));
        outer.update(inner.finalize());
        outer.finalize().into()
    }

    #[test]
    fn independent_reference_matches_all_public_synthetic_fixtures() {
        let mut production_parities = [false; 2];
        for fixture in FIXTURES {
            let mut u = hmac(fixture.mnemonic, b"mnemonic\0\0\0\x01");
            let mut seed = u;
            for _ in 1..fixture.c {
                u = hmac(fixture.mnemonic, &u);
                for (acc, byte) in seed.iter_mut().zip(u) {
                    *acc ^= byte;
                }
            }
            assert_eq!(seed, fixture.seed);
            let mut key = hmac(b"ed25519 seed", &seed);
            for index in [44, 501, fixture.account, fixture.change] {
                let mut message = vec![0];
                message.extend_from_slice(&key[..32]);
                message.extend_from_slice(&(index | 0x80000000).to_be_bytes());
                key = hmac(&key[32..], &message);
            }
            assert_eq!(&key[..32], &fixture.child);
            let digest = Sha512::digest(&key[..32]);
            let mut scalar: [u8; 32] = digest[..32].try_into().unwrap();
            scalar[0] &= 248;
            scalar[31] = (scalar[31] & 127) | 64;
            assert_eq!(scalar, fixture.scalar);
            let expected = (ED25519_BASEPOINT_POINT * Scalar::from_bytes_mod_order(scalar))
                .compress()
                .to_bytes();
            assert_eq!(expected, fixture.address);
            let (x, y) = crate::solana_address::decode(&expected).unwrap();
            assert_eq!(crate::solana_address::encode(&x, &y).unwrap(), expected);
            let mut raw_clamped = fixture.child;
            raw_clamped[0] &= 248;
            raw_clamped[31] = (raw_clamped[31] & 127) | 64;
            let wrong = (ED25519_BASEPOINT_POINT * Scalar::from_bytes_mod_order(raw_clamped))
                .compress()
                .to_bytes();
            assert_ne!(wrong, expected);
            if fixture.c == 2048 {
                production_parities[(expected[31] >> 7) as usize] = true;
            }
            if expected[31] & 128 != 0 {
                assert_ne!(y, expected);
            }
        }
        assert_eq!(production_parities, [true, true]);
    }

    fn empty_artifact() -> Bip39ToSolanaArtifact {
        Bip39ToSolanaArtifact {
            magic: ARTIFACT_MAGIC,
            artifact_version: ARTIFACT_VERSION,
            proof_engine_version: PROOF_ENGINE_VERSION,
            num_iterations: 1,
            account_index: 0,
            change_index: 0,
            address: FIXTURES[0].address,
            pq_destination: [17; 32],
            recent_blockhash: [34; 32],
            proof_bytes: vec![],
        }
    }

    #[test]
    fn public_schema_has_only_fixed_public_statement_and_proof() {
        #[derive(Serialize, Deserialize)]
        struct PublicSchema {
            magic: [u8; 8],
            artifact_version: u32,
            proof_engine_version: u32,
            num_iterations: u32,
            account_index: u32,
            change_index: u32,
            address: [u8; 32],
            pq_destination: [u8; 32],
            recent_blockhash: [u8; 32],
            proof_bytes: Vec<u8>,
        }
        let bytes = postcard::to_allocvec(&empty_artifact()).unwrap();
        let (public, tail): (PublicSchema, _) = postcard::take_from_bytes(&bytes).unwrap();
        assert!(tail.is_empty());
        assert_eq!(postcard::to_allocvec(&public).unwrap(), bytes);
        let pvs = public_values_for_statement(
            &public.address,
            &public.pq_destination,
            &public.recent_blockhash,
            public.account_index,
            public.change_index,
        )
        .unwrap();
        assert_eq!(
            pvs.iter().map(Vec::len).collect::<Vec<_>>(),
            [0, 0, 0, 0, 0, 16, 0, 64, 0, 96]
        );
        // The old public seed and scalar slots directly exposed synthetic secrets.
        let old_seed_limbs: Vec<u16> = FIXTURES[0]
            .seed
            .chunks_exact(8)
            .flat_map(|word| {
                let value = u64::from_be_bytes(word.try_into().unwrap());
                (0..4).map(move |limb| (value >> (16 * limb)) as u16)
            })
            .collect();
        let extracted_seed: Vec<u8> = old_seed_limbs
            .chunks_exact(4)
            .flat_map(|limbs| {
                let word = limbs
                    .iter()
                    .enumerate()
                    .fold(0u64, |a, (i, l)| a | ((*l as u64) << (16 * i)));
                word.to_be_bytes()
            })
            .collect();
        assert_eq!(extracted_seed, FIXTURES[0].seed);
        assert_eq!(bytes.len(), 8 + 1 + 2 + 1 + 1 + 1 + 96 + 1);
        assert!(pvs[..5].iter().all(Vec::is_empty));
        assert!(pvs[6].is_empty());
        assert_eq!(pvs[7].len(), 64);
    }

    #[test]
    fn combined_profile_rejects_prior_artifacts_before_native_decoding() {
        for version in 2..=8 {
            let mut artifact = empty_artifact();
            artifact.artifact_version = version;
            artifact.proof_bytes = vec![255];
            let bytes = postcard::to_allocvec(&artifact).unwrap();
            let error = verify_with_iterations(&bytes, 1).unwrap_err().to_string();
            assert!(error.contains("header"), "{error}");
        }
    }

    #[test]
    fn headers_and_inputs_reject_invalid_metadata_before_setup() {
        for c in [0, 2049, usize::MAX] {
            assert!(prove_with_iterations(b"x", &[0; 32], &[0; 32], 0, 0, c).is_err());
            assert!(verify_with_iterations(&[], c).is_err());
        }
        for (a, b) in [(0x80000000, 0), (0, 0x80000000)] {
            assert!(prove_with_iterations(b"x", &[0; 32], &[0; 32], a, b, 1).is_err());
        }
        assert!(prove_with_iterations(&[0; 129], &[0; 32], &[0; 32], 0, 0, 1).is_err());
        for mutation in 0..8 {
            let mut artifact = empty_artifact();
            match mutation {
                0 => artifact.magic[0] ^= 1,
                1 => artifact.artifact_version += 1,
                2 => artifact.proof_engine_version += 1,
                3 => artifact.num_iterations = 2,
                4 => artifact.account_index = 0x80000000,
                5 => artifact.change_index = 0x80000000,
                6 => artifact.address = [255; 32],
                _ => artifact.proof_bytes = vec![255],
            }
            assert!(verify_with_iterations(&postcard::to_allocvec(&artifact).unwrap(), 1).is_err());
        }
        let mut bytes = postcard::to_allocvec(&empty_artifact()).unwrap();
        bytes.push(0);
        assert!(verify_with_iterations(&bytes, 1).is_err());
        let reduced = postcard::to_allocvec(&empty_artifact()).unwrap();
        let rejection = verify(&reduced).unwrap_err().to_string();
        assert!(
            rejection.contains("header"),
            "production must reject reduced metadata before proof decoding: {rejection}"
        );
    }

    #[test]
    fn masked_lookup_profile_rejects_unmasked_headers_before_proof_decoding() {
        for version in 2..=7 {
            let mut artifact = empty_artifact();
            artifact.artifact_version = version;
            artifact.proof_engine_version = 800;
            let error = verify_with_iterations(&postcard::to_allocvec(&artifact).unwrap(), 1)
                .unwrap_err()
                .to_string();
            assert!(error.contains("header"), "{error}");
        }
        let mut artifact = empty_artifact();
        artifact.proof_engine_version = 800;
        let error = verify_with_iterations(&postcard::to_allocvec(&artifact).unwrap(), 1)
            .unwrap_err()
            .to_string();
        assert!(error.contains("header"), "{error}");
    }

    #[test]
    #[ignore = "requires a retained unmasked artifact; run under the bounded supervisor"]
    fn masked_lookup_profile_rejects_retagged_legacy_proof() {
        let path = std::env::var("SHORSTOP_LEGACY_ARTIFACT_PATH")
            .expect("set the retained released-0.8.0 artifact path");
        let bytes = std::fs::read(path).unwrap();
        let mut old: Bip39ToSolanaArtifact = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(old.artifact_version, 2);
        assert_eq!(old.proof_engine_version, 800);
        let c = old.num_iterations as usize;
        assert!(verify_with_iterations(&bytes, c).is_err());
        old.artifact_version = ARTIFACT_VERSION;
        old.proof_engine_version = PROOF_ENGINE_VERSION;
        let retagged = postcard::to_allocvec(&old).unwrap();
        assert!(verify_with_iterations(&retagged, c).is_err());
    }

    #[test]
    fn merged_small_sha_selector_has_exactly_23_real_rows() {
        assert_eq!(SMALL_SHA_COMPRESSIONS, 23);
        let air = &private_chain_airs(2048)[1];
        let prep = <ChainAir as BaseAir<Val>>::preprocessed_trace(air).unwrap();
        assert_eq!(prep.height(), 256);
        assert_eq!(prep.values.iter().filter(|&&v| v == Val::ONE).count(), 23);
        assert!(prep.values[23..].iter().all(|&v| v == Val::ZERO));
        assert_eq!(
            <ChainAir as BaseAir<Val>>::max_constraint_degree(air),
            Some(3)
        );
    }

    #[test]
    fn chain_preserves_main_next_row_declarations() {
        for air in private_chain_airs(2048) {
            let declared = <ChainAir as BaseAir<Val>>::main_next_row_columns(&air);
            let expected = match &air {
                ChainAir::Sha512(_) => Vec::new(),
                ChainAir::CompactSeedSha(x) => {
                    <CompactSeedShaAir as BaseAir<Val>>::main_next_row_columns(x)
                }
                ChainAir::HmacKeysched(x) => {
                    <HmacKeyschedAir as BaseAir<Val>>::main_next_row_columns(x)
                }
                ChainAir::Pbkdf2Hmac(x) => {
                    <Pbkdf2HmacAir as BaseAir<Val>>::main_next_row_columns(x)
                }
                ChainAir::Pbkdf2(x) => <Pbkdf2Air as BaseAir<Val>>::main_next_row_columns(x),
                ChainAir::Slip10Hmac(x) => {
                    <Slip10HmacAir as BaseAir<Val>>::main_next_row_columns(x)
                }
                ChainAir::Slip10(x) => <Slip10Air as BaseAir<Val>>::main_next_row_columns(x),
                ChainAir::Ed25519(x) => <Ed25519Air as BaseAir<Val>>::main_next_row_columns(x),
                ChainAir::RangeCheckU16(x) => {
                    <RangeCheckU16Air as BaseAir<Val>>::main_next_row_columns(x)
                }
                ChainAir::Bip39ToSolana(x) => {
                    <Bip39ToSolanaAir as BaseAir<Val>>::main_next_row_columns(x)
                }
            };
            assert_eq!(declared, expected);
        }
        assert_eq!(
            <Sha512Air as BaseAir<Val>>::main_next_row_columns(&Sha512Air::new(
                SMALL_SHA_COMPRESSIONS
            )),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn private_layout_counts_and_heights_cover_small_and_production_profiles() {
        for c in [1, 2, 3, 127, 128, 129, 2048] {
            let airs = private_chain_airs(c);
            let heights = chain_ext_log_heights(c).unwrap();
            let real = [
                2 * c,
                SMALL_SHA_COMPRESSIONS,
                2,
                2 * c,
                c,
                20,
                1,
                256,
                65536,
                1,
            ];
            for (i, air) in airs.iter().enumerate() {
                let prep = <ChainAir as BaseAir<Val>>::preprocessed_trace(air).unwrap();
                assert_eq!(prep.height(), crate::chain_layout::trace_height(real[i]));
                assert_eq!(heights[i], prep.height().trailing_zeros() as usize + 1);
            }
        }
    }

    #[test]
    #[ignore = "expensive corrected production proof; run explicitly after resource gate"]
    fn corrected_production_public_api_fixture() {
        let f = FIXTURES.iter().find(|f| f.c == 2048).unwrap();
        let bytes = prove(f.mnemonic, &[17; 32], &[34; 32], f.account, f.change).unwrap();
        assert_eq!(verify(&bytes).unwrap(), (f.address, [17; 32], [34; 32]));
    }

    #[test]
    #[ignore = "expensive corrected reduced proof; run explicitly after resource gate"]
    fn corrected_reduced_fixture_and_public_statement_tampering() {
        for f in FIXTURES.iter().filter(|f| f.c == 1).take(2) {
            let bytes =
                prove_with_iterations(f.mnemonic, &[17; 32], &[34; 32], f.account, f.change, 1)
                    .unwrap();
            assert_eq!(
                verify_with_iterations(&bytes, 1).unwrap(),
                (f.address, [17; 32], [34; 32])
            );
            for mutation in 0..7 {
                let mut artifact: Bip39ToSolanaArtifact = postcard::from_bytes(&bytes).unwrap();
                match mutation {
                    0 => artifact.address[0] ^= 1,
                    1 => artifact.address[31] ^= 128,
                    2 => artifact.pq_destination[0] ^= 1,
                    3 => artifact.recent_blockhash[0] ^= 1,
                    4 => artifact.account_index ^= 1,
                    5 => artifact.change_index ^= 1,
                    _ => artifact.num_iterations = 2,
                }
                assert!(
                    verify_with_iterations(&postcard::to_allocvec(&artifact).unwrap(), 1).is_err()
                );
            }
        }
    }

    #[test]
    #[ignore = "expensive adversarial private-link proofs; run explicitly after resource gate"]
    fn honest_expansion_rejects_regenerated_ed25519_with_substituted_scalar() {
        let f = &FIXTURES[0];
        let mut unrelated = f.scalar;
        unrelated[7] ^= 1;
        let mut swapped = f.scalar;
        swapped.swap(5, 6);
        let mut raw_child_clamped = f.child;
        raw_child_clamped[0] &= 248;
        raw_child_clamped[31] = (raw_child_clamped[31] & 127) | 64;
        for (case, replacement) in [
            ("unrelated", unrelated),
            ("swapped", swapped),
            ("raw-child-clamped", raw_child_clamped),
        ] {
            assert_ne!(replacement, f.scalar);
            // Rebuild every dependent Ed25519 witness and claimed affine output.
            // Only the expansion producer remains honest.
            let result = std::panic::catch_unwind(|| {
                prove_inner(
                    f.mnemonic,
                    &[17; 32],
                    &[34; 32],
                    f.account,
                    f.change,
                    1,
                    ProverOverrides {
                        scalar: Some(&replacement),
                        ..Default::default()
                    },
                )
            });
            if let Ok(Ok(bytes)) = result {
                assert!(
                    verify_with_iterations(&bytes, 1).is_err(),
                    "honest verifier accepted {case} Ed25519 scalar"
                );
            }
        }
    }
    #[test]
    #[ignore = "expensive adversarial private-link proofs; run explicitly after resource gate"]
    fn honest_producers_reject_regenerated_consumers_at_every_private_boundary() {
        let f = &FIXTURES[0];
        for boundary in [
            BoundaryMutation::KeyState,
            BoundaryMutation::KeyRole,
            BoundaryMutation::Seed,
            BoundaryMutation::Child,
            BoundaryMutation::Digest,
        ] {
            let result = std::panic::catch_unwind(|| {
                prove_inner(
                    f.mnemonic,
                    &[17; 32],
                    &[34; 32],
                    f.account,
                    f.change,
                    1,
                    ProverOverrides {
                        boundary: Some(boundary),
                        ..Default::default()
                    },
                )
            });
            if let Ok(Ok(bytes)) = result {
                assert!(
                    verify_with_iterations(&bytes, 1).is_err(),
                    "honest verifier accepted mismatched {boundary:?} boundary"
                );
            }
        }
    }

    #[test]
    #[ignore = "expensive component proof; run explicitly after resource gate"]
    fn public_component_proof_cannot_select_production_boundary_mode() {
        let f = &FIXTURES[0];
        let inputs = crate::ed25519_air::prove_verify_helpers::build_batched_inputs(&f.scalar);
        let pp = build_public_prover_data(&inputs.airs, &[9, 17]).unwrap();
        let traces = [&inputs.ed25519_trace, &inputs.range_check_trace];
        let pvs = [inputs.ed25519_public_values.clone(), vec![]];
        let instances = StarkInstance::new_multiple(&inputs.airs, &traces, &pvs);
        let proof = prove_batch(&make_config(), &instances, &pp).unwrap();
        let mut artifact = empty_artifact();
        artifact.proof_bytes = postcard::to_allocvec(&proof).unwrap();
        assert!(verify_with_iterations(&postcard::to_allocvec(&artifact).unwrap(), 1).is_err());
    }
}
