//! Split prove/verify benchmarks with persistent proof artifacts.
//!
//! Each `*_split_prove_*` test runs the prover and writes the encoded
//! proof bytes to `<repo>/benchmarks/proofs/<name>.proof.bin`; the
//! matching `*_split_verify_*` test reads that file and runs the
//! verifier. Each test is `#[ignore]` so default `cargo test` skips
//! them; `scripts/bench_plonky3_split.py` invokes them under
//! `/usr/bin/time -l` to measure prover and verifier time/RSS in
//! isolation.
//!
//! Proof artifacts persist across runs (so the verifier can be
//! re-benched without re-proving). Re-running the prover overwrites
//! the file.

#![cfg(test)]

use std::fs;
use std::path::PathBuf;

// ── Persistent artifact path ─────────────────────────────────────────────

/// Repo-root `benchmarks/proofs/` resolved from the crate manifest dir.
/// Three `..` hops: `plonky3-adapter` → `mopro` → `libs` → repo root.
fn proof_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../benchmarks/proofs")
        .join(format!("{name}.proof.bin"))
}

fn write_proof_artifact(name: &str, bytes: &[u8]) {
    let path = proof_path(name);
    fs::create_dir_all(path.parent().unwrap()).expect("create proofs dir");
    fs::write(&path, bytes).expect("write proof artifact");
    eprintln!(
        "[bench-split] wrote {} bytes -> {}",
        bytes.len(),
        path.display()
    );
}

fn read_proof_artifact(name: &str) -> Vec<u8> {
    let path = proof_path(name);
    fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "failed to read proof artifact at {} ({}). \
             Run the matching `*_split_prove_*` test first.",
            path.display(),
            e
        )
    })
}

// ── SHA-512 single-table prove/verify ────────────────────────────────────

macro_rules! sha512_split_test {
    ($prove_fn:ident, $verify_fn:ident, $n:expr, $name:literal) => {
        #[test]
        #[ignore]
        fn $prove_fn() {
            let proof = crate::prove_sha512_compressions($n).expect("prove");
            write_proof_artifact($name, &proof);
        }

        #[test]
        #[ignore]
        fn $verify_fn() {
            let bytes = read_proof_artifact($name);
            assert!(
                crate::verify_sha512_compressions(&bytes).expect("verify decode"),
                "verifier rejected the persisted proof for {}",
                $name
            );
        }
    };
}

sha512_split_test!(sha512_split_prove_1,    sha512_split_verify_1,    1,    "sha512_n1");
sha512_split_test!(sha512_split_prove_2,    sha512_split_verify_2,    2,    "sha512_n2");
sha512_split_test!(sha512_split_prove_4,    sha512_split_verify_4,    4,    "sha512_n4");
sha512_split_test!(sha512_split_prove_8,    sha512_split_verify_8,    8,    "sha512_n8");
sha512_split_test!(sha512_split_prove_16,   sha512_split_verify_16,   16,   "sha512_n16");
sha512_split_test!(sha512_split_prove_256,  sha512_split_verify_256,  256,  "sha512_n256");
sha512_split_test!(sha512_split_prove_1024, sha512_split_verify_1024, 1024, "sha512_n1024");
sha512_split_test!(sha512_split_prove_2048, sha512_split_verify_2048, 2048, "sha512_n2048");
sha512_split_test!(sha512_split_prove_4096, sha512_split_verify_4096, 4096, "sha512_n4096");
sha512_split_test!(sha512_split_prove_4098, sha512_split_verify_4098, 4098, "sha512_n4098");
sha512_split_test!(sha512_split_prove_8192, sha512_split_verify_8192, 8192, "sha512_n8192");

// ── Ed25519 batched (Ed25519 + RangeCheckU16) prove/verify ──────────────
//
// Uses `p3_batch_stark::prove_batch` / `verify_batch`. The artifact
// captures (public values, encoded BatchProof) so the verifier can be
// re-run without re-generating the witness trace.

use p3_batch_stark::{prove_batch, verify_batch, BatchProof, Commitment, ProverData, StarkInstance};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};

use crate::batched_air::BatchedAir;
use crate::ed25519_air::air::Ed25519Air;
use crate::ed25519_air::prove_verify_helpers::build_batched_inputs;
use crate::ed25519_air::prove_verify_tests::{
    ED25519_EXT_TRACE_LOG_HEIGHT, RANGE_CHECK_EXT_TABLE_LOG_HEIGHT,
};
use crate::range_check_u16_air::air::RangeCheckU16Air;
use crate::{Cfg, Val, make_config};

const ED25519_BENCH_NAME: &str = "ed25519_n1";

/// Self-contained artifact for cross-process Ed25519 batch verification.
///
/// `verify_batch` takes a `CommonData` argument (the verification key)
/// that includes the global preprocessed commitment. With our hiding
/// MMCS, the preprocessed commit is randomly salted at commit time, so
/// the verifier process can't reproduce the prover's commitment by
/// re-running `from_airs_and_degrees`. We serialize the commitment into
/// the artifact so the verifier can plug it into its reconstructed
/// `CommonData` and verify without recomputing it.
///
/// Lookup metadata in `CommonData` is deterministic from the AIRs and
/// is reconstructed verbatim on the verifier side; only the salted
/// preprocessed commitment needs to ride along.
#[derive(Serialize, Deserialize)]
struct Ed25519Artifact {
    /// Canonical-u32 public values; `Vec<Val>` rebuilt on the verifier.
    public_values: Vec<u32>,
    /// Postcard-encoded `Commitment<Cfg>` of the global preprocessed
    /// trace (Ed25519 base-point multiples + u16 range-check table).
    preprocessed_commitment: Vec<u8>,
    /// Postcard-encoded `BatchProof<Cfg>`.
    proof_bytes: Vec<u8>,
}

/// Same scalar shape as `prove_verify_tests::sample_clamped_scalar` —
/// keeps the bench input deterministic across runs (same proof size,
/// same artifact path).
fn ed25519_bench_scalar() -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0] = 0xF8;
    s[1] = 0x12;
    s[15] = 0x9A;
    s[20] = 0x7C;
    s[31] = 0x40;
    s
}

#[test]
#[ignore]
fn ed25519_split_prove_1() {
    let scalar = ed25519_bench_scalar();
    let mut inputs = build_batched_inputs(&scalar);

    let config = make_config();
    let prover_data = ProverData::from_airs_and_degrees(
        &config,
        &mut inputs.airs,
        &[ED25519_EXT_TRACE_LOG_HEIGHT, RANGE_CHECK_EXT_TABLE_LOG_HEIGHT],
    );
    let traces = [&inputs.ed25519_trace, &inputs.range_check_trace];
    let public_values_per_instance =
        [inputs.ed25519_public_values.clone(), Vec::<Val>::new()];

    let common = &prover_data.common;
    let instances =
        StarkInstance::new_multiple(&inputs.airs, &traces, &public_values_per_instance, common);
    let proof = prove_batch(&config, &instances, &prover_data);

    let proof_bytes =
        postcard::to_allocvec(&proof).expect("postcard serialize BatchProof");
    let public_values: Vec<u32> = inputs
        .ed25519_public_values
        .iter()
        .map(|f| f.as_canonical_u32())
        .collect();
    let preprocessed_commitment = postcard::to_allocvec(
        &prover_data
            .common
            .preprocessed
            .as_ref()
            .expect("Ed25519 batch must have preprocessed commitment")
            .commitment,
    )
    .expect("postcard serialize preprocessed Commitment");

    let artifact = Ed25519Artifact {
        public_values,
        preprocessed_commitment,
        proof_bytes,
    };
    let bytes = postcard::to_allocvec(&artifact).expect("postcard serialize artifact");
    write_proof_artifact(ED25519_BENCH_NAME, &bytes);
}

#[test]
#[ignore]
fn ed25519_split_verify_1() {
    let bytes = read_proof_artifact(ED25519_BENCH_NAME);
    let artifact: Ed25519Artifact =
        postcard::from_bytes(&bytes).expect("postcard deserialize artifact");
    let proof: BatchProof<Cfg> =
        postcard::from_bytes(&artifact.proof_bytes).expect("postcard deserialize BatchProof");

    // Verifier setup: AIRs + degrees + common. No trace generation —
    // the artifact carries the public values so the verifier never
    // touches the witness path.
    let mut airs = [
        BatchedAir::Ed25519(Ed25519Air::default()),
        BatchedAir::RangeCheckU16(RangeCheckU16Air::default()),
    ];
    let config = make_config();
    let mut prover_data = ProverData::from_airs_and_degrees(
        &config,
        &mut airs,
        &[ED25519_EXT_TRACE_LOG_HEIGHT, RANGE_CHECK_EXT_TABLE_LOG_HEIGHT],
    );
    // Override the preprocessed commitment with the prover's: with
    // hiding MMCS the in-process recommit produces a different (salted)
    // root, so the verifier loads the prover's root from the artifact.
    let pp_commit: Commitment<Cfg> = postcard::from_bytes(&artifact.preprocessed_commitment)
        .expect("postcard deserialize preprocessed Commitment");
    prover_data
        .common
        .preprocessed
        .as_mut()
        .expect("Ed25519 batch must have preprocessed commitment")
        .commitment = pp_commit;
    let common = &prover_data.common;

    let ed25519_pvs: Vec<Val> = artifact
        .public_values
        .iter()
        .map(|&u| Val::from_u32(u))
        .collect();
    let public_values = vec![ed25519_pvs, Vec::<Val>::new()];

    verify_batch(&config, &airs, &proof, &public_values, common)
        .expect("verifier rejected the persisted Ed25519 proof");
}

// ── PBKDF2-HMAC-SHA512 batched (Sha512 + HmacKeysched + Pbkdf2Hmac) ────
//
// Production-shape benchmark: BIP-39 c = 2048 iterations + the
// keyschedule pre-compute. Total SHA-512 compressions = 2 (keysched)
// + 4096 (pbkdf2) = 4098, slightly larger than the existing
// `sha512_n4096` bench. Run under `/usr/bin/time -l` via the bench
// script to measure prover/verifier time + RSS in isolation.

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::Field;
use p3_lookup::lookup_traits::Lookup;
use p3_lookup::LookupAir;
use p3_matrix::dense::RowMajorMatrix;

use crate::hmac_air::keysched::{
    generate_keysched_witness, public_values as keysched_public_values, HmacKeyschedAir,
    KEYSCHED_TRACE_HEIGHT,
};
use crate::hmac_air::pbkdf2_hmac::{
    bip39_salt_plus_int1, generate_pbkdf2_hmac_witness, Pbkdf2HmacAir,
    BIP39_DEFAULT_ITERATIONS,
};
use crate::hmac_air::slip10_hmac::{
    generate_slip10_hmac_trace, Slip10CompressionInput, Slip10HmacAir, NUM_REAL_SLIP10_ROWS,
    SLIP10_TRACE_HEIGHT,
};
use crate::pbkdf2_air::air::Pbkdf2Air;
use crate::pbkdf2_air::generation::generate_pbkdf2_air_witness;
use crate::slip10_air::air::Slip10Air;
use crate::slip10_air::generation::generate_slip10_air_witness;
use crate::ed25519_air::constants::NUM_ROWS_PER_SCALAR_MUL;
use crate::range_check_u16_air::constants::TABLE_HEIGHT;
use crate::sha512_air::air::Sha512Air;
use crate::sha512_air::columns::NUM_SHA512_COLS;
use crate::sha512_air::constants::{BLOCK_WORDS, SHA512_IV, STATE_WORDS};
use crate::sha512_air::generation::{
    fill_row_u64, generate_trace as generate_sha512_trace, h_out_bytes_be,
};

/// Test-local enum so the bench can stuff the AIR variants into
/// one heterogeneous `prove_batch` slice. Will fold into the
/// production `BatchedAir` enum in Phase 5.
#[derive(Clone)]
enum Pbkdf2BenchAir {
    Sha512(Sha512Air),
    HmacKeysched(HmacKeyschedAir),
    Pbkdf2Hmac(Pbkdf2HmacAir),
    Pbkdf2(Pbkdf2Air),
    Slip10Hmac(Slip10HmacAir),
    Slip10(Slip10Air),
    Ed25519(Ed25519Air),
    RangeCheckU16(RangeCheckU16Air),
}

impl<F: PrimeCharacteristicRing + Clone + Send + Sync> BaseAir<F> for Pbkdf2BenchAir {
    fn width(&self) -> usize {
        match self {
            Self::Sha512(inner) => <Sha512Air as BaseAir<F>>::width(inner),
            Self::HmacKeysched(inner) => <HmacKeyschedAir as BaseAir<F>>::width(inner),
            Self::Pbkdf2Hmac(inner) => <Pbkdf2HmacAir as BaseAir<F>>::width(inner),
            Self::Pbkdf2(inner) => <Pbkdf2Air as BaseAir<F>>::width(inner),
            Self::Slip10Hmac(inner) => <Slip10HmacAir as BaseAir<F>>::width(inner),
            Self::Slip10(inner) => <Slip10Air as BaseAir<F>>::width(inner),
            Self::Ed25519(inner) => <Ed25519Air as BaseAir<F>>::width(inner),
            Self::RangeCheckU16(inner) => <RangeCheckU16Air as BaseAir<F>>::width(inner),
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
            Self::Pbkdf2(inner) => <Pbkdf2Air as BaseAir<F>>::max_constraint_degree(inner),
            Self::Slip10Hmac(inner) => {
                <Slip10HmacAir as BaseAir<F>>::max_constraint_degree(inner)
            }
            Self::Slip10(inner) => <Slip10Air as BaseAir<F>>::max_constraint_degree(inner),
            Self::Ed25519(inner) => <Ed25519Air as BaseAir<F>>::max_constraint_degree(inner),
            Self::RangeCheckU16(inner) => {
                <RangeCheckU16Air as BaseAir<F>>::max_constraint_degree(inner)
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
            Self::Pbkdf2(inner) => <Pbkdf2Air as BaseAir<F>>::preprocessed_trace(inner),
            Self::Slip10Hmac(inner) => {
                <Slip10HmacAir as BaseAir<F>>::preprocessed_trace(inner)
            }
            Self::Slip10(inner) => <Slip10Air as BaseAir<F>>::preprocessed_trace(inner),
            Self::Ed25519(inner) => <Ed25519Air as BaseAir<F>>::preprocessed_trace(inner),
            Self::RangeCheckU16(inner) => {
                <RangeCheckU16Air as BaseAir<F>>::preprocessed_trace(inner)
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
            Self::Pbkdf2(inner) => {
                <Pbkdf2Air as BaseAir<F>>::preprocessed_next_row_columns(inner)
            }
            Self::Slip10Hmac(inner) => {
                <Slip10HmacAir as BaseAir<F>>::preprocessed_next_row_columns(inner)
            }
            Self::Slip10(inner) => {
                <Slip10Air as BaseAir<F>>::preprocessed_next_row_columns(inner)
            }
            Self::Ed25519(inner) => {
                <Ed25519Air as BaseAir<F>>::preprocessed_next_row_columns(inner)
            }
            Self::RangeCheckU16(inner) => {
                <RangeCheckU16Air as BaseAir<F>>::preprocessed_next_row_columns(inner)
            }
        }
    }
    fn num_public_values(&self) -> usize {
        match self {
            Self::Sha512(inner) => <Sha512Air as BaseAir<F>>::num_public_values(inner),
            Self::HmacKeysched(inner) => {
                <HmacKeyschedAir as BaseAir<F>>::num_public_values(inner)
            }
            Self::Pbkdf2Hmac(inner) => <Pbkdf2HmacAir as BaseAir<F>>::num_public_values(inner),
            Self::Pbkdf2(inner) => <Pbkdf2Air as BaseAir<F>>::num_public_values(inner),
            Self::Slip10Hmac(inner) => {
                <Slip10HmacAir as BaseAir<F>>::num_public_values(inner)
            }
            Self::Slip10(inner) => <Slip10Air as BaseAir<F>>::num_public_values(inner),
            Self::Ed25519(inner) => <Ed25519Air as BaseAir<F>>::num_public_values(inner),
            Self::RangeCheckU16(inner) => {
                <RangeCheckU16Air as BaseAir<F>>::num_public_values(inner)
            }
        }
    }
}

impl<AB: AirBuilder> Air<AB> for Pbkdf2BenchAir
where
    AB::F: Clone + Send + Sync,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Sha512(inner) => <Sha512Air as Air<AB>>::eval(inner, builder),
            Self::HmacKeysched(inner) => <HmacKeyschedAir as Air<AB>>::eval(inner, builder),
            Self::Pbkdf2Hmac(inner) => <Pbkdf2HmacAir as Air<AB>>::eval(inner, builder),
            Self::Pbkdf2(inner) => <Pbkdf2Air as Air<AB>>::eval(inner, builder),
            Self::Slip10Hmac(inner) => <Slip10HmacAir as Air<AB>>::eval(inner, builder),
            Self::Slip10(inner) => <Slip10Air as Air<AB>>::eval(inner, builder),
            Self::Ed25519(inner) => <Ed25519Air as Air<AB>>::eval(inner, builder),
            Self::RangeCheckU16(inner) => <RangeCheckU16Air as Air<AB>>::eval(inner, builder),
        }
    }
}

impl<F: Field> LookupAir<F> for Pbkdf2BenchAir {
    fn add_lookup_columns(&mut self) -> Vec<usize> {
        match self {
            Self::Sha512(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::HmacKeysched(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::Pbkdf2Hmac(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::Pbkdf2(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::Slip10Hmac(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::Slip10(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::Ed25519(inner) => LookupAir::<F>::add_lookup_columns(inner),
            Self::RangeCheckU16(inner) => LookupAir::<F>::add_lookup_columns(inner),
        }
    }
    fn get_lookups(&mut self) -> Vec<Lookup<F>> {
        match self {
            Self::Sha512(inner) => LookupAir::<F>::get_lookups(inner),
            Self::HmacKeysched(inner) => LookupAir::<F>::get_lookups(inner),
            Self::Pbkdf2Hmac(inner) => LookupAir::<F>::get_lookups(inner),
            Self::Pbkdf2(inner) => LookupAir::<F>::get_lookups(inner),
            Self::Slip10Hmac(inner) => LookupAir::<F>::get_lookups(inner),
            Self::Slip10(inner) => LookupAir::<F>::get_lookups(inner),
            Self::Ed25519(inner) => LookupAir::<F>::get_lookups(inner),
            Self::RangeCheckU16(inner) => LookupAir::<F>::get_lookups(inner),
        }
    }
}

const PBKDF2_BENCH_NAME: &str = "pbkdf2_bip39_c2048";
const PBKDF2_BENCH_KEY: &[u8] = b"bench-key-bip39-shape";

/// Self-contained artifact for cross-process PBKDF2 verification.
/// Carries the three PV vectors (HmacKeysched ipad/opad PVs, Pbkdf2Hmac
/// ipad/opad PVs, Pbkdf2Air seed_packed PV) plus the salted
/// preprocessed commitment + the encoded BatchProof.
#[derive(Serialize, Deserialize)]
struct Pbkdf2Artifact {
    keysched_public_values: Vec<u32>,
    pbkdf2_public_values: Vec<u32>,
    seed_packed_public_values: Vec<u32>,
    priv_packed_public_values: Vec<u32>,
    /// Ed25519 PV vector: 96 cells (x_A || y_A || scalar_packed).
    /// `y_A` (cells [32..64]) is the Solana address as 8-bit limbs.
    ed25519_public_values: Vec<u32>,
    preprocessed_commitment: Vec<u8>,
    proof_bytes: Vec<u8>,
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

/// Build the SHA-512 sender input list for the **PBKDF2** half of the
/// chain — `2 * num_iterations` compressions in row order, no
/// keyschedule precompute.
///
/// Splitting the SHA-512 sender into two instances (one for PBKDF2 at
/// 4096 = 2^12 sends, one for keysched at 2 sends) keeps each
/// instance's trace at a clean power-of-two height, avoiding the
/// FRI-padding cliff (4096 → 4096 padded vs 4098 → 8192 padded).
fn build_sha512_inputs_for_pbkdf2_only(
    salt_plus_int1: &[u8; 12],
    ipad_state_words: [u64; STATE_WORDS],
    opad_state_words: [u64; STATE_WORDS],
    u_chain: &[[u8; 64]],
) -> Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> {
    let mut inputs: Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> = Vec::new();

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

/// Build the SHA-512 sender input list for the **keyschedule** half:
/// the two `(IV, K' ⊕ ipad)` and `(IV, K' ⊕ opad)` compressions.
fn build_sha512_inputs_for_keysched(
    key: &[u8],
) -> Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> {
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

/// SHA-512 single-block padding for HMAC inner / outer (one prior
/// block consumed by the keyschedule pre-compute).
fn sha512_pad_for_hmac(msg: &[u8]) -> [u8; 128] {
    assert!(msg.len() <= 111);
    let mut block = [0u8; 128];
    block[..msg.len()].copy_from_slice(msg);
    block[msg.len()] = 0x80;
    let bit_len = ((128 + msg.len()) as u128) * 8;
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

fn compress_off_circuit(h_in: [u64; STATE_WORDS], block_bytes: &[u8; 128]) -> [u8; 64] {
    let block_words = bytes_128_to_words(block_bytes);
    let mut row = vec![0u64; NUM_SHA512_COLS];
    fill_row_u64(h_in, block_words, &mut row);
    h_out_bytes_be(&row)
}

fn read_state_from_pv(pv: &[Val], pv_offset: usize) -> [u64; STATE_WORDS] {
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
}

/// Number of PBKDF2 SHA-512 compressions: `2 * c` (one inner + one
/// outer per iteration). For BIP-39 c=2048 this is exactly 4096 = 2^12.
const PBKDF2_SHA_COMPRESSIONS: usize = 2 * BIP39_DEFAULT_ITERATIONS;
/// Keyschedule SHA-512 compressions: ipad-pre + opad-pre = 2.
const KEYSCHED_SHA_COMPRESSIONS: usize = 2;
/// SLIP-0010 SHA-512 compressions: 5 HMACs × 4 compressions = 20.
const SLIP10_SHA_COMPRESSIONS: usize = NUM_REAL_SLIP10_ROWS;

const ED25519_SEED_KEY: &[u8] = b"ed25519 seed";
const SOLANA_PATH_INDICES: [u32; 4] = [
    0x80000000 + 44,
    0x80000000 + 501,
    0x80000000,
    0x80000000,
];

/// Build the per-step HMAC compression inputs (ipad-pre, opad-pre,
/// inner, outer) for one SLIP-0010 step. Mirrors
/// `slip10_hmac_tests::build_step_compressions`.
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

    // Order matches the post-soundness-refactor row layout:
    // [ipad_pre, inner, opad_pre, outer].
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

/// Run the full Solana-path SLIP-0010 derivation off-circuit. Returns
/// the 20-row compression list and the per-step zero-padded keys
/// (needed by `Slip10HmacAir`'s trace generator to fill `key_bits`).
fn build_slip10_chain(
    seed: &[u8; 64],
) -> ([Slip10CompressionInput; NUM_REAL_SLIP10_ROWS], [[u8; 128]; 5]) {
    let mut step_keys: [[u8; 128]; 5] = [[0u8; 128]; 5];
    step_keys[0][..ED25519_SEED_KEY.len()].copy_from_slice(ED25519_SEED_KEY);

    let master = slip10_build_step(ED25519_SEED_KEY, seed);
    let mut all: Vec<Slip10CompressionInput> = master.to_vec();
    let mut current_output = master[3].h_out_bytes;

    for (path_step_idx, &index_be_value) in SOLANA_PATH_INDICES.iter().enumerate() {
        let prev_chain: [u8; 32] = current_output[32..64].try_into().unwrap();
        let prev_priv: [u8; 32] = current_output[0..32].try_into().unwrap();
        step_keys[path_step_idx + 1][..32].copy_from_slice(&prev_chain);
        let mut step_msg = Vec::with_capacity(37);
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

/// Build the SHA-512 sender input list for the SLIP-0010 chain.
fn build_sha512_inputs_for_slip10(
    chain: &[Slip10CompressionInput; NUM_REAL_SLIP10_ROWS],
) -> Vec<([u64; STATE_WORDS], [u64; BLOCK_WORDS])> {
    chain
        .iter()
        .map(|input| (input.h_in_words, bytes_128_to_words(&input.block_bytes)))
        .collect()
}

#[test]
#[ignore]
fn pbkdf2_split_prove_2048() {
    let key = PBKDF2_BENCH_KEY;
    let salt_plus_int1 = bip39_salt_plus_int1();
    let num_iterations = BIP39_DEFAULT_ITERATIONS;

    // Build keysched witness → recover ipad_state / opad_state words.
    let keysched = generate_keysched_witness::<Val>(key);
    let keysched_pv = keysched_public_values(&keysched);
    let ipad_state_words = read_state_from_pv(&keysched_pv, 0);
    let opad_state_words = read_state_from_pv(&keysched_pv, STATE_WORDS * 4);

    let pbkdf2 = generate_pbkdf2_hmac_witness::<Val>(
        num_iterations,
        ipad_state_words,
        opad_state_words,
        &salt_plus_int1,
    );

    // PBKDF2 orchestrator: XOR-folds U_1 ⊕ … ⊕ U_c → seed_packed PV.
    // Receives on the `pbkdf2_outputs` bus that Pbkdf2HmacAir's
    // outer rows send on (Phase 3, this is what closes that bus).
    let pbkdf2_orchestrator = generate_pbkdf2_air_witness::<Val>(&pbkdf2.u_digests);

    // SLIP-0010 chain off-circuit. Phase 5 will derive the seed for
    // SLIP-0010 from `pbkdf2_orchestrator.seed_packed`; for now, the
    // bench uses the actual XOR-folded seed to keep the chain
    // semantically coherent — even though Slip10HmacAir is just a
    // bus receiver and doesn't yet enforce that the seed it operates
    // on equals the orchestrator's PV.
    let mut bench_seed = [0u8; 64];
    for word_index in 0..STATE_WORDS {
        let mut word: u64 = 0;
        for limb_index in 0..4 {
            let limb_field =
                pbkdf2_orchestrator.seed_packed[word_index * 4 + limb_index];
            let limb_u32 = limb_field.as_canonical_u32();
            word |= (limb_u32 as u64) << (limb_index * 16);
        }
        let bytes = word.to_be_bytes();
        bench_seed[word_index * 8..(word_index + 1) * 8].copy_from_slice(&bytes);
    }
    let (slip10_chain, slip10_step_keys) = build_slip10_chain(&bench_seed);
    let slip10_trace = generate_slip10_hmac_trace::<Val>(slip10_chain, slip10_step_keys);

    // Phase 4 priv-extractor: read the last step's first 32 bytes
    // (= Ed25519 priv) from the chain's last outer row's `h_out`.
    let last_priv: [u8; 32] = slip10_chain[NUM_REAL_SLIP10_ROWS - 1].h_out_bytes[0..32]
        .try_into()
        .expect("32-byte priv slice");
    let slip10_air_witness = generate_slip10_air_witness::<Val>(&last_priv);

    // Phase 5: Ed25519 + RangeCheckU16. Run fixed-base scalar mult
    // [last_priv] · B and emit the public key (= Solana address) as PV.
    // The scalar_packed PV slot of Ed25519 is bound to last_priv via the
    // `scalar_byte_accumulator` constraint family — closes the chain
    // mnemonic → seed → priv → [s]B = address.
    //
    // Note: Ed25519 expects a CLAMPED scalar (low 3 bits cleared, bit
    // 254 set, bit 255 cleared) per RFC 8032. SLIP-0010's priv is NOT
    // automatically clamped — for v1 we test the bench scaffolding by
    // forcing a clamp on `last_priv` before passing to Ed25519. In a
    // production pipeline, either Ed25519's clamping constraints
    // would be relaxed (since clamping is signing-side, not derivation-
    // side) or we'd insert an explicit clamping AIR layer. For the
    // bench cost estimate this distinction doesn't matter.
    let mut clamped_priv = last_priv;
    clamped_priv[0] &= 0xF8;
    clamped_priv[31] &= 0x7F;
    clamped_priv[31] |= 0x40;
    let ed25519_inputs = build_batched_inputs(&clamped_priv);

    // Three separate SHA-512 senders so each instance's trace stays
    // at a clean power-of-two height (avoids the FRI padding cliff
    // — see `feedback_split_sender_pow2`):
    //   PBKDF2 sender:    4096 = 2^12 (clean).
    //   Keysched sender:  2    = 2^1  (clean).
    //   SLIP-0010 sender: 20 → 32 = 2^5 (clean after pad).
    let sha_pbkdf2_inputs = build_sha512_inputs_for_pbkdf2_only(
        &salt_plus_int1,
        ipad_state_words,
        opad_state_words,
        &pbkdf2.u_digests,
    );
    debug_assert_eq!(sha_pbkdf2_inputs.len(), PBKDF2_SHA_COMPRESSIONS);
    let sha_pbkdf2_trace = generate_sha512_trace::<Val>(&sha_pbkdf2_inputs);

    let sha_keysched_inputs = build_sha512_inputs_for_keysched(key);
    debug_assert_eq!(sha_keysched_inputs.len(), KEYSCHED_SHA_COMPRESSIONS);
    let sha_keysched_trace = generate_sha512_trace::<Val>(&sha_keysched_inputs);

    let sha_slip10_inputs = build_sha512_inputs_for_slip10(&slip10_chain);
    debug_assert_eq!(sha_slip10_inputs.len(), SLIP10_SHA_COMPRESSIONS);
    let sha_slip10_trace = generate_sha512_trace::<Val>(&sha_slip10_inputs);

    let mut airs = [
        Pbkdf2BenchAir::Sha512(Sha512Air::new(PBKDF2_SHA_COMPRESSIONS)),
        Pbkdf2BenchAir::Sha512(Sha512Air::new(KEYSCHED_SHA_COMPRESSIONS)),
        Pbkdf2BenchAir::Sha512(Sha512Air::new(SLIP10_SHA_COMPRESSIONS)),
        Pbkdf2BenchAir::HmacKeysched(HmacKeyschedAir::default()),
        Pbkdf2BenchAir::Pbkdf2Hmac(Pbkdf2HmacAir::new(num_iterations)),
        Pbkdf2BenchAir::Pbkdf2(Pbkdf2Air::new(num_iterations)),
        Pbkdf2BenchAir::Slip10Hmac(Slip10HmacAir::default()),
        Pbkdf2BenchAir::Slip10(Slip10Air::default()),
        Pbkdf2BenchAir::Ed25519(Ed25519Air::default()),
        Pbkdf2BenchAir::RangeCheckU16(RangeCheckU16Air::default()),
    ];

    let pbkdf2_height = 2 * num_iterations;
    let ext_log_heights = [
        ext_log_for(PBKDF2_SHA_COMPRESSIONS.next_power_of_two()),
        ext_log_for(KEYSCHED_SHA_COMPRESSIONS.next_power_of_two()),
        ext_log_for(SLIP10_SHA_COMPRESSIONS.next_power_of_two()),
        ext_log_for(KEYSCHED_TRACE_HEIGHT),
        ext_log_for(pbkdf2_height),
        ext_log_for(num_iterations),
        ext_log_for(SLIP10_TRACE_HEIGHT),
        ext_log_for(2),
        ext_log_for(NUM_ROWS_PER_SCALAR_MUL),
        ext_log_for(TABLE_HEIGHT),
    ];

    let config = make_config();
    let prover_data =
        ProverData::from_airs_and_degrees(&config, &mut airs, &ext_log_heights);
    let traces = [
        &sha_pbkdf2_trace,
        &sha_keysched_trace,
        &sha_slip10_trace,
        &keysched.trace,
        &pbkdf2.trace,
        &pbkdf2_orchestrator.trace,
        &slip10_trace,
        &slip10_air_witness.trace,
        &ed25519_inputs.ed25519_trace,
        &ed25519_inputs.range_check_trace,
    ];
    // Cross-AIR PV bindings: seed_packed (Pbkdf2Air ↔ Slip10HmacAir);
    // priv_packed (Slip10Air ↔ Ed25519Air via scalar_packed slot at
    // offset 64..96 of Ed25519's PV vector).
    let public_values_per_instance = [
        Vec::<Val>::new(),
        Vec::<Val>::new(),
        Vec::<Val>::new(),
        keysched_pv.clone(),
        pbkdf2.public_values.clone(),
        pbkdf2_orchestrator.seed_packed.clone(),
        pbkdf2_orchestrator.seed_packed.clone(),
        slip10_air_witness.priv_packed.clone(),
        ed25519_inputs.ed25519_public_values.clone(),
        Vec::<Val>::new(),
    ];

    let common = &prover_data.common;
    let instances =
        StarkInstance::new_multiple(&airs, &traces, &public_values_per_instance, common);
    let proof = prove_batch(&config, &instances, &prover_data);

    let proof_bytes = postcard::to_allocvec(&proof).expect("postcard serialize BatchProof");
    let preprocessed_commitment = postcard::to_allocvec(
        &prover_data
            .common
            .preprocessed
            .as_ref()
            .expect("PBKDF2 batch must have preprocessed commitment")
            .commitment,
    )
    .expect("postcard serialize preprocessed Commitment");

    let artifact = Pbkdf2Artifact {
        keysched_public_values: keysched_pv.iter().map(|f| f.as_canonical_u32()).collect(),
        pbkdf2_public_values: pbkdf2
            .public_values
            .iter()
            .map(|f| f.as_canonical_u32())
            .collect(),
        seed_packed_public_values: pbkdf2_orchestrator
            .seed_packed
            .iter()
            .map(|f| f.as_canonical_u32())
            .collect(),
        priv_packed_public_values: slip10_air_witness
            .priv_packed
            .iter()
            .map(|f| f.as_canonical_u32())
            .collect(),
        ed25519_public_values: ed25519_inputs
            .ed25519_public_values
            .iter()
            .map(|f| f.as_canonical_u32())
            .collect(),
        preprocessed_commitment,
        proof_bytes,
    };
    let bytes = postcard::to_allocvec(&artifact).expect("postcard serialize artifact");
    write_proof_artifact(PBKDF2_BENCH_NAME, &bytes);
}

#[test]
#[ignore]
fn pbkdf2_split_verify_2048() {
    let bytes = read_proof_artifact(PBKDF2_BENCH_NAME);
    let artifact: Pbkdf2Artifact =
        postcard::from_bytes(&bytes).expect("postcard deserialize artifact");
    let proof: BatchProof<Cfg> = postcard::from_bytes(&artifact.proof_bytes)
        .expect("postcard deserialize BatchProof");

    // Same 10-AIR slice as the prover side. Three SHA-512 senders +
    // seven receivers / orchestrators (HmacKeysched, Pbkdf2Hmac,
    // Pbkdf2 orchestrator, Slip10Hmac, Slip10 priv-extractor,
    // Ed25519, RangeCheckU16).
    let mut airs = [
        Pbkdf2BenchAir::Sha512(Sha512Air::new(PBKDF2_SHA_COMPRESSIONS)),
        Pbkdf2BenchAir::Sha512(Sha512Air::new(KEYSCHED_SHA_COMPRESSIONS)),
        Pbkdf2BenchAir::Sha512(Sha512Air::new(SLIP10_SHA_COMPRESSIONS)),
        Pbkdf2BenchAir::HmacKeysched(HmacKeyschedAir::default()),
        Pbkdf2BenchAir::Pbkdf2Hmac(Pbkdf2HmacAir::new(BIP39_DEFAULT_ITERATIONS)),
        Pbkdf2BenchAir::Pbkdf2(Pbkdf2Air::new(BIP39_DEFAULT_ITERATIONS)),
        Pbkdf2BenchAir::Slip10Hmac(Slip10HmacAir::default()),
        Pbkdf2BenchAir::Slip10(Slip10Air::default()),
        Pbkdf2BenchAir::Ed25519(Ed25519Air::default()),
        Pbkdf2BenchAir::RangeCheckU16(RangeCheckU16Air::default()),
    ];
    let pbkdf2_height = 2 * BIP39_DEFAULT_ITERATIONS;
    let ext_log_heights = [
        ext_log_for(PBKDF2_SHA_COMPRESSIONS.next_power_of_two()),
        ext_log_for(KEYSCHED_SHA_COMPRESSIONS.next_power_of_two()),
        ext_log_for(SLIP10_SHA_COMPRESSIONS.next_power_of_two()),
        ext_log_for(KEYSCHED_TRACE_HEIGHT),
        ext_log_for(pbkdf2_height),
        ext_log_for(BIP39_DEFAULT_ITERATIONS),
        ext_log_for(SLIP10_TRACE_HEIGHT),
        ext_log_for(2),
        ext_log_for(NUM_ROWS_PER_SCALAR_MUL),
        ext_log_for(TABLE_HEIGHT),
    ];

    let config = make_config();
    let mut prover_data =
        ProverData::from_airs_and_degrees(&config, &mut airs, &ext_log_heights);
    let pp_commit: Commitment<Cfg> = postcard::from_bytes(&artifact.preprocessed_commitment)
        .expect("postcard deserialize preprocessed Commitment");
    prover_data
        .common
        .preprocessed
        .as_mut()
        .expect("PBKDF2 batch must have preprocessed commitment")
        .commitment = pp_commit;
    let common = &prover_data.common;

    let keysched_pv: Vec<Val> = artifact
        .keysched_public_values
        .iter()
        .map(|&u| Val::from_u32(u))
        .collect();
    let pbkdf2_pv: Vec<Val> = artifact
        .pbkdf2_public_values
        .iter()
        .map(|&u| Val::from_u32(u))
        .collect();
    let seed_pv: Vec<Val> = artifact
        .seed_packed_public_values
        .iter()
        .map(|&u| Val::from_u32(u))
        .collect();
    let priv_pv: Vec<Val> = artifact
        .priv_packed_public_values
        .iter()
        .map(|&u| Val::from_u32(u))
        .collect();
    let ed25519_pv: Vec<Val> = artifact
        .ed25519_public_values
        .iter()
        .map(|&u| Val::from_u32(u))
        .collect();
    // 10 instances in the same order as `airs`: 3 SHA-512 senders +
    // 7 receivers / orchestrators. Slip10HmacAir consumes
    // seed_packed (= Pbkdf2Air output). Ed25519Air's PV vector
    // contains scalar_packed at offset 64..96, which the AIR's
    // `scalar_byte_accumulator` constraint binds to the trace's
    // per-row scalar_bit cells. RangeCheckU16Air takes no PVs.
    let public_values = vec![
        Vec::<Val>::new(),
        Vec::<Val>::new(),
        Vec::<Val>::new(),
        keysched_pv,
        pbkdf2_pv,
        seed_pv.clone(),
        seed_pv,
        priv_pv,
        ed25519_pv,
        Vec::<Val>::new(),
    ];

    verify_batch(&config, &airs, &proof, &public_values, common)
        .expect("verifier rejected the persisted PBKDF2 proof");
}
