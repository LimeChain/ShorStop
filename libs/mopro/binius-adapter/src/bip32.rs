//! Legacy Layer 4 benchmark: hardened derivation at m/44'/60'/0'.
//! The explicit Ethereum adapter uses `ethereum_subcircuit` for the standard path.
//!
//! Witness:  seed (64 B, output of Layer 3 PBKDF2)
//! Public:   child private key at m/44'/60'/0' (32 B)
//!
//! Statement: "I know a seed such that BIP-32 hardened derivation along
//! m/44'/60'/0' yields this child private key."
//!
//! ## Circuit structure
//!
//! 1. Master key:  HMAC-SHA512(key="Bitcoin seed", msg=seed) → (IL, chaincode)
//!    master_privkey = IL  (interpreted as a 256-bit scalar mod secp256k1 n)
//!
//! 2–4. Three hardened child steps at indices 44', 60', 0':
//!    HMAC-SHA512(key=chaincode, msg=0x00 || privkey || INT(index))
//!      → (IL, new_chaincode)
//!    child_privkey = (IL + parent_privkey) mod n
//!
//! The modular addition uses `PseudoMersennePrimeField` over the secp256k1
//! scalar field (the curve group order n, distinct from its coordinate prime).
//!
//! The `0x00 || privkey || INT(index)` message (37 bytes) is constructed
//! from the privkey BigUint wires via single-byte right-shift in big-endian
//! wire format, using `shl` / `shr` / `bor` / `band`.

use binius_circuits::hmac::hmac_sha512_fixed;
use binius_circuits::secp256k1::Secp256k1;
use binius_core::Word;
use binius_core::constraint_system::ConstraintSystem;
use binius_frontend::{CircuitBuilder, Wire};
use binius_verifier::config::StdChallenger;
use binius_verifier::transcript::{ProverTranscript, VerifierTranscript};

use crate::common::{
    BiniusError, build_public_section, bytes_to_big_endian_words, setup_prover_and_verifier,
    setup_verifier_only,
};

// ── Constants ────────────────────────────────────────────────────────────

const SEED_BYTES: usize = 64;
const SEED_WIRE_COUNT: usize = SEED_BYTES / 8;

/// secp256k1 BigUint limb count (32 bytes / 8 bytes per wire = 4 limbs,
/// little-endian: limbs[0] is least significant).
const SCALAR_LIMBS: usize = 4;

/// BIP-32 master key: HMAC-SHA512(key="Bitcoin seed", msg=seed).
/// "Bitcoin seed" is 12 bytes → 2 wires (zero-padded to 16 B; HMAC
/// zero-pads to block size so the trailing zeros don't change the result).
const BITCOIN_SEED_KEY_WORDS: [u64; 2] = [
    u64::from_be_bytes(*b"Bitcoin "),
    u64::from_be_bytes([b's', b'e', b'e', b'd', 0, 0, 0, 0]),
];

/// BIP-44 hardened path indices. Hardened = index | 0x80000000.
const INDEX_44_HARDENED: u32 = 0x8000002C; // purpose  44' (44 = 0x2C)
const INDEX_0_HARDENED: u32 = 0x80000000; // account   0'

/// BIP-44 coin types (second level of the hardened path).
pub const COIN_TYPE_BITCOIN: u32 = 0x80000000; // coin type  0' (Bitcoin)
pub const COIN_TYPE_ETHEREUM: u32 = 0x8000003C; // coin type 60' (Ethereum, 60 = 0x3C)

/// Length of the child-derivation HMAC message: 0x00 (1) + privkey (32) + index (4).
const CHILD_MSG_BYTES: usize = 37;
const CHILD_MSG_WIRES: usize = CHILD_MSG_BYTES.div_ceil(8); // 5

// ── Wire helpers ──────────────────────────────────────────────────────────

/// Convert a 256-bit value stored as big-endian SHA-512 output words
/// [most_sig, …, least_sig] into a secp256k1 BigUint (little-endian limbs).
fn words_to_scalar(words: [Wire; SCALAR_LIMBS]) -> binius_circuits::bignum::BigUint {
    binius_circuits::bignum::BigUint {
        limbs: vec![words[3], words[2], words[1], words[0]],
    }
}

/// Inverse of `words_to_scalar`: BigUint little-endian limbs → big-endian
/// SHA-512 wire order [most_sig, …, least_sig].
pub(crate) fn scalar_to_words(s: &binius_circuits::bignum::BigUint) -> [Wire; SCALAR_LIMBS] {
    [s.limbs[3], s.limbs[2], s.limbs[1], s.limbs[0]]
}

/// Build the 5-wire (37-byte) message `0x00 || privkey_bytes || index_be`
/// from big-endian privkey wires. Uses byte-level shifting:
///
///   msg_wire[0] = 0x00 ++ privkey_be[0..6]   = privkey_words[0] >> 8
///   msg_wire[i] = privkey_be[i-1][7] ++ privkey_be[i][0..6]
///               = (privkey_words[i-1] & 0xFF) << 56 | privkey_words[i] >> 8
///   msg_wire[4] = privkey_be[3][7] ++ index_be[0..3]
///               = (privkey_words[3] & 0xFF) << 56 | (index as u64) << 24
fn child_message(
    b: &CircuitBuilder,
    privkey_words: [Wire; SCALAR_LIMBS],
    index: u32,
) -> [Wire; CHILD_MSG_WIRES] {
    let mask_lsb = b.add_constant(Word(0xFF));
    let index_constant = b.add_constant(Word((index as u64) << 24));

    let m0 = b.shr(privkey_words[0], 8);
    let m1 = b.bor(
        b.shl(b.band(privkey_words[0], mask_lsb), 56),
        b.shr(privkey_words[1], 8),
    );
    let m2 = b.bor(
        b.shl(b.band(privkey_words[1], mask_lsb), 56),
        b.shr(privkey_words[2], 8),
    );
    let m3 = b.bor(
        b.shl(b.band(privkey_words[2], mask_lsb), 56),
        b.shr(privkey_words[3], 8),
    );
    let m4 = b.bor(
        b.shl(b.band(privkey_words[3], mask_lsb), 56),
        index_constant,
    );

    [m0, m1, m2, m3, m4]
}

/// One step of BIP-32 hardened child derivation.
///
/// Returns (child_privkey: BigUint, child_chaincode: [Wire; 4]).
fn hardened_child(
    b: &mut CircuitBuilder,
    chaincode_words: [Wire; SCALAR_LIMBS],
    parent_privkey: &binius_circuits::bignum::BigUint,
    index: u32,
) -> (binius_circuits::bignum::BigUint, [Wire; SCALAR_LIMBS]) {
    let parent_words = scalar_to_words(parent_privkey);
    let msg = child_message(b, parent_words, index);

    // hmac_sha512_fixed requires &mut; Secp256k1::new requires &.
    // Sequential borrows: mut first, then reborrow as shared.
    let hmac_out = hmac_sha512_fixed(b, &chaincode_words, &msg, CHILD_MSG_BYTES);

    let il_words: [Wire; SCALAR_LIMBS] = hmac_out[..4].try_into().unwrap();
    let new_chaincode: [Wire; SCALAR_LIMBS] = hmac_out[4..].try_into().unwrap();

    let il_scalar = words_to_scalar(il_words);
    let secp = Secp256k1::new(&*b);
    let scalar_f = secp.f_scalar();
    let child_privkey = scalar_f.add(&*b, &il_scalar, parent_privkey);

    (child_privkey, new_chaincode)
}

/// A BIP-32 node retains the private scalar and its chain code privately.
pub(crate) struct PrivateNode {
    pub key: binius_circuits::bignum::BigUint,
    pub chaincode: [Wire; 4],
}

fn assert_valid_scalar(b: &CircuitBuilder, key: &binius_circuits::bignum::BigUint) {
    use binius_circuits::bignum::biguint_lt;
    let curve = Secp256k1::new(b);
    b.assert_true(
        "scalar_below_order",
        biguint_lt(b, key, curve.f_scalar().modulus()),
    );
    b.assert_false("scalar_nonzero", key.is_zero(b));
}

/// Standard Ethereum path: m/44'/60'/account'/change/address_index.
/// The final two child steps use compressed parent public keys.
pub(crate) fn ethereum_subcircuit(
    b: &mut CircuitBuilder,
    seed: &[Wire; 8],
    account: u32,
    change: u32,
    address_index: u32,
) -> PrivateNode {
    let key_words: Vec<_> = BITCOIN_SEED_KEY_WORDS
        .iter()
        .map(|&word| b.add_constant(Word(word)))
        .collect();
    let master = hmac_sha512_fixed(b, &key_words, seed, 64);
    let mut node = PrivateNode {
        key: words_to_scalar(master[..4].try_into().unwrap()),
        chaincode: master[4..].try_into().unwrap(),
    };
    assert_valid_scalar(b, &node.key);
    for index in [
        INDEX_44_HARDENED,
        COIN_TYPE_ETHEREUM,
        account | 0x80000000,
        change,
        address_index,
    ] {
        let msg = if index & 0x80000000 != 0 {
            child_message(b, scalar_to_words(&node.key), index)
        } else {
            use binius_circuits::ecdsa::scalar_mul::scalar_mul;
            let curve = Secp256k1::new(b);
            let point = scalar_mul(b, &curve, &node.key, crate::eth_address::generator_point(b));
            let prefix = b.bor(
                b.add_constant(Word(2)),
                b.band(point.y.limbs[0], b.add_constant(Word(1))),
            );
            let mut msg = child_message(b, scalar_to_words(&point.x), index);
            msg[0] = b.bor(msg[0], b.shl(prefix, 56));
            msg
        };
        let output = hmac_sha512_fixed(b, &node.chaincode, &msg, 37);
        let il = words_to_scalar(output[..4].try_into().unwrap());
        let curve = Secp256k1::new(b);
        b.assert_true(
            "child_IL_below_order",
            binius_circuits::bignum::biguint_lt(b, &il, curve.f_scalar().modulus()),
        );
        let key = curve.f_scalar().add(b, &il, &node.key);
        assert_valid_scalar(b, &key);
        node = PrivateNode {
            key,
            chaincode: output[4..].try_into().unwrap(),
        };
    }
    node
}

/// Host reference for the exact standard path, rejecting invalid BIP-32 nodes.
/// Invalid nodes are errors; this adapter never silently advances the requested index.
pub fn reference_ethereum_privkey(
    seed: &[u8; 64],
    account: u32,
    change: u32,
    address_index: u32,
) -> Result<[u8; 32], BiniusError> {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    if [account, change, address_index]
        .iter()
        .any(|&i| i >= 0x80000000)
    {
        return Err(BiniusError::Prove("path index must be below 2^31".into()));
    }
    let mut node = hmac_sha512_ref(b"Bitcoin seed", seed);
    let n = secp256k1_n();
    let valid = |key: &[u8]| {
        let k = bytes_to_u256_be(key);
        k != num_bigint::BigUint::from(0u8) && k < n
    };
    if !valid(&node[..32]) {
        return Err(BiniusError::Prove("invalid BIP-32 master scalar".into()));
    }
    for index in [
        INDEX_44_HARDENED,
        COIN_TYPE_ETHEREUM,
        account | 0x80000000,
        change,
        address_index,
    ] {
        let mut msg = Vec::with_capacity(37);
        if index & 0x80000000 != 0 {
            msg.push(0);
            msg.extend_from_slice(&node[..32]);
        } else {
            let secret = k256::SecretKey::from_slice(&node[..32])
                .map_err(|_| BiniusError::Prove("invalid BIP-32 parent scalar".into()))?;
            msg.extend_from_slice(secret.public_key().to_encoded_point(true).as_bytes());
        }
        msg.extend_from_slice(&index.to_be_bytes());
        let output = hmac_sha512_ref(&node[32..], &msg);
        let il = bytes_to_u256_be(&output[..32]);
        if il >= n {
            return Err(BiniusError::Prove("invalid BIP-32 child IL".into()));
        }
        let child = (il + bytes_to_u256_be(&node[..32])) % &n;
        if child == num_bigint::BigUint::from(0u8) {
            return Err(BiniusError::Prove("invalid BIP-32 zero child".into()));
        }
        u256_to_bytes_be(child, &mut node[..32]);
        node[32..].copy_from_slice(&output[32..]);
    }
    Ok(node[..32].try_into().unwrap())
}

// ── Circuit build ─────────────────────────────────────────────────────────

struct BuiltCircuit {
    circuit: binius_frontend::Circuit,
    seed_wires: [Wire; SEED_WIRE_COUNT],
    child_privkey_wires: [Wire; SCALAR_LIMBS],
}

/// BIP-32 sub-circuit: given a 64-byte seed (8 BE u64 wires from
/// PBKDF2 / SHA-512 output) and a coin-type hardened index, return
/// the child private key at m/44'/<coin_type>'/0' as a `BigUint`
/// (4 LE limbs). No inout/witness allocation — used standalone by
/// `build()` and as the middle of the L7 compose pipeline.
pub(crate) fn bip32_subcircuit(
    b: &mut CircuitBuilder,
    seed_wires: &[Wire; SEED_WIRE_COUNT],
    coin_type: u32,
) -> binius_circuits::bignum::BigUint {
    // ── Master key generation ─────────────────────────────────────────────
    // HMAC-SHA512(key="Bitcoin seed", msg=seed)
    let (master_il_words, master_chaincode) = {
        let mut master = b.subcircuit("master");
        let master_key_wires: Vec<Wire> = BITCOIN_SEED_KEY_WORDS
            .iter()
            .map(|&w| master.add_constant(Word(w)))
            .collect();
        let master_hmac = hmac_sha512_fixed(&mut master, &master_key_wires, seed_wires, SEED_BYTES);
        let il: [Wire; SCALAR_LIMBS] = master_hmac[..4].try_into().unwrap();
        let cc: [Wire; SCALAR_LIMBS] = master_hmac[4..].try_into().unwrap();
        (il, cc)
    };

    // master_privkey = IL (the left 32 bytes of the HMAC output).
    let master_privkey = words_to_scalar(master_il_words);

    // ── Hardened child derivation: m/44'/<coin_type>'/0' ─────────────────
    let (privkey_44, chaincode_44) = {
        let mut sub = b.subcircuit("path[44']");
        hardened_child(
            &mut sub,
            master_chaincode,
            &master_privkey,
            INDEX_44_HARDENED,
        )
    };

    let (privkey_coin, chaincode_coin) = {
        let mut sub = b.subcircuit(format!("path[{coin_type:#x}]"));
        hardened_child(&mut sub, chaincode_44, &privkey_44, coin_type)
    };

    let (final_privkey, _) = {
        let mut sub = b.subcircuit("path[0']");
        hardened_child(&mut sub, chaincode_coin, &privkey_coin, INDEX_0_HARDENED)
    };

    final_privkey
}

/// Build the BIP-32 circuit for a given coin-type hardened index.
/// Use `COIN_TYPE_BITCOIN` or `COIN_TYPE_ETHEREUM`.
fn build(coin_type: u32) -> (ConstraintSystem, BuiltCircuit) {
    let mut b = CircuitBuilder::new();

    // Public: child private key at m/44'/0'/0' (4 little-endian BigUint limbs).
    let child_privkey_wires: [Wire; SCALAR_LIMBS] = std::array::from_fn(|_| b.add_inout());

    // Witness: 64-byte seed from PBKDF2 (Layer 3 output).
    let seed_wires: [Wire; SEED_WIRE_COUNT] = std::array::from_fn(|_| b.add_witness());

    let final_privkey = bip32_subcircuit(&mut b, &seed_wires, coin_type);

    // Bind the computed child key to the public output wires.
    for i in 0..SCALAR_LIMBS {
        b.assert_eq(
            format!("child_privkey_limb_{i}"),
            final_privkey.limbs[i],
            child_privkey_wires[i],
        );
    }

    let circuit = b.build(); // consumes b
    let constraint_system = circuit.constraint_system().clone();
    (
        constraint_system,
        BuiltCircuit {
            circuit,
            seed_wires,
            child_privkey_wires,
        },
    )
}

// ── Reference implementation ──────────────────────────────────────────────

use hmac::{Hmac, Mac};
use sha2::Sha512;

fn hmac_sha512_ref(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut h = Hmac::<Sha512>::new_from_slice(key).unwrap();
    h.update(msg);
    h.finalize().into_bytes().into()
}

/// Compute the BIP-32 child private key at m/44'/<coin_type>'/0'.
/// Use `COIN_TYPE_BITCOIN` or `COIN_TYPE_ETHEREUM`.
/// Returns the 32-byte private key in big-endian representation.
pub fn reference_child_privkey(seed: &[u8; 64], coin_type: u32) -> [u8; 32] {
    let master = hmac_sha512_ref(b"Bitcoin seed", seed);
    let master_privkey = &master[..32];
    let master_chaincode = &master[32..];

    let child = derive_hardened_child(master_chaincode, master_privkey, INDEX_44_HARDENED);
    let child = derive_hardened_child(&child[32..], &child[..32], coin_type);
    let child = derive_hardened_child(&child[32..], &child[..32], INDEX_0_HARDENED);

    child[..32].try_into().unwrap()
}

fn derive_hardened_child(chaincode: &[u8], privkey: &[u8], index: u32) -> [u8; 64] {
    let mut msg = Vec::with_capacity(37);
    msg.push(0x00u8);
    msg.extend_from_slice(privkey);
    msg.extend_from_slice(&index.to_be_bytes());
    let out = hmac_sha512_ref(chaincode, &msg);

    // child_privkey = (IL + parent_privkey) mod n
    let n = secp256k1_n();
    let il = bytes_to_u256_be(&out[..32]);
    let parent = bytes_to_u256_be(privkey);
    let child = (il + parent) % n;

    let mut result = [0u8; 64];
    u256_to_bytes_be(child, &mut result[..32]);
    result[32..].copy_from_slice(&out[32..]);
    result
}

fn secp256k1_n() -> num_bigint::BigUint {
    use hex_literal::hex;
    num_bigint::BigUint::from_bytes_be(&hex!(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"
    ))
}

fn bytes_to_u256_be(b: &[u8]) -> num_bigint::BigUint {
    num_bigint::BigUint::from_bytes_be(b)
}

fn u256_to_bytes_be(n: num_bigint::BigUint, out: &mut [u8]) {
    let bytes = n.to_bytes_be();
    let pad = out.len().saturating_sub(bytes.len());
    out[..pad].fill(0);
    out[pad..].copy_from_slice(&bytes);
}

// ── Prove / Verify ────────────────────────────────────────────────────────

pub fn prove_bip32(seed: &[u8; 64], coin_type: u32) -> Result<Vec<u8>, BiniusError> {
    let (constraint_system, built) = build(coin_type);
    let (_verifier, prover) = setup_prover_and_verifier(constraint_system)?;

    let child_key_be = reference_child_privkey(seed, coin_type);
    let seed_words = bytes_to_big_endian_words::<SEED_WIRE_COUNT>(seed);
    // BigUint limb ordering: [least_sig, ..., most_sig] ← bytes_be → [most_sig, ..., least_sig]
    let child_limbs: [u64; SCALAR_LIMBS] = [
        u64::from_be_bytes(child_key_be[24..32].try_into().unwrap()), // limb 0 (LSW)
        u64::from_be_bytes(child_key_be[16..24].try_into().unwrap()),
        u64::from_be_bytes(child_key_be[8..16].try_into().unwrap()),
        u64::from_be_bytes(child_key_be[0..8].try_into().unwrap()), // limb 3 (MSW)
    ];

    let mut filler = built.circuit.new_witness_filler();
    for (wire, word) in built.seed_wires.iter().zip(seed_words) {
        filler[*wire] = Word(word);
    }
    for (wire, limb) in built.child_privkey_wires.iter().zip(child_limbs) {
        filler[*wire] = Word(limb);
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

/// `expected_child_key` is the 32-byte big-endian private key.
pub fn verify_bip32(
    proof_bytes: &[u8],
    expected_child_key: &[u8; 32],
    coin_type: u32,
) -> Result<bool, BiniusError> {
    let (constraint_system, _) = build(coin_type);

    // Convert big-endian key bytes → BigUint little-endian limb ordering.
    let limbs: Vec<u64> = [
        u64::from_be_bytes(expected_child_key[24..32].try_into().unwrap()),
        u64::from_be_bytes(expected_child_key[16..24].try_into().unwrap()),
        u64::from_be_bytes(expected_child_key[8..16].try_into().unwrap()),
        u64::from_be_bytes(expected_child_key[0..8].try_into().unwrap()),
    ]
    .to_vec();

    let public_section = build_public_section(&constraint_system, &limbs);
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

    fn test_seed() -> [u8; 64] {
        // PBKDF2-HMAC-SHA512("password", "mnemonic", 2048) reference seed.
        let mut seed = [0u8; 64];
        pbkdf2::pbkdf2_hmac::<Sha512>(b"password", b"mnemonic", 2048, &mut seed);
        seed
    }

    #[test]
    fn bip32_ethereum_reference_sanity() {
        let seed = test_seed();
        let key = reference_child_privkey(&seed, COIN_TYPE_ETHEREUM);
        assert_ne!(key, [0u8; 32]);
    }

    #[test]
    fn bip32_bitcoin_reference_sanity() {
        let seed = test_seed();
        let key = reference_child_privkey(&seed, COIN_TYPE_BITCOIN);
        assert_ne!(key, [0u8; 32]);
        // Bitcoin and Ethereum paths must produce different keys.
        let eth_key = reference_child_privkey(&seed, COIN_TYPE_ETHEREUM);
        assert_ne!(key, eth_key);
    }

    #[test]
    fn bip32_ethereum_roundtrip() {
        let seed = test_seed();
        let proof = prove_bip32(&seed, COIN_TYPE_ETHEREUM).unwrap();
        let expected = reference_child_privkey(&seed, COIN_TYPE_ETHEREUM);
        assert!(verify_bip32(&proof, &expected, COIN_TYPE_ETHEREUM).unwrap());
    }

    #[test]
    fn bip32_bitcoin_roundtrip() {
        let seed = test_seed();
        let proof = prove_bip32(&seed, COIN_TYPE_BITCOIN).unwrap();
        let expected = reference_child_privkey(&seed, COIN_TYPE_BITCOIN);
        assert!(verify_bip32(&proof, &expected, COIN_TYPE_BITCOIN).unwrap());
    }

    #[test]
    fn bip32_rejects_wrong_key() {
        let seed = test_seed();
        let proof = prove_bip32(&seed, COIN_TYPE_ETHEREUM).unwrap();
        let mut wrong = reference_child_privkey(&seed, COIN_TYPE_ETHEREUM);
        wrong[0] ^= 1;
        assert!(!verify_bip32(&proof, &wrong, COIN_TYPE_ETHEREUM).unwrap());
    }
}
