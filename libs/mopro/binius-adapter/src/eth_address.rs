//! Layers 5 + 6 — secp256k1 scalar multiplication → Keccak-256 → Ethereum address.
//!
//! Witness:  child private key (32 B, output of Layer 4 BIP-32)
//! Public:   Keccak-256 hash of the uncompressed public key (32 B)
//!           The Ethereum address is the last 20 bytes: `hash[12..32]`.
//!           Extracting those 20 bytes is a trivial off-circuit check.
//!
//! ## Circuit structure
//!
//! 1. **L5 — secp256k1 scalar mult**: `pubkey = privkey × G`
//!    Uses `scalar_mul_naive` (256-bit double-and-add over the secp256k1 curve).
//!    The generator G is embedded as circuit constants using the hardcoded
//!    coordinates from the secp256k1 spec.
//!
//! 2. **L6 — Keccak-256**: hash the uncompressed 64-byte public key.
//!    The pubkey wires (BigUint, LE limbs, big-endian field encoding) are
//!    converted to Keccak's LE byte encoding via `swap_bytes` — a full
//!    64-bit byte-reversal that matches the difference between the secp256k1
//!    coordinate field (BE u64 words) and Keccak's LE u64 words.

use binius_circuits::bignum::BigUint;
use binius_circuits::bytes::swap_bytes;
// `scalar_mul` is the endomorphism-optimized version (~128 doublings vs 256 for
// `scalar_mul_naive`). It uses `secp256k1_endomorphism_split_hint` to split the
// scalar into two ~128-bit halves; the hint outputs are evaluated by Binius's
// bytecode interpreter inside `populate_wire_witness`, which reads input values
// at evaluation time — works correctly with `add_witness()` scalars.
use binius_circuits::ecdsa::scalar_mul::scalar_mul;
use binius_circuits::keccak::Keccak256;
use binius_circuits::secp256k1::{N_LIMBS, Secp256k1, Secp256k1Affine};
use binius_core::Word;
use binius_core::constraint_system::ConstraintSystem;
use binius_frontend::{CircuitBuilder, Wire};
use binius_verifier::config::StdChallenger;
use binius_verifier::transcript::{ProverTranscript, VerifierTranscript};

use crate::common::{
    BiniusError, build_public_section, bytes_to_big_endian_words, setup_prover_and_verifier,
    setup_verifier_only,
};

// ── Constants ─────────────────────────────────────────────────────────────

const PRIVKEY_BYTES: usize = 32;
const KECCAK_HASH_BYTES: usize = 32;
const KECCAK_HASH_WIRE_COUNT: usize = KECCAK_HASH_BYTES / 8; // 4 LE u64 wires

// ETH address = last 20 bytes of hash. Wire representation:
//   wire 0: 4 bytes (hash[12..16]) in the low u32 of a u64 LE wire
//   wire 1: 8 bytes (hash[16..24]) as a full u64 LE wire
//   wire 2: 8 bytes (hash[24..32]) as a full u64 LE wire
// Total 3 wires = 24 B, where the high 4 B of wire 0 are unused.
pub(crate) const ETH_ADDRESS_WIRE_COUNT: usize = 3;
pub(crate) const ETH_ADDRESS_BYTES: usize = 20;

// secp256k1 generator coordinates (big-endian, from the curve spec).
const GX: [u8; 32] =
    hex_literal::hex!("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");
const GY: [u8; 32] =
    hex_literal::hex!("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8");

// ── Wire helpers ──────────────────────────────────────────────────────────

/// Convert 4 BigUint limbs (secp256k1 coordinate, LE u64 wires holding
/// BE-encoded field elements) to 4 Keccak message wires (LE u64 wires
/// holding LE-encoded bytes).
///
/// The secp256k1 coordinate BigUint stores limb[3] as the most-significant
/// 8 bytes (big-endian). Keccak expects u64::from_le_bytes, so each limb
/// needs its bytes reversed via `swap_bytes`.
fn coord_to_keccak_wires(b: &CircuitBuilder, coord: &BigUint) -> [Wire; N_LIMBS] {
    [
        swap_bytes(b, coord.limbs[3]), // bytes 0-7 of coordinate in LE u64 form
        swap_bytes(b, coord.limbs[2]),
        swap_bytes(b, coord.limbs[1]),
        swap_bytes(b, coord.limbs[0]), // bytes 24-31
    ]
}

/// Construct the secp256k1 generator point G from hardcoded constants.
/// G is a public, fixed curve point — hardcoding it avoids needing access
/// to the private `coords_gen` function inside binius_circuits.
pub(crate) fn generator_point(b: &CircuitBuilder) -> Secp256k1Affine {
    let gx = BigUint::new_constant(b, &num_bigint::BigUint::from_bytes_be(&GX));
    let gy = BigUint::new_constant(b, &num_bigint::BigUint::from_bytes_be(&GY));
    Secp256k1Affine {
        x: gx,
        y: gy,
        is_point_at_infinity: b.add_constant(Word::ZERO),
    }
}

// ── Circuit build ─────────────────────────────────────────────────────────

struct BuiltCircuit {
    circuit: binius_frontend::Circuit,
    privkey_bignum: BigUint,
    eth_address_wires: [Wire; ETH_ADDRESS_WIRE_COUNT],
    // Keccak256 owns free-witness wires for both the digest hint AND the
    // internal `padded_message` block. Both must be filled at prove time:
    // `populate_wire_witness` only evaluates gate outputs, not free witnesses,
    // so the gadget's own populate_* helpers are the only way to set them.
    keccak: Keccak256,
}

/// Output of [`eth_address_subcircuit`]. The address wires are gate outputs
/// (3 LE u64 wires holding the 20-byte address); the keccak gadget is
/// returned because its `padded_message` and `digest` are free witnesses
/// that the prover must populate via `populate_message` / `populate_digest`.
pub(crate) struct EthAddressSubcircuit {
    pub address_wires: [Wire; ETH_ADDRESS_WIRE_COUNT],
    pub keccak: Keccak256,
}

/// L5+L6 sub-circuit: given a secp256k1 private key as a `BigUint` (4 LE
/// limbs), compute the uncompressed public key via `scalar_mul`, hash it
/// with Keccak-256, and return the last-20-byte Ethereum address as 3 LE
/// u64 wires. No inout/witness allocation — used standalone by `build()`
/// and as the tail of the L7 compose pipeline.
pub(crate) fn eth_address_subcircuit(
    b: &CircuitBuilder,
    privkey_bignum: &BigUint,
) -> EthAddressSubcircuit {
    // ── L5: secp256k1 scalar multiplication ──────────────────────────────
    // `scalar_mul` splits privkey into two ~128-bit halves using the secp256k1
    // endomorphism, then does ~128 simultaneous doublings instead of 256.
    let pubkey = {
        let scalar = b.subcircuit("L5_scalar_mul");
        let curve = Secp256k1::new(&scalar);
        let generator = generator_point(&scalar);
        scalar_mul(&scalar, &curve, privkey_bignum, generator)
    };

    // ── L6: Keccak-256 of uncompressed pubkey ────────────────────────────
    // Message = pubkey_x_bytes || pubkey_y_bytes (64 bytes = 8 wires).
    let keccak_section = b.subcircuit("L6_keccak");
    let x_keccak_wires = coord_to_keccak_wires(&keccak_section, &pubkey.x);
    let y_keccak_wires = coord_to_keccak_wires(&keccak_section, &pubkey.y);
    let message_wires: Vec<Wire> = x_keccak_wires
        .iter()
        .chain(y_keccak_wires.iter())
        .copied()
        .collect();

    let keccak_len = keccak_section.add_constant(Word(64u64)); // len_bytes as a wire
    let keccak_digest: [Wire; KECCAK_HASH_WIRE_COUNT] =
        std::array::from_fn(|_| keccak_section.add_witness()); // intermediate: full 32-B hash
    let keccak = Keccak256::new(&keccak_section, keccak_len, keccak_digest, message_wires);

    // Extract Ethereum address = hash[12..32] from the 4 Keccak digest wires.
    // Keccak digest wires are LE u64: digest[k] = u64::from_le_bytes(hash[k*8..k*8+8]).
    //   hash[12..16] = high 4 bytes of digest[1] (bits 63..32 in LE u64)
    //     → shr(digest[1], 32) gives these 4 bytes in the low u32
    //   hash[16..24] = digest[2] entirely
    //   hash[24..32] = digest[3] entirely
    let address_wires = [
        keccak_section.shr(keccak.digest[1], 32),
        keccak.digest[2],
        keccak.digest[3],
    ];

    EthAddressSubcircuit {
        address_wires,
        keccak,
    }
}

fn build() -> (ConstraintSystem, BuiltCircuit) {
    let b = CircuitBuilder::new();

    // Public: Ethereum address (last 20 B of Keccak hash), represented as
    // 3 LE u64 wires (the high 4 B of wire 0 hold hash[12..16] in the low u32).
    let eth_address_wires: [Wire; ETH_ADDRESS_WIRE_COUNT] = std::array::from_fn(|_| b.add_inout());

    // Witness: 32-byte private key (4 BigUint limbs, LE).
    let privkey_bignum = BigUint::new_witness(&b, N_LIMBS);

    let sub = eth_address_subcircuit(&b, &privkey_bignum);

    b.assert_eq("eth_addr_0", sub.address_wires[0], eth_address_wires[0]);
    b.assert_eq("eth_addr_1", sub.address_wires[1], eth_address_wires[1]);
    b.assert_eq("eth_addr_2", sub.address_wires[2], eth_address_wires[2]);

    let circuit = b.build();
    let constraint_system = circuit.constraint_system().clone();
    (
        constraint_system,
        BuiltCircuit {
            circuit,
            privkey_bignum,
            eth_address_wires,
            keccak: sub.keccak,
        },
    )
}

// ── Reference implementation ──────────────────────────────────────────────

/// Compute the uncompressed secp256k1 public key bytes (64 B: x || y, no 04 prefix).
pub(crate) fn pubkey_bytes(privkey_be: &[u8; PRIVKEY_BYTES]) -> [u8; 64] {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let secret = k256::SecretKey::from_bytes(privkey_be.into()).expect("valid privkey");
    secret.public_key().to_encoded_point(false).as_bytes()[1..]
        .try_into()
        .unwrap()
}

/// Derive the Ethereum address (20 bytes, no 0x prefix) from a private key.
pub fn reference_eth_address(privkey_be: &[u8; PRIVKEY_BYTES]) -> [u8; ETH_ADDRESS_BYTES] {
    use sha3::Digest;
    let hash: [u8; 32] = sha3::Keccak256::digest(pubkey_bytes(privkey_be)).into();
    hash[12..32].try_into().unwrap()
}

/// Convert a 20-byte Ethereum address to the 3-wire LE representation
/// used as the circuit's public section:
///   wire 0 = u64::from_le_bytes([addr[0..4], 0, 0, 0, 0])   (4 addr bytes)
///   wire 1 = u64::from_le_bytes(addr[4..12])
///   wire 2 = u64::from_le_bytes(addr[12..20])
pub(crate) fn address_to_inouts(addr: &[u8; ETH_ADDRESS_BYTES]) -> [u64; ETH_ADDRESS_WIRE_COUNT] {
    let mut w0_bytes = [0u8; 8];
    w0_bytes[..4].copy_from_slice(&addr[..4]);
    [
        u64::from_le_bytes(w0_bytes),
        u64::from_le_bytes(addr[4..12].try_into().unwrap()),
        u64::from_le_bytes(addr[12..20].try_into().unwrap()),
    ]
}

// ── Prove / Verify ────────────────────────────────────────────────────────

pub fn prove_eth_address(privkey_be: &[u8; PRIVKEY_BYTES]) -> Result<Vec<u8>, BiniusError> {
    let (constraint_system, built) = build();
    let (_verifier, prover) = setup_prover_and_verifier(constraint_system)?;

    let address = reference_eth_address(privkey_be);
    let privkey_limbs = bytes_to_big_endian_words::<N_LIMBS>(privkey_be);
    // BigUint LE limb ordering: limb[0] = LSW = privkey_limbs[3] (last big-endian word).
    let privkey_bignum_values = [
        privkey_limbs[3],
        privkey_limbs[2],
        privkey_limbs[1],
        privkey_limbs[0],
    ];
    let address_inouts = address_to_inouts(&address);

    // Compute the Keccak hash out-of-circuit.
    // The Keccak gadget owns two sets of free-witness wires that
    // `populate_wire_witness` will NOT auto-fill: the 4 digest words AND
    // the internal `padded_message` block (rate=136 B, populated from the
    // raw message bytes plus 0x01/0x80 padding). Both must be supplied via
    // the gadget's helpers; the digest is verified inside the circuit, and
    // the padded_message is constrained equal to `swap_bytes(pubkey_xy)` on
    // non-boundary words plus the correct padding bytes elsewhere.
    let pubkey = pubkey_bytes(privkey_be);
    let keccak_hash: [u8; 32] = {
        use sha3::Digest;
        sha3::Keccak256::digest(pubkey).into()
    };

    let mut filler = built.circuit.new_witness_filler();
    for (wire, &val) in built
        .privkey_bignum
        .limbs
        .iter()
        .zip(privkey_bignum_values.iter())
    {
        filler[*wire] = Word(val);
    }
    for (wire, &val) in built.eth_address_wires.iter().zip(address_inouts.iter()) {
        filler[*wire] = Word(val);
    }
    // populate_message also writes to the message wires, but those are gate
    // outputs from `swap_bytes(scalar_mul output)` — `populate_wire_witness`
    // overwrites them in topological order, so the pre-write is harmless.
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

pub fn verify_eth_address(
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

    fn test_privkey() -> [u8; 32] {
        // Use the BIP-32 Ethereum child key derived from ("password", "mnemonic", 2048).
        let mut seed = [0u8; 64];
        pbkdf2::pbkdf2_hmac::<sha2::Sha512>(b"password", b"mnemonic", 2048, &mut seed);
        crate::bip32::reference_child_privkey(&seed, crate::bip32::COIN_TYPE_ETHEREUM)
    }

    #[test]
    fn reference_address_sanity() {
        let key = test_privkey();
        let addr = reference_eth_address(&key);
        // Ethereum addresses are 20 bytes and non-zero for any valid key.
        assert_ne!(addr, [0u8; 20]);
    }

    /// Full ZK roundtrip on host. This is the only test that actually exercises
    /// `prove_eth_address` and `verify_eth_address` end-to-end — a passing
    /// `reference_address_sanity` gives no signal about the ZK code paths.
    ///
    /// Run with: cargo test -p binius-adapter eth_address_zk_roundtrip -- --nocapture
    /// Roughly 3 s in debug, sub-second in release on Apple Silicon (endo
    /// `scalar_mul` does ~128 doublings; the original `scalar_mul_naive`
    /// ran 256 and was several times slower).
    #[test]
    fn eth_address_zk_roundtrip() {
        let key = test_privkey();
        eprintln!("[eth_address_zk_roundtrip] proving...");
        let proof = match prove_eth_address(&key) {
            Ok(p) => {
                eprintln!("[eth_address_zk_roundtrip] proof {} bytes", p.len());
                p
            }
            Err(e) => panic!("prove_eth_address failed: {e:?}"),
        };
        let expected = reference_eth_address(&key);
        eprintln!(
            "[eth_address_zk_roundtrip] verifying against address {:x?}",
            &expected
        );
        match verify_eth_address(&proof, &expected) {
            Ok(true) => eprintln!("[eth_address_zk_roundtrip] verified ✓"),
            Ok(false) => panic!("verify_eth_address returned false — proof invalid"),
            Err(e) => panic!("verify_eth_address failed: {e:?}"),
        }
    }
}
