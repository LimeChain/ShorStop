#![cfg_attr(feature = "guest", no_std)]

//! Jolt guest — one `#[jolt::provable]` per BIP-39 recovery stage, mirroring
//! `binius_adapter`'s layer modules so the two backends can be compared
//! apples-to-apples.
//!
//! Layer map (matches `binius-adapter/src/`):
//!   L0  check_42                — trivial baseline (envelope cost)
//!   L1  sha512                  — software (no SHA-512 precompile in Jolt)
//!   L1.5 keccak                 — `jolt_inlines_keccak256` precompile
//!   L2  hmac_sha512             — software SHA-512 wrapped in HMAC
//!   L3  pbkdf2                  — software, BIP-39 salt "mnemonic"
//!   L4  bip32                   — software HMAC-SHA512 + secp256k1 Fr.add
//!   L5+L6 eth_address           — secp256k1 GLV scalar mult (Fq mul/sq
//!                                 precompiles + Fr.glv decomposition
//!                                 precompile) → Keccak precompile
//!   L7  mnemonic_to_address     — full pipeline composed
//!
//! Keys / mnemonic byte length is fixed at 32 because serde's default array
//! impls top out at `[T; 32]` (see comment on `keccak` below). The actual
//! contents are zero-padded; an explicit `_len` arg carries the real length.
//!
//! Output for any 64-byte digest is returned as `([u8; 32], [u8; 32])` for
//! the same reason — postcard tuples serialize fine, but bare `[u8; 64]` does
//! not without `serde-big-array`.

extern crate alloc;

use sha2::{Digest, Sha512};

use jolt_inlines_secp256k1::{Secp256k1Fr, Secp256k1Point, Secp256k1PointExt};

// ─── L0 ──────────────────────────────────────────────────────────────────────

/// Layer 0 — trivial baseline. Asserts the input equals 42 and returns 42.
/// Matches `binius_adapter::check_42` (and the role of the old `fib` baseline).
#[jolt::provable(heap_size = 4096, max_trace_length = 4096)]
fn check_42(input: u32) -> u32 {
    assert_eq!(input, 42);
    42
}

/// Fibonacci baseline kept as an alternative envelope-cost benchmark.
#[jolt::provable(heap_size = 32768, max_trace_length = 65536)]
fn fib(n: u32) -> u128 {
    let mut a: u128 = 0;
    let mut b: u128 = 1;
    let mut sum: u128;
    for _ in 1..n {
        sum = a + b;
        a = b;
        b = sum;
    }

    b
}

// ─── L1 SHA-512 ──────────────────────────────────────────────────────────────

/// Layer 1 — SHA-512 of an `input_len`-byte prefix of `input`.
/// Software implementation (Jolt has no SHA-512 inline precompile; the
/// `jolt-inlines-sha2` crate only ships SHA-256). Comparable to
/// `binius_adapter::sha512::prove_sha512`.
#[jolt::provable(heap_size = 16384, max_trace_length = 65536)]
fn sha512(input: [u8; 32], input_len: u32) -> ([u8; 32], [u8; 32]) {
    let len = input_len as usize;
    let mut hasher = Sha512::new();
    hasher.update(&input[..len]);
    let mut out = [0u8; 64];
    out.copy_from_slice(&hasher.finalize());
    split64(out)
}

// ─── L1.5 Keccak ─────────────────────────────────────────────────────────────

/// Hash a fixed 32-byte input with Keccak-256, dispatched to Jolt's inline
/// precompile (custom opcode 0x0B). Comparable to:
///   - `binius_adapter::keccak::prove_keccak`
///   - `plonky3_adapter::prove_keccak_perms(1)`
///
/// Each call = 1 Keccak-f permutation (rate=136 B; 32 B + 0x01..0x80
/// padding ≪ 136). Input is 32 B not 64 B because serde's default
/// `Serialize` impl tops out at `[T; 32]` — needed for the macro's
/// postcard-encoded boundary. Behavior is identical: still one perm.
#[jolt::provable(heap_size = 32768, max_trace_length = 65536)]
fn keccak(input: [u8; 32]) -> [u8; 32] {
    jolt_inlines_keccak256::Keccak256::digest(&input)
}

// ─── L2 HMAC-SHA512 ──────────────────────────────────────────────────────────

/// Layer 2 — HMAC-SHA512(key=`key[..key_len]`, msg=`message`).
/// Comparable to `binius_adapter::hmac::prove_hmac_sha512`.
#[jolt::provable(heap_size = 32768, max_trace_length = 131072)]
fn hmac_sha512(key: [u8; 32], key_len: u32, message: [u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mac = hmac_sha512_impl(&key[..key_len as usize], &message);
    split64(mac)
}

// ─── L3 PBKDF2-HMAC-SHA512 ───────────────────────────────────────────────────

/// Layer 3 — PBKDF2-HMAC-SHA512 with the BIP-39 salt "mnemonic", `iterations`
/// iterations, single 64-byte block (dkLen = 64). Comparable to
/// `binius_adapter::pbkdf2::prove_pbkdf2`.
///
/// Sized for the L3 envelope sweep (c ∈ {1, 2, 4, 8}): each iteration is
/// ~2 SHA-512 compressions ≈ ~30 k RISC-V cycles in software, so c=8 fits
/// in well under 2^19. The full c=2048 budget is exercised end-to-end via
/// `mnemonic_to_address` (L7) which has its own larger trace cap; keeping
/// this one small means the Dory URS for L3_x rows doesn't get sized for
/// 2^27 when only 2^19 is needed.
#[jolt::provable(heap_size = 65536, max_trace_length = 524288)]
fn pbkdf2(
    password: [u8; 32],
    password_len: u32,
    iterations: u32,
) -> ([u8; 32], [u8; 32]) {
    let seed = pbkdf2_hmac_sha512_block_one(&password[..password_len as usize], iterations);
    split64(seed)
}

// ─── L4 BIP-32 ───────────────────────────────────────────────────────────────

/// Layer 4 — BIP-32 hardened derivation along m/44'/`coin_type`'/0'.
/// Seed is split into two halves to fit serde's 32-element array limit.
/// Comparable to `binius_adapter::bip32::prove_bip32`.
#[jolt::provable(heap_size = 65536, max_trace_length = 524288)]
fn bip32(seed_lo: [u8; 32], seed_hi: [u8; 32], coin_type: u32) -> [u8; 32] {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&seed_lo);
    seed[32..].copy_from_slice(&seed_hi);
    bip32_eth_chain(&seed, coin_type)
}

// ─── L5 + L6 eth_address ─────────────────────────────────────────────────────

/// Layers 5 + 6 — secp256k1 scalar mult (privkey × G) using GLV decomposition,
/// then Keccak-256 → last 20 bytes = ETH address. Both stages use Jolt
/// precompiles: secp256k1 Fq.mul/Fq.square/Fr.glv_decompose for L5, the
/// Keccak inline for L6. Comparable to
/// `binius_adapter::eth_address::prove_eth_address`.
#[jolt::provable(heap_size = 65536, max_trace_length = 524288)]
fn eth_address(privkey: [u8; 32]) -> [u8; 20] {
    eth_address_from_privkey(&privkey)
}

// ─── L7 full pipeline ────────────────────────────────────────────────────────

/// Layer 7 — full BIP-39 password → ETH address proof. PBKDF2 c=2048 dominates;
/// the trace budget is ~80–100 M cycles so we set `max_trace_length` high.
/// Comparable to `binius_adapter::mnemonic_to_address::prove_mnemonic_to_address`.
#[jolt::provable(heap_size = 131072, max_trace_length = 134217728)]
fn mnemonic_to_address(password: [u8; 32], password_len: u32) -> [u8; 20] {
    let seed = pbkdf2_hmac_sha512_block_one(&password[..password_len as usize], 2048);
    let privkey = bip32_eth_chain(&seed, 0x8000_003C); // m/44'/60'/0'
    eth_address_from_privkey(&privkey)
}

// ─── helpers ─────────────────────────────────────────────────────────────────

#[inline]
fn split64(d: [u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&d[..32]);
    b.copy_from_slice(&d[32..]);
    (a, b)
}

/// HMAC-SHA512(key, message). Block size = 128 B; SHA-512 the key down if oversized.
fn hmac_sha512_impl(key: &[u8], message: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha512::new();
        h.update(key);
        let mut digest = [0u8; 64];
        digest.copy_from_slice(&h.finalize());
        k[..64].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; BLOCK];
    let mut opad = [0u8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5C;
    }

    let mut inner = [0u8; 64];
    {
        let mut h = Sha512::new();
        h.update(&ipad);
        h.update(message);
        inner.copy_from_slice(&h.finalize());
    }

    let mut outer = [0u8; 64];
    {
        let mut h = Sha512::new();
        h.update(&opad);
        h.update(&inner);
        outer.copy_from_slice(&h.finalize());
    }
    outer
}

/// HMAC-SHA512(key, part_a || part_b). Saves assembling a buffer for the
/// PBKDF2 first-iteration message ("mnemonic" || INT(1)).
fn hmac_sha512_two_part(key: &[u8], part_a: &[u8], part_b: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha512::new();
        h.update(key);
        let mut digest = [0u8; 64];
        digest.copy_from_slice(&h.finalize());
        k[..64].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; BLOCK];
    let mut opad = [0u8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5C;
    }

    let mut inner = [0u8; 64];
    {
        let mut h = Sha512::new();
        h.update(&ipad);
        h.update(part_a);
        h.update(part_b);
        inner.copy_from_slice(&h.finalize());
    }

    let mut outer = [0u8; 64];
    {
        let mut h = Sha512::new();
        h.update(&opad);
        h.update(&inner);
        outer.copy_from_slice(&h.finalize());
    }
    outer
}

/// PBKDF2-HMAC-SHA512 with the literal BIP-39 salt "mnemonic", dkLen = 64
/// (i.e. only block index 1 is needed — T_1).
fn pbkdf2_hmac_sha512_block_one(password: &[u8], iterations: u32) -> [u8; 64] {
    let salt: &[u8] = b"mnemonic";
    let block_idx = 1u32.to_be_bytes();
    let mut u = hmac_sha512_two_part(password, salt, &block_idx);
    let mut t = u;
    for _ in 1..iterations {
        u = hmac_sha512_impl(password, &u);
        for i in 0..64 {
            t[i] ^= u[i];
        }
    }
    t
}

/// BIP-32 hardened derivation along m/44'/`coin_type`'/0' — returns the
/// 32-byte child private key (big-endian).
fn bip32_eth_chain(seed: &[u8; 64], coin_type: u32) -> [u8; 32] {
    let master = hmac_sha512_impl(b"Bitcoin seed", seed);
    let mut privkey = [0u8; 32];
    privkey.copy_from_slice(&master[..32]);
    let mut chaincode = [0u8; 32];
    chaincode.copy_from_slice(&master[32..]);

    for &index in &[0x8000_002Cu32, coin_type, 0x8000_0000u32] {
        let mut msg = [0u8; 37];
        msg[0] = 0x00;
        msg[1..33].copy_from_slice(&privkey);
        msg[33..37].copy_from_slice(&index.to_be_bytes());

        let h = hmac_sha512_impl(&chaincode, &msg);
        let il = &h[..32];

        // child_privkey = (IL + parent_privkey) mod n. Modular addition
        // dispatches through `Secp256k1Fr` (arkworks Fr add — no inline
        // precompile for modular add, but cheap and correct).
        let parent_fr = fr_from_be_bytes(&privkey);
        let il_fr = fr_from_be_bytes(il);
        let child_fr = il_fr.add(&parent_fr);
        privkey = fr_to_be_bytes(&child_fr);

        chaincode.copy_from_slice(&h[32..]);
    }
    privkey
}

fn fr_from_be_bytes(b: &[u8]) -> Secp256k1Fr {
    // Big-endian bytes [0..32] → Fr limbs (LE; limb[0] = LSW).
    let limbs = [
        u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
    ];
    // BIP-32: IL ≥ n with probability < 2^-128 — never seen in practice. If
    // it happens the spec says retry with the next derivation, but for the
    // benchmark we just panic.
    Secp256k1Fr::from_u64_arr(&limbs).expect("BIP-32 IL >= n (rejected by spec; should never occur)")
}

fn fr_to_be_bytes(fr: &Secp256k1Fr) -> [u8; 32] {
    let l = fr.e();
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&l[3].to_be_bytes());
    out[8..16].copy_from_slice(&l[2].to_be_bytes());
    out[16..24].copy_from_slice(&l[1].to_be_bytes());
    out[24..32].copy_from_slice(&l[0].to_be_bytes());
    out
}

/// pubkey = privkey × G, then Keccak-256(pubkey_x || pubkey_y).last(20).
fn eth_address_from_privkey(privkey: &[u8; 32]) -> [u8; 20] {
    let k = fr_from_be_bytes(privkey);
    let pubkey = scalar_mul_g(&k);
    pubkey_to_eth_address(&pubkey)
}

/// 2-scalar GLV multi-scalar multiplication: privkey × G = k1 × G + k2 × λG,
/// where (k1, k2) come from the secp256k1 GLV decomposition precompile and
/// each scalar fits in 128 bits. ~128 doublings + ~64 adds, each step using
/// Fq mul/square/div precompiles internally.
fn scalar_mul_g(k: &Secp256k1Fr) -> Secp256k1Point {
    let decomp = k.glv_decompose();
    let g = Secp256k1Point::generator();
    let lambda_g = Secp256k1Point::generator_w_endomorphism();
    let p1 = if decomp[0].0 { g.neg() } else { g };
    let p2 = if decomp[1].0 { lambda_g.neg() } else { lambda_g };
    let p12 = p1.add(&p2);
    let k1 = decomp[0].1;
    let k2 = decomp[1].1;

    let mut acc = Secp256k1Point::infinity();
    let mut started = false;
    for i in (0..128).rev() {
        if started {
            acc = acc.double();
        }
        let b1 = ((k1 >> i) & 1) as u32;
        let b2 = ((k2 >> i) & 1) as u32;
        let idx = b1 | (b2 << 1);
        if idx != 0 {
            let p = match idx {
                1 => &p1,
                2 => &p2,
                3 => &p12,
                _ => unreachable!(),
            };
            if started {
                acc = acc.add(p);
            } else {
                acc = p.clone();
                started = true;
            }
        }
    }
    acc
}

fn pubkey_to_eth_address(pubkey: &Secp256k1Point) -> [u8; 20] {
    // Point coords are stored as Fq limbs (LE; limb[0] = LSW). Encode as
    // big-endian bytes for Keccak — same convention as `eth_address.rs` in
    // the Binius adapter.
    let x = pubkey.x().e();
    let y = pubkey.y().e();
    let mut bytes = [0u8; 64];
    bytes[0..8].copy_from_slice(&x[3].to_be_bytes());
    bytes[8..16].copy_from_slice(&x[2].to_be_bytes());
    bytes[16..24].copy_from_slice(&x[1].to_be_bytes());
    bytes[24..32].copy_from_slice(&x[0].to_be_bytes());
    bytes[32..40].copy_from_slice(&y[3].to_be_bytes());
    bytes[40..48].copy_from_slice(&y[2].to_be_bytes());
    bytes[48..56].copy_from_slice(&y[1].to_be_bytes());
    bytes[56..64].copy_from_slice(&y[0].to_be_bytes());
    let hash = jolt_inlines_keccak256::Keccak256::digest(&bytes);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    addr
}
