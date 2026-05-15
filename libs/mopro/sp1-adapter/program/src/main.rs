//! SP1 guest — one entry point, dispatched by a `u8` tag read off stdin.
//!
//! Unlike Jolt's `#[provable]` macro (which generates one program per
//! function), SP1 compiles a single ELF and the host passes inputs over
//! `SP1Stdin`. To get layer-by-layer measurements we just branch on a
//! `tag` byte and accept the slightly inflated trace for the dispatch
//! prelude — the actual prover work is dominated by the chosen layer.
//!
//! Tag map (matches binius/jolt adapter ordering):
//!   0  check_42     — trivial baseline (envelope cost)
//!   1  fib          — alternative baseline
//!   2  sha512       — SHA-512 of `input[..input_len]` (precompile)
//!   3  hmac_sha512  — HMAC-SHA512(key[..key_len], message) (precompile)
//!   4  pbkdf2       — PBKDF2-HMAC-SHA512(password[..password_len],
//!                     salt=b"mnemonic", iterations, dkLen=64)
//!
//! SHA-512 (and therefore everything downstream) goes through SP1's
//! patched `sha2` crate — see ../Cargo.toml `[patch.crates-io]`. Each
//! `compress512` call becomes one custom-opcode dispatch instead of the
//! ~24k RISC-V cycles a software impl would burn.
//!
//! Output convention: 64-byte digests are emitted with `commit_slice` so
//! the host can `read_slice(&mut [u8; 64])` back. Avoids serde's 32-element
//! array limit that the Jolt guest had to pair-split around.

#![no_main]
sp1_zkvm::entrypoint!(main);

use sha2::{Digest, Sha512};

const TAG_CHECK_42: u8 = 0;
const TAG_FIB: u8 = 1;
const TAG_SHA512: u8 = 2;
const TAG_HMAC_SHA512: u8 = 3;
const TAG_PBKDF2: u8 = 4;

pub fn main() {
    let tag: u8 = sp1_zkvm::io::read();
    match tag {
        TAG_CHECK_42 => {
            let input: u32 = sp1_zkvm::io::read();
            assert_eq!(input, 42);
            sp1_zkvm::io::commit(&42u32);
        }
        TAG_FIB => {
            let n: u32 = sp1_zkvm::io::read();
            let mut a: u128 = 0;
            let mut b: u128 = 1;
            for _ in 1..n {
                let sum = a + b;
                a = b;
                b = sum;
            }
            sp1_zkvm::io::commit(&b);
        }
        TAG_SHA512 => {
            let input: [u8; 32] = sp1_zkvm::io::read();
            let input_len: u32 = sp1_zkvm::io::read();
            let mut hasher = Sha512::new();
            hasher.update(&input[..input_len as usize]);
            let out: [u8; 64] = hasher.finalize().into();
            sp1_zkvm::io::commit_slice(&out);
        }
        TAG_HMAC_SHA512 => {
            let key: [u8; 32] = sp1_zkvm::io::read();
            let key_len: u32 = sp1_zkvm::io::read();
            let message: [u8; 32] = sp1_zkvm::io::read();
            let mac = hmac_sha512(&key[..key_len as usize], &message);
            sp1_zkvm::io::commit_slice(&mac);
        }
        TAG_PBKDF2 => {
            let password: [u8; 32] = sp1_zkvm::io::read();
            let password_len: u32 = sp1_zkvm::io::read();
            let iterations: u32 = sp1_zkvm::io::read();
            let out = pbkdf2_hmac_sha512_block_one(
                &password[..password_len as usize],
                iterations,
            );
            sp1_zkvm::io::commit_slice(&out);
        }
        _ => panic!("unknown tag"),
    }
}

/// HMAC-SHA512(key, message). Block size = 128 B; SHA-512 the key down if oversized.
/// Hand-rolled to match the jolt-adapter implementation byte-for-byte so the
/// only variable in the cross-backend comparison is the prover/encoding, not
/// the algorithm.
fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha512::new();
        h.update(key);
        let digest: [u8; 64] = h.finalize().into();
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

/// HMAC-SHA512(key, part_a || part_b) without assembling a contiguous buffer.
/// Saves a heap allocation for the PBKDF2 first-iteration message
/// ("mnemonic" || INT(1)). Byte-identical to the jolt-adapter helper.
fn hmac_sha512_two_part(key: &[u8], part_a: &[u8], part_b: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha512::new();
        h.update(key);
        let digest: [u8; 64] = h.finalize().into();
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

/// PBKDF2-HMAC-SHA512 with the literal BIP-39 salt "mnemonic", dkLen=64.
/// Only block index 1 (T_1) is computed since the seed is 64 bytes ==
/// one HMAC-SHA512 output. Each iteration costs 2 SHA-512 compressions
/// (one for the inner block, one for the outer block of HMAC); via the
/// SP1 precompile that's 2 custom-opcode dispatches per iteration. c=2048
/// → 4096 precompile invocations, ~constant per-invocation cost.
fn pbkdf2_hmac_sha512_block_one(password: &[u8], iterations: u32) -> [u8; 64] {
    let salt: &[u8] = b"mnemonic";
    let block_idx = 1u32.to_be_bytes();
    let mut u = hmac_sha512_two_part(password, salt, &block_idx);
    let mut t = u;
    for _ in 1..iterations {
        u = hmac_sha512(password, &u);
        for i in 0..64 {
            t[i] ^= u[i];
        }
    }
    t
}
