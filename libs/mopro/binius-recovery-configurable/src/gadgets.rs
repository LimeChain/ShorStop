//! Constrained SHA-512, SLIP-0010, and fixed-base Edwards arithmetic.
use binius_circuits::{
    bignum::{self, BigUint, PseudoMersennePrimeField},
    hmac::hmac_sha512_fixed,
    sha512::sha512_fixed,
};
use binius_frontend::{CircuitBuilder, Wire};
use num_bigint::BigUint as N;

pub(crate) fn modulus() -> N {
    (N::from(1u8) << 255) - N::from(19u8)
}
fn constant(b: &CircuitBuilder, n: &N) -> BigUint {
    BigUint::new_constant(b, n).zero_extend(b, 4)
}
fn canonical(b: &CircuitBuilder, f: &PseudoMersennePrimeField, x: BigUint) -> BigUint {
    b.assert_true(
        "canonical field element",
        bignum::biguint_lt(b, &x, f.modulus()),
    );
    x
}
fn sub(b: &CircuitBuilder, f: &PseudoMersennePrimeField, x: &BigUint, y: &BigUint) -> BigUint {
    // Upstream sub computes p-y, which is p when y=0; canonicalize its output explicitly.
    canonical(b, f, f.sub(b, x, y))
}
fn mul(b: &CircuitBuilder, f: &PseudoMersennePrimeField, x: &BigUint, y: &BigUint) -> BigUint {
    canonical(b, f, f.mul(b, x, y))
}
fn add(b: &CircuitBuilder, f: &PseudoMersennePrimeField, x: &BigUint, y: &BigUint) -> BigUint {
    canonical(b, f, f.add(b, x, y))
}

pub(crate) fn slip10(
    b: &mut CircuitBuilder,
    seed: &[Wire; 8],
    account: u32,
    change: u32,
) -> [Wire; 4] {
    let key = [
        b.add_constant_64(u64::from_be_bytes(*b"ed25519 ")),
        b.add_constant_64(u64::from_be_bytes(*b"seed\0\0\0\0")),
    ];
    let mut digest = hmac_sha512_fixed(b, &key, seed, 64);
    for index in [44, 501, account, change] {
        let k = &digest[..4];
        let index = b.add_constant_64((index | 0x8000_0000) as u64);
        let message = [
            b.shr(k[0], 8),
            b.bxor(b.shl(k[0], 56), b.shr(k[1], 8)),
            b.bxor(b.shl(k[1], 56), b.shr(k[2], 8)),
            b.bxor(b.shl(k[2], 56), b.shr(k[3], 8)),
            b.bxor(b.shl(k[3], 56), b.shl(index, 24)),
        ];
        digest = hmac_sha512_fixed(b, &digest[4..], &message, 37);
    }
    digest[..4].try_into().unwrap()
}
pub(crate) fn expand(b: &CircuitBuilder, seed: &[Wire; 4]) -> [Wire; 8] {
    sha512_fixed(b, seed, 32)
}
pub(crate) fn clamp(b: &CircuitBuilder, digest: &[Wire; 8]) -> [Wire; 4] {
    let mut scalar = std::array::from_fn(|i| binius_circuits::bytes::swap_bytes(b, digest[i]));
    scalar[0] = b.band(scalar[0], b.add_constant_64(!7));
    scalar[3] = b.bxor(
        b.band(scalar[3], b.add_constant_64(0x3fff_ffff_ffff_ffff)),
        b.add_constant_64(1 << 62),
    );
    scalar
}

/// The table is generated from canonical curve constants inside the verifier's circuit builder.
/// No table supplied by the prover is consumed.
fn base_table() -> Vec<[N; 3]> {
    let p = modulus();
    let d = (&p - N::from(121665u32)) * N::from(121666u32).modpow(&(&p - N::from(2u8)), &p) % &p;
    let mut x = N::parse_bytes(
        b"15112221349535400772501151409588531511454012693041857206046113283949847762202",
        10,
    )
    .unwrap();
    let mut y = N::parse_bytes(
        b"46316835694926478169428394003475163141307993866256225615783033603165251855960",
        10,
    )
    .unwrap();
    let mut table = Vec::with_capacity(255);
    for _ in 0..255 {
        table.push([
            (&y + &p - &x) % &p,
            (&y + &x) % &p,
            (N::from(2u8) * &d * &x * &y) % &p,
        ]);
        let xy = (&x * &y) % &p;
        let prod = (&d * &xy * &xy) % &p;
        let nx =
            (N::from(2u8) * &xy * (N::from(1u8) + &prod).modpow(&(&p - N::from(2u8)), &p)) % &p;
        let ny = ((&y * &y + &x * &x)
            * ((&p + N::from(1u8) - prod) % &p).modpow(&(&p - N::from(2u8)), &p))
            % &p;
        x = nx;
        y = ny;
    }
    table
}

pub(crate) struct PointOutput {
    pub compressed: [Wire; 4],
    pub x: BigUint,
    pub y: BigUint,
}
pub(crate) fn ed25519(b: &CircuitBuilder, scalar: &[Wire; 4]) -> PointOutput {
    // 2^256 - (2^255+19) is p, with the reducer's required 64-bit-aligned exponent.
    let f = PseudoMersennePrimeField::new(b, 256, &[19, 0, 0, 0x8000_0000_0000_0000]);
    let zero = constant(b, &N::from(0u8));
    let one = constant(b, &N::from(1u8));
    let mut x = zero.clone();
    let mut y = one.clone();
    let mut z = one.clone();
    let mut t = zero.clone();
    for (i, entry) in base_table().iter().enumerate() {
        // select consumes the MSB; the shift moves exactly bit i there.
        let bit = b.shl(scalar[i / 64], (63 - i % 64) as u32);
        let q0 = bignum::select(b, bit, &constant(b, &entry[0]), &one);
        let q1 = bignum::select(b, bit, &constant(b, &entry[1]), &one);
        let q2 = bignum::select(b, bit, &constant(b, &entry[2]), &zero);
        let a = mul(b, &f, &sub(b, &f, &y, &x), &q0);
        let bb = mul(b, &f, &add(b, &f, &y, &x), &q1);
        let c = mul(b, &f, &t, &q2);
        let d = add(b, &f, &z, &z);
        let e = sub(b, &f, &bb, &a);
        let ff = sub(b, &f, &d, &c);
        let g = add(b, &f, &d, &c);
        let h = add(b, &f, &bb, &a);
        x = mul(b, &f, &e, &ff);
        y = mul(b, &f, &g, &h);
        z = mul(b, &f, &ff, &g);
        t = mul(b, &f, &e, &h);
    }
    let inverse = f.inverse(b, &z, b.add_constant_64(1 << 63));
    bignum::assert_eq(b, "nonzero projective Z", &mul(b, &f, &z, &inverse), &one);
    x = mul(b, &f, &x, &inverse);
    y = mul(b, &f, &y, &inverse);
    let mut compressed: [Wire; 4] = y.limbs.clone().try_into().unwrap();
    compressed[3] = b.bxor(compressed[3], b.shl(x.limbs[0], 63));
    PointOutput { compressed, x, y }
}
