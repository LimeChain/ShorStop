//! Strict public-only codec for canonical compressed Ed25519 addresses.
use crate::ed25519_air::constants::D_LIMBS;
use num_bigint::BigUint;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("noncanonical or invalid compressed Ed25519 address")]
pub struct AddressDecodeError;

fn bytes32(value: &BigUint) -> [u8; 32] {
    let mut bytes = [0; 32];
    let encoded = value.to_bytes_le();
    bytes[..encoded.len()].copy_from_slice(&encoded);
    bytes
}

/// Decode public bytes with exact integer arithmetic, without private witnesses.
pub fn decode(address: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), AddressDecodeError> {
    let one = BigUint::from(1u8);
    let p = (&one << 255usize) - BigUint::from(19u8);
    let sign = address[31] >> 7;
    let mut y_bytes = *address;
    y_bytes[31] &= 0x7f;
    let y = BigUint::from_bytes_le(&y_bytes);
    if y >= p {
        return Err(AddressDecodeError);
    }
    let y2 = (&y * &y) % &p;
    let numerator = (&y2 + &p - &one) % &p;
    let denominator = (BigUint::from_bytes_le(&D_LIMBS) * &y2 + &one) % &p;
    if denominator == BigUint::from(0u8) {
        return Err(AddressDecodeError);
    }
    let x2 = numerator * denominator.modpow(&(&p - BigUint::from(2u8)), &p) % &p;
    let mut x = x2.modpow(&((&p + BigUint::from(3u8)) >> 3usize), &p);
    if (&x * &x) % &p != x2 {
        let sqrt_minus_one = BigUint::from(2u8).modpow(&((&p - &one) >> 2usize), &p);
        x = x * sqrt_minus_one % &p;
    }
    if (&x * &x) % &p != x2 {
        return Err(AddressDecodeError);
    }
    if x == BigUint::from(0u8) && sign == 1 {
        return Err(AddressDecodeError);
    }
    if x.bit(0) != (sign == 1) {
        x = &p - x;
    }
    let x_bytes = bytes32(&x);
    let mut recompressed = bytes32(&y);
    recompressed[31] |= (x_bytes[0] & 1) << 7;
    if recompressed != *address {
        return Err(AddressDecodeError);
    }
    Ok((x_bytes, y_bytes))
}

/// Encode canonical affine coordinates; validate the resulting point as well.
pub fn encode(x: &[u8; 32], y: &[u8; 32]) -> Result<[u8; 32], AddressDecodeError> {
    let mut address = *y;
    if address[31] & 0x80 != 0 {
        return Err(AddressDecodeError);
    }
    address[31] |= (x[0] & 1) << 7;
    let decoded = decode(&address)?;
    if decoded != (*x, *y) {
        return Err(AddressDecodeError);
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};

    #[test]
    fn canonical_codec_matches_dalek_both_parities() {
        let mut parities = [false; 2];
        for scalar in 1..32u64 {
            let expected = (ED25519_BASEPOINT_POINT * Scalar::from(scalar))
                .compress()
                .to_bytes();
            let (x, y) = decode(&expected).unwrap();
            assert_eq!(encode(&x, &y).unwrap(), expected);
            parities[(expected[31] >> 7) as usize] = true;
        }
        assert_eq!(parities, [true, true]);
    }

    #[test]
    fn strict_decode_rejects_noncanonical_and_forbidden_zero_sign() {
        let p = (BigUint::from(1u8) << 255usize) - BigUint::from(19u8);
        assert!(decode(&bytes32(&p)).is_err());
        let mut identity = [0; 32];
        identity[0] = 1;
        assert!(decode(&identity).is_ok());
        identity[31] = 0x80;
        assert!(decode(&identity).is_err());
        let nonsquare = (0..=255u8)
            .find(|&b| {
                let mut candidate = [0; 32];
                candidate[0] = b;
                decode(&candidate).is_err()
            })
            .expect("at least one small encoding is nonsquare");
        let mut invalid = [0; 32];
        invalid[0] = nonsquare;
        assert!(decode(&invalid).is_err());
    }
}
