//! Unit tests for the BIP-39 → Solana composition AIR.

#![cfg(test)]

use p3_field::PrimeField32;

use crate::bip39_to_solana_air::generation::generate_bip39_to_solana_witness;
use crate::Val;

#[test]
fn witness_solana_address_matches_input_bytes() {
    let mut address = [0u8; 32];
    for i in 0..32 {
        address[i] = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    let witness = generate_bip39_to_solana_witness::<Val>(&address);
    for byte_index in 0..32 {
        assert_eq!(
            witness.solana_address[byte_index].as_canonical_u32(),
            address[byte_index] as u32,
            "byte {byte_index}: PV cell must equal input address byte"
        );
    }
}
