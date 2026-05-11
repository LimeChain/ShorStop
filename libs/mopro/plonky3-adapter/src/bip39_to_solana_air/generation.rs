//! Trace generation for the BIP-39 → Solana composition AIR.

use core::borrow::BorrowMut;

use p3_field::PrimeField64;
use p3_matrix::dense::RowMajorMatrix;

use crate::bip39_to_solana_air::columns::{
    Bip39ToSolanaCols, BIP39_TO_SOLANA_TRACE_HEIGHT, NUM_BIP39_TO_SOLANA_COLS,
    NUM_SOLANA_ADDRESS_BYTES,
};

pub struct Bip39ToSolanaWitness<F: PrimeField64> {
    pub trace: RowMajorMatrix<F>,
    /// 32-cell `solana_address` PV vector (8-bit limbs, byte-flat).
    /// The verifier passes this same vector to:
    ///   - This AIR's PV slot (here it equals the trace row 0's
    ///     `solana_address` cells).
    ///   - Ed25519Air's `y_A` PV slot
    ///     (`Ed25519Air::PUBLIC_INPUT_Y_OFFSET..+32`).
    /// Cross-AIR equality of the two slots enforces that the address
    /// this AIR exposes IS the `y_A` Ed25519 just proved.
    pub solana_address: Vec<F>,
}

/// Build the witness from a 32-byte Solana address (= Ed25519 `y_A`
/// in big-endian byte form, which is what `Ed25519Air`'s `y_A` PV
/// cells hold).
pub fn generate_bip39_to_solana_witness<F: PrimeField64>(
    solana_address_bytes: &[u8; 32],
) -> Bip39ToSolanaWitness<F> {
    let mut trace_values =
        vec![F::ZERO; BIP39_TO_SOLANA_TRACE_HEIGHT * NUM_BIP39_TO_SOLANA_COLS];

    // Row 0: solana_address cells = address bytes.
    {
        let row_0 = &mut trace_values[0..NUM_BIP39_TO_SOLANA_COLS];
        let cols: &mut Bip39ToSolanaCols<F> = row_0.borrow_mut();
        for byte_index in 0..NUM_SOLANA_ADDRESS_BYTES {
            cols.solana_address[byte_index] =
                F::from_u64(solana_address_bytes[byte_index] as u64);
        }
    }
    // Row 1: padding (zeros). `is_extract_row = 0` gates the PV
    // constraint off.

    let solana_address: Vec<F> = solana_address_bytes
        .iter()
        .map(|&b| F::from_u64(b as u64))
        .collect();

    Bip39ToSolanaWitness {
        trace: RowMajorMatrix::new(trace_values, NUM_BIP39_TO_SOLANA_COLS),
        solana_address,
    }
}
