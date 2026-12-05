//! Binius64 adapter — circuits we ship to the Mopro FFI surface.
//!
//! Each module is one circuit (or layer of a larger circuit). The pattern
//! is deliberately uniform: a `build()` that returns the constraint system
//! plus the wire handles, then `prove_*` and `verify_*` functions that use
//! shared helpers in `common`.
//!
//! Adding a new layer:
//!   1. New file under `src/`, mirroring `sha512.rs`.
//!   2. Re-export `prove_*` / `verify_*` here.
//!   3. Add a UniFFI export pair in `mopro-bindings/src/stark.rs`.
//!   4. Add a `<Section>` to the dev screen.

pub mod bip32;
pub mod check_42;
pub mod common;
pub mod eth_address;
pub mod ethereum;
pub mod hmac;
pub mod keccak;
pub mod mnemonic_to_address;
pub mod pbkdf2;
pub mod sha512;

#[cfg(test)]
#[path = "../../../../scripts/binius_upgrade_bench.rs"]
mod binius_upgrade_bench;

pub use bip32::{
    COIN_TYPE_BITCOIN, COIN_TYPE_ETHEREUM, prove_bip32, reference_child_privkey, verify_bip32,
};
pub use check_42::{prove_check_42, verify_check_42};
pub use common::BiniusError;
pub use eth_address::{prove_eth_address, reference_eth_address, verify_eth_address};
pub use hmac::{prove_hmac_sha512, verify_hmac_sha512};
pub use mnemonic_to_address::{
    prove_mnemonic_to_address, reference_mnemonic_to_address, verify_mnemonic_to_address,
};
pub use pbkdf2::{prove_pbkdf2, reference_pbkdf2, verify_pbkdf2};
pub use sha512::{prove_sha512, verify_sha512};
