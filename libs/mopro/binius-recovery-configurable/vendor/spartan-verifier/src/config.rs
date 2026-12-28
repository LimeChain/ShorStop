// Copyright 2025 Irreducible Inc.

use binius_field::{BinaryField1b, GhashSq256b};
pub use binius_hash::{StdCompression, StdDigest};

/// The default [`binius_transcript::fiat_shamir::Challenger`] implementation.
pub type StdChallenger = binius_transcript::fiat_shamir::HasherChallenger<StdDigest>;

pub type B1 = BinaryField1b;
#[cfg(feature = "proof-gf256")]
pub type B128 = GhashSq256b;
#[cfg(not(feature = "proof-gf256"))]
pub type B128 = binius_field::Ghash128b;
