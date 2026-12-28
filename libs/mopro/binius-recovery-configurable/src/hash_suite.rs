//! Domain-separated SHA384 hashes for the experimental protocol.

use binius_hash::{CompressionFunction, HashSuite};
use binius_hash_prover::{ParallelCompressionAdaptor, ParallelDigestAdapter, ParallelHashSuite};
use digest::{
    Digest, FixedOutput, FixedOutputReset, HashMarker, Output, OutputSizeUser, Reset, Update,
    block_api::BlockSizeUser,
    consts::{U48, U128},
};
use sha2_11::Sha384;

pub(crate) const DIGEST_BYTES: usize = 48;
pub(crate) const H_DOMAIN: &[u8; 8] = b"SSP-H-01";
pub(crate) const F_DOMAIN: &[u8; 8] = b"SSP-F-01";

/// H(x) = SHA384(SSP-H-01 || x), including after every reset.
#[derive(Clone)]
pub(crate) struct ProtocolHash(Sha384);

impl Default for ProtocolHash {
    fn default() -> Self {
        Self(Sha384::new_with_prefix(H_DOMAIN))
    }
}

impl HashMarker for ProtocolHash {}

impl OutputSizeUser for ProtocolHash {
    type OutputSize = U48;
}

impl BlockSizeUser for ProtocolHash {
    type BlockSize = U128;
}

impl Update for ProtocolHash {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }
}

impl FixedOutput for ProtocolHash {
    fn finalize_into(self, out: &mut Output<Self>) {
        Digest::finalize_into(self.0, out);
    }
}

impl Reset for ProtocolHash {
    fn reset(&mut self) {
        *self = Self::default();
    }
}

impl FixedOutputReset for ProtocolHash {
    fn finalize_into_reset(&mut self, out: &mut Output<Self>) {
        Digest::finalize_into_reset(&mut self.0, out);
        Digest::update(&mut self.0, H_DOMAIN);
    }
}

/// f(l, r) = SHA384(SSP-F-01 || l || r).
#[derive(Clone, Debug, Default)]
pub(crate) struct ProtocolCompression;

impl CompressionFunction<Output<ProtocolHash>, 2> for ProtocolCompression {
    fn compress(&self, [left, right]: [Output<ProtocolHash>; 2]) -> Output<ProtocolHash> {
        Sha384::new_with_prefix(F_DOMAIN)
            .chain_update(left)
            .chain_update(right)
            .finalize()
    }
}

pub(crate) struct PqHashSuite;

impl HashSuite for PqHashSuite {
    type LeafHash = ProtocolHash;
    type Compression = ProtocolCompression;
}

impl ParallelHashSuite for PqHashSuite {
    type ParLeafHash = ParallelDigestAdapter<ProtocolHash>;
    type ParCompression = ParallelCompressionAdaptor<ProtocolCompression>;
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;

    use binius_hash_prover::{ParallelDigest, ParallelPseudoCompression};
    use binius_utils::rayon::prelude::*;
    use serde_json::Value;

    use super::*;

    fn literal(key: &str) -> Vec<u8> {
        let fixture: Value = serde_json::from_str(include_str!("hash_suite_vectors.json")).unwrap();
        hex::decode(fixture[key].as_str().unwrap()).unwrap()
    }

    #[test]
    fn h_matches_independent_sha384_vectors_and_reset_reabsorbs_domain() {
        assert_eq!(H_DOMAIN.len(), 8);
        assert_eq!(F_DOMAIN.len(), 8);
        assert_eq!(DIGEST_BYTES, 48);
        assert_eq!(ProtocolHash::digest([]).as_slice(), literal("empty_h"));
        assert_eq!(ProtocolHash::digest(b"abc").as_slice(), literal("abc_h"));
        let mut hash = ProtocolHash::default();
        Digest::update(&mut hash, b"a");
        Digest::update(&mut hash, b"bc");
        assert_eq!(
            Digest::finalize_reset(&mut hash).as_slice(),
            literal("abc_h")
        );
        assert_eq!(
            Digest::finalize_reset(&mut hash).as_slice(),
            literal("empty_h")
        );
        Digest::update(&mut hash, b"discard");
        Reset::reset(&mut hash);
        Digest::update(&mut hash, b"abc");
        let mut out = Output::<ProtocolHash>::default();
        FixedOutputReset::finalize_into_reset(&mut hash, &mut out);
        assert_eq!(out.as_slice(), literal("abc_h"));
        assert_eq!(hash.finalize().as_slice(), literal("empty_h"));
    }

    #[test]
    fn compression_matches_independent_sha384_vector() {
        let left: Output<ProtocolHash> = literal("left").as_slice().try_into().unwrap();
        let right: Output<ProtocolHash> = literal("right").as_slice().try_into().unwrap();
        assert_eq!(
            ProtocolCompression.compress([left, right]).as_slice(),
            literal("f")
        );
    }

    #[test]
    fn parallel_adapters_match_sequential_hashes() {
        let messages: Vec<Vec<u8>> = (0..129)
            .map(|i| (0..i).map(|j| j as u8).collect())
            .collect();
        let mut leaves = vec![MaybeUninit::uninit(); messages.len()];
        <PqHashSuite as ParallelHashSuite>::ParLeafHash::default().digest(
            messages.par_iter().map(|message| message.iter().copied()),
            &mut leaves,
        );
        let leaves: Vec<_> = leaves
            .into_iter()
            .map(|leaf| {
                // The parallel adapter initializes every output for its equally sized source.
                unsafe { leaf.assume_init() }
            })
            .collect();
        for (message, leaf) in messages.iter().zip(&leaves) {
            assert_eq!(leaf, &ProtocolHash::digest(message));
        }
        let inputs = &leaves[..128];
        let mut parents = vec![MaybeUninit::uninit(); inputs.len() / 2];
        <PqHashSuite as ParallelHashSuite>::ParCompression::default()
            .parallel_compress(inputs, &mut parents);
        for (pair, parent) in inputs.chunks_exact(2).zip(parents) {
            // The compression adapter initializes one output for every input pair.
            assert_eq!(
                unsafe { parent.assume_init() },
                ProtocolCompression.compress([pair[0], pair[1]])
            );
        }
    }
}
