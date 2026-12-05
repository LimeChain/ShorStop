//! Experimental proofs of seed knowledge, without a mnemonic or seed-provenance claim.
//! Each verifier fixes its required statement independently of the artifact tag.

use p3_air::BaseAir;
use p3_batch_stark::{prove_batch, verify_batch, BatchProof, StarkInstance};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::{dense::RowMajorMatrix, Matrix};
use serde::{Deserialize, Serialize};

use crate::bip39_to_solana::{
    build_public_prover_data, build_sha512_inputs_for_slip10, build_slip10_chain,
    solana_path_indices, ChainAir,
};
use crate::bip39_to_solana_air::{
    air::Bip39ToSolanaAir, generation::generate_bip39_to_solana_witness,
};
use crate::ed25519_air::{
    air::Ed25519Air, constants::NUM_ROWS_PER_SCALAR_MUL, prove_verify_helpers::build_private_inputs,
};
use crate::hmac_air::slip10_hmac::{
    generate_slip10_hmac_trace, Slip10HmacAir, NUM_REAL_SLIP10_ROWS,
};
use crate::range_check_u16_air::{air::RangeCheckU16Air, constants::TABLE_HEIGHT};
use crate::sha512_air::{air::Sha512Air, generation::generate_trace};
use crate::slip10_air::{
    air::Slip10Air,
    generation::{expansion_compression_input, generate_slip10_air_witness_private},
};
use crate::{make_config, Cfg, Plonky3Error, Val};

pub const ARTIFACT_MAGIC: [u8; 8] = *b"SHORRCP1";
pub const FORMAT_VERSION: u32 = 1;
pub const ENGINE_PROFILE: u32 = 801;
pub const SLIP10_SEED_PROFILE_TAG: u32 = 10;
pub const ED25519_SEED_PROFILE_TAG: u32 = 11;
pub const ED25519_SEED_COMPACT_PROFILE_TAG: u32 = 12;

/// The selected proof statement, never inferred by a public verifier from input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryProfile {
    Slip10Seed,
    Ed25519Seed,
    Ed25519SeedCompact,
}

impl RecoveryProfile {
    fn tag(self) -> u32 {
        match self {
            Self::Slip10Seed => SLIP10_SEED_PROFILE_TAG,
            Self::Ed25519Seed => ED25519_SEED_PROFILE_TAG,
            Self::Ed25519SeedCompact => ED25519_SEED_COMPACT_PROFILE_TAG,
        }
    }
}

/// Raw account and change indices before SLIP-0010 hardening.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPath {
    pub account: u32,
    pub change: u32,
}

/// Public statement and opaque native proof; contains no private witness or setup data.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoveryArtifact {
    pub magic: [u8; 8],
    pub format_version: u32,
    pub engine_profile: u32,
    pub profile_tag: u32,
    pub path: Option<RecoveryPath>,
    pub address: [u8; 32],
    pub destination: [u8; 32],
    pub blockhash: [u8; 32],
    pub proof_bytes: Vec<u8>,
}

/// The public statement returned only after native verification succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRecovery {
    pub address: [u8; 32],
    pub destination: [u8; 32],
    pub blockhash: [u8; 32],
    pub profile: RecoveryProfile,
    pub path: Option<RecoveryPath>,
}

#[derive(Default)]
pub(crate) struct WitnessOverrides {
    #[cfg(test)]
    pub child_seed: Option<[u8; 32]>,
    #[cfg(test)]
    pub expanded_digest: Option<[u8; 64]>,
    #[cfg(test)]
    pub scalar: Option<[u8; 32]>,
    #[cfg(test)]
    pub compact_fault: Option<u8>,
}

fn validate_path(path: RecoveryPath) -> Result<(), Plonky3Error> {
    if path.account >= 0x8000_0000 || path.change >= 0x8000_0000 {
        return Err(Plonky3Error::Input(
            "path indices must be below 2^31".into(),
        ));
    }
    Ok(())
}

/// Prove knowledge of a 64-byte SLIP-0010 seed for `m/44'/501'/account'/change'`.
/// This statement does not attest to mnemonic knowledge or seed provenance.
pub fn prove_slip10_seed(
    seed: &[u8; 64],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    account: u32,
    change: u32,
) -> Result<Vec<u8>, Plonky3Error> {
    prove_slip10_inner(
        seed,
        destination,
        blockhash,
        RecoveryPath { account, change },
        WitnessOverrides::default(),
    )
}

/// Prove knowledge of a 32-byte Ed25519 seed, without a derivation-path claim.
pub fn prove_ed25519_seed(
    seed: &[u8; 32],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
) -> Result<Vec<u8>, Plonky3Error> {
    prove_inner(
        seed,
        false,
        None,
        destination,
        blockhash,
        WitnessOverrides::default(),
    )
}

fn prove_slip10_inner(
    seed: &[u8; 64],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    path: RecoveryPath,
    overrides: WitnessOverrides,
) -> Result<Vec<u8>, Plonky3Error> {
    validate_path(path)?;
    let (chain, keys) = build_slip10_chain(seed, solana_path_indices(path.account, path.change));
    let child: [u8; 32] = chain[NUM_REAL_SLIP10_ROWS - 1].h_out_bytes[..32]
        .try_into()
        .unwrap();
    let trace = generate_slip10_hmac_trace::<Val>(chain, keys);
    let sha_inputs = build_sha512_inputs_for_slip10(&chain);
    prove_inner(
        &child,
        false,
        Some((path, trace, sha_inputs)),
        destination,
        blockhash,
        overrides,
    )
}

type ShaInput = ([u64; 8], [u64; 16]);
type SlipWitness = (RecoveryPath, RowMajorMatrix<Val>, Vec<ShaInput>);

fn prove_inner(
    seed: &[u8; 32],
    compact: bool,
    slip: Option<SlipWitness>,
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    _overrides: WitnessOverrides,
) -> Result<Vec<u8>, Plonky3Error> {
    let profile = if slip.is_some() {
        RecoveryProfile::Slip10Seed
    } else if compact {
        RecoveryProfile::Ed25519SeedCompact
    } else {
        RecoveryProfile::Ed25519Seed
    };
    let path = slip.as_ref().map(|(path, _, _)| *path);
    #[cfg(test)]
    let seed = _overrides.child_seed.as_ref().unwrap_or(seed);
    #[allow(unused_mut)]
    let mut expansion = generate_slip10_air_witness_private::<Val>(seed);
    #[cfg(test)]
    if let Some(digest) = _overrides.expanded_digest {
        use crate::slip10_air::columns::{Slip10AirCols, NUM_SLIP10_AIR_COLS};
        use core::borrow::BorrowMut;
        for row in expansion.trace.values.chunks_exact_mut(NUM_SLIP10_AIR_COLS) {
            let cols: &mut Slip10AirCols<Val> = row.borrow_mut();
            for (byte, value) in digest.iter().enumerate() {
                for bit in 0..8 {
                    cols.expanded_digest_bits[crate::private_links::digest_bit_index(byte, bit)] =
                        Val::from_u32(((value >> bit) & 1) as u32);
                }
            }
        }
        let mut scalar: [u8; 32] = digest[..32].try_into().unwrap();
        scalar[0] &= 248;
        scalar[31] = (scalar[31] & 127) | 64;
        expansion.priv_packed = scalar.iter().map(|&b| Val::from_u32(b as u32)).collect();
    }
    #[allow(unused_mut)]
    let mut scalar: [u8; 32] = expansion
        .priv_packed
        .iter()
        .map(|v| v.as_canonical_u32() as u8)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    #[cfg(test)]
    if let Some(replacement) = _overrides.scalar {
        scalar = replacement;
    }
    let ed = build_private_inputs(&scalar);
    let (x, y) = ed.final_accumulator.to_affine();
    let address = crate::solana_address::encode(x.limbs(), y.limbs())
        .map_err(|e| Plonky3Error::Prove(e.to_string()))?;
    let composition = generate_bip39_to_solana_witness::<Val>(&address, destination, blockhash);
    let mut sha_inputs = slip
        .as_ref()
        .map(|(_, _, inputs)| inputs.clone())
        .unwrap_or_default();
    sha_inputs.push(expansion_compression_input(seed));
    #[allow(unused_mut)]
    let mut sha_trace = if compact {
        crate::compact_seed_sha::generate_trace::<Val>(seed)
    } else {
        generate_trace::<Val>(&sha_inputs)
    };
    #[cfg(test)]
    if let Some(fault) = _overrides.compact_fault {
        assert!(compact);
        sha_trace = crate::compact_seed_sha::generate_faulty_trace::<Val>(seed, fault);
    }
    let airs = profile_airs(profile);
    let heights = profile_heights(profile)?;
    let pvs = public_values(profile, path, &address, destination, blockhash)?;
    let mut traces = vec![&sha_trace];
    if let Some((_, trace, _)) = &slip {
        traces.push(trace);
    }
    traces.extend([
        &expansion.trace,
        &ed.ed25519_trace,
        &ed.range_check_trace,
        &composition.trace,
    ]);
    check_layout(&airs, &traces, &pvs, &heights)?;
    let data = build_public_prover_data(&airs, &heights)?;
    let instances = StarkInstance::new_multiple(&airs, &traces, &pvs);
    let proof = prove_batch(&make_config(), &instances, &data)
        .map_err(|e| Plonky3Error::Prove(format!("{e:?}")))?;
    let artifact = RecoveryArtifact {
        magic: ARTIFACT_MAGIC,
        format_version: FORMAT_VERSION,
        engine_profile: ENGINE_PROFILE,
        profile_tag: profile.tag(),
        path,
        address,
        destination: *destination,
        blockhash: *blockhash,
        proof_bytes: postcard::to_allocvec(&proof)
            .map_err(|e| Plonky3Error::Encode(e.to_string()))?,
    };
    postcard::to_allocvec(&artifact).map_err(|e| Plonky3Error::Encode(e.to_string()))
}

/// Verify the SLIP-0010 seed statement, requiring its four hardened path levels.
pub fn verify_slip10_seed(bytes: &[u8]) -> Result<VerifiedRecovery, Plonky3Error> {
    verify_inner(bytes, RecoveryProfile::Slip10Seed)
}

/// Verify the Ed25519 seed statement, requiring the absence of a path claim.
pub fn verify_ed25519_seed(bytes: &[u8]) -> Result<VerifiedRecovery, Plonky3Error> {
    verify_inner(bytes, RecoveryProfile::Ed25519Seed)
}

fn verify_inner(bytes: &[u8], required: RecoveryProfile) -> Result<VerifiedRecovery, Plonky3Error> {
    let (artifact, trailing): (RecoveryArtifact, _) =
        postcard::take_from_bytes(bytes).map_err(|e| Plonky3Error::Decode(e.to_string()))?;
    if !trailing.is_empty()
        || artifact.magic != ARTIFACT_MAGIC
        || artifact.format_version != FORMAT_VERSION
        || artifact.engine_profile != ENGINE_PROFILE
        || artifact.profile_tag != required.tag()
        || (artifact.path.is_some() != (required == RecoveryProfile::Slip10Seed))
    {
        return Err(Plonky3Error::Decode(
            "invalid recovery artifact header or profile".into(),
        ));
    }
    if let Some(path) = artifact.path {
        validate_path(path).map_err(|e| Plonky3Error::Decode(e.to_string()))?;
    }
    let pvs = public_values(
        required,
        artifact.path,
        &artifact.address,
        &artifact.destination,
        &artifact.blockhash,
    )?;
    let (proof, trailing): (BatchProof<Cfg>, _) = postcard::take_from_bytes(&artifact.proof_bytes)
        .map_err(|e| Plonky3Error::Decode(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(Plonky3Error::Decode("trailing proof data".into()));
    }
    let airs = profile_airs(required);
    let heights = profile_heights(required)?;
    let common = build_public_prover_data(&airs, &heights)?.common;
    verify_batch(&make_config(), &airs, &proof, &pvs, &common)
        .map_err(|e| Plonky3Error::Verify(format!("verify_batch rejected: {e:?}")))?;
    Ok(VerifiedRecovery {
        address: artifact.address,
        destination: artifact.destination,
        blockhash: artifact.blockhash,
        profile: required,
        path: artifact.path,
    })
}

pub(crate) fn profile_airs(profile: RecoveryProfile) -> Vec<ChainAir> {
    let mut airs = vec![ChainAir::Sha512(Sha512Air::new(
        if profile == RecoveryProfile::Slip10Seed {
            NUM_REAL_SLIP10_ROWS + 1
        } else {
            1
        },
    ))];
    if profile == RecoveryProfile::Ed25519SeedCompact {
        airs[0] = ChainAir::CompactSeedSha(crate::compact_seed_sha::CompactSeedShaAir);
    }
    if profile == RecoveryProfile::Slip10Seed {
        airs.push(ChainAir::Slip10Hmac(Slip10HmacAir::new_private_seed_root()));
    }
    airs.extend([
        ChainAir::Slip10(if profile == RecoveryProfile::Slip10Seed {
            Slip10Air::new_private()
        } else {
            Slip10Air::new_private_seed_root()
        }),
        ChainAir::Ed25519(Ed25519Air::new_private()),
        ChainAir::RangeCheckU16(RangeCheckU16Air::default()),
        ChainAir::Bip39ToSolana(Bip39ToSolanaAir),
    ]);
    airs
}

pub(crate) fn profile_heights(profile: RecoveryProfile) -> Result<Vec<usize>, Plonky3Error> {
    let rows = if profile == RecoveryProfile::Slip10Seed {
        vec![
            NUM_REAL_SLIP10_ROWS + 1,
            NUM_REAL_SLIP10_ROWS,
            1,
            NUM_ROWS_PER_SCALAR_MUL,
            TABLE_HEIGHT,
            1,
        ]
    } else {
        vec![1, 1, NUM_ROWS_PER_SCALAR_MUL, TABLE_HEIGHT, 1]
    };
    rows.into_iter()
        .map(|n| {
            crate::chain_layout::degree_bits(n)
                .map(|(_, ext)| ext)
                .map_err(|e| Plonky3Error::Setup(e.into()))
        })
        .collect()
}

pub(crate) fn public_values(
    profile: RecoveryProfile,
    path: Option<RecoveryPath>,
    address: &[u8; 32],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
) -> Result<Vec<Vec<Val>>, Plonky3Error> {
    let (x, y) =
        crate::solana_address::decode(address).map_err(|e| Plonky3Error::Decode(e.to_string()))?;
    let mut pvs = vec![vec![]];
    if profile == RecoveryProfile::Slip10Seed {
        let path = path.ok_or_else(|| Plonky3Error::Decode("missing SLIP-0010 path".into()))?;
        pvs.push(
            solana_path_indices(path.account, path.change)
                .into_iter()
                .flat_map(u32::to_be_bytes)
                .map(|b| Val::from_u32(b as u32))
                .collect(),
        );
    }
    pvs.extend([
        vec![],
        x.iter()
            .chain(y.iter())
            .map(|&b| Val::from_u32(b as u32))
            .collect(),
        vec![],
        address
            .iter()
            .chain(destination.iter())
            .chain(blockhash.iter())
            .map(|&b| Val::from_u32(b as u32))
            .collect(),
    ]);
    Ok(pvs)
}

fn check_layout(
    airs: &[ChainAir],
    traces: &[&RowMajorMatrix<Val>],
    pvs: &[Vec<Val>],
    heights: &[usize],
) -> Result<(), Plonky3Error> {
    if airs.len() != traces.len() || airs.len() != pvs.len() || airs.len() != heights.len() {
        return Err(Plonky3Error::Prove(
            "recovery instance count mismatch".into(),
        ));
    }
    for (i, (((air, trace), pv), degree)) in
        airs.iter().zip(traces).zip(pvs).zip(heights).enumerate()
    {
        let height = 1usize << (degree - 1);
        if trace.height() != height
            || trace.width() != <ChainAir as BaseAir<Val>>::width(air)
            || pv.len() != <ChainAir as BaseAir<Val>>::num_public_values(air)
            || height < crate::chain_layout::MIN_TRACE_HEIGHT
        {
            return Err(Plonky3Error::Prove(format!(
                "recovery layout mismatch at instance {i}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn prove_slip10_seed_with_overrides(
    seed: &[u8; 64],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    account: u32,
    change: u32,
    overrides: WitnessOverrides,
) -> Result<Vec<u8>, Plonky3Error> {
    prove_slip10_inner(
        seed,
        destination,
        blockhash,
        RecoveryPath { account, change },
        overrides,
    )
}

#[cfg(test)]
pub(crate) fn prove_ed25519_seed_with_overrides(
    seed: &[u8; 32],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    overrides: WitnessOverrides,
) -> Result<Vec<u8>, Plonky3Error> {
    prove_inner(seed, false, None, destination, blockhash, overrides)
}

/// Experimental round-row SHA-512 account-seed statement, fixed as profile 12.
pub fn prove_ed25519_seed_compact(
    seed: &[u8; 32],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
) -> Result<Vec<u8>, Plonky3Error> {
    prove_inner(
        seed,
        true,
        None,
        destination,
        blockhash,
        WitnessOverrides::default(),
    )
}
/// Verify only the independently fixed experimental profile 12.
pub fn verify_ed25519_seed_compact(bytes: &[u8]) -> Result<VerifiedRecovery, Plonky3Error> {
    verify_inner(bytes, RecoveryProfile::Ed25519SeedCompact)
}
#[cfg(test)]
pub(crate) fn prove_ed25519_seed_compact_with_overrides(
    seed: &[u8; 32],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    overrides: WitnessOverrides,
) -> Result<Vec<u8>, Plonky3Error> {
    prove_inner(seed, true, None, destination, blockhash, overrides)
}
