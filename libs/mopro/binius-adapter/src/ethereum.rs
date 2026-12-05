//! Ethereum recovery statement using m/44'/60'/account'/change/address_index.
//! Mnemonic bytes must already be NFKD normalized by the caller.
//! The BIP-39 passphrase is empty; mnemonic checksum validation is outside this API.
//! The public context binds a destination and blockhash, without checking chain freshness.
//! Artifacts contain public metadata and the ZK proof, never the seed or private key.

use crate::{
    bip32::{ethereum_subcircuit, reference_ethereum_privkey},
    common::{
        BiniusError, build_public_section, bytes_to_big_endian_words, setup_prover_and_verifier,
        setup_verifier_only,
    },
    eth_address::{address_to_inouts, eth_address_subcircuit, pubkey_bytes, reference_eth_address},
    pbkdf2::{pbkdf2_subcircuit, reference_pbkdf2},
};
use binius_core::{Word, constraint_system::ConstraintSystem};
use binius_frontend::{CircuitBuilder, Wire};
use binius_verifier::{
    config::StdChallenger,
    transcript::{ProverTranscript, VerifierTranscript},
};

pub const BIP39_ITERATIONS: usize = 2048;
/// Source revision used to compile this statement, independent of artifact metadata.
pub const BINIUS_REVISION: &str = "115108d5a661d95c0b474b6ab02558bfe6c6bec7";
const MAGIC: &[u8; 8] = b"SHORETH\0";
const VERSION: u8 = 1;
// magic, version, revision ASCII, c, three indices, address, destination, blockhash, proof length.
const HEADER_LEN: usize = 8 + 1 + 40 + 4 + 12 + 20 + 32 + 32 + 8;

/// The verified public address, destination, and blockhash.
pub type PublicOutput = ([u8; 20], [u8; 32], [u8; 32]);

struct Metadata {
    iterations: usize,
    account: u32,
    change: u32,
    address_index: u32,
    address: [u8; 20],
    destination: [u8; 32],
    blockhash: [u8; 32],
}

fn invalid(message: &str) -> BiniusError {
    BiniusError::Verify(message.into())
}
fn validate(
    iterations: usize,
    account: u32,
    change: u32,
    address_index: u32,
) -> Result<(), BiniusError> {
    if !(1..=BIP39_ITERATIONS).contains(&iterations) {
        return Err(invalid("iterations must be in 1..=2048"));
    }
    if [account, change, address_index]
        .iter()
        .any(|&i| i >= 0x80000000)
    {
        return Err(invalid("path indices must be below 2^31"));
    }
    Ok(())
}

impl Metadata {
    fn public_words(&self) -> Vec<u64> {
        let mut words = address_to_inouts(&self.address).to_vec();
        words.extend(bytes_to_big_endian_words::<4>(&self.destination));
        words.extend(bytes_to_big_endian_words::<4>(&self.blockhash));
        words
    }
    fn encode(&self, proof: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + proof.len());
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(BINIUS_REVISION.as_bytes());
        for value in [
            self.iterations as u32,
            self.account,
            self.change,
            self.address_index,
        ] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.extend_from_slice(&self.address);
        out.extend_from_slice(&self.destination);
        out.extend_from_slice(&self.blockhash);
        out.extend_from_slice(&(proof.len() as u64).to_be_bytes());
        out.extend_from_slice(proof);
        out
    }
}

fn decode(artifact: &[u8], expected_iterations: usize) -> Result<(Metadata, &[u8]), BiniusError> {
    // All bounds and source checks happen before circuit construction or proof allocation.
    if artifact.len() < HEADER_LEN {
        return Err(invalid("truncated Ethereum artifact"));
    }
    if &artifact[..8] != MAGIC || artifact[8] != VERSION {
        return Err(invalid("unknown Ethereum artifact version"));
    }
    if &artifact[9..49] != BINIUS_REVISION.as_bytes() {
        return Err(invalid("unknown compiled Binius revision"));
    }
    let read_u32 = |offset| u32::from_be_bytes(artifact[offset..offset + 4].try_into().unwrap());
    let iterations = read_u32(49) as usize;
    let account = read_u32(53);
    let change = read_u32(57);
    let address_index = read_u32(61);
    validate(expected_iterations, account, change, address_index)?;
    validate(iterations, account, change, address_index)?;
    if iterations != expected_iterations {
        return Err(invalid("unexpected PBKDF2 iteration count"));
    }
    let proof_len = u64::from_be_bytes(artifact[149..157].try_into().unwrap());
    if proof_len == 0 || proof_len != (artifact.len() - HEADER_LEN) as u64 {
        return Err(invalid("invalid proof length or trailing data"));
    }
    Ok((
        Metadata {
            iterations,
            account,
            change,
            address_index,
            address: artifact[65..85].try_into().unwrap(),
            destination: artifact[85..117].try_into().unwrap(),
            blockhash: artifact[117..149].try_into().unwrap(),
        },
        &artifact[HEADER_LEN..],
    ))
}

struct Built {
    circuit: binius_frontend::Circuit,
    password: [Wire; 16],
    public: [Wire; 11],
    keccak: binius_circuits::keccak::Keccak256,
}
fn build(meta: &Metadata) -> (ConstraintSystem, Built) {
    let mut b = CircuitBuilder::new();
    let public = std::array::from_fn(|_| b.add_inout());
    let password = std::array::from_fn(|_| b.add_witness());
    let seed = pbkdf2_subcircuit(&b, &password, meta.iterations);
    let node = ethereum_subcircuit(&mut b, &seed, meta.account, meta.change, meta.address_index);
    let address = eth_address_subcircuit(&b, &node.key);
    for i in 0..3 {
        b.assert_eq(
            format!("ethereum_address_{i}"),
            public[i],
            address.address_wires[i],
        );
    }
    // All eleven inouts, including the destination and blockhash, are included
    // in the verifier's Fiat-Shamir public section (upstream verify.rs).
    let circuit = b.build();
    (
        circuit.constraint_system().clone(),
        Built {
            circuit,
            password,
            public,
            keccak: address.keccak,
        },
    )
}

/// Populate exactly the witness consumed by the production prover.
fn populate_witness(
    built: &Built,
    meta: &Metadata,
    mnemonic: &[u8],
    key: &[u8; 32],
) -> Result<binius_core::constraint_system::ValueVec, BiniusError> {
    let mut filler = built.circuit.new_witness_filler();
    for (wire, word) in built
        .password
        .iter()
        .zip(bytes_to_big_endian_words::<16>(mnemonic))
    {
        filler[*wire] = Word(word);
    }
    for (wire, word) in built.public.iter().zip(meta.public_words()) {
        filler[*wire] = Word(word);
    }
    let pubkey = pubkey_bytes(key);
    use sha3::Digest;
    built.keccak.populate_message(&mut filler, &pubkey);
    built
        .keccak
        .populate_digest(&mut filler, sha3::Keccak256::digest(pubkey).into());
    built
        .circuit
        .populate_wire_witness(&mut filler)
        .map_err(|e| BiniusError::Prove(format!("{e:?}")))?;
    Ok(filler.into_value_vec())
}

// These diagnostics are compiled only into unit-test binaries.
// They print phase names and elapsed time, never witness or public-input values.
#[cfg(test)]
fn stage_start(name: &str) -> std::time::Instant {
    eprintln!("[ethereum] stage_{name}_start");
    std::time::Instant::now()
}

#[cfg(test)]
fn stage_complete(name: &str, started: std::time::Instant) {
    use std::io::Write;
    println!(
        "stage_{name}_seconds={:.6}",
        started.elapsed().as_secs_f64()
    );
    let _ = std::io::stdout().flush();
}

/// Prove the standard BIP-39 c=2048 recovery statement.
pub fn prove(
    mnemonic: &[u8],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    account: u32,
    change: u32,
    address_index: u32,
) -> Result<Vec<u8>, BiniusError> {
    prove_with_iterations(
        mnemonic,
        destination,
        blockhash,
        account,
        change,
        address_index,
        BIP39_ITERATIONS,
    )
}

/// Benchmark/test entry point; reduced iterations are not BIP-39 derivation.
pub fn prove_with_iterations(
    mnemonic: &[u8],
    destination: &[u8; 32],
    blockhash: &[u8; 32],
    account: u32,
    change: u32,
    address_index: u32,
    iterations: usize,
) -> Result<Vec<u8>, BiniusError> {
    validate(iterations, account, change, address_index)?;
    if mnemonic.len() > 128 {
        return Err(BiniusError::Prove("mnemonic exceeds 128 bytes".into()));
    }
    let seed = reference_pbkdf2(mnemonic, iterations as u32);
    let key = reference_ethereum_privkey(&seed, account, change, address_index)?;
    let meta = Metadata {
        iterations,
        account,
        change,
        address_index,
        address: reference_eth_address(&key),
        destination: *destination,
        blockhash: *blockhash,
    };
    #[cfg(test)]
    let stage_started = stage_start("circuit_build");
    let (cs, built) = build(&meta);
    #[cfg(test)]
    stage_complete("circuit_build", stage_started);
    #[cfg(test)]
    let stage_started = stage_start("setup");
    let (_, prover) = setup_prover_and_verifier(cs)?;
    #[cfg(test)]
    stage_complete("setup", stage_started);
    #[cfg(test)]
    let stage_started = stage_start("witness_populate");
    let witness = populate_witness(&built, &meta, mnemonic, &key)?;
    #[cfg(test)]
    stage_complete("witness_populate", stage_started);
    #[cfg(test)]
    let stage_started = stage_start("prover");
    let mut transcript = ProverTranscript::new(StdChallenger::default());
    prover
        .prove(witness, rand::rng(), &mut transcript)
        .map_err(|e| BiniusError::Prove(format!("{e:?}")))?;
    #[cfg(test)]
    stage_complete("prover", stage_started);
    #[cfg(test)]
    let stage_started = stage_start("artifact_encode");
    let artifact = meta.encode(&transcript.finalize());
    #[cfg(test)]
    stage_complete("artifact_encode", stage_started);
    Ok(artifact)
}

/// Verify only the production c=2048 statement and return its public context.
pub fn verify(artifact: &[u8]) -> Result<PublicOutput, BiniusError> {
    verify_with_iterations(artifact, BIP39_ITERATIONS)
}

/// Verify the exact iteration count requested by the benchmark/test caller.
pub fn verify_with_iterations(
    artifact: &[u8],
    expected_iterations: usize,
) -> Result<PublicOutput, BiniusError> {
    let (meta, proof) = decode(artifact, expected_iterations)?;
    #[cfg(test)]
    let stage_started = stage_start("verifier_build");
    let (cs, _) = build(&meta);
    #[cfg(test)]
    stage_complete("verifier_build", stage_started);
    #[cfg(test)]
    let stage_started = stage_start("verifier_setup");
    let public = build_public_section(&cs, &meta.public_words());
    let verifier = setup_verifier_only(cs)?;
    #[cfg(test)]
    stage_complete("verifier_setup", stage_started);
    #[cfg(test)]
    let stage_started = stage_start("verifier_verify");
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof.to_vec());
    verifier
        .verify(&public, &mut transcript)
        .map_err(|e| invalid(&format!("invalid Ethereum proof: {e:?}")))?;
    transcript
        .finalize()
        .map_err(|e| invalid(&format!("trailing proof data: {e:?}")))?;
    #[cfg(test)]
    stage_complete("verifier_verify", stage_started);
    Ok((meta.address, meta.destination, meta.blockhash))
}

#[cfg(test)]
mod tests {
    use super::*;
    const MNEMONIC: &[u8] = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    fn meta() -> Metadata {
        Metadata {
            iterations: 1,
            account: 0,
            change: 0,
            address_index: 0,
            address: [1; 20],
            destination: [2; 32],
            blockhash: [3; 32],
        }
    }

    #[test]
    fn ethereum_standard_bip39_fixture() {
        let seed = reference_pbkdf2(MNEMONIC, 2048);
        let key = reference_ethereum_privkey(&seed, 0, 0, 0).unwrap();
        // Independent, widely used BIP-39 Ethereum vector (m/44'/60'/0'/0/0).
        assert_eq!(
            reference_eth_address(&key),
            hex_literal::hex!("9858effd232b4033e47d90003d41ec34ecaeda94")
        );
    }
    /// Pinned from benchmarks/ethereum-reference-2026-12-05/fixtures.json.
    /// Node crypto + @scure/bip32 2.4.0 + OpenSSL + Noble Keccak are independent of this Rust reference.
    #[test]
    fn ethereum_nonzero_standard_path_fixtures() {
        let seed = reference_pbkdf2(MNEMONIC, 2048);
        let fixtures = [
            (
                1,
                0,
                0,
                hex_literal::hex!(
                    "318470c858f622e48a80120a1fc3c8460d67a7bf31b3273a6d27d4c013f2f8d3"
                ),
                hex_literal::hex!("78839f6054d7ed13918bae0473ba31b1ca9d7265"),
            ),
            (
                2,
                1,
                7,
                hex_literal::hex!(
                    "29c01f41162da7dd7d0724740f90530ae2276ef467d1a2659613ae698cf0a995"
                ),
                hex_literal::hex!("f2cec959cd5f047714108129052b08df038a063b"),
            ),
            (
                5,
                0,
                2,
                hex_literal::hex!(
                    "a86915d355b9975b917529714e06146e7e5016f9d2f77bedec30a5ffb81c141f"
                ),
                hex_literal::hex!("6076a41cb6a1e8e2ce4127e7e005025a55f82ed9"),
            ),
        ];
        for (account, change, address_index, expected_key, expected_address) in fixtures {
            let key = reference_ethereum_privkey(&seed, account, change, address_index).unwrap();
            assert_eq!(key, expected_key);
            assert_eq!(reference_eth_address(&key), expected_address);
        }
    }

    #[test]
    fn ethereum_legacy_hardened_path_fixture_is_preserved() {
        let seed = reference_pbkdf2(MNEMONIC, 2048);
        let key = crate::bip32::reference_child_privkey(&seed, crate::bip32::COIN_TYPE_ETHEREUM);
        assert_eq!(
            key,
            hex_literal::hex!("e9b91c428e679f857fbfa0203440eaeaabb0ca46d80e70b6aa6250696ac0dfc7")
        );
        assert_eq!(
            reference_eth_address(&key),
            hex_literal::hex!("2043858da83bcd92ae342c1baad4d5f5b5c328b3")
        );
    }

    #[test]
    #[ignore = "actual composed ZK proof; run serially with an explicit resource bound"]
    fn ethereum_zk_nonzero_path_roundtrip_1() {
        let proof = prove_with_iterations(MNEMONIC, &[2; 32], &[3; 32], 2, 1, 7, 1).unwrap();
        let output = verify_with_iterations(&proof, 1).unwrap();
        assert_eq!(
            output,
            (
                hex_literal::hex!("db39a5b3b7c9bb7f3517f6f0561846511172dfd0"),
                [2; 32],
                [3; 32]
            )
        );
    }

    fn check_fixture_constraints(
        c: usize,
        account: u32,
        change: u32,
        address_index: u32,
        address: [u8; 20],
        key: [u8; 32],
    ) {
        let meta = Metadata {
            iterations: c,
            account,
            change,
            address_index,
            address,
            destination: [2; 32],
            blockhash: [3; 32],
        };
        let (cs, built) = build(&meta);
        let populated = populate_witness(&built, &meta, MNEMONIC, &key);
        assert!(populated.is_ok(), "fixture witness population failed");
        let witness = populated.unwrap();
        // Satisfiability only: this deliberately does not run ZK setup or produce a proof.
        assert!(
            binius_core::verify::verify_constraints(&cs, &witness).is_ok(),
            "independent fixture constraints failed"
        );
    }

    #[test]
    fn ethereum_constraints_default_path_1() {
        check_fixture_constraints(
            1,
            0,
            0,
            0,
            hex_literal::hex!("00231a8e0975f27bc18e22c0ce3c3643893d21ff"),
            hex_literal::hex!("ce0ee638501c648993a0f67ec70788609aa3cf3a71767c7ac7657a8bb061377f"),
        );
    }

    #[test]
    fn ethereum_constraints_default_path_2() {
        check_fixture_constraints(
            2,
            0,
            0,
            0,
            hex_literal::hex!("b595e200143069b262bfffb0f59570295fde9260"),
            hex_literal::hex!("1011e9ab77839c1cff2077d7dc4539d0ac06d24ab3a7db4533757488679989d0"),
        );
    }

    #[test]
    fn ethereum_constraints_nonzero_path_1() {
        check_fixture_constraints(
            1,
            2,
            1,
            7,
            hex_literal::hex!("db39a5b3b7c9bb7f3517f6f0561846511172dfd0"),
            hex_literal::hex!("42225ff9e1837aa73348d3704e4d02cfad90ca85ceec4227c00c086b506d4c17"),
        );
    }

    #[test]
    fn ethereum_rejects_invalid_inputs_before_build() {
        for c in [0, 2049, usize::MAX] {
            assert!(prove_with_iterations(MNEMONIC, &[0; 32], &[0; 32], 0, 0, 0, c).is_err());
        }
        for path in [(1 << 31, 0, 0), (0, 1 << 31, 0), (0, 0, 1 << 31)] {
            assert!(
                prove_with_iterations(MNEMONIC, &[0; 32], &[0; 32], path.0, path.1, path.2, 1)
                    .is_err()
            );
        }
        assert!(prove_with_iterations(&[0; 129], &[0; 32], &[0; 32], 0, 0, 0, 1).is_err());
    }
    #[test]
    fn ethereum_envelope_rejects_invalid_metadata() {
        let valid = meta().encode(&[1, 2, 3]);
        assert!(decode(&valid, 1).is_ok());
        assert!(decode(&valid, 2).is_err());
        assert!(verify(&valid).is_err());
        for offset in [0, 8, 9, 49, 53, 57, 61, 149] {
            let mut bad = valid.clone();
            bad[offset] ^= 0x80;
            assert!(decode(&bad, 1).is_err(), "offset {offset}");
        }
        for length in 0..HEADER_LEN {
            assert!(decode(&valid[..length], 1).is_err());
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(decode(&trailing, 1).is_err());
        assert!(decode(&meta().encode(&[]), 1).is_err());
    }
    fn roundtrip(c: usize) {
        let proof = prove_with_iterations(MNEMONIC, &[2; 32], &[3; 32], 0, 0, 0, c).unwrap();
        let output = verify_with_iterations(&proof, c).unwrap();
        let expected = match c {
            1 => hex_literal::hex!("00231a8e0975f27bc18e22c0ce3c3643893d21ff"),
            2 => hex_literal::hex!("b595e200143069b262bfffb0f59570295fde9260"),
            _ => panic!("missing independent fixture"),
        };
        assert_eq!(output.0, expected);
        assert_eq!((output.1, output.2), ([2; 32], [3; 32]));
        assert!(verify(&proof).is_err());
        // Metadata and public-context mutations must fail against the original proof.
        for offset in [65, 85, 117, 56, 60, 64, HEADER_LEN] {
            let mut bad = proof.clone();
            bad[offset] ^= 1;
            assert!(verify_with_iterations(&bad, c).is_err(), "offset {offset}");
        }
    }
    #[test]
    #[ignore = "actual composed ZK proof; run serially with an explicit resource bound"]
    fn ethereum_zk_roundtrip_1() {
        roundtrip(1);
    }
    #[test]
    #[ignore = "actual composed ZK proof; run serially with an explicit resource bound"]
    fn ethereum_zk_roundtrip_2() {
        roundtrip(2);
    }
}
