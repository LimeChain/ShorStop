//! Reduced recovery relations using Binius64's IronSpartan zero-knowledge wrapper.
mod gadgets;
use anyhow::{Result, ensure};
use binius_core::{Word, constraint_system::ValueVec};
use binius_frontend::Circuit;
use binius_frontend::{CircuitBuilder, Wire};
use binius_hash::sha256::Sha256HashSuite;
use binius_prover::{OptimalPackedB128, zk_config::ZKProver};
use binius_verifier::{
    config::StdChallenger,
    transcript::{ProverTranscript, VerifierTranscript},
    zk_config::ZKVerifier,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};
use std::time::Instant;

pub const ENGINE: u32 = 0x42495a4b;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Slip10Seed,
    Ed25519Seed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    pub account: u32,
    pub change: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub profile: Profile,
    pub path: Option<Path>,
    pub address: [u8; 32],
    pub destination: [u8; 32],
    pub blockhash: [u8; 32],
}
impl Statement {
    pub fn validate(&self) -> Result<()> {
        match (self.profile, self.path) {
            (Profile::Slip10Seed, Some(p)) => ensure!(
                p.account < 1 << 31 && p.change < 1 << 31,
                "path index >= 2^31"
            ),
            (Profile::Ed25519Seed, None) => {}
            _ => anyhow::bail!("profile/path mismatch"),
        }
        Ok(())
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = b"SHORSTOP-RECOVERY\0".to_vec();
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&ENGINE.to_le_bytes());
        out.push(match self.profile {
            Profile::Slip10Seed => 10,
            Profile::Ed25519Seed => 11,
        });
        out.push(self.path.is_some() as u8);
        let path = self.path.unwrap_or(Path {
            account: 0,
            change: 0,
        });
        out.extend_from_slice(&path.account.to_le_bytes());
        out.extend_from_slice(&path.change.to_le_bytes());
        out.extend_from_slice(&self.address);
        out.extend_from_slice(&self.destination);
        out.extend_from_slice(&self.blockhash);
        Ok(out)
    }
}
#[derive(Clone, Debug)]
pub struct Artifact {
    pub statement: Statement,
    pub proof: Vec<u8>,
}
impl Artifact {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.statement.bytes()?;
        out.extend_from_slice(&(self.proof.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.proof);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const DOMAIN: &[u8] = b"SHORSTOP-RECOVERY\0";
        let mut r = bytes;
        fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
            ensure!(r.len() >= n, "truncated artifact");
            let (a, b) = r.split_at(n);
            *r = b;
            Ok(a)
        }
        ensure!(take(&mut r, DOMAIN.len())? == DOMAIN, "artifact domain");
        ensure!(take(&mut r, 4)? == 1u32.to_le_bytes(), "artifact version");
        ensure!(take(&mut r, 4)? == ENGINE.to_le_bytes(), "artifact engine");
        let profile = match take(&mut r, 1)?[0] {
            10 => Profile::Slip10Seed,
            11 => Profile::Ed25519Seed,
            _ => anyhow::bail!("artifact profile"),
        };
        let marker = take(&mut r, 1)?[0];
        ensure!(marker <= 1, "path marker");
        let account = u32::from_le_bytes(take(&mut r, 4)?.try_into()?);
        let change = u32::from_le_bytes(take(&mut r, 4)?.try_into()?);
        ensure!(
            marker == 1 || (account == 0 && change == 0),
            "noncanonical absent path"
        );
        let statement = Statement {
            profile,
            path: (marker == 1).then_some(Path { account, change }),
            address: take(&mut r, 32)?.try_into()?,
            destination: take(&mut r, 32)?.try_into()?,
            blockhash: take(&mut r, 32)?.try_into()?,
        };
        statement.validate()?;
        let len = usize::try_from(u64::from_le_bytes(take(&mut r, 8)?.try_into()?))?;
        let proof = take(&mut r, len)?.to_vec();
        ensure!(r.is_empty(), "trailing artifact bytes");
        Ok(Self { statement, proof })
    }
}
fn words_be<const N: usize>(bytes: &[u8]) -> [u64; N] {
    assert_eq!(bytes.len(), N * 8);
    std::array::from_fn(|i| u64::from_be_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()))
}
fn address_words(address: &[u8; 32]) -> [u64; 4] {
    std::array::from_fn(|i| u64::from_le_bytes(address[8 * i..8 * i + 8].try_into().unwrap()))
}
pub fn derive_child(seed: &[u8; 64], path: Path) -> [u8; 32] {
    fn hmac(k: &[u8], m: &[u8]) -> [u8; 64] {
        let mut h = Hmac::<Sha512>::new_from_slice(k).unwrap();
        h.update(m);
        h.finalize().into_bytes().into()
    }
    let mut digest = hmac(b"ed25519 seed", seed);
    for i in [44, 501, path.account, path.change] {
        let mut m = vec![0];
        m.extend_from_slice(&digest[..32]);
        m.extend_from_slice(&(i | 0x8000_0000).to_be_bytes());
        digest = hmac(&digest[32..], &m);
    }
    digest[..32].try_into().unwrap()
}
fn linked<const N: usize>(b: &CircuitBuilder, name: &str, source: &[Wire; N]) -> [Wire; N] {
    std::array::from_fn(|i| {
        let w = b.add_witness();
        b.assert_eq(format!("{name}[{i}]"), w, source[i]);
        w
    })
}
struct Relation {
    circuit: Circuit,
    input: Vec<Wire>,
    child: Option<[Wire; 4]>,
    digest: [Wire; 8],
    scalar: [Wire; 4],
    address: [Wire; 4],
    point_x: Vec<Wire>,
    point_y: Vec<Wire>,
}
fn build(statement: &Statement) -> Result<Relation> {
    statement.validate()?;
    let mut b = CircuitBuilder::new();
    let input: Vec<_> = (0..if statement.profile == Profile::Slip10Seed {
        8
    } else {
        4
    })
        .map(|_| b.add_witness())
        .collect();
    let (edseed, child) = if let Some(path) = statement.path {
        let source = gadgets::slip10(
            &mut b,
            &input.clone().try_into().unwrap(),
            path.account,
            path.change,
        );
        let w = linked(&b, "child seed", &source);
        (w, Some(w))
    } else {
        (input.clone().try_into().unwrap(), None)
    };
    let digest = linked(&b, "expanded digest", &gadgets::expand(&b, &edseed));
    let scalar = linked(&b, "clamped scalar", &gadgets::clamp(&b, &digest));
    let point = gadgets::ed25519(&b, &scalar);
    let address = std::array::from_fn(|i| {
        let w = b.add_inout();
        b.assert_eq(format!("compressed address[{i}]"), w, point.compressed[i]);
        w
    });
    Ok(Relation {
        circuit: b.build(),
        input,
        child,
        digest,
        scalar,
        address,
        point_x: point.x.limbs,
        point_y: point.y.limbs,
    })
}
#[derive(Default)]
struct Overrides {
    child: Option<[u8; 32]>,
    digest: Option<[u8; 64]>,
    scalar: Option<[u8; 32]>,
}
fn witness(
    r: &Relation,
    statement: &Statement,
    seed: &[u8],
    overrides: Overrides,
) -> Result<ValueVec> {
    ensure!(
        seed.len()
            == if statement.profile == Profile::Slip10Seed {
                64
            } else {
                32
            },
        "wrong seed length"
    );
    let child = if let Some(path) = statement.path {
        derive_child(seed.try_into()?, path)
    } else {
        seed.try_into()?
    };
    let child = overrides.child.unwrap_or(child);
    let digest: [u8; 64] = overrides
        .digest
        .unwrap_or_else(|| Sha512::digest(child).into());
    let mut scalar: [u8; 32] = digest[..32].try_into()?;
    scalar[0] &= 248;
    scalar[31] = (scalar[31] & 127) | 64;
    let scalar = overrides.scalar.unwrap_or(scalar);
    let mut w = r.circuit.new_witness_filler();
    for (wire, chunk) in r.input.iter().zip(seed.chunks_exact(8)) {
        w[*wire] = Word::from_u64(u64::from_be_bytes(chunk.try_into()?));
    }
    if let Some(wires) = r.child {
        for (wire, v) in wires.into_iter().zip(words_be::<4>(&child)) {
            w[wire] = Word::from_u64(v);
        }
    }
    for (wire, v) in r.digest.into_iter().zip(words_be::<8>(&digest)) {
        w[wire] = Word::from_u64(v);
    }
    for (i, wire) in r.scalar.into_iter().enumerate() {
        w[wire] = Word::from_u64(u64::from_le_bytes(scalar[8 * i..8 * i + 8].try_into()?));
    }
    for (wire, v) in r.address.into_iter().zip(address_words(&statement.address)) {
        w[wire] = Word::from_u64(v);
    }
    r.circuit
        .populate_wire_witness(&mut w)
        .map_err(|e| anyhow::anyhow!("populate: {e:?}"))?;
    Ok(w.into_value_vec())
}
fn stage(name: &str, start: Instant) {
    println!("stage_{name}_seconds={:.6}", start.elapsed().as_secs_f64());
}
pub fn prove(statement: Statement, seed: &[u8]) -> Result<Artifact> {
    let t = Instant::now();
    let relation = build(&statement)?;
    stage("circuit_build", t);
    let t = Instant::now();
    let w = witness(&relation, &statement, seed, Overrides::default())?;
    relation
        .circuit
        .constraint_system()
        .verify(&w)
        .map_err(|e| anyhow::anyhow!("constraints: {e:?}"))?;
    stage("witness", t);
    let t = Instant::now();
    let verifier =
        ZKVerifier::<Sha256HashSuite>::setup(relation.circuit.constraint_system().clone(), 1)?;
    stage("zk_verifier_setup", t);
    let t = Instant::now();
    let prover = ZKProver::<OptimalPackedB128, Sha256HashSuite>::setup(&verifier)?;
    stage("zk_prover_setup", t);
    let t = Instant::now();
    let mut transcript = ProverTranscript::new(StdChallenger::default());
    prover.prove_sig(&w, &statement.bytes()?, rand::rng(), &mut transcript)?;
    let proof = transcript.finalize();
    stage("prove", t);
    Ok(Artifact { statement, proof })
}
pub fn verify(expected: &Statement, artifact: &Artifact) -> Result<()> {
    expected.validate()?;
    ensure!(
        &artifact.statement == expected,
        "unexpected recovery statement"
    );
    let t = Instant::now();
    let r = build(expected)?;
    stage("circuit_build", t);
    let t = Instant::now();
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(r.circuit.constraint_system().clone(), 1)?;
    stage("zk_verifier_only_setup", t);
    let inouts: Vec<_> = address_words(&expected.address)
        .into_iter()
        .map(Word::from_u64)
        .collect();
    let t = Instant::now();
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), artifact.proof.clone());
    verifier.verify_sig(&inouts, &expected.bytes()?, &mut transcript)?;
    transcript.finalize()?;
    stage("verify", t);
    Ok(())
}
pub fn verify_slip10(expected: &Statement, artifact: &Artifact) -> Result<()> {
    ensure!(
        expected.profile == Profile::Slip10Seed,
        "wrong verifier profile"
    );
    verify(expected, artifact)
}
pub fn verify_ed25519(expected: &Statement, artifact: &Artifact) -> Result<()> {
    ensure!(
        expected.profile == Profile::Ed25519Seed,
        "wrong verifier profile"
    );
    verify(expected, artifact)
}
#[cfg(test)]
mod recovery_bench;
#[cfg(test)]
mod tests;
