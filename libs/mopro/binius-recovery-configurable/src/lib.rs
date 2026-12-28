//! Reduced recovery relations using Binius64's IronSpartan zero-knowledge wrapper.
#[cfg(all(test, feature = "mimalloc-allocator"))]
#[global_allocator]
static TEST_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;
mod counter_stream;
mod gadgets;
pub mod hash_suite;
use anyhow::{Result, ensure};
use binius_core::{Word, constraint_system::ValueVec};
use binius_frontend::Circuit;
use binius_frontend::{CircuitBuilder, Wire};
#[cfg(not(feature = "proof-sha384"))]
use binius_hash::sha256::Sha256HashSuite as ActiveHashSuite;
#[cfg(not(feature = "proof-gf256"))]
use binius_prover::OptimalPackedB128 as ActivePacked;
#[cfg(feature = "proof-gf256")]
use binius_prover::OptimalPackedB256 as ActivePacked;
use binius_prover::zk_config::ZKProver;
use binius_verifier::{
    transcript::{ProverTranscript, VerifierTranscript},
    zk_config::ZKVerifier,
};
#[cfg(feature = "proof-sha384")]
use counter_stream::CounterChallenger as ActiveChallenger;
#[cfg(not(feature = "proof-sha384"))]
use counter_stream::PublishedCounterChallenger as ActiveChallenger;
use counter_stream::StreamStatus;
#[cfg(feature = "proof-sha384")]
use hash_suite::PqHashSuite as ActiveHashSuite;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};
use std::time::Instant;

// Candidate domain differs from the frozen retained package.
pub const ENGINE: u32 = 0x42494740
    | ((cfg!(feature = "proof-gf256") as u32) << 1)
    | (cfg!(feature = "proof-sha384") as u32);
pub const FIELD_BITS: usize = if cfg!(feature = "proof-gf256") {
    256
} else {
    128
};
pub const HASH_BITS: usize = if cfg!(feature = "proof-sha384") {
    384
} else {
    256
};

/// Independent trusted compiler and query-phase choices.
/// Field and hash backends are selected through Cargo features.
/// Targets do not establish composed PQ/QROM security or any NIST category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateConfig {
    constant_propagation: bool,
    query_target_bits: u8,
    log_inv_rate: u8,
}
impl CandidateConfig {
    /// Historical q96/rate-1/2 compiler control for benchmarks only.
    /// This selects no production security baseline.
    pub fn benchmark_control() -> Self {
        Self::new(false, 96, 1).unwrap()
    }
    /// Expected unique-decoding query count, pinned independently of upstream setup.
    pub fn expected_query_count(self) -> usize {
        match (self.query_target_bits, self.log_inv_rate) {
            (96, 1) => 232,
            (112, 1) => 270,
            (128, 1) => 309,
            (96, 2) => 142,
            (112, 2) => 166,
            (128, 2) => 189,
            (96, 3) => 116,
            (112, 3) => 135,
            (128, 3) => 155,
            (96, 4) => 106,
            (112, 4) => 123,
            (128, 4) => 141,
            (211, 1) => 509,
            (211, 2) => 312,
            (211, 3) => 255,
            (211, 4) => 232,
            _ => unreachable!("configuration is validated at construction"),
        }
    }
    pub fn new(
        constant_propagation: bool,
        query_target_bits: u8,
        log_inv_rate: u8,
    ) -> Result<Self> {
        ensure!(
            matches!(query_target_bits, 96 | 112 | 128 | 211),
            "unsupported query target"
        );
        ensure!(
            matches!(log_inv_rate, 1 | 2 | 3 | 4),
            "unsupported inverse rate"
        );
        Ok(Self {
            constant_propagation,
            query_target_bits,
            log_inv_rate,
        })
    }
    pub fn id(self) -> String {
        format!(
            "binius-configurable-padstream-v1-cp{}-q{}-r{}-ghash{}-sha{}-sha{}",
            self.constant_propagation as u8,
            self.query_target_bits,
            self.log_inv_rate,
            FIELD_BITS,
            HASH_BITS,
            HASH_BITS
        )
    }
    fn bytes(self) -> [u8; 3] {
        [
            self.constant_propagation as u8,
            self.query_target_bits,
            self.log_inv_rate,
        ]
    }
    fn message(self, statement: &Statement) -> Result<Vec<u8>> {
        let mut bytes = statement.bytes()?;
        bytes.extend_from_slice(&self.bytes());
        Ok(bytes)
    }
    fn setup(self, circuit: &Circuit) -> Result<ZKVerifier<ActiveHashSuite>> {
        let verifier = ZKVerifier::setup_with_query_target(
            circuit.constraint_system().clone(),
            self.log_inv_rate as usize,
            self.query_target_bits as usize,
        )?;
        let compiler = verifier.basefold_compiler();
        println!("config_id={}", self.id());
        println!(
            "basefold_max_log_domain_size={}",
            compiler.max_log_domain_size()
        );
        println!(
            "basefold_fold_arities={:?}",
            compiler.fri_params().fold_arities()
        );
        let actual_queries = compiler.fri_params().n_test_queries();
        let expected_pad = actual_queries
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("ZK pad count overflow"))?;
        ensure!(
            actual_queries == self.expected_query_count(),
            "FRI query target mismatch"
        );
        ensure!(
            compiler.fri_params().rs_code().log_inv_rate() == self.log_inv_rate as usize,
            "FRI inverse rate mismatch"
        );
        ensure!(
            compiler.layouts().len() == compiler.fri_params().input_oracles().len(),
            "FRI round count mismatch"
        );
        let rs_code = compiler.fri_params().rs_code();
        let log_domain = rs_code.log_len();
        // Transcript indices are sampled as u32, even on a 64-bit host.
        ensure!(
            (1..=32).contains(&log_domain),
            "FRI sampler domain exceeds 32 bits"
        );
        ensure!(
            log_domain <= FIELD_BITS,
            "FRI domain exceeds compiled field"
        );
        let domain_len = 1usize
            .checked_shl(log_domain as u32)
            .ok_or_else(|| anyhow::anyhow!("FRI domain allocation shift overflow"))?;
        ensure!(
            domain_len
                .checked_mul(FIELD_BITS / 8)
                .is_some_and(|bytes| bytes <= isize::MAX as usize),
            "FRI domain allocation exceeds addressable size"
        );
        println!("basefold_rs_log_len={log_domain}");
        println!(
            "basefold_input_oracles={:?}",
            compiler.fri_params().input_oracles()
        );
        let mut zk_rounds = 0;
        for (layout, oracle) in compiler
            .layouts()
            .iter()
            .zip(compiler.fri_params().input_oracles())
        {
            let oracle_log_domain = log_domain
                .checked_sub(oracle.log_lift)
                .ok_or_else(|| anyhow::anyhow!("oracle lift exceeds shared domain"))?;
            ensure!(
                (1..=32).contains(&oracle_log_domain) && oracle_log_domain <= FIELD_BITS,
                "oracle domain exceeds sampler or field bounds"
            );
            let allocation_log_len = oracle_log_domain
                .checked_add(oracle.log_batch_size())
                .ok_or_else(|| anyhow::anyhow!("oracle allocation dimension overflow"))?;
            let allocation_len = 1usize
                .checked_shl(u32::try_from(allocation_log_len)?)
                .ok_or_else(|| anyhow::anyhow!("oracle allocation shift overflow"))?;
            ensure!(
                allocation_len
                    .checked_mul(FIELD_BITS / 8)
                    .is_some_and(|bytes| bytes <= isize::MAX as usize),
                "oracle allocation exceeds addressable size"
            );
            ensure!(
                layout.log_len <= oracle_log_domain && layout.log_len <= FIELD_BITS,
                "oracle message exceeds encoded domain or field bounds"
            );
            if layout.is_zk {
                zk_rounds += 1;
                // Initial Brakedown openings disclose one (message, independent mask) pair
                // per query, not 2^first-FRI-fold-arity message symbols. Pin that routing.
                ensure!(
                    oracle.log_early_batch_size == 1 && oracle.log_later_batch_size == 0,
                    "unsupported masked first-query disclosure geometry"
                );
                ensure!(
                    compiler
                        .fri_params()
                        .rs_code()
                        .log_dim()
                        .checked_sub(oracle.log_lift)
                        == Some(layout.log_len),
                    "masked oracle must be fully encoded"
                );
                ensure!(
                    layout.pad_len == expected_pad,
                    "ZK pad/query disclosure budget mismatch"
                );
            } else {
                ensure!(layout.pad_len == 0, "unexpected non-ZK padding");
            }
        }
        ensure!(zk_rounds > 0, "missing masked ZK round");
        println!("basefold_n_test_queries={actual_queries}");
        println!(
            "basefold_expected_n_test_queries={}",
            self.expected_query_count()
        );
        println!("basefold_zk_message_symbols_per_initial_query=1");
        println!("basefold_zk_mask_symbols_per_initial_query=1");
        println!("basefold_round_layouts={:?}", compiler.layouts());
        println!("query_target_scope=FRI_query_phase_only;composed_PQ_QROM_and_NIST_unresolved");
        Ok(verifier)
    }
}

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
    pub config: CandidateConfig,
    pub statement: Statement,
    pub proof: Vec<u8>,
}
impl Artifact {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.config.bytes().to_vec();
        out.extend_from_slice(&self.statement.bytes()?);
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
        let config_bytes = take(&mut r, 3)?;
        ensure!(config_bytes[0] <= 1, "compiler option marker");
        let config = CandidateConfig::new(config_bytes[0] == 1, config_bytes[1], config_bytes[2])?;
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
        Ok(Self {
            config,
            statement,
            proof,
        })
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
#[cfg(test)]
fn build(statement: &Statement) -> Result<Relation> {
    build_with_config(statement, CandidateConfig::benchmark_control())
}
fn build_with_config(statement: &Statement, config: CandidateConfig) -> Result<Relation> {
    statement.validate()?;
    println!(
        "candidate_profile_id={:?}-{:?}-{}",
        statement.profile,
        statement.path,
        config.id()
    );
    let mut options = binius_frontend::Options::default();
    options.enable_constant_propagation = config.constant_propagation;
    let mut b = CircuitBuilder::with_opts(options);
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
#[derive(Clone, Default)]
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
fn report_circuit(circuit: &Circuit) {
    let cs = circuit.constraint_system();
    println!("compiled_constants={}", cs.constants.len());
    println!("compiled_inout_words={}", cs.n_inout);
    println!("compiled_private_words={}", cs.n_private);
    println!("compiled_zero_constraints={}", cs.zero_constraints.len());
    println!("compiled_and_constraints={}", cs.and_constraints.len());
    println!("compiled_imul_constraints={}", cs.imul_constraints.len());
    println!("compiled_bmul_constraints={}", cs.bmul_constraints.len());
}
/// Build and report actual lowered counts without running a proof.
pub fn census(statement: &Statement, config: CandidateConfig) -> Result<()> {
    println!("config_id={}", config.id());
    report_circuit(&build_with_config(statement, config)?.circuit);
    Ok(())
}
fn stage(name: &str, start: Instant) {
    println!("stage_{name}_seconds={:.6}", start.elapsed().as_secs_f64());
}
// The backend's byte-buffer interface cannot return an exhaustion error directly.
// Every private-challenger use must pass this check before emitting or accepting a proof.
fn checked_stream_result<T, E: Into<anyhow::Error>>(
    result: std::result::Result<T, E>,
    status: &StreamStatus,
) -> Result<T> {
    status.check()?;
    result.map_err(Into::into)
}
#[deprecated(note = "benchmark-only q96 compatibility API; select CandidateConfig explicitly")]
pub fn prove(statement: Statement, seed: &[u8]) -> Result<Artifact> {
    prove_with_config(statement, seed, CandidateConfig::benchmark_control())
}
pub fn prove_with_config(
    statement: Statement,
    seed: &[u8],
    config: CandidateConfig,
) -> Result<Artifact> {
    // Upstream finalize can dump raw bytes before dropping the challenger.
    // This candidate emits bytes only after both stream-status checks pass.
    ensure!(
        std::env::var_os("BINIUS_DUMP_PROOF").is_none(),
        "external proof dumping is disabled for this candidate"
    );
    let t = Instant::now();
    let relation = build_with_config(&statement, config)?;
    report_circuit(&relation.circuit);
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
    let verifier = config.setup(&relation.circuit)?;
    stage("zk_verifier_setup", t);
    // The witness and backend setup own their data; frontend metadata is no longer needed.
    drop(relation);
    let t = Instant::now();
    let prover = ZKProver::<ActivePacked, ActiveHashSuite>::setup(&verifier)?;
    // Setup owns its cloned verifier state; release the original before proof allocations.
    drop(verifier);
    stage("zk_prover_setup", t);
    let t = Instant::now();
    let challenger = ActiveChallenger::default();
    let stream_status = challenger.status();
    let mut transcript = ProverTranscript::new(challenger);
    let result = prover.prove_sig(
        &w,
        &config.message(&statement)?,
        rand::rng(),
        &mut transcript,
    );
    checked_stream_result(result, &stream_status)?;
    let proof = transcript.finalize();
    stream_status.check()?;
    stage("prove", t);
    Ok(Artifact {
        config,
        statement,
        proof,
    })
}
/// Trusted verifier state derived only from this library's canonical circuit.
/// The selected profile/path and all verifier fields are immutable and private.
/// No artifact or serialized verifier data is accepted during preparation.
pub struct PreparedVerifier {
    config: CandidateConfig,
    profile: Profile,
    path: Option<Path>,
    verifier: ZKVerifier<ActiveHashSuite>,
}
impl PreparedVerifier {
    #[deprecated(note = "benchmark-only q96 compatibility API; select CandidateConfig explicitly")]
    pub fn ed25519() -> Result<Self> {
        Self::prepare(Profile::Ed25519Seed, None)
    }
    #[deprecated(note = "benchmark-only q96 compatibility API; select CandidateConfig explicitly")]
    pub fn slip10(path: Path) -> Result<Self> {
        Self::prepare(Profile::Slip10Seed, Some(path))
    }
    fn prepare(profile: Profile, path: Option<Path>) -> Result<Self> {
        Self::with_config(profile, path, CandidateConfig::benchmark_control())
    }
    pub fn with_config(
        profile: Profile,
        path: Option<Path>,
        config: CandidateConfig,
    ) -> Result<Self> {
        // Profile/path/compiler options affect circuit shape; query settings affect setup.
        // Public address/context remain runtime inputs.
        let canonical = Statement {
            profile,
            path,
            address: [0; 32],
            destination: [0; 32],
            blockhash: [0; 32],
        };
        let t = Instant::now();
        let r = build_with_config(&canonical, config)?;
        report_circuit(&r.circuit);
        stage("circuit_build", t);
        let t = Instant::now();
        let verifier = config.setup(&r.circuit)?;
        stage("zk_verifier_only_setup", t);
        Ok(Self {
            config,
            profile,
            path,
            verifier,
        })
    }
    /// Check an independently supplied statement with a fresh transcript on every call.
    pub fn verify(&self, expected: &Statement, artifact: &Artifact) -> Result<()> {
        expected.validate()?;
        ensure!(
            artifact.config == self.config,
            "wrong trusted candidate configuration"
        );
        ensure!(expected.profile == self.profile, "wrong verifier profile");
        ensure!(expected.path == self.path, "wrong verifier path");
        ensure!(
            &artifact.statement == expected,
            "unexpected recovery statement"
        );
        let inouts: Vec<_> = address_words(&expected.address)
            .into_iter()
            .map(Word::from_u64)
            .collect();
        let t = Instant::now();
        let challenger = ActiveChallenger::default();
        let stream_status = challenger.status();
        let mut transcript = VerifierTranscript::new(challenger, artifact.proof.clone());
        let result =
            self.verifier
                .verify_sig(&inouts, &self.config.message(expected)?, &mut transcript);
        checked_stream_result(result, &stream_status)?;
        stage("verify_sig", t);
        let t = Instant::now();
        transcript.finalize()?;
        stream_status.check()?;
        stage("transcript_finalize", t);
        Ok(())
    }
    /// Complete prepared API, including strict artifact decoding and proof consumption.
    pub fn verify_encoded(&self, expected: &Statement, bytes: &[u8]) -> Result<()> {
        let t = Instant::now();
        let artifact = Artifact::decode(bytes)?;
        stage("artifact_decode", t);
        self.verify(expected, &artifact)
    }
}
#[deprecated(note = "benchmark-only q96 compatibility API; select CandidateConfig explicitly")]
pub fn verify(expected: &Statement, artifact: &Artifact) -> Result<()> {
    verify_with_config(expected, artifact, CandidateConfig::benchmark_control())
}
pub fn verify_with_config(
    expected: &Statement,
    artifact: &Artifact,
    config: CandidateConfig,
) -> Result<()> {
    expected.validate()?;
    ensure!(
        artifact.config == config,
        "wrong trusted candidate configuration"
    );
    ensure!(
        &artifact.statement == expected,
        "unexpected recovery statement"
    );
    let prepared = PreparedVerifier::with_config(expected.profile, expected.path, config)?;
    let t = Instant::now();
    prepared.verify(expected, artifact)?;
    stage("verify", t);
    Ok(())
}
#[deprecated(note = "benchmark-only q96 compatibility API; select CandidateConfig explicitly")]
pub fn verify_slip10(expected: &Statement, artifact: &Artifact) -> Result<()> {
    ensure!(
        expected.profile == Profile::Slip10Seed,
        "wrong verifier profile"
    );
    verify(expected, artifact)
}
#[deprecated(note = "benchmark-only q96 compatibility API; select CandidateConfig explicitly")]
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

#[cfg(test)]
mod native_hardening_tests;

#[cfg(test)]
mod published_candidate_tests;

#[cfg(test)]
mod backend_parameter_tests;
