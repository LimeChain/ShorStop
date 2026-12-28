use super::*;
use anyhow::Context;
fn env_hex<const N: usize>(name: &str) -> Result<[u8; N]> {
    let value = std::env::var(name).with_context(|| format!("missing {name}"))?;
    hex::decode(value)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{name} must encode {N} bytes"))
}
fn config() -> Result<CandidateConfig> {
    let cp = match std::env::var("SHORSTOP_CONSTANT_PROPAGATION")?.as_str() {
        "true" => true,
        "false" => false,
        _ => anyhow::bail!("constant propagation must be true or false"),
    };
    CandidateConfig::new(
        cp,
        std::env::var("SHORSTOP_QUERY_TARGET")?.parse()?,
        std::env::var("SHORSTOP_LOG_INV_RATE")?.parse()?,
    )
}
#[test]
#[ignore = "compiled census, run under native-job serialization"]
fn circuit_census() -> Result<()> {
    super::census(&public_statement()?, config()?)
}
fn public_statement() -> Result<Statement> {
    let profile = match std::env::var("SHORSTOP_RECOVERY_PROFILE")?.as_str() {
        "slip10-seed" => Profile::Slip10Seed,
        "ed25519-seed" => Profile::Ed25519Seed,
        _ => anyhow::bail!("unknown recovery profile"),
    };
    let path = if profile == Profile::Slip10Seed {
        Some(Path {
            account: std::env::var("SHORSTOP_ACCOUNT")
                .unwrap_or("0".into())
                .parse()?,
            change: std::env::var("SHORSTOP_CHANGE")
                .unwrap_or("0".into())
                .parse()?,
        })
    } else {
        None
    };
    let s = Statement {
        profile,
        path,
        address: env_hex("SHORSTOP_EXPECTED_ADDRESS_HEX")?,
        destination: match std::env::var("SHORSTOP_DESTINATION_HEX") {
            Ok(_) => env_hex("SHORSTOP_DESTINATION_HEX")?,
            Err(_) => [0; 32],
        },
        blockhash: match std::env::var("SHORSTOP_BLOCKHASH_HEX") {
            Ok(_) => env_hex("SHORSTOP_BLOCKHASH_HEX")?,
            Err(_) => [0; 32],
        },
    };
    s.validate()?;
    Ok(s)
}
#[test]
#[ignore = "standalone process proof benchmark"]
fn prove() -> Result<()> {
    let total = Instant::now();
    let s = public_statement()?;
    let seed = match s.profile {
        Profile::Slip10Seed => env_hex::<64>("SHORSTOP_SEED64_HEX")?.to_vec(),
        Profile::Ed25519Seed => env_hex::<32>("SHORSTOP_ED25519_SEED_HEX")?.to_vec(),
    };
    let output = std::path::PathBuf::from(std::env::var("SHORSTOP_PROOF_PATH")?);
    ensure!(
        matches!(std::fs::symlink_metadata(&output), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
        "artifact already exists or cannot be inspected"
    );
    let temporary = output.with_file_name(format!(
        "{}.partial",
        output
            .file_name()
            .context("artifact file name")?
            .to_string_lossy()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let api = Instant::now();
    let artifact = super::prove_with_config(s, &seed, config()?)?;
    let bytes = artifact.encode()?;
    let api_seconds = api.elapsed().as_secs_f64();
    use std::io::Write;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    // Same-directory hard link publishes a complete file atomically and refuses overwrite.
    std::fs::hard_link(&temporary, &output)?;
    std::fs::remove_file(&temporary)?;
    println!(
        "artifact_sha256={}",
        hex::encode(sha2::Sha256::digest(&bytes))
    );
    println!("proof_bytes={}", artifact.proof.len());
    println!("artifact_bytes={}", bytes.len());
    println!("api_seconds={api_seconds:.6}");
    println!("api_scope=circuit_build+witness+setup+prove_sig+artifact_encode");
    println!("address_hex={}", hex::encode(artifact.statement.address));
    println!("independent_address_checked=true");
    println!("total_seconds={:.6}", total.elapsed().as_secs_f64());
    Ok(())
}
#[test]
#[ignore = "standalone process verification benchmark"]
fn verify() -> Result<()> {
    let total = Instant::now();
    let s = public_statement()?;
    let bytes = std::fs::read(std::env::var("SHORSTOP_PROOF_PATH")?)?;
    let api = Instant::now();
    let artifact = Artifact::decode(&bytes)?;
    verify_with_config(&s, &artifact, config()?)?;
    println!("api_seconds={:.6}", api.elapsed().as_secs_f64());
    println!("api_scope=artifact_decode+circuit_build+setup+verify_sig+finalize");
    println!("artifact_bytes={}", bytes.len());
    println!("address_hex={}", hex::encode(s.address));
    println!("independent_address_checked=true");
    println!("verification_accepted=true");
    println!("proof_bytes={}", artifact.proof.len());
    println!("total_seconds={:.6}", total.elapsed().as_secs_f64());
    Ok(())
}

#[test]
#[ignore = "standalone process prepared verification benchmark"]
fn verify_prepared() -> Result<()> {
    let total = Instant::now();
    let s = public_statement()?;
    let bytes = std::fs::read(std::env::var("SHORSTOP_PROOF_PATH")?)?;
    let setup = Instant::now();
    let prepared = PreparedVerifier::with_config(s.profile, s.path, config()?)?;
    println!("preparation_seconds={:.6}", setup.elapsed().as_secs_f64());
    let api = Instant::now();
    prepared.verify_encoded(&s, &bytes)?;
    println!("api_seconds={:.6}", api.elapsed().as_secs_f64());
    println!("api_scope=artifact_decode+statement_checks+verify_sig+finalize");
    println!("artifact_bytes={}", bytes.len());
    println!("address_hex={}", hex::encode(s.address));
    println!("independent_address_checked=true");
    println!("verification_accepted=true");
    println!("total_seconds={:.6}", total.elapsed().as_secs_f64());
    Ok(())
}
