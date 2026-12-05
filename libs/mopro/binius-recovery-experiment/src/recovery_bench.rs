use super::*;
use anyhow::Context;
fn env_hex<const N: usize>(name: &str) -> Result<[u8; N]> {
    let value = std::env::var(name).with_context(|| format!("missing {name}"))?;
    hex::decode(value)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{name} must encode {N} bytes"))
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
    let api = Instant::now();
    let artifact = super::prove(s, &seed)?;
    let bytes = artifact.encode()?;
    let api_seconds = api.elapsed().as_secs_f64();
    std::fs::write(std::env::var("SHORSTOP_PROOF_PATH")?, &bytes)?;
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
    match s.profile {
        Profile::Slip10Seed => verify_slip10(&s, &artifact)?,
        Profile::Ed25519Seed => verify_ed25519(&s, &artifact)?,
    };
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
