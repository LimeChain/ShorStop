use super::*;
use ed25519_dalek::SigningKey;
fn decode<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}
fn statement(profile: Profile, path: Option<Path>, address: [u8; 32]) -> Statement {
    Statement {
        profile,
        path,
        address,
        destination: [17; 32],
        blockhash: [34; 32],
    }
}
fn check(s: &Statement, seed: &[u8], overrides: Overrides) -> bool {
    let r = build(s).unwrap();
    match witness(&r, s, seed, overrides) {
        Ok(w) => r.circuit.constraint_system().verify(&w).is_ok(),
        Err(_) => false,
    }
}
#[test]
fn rfc8032_fixtures() {
    for (seed, address) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ),
    ] {
        let seed = decode::<32>(seed);
        let address = decode(address);
        assert_eq!(
            SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
            address
        );
        assert!(check(
            &statement(Profile::Ed25519Seed, None, address),
            &seed,
            Overrides::default()
        ));
    }
}
#[test]
fn slip10_default_and_nondefault_fixture() {
    // Same independently generated Python HMAC/OpenSSL fixtures as the Plonky3 comparison.
    let seed = decode::<64>(
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
    );
    for (account, change, child, address) in [
        (
            0,
            0,
            "37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445",
            "f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7",
        ),
        (
            5,
            2,
            "73370825aef44e9b582b76da3f73d78e0f786848526aac41be5c77610fb03077",
            "62c7dd318513db7c62a3d6928da6261bf76c8ec5a054172409269fa048ff6a3c",
        ),
    ] {
        let path = Path { account, change };
        let child = decode::<32>(child);
        let address = decode(address);
        assert_eq!(derive_child(&seed, path), child);
        assert_eq!(
            SigningKey::from_bytes(&child).verifying_key().to_bytes(),
            address
        );
        assert!(check(
            &statement(Profile::Slip10Seed, Some(path), address),
            &seed,
            Overrides::default()
        ));
        assert!(check(
            &statement(Profile::Ed25519Seed, None, address),
            &child,
            Overrides::default()
        ));
    }
}
#[test]
fn disconnected_child_digest_and_scalar_fail_with_regenerated_consumers() {
    let seed = [7u8; 64];
    let path = Path {
        account: 0,
        change: 0,
    };
    let original = derive_child(&seed, path);
    let bad_child = [8u8; 32];
    let bad_address = SigningKey::from_bytes(&bad_child)
        .verifying_key()
        .to_bytes();
    assert!(!check(
        &statement(Profile::Slip10Seed, Some(path), bad_address),
        &seed,
        Overrides {
            child: Some(bad_child),
            ..Default::default()
        }
    ));
    // Regenerate scalar and the public point from a substituted digest.
    let bad_digest: [u8; 64] = Sha512::digest(bad_child).into();
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, bad_address),
        &original,
        Overrides {
            digest: Some(bad_digest),
            ..Default::default()
        }
    ));
    let mut scalar: [u8; 32] = bad_digest[..32].try_into().unwrap();
    scalar[0] &= 248;
    scalar[31] = (scalar[31] & 127) | 64;
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, bad_address),
        &original,
        Overrides {
            scalar: Some(scalar),
            ..Default::default()
        }
    ));
}
#[test]
fn canonical_field_and_point_output_tampering_fail() {
    use binius_circuits::bignum::{BigUint, PseudoMersennePrimeField, biguint_lt};
    let b = CircuitBuilder::new();
    let f = PseudoMersennePrimeField::new(&b, 256, &[19, 0, 0, 1 << 63]);
    let x = BigUint::new_witness(&b, 4);
    b.assert_true("canonical", biguint_lt(&b, &x, f.modulus()));
    let c = b.build();
    let mut w = c.new_witness_filler();
    let mut limbs = gadgets::modulus().to_u64_digits();
    limbs.resize(4, 0);
    x.populate_limbs(&mut w, &limbs);
    assert!(c.populate_wire_witness(&mut w).is_err());
    let seed = [9u8; 32];
    let mut address = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    address[31] ^= 128;
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, address),
        &seed,
        Overrides::default()
    ));
    address[31] ^= 128;
    let good = statement(Profile::Ed25519Seed, None, address);
    let r = build(&good).unwrap();
    let values = witness(&r, &good, &seed, Overrides::default()).unwrap();
    for wire in [r.point_x[0], r.point_y[0]] {
        let mut tampered = values.clone();
        let index = r.circuit.witness_index(wire);
        tampered[index] = Word::from_u64(tampered[index].as_u64() ^ 1);
        assert!(r.circuit.constraint_system().verify(&tampered).is_err());
    }
    address[0] ^= 1;
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, address),
        &seed,
        Overrides::default()
    ));
}
#[test]
fn strict_metadata_and_artifact_decoding() {
    let s = statement(Profile::Ed25519Seed, None, [3; 32]);
    let a = Artifact {
        statement: s.clone(),
        proof: vec![1, 2],
    };
    let bytes = a.encode().unwrap();
    assert_eq!(Artifact::decode(&bytes).unwrap().statement, s);
    for i in [0, 17, 21, 25, 26] {
        let mut changed = bytes.clone();
        changed[i] ^= 128;
        assert!(Artifact::decode(&changed).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(Artifact::decode(&trailing).is_err());
    for path in [
        Path {
            account: 1 << 31,
            change: 0,
        },
        Path {
            account: 0,
            change: u32::MAX,
        },
    ] {
        assert!(
            statement(Profile::Slip10Seed, Some(path), [0; 32])
                .validate()
                .is_err()
        );
    }
    assert!(verify_slip10(&s, &a).is_err());
}
#[test]
#[ignore = "native IronSpartan proof and adversarial transcript checks; run serially"]
fn proof_public_context_and_trailing_negatives() {
    let seed = [9u8; 32];
    let s = statement(
        Profile::Ed25519Seed,
        None,
        SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
    );
    let artifact = prove(s.clone(), &seed).unwrap();
    verify_ed25519(&s, &artifact).unwrap();
    for kind in 0..5 {
        let mut a = artifact.clone();
        match kind {
            0 => a.statement.destination[0] ^= 1,
            1 => a.statement.blockhash[0] ^= 1,
            2 => a.statement.address[0] ^= 1,
            3 => {
                a.statement.profile = Profile::Slip10Seed;
                a.statement.path = Some(Path {
                    account: 0,
                    change: 0,
                });
            }
            _ => a.proof.push(0),
        }
        assert!(verify(&a.statement, &a).is_err());
    }
    let mut a = artifact;
    a.proof[0] ^= 1;
    assert!(verify_ed25519(&s, &a).is_err());
}

#[test]
fn wrong_ed25519_seed_and_replaced_public_target_fail() {
    let seed = [9u8; 32];
    let wrong_seed = [10u8; 32];
    let address = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let wrong_address = SigningKey::from_bytes(&wrong_seed)
        .verifying_key()
        .to_bytes();
    assert_ne!(address, wrong_address);
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, address),
        &wrong_seed,
        Overrides::default(),
    ));
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, wrong_address),
        &seed,
        Overrides::default(),
    ));
}

#[test]
#[ignore = "native IronSpartan SLIP-0010 roundtrip and path negatives; run serially"]
fn proof_slip10_roundtrip_and_changed_paths_fail() {
    let seed = [7u8; 64];
    let path = Path {
        account: 0,
        change: 0,
    };
    let child = derive_child(&seed, path);
    let address = SigningKey::from_bytes(&child).verifying_key().to_bytes();
    let s = statement(Profile::Slip10Seed, Some(path), address);
    let artifact = prove(s.clone(), &seed).unwrap();
    verify_slip10(&s, &artifact).unwrap();
    for changed_path in [
        Path {
            account: 1,
            change: 0,
        },
        Path {
            account: 0,
            change: 1,
        },
    ] {
        let mut changed = artifact.clone();
        changed.statement.path = Some(changed_path);
        // Both metadata copies agree; rejection must come from the native proof.
        assert!(verify_slip10(&changed.statement, &changed).is_err());
    }
}
