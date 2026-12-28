//! Backend correspondence checks; none of these tests generates a proof.
use super::*;
use binius_alloc::GlobalAllocator;
use binius_field::{
    BinaryField1b as B1, ExtensionField, Field, Ghash128b, PackedField, Rijndael8b,
    arithmetic_traits::Square,
};
use binius_verifier::{
    config::{B128 as F, LOG_WORDS_PER_ELEM},
    protocols::intmul::common::{eval_power_table_mle, twist_limb_claim},
};

fn basis(i: usize) -> F {
    <F as ExtensionField<B1>>::basis(i)
}

#[test]
fn backend_identity_and_q211_are_explicit() {
    assert_eq!(<F as ExtensionField<B1>>::DEGREE, FIELD_BITS);
    assert_eq!(1 << LOG_WORDS_PER_ELEM, FIELD_BITS / 64);
    assert_eq!(ActiveChallenger::MAX_BYTES, (HASH_BITS / 8) * 256);
    let config = CandidateConfig::new(false, 211, 3).unwrap();
    assert_eq!(config.expected_query_count(), 255);
    assert!(config.id().contains(&format!("ghash{FIELD_BITS}")));
    assert!(config.id().contains(&format!("sha{HASH_BITS}")));
    for (rate, expected) in [(1, 509), (2, 312), (3, 255), (4, 232)] {
        assert_eq!(
            CandidateConfig::new(true, 211, rate)
                .unwrap()
                .expected_query_count(),
            expected
        );
    }
}

#[test]
fn gh128_word_basis_and_aes_embedding_are_preserved() {
    for i in 0..128 {
        assert_eq!(
            basis(i),
            F::from(<Ghash128b as ExtensionField<B1>>::basis(i))
        );
    }
    let a = Ghash128b::new(0x739abef9765201);
    let b = Ghash128b::new(0x80000000000000000000000000000005);
    assert_eq!(F::from(a) * F::from(b), F::from(a * b));
    for x in 0..=255 {
        let aes = Rijndael8b::new(x);
        assert_eq!(
            F::from(Ghash128b::from(aes)).square(),
            F::from(Ghash128b::from(aes.square()))
        );
    }
}

#[test]
fn witness_pack_matches_independent_bit_coefficients_with_partial_groups() {
    let words_per_elem = FIELD_BITS / Word::BITS;
    for count in [0usize, 1, 2, 3, 4, 5, 7, 9, 17] {
        let words: Vec<_> = (0..count)
            .map(|i| Word::from_u64((0x0123456789abcdefu64).rotate_left(i as u32)))
            .collect();
        let n_elems = count
            .div_ceil(words_per_elem)
            .max(ActivePacked::WIDTH)
            .next_power_of_two();
        let log_elems = n_elems.ilog2() as usize;
        let packed =
            binius_prover::pack_witness::<ActivePacked, _>(&GlobalAllocator, log_elems, &words)
                .unwrap();
        let actual: Vec<F> = packed.iter_scalars().collect();
        let expected: Vec<F> = (0..n_elems)
            .map(|row| {
                <F as ExtensionField<B1>>::from_bases((0..FIELD_BITS).map(|bit| {
                    let word = row * words_per_elem + bit / Word::BITS;
                    if words
                        .get(word)
                        .is_some_and(|w| (w.as_u64() >> (bit % Word::BITS)) & 1 == 1)
                    {
                        B1::ONE
                    } else {
                        B1::ZERO
                    }
                }))
            })
            .collect();
        assert_eq!(actual, expected, "word count {count}");
    }
}

#[test]
fn intmul_power_table_uses_the_embedded_ghash128_generator() {
    let old = F::from(Ghash128b::new(0x494ef99794d5244f9152df59d87a9186));
    for row in 0usize..16 {
        let point: Vec<F> = (0..4)
            .map(|bit| {
                if row & (1 << bit) != 0 {
                    F::ONE
                } else {
                    F::ZERO
                }
            })
            .collect();
        assert_eq!(
            eval_power_table_mle::<F, F>(&point),
            Field::pow(&old, [row as u64])
        );
    }
    #[cfg(feature = "proof-gf256")]
    assert_ne!(old, F::MULTIPLICATIVE_GENERATOR);
}

#[test]
fn inverse_frobenius_twists_both_coordinates_and_claim_over_full_field() {
    let x = basis(FIELD_BITS - 1) + basis(9) + F::ONE;
    let value = x * x + x;
    for twist in [0usize, 1, 7, 63, 127] {
        let (point, eval) = twist_limb_claim(twist, &[x], value);
        let mut restored_point = point[0];
        let mut restored_eval = eval;
        for _ in 0..twist {
            restored_point = restored_point.square();
            restored_eval = restored_eval.square();
        }
        assert_eq!(restored_point, x);
        assert_eq!(restored_eval, value);
    }
}

#[test]
fn q211_setup_has_255_queries_and_256_pad_symbols() -> Result<()> {
    let b = CircuitBuilder::new();
    let public = b.add_inout();
    let private = b.add_witness();
    b.assert_eq("private equality", public, private);
    let circuit = b.build();
    let verifier = CandidateConfig::new(false, 211, 3)?.setup(&circuit)?;
    assert_eq!(
        verifier.basefold_compiler().fri_params().n_test_queries(),
        255
    );
    let layouts = verifier.basefold_compiler().layouts();
    assert!(layouts.iter().any(|layout| layout.is_zk));
    assert!(
        layouts
            .iter()
            .filter(|layout| layout.is_zk)
            .all(|layout| layout.pad_len == 256)
    );
    assert_eq!(
        verifier.inner_iop_verifier().log_witness_elems() + LOG_WORDS_PER_ELEM,
        verifier.inner_iop_verifier().log_witness_words()
    );
    assert_eq!(
        verifier.inner_iop_verifier().log_witness_words(),
        LOG_WORDS_PER_ELEM
    );
    assert_eq!(
        verifier.inner_iop_verifier().wiring().log_segment_words(),
        LOG_WORDS_PER_ELEM
    );
    Ok(())
}

#[test]
#[ignore = "native backend multiplication conformance; select explicitly and run serially"]
fn multiplication_backend_roundtrip_and_public_rejection() -> Result<()> {
    let b = CircuitBuilder::new();
    let a = b.add_witness();
    let x = b.add_witness();
    let zero = b.add_constant_64(0);
    let two = b.add_constant_64(2);
    let top = b.add_constant_64(1u64 << 63);
    let public = std::array::from_fn::<_, 6, _>(|_| b.add_inout());
    let (i_hi, i_lo) = b.imul(a, x);
    let (c_lo, c_hi) = b.bmul(a, zero, x, zero);
    let (r_lo, r_hi) = b.bmul(zero, top, two, zero);
    for (name, actual, expected) in [
        ("integer lo", i_lo, public[0]),
        ("integer hi", i_hi, public[1]),
        ("carryless lo", c_lo, public[2]),
        ("carryless hi", c_hi, public[3]),
        ("GHASH reduction lo", r_lo, public[4]),
        ("GHASH reduction hi", r_hi, public[5]),
    ] {
        b.assert_eq(name, actual, expected);
    }
    let circuit = b.build();
    let cs = circuit.constraint_system();
    assert!(cs.n_imul_constraints() > 0);
    assert!(cs.n_bmul_constraints() > 0);
    let expected = [
        0x0000_0000_0000_0015,
        0x4000_0000_0000_0005,
        0x0000_0000_0000_0009,
        0x4000_0000_0000_0002,
        0x87,
        0,
    ];
    let mut filler = circuit.new_witness_filler();
    filler[a] = Word::from_u64(0x8000_0000_0000_0003);
    filler[x] = Word::from_u64(0x8000_0000_0000_0007);
    for (wire, value) in public.into_iter().zip(expected) {
        filler[wire] = Word::from_u64(value);
    }
    circuit
        .populate_wire_witness(&mut filler)
        .map_err(|e| anyhow::anyhow!("multiplication fixture population: {e:?}"))?;
    let witness = filler.into_value_vec();
    cs.verify(&witness)
        .map_err(|e| anyhow::anyhow!("multiplication fixture constraints: {e:?}"))?;
    assert_eq!(witness.inout(), expected.map(Word::from_u64));
    check_backend_fixture(
        &circuit,
        &witness,
        b"configurable-backend-imul-bmul-conformance-v1",
    )
}

#[test]
#[ignore = "native minimum-domain conformance; select explicitly and run serially"]
fn minimum_domain_backend_roundtrip_and_public_rejection() -> Result<()> {
    let b = CircuitBuilder::new();
    let private = b.add_witness();
    let public = b.add_inout();
    b.assert_eq("private double", b.shl(private, 1), public);
    let circuit = b.build();
    assert_eq!(circuit.constraint_system().n_private, 1);
    let mut filler = circuit.new_witness_filler();
    filler[private] = Word::from_u64(3);
    filler[public] = Word::from_u64(6);
    circuit
        .populate_wire_witness(&mut filler)
        .map_err(|e| anyhow::anyhow!("minimum domain fixture: {e:?}"))?;
    let witness = filler.into_value_vec();
    check_backend_fixture(
        &circuit,
        &witness,
        b"configurable-backend-minimum-domain-v1",
    )
}

fn check_backend_fixture(circuit: &Circuit, witness: &ValueVec, message: &[u8]) -> Result<()> {
    let verifier = CandidateConfig::new(false, 128, 3)?.setup(circuit)?;
    let prover = ZKProver::<ActivePacked, ActiveHashSuite>::setup(&verifier)?;
    let challenger = ActiveChallenger::default();
    let status = challenger.status();
    let mut transcript = ProverTranscript::new(challenger);
    checked_stream_result(
        prover.prove_sig(witness, message, rand::rng(), &mut transcript),
        &status,
    )?;
    let proof = transcript.finalize();
    status.check()?;
    let check = |public: &[Word], message: &[u8], proof: Vec<u8>| -> Result<()> {
        let challenger = ActiveChallenger::default();
        let status = challenger.status();
        let mut transcript = VerifierTranscript::new(challenger, proof);
        checked_stream_result(
            verifier.verify_sig(public, message, &mut transcript),
            &status,
        )?;
        transcript.finalize()?;
        status.check()?;
        Ok(())
    };
    check(witness.inout(), message, proof.clone())?;
    for index in 0..witness.inout().len() {
        let mut changed = witness.inout().to_vec();
        changed[index] = Word::from_u64(changed[index].as_u64() ^ 1);
        assert!(check(&changed, message, proof.clone()).is_err());
    }
    assert!(check(witness.inout(), b"different context", proof.clone()).is_err());
    let mut trailing = proof;
    trailing.push(0x55);
    assert!(check(witness.inout(), message, trailing).is_err());
    Ok(())
}

#[test]
fn prover_restore_cannot_reintroduce_implicit_query_defaults() {
    use binius_utils::{DeserializeBytes, SerializationError};
    assert!(matches!(
        ZKProver::<ActivePacked, ActiveHashSuite>::deserialize(&[][..]),
        Err(SerializationError::InvalidConstruction { .. })
    ));
}

#[test]
fn parallel_children_use_sequential_independent_parent_seed_draws() {
    use binius_utils::rayon::prelude::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    let mut parent = StdRng::seed_from_u64(0x5eed);
    let expected: Vec<_> = (0..5)
        .map(|_| {
            let mut seed = <StdRng as SeedableRng>::Seed::default();
            parent.fill_bytes(seed.as_mut());
            let mut child = StdRng::from_seed(seed);
            let mut output = [0u8; 32];
            child.fill_bytes(&mut output);
            output
        })
        .collect();
    let actual: Vec<_> = binius_utils::rand::par_rand::<StdRng, _, _>(
        5,
        StdRng::seed_from_u64(0x5eed),
        |mut child| {
            let mut output = [0u8; 32];
            child.fill_bytes(&mut output);
            output
        },
    )
    .collect();
    assert_eq!(actual, expected);
}
