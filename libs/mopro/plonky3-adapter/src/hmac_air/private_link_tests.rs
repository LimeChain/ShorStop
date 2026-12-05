//! Local arithmetic and boundary-tuple regressions; full proof rejection is
//! exercised by the chain integration tests.
use super::{
    keysched::{generate_keysched_witness, HmacKeyschedAir},
    pbkdf2_hmac::{bip39_salt_plus_int1, generate_pbkdf2_hmac_witness, Pbkdf2HmacAir},
};
use crate::{
    lookup_compat::{Kind, LookupAir},
    Val,
};
use p3_air::{BaseAir, DebugConstraintBuilder};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::{
    dense::{RowMajorMatrix, RowMajorMatrixView},
    stack::ViewPair,
    Matrix,
};

fn messages<A>(air: &A, trace: &RowMajorMatrix<Val>, bus: &str) -> Vec<(Vec<u32>, u32)>
where
    A: BaseAir<Val> + LookupAir<Val> + Clone,
{
    let prep: RowMajorMatrix<Val> = air.preprocessed_trace().unwrap();
    let mut copy = air.clone();
    let lookups = copy.get_lookups();
    let mut out = Vec::new();
    for row in 0..trace.height() {
        let next = (row + 1) % trace.height();
        let main_local = trace.row_slice(row).unwrap();
        let main_next = trace.row_slice(next).unwrap();
        let prep_local = prep.row_slice(row).unwrap();
        let prep_next = prep.row_slice(next).unwrap();
        let builder = DebugConstraintBuilder::new(
            row,
            ViewPair::new(
                RowMajorMatrixView::new_row(&main_local),
                RowMajorMatrixView::new_row(&main_next),
            ),
            ViewPair::new(
                RowMajorMatrixView::new_row(&prep_local),
                RowMajorMatrixView::new_row(&prep_next),
            ),
            &[],
            Val::from_bool(row == 0),
            Val::from_bool(row + 1 == trace.height()),
            Val::from_bool(row + 1 < trace.height()),
            &[],
        );
        for lookup in &lookups {
            if !matches!(&lookup.kind, Kind::Global(name) if name == bus) {
                continue;
            }
            for (tuple, mult) in lookup
                .element_exprs
                .iter()
                .zip(&lookup.multiplicities_exprs)
            {
                let count = mult.resolve(&builder).as_canonical_u32();
                if count != 0 {
                    out.push((
                        tuple
                            .iter()
                            .map(|x| x.resolve(&builder).as_canonical_u32())
                            .collect(),
                        count,
                    ));
                }
            }
        }
    }
    out
}

#[test]
fn private_key_states_are_unit_role_tagged_and_consumer_substitution_changes_bus() {
    let keys = generate_keysched_witness::<Val>(b"abandon abandon");
    let mut ipad = [0u64; 8];
    let mut opad = [0u64; 8];
    for word in 0..8 {
        for limb in 0..4 {
            ipad[word] |=
                (keys.ipad_state_packed[word * 4 + limb].as_canonical_u32() as u64) << (limb * 16);
            opad[word] |=
                (keys.opad_state_packed[word * 4 + limb].as_canonical_u32() as u64) << (limb * 16);
        }
    }
    let producer = messages(
        &HmacKeyschedAir::new_private(),
        &keys.trace,
        crate::private_links::HMAC_KEY_STATES_BUS_NAME,
    );
    assert_eq!(producer.len(), 2);
    assert_eq!(producer[0].0[0], 0);
    assert_eq!(producer[1].0[0], 1);
    let mut role_swap = producer.clone();
    role_swap[0].0[0] = 1;
    role_swap[1].0[0] = 0;
    assert_ne!(producer, role_swap);
    assert!(producer
        .iter()
        .all(|(_, count)| *count == Val::NEG_ONE.as_canonical_u32()));
    for c in [1, 2, 3, 127, 128, 129] {
        let witness = generate_pbkdf2_hmac_witness::<Val>(c, ipad, opad, &bip39_salt_plus_int1());
        let air = Pbkdf2HmacAir::new_private(c);
        p3_air::check_constraints(&air, &witness.trace, &[]);
        let receiver = messages(
            &air,
            &witness.trace,
            crate::private_links::HMAC_KEY_STATES_BUS_NAME,
        );
        assert_eq!(receiver.len(), 2);
        assert_eq!(
            producer.iter().map(|x| &x.0).collect::<Vec<_>>(),
            receiver.iter().map(|x| &x.0).collect::<Vec<_>>()
        );
    }
    // Recompute every dependent HMAC witness under a substituted ipad state.
    ipad[0] ^= 1;
    let changed = generate_pbkdf2_hmac_witness::<Val>(2, ipad, opad, &bip39_salt_plus_int1());
    let air = Pbkdf2HmacAir::new_private(2);
    p3_air::check_constraints(&air, &changed.trace, &[]);
    assert_ne!(
        producer[0].0,
        messages(
            &air,
            &changed.trace,
            crate::private_links::HMAC_KEY_STATES_BUS_NAME
        )[0]
        .0
    );
}

#[test]
fn final_real_fold_row_sends_one_seed_and_padding_sends_none() {
    use crate::pbkdf2_air::{
        air::Pbkdf2Air,
        columns::{Pbkdf2AirCols, NUM_PBKDF2_AIR_COLS},
        generation::generate_pbkdf2_air_witness,
    };
    use core::borrow::BorrowMut;
    for c in [1, 2, 3, 127, 128, 129, 2048] {
        let mut witness = generate_pbkdf2_air_witness::<Val>(&vec![[0x5au8; 64]; c]);
        let air = Pbkdf2Air::new_private(c);
        p3_air::check_constraints(&air, &witness.trace, &[]);
        assert_eq!(
            witness.trace.height(),
            <Pbkdf2Air as BaseAir<Val>>::preprocessed_trace(&air)
                .unwrap()
                .height()
        );
        let seed = messages(
            &air,
            &witness.trace,
            crate::private_links::PBKDF2_SEED_BUS_NAME,
        );
        assert_eq!(seed.len(), 1);
        assert_eq!(
            seed[0].0,
            witness
                .seed_packed
                .iter()
                .map(|x| x.as_canonical_u32())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            messages(
                &air,
                &witness.trace,
                super::pbkdf2_hmac::PBKDF2_OUTPUTS_BUS_NAME
            )
            .len(),
            c
        );
        let mut changed_real = generate_pbkdf2_air_witness::<Val>(&vec![[0x5bu8; 64]; c]);
        if c % 2 == 0 {
            let mut inputs = vec![[0x5au8; 64]; c];
            inputs[c - 1][0] ^= 1;
            changed_real = generate_pbkdf2_air_witness::<Val>(&inputs);
        }
        p3_air::check_constraints(&air, &changed_real.trace, &[]);
        assert_ne!(
            seed,
            messages(
                &air,
                &changed_real.trace,
                crate::private_links::PBKDF2_SEED_BUS_NAME
            )
        );
        if c < witness.trace.height() {
            let cols: &mut Pbkdf2AirCols<Val> = witness.trace.values
                [c * NUM_PBKDF2_AIR_COLS..(c + 1) * NUM_PBKDF2_AIR_COLS]
                .borrow_mut();
            cols.u_xor_acc_bits[0][0] = Val::ONE;
            p3_air::check_constraints(&air, &witness.trace, &[]);
            assert_eq!(
                seed,
                messages(
                    &air,
                    &witness.trace,
                    crate::private_links::PBKDF2_SEED_BUS_NAME
                )
            );
        }
    }
}

#[test]
fn expansion_hashes_child_seed_and_sends_thirty_two_indexed_bytes() {
    use crate::slip10_air::{air::Slip10Air, generation::generate_slip10_air_witness_private};
    use sha2::{Digest, Sha512};
    let seed = [0x39u8; 32];
    let mut digest: [u8; 64] = Sha512::digest(seed).into();
    digest[0] &= 248;
    digest[31] = (digest[31] & 127) | 64;
    let witness = generate_slip10_air_witness_private::<Val>(&seed);
    let air = Slip10Air::new_private();
    p3_air::check_constraints(&air, &witness.trace, &[]);
    let scalar = messages(
        &air,
        &witness.trace,
        crate::private_links::ED25519_SCALAR_BYTES_BUS_NAME,
    );
    assert_eq!(scalar.len(), 32);
    for (index, (tuple, _)) in scalar.iter().enumerate() {
        assert_eq!(*tuple, vec![index as u32, digest[index] as u32]);
    }
    assert_eq!(
        messages(
            &air,
            &witness.trace,
            crate::sha512_air::constants::SHA512_COMPRESSIONS_BUS_NAME
        )
        .len(),
        1
    );
    let child = messages(
        &air,
        &witness.trace,
        super::slip10_hmac::SLIP10_PRIV_OUTPUTS_BUS_NAME,
    );
    assert_eq!(child.len(), 1);
    let changed_child = generate_slip10_air_witness_private::<Val>(&[0x38u8; 32]);
    p3_air::check_constraints(&air, &changed_child.trace, &[]);
    assert_ne!(
        child,
        messages(
            &air,
            &changed_child.trace,
            super::slip10_hmac::SLIP10_PRIV_OUTPUTS_BUS_NAME
        )
    );
    // Alter a boolean digest bit while keeping child input and row arithmetic
    // valid: only the SHA compression lookup can reject this substitution.
    use crate::slip10_air::columns::{Slip10AirCols, NUM_SLIP10_AIR_COLS};
    use core::borrow::BorrowMut;
    let mut changed_digest = generate_slip10_air_witness_private::<Val>(&seed);
    let cols: &mut Slip10AirCols<Val> =
        changed_digest.trace.values[..NUM_SLIP10_AIR_COLS].borrow_mut();
    cols.expanded_digest_bits[crate::private_links::digest_bit_index(1, 0)] =
        Val::ONE - cols.expanded_digest_bits[crate::private_links::digest_bit_index(1, 0)];
    p3_air::check_constraints(&air, &changed_digest.trace, &[]);
    assert_ne!(
        messages(
            &air,
            &witness.trace,
            crate::sha512_air::constants::SHA512_COMPRESSIONS_BUS_NAME
        ),
        messages(
            &air,
            &changed_digest.trace,
            crate::sha512_air::constants::SHA512_COMPRESSIONS_BUS_NAME
        )
    );
    assert_ne!(
        scalar,
        messages(
            &air,
            &changed_digest.trace,
            crate::private_links::ED25519_SCALAR_BYTES_BUS_NAME
        )
    );
}

#[test]
fn slip_master_receives_seed_from_message_bits_only_on_row_one() {
    use super::slip10_hmac::{
        Slip10HmacAir, Slip10HmacCols, NUM_SLIP10_HMAC_COLS, SLIP10_TRACE_HEIGHT,
    };
    use core::borrow::BorrowMut;
    let air = Slip10HmacAir::new_private();
    let mut trace = RowMajorMatrix::new(
        vec![Val::ZERO; SLIP10_TRACE_HEIGHT * NUM_SLIP10_HMAC_COLS],
        NUM_SLIP10_HMAC_COLS,
    );
    let receiver = messages(&air, &trace, crate::private_links::PBKDF2_SEED_BUS_NAME);
    assert_eq!(receiver.len(), 1);
    assert_eq!(receiver[0].0, vec![0u32; 32]);
    // The first SHA-word low limb is big-endian message bytes 6 and 7.
    let master: &mut Slip10HmacCols<Val> =
        trace.values[NUM_SLIP10_HMAC_COLS..2 * NUM_SLIP10_HMAC_COLS].borrow_mut();
    master.block_bits[7 * 8] = Val::ONE;
    let changed = messages(&air, &trace, crate::private_links::PBKDF2_SEED_BUS_NAME);
    assert_eq!(changed[0].0[0], 1);
    assert_ne!(receiver, changed);
    // A padding block cannot replace or add another seed receive.
    let padding: &mut Slip10HmacCols<Val> =
        trace.values[20 * NUM_SLIP10_HMAC_COLS..21 * NUM_SLIP10_HMAC_COLS].borrow_mut();
    padding.block_bits[7 * 8 + 1] = Val::ONE;
    assert_eq!(
        changed,
        messages(&air, &trace, crate::private_links::PBKDF2_SEED_BUS_NAME)
    );
}

// Packed-carrier experiment regressions; the original tests above are unchanged.
fn packed_reference_words(bytes: &[u8]) -> Vec<u32> {
    assert_eq!(bytes.len() % 8, 0);
    bytes
        .chunks_exact(8)
        .flat_map(|chunk| {
            let word = u64::from_be_bytes(chunk.try_into().unwrap());
            (0..4).map(move |limb| ((word >> (limb * 16)) & 0xffff) as u32)
        })
        .collect()
}

fn packed_reference_block(message: &[u8]) -> [u8; 128] {
    assert!(matches!(message.len(), 12 | 64));
    let mut block = [0u8; 128];
    block[..message.len()].copy_from_slice(message);
    block[message.len()] = 0x80;
    block[112..].copy_from_slice(&(((128 + message.len()) as u128) * 8).to_be_bytes());
    block
}

fn packed_reference_tuple(state: [u64; 8], block: &[u8; 128], output: &[u8; 64]) -> Vec<u32> {
    let mut tuple = state
        .into_iter()
        .flat_map(|word| (0..4).map(move |limb| ((word >> (limb * 16)) & 0xffff) as u32))
        .collect::<Vec<_>>();
    tuple.extend(packed_reference_words(block));
    tuple.extend(packed_reference_words(output));
    assert_eq!(tuple.len(), 128);
    tuple
}

#[test]
fn packed_pbkdf2_complete_tuples_outputs_counts_and_padding_match_reference() {
    use crate::hmac_air::pbkdf2_hmac::{
        Pbkdf2HmacCols, NUM_PBKDF2_HMAC_COLS, PBKDF2_OUTPUTS_BUS_NAME,
    };
    use crate::pbkdf2_air::{air::Pbkdf2Air, generation::generate_pbkdf2_air_witness};
    use crate::sha512_air::{
        columns::NUM_SHA512_COLS,
        constants::SHA512_COMPRESSIONS_BUS_NAME,
        generation::{fill_row_u64, h_out_bytes_be},
    };
    use core::borrow::Borrow;

    assert_eq!(NUM_PBKDF2_HMAC_COLS, 128);
    let keys = generate_keysched_witness::<Val>(b"packed carriers reference");
    let mut ipad = [0u64; 8];
    let mut opad = [0u64; 8];
    for word in 0..8 {
        for limb in 0..4 {
            ipad[word] |=
                (keys.ipad_state_packed[word * 4 + limb].as_canonical_u32() as u64) << (16 * limb);
            opad[word] |=
                (keys.opad_state_packed[word * 4 + limb].as_canonical_u32() as u64) << (16 * limb);
        }
    }
    let salt = bip39_salt_plus_int1();
    for c in [1, 3, 129] {
        let mut witness =
            generate_pbkdf2_hmac_witness::<Val>(c, ipad, opad, &bip39_salt_plus_int1());
        let air = Pbkdf2HmacAir::new_private(c);
        p3_air::check_constraints(&air, &witness.trace, &[]);
        assert_eq!(witness.trace.width(), 128);
        assert_eq!(witness.trace.height(), (2 * c).next_power_of_two().max(256));
        {
            let first = witness.trace.row_slice(0).unwrap();
            let first: &Pbkdf2HmacCols<Val> = (*first).borrow();
            assert_eq!(first.msg_packed[0].as_canonical_u32(), 0x6963); // final two bytes of "mnemonic"
            assert_eq!(first.msg_packed[6].as_canonical_u32(), 1); // big-endian INT(1)
            assert_eq!(first.msg_packed[4], Val::ZERO); // unused tail of the second word
            assert_eq!(first.msg_packed[31], Val::ZERO);
        }

        let mut expected = Vec::new();
        let mut expected_outputs = Vec::new();
        let mut previous = [0u8; 64];
        let mut scratch = vec![0u64; NUM_SHA512_COLS];
        for iteration in 0..c {
            let message: &[u8] = if iteration == 0 { &salt } else { &previous };
            let inner_block = packed_reference_block(message);
            let inner_words = core::array::from_fn(|word| {
                u64::from_be_bytes(inner_block[word * 8..word * 8 + 8].try_into().unwrap())
            });
            fill_row_u64(ipad, inner_words, &mut scratch);
            let inner_output = h_out_bytes_be(&scratch);
            expected.push((packed_reference_tuple(ipad, &inner_block, &inner_output), 1));
            let outer_block = packed_reference_block(&inner_output);
            let outer_words = core::array::from_fn(|word| {
                u64::from_be_bytes(outer_block[word * 8..word * 8 + 8].try_into().unwrap())
            });
            fill_row_u64(opad, outer_words, &mut scratch);
            previous = h_out_bytes_be(&scratch);
            expected.push((packed_reference_tuple(opad, &outer_block, &previous), 1));
            assert_eq!(witness.u_digests[iteration], previous);
            let mut output_tuple = vec![iteration as u32];
            output_tuple.extend(packed_reference_words(&previous));
            expected_outputs.push((output_tuple, Val::NEG_ONE.as_canonical_u32()));
        }
        let compression_messages = messages(&air, &witness.trace, SHA512_COMPRESSIONS_BUS_NAME);
        assert_eq!(compression_messages.len(), 2 * c);
        assert_eq!(compression_messages, expected);
        // First-inner: counter, delimiter, zero tail and the full 140-byte HMAC length.
        assert_eq!(&expected[0].0[36..40], &[0, 0x8000, 1, 0]);
        assert!(expected[0].0[40..92].iter().all(|&limb| limb == 0));
        assert!(expected[0].0[93..96].iter().all(|&limb| limb == 0));
        assert_eq!(expected[0].0[92], 1120);
        // The last assertion's length limb is the only nonzero value in [40, 96).
        assert_eq!(&expected[1].0[64..68], &[0, 0, 0, 0x8000]);
        assert_eq!(expected[1].0[92], 1536);
        let output_messages = messages(&air, &witness.trace, PBKDF2_OUTPUTS_BUS_NAME);
        assert_eq!(output_messages.len(), c);
        assert!(output_messages.iter().all(|(tuple, _)| tuple.len() == 33));
        assert_eq!(output_messages, expected_outputs);
        let fold = generate_pbkdf2_air_witness::<Val>(&witness.u_digests);
        let fold_receives = messages(
            &Pbkdf2Air::new_private(c),
            &fold.trace,
            PBKDF2_OUTPUTS_BUS_NAME,
        );
        assert_eq!(
            fold_receives
                .iter()
                .map(|(tuple, _)| tuple)
                .collect::<Vec<_>>(),
            output_messages
                .iter()
                .map(|(tuple, _)| tuple)
                .collect::<Vec<_>>()
        );
        assert!(fold_receives.iter().all(|(_, count)| *count == 1));

        // Arbitrary padding carriers cannot create additional compression or output messages.
        for value in &mut witness.trace.values[2 * c * NUM_PBKDF2_HMAC_COLS..] {
            *value = Val::from_u32(70_000);
        }
        p3_air::check_constraints(&air, &witness.trace, &[]);
        assert_eq!(
            messages(&air, &witness.trace, SHA512_COMPRESSIONS_BUS_NAME),
            compression_messages
        );
        assert_eq!(
            messages(&air, &witness.trace, PBKDF2_OUTPUTS_BUS_NAME),
            output_messages
        );
    }
}

#[test]
fn packed_pbkdf2_first_message_and_real_transitions_reject_mutations() {
    use crate::hmac_air::pbkdf2_hmac::{Pbkdf2HmacCols, NUM_PBKDF2_HMAC_COLS};
    use core::borrow::BorrowMut;
    for (row, limb, output) in [
        (0, 0, false),
        (0, 4, false),
        (0, 6, false),
        (0, 31, false),
        (1, 0, false),
        (0, 31, true),
    ] {
        let mut witness = generate_pbkdf2_hmac_witness::<Val>(
            3,
            [0x1234; 8],
            [0x5678; 8],
            &bip39_salt_plus_int1(),
        );
        let cols: &mut Pbkdf2HmacCols<Val> = witness.trace.values
            [row * NUM_PBKDF2_HMAC_COLS..(row + 1) * NUM_PBKDF2_HMAC_COLS]
            .borrow_mut();
        if output {
            cols.h_out_packed[limb] += Val::ONE;
        } else {
            cols.msg_packed[limb] += Val::ONE;
        }
        let result = std::panic::catch_unwind(|| {
            p3_air::check_constraints(&Pbkdf2HmacAir::new_private(3), &witness.trace, &[])
        });
        assert!(result.is_err(), "row {row}, limb {limb}, output {output}");
    }
}

#[test]
fn packed_pbkdf2_constraint_and_lookup_degrees_fit_existing_cap() {
    use crate::hmac_air::pbkdf2_hmac::{NUM_PBKDF2_HMAC_COLS, NUM_PBKDF2_HMAC_PREPROCESSED_COLS};
    use p3_air::symbolic::{get_max_constraint_degree, AirLayout};
    for air in [Pbkdf2HmacAir::new(3), Pbkdf2HmacAir::new_private(3)] {
        let layout = AirLayout {
            main_width: NUM_PBKDF2_HMAC_COLS,
            preprocessed_width: NUM_PBKDF2_HMAC_PREPROCESSED_COLS,
            num_public_values: <Pbkdf2HmacAir as BaseAir<Val>>::num_public_values(&air),
            ..Default::default()
        };
        let degree = get_max_constraint_degree::<Val, _>(&air, layout, air.trace_height());
        assert!(degree <= 3);
        assert_eq!(
            <Pbkdf2HmacAir as BaseAir<Val>>::max_constraint_degree(&air),
            Some(3)
        );
        let mut declaration = air.clone();
        for lookup in <Pbkdf2HmacAir as LookupAir<Val>>::get_lookups(&mut declaration) {
            assert!(lookup
                .element_exprs
                .iter()
                .flatten()
                .all(|expression| expression.degree_multiple() <= 1));
            assert!(lookup
                .multiplicities_exprs
                .iter()
                .all(|expression| expression.degree_multiple() <= 1));
        }
    }
}

#[test]
fn packed_pbkdf2_final_output_mutation_changes_complete_sha_and_fold_tuples() {
    use crate::hmac_air::pbkdf2_hmac::{
        Pbkdf2HmacCols, NUM_PBKDF2_HMAC_COLS, PBKDF2_OUTPUTS_BUS_NAME,
    };
    use crate::sha512_air::constants::SHA512_COMPRESSIONS_BUS_NAME;
    use core::borrow::BorrowMut;
    let mut witness =
        generate_pbkdf2_hmac_witness::<Val>(1, [0x1234; 8], [0x5678; 8], &bip39_salt_plus_int1());
    let air = Pbkdf2HmacAir::new_private(1);
    let honest_sha = messages(&air, &witness.trace, SHA512_COMPRESSIONS_BUS_NAME);
    let honest_u = messages(&air, &witness.trace, PBKDF2_OUTPUTS_BUS_NAME);
    for limb in 0..32 {
        let cols: &mut Pbkdf2HmacCols<Val> =
            witness.trace.values[NUM_PBKDF2_HMAC_COLS..2 * NUM_PBKDF2_HMAC_COLS].borrow_mut();
        let original = cols.h_out_packed[limb];
        cols.h_out_packed[limb] = Val::from_u32(70_000);
        // Local chaining ends at the final real row; full bus equality must reject this output.
        p3_air::check_constraints(&air, &witness.trace, &[]);
        let changed_sha = messages(&air, &witness.trace, SHA512_COMPRESSIONS_BUS_NAME);
        let changed_u = messages(&air, &witness.trace, PBKDF2_OUTPUTS_BUS_NAME);
        assert_eq!(changed_sha[1].0[96 + limb], 70_000);
        assert_eq!(changed_u[0].0[1 + limb], 70_000);
        assert_ne!(changed_sha, honest_sha);
        assert_ne!(changed_u, honest_u);
        let cols: &mut Pbkdf2HmacCols<Val> =
            witness.trace.values[NUM_PBKDF2_HMAC_COLS..2 * NUM_PBKDF2_HMAC_COLS].borrow_mut();
        cols.h_out_packed[limb] = original;
    }
}
