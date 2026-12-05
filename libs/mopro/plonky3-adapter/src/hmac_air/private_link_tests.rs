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
