//! Fixed 32-byte seed SHA-512 compression over 81 real rows, padded to 256.
//! Rows 0..79 execute rounds; row 80 feeds forward and sends the canonical
//! compression tuple to the existing private expansion AIR.
use crate::lookup_compat::{Direction, Kind, Lookup, LookupAir};
use crate::sha512_air::{
    air::{
        assert_add_inline, big_sigma_bit_at, pack_limb_from_bit_exprs, pack_word,
        small_sigma_bit_at,
    },
    constants::*,
};
use core::borrow::{Borrow, BorrowMut};
use p3_air::symbolic::{AirLayout, SymbolicAirBuilder};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;

pub const REAL_ROWS: usize = 81;
pub const PRE_WIDTH: usize = 8;
#[repr(C)]
pub struct Cols<T> {
    pub state: [[T; 64]; 8],
    pub schedule: [[T; 64]; 16],
    pub seed: [[T; 64]; 4],
    pub digest: [[T; 64]; 8],
    pub tmp1: [T; 64],
    pub t1: [T; 64],
    pub sched_tmp: [T; 64],
    pub round_carries: [[T; 4]; 4],
    pub schedule_carries: [[T; 4]; 2],
    pub final_carries: [[T; 4]; 8],
}
pub const WIDTH: usize = core::mem::size_of::<Cols<u8>>();
pub const NEXT_WIDTH: usize = (8 + 16 + 4) * 64;
impl<T> Borrow<Cols<T>> for [T] {
    fn borrow(&self) -> &Cols<T> {
        assert_eq!(self.len(), WIDTH);
        let (a, b, c) = unsafe { self.align_to::<Cols<T>>() };
        assert!(a.is_empty() && c.is_empty());
        &b[0]
    }
}
impl<T> BorrowMut<Cols<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut Cols<T> {
        assert_eq!(self.len(), WIDTH);
        let (a, b, c) = unsafe { self.align_to_mut::<Cols<T>>() };
        assert!(a.is_empty() && c.is_empty());
        &mut b[0]
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct CompactSeedShaAir;
impl<F: PrimeCharacteristicRing + Clone + Send + Sync> BaseAir<F> for CompactSeedShaAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..NEXT_WIDTH).collect()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
    fn preprocessed_width(&self) -> usize {
        PRE_WIDTH
    }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let mut v = vec![F::ZERO; crate::chain_layout::trace_height(REAL_ROWS) * PRE_WIDTH];
        for (r, row) in v.chunks_exact_mut(PRE_WIDTH).enumerate() {
            row[0] = F::from_bool(r == 0);
            row[1] = F::from_bool(r < 80);
            row[2] = F::from_bool(r < 64);
            row[3] = F::from_bool(r == 80);
            if r < 80 {
                for k in 0..4 {
                    row[4 + k] = F::from_u32(((SHA512_K[r] >> (16 * k)) & 65535) as u32);
                }
            }
        }
        Some(RowMajorMatrix::new(v, PRE_WIDTH))
    }
}
fn add<AB: AirBuilder>(
    b: &mut AB,
    x: &[AB::Expr; 4],
    y: &[AB::Expr; 4],
    z: &[AB::Expr; 4],
    out: &[AB::Var; 64],
    c: &[AB::Var; 4],
    three: bool,
) {
    for &v in c {
        if three {
            let e: AB::Expr = v.into();
            b.assert_zero(e.clone() * (e.clone() - AB::Expr::ONE) * (e - AB::Expr::TWO));
        } else {
            b.assert_bool(v);
        }
    }
    assert_add_inline(
        b,
        x,
        y,
        z,
        &pack_word::<AB>(out),
        c[..3].try_into().unwrap(),
        c[3],
        three,
    );
}
impl<AB: AirBuilder> Air<AB> for CompactSeedShaAir
where
    AB::F: Clone + Send + Sync,
{
    fn eval(&self, b: &mut AB) {
        let m = b.main();
        let l: &Cols<AB::Var> = (*m.current_slice()).borrow();
        let n: &Cols<AB::Var> = (*m.next_slice()).borrow();
        let pp = b.preprocessed();
        let p = pp.current_slice().to_vec();
        for &bit in l
            .state
            .iter()
            .flatten()
            .chain(l.schedule.iter().flatten())
            .chain(l.seed.iter().flatten())
            .chain(l.digest.iter().flatten())
            .chain(l.tmp1.iter())
            .chain(l.t1.iter())
            .chain(l.sched_tmp.iter())
        {
            b.assert_bool(bit);
        }
        for w in 0..8 {
            for bit in 0..64 {
                b.when(p[0]).assert_eq(
                    l.state[w][bit],
                    AB::Expr::from_u32(((SHA512_IV[w] >> bit) & 1) as u32),
                );
            }
        }
        let (_, pad) = crate::slip10_air::generation::expansion_compression_input(&[0; 32]);
        for w in 0..16 {
            for bit in 0..64 {
                let want = if w < 4 {
                    l.seed[w][bit].into()
                } else {
                    AB::Expr::from_u32(((pad[w] >> bit) & 1) as u32)
                };
                b.when(p[0]).assert_eq(l.schedule[w][bit], want);
            }
        }
        for w in 0..4 {
            for bit in 0..64 {
                b.when(p[1]).assert_eq(n.seed[w][bit], l.seed[w][bit]);
            }
        }
        let zero = core::array::from_fn(|_| AB::Expr::ZERO);
        let s1 = core::array::from_fn(|k| {
            pack_limb_from_bit_exprs::<AB>(k, &|i| {
                big_sigma_bit_at::<AB>(&l.state[4], i, BIG_SIGMA1_ROTATIONS)
            })
        });
        let ch = core::array::from_fn(|k| {
            pack_limb_from_bit_exprs::<AB>(k, &|i| {
                let e: AB::Expr = l.state[4][i].into();
                let f: AB::Expr = l.state[5][i].into();
                let g: AB::Expr = l.state[6][i].into();
                e.clone() * f + (AB::Expr::ONE - e) * g
            })
        });
        add(
            &mut b.when(p[1]),
            &pack_word::<AB>(&l.state[7]),
            &s1,
            &ch,
            &l.tmp1,
            &l.round_carries[0],
            true,
        );
        let k = core::array::from_fn(|i| p[4 + i].into());
        add(
            &mut b.when(p[1]),
            &pack_word::<AB>(&l.tmp1),
            &k,
            &pack_word::<AB>(&l.schedule[0]),
            &l.t1,
            &l.round_carries[1],
            true,
        );
        let s0 = core::array::from_fn(|k| {
            pack_limb_from_bit_exprs::<AB>(k, &|i| {
                big_sigma_bit_at::<AB>(&l.state[0], i, BIG_SIGMA0_ROTATIONS)
            })
        });
        let maj = core::array::from_fn(|k| {
            pack_limb_from_bit_exprs::<AB>(k, &|i| {
                let a: AB::Expr = l.state[0][i].into();
                let c: AB::Expr = l.state[2][i].into();
                let bb: AB::Expr = l.state[1][i].into();
                a.clone() * bb.clone() + a.clone() * c.clone() + bb.clone() * c.clone()
                    - AB::Expr::TWO * a * bb * c
            })
        });
        add(
            &mut b.when(p[1]),
            &pack_word::<AB>(&l.t1),
            &s0,
            &maj,
            &n.state[0],
            &l.round_carries[2],
            true,
        );
        add(
            &mut b.when(p[1]),
            &pack_word::<AB>(&l.state[3]),
            &pack_word::<AB>(&l.t1),
            &zero,
            &n.state[4],
            &l.round_carries[3],
            false,
        );
        for w in [1, 2, 3, 5, 6, 7] {
            for bit in 0..64 {
                b.when(p[1]).assert_eq(n.state[w][bit], l.state[w - 1][bit]);
            }
        }
        // All rounds shift the window; only the first 64 append a new schedule word.
        for w in 0..15 {
            for bit in 0..64 {
                b.when(p[1])
                    .assert_eq(n.schedule[w][bit], l.schedule[w + 1][bit]);
            }
        }
        let ss1 = core::array::from_fn(|k| {
            pack_limb_from_bit_exprs::<AB>(k, &|i| {
                small_sigma_bit_at::<AB>(
                    &l.schedule[14],
                    i,
                    SMALL_SIGMA1_ROTATIONS,
                    SMALL_SIGMA1_SHIFT,
                )
            })
        });
        let ss0 = core::array::from_fn(|k| {
            pack_limb_from_bit_exprs::<AB>(k, &|i| {
                small_sigma_bit_at::<AB>(
                    &l.schedule[1],
                    i,
                    SMALL_SIGMA0_ROTATIONS,
                    SMALL_SIGMA0_SHIFT,
                )
            })
        });
        add(
            &mut b.when(p[2]),
            &ss1,
            &pack_word::<AB>(&l.schedule[9]),
            &zero,
            &l.sched_tmp,
            &l.schedule_carries[0],
            false,
        );
        add(
            &mut b.when(p[2]),
            &pack_word::<AB>(&l.sched_tmp),
            &ss0,
            &pack_word::<AB>(&l.schedule[0]),
            &n.schedule[15],
            &l.schedule_carries[1],
            true,
        );
        for w in 0..8 {
            let iv = core::array::from_fn(|k| {
                AB::Expr::from_u32(((SHA512_IV[w] >> (k * 16)) & 65535) as u32)
            });
            add(
                &mut b.when(p[3]),
                &pack_word::<AB>(&l.state[w]),
                &iv,
                &zero,
                &l.digest[w],
                &l.final_carries[w],
                false,
            );
        }
    }
}
impl<F: Field> LookupAir<F> for CompactSeedShaAir {
    fn add_lookup_columns(&mut self) -> Vec<usize> {
        vec![0]
    }
    fn get_lookups(&mut self) -> Vec<Lookup<F>> {
        let b = SymbolicAirBuilder::<F>::new(AirLayout {
            main_width: WIDTH,
            preprocessed_width: PRE_WIDTH,
            ..Default::default()
        });
        let m = b.main();
        let l: &Cols<_> = (*m.current_slice()).borrow();
        let p = b.preprocessed();
        let iv = SHA512_IV
            .iter()
            .flat_map(|w| (0..4).map(move |k| F::from_u32(((w >> (16 * k)) & 65535) as u32).into()))
            .collect::<Vec<_>>();
        let (_, pad) = crate::slip10_air::generation::expansion_compression_input(&[0; 32]);
        let bits = (0..16)
            .flat_map(|w| {
                (0..64).map(move |i| {
                    if w < 4 {
                        l.seed[w][i].into()
                    } else {
                        F::from_u32(((pad[w] >> i) & 1) as u32).into()
                    }
                })
            })
            .collect::<Vec<_>>();
        let digest = l
            .digest
            .iter()
            .flatten()
            .map(|&v| v.into())
            .collect::<Vec<_>>();
        let tuple = crate::hmac_air::helpers::compression_tuple::<F>(&iv, &bits, &digest);
        vec![self.register_lookup(
            Kind::Global(SHA512_COMPRESSIONS_BUS_NAME.into()),
            &[(tuple, p.current_slice()[3].into(), Direction::Send)],
        )]
    }
}
fn bits(x: u64) -> [u64; 64] {
    core::array::from_fn(|i| (x >> i) & 1)
}
fn addition(x: u64, y: u64, z: u64) -> (u64, [u64; 4]) {
    let mut carry = 0;
    let c = core::array::from_fn(|k| {
        let sum = ((x >> (16 * k)) & 65535)
            + ((y >> (16 * k)) & 65535)
            + ((z >> (16 * k)) & 65535)
            + carry;
        carry = sum >> 16;
        carry
    });
    (x.wrapping_add(y).wrapping_add(z), c)
}
pub fn generate_trace<F: PrimeField64>(seed: &[u8; 32]) -> RowMajorMatrix<F> {
    generate_trace_inner(seed, None)
}
#[cfg(test)]
pub(crate) fn generate_faulty_trace<F: PrimeField64>(
    seed: &[u8; 32],
    fault: u8,
) -> RowMajorMatrix<F> {
    generate_trace_inner(seed, Some(fault))
}
fn generate_trace_inner<F: PrimeField64>(seed: &[u8; 32], fault: Option<u8>) -> RowMajorMatrix<F> {
    let (_, block) = crate::slip10_air::generation::expansion_compression_input(seed);
    let mut w = [0u64; 96];
    w[..16].copy_from_slice(&block);
    for t in 16..80 {
        let a = w[t - 15];
        let c = w[t - 2];
        w[t] = (a.rotate_right(1) ^ a.rotate_right(8) ^ (a >> 7))
            .wrapping_add(c.rotate_right(19) ^ c.rotate_right(61) ^ (c >> 6))
            .wrapping_add(w[t - 7])
            .wrapping_add(w[t - 16]);
        if fault == Some(0) && t == 20 {
            w[t] ^= 1;
        }
    }
    let mut state = SHA512_IV;
    let mut v = vec![0u64; crate::chain_layout::trace_height(REAL_ROWS) * WIDTH];
    for r in 0..REAL_ROWS {
        let l: &mut Cols<u64> = v[r * WIDTH..(r + 1) * WIDTH].borrow_mut();
        l.state = state.map(bits);
        l.schedule = core::array::from_fn(|i| bits(w[r + i]));
        l.seed = core::array::from_fn(|i| bits(block[i]));
        if r < 80 {
            let [a, b, c, d, e, f, g, h] = state;
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let (tmp, c0) = addition(h, s1, ch);
            l.tmp1 = bits(tmp);
            l.round_carries[0] = c0;
            let (t1, c1) = addition(tmp, SHA512_K[r], w[r]);
            l.t1 = bits(t1);
            l.round_carries[1] = c1;
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let (na, c2) = addition(t1, s0, maj);
            let (ne, c3) = addition(d, t1, 0);
            l.round_carries[2] = c2;
            l.round_carries[3] = c3;
            state = [na, a, b, c, ne, e, f, g];
            if fault == Some(1) && r == 17 {
                state[0] ^= 1;
            }
            if r < 64 {
                let s1 = w[r + 14].rotate_right(19) ^ w[r + 14].rotate_right(61) ^ (w[r + 14] >> 6);
                let s0 = w[r + 1].rotate_right(1) ^ w[r + 1].rotate_right(8) ^ (w[r + 1] >> 7);
                let (tmp, c0) = addition(s1, w[r + 9], 0);
                l.sched_tmp = bits(tmp);
                l.schedule_carries[0] = c0;
                l.schedule_carries[1] = addition(tmp, s0, w[r]).1;
            }
        } else {
            for i in 0..8 {
                let (mut out, c) = addition(state[i], SHA512_IV[i], 0);
                if fault == Some(2) && i == 0 {
                    out ^= 1;
                }
                l.digest[i] = bits(out);
                l.final_carries[i] = c;
            }
        }
    }
    RowMajorMatrix::new(v.into_iter().map(F::from_u64).collect(), WIDTH)
}
#[cfg(test)]
mod tests;
