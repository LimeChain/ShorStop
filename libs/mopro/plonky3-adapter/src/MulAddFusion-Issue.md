# `MulAddFusion` reorders consumer ahead of backwards-Add

## Summary

`MulAddFusion` can fuse a `Mul + Add` pair, where Add is a `Sub`, encoded via backwards `Add`.
The fused `MulAdd` lands at the original `Mul`'s position in the OP trace, before the backwards Add fires, leading to a runtime `WitnessNotSet` panic.

This occurs in:
[`circuit/src/builder/compiler/optimizer/fuse_mul_add.rs`](https://github.com/Plonky3/Plonky3-recursion/blob/834a3f79e667ff2fdb93e8346c5f194740c97613/circuit/src/builder/compiler/optimizer/fuse_mul_add.rs#L148-L153)
`MulAddFusion::scan_defs::track_backwards_op` (current `main` branch):

```rust
fn track_backwards_op(&mut self, idx: usize, out: WitnessId, computed: WitnessId) {
    if !self.is_const(&out) && self.is_backwards(idx, &out) { // bug?
        self.backwards_computed.insert(computed, idx);
        self.insert_def(computed, idx, OpDef::Other);
    }
}
```

The `!self.is_const(&out)` guard drops the encoding for `Sub(c, x)` (`c` const, `x` value),
which emits `Op::Add(x_widx, result_widx, c_widx)` and relies on the runner's backwards-solve to produce `result`.
With the guard in place, `result` never enters `defs` or `backwards_computed`.

The fuser treats it as an undefined witness.

## Reproduction Steps

1) Let's add a test in the `circuits/tests`: `circuit/tests/mre_fusion_drops_backwards_into_const.rs`:

```rust
use p3_baby_bear::BabyBear;
use p3_circuit::CircuitBuilder;
use p3_field::PrimeCharacteristicRing;

type F = BabyBear;

#[test]
fn mul_add_fusion_drops_backwards_def_into_const() {
    let mut builder = CircuitBuilder::<F>::new();

    let a = builder.public_input();
    let b = builder.public_input();
    let v = builder.public_input();
    let claimed = builder.public_input();

    let prod = builder.mul(a, b);          // Op::Mul(a, b, prod)

    let zero = builder.define_const(F::ZERO);
    let neg_v = builder.sub(zero, v);      // Op::Add(v, neg_v, ZERO)

    let result = builder.add(prod, neg_v); // Op::Add(prod, neg_v, result)

    // Keep `result` alive without making its widx "claimed".
    // (`result * 1` would be optimized; `result * 3` is not)
    let three = builder.define_const(F::from_u32(3));
    let claimed_scaled = builder.mul(result, three);
    builder.connect(claimed_scaled, claimed);

    let circuit = builder.build().expect("build");

    // Dump the post-optimizer op list
    println!("--- post-optimizer ops (sub variant) ---");
    for (i, op) in circuit.ops.iter().enumerate() {
        println!("[{i}] {op:?}");
    }

    let a_val = F::from_u32(2);
    let b_val = F::from_u32(3);
    let v_val = F::from_u32(5);
    let claimed_val = (a_val * b_val - v_val) * F::from_u32(3);

    let mut runner = circuit.runner();
    runner.set_public_inputs(&[a_val, b_val, v_val, claimed_val]).unwrap();
    runner.run().expect("runner.run");
}
```

2) Now run:

```bash
cargo test -p p3-circuit --test mre_fusion_drops_backwards_into_const -- --nocapture
```

The resulting output is:

```text
thread 'mul_add_fusion_drops_backwards_def_into_const' panicked:
runner.run: WitnessNotSet { witness_id: WitnessId(7) }
test mul_add_fusion_drops_backwards_def_into_const ... FAILED
```

If we dump the OPs, we get a better idea of the wrong order:

```text
[0] Const  { out: WitnessId(0), val: 0 }
[1] Const  { out: WitnessId(1), val: 3 }
[2] Public { out: WitnessId(2), public_pos: 0 }
[3] Public { out: WitnessId(3), public_pos: 1 }
[4] Public { out: WitnessId(4), public_pos: 2 }
[5] Public { out: WitnessId(5), public_pos: 3 }
[6] Alu    { kind: MulAdd, a: WitnessId(2), b: WitnessId(3), c: Some(WitnessId(7)), out: WitnessId(8), intermediate_out: Some(WitnessId(6)) } // reads WitnessId(7)
[7] Alu    { kind: Add,    a: WitnessId(4), b: WitnessId(7), c: None,               out: WitnessId(0), intermediate_out: None               } // backwards-produces WitnessId(7)
[8] Alu    { kind: Mul,    a: WitnessId(8), b: WitnessId(1), c: None,               out: WitnessId(5), intermediate_out: None               }
```

Op [6] reads `WitnessId(7)`; but op [7] is the only producer.
`runner.run` panics at op [6] with `WitnessNotSet { witness_id: WitnessId(7) }`.

## Expected behavior

The fusion should be rejected. The optimizer should preserve the right order of the operations in the corner case where there is a backward operation involving a constant.

A potential fix could be to remove the `!self.is_const(&out)` guard:

```diff
 fn track_backwards_op(&mut self, idx: usize, out: WitnessId, computed: WitnessId) {
-    if !self.is_const(&out) && self.is_backwards(idx, &out) {
+    if self.is_backwards(idx, &out) {
         self.backwards_computed.insert(computed, idx);
         self.insert_def(computed, idx, OpDef::Other);
     }
 }
```

`is_backwards(idx, &out)` checks `def_idx(out).is_some_and(|i| i < idx)`.
This should already be sufficient to identify a backwards-solve op reliably.
*Any* `Op::{Add,Mul}` with `c = None` whose `out` was defined at an earlier index produces its `b` operand at runtime.
The `is_const` guard was excluding the valid `Sub(const, x)` and `assert_eq(x, const)` cases.

If we apply this change and run the test again, the correct OP order is applied:

```text
[0] Const  { out: WitnessId(0), val: 0 }
[1] Const  { out: WitnessId(1), val: 3 }
[2] Public { out: WitnessId(2), public_pos: 0 }
[3] Public { out: WitnessId(3), public_pos: 1 }
[4] Public { out: WitnessId(4), public_pos: 2 }
[5] Public { out: WitnessId(5), public_pos: 3 }
[6] Alu    { kind: Mul, a: WitnessId(2), b: WitnessId(3), c: None, out: WitnessId(6), intermediate_out: None }
[7] Alu    { kind: Add, a: WitnessId(4), b: WitnessId(7), c: None, out: WitnessId(0), intermediate_out: None }   ← backwards-produces widx7
[8] Alu    { kind: Add, a: WitnessId(6), b: WitnessId(7), c: None, out: WitnessId(8), intermediate_out: None }   ← reads widx7, post-producer
[9] Alu    { kind: Mul, a: WitnessId(8), b: WitnessId(1), c: None, out: WitnessId(5), intermediate_out: None }
```

Additionally, all existing 68 tests pass with this change.

## Impact/risk

This supposed bug surfaced while I was building a recursive verifier for a 25 M-witness-slot
batch-stark proof (11 AIRs, 22 386 MMCS ops, BabyBear, `HidingFriPcs +
MerkleTreeMmcs`, Poseidon2 D4Width16).

`runner.run` panicked with `WitnessNotSet { witness_id: WitnessId(25046369) }`
out of `25 076 038` slots.

With the proposed fix the verifier circuit runs cleanly in about 3s.
If the bug is confirmed, this seriously affects the usability of the crate.
However, I am not sure if the fix preserves the soundness property of the proof and how it affects the performance.

## Notes

* The `is_const` guard was presumably defensive — it looks like an
  attempt to avoid mistakenly treating `Op::Add(_, _, ZERO)` as a
  backwards-solve when it might semantically be an `assert_zero`-style
  constraint. But the runtime ALU executor for `Add` and `Mul` with
  `c = None` already always does backwards-solve when `b` is unset,
  regardless of whether `out` is a const. So the registration here
  is just bookkeeping for the fuser's correctness, not a semantic
  reclassification of the op.
* Confirmed reproducible against `Plonky3-recursion` `main` at the
  current HEAD (workspace pins Plonky3 to git rev `58c2326...`).
