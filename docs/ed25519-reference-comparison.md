# Ed25519 fixed-base scalar-mult AIR — reference comparison

Constraint, test, and design reconciliation between our implementation in [`libs/mopro/plonky3-adapter/src/ed25519_air/`](../libs/mopro/plonky3-adapter/src/ed25519_air/) and the four references in [`references/ed25519/`](../references/ed25519/).

We implement $A = [s] B$ where $B$ is the Ed25519 generator and $s$ is a clamped 256-bit scalar — the key-derivation primitive of EdDSA. Companion spec: [`docs/ed25519-spec.md`](ed25519-spec.md).

## 1. Reference inventory

| Reference           | Files audited                                                                                                                                                                                | Paradigm                                                 |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| `sp1/`              | `crates/curves/src/edwards/{ed25519,mod}.rs`, `crates/curves/src/scalar_mul.rs`, `crates/curves/src/params.rs`, `crates/core/machine/src/operations/field/{field_op,field_inner_product}.rs` | BabyBear AIR chips for a RV32 zkVM precompile            |
| `plonky2-ed25519/`  | `src/curve/{curve_adds,curve_multiplication,curve_types,ed25519,eddsa}.rs`, `src/gadgets/{curve,curve_fixed_base,nonnative}.rs`                                                              | Goldilocks gadget circuits with explicit field inversion |
| `halo2-ecc-bigint/` | `bigint/{carry_mod,check_carry_mod_to_zero,mul_no_carry,check_carry_to_zero}.rs`                                                                                                             | BN254 halo2 with CRT-style non-native multiplication     |

## 2. What we prove (and what we don't)

| Property                                                        | Enforced by AIR? | Where (helper)                                                                                                           |
| --------------------------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `A = [s] B` as a point equation in extended Edwards             | Yes              | `evaluate_output_mul_transitions` + `evaluate_output_mul_last_row_boundary`                                              |
| `s` is RFC 8032-clamped                                         | Yes              | `evaluate_scalar_clamping` via preprocessed selectors                                                                    |
| `s ∈ [0, ℓ)` (prime-order subgroup)                             | No               | RFC 8032 clamping does not enforce subgroup membership                                                                   |
| Final $A$ lies on the curve                                     | implicit         | HWCD update (`add-2008-hwcd-3`) preserves membership; Hisil 2008 §3                                                      |
| $T \cdot Z \equiv X \cdot Y \pmod p$ (extended-Edwards closure) | implicit         | Forced by the four output muls: `next.X = E·F, next.Y = G·H, next.Z = F·G, next.T = E·H` ⇒ closure follows algebraically |
| Public-value coordinates limb-wise in `[0, 2^8)`                | Yes              | `LookupAir::get_lookups` — once-per-proof gated send to `u16_range` bus                                                  |
| Public-value coordinates canonical (per-coord `< p`)            | No               | Verifier responsibility (downstream signature layer)                                                                     |

## 3. Per-reference findings

### 3.1 SP1 (`crates/curves/src/edwards/`, `crates/core/machine/src/operations/field/`)

**Verdict: closest paradigm match. Same field, same limb shape, same mul gadget structure.**

#### 3.1.1 Curve params (`edwards/ed25519.rs`)

- `MODULUS = 2^255 − 19` as 32 little-endian bytes (line 26). Yes matches `PRIME_LIMBS` in our `constants.rs`.
- `D` constant in 32 little-endian bytes (line 47). Yes matches our `D_LIMBS`.
- `prime_group_order = 2^252 + 27742317777372353535851937790883648493` (line 53). Standard curve order.
- `generator = (B_x, B_y)` as decimal `BigUint` (lines 58–67). Yes matches our `BASE_POINT_X_LIMBS`, `BASE_POINT_Y_LIMBS`.
- `WITNESS_OFFSET = 1 << 14` (line 30). **Our value: `MUL_CARRY_OFFSET = 1 << 15`.** SP1's tighter offset is the minimum permissible (honest signed carry magnitude bounded by ~2^14 for 32 × 8-bit limbs); we pick one extra bit of slack. Both are correct; SP1's is more cell-efficient if soundness holds at exactly the bound.

#### 3.1.2 Off-circuit `ed_add` (`edwards/mod.rs:111–129`)

SP1 uses **unified affine** with explicit inversion:

```text
x_3 = (x_1·y_2 + y_1·x_2) / (1 + d·x_1·x_2·y_1·y_2) mod p
y_3 = (y_1·y_2 + x_1·x_2) / (1 - d·x_1·x_2·y_1·y_2) mod p
```

Two field inversions per add (`modpow(p − 2, p)` at lines 122–123). **We use HWCD extended-Edwards (`add-2008-hwcd-3`): zero inversions, 7 muls per add, plus 7 linear ops.** Ours is more efficient at the cost of carrying $T$.

This is `ed_add`'s OFF-CIRCUIT reference; SP1's chip implementation likely emulates it with `Div` field operations (witnessed inverse + check `inv·b = 1`). Our 7-mul HWCD avoids the inverse step entirely.

#### 3.1.3 Off-circuit scalar mult (`scalar_mul.rs`)

`scalar_mul` (lines 7–22) is **variable-base double-and-add LSB-first**: doubles every iteration, conditional-adds on bit. Cost per iteration: 1 double + 1 cond add (~14 muls).

**We use fixed-base 1-bit-per-row against precomputed table $\{[2^t]B\}_{t=0}^{255}$**: 0 doubles, 1 cond add per row (~7 muls). Strictly cheaper because $B$ is a compile-time constant.

#### 3.1.4 Non-native mul gadget (`operations/field/field_op.rs`)

The structurally-relevant file. SP1's `FieldOpCols` (line 32):

```rust
pub struct FieldOpCols<T, P: FieldParameters> {
    pub result: Limbs<T, P::Limbs>,         // 32 cells (= our `result_limbs`)
    pub carry: Limbs<T, P::Limbs>,           // 32 cells (= our `mul_*_quotient`)
    pub(crate) witness: Limbs<T, P::Witness>, // 62 cells (= our `mul_*_carry`, offset-shifted)
}
```

Naming map: SP1's `carry` = our **quotient**; SP1's `witness` = our **carry**.

`populate_carry_and_witness` (lines 204–280):

- Computes `result = a·b mod p`, `carry = (a·b − result) / p` (= quotient) — line 217.
- Builds the per-position vanishing polynomial `p_vanishing[k] = Σ a_i·b_{k−i} − result_k − Σ q_i·p_{k−i}` (lines 245–257).
- Carry-propagates: `pol_carry = ai + pol_carry · 256` (lines 261–267) — same shape as our `lift_offset_shifted_carry` chain.
- Stores `witness[i] = (p_vanishing[i] + WITNESS_OFFSET) as u16` (lines 274–277) — **identical** to our offset-shifted carry encoding.

`eval_with_polynomials` (lines 482–506):

- Computes `p_vanishing = (a·b − result) − carry·p` as a polynomial (lines 497–498).
- Calls `eval_field_operation` (the per-position closure check, identical shape to our `evaluate_nonnative_mul_constraint` body).
- **Range-checks all three** `result`, `carry`, `witness` (lines 503–505). Yes matches our practice.

This is the line-by-line confirmation that SP1 range-checks every multiplication participant. **Independent confirmation that our public-value range check (added to close the audit gap) was the right fix** — without it, the boundary mul has an un-range-checked `lhs` (the public values) which SP1 would reject as a soundness gap.

#### 3.1.5 Inner-product gadget (`operations/field/field_inner_product.rs`)

`FieldInnerProductCols` (line 23): same shape as `FieldOpCols`, but `populate` (line 31) takes `a: &[BigUint], b: &[BigUint]` and verifies `Σ a_i · b_i ≡ result (mod p)`. Useful for ECDSA-style operations (where you sum products), not currently needed for our HWCD (which uses pairwise muls).

### 3.2 plonky2-ed25519 (`src/{curve, gadgets, field}/`)

**Verdict: most complete EdDSA reference (signature verifier included), but Goldilocks-specific gadget shape; useful for cross-checking algebraic invariants and the ABSENT-from-us curve-membership check.**

#### 3.2.1 Off-circuit `Add` for `ProjectivePoint` (`curve/curve_adds.rs`)

```rust
// projective add (lines 24–60)
if z1 == 0 { return rhs; }
if z2 == 0 { return self; }
let x1z2 = x1 * z2; let y1z2 = y1 * z2;
let x2z1 = x2 * z1; let y2z1 = y2 * z1;
// Check exceptional cases
if x1z2 == x2z1 {
    if y1z2 == y2z1 { return self.double(); }
    if y1z2 == -y2z1 { return ZERO; }
}
// Normal projective add (10 muls, NOT extended Edwards)
let a = z1 * z2; let b = a.square();
let c = x1 * x2; let d = y1 * y2;
let e = D * (c * d);
let f = b - e; let g = b + e;
let x3 = a * f * ((x1 + y1) * (x2 + y2) - c - d);
let y3 = a * g * (d + c);
let z3 = f * g;
```

**Important divergences:**

1. **Plain projective `(X, Y, Z)`, no `T` coordinate** (line 13–17). They don't carry the auxiliary `T`. Cost: ~10 muls per add. **We use extended `(X, Y, Z, T)` and HWCD**: 7 muls per add. We win on per-add cost; they win on memory (no `T` column).

2. **Explicit doubling-vs-negation-vs-add branching** (lines 36–45). Three cases handled at runtime: same point (double), opposite point (return zero), generic (add). **We rely on the measure-zero argument that the exceptional set isn't hit on clamped scalars** — see spec §6.2. Adding the branches would require a degree-1 selector multiplication on every row plus three distinct constraint blocks; not free.

3. **Z = 0 short-circuit** (lines 24–28). Our extended-Edwards uses Z = 1 for identity, never reaches Z = 0 in honest traces. If a malicious prover witnesses Z = 0 at some row, the HWCD update at the next row could degenerate; combined with the closure invariant `T·Z = X·Y` (implicit) and the boundary mul, this is caught.

#### 3.2.2 Affine ed_add (`curve/curve_adds.rs:114–167`)

Pure affine with division: `x3 = (x1·y2 + y1·x2) / (1 + d·x1·x2·y1·y2)`. Two inversions (= field exponentiations) per add. Same shape as SP1's affine reference.

#### 3.2.3 Circuit gadgets (`gadgets/curve.rs`)

**`curve_assert_valid`** (lines 113–126):

```rust
// y^2 = a + x^2 + b*x^2*y^2  (twisted Edwards equation; here `b` is `D`)
let y_squared = self.mul_nonnative(&p.y, &p.y);
let x_squared = self.mul_nonnative(&p.x, &p.x);
let x_squared_y_squared = self.mul_nonnative(&x_squared, &y_squared);
let d_x_squared_y_squared = self.mul_nonnative(&d, &x_squared_y_squared);
let a_plus_x_squared = self.add_nonnative(&a, &x_squared);
let rhs = self.add_nonnative(&a_plus_x_squared, &d_x_squared_y_squared);
self.connect_nonnative(&y_squared, &rhs);
```

Cost: 4 non-native muls per call. Used at the test harness (`curve_fixed_base.rs:101, 107`) on both the expected result and the computed result.

**We do not have an equivalent constraint.** Our argument is that curve membership is preserved by the HWCD chain (row 0 = identity is on-curve, HWCD `add-2008-hwcd-3` preserves membership for valid extended tuples — Hisil 2008 §3). This argument is correct iff:

- (a) Row 0's accumulator is on-curve (Yes enforced by `evaluate_initial_accumulator_boundary`).
- (b) Each table entry $R_t = [2^t]B$ is on-curve (Yes — they're compile-time constants computed by `scripts/derive_ed25519_constants.py`, which we cross-check against dalek).
- (c) HWCD preserves membership for the input tuple AND for the inputs not in the exceptional set.
- (d) The row-`LAST_ROW_INDEX` boundary's affine `(x_A, y_A)` is the affine of an on-curve extended tuple, so it inherits membership.

**A defensive `curve_assert_valid` at the boundary** (4 muls at the last row) would directly verify `(x_A, y_A)` satisfies the twisted Edwards equation. **Cost: 4 non-native muls at one row only ≈ 0.4% prover overhead**. Worth considering as defense-in-depth — flagged for your decision.

**`curve_double`** (lines 148–172) and **`curve_add`** (lines 189–219): both compute `x3 = num / denom` using `inv_nonnative` (Fermat exponentiation). Heavy. **We avoid all in-circuit inversions.**

**`curve_scalar_mul`** (lines 240–278): variable-base, 256 iterations, doubling at runtime. Different from our fixed-base shape.

**`fixed_base_curve_mul_circuit`** (`curve_fixed_base.rs:16–64`): 4-bit windowed scalar mult with precomputed `(16^i)·B` powers. 64 iterations × 16-entry table per window = 1024 stored points. Theirs amortizes more muls per bit at the cost of more storage. **Ours uses 256 stored points** (one per bit, the simplest fixed-base scheme).

#### 3.2.4 Non-native mul gadget (`gadgets/nonnative.rs:307–336`)

```rust
fn mul_nonnative(...) -> NonNativeTarget<FF> {
    let prod = self.add_virtual_nonnative_target::<FF>();        // result, witnessed
    let modulus = self.constant_biguint(&FF::order());
    let overflow = self.add_virtual_biguint_target(...);          // quotient, witnessed
    self.add_simple_generator(NonNativeMultiplicationGenerator { ... });
    range_check_u32_circuit(self, prod.value.limbs.clone());      // result range-checked
    range_check_u32_circuit(self, overflow.limbs.clone());        // quotient range-checked
    let prod_expected = self.mul_biguint(&a.value, &b.value);     // a*b as BigInt
    let mod_times_overflow = self.mul_biguint(&modulus, &overflow);
    let prod_actual = self.add_biguint(&prod.value, &mod_times_overflow);
    self.connect_biguint(&prod_expected, &prod_actual);           // a*b == prod + p*overflow
    prod
}
```

This is the **algebraic form**: `a·b = result + p·quotient` over `BigInt`s, delegating the per-limb reduction to plonky2_ecdsa's `mul_biguint`/`connect_biguint` (32-bit chunks). Range-checks BOTH `result` and `overflow` (= quotient). Same soundness pattern as SP1 and as ours.

#### 3.2.5 Tests (`gadgets/curve.rs:401–422`)

`test_curve_point_is_not_valid` is `#[should_panic]`: feeds a deliberately off-curve point and expects `curve_assert_valid` to reject. **We don't have an equivalent negative test** — because we don't have the constraint. If we add the defensive `curve_assert_valid` at the boundary, we should add a matching negative test.

### 3.3 halo2-ecc-bigint (`bigint/`)

**Verdict: paradigm-different (CRT vs per-position carry), but the most rigorous bound analysis. Confirms that our top-limb soundness analysis is sound for our regime (n × k = 32 × 8) but that halo2's tighter bounds don't apply.**

#### 3.3.1 The CRT carry-mod gadget (`bigint/carry_mod.rs:30–192`)

Halo2's `crt` function enforces `out = a (mod modulus)` jointly:

1. **Mod 2^{trunc_len}**: `check_carry_to_zero::truncate` (line 162) does per-limb closure with carry propagation.
2. **Native field**: a single equation `out_native + modulus·quot_native − a_native = 0` (lines 172–185).

Together, these imply the integer identity by CRT if `|out + modulus · quotient − a| < 2^{trunc_len-1} · native_modulus::<F>` (line 49).

**Tighter top-limb bounds** (lines 54–63):

```txt
quot_max_bits     = trunc_len - 1 + F::NUM_BITS - 1 - modulus.bits()
quot_last_limb_bits = quot_max_bits - n*(k-1)
out_last_limb_bits  = modulus.bits() - n*(k-1)
```

Range-checks (lines 140–154):

- `out` limbs: `[0, 2^n)` for index < k−1, `[0, 2^{out_last_limb_bits})` for last limb.
- `quot` limbs: `[-2^n, 2^n)` for index < k−1, `[-2^{quot_last_limb_bits}, 2^{quot_last_limb_bits})` for last limb.

#### 3.4.2 Why halo2's bounds don't apply to us

Plug our params: $n = 8$, $k = 32$, `modulus.bits() = 255`, `F::NUM_BITS ≈ 31` (BabyBear).

```txt
trunc_len           = 256
quot_max_bits       = 256 - 1 + 31 - 1 - 255 = 30 bits
quot_max_bits - n·(k-1)
                    = 30 - 8·31 = 30 - 248 = -218  (NEGATIVE)
```

**The CRT analysis breaks for our parameters** — `quot_last_limb_bits` is negative, meaning the CRT bound `|out + modulus·quot - a| < 2^{trunc_len-1} · native_modulus` is unsatisfiable when `n·k = 256` is much larger than `F::NUM_BITS = 31`.

Conversely, halo2's regime ($n = 88, k = 3$ over BN254 with `F::NUM_BITS = 254`):

```txt
trunc_len           = 264
quot_max_bits       = 264 - 1 + 254 - 1 - 254 = 262
quot_last_limb_bits = 262 - 88·2 = 86  (positive, tight)
```

CRT works there — fewer, fatter limbs over a near-equal-size native field.

**Net for us**: per-position carry closure with bounded `[0, 2^{16})` carries is the appropriate paradigm at our parameters. Halo2's tighter top-limb-bound recipe doesn't apply (the CRT argument that motivates it doesn't go through), so adopting it would not actually improve soundness.

#### 3.4.3 What we DO match from halo2

- **Range-check every participant** (lines 140–154 for `out` and `quot`, plus the carry-zero check for `check`). Our `LookupAir::get_lookups` sends every cell that participates in any closure — including the public-value cells now (after the gap fix). Yes

- **Compute quotient as a BigInt off-circuit, decompose into limbs, witness limbs, range-check** (lines 69–76). Our `compute_mul_witness` in `mul_witness.rs` does the same.

## 4. Comparative summary tables

### 4.1 Limb representation

| Reference        | Limb width | Limbs per element | Native field       | Per-position-sum bound vs native field                                                                      |
| ---------------- | ---------- | ----------------- | ------------------ | ----------------------------------------------------------------------------------------------------------- |
| **Ours**         | 8          | 32                | BabyBear (~2^31)   | $32 \cdot 2^{16} = 2^{21} \ll 2^{31}$ ✓                                                                     |
| SP1              | 8          | 32                | BabyBear           | identical to ours                                                                                           |
| plonky2-ed25519  | 32         | 8                 | Goldilocks (~2^64) | $8 \cdot 2^{64} = 2^{67} > 2^{64}$ ✗ — they delegate to plonky2_ecdsa's BigUint chip which handles overflow |
| halo2-ecc-bigint | 88         | 3                 | BN254 (~2^254)     | uses CRT instead of per-position carry                                                                      |

### 4.2 Mul gadget structure

| Reference        | Witness shape                             | Range-checks                                      | Reduction                                       |
| ---------------- | ----------------------------------------- | ------------------------------------------------- | ----------------------------------------------- |
| **Ours**         | result + quotient + carry-cells           | result, quotient, carries (offset-shifted to u16) | per-position closure with carries               |
| SP1              | result + carry (=quot) + witness (=carry) | u8 result, u8 carry/quot, u16 witness/carry       | per-position closure with carries               |
| plonky2-ed25519  | prod (=result) + overflow (=quot)         | u32 prod, u32 overflow                            | algebraic `a·b = prod + p·overflow` over BigInt |
| halo2-ecc-bigint | out + quotient + check                    | tightened per-limb bounds + native-field check    | CRT (per-limb mod 2^{n*k} + native-field)       |

### 4.3 Point-add formula

| Reference                     | Coordinates          | Inversions per add | Muls per add (mixed)       |
| ----------------------------- | -------------------- | ------------------ | -------------------------- |
| **Ours**                      | extended `(X,Y,Z,T)` | 0                  | 7 (HWCD `add-2008-hwcd-3`) |
| SP1                           | affine `(x,y)`       | 2                  | ~6 + 2 inv                 |
| plonky2-ed25519 (off-circuit) | projective `(X,Y,Z)` | 0                  | ~10                        |
| plonky2-ed25519 (in-circuit)  | affine `(x,y)`       | 2                  | ~6 + 2 inv                 |

### 4.4 Curve-membership check

| Reference        | Per-row?                  | Boundary?                                    | Form                            |
| ---------------- | ------------------------- | -------------------------------------------- | ------------------------------- |
| **Ours**         | implicit (HWCD preserves) | No — not enforced; relies on chain induction | none committed                  |
| SP1              | n/a (chip-internal)       | n/a                                          | n/a                             |
| plonky2-ed25519  | implicit                  | Yes via `curve_assert_valid` (4 muls)        | `y² ≡ a + x² + d·x²·y² (mod p)` |
| halo2-ecc-bigint | n/a (gadget level)        | n/a                                          | n/a                             |

### 4.5 Public-value range checks

| Reference        | All non-trace participants range-checked? | How                                                 |
| ---------------- | ----------------------------------------- | --------------------------------------------------- |
| **Ours**         | Yes                                       | gated LogUp send to `u16_range` bus, once per proof |
| SP1              | Yes                                       | byte-lookup table internal to the chip              |
| plonky2-ed25519  | Yes                                       | `range_check_u32_circuit` per cell                  |
| halo2-ecc-bigint | Yes                                       | per-limb range check via halo2 `range_check` API    |

## 5. Findings: what to change, what not to, and why

| Item                                                                 | Rejection reason                                                                                                                                                                                                                                                                                                                                                                     |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Halo2's tighter top-quotient-limb bound                              | Halo2's CRT analysis requires `n·k ≪ F::NUM_BITS + modulus.bits()`; our regime has `n·k = 256 ≫ F::NUM_BITS = 31`, the analysis breaks (the bound formula gives a negative number). Per-position closure with offset-shifted carries is the correct paradigm at our parameters.                                                                                                      |
| plonky2's explicit doubling-vs-negation branching at every add       | Adds a degree-1 selector mul plus three constraint blocks per row. Our LSB-first conditional add against precomputed `[2^t]B` table doesn't hit doubling at all at runtime; the negation case `y1z2 == −y2z1` would require the running accumulator to coincide with a negation of `[2^t]B`, which is a measure-zero event for clamped scalars. Spec §6.2 documents this assumption. |
| plonky2's projective `(X, Y, Z)` (no `T`)                            | Saves one column block but costs ~3 extra muls per add. Our extended `(X,Y,Z,T)` representation is the standard for HWCD; we already pay the column cost.                                                                                                                                                                                                                            |
| SP1's tighter `WITNESS_OFFSET = 2^14`                                | Saves nothing for prover memory (the cells are committed regardless); our `2^15` offset has 2× safety margin against the honest-carry-magnitude bound. SP1's choice is at the edge; ours is one bit inside. Both correct; we prefer the inside.                                                                                                                                      |
| Wycheproof edge-case scalars (`s = 0`, `s = ℓ`, malformed encodings) | RFC 8032 clamping forces $s \in [2^{254}, 2^{255})$; the wycheproof scalars are unreachable inputs to our AIR. Wycheproof tests belong at the EdDSA-verification layer that *consumes* this AIR's public output, not inside the AIR itself. Spec §7.1 documents this.                                                                                                                |
