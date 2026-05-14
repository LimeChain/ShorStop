# Ed25519 Base-Point Scalar-Mult AIR Specification for Plonky3

A precise, implementation-ready spec for **Ed25519 fixed-base scalar multiplication** $A = [s]B$ as a Plonky3 v0.5.2 AIR over **BabyBear**. This document is the source of truth for the constraints, the test design, and the reference comparison in [`docs/ed25519-reference-comparison.md`](ed25519-reference-comparison.md) (forthcoming).

Structurally modeled on [`docs/sha512-spec.md`](sha512-spec.md). What carries over is the **explicit-soundness discipline**: an adversarial-witness section enumerating attack surfaces, a constraint-removal sweep that confirms every constraint earns its keep, and the three-file test layout (`nist_tests.rs` / `soundness_tests.rs` / `coverage_tests.rs`).

What does **not** carry over is the SHA-512 "single-view-per-value" pattern. SHA-512 had two genuinely competing representations in routine use (bit view for XOR/AND/ROTR, packed view for modular addition), and the discipline existed to prevent the prover from committing inconsistent dual views. Ed25519 has no such tension — every value has exactly one natural representation in the trace:

- **Scalar $s$**: bit decomposition only (256 boolean cells). No "scalar-as-limbs" view exists or is needed.
- **Field elements**: **8-bit limbs only (32 cells per element)** — see §3.2 for the BabyBear-soundness analysis that pins this size. (Earlier revisions of this spec specified 16 × 16-bit; the BabyBear soundness gap analysis below superseded that choice.) No bit decomposition; the field arithmetic operates on limbs directly.
- **Points**: extended Edwards $(X, Y, Z, T)$ only. The affine view appears only at the row-`LAST_ROW_INDEX` boundary, where we bind the trace's HWCD output factors $(E, F, G, H)$ to the public input $(x_A, y_A)$ via two non-native multiplications — see §3.6.

Every numeric constant and every constraint shape below should be treated as binding.

---

## 1. Scope

**In scope.** The constraint system that proves one fixed-base scalar multiplication on the prime-order subgroup of Ed25519:

$$
\text{ScalarMul} : s \in [0, 2^{255}) \cap (8\mathbb{Z}) \cap [2^{254}, 2^{255}) \;\longrightarrow\; A = [s]B \in E(\mathbb{F}_p)
$$

where $B$ is the standard Ed25519 base point (a generator of the prime-order subgroup). The witness is the scalar $s$ together with the running point trace; the public input (in standalone mode) is the affine output $A = (x_A, y_A)$.

**Out of scope.**

1. **Seed-to-scalar derivation.** The chain that turns a BIP-39 mnemonic into the clamped scalar $s$ — PBKDF2-HMAC-SHA512 + SLIP-10 ed25519 derivation — is the job of the SHA-512 chain AIR. In the integrated proof the two AIRs are linked by a cross-AIR Logup constraint forcing the $s$-witness to match.
2. **Signature verification.** No $R$, no $k = H(R \| A \| M)$, no verification equation. Recovery of frozen funds (the ShorStop use case) requires only proof of seed knowledge, not a signed message.
3. **Pubkey decompression.** The on-chain Solana verifier program decompresses the 32-byte stored pubkey to $(y_A, x_{A,\text{parity}})$ in BPF Rust, then passes the affine coordinates as public input. Sqrt-mod-$p$ does not appear inside the AIR.
4. **Cofactor multiplication.** Scalar clamping forces $s \equiv 0 \pmod 8$, so $[s]B$ lands in the prime-order subgroup automatically; no explicit "mul by 8" pass is needed.

**Threat model.** A quantum adversary who has solved ECDLP on $A$ and recovered $s$ still cannot produce a valid integrated proof, because they cannot exhibit a seed $S$ satisfying the SHA-512 derivation chain $\text{derive}(S) = s$. That binding lives in the SHA-512 chain AIR, not here. This AIR's job is purely the second leg: $s \mapsto A$.

---

## 2. Ed25519 mathematics

### 2.1 The curve

Ed25519 is the **twisted Edwards** curve

$$
E:\ -x^2 + y^2 \;=\; 1 + d \cdot x^2 y^2
$$

over $\mathbb{F}_p$ with $p = 2^{255} - 19$ and curve constant

$$
d = -\frac{121665}{121666} \pmod p \;=\; \texttt{52036cee2b6ffe73 8cc740797779e898 00700a4d4141d8ab 75eb4dca135978a3}
$$

(64 hex digits = one 256-bit field element). The neutral element is $\mathcal{O} = (0, 1)$.

### 2.2 The field $\mathbb{F}_p$

$p = 2^{255} - 19$ is a Mersenne-style prime — fast reduction modulo $p$ exploits

$$
2^{255} \equiv 19 \pmod p
$$

so any 510-bit integer $z$ can be reduced via $z = z_{\text{lo}} + 2^{255} \cdot z_{\text{hi}} \equiv z_{\text{lo}} + 19 \cdot z_{\text{hi}} \pmod p$, then once more.

### 2.3 The group structure and cofactor

The full curve has order

$$
\#E(\mathbb{F}_p) = 8 \cdot \ell, \qquad \ell = 2^{252} + 27742317777372353535851937790883648493
$$

with $\ell$ prime. The factor of $8$ is the **cofactor**: $E$ contains a small torsion subgroup of order $8$ (8 points whose order divides 8, including the identity, the point of order 2, two points of order 4, and four points of order 8).

The standard base point $B$ generates the prime-order subgroup of order $\ell$:

$$
\begin{aligned}
B_x &= \texttt{216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a} \\
B_y &= \texttt{6666666666666666666666666666666666666666666666666666666666666658}
\end{aligned}
$$

### 2.4 Scalar clamping

Ed25519 derives the secret scalar from a 32-byte buffer $h_0 \ldots h_{31}$ by **clamping**:

```
h[0]  &= 0xF8        // clear bottom 3 bits  → s ≡ 0 (mod 8)
h[31] &= 0x7F        // clear top bit       → s < 2^255
h[31] |= 0x40        // set bit 254          → s ≥ 2^254
```

Equivalently, in terms of the bit decomposition $s = \sum_{i=0}^{255} 2^i s_i$:

$$
s_0 = s_1 = s_2 = 0, \qquad s_{254} = 1, \qquad s_{255} = 0
$$

with $s_3, \ldots, s_{253}$ free. This guarantees $s \in [2^{254}, 2^{255})$ and $s \in 8\mathbb{Z}$, which has two consequences:

- **Cofactor neutralization.** Since $\#E = 8\ell$, $[s]P$ for any $P \in E$ kills the order-8 torsion — i.e. $[s]B$ always lies in the prime-order subgroup, even though $B$ already does (by construction).
- **Fixed loop length.** All scalars have bit 254 set, so a leftmost-bit-first double-and-add always runs the same number of iterations regardless of $s$ — irrelevant in a fixed-trace AIR (we always run 256 rows) but worth noting for parity with curve25519-dalek's variable-time avoidance.

### 2.5 Extended twisted Edwards coordinates

In a circuit, **field inversion is expensive** (it's a witness $a^{-1}$ plus a constraint $a \cdot a^{-1} = 1$, but the witness construction is non-trivial and we want zero inversions on the inner loop). We therefore work in projective coordinates and defer the single output inversion to the boundary.

A point $(x, y) \in E$ in **extended Edwards coordinates** is the equivalence class of tuples $(X, Y, Z, T)$ with $Z \neq 0$ and

$$
x = X/Z, \quad y = Y/Z, \quad T = XY/Z \quad\Longleftrightarrow\quad T \cdot Z = X \cdot Y
$$

The redundancy $(T, Z)$ enables the Hisil–Wong–Carter–Dawson (HWCD) addition formulas to skip one field multiplication compared with plain projective $(X, Y, Z)$. Every serious ed25519 implementation (curve25519-dalek, the SP1 chip, the Plonky2 ed25519 ports) uses this representation.

**Identity in extended.** $\mathcal{O} = (0, 1)$ lifts to $(X, Y, Z, T) = (0, 1, 1, 0)$.

### 2.6 Doubling formulas (HWCD, $a = -1$)

For $P = (X_1, Y_1, Z_1, T_1)$, compute $2P = (X_3, Y_3, Z_3, T_3)$ via:

$$
\begin{aligned}
A &= X_1^2 \\
B &= Y_1^2 \\
C &= 2 Z_1^2 \\
H &= A + B \\
E &= (X_1 + Y_1)^2 - H \\
G &= -A + B \\
F &= G - C \\
\end{aligned}
\qquad
\begin{aligned}
X_3 &= E \cdot F \\
Y_3 &= G \cdot H \\
T_3 &= E \cdot H \\
Z_3 &= F \cdot G
\end{aligned}
$$

Cost: **4 field multiplications + 4 field squarings** (counting $X_1^2, Y_1^2, Z_1^2, (X_1+Y_1)^2$ as squares; the other 4 are full multiplications).

Note that $T_1$ is unused in doubling — doubling does not consume $T$. This lets us skip storing $T$ on rows that only double; we only materialize $T$ at points used as addition operands.

### 2.7 Addition formulas (HWCD mixed, $a = -1$)

Because the second operand is *always* a precomputed multiple $R_t = [2^t]B$ given as a compile-time constant in **affine** form $(x_R, y_R)$, we use the **mixed-addition** formulas (aka `madd-2008-hwcd-3`). For $P = (X_1, Y_1, Z_1, T_1)$ and constant $Q = (x_Q, y_Q)$, set

$$
\begin{aligned}
A' &= (Y_1 - X_1)(y_Q - x_Q) \\
B' &= (Y_1 + X_1)(y_Q + x_Q) \\
C' &= T_1 \cdot (2d \cdot x_Q y_Q) \\
D' &= 2 Z_1 \\
\end{aligned}
\qquad
\begin{aligned}
E' &= B' - A' \\
F' &= D' - C' \\
G' &= D' + C' \\
H' &= B' + A' \\
\end{aligned}
\qquad
\begin{aligned}
X_3 &= E' F' \\
Y_3 &= G' H' \\
T_3 &= E' H' \\
Z_3 &= F' G'
\end{aligned}
$$

Cost: **7 field multiplications**. The constants $(y_Q - x_Q),\ (y_Q + x_Q),\ (2d \cdot x_Q y_Q)$ are precomputed at compile time, one triple per scalar-bit position — see §4.5.

### 2.8 Scalar-mult algorithm — three candidates, why we picked C

Three standard approaches to computing $A = [s] B$ in a circuit:

#### Option A — Variable-base double-and-add (textbook)

```
Q := identity
for t from 255 down to 0:
    Q := 2 * Q                    # always double
    if s_t == 1: Q := Q + B       # conditional add
```

One **doubling** plus one **conditional add** per row. Works for any base $B$ (variable-base scalar multiplication).

#### Option B — Montgomery ladder

```
R0 := identity
R1 := B
for t from 255 down to 0:
    if s_t == 0: R1 := R0 + R1; R0 := 2 * R0
    if s_t == 1: R0 := R0 + R1; R1 := 2 * R1
```

One doubling plus one add per row, on a different register pair depending on the bit. The standard reason to use this is **side-channel resistance**: every loop iteration looks identical from the outside (same operations, same memory pattern), denying a hardware attacker timing/power leaks.

#### Option C — Fixed-base precomputed-table (what this AIR uses)

```
Q := identity = (0, 1, 1, 0)
for t from 0 to 255:
    if s_t == 1:  Q := Q + R_t       where R_t = [2^t] B   (affine constant)
    // no doubling step — R_{t+1} is already 2 * R_t, baked in
return Q
```

**No doublings at runtime.** Just one **conditional add** per row against a row-specific constant point $R_t = [2^t] B$ that's computed once and baked into the AIR as a fixed (preprocessed) column.

#### Comparison

| Property | A (Double-and-Add) | B (Montgomery Ladder) | **C (Fixed-Base Table)** |
| --- | --- | --- | --- |
| Operations per row | 1 dbl + 1 cond add | 1 dbl + 1 add | **1 cond add** |
| Doublings inside circuit | 256 | 256 | **0** |
| Side-channel-resistant | no | yes | n/a (irrelevant in ZK) |
| Works for variable base | yes | yes | no — requires fixed base |
| Field multiplications per row (rough) | ~14 | ~14 | **~7** |

#### Why C dominates here

Two reasons:

1. **Our base is fixed.** $B$ is the standard Ed25519 generator, known at compile time. The doublings $R_0 = B,\ R_1 = 2 B,\ \ldots,\ R_{255} = 2^{255} B$ are computed once and stored as **AIR fixed columns** (preprocessed columns in the verifier's setup). They cost **zero** at proving time — they're just constants the verifier already has. This eliminates Option A's 256 in-circuit doublings entirely.

2. **Side-channel resistance is meaningless inside a ZK proof.** Option B's whole purpose is to make every loop iteration look identical to a hardware attacker observing power or timing. The verifier of a ZK proof never observes the prover's runtime — only the proof bytes. So Option B's defining benefit doesn't apply here.

The result is **half the per-row constraint work** of A or B. The cost is a **larger preprocessed circuit** — 256 points × 4 coordinates × 16 limbs ≈ 16K BabyBear constants in the verification key (~64 KB of one-time verification-key bloat). Acceptable.

This is the same pattern curve25519-dalek calls "Pippenger fixed-base multiplication" (without the windowing layer). A v2 optimization layered on top — 4-bit windowing à la plonky2-ed25519 — would reduce to 64 row-additions against a 16-entry per-window table; deferred per §9.

Total runtime: 256 conditional additions (one per scalar bit), executed as 256 trace rows.

---

## 3. AIR encoding

### 3.1 Field choice — BabyBear

We work in **BabyBear**, $p_{\text{BB}} = 2^{31} - 2^{27} + 1 \approx 2^{31}$. This matches the existing [`plonky3-adapter`](../libs/mopro/plonky3-adapter/Cargo.toml) FRI configuration (Hiding-FRI over Keccak hashes) and the SHA-512 AIR's field, so no fragmentation across multiple field choices.

Consequence: a 255-bit field element of $\mathbb{F}_p$ does **not** fit in a single BabyBear cell. Every $\mathbb{F}_p$ element is committed as a tuple of $n$ "limbs", each a small BabyBear value.

### 3.2 Limb representation — 8 bits × 32 limbs

> **Update note (May 2026).** An earlier revision of this section
> specified 16 bits × 16 limbs, justified by range-table sharing with
> the SHA-512 AIR. That choice failed a soundness check during
> implementation: with 16-bit limbs the per-position schoolbook sum
>
> $$ S_k = \sum_{i+j=k} a_i \cdot b_j \le n \cdot (2^L - 1)^2 \approx 16 \cdot 2^{32} = 2^{36} $$
>
> exceeds the BabyBear field characteristic $p_{\mathrm{BB}} \approx 2^{30.91}$ by a factor of $\sim 2^5$, so the per-position equation is no longer pinned uniquely as an integer identity — a malicious prover gains $\sim 32 \times$ freedom in the integer interpretation of carries. The fix locks the limb width at **8 bits**, making $S_k \le 32 \cdot 2^{16} = 2^{21}$, which lands $\sim 2^{10} \times$ below $p_{\mathrm{BB}}$ — well clear of any modular wrap and with comfortable headroom for the offset-shifted carry encoding (§5.2).

We commit each $\mathbb{F}_p$ element as **32 limbs of 8 bits each**, little-endian:

$$
a = \sum_{i=0}^{31} a_i \cdot 2^{8 i}, \qquad a_i \in [0, 2^{8})
$$

The top limb is one bit narrower than its limit ($p < 2^{255}$, so $a_{31} \in [0, 2^{7})$ for any *reduced* element; for unreduced intermediates $a_{31}$ may use the full 8 bits — see §5).

**Why 8 × 32-bit specifically**:

- **BabyBear soundness margin.** Per-position sum $S_k \le 32 \cdot 2^{16} = 2^{21}$ vs $p_{\mathrm{BB}} \approx 2^{30.91}$ ⇒ $\sim 1000\times$ safety. Adding the offset-shifted carry term (magnitude up to $2^{16}$, see §5.2) leaves $\sim 14\times$ residual safety, plenty for the polynomial-identity argument to close as integer arithmetic.
- **Cross-AIR range-bus sharing.** The 8-bit limb cell is `< 2^{16}`, so it can be range-checked through the same `u16_range` LogUp bus the SHA-512 AIR uses for its 16-bit packed limbs. A single shared 65536-row table serves both. (The earlier revision argued range-table sharing as a reason to pick 16-bit limbs; that argument survives — 8-bit is an *over*-approximation by the same bus.)
- **Matches SP1 / OpenVM.** Both use 8-bit limbs (`NB_BITS_PER_LIMB = 8` in `succinctlabs/sp1/crates/curves/src/params.rs`). Independent confirmation that 8-bit is the right choice for BabyBear-class fields.
- **Byte alignment.** Solana stores ed25519 pubkeys as 32-byte little-endian sequences; with 8-bit limbs each limb is one byte, so converting between Solana bytes and our limb form is a direct memcpy.

Alternative 12-bit × 22-limb: borderline soundness ($S_k \approx 22 \cdot 2^{24} \approx 2^{28.5}$, only $\sim 1.3\times$ below $p_{\mathrm{BB}}$). Would also need a separate `[0, 2^{12})` range table.

A more elegant alternative — **CRT-style multiplication** (verify $a b - q p - r = 0$ mod $F$ and mod $2^{nk}$ jointly, no per-digit carries) — is documented in §9 as a future optimization. It would change the per-multiplication shape and may pick a different limb size, but requires non-trivial bound-tracking infrastructure we defer for v1.

### 3.3 Trace shape — one row per scalar bit

A trace proving one scalar mult is **exactly 256 rows**, one per scalar bit $s_t$ for $t \in [0, 256)$. Bit-3 indexing is preserved through clamping; rows 0, 1, 2, 255 are constrained by clamping to specific scalar values.

There are **transition constraints** linking row $t$ to row $t+1$: the running accumulator $Q$ at row $t+1$ is determined by $Q$ at row $t$, the bit $s_t$, and the constant $R_t$. (Contrast SHA-512, which uses zero transition constraints because the entire compression fits in one row.)

### 3.4 Per-row witness columns

For each row $t \in [0, 256)$:

| Group | Columns | Meaning |
|---|---|---|
| Scalar bit | $s_t$ | 1 column, boolean |
| Accumulator (input) | $X_t, Y_t, Z_t, T_t$ | $4n$ columns — extended-Edwards coordinates, each $n$ limbs |
| Constant ($R_t$ summand operands) | none in trace; these are AIR constants, not committed witnesses, see §3.5 |
| Mixed-add intermediates | $A'_t, B'_t, C'_t, D'_t, E'_t, F'_t, G'_t, H'_t$ | $8n$ columns — the HWCD intermediate field elements (when $s_t = 1$) |
| Multiplication witness | for each of the 7 multiplications in mixed-add: a quotient $q$ and remainder $r$ — see §6 | $\sim 14n$ columns total |
| Boolean transition selector | implicit in $s_t$ | — |

**Approximate column count**: $4n$ (acc) + $8n$ (intermediates) + $14n$ (mult witnesses) + $1$ (bit) $\approx 26n + 1$ columns/row. With $n = 16$: ~417 columns. With $n = 17$: ~443. (Compare SHA-512 AIR: ~3000 columns/row, single-row trace.)

### 3.5 Constants per scalar position

For each $t \in [0, 256)$, the AIR carries three precomputed BabyBear-limb constants:

$$
y_{R_t} - x_{R_t}, \qquad y_{R_t} + x_{R_t}, \qquad 2d \cdot x_{R_t} y_{R_t}
$$

each already reduced mod $p$ and split into $n$ limbs. These are **AIR fixed columns** (preprocessed columns), not committed witnesses. Total preprocessed: $3 n \times 256 = 768n$ field elements baked into the verification key.

The base point $B$ is implicit in $R_0 = B$.

### 3.6 Initial and final state binding

**Row 0 boundary.** The accumulator $Q$ at row 0 must equal the identity $\mathcal{O} = (0, 1, 1, 0)$:

$$
X_0 = 0, \quad Y_0 = 1, \quad Z_0 = 1, \quad T_0 = 0
$$

(each as $n$-limb constants — $X_0, T_0$ are the all-zero limb vector; $Y_0, Z_0$ are $(1, 0, \ldots, 0)$.)

**Row `LAST_ROW_INDEX` (= 255) boundary.** The textbook product-form public-input binding for an extended-Edwards point $(X, Y, Z, T)$ at affine $(x_A, y_A)$ uses the two equalities

$$
y_A \cdot Z_{256} \equiv Y_{256} \pmod p, \qquad x_A \cdot Z_{256} \equiv X_{256} \pmod p
$$

where $X_{256}, Y_{256}, Z_{256}$ are the row-256 (post-row-255-update) extended-Edwards coordinates.

**Implementation simplification.** The trace is exactly 256 rows; there is no row-256 *cell* that holds $(X_{256}, Y_{256}, Z_{256}, T_{256})$ — the row-255 transition would write them to row 256, but plonky3 traces wrap cyclically (row 256 = row 0 = identity). Instead, the row-255 HWCD update gives $(X_{256}, Y_{256}, Z_{256})$ in *factored* form via row-255's HWCD intermediates: $X_{256} = E \cdot F$, $Y_{256} = G \cdot H$, $Z_{256} = F \cdot G$.

Substituting these factorisations into the textbook equations and dividing by the common factor $G$ in the $X$-equation and $F$ in the $Y$-equation:

$$
x_A \cdot F \cdot G \;\equiv\; E \cdot F \pmod p \;\;\Longrightarrow\;\; x_A \cdot G \;\equiv\; E \pmod p
$$

$$
y_A \cdot F \cdot G \;\equiv\; G \cdot H \pmod p \;\;\Longrightarrow\;\; y_A \cdot F \;\equiv\; H \pmod p
$$

The cancellation is sound iff $F \neq 0$ and $G \neq 0$ in $\mathbb{F}_p$, which is the HWCD non-exceptional condition we already inherit (the exceptional set has measure zero on ed25519's clamped-scalar input space). Result: **two** non-native multiplications instead of four, with $2 \cdot 32 = 64$ public-value limbs instead of 128. Implemented in `evaluate_output_mul_last_row_boundary`. The two boundary muls reuse the existing `mul_xprime_*` and `mul_yprime_*` witness columns, which are otherwise unconstrained at row `LAST_ROW_INDEX` (the transition is gated by `when_transition` and excludes that row).

**Alternative (rejected).** Witness $Z^{-1}$ as a private value and constrain $Z \cdot Z^{-1} = 1$, then $Y \cdot Z^{-1} = y_A$ and $X \cdot Z^{-1} = x_A$. This costs *three* non-native muls plus a private inverse witness — strictly worse than the two-mul form above.

**Public-value range checks.** The two boundary muls read $x_A$ and $y_A$ as the LHS of a non-native multiplication; per §6.4 every per-position-closure participant must be limb-wise range-checked, otherwise the prover gains freedom in the BabyBear interpretation of the public-value cells. The 64 public-value limbs are sent to the `u16_range` LogUp bus exactly once per proof, gated by a preprocessed indicator (`is_public_value_send_row` = 1 only at row `LAST_ROW_INDEX`). Implemented in `LookupAir::get_lookups`; receive side counts these 64 events into the multiplicity column.

---

## 4. Constraint inventory

### 4.1 Scalar clamping (boundary)

$s_0, s_1, s_2, s_{255}$ each constrained to $0$; $s_{254}$ constrained to $1$. Plus the boolean constraint $s_t \cdot (s_t - 1) = 0$ on every row.

### 4.2 Accumulator transition

For each row $t \in [0, 256)$:

- If $s_t = 1$: $(X_{t+1}, Y_{t+1}, Z_{t+1}, T_{t+1})$ must equal mixed-add output of $(X_t, Y_t, Z_t, T_t)$ and $R_t$.
- If $s_t = 0$: $(X_{t+1}, Y_{t+1}, Z_{t+1}, T_{t+1}) = (X_t, Y_t, Z_t, T_t)$.

Encoded as a single transition constraint per coordinate:

$$
X_{t+1} \;=\; s_t \cdot X^{\text{add}} + (1 - s_t) \cdot X_t
$$

(and analogously for $Y, Z, T$), where $X^{\text{add}}$ is the polynomial expression of the mixed-add output in terms of the row-$t$ intermediates $E', F', G', H'$.

But wait — this naive encoding still computes the mixed-add intermediates $A', \ldots, H'$ **even when $s_t = 0$**, which forces witnessing meaningless values. The clean encoding adds **dummy-input gating**: when $s_t = 0$, the mixed-add intermediates are constrained to equal a canonical "no-op" pattern (e.g., $A' = B' = \cdots = 0$), which the prover witnesses trivially. The transition constraint then unconditionally uses the formula and the gating ensures correctness.

We pick instead a cleaner shape: **always perform the mixed-add**, but on the *conditional* operand:

$$
\widetilde{R}_t = \text{select}(s_t,\ R_t,\ \mathcal{O})
$$

where $\mathcal{O}$ in affine is $(0, 1)$. Then $\widetilde{R}_t$'s affine encoding is

$$
y_{\widetilde{R}} - x_{\widetilde{R}} = s_t (y_R - x_R) + (1 - s_t)(1 - 0) = s_t (y_R - x_R) + (1 - s_t)
$$

and similarly for $y_{\widetilde{R}} + x_{\widetilde{R}}$ and $2d \cdot x_{\widetilde{R}} y_{\widetilde{R}}$ (which is $0$ when $\widetilde{R} = \mathcal{O}$). All three are degree-1 polynomials in $s_t$ over the precomputed constants — the AIR constraint references these expressions inline. The mixed-add then proceeds unconditionally on $\widetilde{R}_t$, which equals $R_t$ when $s_t = 1$ and the identity when $s_t = 0$.

This avoids the "branch-and-gate" structure entirely and yields a uniform per-row constraint shape.

### 4.3 Mixed-add intermediate constraints

For each row $t$:

- $A'_t = (Y_t - X_t) \cdot (y_{\widetilde{R}_t} - x_{\widetilde{R}_t})$
- $B'_t = (Y_t + X_t) \cdot (y_{\widetilde{R}_t} + x_{\widetilde{R}_t})$
- $C'_t = T_t \cdot (2d \cdot x_{\widetilde{R}_t} y_{\widetilde{R}_t})$
- $D'_t = 2 Z_t$ (purely linear; no multiplication)
- $E'_t = B'_t - A'_t$, $F'_t = D'_t - C'_t$, $G'_t = D'_t + C'_t$, $H'_t = B'_t + A'_t$ (all linear)

The three multiplications $A', B', C'$ are **non-native field multiplications mod $p$** — see §6.

### 4.4 Output coordinate constraints

- $X_{t+1} = E'_t \cdot F'_t \pmod p$
- $Y_{t+1} = G'_t \cdot H'_t \pmod p$
- $T_{t+1} = E'_t \cdot H'_t \pmod p$
- $Z_{t+1} = F'_t \cdot G'_t \pmod p$

Four more non-native multiplications. Combined with §4.3, **7 non-native field multiplications per row**, all mod $p$.

### 4.5 Limb range checks

Every limb of every committed field element must be in $[0, 2^L)$. Realized as Logup lookups against a $2^L$-row range table. With Plonky3's Logup, each lookup is one extra column.

### 4.6 Final binding (row `LAST_ROW_INDEX` boundary)

Two non-native multiplications, in the cancelled form $x_A \cdot G \equiv E \pmod p$ and $y_A \cdot F \equiv H \pmod p$ (see §3.6 for the derivation from the textbook product form). Plus a once-per-proof gated LogUp send range-checking the 64 public-value limbs against the same `u16_range` bus.

### 4.7 Initial binding (boundary, row 0)

Constants on $X_0, Y_0, Z_0, T_0$ as listed in §3.6.

---

## 5. Non-native field arithmetic strategy

**The single most important design decision in this AIR.** Choices made here propagate to column count, degree budget, lookup intensity, and prover time.

### 5.1 The schoolbook + quotient approach

To prove $a \cdot b \equiv r \pmod p$ in BabyBear, we witness an integer quotient $q$ such that

$$
a \cdot b - q \cdot p - r = 0 \qquad (\text{as integers in } \mathbb{Z})
$$

with $a, b, r$ each in $[0, p)$ (limb-wise range-checked) and $q$ in $[0, 2 p)$ (since $a b < p^2$, so $q < p$; in practice we range-check to a slightly looser bound for slack).

We then verify the equation **at the limb level**: writing $a = \sum a_i X^i$, $b = \sum b_i X^i$, $p = \sum p_i X^i$, $r = \sum r_i X^i$, $q = \sum q_i X^i$ with $X = 2^L$, the polynomial identity

$$
a(X) \cdot b(X) - q(X) \cdot p(X) - r(X) \;=\; 0
$$

holds as integers iff it holds for every coefficient (degree-$2(n-1)$ polynomial). At each coefficient $k$:

$$
\underbrace{\sum_{i + j = k} a_i b_j}_{\text{up to } n \text{ terms}} \;-\; \underbrace{\sum_{i + j = k} q_i p_j}_{\text{up to } n \text{ terms}} \;-\; r_k \;=\; 0
$$

Each side has up to $n \cdot (2^L)^2 = n \cdot 2^{2L}$ — needs to fit in BabyBear, which caps at $2^{31}$.

### 5.2 Carry handling

The naive coefficient-by-coefficient equation **does not** account for carries between digits. The correct shape introduces carry witnesses $\gamma_k$ such that

$$
\sum_{i+j=k} a_i b_j - \sum_{i+j=k} q_i p_j - r_k + \gamma_{k-1} \;=\; \gamma_k \cdot 2^L
$$

with $\gamma_{-1} = 0$, $\gamma_{2n-2} = 0$, and each $\gamma_k$ range-checked to a bound determined by the column-sum magnitude (typically $\sim L + \log_2 n$ bits).

### 5.3 Fast reduction by $p = 2^{255} - 19$

The "sparsity of $p$" is in the **binary** representation, not the limb representation. With 16 × 16-bit limbs:

$$
p_0 = 2^{16} - 19, \quad p_1 = p_2 = \cdots = p_{14} = 2^{16} - 1, \quad p_{15} = 2^{15} - 1
$$

i.e. $p$'s limbs are mostly all-1s — **dense in limb form**, sparse in bit form.

The fast-reduction trick is therefore applied **before limb decomposition**, at the wide-integer level: a product $a b$ is a 510-bit integer, which we reduce via $2^{255} \equiv 19 \pmod p$ to get a value $< 2 p$, then a second pass to get $< p$. The limb structure of the **reduced** result is what we constrain.

In circuit terms, the schoolbook-plus-quotient shape of §5.1 is unchanged; the witness quotient $q$ is bounded by $\lceil a b / p \rceil < p < 2^{255}$ — so $q$ also splits into 16 × 16-bit limbs. The reduction trick saves bit-width on no witness; it merely justifies *why* a 16-limb reduced result suffices to represent any value mod $p$.

### 5.4 Per-multiplication cell budget

With $L = 16$, $n = 16$ locked:

- $n^2 = 256$ partial products $a_i b_j$, each $< 2^{32}$ → split into 2 BabyBear cells `(lo, hi)`. **512 product cells**.
- $2n - 1 = 31$ digit columns, each summing up to $n = 16$ products → up to $16 \cdot 2^{32} = 2^{36}$. Decomposed into 3 BabyBear cells per column with explicit carry. **~93 column-sum cells + 31 carry cells**.
- $n^2$ partial products of $q \cdot p$, identical shape. **512 cells**.
- Limb range checks: every committed limb (16 cells per BigInt × ~6 BigInts per multiplication = ~100) is one 16-bit Logup query. The Logup table is **shared with the SHA-512 AIR**.

**Per-mult total: ~1100 cells.** Per-row (7 mults for the mixed-add): ~7700 cells. Across 256 rows: ~2M cells. (Compare SHA-512 AIR: ~3000 columns × 1 row ≈ 3000 cells per compression.)

This is large but tractable — the CRT optimization (§9) would roughly halve it.

### 5.5 Degree budget

Plonky3 BabyBear with default FRI parameters supports constraints up to **degree 3** comfortably (degree 5 with extra blowup). All constraints in this AIR are degree 2 in the witness (boolean × witness, or limb × limb), which fits.

The non-native multiplication's per-coefficient constraint $\sum a_i b_j + \cdots = 0$ is degree 2. The conditional-operand mux $\widetilde{R}_t = s_t \cdot R_t + (1 - s_t) \cdot \mathcal{O}$ is degree 1 in $s_t$. The mixed-add's "three multiplications by selected constant" therefore become degree 2 (limb × limb), unchanged.

**Degree budget OK at 2.** Headroom for one more multiplication if a clever optimization demands it.

---

## 6. Soundness considerations

### 6.1 Hostile witness: wrong scalar bits

An attacker witnesses $s$ with bits not satisfying clamping (e.g., $s_0 = 1$). Caught by the boundary constraints in §4.1.

### 6.2 Hostile witness: $(X, Y, Z, T)$ off-curve

An attacker witnesses an "extended" tuple that does not correspond to any curve point. The HWCD addition formulas are *complete on the curve* (no exceptions for the prime-order subgroup) but **on arbitrary tuples**, the formulas produce another arbitrary tuple. Without additional constraints, an attacker could witness garbage.

**Defense.** The closure invariant $T_t \cdot Z_t \equiv X_t \cdot Y_t \pmod p$ ensures the tuple is at minimum a valid extended representation of *some* affine $(X/Z, Y/Z)$. Whether that affine point is on $E$ is a separate question (§6.3).

**Resolution: closure is implicit, no per-row constraint needed.** The AIR's four output muls (constraint family `output_mul_transitions`) bind

$$
\mathrm{next}.X = E \cdot F, \quad \mathrm{next}.Y = G \cdot H, \quad \mathrm{next}.Z = F \cdot G, \quad \mathrm{next}.T = E \cdot H \pmod p
$$

so

$$
\mathrm{next}.T \cdot \mathrm{next}.Z \;=\; (E \cdot H) \cdot (F \cdot G) \;=\; (E \cdot F) \cdot (G \cdot H) \;=\; \mathrm{next}.X \cdot \mathrm{next}.Y \pmod p
$$

algebraically. Row 0 satisfies closure trivially: $T_0 \cdot Z_0 = 0 \cdot 1 = 0 = 0 \cdot 1 = X_0 \cdot Y_0$. By induction, every row's HWCD output (and therefore every subsequent row's accumulator) satisfies closure mod $p$.

This matches Hisil–Wong–Carter–Dawson 2008 §3 ("Twisted Edwards Curves Revisited"), Theorem 3.1: the extended-Edwards add formulas (`add-2008-hwcd-3`) preserve the auxiliary-coordinate identity $T \cdot Z = X \cdot Y$ as an algebraic consequence of the per-coordinate output expressions, without any extra constraint on the input tuples.

So the AIR enforces closure **implicitly** at every row via the existing four-mul transition; **no separate `T · Z = X · Y` constraint is committed**. (This was an open question in earlier revisions of this spec; it is now resolved.) Saves 1 non-native mul per row.

**Edge case at the last row.** At row `LAST_ROW_INDEX` the transition is gated off (`when_transition` excludes the last row), and the public-value boundary uses the *factored* form `x_A · G ≡ E` and `y_A · F ≡ H` (see §3.6). The factored form does not directly bind row 256's $(X, Y, Z, T)$ — instead, it pins the affine $(x_A, y_A)$ that the public-input verifier supplies. Closure at row 256 is therefore not enforced inside the AIR (the row doesn't exist as a trace cell), but it doesn't need to be: the verifier's `(x_A, y_A)` is the affine answer, and the cancellation in §3.6's derivation already assumes $F, G \neq 0$ in $\mathbb{F}_p$ (the HWCD non-exceptional condition), which is the closure-equivalent property at the affine layer.

### 6.3 Hostile witness: on-curve but wrong-subgroup point

A point in the small torsion subgroup (order $\le 8$). $[s]B$ already lands in the prime-order subgroup because $s \equiv 0 \pmod 8$ kills the cofactor. So even if an attacker substituted a torsion point at an intermediate row, the final result is still a prime-order subgroup point. But the *value* would differ from the expected $[s]B$ — and the public-input binding $y_A = Y_{256}/Z_{256}$ ties the trace to the honest answer.

**Conclusion:** as long as boundary constraints (row 0 = identity, row 256 = pub-input) hold and the per-row formulas are enforced, an attacker has no degree of freedom to insert a wrong-subgroup point that still produces the correct boundary values.

### 6.4 Hostile witness: wrong quotient in non-native multiplication

A standard schoolbook+quotient gadget is sound iff the range check on $q$ is tight. Loose range checks let an attacker substitute $q' = q + p$, producing the same residue but breaking integer-equation linearity. Defense: range-check $q$ to its minimal bound (computed from $a, b < p$).

### 6.5 Constraint-removal sweep

**Implemented.** [`Ed25519Air`](../libs/mopro/plonky3-adapter/src/ed25519_air/air.rs) carries a `constraint_mask: ConstraintMask` field with a per-family `bool` toggle. The default mask is all-enabled; tests in [`coverage_tests.rs`](../libs/mopro/plonky3-adapter/src/ed25519_air/coverage_tests.rs) construct partial masks to isolate one family at a time.

The procedure for each constraint family $G$:

1. Construct a corrupted trace whose corruption is uniquely caught by $G$ (a *value-preserving in-column swap* between two rows, so the global LogUp range-check multiset stays intact and the only catcher is $G$'s per-position closure).
2. Run `prove_batch` with `constraint_mask::G = false`.
3. Assert the run is **accepted** (= $G$ was the unique catcher; disabling it lets the corruption through).

If step 3 fails (the run is still rejected), some other family also catches the corruption. Two cases are documented as "joint catchers" in `coverage_tests.rs` because the cooperative mutation that would isolate the audited family requires re-running the trace generator with a non-binary witness (effectively, computing a fractional scalar multiplication), not a single-cell or single-column swap:

- **`scalar_bit_boolean`** is co-defended by `table_entry_mux`: setting `scalar_bit = 2` simultaneously violates the boolean check and the mux equation `muxed = identity + bit · (precomp - identity)`. The algebraic argument that boolean is load-bearing — without it, an attacker would commit a fractional-scalar trace and the boundary mul `x_A · G ≡ E` would catch the off-curve result — is documented inline in `coverage_tests.rs`.
- **`initial_accumulator_boundary`** is co-defended by the linear-mod chain at row 0: any single-cell corruption of the row-0 accumulator misaligns `Y - X` (read by `linear_modular_chain`) with the committed `y_minus_x_reduced` (which trace gen wrote based on the honest accumulator). Coordinated multi-cell mutations would re-align both, but this requires re-running trace gen with a non-identity starting point.

For the eight families that admit a clean swap-based isolation (`scalar_clamping`, `table_entry_mux`, `mul_a`, `mul_b`, `mul_c`, `output_mul_transitions`, `linear_modular_chain`, `output_mul_last_row_boundary`), the sweep runs the disable-then-corrupt cycle and asserts acceptance — confirming each is load-bearing for at least one specific corruption.

A "honest trace under all-disabled mask" sanity test is also included in `coverage_tests.rs` to confirm the toggle mechanism itself does not introduce false rejects.

---

## 7. Test plan

### 7.1 Vectors

- **RFC 8032 §7.1**: 4 ed25519 test vectors (TEST 1, 2, 3, 1024) implemented in [`nist_tests.rs`](../libs/mopro/plonky3-adapter/src/ed25519_air/nist_tests.rs). Each vector pins a `(secret_key, public_key)` pair where the public key is the canonical compressed form of $A = [s] B$, with $s$ derived from `secret_key` per RFC 8032 §5.1.5. For each vector we run the trace generator and assert that compressing the final accumulator produces exactly the published public key. On TEST 1 we additionally drive the full `prove_batch`/`verify_batch` pipeline.
- **Wycheproof `ed25519_test.json`**: **not implemented; out of scope.** Wycheproof is a *signature verification* test suite — its vectors flag adversarial signatures (small-subgroup `R`, malformed encodings, etc.) where the verifier must reject. Our AIR is a *key-derivation* primitive (`s ↦ [s] B`); it does not parse signatures. Furthermore, RFC 8032 clamping forces $s \in [2^{254}, 2^{255})$ before the AIR sees it, so the wycheproof edge-case scalars (`s = 0`, `s = ℓ`, etc.) are unreachable inputs for our boundary anyway. Wycheproof belongs at the EdDSA-verification layer that *consumes* this AIR's public output, not inside the AIR itself.
- **Independent vectors**: generated by `curve25519-dalek` in a 64-trial seeded fuzz loop ([`generation::tests::random_fuzz_clamped_scalars_match_dalek`](../libs/mopro/plonky3-adapter/src/ed25519_air/generation.rs)), plus three hand-picked clamped scalars (`scalar_one_yields_base_point`, `random_clamped_scalar_matches_dalek`, `another_clamped_scalar_matches_dalek`).

### 7.2 Test files

Mirror SHA-512 layout:

- [`nist_tests.rs`](../libs/mopro/plonky3-adapter/src/ed25519_air/nist_tests.rs) — RFC 8032 §7.1 vectors, cited verbatim with byte literals matching the RFC's hex blocks.
- [`soundness_tests.rs`](../libs/mopro/plonky3-adapter/src/ed25519_air/soundness_tests.rs) — witness-mutation tests proving every cell is covered by at least one constraint. Each test mutates one cell (or one public-value entry), runs `prove_batch`, and asserts rejection.
- [`coverage_tests.rs`](../libs/mopro/plonky3-adapter/src/ed25519_air/coverage_tests.rs) — constraint-removal sweep (§6.5), one test per constraint family, using the `ConstraintMask` toggle mechanism.

Plus shared helpers: [`prove_verify_helpers.rs`](../libs/mopro/plonky3-adapter/src/ed25519_air/prove_verify_helpers.rs) (build batched inputs, extract LogUp send events) and [`test_helpers.rs`](../libs/mopro/plonky3-adapter/src/ed25519_air/test_helpers.rs) (compress an extended-Edwards point to canonical 32-byte form for cross-checking against dalek / RFC vectors).

### 7.3 Cross-validation

Implemented:

- **vs curve25519-dalek**: 64-trial random-scalar fuzz + RFC 8032 §7.1 test vectors. Trace's compressed final accumulator matches dalek bit-by-bit on every clamped scalar tested.

Deferred to [`docs/ed25519-reference-comparison.md`](ed25519-reference-comparison.md) (written after v1 implementation passes its own tests, per the implement-first-compare-after workflow rule):

- Constraint-shape comparison against SP1 (`crates/curves/src/edwards/`), plonky2-ed25519 (`src/curve/`, `src/gadgets/`), cairo-vm-ed25519 (`ed25519_ec.cairo`, `reduce.cairo`), and halo2-ecc-bigint (`mul_no_carry.rs`, `carry_mod.rs`).

---

## 8. File layout

Mirror SHA-512:

```
libs/mopro/plonky3-adapter/src/ed25519_air/
    mod.rs                      # public re-exports, top-level docs
    constants.rs                # base point B, curve constant d, limb sizing,
                                # MUL/LINEAR carry offsets, public-value layout consts
    columns.rs                  # Ed25519Cols<T> + Ed25519PreprocessedCols<T> structs
    field.rs                    # FieldLimbs (32 × 8-bit) + add/sub/mul/invert
    point.rs                    # PointRepresentation (extended Edwards) + HWCD mixed-add +
                                # to_affine
    mul_witness.rs              # off-circuit quotient + per-position carry computation
                                # (production: used by trace generator)
    precomputed_base_multiples  # the 256 [2^t]B table entries (build-time constant)
    air.rs                      # impl<F: Field, AB: AirBuilder> Air<AB> for Ed25519Air —
                                # the constraints, the LookupAir sends, the constraint mask
    generation.rs               # build trace from witness scalar s; compute A = [s]B in
                                # extended coords; recover affine for boundary mul witnesses
    test_helpers.rs             # cfg(test) only: compress() for cross-check against dalek
    prove_verify_helpers.rs     # cfg(test) only: build_batched_inputs, extract LogUp events
    nist_tests.rs               # cfg(test) only: RFC 8032 §7.1 vectors
    prove_verify_tests.rs       # cfg(test) only: positive prove/verify integration tests
    soundness_tests.rs          # cfg(test) only: witness-mutation soundness sweep
    coverage_tests.rs           # cfg(test) only: constraint-removal sweep (§6.5)
```

---

## 9. Decisions

### Locked

| Decision | Choice | Rationale |
| --- | --- | --- |
| Operation | $A = [s]B$, fixed-base scalar mult | Recovery flow needs only this; signature verification not in scope |
| Field representation | **32 × 8-bit limbs, little-endian** | BabyBear soundness margin: per-position sum $\le 2^{21} \ll p_{\mathrm{BB}} \approx 2^{30.91}$. (Earlier 16 × 16-bit choice failed this analysis; see §3.2 update note.) Matches SP1 / OpenVM. |
| Multiplication shape | Schoolbook + witnessed quotient + per-digit carry | Conceptually simple, locally verifiable, no global magnitude bookkeeping |
| Coordinates | Extended Edwards $(X, Y, Z, T)$ | Standard for HWCD formulas; no inversions in inner loop |
| Scalar mult algorithm | LSB-first 1-bit-per-row, fixed table $R_t = [2^t] B$ as preprocessed columns | Smallest per-row constraint set; fixed loop length; uniform constraint shape |
| Output binding form | **2-mul cancelled affine: $x_A \cdot G \equiv E$ and $y_A \cdot F \equiv H \pmod p$** | Half the muls and half the public-value cells of the textbook 4-mul $(X, Y, Z, T)$ binding. See §3.6. |
| Public-value range checks | Once-per-proof gated LogUp send via `is_public_value_send_row` preprocessed indicator | Closes the standard textbook gap (per-position closure participants must be range-checked) without adding 16 k events to the bus. |
| Closure $T \cdot Z = X \cdot Y$ | Implicit from the four output-mul transitions; **no separate constraint** | Hisil–Wong–Carter–Dawson 2008 §3 Theorem 3.1: HWCD update preserves the auxiliary-coordinate identity algebraically. Saves 1 mul per row. See §6.2. |
| Cofactor handling | Enforced via scalar clamping ($s_0 = s_1 = s_2 = 0$) | Cofactor multiplication absorbed into the witness constraint; no separate `[8] *` step |
| Constraint-removal sweep | `Ed25519Air::constraint_mask` per-family toggle + `coverage_tests.rs` | One test per family confirms each is load-bearing. See §6.5. |

### Open (post-v1 optimizations)

1. **Windowed scalar mult**. 4-bit windows × 64 windows would replace 256 single-bit additions with 64 windowed additions plus a 16-entry per-window table. Plonky2-ed25519 uses this. Defer until v1 baseline numbers are known.

2. **CRT-style non-native multiplication**. Verify the integer identity $a b - q p - r = 0$ jointly mod the native field $F$ and mod $2^{nk}$, instead of per-digit carry tracking. Roughly halves cell count per multiplication. Pattern documented in [`references/ed25519/halo2-ecc-bigint/`](../references/ed25519/halo2-ecc-bigint/) and analyzed in [`references/ed25519/SKIM.md`](../references/ed25519/SKIM.md). Pushes the limb-size optimum higher; needs separate soundness proof. Defer until v1 baseline numbers are known.

3. **Reference comparison.** Written in [`docs/ed25519-reference-comparison.md`](ed25519-reference-comparison.md) after the v1 implementation passed its own tests, per the implement-first-compare-after workflow rule.
