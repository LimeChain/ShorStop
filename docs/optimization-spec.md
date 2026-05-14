# Plonky3 Pipeline Optimization Spec

This document defines potential changes to minimize the proof size and verifier time, to make verifying the proofs feasible to run in a blockchain precompile/syscall.

## Goals and non-goals

**Goals.**

1. Cut leaf proof size by ≥10× before recursion. The number of leafs is the driving factor for the verifier cost.
2. Make the leaf proof recursion-friendly (FRI hash is arithmetization-friendly).
3. Produce a single recursive proof small and fast enough to consider on-chain
   verification.

**Hard constraint.** PQ-soundness is preserved at every phase. The only
hash swap is Keccak → Poseidon2 (Phase 3); both are PQ-secure under standard
assumptions. No KZG, no Groth16, no any SNARK wrap.

## Tall-thin SHA-512 AIR refactor

### Motivation

The current `Sha512Cols` ([sha512_air/columns.rs:74-128](../libs/mopro/plonky3-adapter/src/sha512_air/columns.rs#L74-L128))
packs all 80 rounds into one row, yielding ~20,472 columns. Each FRI query
opens one leaf per committed matrix, where leaf size is proportional to row
width. With ~50 queries × 3 commitments (trace, perm, quotient) × 20,472 ≈
3M field-element openings per proof, **leaf transmission and hashing dominate
both proof size and the cost of any future recursive verification of those
openings**.

The AIR currently has zero transition constraints
([columns.rs:75](../libs/mopro/plonky3-adapter/src/sha512_air/columns.rs#L75)) —
all 80 round structs live in one row, related by single-row constraints over
indexed fields. This is an *intentional* design choice in the current spec
(see [`sha512-spec.md`](sha512-spec.md) §5) but it is not load-bearing for
soundness; the same constraints can be expressed as transitions over an 80-row
window with a per-row round counter.

### Target shape

- **One SHA-512 round per row.** A complete compression occupies 80 consecutive
  rows. A trace of `N` compressions occupies `80 · N` rows (rounded up to the
  next power of two as today, with the existing preprocessed selector pattern
  gating real-vs-padding).
- **Per-row width:** target ~250-400 columns. The exact count is determined
  by the implementer following the column-discipline rules below; the
  expected order of magnitude is one `Sha512RoundCols` (~36 cols) plus the
  per-round message-schedule slot, plus the small carry chains and selectors
  needed for transitions.
- **Total trace cells per compression:** within ±20% of the current ~1.6M
  cells (20,472 × 80 padded). Cell count is conserved up to constant factors;
  the win is in *shape*, not *area*.

In sha512_air/columns.rs:88, a_chain is an array of 84 entries, all sitting in one row:

```txt
a_chain  = [ chain[0], chain[1], chain[2], chain[3], chain[4], chain[5], ..., chain[83] ]
            └──────── H_in (reverse) ────────┘  └───── a'_0, a'_1, ..., a'_79 ─────┘
```

At round t, the constraint reads working vars by index arithmetic into the chain:

a = chain[t+3], b = chain[t+2], c = chain[t+1], d = chain[t]
a'_t (newly computed) is written to chain[t+4]
So all 84 entries coexist in a single row. The chain stores the entire history of the a-side working variable across all 80 rounds.

Total cost: 84 × 64 bits = 5,376 columns for a_chain alone (and another 5,376 for e_chain).

The window (new tall-thin design)
a_window is an array of only 4 entries, in EVERY row:

```txt
a_window = [ window[0], window[1], window[2], window[3] ]
              = d         = c         = b         = a
```

At row r (= round t), the round constraint reads:

a = window[3], b = window[2], c = window[1], d = window[0]
The window holds only the 4 most recent chain values — exactly the ones round t needs. The older values (chain[t-1], chain[t-2], ...) are gone; they were consumed by previous rounds and are no longer referenced.

Per-row cost: 4 × 64 bits = 256 columns. The 5,376 cols of chain history are replaced by 256 cols of "current window," replicated across 80 rows.

### Constraint structure

The compression is now a transition system over 80 rows, with the round
counter `t ∈ {0, ..., 79}` exposed either as a preprocessed counter column
or as a one-hot selector. Selector choice is the implementer's; both
preserve degree.

**Required constraint families** (each gated by the row's round selector
where applicable):

1. **Round-step transition** — `(a, b, c, d, e, f, g, h)_{t+1}` is a
   well-formed function of `(a, b, c, d, e, f, g, h)_t`, the round constant
   `K_t`, and the message word `W_t`. Currently this is single-row over
   indexed `a_chain[t]` / `e_chain[t]`; the refactor makes it a transition
   over `local.a / e / ... / next.a / e / ...`.
2. **Message-schedule transition** — for `t ∈ {16, ..., 79}`,
   `W_t = σ_1(W_{t-2}) + W_{t-7} + σ_0(W_{t-15}) + W_{t-16} mod 2^64`.
   In a tall-thin layout, `W_{t-2}, W_{t-7}, W_{t-15}, W_{t-16}` live on
   non-adjacent earlier rows. Either (a) carry the W-window across rows
   (16 W-values × 64 bits = 1024 columns, breaks the "narrow" target), or
   (b) lookup-bind the historical W values via a small intra-AIR LogUp.
   Option (b) is preferred; the multiplicity column is degree 1.
3. **Boundary constraints** — at `t = 0`, the chaining state equals
   `h_in` (input). At `t = 79`, the chaining state plus `h_in` equals
   `h_out` (output) modulo 2^64.
4. **Range / boolean** — bit columns remain boolean; carry columns
   remain in `{0, 1}` or `{0, 1, 2}` per the existing add-2 / add-3
   discipline (see [`sha512-spec.md`](sha512-spec.md) §6).

**Constraint degree budget.** All constraints must remain at degree ≤3,
preserving `log_blowup = 1` (per [`project_air_constraint_degree`](../.claude/projects/-Users-danielhalachev-ShorStop/memory/project_air_constraint_degree.md)
memory and the working budget). The round-step transition and the
W-schedule lookup are both expressible at degree 3 with intermediate
columns; if the implementer finds a constraint family that cannot fit,
escalate before raising blowup.

### Results

Reshaping the SHA-512 circuit was implemented, but the results were very poor. The increased number of rows in the constraint matrix led to an explosion in RAM usage that made proving on a personal computer borderline impossible. Verification time and proof size also increased. Negative returns throughout.

## PBKDF2 sequential chain (`Sha512ChainedAir` fork)

### Motivation

After Phase 1, the PBKDF2 SHA-512 instance is `4096 compressions × 80 rows ≈
328k rows` of one shared `Sha512Air`. Cross-AIR coupling between this AIR
and `Pbkdf2HmacAir` is currently mediated by the `sha512_compressions`
LogUp bus, sending tuples of (`h_in`, `block`, `h_out`) — 128 field elements
per send, 4096 sends per proof. The bus exists because `Sha512Air` is
designed as a pure compression oracle; the calling AIRs supply `h_in` and
`block` and lookup the resulting `h_out`.

**The PBKDF2 instance does not need this generality.** PBKDF2 is a
sequential chain: each iteration's `h_in` is structurally derived from the
previous iteration's `h_out` (through ipad/opad keying and HMAC framing).
Laying out the PBKDF2 SHA-512 trace so that this dependency is **adjacent
in row order** lets a degree-1 transition replace the LogUp bus for
4096 sends.

### Approach

Fork `Sha512Air` into `Sha512ChainedAir`, used **only** by the PBKDF2
SHA-512 instance. The keysched and SLIP-10 instances continue to use the
unchained `Sha512Air`. Justification: the SLIP-10 chain is short (5 steps)
and the cost of restructuring its row layout outweighs the LogUp savings;
keysched is fixed-size and its bus traffic is negligible.

The chained variant adds two things on top of the post-Phase-1 `Sha512Air`:

1. A row-pair structure: row `2k` is the inner SHA of PBKDF2 iteration `k`;
   row `2k+1` is the outer SHA of iteration `k`. (Each row is itself an
   80-row block in the tall-thin layout, so the per-iteration block is
   `2 × 80 = 160` rows.)
2. Boundary transitions tying `next.block[0..64] == local.h_out` for the
   inner→outer transition within an iteration, and tying the next
   iteration's inner-SHA `block` portion to the previous iteration's
   outer-SHA `h_out`.

The `sha512_compressions` LogUp bus on this AIR instance is **removed
entirely**. The corresponding receive side in `Pbkdf2HmacAir` is also
removed. The bus continues to exist for the keysched and SLIP-10
instances.

### Results

Not conducted. The SHA-512 circuit refactor proved that reshaping the circuit reduced performance.

## Poseidon2 FRI hash (recursion precondition)

### Motivation

The Plonky3-recursion crate's verifier circuits are built using
`enable_poseidon2_perm()` and depend on `p3-poseidon2-circuit-air`. There
is **no Keccak-circuit-air** in the workspace
([Plonky3-recursion @ 834a3f7](https://github.com/Plonky3/Plonky3-recursion/tree/834a3f7)).
Consequently, recursing a Keccak-FRI'd inner proof requires either
(a) writing a Keccak-circuit-air from scratch (months of work, off the
upstream optimization path) or (b) switching the inner FRI hash to
Poseidon2.

(b) is the chosen path. Cost is known from the existing `feat/plonky3-poseidon2`
branch: ≈2× regression on prove time and RAM, no on-chain verifier impact
(the leaf is no longer the on-chain artifact; the recursive proof is).

### Implementation

The Poseidon2 swap is mostly a config change in
[`lib.rs`](../libs/mopro/plonky3-adapter/src/lib.rs) — see the existing
`feat/plonky3-poseidon2` branch for the diff:

- `type Perm = Poseidon2BabyBear<16>` (or `Poseidon2KoalaBear<16>` if Phase 3.1 fires)
- `type FieldHash = PaddingFreeSponge<Perm, 16, 8, 8>`
- `type MyCompress = TruncatedPermutation<Perm, 2, 8, 16>`
- `type Challenger = DuplexChallenger<Val, Perm, 16, 8>`

The AIRs themselves are field-agnostic w.r.t. the FRI hash, so no AIR code
changes. Only the `StarkConfig` type and any test fixtures that hard-code
the Keccak digest size need updating.

### 5.3 Cost model

For the recursion verifier circuit cost (Phase 4), Poseidon2-in-circuit
invocations dominate. Estimating count:

`recursion_poseidon2_invocations ≈ num_queries × num_commitments × leaf_field_elts / RATE`

Where:

- `num_queries ≈ 50` (current Plonky3 default at log_blowup=1, ~100-bit security)
- `num_commitments = 3` (trace, perm, quotient)
- `leaf_field_elts` = sum of widths at the largest height
- `RATE = 8` (Poseidon2 sponge rate)

Pre-Phase-1 leaf width (SHA-512 dominates at ~20k cols):
`50 × 3 × 20,000 / 8 ≈ 375,000` Poseidon2 invocations in the recursion verifier.

Post-Phase-1 leaf width (~300 cols):
`50 × 3 × 300 / 8 ≈ 5,600` Poseidon2 invocations.
 recursion compatibility — the
recursion crate supports both fields.

### 5.5 Files affected

- [`lib.rs`](../libs/mopro/plonky3-adapter/src/lib.rs) — `make_config()` and the type aliases for `Perm`, `FieldHash`, `MyCompress`, `Challenger`.
- [`bench_split.rs`](../libs/mopro/plonky3-adapter/src/bench_split.rs) — re-baselines under the new config.
- New: `BenchmarksPlonky3-poseidon2.md` recording the regression vs Keccak.

### 5.6 Acceptance gates

1. All `cargo test --lib` tests pass in debug mode.
2. Pipeline round-trip succeeds.
3. Pipeline benchmark recorded; ≤2.5× regression on prover time vs the
   end-of-Phase-2 Keccak baseline (allows for the 2× expected swap cost
   plus 25% headroom).
4. Proof artifact format remains backwards-incompatible with Keccak proofs
   in a documented way (no silent acceptance of mixed-hash artifacts).

---

## One-layer recursion via Plonky3-recursion

### Motivation

The leaf proof at end of Phase 3 is on the order of 4-10 MB (Phase 1
shrinkage) with Poseidon2 FRI commits. Wrapping this in a single recursive
layer compresses the proof by another factor (the recursive proof's
own FRI commitment to its verifier-circuit trace). Target: ≤1 MB.

### Approach

Use [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion)'s
unified API directly:

```rust
let input = RecursionInput::BatchStark {
    proof: &your_batch_proof,
    airs: &chain_airs,
    public_inputs: pvs.clone(),
    common_data: prover_data.common.clone(),
};
let backend = FriRecursionBackend::new(poseidon2_config);
let params = ProveNextLayerParams { table_packing, use_poseidon2_in_circuit: true };
let (verification_circuit, verifier_result) = build_next_layer_circuit(&input, &config, &backend)?;
let output = prove_next_layer(
    &input,
    &verification_circuit,
    &verifier_result,
    &config,
    &backend,
    &params,
)?;
```

### Results

Tested on branch `feat/plonky3-recursion`. Prover and verification time nearly doubled. So did RAM. Experiment was cancelled, when the recursion experiment led to consistent OOM.

## Other Considered Opportunities

Documented here so they are not discussed again in the future:

- **Aggregation across multiple recovery proofs.** Single-user recovery is
  the v1 use case; aggregation is a server-side optimization that doesn't
  affect the proof's structure. Neither fits into memory.
- **Mersenne31 + circle-FFT.** Field switch with potential 1.3-1.5× win,
  but requires a Plonky3 fork or upstream PR coordination. Not feasible in v 0.5.2 of Plonky3.
- **Removing Ed25519 from the circuit.** The Bitcoin thread's analogous
  trick does not apply (Solana's derivation path is fully hardened).
