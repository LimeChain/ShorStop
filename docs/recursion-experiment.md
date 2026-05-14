# Layer-1 recursion spike — experiment + cost

Branch `feat/plonky3-recursion`.

## What we ran

A single layer of recursion over the BIP-39 → Solana batch-stark proof:

1. Build a recursive verifier *circuit* with Plonky3-recursion
2. Execute it on the inner proof, then outer-prove the resulting traces with `BatchStarkProver`.

Test: [`bip39_layer1_recursion_spike`](../libs/mopro/plonky3-adapter/src/recursion_layer1.rs)
(ignored; run with `cargo test -p plonky3-adapter --lib bip39_layer1_recursion_spike -- --ignored --nocapture`).

The flow mirrors upstream
`recursion/tests/fibonacci_batch_stark_prover_zk.rs::test_batch_verifier_zk_hiding_fri`:

1. Load inner artifact from [`benchmarks/proofs/bip39_to_solana.proof.bin`](../benchmarks/proofs/bip39_to_solana.proof.bin) (24 MB).
2. `BatchStarkVerifierInputsBuilder::allocate` + `verify_batch_circuit` →
   recursive verifier circuit.
3. `runner.run` over the inner proof → witness traces.
4. `BatchStarkProver::prove_all_tables` on those traces with a deliberately
   weaker, *non-hiding* outer FRI (the inner is already ZK; the outer commits to
   traces whose inputs are uniformly random in the inner witness — eprint
   2024/1037 Lemma 3).

### Inner proof being verified

| field                        | value                                            |
| ---------------------------- | ------------------------------------------------ |
| field                        | BabyBear                                         |
| PCS                          | `HidingFriPcs` over `MerkleTreeHidingMmcs`       |
| hash                         | Poseidon2 D4Width16                              |
| inner config                 | `log_blowup=1`, num_queries from `make_config()` |
| AIRs                         | 11                                               |
| MMCS opening ops in verifier | 22 386                                           |
| serialized size              | 24 MB                                            |

### Outer (recursive) config

Permissive on purpose for an exploratory size/cost run, not production soundness:

```text
OUTER_LOG_BLOWUP      = 1
OUTER_NUM_QUERIES     = 16
OUTER_QUERY_POW_BITS  = 0
TablePacking          = (1, 128) + horner_pack_k=8
                        + recompose lanes = 4
                        + recompose_with_coeff_lookups lanes = 4
```

## Verifier-circuit shape

After the local fix to the upstream `MulAddFusion` ordering bug
(see [`MulAddFusion-Issue.md`](../libs/mopro/plonky3-adapter/src/MulAddFusion-Issue.md)
and `project_recursion_dangling_widx`):

| metric            | value         |
| ----------------- | ------------- |
| witness slots     | 25 076 038    |
| build time        | a few seconds |
| `runner.run` time | ~3 s          |
| MMCS op count     | 22 386        |

This is the largest circuit we have built in this project by ~2 orders of
magnitude — the inner BIP-39 -> Solana batch-stark trace stack tops out around the
low millions of cells per AIR, and recursion blows that up into a single
25 M-slot circuit because every MMCS query / Poseidon2 compression / opening
recomposition has to be re-derived in-circuit.

## Outer-prove cost — OOM

Hardware: **Apple M2 Pro, 16 GB unified memory, 10 cores** (macOS 26).

`BatchStarkProver::prove_all_tables` over the 25 M-slot verifier circuit was
**OOM-killed** before producing a proof. Peak RAM exceeded the 16 GB
physical budget; the OS killed the process before we could record a precise
high-water mark. We do not yet have a wall-clock prove time or a final proof
size for this run.

For calibration, the *inner* proof (BIP-39 → Solana, 14 AIRs, full pipeline)
peaks at ~3.92 GB on the same laptop (see `project_pipeline_bench`). The
recursive verifier circuit is ≈6–7× the witness count of the inner circuit,
and the outer prover allocates trace + extended trace + commitments for *every*
NPO table (Poseidon2 + Recompose) plus the ALU table, so a >4× blow-up in peak
RAM is consistent with what we saw.

## What this confirms / what it doesn't

Confirmed:

- Plonky3-recursion can express the verifier for our existing pipeline
  end-to-end (11 AIRs, hiding FRI + MerkleTree MMCS, Poseidon2). No
  architectural blocker.
- The MulAddFusion fusion-ordering bug is real and at-scale — without the patch,
  `runner.run` panics with `WitnessNotSet { WitnessId(25 046 369) }` out of
  `25 076 038` slots. Patched build runs cleanly in ~3 s.

Not yet confirmed:

- End-to-end recursive prove on this hardware (OOM).
- Recursive proof size, prove wall time, verify wall time.

## Paths forward (not yet attempted)

- **Shrink the inner circuit before recursing:** Not feasible, circuits are already minimal
- **Smaller outer config:** Already at `log_blowup=1`, `num_queries=16`. Not
   much further to go on parameters without sacrificing soundness margin we
   need to re-derive.
- **Bigger machine:** 32–64 GB RAM should be enough headroom to at least *measure*
   the cost ceiling before optimizing.
- **Split-and-aggregate:** Recurse over chunks of the inner AIRs separately
   and aggregate, instead of one monolithic 25 M-slot verifier. Requires an entire rework of the circuits to drop LogUp constraints. This would require several days of refactoring. Additionally, expressing the LogUp constraints as regular columns would likely increase the proving time and RAM (and maybe even the proof size) further, which defeats the purpose and offsets the potential gains. Not feasible.
