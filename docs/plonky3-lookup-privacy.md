# Optimized Plonky3 circuit with private lookups

The current Solana adapter combines all four candidate-E circuit improvements with the unchanged upstream Plonky3 lookup privacy fix at commit `62b250308b405e4a03181f0884d55b504d1657f3`.
The optimized circuit is now the production implementation, identified by artifact version 9 and engine profile 801.
Rust and native API signatures are unchanged.

## Combined improvements

| Change | Implementation | Earlier individual result |
| --- | --- | --- |
| A | Merge the 23 small SHA-512 compressions into one padded sender; keep the large PBKDF2 sender separate. | Largest individual proof reduction and faster proving. |
| B | Omit unused SHA-512 main next-row openings and forward each inner AIR's declarations. | Smaller proofs; small timing differences. |
| C | Pack PBKDF2 HMAC message and output carriers as low-first 16-bit limbs. | Faster proving; little peak-memory improvement. |
| D | Recompute derived SHA-512 expressions from bit columns, retaining explicit top carries and reduction boundaries. | Smaller proofs and lower memory; slower verification by itself. |

The [historical circuit experiments](plonky3-circuit-experiments.md) measured each change separately and then all four together as candidate E.
Those measurements used the earlier engine with exposed lookup totals.
The table below measures the combined circuit on the upgraded private engine.
It does not attribute the combined gains to any one optimization.

## Fresh paired comparison

Both profiles use exactly the same upstream revision, Rust 1.99.0, complete 2,048-iteration computation, proof parameters, release configuration, and serial runner.
The unoptimized private profile 8 is a retained frozen executable with its original matching source snapshot; the optimized private profile 9 is built from the current source.
Each profile completed a cold trial and three subsequent warm trials, with profile order reversed between rounds.
The table gives warm medians and ranges; cold is excluded, and OS caches were not cleared.

| Measurement | Private unoptimized profile 8 | Private optimized profile 9 | Median change |
| --- | ---: | ---: | ---: |
| Prove API seconds | 32.54 [30.91–34.66] | 25.18 [24.25–26.71] | -22.63% |
| Verify API seconds | 1.671 [1.651–1.763] | 1.424 [1.406–1.434] | -14.78% |
| Proof MiB | 25.19 [25.19–25.19] | 16.53 [16.53–16.53] | -34.38% |
| Prover peak RSS GiB | 7.08 [7.04–7.42] | 6.63 [6.62–7.14] | -6.36% |
| Prover Darwin physical footprint GiB | 7.86 [7.79–8.23] | 7.33 [7.05–7.64] | -6.70% |

This comparison measures the combined circuit optimizations within the upgraded engine.
It does not isolate the cost of lookup masking from the other upstream changes or compiler changes relative to older benchmark reports.
Three warm samples are a small sample, and proof-of-work search adds timing variation.
The results describe this host, not Android or iOS performance.
Memory values are process-level `/usr/bin/time -l` peaks, while separate process-group RSS and Darwin physical-footprint monitoring enforced the limits.
Physical footprint includes compressed memory; these values are not heap-allocation measurements.

## Verification

The benchmark validation counts below refer to the original experiment workspace, which also contained Ethereum adapter work.
This three-PR Solana series excludes that unrelated code.
The [publication replay](benchmarks/plonky3-publication-validation.json) records the final PR source and all three passing Solana native host checks, including the full production round trip.
The complete 120-node adapter dependency graph matches the benchmark build; the independent source review found only formatting and security-comment changes outside the identical production pipeline and privacy regression module.

- All 70 adapter checks passed, including the complete candidate-E selection, independent address fixtures, SHA-512 vectors, symbolic degree-three checks, packing and complete-tuple checks, carry mutations, private-boundary mutations, selectors, padding, canonical preprocessing, and privacy/profile regressions.
- All six native host checks passed, including a full production proof and verification through the exported async functions against an independently expected Solana address and exact destination/blockhash values.
- Ten fresh prove/verify pairs passed in separate processes: two optimized smoke workloads at one and sixteen iterations, plus eight full-workload pairs across the two profiles.
- Every proof matched an independently calculated expected address, all ten retained pipeline artifacts passed hash checks, and repeated statements produced distinct proof bytes.
- The retained full native-API artifact was also rehashed.
- Independent source review found no material regression in the port; the dependency pins, private RNG path, preprocessing helpers, and lookup privacy regression module remain unchanged.

The public-data dictionary attack still recovers the exact fixture byte when only terminal offsets are disabled while the hiding PCS stays enabled.
With normal native masking, the same attack finds no matching candidate for synthetic bytes 0, 90, and 255.
The remaining privacy checks cover zero and one lookup-AIR cases, terminal presence, sum-preserving terminal redistribution, corrupted permutation openings, and the zero-challenge exception.
The full production Rust API fixture passed separately within the 70 adapter checks.

## Dependency, privacy, and artifact contract

All 16 direct and 22 resolved Plonky3 dependencies use the exact same Git revision.
The earlier source inspection found [upstream PR 2591](https://github.com/Plonky3/Plonky3/pull/2591) open and unmerged, and the pinned packages still declare version 0.8.0.
The complete commit hash identifies this upgrade.
There is no local protocol backport or vendor patch.

The former proofs published raw per-AIR lookup totals that depended on private values.
Upstream now commits private random accumulator offsets with zero total before sampling a terminal-mask challenge and publishes `real_sum + challenge * offset`.
For a nonzero challenge, the honest totals are uniform on the zero-sum space under the hiding-PCS and Fiat-Shamir assumptions.
Native lookup binding and conservation checks remain enabled.
The terminal fix adds no committed columns or opening points.

The computation remains full mnemonic derivation, PBKDF2-2048, SLIP-0010, SHA-512 expansion, Ed25519 multiplication, strict ranges, private wiring, and the public address/destination/blockhash statement.
The configuration keeps BabyBear, the quartic extension, Keccak, hiding PCS/MMCS, 78 queries, log blowup three, four random codewords, the 256-row minimum, existing PoW/folding settings, and serial execution.

Old artifacts must be regenerated for profile 9.
This includes profile 8, which used the same private engine with a different circuit layout, and historical engine-800 experiment profiles.
Header tests reject profiles 2 through 8 and the old engine before native decoding.
Native verification also rejects a retained old unmasked proof whose outer header has been retagged.

## Records and limits

The [structured result record](benchmarks/plonky3-lookup-privacy-summary.json) includes the pins, source and binary identities, checks, per-trial measurements, comparison medians, and artifact hashes.
The [initial unoptimized result](benchmarks/plonky3-lookup-privacy-unoptimized-summary.json) is preserved separately.
Raw receipts, frozen binaries, snapshots, retained proofs, and the serial reproduction orchestrator are under `benchmarks/optimized-privacy-2026-12-05/`.
The orchestrator uses the existing bounded supervisors: 900 seconds per build and 600 seconds per check/proof, with 10 GiB process-group RSS and physical-footprint limits.
The first selection attempt stopped before running tests because the old experiment's header-test name had changed; the mapping was corrected before the successful 70-check run.
No native check or measured proof failed.

The upstream construction permits a zero terminal-mask challenge with probability `1/|EF|`, approximately `2^-123.63` for this extension.
That event exposes bare totals, so the privacy guarantee is statistical rather than perfect.
The application retains the upstream rule unchanged.
Attack regressions and accepted proofs do not establish a formal end-to-end zero-knowledge audit or an end-to-end 128-bit security guarantee.
Native host validation does not establish a device build or generated-language FFI round trip.
See the [implementation spec](private-lookup-spec.md) and [decision record](private-lookup-decisions.md) for the contract and assumptions.
