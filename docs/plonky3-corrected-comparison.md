# Corrected Plonky3 comparison

## Result

This comparison measures the same corrected ShorStop derivation and proof workload with Plonky3 0.5.2 and 0.8.0.
The 0.5.2 build uses corrected source at `c5b73c4`, its historical lockfile, and a native API compatibility port; the candidate uses exact Plonky3 `=0.8.0` dependencies.
Both builds use the same corrected computation, fixtures, private links, trace padding, production work factor, security profile, and resource limits.
The measured difference therefore compares these two engine builds on that shared computation, including the recorded native API compatibility changes.
It does not compare the corrected computation with the older uncorrected baseline.

Both versions completed proving and fresh-process verification at `c = 1`, `16`, and `2048`, and both accepted proofs against independently expected Solana addresses.
Each version passed 20 focused checks and four adversarial proof checks.
The runner passed 11 checks, and four mobile source-account Node checks passed before the Docker pause; no full mobile build was run.

**The derivation and functional benchmarks work, but these results do not establish secure zero knowledge.**
Native global lookup totals still reveal private information, and remediation remains unresolved and deferred.

## Measurements

Values below are medians from three subsequent fresh-process trials after independent preflight; preflight trials are excluded.
The runs were serial and alternated engine order.

| PBKDF2 iterations | Engine | Prove API (s) | Verify API (s) | Proof size (MiB) |
| ---: | --- | ---: | ---: | ---: |
| 1 | 0.5.2 | 10.213 | 0.623 | 33.625 |
| 1 | 0.8.0 | 8.640 | 1.282 | 25.200 |
| 16 | 0.5.2 | 15.461 | 0.614 | 33.626 |
| 16 | 0.8.0 | 8.177 | 1.278 | 25.192 |
| 2048 | 0.5.2 | 33.136 | 0.649 | 33.625 |
| 2048 | 0.8.0 | 32.137 | 1.300 | 25.192 |

At the production workload of 2,048 iterations, the 0.8.0 build's median proving time was about 3% lower, while median verification took about twice as long.
The proof was about 25.08% smaller, from 35,259,103 to 26,415,832 bytes.
The three 0.5.2 proving trials ranged from 30.36 to 48.12 seconds, while the 0.8.0 trials ranged from 32.10 to 32.53 seconds; these are small samples and the comparison is noisy.

| Prover process peak at 2,048 iterations | 0.5.2 | 0.8.0 |
| --- | ---: | ---: |
| Peak RSS | 7.11 GiB | 7.07 GiB |
| Peak Darwin physical footprint | 7.95 GiB | 8.12 GiB |

These are `/usr/bin/time -l` process-level peaks; process-group RSS and Darwin footprint were monitored separately for enforcement.
The 0.8.0 footprint was about 2.23% higher, so these results do not show an out-of-memory improvement.
Verifier public setup at 2,048 iterations was 0.318 seconds for 0.5.2 and 0.820 seconds for 0.8.0; verification batch time was 0.285 and 0.441 seconds, respectively.

The `c = 1` and `c = 16` workloads also prove and verify successfully, but their small traces are padded to at least 256 rows.
Padding dominates those low-iteration measurements, so they are not substitutes for the production-workload comparison.

## Measurement conditions and evidence

Both builds used Rust 1.95.0, release optimization level 3, thin LTO, one codegen unit, no `RUSTFLAGS`, and serial execution.
The profile used BabyBear, degree-four extension challenges, Keccak, hiding FRI/MMCS, `log_blowup = 3`, `log_final_poly_len = 0`, `max_log_arity = 1`, 78 queries, commitment PoW 0, query PoW 24, and four random codewords.
The build feature audit recorded `p3_maybe_rayon`, `p3_fri`, `p3_batch_stark`, and `plonky3_adapter` as empty feature arrays for both versions.

Each process had a 600-second limit and process-group limits of 10 GiB RSS and 10 GiB Darwin physical footprint, including compressed memory.
The Docker stop checks were confirmed before measured timing began.
The host snapshots and receipts are the evidence for the recorded environment; operating-system caches were not cleared, and no broader claim about absence of other host activity is made.
Each one-trial driver invocation labels its trial “cold,” but the report uses the three subsequent fresh-process trials rather than preflight.

The corrected relation and its separate byte-bound and trusted-public-preprocessing fixes are recorded in commits `d54b9f6`, `9519f1d`, and `8aa6d6f`; the explicit RNG-stream follow-up is `59afd62`.
The older source commit `e7692712c601814d03acc5b638e0a15962f50452` used the wrong derivation and exposed secret fields.
The historical [Plonky3 0.8.0 upgrade report](plonky3-upgrade-0.8.0.md) measures that uncorrected computation and is not comparable to this corrected pair.

## Reproduction records and limits

The ignored result package is at [`benchmarks/plonky3-corrected-2026-11-29/`](../benchmarks/plonky3-corrected-2026-11-29/).
The portable aggregate is [corrected-summary.json](benchmarks/plonky3-corrected-summary.json) and [corrected-summary.csv](benchmarks/plonky3-corrected-summary.csv).
The result package retains raw receipts, build and driver identities, focused and adversarial outputs, independent fixtures, measurement schedule, and proofs.

The comparison establishes functional derivation and native proof acceptance for the recorded fixtures and configurations.
It does not establish a complete cryptographic or AIR audit, secure zero knowledge, cross-engine artifact compatibility, on-chain verification, transaction submission, blockhash freshness, or a full mobile build.
