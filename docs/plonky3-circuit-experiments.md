# Plonky3 circuit experiments

This note reports four independent circuit experiments against a corrected ShorStop baseline at commit `c5b73c4`.
The candidates preserve the 2,048-iteration PBKDF2 workload, the complete SLIP-0010 and Ed25519 relation, and the configured proof security settings.
The individual patches remain historical reproduction records.
The current adapter combines all four changes with the [upstream lookup privacy upgrade](plonky3-lookup-privacy.md) as artifact profile 9.
The measurements below describe the earlier engine and unmasked experiment profiles.

## Independent candidates and results

Each candidate starts from the same frozen source snapshot and is measured separately.
The table reports medians and ranges from the three warm trials only; the initial cold trial is excluded.
RSS and Darwin footprint are proving-process peaks in GiB, and proof size is in MiB.

| Variant | Change | Prove seconds | Verify seconds | Proof MiB | Peak RSS GiB | Darwin footprint GiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | Corrected `c5b73c4` source. | 26.96 [26.94–28.84] | 1.301 [1.300–1.305] | 25.19 [25.19–25.20] | 8.34 [8.15–8.48] | 8.49 [8.45–8.50] |
| A | Merge 23 small SHA-512 compression rows into one sender and remove one padded main matrix. | 24.44 [24.10–24.57] | 1.008 [0.977–1.021] | 18.43 [18.42–18.44] | 8.13 [8.03–8.13] | 8.10 [8.10–8.10] |
| B | Omit unused SHA-512 next-row main openings. | 26.64 [25.10–27.05] | 1.274 [1.274–1.280] | 24.25 [24.24–24.26] | 8.45 [8.37–8.48] | 8.45 [8.45–8.48] |
| C | Pack PBKDF2 HMAC message and output carriers as 32 low-first u16 limbs. | 24.35 [22.39–24.65] | 1.260 [1.254–1.266] | 24.88 [24.87–24.88] | 8.36 [8.30–8.44] | 8.45 [8.44–8.45] |
| D | Recompute derived SHA-512 expressions from bit columns, with explicit top carries and existing modular reduction boundaries. | 25.43 [24.79–27.75] | 1.408 [1.388–1.426] | 23.68 [23.67–23.69] | 7.97 [7.97–7.97] | 7.94 [7.94–7.94] |

A produced the largest proof-size reduction, from 25.19 MiB to 18.43 MiB, and lower median proving time.
Its median peak RSS and Darwin footprint were also lower than baseline, though the RSS ranges overlap.
B's timing differences are small relative to the trial spread.
C showed little or no peak-memory improvement despite its narrower PBKDF2 HMAC trace.
D reduced proof size and measured proving footprint, while its median verification time was slower than baseline.

Each candidate was measured separately, so do not sum its result with source estimates or results from other candidates.

## Validation and method

The baseline passed 51 focused checks and the full 2,048-iteration fixture.
A, B, C, and D passed 53, 53, 56, and 55 focused checks respectively, and each passed the full fixture.
Across the independent and combined runs, all 28 fresh prove and independent-verify pairs passed, and the proof artifacts plus recorded source, binary, and log identities passed integrity checks.

The build used Rust 1.95.0 and exact Plonky3 0.8.0 pins, with release optimization level three, thin LTO, one codegen unit, and no `RUSTFLAGS`.
The experiment kept 78 queries, log blowup three, extension degree four, and hiding enabled.
The cold round and three alternating-order warm trials were serial, with separate baseline and variant snapshots.
The official [NIST Secure Hashing test-vector archive](https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program/Secure-Hashing) provided the SHA-512 short- and long-message fixtures; their hashes are in [`plonky3-circuit-nist-fixtures.json`](benchmarks/plonky3-circuit-nist-fixtures.json).

To reproduce, create an empty baseline directory, run `git archive c5b73c4 libs/mopro scripts .gitignore | tar -x -C <baseline-dir>`, and make a separate copy for baseline and each single-variant patch.
Use the snapshot directory names from the manifests under `benchmarks/circuit-optimization-2026-12-05/`.
From the checkout root, apply exactly one candidate patch with `git apply --directory=<variant-dir> <variant.patch>` to each variant copy.
Restore the two verified NIST files under each snapshot's `references/sha512/nist/shabytetestvectors/` directory.
Place the portable runner, summarizer, manifests, and fixture record into that benchmark package as `run_experiments.py`, `summarize_experiments.py`, `experiment_manifest.json`, `experiment-combined-manifest.json`, and `nist-fixtures.json`.
Run the portable runner serially with a unique output directory, then retain its receipts and proof artifacts.
The portable [runner](benchmarks/plonky3-circuit-runner.py), [summarizer](benchmarks/plonky3-circuit-summarize.py), [source manifest](benchmarks/plonky3-circuit-source-manifest.json), [manifest](benchmarks/plonky3-circuit-manifest.json), [combined manifest](benchmarks/plonky3-circuit-combined-manifest.json), [summary](benchmarks/plonky3-circuit-summary.json), and [trials](benchmarks/plonky3-circuit-trials.csv) record the run inputs and results.
The independent patches are [A](benchmarks/plonky3-variant-a-small-sha.patch), [B](benchmarks/plonky3-variant-b-sha-current-only.patch), [C](benchmarks/plonky3-variant-c-packed-pbkdf2.patch), and [D](benchmarks/plonky3-variant-d-sha-inline.patch).
The combined [E patch](benchmarks/plonky3-variant-e-combined.patch) combines A, B, C, and D as artifact version 7.

## Limits and combined candidate E

Each measured variant has three warm samples, and proof-of-work search introduces timing variation, so small timing differences are not conclusive.
These results describe the recorded host and configuration and do not establish performance on other hardware.
These historical experiment profiles retain the unmasked lookup totals and do not establish private proofs.
The current adapter's [optimized privacy profile](plonky3-lookup-privacy.md) ports the combined changes onto the upstream fix and has separate validation and measurements.

E combines A, B, C, and D in one 13-file experimental patch.
It passed 62 focused checks and the full 2,048-iteration fixture.
In its paired run, the baseline full-fixture validation was reused under the recorded validation identity checks, and both baseline and E completed four fresh proving and independent-verification pairs.
The table reports warm1–warm3 medians and ranges from `run-combined-1`; it compares E only with the baseline measured in that same run.

| Variant | Prove seconds | Verify seconds | Proof MiB | Peak RSS GiB | Darwin footprint GiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Paired baseline | 26.108 [24.983–26.569] | 1.291 [1.273–1.297] | 25.19 [25.19–25.19] | 8.42 [8.41–8.48] | 8.46 [8.46–8.46] |
| E combined | 21.327 [20.927–22.725] | 1.038 [1.030–1.038] | 16.53 [16.53–16.53] | 7.64 [7.64–7.64] | 7.61 [7.60–7.61] |

Against that paired baseline, E's medians show 18.31% lower proving time, 19.60% lower verification time, 34.38% smaller proof size, 9.26% lower peak RSS, and 10.11% lower Darwin footprint.
The original E patch remains the historical artifact-version-7 experiment.
Its circuit changes have since been ported into the current artifact-version-9 adapter with native lookup masking.
See the [combined manifest](benchmarks/plonky3-circuit-combined-manifest.json) for its inputs.
Earlier engine-version comparisons are a separate study and are not the paired baseline reported here.
