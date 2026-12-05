# Plonky3 0.5.2 to 0.8.0 experiment

The upgrade compiles, and supported SHA-512 component proofs are about 20% smaller.
The existing full pipeline rejects under the new hiding checks, so this experiment does not establish a full-pipeline speed or memory improvement.

## Change and controls

ShorStop was cloned at `e7692712c601814d03acc5b638e0a15962f50452` in the workspace root.
The original committed lockfile resolves Plonky3 0.5.2.
All direct candidate `p3-*` dependencies are pinned to exact `=0.8.0`, corresponding to [upstream release](https://github.com/Plonky3/Plonky3/releases/tag/v0.8.0) commit `a21e3ed42905040ad49c519e402f018381c12d0c`.
The original source was archived into a separate baseline tree.

Compatibility edits cover fallible proving APIs, instance construction, preprocessing widths, lookup interactions, and verifier lookup packing.
The lookup bridge retains existing bus names, tuple order, and multiplicities.
The AIR arithmetic constraints, trace generators, and statement were preserved.
The bridge rebuilds symbolic declarations during batch evaluation; its overhead has not been isolated.

Both builds use BabyBear, extension degree four, Keccak hashing, hiding MMCS and FRI, the existing OS-seeded ChaCha20 RNG configuration, and serial execution.
The common configuration is `log_blowup=3`, `log_final_poly_len=0`, `max_log_arity=1`, `num_queries=78`, commitment PoW `0`, query PoW `24`, and four random codewords.
The new batch PoW field is `0`, matching the absence of extra batch grinding in the baseline.
The host is an Apple M2 Pro Mac14,9 with ten CPU cores and 16 GiB RAM.
Both builds use Rust 1.95.0, release optimization, thin LTO, one codegen unit, default CPU targeting, no `RUSTFLAGS`, and no parallel feature.

## Measured components

These are deterministic SHA-512 compression microbenchmarks with no public digest claim.
Each completed case has one first-process sample and three warm samples on the same synthetic witness.
“Cold” does not mean the OS caches were cleared.
The table uses the three warm API medians and median proof size; RSS is the maximum across the four corresponding processes.

| Compressions | Version | Prove API, s | Verify API, ms | Proof, MiB | Prover RSS, MiB | Verifier RSS, MiB |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.5.2 | 8.291 | 98.2 | 8.260 | 51.7 | 20.4 |
| 1 | 0.8.0 | Rejected | — | — | — | — |
| 256 | 0.5.2 | 13.453 | 91.4 | 8.526 | 387.3 | 21.1 |
| 256 | 0.8.0 | 8.613 | 86.0 | 6.850 | 387.4 | 69.3 |
| 1,024 | 0.5.2 | 16.895 | 78.8 | 8.619 | 1298.5 | 21.1 |
| 1,024 | 0.8.0 | 9.729 | 87.5 | 6.902 | 1342.0 | 69.0 |

The supported 256- and 1,024-compression proofs are respectively 19.7% and 19.9% smaller.
The sampled proving medians are lower, but three samples, randomized 24-bit query grinding, and changing host memory pressure do not support a confident general speedup claim.
Prover RSS did not improve in these samples, while verifier RSS rose from about 21 MiB to 69 MiB.
Every successful component proof was loaded and verified in a fresh process.

Prove API time combines setup, trace generation, proving, and serialization.
Verify API time combines deserialization, setup, and verification, excluding the initial artifact read.
Separate setup, witness, proving-kernel, and preprocessing/catalog-size measurements are unavailable in this experiment.
Standalone HMAC and pure PBKDF2 costs were not measured separately.
The PBKDF2 sweep runs the existing complete pipeline with a reduced iteration count.

## Pipeline outcomes

Plonky3 0.8.0 enforces a [hiding disclosure budget](https://github.com/Plonky3/Plonky3/blob/a21e3ed42905040ad49c519e402f018381c12d0c/fri/src/hiding_pcs.rs#L59).
With this configuration the original mask height must be at least `2 * (78 + 4 * opening_points)`.
A power-of-two trace therefore needs at least 256 rows, including each small shard and its preprocessing.

| Workload | 0.5.2 | 0.8.0 |
| --- | --- | --- |
| SHA-512, one compression | Native proof verified | Rejected: mask height 1 |
| Existing pipeline, PBKDF2 powers of two from 1 through 1,024 | Native verifier returned success; independent standard-address assertion failed | Each count attempted and rejected: preprocessing mask height 2 |
| Existing pipeline, PBKDF2 2,048 | Aborted under host memory pressure; no proof | Attempted and rejected: preprocessing mask height 2 |
| Repeated full 2,048 pipeline | Not attempted after resource abort | One attempt rejected; warm repeats skipped |

The candidate's full attempt failed with `HidingBudgetExceeded { mask_height: 2, num_queries: 78, num_opening_points: 1, extension_degree: 4 }` during preprocessing commitment.
It failed in 0.76 seconds without producing a proof; that duration is a rejection diagnostic, not a proving speed measurement.
Safe padding of the small traces and preprocessing is required before a full upgraded benchmark can run.
The experiment deliberately preserved those traces instead of reducing queries, removing hiding, or changing the constraints.
The largest completed candidate workload is the 1,024-compression SHA-512 component.

## Existing derivation defect

The independent address check found a preexisting integration defect.
The production pipeline directly clamps the SLIP-0010 child seed instead of first applying Ed25519's SHA-512 expansion, and returns affine `y` without the compressed point's `x` parity bit.
The direct-clamp behavior is also enforced by the existing AIR.
This explains why native proof verification succeeds while the standard Solana-address check fails.
The version experiment leaves this behavior unchanged.

| PBKDF2 iterations | Implemented bare-y output | Standard Ed25519 public key |
| ---: | --- | --- |
| 1 | `659928b97b1722ffec6ba543949f698b450fb1fd71c52fc57204b3263061e907` | `e2160472f976022cab151c9d4e865debd6ebabcb3a08adff22595f9f9908818e` |
| 2,048 | `3d84941dba6a9d5754a26c5e1bfb94928ef195fd9e21c7f4b3294a4444a09639` | `f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7` |

The one-iteration implemented value was observed from native verification.
The 2,048-iteration implemented value is an independent calculation of the existing semantics, not an observed completed proof.
Python standard-library PBKDF2/HMAC, OpenSSL, and independent affine Edwards arithmetic reproduce the distinction.
The diagnostic includes exact source hashes and references.

The existing artifact also exposes seed and scalar public intermediates.
These benchmarks establish neither end-to-end secret privacy nor a 128-bit post-quantum security guarantee.
They are laptop host measurements and do not establish phone performance, an on-chain verifier, or authorized recovery.

## Resource and verification limits

Laptop suspension inflated the baseline 512- and 1,024-iteration sweep wall times.
Those timings are explicitly excluded from the summary.
The original supervisor used a monotonic clock that paused during suspension, so its 600-second active-time limit did not cap suspended wall time.
The final runner uses the maximum of wall and monotonic elapsed time, rejects suspension-contaminated timing, and stops after a resource failure.
The process-group RSS budget is 10 GiB with 0.2-second polling; transient peaks between polls remain possible.
A temporary `caffeinate` assertion prevented idle suspension during the candidate run.

The baseline 2,048 attempt was stopped after observing about 29 GiB of swap use, an 8 GiB compressor, and a prover waiting in `U` state with little CPU time relative to elapsed time.
This is an explicit resource abort, not an observed OOM kill or an attributed Plonky3 regression.
No other application's processes or settings were changed.
There is no valid full-pipeline comparison.

Both release builds compile.
Fourteen focused compatibility and reference checks pass, including lookup packing, an honest 256-row lookup proof, and rejection of an unbalanced lookup.
Three NIST tests fail because the external `SHA512ShortMsg.rsp` and `SHA512LongMsg.rsp` fixtures are absent.
Existing small proof tests reject under the new hiding requirement; the full default suite was not run.
The source review found and corrected a verifier lookup-packing mismatch before candidate measurements.

The measured runners retained only the final successful component proof per workload, overwriting earlier trial artifacts.
The manifests mark those earlier artifact paths as overwritten rather than associating them with the final proof's bytes.
The original baseline runner also discarded artifacts after the standard-address assertion failed.
A collector retained the pipeline artifacts for counts 16 through 1,024; counts 1, 2, 4, and 8 retain hashes and logs but no proof file.
The final runner preserves each trial at a unique path and retains produced artifacts even when subsequent verification fails.

## Evidence and reproduction

The local result package is [benchmarks/plonky3-upgrade-2026-11-29](../benchmarks/plonky3-upgrade-2026-11-29/).
It contains [experiment metadata](../benchmarks/plonky3-upgrade-2026-11-29/experiment.json), [fixture and configuration hashes](../benchmarks/plonky3-upgrade-2026-11-29/fixtures.json), [summary JSON](../benchmarks/plonky3-upgrade-2026-11-29/summary.json), [CSV](../benchmarks/plonky3-upgrade-2026-11-29/summary.csv), source/build receipts, proofs, and diagnostic logs.
The [baseline manifest](../benchmarks/plonky3-upgrade-2026-11-29/baseline/manifest.json) and [candidate manifest](../benchmarks/plonky3-upgrade-2026-11-29/candidate/manifest.json) retain every attempt and skipped outcome.
The [interpreted results](../benchmarks/plonky3-upgrade-2026-11-29/interpreted-results.json) distinguish native-verifier success followed by a standard-address mismatch.
The independent [address diagnostic](../benchmarks/plonky3-upgrade-2026-11-29/diagnostics/address-reference.json) and [resource-abort record](../benchmarks/plonky3-upgrade-2026-11-29/diagnostics/host-memory-pressure.json) preserve the evidence boundaries.
The [source patch](../benchmarks/plonky3-upgrade-2026-11-29/builds/migration.patch) was applied to a fresh original source archive and every changed file was checked byte for byte against the working tree.
Retained proof hashes, compiled binary hashes, and recorded driver snapshots were also checked.
The result package is ignored by Git; the report and benchmark sources are reviewable in the working tree.

Run the following from the cloned ShorStop root to rebuild the isolated original source with the identical shared harness.
Remove `--offline` only if the locked dependencies are not already cached.

```sh
bench_baseline=$(mktemp -d /private/tmp/shorstop-baseline-repro.XXXXXX)
git archive e7692712c601814d03acc5b638e0a15962f50452 libs/mopro scripts .gitignore | tar -x -C "$bench_baseline"
cp scripts/plonky3_upgrade_bench.rs "$bench_baseline/scripts/"
python3 - "$bench_baseline" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1]) / 'libs/mopro/plonky3-adapter/src/lib.rs'
p.write_text(p.read_text() + '\n#[cfg(test)]\n#[path = "../../../../scripts/plonky3_upgrade_bench.rs"]\nmod upgrade_bench;\n')
PY
cargo +1.95.0 test --manifest-path "$bench_baseline/libs/mopro/Cargo.toml" -p plonky3-adapter --release --lib --no-run --locked --offline --message-format=json > "$bench_baseline/build.jsonl"
```

Build the candidate with the same Cargo arguments against `libs/mopro/Cargo.toml`.
Each Cargo JSON output contains the executable in its `compiler-artifact` entry.
This command extracts the baseline executable and runs its completed component cases into a fresh result directory.
For the candidate, use its corresponding Cargo JSON output and the cloned source root.

```sh
bench_test_binary=$(python3 - "$bench_baseline/build.jsonl" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    row = json.loads(line)
    if row.get('executable') and row.get('target', {}).get('name') == 'plonky3_adapter':
        print(row['executable'])
        break
else:
    raise SystemExit('adapter executable absent from build output')
PY
)
bench_source_root="$bench_baseline"
bench_version=0.5.2
bench_new_output="$(mktemp -d /private/tmp/shorstop-results-repro.XXXXXX)/baseline"
caffeinate -i python3 scripts/bench_plonky3_upgrade.py \
  --test-bin "$bench_test_binary" --source-root "$bench_source_root" \
  --label "$bench_version" --output "$bench_new_output" \
  --suite sha1 --suite sha256 --suite sha1024 \
  --build-flags 'Rust 1.95.0; release; locked; default CPU; no RUSTFLAGS; serial'
```

The original broad invocation used `--suite sha1 --suite all`, which also requests the reduced-round pipeline sweep and full attempts.
Driver snapshots in `builds/baseline-driver.py` and `builds/candidate-driver.py` preserve the versions used for the recorded runs.
The current driver includes the resource and artifact-retention fixes described above.
