# Binius upgrade comparison

## Result

The recorded Binius candidate is faster on the measured standalone PBKDF2 API cases, produces smaller proofs, and completes a reduced Ethereum proof.
It also proves and verifies the standalone PBKDF2 statement through 512 iterations.
It does not complete the standard 2,048-iteration PBKDF2 or Ethereum proof because the upstream verifier rejects the required wiring-address width.
Keep Binius revision `115108d5a661d95c0b474b6ab02558bfe6c6bec7` as the canonical dependency.
The candidate revision `487127b4af96f5d0c0bf2c960fcd0c706ef13b11` remains an experimental port and is not adopted as the default.

Both measured binaries use Rust 1.98.1, native CPU code generation, release optimization level 3, thin LTO, and one codegen unit.
The baseline source is commit `6b0df7c212586a2a1c4ba4e4bd5aaf85a50d2587`.
The candidate benchmark port is a patch against that same source commit, recorded in [binius-487127-compat.patch](benchmarks/binius-487127-compat.patch).
The patch and frozen binary identities are recorded in [the matched summary](benchmarks/binius-matched-summary.json).
The earlier Rust 1.95.0 baseline summary remains available as [historical evidence](benchmarks/binius-baseline-summary.json).

## Matched standalone PBKDF2 results

Each row is one prove invocation followed by fresh-process verification against an independent Python `hashlib.pbkdf2_hmac` result.
The standalone benchmark intentionally publishes its derived seed output for that comparison.
Its API timings include circuit setup and transcript work, so the values do not isolate prover-kernel speed.
The results are single trials, not medians.

| Iterations | Baseline prove / verify (s) | Candidate prove / verify (s) | Baseline / candidate proof bytes |
| ---: | ---: | ---: | ---: |
| 1 | 1.293745 / 0.583653 | 0.255454 / 0.300321 | 635,920 / 356,704 |
| 2 | 2.558085 / 1.216340 | 0.269479 / 0.296166 | 635,920 / 364,176 |
| 4 | 6.438112 / 3.171529 | 0.274905 / 0.313954 | 667,248 / 364,256 |
| 8 | 19.591273 / 9.645117 | 0.292706 / 0.329351 | 740,912 / 371,712 |
| 16 | 68.394657 / 33.809633 | 0.334634 / 0.369141 | 816,112 / 379,216 |
| 32 | 253.213550 / 125.906121 | 0.409710 / 0.439706 | 899,472 / 386,720 |

At 32 iterations, baseline proving setup took 126.611 seconds for verifier setup and 125.951 seconds for prover setup.
Candidate proving setup took 0.141 seconds for verifier setup and 0.044 seconds for prover setup.
Verify setup took 125.640 seconds for the baseline and 0.143 seconds for the candidate.
These setup differences are included in the API timings and explain why the API result must not be presented as a prover-kernel speedup.
The candidate proof at 32 iterations used 735,232,000 bytes peak RSS and 698,696,712 bytes peak physical footprint.
The baseline proof at 32 iterations used 2,921,136,128 bytes peak RSS and 2,661,681,720 bytes peak physical footprint.

The baseline also completed fresh verification at 1 through 32 iterations.
At 64 iterations, its prove run timed out at 600 seconds after 492.313 seconds of verifier setup, and higher iterations were skipped.
The candidate completed prove and independent fresh verification at 1 through 512 iterations.
Its 1,024- and 2,048-iteration proving runs failed before producing proofs, so no successful verification was run at those counts.

## Ethereum results and capacity limit

The candidate completed a one-iteration Ethereum proof and fresh verification against the independent expected address.
Proving took 1.092 seconds, verification took 0.823 seconds, and the proof was 554,893 bytes.
This reduced proof does not establish completion at the production iteration count.

The baseline's 2,048-iteration Ethereum attempt hit its configured 10 GiB physical-footprint limit after 8.185 seconds.
The supervisor recorded process-group RSS of 5,259,591,680 bytes and physical footprint of 10,767,049,128 bytes.
No proof was produced and verification was skipped.
The candidate's 2,048-iteration Ethereum attempt reached circuit build in 11.684 seconds, then failed the same wiring-address assertion at 12.41 seconds.
Its peak physical footprint was 8,978,439,224 bytes, below the configured 10 GiB limit.
It produced no proof, so this is a capacity failure rather than a completed full-workload measurement.

The candidate's 1,024-iteration PBKDF2 profile needs a 65-bit wiring address and its 2,048-iteration profile needs a 67-bit address.
The upstream implementation allows at most 63 bits and panics at [`wiring.rs:90`](https://github.com/IrreducibleOSS/binius64/blob/487127b4af96f5d0c0bf2c960fcd0c706ef13b11/crates/verifier/src/protocols/shift/wiring.rs#L77).
The 1,024- and 2,048-iteration failures are therefore not memory-limit failures.
No supported setup parameter was found that avoids this address-width requirement.
The source and receipts are summarized in [the matched summary](benchmarks/binius-matched-summary.json).

## Validation and limits

The candidate port compiles with Rust 1.98.1 and passes 20 focused checks, including three compiled-constraint checks for Ethereum and small ZK roundtrips for SHA-512, Keccak, and one-iteration PBKDF2.
It also passes the reduced one-iteration Ethereum proof and fresh verification.
Four further bounded checks passed in a separate validation copy: empty and partial-word Keccak inputs through the maximum length, Ethereum at one and two iterations, and a nondefault Ethereum path at one iteration.
The added [Keccak boundary-test patch](benchmarks/binius-487127-keccak-boundary-tests.patch) leaves the measured source and frozen binary unchanged.
These checks do not establish a successful 2,048-iteration Ethereum proof.

The earlier Rust 1.95.0 portable and native one-iteration Ethereum timeouts cannot be compared with the candidate's Rust 1.98.1 success as a version-only speedup.
The matched PBKDF2 table compares both revisions under Rust 1.98.1, while the full Ethereum attempts still end in different failure modes.
No Plonky3-versus-Binius performance claim follows because the measured statements differ.
The existing Plonky3 lookup-total privacy limitation remains deferred at the user's request, as recorded in [chain adapters](chain-adapters.md).

## Reproduction

Start from commit `6b0df7c212586a2a1c4ba4e4bd5aaf85a50d2587` and apply the compatibility patch in a separate checkout.
The patch pins the candidate revision and Rust 1.98.1 and includes the resolved dependency lock.
Build both revisions with `RUSTUP_TOOLCHAIN=1.98.1 RUSTFLAGS='-C target-cpu=native' cargo test -p binius-adapter --release --lib --locked --no-run` from `libs/mopro`.
Freeze each resulting test executable before changing source or rebuilding.
Run `scripts/bench_binius_upgrade.py` with the matching `--revision`, `--test-bin`, `--source-root`, and a new `--output` directory.
Use `--suite pbkdf2-sweep` for the standalone sweep and `--suite ethereum-full --expected-json test-vectors/ethereum/fixtures.json` for the standard Ethereum attempt.
Reduced Ethereum uses `--suite ethereum-exact --iterations 1` with the same independent fixture file.
Every native attempt retains the 600-second and 10-GiB resource limits.
