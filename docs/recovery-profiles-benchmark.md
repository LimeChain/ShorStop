# Experimental Solana recovery profiles

The [historical source snapshot](benchmarks/recovery-profiles-frozen-source.zip) preserves the exact allowlisted source overlay measured in this report, with its source hashes and base commit.
The maintained wide and compact profiles remain available together in the package; the historical snapshot does not change when those sources evolve.

Both reduced proof statements are implemented alongside the unchanged production mnemonic profile.
They prove knowledge of a seed producing the account, not knowledge or provenance of mnemonic bytes.
The account, destination and blockhash remain bound into every proof.

## Statements

| Profile | Private witness | Proved computation | Real SHA-512 compression rows |
| --- | --- | --- | ---: |
| Full chain, artifact 9 | Mnemonic bytes | PBKDF2-2048, SLIP-0010 master and four hardened children, seed expansion, Ed25519 and canonical encoding. | 4,119 |
| SLIP-0010 seed, experimental tag 10 | 64-byte derivation seed | Master and `m/44'/501'/account'/change'` derivation, seed expansion, Ed25519 and canonical encoding. | 21 |
| Ed25519 seed, experimental tag 11 | 32-byte account seed | SHA-512 expansion, clamping, Ed25519 and canonical encoding. | 1 |

The Ed25519 profile makes no HD-path claim.
It retains the seed-to-scalar hash relation; it is not the legacy scalar-only component benchmark.
Both profiles keep all private intermediates on lookup buses and expose no seed or scalar in public values.
The existing production mnemonic verifier does not accept either experimental artifact.

## Measured results

All three profiles use the same frozen test executable, Rust 1.99.0, Plonky3 revision `62b250308b405e4a03181f0884d55b504d1657f3`, BabyBear quartic extension, Keccak, hiding, 78 queries, FRI blowup 8, four random codewords and the existing PoW/folding settings.
The fixture starts from the same public synthetic mnemonic, selects account/change zero, and binds identical destination and blockhash values.
Independent host PBKDF2/HMAC/Ed25519 calculations supply the seed witnesses and expected address.
Proving and verification run in separate fresh processes with no cached verifier setup.

The table gives medians and ranges from three warm trials per profile.
One initial measured trial per profile is excluded; validation precedes that trial, and OS caches are not cleared.
Warm trial order rotates so each profile occupies each position once.

| Profile | Prove seconds | Verify seconds | Artifact MiB | Peak RSS GiB | Physical footprint GiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Mnemonic / full chain | 24.97 [24.52–25.31] | 1.458 [1.453–1.470] | 16.54 [16.54–16.54] | 6.63 [6.44–6.79] | 7.04 [6.80–7.63] |
| 64-byte seed / SLIP-0010 + Ed25519 | 7.22 [5.79–7.49] | 0.855 [0.855–0.867] | 9.52 [9.52–9.53] | 1.56 [1.56–1.57] | 1.52 [1.52–1.53] |
| 32-byte Ed25519 seed | 6.00 [5.88–7.36] | 0.808 [0.804–0.816] | 8.37 [8.35–8.37] | 1.50 [1.50–1.50] | 1.46 [1.46–1.46] |

64-byte seed / SLIP-0010 + Ed25519 reduced median proving time by 71.09%, artifact bytes by 42.42%, and physical footprint by 78.38% relative to the full-chain profile.
32-byte Ed25519 seed reduced median proving time by 75.97%, artifact bytes by 49.41%, and physical footprint by 79.24% relative to the full-chain profile.

These are different proof statements, not equivalent-workload optimizations.
Three samples are a small sample, and proof-of-work search adds timing variation.
The small SHA traces in both reduced profiles still pad to 256 rows, and both retain a 65,536-row range table.
Therefore 21 versus one real compression does not imply a corresponding timing ratio.
Memory is measured as process-level peak RSS and Darwin physical footprint, including compressed memory; it is not a heap-allocation measurement.

### Work outside the proof

The reduced proving APIs accept ready seed bytes.
The following preparation times are outside their API timings and use Python `hashlib`/`hmac` on this host.
The SLIP seed requires PBKDF2; the Ed25519 seed additionally requires the five HD HMAC evaluations.
The full prover accepts the mnemonic directly, so no additional cryptographic witness preparation occurs outside its timed API.

| Profile | Host preparation milliseconds |
| --- | ---: |
| Mnemonic / full chain | 0.000 [0.000–0.000] |
| 64-byte seed / SLIP-0010 + Ed25519 | 0.615 [0.562–0.649] |
| 32-byte Ed25519 seed | 0.629 [0.523–0.644] |

## Validation and API

All 24 selected checks and all 12 fresh prove/verify pairs passed.
The public Rust library also compiled successfully without test-only hooks.
The checks cover the unchanged full-chain private boundaries and canonical preprocessing, native lookup privacy controls, exact root-mode lookup declarations, independent default/nondefault SLIP fixtures, RFC 8032 account-seed vectors, malformed headers, public context/path tampering, cross-profile rejection, and wrong-seed target substitution.
Five regenerated-consumer boundary substitutions were rejected through these native paths: `{"native_verifier": 5}`.
Every retained pipeline artifact and original log passed hash verification, and all 12 artifact hashes are distinct.
Independent source review found no material defect in the two statements or root-mode wiring; native execution supplies separate acceptance/rejection evidence.

The experimental Rust entry points are `recovery_profiles::prove_slip10_seed`, `verify_slip10_seed`, `prove_ed25519_seed`, and `verify_ed25519_seed`.
The two verifier entry points independently fix the required statement.
They return `VerifiedRecovery` containing the verified public account, destination, blockhash, profile and optional raw account/change path.
Callers must compare the returned public statement with their intended recovery context.
These experiments do not change the production mnemonic API or add mobile bindings or UI.

The structured [result record](benchmarks/recovery-profiles-summary.json) includes individual cases, source/binary identities, checks, preparation times and aggregate measurements.
Raw receipts, a frozen source overlay, executable and proof artifacts are under `benchmarks/recovery-profiles-2026-12-05/run-1`.
To reproduce, start from merged base `13d691d`, apply this experiment's source changes, restore the two official NIST files according to `docs/benchmarks/plonky3-circuit-nist-fixtures.json`, and run `python3 scripts/bench_recovery_profiles.py --execute --output /path/to/fresh-results`.
The optional `--target-dir` selects an existing build cache.
Generate the portable report with `python3 scripts/summarize_recovery_profiles.py --run /path/to/fresh-results`.
The runner enforces serial 900-second builds and 600-second checks/proofs, with 10 GiB process-group RSS and physical-footprint limits.

Neither passing checks nor these benchmarks establish a formal zero-knowledge audit, an end-to-end post-quantum security level, historical ownership, or a deployable on-chain recovery policy.
Native lookup masking and its documented zero-challenge statistical exception remain unchanged.
No device or generated-language FFI tests were run.
See the [implementation spec](recovery-profiles-spec.md) and [decision record](recovery-profiles-decisions.md) for the exact experimental contracts.
