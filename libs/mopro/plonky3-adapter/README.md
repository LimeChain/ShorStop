# Plonky3 proof profiles

The adapter keeps maintained circuits in one package with explicit modules and named profiles.
`sha512_air` is the wide generic SHA-512 compression circuit used by the full mnemonic pipeline, SLIP-0010 profile 10 and account-seed baseline profile 11.
`compact_seed_sha` is a round-based circuit specialized for SHA-512 of a private 32-byte Ed25519 account seed.
Choose compact profile 12 for new proofs of that account-seed statement.
It is not a generic replacement for SHA-512 in PBKDF2 or SLIP-0010.

| Statement | Prover | Verifier | Identifier |
| --- | --- | --- | --- |
| Full mnemonic → PBKDF2 → SLIP-0010 → Solana address | `bip39_to_solana::prove` | `bip39_to_solana::verify` | Full artifact version 9 |
| Private 64-byte SLIP-0010 seed → hardened path → Solana address | `recovery_profiles::prove_slip10_seed` | `recovery_profiles::verify_slip10_seed` | Profile 10 |
| Private 32-byte Ed25519 seed → Solana address, wide SHA baseline | `recovery_profiles::prove_ed25519_seed` | `recovery_profiles::verify_ed25519_seed` | Profile 11 |
| Private 32-byte Ed25519 seed → Solana address, compact SHA | `recovery_profiles::prove_ed25519_seed_compact` | `recovery_profiles::verify_ed25519_seed_compact` | Profile 12 |

The existing `prove_ed25519_seed` API continues to select wide profile 11.
The compact API is an explicit choice, with a matching verifier that fixes required profile 12 independently of the untrusted artifact.
No old API is a compact alias and no default behavior changes.
All profiles bind the public address, destination and recovery context (blockhash).
Profile 10 also binds the raw account/change indices for `m/44'/501'/account'/change'`.
The reduced profiles do not prove mnemonic knowledge, PBKDF2, historic ownership or seed provenance.
The reduced artifact format remains version 1 with magic `SHORRCP1` and engine profile 801.
Neither retagging an artifact nor selecting another verifier converts it to a different profile.

See the [accepted organization](../../../docs/proof-profile-layout-spec.md), [recovery statements](../../../docs/recovery-profiles-spec.md), [compact circuit specification](../../../docs/compact-recovery-proposal-spec.md), [recovery measurements](../../../docs/recovery-profiles-benchmark.md) and [compact measurements](../../../docs/compact-recovery-benchmark.md).
Historical measurements remain tied to their frozen source, executable, configuration and artifact hashes.
They do not change when shared code changes.
Mobile profile selection and on-chain verifier delivery remain separate work.

## Focused validation

The [recovery workflow](../../../.github/workflows/plonky3-recovery.yml) builds the non-test library and runs focused release tests under Rust 1.99.0 with the workspace lockfile.
It runs compact constraint checks, every recovery-profile check including native private-boundary regressions, lookup privacy regressions and private-root compatibility checks serially.
It does not run the NIST SHA runtime tests, which need untracked reference files.
Those files are not needed to compile these selected checks.
It also does not run the full mnemonic benchmark or establish mobile performance, on-chain verification cost or an end-to-end security rating.

Run the workflow commands from `libs/mopro` with `CARGO_BUILD_JOBS=1` and `RAYON_NUM_THREADS=1`.
Every test command uses `--release --locked --lib -p plonky3-adapter` and `--test-threads=1`.
Use the workflow for the exact filters and ignored-test selections.

## Reproduce the reduced-profile benchmark

The native resource driver currently uses Darwin `/usr/bin/time -l`.
From the repository root on macOS, with Rust 1.99.0 installed and no competing native jobs, build and run sequentially into fresh directories:

```sh
python3 scripts/build_recovery_bench.py --execute --engine plonky3 --output benchmarks/plonky3-recovery/build
python3 scripts/bench_compact_recovery.py --execute --engine plonky3 --test-bin benchmarks/plonky3-recovery/build/recovery-tests --build-receipt benchmarks/plonky3-recovery/build/build.json --output benchmarks/plonky3-recovery/run
```

This compares profiles 10, 11 and 12 with the same executable and public fixture, preserving source and binary hashes, raw logs and complete proof artifacts.
It validates the focused checks before running an initial and three warm prove/verify pairs per profile.
The older full-mnemonic comparison remains available through `scripts/bench_recovery_profiles.py` and additionally requires the NIST files described by `docs/benchmarks/plonky3-circuit-nist-fixtures.json`.
