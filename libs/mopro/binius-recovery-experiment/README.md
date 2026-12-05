# Binius recovery experiment

This standalone native Rust library implements two reduced Solana recovery profiles with Binius64's IronSpartan `ZKProver` and `ZKVerifier` APIs.
It has its own Cargo workspace, lockfile and Rust 1.99.0 toolchain, and pins every Binius dependency to `487127b4af96f5d0c0bf2c960fcd0c706ef13b11`.
The historical `binius-adapter` and its workspace remain separate.

| Profile | Private input | Public path | Relation |
| --- | --- | --- | --- |
| `Profile::Slip10Seed` | 64-byte SLIP-0010 derivation seed | `Some(Path { account, change })`, each below `2^31` | Master derivation and four hardened children at `m/44'/501'/account'/change'`, then Ed25519 address derivation |
| `Profile::Ed25519Seed` | 32-byte Ed25519 account seed | `None` | Ed25519 address derivation |

Both profiles constrain SHA-512 expansion, RFC 8032 scalar clamping, fixed-base Ed25519 multiplication and canonical compressed public-key encoding.
The derivation seed, account seed, chain codes and intermediate coordinates remain private witnesses.
Seed knowledge does not establish mnemonic provenance or prove BIP-39 PBKDF2 execution.

## Native Rust APIs

Construct a `Statement` with `profile`, `path`, the 32-byte `address`, the 32-byte recovery `destination` and the 32-byte recovery `blockhash`.
Call `prove(statement, &seed)` to produce an `Artifact`.
Use `Artifact::encode()` and `Artifact::decode()` for serialization.
Call `verify_slip10(&expected, &artifact)` or `verify_ed25519(&expected, &artifact)` with an independently supplied expected statement.
These profile-specific verifiers enforce their profile and require exact equality with the artifact statement.
The generic `verify` API also verifies the expected statement, but callers choosing a particular recovery profile should use its named verifier.

The proof transcript binds the statement domain, format version, engine, profile, optional path, address, destination and recovery blockhash.
Artifacts contain the public statement and opaque proof bytes.
Decoding rejects invalid profile/path combinations, out-of-range path indices, noncanonical absent paths, malformed lengths and trailing artifact bytes.
Verification also rejects trailing proof transcript bytes.

## Build and correctness checks

Run these commands from the repository root.
The explicit manifest path selects the standalone package and its independent lockfile.

```sh
rustup toolchain install 1.99.0 --profile minimal
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 cargo +1.99.0 build --manifest-path libs/mopro/binius-recovery-experiment/Cargo.toml --release --lib --locked
CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 cargo +1.99.0 test --manifest-path libs/mopro/binius-recovery-experiment/Cargo.toml --release --lib --locked -- --include-ignored --skip recovery_bench:: --test-threads=1
```

The test command runs all eight correctness tests, including the two normally ignored native proof tests.
It covers RFC 8032 fixtures, default and nondefault SLIP-0010 paths, disconnected private derivation wires, canonical field and point boundaries, incorrect seeds and public targets, strict artifact decoding, public context substitution, changed path indices and trailing proof transcripts.
The two `recovery_bench::` tests require benchmark environment inputs and are excluded from this correctness run.

The [CI workflow](../../../.github/workflows/binius-recovery.yml) runs a non-test library build and the same correctness command on Ubuntu with one Cargo build job, one Rayon thread and a 30-minute job limit.
CI does not run the benchmark driver or establish matched-host timing, memory targets, physical-device behavior or chain verification costs.
See the [experiment specification](../../../docs/binius-recovery-spec.md) for the statement, arithmetic and measurement requirements.
The [benchmark report](../../../docs/binius-recovery-benchmark.md) records the completed measurements and commands to reproduce them with the tracked build and run drivers.

This is a native experiment with no mobile bindings or deployed Solana recovery verifier.
A native proof does not authorize an asset transfer or demonstrate complete proof delivery and atomic recovery in one Solana transaction.
