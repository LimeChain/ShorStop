# Configurable Binius recovery backend

This standalone Rust package preserves the existing Ed25519-seed and SLIP-0010+Ed25519 recovery circuits and exposes their proof-backend configuration.
The earlier `binius-recovery-experiment` and `binius-adapter` packages are unchanged.
This package has its own Cargo workspace and lockfile so its dependency patches do not affect those packages.

| Setting | Selection |
| --- | --- |
| Proof field | GF128 by default; `proof-gf256` selects GF256 |
| Hash suite | SHA256 by default; `proof-sha384` selects SHA384 |
| Constant propagation | Explicit `CandidateConfig` argument |
| Query-phase target | 96, 112, 128 or 211 |
| Inverse code-rate exponent | 1, 2, 3 or 4 |
| ZK pad length | Actual query count plus one |

The query-target integer is a query-phase setting, not an overall PQ-security rating or NIST category.
No configuration is presented as an established production security baseline.
Changing field or hash selects a different engine identity, and incompatible artifacts are rejected.
The current signature/context and Merkle leaf formats are preserved; no extra leaf salts or proposed new raw-context format are introduced.

## Native API

Create an independent expected `Statement` with the profile, path, address, destination and blockhash.
Use `Profile::Ed25519Seed` with a 32-byte seed and no path, or `Profile::Slip10Seed` with a 64-byte seed and hardened account/change indices below `2^31`.

```rust,ignore
let config = CandidateConfig::new(false, 128, 3)?;
let artifact = prove_with_config(expected.clone(), &seed, config)?;
let encoded = artifact.encode()?;
let verifier = PreparedVerifier::with_config(expected.profile, expected.path, config)?;
verifier.verify_encoded(&expected, &encoded)?;
```

The example selects the existing GF128/SHA256 backend unless build features override it.
Verification uses the caller's expected statement and configuration rather than accepting proof-supplied settings as authority.
Parsing rejects noncanonical metadata and trailing bytes, and verification checks transcript finalization and challenger errors.
Unsupported verifier-state serialization/restoration fails rather than silently restoring upstream defaults.

The GF256 implementation retains the GHASH128 word-operation semantics and IntMul generator while changing field packing and the native/symbolic verifier consistently.
It also retains the native public-evaluation improvement, independent child-seed draws and shorter frontend/verifier allocation lifetimes.
Proving seed knowledge does not establish historical mnemonic provenance or prove BIP-39 computation.

## Correctness checks

Run from this package directory using an installed stable Rust toolchain.

```sh
cargo +stable test --offline --locked --release --lib
cargo +stable test --offline --locked --release --lib --features proof-gf256
cargo +stable test --offline --locked --release --lib --features proof-sha384
cargo +stable test --offline --locked --release --lib --features proof-gf256,proof-sha384
```

Normal tests cover field/packing correspondence, hash/challenger behavior, configuration binding, independent address fixtures, private derivation links and strict decoding.
Native proof checks and the reusable process benchmark harness are ignored unless explicitly selected.
No benchmark results or research bundles are included in this package.
The optional `mimalloc-allocator` feature installs MiMalloc only in the test harness; library consumers choose their allocator.

The [vendored-source note](vendor/README.md) records the exact upstream revision, patch scope and licenses.
This package has no mobile bindings or deployed on-chain verifier.
