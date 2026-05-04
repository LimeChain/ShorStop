# Shor Stop

***Post-Quantum Fund Recovery via ZK-Proofs***

When Q-Day arrives, it's likely that most chains would freeze existing legacy accounts, locking leftover funds.

Shor Stop is a proof-of-concept that lets a user salvage assets from a legacy ECDSA (secp256k1) or Ed25519 address into a post-quantum address (FN-DSA). The user proves knowledge of a BIP-39 mnemonic via a ZK proof and authorizes a one-time transfer of funds — without ever exposing the seed to the network, the chain, or any third party.

## Goals of the PoC

1. **Benchmark a curated set of pure-STARK backends** on the BIP-39 → address derivation pipeline (PBKDF2-HMAC-SHA512, BIP-32 / SLIP-0010, the chain-specific tail), measuring prover time, peak memory, proof size, and on-chain verification cost on a mobile execution surface.
2. **Motivate chains** to add precompiles or syscalls for post-quantum salvage by quantifying the gap between off-chain feasibility and current on-chain cost.

The selected backends — Binius, Plonky3, and Jolt — are not exhaustive; they were picked to span paradigms: a binary-tower constraint system (Binius), an AIR over a small prime field (Plonky3), and a zkVM (Jolt). Backends that aren't post-quantum on the prover side are out of scope on principle (e.g. Noir, Circom, most SNARKs) - would defeat the project's premise the moment a quantum-capable adversary appears. SP1's circuit design informed some of the modeling choices but isn't a build target due to resource constraints.

![alt text](screenshot.png)

## Scope

- **Chains.** Solana (Ed25519, derivation path `m/44'/501'/account'/0'`) is the primary target for the on-chain demo. Bitcoin and Ethereum (ECDSA secp256k1) are in scope for the circuit and benchmarks; whether a full on-chain PoC is produced for them is a secondary objective.
- **Surfaces.** React Native app for Android and iOS; optional web app for desktop browsers.
- **Proof backends.** Binius, Plonky3, Jolt.
- **Destination signature schemes.** FN-DSA-512 (optionally ML-DSA-44)

## What the proof asserts

> I know a BIP-39 mnemonic `M` such that
>
> - the address derived from `M` along the chain-specific derivation path at index `derivation_index` equals `legacy_addr`, and
> - the commitment `H(pq_pubkey ‖ chain_id ‖ program_id)` matches the value committed in the public inputs.

### Public inputs

| Field              | Description                                                                                                                                                                                                                                               |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `legacy_addr`      | The address being salvaged.                                                                                                                                                                                                                               |
| `pq_pubkey_commit` | `H(pq_pubkey ‖ chain_id ‖ program_id)` — binds the proof to a specific destination PQ public key on a specific chain.                                                                                                                                     |
| `chain_id`         | Identifier of the target chain (Ethereum only).                                                                                                                                                                                                           |
| `program_id`       | On-chain identity of the salvage verifier — Solana program ID or Ethereum contract address. Pins the proof to one deployment so a replay against a fork, clone, or upgraded program on the same chain fails (analogous to EIP-712's `verifyingContract`). |
| `derivation_index` | Which account under the mnemonic is being salvaged.                                                                                                                                                                                                       |

Binding `pq_pubkey` into the statement is the core anti-front-running property: a validator or RPC operator who sees the proof in flight cannot redirect the funds to their own PQ key, because the proof is only valid for the exact `pq_pubkey` the prover committed to.

### No on-chain replay registry

Once a legacy address is salvaged, it is drained. Replaying the same proof against the same address succeeds but moves nothing. A proof cannot be replayed against a different address because `legacy_addr` is a public input. No salvage registry is required.

## Account derivation pipeline

What the circuit proves was executed correctly, in three stages:

| Stage               | Primitive in-circuit                                                            | Cost note                                                                                  |
| ------------------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| mnemonic → seed     | PBKDF2-HMAC-SHA512, 2048 iterations                                             | 2,048 chained SHA-512 pairs. ~85 % of prover RAM and the entirety of why proofs are slow.  |
| seed → chain key    | 3–4 hardened HMAC-SHA512 derivations (BIP-32 for Eth/BTC, SLIP-0010 for Solana) | Each step = one SHA-512 pair. Cheap relative to the line above.                            |
| chain key → address | Solana: Ed25519 scalar·G. Ethereum: secp256k1 scalar·G then Keccak-256.         | One variable-base scalar multiplication; a few hundred field ops. Bounded but non-trivial. |

The pipeline runs **inside the proof**. The verifier never re-executes any of it — it only checks the STARK that attests it was run correctly.

Two takeaways for the verifier work:

- **Stage 1 (PBKDF2) is why proofs are big and slow.** A `sol_pbkdf2` syscall would not help — the secret is the mnemonic, which can never leave the proof. The only fixes live in the proof system itself (split-and-aggregate, recursion).
- **The pipeline is orthogonal to the proof system's hash/field.** Which on-chain syscalls actually matter for the verifier (Keccak / Blake3 / Poseidon2 / BabyBear arithmetic) is decided by the proof backend, not by anything above.

## Architecture

### Cryptographic core

- **Mnemonic → seed.** PBKDF2-HMAC-SHA512 with 2048 iterations over an NFKD-normalized English mnemonic. No passphrase support in the PoC.
- **BIP-39 checksum.** Validated client-side before any proving starts; catches typos in ~seconds rather than ~minutes.
- **Seed → chain key.**
  - *Solana / Ed25519:* SLIP-0010 hardened derivation all the way to `m/44'/501'/account'/0'`. Ed25519 under SLIP-0010 has **no** non-hardened derivation, so the full derivation happens inside the circuit.
  - *Bitcoin / Ethereum / secp256k1:* BIP-32. The hardened portion of the path runs inside the circuit; the unhardened tail is computed outside and verified by the on-chain program, keeping circuit size smaller on those chains.
- **Performance target.** Mobile 2025+ flagship, 8 GB RAM: p50 proving time < 4m, p95 < 5m.

### Proof system

The proof is a **pure STARK** end-to-end. No SNARK wrapping — that would defeat the post-quantum-soundness premise the project exists to make.

For on-chain Solana verification, the project deploys a stark verifier, either:

- **Solana mainnet-compatible.** A native (Anchor?) verifier program. Verification is split across multiple transactions to accumulate the entire proof.
- **Solana with a custom syscall.** A forked validator running a private devnet adds a STARK-friendly syscall (e.g. `sol_stark_verify`). The Anchor program calls the syscall and verifies the ZK proof in a single transaction. Demonstrates a lower cost for verification, using precompiles.

### Mobile app

React Native for Android and iOS. Proving runs in a native background thread bound via JSI; the JS thread never holds mnemonic-derived bytes. Mopro v2 adapters drive the Rust prover code, aiming for native GPU acceleration via Metal on iOS and Vulkan on Android.

Proving only runs while the app is foreground and the device is plugged in or at ≥ 50% battery.

## Repository layout

```text
ShorStop/
├── apps/
│   └── mobile/shor-stop/         Expo / React Native app (Android + iOS)
│       └── src/{app, components, context, hooks, data, constants}
├── libs/
│   └── mopro/                    Rust workspace driving the Mopro v2 ZK bindings
│       ├── binius-adapter/       Binius STARK backend (PBKDF2 / HMAC-SHA512 / Keccak / BIP-32)
│       ├── plonky3-adapter/      Plonky3 STARK backend (BabyBear + Keccak-FRI, hiding/ZK config)
│       ├── jolt-adapter/         Jolt zkVM backend (standalone workspace — pinned Rust toolchain, [patch.crates-io] for arkworks fork)
│       └── mopro-bindings/       UniFFI surface that exposes the adapters to Swift / Kotlin / TS
├── benchmarks/                   Time + memory measurements per backend × workload
├── scripts/
│   └── rebuild-mopro-bindings.sh A script to create the Mopro bindings that runs the adapters on mobile.
```

### `libs/mopro/` — proof backends

Each adapter exposes the same shape (`prove_*` / `verify_*` per workload), so the mobile app can swap backends behind the single Mopro UniFFI binding. The three are physically split because their toolchains and dependencies don't co-exist in one Cargo workspace:

| Crate             | Workspace      | Why separate                                                                                                                         |
| ----------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `binius-adapter`  | shared         | Plain crates.io deps; Rust 2024 edition                                                                                              |
| `plonky3-adapter` | shared         | Pinned to `p3-* = "0.5.2"`; uses `MerkleTreeHidingMmcs` + `HidingFriPcs` for ZK over Keccak-FRI                                      |
| `jolt-adapter`    | **standalone** | Needs `[patch.crates-io]` for the arkworks fork and pins Rust 1.94 in `rust-toolchain.toml` — incompatible with the shared workspace |
| `mopro-bindings`  | shared         | Aggregates the adapters and exposes them via `mopro_ffi::app!()`                                                                     |

The shared workspace lives at `libs/mopro/Cargo.toml`. Run `cargo check --workspace` from there to build binius + plonky3 + bindings together; run `cargo check` from inside `libs/mopro/jolt-adapter/` for jolt.

`mopro-bindings/MoproReactNativeBindings/` is the React Native package that ships the bindings. Hand-authored sources are tracked; build outputs (`ios/`, `android/`, `cpp/`, `lib/`, `*.xcframework/`, `node_modules/`) are gitignored — they're reproducible from `mopro build --platform react-native` (see `scripts/rebuild-mopro-bindings.sh`).

### Binius Benchmarks (Knowledge Proof, not ZK Proof)

Binius Knowledge Proof Benchmarks (Non-ZK)

| Date       | Layer                             | Backend | Device            | Prove ms (range / typical) | Proof bytes |
| ---------- | --------------------------------- | ------- | ----------------- | -------------------------- | ----------- |
| 2026-04-29 | L0: input==42                     | Binius  | Apple Silicon sim | ~25                        | 28 576      |
| 2026-04-29 | Plonky3 Fib(64)                   | Plonky3 | Apple Silicon sim | ~46                        | 98 948      |
| 2026-04-29 | L1: SHA-512('abc')                | Binius  | Apple Silicon sim | 77–119, mostly ~100        | 86 240      |
| 2026-04-29 | L2: HMAC-SHA512                   | Binius  | Apple Silicon sim | 78–130                     | 150,624     |
| 2026-04-29 | L3: PBKDF2 c=16 (naive)           | Binius  | Apple Silicon sim | 354                        | 255,744     |
| 2026-04-29 | L3: PBKDF2 c=2048 (naive)         | Binius  | Apple Silicon sim | 123,843                    | 468,416     |
| 2026-04-29 | L3: PBKDF2 c=16 (optimized)       | Binius  | Apple Silicon sim | 228                        | 183,936     |
| 2026-04-29 | **L3: PBKDF2 c=2048 (optimized)** | Binius  | Apple Silicon sim | 31,624                     | 439,904     |
| 2026-04-29 | L7: Mnemonic to Address           | Binius  | Apple Silicon sim | 37.001                     | 447,824     |

## Test layers

Three layers of tests sit on top of each adapter, each catching a different class of regression. Run them in order; an issue surfaced at a higher layer is usually a symptom of something already broken at a lower one.

| Layer            | What it verifies                                                                                                                                            | Where                                                                                       | How to run                                                                                                                                                                                                |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rust unit tests  | Adapter `prove_*` / `verify_*` roundtrip per layer; reference (out-of-circuit) implementations match the in-circuit ones byte-for-byte; bad inputs rejected | `libs/mopro/<backend>-adapter/src/<layer>.rs` under `#[cfg(test)] mod tests`                | `cargo test -p binius-adapter` and `-p plonky3-adapter` from `libs/mopro/`; `cargo run --release` with a subcommand from inside `libs/mopro/jolt-adapter/`                                                |
| Benchmark sweeps | Cold + hot wall time, peak RSS, peak footprint per layer at increasing input size                                                                           | Same files, marked `#[ignore]` so they don't slow down `cargo test`                         | `python3 scripts/bench.py [--prover binius\|jolt\|plonky3] [--challenge L7]` — each trial runs in its own subprocess and writes a row to `MoproSetup.md` immediately, so a crash mid-sweep loses one trial only |
| Mobile dev screen| Whole prove → verify path through the UniFFI shim on simulator or physical device; visual button per layer                                                  | `apps/mobile/shor-stop/src/app/(app)/(tabs)/proofs/dev.tsx` (only registered in `__DEV__`) | `./scripts/rebuild-mopro-bindings.sh` after any Rust change, then `npx expo run:ios --device` (or `run:android`), then `npx uri-scheme open shorstop:///proofs/dev --ios`                                 |

## ZK Benchmarks

### L0 — check_42 (trivial assertion)

| Prover  | Time (cold) | Time (hot ×3)            | RSS    | Peak   |
| ------- | ----------- | ------------------------ | ------ | ------ |
| Binius  | 170 ms      | 170 ms / 160 ms / 160 ms | 110 MB | 108 MB |
| Jolt    | TBD         | TBD                      | TBD    | TBD    |
| Plonky3 | —           | —                        | —      | —      |

### L1 — SHA-512 (single block, 128 B)

| Prover  | Time (cold) | Time (hot ×3)            | RSS    | Peak   |
| ------- | ----------- | ------------------------ | ------ | ------ |
| Binius  | 670 ms      | 670 ms / 660 ms / 670 ms | 229 MB | 228 MB |
| Jolt    | TBD         | TBD                      | TBD    | TBD    |
| Plonky3 | —           | —                        | —      | —      |

### L2 — HMAC-SHA512

| Prover  | Time (cold) | Time (hot ×3)            | RSS    | Peak   |
| ------- | ----------- | ------------------------ | ------ | ------ |
| Binius  | 1.94 s      | 1.87 s / 1.89 s / 1.92 s | 363 MB | 339 MB |
| Jolt    | TBD         | TBD                      | TBD    | TBD    |
| Plonky3 | —           | —                        | —      | —      |

### L3 — PBKDF2-HMAC-SHA512, c=1

| Prover  | Time (cold) | Time (hot ×3)            | RSS    | Peak   |
| ------- | ----------- | ------------------------ | ------ | ------ |
| Binius  | 1.88 s      | 1.91 s / 1.96 s / 1.90 s | 357 MB | 337 MB |
| Jolt    | TBD         | TBD                      | TBD    | TBD    |
| Plonky3 | —           | —                        | —      | —      |

### L3 — PBKDF2-HMAC-SHA512, c=2

| Prover  | Time (cold) | Time (hot ×3)            | RSS    | Peak   |
| ------- | ----------- | ------------------------ | ------ | ------ |
| Binius  | 3.81 s      | 3.83 s / 3.79 s / 3.82 s | 409 MB | 387 MB |
| Jolt    | TBD         | TBD                      | TBD    | TBD    |
| Plonky3 | —           | —                        | —      | —      |

### L3 — PBKDF2-HMAC-SHA512, c=4

| Prover  | Time (cold) | Time (hot ×3)            | RSS    | Peak   |
| ------- | ----------- | ------------------------ | ------ | ------ |
| Binius  | 9.68 s      | 9.62 s / 9.75 s / 9.80 s | 444 MB | 396 MB |
| Jolt    | TBD         | TBD                      | TBD    | TBD    |
| Plonky3 | —           | —                        | —      | —      |

### L3 — PBKDF2-HMAC-SHA512, c=8

| Prover  | Time (cold) | Time (hot ×3)               | RSS    | Peak   |
| ------- | ----------- | --------------------------- | ------ | ------ |
| Binius  | 29.98 s     | 30.14 s / 30.03 s / 30.16 s | 836 MB | 779 MB |
| Jolt    | TBD         | TBD                         | TBD    | TBD    |
| Plonky3 | —           | —                           | —      | —      |

### L4 — BIP-32 m/44'/60'/0' (Ethereum)

| Prover  | Time (cold) | Time (hot ×3)               | RSS    | Peak   |
| ------- | ----------- | --------------------------- | ------ | ------ |
| Binius  | 24.23 s     | 24.20 s / 24.67 s / 24.04 s | 827 MB | 771 MB |
| Jolt    | TBD         | TBD                         | TBD    | TBD    |
| Plonky3 | —           | —                           | —      | —      |

### L5+L6 — secp256k1·G + Keccak → ETH address

| Prover  | Time (cold) | Time (hot ×3) | RSS | Peak |
| ------- | ----------- | ------------- | --- | ---- |
| Binius  | TIMEOUT     | —             | —   | —    |
| Jolt    | TBD         | TBD           | TBD | TBD  |
| Plonky3 | —           | —             | —   | —    |

### Keccak n=1 (single permutation)

This is relevant for Ethereum, and also is a proxy estimate for SHA-512.

| Prover  | Time (cold) | Time (hot ×3)            | RSS    | Peak   |
| ------- | ----------- | ------------------------ | ------ | ------ |
| Binius  | 210 ms      | 200 ms / 200 ms / 230 ms | 185 MB | 183 MB |
| Jolt    | TBD         | TBD                      | TBD    | TBD    |
| Plonky3 | TBD         | TBD                      | TBD    | TBD    |

### Keccak n=8 (eight permutations)

| Prover  | Time (cold) | Time (hot ×3) | RSS     | Peak    |
| ------- | ----------- | ------------- | ------- | ------- |
| Binius  | TIMEOUT     | TIMEOUT       | TIMEOUT | TIMEOUT |
| Jolt    | —           | —             | —       | —       |
| Plonky3 | TBD         | TBD           | TBD     | TBD     |

### L7 — full BIP-39 → ETH address pipeline

| Prover  | Time (cold) | Time (hot ×3) | RSS     | Peak    |
| ------- | ----------- | ------------- | ------- | ------- |
| Binius  | TIMEOUT     | TIMEOUT       | TIMEOUT | TIMEOUT |
| Jolt    | TBD         | TBD           | TBD     | TBD     |
| Plonky3 | —           | —             | —       | —       |
