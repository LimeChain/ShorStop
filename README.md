# Shor Stop

***Post-Quantum Fund Recovery via ZK-Proofs***

Shor Stop is a proof-of-concept that lets a user salvage assets from a legacy ECDSA (secp256k1) or Ed25519 address into a post-quantum address (ML-DSA or FN-DSA). The user proves knowledge of a BIP-39 mnemonic via a ZK proof and authorizes a one-time transfer of funds — without ever exposing the seed to the network, the chain, or any third party.

## Goals of the PoC

1. **Benchmark** reasonable combinations of proof system (Jolt / SP1 / Noir), PQ signature scheme (ML-DSA / FN-DSA), and execution surface (mobile / web) across proving time, resource use, and on-chain verification cost.
2. **Motivate chains** to add precompiles or syscalls for post-quantum salvage by quantifying the gap between off-chain feasibility and current on-chain cost.

There is no consensus yet on how blockchains should handle the quantum threat to zombie accounts. This PoC is not a production wallet and does not claim to be.

## Scope

- **Chains.** Solana (Ed25519, derivation path `m/44'/501'/account'/0'`) is the primary target for the on-chain demo. Bitcoin and Ethereum (ECDSA secp256k1) are in scope for the circuit and benchmarks; whether a full on-chain PoC is produced for them is a secondary objective.
- **Surfaces.** React Native app for Android and iOS; web app for desktop browsers.
- **Proof backends.** Jolt, SP1, and Noir, all implementing a common `Prover` interface.
- **Destination signature schemes.** Both ML-DSA-65 (FIPS 204) and FN-DSA-512 (FIPS 206 draft), benchmarked against each other.

## What the proof asserts

> I know a BIP-39 mnemonic `M` such that
>
> - the address derived from `M` along the chain-specific derivation path at index `derivation_index` equals `legacy_addr`, and
> - the commitment `H(pq_pubkey ‖ chain_id ‖ program_id)` matches the value committed in the public inputs.

### Public inputs

| Field | Description |
| --- | --- |
| `legacy_addr` | The address being salvaged. |
| `pq_pubkey_commit` | `H(pq_pubkey ‖ chain_id ‖ program_id)` — binds the proof to a specific destination PQ public key on a specific chain. |
| `chain_id` | Identifier of the target chain. |
| `derivation_index` | Which account under the mnemonic is being salvaged. |

Binding `pq_pubkey` into the statement is the core anti-front-running property: a validator or RPC operator who sees the proof in flight cannot redirect the funds to their own PQ key, because the proof is only valid for the exact `pq_pubkey` the prover committed to.

### No on-chain replay registry

Once a legacy address is salvaged it is drained. Replaying the same proof against the same address succeeds but moves nothing. A proof cannot be replayed against a different address because `legacy_addr` is a public input. No salvage registry is required.

## Architecture

### Cryptographic core

- **Mnemonic → seed.** PBKDF2-HMAC-SHA512 with 2048 iterations over an NFKD-normalized English mnemonic. No passphrase support in the PoC.
- **BIP-39 checksum.** Validated client-side before any proving starts; catches typos in ~seconds rather than ~minutes.
- **Seed → chain key.**
  - *Solana / Ed25519:* SLIP-0010 hardened derivation all the way to `m/44'/501'/account'/0'`. Ed25519 under SLIP-0010 has **no** non-hardened derivation, so the full derivation happens inside the circuit.
  - *Bitcoin / Ethereum / secp256k1:* BIP-32. The hardened portion of the path runs inside the circuit; the unhardened tail is computed outside and verified by the on-chain program, keeping circuit size smaller on those chains.
- **Performance target.** Mobile 2024+ flagship, 8 GB RAM: p50 proving time < 45 s, p95 < 75 s. Web with WebGPU: p50 < 20 s. See [Requirements](Requirements.md#5-benchmark-criteria) for the full matrix.

### Proof system

The proof is a **pure STARK** end-to-end. No SNARK wrapping — that would defeat the post-quantum-soundness premise the project exists to make.

Three off-chain reference STARK verifiers, one per backend, are used for apples-to-apples benchmarking.

For on-chain verification, the project deploys the same STARK against three targets, each measuring something different:

- **Solana mainnet-compatible.** A native Anchor verifier program. Verification is split across multiple transactions using a `VerifierSession` PDA to accumulate state. Honest cost of the status quo.
- **Solana with a custom syscall (forked validator).** A forked `agave` validator running a private devnet adds a STARK-friendly syscall (e.g. `sol_stark_verify`, or finer-grained primitives such as `sol_poseidon2_babybear`). The same Anchor program calls the syscall and verifies in a single transaction. Demonstrates the cost with the precompile we are advocating for.
- **Ethereum L1.** A Solidity STARK verifier in a single transaction. Mature enough today (single-digit million gas) and gives a comparison datapoint against an EVM chain.

The delta between the first two is the headline of the project's advocacy story.

See [Requirements §3](Requirements.md#3-zk-proof-system) for the decision record.

### Mobile app

React Native for Android and iOS. Proving runs in a native background thread bound via JSI; the JS thread never holds mnemonic-derived bytes. Mopro v2 adapters drive Jolt and Noir, with GPU acceleration via Metal on iOS and Vulkan on Android.

Seed entry uses a **native view**, not a React `TextInput`. The mnemonic never crosses the JS-to-native bridge as a string; only an opaque handle does. See [Requirements §7.3](Requirements.md#73-secure-input-mobile).

Proving only runs while the app is foreground and the device is plugged in or at ≥ 50% battery.

### Web app

WebGPU (WGSL) drives MSM and NTT; a multi-threaded WASM path with atomics is the fallback for older hardware. Capability detection runs at load and dispatches accordingly.

Wrapping key management for the PoC uses **WebAuthn passkeys only (Tier 1)**. TPM-only, second-device (FIDO2 hybrid), and password-derived paths are documented as future work ([Requirements §10](Requirements.md#10-proposals-not-in-poc-scope)).

## Progress and time estimation

Progress is reported by named phase (witness generation, trace commitment, constraint evaluation, opening argument, wrapping, finalize) with a coarse `k / N` counter. Within-phase percentages are shown only where the backend reports them deterministically. Time estimates use a device-specific calibration constant computed at first launch, refined by live throughput measurement after the first phase completes, and adjusted for thermal state on mobile.

## Documentation

- [Requirements.md](Requirements.md) — detailed specification, threat model, interfaces, benchmarks, and proposals.
