# Binius IronSpartan recovery experiment

## Statements and API

Implement the two reduced Solana recovery statements in the standalone Rust crate `libs/mopro/binius-recovery-experiment`.
Keep its dependency lock separate from the existing adapters.
Pin every Binius dependency to `487127b4af96f5d0c0bf2c960fcd0c706ef13b11`.
Use the upstream `ZKProver` and `ZKVerifier` IronSpartan route with fresh cryptographic randomness.

The SLIP-0010 profile accepts a private 64-byte derivation seed and public account/change indices below `2^31`.
Constrain HMAC-SHA512 master derivation with key `ed25519 seed`, followed by the four hardened children `m/44'/501'/account'/change'`.
Constrain the exact child message `0x00 || parent_secret || ser32(index | 0x80000000)` and keep every child secret and chain code private.
The Ed25519-only profile accepts a private 32-byte account seed and has no path field.

Both profiles constrain SHA-512 of the 32-byte account seed, RFC 8032 clamping of its first 32 digest bytes, little-endian scalar interpretation, fixed-base Ed25519 multiplication and canonical public-key encoding.
Only the encoded address is a circuit input/output value.
Bind the domain, format, engine, profile, optional path, address, destination and recovery blockhash through `prove_sig` and `verify_sig`.
The artifact contains only this public statement and the opaque proof.
The experiment proves seed knowledge and makes no mnemonic provenance claim.

Expose `prove`, `verify_slip10` and `verify_ed25519` Rust APIs.
Each public verifier independently requires its profile and compares the expected statement with the artifact statement.
Reject invalid profile/path combinations, indices outside the raw range, noncanonical absent paths, malformed lengths and trailing artifact or transcript bytes.

## Arithmetic invariants

Use canonical field arithmetic modulo `2^255-19`.
Constrain every modular reduction and require its remainder below the modulus.
Witness-generation hints never replace constraints.
Construct the fixed-base table from verifier-owned curve constants.
Use complete extended Edwards additions with constrained scalar selection.
Require a valid nonzero projective-Z inverse, canonical affine coordinates and the canonical y encoding with the x parity bit.
Keep all intermediate coordinates and derivation values private.

## Verification and measurement

Check independent RFC 8032 fixtures and the shared default/nondefault SLIP-0010 fixtures.
Reject wrong seeds, substituted public targets, noncanonical field elements and changed affine or compressed outputs.
Check disconnected child, digest and scalar wires with downstream consumers regenerated.
Generate native proofs for both profiles and reject changed destination, blockhash, profile and SLIP path indices with matching changed metadata.
Reject modified and extended proof transcripts.

Use Rust 1.99.0, release optimization 3, thin LTO, one codegen unit, no supplied RUSTFLAGS and one Rayon thread for the initial matched-host comparison.
Include circuit construction, witness generation, setup, IronSpartan proving and artifact encoding in proving time.
Include artifact decoding, circuit construction, setup and complete verification in verification time.
Run proving and verification in separate fresh processes with the same public fixture and zero destination/blockhash as the Plonky3 comparison.
Retain source and binary hashes, resource guards, raw logs, proof bytes and independent address checks.
Report three warm trials and their ranges separately from the initial measured trial.
Apply the 30-second proving and approximately 3 GB footprint targets to complete proofs.
State the different proof parameters explicitly rather than claiming matched end-to-end security.

## Boundaries

The primary delivery target remains complete proof delivery, verification and atomic recovery in one Solana transaction.
Preparatory uploads are an allowed fallback.
Native timing does not establish Solana compute units or EVM gas.
Mobile bindings, physical-device validation and a deployed chain verifier are outside this bounded comparison.
