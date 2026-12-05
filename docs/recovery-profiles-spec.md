# Experimental Solana recovery profiles

## Statements and API

Keep the production mnemonic profile and its APIs unchanged.
Add experimental Rust module `recovery_profiles` with two explicitly selected prover/verifier pairs.
`prove_slip10_seed(seed: &[u8; 64], destination: &[u8; 32], blockhash: &[u8; 32], account: u32, change: u32)` proves SLIP-0010 master derivation and the four hardened levels `m/44'/501'/account'/change'`, SHA-512 expansion of the final child seed, clamping, Ed25519 multiplication, and canonical public-key encoding.
`prove_ed25519_seed(seed: &[u8; 32], destination: &[u8; 32], blockhash: &[u8; 32])` proves SHA-512 expansion, clamping, Ed25519 multiplication, and canonical public-key encoding.
Each prover returns `Result<Vec<u8>, Plonky3Error>`.
Each matching verifier returns a public `VerifiedRecovery` record containing address, destination, blockhash, profile and optional raw account/change path.
Use the function names `verify_slip10_seed` and `verify_ed25519_seed`; the selected function fixes the required profile independently of the artifact.
The Ed25519-only profile has no derivation-path claim and requires no path in its artifact.
The SLIP-0010 profile validates both raw indices below `2^31` before witness generation or setup.
Neither profile proves mnemonic knowledge, PBKDF2, historic ownership, or a particular seed provenance.
No mobile UI or generated-language binding changes belong in this experiment.

## Artifact and verification

Use a distinct eight-byte magic `SHORRCP1`, format version 1, engine profile 801, and separate profile tags 10 and 11 for SLIP-0010 seed and Ed25519 seed respectively.
The public artifact may contain only these identifiers, the public statement, optional path and native proof bytes.
Do not serialize seed, scalar, intermediate digest, RNG state, private offsets, or prover-owned preprocessing.
Reject malformed or trailing artifact/proof bytes, wrong magic/version/engine/profile, missing or unexpected path, and invalid path indices.
The verifier reconstructs the AIRs, heights and preprocessing from its required profile and the validated public statement.
Decode the canonical public address into coordinates for Ed25519 public values and use the same address in the public composition values.
Cross-profile proofs, including retagged native proofs, must be rejected.
The production mnemonic verifier must reject both reduced artifacts.

## Private computation

Add explicit `new_private_seed_root()` constructors to `Slip10HmacAir` and `Slip10Air`.
The HMAC root constructor preserves private mode, path/public values, master constants, padding, transitions, SHA lookups and final child send, and omits only the receive from the PBKDF2 seed bus.
The expansion root constructor preserves private mode, seed/digest bit checks, the SHA expansion receive and all 32 indexed scalar-byte sends, and omits only the receive from the SLIP child-seed bus.
Existing default and `new_private()` behavior must remain identical.
The SLIP profile uses one 21-compression SHA sender, the private-root SLIP HMAC, normal private seed expansion, private Ed25519, range table and public composition AIRs.
The Ed25519 profile uses one single-compression SHA sender, private-root seed expansion, private Ed25519, range table and public composition AIRs.
All scalar bytes remain private and are bound between expansion and Ed25519 by existing indexed lookup tuples.
Use the existing arithmetic and witness generators.
Preserve the exact pinned Plonky3 revision, Rust 1.99.0, BabyBear quartic extension, Keccak, hiding PCS/MMCS, fresh private randomness, 78 queries, log blowup three, four random codewords, PoW/folding settings, and minimum 256-row height.
Only public preprocessing uses the deterministic setup configuration.

## Validation and measurements

Check symbolic lookup declarations to show each root mode omits exactly its upstream receive and retains its downstream bindings.
Verify independent fixtures for default and nondefault SLIP paths and independent RFC 8032 Ed25519 seed vectors.
Test public address, destination, blockhash and path tampering, malformed headers, cross-profile rejection, and retagged proofs.
Use adversarial witness overrides to regenerate downstream consumers after substituting the child seed, expanded digest or scalar; the honest upstream relations must reject those proofs.
Run the existing native lookup privacy regressions and selected full-chain regressions after adding the boundary modes.
Keep the full 2,048-iteration profile as the comparison baseline.
Use the same mnemonic-derived fixture and public context for all three profiles, with independent host derivation of the 64-byte and 32-byte witnesses.
Measure off-circuit witness preparation separately from each proving API.
Run proving and verification in separate fresh processes, retain artifacts and hashes, and independently check the expected address.
Measure a cold trial plus three subsequent warm trials per profile in alternating order and report warm medians and ranges.
Record prove/verify API time, proof bytes, process RSS and Darwin physical footprint, identities and failures.
Run all native work serially under 900-second build and 600-second proof/check limits, with 10 GiB process-group RSS and physical-footprint limits.
These are different proof statements and must be labeled as such in reports.
