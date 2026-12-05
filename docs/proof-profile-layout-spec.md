# Accepted proof-profile organization

Status: accepted organization.
Implementation is delivered through separate Plonky3 and Binius pull requests.

## Code and package boundaries

Keep the supported and reference proof implementations together on `main` after their changes are accepted.
Use short-lived branches for individual changes.
Keep the existing Plonky3 adapter as one package with explicit circuit modules and proof profiles.
Retain `sha512_air` for the wide generic compression circuit and `compact_seed_sha` for the round-based 32-byte account-seed circuit.
Share arithmetic, encoding and private-link helpers inside the package.

Retain `binius-adapter` and its existing dependency pin.
Keep the new IronSpartan recovery implementation in the separate `binius-recovery-experiment` package with its exact dependency pin and independent lock.
Build and test that standalone package explicitly rather than assuming the existing workspace test command covers it.
Use a new package boundary when dependency revisions, toolchains or public APIs require independent maintenance.

## Proof selection and compatibility

Keep the full mnemonic profile and its public APIs available.
Keep Plonky3 recovery profile 10 for the SLIP-0010 seed, profile 11 for the wide account-seed circuit and profile 12 for the compact account-seed circuit.
Prefer profile 12 when a caller chooses the 32-byte account-seed statement for new proofs.
Keep `prove_ed25519_seed` and `verify_ed25519_seed` fixed to wide profile 11.
Callers explicitly choose `prove_ed25519_seed_compact` and `verify_ed25519_seed_compact` for compact profile 12.
Keep the full mnemonic artifact version at 9 and the reduced profile tags at 10, 11 and 12.
Do not silently change a profile tag, artifact format or existing API to mean another circuit.
Each verifier must continue to fix its required profile independently of the untrusted proof.
Keep destination and recovery-context binding in every profile.

The compact circuit handles SHA-512 of a 32-byte account seed.
The full PBKDF2 and SLIP-0010 computation continues to use the existing generic SHA circuit.
Any broader round-based SHA replacement is a separate measured experiment.

## Baselines and validation

Retain independent fixture, malformed-input, context-binding and private-boundary checks for every maintained profile.
Keep representative wide and compact checks in CI, with an explicit job for the standalone Binius package.
Require selected baseline compatibility checks when shared helpers or artifact handling change.
Benchmark commands must name the engine and profile explicitly.
Keep existing benchmark reports and frozen source, executable, configuration and artifact hashes.
Preserve accepted historical source revisions with tags after the corresponding changes have been committed.
A tag must identify committed source; it does not replace the frozen overlays for previously measured uncommitted experiments.

## Scope

This organization does not rename packages or change the semantics of current native APIs.
No existing API becomes a compact-profile alias and no default profile changes.
The full mnemonic profile and profile 10 retain `sha512_air`; profile 11 retains it as an executable account-seed baseline.
Compact profile 12 is recommended only for new private 32-byte account-seed proofs.
It does not replace generic SHA-512 compression.
The [Plonky3 recovery workflow](../.github/workflows/plonky3-recovery.yml) runs focused release checks serially, including all recovery-profile native proofs and private-boundary regressions.
It excludes the NIST SHA runtime tests because their reference files are not tracked; those files are not needed to compile the selected checks.
These checks do not establish full mnemonic proving performance, mobile behavior or on-chain verification cost.
Mobile profile selection and deployment remain separate implementation work.
