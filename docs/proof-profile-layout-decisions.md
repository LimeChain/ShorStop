# Accepted proof-profile organization decisions

## Keep alternatives together on main

The user wants to use the improved SHA circuit while retaining the older implementations and research.
The user accepted modules and named profiles within a backend package on `main`.

| Option | Benefit | Cost |
| --- | --- | --- |
| Long-lived branch per implementation | Isolates large dependency or protocol experiments. | Shared fixes must be repeated, branches drift, and comparisons require separate checkouts. |
| Separate package per circuit variant on main | Gives each variant its own public API and build boundary. | The wide and compact Plonky3 circuits would need duplicated plumbing or an additional shared package. |
| Separate modules and named profiles within a backend package on main | Shares fixes and lets both implementations be built, tested and compared together. | Profile selection and artifact compatibility need explicit tests. |
| Historical tags and frozen benchmark artifacts | Preserve exact past source and measurements without ongoing code maintenance. | Archived variants do not receive new fixes or routine CI coverage. |

Use modules and named profiles for maintained variants, separate packages for independent backend dependencies, and tags plus frozen artifacts for historical snapshots.
Use short-lived branches to review and deliver changes into that layout.
Do not use an archive tag as the only home for an implementation that is still a useful live baseline.

## Preserve the distinction between the SHA circuits

The inspected experiment already contains `sha512_air` and `compact_seed_sha` side by side in `plonky3-adapter`.
The compact circuit is specialized for SHA-512 of one 32-byte Ed25519 seed.
It is not a measured replacement for every SHA compression in PBKDF2 and SLIP-0010.
Keep the generic wide circuit available for those computations and for account-seed profile 11.
Recommend compact profile 12 for new private 32-byte account-seed proofs while preserving explicit profile selection.
The existing `prove_ed25519_seed` API remains wide profile 11; `prove_ed25519_seed_compact` explicitly selects compact profile 12.
Keep profile tags 10, 11 and 12 and full mnemonic artifact version 9 unchanged.
Do not retag an old artifact, alias an old API to the compact circuit or change default behavior.
This retains the older work and makes the successful specialization usable without an unnecessary package split.

## Keep a package boundary for the new Binius route

The existing Binius adapter uses an older upstream revision than the new IronSpartan recovery package.
The experiment already keeps their dependency locks independent.
Retain that boundary while both implementations are maintained.
This means CI must invoke the standalone recovery package explicitly.
Moving it into a common workspace can be considered later if the dependency and toolchain arrangements become compatible and a shared lock is useful.

## Preserve executable baselines and historical evidence separately

Maintained baseline code receives focused compatibility tests and relevant shared fixes.
Historical results remain tied to the exact source, dependencies, configuration and executable that produced them.
Changes to shared code do not retroactively update those measurements.
The existing frozen benchmark overlays preserve the currently measured uncommitted source.
Once accepted changes are committed, tags can also identify the historical revisions.

The accepted implementation rules are in [proof-profile-layout-spec.md](proof-profile-layout-spec.md).
