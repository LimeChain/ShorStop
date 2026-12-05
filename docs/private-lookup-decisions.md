# Private lookup decisions

## Upgrade to the upstream fix

The released Plonky3 0.8.0 and 0.9.0-rc.2 packages expose per-AIR lookup totals that depend on private witness values.
The current scope is the production Solana adapter and native APIs; historical engine profiles are preserved.
The user requested an upstream upgrade instead of a local backport.

Use [Plonky3 PR 2591](https://github.com/Plonky3/Plonky3/pull/2591) at exact commit `62b250308b405e4a03181f0884d55b504d1657f3`.
The inspected PR is open and unmerged, and its package versions still say 0.8.0.
All dependency pins and the lockfile therefore use the complete Git revision rather than a floating branch or package-version label alone.
The adapter upgrades with the upstream code and has no local protocol patch.

The previous custom masking proposal is superseded.
A native upgrade avoids its extra mask columns, dummy interactions, and challenge-selection rules.
Putting the complete relation in one AIR would require a substantial trace/range redesign under the memory limit.
An outer proof would require a working constrained verifier and outer prover.
Neither is needed for the available upstream terminal fix.

## Preserve binding while hiding the totals

For real lookup sum `S_i`, native accumulator offset `d_i`, and challenge `gamma`, upstream publishes `T_i = S_i + gamma*d_i`.
It samples offsets uniformly with zero total and includes them in the permutation commitment before sampling gamma.
For nonzero gamma, the terminal vector is uniform over the zero-sum space and does not expose the real sums, assuming the PCS hides the committed traces and the Fiat-Shamir construction is secure.
If a dishonest prover chooses a nonzero offset sum, it can cancel an unbalanced batch at only one gamma value, adding a field-size soundness term.
The single-lookup-AIR case has zero offset and a terminal forced to zero by the native global check.

The gamma-zero event exposes bare totals with probability approximately `2^-123.63` at the current field size.
This is the upstream statistical exception, not an exact-hiding guarantee.
We retain upstream unchanged and document the exception.
No existing query, field, hiding, degree, or work-factor setting is reduced.

The proof transcript adds the terminal-mask step and changes its bound interaction pattern.
Engine profile 801 identifies the new native transcript.
Artifact version 9 identifies the combined optimized circuit; version 8 was the unoptimized circuit with the same private engine.
Both the engine and artifact profile are checked before native proof decoding.
Native verification must also reject an old proof whose outer header has been retagged.

## Keep the measured circuit improvements

The user requested the optimized circuit as the current implementation.
Port all four candidate-E changes together: merged small SHA traces, omitted unused next-row openings, packed PBKDF2 carriers, and inlined SHA expressions with explicit carries.
The original experiment patches remain reproduction records; the combined changes now live in the adapter source.
The privacy fix remains the unchanged upstream dependency and applies to the optimized lookup declarations.
Revalidate the complete computation and compare profiles 8 and 9 with the same frozen engine and compiler.
This comparison isolates the combined circuit changes within the upgraded engine; it does not isolate the cost of terminal masking from other upstream changes.

## Evidence and limits

The exact upstream source and API responses were inspected, including the private PCS sampling path and commitment/challenge order.
The PR has a public review comment and passing non-skipped checks, but no recorded approving review was returned by the inspected GitHub reviews API.
This is not a merged release or a complete external audit of ShorStop.

The upstream example security report must not be copied as an exact proven-list-decoding claim.
[PR 2589](https://github.com/Plonky3/Plonky3/pull/2589) identifies the required decoding-list factor for post-commitment error terms.
The application retains its existing scoped parameter explanation and makes no new end-to-end 128-bit claim.

The [implementation spec](private-lookup-spec.md) defines the acceptance checks.
Initial unoptimized privacy results remain under `benchmarks/lookup-privacy-2026-12-05/`.
Combined optimized/private execution results and resource receipts are under `benchmarks/optimized-privacy-2026-12-05/`.
A successful dictionary-attack regression is evidence for that attack, while the masking argument depends on the native construction and its stated assumptions.
