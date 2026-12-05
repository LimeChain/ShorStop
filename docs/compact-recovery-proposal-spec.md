# Compact recovery experiment specification

Experimental profile 12 implements the compact SHA relation specified here.
The measured comparison is recorded in [compact-recovery-benchmark.md](compact-recovery-benchmark.md).

## Objective and limits

Use the 32-byte Ed25519-seed statement and current experimental profile 11 as the baseline.
Minimize serialized proof bytes and actual chain verification cost.
Target one Solana transaction carrying the complete proof and public inputs, verifying the proof and completing recovery atomically.
Treat 30 seconds total proving time and roughly 3 GB process physical footprint as ceilings, rather than minimizing memory independently.
Host measurements are comparison evidence; the target phones require separate validation.
Retain the seed-to-SHA-512-to-clamped-scalar-to-Ed25519 relation, canonical account encoding, private witnesses, public destination and recovery-context binding.
Preserve the current full-chain and reduced profiles for regression and comparison.

## First experiment

Before changing the circuit, record serialized proof bytes by component and verifier decode, canonical setup, PCS and constraint-verification timings.
Separate verification with freshly reconstructed setup from verification using a trusted precomputed verifier key.
The trusted key and common data must be generated from the verifier-owned circuit and pinned to the exact engine revision, profile, field/hash/FRI parameters, heights, opening declarations and preprocessing.
Never accept untrusted prover-supplied preprocessing as a replacement for that key.

Add a distinct experimental account-seed profile for a SHA-512 compression represented over round rows.
Use the fixed SHA-512 IV, exact 32-byte message length and padding, 80 rounds, full message-schedule recurrence and final feed-forward.
Plan the complete real-row budget, including initialization, finalization and auxiliaries, before implementation.
The first candidate must remain within the existing 256-row padded SHA height.
The implemented layout has 81 real rows, 2,552 main columns and eight preprocessed columns.
It declares 1,792 next-used main columns; the pinned batch engine opens all 2,552 columns at the next out-of-domain point because the declaration is nonempty.
Use explicit working-state and rolling message-schedule windows rather than introducing a new general memory argument.
Account for any retained input bits needed to bind the final compression tuple to the existing expansion AIR.
Keep the current private seed, expanded-digest and indexed scalar-byte bindings.
Keep degree and range constraints sound and preserve the current proof parameters for the first comparison.
Record main, permutation, quotient and next-row opening widths; extra openings must be included in the size comparison.
Do not use the old unsupported 250–400-column target as an acceptance assumption.

Run the existing independent vectors, wrong-seed, public-context, profile and regenerated-consumer rejection checks.
Run complete fresh prove/verify pairs with the same fixture and public context as the baseline.
Report warm medians and ranges, complete proving cost, artifact bytes, pure verification and setup cost separately, peak RSS and physical footprint.
The current diagnostic separates artifact decode, proof decode, public values, canonical setup and complete native batch verification.
It does not split the batch verifier further into PCS and constraint-evaluation costs.
Advance the candidate only if proof size or verification improves while respecting the budgets.
A lower-memory result alone does not justify a larger or slower-to-verify proof.

## Subsequent research gates

A hiding-WHIR candidate must prove the complete same account-seed relation.
The pinned WHIR adapter implements `MultilinearPcs`; integrating it requires a compatible constraint protocol rather than only changing the existing univariate batch-STARK PCS type.
Verify whole-protocol lookup privacy and soundness composition, not only PCS hiding.
A standalone commitment benchmark is diagnostic evidence and is not the final acceptance result.

Recursive compression must verify the exact inner transcript and public statement.
Budget the combined inner and outer proving time and their actual peak memory.
Keep every acceptance layer consistent with the post-quantum objective.
Do not reuse the previous exploratory low-query outer configuration as an equivalent security comparison.

## Chain delivery

Measure a concrete Solana verifier in compute units and an Ethereum verifier in gas.
Native wall-clock verification is not a substitute for either measurement.
Use trusted static verifier data and a proof reader compatible with chain memory limits.
Measure the complete serialized transaction, including signatures, account references, instructions and public inputs, against the format supported by the target cluster.
Measure verification and recovery together against that transaction's execution budget.
Preparatory proof-upload transactions are permitted as a fallback; they do not satisfy the primary one-transaction target.
If the fallback is pursued, fix the proof digest, verifier version and recovery context before processing it.
Incomplete, invalid or expired sessions must never authorize funds.
The atomic final transaction must recheck account eligibility, nonce and expiry, consume the nonce and execute the recovery once.
Freshness must remain valid across proving and any upload/verification preparation.
Chunking is a transport option, not a reduction in total data or verification cost.
