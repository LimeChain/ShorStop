# Compact recovery proposal decisions

## Prioritize proof size and verification

The user accepts up to 30 seconds of proving and a working memory ceiling around 3 GB, with proof size and verification taking priority over further memory reductions.
The measured account-seed baseline is approximately 6 seconds proving, 0.808 seconds verification, 8.37 MiB and 1.46 GiB physical footprint.
The baseline therefore has room to spend additional proving time or memory on a smaller proof and cheaper verifier.
Those are host measurements and do not establish phone runtime or a universally safe phone memory limit.
Apple documents per-process termination and system memory pressure in its [jetsam guidance](https://developer.apple.com/documentation/xcode/identifying-high-memory-use-with-jetsam-event-reports).

## Change the SHA proof shape first

The baseline profile 11 SHA compression unrolls all 80 rounds into 18,936 columns.
Across 78 queries, its main-row openings contain 1,477,008 base-field values before the four hiding codeword columns.
At four bytes each this is 5.63 MiB of equivalent field storage, not a measured serialized component or serialization lower bound.
The pinned PCS already shares Merkle authentication siblings, and the SHA AIR already omits unused next-row main openings.
Neither is an unimplemented shortcut.

A one-compression account-seed proof is a different case from the old full-PBKDF2 multirow rewrite.
The full pipeline could require about 328,000 real SHA round rows, while one compression needs 80 rounds plus boundary and auxiliary rows.
If the complete new layout stays below 256 rows, it can reduce width without increasing padded height.
It may therefore reduce queried bytes and verifier hashing as well as memory.
Message-schedule windows, retained input and output bindings, carries and extra next-row openings must all be counted.
The old 250–400-column target is inconsistent with its own 512 state bits and possible 1,024-bit schedule window.
The earlier negative result is a reason for a bounded comparison, not a proof that this smaller specialization will fail.

The first implementation is specified in [compact-recovery-proposal-spec.md](compact-recovery-proposal-spec.md).
Profile 12 now implements 81 real SHA rows padded to 256, with 2,552 main columns.
The native comparison in [compact-recovery-benchmark.md](compact-recovery-benchmark.md) measures its effect against profile 11 in the same frozen executable.
It reduces warm median artifact bytes by 60.80% and full verification time by 52.27%, while satisfying the host proving and footprint budgets.
Retained full-chain, SLIP-0010-seed and wide account-seed artifacts from the preceding experiment also verify with the updated executable.
Those three compatibility checks are retained under `benchmarks/compact-recovery-2026-12-05/baseline-artifact-compatibility` in the original repository.

## Separate real verification from repeated setup

The 0.808-second API includes decoding and reconstructing public proving/preprocessing data before native verification.
There was no recorded stage-level timing breakdown when this experiment was proposed.
A chain verifier should use a trusted key rather than regenerate static public tables and commitments for every call.
The new diagnostic measures decoding, canonical setup and native batch verification separately, including repeated verification with the trusted setup reused.
This establishes native stage costs and does not implement a deployed verifier cache or reduce the payload by itself.
The canonical key must remain independently pinned; accepting prover-selected preprocessing would undo an earlier correctness fix.

## Pursue hiding WHIR as the structural compression candidate

The exact pinned Plonky3 source contains both WHIR and `HidingWhirPcs`.
They implement a multilinear PCS interface, while the current batch-STARK uses a univariate PCS interface.
This is a backend and constraint-protocol integration project, not a configuration toggle.
The [WHIR paper](https://eprint.iacr.org/2024/1586) supports investigating compact openings and fast verification.
Its headline PCS timings, field choices, security assumptions and server hardware are not ShorStop application measurements.
The complete seed relation and lookup privacy must be measured together.

A follow-up inspection of that exact source confirms that ordinary WHIR already proves multi-AIR machines with named lookups, different trace heights, preprocessing and next-row constraints.
The hiding adapter still lacks the prescribed table-opening integration required by that multi-STARK prover.
Adding that adapter alone would not preserve this application's privacy.
Multi-STARK opens raw main-column multilinear evaluations, while the current expansion trace repeats each private seed bit down an entire column.
Such a column evaluates to the seed bit itself.
The hiding PCS explicitly reveals requested evaluations, so PCS hiding alone does not conceal this value.
The compact SHA seed columns also expose a bit times a known row-indicator evaluation under a naive multilinear port.
The multi-STARK fractional-GKR lookup protocol is different from the batch-STARK protocol whose terminal masking this application currently uses.
A private WHIR experiment therefore requires masking for the trace evaluations, AIR reduction and lookup messages, in addition to the missing adapter.
These are source-derived integration and privacy requirements, not results from an implemented WHIR recovery proof.

Moving to a different proof system remains an alternative if this integration is unattractive.
Published lower-memory systems do not automatically improve proof size or verification, which are the present priorities.
An elliptic-curve SNARK wrapper would change the post-quantum acceptance assumption and is not an equivalent solution.

## Revisit recursion after reducing the leaf

The previous recursion experiment built about 25 million verifier witness slots and exhausted a 16 GB machine before producing an outer proof.
It verified an older approximately 24 MB inner proof and used exploratory outer settings.
It supplied no completed recursive size or timing result.
Reducing the inner queried width is a prerequisite worth testing before repeating that experiment.
Compatibility with the current lookup-mask transcript, privacy composition and matching security assumptions must be checked.
The current [recursion examples](https://plonky3.github.io/Plonky3-recursion/getting_started/examples.html) use different default security levels for WHIR and FRI and restrict `--zk` to FRI, so their defaults cannot be compared directly with this application.

## Target complete recovery in one transaction

The user permits preparatory proof uploads but wants the complete proof and verification to fit one transaction if achievable.
The preferred target is therefore a transaction carrying the complete proof and public inputs, verifying it and completing recovery atomically.
Permitted preparation is a fallback, rather than a reason to stop compressing the proof before testing the preferred target.
Success requires both the complete serialized transaction and verification plus recovery to fit the target cluster's limits.

Solana documents a 1,232-byte legacy/v0 transaction limit and a 4,096-byte v1 format.
Both are kilobyte budgets, far below the current proof.
Its [compute budget documentation](https://solana.com/developers/docs/core/fees/compute-budget) also distinguishes per-transaction compute limits from block scheduling, and documents a maximum 256 KiB program heap for the described execution budget.
The [transaction documentation](https://solana.com/developers/docs/core/transactions) gives the format size limits.
We have not run an SBF verifier, so native seconds do not establish block or transaction feasibility.

One retained account-seed artifact contains 8,774,276 bytes: 42,173 zero bytes and 8,732,103 nonzero bytes.
As raw calldata, its floor under [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) is 349,726,850 gas before ABI overhead.
That exceeds the 16,777,216 per-transaction cap specified by [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825).
This calculation diagnoses the current payload; it is not an executed EVM verifier measurement.

Preparatory proof-upload transactions are permitted as a fallback before one atomic final recovery.
If verification itself requires several steps, those steps need an authenticated state machine and a final one-time nonce check.
Chunking does not reduce total bandwidth, storage, compute or gas.
A chain-native verifier/precompile can improve execution cost but still needs a proof-delivery and resource-pricing design.
Batch aggregation can later amortize a final proof over many recoveries, but adds latency and does not by itself solve the individual mobile prover cost.
Optimistic verification or a PQ attestation committee would change the trust model and are separate protocol proposals.

There is no demonstrated path in the current implementation to a complete private PQ proof fitting inside a single Solana packet.
No concrete end-to-end post-quantum security level is established for the current profile.
Every backend comparison must state its field, hash, lookup, transcript, hiding and proximity assumptions explicitly.

## Compare the Binius IronSpartan route on the same reduced relations

The user explicitly selected the Spartan ZK route for the Binius comparison.
The cached candidate revision `487127b4af96f5d0c0bf2c960fcd0c706ef13b11` provides an IronSpartan outer construction through `ZKProver` and `ZKVerifier`.
Its source adds witness masks and random constraints; this identifies the implemented route but does not constitute a privacy audit.
The existing adapter has SHA-512 and HMAC gadgets but no Ed25519 gadget.
The experiment therefore adds constrained field arithmetic, fixed-base Edwards multiplication and canonical account encoding.

Use a standalone crate and lock to preserve the existing adapter and its prior benchmark sources.
Compare both private 64-byte SLIP-0010 seed and private 32-byte account-seed statements against their Plonky3 equivalents.
The [Binius specification](https://github.com/LimeChain/ShorStop/blob/04f1316cde5d78af91ef3ab46ab252b88f1d0a72/docs/binius-recovery-spec.md) is delivered in the independent [Binius pull request](https://github.com/LimeChain/ShorStop/pull/11).
Match host, toolchain, fixture, context, thread count and timing boundaries for the initial comparison.
The Binius route uses SHA-256 commitments, inverse rate 2 and upstream `SECURITY_BITS=96`.
That constant is not an established post-quantum security level, and the two engines do not have a matched end-to-end security analysis.
Report performance for the stated configurations without attributing differences solely to the proof-system design.
