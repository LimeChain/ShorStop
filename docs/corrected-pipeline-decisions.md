# Corrected pipeline decisions

This record covers the corrected mnemonic-to-Solana relation and its private AIR boundaries.
The implementation contract is [corrected-pipeline-spec.md](corrected-pipeline-spec.md).
These decisions use the current source inspection and the user's approved correction scope; they do not report a completed corrected proof or benchmark.

## 1. Prove the standard Ed25519 seed expansion

Context: `bip39_to_solana.rs` directly clamps the first 32 bytes of the last SLIP-0010 output, and `slip10_air/air.rs` enforces that same direct-clamp relation.
The correct Ed25519 public key hashes this child seed with SHA-512 before clamping the first 32 digest bytes.

Options considered were a constrained SHA compression lookup, a new independent SHA implementation inside the extractor, or a host-only hash followed by the existing extractor.
The host-only option does not prove the required relation and is not viable.
A new SHA implementation duplicates existing constrained computation.

Decision: repurpose the existing extractor as a one-row expansion bridge, receive the child seed on the existing private bus, and receive `SHA512(IV, pad(child_seed))` on the existing compression bus.
Append the one compression to the existing SLIP-0010 SHA shard rather than adding another AIR instance.
The chain keeps its actual 11 instances; the older module commentary's count of 10 is stale.

Consequences: the expansion is checked in the proof and adds one real SHA row plus a small digest witness.
The SHA shard still pads to 256 rows under the corrected profile.
Neither the expanded digest nor the scalar becomes a public value.

## 2. Move secret cross-AIR boundaries to global buses

Context: the artifact currently serializes `keysched_pv`, `seed_packed_pv`, and `ed25519_pv`.
`seed_packed_pv` reveals the complete 64-byte PBKDF2 seed, while the scalar tail of `ed25519_pv` reveals the private scalar.
The public HMAC states also expose secret-derived intermediate state.
Simply deleting these fields would disconnect constraints because the verifier currently supplies the same public vectors to several AIRs.

Viable options were private global lookups, merging the linked AIRs into wider combined traces, or adding separate cryptographic commitments to each boundary with constrained opening checks.
The repository already has a working global compression bus, a PBKDF2 U-output bus, a SLIP-0010 child-output bus, and an accepted compatibility bridge.
Merging traces would align unrelated heights and widen large traces.
Additional commitments would add hashing and another binding protocol without removing the need for constrained links.

Decision: use `hmac_key_states`, `pbkdf2_seed`, and `ed25519_scalar_bytes` for the three missing private boundaries, retaining the existing private buses.
The keyschedule sends each tagged state once; Pbkdf2Hmac receives the two states once and proves they remain constant across its real rows.
This uses unit sender counts, matching the compatibility bridge's bounded-send assumption.
The scalar bus uses byte indices because the Ed25519 AIR already reconstructs one scalar byte at each byte-end row.

Consequences: Pbkdf2Hmac needs 64 additional private state columns, while PBKDF2 and SLIP-0010 can use values already constrained in their traces.
Removing serialized fields is paired with removing production secret PVs.
Isolated component proofs may retain explicit public boundary modes so their focused tests do not require unrelated pipeline consumers.
The production layout fixes private mode locally and checks its expected PV counts.

## 3. Derive public affine coordinates from the compressed address

Context: the current Ed25519 AIR uses public affine `x` and `y` in its final boundary, while the wrapper returns bare `y` without the sign bit.
Both affine coordinates are determined by a canonical compressed Ed25519 public key and are not secret intermediates.

Two viable implementations were considered.
The first adds private affine-coordinate columns, canonicality/range witnesses, and an in-AIR parity/compression constraint, publishing only the compressed key as Ed25519 PV.
The second retains affine coordinates as Ed25519 public inputs, stores only the compressed address in the artifact, and lets the verifier strictly decode that public address into the exact canonical affine inputs for the existing boundary.
Both bind the point computed from the private scalar to the public address.

Decision: retain public affine inputs and use deterministic strict public-input decoding.
The artifact contains no redundant `x` or `y` fields and no scalar field.
The verifier reconstructs canonical coordinates from the address, rejecting invalid encodings before verifying `[s]B = (x,y)`.
Composition uses the same address bytes.

Reasons: this preserves the existing Ed25519 final boundary and avoids new endpoint witness columns and non-native comparison constraints.
Public decoding cannot replace any private derivation step: it operates only on the public claim, and the AIR still must prove the computed point equals that claim.
Exact integer operations can use the existing `num-bigint` production dependency.

Consequences: the public codec becomes part of verifier input validation and must reject noncanonical y values, nonsquares, the forbidden zero-x sign, and inconsistent recompression.
Independent dalek fixtures test its decoding and encoding, including both signs.
A host-only calculation of a private hash or scalar remains forbidden; it is not equivalent to this public-input processing.

## 4. Bind the requested path and production iteration count

Context: account/change are currently private per-row SLIP-0010 witness cells, their hardening is not required by the AIR, and `verify` accepts every nonzero artifact iteration count.
That behavior does not expose which requested path or BIP-39 work factor the verifier accepted.

Viable policies were proving existence of any permitted private path, or making the caller-selected path part of the public claim.
The approved API takes explicit account and change indices and the corrected statement is intended to agree with standard wallet derivation for those indices.

Decision: use public account/change metadata, reject indices outside the unhardened 31-bit range, and reconstruct all four hardened path indices on both sides.
Production verification requires 2,048 iterations.
Reduced work factors use an explicit helper with an expected iteration count supplied by the test or benchmark caller.

Consequences: the verifier cannot silently accept a reduced-work-factor artifact or a different path.
Account/change and iteration count are meaningful public statement parameters.
The returned address/destination/blockhash API remains unchanged.

## 5. Pad all small committed traces and match preprocessing exactly

Context: Plonky3 0.8.0 enforces `N >= 2*(queries + extension_degree*opening_points)` for hiding commitments and preprocessing.
With 78 queries and degree-four challenges, the existing two-row and 32-row shards fail this check.
The current PBKDF2 AIRs also assume that every physical row is real, and their height calculation accepts arbitrary nonzero `c` without canonical power-of-two padding.

Viable options were safe padding at the current configuration, combining shards into larger traces, or lowering the disclosure budget.
Lowering queries or disabling hiding conflicts with the accepted controls.
Combining shards adds wider traces and changes more of the existing design.

Decision: use a shared checked `max(256, next_power_of_two(real_rows))` rule for small traces and preprocessing, retain the existing fixed 256-row Ed25519 and 65,536-row range table, and derive all metadata from the same plan.
Add real-row, last-real-row, and real-transition selectors where the existing AIRs lack them.
Keep exact semantic row counts and zero lookup multiplicity in the tail.

Consequences: a padded fold must emit on row `c-1`, not on the physical last row.
PBKDF2 HMAC transitions must stop after its last real outer row.
SHA tails remain valid compressions because their arithmetic is unconditional.
Keyschedule tails must also satisfy its unconditional IV/key constraints.
Every new selector contributes to actual symbolic degree analysis and must be reflected in preprocessing widths and next-row declarations.
The padding rule and corrected circuit apply to both versions so the benchmark compares the same statement and layout policy.

## 6. Reconstruct the public preprocessing root independently

Context: the existing artifact carries the salted preprocessing root, and `build_verify_common_data` reconstructs widths, degrees, and lookup packing around that supplied root.
It does not independently pin the root to the expected selector tables, fixed-base table, or range table.
The upstream 0.8.0 `common.rs` commits the preprocessing matrices supplied by the AIRs, and `hiding_pcs.rs::commit_preprocessing` zero-interleaves them before the hiding MMCS salts the commitment.

Viable options were an independently generated trusted public setup index, a deterministic public-only setup configuration reconstructed locally, or replacing all preprocessing with algebraically constrained columns.
A shipped index adds artifact distribution/version management, while eliminating preprocessing changes the fixed-base and range-table design substantially.

Decision: construct the same deterministic public-only configuration on both sides, run native setup locally, and use its root/common data.
Keep an entirely separate fresh OS-seeded configuration for all private proof commitments and masks.
The artifact cannot supply or override the preprocessing root.

Reasons: preprocessing contains public constants and selectors, so reproducible public salts do not reveal a private witness.
Separating configurations ensures public seeds cannot predict any private commitment or mask stream.
Native setup also avoids maintaining a second implementation of 0.8 lookup packing.

Consequences: verification includes public preprocessing reconstruction unless a correctly keyed public cache is used.
That setup cost belongs in corrected benchmark measurements.
The public setup may be reused; private proof commitment/opening data remains single-use.
The 0.5.2 port reconstructs its own native root and layout rather than reusing 0.8 proof data.
The input MMCS, FRI MMCS, and polynomial masks use explicit separate RNG streams in both builds.
Native 0.5.2 copies MMCS RNG state when cloning while 0.8 forks it, so the constructors do not rely on cloning for stream separation.
This removes a configuration difference from the comparison without asserting that the old clone behavior was exploitable.

## 7. Enforce byte bounds on radix-256 Ed25519 limbs

Context: Ed25519 arithmetic uses 8-bit limbs and base 256, but current range events send each limb only to a complete 16-bit table.
The comments' byte bound therefore does not follow from that lookup.
Carry cells intentionally require the wider 16-bit range.

Viable fixes were a separate byte table, per-limb bit decomposition, or an additional scaled lookup against the existing table.
A separate table adds another committed instance and its setup; decomposition adds many bit columns.

Decision: send both `limb` and `256*limb` to the existing range table for every byte limb, while preserving one raw lookup for each carry.
The raw lookup bounds the integer limb first, so the scaled product remains below BabyBear's modulus.
Together, the two lookups force the limb into `[0,255]`.

Consequences: range-event counts and auxiliary lookup work increase, and honest event extraction must match both sends exactly.
This addresses the concrete radix-bound gap found while implementing canonical endpoint behavior.
It does not constitute a full soundness audit of the inherited curve AIR.

## 8. Compare corrected versions with independent expected statements

Context: prior native verification could succeed for the old direct-clamp/bare-y statement, and old artifacts explicitly disclosed secrets.
Those measurements cannot stand in for the corrected private standard-address statement.

Decision: implement and validate one canonical corrected pipeline first, then port only native API/lookup/setup mechanics to the isolated 0.5.2 build.
Use identical public fixtures, work factors, paths, padding, security settings, serial policy, resource limits, and acceptance criteria.
Require independent standard-address checks through the real API, and retain each artifact, source/configuration receipt, and failed attempt.

Consequences: baseline and candidate proof bytes need not match and are verified with their native engine.
A full-pipeline comparison exists only after both corrected versions complete the same case.
Timeouts, resource aborts, setup failures, and missing fixtures remain distinct outcomes.
Explicit public-secret removal is checked structurally and through PV shapes; any broader privacy or post-quantum security claim keeps its separate proof boundary.

## 9. Preserve separate review and commit boundaries

Context: the user explicitly requested separate commits for the byte-range correction and trusted canonical preprocessing root.
The current dirty compatibility upgrade is prior work, and a separate user process must finish before Docker is stopped and validation can begin.

Decision: the parent first captures the existing upgrade, then coordinates independent byte-range and preprocessing fixes, then the main derivation/private-link/padding correction, with the mobile address guard separate as well.
Agents may edit and review source while waiting, but must not compile, test, prove, or benchmark until read-only Docker status confirms the daemon has stopped after the other process finishes, or the user explicitly releases the gate.
Detect that state without requesting another confirmation, and do not stop Docker or interfere with another process.
The root owner commits each slice; design and implementation agents do not commit on their own.

Consequences: the small arithmetic-bound and preprocessing-trust fixes can be reviewed independently of the larger relation change.
Their source changes must not depend on the later private-link migration, and validation status must remain accurately labeled until the user releases the runtime gate.

## Source anchors and open decisions

The inspected implementation lives under `libs/mopro/plonky3-adapter/src/`.
The key anchors are `bip39_to_solana.rs` artifact/prove/verify/layout setup; `hmac_air/keysched.rs` role/state output; `hmac_air/pbkdf2_hmac.rs` public state reads and compression lookups; `pbkdf2_air/air.rs` final-row seed output; `hmac_air/slip10_hmac.rs` master-seed/path binding and child-output bus; `slip10_air/air.rs` raw-child clamping; `ed25519_air/air.rs` scalar-byte accumulation/output/range sends; and `ed25519_air/prove_verify_helpers.rs` matching range events.
The upstream source anchors are the cached 0.8.0 `p3-batch-stark/src/common.rs`, `p3-fri/src/hiding_pcs.rs`, and `p3-merkle-tree/src/hiding_mmcs.rs`.

No user decision remains open for this approved implementation scope.
Implementation must still verify the constructor-mode coverage, true symbolic degrees, all hiding opening schedules, and native 0.5.2 compatibility against focused checks.
Measured performance, ability to finish the full workload within host resources, and a complete AIR/privacy audit remain unestablished until the corresponding work is completed.
