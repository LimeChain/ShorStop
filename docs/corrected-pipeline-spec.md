# Corrected mnemonic-to-Solana pipeline implementation spec

This spec defines the corrected statement for both Plonky3 0.5.2 and 0.8.0.
Production proves the derivation from mnemonic bytes through PBKDF2-HMAC-SHA512 with an empty BIP-39 passphrase and 2,048 iterations, SLIP-0010 at `m/44'/501'/account'/change'`, Ed25519 seed expansion, and canonical compressed Ed25519 public-key encoding.
The proof also binds a 32-byte PQ destination and a 32-byte recent blockhash.
This work does not add an on-chain verifier, transaction submission, blockhash freshness validation, BIP-39 word-list/checksum constraints, long HMAC keys, or a broader AIR security audit.

## 1. Public API and artifact

Keep `prove(mnemonic_bytes, pq_destination, recent_blockhash, account_index, change_index) -> Result<Vec<u8>, Plonky3Error>` and `verify(artifact_bytes) -> Result<(address, destination, blockhash), Plonky3Error>`.
Accept at most 128 mnemonic bytes with the existing empty-passphrase semantics; standard mnemonic callers supply NFKD-normalized UTF-8.
Reject account or change indices at least `2^31` before hardening.
Production `prove` and `verify` require `c = 2048`.
Keep explicit reduced-iteration helpers for tests and benchmarks, including `verify_with_iterations(artifact, expected_c)`; require `1 <= expected_c <= 2048` and exact agreement with the artifact.
The reduced helper must use the same circuit and validation as production.

Version the opaque postcard artifact and reject the old layout and unknown versions.
Its logical shape is `{magic, artifact_version, proof_engine_version, num_iterations: u32, account_index: u32, change_index: u32, address: [u8;32], pq_destination: [u8;32], recent_blockhash: [u8;32], proof_bytes: Vec<u8>}`.
The engine identifier selects only the verifier compiled into that build; reject a different engine identifier.
Do not serialize keyschedule states, the PBKDF2 seed, child seed, expanded digest, scalar, RNG seeds/state, or a prover-selected preprocessing root.
Decode and validate the fixed header, bounds, canonical address, and engine before constructing AIRs or allocating traces from metadata.
Reject trailing serialized data and malformed/truncated nested proof data with an error.
Never reduce untrusted integer encodings modulo BabyBear to accept malformed public values.

Use exactly these production public values: SHA senders `[]`; HmacKeysched `[]`; Pbkdf2Hmac `[]`; Pbkdf2 `[]`; Slip10Hmac the four hardened indices as 16 big-endian byte cells; Slip10 expansion `[]`; Ed25519 canonical affine `x[32] || y[32]` in little-endian byte cells; RangeCheckU16 `[]`; composition `address[32] || destination[32] || blockhash[32]`.
Construct the four path indices from validated account/change metadata and fixed purpose `44` and coin type `501` on both verifier and prover.
Bind every SLIP-0010 path byte to these public inputs and require hardening for all four indices.
Neither the artifact nor proof data can select an AIR's boundary mode or layout.

## 2. Private data flow and bus contracts

Keep the current 11-instance order: SHA PBKDF2, SHA keyschedule, SHA SLIP-0010 plus seed expansion, HmacKeysched, Pbkdf2Hmac, Pbkdf2, Slip10Hmac, Slip10 expansion, Ed25519, RangeCheckU16, composition.
Append the single Ed25519 seed-expansion compression to the existing SLIP-0010 SHA sender, giving that sender 21 real rows.
Each global lookup declaration contains one tuple; retain the existing compatibility bridge's direction translation and deterministic packing.
Every sender selector and receiver selector below is fixed by the verifier's preprocessing layout.
Every enabled send has multiplicity one; do not duplicate a secret state by an unconstrained or non-unit send count.

| Bus | Tuple and ordering | Sender | Receiver |
| --- | --- | --- | --- |
| Existing `sha512_compressions` | `h_in[32] || block[64] || h_out[32]` | Every real SHA compression | Existing HMAC consumers and the expansion bridge |
| New `hmac_key_states` | `role || state[32]`, role 0 ipad, 1 opad | Keyschedule's two real output rows | Two declarations enabled only on Pbkdf2Hmac row 0 |
| Existing `pbkdf2_outputs` | `iteration_index || U[32]` | Each real PBKDF2 outer row | Each real PBKDF2 fold row |
| New `pbkdf2_seed` | Final XOR accumulator packed into 32 limbs | PBKDF2 row `c-1` | SLIP-0010 master-inner row 1, packed from its message block |
| Existing `slip10_priv_outputs` | First 256 output bits, word-flat | Last SLIP-0010 outer row 19 | Expansion bridge row 0 |
| New `ed25519_scalar_bytes` | `byte_index || scalar_byte`, index 0 through 31 | 32 declarations on expansion row 0 | One receive at each Ed25519 byte-end row `8*j+7` |
| Existing `u16_range` | One integer field cell | Ed25519 range events | Existing fixed table with committed frequencies |

For SHA states and blocks, order words as SHA-512 specifies and pack each word into four low-first 16-bit limbs.
The existing helpers' word-flat bit index for digest byte `j`, bit `b`, is `64*(j/8) + 8*(7-j%8) + b`.
Use that mapping for both child-seed and expanded-digest bytes; scalar byte order is the first 32 SHA digest bytes interpreted as a little-endian Ed25519 scalar.
Keep tuple schemas in shared constants/helpers so both participants use identical tags, lengths, and order.

Add private `ipad_state[32]` and `opad_state[32]` committed columns to Pbkdf2Hmac.
Receive both states exactly once at row 0, constrain both arrays constant across every real-to-real row transition, and use those columns in all SHA compression tuples.
Remove their production PV reads.
PBKDF2 emits its seed directly from the constrained accumulator on its last real row.
SLIP-0010 receives that same tuple from its constrained master message bytes and removes its seed PV reads.

Repurpose `Slip10Air` as the child-seed expansion bridge.
Its row-0 primitives are the 256 child-seed bits and 512 expanded-digest bits, all constrained boolean.
Receive the unchanged child-seed tuple and receive a SHA compression tuple with fixed SHA-512 IV, the 32 child-seed bytes, `0x80`, zero padding, and a 128-bit big-endian bit-length suffix of `256`.
This is plain `SHA512(child_seed)`, with no preceding HMAC block.
Derive the 32 scalar-byte send expressions from expanded digest bytes 0 through 31, clearing byte 0 bits 0 through 2, clearing byte 31 bit 7, and setting byte 31 bit 6.
Host computation supplies witnesses only; the SHA lookup, boolean constraints, and scalar send expressions enforce this relation.

Keep Ed25519's scalar-bit and byte-accumulator constraints.
In production, replace its 32 scalar-PV equalities with receives of `(j, scalar_byte_accumulator)` at each byte-end row.
The bit-accumulator recurrence, byte-start constraints, clamping constraints, and final byte receive must cover all 256 scalar bits.
No public scalar slot remains in this mode.

For isolated component tests/benchmarks, an explicit `LinkMode::PublicValues` may retain existing public-boundary inputs while `LinkMode::PrivateBus` enables the private sends/receives above.
Expose explicit private constructors such as `HmacKeyschedAir::new_private()`, `Pbkdf2HmacAir::new_private(c)`, `Pbkdf2Air::new_private(c)`, `Slip10HmacAir::new_private()`, `Slip10Air::new_private()`, and `Ed25519Air::new_private()`.
Boundary modes share arithmetic, padding, and strict range checks.
Production layout construction must use private constructors and assert the PV counts specified in section 1.
The public component mode must never be selected from an artifact.

## 3. Canonical address and Ed25519 byte ranges

The artifact address is the canonical encoding `y_le[0..31]` with `(x mod 2) << 7` placed in the top bit of byte 31.
Proving obtains canonical affine coordinates from the final generated point and produces this encoding.
Verification strictly decodes the public address to canonical affine coordinates and supplies those coordinates, rather than prover-supplied coordinate arrays, to the existing Ed25519 output boundary.
Composition receives the same artifact address bytes as public values.

Implement one public-input codec using exact integers modulo `p = 2^255-19` and the existing Edwards `d` constant.
Clear the sign bit to read `y`; reject `y >= p`.
Compute `x^2 = (y^2-1)/(d*y^2+1) mod p`, reject a zero denominator or nonsquare, choose the root with the encoded parity, and reject `x = 0` with sign one.
Require canonical recompression to equal the input bytes exactly.
Return `x` and `y` as 32 canonical little-endian bytes each.
Use production `num-bigint`, already a dependency, for this public-only operation; do not add a secret-dependent verifier witness or reuse a private witness generator as the decoder oracle.
The Ed25519 AIR continues to prove `[s]B = (x,y)` through its existing final-row multiplication boundary.

For every existing Ed25519 radix-256 limb, including coordinate, intermediate, quotient, and public affine limbs, send both `limb` and `256*limb` to `u16_range`.
Keep offset carry cells as single raw 16-bit sends.
Update range-event extraction and declared send counts together, retaining both events even for a zero limb.
The raw bound makes `256*limb < 2^24 < BabyBear::ORDER_U32`, so the scaled lookup cannot pass through field wraparound.
Do not apply the scaled-byte rule to carries.

## 4. Heights, selectors, and preprocessing

Define one checked height function `N(real) = max(256, real.checked_next_power_of_two())` for nonempty committed traces, with checked products and field-domain limits.
Every committed small trace and its preprocessing must use the same padded height, in both engine versions and in reduced-iteration runs.
Reject zero real rows where a committed instance is required.
Keep Ed25519 at exactly 256 real rows and RangeCheckU16 at exactly 65,536 rows.

| Instance | Real rows | Committed main and preprocessing height |
| --- | ---: | ---: |
| SHA PBKDF2 | `2*c` | `N(2*c)` |
| SHA keyschedule | 2 | 256 |
| SHA SLIP-0010 plus expansion | 21 | 256 |
| HmacKeysched | 2 | 256 |
| Pbkdf2Hmac | `2*c` | `N(2*c)` |
| Pbkdf2 fold | `c` | `N(c)` |
| Slip10Hmac | 20 | 256 |
| Slip10 expansion | 1 | 256 |
| Ed25519 | 256 | 256 |
| RangeCheckU16 | 65,536 | 65,536 |
| Composition | 1 | 256 |

Use verifier-fixed preprocessing selectors for real rows, first/last real rows, real transitions, HMAC roles, and byte-end indices as needed.
No lookup may fire on a padding row.
For Pbkdf2Hmac, enable first-inner, other-inner, outer, and U-output interactions only on their exact real role rows.
Gate message chaining and private-state constancy to real-to-real transitions, including the final inner-to-outer transition and excluding the last outer-to-padding transition.
For the PBKDF2 fold, receive exactly `c` U tuples, initialize row 0, apply XOR only between adjacent real rows, and emit the seed on row `c-1`; do not use `when_last_row` for that output after padding.
Padding may use zero primitives when all semantic constraints are inactive, or a frozen valid accumulator; it must not add XOR inputs.
Prefer a single fixed `is_real_transition` column over products of multiple selectors when that keeps the existing degree budget.

SHA arithmetic remains active on every row, so its tail copies a valid generated compression row.
Keyschedule's padding must preserve its unconditional IV and key consistency constraints by copying a valid same-key row or by explicitly restricting those constraints to real rows.
Slip10Hmac retains real rows 0 through 19 and its last-output selector on row 19, with role selectors zero throughout the tail.
The expansion bridge and composition use only row 0 for semantic work and interactions.
Replace two-row-only copy assumptions in the existing Slip10 generator with a height-aware fill.
Do not extend Ed25519's fixed-base table or move its final boundary from row 255.

For each instance with base height `N`, use exact `log2(N)` and extended degree bits `log2(N)+1` because the hiding PCS has `is_zk = 1`.
Preprocessed metadata must use this same extended degree, actual width, instance order, and matrix-to-instance mapping.
At setup, check that every main/preprocessed height matches the planned base height and every nonzero preprocessing width matches the actual matrix width.
The preprocessing commitment domain has size `2*N`; lookup-packing degree calculations use the base trace domain of size `N`, matching the upstream engine's setup.
Use the native engine's setup routine for lookup packing on both sides, instead of maintaining a second handwritten packing algorithm.
Report actual symbolic constraint degrees after selector changes and keep quotient splitting within `log_blowup = 3`; do not retain an understated hardcoded degree cap.
List every preprocessed next-row column read by an AIR in `preprocessed_next_row_columns`, especially SLIP-0010's role transitions.

Construct preprocessing with a separate deterministic public-only configuration and domain-separated public ChaCha seeds fixed by the versioned circuit/profile.
Prover and verifier independently run the same native setup against their locally constructed AIRs and degree plan, using that configuration to obtain the same public root and lookup layout.
Use the resulting public preprocessing prover data with a separately constructed fresh secret-proof configuration whose MMCS salts and PCS masks have independent OS-seeded ChaCha streams.
Construct the input MMCS and FRI MMCS with separate RNGs rather than cloning one MMCS, since the two engine versions clone RNG state differently.
Never commit private traces with the deterministic public configuration, expose its derived state as a private RNG seed, or trust a root supplied by the artifact.
Cache only public setup data keyed by engine, circuit/profile version, iteration count, and layout; proof-private commitment/opening data is single-use.

Keep BabyBear, extension degree four, Keccak, hiding MMCS/FRI, serial execution, `log_blowup=3`, `log_final_poly_len=0`, `max_log_arity=1`, 78 queries, commitment PoW 0, query PoW 24, batch PoW 0 where present, and four random codewords.
For every committed matrix/opening schedule, check `N >= 2*(78 + 4*opening_points)` with the engine's actual conservative opening count; 256 covers one or two points.
Increase a matrix's padded height if its schedule needs more budget; never reduce queries or disable hiding to pass setup.

## 5. Acceptance and failure behavior

Source editing and source review may proceed while the user's separate process is running.
Do not compile, run tests, generate proofs, or benchmark until read-only Docker status confirms the daemon has stopped after the other process finishes, or the user explicitly releases the gate.
Detect that state without asking for another confirmation; do not stop Docker or modify another process.
After that prerequisite is met, run deterministic host/reference tests before expensive proofs, then focused AIR/lookup tests, then the corrected production proof and cross-version measurements.
Independent fixtures are in `benchmarks/plonky3-corrected-2026-11-29/independent-fixtures.json`; they cover `c = 1, 2, 16, 2048`, multiple mnemonic/path pairs, and both public-key sign bits at 2,048 iterations.
Reference derivation must use independent PBKDF2/HMAC and standard Ed25519 seed-to-public-key code, without calling adapter witness or address helpers.

- Through public `prove` and `verify`, prove at least one 2,048-iteration fixture and check address, destination, and blockhash against independent expected bytes.
- Through the explicit reduced helpers, check fixtures with distinct account/change values and both compressed-key parities; keep a regression showing raw-child clamping and bare-y output differ from the expected result.
- For every private boundary, keep the producer honest, alter the consumer witness, recompute its dependent local witnesses, and require proof rejection or prover constraint failure; a final serialized-proof byte mutation alone does not test linkage.
- Cover wrong keyschedule role/state, substituted PBKDF2 seed, replaced final SLIP-0010 child seed, altered expansion digest, raw-child clamp, scalar-byte swap/index collision, and an Ed scalar unrelated to the expansion.
- Reject a changed address/sign bit, destination, blockhash, account, change, iteration count, artifact version, engine identifier, and private/public mode mismatch.
- Reject noncanonical `y >= p`, nonsquare encodings, forbidden zero-x sign, and mismatched recompression; compare the codec with independent dalek fixtures including both parities.
- Reject a radix-256 limb of 256 or a compensating out-of-byte-range limb mutation while keeping carries 16-bit, and verify honest range-event counts match AIR declarations.
- For `c = 1, 2, 3, 127, 128, 129, 2048`, assert planned heights, identical main/preprocessed heights, exactly `2*c` PBKDF2 compressions, exactly `c` U outputs, one seed, 20 SLIP-0010 compressions, one expansion, and 32 scalar-byte links.
- Mutate the last real PBKDF2 row and first padding row independently; ensure padding creates no interactions and cannot replace the selected final seed.
- Reject a proof generated against altered preprocessing selectors, base-point entries, or range-table entries using an honest verifier's independently reconstructed root.
- Deserialize a generated artifact using only its versioned public schema and assert no secret-bearing public vectors or auxiliary fields exist; check production AIR PV counts as well as artifact fields.
- Retain a fixture-based diagnostic that reconstructs the original artifact's seed/scalar from its public fields, then assert the corrected schema and public vectors provide no such field-level extraction path.

Return structured errors for input, decode, setup, proving, and verification failures; never return an address before verification succeeds.
Resource exhaustion or a benchmark timeout is an incomplete attempt with retained diagnostics, not a successful proof or a version regression.
An artifact-schema check establishes removal of explicit public secrets; retain the hiding assumptions and do not describe it as a complete zero-knowledge audit.

## 6. Ownership and cross-version delivery

The parent coordinates commits; implementing agents do not commit independently.
Preserve the existing dirty 0.8.0 compatibility work and first capture it as its own reviewed upgrade commit.
Implement the byte-range correction and trusted canonical preprocessing-root correction as separate serial slices and separate commits, before the main derivation/private-link/padding change.
Keep the mobile expected-address guard in its own commit.
The byte-range slice changes existing range declarations, matching event extraction, counts, and focused tests without requiring the private-link migration.
The preprocessing slice introduces the isolated deterministic public setup and independent verifier root reconstruction against the current layout, then the later core change expands that same layout to safe padded heights.
Each slice must remain reviewable and retain the agreed later validation gate; do not run validation early to justify a commit.

After those separate fixes, one Rust writer may own the complete main pipeline change.
If two concurrent Rust writers are useful, use the following disjoint ownership with no reversions of another writer's changes.
Writer A owns `hmac_air/**`, `pbkdf2_air/**`, `slip10_air/**`, `sha512_air/**`, and new shared private-link tuple definitions in `private_links.rs`.
Writer B owns `bip39_to_solana.rs`, `lib.rs`, `batched_air.rs`, `bench_split.rs`, `ed25519_air/**`, `bip39_to_solana_air/**`, the shared height/profile helper `chain_layout.rs`, and integration tests/API wiring.
Writer B publishes the height helper and agreed constructor signatures first; writer A exports private-link constants and witness shapes before final integration.
Keep the existing lookup compatibility module unless a concrete compatibility test requires a focused change.
The parent owns dependency/lockfile adjustments, benchmark scripts, commit sequencing, the mobile check, and the isolated 0.5.2 compatibility port after the canonical corrected Rust implementation is stable.

Apply the same corrected relation, private tuple schemas, public schema, strict ranges, padding heights, and preprocessing trust rule to 0.5.2.
Adapt only native library mechanics: legacy lookup declarations, infallible versus fallible prove/setup/PCS APIs, StarkInstance construction, preprocessing metadata, and native lookup packing.
Do not backport 0.8-specific proof bytes or verifier layout into 0.5.2.
Native artifacts need only verify under their own engine; their decoded statement and independent expected address must agree.
Hash corrected sources, dependencies/lockfiles, public fixtures, configuration, and binaries for both builds.
Benchmark fresh-process verification, proof size, proving/verification time, and peak process-group RSS using unique retained artifacts per attempt and the same workload schedule.
Record padding/setup size and cost because public-root reconstruction and additional range events are part of the corrected implementation.
Keep original uncorrected measurements separately labeled; publish no full-pipeline improvement claim without completed corrected proofs under both versions.
