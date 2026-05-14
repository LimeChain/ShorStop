# SHA-512 AIR — reference comparison

Constraint and test reconciliation between our implementation in [`libs/mopro/plonky3-adapter/src/sha512_air/`](../libs/mopro/plonky3-adapter/src/sha512_air/) and the references in [`references/sha512/`](../references/sha512/).

## Constraint structure diff

Our `air.rs` and Plonky3 PR #1563's `sha256-air/src/air.rs` both organize constraints into the same five `eval_*` functions, one per algorithm phase:

| Group                      | PR #1563 (`p3-sha256-air`) | Ours (`p3-sha512-air` analog) | Notes                                                                                                                                                           |
| -------------------------- | -------------------------- | ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Booleans + carry ranges | `eval_bit_range_checks`    | `eval_booleans`               | We additionally enforce add3 cubic carries `c·(c-1)·(c-2)=0`; PR #1563 doesn't need them (uses cubic-on-composed approach).                                     |
| 2. Initial state binding   | `eval_initial_state`       | `eval_initial_state`          | Both bind `h_in[i]` packed to chain bit form.                                                                                                                   |
| 3. Message schedule        | `eval_message_schedule`    | `eval_message_schedule`       | Same shape; we have 64 schedule extensions vs their 48; same recurrence structure.                                                                              |
| 4. Compression rounds      | `eval_compression`         | `eval_compression`            | Same shape; 80 rounds vs 64; identical Σ/Ch/Maj/T1/a'/e' chain.                                                                                                 |
| 5. Final state             | `eval_finalization`        | `eval_finalization`           | **Different**: PR #1563 commits `h_out` packed-only (the §7.2 gap we filed an issue on). We commit `h_out` bit-only and use the expression-output add2 variant. |

### Add-helper diff

The biggest structural difference: how modular addition is enforced.

|                     | PR #1563 (SHA-256)                                                              | Ours (SHA-512)                                                                                  |
| ------------------- | ------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Word size           | 32-bit                                                                          | 64-bit                                                                                          |
| Limb count          | 2 × 16-bit                                                                      | 4 × 16-bit                                                                                      |
| Add2 / Add3         | Cubic on composed 32-bit value: `acc·(acc+2³²) = 0` and `acc₁₆·(acc₁₆+2¹⁶) = 0` | Per-limb sum equation + explicit cubic on top-limb diff                                         |
| Carry columns       | None — implicit                                                                 | 3 per add (top carry implicit via diff cubic)                                                   |
| Soundness condition | requires `2¹⁶·p > 2 · 2³²` (BabyBear: `2¹⁶ · 2³¹ ≈ 2⁴⁷ > 2³³` ✓)                | requires `2¹⁶·p > 2 · 2⁶⁴` (BabyBear: `2⁴⁷ ≮ 2⁶⁵` — does NOT hold; per-limb encoding is forced) |

**Why ours is different**: BabyBear's prime ≈ 2³¹. PR #1563's cubic-on-composed-value approach works for SHA-256 because the composed 32-bit value plus modular rotation fits within the field's headroom. For 64-bit SHA-512 values it doesn't — so we fall back to per-limb add with explicit carries.

### Helper function diff

| Helper                                    | PR #1563 has it?                                 | We have it?                                               | Notes                                                                   |
| ----------------------------------------- | ------------------------------------------------ | --------------------------------------------------------- | ----------------------------------------------------------------------- |
| `pack_word(bits)`                         | Yes                                              | Yes                                                       | Identical purpose.                                                      |
| `assert_packed_equals_bits`               | Yes, as standalone fn                            | inlined into constraints                                  | Equivalent; we inline `pack_limb_from_bits` directly into the consumer. |
| `add2`, `add3`                            | Yes, wrapping upstream `p3_air::utils::*`        | Yes`assert_add2`, `assert_add3` (custom per-limb)         | Different mechanism (see above).                                        |
| `add2_expr_out`, `add3_expr_out`          | Yes, for cases where output is `pack_word(bits)` | inlined where used (h_out, a', e')                        | Equivalent.                                                             |
| `xor3_expr`                               | (inside `assert_sigma_matches`)                  | Yes, standalone                                           | Same polynomial.                                                        |
| `assert_sigma_matches`                    | Yes, standalone                                  | inlined into `eval_compression` / `eval_message_schedule` | Equivalent.                                                             |
| `assert_ch_matches`, `assert_maj_matches` | Yes, standalone                                  | inlined                                                   | Same per-bit polynomial.                                                |
| `assert_in_0_1_2` (cubic carry)           | not needed — no committed carries                | Yes, used for add3 carries                                | New, required for our per-limb design.                                  |

### Constraint coverage — every PR #1563 constraint has an equivalent

Walked through PR #1563's [`air.rs`](../references/sha512/plonky3-pr1563/sha256-air/src/air.rs) line-by-line. For each constraint group, we have an equivalent or — in the case of `h_out` range — a stronger one. No gaps.

### Difference from Binius64 `crates/circuits/src/sha512/`

Binius64 uses a fundamentally different paradigm — binary tower fields with gadget-style construction, not AIR. Comparison is structural-only:

|                       | Binius64 SHA-512                           | Ours                             |
| --------------------- | ------------------------------------------ | -------------------------------- |
| Field                 | Binary tower `F_{2^n}`                     | BabyBear (prime field, ~2³¹)     |
| XOR / AND             | Native field ops                           | Polynomial expressions over bits |
| Modular add (mod 2⁶⁴) | Native — binary tower has carries built in | Per-limb decomposition + carries |
| `Compress` function   | Wires + witness fillers                    | Trace columns + AIR constraints  |
| Padding               | Caller fills                               | Caller fills (same)              |

Same algorithm, different encoding substrate. Useful as a sanity check on the algorithmic IR (constants, rotation amounts, per-round structure) but not on the constraint mechanics.

## Test coverage diff

PR #1563's test names (from PR description) and Binius64's test names mapped to our equivalents.

### From PR #1563 `p3-sha256-air`

| Their test                                                | Our equivalent                                                                                                   | Status                               |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------ |
| `column_layout_is_flat`                                   | `columns::tests::num_cols_equals_explicit_sum`, `struct_size_equals_byte_count`, `round_cols_size_is_flat`       | Yes                                  |
| `trace_matches_sha2_reference_fixed_iv`                   | `generation::tests::fill_row_matches_fips_for_abc`, `fill_row_matches_fips_for_empty`                            | Yes                                  |
| `trace_matches_sha2_reference_all_ones`                   | (see "Filled gaps" below)                                                                                        | Yes                                  |
| `trace_matches_sha2_reference_deterministic_random_batch` | `coverage_tests::random_batch_generator_matches_independent_reference`                                           | Yes                                  |
| `check_constraints_pass_for_random_inputs`                | `coverage_tests::random_batch_8_passes_check_constraints`                                                        | Yes                                  |
| `check_constraints_pass_for_iv_and_zero_block`            | `coverage_tests::constraints_accept_all_zero_witness`, `constraints_accept_iv_with_padded_empty_block`           | Yes                                  |
| `check_constraints_pass_at_boundary_values`               | `coverage_tests::constraints_accept_all_ones_witness`, `walking_one_first_word_passes`                           | Yes                                  |
| `prove_and_verify_small_trace`                            | `tests::sha512_compressions_roundtrip_1`, `_2`, `proofs_of_same_witness_differ`                                  | Yes                                  |
| `proptest_generator_matches_sha2`                         | `coverage_tests::random_batch_generator_matches_independent_reference` (deterministic 8-run instead of proptest) | different style, equivalent coverage |
| `proptest_constraints_accept_generated_trace`             | `coverage_tests::random_batch_8_passes_check_constraints` (same)                                                 | Yes                                  |

### From Binius64 `sha512` tests

| Their test                                                                 | Our equivalent                                                                                                                         | Status |
| -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `full_sha512`, `full_sha512_multi_block`                                   | `nist_tests::nist_short_msg_digests_match`, `nist_long_msg_digests_match`                                                              | Yes    |
| `test_empty_message`, `test_single_byte`, etc. (size sweeps 0..1024 bytes) | NIST ShortMsg covers 0..128 bytes; LongMsg covers larger                                                                               | Yes    |
| `test_size_{111, 112, 127, 128, ...}_bytes`                                | NIST ShortMsg covers boundary lengths 888 / 896 / 1024 bits; `nist_subset_passes_check_constraints` adds constraint-checking on those  | Yes    |
| `test_realistic_text`, `test_abc_again`                                    | `constants::tests::iv_and_k_produce_correct_digest_for_abc` + arbitrary NIST messages                                                  | Yes    |
| `test_invalid_digest_rejection`                                            | `proofs_of_same_witness_differ` proves verify works; `soundness_tests::rejects_h_out_bit_flip` proves the AIR catches digest tampering | Yes    |
| `test_wrong_message_content`                                               | (see "Filled gaps" below)                                                                                                              | Yes    |
| `test_bogus_length_rejection`, `test_length_exceeds_max_rejection`         | N/A — Binius gadget has a length-check wire we don't expose; padding is the caller's job per spec §1                                   | n/a    |
| `test_max_len_bytes_edge_cases`                                            | covered by NIST 1024-bit (= 128-byte) vector                                                                                           | Yes    |
| `test_sha512_to_le_wires`                                                  | N/A — Binius-specific helper                                                                                                           | n/a    |

## Summary

- **Constraints**: structurally equivalent to PR #1563 with adaptations forced by 64-bit-in-BabyBear (per-limb adds vs cubic-on-composed). The §7.2 audit empirically holds: `tmp1`/`t1`/`sched_tmp` corruptions are caught by the over-determined constraint chain.
- **Tests**: every functional test in PR #1563 and Binius64 has an equivalent here, plus stronger coverage via the full NIST CAVS suite (~145 vectors) and the soundness sweep (17 corrupt-witness rejection tests).
- **Open**: the question we filed on PR #1563 about the `h_out` range gap remains unanswered. If the author confirms the gap, we may want to upstream our bit-view-only `h_out` design as the SHA-256 fix.
