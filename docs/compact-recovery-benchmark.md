# Compact recovery benchmark

The [historical Plonky3 source snapshot](benchmarks/compact-plonky3-frozen-source.zip) preserves the exact allowlisted source overlay from the measured run, with its hashes and base commit.
It contains source only, without executables, proof artifacts, logs or local runtime state.
The published build and run helpers add stricter receipt checks; use them for new measurements of the maintained package.
For an exact historical source restoration, check out the archive manifest's base commit separately and extract its `source/` contents over that checkout.
Regenerating the original report from raw receipts additionally requires the original logs and proof artifacts, whose hashes are retained in the structured summary.

This report contains completed native measurements whose retained source, executable, logs and proof artifacts passed the postprocessor checks.
The 32-byte seed statements prove SHA-512 expansion, clamping, Ed25519 multiplication and canonical account encoding.
The 64-byte seed statement additionally proves SLIP-0010 master and four hardened child derivations.
Neither statement proves mnemonic provenance or historical account ownership.
Both bind the account, destination and recent blockhash, and both engines verify against an independently computed fixture address.
The Binius package is delivered in the independent [companion pull request](https://github.com/LimeChain/ShorStop/pull/11).

## Measurement method

Plonky3 uses revision `62b250308b405e4a03181f0884d55b504d1657f3` and Binius uses revision `487127b4af96f5d0c0bf2c960fcd0c706ef13b11`.
Plonky3 uses BabyBear with prime 2,013,265,921, a degree-four extension, Keccak-256, 78 queries, FRI log blowup 3 (blowup 8), four random codewords, hiding and native masked lookups.
Its query proof-of-work difficulty is 24 bits, with commit and batch proof-of-work difficulties zero.
Binius Spartan uses SHA-256, `log_inv_rate=1` (inverse rate 2) and configured `SECURITY_BITS=96`; that parameter is not a post-quantum security rating.
The local harness ran both engines on the same host with Rust 1.99.0, no additional RUSTFLAGS and one Rayon thread.
The package-level host observation records Apple M2 Pro, 10 CPU cores, 16 GiB RAM and model `Mac14,9`.
Build environment receipts and before/after memory-state snapshots are retained.
Each engine/profile has one initial measured trial excluded from aggregates and three warm trials in separate fresh processes.
OS caches were not cleared, and profile order was rotated as recorded in the structured report.
Ranges cover those three samples and are not confidence intervals.
Setup is included in the public proving and verification API times.
Memory columns are process peak RSS and Darwin physical footprint in decimal GB, including the process cost of setup; they are not heap allocation sizes.
Seed preparation from the public synthetic mnemonic occurs outside the timed reduced proving APIs.

| Engine | Statement | Prove API seconds | Verify API seconds | Artifact bytes | Peak RSS GB | Physical footprint GB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Plonky3 | 64-byte SLIP-0010 seed, tag 10 | 6.838 [5.756–9.882] | 0.847 [0.840–0.862] | 9977314 [9974420–9985175] | 1.674 [1.674–1.675] | 1.635 [1.635–1.636] |
| Plonky3 | 32-byte Ed25519 seed, wide SHA, tag 11 | 7.048 [5.396–8.105] | 0.797 [0.786–0.797] | 8772085 [8765956–8786838] | 1.610 [1.609–1.614] | 1.568 [1.568–1.577] |
| Plonky3 | 32-byte Ed25519 seed, compact SHA, tag 12 | 4.646 [4.373–5.143] | 0.380 [0.371–0.394] | 3438246 [3437990–3446274] | 1.256 [1.255–1.260] | 1.255 [1.254–1.258] |
| Binius Spartan | 64-byte SLIP-0010 seed, tag 10 | 1.687 [1.682–1.691] | 1.073 [1.059–1.153] | 555996 [555996–555996] | 1.853 [1.849–1.856] | 1.825 [1.822–1.825] |
| Binius Spartan | 32-byte Ed25519 seed, tag 11 | 1.614 [1.597–1.619] | 1.003 [1.000–1.015] | 555996 [555996–555996] | 1.797 [1.792–1.801] | 1.768 [1.763–1.771] |

Compact SHA reduced median artifact bytes by 60.80% relative to wide SHA.
Compact SHA reduced median proving time by 34.08% relative to wide SHA.
Compact SHA reduced median full verification API time by 52.27% relative to wide SHA.
Compact SHA reduced median physical footprint by 20.01% relative to wide SHA.

## Verifier stages

The following Plonky3 measurements come from a separate diagnostic process and do not replace the public API measurements above.
Canonical AIRs, heights and preprocessing are generated from verifier-owned profile definitions, without accepting prover-selected setup.
The first `verify_batch` time excludes decode and trusted setup.
Cached times reuse that same immutable canonical setup and decoded proof, with a fresh transcript per call; their six samples are two repeats in each of three warm diagnostic processes.
They do not measure cached verification in a deployed service.

| Plonky3 statement | Artifact decode seconds | Proof decode seconds | Public values seconds | Trusted setup seconds | First verify_batch seconds | Cached verify_batch seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32-byte Ed25519 seed, wide SHA, tag 11 | 0.007 [0.007–0.007] | 0.006 [0.006–0.006] | 0.000 [0.000–0.000] | 0.550 [0.548–0.586] | 0.226 [0.225–0.237] | 0.238 [0.224–0.303] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | 0.003 [0.003–0.003] | 0.003 [0.003–0.003] | 0.000 [0.000–0.000] | 0.329 [0.325–0.333] | 0.038 [0.036–0.038] | 0.037 [0.035–0.038] |

Binius API verification includes artifact decode, circuit construction, verifier setup, transcript verification and transcript finalization.
Its separately logged stage timings are retained in the JSON record; these are not cached-verifier measurements.

## Actual serialized components

These are postcard-encoded byte counts, including vector lengths and option tags, rather than a field-count estimate using four bytes per field element.
The postprocessor recomputes the artifact, proof, PCS, FRI, OOD-instance, input-matrix and FRI-phase sums from the diagnostic logs and checks them against each artifact's measured size.
Top-level proof fields sum to `proof_total`; additional rows below are subdivisions and must not be added again.
OOD instance zero is SHA-512 in both Plonky3 profiles.
The full per-matrix row, salt and Merkle-path breakdown is in the JSON record.

| Plonky3 statement | Component | Serialized bytes, median [range] |
| --- | --- | ---: |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `proof_commitments` | 159 [155–162] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `proof_opened_values` | 478552 [478552–478552] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `proof_opening_proof` | 8293180 [8287044–8307929] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `proof_lookup_terminals` | 70 [70–70] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `proof_degree_bits` | 6 [6–6] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `proof_lookup_pow_witness` | 5 [5–5] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `proof_ood_pow_witness` | 4 [4–4] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `proof_total` | 8771972 [8765843–8786725] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `ood_0_trace_local` | 302979 [302979–302979] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `ood_0_trace_next` | 1 [1–1] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `fri_input_openings` | 8010801 [8007995–8015384] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `fri_commit_phase_openings` | 277520 [274191–287687] |
| 32-byte Ed25519 seed, wide SHA, tag 11 | `pcs_hiding_random_openings` | 4100 [4100–4100] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `proof_commitments` | 158 [156–160] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `proof_opened_values` | 257353 [257353–257353] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `proof_opening_proof` | 3180537 [3180279–3188567] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `proof_lookup_terminals` | 70 [70–70] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `proof_degree_bits` | 6 [6–6] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `proof_lookup_pow_witness` | 5 [5–5] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `proof_ood_pow_witness` | 4 [4–4] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `proof_total` | 3438133 [3437877–3446161] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `ood_0_trace_local` | 40834 [40834–40834] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `ood_0_trace_next` | 40835 [40835–40835] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `fri_input_openings` | 2899776 [2899281–2902361] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `fri_commit_phase_openings` | 276077 [275845–281287] |
| 32-byte Ed25519 seed, compact SHA, tag 12 | `pcs_hiding_random_openings` | 4165 [4165–4165] |

## Budgets and chain boundary

The acceptance budgets are at most 30 seconds for the proving API and about 3 GB, concretely 3,000,000,000 bytes of physical footprint.
A budget is marked met only when every warm sample meets it.
Operational timeouts and memory caps are retained separately in each run identity and are not acceptance results.

| Engine | Statement | 30-second proving budget | 3 GB physical-footprint budget |
| --- | --- | --- | --- |
| Plonky3 | 64-byte SLIP-0010 seed, tag 10 | met | met |
| Plonky3 | 32-byte Ed25519 seed, wide SHA, tag 11 | met | met |
| Plonky3 | 32-byte Ed25519 seed, compact SHA, tag 12 | met | met |
| Binius Spartan | 64-byte SLIP-0010 seed, tag 10 | met | met |
| Binius Spartan | 32-byte Ed25519 seed, tag 11 | met | met |

The one-transaction recovery goal is not met by this experiment; these native measurements do not establish on-chain feasibility.
No on-chain verifier, complete recovery transaction, transaction encoding overhead, actual chain compute units or gas was measured.
Native proof bytes alone do not demonstrate that a proof can be verified and authorized within one transaction.

## Security and verification limits

The Binius Spartan hiding configuration uses its configured 96-bit parameter; this is not a claim of 96 post-quantum security bits.
An overall post-quantum security level is not established for the Plonky3 application either.
The two engines implement comparable seed relations with different proof systems and security configurations, so this is not a security-matched performance comparison.
The Plonky3 wide-to-compact comparison preserves the 32-byte seed relation within the pinned Plonky3 configuration.
The compact SHA trace has 2,552 main columns.
It uses 81 real rows padded to 256, eight preprocessed columns, no preprocessed next-row opening and maximum constraint degree four.
It declares 1,792 next-used column indices, but the pinned batch prover opens all 2,552 main columns whenever any next row is used, and the verifier requires that full width.
The declared subset is a possible future opening optimization, not a reduction used in these measured proofs.
The 64-byte and 32-byte statements prove different computations and should not be treated as equivalent-workload optimizations.
Passing native checks does not establish a formal soundness or zero-knowledge audit, deployed chain authorization, mobile performance or FFI correctness.

Plonky3 passed 21 selected correctness checks and 12 fresh prove/verify pairs.
Binius Spartan passed 8 selected correctness checks and 8 fresh prove/verify pairs.
Plonky3 reused 21 passing correctness checks after the harness metric-parser fix, with the identical executable and native source inputs; all original check logs were rehashed.
Both engines also completed regular release library builds without test-only hooks; their successful command receipts and log hashes are retained in the structured report.
The exact check names and checked artifact hashes are retained in the [structured report](benchmarks/compact-recovery-summary.json).
All initial samples are retained in that record while excluded from the reported aggregates.
The postprocessor checks the retained build receipt and successful build command and rehashes the adjacent build logs.
The Plonky3 executable hash was confirmed in a later post-build observation; the Binius build receipt records its executable hash.
Raw run directories are `/Users/danielhalachev/ArchitectureClub/ShorStop/benchmarks/compact-recovery-2026-12-05/plonky3-run-3` and `/Users/danielhalachev/ArchitectureClub/ShorStop/benchmarks/compact-recovery-2026-12-05/binius-run-1`.
Against the restored historical source and original raw run directories, recreate this report with `python3 scripts/summarize_compact_recovery.py --plonky3-run /path/to/complete-plonky3-run --binius-run /path/to/complete-binius-run`, optionally adding `--library-builds /path/to/library-builds`.
