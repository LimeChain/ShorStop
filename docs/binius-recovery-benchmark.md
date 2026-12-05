# Binius IronSpartan recovery benchmark

The standalone `binius-recovery-experiment` package implements two Solana seed-knowledge statements with Binius64's IronSpartan ZK route.
It preserves the historical `binius-adapter` and its dependency lock.
Both statements constrain SHA-512 expansion, clamping, Ed25519 multiplication and canonical address encoding, and bind the destination and blockhash.
The 64-byte statement also constrains SLIP-0010 master derivation and the four hardened children `m/44'/501'/account'/change'`.
Neither statement proves mnemonic provenance or the BIP-39 computation.

## Completed measurements

These are medians and ranges from three warm trials per statement on an Apple M2 Pro with 10 CPU cores and 16 GiB RAM.
One initial trial per statement is retained but excluded from the aggregates.
Each proof and verification used a fresh process, with identical public context and an independently calculated expected address.
OS caches were not cleared.

| Private input | Prove seconds | Verify seconds | Artifact bytes | Physical footprint GB |
| --- | ---: | ---: | ---: | ---: |
| 64-byte SLIP-0010 seed | 1.687 [1.682–1.691] | 1.073 [1.059–1.153] | 555,996 | 1.825 [1.822–1.825] |
| 32-byte Ed25519 seed | 1.614 [1.597–1.619] | 1.003 [1.000–1.015] | 555,996 | 1.768 [1.763–1.771] |

Proving includes circuit construction, witness generation, setup, IronSpartan proving and artifact encoding.
Verification includes decoding, circuit construction, setup and complete native verification.
Memory is process physical footprint in decimal GB, rather than a heap-allocation measurement.
Preparing the seed from the public synthetic mnemonic is outside these reduced proving APIs.
All measured trials fit the 30-second proving and 3,000,000,000-byte footprint budgets on this host.

The run uses Rust 1.99.0, release optimization 3, thin LTO, one codegen unit, no supplied RUSTFLAGS and one Rayon thread.
Every Binius dependency is pinned to `487127b4af96f5d0c0bf2c960fcd0c706ef13b11`.
The configuration uses SHA-256, inverse rate 2 and the upstream `SECURITY_BITS=96` parameter.
That parameter is not an established post-quantum security level, and this is not a security-matched performance comparison with another engine.

All eight correctness checks and all eight fresh prove/verify pairs passed.
The regular non-test library build also passed.
Checks cover independent RFC 8032 and SLIP-0010 fixtures, canonical curve outputs, disconnected private derivation wires, wrong seeds and targets, public context and path changes, malformed artifacts and trailing transcripts.
The [structured summary](benchmarks/binius-recovery-summary.json) retains the source, binary, artifact, log and build receipt hashes.
The measured native Rust sources are preserved in this package; publication also adds documentation, CI and a reusable build command.
The [historical source snapshot](benchmarks/binius-recovery-frozen-source.zip) contains the exact allowlisted source files from the measured run, with their hashes and base commit in its manifest.
It excludes executables, proof artifacts, logs and local runtime state.

## Reproduce

Run the following on macOS from the repository root with Rust 1.99.0 installed.
The benchmark resource driver currently uses Darwin `/usr/bin/time -l`; the Rust correctness tests also run separately in Ubuntu CI.
Build and run sequentially after checking for competing native jobs.
Both output directories must be new.

```sh
python3 scripts/build_recovery_bench.py --execute --engine binius-spartan --output benchmarks/binius-recovery/build
python3 scripts/bench_compact_recovery.py --execute --engine binius-spartan --test-bin benchmarks/binius-recovery/build/recovery-tests --build-receipt benchmarks/binius-recovery/build/build.json --output benchmarks/binius-recovery/run
```

The driver validates all eight checks before measurement, then records an initial and three warm prove/verify pairs for each profile.
Its run directory contains frozen source, the test executable, raw logs, proof artifacts, hashes and `summary.json` with recomputed warm aggregates.
The 120-second operational timeout per attempt is distinct from the 30-second proving acceptance budget.
The native measurement guard is 3,000,000,000 bytes for process RSS and physical footprint.
For an exact historical source restoration, check out the manifest's base commit separately and extract the archive's `source/` contents over that checkout.
Regenerating the original report from raw receipts additionally requires the original logs and proof artifacts, whose hashes are retained in the structured summary.

These results do not establish phone performance, chain compute units, EVM gas, or a complete recovery transaction.
The approximately 543 KiB artifact has not met the one-transaction delivery goal.
