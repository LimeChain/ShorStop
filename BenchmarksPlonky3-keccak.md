<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)          | RSS   | Peak  | User  | Sys   | Instructions |
| ------ | ----------- | ---------------------- | ----- | ----- | ----- | ----- | ------------ |
| Prove  | 120 ms      | 80 ms / 60 ms / 100 ms | 68 MB | 48 MB | 80 ms | 10 ms | 1.68G        |
| Verify | 90 ms       | 90 ms / 90 ms / 90 ms  | 24 MB | 23 MB | 80 ms | 0 ms  | 995.26M      |

### SHA-512 compression n=2

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User  | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ----- | ----- | ------------ |
| Prove  | 90 ms       | 110 ms / 150 ms / 140 ms | 70 MB | 50 MB | 50 ms | 10 ms | 1.07G        |
| Verify | 90 ms       | 90 ms / 90 ms / 90 ms    | 24 MB | 23 MB | 80 ms | 0 ms  | 999.38M      |

### SHA-512 compression n=4

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)         | RSS   | Peak  | User  | Sys   | Instructions |
| ------ | ----------- | --------------------- | ----- | ----- | ----- | ----- | ------------ |
| Prove  | 100 ms      | 90 ms / 90 ms / 80 ms | 74 MB | 54 MB | 50 ms | 20 ms | 1.04G        |
| Verify | 90 ms       | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms  | 1.00G        |

### SHA-512 compression n=8

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)           | RSS   | Peak  | User  | Sys   | Instructions |
| ------ | ----------- | ----------------------- | ----- | ----- | ----- | ----- | ------------ |
| Prove  | 100 ms      | 100 ms / 130 ms / 90 ms | 69 MB | 53 MB | 60 ms | 10 ms | 1.16G        |
| Verify | 90 ms       | 90 ms / 90 ms / 90 ms   | 24 MB | 23 MB | 80 ms | 0 ms  | 1.01G        |

### SHA-512 compression n=16

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User  | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ----- | ----- | ------------ |
| Prove  | 90 ms       | 130 ms / 120 ms / 170 ms | 80 MB | 61 MB | 70 ms | 10 ms | 1.32G        |
| Verify | 90 ms       | 100 ms / 100 ms / 100 ms | 24 MB | 23 MB | 80 ms | 0 ms  | 1.02G        |

### SHA-512 compression n=256

Proof size: **11 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ----- | ------------ |
| Prove  | 610 ms      | 610 ms / 580 ms / 590 ms | 232 MB | 226 MB | 550 ms | 40 ms | 9.74G        |
| Verify | 90 ms       | 90 ms / 90 ms / 90 ms    | 25 MB  | 23 MB  | 90 ms  | 0 ms  | 1.04G        |

### SHA-512 compression n=1024

Proof size: **11 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ------ | ------------ |
| Prove  | 2.31 s      | 2.24 s / 2.19 s / 2.22 s | 768 MB | 767 MB | 2.10 s | 160 ms | 36.63G       |
| Verify | 90 ms       | 90 ms / 90 ms / 90 ms    | 25 MB  | 24 MB  | 90 ms  | 0 ms   | 1.06G        |

### SHA-512 compression n=2048

Proof size: **11 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS     | Peak    | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------- | ------- | ------ | ------ | ------------ |
| Prove  | 4.49 s      | 4.42 s / 4.38 s / 4.54 s | 1.45 GB | 1.45 GB | 4.18 s | 280 ms | 73.57G       |
| Verify | 90 ms       | 90 ms / 90 ms / 90 ms    | 25 MB   | 24 MB   | 90 ms  | 0 ms   | 1.07G        |

### SHA-512 compression n=4096

Proof size: **11 MB**

| Phase  | Time (cold) | Time (hot ×3)             | RSS     | Peak    | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------- | ------- | ------- | ------ | ------ | ------------ |
| Prove  | 10.21 s     | 8.96 s / 8.99 s / 10.21 s | 2.82 GB | 2.86 GB | 8.61 s | 1.25 s | 149.88G      |
| Verify | 90 ms       | 90 ms / 90 ms / 90 ms     | 25 MB   | 24 MB   | 90 ms  | 0 ms   | 1.07G        |

### Ed25519 fixed-base scalar mult n=1

Proof size: **5 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ----- | ------------ |
| Prove  | 2.42 s      | 2.38 s / 2.41 s / 2.42 s | 597 MB | 596 MB | 2.32 s | 90 ms | 41.08G       |
| Verify | 180 ms      | 180 ms / 180 ms / 180 ms | 65 MB  | 64 MB  | 170 ms | 0 ms  | 2.81G        |

### Full BIP-39 → Solana pipeline (PBKDF2 c=2048 + SLIP-0010 m/44'/501'/0'/0' + Ed25519)

Proof size: **40 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 14.41 s     | 14.10 s / 14.00 s / 14.27 s | 3.92 GB | 4.32 GB | 12.33 s | 1.58 s | 216.63G      |
| Verify | 520 ms      | 520 ms / 520 ms / 520 ms    | 179 MB  | 178 MB  | 490 ms  | 20 ms  | 6.81G        |


<!-- BENCHMARKS_END -->
