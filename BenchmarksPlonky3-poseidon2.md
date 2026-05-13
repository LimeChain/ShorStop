
# Plonky3 Poseidon2 Benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

## 128-bit Classic Security

### SHA-512 compression n=1

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys  | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ---- | ------------ |
| Prove  | 530 ms      | 70 ms / 90 ms / 70 ms    | 60 MB | 47 MB | 90 ms  | 0 ms | 1.24G        |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 15 MB | 14 MB | 160 ms | 0 ms | 1.85G        |

### SHA-512 compression n=2

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys  | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ---- | ------------ |
| Prove  | 70 ms       | 70 ms / 80 ms / 80 ms    | 61 MB | 48 MB | 60 ms  | 0 ms | 962.81M      |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 15 MB | 14 MB | 160 ms | 0 ms | 1.86G        |

### SHA-512 compression n=4

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys  | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ---- | ------------ |
| Prove  | 90 ms       | 90 ms / 90 ms / 90 ms    | 64 MB | 48 MB | 70 ms  | 0 ms | 1.15G        |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms | 1.86G        |

### SHA-512 compression n=8

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys  | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ---- | ------------ |
| Prove  | 140 ms      | 110 ms / 120 ms / 110 ms | 62 MB | 51 MB | 120 ms | 0 ms | 1.78G        |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms | 1.87G        |

### SHA-512 compression n=16

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys  | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ---- | ------------ |
| Prove  | 140 ms      | 140 ms / 140 ms / 140 ms | 72 MB | 56 MB | 120 ms | 0 ms | 1.90G        |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms | 1.87G        |

### SHA-512 compression n=256

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ----- | ------------ |
| Prove  | 1.24 s      | 1.25 s / 1.25 s / 1.24 s | 227 MB | 226 MB | 1.19 s | 40 ms | 17.51G       |
| Verify | 170 ms      | 170 ms / 170 ms / 170 ms | 16 MB  | 14 MB  | 160 ms | 0 ms  | 1.90G        |

### SHA-512 compression n=1024

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ------ | ------------ |
| Prove  | 4.85 s      | 4.83 s / 4.98 s / 4.93 s | 768 MB | 767 MB | 4.69 s | 130 ms | 68.51G       |
| Verify | 170 ms      | 170 ms / 170 ms / 170 ms | 16 MB  | 14 MB  | 160 ms | 0 ms   | 1.92G        |

### SHA-512 compression n=2048

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS     | Peak    | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------- | ------- | ------ | ------ | ------------ |
| Prove  | 9.93 s      | 9.78 s / 9.76 s / 9.69 s | 1.45 GB | 1.45 GB | 9.52 s | 350 ms | 137.24G      |
| Verify | 170 ms      | 170 ms / 170 ms / 170 ms | 16 MB   | 14 MB   | 160 ms | 0 ms   | 1.93G        |

### SHA-512 compression n=4096

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 20.06 s     | 19.42 s / 19.39 s / 19.55 s | 2.82 GB | 2.86 GB | 18.97 s | 930 ms | 276.80G      |
| Verify | 200 ms      | 170 ms / 170 ms / 170 ms    | 16 MB   | 15 MB   | 190 ms  | 0 ms   | 1.94G        |

### Ed25519 fixed-base scalar mult n=1

Proof size: **3 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ----- | ------------ |
| Prove  | 3.06 s      | 3.05 s / 3.05 s / 3.08 s | 496 MB | 494 MB | 2.95 s | 90 ms | 43.40G       |
| Verify | 270 ms      | 270 ms / 270 ms / 270 ms | 51 MB  | 49 MB  | 260 ms | 0 ms  | 3.41G        |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **23 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 26.44 s     | 25.47 s / 25.33 s / 25.45 s | 3.91 GB | 4.29 GB | 24.52 s | 1.58 s | 359.74G      |
| Verify | 650 ms      | 650 ms / 650 ms / 650 ms    | 78 MB   | 77 MB   | 630 ms  | 10 ms  | 7.47G        |

## 128-bit PQ Security

### SHA-512 compression n=1

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 670 ms      | 900 ms / 1.15 s / 1.57 s | 65 MB | 47 MB | 260 ms | 20 ms | 3.40G        |
| Verify | 240 ms      | 220 ms / 220 ms / 220 ms | 19 MB | 18 MB | 230 ms | 0 ms  | 2.49G        |

### SHA-512 compression n=2

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 4.38 s      | 730 ms / 2.15 s / 1.47 s | 68 MB | 49 MB | 4.23 s | 90 ms | 54.49G       |
| Verify | 220 ms      | 220 ms / 220 ms / 220 ms | 19 MB | 18 MB | 210 ms | 0 ms  | 2.49G        |

### SHA-512 compression n=4

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 2.53 s      | 1.90 s / 240 ms / 2.35 s | 66 MB | 51 MB | 2.51 s | 20 ms | 33.20G       |
| Verify | 220 ms      | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 210 ms | 0 ms  | 2.50G        |

### SHA-512 compression n=8

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 1.78 s      | 4.56 s / 7.59 s / 4.70 s | 75 MB | 56 MB | 1.71 s | 30 ms | 22.80G       |
| Verify | 220 ms      | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 210 ms | 0 ms  | 2.51G        |

### SHA-512 compression n=16

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 4.75 s      | 1.74 s / 8.31 s / 790 ms | 86 MB | 67 MB | 4.72 s | 20 ms | 62.51G       |
| Verify | 220 ms      | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 220 ms | 0 ms  | 2.52G        |

### SHA-512 compression n=256

Proof size: **9 MB**

| Phase  | Time (cold) | Time (hot ×3)             | RSS    | Peak   | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------- | ------ | ------ | ------ | ----- | ------------ |
| Prove  | 2.44 s      | 11.17 s / 3.00 s / 3.93 s | 388 MB | 386 MB | 2.37 s | 60 ms | 33.63G       |
| Verify | 230 ms      | 230 ms / 230 ms / 230 ms  | 20 MB  | 18 MB  | 220 ms | 0 ms  | 2.56G        |

### SHA-512 compression n=1024

Proof size: **9 MB**

| Phase  | Time (cold) | Time (hot ×3)              | RSS     | Peak    | User   | Sys    | Instructions |
| ------ | ----------- | -------------------------- | ------- | ------- | ------ | ------ | ------------ |
| Prove  | 8.67 s      | 13.51 s / 10.41 s / 9.60 s | 1.38 GB | 1.37 GB | 8.34 s | 310 ms | 119.13G      |
| Verify | 230 ms      | 230 ms / 230 ms / 230 ms   | 20 MB   | 19 MB   | 220 ms | 0 ms   | 2.59G        |

### SHA-512 compression n=2048

Proof size: **9 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 20.07 s     | 19.84 s / 19.73 s / 25.92 s | 2.63 GB | 3.02 GB | 18.45 s | 1.16 s | 262.53G      |
| Verify | 230 ms      | 230 ms / 230 ms / 230 ms    | 20 MB   | 19 MB   | 220 ms  | 0 ms   | 2.60G        |

### SHA-512 compression n=4096

Proof size: **9 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 40.52 s     | 40.81 s / 36.86 s / 40.93 s | 5.08 GB | 5.94 GB | 35.80 s | 4.03 s | 517.16G      |
| Verify | 230 ms      | 230 ms / 230 ms / 230 ms    | 20 MB   | 19 MB   | 220 ms  | 0 ms   | 2.62G        |

### Ed25519 fixed-base scalar mult n=1

Proof size: **4 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ------ | ------------ |
| Prove  | 8.08 s      | 7.66 s / 6.07 s / 5.90 s | 955 MB | 953 MB | 7.91 s | 140 ms | 110.79G      |
| Verify | 480 ms      | 480 ms / 480 ms / 480 ms | 91 MB  | 89 MB  | 470 ms | 10 ms  | 6.20G        |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **32 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 50.43 s     | 50.00 s / 50.36 s / 54.97 s | 6.53 GB | 6.90 GB | 44.84 s | 4.50 s | 642.85G      |
| Verify | 880 ms      | 880 ms / 880 ms / 890 ms    | 102 MB  | 100 MB  | 860 ms  | 20 ms  | 10.02G       |

## 128-bit Classic Security

<!-- BENCHMARKS_BEGIN -->

<!-- BENCHMARKS_END -->
