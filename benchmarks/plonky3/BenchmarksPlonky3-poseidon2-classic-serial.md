
# Plonky3 Poseidon2 Benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

## 128-bit Classic Security Serial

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

## 128-bit Classic Security Parallel

### SHA-512 compression n=1

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 540 ms      | 60 ms / 60 ms / 60 ms    | 62 MB | 47 MB | 90 ms  | 30 ms | 994.43M      |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms  | 1.86G        |

### SHA-512 compression n=2

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 70 ms       | 60 ms / 70 ms / 70 ms    | 62 MB | 48 MB | 70 ms  | 40 ms | 1.13G        |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms  | 1.86G        |

### SHA-512 compression n=4

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 70 ms       | 70 ms / 70 ms / 70 ms    | 68 MB | 49 MB | 80 ms  | 60 ms | 1.24G        |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms  | 1.86G        |

### SHA-512 compression n=8

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 70 ms       | 70 ms / 80 ms / 80 ms    | 68 MB | 51 MB | 130 ms | 70 ms | 1.72G        |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms  | 1.87G        |

### SHA-512 compression n=16

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 100 ms      | 90 ms / 90 ms / 100 ms   | 79 MB | 60 MB | 180 ms | 90 ms | 2.29G        |
| Verify | 160 ms      | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms  | 1.87G        |

### SHA-512 compression n=256

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ------ | ------------ |
| Prove  | 330 ms      | 330 ms / 330 ms / 330 ms | 240 MB | 227 MB | 1.71 s | 240 ms | 18.24G       |
| Verify | 170 ms      | 170 ms / 170 ms / 170 ms | 16 MB  | 15 MB  | 160 ms | 0 ms   | 1.90G        |

### SHA-512 compression n=1024

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ------ | ------------ |
| Prove  | 1.07 s      | 1.07 s / 1.04 s / 1.06 s | 769 MB | 768 MB | 6.47 s | 400 ms | 69.02G       |
| Verify | 170 ms      | 170 ms / 170 ms / 170 ms | 16 MB  | 15 MB  | 170 ms | 0 ms   | 1.92G        |

### SHA-512 compression n=2048

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 2.03 s      | 2.00 s / 1.99 s / 2.03 s | 1.45 GB | 1.45 GB | 12.94 s | 580 ms | 137.52G      |
| Verify | 180 ms      | 220 ms / 190 ms / 180 ms | 16 MB   | 15 MB   | 170 ms  | 0 ms   | 1.93G        |

### SHA-512 compression n=4096

Proof size: **6 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 4.16 s      | 3.98 s / 3.91 s / 3.90 s | 2.86 GB | 2.86 GB | 26.77 s | 1.05 s | 275.36G      |
| Verify | 180 ms      | 180 ms / 180 ms / 180 ms | 17 MB   | 15 MB   | 170 ms  | 0 ms   | 1.94G        |

### Ed25519 fixed-base scalar mult n=1

Proof size: **3 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ------ | ------------ |
| Prove  | 940 ms      | 900 ms / 910 ms / 960 ms | 510 MB | 508 MB | 5.24 s | 1.57 s | 48.06G       |
| Verify | 110 ms      | 120 ms / 120 ms / 120 ms | 52 MB  | 50 MB  | 350 ms | 30 ms  | 3.50G        |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **23 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 5.90 s      | 5.97 s / 5.72 s / 5.75 s | 4.29 GB | 4.29 GB | 35.36 s | 3.87 s | 363.49G      |
| Verify | 670 ms      | 670 ms / 670 ms / 660 ms | 79 MB   | 77 MB   | 650 ms  | 20 ms  | 7.47G        |


## 128-bit PQ Security Serial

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

## 128-bit PQ Security Parallel

### SHA-512 compression n=1

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 910 ms      | 800 ms / 1.11 s / 90 ms  | 68 MB | 48 MB | 2.58 s | 50 ms | 24.59G       |
| Verify | 220 ms      | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 220 ms | 0 ms  | 2.49G        |

### SHA-512 compression n=2

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 200 ms      | 200 ms / 100 ms / 680 ms | 70 MB | 50 MB | 1.16 s | 70 ms | 11.49G       |
| Verify | 220 ms      | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 220 ms | 0 ms  | 2.50G        |

### SHA-512 compression n=4

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ------ | ------------ |
| Prove  | 550 ms      | 520 ms / 660 ms / 190 ms | 69 MB | 52 MB | 4.45 s | 100 ms | 42.96G       |
| Verify | 220 ms      | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 220 ms | 0 ms   | 2.51G        |

### SHA-512 compression n=8

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ------ | ------------ |
| Prove  | 110 ms      | 620 ms / 340 ms / 180 ms | 81 MB | 61 MB | 220 ms | 110 ms | 2.63G        |
| Verify | 230 ms      | 220 ms / 230 ms / 230 ms | 20 MB | 18 MB | 220 ms | 0 ms   | 2.51G        |

### SHA-512 compression n=16

Proof size: **8 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ------ | ------------ |
| Prove  | 200 ms      | 540 ms / 180 ms / 210 ms | 93 MB | 74 MB | 1.05 s | 120 ms | 10.55G       |
| Verify | 230 ms      | 230 ms / 230 ms / 230 ms | 20 MB | 18 MB | 220 ms | 0 ms   | 2.52G        |

### SHA-512 compression n=256

Proof size: **9 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ------ | ------------ |
| Prove  | 1.17 s      | 1.27 s / 520 ms / 530 ms | 404 MB | 387 MB | 9.50 s | 410 ms | 92.59G       |
| Verify | 230 ms      | 230 ms / 230 ms / 230 ms | 20 MB  | 19 MB  | 230 ms | 0 ms   | 2.56G        |

### SHA-512 compression n=1024

Proof size: **9 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 2.60 s      | 2.84 s / 2.71 s / 1.74 s | 1.38 GB | 1.38 GB | 20.57 s | 890 ms | 204.44G      |
| Verify | 230 ms      | 230 ms / 230 ms / 230 ms | 20 MB   | 19 MB   | 230 ms  | 0 ms   | 2.59G        |

### SHA-512 compression n=2048

Proof size: **9 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 5.42 s      | 3.59 s / 3.44 s / 3.76 s | 2.71 GB | 2.71 GB | 41.83 s | 1.59 s | 415.26G      |
| Verify | 240 ms      | 240 ms / 240 ms / 240 ms | 21 MB   | 19 MB   | 230 ms  | 0 ms   | 2.61G        |

### SHA-512 compression n=4096

Proof size: **9 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 7.67 s      | 6.36 s / 6.19 s / 7.47 s | 5.19 GB | 5.37 GB | 48.01 s | 4.87 s | 492.64G      |
| Verify | 240 ms      | 240 ms / 240 ms / 240 ms | 21 MB   | 19 MB   | 230 ms  | 0 ms   | 2.62G        |

### Ed25519 fixed-base scalar mult n=1

Proof size: **4 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User    | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------- | ------ | ------------ |
| Prove  | 1.86 s      | 1.49 s / 2.01 s / 3.06 s | 966 MB | 964 MB | 13.29 s | 2.10 s | 125.67G      |
| Verify | 170 ms      | 180 ms / 180 ms / 180 ms | 92 MB  | 90 MB  | 650 ms  | 40 ms  | 6.32G        |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **32 MB**

| Phase  | Time (cold) | Time (hot ×3)              | RSS     | Peak    | User   | Sys     | Instructions |
| ------ | ----------- | -------------------------- | ------- | ------- | ------ | ------- | ------------ |
| Prove  | 12.36 s     | 9.58 s / 10.79 s / 10.23 s | 5.98 GB | 6.91 GB | 1m4s   | 13.92 s | 651.46G      |
| Verify | 900 ms      | 900 ms / 900 ms / 900 ms   | 102 MB  | 100 MB  | 870 ms | 20 ms   | 10.03G       |
