<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 510 ms      | 90 ms / 110 ms / 100 ms  | 70 MB | 51 MB | 70 ms  | 10 ms | 1.08G        |
| Verify | 300 ms      | 300 ms / 300 ms / 300 ms | 23 MB | 22 MB | 290 ms | 0 ms  | 3.15G        |

### SHA-512 compression n=2

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 100 ms      | 110 ms / 90 ms / 90 ms   | 69 MB | 49 MB | 70 ms  | 10 ms | 1.15G        |
| Verify | 300 ms      | 300 ms / 300 ms / 300 ms | 23 MB | 22 MB | 290 ms | 0 ms  | 3.16G        |

### SHA-512 compression n=4

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 100 ms      | 150 ms / 130 ms / 120 ms | 71 MB | 51 MB | 70 ms  | 10 ms | 1.20G        |
| Verify | 300 ms      | 300 ms / 300 ms / 300 ms | 23 MB | 22 MB | 290 ms | 0 ms  | 3.17G        |

### SHA-512 compression n=8

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 120 ms      | 130 ms / 120 ms / 120 ms | 69 MB | 51 MB | 90 ms  | 10 ms | 1.49G        |
| Verify | 300 ms      | 300 ms / 300 ms / 350 ms | 23 MB | 22 MB | 290 ms | 0 ms  | 3.17G        |

### SHA-512 compression n=16

Proof size: **10 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS   | Peak  | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ----- | ----- | ------ | ----- | ------------ |
| Prove  | 160 ms      | 160 ms / 190 ms / 160 ms | 78 MB | 59 MB | 130 ms | 10 ms | 2.06G        |
| Verify | 300 ms      | 300 ms / 300 ms / 300 ms | 23 MB | 22 MB | 290 ms | 0 ms  | 3.19G        |

### SHA-512 compression n=256

Proof size: **11 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ----- | ------------ |
| Prove  | 1.31 s      | 1.31 s / 1.32 s / 1.35 s | 231 MB | 226 MB | 1.25 s | 50 ms | 18.47G       |
| Verify | 310 ms      | 310 ms / 310 ms / 310 ms | 24 MB  | 23 MB  | 300 ms | 0 ms  | 3.24G        |

### SHA-512 compression n=1024

Proof size: **11 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys    | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ------ | ------------ |
| Prove  | 5.15 s      | 5.06 s / 5.01 s / 5.01 s | 929 MB | 928 MB | 4.90 s | 230 ms | 72.30G       |
| Verify | 310 ms      | 300 ms / 300 ms / 300 ms | 24 MB  | 23 MB  | 300 ms | 0 ms   | 3.27G        |

### SHA-512 compression n=2048

Proof size: **11 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User   | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------ | ------ | ------------ |
| Prove  | 10.10 s     | 10.08 s / 10.12 s / 10.60 s | 1.45 GB | 1.45 GB | 9.77 s | 270 ms | 144.16G      |
| Verify | 310 ms      | 340 ms / 310 ms / 310 ms    | 24 MB   | 23 MB   | 300 ms | 0 ms   | 3.29G        |

### SHA-512 compression n=4096

Proof size: **11 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 20.67 s     | 20.08 s / 20.19 s / 20.82 s | 2.59 GB | 2.86 GB | 19.53 s | 890 ms | 290.17G      |
| Verify | 310 ms      | 310 ms / 330 ms / 310 ms    | 24 MB   | 23 MB   | 300 ms  | 0 ms   | 3.31G        |

### Ed25519 fixed-base scalar mult n=1

Proof size: **5 MB**

| Phase  | Time (cold) | Time (hot ×3)            | RSS    | Peak   | User   | Sys   | Instructions |
| ------ | ----------- | ------------------------ | ------ | ------ | ------ | ----- | ------------ |
| Prove  | 4.18 s      | 4.17 s / 4.16 s / 4.10 s | 596 MB | 594 MB | 4.07 s | 80 ms | 61.77G       |
| Verify | 360 ms      | 360 ms / 360 ms / 360 ms | 65 MB  | 64 MB  | 350 ms | 0 ms  | 4.72G        |

### Full BIP-39 → Solana pipeline (PBKDF2 c=2048 + SLIP-0010 m/44'/501'/0'/0' + Ed25519)

Proof size: **40 MB**

| Phase  | Time (cold) | Time (hot ×3)               | RSS     | Peak    | User    | Sys    | Instructions |
| ------ | ----------- | --------------------------- | ------- | ------- | ------- | ------ | ------------ |
| Prove  | 27.63 s     | 28.45 s / 28.10 s / 28.03 s | 3.56 GB | 3.77 GB | 26.25 s | 1.03 s | 391.72G      |
| Verify | 1.42 s      | 1.40 s / 1.39 s / 1.39 s    | 173 MB  | 172 MB  | 1.39 s  | 20 ms  | 16.28G       |


<!-- BENCHMARKS_END -->
