<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 540 ms | 60 ms / 60 ms / 60 ms | 62 MB | 47 MB | 90 ms | 30 ms | 994.43M |
| Verify | 160 ms | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms | 1.86G |

### SHA-512 compression n=2

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 70 ms | 60 ms / 70 ms / 70 ms | 62 MB | 48 MB | 70 ms | 40 ms | 1.13G |
| Verify | 160 ms | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms | 1.86G |

### SHA-512 compression n=4

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 70 ms | 70 ms / 70 ms / 70 ms | 68 MB | 49 MB | 80 ms | 60 ms | 1.24G |
| Verify | 160 ms | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms | 1.86G |

### SHA-512 compression n=8

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 70 ms | 70 ms / 80 ms / 80 ms | 68 MB | 51 MB | 130 ms | 70 ms | 1.72G |
| Verify | 160 ms | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms | 1.87G |

### SHA-512 compression n=16

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 100 ms | 90 ms / 90 ms / 100 ms | 79 MB | 60 MB | 180 ms | 90 ms | 2.29G |
| Verify | 160 ms | 160 ms / 160 ms / 160 ms | 16 MB | 14 MB | 160 ms | 0 ms | 1.87G |

### SHA-512 compression n=256

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 330 ms | 330 ms / 330 ms / 330 ms | 240 MB | 227 MB | 1.71 s | 240 ms | 18.24G |
| Verify | 170 ms | 170 ms / 170 ms / 170 ms | 16 MB | 15 MB | 160 ms | 0 ms | 1.90G |

### SHA-512 compression n=1024

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.07 s | 1.07 s / 1.04 s / 1.06 s | 769 MB | 768 MB | 6.47 s | 400 ms | 69.02G |
| Verify | 170 ms | 170 ms / 170 ms / 170 ms | 16 MB | 15 MB | 170 ms | 0 ms | 1.92G |

### SHA-512 compression n=2048

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.03 s | 2.00 s / 1.99 s / 2.03 s | 1.45 GB | 1.45 GB | 12.94 s | 580 ms | 137.52G |
| Verify | 180 ms | 220 ms / 190 ms / 180 ms | 16 MB | 15 MB | 170 ms | 0 ms | 1.93G |

### SHA-512 compression n=4096

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.16 s | 3.98 s / 3.91 s / 3.90 s | 2.86 GB | 2.86 GB | 26.77 s | 1.05 s | 275.36G |
| Verify | 180 ms | 180 ms / 180 ms / 180 ms | 17 MB | 15 MB | 170 ms | 0 ms | 1.94G |

### Ed25519 fixed-base scalar mult n=1

Proof size: **3 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 940 ms | 900 ms / 910 ms / 960 ms | 510 MB | 508 MB | 5.24 s | 1.57 s | 48.06G |
| Verify | 110 ms | 120 ms / 120 ms / 120 ms | 52 MB | 50 MB | 350 ms | 30 ms | 3.50G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **23 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 5.90 s | 5.97 s / 5.72 s / 5.75 s | 4.29 GB | 4.29 GB | 35.36 s | 3.87 s | 363.49G |
| Verify | 670 ms | 670 ms / 670 ms / 660 ms | 79 MB | 77 MB | 650 ms | 20 ms | 7.47G |


<!-- BENCHMARKS_END -->
