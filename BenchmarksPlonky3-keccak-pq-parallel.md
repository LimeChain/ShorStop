<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.14 s | 2.28 s / 220 ms / 290 ms | 69 MB | 49 MB | 15.54 s | 60 ms | 132.09G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 60 ms | 0 ms | 795.61M |

### SHA-512 compression n=2

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 140 ms | 900 ms / 660 ms / 470 ms | 71 MB | 51 MB | 880 ms | 30 ms | 8.69G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 19 MB | 70 ms | 0 ms | 799.18M |

### SHA-512 compression n=4

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 740 ms | 600 ms / 3.54 s / 5.39 s | 70 MB | 52 MB | 6.55 s | 60 ms | 54.45G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 803.08M |

### SHA-512 compression n=8

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 5.18 s | 820 ms / 390 ms / 1.51 s | 82 MB | 62 MB | 49.16 s | 150 ms | 379.93G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 807.58M |

### SHA-512 compression n=16

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.28 s | 2.29 s / 690 ms / 1.95 s | 92 MB | 72 MB | 11.45 s | 100 ms | 105.37G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 811.87M |

### SHA-512 compression n=256

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.59 s | 6.88 s / 520 ms / 370 ms | 402 MB | 389 MB | 13.59 s | 310 ms | 152.15G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 20 MB | 70 ms | 0 ms | 833.66M |

### SHA-512 compression n=1024

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.55 s | 3.08 s / 2.15 s / 3.13 s | 1.53 GB | 1.53 GB | 10.00 s | 840 ms | 108.65G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 20 MB | 70 ms | 0 ms | 846.99M |

### SHA-512 compression n=2048

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 3.34 s | 4.89 s / 2.12 s / 1.87 s | 2.71 GB | 2.71 GB | 24.75 s | 910 ms | 263.01G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 20 MB | 70 ms | 0 ms | 854.12M |

### SHA-512 compression n=4096

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 3.81 s | 3.46 s / 4.58 s / 6.20 s | 5.99 GB | 5.99 GB | 23.16 s | 2.04 s | 260.43G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 20 MB | 70 ms | 0 ms | 861.47M |

### Ed25519 fixed-base scalar mult n=1

Proof size: **4 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 5.55 s | 2.10 s / 1.96 s / 6.77 s | 1.15 GB | 1.15 GB | 41.55 s | 1.85 s | 386.94G |
| Verify | 160 ms | 150 ms / 140 ms / 140 ms | 109 MB | 107 MB | 570 ms | 40 ms | 5.09G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **32 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 7.13 s | 6.51 s / 6.80 s / 7.71 s | 6.95 GB | 7.11 GB | 28.56 s | 7.32 s | 344.57G |
| Verify | 290 ms | 290 ms / 290 ms / 290 ms | 108 MB | 106 MB | 280 ms | 0 ms | 3.46G |


<!-- BENCHMARKS_END -->
