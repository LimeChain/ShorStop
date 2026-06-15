<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 7.46 s | 6.49 s / 4.04 s / 3.19 s | 70 MB | 50 MB | 6.93 s | 70 ms | 132.77G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 60 ms | 0 ms | 795.77M |

### SHA-512 compression n=2

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.30 s | 14.09 s / 24.06 s / 4.25 s | 67 MB | 48 MB | 1.27 s | 10 ms | 24.60G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 60 ms | 0 ms | 798.64M |

### SHA-512 compression n=4

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 8.34 s | 9.04 s / 16.07 s / 3.63 s | 67 MB | 51 MB | 8.23 s | 90 ms | 159.16G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 802.71M |

### SHA-512 compression n=8

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.97 s | 19.97 s / 3.16 s / 4.94 s | 77 MB | 57 MB | 4.93 s | 20 ms | 93.71G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 807.09M |

### SHA-512 compression n=16

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.33 s | 15.18 s / 1.24 s / 6.87 s | 85 MB | 66 MB | 2.31 s | 10 ms | 42.31G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 810.02M |

### SHA-512 compression n=256

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 10.66 s | 7.26 s / 3.08 s / 5.70 s | 388 MB | 386 MB | 10.61 s | 30 ms | 202.06G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 831.86M |

### SHA-512 compression n=1024

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 21.38 s | 6.74 s / 12.03 s / 5.65 s | 1.38 GB | 1.38 GB | 21.22 s | 130 ms | 399.30G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 19 MB | 70 ms | 0 ms | 844.83M |

### SHA-512 compression n=2048

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 16.49 s | 8.88 s / 10.07 s / 15.75 s | 2.71 GB | 2.71 GB | 16.20 s | 280 ms | 300.43G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 20 MB | 70 ms | 0 ms | 854.49M |

### SHA-512 compression n=4096

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 14.61 s | 15.21 s / 15.29 s / 14.20 s | 5.36 GB | 5.37 GB | 13.96 s | 620 ms | 248.55G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 20 MB | 70 ms | 0 ms | 858.69M |

### Ed25519 fixed-base scalar mult n=1

Proof size: **4 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 7.40 s | 5.32 s / 5.17 s / 7.76 s | 1.14 GB | 1.14 GB | 7.30 s | 80 ms | 133.85G |
| Verify | 300 ms | 300 ms / 300 ms / 310 ms | 107 MB | 106 MB | 290 ms | 0 ms | 4.82G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **32 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 24.18 s | 21.59 s / 20.81 s / 24.44 s | 6.94 GB | 7.09 GB | 21.25 s | 2.22 s | 379.02G |
| Verify | 290 ms | 280 ms / 280 ms / 280 ms | 108 MB | 107 MB | 280 ms | 0 ms | 3.46G |


<!-- BENCHMARKS_END -->
