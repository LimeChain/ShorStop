<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.02 s | 1.35 s / 4.26 s / 1.80 s | 69 MB | 49 MB | 3.50 s | 60 ms | 66.10G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 794.26M |

### SHA-512 compression n=2

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.34 s | 5.07 s / 19.63 s / 5.52 s | 68 MB | 49 MB | 1.25 s | 40 ms | 24.27G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 60 ms | 0 ms | 798.52M |

### SHA-512 compression n=4

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 10.50 s | 3.74 s / 2.67 s / 11.08 s | 66 MB | 51 MB | 10.32 s | 140 ms | 192.75G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 60 ms | 0 ms | 802.56M |

### SHA-512 compression n=8

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.69 s | 670 ms / 350 ms / 15.75 s | 75 MB | 56 MB | 4.59 s | 80 ms | 85.93G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 70 ms | 0 ms | 806.43M |

### SHA-512 compression n=16

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.44 s | 4.05 s / 4.14 s / 1.77 s | 86 MB | 66 MB | 1.35 s | 30 ms | 25.11G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 20 MB | 19 MB | 60 ms | 0 ms | 811.26M |

### SHA-512 compression n=256

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 5.32 s | 1.29 s / 6.13 s / 9.27 s | 389 MB | 387 MB | 5.15 s | 120 ms | 96.03G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 19 MB | 70 ms | 0 ms | 832.03M |

### SHA-512 compression n=1024

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 6.91 s | 14.73 s / 20.37 s / 5.60 s | 1.38 GB | 1.38 GB | 6.65 s | 230 ms | 121.08G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 19 MB | 70 ms | 0 ms | 847.39M |

### SHA-512 compression n=2048

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 8.53 s | 25.17 s / 14.10 s / 9.82 s | 2.60 GB | 2.70 GB | 7.70 s | 740 ms | 138.59G |
| Verify | 70 ms | 70 ms / 70 ms / 70 ms | 21 MB | 20 MB | 70 ms | 0 ms | 851.85M |

### SHA-512 compression n=4096

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 43.21 s | 13.78 s / 16.64 s / 15.87 s | 5.10 GB | 5.99 GB | 39.55 s | 2.82 s | 732.38G |
| Verify | 70 ms | 70 ms / 70 ms / 80 ms | 21 MB | 20 MB | 70 ms | 0 ms | 863.16M |

### Ed25519 fixed-base scalar mult n=1

Proof size: **4 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 7.15 s | 10.76 s / 9.17 s / 5.62 s | 1.14 GB | 1.14 GB | 6.92 s | 200 ms | 124.35G |
| Verify | 310 ms | 310 ms / 310 ms / 310 ms | 108 MB | 106 MB | 300 ms | 10 ms | 4.87G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **32 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 32.99 s | 32.53 s / 23.09 s / 27.67 s | 6.68 GB | 7.12 GB | 27.64 s | 4.08 s | 500.15G |
| Verify | 290 ms | 290 ms / 290 ms / 300 ms | 107 MB | 106 MB | 280 ms | 10 ms | 3.45G |


<!-- BENCHMARKS_END -->
