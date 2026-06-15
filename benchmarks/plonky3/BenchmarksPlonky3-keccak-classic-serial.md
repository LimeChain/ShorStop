<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 480 ms | 70 ms / 40 ms / 70 ms | 64 MB | 47 MB | 90 ms | 0 ms | 1.71G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 16 MB | 15 MB | 50 ms | 0 ms | 592.95M |

### SHA-512 compression n=2

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 50 ms | 50 ms / 50 ms / 50 ms | 62 MB | 48 MB | 40 ms | 0 ms | 746.77M |
| Verify | 50 ms | 50 ms / 50 ms / 70 ms | 16 MB | 15 MB | 50 ms | 0 ms | 595.33M |

### SHA-512 compression n=4

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 110 ms | 70 ms / 60 ms / 50 ms | 64 MB | 48 MB | 100 ms | 0 ms | 1.84G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 16 MB | 15 MB | 50 ms | 0 ms | 597.19M |

### SHA-512 compression n=8

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 90 ms | 60 ms / 90 ms / 110 ms | 62 MB | 53 MB | 80 ms | 0 ms | 1.57G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 16 MB | 15 MB | 50 ms | 0 ms | 600.41M |

### SHA-512 compression n=16

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 110 ms | 80 ms / 130 ms / 90 ms | 71 MB | 56 MB | 90 ms | 0 ms | 1.78G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 16 MB | 15 MB | 50 ms | 0 ms | 603.23M |

### SHA-512 compression n=256

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 590 ms | 580 ms / 600 ms / 570 ms | 227 MB | 226 MB | 550 ms | 30 ms | 9.67G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 15 MB | 50 ms | 0 ms | 617.61M |

### SHA-512 compression n=1024

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.23 s | 2.20 s / 2.24 s / 2.37 s | 768 MB | 767 MB | 2.12 s | 100 ms | 36.93G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 16 MB | 50 ms | 0 ms | 627.99M |

### SHA-512 compression n=2048

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.54 s | 4.62 s / 4.44 s / 4.51 s | 1.45 GB | 1.45 GB | 4.27 s | 210 ms | 73.47G |
| Verify | 60 ms | 50 ms / 50 ms / 50 ms | 17 MB | 16 MB | 50 ms | 0 ms | 633.03M |

### SHA-512 compression n=4096

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 9.24 s | 9.09 s / 9.01 s / 8.82 s | 3.49 GB | 3.49 GB | 8.55 s | 570 ms | 148.36G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 16 MB | 50 ms | 0 ms | 636.16M |

### Ed25519 fixed-base scalar mult n=1

Proof size: **3 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.37 s | 2.38 s / 2.40 s / 2.38 s | 606 MB | 605 MB | 2.27 s | 80 ms | 39.94G |
| Verify | 160 ms | 160 ms / 160 ms / 160 ms | 59 MB | 58 MB | 150 ms | 0 ms | 2.56G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **24 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 13.09 s | 13.18 s / 13.42 s / 13.25 s | 4.32 GB | 4.32 GB | 12.32 s | 740 ms | 213.70G |
| Verify | 210 ms | 210 ms / 210 ms / 210 ms | 83 MB | 82 MB | 200 ms | 10 ms | 2.59G |


<!-- BENCHMARKS_END -->
