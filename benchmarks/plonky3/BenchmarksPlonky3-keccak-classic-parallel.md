<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 470 ms | 50 ms / 40 ms / 50 ms | 63 MB | 47 MB | 70 ms | 40 ms | 799.28M |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 15 MB | 50 ms | 0 ms | 593.76M |

### SHA-512 compression n=2

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 50 ms | 60 ms / 50 ms / 50 ms | 66 MB | 49 MB | 60 ms | 40 ms | 938.57M |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 15 MB | 50 ms | 0 ms | 596.29M |

### SHA-512 compression n=4

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 70 ms | 60 ms / 50 ms / 50 ms | 70 MB | 50 MB | 220 ms | 60 ms | 2.35G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 15 MB | 50 ms | 0 ms | 599.32M |

### SHA-512 compression n=8

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 50 ms | 70 ms / 50 ms / 60 ms | 68 MB | 52 MB | 80 ms | 70 ms | 1.24G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 15 MB | 50 ms | 0 ms | 601.60M |

### SHA-512 compression n=16

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 70 ms | 70 ms / 80 ms / 60 ms | 78 MB | 57 MB | 160 ms | 80 ms | 1.90G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 15 MB | 50 ms | 0 ms | 604.76M |

### SHA-512 compression n=256

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 230 ms | 220 ms / 220 ms / 210 ms | 244 MB | 228 MB | 880 ms | 230 ms | 10.65G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 16 MB | 50 ms | 0 ms | 618.94M |

### SHA-512 compression n=1024

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 660 ms | 660 ms / 660 ms / 660 ms | 770 MB | 769 MB | 3.00 s | 400 ms | 37.12G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 16 MB | 50 ms | 0 ms | 628.49M |

### SHA-512 compression n=2048

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.25 s | 1.24 s / 1.24 s / 1.24 s | 1.46 GB | 1.46 GB | 6.02 s | 540 ms | 73.48G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 16 MB | 50 ms | 0 ms | 633.61M |

### SHA-512 compression n=4096

Proof size: **6 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.44 s | 2.54 s / 2.45 s / 2.42 s | 2.86 GB | 2.86 GB | 12.29 s | 870 ms | 146.75G |
| Verify | 50 ms | 50 ms / 50 ms / 50 ms | 17 MB | 16 MB | 50 ms | 0 ms | 638.76M |

### Ed25519 fixed-base scalar mult n=1

Proof size: **3 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.11 s | 1.14 s / 1.12 s / 1.11 s | 610 MB | 609 MB | 5.06 s | 1.59 s | 44.42G |
| Verify | 80 ms | 80 ms / 80 ms / 80 ms | 61 MB | 59 MB | 300 ms | 20 ms | 2.69G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **24 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.28 s | 4.28 s / 4.31 s / 4.31 s | 4.32 GB | 4.32 GB | 18.88 s | 3.82 s | 218.97G |
| Verify | 210 ms | 210 ms / 210 ms / 210 ms | 84 MB | 83 MB | 200 ms | 10 ms | 2.58G |


<!-- BENCHMARKS_END -->
