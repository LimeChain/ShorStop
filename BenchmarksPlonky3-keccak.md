<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 480 ms | 70 ms / 50 ms / 60 ms | 69 MB | 50 MB | 70 ms | 10 ms | 965.30M |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 996.00M |

### SHA-512 compression n=2

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 100 ms | 60 ms / 70 ms / 60 ms | 70 MB | 51 MB | 90 ms | 0 ms | 1.78G |
| Verify | 90 ms | 100 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 999.06M |

### SHA-512 compression n=4

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 90 ms | 60 ms / 70 ms / 70 ms | 72 MB | 53 MB | 80 ms | 0 ms | 1.55G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.00G |

### SHA-512 compression n=8

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 80 ms | 80 ms / 90 ms / 80 ms | 72 MB | 53 MB | 60 ms | 0 ms | 1.23G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.01G |

### SHA-512 compression n=16

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 100 ms | 110 ms / 130 ms / 110 ms | 79 MB | 60 MB | 90 ms | 10 ms | 1.70G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.01G |

### SHA-512 compression n=256

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 600 ms | 590 ms / 610 ms / 580 ms | 230 MB | 226 MB | 550 ms | 30 ms | 9.69G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 23 MB | 90 ms | 0 ms | 1.04G |

### SHA-512 compression n=1024

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.17 s | 2.18 s / 2.22 s / 2.21 s | 768 MB | 768 MB | 2.06 s | 90 ms | 36.35G |
| Verify | 100 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 90 ms | 0 ms | 1.06G |

### SHA-512 compression n=2048

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.51 s | 4.36 s / 4.42 s / 4.41 s | 1.77 GB | 1.77 GB | 4.19 s | 280 ms | 73.80G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 90 ms | 0 ms | 1.07G |

### SHA-512 compression n=4096

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 8.97 s | 8.83 s / 8.79 s / 8.91 s | 2.86 GB | 2.86 GB | 8.40 s | 520 ms | 147.54G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 90 ms | 0 ms | 1.07G |

### Ed25519 fixed-base scalar mult n=1

Proof size: **5 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.40 s | 2.40 s / 2.38 s / 2.37 s | 601 MB | 600 MB | 2.30 s | 80 ms | 40.35G |
| Verify | 180 ms | 180 ms / 180 ms / 180 ms | 65 MB | 64 MB | 170 ms | 0 ms | 2.84G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **40 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 14.08 s | 13.08 s / 13.13 s / 13.38 s | 3.94 GB | 4.32 GB | 12.42 s | 1.36 s | 216.21G |
| Verify | 520 ms | 530 ms / 520 ms / 520 ms | 179 MB | 178 MB | 500 ms | 20 ms | 6.86G |


<!-- BENCHMARKS_END -->
