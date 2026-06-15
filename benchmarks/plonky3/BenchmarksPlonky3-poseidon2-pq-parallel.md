<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 910 ms | 800 ms / 1.11 s / 90 ms | 68 MB | 48 MB | 2.58 s | 50 ms | 24.59G |
| Verify | 220 ms | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 220 ms | 0 ms | 2.49G |

### SHA-512 compression n=2

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 200 ms | 200 ms / 100 ms / 680 ms | 70 MB | 50 MB | 1.16 s | 70 ms | 11.49G |
| Verify | 220 ms | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 220 ms | 0 ms | 2.50G |

### SHA-512 compression n=4

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 550 ms | 520 ms / 660 ms / 190 ms | 69 MB | 52 MB | 4.45 s | 100 ms | 42.96G |
| Verify | 220 ms | 220 ms / 220 ms / 220 ms | 20 MB | 18 MB | 220 ms | 0 ms | 2.51G |

### SHA-512 compression n=8

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 110 ms | 620 ms / 340 ms / 180 ms | 81 MB | 61 MB | 220 ms | 110 ms | 2.63G |
| Verify | 230 ms | 220 ms / 230 ms / 230 ms | 20 MB | 18 MB | 220 ms | 0 ms | 2.51G |

### SHA-512 compression n=16

Proof size: **8 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 200 ms | 540 ms / 180 ms / 210 ms | 93 MB | 74 MB | 1.05 s | 120 ms | 10.55G |
| Verify | 230 ms | 230 ms / 230 ms / 230 ms | 20 MB | 18 MB | 220 ms | 0 ms | 2.52G |

### SHA-512 compression n=256

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.17 s | 1.27 s / 520 ms / 530 ms | 404 MB | 387 MB | 9.50 s | 410 ms | 92.59G |
| Verify | 230 ms | 230 ms / 230 ms / 230 ms | 20 MB | 19 MB | 230 ms | 0 ms | 2.56G |

### SHA-512 compression n=1024

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.60 s | 2.84 s / 2.71 s / 1.74 s | 1.38 GB | 1.38 GB | 20.57 s | 890 ms | 204.44G |
| Verify | 230 ms | 230 ms / 230 ms / 230 ms | 20 MB | 19 MB | 230 ms | 0 ms | 2.59G |

### SHA-512 compression n=2048

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 5.42 s | 3.59 s / 3.44 s / 3.76 s | 2.71 GB | 2.71 GB | 41.83 s | 1.59 s | 415.26G |
| Verify | 240 ms | 240 ms / 240 ms / 240 ms | 21 MB | 19 MB | 230 ms | 0 ms | 2.61G |

### SHA-512 compression n=4096

Proof size: **9 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 7.67 s | 6.36 s / 6.19 s / 7.47 s | 5.19 GB | 5.37 GB | 48.01 s | 4.87 s | 492.64G |
| Verify | 240 ms | 240 ms / 240 ms / 240 ms | 21 MB | 19 MB | 230 ms | 0 ms | 2.62G |

### Ed25519 fixed-base scalar mult n=1

Proof size: **4 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 1.86 s | 1.49 s / 2.01 s / 3.06 s | 966 MB | 964 MB | 13.29 s | 2.10 s | 125.67G |
| Verify | 170 ms | 180 ms / 180 ms / 180 ms | 92 MB | 90 MB | 650 ms | 40 ms | 6.32G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **32 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 12.36 s | 9.58 s / 10.79 s / 10.23 s | 5.98 GB | 6.91 GB | 1m4s | 13.92 s | 651.46G |
| Verify | 900 ms | 900 ms / 900 ms / 900 ms | 102 MB | 100 MB | 870 ms | 20 ms | 10.03G |


<!-- BENCHMARKS_END -->
