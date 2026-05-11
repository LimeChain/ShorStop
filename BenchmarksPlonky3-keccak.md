<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 70 ms | 60 ms / 100 ms / 80 ms | 69 MB | 50 MB | 50 ms | 10 ms | 980.60M |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 992.92M |

### SHA-512 compression n=2

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 60 ms | 80 ms / 110 ms / 60 ms | 70 MB | 50 MB | 40 ms | 10 ms | 885.40M |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 997.28M |

### SHA-512 compression n=4

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 80 ms | 60 ms / 70 ms / 200 ms | 72 MB | 53 MB | 50 ms | 10 ms | 1.05G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.00G |

### SHA-512 compression n=8

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 110 ms | 70 ms / 70 ms / 90 ms | 70 MB | 51 MB | 80 ms | 10 ms | 1.58G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.01G |

### SHA-512 compression n=16

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 150 ms | 120 ms / 100 ms / 90 ms | 80 MB | 59 MB | 110 ms | 10 ms | 2.20G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.01G |

### SHA-512 compression n=256

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 590 ms | 570 ms / 570 ms / 560 ms | 231 MB | 226 MB | 530 ms | 30 ms | 9.59G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 23 MB | 90 ms | 0 ms | 1.04G |

### SHA-512 compression n=1024

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.14 s | 2.14 s / 2.17 s / 2.17 s | 768 MB | 767 MB | 2.05 s | 60 ms | 36.39G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 90 ms | 0 ms | 1.05G |

### SHA-512 compression n=2048

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.35 s | 4.27 s / 4.30 s / 4.29 s | 1.45 GB | 1.45 GB | 4.13 s | 180 ms | 73.08G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 90 ms | 0 ms | 1.06G |

### SHA-512 compression n=4096

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 8.86 s | 8.76 s / 9.00 s / 8.78 s | 2.86 GB | 2.86 GB | 8.36 s | 470 ms | 147.99G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 90 ms | 0 ms | 1.08G |

### Ed25519 fixed-base scalar mult n=1

Proof size: **5 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.37 s | 2.32 s / 2.37 s / 2.33 s | 598 MB | 597 MB | 2.26 s | 90 ms | 40.45G |
| Verify | 180 ms | 180 ms / 180 ms / 180 ms | 65 MB | 64 MB | 170 ms | 0 ms | 2.83G |

### Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)

Proof size: **40 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 13.70 s | 13.84 s / 13.09 s / 13.14 s | 3.72 GB | 3.76 GB | 12.27 s | 940 ms | 213.54G |
| Verify | 530 ms | 520 ms / 520 ms / 510 ms | 178 MB | 177 MB | 500 ms | 20 ms | 6.86G |


<!-- BENCHMARKS_END -->
