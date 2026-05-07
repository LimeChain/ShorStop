<!-- BENCHMARKS_BEGIN -->

# Plonky3 split-phase benchmarks

Per-challenge tables. Each cell is a fresh-process measurement under `/usr/bin/time -l`, release profile. The split lets prove and verify each get their own RSS/peak — verify runs in a clean process loading only the persisted proof artifact, so its memory footprint is not polluted by the prover's working set.

Cold = first invocation after `cargo test --no-run`; hot ×3 = three subsequent invocations on the warm filesystem cache. RSS and peak come from the cold run.

Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via `scripts/bench_plonky3_split.py`. Skip-if-present is the default; pass `--force` to remeasure.

### SHA-512 compression n=1

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 70 ms | 80 ms / 70 ms / 70 ms | 69 MB | 50 MB | 40 ms | 10 ms | 882.99M |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.02G |

### SHA-512 compression n=2

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 80 ms | 70 ms / 190 ms / 90 ms | 70 MB | 51 MB | 60 ms | 10 ms | 1.11G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.02G |

### SHA-512 compression n=4

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 140 ms | 70 ms / 60 ms / 90 ms | 72 MB | 52 MB | 110 ms | 10 ms | 2.09G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.03G |

### SHA-512 compression n=8

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 120 ms | 80 ms / 80 ms / 110 ms | 71 MB | 52 MB | 90 ms | 10 ms | 1.45G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.03G |

### SHA-512 compression n=16

Proof size: **10 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 130 ms | 170 ms / 130 ms / 110 ms | 79 MB | 60 MB | 100 ms | 10 ms | 1.97G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 24 MB | 23 MB | 80 ms | 0 ms | 1.04G |

### SHA-512 compression n=256

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 630 ms | 630 ms / 600 ms / 580 ms | 233 MB | 226 MB | 560 ms | 50 ms | 9.90G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 23 MB | 90 ms | 0 ms | 1.07G |

### SHA-512 compression n=1024

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.27 s | 2.19 s / 2.15 s / 2.24 s | 768 MB | 767 MB | 2.10 s | 140 ms | 36.53G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 90 ms | 0 ms | 1.08G |

### SHA-512 compression n=2048

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 4.66 s | 4.33 s / 4.33 s / 4.47 s | 1.36 GB | 1.45 GB | 4.16 s | 390 ms | 73.69G |
| Verify | 120 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 100 ms | 0 ms | 1.09G |

### SHA-512 compression n=4096

Proof size: **11 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 9.95 s | 9.67 s / 8.68 s / 9.77 s | 2.72 GB | 2.86 GB | 8.44 s | 1.18 s | 149.94G |
| Verify | 90 ms | 90 ms / 90 ms / 90 ms | 25 MB | 24 MB | 90 ms | 0 ms | 1.10G |

### Ed25519 fixed-base scalar mult n=1

Proof size: **5 MB**

| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |
|---|---|---|---|---|---|---|---|
| Prove | 2.36 s | 2.25 s / 2.24 s / 2.30 s | 604 MB | 603 MB | 2.27 s | 70 ms | 40.36G |
| Verify | 180 ms | 180 ms / 180 ms / 180 ms | 65 MB | 63 MB | 170 ms | 0 ms | 2.80G |


<!-- BENCHMARKS_END -->
