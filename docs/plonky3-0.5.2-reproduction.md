# Reproducing the corrected Plonky3 0.5.2 comparison

The comparison uses the same corrected computation on both engines.
The 0.5.2 source starts from commit `c5b73c4` and applies [this native API compatibility patch](benchmarks/plonky3-0.5.2-compat.patch).
The patch restores the historical lockfile, pins every direct Plonky3 crate to `=0.5.2`, and adapts native setup, lookup, proving, and test APIs.
It preserves the address derivation, private bus relation, range checks, padding, public statement, and configured proof parameters.

The patch SHA-256 is `91a536e734058b2544b58f9b0e12c986c3bd40bb93d569ed3cb411af115f0473`.
Applying it to an archive of that commit reproduced all 108 recorded Rust source and dependency files under `libs/mopro`.
The original archived Python helpers are not compiled inputs; use the repository's recorded benchmark driver.

Create a separate source directory before applying the patch:

```sh
git archive c5b73c4 libs/mopro scripts .gitignore | tar -xf - -C /path/to/empty-comparison-directory
cd /path/to/empty-comparison-directory
git apply /path/to/ShorStop/docs/benchmarks/plonky3-0.5.2-compat.patch
cd libs/mopro
cargo test -p plonky3-adapter --release --lib --no-run --locked
```

Use Rust 1.95.0 and the committed release profile, with no additional `RUSTFLAGS`.
The benchmark driver takes the resulting test executable and source directory explicitly.
Keep engine artifacts separate: the 0.5.2 and 0.8.0 artifacts use different engine identifiers.

[The comparison report](plonky3-corrected-comparison.md) describes the workloads, timings, limits, and unresolved privacy qualification.
[The per-process CSV](benchmarks/plonky3-corrected-trials.csv) preserves all 36 measured proving and verification rows.
Large proof artifacts and build directories remain in the local result package rather than Git.
