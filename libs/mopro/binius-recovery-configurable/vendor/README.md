# Pinned Binius dependency patches

The six local crates are derived from IrreducibleOSS/binius64 revision `487127b4af96f5d0c0bf2c960fcd0c706ef13b11`.
Other Binius dependencies remain pinned to that same revision in the package manifest and lockfile.
`UPSTREAM.json` lists the original file hashes, current vendored hashes and changed files.
Copyright notices and the upstream MIT and Apache-2.0 licenses are retained.

The local changes provide:

- Consistent GF128/GF256 selection, packing, subfield embeddings, native arithmetic and constrained verifier operations.
- Explicit query-target/rate construction and a pad budget of actual queries plus one.
- Native evaluation of finalized public expressions, with replay-cardinality checks.
- Parameterized field widths and safe minimum word domains in shift/ring-switch reductions.
- Failure on unsupported serialization/restoration paths that would otherwise introduce implicit defaults.
- Independent sequential parent seed draws before parallel expansion.
- Global allocation for SHA384-sized Merkle nodes while retaining pooled field buffers.

The package-level hash suite and counter challenger live in `../src/`.
The patches do not establish an overall PQ-security level or instantiate concrete hash/RNG security assumptions.
