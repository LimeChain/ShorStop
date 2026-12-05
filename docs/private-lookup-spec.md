# Private lookup implementation spec

The production Solana adapter uses the unchanged upstream Plonky3 revision `62b250308b405e4a03181f0884d55b504d1657f3`.
Every direct and transitive Plonky3 package must resolve to that exact Git source.
The package version remains `0.8.0`; the Git revision identifies the upgrade.
Use Rust 1.99.0 and preserve the release profile.

## Proof and API contract

Keep the full mnemonic, PBKDF2-2048, SLIP-0010, SHA-512 expansion, Ed25519 multiplication, address encoding, and public destination/blockhash statement.
Keep the existing Rust and native API signatures and reduced-workload helpers.
Retain all real lookup declarations, selectors, multiplicity bounds, private wiring, strict byte bounds, and verifier-owned public preprocessing.
Use artifact version 9 and engine profile 801 for the combined optimized circuit and upstream transcript.
Profile 8 used the same private engine with the unoptimized circuit and requires new proofs.
Reject the released engine 800 and earlier artifact versions before native proof decoding.
Retagging an old native proof must not make it acceptable.
Historical artifacts and benchmarks remain historical and are not private-profile proofs.

## Native masking and randomness

Use upstream PR 2591 without a backport, vendor patch, dummy bus, or custom accumulator rule.
For each lookup-bearing AIR, upstream commits a random accumulator offset before sampling the terminal-mask challenge.
Honest offsets are uniform extension-field elements subject to their total being zero.
The transcript order is main commitment and statement, lookup challenges, shifted permutation commitment, terminal-mask challenge, masked terminals, and constraint-folding challenge.
The published terminal is `T_i = S_i + gamma*d_i`.
The native transition, terminal binding, and cross-AIR zero-sum checks remain enabled.
The optimized composition AIR declares no lookups and has no terminal; the other nine AIRs use native masking.

Only fresh OS-seeded private PCS randomness may supply offsets and witness hiding.
The deterministic public preprocessing configuration is for public setup only.
Never derive private randomness from the mnemonic or serialize an RNG state or offset.
A new attempt uses fresh private randomness.

Keep BabyBear, the quartic extension, Keccak, hiding PCS/MMCS, serial execution, 78 queries, log blowup three, four random codewords, and existing PoW/folding settings.
Keep the 256-row minimum.
No committed columns or opening points are added by the terminal fix.

## Combined circuit optimizations

Keep all four previously measured candidate-E optimizations together.
Merge the 23 small SHA-512 compressions into one sender while keeping the large PBKDF2 sender separate.
Omit unused SHA-512 next-row main openings and forward each inner AIR's declaration through `ChainAir`.
Pack PBKDF2 HMAC message and output carriers as low-first 16-bit limbs while preserving complete lookup tuples and bounds.
Recompute derived SHA-512 expressions from bit columns, retaining explicit top carries and modular reduction boundaries.
Preserve symbolic degree-three checks, exact real-row selectors, padding, and private-consumer mutation tests.

Upstream permits `gamma = 0`, a statistical privacy exception of probability `1/|EF|`, approximately `2^-123.63` for this extension.
The application uses upstream unchanged and does not claim perfect hiding or end-to-end 128-bit security.

## Acceptance checks

- Compile the adapter tests and native bindings against the one pinned P3 dependency graph.
- Reproduce exact byte recovery in a verified negative-control proof that disables only terminal offsets while retaining the hiding PCS.
- Run the same public-data dictionary attack against masked proofs for synthetic bytes 0, 90, and 255.
- Check zero, one balanced, and multiple lookup-AIR cases, terminal presence, terminal redistribution preserving the global sum, and corrupted permutation openings.
- Check the native masking equation and its zero-challenge exception.
- Preserve the existing derivation, canonical preprocessing, byte/range, public-statement, and private-consumer mutation tests.
- Run all candidate-E packing, complete-tuple, selector, opening-declaration, carry, and symbolic-degree regressions.
- Prove and verify the full independent fixture through the exported native host API.
- Reject old headers and retagged retained unmasked native proofs.
- Produce and independently verify fresh proofs at one, sixteen, and 2,048 iterations, with separate verifier setup and the standard expected addresses.
- Record source/lock/toolchain identities, API time, proof bytes, RSS, physical footprint, and failed attempts.
- Compare the frozen private unoptimized profile 8 and optimized profile 9 in alternating order with the same engine, compiler, parameters, and full workload.

Run native work serially under 600-second/10-GiB proof limits and 900-second/10-GiB build limits.
These tests establish implementation behavior and attack regression results, not a formal zero-knowledge proof.
