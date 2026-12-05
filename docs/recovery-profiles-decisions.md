# Recovery profile decisions

## Benchmark both derived-secret boundaries

The full mnemonic computation is expensive, and the user approved experiments with both shorter statements while preserving the full baseline.
The first profile starts at a private 64-byte derivation seed and retains SLIP-0010 plus Ed25519.
The second starts at a private 32-byte Ed25519 account seed and retains its SHA-512 expansion and public-key computation.
Neither proves that its witness came from a mnemonic.
The wallet may derive either witness locally from the mnemonic, but that local derivation is outside the proof.

The full profile uses 4,119 real SHA-512 compression rows, the derivation-seed profile uses 21, and the account-seed profile uses one.
All small traces still pad to at least 256 rows and retain Ed25519 and the range table, so compression counts do not predict proportional timing gains.
Both profiles reuse existing arithmetic rather than introducing new cryptographic gadgets.
An ancestor extended-private-key boundary is another possible experiment, but adds a third eligibility definition without being required for this comparison.

## Keep the seed-to-scalar hash relation

A scalar-only proof would accept the witness recovered by a quantum discrete-log attacker.
The account-seed profile instead proves SHA-512 expansion, clamping, and multiplication as specified by RFC 8032.
The hash step preserves a distinction between the scalar and the secret seed, under its cryptographic assumptions and the seed's actual entropy and exposure history.
This does not establish a concrete end-to-end post-quantum security level or historical ownership.

## Separate experimental contracts

The profiles have different statements, so they receive separate entry points and artifact identifiers.
The verifier selects its required statement independently and never accepts a reduced statement through the mnemonic API.
The account-seed proof has no path claim.
Both preserve public address, destination and blockhash binding.
Existing production APIs and mobile UI remain unchanged.

## Preserve benchmark comparability

Keep the merged optimized/private full-chain implementation and proof parameters as the baseline.
Derive all witnesses from the same public synthetic fixture, record that host work separately, and compare fresh proof/verification processes in alternating order.
Report these results as the cost of different statements rather than an equivalent optimization of the mnemonic proof.
