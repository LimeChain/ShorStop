# Chain adapters

The prover libraries and native API expose separate Ethereum and Solana adapters.
Both accept normalized mnemonic bytes, use the empty BIP-39 passphrase, and bind the resulting address to a destination and blockhash.

| Chain | Adapter | Path | Raw address |
| --- | --- | --- | --- |
| Solana | Plonky3 `bip39_to_solana` | `m/44'/501'/account'/change'` | 32-byte compressed Ed25519 public key |
| Ethereum | Binius `ethereum` | `m/44'/60'/account'/change/address_index` | Last 20 bytes of Keccak-256 of the uncompressed secp256k1 coordinates |

Use account and change zero for the Solana default.
Use account, change, and address index zero for the Ethereum default.
Every supplied index must be below `2^31`.
The Ethereum adapter hardens the first three path components and uses normal derivation for change and address index.
The Solana adapter hardens all four components.

## Input and output contract

Production `prove` and `verify` use 2,048 PBKDF2-HMAC-SHA512 iterations.
The mnemonic must contain at most 128 NFKD-normalized UTF-8 bytes.
Word-list membership and mnemonic checksum validation remain the caller's responsibility.
The destination and blockhash are each exactly 32 bytes.
The proof binds these context values without checking chain freshness or submitting a transaction.

Both adapters return an opaque artifact.
Their verifiers return the verified address, destination, and blockhash.
The caller must compare the returned address to the selected source account.
Ethereum presentation as hexadecimal or EIP-55 and Solana presentation as base58 happen outside the circuits.

The Ethereum artifact has a fixed header carrying its format version, compiled Binius revision, iteration count, path indices, public values, and proof length.
It rejects unknown versions or revisions, out-of-range indices, unexpected iteration counts, empty proofs, truncation, and trailing data before circuit construction.
Its header contains no mnemonic, seed, child private key, or scalar.
Solana uses its existing versioned, engine-specific artifact.
Old-format and cross-engine artifacts require new proofs.

The existing Plonky3 lookup-total privacy limitation remains unresolved and is deferred at the user's request.
The address correctness checks and measurements do not establish end-to-end zero knowledge.

## APIs

The Rust entrypoints are:

- `plonky3_adapter::bip39_to_solana::{prove, verify}`
- `binius_adapter::ethereum::{prove, verify}`

The native exports are:

- `plonky3_prove_bip39_to_solana` and `plonky3_verify_bip39_to_solana`
- `binius_prove_bip39_to_ethereum` and `binius_verify_bip39_to_ethereum`

Both native proving exports use the production iteration count.
The existing Solana argument for iterations is retained for API compatibility and rejects values other than 2,048.
Reduced workloads use the Rust adapters' explicit `prove_with_iterations` and `verify_with_iterations` helpers.
Those helpers accept counts from one through 2,048 and require exact agreement with the verifier's expected count.

The old Binius `mnemonic_to_address` API retains its historical hardened account-node path `m/44'/60'/0'`.
It is a separate legacy profile, not the new standard wallet-address adapter.
Standalone PBKDF2 and BIP32 benchmark APIs intentionally publish their respective derived outputs.
The Ethereum composition reuses private subcircuit wires rather than those standalone APIs.

## Independent vectors and checks

[The Ethereum fixture set](../test-vectors/ethereum/fixtures.json) uses the public synthetic mnemonic beginning with eleven `abandon` words and ending in `about`.
At the standard default path and 2,048 iterations, its address is `0x9858effd232b4033e47d90003d41ec34ecaeda94`.
Additional vectors cover nonzero accounts, change, and address indices.
The generator uses Node's PBKDF2, Scure BIP32, OpenSSL point decoding, and Noble Keccak rather than the Rust adapter's reference functions.
Its package lockfile records exact reference dependency versions.

Run the host-reference checks with an exact test name, for example:

```sh
cargo test -p binius-adapter --release ethereum::tests::ethereum_standard_bip39_fixture -- --exact
```

Compiled-constraint tests independently check the actual Binius witness and all compiled constraints for default and nondefault reduced profiles.
These checks do not replace a completed ZK proof and verification.
Expensive proof tests are ignored by default and must run under the resource-bounded harness.
The initial portable and native-CPU Ethereum proof attempts both reached the 600-second setup limit before producing a proof.
Five host-reference and envelope checks, three compiled-constraint checks, four native API checks, and a small Binius ZK roundtrip passed.
The regenerated TypeScript API passed typechecking.
A complete Ethereum ZK proof remains unconfirmed at this baseline revision.

For version comparisons, keep the same input, path, iteration count, prover mode, CPU flags, and resource limits.
The Binius runner uses separate proving and verifying processes and retains unique artifacts and diagnostics.
Reduced profiles are labeled as such and are not production BIP-39 measurements.
