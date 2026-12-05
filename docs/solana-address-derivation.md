# Corrected Solana address derivation

The production proof derives the Ed25519 public key for `m/44'/501'/account'/change'` from private mnemonic bytes.
It proves PBKDF2-HMAC-SHA512 with 2,048 iterations, SLIP-0010 master and hardened child derivation, SHA-512 expansion and clamping of the final child seed, Ed25519 multiplication, and compressed public-key encoding.
The destination address and recent blockhash remain public context bound into the proof.
The current input limit is 128 bytes and the BIP-39 passphrase is empty.
The circuit does not validate the mnemonic word list or checksum, generate the mnemonic, or prove Unicode normalization.

The old computation clamped the raw SLIP-0010 child seed and did not correctly encode the compressed Ed25519 public key.
The corrected computation hashes the child seed before clamping and uses the encoded affine point.
Independent fixtures cover the default and nondefault account/change paths.

Private lookup links bind each intermediate producer to its consumer.
Separate fixes enforce Ed25519 byte ranges and reconstruct authenticated public preprocessing from the verifier-owned circuit.
Those two fixes remain separate commits.
The production native API requires 2,048 iterations and calls the production Rust API; reduced iteration profiles remain explicit Rust benchmark helpers.
The native function signatures are unchanged.

The Plonky3 0.8.0 compatibility changes are a prerequisite for this corrected circuit and the following optimization PR.
This intermediate engine still exposes private-dependent lookup totals; the third PR in this series supplies the upstream masking upgrade.
Successful derivation tests do not establish end-to-end zero knowledge or a post-quantum security level.

Validation records for the exact adapter source at `c5b73c401de21a0be0164a5a26b7731ab05caefd` include independent address vectors, adversarial private-boundary and preprocessing checks, and full 2,048-iteration proofs against independently expected Solana addresses.
The adapter subtree in this PR matches that validated source exactly.
The added native guard is the previously validated Solana-only production export change.
