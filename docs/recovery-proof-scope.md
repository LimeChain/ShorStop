# Why recovery proofs can omit PBKDF2

Checked on 5 December 2026 against primary papers, project documentation, and selected source files.
This is a study of proof scope, with no new builds, proofs, or benchmark runs.

Recent studies usually start from a later secret in the wallet’s derivation chain.
That removes PBKDF2 from the statement being proved, while keeping a hash preimage barrier between the owner’s secret and the curve scalar a quantum attacker could recover.
It does not establish a faster proof of ShorStop’s existing mnemonic-to-account statement.

## What the different proofs actually cover

“Seed” names several different secrets here.
A BIP-39 seed is the 64-byte output of PBKDF2; an Ed25519 seed is a 32-byte input to Ed25519 key generation; an HD ancestor extended private key contains a private key and chain code.
These are different points in the derivation chain.
[BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki#from-mnemonic-to-seed) specifies 2,048 HMAC-SHA512 iterations before HD derivation.
[RFC 8032 §5.1.5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5) specifies hashing the Ed25519 seed, pruning the digest into a scalar, and multiplying the base point.

| Work and checked version | Secret witness | Inside the ownership proof | Outside the proof |
| --- | --- | --- | --- |
| ShorStop derivation baseline, `c5b73c4` | Mnemonic bytes | PBKDF2-2048, SLIP-0010, Ed25519 SHA-512 expansion, scalar multiplication and canonical public-key encoding | On-chain recovery authorization and freshness checks |
| PQChain / *Post-Quantum Readiness in EdDSA Chains*, FC 2026; ePrint revised 20 March 2026 | 32-byte Ed25519 seed | SHA-512 expansion, pruning, Ed25519 public-key calculation, and `SHA512(message || seed)` | Mnemonic conversion, PBKDF2, and HD derivation |
| Project Eleven/Binius demonstration, article dated 15 July 2026 | Ancestor extended private key, normally at `m/44'/0'` | One hardened child step, two non-hardened levels, secp256k1 calculation and SHA-256 public-key digest | PBKDF2 and earlier HD steps; verifier maps digest to supported Bitcoin address |
| *Correctable Enrollment and One-Transaction Seed Proofs*, arXiv `2611.25663v2`, 22 November 2026 | 64-byte BIP-39 seed and private path indices | Six HMAC-SHA512 evaluations, five BIP-44 levels, three secp256k1 multiplications and Ethereum Keccak-256 address calculation | Mnemonic-to-seed PBKDF2 |

ShorStop’s boundary is recorded in its [corrected pipeline specification](corrected-pipeline-spec.md).
The other boundaries come from [PQChain’s actual `pk_verify` and `hx_verify` functions](https://github.com/SoundnessLabs/PQChain/blob/main/sdk/cpp/examples/PQChain/pqchain.cpp), [Project Eleven’s statement description](https://www.projecteleven.com/blog/proving-crypto-ownership-after-q-day), and [the Ethereum paper §V-A](https://arxiv.org/html/2611.25663v2#S5.SS1).
[PQChain’s publication record](https://eprint.iacr.org/2025/1368) supplies its revision date.
The inspected Binius [demonstration source](https://github.com/binius-zk/binius64/blob/bip32-demo-cli/crates/bip32-sig/src/derive.rs) also has a seed-master mode followed by a non-hardened suffix; this does not establish a full BIP-44 or mnemonic benchmark.
The project branches are mutable references checked on the date above.

## Why the work shrinks

PBKDF2 repeats HMAC-SHA512 2,048 times.
Starting from its output removes that repeated computation from the circuit.
Starting from an Ed25519 account seed removes the HD derivation as well.
The wallet can still derive the witness locally from the mnemonic before proving; the verifier simply receives no proof of those earlier steps.
This is a change to the recovery statement and eligibility policy, separate from optimizing an unchanged circuit.

The Ethereum authors explicitly argue that, under their assumption that both mnemonic and seed remain secret, proving PBKDF2 would add work without strengthening their chosen recovery guarantee.
Their statement nevertheless retains HMAC-SHA512 and Keccak-256.
Their composed proof’s quantum zero knowledge and extraction properties remain explicit assumptions, rather than a complete concrete quantum security claim.
[Paper §§II-A and V](https://arxiv.org/html/2611.25663v2#S5).

Project Eleven retains a hardened derivation step because recovering a child’s curve scalar does not directly recover the secret parent across that hash step.
Its article describes a Bitcoin prototype and possible extensions, including other chains; that is not Ethereum or Solana implementation evidence.
The prototype is unaudited and requires protocol support for recovery.
[Project description](https://www.projecteleven.com/blog/proving-crypto-ownership-after-q-day).

## What must remain true for recovery

Proving only `public_key = scalar × generator` would let a quantum discrete-log attacker present the same kind of witness as the owner.
A separate secret behind a one-way derivation, or a separately established recovery commitment, is needed to distinguish them.
PQChain keeps the Ed25519 seed-to-scalar SHA-512 step for this reason.
[FC 2026 paper §§2–3](https://www.ifca.ai/fc26/preproceedings/190.pdf).
Omitting PBKDF2 therefore does not mean omitting all hashing.
Hashing used by the proof system itself also does not replace a missing secret-to-account check.

The following are implications for ShorStop, rather than validated protocol decisions.
For Solana, proving knowledge of the actual Ed25519 account seed could preserve a hash barrier while removing mnemonic conversion and SLIP-0010 from the circuit.
It would accept possession of that account seed without demonstrating mnemonic knowledge.
For Ethereum, the final secp256k1 scalar offers no equivalent seed-expansion barrier by itself, so the proof must reach further back through HD derivation or another accepted secret commitment.
An ancestor-key proof also needs an exposure policy: disclosure of that ancestor’s extended public key lets a quantum attacker recover its private scalar while already knowing its chain code.
The Ethereum paper’s seed-based relation aims to survive disclosure of BIP-32 keys, under its seed-secrecy assumptions.
[Paper §II](https://arxiv.org/html/2611.25663v2#S2).

Neither a 64-byte output nor PBKDF2 creates more source entropy than the original mnemonic and any passphrase provide.
Starting later does not remove ordinary mnemonic-guessing attacks against a publicly known account.
The chosen secret’s entropy, exposure history, proof privacy, and recovery-message binding still need review.

Before adopting a reduced statement, decide whether recovery requires the mnemonic, the BIP-39 seed, an HD ancestor, or the Ed25519 account seed; which exposures disqualify that witness; and how the protocol binds the destination, nonce and recovery context.
Keep the requested full-mnemonic baseline and report any reduced statement separately.
No performance superiority, mainnet recovery capability, or production security follows from this source comparison.
