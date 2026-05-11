# BIP-39 → Solana Address Pipeline AIR Specification for Plonky3

A precise, implementation-ready spec for the **end-to-end ZK proof of "I know a BIP-39 mnemonic whose Solana address is _X_"** as a multi-AIR composition over Plonky3 v0.5.2 / BabyBear. This document is the source of truth for the architecture, the cross-AIR binding mechanism, the column layouts of the new wrapper AIRs (HMAC ×3 instances, PBKDF2, SLIP-0010, BIP-39 composition), and the test discipline.

Structurally modeled on [`docs/sha512-spec.md`](sha512-spec.md) and [`docs/ed25519-spec.md`](ed25519-spec.md). What carries over from those: the explicit-soundness discipline (adversarial-witness analysis, drop-each-constraint sweeps), the file layout (`air.rs` / `columns.rs` / `constants.rs` / `generation.rs` / `*_tests.rs`), and the "every numeric constant and constraint shape is binding" stance.

What is **new** in this spec: the cross-AIR binding mechanism. The wrappers do not re-implement SHA-512 or Ed25519 — they constrain the **scheduling** (how `(h_in, block)` tuples flow from BIP-39 → seed → privkey → pubkey) and demand that the existing SHA-512 and Ed25519 AIRs have proven the underlying compressions / scalar mults via a global LogUp bus (§5).

Every numeric constant and every constraint shape below should be treated as binding.

---

## 1. Scope

**In scope.** The constraint system that proves the full chain

$$
\text{mnemonic\_utf8\_bytes} \xrightarrow{\text{PBKDF2-HMAC-SHA512}_{c=2048}} \text{seed} \xrightarrow{\text{SLIP-0010 } m/44'/501'/0'/0'} \text{priv} \xrightarrow{[\cdot]B} \text{pub} \xrightarrow{\text{base58}} \text{Solana address}
$$

ends in a public address $A$ that the verifier can compare against the on-chain target.

**Witness:** mnemonic UTF-8 bytes (variable length, ≤128 bytes — see §1.1).
**Public input (v1):** Solana source address $A$ as 32-byte Ed25519 pubkey. (See §11 for production-required additions: PQ destination address, freshness binding.)

**Out of scope.**

1. **BIP-39 wordlist verification.** The mnemonic is treated as opaque UTF-8 bytes. Proving "these bytes are the joined-words form of valid BIP-39 entropy with correct 4-bit checksum" requires a wordlist-lookup AIR; future addition (slotted in via another LookupAir bus, no redesign needed).
2. **Mnemonic byte length variability.** Standard 12-word mnemonics are ≤128 bytes (the SHA-512 block size). Longer mnemonics (24-word with whitespace) can exceed 128 — handled by §6.4's "long-key path" which adds one extra SHA-512 invocation. v1 supports both.
3. **Passphrase.** PBKDF2 salt is `"mnemonic" || passphrase`. v1 supports an empty passphrase (the typical Solana wallet case); arbitrary passphrase support is mechanical (extends the salt block construction in §7).
4. **Base58 encoding.** Solana addresses are base58 strings of the 32-byte pubkey. Encoding is invertible and verifier-side cheap; the AIR's public output is the 32-byte pubkey, the off-circuit verifier base58-encodes for display.
5. **Signature verification.** ShorStop's recovery flow is "prove seed knowledge, hand control to a PQ key" — no signing. (Same out-of-scope statement as `ed25519-spec.md` §1.)

**Threat model.** A quantum adversary who has solved Ed25519 ECDLP on the public address $A$ (recovering the 32-byte private scalar `priv`) still cannot produce a valid integrated proof, because they cannot exhibit a mnemonic UTF-8 string $M$ satisfying the full chain $\text{derive}(M) = \text{priv}$. The chain's PQ-soundness rests on (a) PBKDF2-HMAC-SHA512 being preimage-resistant and (b) SLIP-0010's HMAC chaining being non-invertible — both are hash-based and PQ-secure. The Ed25519 leg is not the weak link in the recovery proof: the verifier already has the public key, so quantum recovery of `priv` is the **assumed adversary capability**, not a soundness gap.

### 1.1 Mnemonic byte-length constraint

Standard BIP-39 mnemonics with 12 / 15 / 18 / 21 / 24 words have UTF-8 byte length in the ranges (assuming single-space delimiters and English wordlist):

- 12 words: 47–113 bytes
- 24 words: 95–227 bytes

The SHA-512 block size is 128 bytes. For mnemonics ≤ 128 bytes, the HMAC key fits in one block (`K_padded = K || 0^(128-|K|)`). For longer mnemonics, HMAC requires a key-hash step (`K_padded = SHA-512(K) || 0^64` — 64 bytes of digest padded with 64 bytes of zeros to fill the 128-byte block). Both paths must be supported.

---

## 2. Algorithm primer

Brief refresher on the cryptographic primitives — their full specs live in their respective documents (`docs/sha512-spec.md`, `docs/ed25519-spec.md`, RFC 2104 for HMAC, RFC 8018 for PBKDF2, [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)).

### 2.1 SHA-512 compression terminology

A SHA-512 compression takes two inputs and produces one output:

- **`h_in`** — *chaining state input.* 8 × 64-bit words (512 bits / 64 bytes). For the first compression of a hash, `h_in = IV` (8 fixed constants from FIPS 180-4 §5.3.5). For later compressions of the same message, `h_in` = previous compression's `h_out`.
- **`block`** — one 16 × 64-bit word chunk (1024 bits / 128 bytes) of the message being hashed. SHA-512 processes a message block-by-block.
- **`h_out`** — *chaining state output.* 8 × 64-bit words. After 80 rounds applied to `(h_in, block)`. For the last compression of a message, `h_out` is the digest.

### 2.2 HMAC

HMAC ("Hash-based Message Authentication Code", RFC 2104) keys a hash function. For HMAC-SHA512 with key $K$ and message $m$:

$$
\text{HMAC}(K, m) \;=\; \text{SHA512}\bigl((K' \oplus \text{opad}_{128}) \;\|\; \text{SHA512}((K' \oplus \text{ipad}_{128}) \;\|\; m)\bigr)
$$

where $K' = K \;\|\; 0^{128 - |K|}$ if $|K| \leq 128$ bytes, else $K' = \text{SHA512}(K) \;\|\; 0^{64}$ (the SHA-512 digest is 64 bytes, padded with 64 more zeros to reach the 128-byte block size).

- **`ipad`** ("inner pad") = the constant byte `0x36` repeated 128 times.
- **`opad`** ("outer pad") = the constant byte `0x5C` repeated 128 times.

The XOR-with-two-different-constants construction defeats SHA-512's length-extension property — you can't extend an HMAC tag without knowing $K$.

### 2.3 PBKDF2

PBKDF2-HMAC-SHA512 (RFC 8018) iterates HMAC to build a key from a password. For BIP-39 (`c = 2048`, `dkLen = 64`):

$$
\text{seed} \;=\; U_1 \oplus U_2 \oplus \cdots \oplus U_{2048}
$$

with $U_1 = \text{HMAC}(\text{mnemonic}, \;\text{salt} \,\|\, \text{INT}(1))$, $U_i = \text{HMAC}(\text{mnemonic}, \;U_{i-1})$ for $i \geq 2$, and salt = `"mnemonic" || passphrase`.

### 2.4 SLIP-0010 (Ed25519 hardened-only)

[SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) derives child keys from a seed via chained HMAC-SHA512. For Ed25519, all derivations are **hardened** (no public-key-only derivation; the parent private key feeds every step). Each step takes a parent (chain code, private key) and an index, produces a child (chain code, private key) via one HMAC-SHA512. The Solana derivation path `m/44'/501'/0'/0'` is 4 hardened steps after the master.

---

## 3. Architecture

### 3.1 Three-tier composition

```
                  ┌─────────────────────────────────────┐
                  │  Sha512Air (existing)               │  N rows
                  │  emits k=128 tuple of (h_in,        │  one compression per row
                  │  block, h_out) limbs on             │
                  │  sha512_compressions bus            │
                  └─────────────────────────────────────┘
                                   │ sha512_compressions LogUp
                                   ▼
   ┌──────────────────┐ ┌────────────────┐ ┌──────────────────┐
   │ HmacKeyschedAir  │ │  Pbkdf2HmacAir │ │  Slip10HmacAir   │
   │ (1 instance)     │ │  (1 instance)  │ │  (1 instance)    │
   │ ipad/opad        │ │  inner+outer × │ │  4 ipad+opad+    │
   │ pre-compute      │ │  2048 PBKDF2   │ │  inner+outer per │
   │ (2 rows)         │ │  iters, uses   │ │  HMAC step ×     │
   │                  │ │  shared keysch │ │  5 steps         │
   └──────────────────┘ └────────────────┘ └──────────────────┘
            │                   │                    │
            │ ipad/opad_state   │ U_i digests        │ priv_i, chain_i
            │ via PV equality   │ via PV / bus       │ via PV chain
            ▼                   ▼                    ▼
                        ┌─────────────────┐
                        │  Pbkdf2Air      │ 2048 rows: U-chain + XOR fold
                        │  (orchestrator) │ → 64-byte seed (PV)
                        └─────────────────┘
                                   │ seed PV
                                   ▼
                        ┌─────────────────┐
                        │  Slip10Air      │ 5 rows (master + 4 path steps)
                        │  (orchestrator) │ → 32-byte priv (PV)
                        └─────────────────┘
                                   │ priv PV
                                   ▼
                        ┌─────────────────┐
                        │  Ed25519Air     │ existing — receives priv PV,
                        │  (existing)     │ emits 32-byte pub PV
                        └─────────────────┘
                                   │ pub PV = Solana address
                                   ▼
                        ┌─────────────────┐
                        │  Bip39ToSol     │ binds public values across instances
                        └─────────────────┘
```

All instances batch via [`p3_batch_stark::prove_batch`](https://docs.rs/p3-batch-stark) in **one proof**. Cross-AIR binding lives entirely in **LogUp lookups + public-value equality** — no separate proofs, no recursion.

The HMAC layer is **three instances of one reusable module** (§6) — different row counts and different roles per instance, same underlying constraint helpers.

### 3.2 Why the wrapper-per-stage split (and not one mega-AIR)

A single mega-AIR with one row per compression would have to encode "which stage am I in" via per-row tags + every stage's witness columns inflating the trace width. Three forces argue against:

1. **Trace padding.** PBKDF2 has ~4096 compression rows; SLIP-0010 has ~20. A mega-AIR pads to next-power-of-two; the wrapper-per-stage split lets each AIR right-size its own trace.
2. **Constraint independence.** HMAC's ipad/opad XOR is degree-1 in the key bits; PBKDF2's U-chain is degree-1 in prior-row outputs; SLIP-0010's hardened-only key+index concat is degree-1 in parent state. None of these constraints share variables — they don't need to live in the same trace.
3. **Soundness review surface.** Each scheduler is independently auditable.

The split also follows the existing convention (Ed25519 + RangeCheckU16 already split this way).

---

## 4. Multi-AIR composition: `prove_batch` is the only viable choice in Plonky3 v0.5.2

Researched against the published [Plonky3 v0.5.2 crates](https://crates.io/search?q=p3-).

### 4.1 Available v0.5.2 prover crates

- **`p3-uni-stark`** — single-AIR STARK only. No support for multi-table composition.
- **`p3-batch-stark`** — the only multi-AIR prover in v0.5.2. Single FRI session over a heterogeneous slice of AIRs (via `BatchedAir` enum), preprocessed-trace global commitment, LogUp-based cross-AIR binding via `p3-lookup`.
- **No recursion crate** in v0.5.2 (`p3-recursion` and `p3-recursive-verifier` exist downstream in SP1, OpenVM, etc., but are not part of upstream Plonky3 v0.5.2).
- **No alternative multi-AIR prover** in v0.5.2.

### 4.2 Alternatives considered and rejected

| Alternative | Mechanism | Rejected because |
|---|---|---|
| **Single mega-AIR over `p3-uni-stark`** | All stages in one trace with per-row stage tag | Trace padding waste; column count per row inflates with stage-specific witnesses; soundness review surface explodes |
| **Separate proofs + public-input binding** | Each stage proven independently, verifier checks pubvals match | Multi-FRI cost ≈ multi-times the dominant prover work; verifier must verify N proofs — extra on-chain work that we can't afford on Solana |
| **STARK-to-STARK recursion (out-of-tree)** | Inner proofs verified by an outer AIR | No `p3-recursion` in v0.5.2; pulling SP1's recursion stack means a much larger dep surface, and recursion is **prover-time amplification** — wrong direction for the 3-min mobile budget |
| **Custom prover (fork `p3-batch-stark`)** | Reuse types but swap `LogUpGadget` for reciprocal style | ~1.8k LOC fork (per `ed25519_air/air.rs:133-142`); we'd lose upstream maintenance; not warranted unless degree-3 LogUp becomes the actual bottleneck (it isn't, see §5.2) |

**Conclusion:** `prove_batch` is the right and only practical tool. The wrappers + SHA-512 + Ed25519 + RangeCheckU16 all sit in one heterogeneous slice via the `BatchedAir` enum, share one config, share one challenger, and produce one proof. The existing `BatchedAir` enum extends with new variants (one per wrapper AIR struct).

---

## 5. The `sha512_compressions` LogUp bus

The keystone of the architecture. SHA-512 is the **only sender** on this bus; the wrapper AIRs (`HmacKeyschedAir`, `Pbkdf2HmacAir`, `Slip10HmacAir`) are **receivers**. Multiset equality on the bus enforces "every wrapper-claimed compression has a corresponding proven SHA-512 row, and vice versa".

### 5.1 The atomic-tuple binding problem and how LogUp solves it natively

Each compression is a triple $(h^{\text{in}} \in \mathbb{Z}_{2^{64}}^8,\; B \in \mathbb{Z}_{2^{64}}^{16},\; h^{\text{out}} \in \mathbb{Z}_{2^{64}}^8)$. Decomposed into 16-bit limbs (each $\mathbb{Z}_{2^{64}}$ word becomes 4 limbs in BabyBear), one tuple has

$$
8 \cdot 4 \;+\; 16 \cdot 4 \;+\; 8 \cdot 4 \;=\; 128 \text{ limbs}
$$

The bus must bind these atomically: splitting into 128 independent k=1 buses **destroys binding** — a malicious prover could mix-and-match limbs from different rows on different buses, since the multiset of "all limb_0 values" matching across sender/receiver does not imply the underlying tuples match.

**LogUp handles this natively at degree 3.** Reading `p3-lookup-0.5.2/src/logup.rs`:

- A `Lookup` carries `element_exprs: Vec<Vec<SymbolicExpression>>`. Outer = "things being looked up within this Lookup"; inner = "the tuple of one thing".
- The gadget β-Horners each thing's tuple into a single combined value (`combine_elements`, lines 82–93):

  $$
  \text{combined\_elt}[i] \;=\; e_i[k-1] \;+\; e_i[k-2] \cdot \beta \;+\; \cdots \;+\; e_i[0] \cdot \beta^{k-1}
  $$

  This is **degree 1** in the committed cells (β is a permutation challenge, scalar at constraint-eval time).

- The transition constraint (lines 247–249):

  $$
  (s_{\text{next}} - s_{\text{local}}) \cdot \prod_i\bigl(\alpha - \text{combined\_elt}[i]\bigr) \;-\; \text{numerator} \;=\; 0
  $$

  The product runs over **outer entries** $i$ (different things in the same Lookup), **not** over tuple elements. For ONE Lookup with ONE outer entry, the product is a single factor `(α − combined_elt)` of degree 1 in cells — total constraint degree is **3** (with the `when_transition` row selector), regardless of tuple size $k$.

**Therefore:** the `sha512_compressions` bus uses **one `Lookup` per row, with one outer entry whose inner tuple is the 128-element canonical-order limb sequence**. β-Horner inside the gadget collapses the 128 limbs to a single field-element value, α-bus does the multiset-equality check, total constraint degree stays at 3. No fingerprint column needed; no special α-coefficient gymnastics in `Air::eval`.

**Soundness of the β-Horner combination.** Two distinct limb tuples produce the same `combined_elt` iff the difference polynomial has β as a root. The difference polynomial has degree $\leq 127$ in β, so at most 127 roots in BabyBear's extension field. With β drawn uniformly from $\mathbb{F}_{p^4}$ ($|\mathbb{F}_{p^4}| \approx 2^{124}$), collision probability is $\leq 127 / 2^{124} \approx 2^{-117}$ per pair. Across the worst case of ~4100 SHA rows producing $\binom{4100}{2} \approx 2^{23.5}$ pairs, total collision probability is $\leq 2^{-93.5}$. Adequate.

### 5.2 Why no fingerprint column

Earlier drafts of this spec (and the previous comment in `ed25519_air/air.rs:122-131`, since corrected) claimed the LogUp transition constraint degree was $k + 2$ for tuple size $k$. **That was wrong** — it conflated tuple-element count (β-Hornered, degree-1) with outer-entry count (multiplied, degree-additive). With the correct understanding, the originally-proposed mitigation (commit a `fingerprint` column, bind it via $f = \sum \alpha^i e_i$ in `Air::eval`) is **unnecessary and would have been a waste**:

- No new committed columns on sender or receiver.
- No constraints in `Air::eval` referencing α (which would have required `eval_with_lookups`-like challenge access — a complication the standard `Air` trait doesn't provide).
- The β-mixing is gadget-side, after the AIR has only declared the symbolic structure (the 128 column references in canonical order).

### 5.3 Challenger-ordering invariant

The α and β challenges must be drawn from the challenger **only after every batched AIR's main trace commitment has been absorbed** (along with the global preprocessed commitment and all public values). Otherwise a malicious prover could grind the trace to find a value satisfying a colliding β-Horner combination. Plonky3's `prove_batch` (`prover.rs`) draws permutation challenges in the permutation phase, after all main commits — this invariant **is** enforced by the framework, but is documented here as binding so any future prover-side changes (custom gadget, recursive composition) preserve it.

This invariant is independent of `log_blowup` — bus-binding soundness is bounded by the field size (BabyBear extension degree 4, ≈ 2^124), not by the FRI blowup factor. A future move to log_blowup=1 does not weaken this margin.

### 5.4 Canonical limb order — binding convention

**Both sender (SHA-512 AIR) and every receiver (HMAC instances) MUST use the exact ordering and packing defined here.** Any divergence produces fingerprints that don't match, the LogUp multiset fails silently, and verification rejects with no informative error. The implementation tests in §13 include a **deliberate-byte-order-mismatch test** to lock this down at AIR-instantiation time.

**Per-word limb packing** (16-bit limbs from a 64-bit word $W$):

$$
\text{limb}[0] = W \bmod 2^{16}, \quad \text{limb}[1] = \lfloor W/2^{16}\rfloor \bmod 2^{16}, \quad \text{limb}[2] = \lfloor W/2^{32}\rfloor \bmod 2^{16}, \quad \text{limb}[3] = \lfloor W/2^{48}\rfloor \bmod 2^{16}
$$

So `limb[0]` is the **low 16 bits** of the word and `limb[3]` is the **high 16 bits**. (This matches the existing `Sha512Air`'s `h_in: [[T; U64_LIMBS]; STATE_WORDS]` convention; see `sha512_air/columns.rs`.)

**Per-limb bit packing** (bit array → 16-bit limb value), used inside the fingerprint constraint where the receiver's `block_bits` are inline expressions:

$$
\text{limb}[k][j] = \sum_{b=0}^{15} 2^b \cdot \text{bits}[\,k \cdot 64 + j \cdot 16 + b\,]
$$

So inside one 64-bit word's 64 bits, **bit 0 is the LSB**, bit 63 is the MSB. The packed limb's `limb[j]` aggregates bits `[j·16 .. j·16+15]` with bit `j·16` at position 2^0.

**The 128-limb tuple, in canonical order:**

```
[ h_in[0].limb[0], h_in[0].limb[1], h_in[0].limb[2], h_in[0].limb[3],     //   0.. 3
  h_in[1].limb[0], ..., h_in[7].limb[3],                                   //   4..31  (h_in,  32 limbs)
  block[0].limb[0], block[0].limb[1], block[0].limb[2], block[0].limb[3],  //  32..35
  block[1].limb[0], ..., block[15].limb[3],                                //  36..95  (block, 64 limbs)
  h_out[0].limb[0], ..., h_out[7].limb[3] ]                                //  96..127 (h_out, 32 limbs)
```

**Worked example** (purely illustrative — verifies sender and receiver agree):

Suppose `h_in[0] = 0x6a09_e667_f3bc_c908` (SHA-512's $H^{(0)}_0$). Then:

- `h_in[0].limb[0] = 0xc908` (low 16 bits)
- `h_in[0].limb[1] = 0xf3bc`
- `h_in[0].limb[2] = 0xe667`
- `h_in[0].limb[3] = 0x6a09` (high 16 bits)

The fingerprint contribution of these four limbs is

$$
\alpha^0 \cdot \text{0xc908} + \alpha^1 \cdot \text{0xf3bc} + \alpha^2 \cdot \text{0xe667} + \alpha^3 \cdot \text{0x6a09}
$$

If a receiver computes this with limb[0] = high-bits-first, they get the wrong fingerprint and LogUp fails — which is the intended failure mode but produces no localized error message. **Test §13.5** validates this.

**Why this exact order**: low-limb-first matches `Sha512Air`'s existing `h_in` layout (which the SHA-512 AIR uses internally for `assert_add2`/`assert_add3`'s carry chain — limb[0] is the low end of the carry chain). Choosing the same order for the canonical fingerprint avoids any "translation layer" between SHA-512's internal limbs and the bus-facing fingerprint.

### 5.5 Sender: no new committed columns at all

The SHA-512 AIR already has two carefully-bound views: a 16-bit-limb-packed view of `h_in` (used by `assert_add2`/`assert_add3`) and a bit-decomposed view of `w` and `h_out` (used by σ/Σ/Ch/Maj polynomial constraints). The `LookupAir` extension adds **zero new committed columns and zero new constraints in `Air::eval`** — it only declares the symbolic structure of the bus tuple via `LookupAir::get_lookups()`.

**The bus tuple is built from inline expressions over existing columns.** The 128-element `Vec<SymbolicExpression>` returned by `get_lookups` references:

- `h_in[k][j]` for $k \in 0..8,\, j \in 0..4$ — direct column references (16-bit-limb-packed cells, already committed).
- For `block` ($w$, bit-decomposed): inline `pack_limb_from_bits(w[k], j) = Σ_{b=0..15} 2^b · w[k][16j+b]` — degree-1 polynomial expression over committed bit cells, no new commitment.
- For `h_out` (bit-decomposed): same `pack_limb_from_bits` over `h_out[k]`.

These `SymbolicExpression`s are passed to the gadget verbatim; β-Horner inside the gadget collapses them to a single combined value at constraint-evaluation time. The AIR's `Air::eval` does not need to know anything about α or β.

### 5.6 Sender contract (Sha512Air extensions)

Phase 1 of implementation extends `Sha512Air` as follows:

1. **No new committed columns.** Existing `h_in`, `w`, `h_out` columns are reused as-is.
2. **No new constraints in `Air::eval`.** The XOR/sigma/maj constraints stay unchanged.
3. **`LookupAir` impl**:
   - `add_lookup_columns(&mut self) -> Vec<usize>` — allocates one permutation column index for the running sum (mirrors `RangeCheckU16Air`'s `add_lookup_columns`).
   - `get_lookups(&mut self) -> Vec<Lookup<F>>` — returns ONE `Lookup` of kind `Global("sha512_compressions")`, direction `Send`, with one outer entry whose 128-element inner tuple is the canonical-order limb sequence (§5.4), multiplicity = `is_real_compression_row` (preprocessed selector — 1 for real rows, 0 for power-of-two padding rows; see §5.7).
4. **Preprocessed trace**: `preprocessed_trace` returns a 1-column matrix of length equal to the padded trace, with 1 for real-row indices and 0 for padding indices.

**`Sha512Air` is parameterized by the real-row count** (added field `num_real_rows: usize` plus `Sha512Air::new(n)` constructor), since the preprocessed selector pattern depends on the number of real (non-padding) rows. The existing standalone path (`prove_sha512_compressions` via `p3-uni-stark::prove`) keeps working: `p3-uni-stark` ignores `LookupAir` entirely, and the preprocessed column is a no-op when no Lookup demands it (it just adds one preprocessed cell per row, negligible cost).

### 5.7 Padding rows

The SHA-512 AIR pads its trace to the next power of two with copies of input 0 (per `generation.rs:298-301`). Padding rows produce "valid" compressions but **must not be sent** on the bus — otherwise wrappers receive duplicate fingerprints and multiset equality fails.

**Mechanism**: a preprocessed selector column `is_real_compression_row` (1 for original rows, 0 for padding rows). The send multiplicity is gated by this selector.

### 5.8 Receiver contract (wrapper AIRs)

Each wrapper-AIR row that corresponds to one compression:

1. Has its own committed cells representing the row's `(h_in, block, h_out)` (e.g., HMAC's row-2 has the bit-form `block` derived as inline expressions from `K_padded ⊕ ipad`, no separate commitment).
2. Returns ONE `Lookup` of kind `Global("sha512_compressions")`, direction `Receive`, with one outer entry whose 128-element inner tuple is **the same canonical limb order as the sender's**. Multiplicity = `is_real_receive_row` (the wrapper's own preprocessed selector).

The receiver's tuple is a `Vec<SymbolicExpression>` of degree-1 polynomial expressions over its own committed cells. β-Horner inside the gadget collapses sender-tuple and receiver-tuple to combined values; multiset equality on these combined values enforces "for every send there's a matching receive with the same `(h_in, block, h_out)` triple". A shared helper `compression_tuple(h_in_packed, block_bits, h_out_bits) -> Vec<SymbolicExpression>` produces the canonical-order tuple expression so SHA-512 and all three HMAC instances declare *structurally identical* tuples — only the source columns differ.

**Why a shared helper despite no longer needing a fingerprint constraint.** β-Horner is order-sensitive (`a + b·β` ≠ `b + a·β` unless `a = b`), so any drift in canonical order between sender and receiver silently breaks the bus. Centralizing the order in one helper that both sides call is the natural way to enforce §5.4. The §13.5 endianness-mismatch test exercises this binding from the negative direction.

---

## 6. HMAC reusable module (`hmac_air`)

**Design goal: one module, three AIR struct instantiations.** All three HMAC instances (key-schedule pre-compute, PBKDF2's chained iterations, SLIP-0010's per-step HMACs) share constraint helpers but differ in trace shape and which roles their rows play. The `hmac_air` module provides the building blocks; the three AIR structs (`HmacKeyschedAir`, `Pbkdf2HmacAir`, `Slip10HmacAir`) compose them.

### 6.1 Why three instances, not one shared

Aggregating into one HMAC AIR with `2 + 2·2048 + 4·5 = 4118` real rows pads to **8192**. Splitting into three instances:

- `HmacKeyschedAir`: 2 real rows → padded to 4
- `Pbkdf2HmacAir`: 4096 real rows → already a power of two
- `Slip10HmacAir`: 20 real rows → padded to 32

Total padded: **4132 rows across three AIRs vs 8192 in one** — roughly **2× saving on the dominant FRI prover cost** (LDE + Merkle commit + FRI commit are all linear in padded rows; see §10.2). Same Lookup soundness — multiset equality holds across the three instances combined since they all receive on the same `sha512_compressions` bus.

### 6.2 Shared module contents (`hmac_air/mod.rs` + helpers)

**Constants** (`hmac_air/constants.rs`):
- `IPAD_BYTE = 0x36`, `OPAD_BYTE = 0x5C`
- `SHA512_IV: [u64; 8]` (FIPS 180-4 §5.3.5 initial hash values, also referenced by `sha512_air`)
- SHA-512 padding constants (the trailing `0x80` byte + zero fill + 16-byte big-endian length suffix shape)

**Constraint helpers** (`hmac_air/helpers.rs`, used by all three AIR structs and the `Sha512Air`):
- `xor_bit_with_constant(key_bit_expr, const_bit) -> Expr` — emits the degree-1 expression `key_bit · (1 − 2·const_bit) + const_bit`. Returns an inline polynomial expression — **does not commit a column**.
- `inline_block_bits_for_ipad_or_opad(key_bits[1024], pattern_byte) -> [Expr; 1024]` — returns 1024 **inline expressions** (not committed cells) representing the ipad-block or opad-block bits. The block bits are derivable from `key_bits` by degree-1 XOR with the constant pattern (calling `xor_bit_with_constant` per bit); they are referenced inline inside the LogUp tuple expression, never committed as columns of their own.
- `inline_block_bits_for_padded_msg(msg_bits, msg_byte_len) -> [Expr; 1024]` — returns 1024 inline expressions for a SHA-512-padded message block (the `0x80` end-byte + zero pad + 16-byte big-endian length suffix is constants; the message portion is direct references to `msg_bits`). Again no committed columns.
- `compression_tuple(h_in_packed, block_bit_exprs, h_out_bits) -> Vec<SymbolicExpression>` — returns the **128-element canonical-order tuple** (§5.4) for a `Lookup` on the `sha512_compressions` bus. Inputs: 32 committed `h_in` 16-bit-limb cells, 1024 `block` bit *expressions* (committed for `h_out`-source rows or inline for derived blocks), 512 committed `h_out` bit cells. Output: degree-1 polynomial expressions over those, in the canonical limb order. Used **verbatim** by `Sha512Air` (sender, source = the row's own `h_in`/`w`/`h_out` columns) and all three HMAC AIR structs (receivers, source = the row's own committed and inline-derived cells).
- `eval_state_packed_equals_h_out_bits(builder, state_packed, h_out_bits)` — equality constraint binding a "state" (committed packed limbs, e.g., `ipad_state`) to a row's bit-decomposed `h_out` (Σ 2^j · bit per limb, degree-1).

**Column-commitment principle (RAM optimization).** Only **primitive** bit columns are committed: `key_bits`, `msg_bits`, `h_out_bits`. Bit columns that are degree-1 functions of primitives (ipad_block_bits, opad_block_bits, padded-message-block bits) are **not committed** — they appear only as inline polynomial expressions inside the LogUp tuple. This roughly halves the column count vs naively committing every bit-form value. Boolean range-checks are required only on the primitive bit columns; derived bits inherit their "in [0,1]" range from the polynomial transformation since XOR-with-constant maps {0,1} → {0,1}. **No fingerprint column** — see §5.5.

**Trace generation helpers** (`hmac_air/generation.rs`):
- `compute_ipad_block(key: &[u8]) -> [u8; 128]`, `compute_opad_block`, `compute_padded_msg_block`, `compute_sha512_compression(h_in, block) -> h_out` (uses the existing `sha2`-crate reference for off-circuit witness; AIR enforces correctness).

### 6.3 The three AIR structs

#### 6.3.1 `HmacKeyschedAir`

**Purpose**: one-time pre-compute of `ipad_state = SHA512(IV, K ⊕ ipad)` and `opad_state = SHA512(IV, K ⊕ opad)` for the PBKDF2 path (key = mnemonic, used 2048 times so the pre-compute amortizes).

**Trace**: 2 real rows + 2 padding rows (4 total).

**Per-row columns** (~1539 committed cells; `block_bits` are inline expressions, not committed):

| Family | Cells | Purpose |
|---|---|---|
| `role` (preprocessed) | 1 | 0 = ipad-pre, 1 = opad-pre |
| `is_real_row` (preprocessed) | 1 | 1 for rows 0/1, 0 for padding; gates LogUp receive multiplicity |
| `key_bits` (primitive) | 1024 | $K_{\text{padded}}$ (mnemonic); transition-constrained equal across rows 0/1; boolean-range-checked |
| `h_in_packed` | 32 | `SHA512_IV` (preprocessed-style constant constraint) |
| `h_out_bits` (primitive) | 512 | The compression output (= ipad_state on row 0, opad_state on row 1); boolean-range-checked |

**Inline (not committed)**: `block_bits[1024]` — degree-1 polynomial in `key_bits` via `xor_bit_with_constant(key_bits[i], role_byte_bit[i])`. Referenced inside the `compression_tuple` LogUp receive directly; saves 1024 committed cells per row.

**LogUp**: one `Lookup` of kind `Global("sha512_compressions")`, direction `Receive`, with one outer entry whose 128-element tuple is `compression_tuple(h_in_packed, block_bits[inline], h_out_bits)`, multiplicity = `is_real_row`. No fingerprint column.

**Public values exposed**: `ipad_state_packed` (32 cells, packed inline from row 0's `h_out_bits`) and `opad_state_packed` (32 cells, from row 1's `h_out_bits`). These are how `Pbkdf2HmacAir` consumes the keyschedule.

#### 6.3.2 `Pbkdf2HmacAir`

**Purpose**: 2048 HMAC iterations for PBKDF2, each consisting of inner + outer compression. Uses the keyschedule from `HmacKeyschedAir` so it does NOT pre-compute ipad/opad itself.

**Trace**: exactly 4096 real rows (2 per HMAC × 2048 HMACs), no padding waste.

**Per-row columns** (~1089 committed cells; `block_bits` are inline expressions, not committed):

| Family | Cells | Purpose |
|---|---|---|
| `role` (preprocessed) | 1 | 0 = inner, 1 = outer (alternating) |
| `iter_index` (preprocessed) | 1 | 0..2047, each value appearing in two adjacent rows |
| `ipad_state_packed` (PV) | 32 | From `HmacKeyschedAir`; equality-constrained on every row |
| `opad_state_packed` (PV) | 32 | Same |
| `msg_bits` (primitive) | 512 | inner row: $U_{i-1}$ bits (or `salt \|\| INT(1)` for $i=1$); outer row: inner-row's `h_out_bits`; boolean-range-checked |
| `h_in_packed` | 32 | inner row: `ipad_state`; outer row: `opad_state` (selected by `role`) |
| `h_out_bits` (primitive) | 512 | This row's compression output; boolean-range-checked |

**Inline (not committed)**: `block_bits[1024]` — built by `inline_block_bits_for_padded_msg(msg_bits, msg_byte_len)`, which embeds `msg_bits` (64 or 12 bytes depending on iter / role) plus the SHA-512 padding constants. Saves 1024 committed cells per row × 4096 rows ≈ 4M cells.

**LogUp**: one `Lookup` of kind `Global("sha512_compressions")`, direction `Receive`, with one outer entry whose 128-element tuple is `compression_tuple(h_in_packed, block_bits[inline], h_out_bits)`, multiplicity = 1 for every row (this AIR has no padding — exact 4096 real rows).

**Output bus** (`pbkdf2_outputs`): each outer row sends `(iter_index, h_out_fingerprint)` where `h_out` is $U_i$. The `Pbkdf2Air` orchestrator (§7) receives these and chains them into the U-XOR.

#### 6.3.3 `Slip10HmacAir`

**Purpose**: 5 HMACs for SLIP-0010 derivation (master + 4 path steps). Each HMAC has a unique key (no pre-compute amortization), so each HMAC inlines its own keyschedule.

**Trace**: 4 rows per HMAC × 5 HMACs = 20 real rows, padded to 32.

**Per-row columns** (~1570 committed cells; `block_bits` are inline expressions, not committed):

| Family | Cells | Purpose |
|---|---|---|
| `role` (preprocessed) | 2 boolean | One-hot among (ipad_pre, opad_pre, inner, outer) |
| `step_index` (preprocessed) | 1 | 0 (master), 1, 2, 3, 4 — each value appearing in 4 adjacent rows |
| `is_real_row` (preprocessed) | 1 | 1 for the 20 real rows, 0 for padding (rows 20..32); gates LogUp receive multiplicity |
| `key_bits` (primitive) | 1024 | Per-step HMAC key (for master: `"ed25519 seed"` constant; for step k: previous step's `out_chain` re-bit-decomposed); boolean-range-checked |
| `h_in_packed` | 32 | `SHA512_IV` for keysched rows; per-step `ipad_state` / `opad_state` for inner/outer rows (carried in committed cells, transition-constrained equal across this step's 4 rows) |
| `h_out_bits` (primitive) | 512 | Compression output; boolean-range-checked |

**Inline (not committed)**: `block_bits[1024]` — `inline_block_bits_for_ipad_or_opad(key_bits, IPAD_BYTE)` on ipad-pre rows, `…(key_bits, OPAD_BYTE)` on opad-pre rows, and `inline_block_bits_for_padded_msg(...)` on inner/outer rows. Saves 1024 committed cells per row × 32 rows ≈ 33k cells.

**LogUp**: one `Lookup` of kind `Global("sha512_compressions")`, direction `Receive`, with one outer entry whose 128-element tuple is `compression_tuple(h_in_packed, block_bits[inline], h_out_bits)`, multiplicity = `is_real_row`.

**Output public values**: `priv_packed` (32 × **8-bit limbs**, the final step's first 32 bytes of `h_out`, packed inline from `h_out_bits` per §8.2 to match Ed25519's expected limb size).

### 6.4 Long-key path

For mnemonics > 128 bytes (rare for English BIP-39, possible for some 24-word phrases with non-ASCII or unusual whitespace): one additional row at the start of `HmacKeyschedAir`'s trace performs $K' = \text{SHA512}(K)$. Total real rows: 3 (key-hash + ipad_pre + opad_pre), padded to 4. Cost: one extra SHA-512 compression.

### 6.5 Shared constraints across instances

All three AIR structs delegate to the same helpers in `hmac_air/helpers.rs`:

- The LogUp tuple per row is the same call to `compression_tuple(...)` — same canonical limb order, same source-cell arity, only the source columns differ.
- The ipad/opad XOR construction is the same `inline_block_bits_for_ipad_or_opad(...)`.
- The padded-message block construction is the same `inline_block_bits_for_padded_msg(...)`.
- The state-equality (e.g., "this row's `h_in_packed` equals the public-value `ipad_state_packed`") is the same `eval_state_packed_equals_h_out_bits(...)`.

What differs is how each AIR struct **composes** these helpers across rows — the role layout (preprocessed selectors), the trace-generation logic, and which bus its output goes to.

---

## 7. PBKDF2 orchestrator AIR (`pbkdf2_air`)

A thin AIR sitting above `Pbkdf2HmacAir`. Its job is the U-chain bookkeeping and final XOR; it does not touch SHA-512 directly.

**Trace**: 2048 rows (one per PBKDF2 iteration), already a power of two.

**Per-row columns** (~1090; **mixed limb-and-bit representation** per the §6 column-commitment principle — limbs for cross-row passing, bits only where XOR demands it):

| Family | Cells | Purpose |
|---|---|---|
| `iter_index` (preprocessed) | 1 | 0..2047 |
| `u_packed` | 32 | $U_i$ as 16-bit limbs; **cross-row carrier** (`next.u_packed_to_msg_input == local.u_packed`-derived msg, see below) |
| `u_bits` (primitive) | 512 | $U_i$ as bits; **needed only for the in-row XOR** with the running accumulator; boolean-range-checked; bound to `u_packed` by `u_packed[k] = Σ_{j=0..15} 2^j · u_bits[k·16+j]` |
| `u_xor_acc_bits` (primitive) | 512 | Running XOR accumulator $\bigoplus_{j=1}^i U_j$ in bit form (XOR is degree-1 in bits); boolean-range-checked |

Total: ~1058 committed cells per row × 2048 rows ≈ 2.2M cells. The original spec had `prev_msg_or_salt_bits: 1024` as a separate committed bit column for cross-row passing — the limb-form `u_packed` (32 cells) replaces that, saving 1024 − 32 = ~992 cells per row ≈ 2M total. The 512 `u_bits` cells stay because the XOR accumulator needs bit-level access.

**Constraints**:

- **Strict cross-row transition** (prevents bit-swap mid-chain): `next.hmac_input_msg_bits == local.u_bits` — the message bits fed into the next row's HMAC come, **bit by bit**, from the current row's $U_i$. No swapping, no skipping. Phrased as 512 equality constraints per transition.
- Row 0: HMAC input message = `encode_salt(salt, INT(1))` (degree-1, derived from a witness-or-public salt + INT(1) constant).
- `u_xor_acc_bits[i] = prev.u_xor_acc_bits[i] ⊕ u_bits[i]` per bit (degree-1).
- `u_packed[k] = Σ_{j=0..15} 2^j · u_bits[k·16+j]` — bit-to-limb binding (degree-1).
- LogUp send on `pbkdf2_outputs`: one `Lookup` with one outer entry whose tuple is `[iter_index, u_packed[0..32]]` (33 elements, β-Hornered to a single value by the gadget); paired with HMAC's actual output for this iteration via multiset equality.
- Last row: pack `u_xor_acc_bits` to 32 × 16-bit limbs (degree-1 inline) → emit as `seed_packed` public value.

**Output**: `seed_packed` (32 × 16-bit limbs) as a public value, consumed by `Slip10Air`.

---

## 8. SLIP-0010 orchestrator AIR (`slip10_air`)

Sits above `Slip10HmacAir`. 5 rows (one per derivation step), padded to 8.

### 8.1 Columns and constraints

**Per-row columns** (~163):

| Family | Cells | Purpose |
|---|---|---|
| `step_index` (preprocessed) | 1 | 0..4 |
| `path_const_index` (preprocessed) | 1 | The hardened-index constant for this step (`0x80000000 + n` per BIP-44 / SLIP-0044 path) |
| `key_packed` | 32 | Parent chain code as 16-bit limbs (or `"ed25519 seed"` constant for master row) |
| `msg_block_packed` | 64 | HMAC input block as 16-bit limbs |
| `out_priv_packed_16bit` | 16 | First 32 bytes of HMAC output (child priv) as **16 × 16-bit limbs** — used internally to build the next step's `msg_block_packed` |
| `out_chain_packed` | 16 | Last 32 bytes of HMAC output (child chain code) as **16 × 16-bit limbs** — used internally as the next step's `key_packed` |
| `out_priv_bits` | 256 | First 32 bytes of HMAC output as bits — bound to `out_priv_packed_16bit` (degree-1 packing); needed because the final-step output flows to Ed25519 in 8-bit-limb form (§8.2) |

**Constraints**:

- Row 0 (master): `key_packed = "ed25519 seed"` (preprocessed); `msg_block_packed[0..32]` = `seed_packed` (PV from `Pbkdf2Air`, already in 16-bit limbs); `msg_block_packed[32..]` = SHA-512 padding constants.
- Rows 1..4: `key_packed = prev.out_chain_packed`; `msg_block_packed = encode(0x00, prev.out_priv_packed_16bit, path_const_index)` — the `0x00` prefix byte + previous priv + 4-byte big-endian hardened index, all in 16-bit limbs.
- Last row: emit `priv_packed` as 32 × **8-bit limbs** per §8.2 below.

### 8.2 Limb-form translation at the Ed25519 boundary

**The gap.** The HMAC pipeline uses 16-bit limbs (4 per u64 word, matching `Sha512Air`'s `h_in: [[T; 4]; 8]` layout). The Ed25519 AIR consumes its private scalar as **8-bit limbs** — 32 cells per 32-byte field element (`ed25519-spec.md` §3.2). A 16-cell × 16-bit-limb private scalar **cannot be direct-equated** to a 32-cell × 8-bit-limb input.

**The fix.** Pack `priv_packed` (Ed25519's input format) directly from the bit-form `out_priv_bits` of the final SLIP-0010 row:

$$
\text{priv\_packed}[k] \;=\; \sum_{j=0}^{7} 2^j \cdot \text{out\_priv\_bits}[k \cdot 8 + j], \quad k = 0, \ldots, 31
$$

This is a degree-1 polynomial constraint. **No range-check needed** — `out_priv_bits` is already boolean-constrained, so each 8-bit packed limb is automatically in [0, 256).

**Why bit-form is the bridge.** `out_priv_bits` is the natural "lowest common denominator" representation: SHA pipeline already commits its `h_out_bits` (256 bits per priv); Ed25519 accepts 8-bit limbs that are derivable from any 8-consecutive-bit grouping. Going through bits avoids a 16-bit→8-bit limb decomposition AIR (which would otherwise need its own range checks on the resulting 8-bit limbs).

**Output**: `priv_packed: [u32; 32]` as 8-bit limbs, consumed by `Ed25519Air` as a public-value input.

---

## 9. BIP-39 → Solana composition AIR (`bip39_to_solana_air`)

A 1-row binding AIR exposing public values across instances. v1 public values:

| PV | Source | Size |
|---|---|---|
| `solana_address` | `= Ed25519Air.pub_packed` | 32 cells (32 bytes) |

Constraints: equality between this AIR's public-value cells and the corresponding cells in upstream instances (Ed25519's `pub_packed`). The base58 encoding happens off-circuit on the verifier side.

§11 below details the **production-required public-value extensions** that this AIR will need to absorb before the system is safe to deploy.

---

## 10. Public-value flow

| AIR | Public values | Limb form |
|---|---|---|
| Sha512Air | none (binding via LogUp bus) | — |
| HmacKeyschedAir | `ipad_state_packed`, `opad_state_packed` (32 + 32 = 64 cells) | 16-bit limbs |
| Pbkdf2HmacAir | `ipad_state_packed`, `opad_state_packed` (PV inputs, equality with `HmacKeyschedAir`'s PV outputs) | 16-bit limbs |
| Pbkdf2Air | `seed_packed` (32 cells) | 16-bit limbs |
| Slip10HmacAir | none externally; `priv_packed` exposed via `Slip10Air` | — |
| Slip10Air | `seed_packed` (PV input, 16-bit limbs), `priv_packed` (PV output, 32 cells, **8-bit limbs** per §8.2) | mixed |
| Ed25519Air | `priv_packed` (PV input, 32 × 8-bit), `pub_packed` (32 cells, PV output) | 8-bit limbs |
| RangeCheckU16 | none | — |
| Bip39ToSol | `solana_address` (32 cells, = `pub_packed`) | 8-bit limbs |

Verifier sees one public value in v1: the **32-byte Solana source address**. All upstream binding is internal multiset / equality constraints between adjacent instances' PVs.

---

## 11. Public-value extensions for production

**As written, the v1 proof is unsafe to deploy.** It says "I know a mnemonic whose Solana address is X" — which any observer can replay to drain to their *own* destination. Two extensions are required before any production use; both are pure public-value additions, no new constraint mechanisms:

### 11.1 Destination PQ address binding

The proof must commit to a **destination PQ address** — a fixed-size identifier of the account the funds are migrating to. Without this, an attacker who intercepts the proof (e.g., from the user's network or device) can submit it with their own destination, redirecting funds.

**Address ≠ pubkey.** The PQ pubkey is large (FN-DSA-512: ~1800 bytes; ML-DSA-44: ~1300 bytes), but the **address** is a fixed-size identifier — typically a 32-byte hash of the pubkey, regardless of the underlying algorithm. The proof binds the address; the on-chain verifier program is responsible for receiving the full pubkey via transaction data and checking `hash(pubkey) == bound_address`. So the AIR's public-value cost is **constant 32 bytes** (8 × 4 = 32 cells of 8-bit limbs, matching Solana's existing 32-byte address layout) regardless of which PQ parameter set the user picks.

**Algorithm choice (resolved during review): FN-DSA-512.** This affects off-circuit key handling and on-chain verification cost (FN-DSA verifier program byte-budget on Solana), but does **not** change anything in this spec — `pq_destination_address` is 32 bytes either way.

**Mechanism:** add `pq_destination_address: [u32; 32]` (32 × 8-bit limbs) to `Bip39ToSol` as a public value. Pure passthrough — the AIR does not compute on it, just absorbs it into the proof's challenger via Fiat-Shamir, binding the proof to this specific destination.

### 11.2 Freshness binding

Without freshness, an old captured proof remains valid forever (or until funds are moved by someone else). Two viable mechanisms:

- **Recent Solana blockhash** (recommended for Solana). 32 bytes / 8 cells. The verifier program (on-chain) already checks recent-blockhash semantics for transaction freshness, max ~150 slots / ~60 seconds. Bind the proof to a slot whose blockhash matches what the on-chain program expects at submission time.
- **Per-recovery nonce + on-chain expiration**. 32 bytes / 8 cells. Less natural for Solana but works as a fallback if the blockhash semantics don't fit.

Both are pure public-value extensions to `Bip39ToSol`.

### 11.3 Non-blocking for phase 1

These additions do not change any AIR's constraint set in this spec — only `Bip39ToSol`'s public-value vector grows. Phase 1 (SHA-512 LookupAir extension) and phases 2–5 (HMAC, PBKDF2, SLIP-0010, composition skeleton) can proceed without these; they slot in as a final step before any production deployment.

---

## 12. Soundness considerations

### 12.1 Fingerprint collision

Per §5.2, collision probability across the worst-case ~4100 SHA rows is $\leq 2^{-93.5}$. Domain-separated by tuple ordering — sender and receiver use the same canonical limb order (§5.4) so any matching pair is binding the **same** triple.

### 12.2 No third representation of `w` or `h_out`

Per §5.5: the fingerprint constraint references the existing bit columns directly, so `w` and `h_out` retain their single (bit) representations. The dual-view soundness analysis in `sha512-spec.md` §4 carries through unchanged.

### 12.3 Padding-row leakage

Padding rows in the SHA-512 AIR are gated by `is_real_compression_row` selector (§5.7). Without the gate, wrappers could demand fewer compressions than SHA proved, hiding malicious extra compressions in the padding. Selector + multiset equality forecloses this.

### 12.4 ipad/opad replication soundness (HMAC instances)

The HMAC AIRs replicate `ipad_state_packed` / `opad_state_packed` to every row (or as PV input). Soundness check: a malicious prover commits different `ipad_state` on different rows. The transition constraints (`next.ipad_state = local.ipad_state`) prevent this within an instance; PV equality with `HmacKeyschedAir` prevents it across instances.

### 12.5 Iteration count binding

PBKDF2 c=2048: the AIR's trace has exactly 2048 rows. Trace length is committed via the proof's polynomial degrees, verifier-checked.

### 12.6 SLIP-0010 hardened-only

Path `m/44'/501'/0'/0'` is hardened-only — the index constants $0x80000000 + n$ are baked into the preprocessed trace per row. A malicious prover cannot produce non-hardened derivation (would require a different message block construction not matching the preprocessed pattern).

---

## 13. Test plan

For each new AIR, three test files (matches existing convention):

- **`*_tests.rs`** — positive prove/verify on canonical inputs (test vectors below).
- **`coverage_tests.rs`** — drop-each-constraint sweep showing every constraint family rejects at least one mutation.
- **`soundness_tests.rs`** — adversarial witness mutations targeting the §12 surfaces.

Test vectors:

1. **HMAC**: NIST FIPS 198-1 test vectors.
2. **PBKDF2**: BIP-39 reference test vectors from [trezor/python-mnemonic](https://github.com/trezor/python-mnemonic/blob/master/vectors.json).
3. **SLIP-0010**: SLIP-0010 reference test vectors from [satoshilabs/slips](https://github.com/satoshilabs/slips/blob/master/slip-0010.md#test-vectors).
4. **End-to-end**: a public Solana test mnemonic with no funds.

Cross-AIR integration tests live in `bip39_to_solana_tests.rs`.

### 13.5 Endianness-mismatch regression test (referenced from §5.4)

A dedicated negative test covering the canonical-limb-order convention. It builds a valid `Sha512Air` trace, then deliberately constructs a receiver-side fingerprint with the **high-bits-first** packing convention instead of the low-bits-first one mandated by §5.4. Expected outcome: `verify_batch` rejects with an `InvalidOpeningArgument`-class error from the LogUp multiset mismatch.

Lives in `hmac_air/soundness_tests.rs::endianness_mismatch_breaks_lookup_bus`. Purpose: pin down the §5.4 convention at AIR-instantiation time so that an implementation drift (e.g., someone swapping limb order in one helper but not the other) gets caught immediately rather than silently producing un-verifiable proofs.

---

## 14. File layout

```
libs/mopro/plonky3-adapter/src/
├── sha512_air/                   # existing — extended with LookupAir (no new committed columns)
│   ├── air.rs                    # + LookupAir impl, + preprocessed_trace for is_real_compression_row selector
│   ├── columns.rs                # unchanged
│   └── ...                       # other files unchanged
├── hmac_air/                     # NEW (reusable module + 3 AIR structs)
│   ├── mod.rs                    # exports the 3 AIR structs + helpers
│   ├── constants.rs              # IPAD_BYTE, OPAD_BYTE, SHA512_IV, padding constants
│   ├── helpers.rs                # compression_tuple, inline_block_bits_for_ipad_or_opad, inline_block_bits_for_padded_msg, etc.
│   ├── keysched.rs               # HmacKeyschedAir struct (2 rows)
│   ├── pbkdf2_hmac.rs            # Pbkdf2HmacAir struct (4096 rows)
│   ├── slip10_hmac.rs            # Slip10HmacAir struct (20 rows)
│   ├── generation.rs             # trace generators per AIR struct
│   ├── coverage_tests.rs
│   ├── soundness_tests.rs
│   └── nist_tests.rs             # FIPS 198-1 vectors
├── pbkdf2_air/                   # NEW (orchestrator)
│   ├── air.rs
│   ├── columns.rs
│   ├── constants.rs
│   ├── generation.rs
│   ├── coverage_tests.rs
│   ├── soundness_tests.rs
│   └── bip39_tests.rs
├── slip10_air/                   # NEW (orchestrator)
│   ├── air.rs
│   ├── columns.rs
│   ├── constants.rs
│   ├── generation.rs
│   ├── coverage_tests.rs
│   ├── soundness_tests.rs
│   └── slip10_tests.rs
├── bip39_to_solana_air/          # NEW (composition)
│   ├── air.rs
│   ├── columns.rs
│   ├── generation.rs
│   └── bip39_to_solana_tests.rs
├── batched_air.rs                # extended: 6 new variants
├── ed25519_air/                  # existing — unchanged
├── range_check_u16_air/          # existing — unchanged
└── lib.rs                        # extended: pipeline prove/verify entry points
```

---

## 15. Implementation phasing

| Phase | Deliverable | Estimate (working time) |
|---|---|---|
| 0 | This spec | done (review pending) |
| 1 | SHA-512 AIR `LookupAir` impl + `is_real_compression_row` preprocessed selector + `hmac_air/helpers.rs` (shared `compression_tuple` + inline-bit helpers) + a stub-consumer test that proves a SHA + receiver pair via `prove_batch` | ~½ day |
| 2 | `HmacKeyschedAir` + `Pbkdf2HmacAir` + tests against NIST + BIP-39 vectors | ~1 day |
| 3 | `Pbkdf2Air` orchestrator + tests against BIP-39 reference seeds | ~½ day |
| 4 | `Slip10HmacAir` + `Slip10Air` orchestrator + tests against SLIP-0010 vectors | ~½ day |
| 5 | `Bip39ToSolanaAir` composition + end-to-end test with real mnemonic | ~½ day |
| 6 | Wire into `BenchmarksPlonky3.md` as the "L7" row | ~¼ day |

**Total: ~3–4 days of focused work**, multi-session.

§11's PQ address + freshness extensions slot in after phase 5 as a non-blocking but pre-deployment-required additional ½ day.

Each phase ships independently testable: phase 1 alone validates the bus design + shared helpers; phase 2 alone validates HMAC against NIST vectors; etc.

---

## 16. Open design questions

To resolve before phase 1 implementation begins (none currently blocking):

*— all blockers resolved during review; remaining items are opt-in optimizations.*

### Resolved during review (2026-05-07)

- ~~K′ padding length~~: fixed to $0^{64}$ in §2.2 / §1.1 (digest is 64 bytes; padding 64 more zeros to reach the 128-byte block).
- ~~Limb mismatch at SLIP-0010 → Ed25519 boundary~~: resolved in §8.2 — `priv_packed` packed inline from `out_priv_bits` as 32 × 8-bit limbs.
- ~~α challenger ordering invariant~~: documented as binding in §5.3.
- ~~RAM cost from over-committed bit columns~~: §6.2 column-commitment principle (commit primitives only; derive XOR'd / padded blocks inline).
- ~~PBKDF2 $U_{i-1}$ → $U_i$ transition representation~~: §7 mixed limb-and-bit (limbs for cross-row carrier, bits for in-row XOR), with strict bit-by-bit transition constraint preventing mid-chain swaps.
- ~~Helper naming inconsistency~~: §6.2 helper list now uses `inline_block_bits_for_ipad_or_opad` and `inline_block_bits_for_padded_msg` consistently with the per-AIR sections.
- ~~Endianness binding convention~~: §5.4 spells out the per-word and per-limb packing direction with a worked example, and §13 includes a deliberate-byte-order-mismatch test.
- ~~`is_real_compression_row` selector style~~: **preprocessed** for v1 (deterministic from row index, set at AIR-instantiation time). May change to witness-committed if instance-count flexibility becomes a problem during implementation.
- ~~SLIP-0010 `step_index` layout~~: each step occupies **4 consecutive rows** (ipad-pre, opad-pre, inner, outer), step-major.
- ~~PQ destination size~~: §11.1 binds the **32-byte destination address** (a hash of the FN-DSA-512 pubkey), not the full pubkey. Algorithm fixed to FN-DSA-512; AIR public-value cost is 32 bytes regardless.
