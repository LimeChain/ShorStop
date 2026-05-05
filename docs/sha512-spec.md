# SHA-512 AIR Specification for Plonky3

A precise, implementation-ready spec for the SHA-512 compression function as a Plonky3 v0.5.2 AIR over **BabyBear**, modeled structurally on [Plonky3 PR #1563 (`p3-sha256-air`)](https://github.com/Plonky3/Plonky3/pull/1563). This document is the source of truth for the constraints, the test design, the soundness checks, and the reference comparison in [`docs/sha512-reference-comparison.md`](sha512-reference-comparison.md).

Where SHA-256 differs from SHA-512, both are stated. Every numeric constant and every constraint shape below should be treated as binding.

---

## 1. Scope

**In scope.** The constraint system that proves one *compression* call:

$$
\text{Compress} : (H^{\text{in}} \in (\mathbb{Z}_{2^{64}})^8,\; M \in (\mathbb{Z}_{2^{64}})^{16}) \;\longrightarrow\; H^{\text{out}} \in (\mathbb{Z}_{2^{64}})^8
$$

i.e., one application of the 80-round SHA-512 compression to one 1024-bit message block, given an initial chaining state. Each AIR row encodes one such call.

**Out of scope.** The byte-padding step that turns an arbitrary-length message into 1024-bit blocks. Padding is done by the caller of the AIR (the higher-level PBKDF2/HMAC/SHA-512-of-message driver) and the AIR sees only fully-padded blocks. This matches Binius64's `Compress`-vs-`Sha512` split.

---

## 2. SHA-512 algorithm (FIPS 180-4)

All arithmetic in this section is on **64-bit unsigned integers**. Addition is **modulo $2^{64}$**.

### 2.1 Constants

**Initial hash values** $H^{(0)}_0 \ldots H^{(0)}_7$ — the first 64 bits of the fractional parts of $\sqrt{p}$ for the first 8 primes:

$$
\begin{aligned}
H^{(0)}_0 &= \texttt{6a09e667f3bcc908} \quad& H^{(0)}_4 &= \texttt{510e527fade682d1} \\
H^{(0)}_1 &= \texttt{bb67ae8584caa73b} \quad& H^{(0)}_5 &= \texttt{9b05688c2b3e6c1f} \\
H^{(0)}_2 &= \texttt{3c6ef372fe94f82b} \quad& H^{(0)}_6 &= \texttt{1f83d9abfb41bd6b} \\
H^{(0)}_3 &= \texttt{a54ff53a5f1d36f1} \quad& H^{(0)}_7 &= \texttt{5be0cd19137e2179} \\
\end{aligned}
$$

These appear in the AIR as **public constants**, not as committed witness columns. They are baked into the compiled circuit when the caller initializes a fresh hash; for HMAC and PBKDF2 the chaining state is the previous compression's output, not the IV.

**Round constants** $K_0 \ldots K_{79}$ — the first 64 bits of the fractional parts of $\sqrt[3]{p}$ for the first 80 primes. Full table to be embedded as a constant array in `constants.rs`. Reference: [FIPS 180-4 §4.2.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf).

### 2.2 Block structure

A SHA-512 block is **1024 bits = 16 × 64-bit words**:

$$
M = (M_0, M_1, \ldots, M_{15}), \qquad M_i \in \mathbb{Z}_{2^{64}}
$$

The AIR receives $M$ already padded; padding logic lives outside.

### 2.3 Message schedule

Extend $M$ to 80 words $W_0 \ldots W_{79}$:

$$
W_t = \begin{cases}
M_t & 0 \le t \le 15 \\[4pt]
\sigma_1(W_{t-2}) + W_{t-7} + \sigma_0(W_{t-15}) + W_{t-16} \pmod{2^{64}} & 16 \le t \le 79
\end{cases}
$$

with the **small-sigma** functions:

$$
\sigma_0(x) = \mathrm{ROTR}^{1}(x) \oplus \mathrm{ROTR}^{8}(x) \oplus \mathrm{SHR}^{7}(x)
$$
$$
\sigma_1(x) = \mathrm{ROTR}^{19}(x) \oplus \mathrm{ROTR}^{61}(x) \oplus \mathrm{SHR}^{6}(x)
$$

where $\mathrm{ROTR}^k(x)$ is right rotation by $k$ bits and $\mathrm{SHR}^k(x)$ is logical right shift by $k$ bits (top $k$ bits become zero).

### 2.4 Compression function

Working variables are eight 64-bit registers $(a, b, c, d, e, f, g, h)$, initialized from the chaining state:

$$
(a, b, c, d, e, f, g, h) \;:=\; (H^{\text{in}}_0, H^{\text{in}}_1, \ldots, H^{\text{in}}_7)
$$

For each round $t \in \{0, 1, \ldots, 79\}$:

$$
\begin{aligned}
T_1 &= h + \Sigma_1(e) + \mathrm{Ch}(e, f, g) + K_t + W_t \pmod{2^{64}} \\
T_2 &= \Sigma_0(a) + \mathrm{Maj}(a, b, c) \pmod{2^{64}} \\
(a, b, c, d, e, f, g, h) &:= (T_1 + T_2,\; a,\; b,\; c,\; d + T_1,\; e,\; f,\; g) \pmod{2^{64}}
\end{aligned}
$$

with the **big-sigma** functions:

$$
\Sigma_0(x) = \mathrm{ROTR}^{28}(x) \oplus \mathrm{ROTR}^{34}(x) \oplus \mathrm{ROTR}^{39}(x)
$$
$$
\Sigma_1(x) = \mathrm{ROTR}^{14}(x) \oplus \mathrm{ROTR}^{18}(x) \oplus \mathrm{ROTR}^{41}(x)
$$

and the **choice / majority** combinators:

$$
\mathrm{Ch}(x, y, z) = (x \wedge y) \oplus (\neg x \wedge z)
$$
$$
\mathrm{Maj}(x, y, z) = (x \wedge y) \oplus (x \wedge z) \oplus (y \wedge z)
$$

### 2.5 Final state addition

After 80 rounds:

$$
H^{\text{out}}_i = H^{\text{in}}_i + (\text{final working var } i) \pmod{2^{64}}, \qquad i \in \{0, \ldots, 7\}
$$

where (final working var) maps $(a, b, c, d, e, f, g, h) \mapsto (H^{\text{out}}_0, \ldots, H^{\text{out}}_7)$ in order.

---

## 3. Differences from SHA-256

Same algorithmic shape; everything below changes between the two:

| Aspect                                     | SHA-256                       | SHA-512                       |
| ------------------------------------------ | ----------------------------- | ----------------------------- |
| Word size                                  | 32 bits                       | **64 bits**                   |
| Block size                                 | 512 bits                      | **1024 bits**                 |
| Words per block ($M_i$)                    | 16                            | 16 (unchanged count)          |
| State words ($H_i$)                        | 8                             | 8 (unchanged count)           |
| Compression rounds                         | 64                            | **80**                        |
| Schedule extensions ($W_t$ for $t \ge 16$) | 48                            | **64**                        |
| $\Sigma_0$ rotations                       | $(2, 13, 22)$                 | $(28, 34, 39)$                |
| $\Sigma_1$ rotations                       | $(6, 11, 25)$                 | $(14, 18, 41)$                |
| $\sigma_0$ rotations + shift               | $(7, 18, \mathrm{SHR}\,3)$    | $(1, 8, \mathrm{SHR}\,7)$     |
| $\sigma_1$ rotations + shift               | $(17, 19, \mathrm{SHR}\,10)$  | $(19, 61, \mathrm{SHR}\,6)$   |
| Initial state IV                           | first 32 bits of $\sqrt{p_i}$ | first 64 bits of $\sqrt{p_i}$ |
| Round constants $K_t$                      | 64 × 32-bit (cube roots)      | 80 × 64-bit (cube roots)      |

The structural identity of $T_1$, $T_2$, the $\mathrm{Ch}/\mathrm{Maj}$ combinators, the message-schedule recurrence, and the compression loop is unchanged — only the operands' width and the constants change.

---

## 4. AIR encoding

### 4.1 Field choice — BabyBear

We work in **BabyBear**, $p = 2^{31} - 2^{27} + 1 \approx 2^{31}$. This matches the existing [`plonky3-adapter`](../libs/mopro/plonky3-adapter/Cargo.toml) FRI configuration (Hiding-FRI over Keccak hashes) and avoids fragmenting the project across multiple field choices.

Consequence: a 64-bit SHA-512 word $w$ does **not** fit in a single field element (since $2^{64} \gg p$). It must be decomposed.

### 4.2 Word representation — single-view-per-value with on-demand crossing

Each 64-bit conceptual value is committed in **exactly one** of two views — never both. When a constraint needs the *other* view, it inlines the polynomial expression that converts. This avoids ever giving the prover the freedom to commit two inconsistent encodings of the same value (see §7 for why "both views, separate columns" is a soundness hole).

**Bit view.** Sixty-four columns $w_0, w_1, \ldots, w_{63} \in \mathbb{F}_p$, each constrained to be boolean. Used wherever bitwise ops are applied — XOR, AND, NOT, ROTR, SHR. Used for: $a\_\text{chain}$, $e\_\text{chain}$, $W$ (message schedule).

**Packed view.** Four columns $w^{(0)}, w^{(1)}, w^{(2)}, w^{(3)} \in \mathbb{F}_p$, each holding a 16-bit limb, with the implicit value

$$
w = w^{(0)} + 2^{16} w^{(1)} + 2^{32} w^{(2)} + 2^{48} w^{(3)} \pmod{2^{64}}.
$$

Used wherever modular addition is applied. Used for: $H^{\text{in}}$, $H^{\text{out}}$, the round intermediates ($\Sigma_0(a)$, $\Sigma_1(e)$, $\mathrm{Ch}$, $\mathrm{Maj}$, $\mathrm{tmp}_1$, $T_1$), and the schedule intermediates ($\sigma_0$, $\sigma_1$, $\mathrm{sched\_tmp}$).

**Crossing — bit view → packed view.** When a constraint needs the packed form of a bit-committed value $w$ (e.g., to feed into `add3`), it inlines

$$
\underbrace{\sum_{i=0}^{15} 2^i \cdot w_{16k + i}}_{\text{4 expressions, one per limb }k}
$$

directly into the polynomial constraint. There is **no separate "bridge column"**, no separate "bridge constraint" floating around. The expression is degree 1 in the bit variables and is mathematically forced — the prover cannot make this disagree with the bits, because there is no other "packed view" of $w$ to disagree with.

**Crossing — packed view -> bit view.** Less common, but happens at the boundary where a packed-committed value (e.g., $\Sigma_0(a)$) is *defined* in terms of bit-committed sources ($a$'s bits). The defining constraint takes the shape

$$
\Sigma_0(a)^{(k)} \;=\; \sum_{i=0}^{15} 2^i \cdot \bigl[\text{XOR-of-rotations polynomial in $a$'s bits at position $16k + i$}\bigr]
$$

— one such constraint per limb. Again no free-floating bridge; the constraint that defines $\Sigma_0(a)$'s packed value *is* the crossing.

**Boolean constraint** on every committed bit column $b$:

$$
b \cdot (b - 1) = 0
$$

Degree 2; forces $b \in \{0, 1\}$.

**Range checking of packed limbs.** Implicit. A packed limb that is defined by a 16-bit weighted sum of booleans automatically lies in $[0, 2^{16})$. No separate 16-bit lookup table is required.

**Special case — packed-only inputs/outputs.** $H^{\text{in}}$ and $H^{\text{out}}$ are committed in packed form only. Their *range* (each limb in $[0, 2^{16})$) must be enforced explicitly. PR #1563 handles this by also bit-decomposing $H^{\text{in}}$/$H^{\text{out}}$ at the binding sites — when $H^{\text{in}}$ is bridged into $a\_\text{chain}[0..4]$/$e\_\text{chain}[0..4]$, the chain entries' bit columns *are* the range proof for $H^{\text{in}}$'s limbs. We do the same for $H^{\text{out}}$ at its definition site.

### 4.3 Trace shape — single row per compression

Each AIR row encodes one full compression. There are **no transition constraints**: every constraint references columns within a single row. This is identical to PR #1563's `p3-sha256-air` and to `p3-blake3-air`.

Consequence: a trace proving $N$ compressions is exactly $N$ rows (padded up to the next power of two for FRI). Trace generation parallelizes per-row trivially.

### 4.4 Two-chain layout

Storing all 8 working variables per round would commit $8 \times 80 = 640$ word-slots. Instead, we observe:

$$
b'_t = a_t, \quad c'_t = b_t, \quad d'_t = c_t, \quad f'_t = e_t, \quad g'_t = f_t, \quad h'_t = g_t
$$

Six of eight outputs are renames of inputs. Only $a$ and $e$ slots are freshly computed.

We commit two chains of length $4 + 80 = 84$:

$$
a\_\text{chain} = [\,H^{\text{in}}_3,\; H^{\text{in}}_2,\; H^{\text{in}}_1,\; H^{\text{in}}_0,\; a'_0,\; a'_1,\; \ldots,\; a'_{79}\,]
$$
$$
e\_\text{chain} = [\,H^{\text{in}}_7,\; H^{\text{in}}_6,\; H^{\text{in}}_5,\; H^{\text{in}}_4,\; e'_0,\; e'_1,\; \ldots,\; e'_{79}\,]
$$

(Initial states are stored **in reverse** so the round-$t$ index arithmetic below works without special-casing.)

Reading round $t$'s working variables at constraint time:

$$
\begin{aligned}
a &= a\_\text{chain}[t + 3] \quad& e &= e\_\text{chain}[t + 3] \\
b &= a\_\text{chain}[t + 2] \quad& f &= e\_\text{chain}[t + 2] \\
c &= a\_\text{chain}[t + 1] \quad& g &= e\_\text{chain}[t + 1] \\
d &= a\_\text{chain}[t + 0] \quad& h &= e\_\text{chain}[t + 0]
\end{aligned}
$$

Each chain entry is committed in **bit view** (64 bit-columns per entry). Packed forms are reconstructed on demand inside the constraints that need them.

### 4.5 Per-round columns

For each round $t \in \{0, \ldots, 79\}$, commit six **packed-view** intermediate values:

| Column                  | Definition                                                                        | Why packed view                      |
| ----------------------- | --------------------------------------------------------------------------------- | ------------------------------------ |
| $\Sigma_1(e)$           | $\mathrm{ROTR}^{14}(e) \oplus \mathrm{ROTR}^{18}(e) \oplus \mathrm{ROTR}^{41}(e)$ | feeds an addition (in $T_1$)         |
| $\mathrm{Ch}(e, f, g)$  | $(e \wedge f) \oplus (\neg e \wedge g)$                                           | feeds an addition (in $T_1$)         |
| $\mathrm{tmp}_1$        | $h + \Sigma_1(e) + \mathrm{Ch}(e, f, g) \pmod{2^{64}}$                            | partial sum, splits the 5-term $T_1$ |
| $T_1$                   | $\mathrm{tmp}_1 + K_t + W_t \pmod{2^{64}}$                                        | feeds $a'$ and $e'$ updates          |
| $\Sigma_0(a)$           | $\mathrm{ROTR}^{28}(a) \oplus \mathrm{ROTR}^{34}(a) \oplus \mathrm{ROTR}^{39}(a)$ | feeds an addition (in $a'$)          |
| $\mathrm{Maj}(a, b, c)$ | $(a \wedge b) \oplus (a \wedge c) \oplus (b \wedge c)$                            | feeds an addition (in $a'$)          |

Each is 4 columns wide (4 × 16-bit limbs). Total: $6 \times 4 = 24$ columns per round, $24 \times 80 = 1{,}920$ columns total.

The new $a'_t$ and $e'_t$ values are **not** stored as packed columns. They live in the next chain slot's bit view, and the AIR re-bridges them during the round constraint. This saves $2 \times 4 \times 80 = 640$ columns vs. storing them packed.

### 4.6 Message schedule columns

| Column                  | Shape                      | Indexing         |
| ----------------------- | -------------------------- | ---------------- |
| $W$ — full schedule     | $80 \times 64$ bit columns | $t \in [0, 80)$  |
| $\sigma_0(W_{t-15})$    | $64 \times 4$ packed limbs | $t \in [16, 80)$ |
| $\sigma_1(W_{t-2})$     | $64 \times 4$ packed limbs | $t \in [16, 80)$ |
| $\mathrm{sched\_tmp}_t$ | $64 \times 4$ packed limbs | $t \in [16, 80)$ |

$\mathrm{sched\_tmp}_t$ holds the partial sum $\sigma_1(W_{t-2}) + W_{t-7} \pmod{2^{64}}$, splitting the 4-term recurrence into two 3-term additions (each handled by a degree-3 modular-add helper).

For $t \in [0, 16)$, $W_t$ is a free witness — the prover supplies the message word's bit decomposition. For $t \in [16, 80)$, $W_t$'s bit columns are constrained by the schedule recurrence.

### 4.7 Initial and final state columns

$H^{\text{in}}_0 \ldots H^{\text{in}}_7$: committed in **packed view** (no bit columns), 8 × 4 = 32 columns. Bit view is reconstructed on demand inside the bridge to chain entries 0..3 (§5.3). The bridge constraint is what range-checks $H^{\text{in}}$'s limbs to $[0, 2^{16})$ — chain entries are bit-decomposed, so the bridge equates each $H^{\text{in}}_i^{(k)}$ to a sum of 16 booleans × powers of 2.

$H^{\text{out}}_0 \ldots H^{\text{out}}_7$: committed in **bit view** (no packed columns), 8 × 64 = 512 columns. Constrained to equal $H^{\text{in}}_i$ + (final working var $i$) mod $2^{64}$ via the expression-output variant of `add2` (§5.6) — the packed view of $H^{\text{out}}$ is reconstructed inline as $\sum_{i=0}^{15} 2^i \cdot H^{\text{out}}_i\text{-bit}_{16k+i}$ per limb $k$, which is automatically in $[0, 2^{16})$ because it's a sum of 16 booleans with weights $2^0 \ldots 2^{15}$.

**Why bit view for $H^{\text{out}}$, not packed.** PR #1563 commits $H^{\text{out}}$ in packed view only and feeds it into `add2(h_out, h_in, final_packed)`. But `add2`'s upstream proof (in `p3-air/utils.rs`) assumes all three operands are pre-range-checked to $[0, 2^{16})$ per limb — a property the caller must guarantee. PR #1563 explicitly bridges $H^{\text{in}}$ to chain bits (line 309–313 of air.rs) but does **not** add an analogous range check for $H^{\text{out}}$. This is a real soundness gap: a malicious prover picking the `(acc = -2^{32}, acc_{16} = 0)` case of `add2` can produce $H^{\text{out}}[k]$ values outside $[0, 2^{16})$ that, when interpreted by a verifier as 16-bit chunks, yield a digest different from the honest one. Committing $H^{\text{out}}$ as bit columns and using the expression-output variant of `add2` closes the gap by construction. See §7.1.

### 4.8 Total column count (estimate)

| Group                                                            | Columns                          |
| ---------------------------------------------------------------- | -------------------------------- |
| $H^{\text{in}}$ (packed)                                         | $8 \times 4 = 32$                |
| $a\_\text{chain}$ (bit, length 84)                               | $84 \times 64 = 5{,}376$         |
| $e\_\text{chain}$ (bit, length 84)                               | $84 \times 64 = 5{,}376$         |
| $W$ (bit, length 80)                                             | $80 \times 64 = 5{,}120$         |
| $\sigma_0/\sigma_1/\mathrm{sched\_tmp}$ (packed, length 64 each) | $3 \times 64 \times 4 = 768$     |
| Per-round packed intermediates                                   | $80 \times 6 \times 4 = 1{,}920$ |
| **Per-round add carries** (4 adds × 3 carries × 1 col each)      | **$80 \times 12 = 960$**         |
| **Schedule add carries** (2 adds × 3 carries × 1 col each)       | **$64 \times 6 = 384$**          |
| **$H^{\text{out}}$ (bit, length 8)**                             | **$8 \times 64 = 512$**          |
| **Final-state add carries** (1 add × 3 × 1 col)                  | **$8 \times 3 = 24$**            |
| **Total per row**                                                | **20,472**                       |

Reference: PR #1563's SHA-256 row is ≈ 7,488 columns. PR #1563 uses a different add-helper structure (cubic constraint on the composed 32-bit value, working in BabyBear because $2^{16}p > 2^{33}$); the same shape does **not** extend to 64-bit values in BabyBear because $2^{16}p \approx 2^{47} < 2^{65}$, which forces our per-limb explicit-carry design. See §6.1.

---

## 5. Constraint inventory

Constraints are grouped by *algorithm phase* below. This grouping is the structure of the implementation in `air.rs` and of the corrupt-witness soundness sweep in `soundness_tests.rs` — for each group, the sweep mutates one cell and verifies the AIR rejects.

### 5.1 Boolean constraints — every bit column

For every bit column $b$ in $a\_\text{chain}$, $e\_\text{chain}$, and $W$:

$$
b \cdot (b - 1) = 0 \qquad (\text{degree 2})
$$

Count: $5{,}376 + 5{,}376 + 5{,}120 = 15{,}872$ boolean constraints per row.

### 5.2 Bridge constraints — bit-to-packed

For every committed packed-view column $w^{(k)}$ that has a corresponding bit-view source (chain entries when used in arithmetic; sched intermediates when re-bridging from the bit-XOR result):

$$
w^{(k)} = \sum_{i=0}^{15} 2^i \cdot w_{16k+i} \qquad (\text{degree 1})
$$

These are emitted on demand inside the round/schedule constraints, not as a separate bulk pass. The exact count is determined by the number of bit→packed transitions in §5.4 and §5.5.

### 5.3 Initial state binding

For each $i \in \{0, \ldots, 7\}$: the chain entry corresponding to $H^{\text{in}}_i$ (in bit view) must agree with $H^{\text{in}}_i$ (in packed view).

Concretely: $a\_\text{chain}[3 - i]$ for $i \in \{0,1,2,3\}$ must bridge to $H^{\text{in}}_i$, and $e\_\text{chain}[3 - (i-4)]$ for $i \in \{4,5,6,7\}$ must bridge to $H^{\text{in}}_i$.

Eight bridge constraints × 4 limbs each = 32 linear equations.

### 5.4 Message schedule recurrence

For each $t \in [16, 80)$:

**Step (a)** — define $\sigma_0(W_{t-15})$ in packed view.

- For each bit position $i \in [0, 64)$, compute the bit-XOR of $\mathrm{ROTR}^{1}(W_{t-15})_i$, $\mathrm{ROTR}^{8}(W_{t-15})_i$, and $\mathrm{SHR}^{7}(W_{t-15})_i$ (the latter is zero for $i \ge 57$). The XOR of three booleans is a degree-3 polynomial in the bit columns.
- Bridge the resulting bit expression to the four-limb packed form $\sigma_0(W_{t-15})^{(k)}$.

**Step (b)** — same for $\sigma_1(W_{t-2})$.

**Step (c)** — $\mathrm{sched\_tmp}_t = \sigma_1(W_{t-2}) + W_{t-7} \pmod{2^{64}}$. Three-limb modular add with $\sigma_1$ already packed and $W_{t-7}$ reconstructed-on-demand from its bit columns. Degree ≤ 3.

**Step (d)** — $W_t = \mathrm{sched\_tmp}_t + \sigma_0(W_{t-15}) + W_{t-16} \pmod{2^{64}}$. Bridge $W_t$ from its bit columns to the packed sum. Degree ≤ 3.

Total per round: 4 sub-constraint groups × 64 schedule rounds = constraint blocks for the message schedule.

### 5.5 Per-round compression constraints

For each $t \in [0, 80)$:

**Step (a)** — define $\Sigma_1(e)$ packed. XOR of three rotations of $e$'s bit view (with $e = e\_\text{chain}[t+3]$), then bridge to $\Sigma_1(e)^{(k)}$. Degree 3.

**Step (b)** — define $\mathrm{Ch}(e, f, g)$ packed. The bit expression is

$$
\mathrm{Ch}(e,f,g)_i = e_i f_i \oplus (1 - e_i) g_i = e_i f_i + g_i - e_i g_i - 2 \cdot e_i f_i (g_i - e_i g_i)
$$

— but the cleaner encoding (PR #1563's) is to constrain the bit form directly with degree-2 expressions per bit, then bridge. Degree 3 after bridging.

**Step (c)** — $\mathrm{tmp}_1 = h + \Sigma_1(e) + \mathrm{Ch}(e, f, g) \pmod{2^{64}}$. Three-input modular-add helper, with $h$ reconstructed on-demand. Degree ≤ 3.

**Step (d)** — $T_1 = \mathrm{tmp}_1 + K_t + W_t \pmod{2^{64}}$. $K_t$ is a constant (no commitment), $W_t$ is reconstructed from bits. Degree ≤ 3.

**Step (e)** — define $\Sigma_0(a)$ and $\mathrm{Maj}(a, b, c)$ packed (analogous to (a) and (b)).

**Step (f)** — $a'_t = T_1 + \Sigma_0(a) + \mathrm{Maj}(a, b, c) \pmod{2^{64}}$. Bridge $a'_t$ from $a\_\text{chain}[t+4]$'s bits to the packed sum. Degree ≤ 3.

**Step (g)** — $e'_t = d + T_1 \pmod{2^{64}}$. Two-input modular-add. Bridge $e'_t$ from $e\_\text{chain}[t+4]$'s bits. Degree ≤ 3.

### 5.6 Final state addition

For each $i \in \{0, \ldots, 7\}$:

$$
H^{\text{out}}_i = H^{\text{in}}_i + (\text{final working var } i) \pmod{2^{64}}
$$

**Encoding details (load-bearing for soundness — see §4.7 and §7.1).**

- $H^{\text{in}}_i$ is committed in packed view; its limbs are range-checked because §5.3 bridges them to chain bits.
- The final working variable is a chain entry, committed in bit view; its packed form is reconstructed inline as `pack_word(chain_bits)`.
- $H^{\text{out}}_i$ is committed in **bit view only** (64 boolean columns); its packed form is reconstructed inline as `pack_word(h_out_bits)`.

The constraint is the **expression-output variant** of the two-input modular add, where the output's packed form is the inline expression `pack_word(h_out_bits)`:

$$
\text{add2\_expr\_out}\bigl(\;\underbrace{\text{pack\_word}(H^{\text{out}}_i\text{-bits})}_{a},\;\; \underbrace{H^{\text{in}}_i}_{b},\;\; \underbrace{\text{pack\_word}(\text{final-bits}_i)}_{c}\;\bigr)
$$

— enforcing $a = b + c \pmod{2^{64}}$ per the upstream `add2` proof. Crucially, $a$'s limbs are sums of 16 booleans × powers of 2, so they are **automatically in $[0, 2^{16})$ by construction** — no separate range check needed. This is what makes the upstream `add2` proof's pre-condition hold.

The mapping from working-var index to chain location:

| Output                     | Chain location        |
| -------------------------- | --------------------- |
| $H^{\text{out}}_0$ (= $a$) | $a\_\text{chain}[83]$ |
| $H^{\text{out}}_1$ (= $b$) | $a\_\text{chain}[82]$ |
| $H^{\text{out}}_2$ (= $c$) | $a\_\text{chain}[81]$ |
| $H^{\text{out}}_3$ (= $d$) | $a\_\text{chain}[80]$ |
| $H^{\text{out}}_4$ (= $e$) | $e\_\text{chain}[83]$ |
| $H^{\text{out}}_5$ (= $f$) | $e\_\text{chain}[82]$ |
| $H^{\text{out}}_6$ (= $g$) | $e\_\text{chain}[81]$ |
| $H^{\text{out}}_7$ (= $h$) | $e\_\text{chain}[80]$ |

Eight `add2_expr_out` constraints (each ≤ degree 3) plus 8 × 64 = 512 boolean constraints on $H^{\text{out}}$'s bit columns.

---

## 6. Arithmetic overflow strategy

### 6.1 Three-input modular-add helper

The atomic addition primitive is

$$
\text{add3}: (x, y, z) \mapsto s = (x + y + z) \bmod 2^{64}
$$

for inputs $x, y, z$ given (possibly reconstructed) in 4×16-bit packed form. Implementation:

For each limb index $k \in \{0, 1, 2, 3\}$:

$$
x^{(k)} + y^{(k)} + z^{(k)} + c^{(k-1)} = s^{(k)} + 2^{16} \cdot c^{(k)}
$$

where $c^{(-1)} = 0$ and $c^{(k)} \in \{0, 1, 2\}$ is the outgoing carry. Three 16-bit values plus a carry of at most 2 sum to at most $3 \cdot (2^{16} - 1) + 2 < 2^{18}$, so the carry takes one of three values.

**Carry encoding (single column with cubic constraint).** Each committed `add3` carry is one column $c^{(k)} \in \mathbb{F}_p$ with the cubic constraint

$$
c^{(k)} \cdot (c^{(k)} - 1) \cdot (c^{(k)} - 2) = 0 \quad (\text{degree 3})
$$

forcing $c^{(k)} \in \{0, 1, 2\}$. (Implementation note: the alternative — a 2-column boolean-pair $(c^{(k)}_{\text{lo}}, c^{(k)}_{\text{hi}})$ with $c^{(k)}_{\text{lo}} \cdot c^{(k)}_{\text{hi}} = 0$ to forbid $c=3$ — would stay at degree 2 but doubles the carry-column count. We chose the single-column form to minimize columns; degree 3 is at the Plonky3 budget but used only here.)

The output limb $s^{(k)}$ for $k \in \{0, 1, 2\}$ is supplied by the prover as a fresh column. Its range to $[0, 2^{16})$ is enforced by the *consumer* of this `add3`'s output:

- if $s$ feeds into another `add3`/`add2` whose output is bit-decomposed (anchor), the over-determined system back-pressures $s^{(k)}$ into range — see §7.2 audit;
- if $s$ is itself bit-committed (e.g., `H_out`, `a_chain`, `e_chain`, `W`), the bit columns are the range proof and the equation reads `pack_word(bits)` for the `s` argument.

The top-limb carry $c^{(3)}$ is **not committed** — discarded by the `mod 2^{64}` reduction. The top-limb constraint takes a "diff-cubic" form

$$
\text{diff}_3 \cdot (\text{diff}_3 - 2^{16}) \cdot (\text{diff}_3 - 2 \cdot 2^{16}) = 0 \quad (\text{degree 3})
$$

where $\text{diff}_3 = x^{(3)} + y^{(3)} + z^{(3)} + c^{(2)} - s^{(3)}$ — forcing the implicit top carry into $\{0, 1, 2\}$ without a column.

Total: 3 carry columns per `add3`, top carry implicit. Per-limb sum equations stay degree 1.

### 6.2 Two-input modular-add

A specialization: $\text{add2}(x, y) = (x + y) \bmod 2^{64}$, where the per-limb sum is at most $2 \cdot (2^{16} - 1) + 1 < 2^{17}$, so the carry is 1-bit (boolean).

Used in step (g) of §5.5 ($e'_t = d + T_1$).

### 6.3 Why 4×16-bit and not 2×32-bit

Two reasons:

1. **Field fit.** BabyBear's prime is $\approx 2^{31}$. A 32-bit value can exceed $p$ and silently wrap. 16-bit limbs (max value $2^{16} - 1 < 2^{31}$) fit with ample room, and even the largest intermediate (sum of three 16-bit limbs plus carry, bound $< 2^{18}$) stays well below $p$.

2. **Range-check feasibility.** Range-checking a 16-bit limb via the bit-decomposition trick costs 16 boolean constraints. A 32-bit range check via bit decomposition costs 32 boolean constraints — fine, but if the cell is *only* committed as packed (no bit view), an external lookup table is needed, and a $2^{32}$-entry table is infeasible. We avoid the question by using bit decomposition uniformly.

### 6.4 Degree budget

All constraints stay at degree ≤ 3. The tightest cases are:

- Bit-XOR of three booleans: $a + b + c - 2(ab + ac + bc) + 4abc$ → **degree 3**.
- Three-input modular add: degree 1 sum equation + degree 2 carry-pair boolean → **degree 2 max** in any single constraint.
- Bridge: linear → **degree 1**.

The overall AIR is at the ≤ 3 ceiling, matching PR #1563 and Plonky3's standard configuration. No FRI parameter changes vs. the existing `plonky3-adapter`.

---

## 7. Soundness considerations

These guide the corrupt-witness soundness sweep in `soundness_tests.rs`.

### 7.1 The dual-commitment hazard (and why §4.2 avoids it)

The most subtle soundness hole in a SHA AIR is **committing the same conceptual value in both bit and packed views without enforcing they agree**. If both are committed and no constraint ties them, the prover can set:

- bit view of $w$ = some value $X$ — satisfying booleans, satisfying any bit-level XOR/AND constraints involving $w$
- packed view of $w$ = some other value $Y \ne X$ — satisfying any addition constraints involving $w$

Then constraints that read $w$ via its bits see $X$; constraints that read $w$ via its packed limbs see $Y$. The "value" of $w$ is whatever the prover wants per consumer. The forged digest is whatever choice of $(X, Y)$ minimizes round constraints.

Our design closes this by committing each value in exactly one view (§4.2). When a constraint crosses representations, it inlines the polynomial conversion — there is no second committed view to disagree with.

### 7.2 Range-check obligations on add2/add3 outputs (gap found in PR #1563)

A subtler soundness issue affects values that are committed packed and used as the **output column** of `add2`/`add3`. The upstream helpers in `p3-air/utils.rs` enforce only the modular-sum equality, not the range of the output limbs — they explicitly state this assumption in their soundness comments: *"As all 16 bit limbs have been range checked, we know that $a, b, c$ lie in $[0, 2^{32})$..."*. The caller must guarantee the range.

PR #1563 satisfies this for $H^{\text{in}}$ (bridged to chain bits, line 309–313 of air.rs) but **not for $H^{\text{out}}$**. The line `add2(builder, &local.h_out[i], &local.h_in[i], &packed_expr)` passes $H^{\text{out}}$ as the output without any prior range check.

**Concrete attack on PR #1563's design.** Recall the two `add2` constraints:

- $\mathrm{acc} \cdot (\mathrm{acc} + 2^{32}) = 0$ ⟹ $\mathrm{acc} \in \{0, -2^{32}\}$
- $\mathrm{acc}_{16} \cdot (\mathrm{acc}_{16} + 2^{16}) = 0$ ⟹ $\mathrm{acc}_{16} \in \{0, -2^{16}\}$

Pick the case $(\mathrm{acc} = -2^{32}, \mathrm{acc}_{16} = 0)$. Solving for $H^{\text{out}}$:

$$
H^{\text{out}}[1] = H^{\text{in}}[1] + \text{final}[1] - 2^{16}
$$

If $H^{\text{in}}[1] + \text{final}[1] < 2^{16}$ (the common case when no carry propagates from limb 0), $H^{\text{out}}[1]$ becomes negative; in $\mathbb{F}_p$ this is $\approx p - 2^{16} + (H^{\text{in}}[1] + \text{final}[1])$, far outside $[0, 2^{16})$. A verifier reading $H^{\text{out}}$'s field elements as 16-bit chunks then computes a digest different from the honest one.

**Our fix (§4.7, §5.6).** Commit $H^{\text{out}}$ in bit view only and use the expression-output variant of `add2`, where the output's packed form is `pack_word(h_out_bits)` — a sum of 16 booleans × powers of 2, **automatically in $[0, 2^{16})$ by construction**. This satisfies the upstream `add2` precondition for free, with no separate range-check column.

**Audit on the same pattern at `tmp1`, `t1`, `sched_tmp`.** The same "output-of-add not range-checked" shape appears for these round and schedule intermediates. The over-determined constraint chain protects them: `a'`/`e'`/`W_t` are bit-decomposed downstream, and any out-of-range corruption to the intermediates fails to cascade through without breaking those anchored boolean constraints. Empirically validated by the `audit_*_out_of_range_is_caught_by_overdetermined_system` tests in `soundness_tests.rs`.

### 7.3 Constraint-removal sweep

| If we drop...                              | The prover could...                                                               | Test that should fail                 |
| ------------------------------------------ | --------------------------------------------------------------------------------- | ------------------------------------- |
| Boolean constraint on a bit column         | Set the bit to a non-{0,1} value, scaling a downstream XOR/AND result arbitrarily | Any test with a non-zero input        |
| Initial-state binding                      | Use an arbitrary chaining state, not the IV / chained state                       | Any test starting from IV             |
| Message-schedule recurrence (any sub-step) | Use forged $W_t$ for $t \ge 16$                                                   | Any test with message length > 1 word |
| $\Sigma_0$ or $\Sigma_1$ definition        | Forge a round intermediate                                                        | All non-trivial tests                 |
| $\mathrm{Ch}$ or $\mathrm{Maj}$ definition | Forge a round intermediate                                                        | All non-trivial tests                 |
| `add3` carry boolean / sum equation        | Drop carries, fake sums                                                           | Any test with non-zero state          |
| Final state addition                       | Output any $H^{\text{out}}$                                                       | All NIST vectors                      |

If dropping any constraint *does not* cause some test to fail, that constraint is either (a) implied by others (redundant; potential performance win to remove) or (b) the test suite is missing coverage. The reference-comparison doc closes the latter gap.

---

## 8. Test plan

Test files under [`libs/mopro/plonky3-adapter/src/sha512_air/`](../libs/mopro/plonky3-adapter/src/sha512_air/):

1. **NIST CAVS bytes vectors** in [`nist_tests.rs`](../libs/mopro/plonky3-adapter/src/sha512_air/nist_tests.rs) — `SHA512ShortMsg.rsp` + `SHA512LongMsg.rsp` from [references/sha512/nist/](../references/sha512/nist/), plus `check_constraints` on a curated subset of boundary lengths.
2. **Independent positive-coverage** in [`coverage_tests.rs`](../libs/mopro/plonky3-adapter/src/sha512_air/coverage_tests.rs) — AIR metadata, boundary witnesses (all-zero / all-one / IV-with-padded-empty-block), walking-1, deterministic random batch, cross-validation against `sha2::block_api::compress512`.
3. **Corrupt-witness soundness sweep** in [`soundness_tests.rs`](../libs/mopro/plonky3-adapter/src/sha512_air/soundness_tests.rs) — for each constraint group from §5, mutate one cell and verify the AIR rejects via `check_constraints` panicking. Includes the §7.2 audit (over-determined chain catching `tmp1`/`t1`/`sched_tmp` corruption).
4. **Reference comparison** in [`docs/sha512-reference-comparison.md`](sha512-reference-comparison.md) — line-by-line constraint and test diff against PR #1563 and Binius64.

---

## 9. Notes on the implementation

- **Constants vs. lookup for $K_t$ and $W_t$.** $K_t$ is a per-row constant ($t$ is fixed at constraint-emission time, not at runtime). $W_t$ for $t < 16$ is a witness; for $t \ge 16$ it's derived. Both are inlined as polynomial constants where the implementation places them; no separate lookup chip is needed.

- **Packed view of chain entries.** Chain entries are committed bit-only. When a constraint needs the packed form (e.g., to feed into add3), it reconstructs `Σ 2^i · bit_i` inline. This is "free" arithmetically (a linear combination is degree 1) but increases constraint expression length. PR #1563 handles this by emitting the packed sum as a method on the column struct. We follow the same pattern.

- **Hiding/ZK config.** The hiding-FRI config in [plonky3-adapter/src/lib.rs](../libs/mopro/plonky3-adapter/src/lib.rs) (HidingFriPcs + MerkleTreeHidingMmcs + ChaCha20Rng) is preserved; the SHA-512 AIR is field-compatible and slots in unchanged.

- **§7.2 audit — empirically resolved.** The `audit_*_out_of_range_is_caught_by_overdetermined_system` tests in `soundness_tests.rs` confirm that the round intermediates `tmp1`, `t1`, and the schedule intermediate `sched_tmp` do **not** need explicit range checks: corrupting them out of `[0, 2^{16})` is rejected by the over-determined constraint chain because downstream bit-decomposed anchors (`a'`, `e'`, `W_t`, `H_out`) catch the propagated error. Only `H_out` itself needed the bit-view-only treatment we apply in §4.7.

---

## 10. File layout

Implementation at [`libs/mopro/plonky3-adapter/src/sha512_air/`](../libs/mopro/plonky3-adapter/src/sha512_air/), structured in parallel to PR #1563:

| File                  | Contents                                                                              |
| --------------------- | ------------------------------------------------------------------------------------- |
| `air.rs`              | `impl Air for Sha512Air` — all constraints from §5                                    |
| `columns.rs`          | `Sha512Cols<T>` struct — every column from §4                                         |
| `constants.rs`        | $H^{(0)}_i$, $K_t$, rotation amounts                                                  |
| `generation.rs`       | Trace filling: takes (state, block) → row                                             |
| `coverage_tests.rs`   | Independent positive-coverage tests (boundary, walking-1, sha2 cross-check)           |
| `nist_tests.rs`       | NIST CAVS ShortMsg + LongMsg validation                                               |
| `soundness_tests.rs`  | Corrupt-witness rejection sweep across every constraint group                         |

Cross-references in this spec to "§N.M" name the section the implementation should consult.
