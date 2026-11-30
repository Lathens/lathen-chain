# Statement v5: frozen design (first freeze)

**Status: active.** The chain's genesis pins this circuit identifier. This file was written before the Rust implementation; section 15 will list every change made afterwards.

v5 replaces the general-purpose zkVM proof of v4 with a purpose-built transparent STARK that a wallet can generate in a browser tab. It is for a **fresh chain**: no v1–v4 note, tag, hash or key carries over. It keeps the v4 statement: two inputs and two outputs with dummy padding, a separate nullifier key, a two-layer note commitment, a depth-32 tree, kinds 0–6, the public value leg, the fee fields, paired half-proofs for exchanges, ledger-created outputs for pool trades.

What changes against v4, in one list:

- Every hash **inside** the proof is Poseidon2 over the KoalaBear field (v4: SHA-256). Hashes the ledger computes outside the proof (transaction ids, envelope hashes, block hashing, market ids) stay SHA-256-family.
- A "hash" that the proof computes or consumes is 8 field elements. It still travels as 32 bytes, but **not every 32-byte string is valid** (section 2.2).
- The journal is no longer produced by the proof. It is the **public input**: the verifier is given the 668 journal bytes, checks the rules that concern public values only (section 8, "V"), and checks the proof against them.
- Preimage orders changed (section 4). `expires` is limited to 2^63 − 1.

Conventions: sizes in bytes; integers little-endian; `‖` is concatenation; `p = 2^31 − 2^24 + 1 = 2130706433 = 0x7f000001` (KoalaBear).

## 1. Constants

| Name | Value |
| --- | --- |
| `VERSION` | 5 |
| `DEPTH` | 32 (2^32 leaves; leaf index is a `u32`) |
| `MAX_AMOUNT` | 2^63 − 1 |
| Journal length | 668, exactly (same offsets as v4) |
| Witness length | 3584, exactly (same offsets as v4) |
| Kinds | 0 `SPEND`, 1 `ISSUANCE`, 2 `EXCHANGE_PRIVATE`, 3 `EXCHANGE_PUBLIC`, 4 `POOL_BUY`, 5 `POOL_SELL`, 6 `LAUNCH` |
| Roles | 0 gives asset A and takes asset B; 1 gives B and takes A. Always 0 for kinds 0, 1, 4, 5, 6 |
| Magics | journal `"LSV5"` = `4c 53 56 35`; witness `"LWV5"` = `4c 57 56 35`; proof `"LPV5"` = `4c 50 56 35` |

## 2. Field and encoding rules

### 2.1 Field element

A field element is an integer in `0 .. p−1`. On the wire it is a `u32` LE. **A `u32 ≥ p` is not a field element and is rejected by every decoder; it is never reduced.**

### 2.2 Types

| Type | Meaning | Wire | In the field |
| --- | --- | --- | --- |
| `Digest` | 8 field elements `d[0..8]` | 32 bytes: `u32le(d[0]) ‖ … ‖ u32le(d[7])`, each `< p` | the 8 elements |
| `Amount` | integer `0 .. 2^63−1` | `u64` LE, value ≤ `MAX_AMOUNT` | 3 limbs of 21 bits, low limb first: `a = l0 + 2^21·l1 + 2^42·l2`, each `l < 2^21` |
| `Bytes32` | 32 arbitrary bytes (a SHA-256-family value the proof never hashes) | 32 raw bytes `b[0..32]` | 11 elements: `e[j] = b[3j] + 2^8·b[3j+1] + 2^16·b[3j+2]` for `j = 0..9`, `e[10] = b[30] + 2^8·b[31]` |
| `Small` | `version`, `kind`, `role` | `u32` / `u8` / `u8` as in section 6 | one element |

- `Digest` is used for: `chain`, `domain`, `root`, nullifiers, commitments (leaves), bindings, `owner`, every asset id, `issuance_cap`, `exchange_binding`, `recipient_binding`, and the secrets `ask`, `nk`, `salt`, `nonce`, `issuance_secret`, `issuance_salt`. The zero digest is 32 zero bytes.
- A `Digest` holds `8·log2(p) ≈ 247.9` bits. **Most random 32-byte strings are not canonical digests** (only about 0.4 % have all eight limbs `< p`), so a SHA-256 output or 32 random bytes must never be used as a `Digest`. A wallet draws a secret digest by drawing each limb uniformly in `0..p−1` (rejection sampling on 31-bit values); a byte string is turned into a digest with the byte hash of section 3.4.
- `Bytes32` is used for the values the proof treats as opaque: `envelopes[0]`, `envelopes[1]`, `market_envelope`, `market_ref`.
- All three maps are injective: `Digest` and `Amount` because the decoder rejects non-canonical limbs and out-of-range amounts; `Bytes32` because every byte lands in exactly one base-256 digit of an element `< 2^24 < p`.
- `expires` is an `Amount`-typed integer (limited to `2^63 − 1`, non-zero).
- The verifier maps the journal to field elements itself (section 7). A proof never contains or chooses the encoding of a public value.

## 3. Poseidon2

### 3.1 Permutation

`P` = Poseidon2 over KoalaBear, **width 24**, S-box `x^3`, 8 full rounds (4 + 4), 23 partial rounds, with the round constants and matrices of Plonky3 at git commit `0d803737b681774186cd283b1fd2d8e493655c82`: `p3_koala_bear::default_koalabear_poseidon2_24()` (constants `KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL`, `…_EXTERNAL_FINAL`, `…_INTERNAL`; the library states they come from the Grain LFSR of the Poseidon2 reference script with `field_type=1, alpha=3, n=31, t=24, R_F=8, R_P=23`). No parameter is chosen here. The vectors will contain permutation test vectors; a pure-JavaScript reference will be shipped.

### 3.2 The one sponge

State: 24 elements; **rate** = positions 0..15, **capacity** = positions 16..23.

`H_t(m)` for a tag id `t` and a message `m` of `L` elements, where **`L` is fixed per tag**:

```
pad m with zeros to a multiple of 16 elements (an empty message stays empty: one block of 16 zeros)
state = m[0..16] ‖ (256·L + t, 0, 0, 0, 0, 0, 0, 0)
state = P(state)
for each further block B_k = m[16k .. 16k+16]:
    state = B_k ‖ state[16..24]          // overwrite the rate, keep the capacity
    state = P(state)
digest = state[0..8]
```

- This is a sponge in overwrite mode with a tag-and-length-dependent initial capacity. Collisions and preimages are bounded generically by the 8-element capacity and the 8-element digest (section 13.3).
- No two uses share a tag id. `256·L + t` differs between any two (tag, length) pairs, and each tag has one length, so no two different fixed-layout messages give the same permutation inputs under one tag except by a collision in the sponge.
- Every preimage is a fixed sequence of fixed-width fields. Zeros inside a preimage are at fixed positions and are part of the definition.

### 3.3 Hashes computed inside the proof

`[8]` = a `Digest`'s 8 elements; `amt[3]` = the 3 limbs of an `Amount`; `0^k` = `k` zero elements.

| t | Name | Message `m` (elements, in order) | L | Permutations |
| ---: | --- | --- | ---: | ---: |
| 1 | owner | `ask[8] ‖ nk[8]` | 16 | 1 |
| 2 | note binding | `chain[8] ‖ owner[8] ‖ salt[8]` | 24 | 2 |
| 3 | note leaf (= commitment) | `binding[8] ‖ asset[8] ‖ amt(amount)[3]` | 19 | 2 |
| 4 | nullifier | `nk[8] ‖ leaf[8] ‖ chain[8]` | 24 | 2 |
| 5 | tree node | `left[8] ‖ right[8]` | 16 | 1 |
| 6 | plain asset id | `chain[8] ‖ issuance_secret[8]` | 16 | 1 |
| 7 | issuance cap | `issuance_salt[8] ‖ asset[8] ‖ amt(supply)[3]` | 19 | 2 |
| 8 | exchange binding | see below | 96 | 6 |

Exchange binding, six blocks of 16:

```
block 0:  chain[8]                         ‖ domain[8]
block 1:  kind, amt(expires)[3], 0^4       ‖ asset_a[8]
block 2:  amt(amount_a)[3], 0^5            ‖ asset_b[8]
block 3:  amt(amount_b)[3], 0^5            ‖ nonce[8]
block 4:  outputs_role0[0][8]              ‖ outputs_role1[0][8]
block 5:  outputs_role0[1][8]              ‖ outputs_role1[1][8]
```

`kind` is the element 2 or 3. `outputs_roleR[j]` is output commitment `j` (journal order) of the half with role `R`. `role` is not hashed: both halves compute the same value.

### 3.4 Hashes computed outside the proof with the same permutation

| t | Name | Definition | Used by |
| ---: | --- | --- | --- |
| 9 | empty leaf | `EMPTY_LEAF = H_9()` (empty message, `L = 0`) | ledger, wallet (tree) |

**Byte hash.** For values derived from byte strings (never inside a proof):

```
PB_t(bytes):  n = len(bytes)  (n < 2^24)
              m = n, e_0, e_1, …, e_{⌈n/3⌉−1}     where e_j = b[3j] + 2^8·b[3j+1] + 2^16·b[3j+2], missing bytes = 0
              the sponge of 3.2 with initial capacity (t, 0, …, 0)   (i.e. L := 0)
```

| t | Name | Definition | Used by |
| ---: | --- | --- | --- |
| 16 | statement domain | `domain = PB_16(chain(32 bytes) ‖ genesis_hash(64 bytes))` | wallet, ledger |
| 17 | chain id | recommended: `chain = PB_17(chain seed bytes)`; the proof only needs `chain` to be a non-zero `Digest` | ledger owner |
| 18 | native asset | `NATIVE_ASSET_ID = PB_18(ascii "Lathen native coin XLH")` | ledger |
| 19 | external asset | `asset = PB_19(id(32 bytes))`: maps a ledger-derived 32-byte asset id (launch token: `Lathen/market/launch-asset/v1`) to an asset `Digest` | ledger |

Byte-hash tag ids and fixed-length tag ids are disjoint; ids 20–255 are free for the ledger owner. An asset id is always a `Digest`; plain (kind 1) ids come from tag 6, the native id from tag 18, launch token ids from tag 19, so the three families cannot coincide without a sponge collision.

### 3.5 Hashes that stay SHA-256-family (ledger and wallet only)

`TH(tag, data) = SHA-256(u8(len(tag)) ‖ ascii(tag) ‖ data)` as in v4, with tags starting `Lathen/v5/`:

| Name | Definition |
| --- | --- |
| envelope hash | `TH("Lathen/v5/envelope", chain(32) ‖ u8(slot) ‖ envelope bytes)`; slots 0, 1, and 2 for the pool-output envelope |
| transaction id | `TH("Lathen/v5/transaction", journal_0(668))` or `TH(…, journal_0 ‖ journal_1)` (role 0 first). **Over journals, never over proof bytes** (proof bytes are not unique for a statement) |
| address check | `TH("Lathen/v5/address", chain(32) ‖ u32(index) ‖ owner(32) ‖ kem_public)` |

Market ids (`params_hash`, `pool_id`, the 32-byte launch asset id) keep their `Lathen/market/…` definitions; `market_ref` carries them as `Bytes32`.

## 4. Notes, keys, nullifiers, tree

- Keys per address: `ask` (spend authorisation secret), `nk` (nullifier key), both `Digest`s; `owner = H_1(ask ‖ nk)`.
- Note: `(asset, amount, owner, salt)`. `binding = H_2(chain ‖ owner ‖ salt)`; `leaf = H_3(binding ‖ asset ‖ amt(amount))`. The leaf is the commitment and the tree leaf.
- `nullifier = H_4(nk ‖ leaf ‖ chain)`.
- **Ledger-created leaf** (pool output, genesis note): `leaf = H_3(binding ‖ asset ‖ amt(amount))` from the public `(asset, amount, binding)`. This is the same function; the ledger needs `P` (a wasm/native library and a pure-JS reference are shipped with vectors).
- Dummy input: `amount = 0`, `asset = 0`, `index = 0`, all siblings zero; it still needs `owner = H_1(ask ‖ nk)` and its nullifier is published. Dummy output: `amount = 0` and `asset = 0`.
- Tree: depth 32; `node(l, r) = H_5(l ‖ r)`; `EMPTY[0] = EMPTY_LEAF`, `EMPTY[k+1] = node(EMPTY[k], EMPTY[k])`; the root of the empty tree is `EMPTY[32]`. Root from a leaf: for `level` in 0..32, if bit `level` of `index` is 0 the running value is the left child, else the right child. Leaf and node hashes differ in tag, so a leaf value cannot be reinterpreted as a node except by a sponge collision.
- The separate-nullifier-key property is as in v4: a sender who knows the full opening cannot compute the nullifier; `(owner, nk)` detects spends but cannot spend.

## 5. Journal (public statement), 668 bytes

Same offsets and sizes as v4. `D` = `Digest` (canonical limbs required), `B` = `Bytes32`, `A` = `Amount`.

| Offset | Size | Field | Type | Rule (who enforces it: section 8) |
| ---: | ---: | --- | --- | --- |
| 0 | 4 | magic | ASCII | `"LSV5"` |
| 4 | 4 | `version` | u32 | 5 |
| 8 | 1 | `kind` | u8 | 0..=6 |
| 9 | 1 | `role` | u8 | 0..=1; 0 unless kind 2 or 3 |
| 10 | 2 | reserved | | zero |
| 12 | 8 | `expires` | A | non-zero |
| 20 | 32 | `chain` | D | non-zero |
| 52 | 32 | `domain` | D | non-zero; opaque to the relation except inside the exchange binding |
| 84 | 32 | `root` | D | Merkle root every real input is proven against |
| 116 | 32 | `nullifiers[0]` | D | recomputed from input 0 |
| 148 | 32 | `nullifiers[1]` | D | recomputed from input 1; differs from `nullifiers[0]` |
| 180 | 32 | `outputs[0]` | D | leaf of output note 0 |
| 212 | 32 | `outputs[1]` | D | leaf of output note 1; differs from `outputs[0]` |
| 244 | 32 | `envelopes[0]` | B | non-zero; opaque |
| 276 | 32 | `envelopes[1]` | B | non-zero; opaque |
| 308 | 32 | `fee_asset` | D | zero exactly when `fee_amount` is zero |
| 340 | 8 | `fee_amount` | A | zero for kind 1 |
| 348 | 32 | `issuance_asset` | D | kind 1: plain asset id; otherwise zero |
| 380 | 32 | `issuance_cap` | D | kind 1: cap commitment; otherwise zero |
| 412 | 32 | `exchange_binding` | D | kinds 2, 3: the binding, non-zero; otherwise zero |
| 444 | 32 | `swap_asset_a` | D | kind 3: `terms.asset_a`; otherwise zero |
| 476 | 8 | `swap_amount_a` | A | kind 3: `terms.amount_a`; otherwise zero |
| 484 | 32 | `swap_asset_b` | D | kind 3: `terms.asset_b`; otherwise zero |
| 516 | 8 | `swap_amount_b` | A | kind 3: `terms.amount_b`; otherwise zero |
| 524 | 32 | `market_ref` | B | kinds 4, 5: `pool_id`; kind 6: launch `params_hash`; non-zero for those; otherwise zero. Opaque |
| 556 | 32 | `value_asset` | D | kinds 4, 5: the input asset, non-zero; kind 6: launch-fee asset (zero iff amount zero); otherwise zero |
| 588 | 8 | `value_amount` | A | kinds 4, 5: `amount_in`, ≥ 1; kind 6: launch fee; otherwise zero |
| 596 | 8 | `min_out` | A | kinds 4, 5: ≥ 1; otherwise zero |
| 604 | 32 | `recipient_binding` | D | kinds 4, 5: binding of the ledger-created output note, proven well-formed; otherwise zero |
| 636 | 32 | `market_envelope` | B | kinds 4, 5: non-zero, opaque; otherwise zero |
| 668 | | end | | |

The journal bytes are the canonical serialisation for transport and for transaction-id hashing. A transaction carries `journal(668) ‖ proof`.

**Journal decoder** (first failing rule is the reason): length (`truncated wire` / `trailing wire bytes`); magic (`statement wire domain`); `kind > 6` (`noncanonical kind`); `role > 1` (`noncanonical role`); a `D` field with a limb `≥ p`, or an `A` field `> MAX_AMOUNT` (`noncanonical field element` / `amount range`); the v4 zero rules — reserved non-zero, role ≠ 0 with kind ∉ {2,3}, non-zero issuance fields with kind ≠ 1, non-zero `exchange_binding` with kind ∉ {2,3}, non-zero swap field with kind ≠ 3, non-zero `market_ref`/`value_asset`/`value_amount` with kind ∉ {4,5,6}, non-zero `min_out`/`recipient_binding`/`market_envelope` with kind ∉ {4,5} (`noncanonical statement`).

## 6. Witness (private), 3584 bytes

Same offsets as v4; every 32-byte field is a `Digest`.

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | magic `"LWV5"` |
| 4 | 668 | the statement, byte-identical to section 5 |
| 672 | 32 | `inputs[0].note.asset` |
| 704 | 8 | `inputs[0].note.amount` |
| 712 | 32 | `inputs[0].note.owner` |
| 744 | 32 | `inputs[0].note.salt` |
| 776 | 32 | `inputs[0].ask` |
| 808 | 32 | `inputs[0].nk` |
| 840 | 4 | `inputs[0].index` u32 |
| 844 | 1024 | `inputs[0].path[0..32]`, 32 sibling digests, leaf level first |
| 1868 | 1196 | `inputs[1]`, same sub-layout |
| 3064 | 104 | `outputs[0]`: asset 32, amount 8, owner 32, salt 32 |
| 3168 | 104 | `outputs[1]` |
| 3272 | 32 | `issuance_secret` (zero unless kind 1) |
| 3304 | 8 | `issuance_supply` (zero unless kind 1) |
| 3312 | 32 | `issuance_salt` (zero unless kind 1) |
| 3344 | 32 | `terms.asset_a` (terms all zero unless kind 2 or 3) |
| 3376 | 8 | `terms.amount_a` |
| 3384 | 32 | `terms.asset_b` |
| 3416 | 8 | `terms.amount_b` |
| 3424 | 32 | `terms.counter_outputs[0]` |
| 3456 | 32 | `terms.counter_outputs[1]` |
| 3488 | 32 | `terms.nonce` |
| 3520 | 32 | `recipient_owner` (zero unless kind 4 or 5) |
| 3552 | 32 | `recipient_salt` (zero unless kind 4 or 5) |
| 3584 | | end |

The prover takes the witness bytes plus fresh randomness from the platform CSPRNG (for the proof's masking only; it does not affect the journal).

## 7. Public input vector of the proof

The verifier derives it from the journal; nobody else supplies it. 192 field elements, in this order:

| Index | Count | Content |
| ---: | ---: | --- |
| 0 | 1 | `version` |
| 1 | 1 | `kind` |
| 2 | 7 | `k_0 … k_6`: `k_i = 1` if `kind = i`, else 0 |
| 9 | 1 | `role` |
| 10 | 3 | `amt(expires)` |
| 13 | 8 | `chain` |
| 21 | 8 | `domain` |
| 29 | 8 | `root` |
| 37 | 8 | `nullifiers[0]` |
| 45 | 8 | `nullifiers[1]` |
| 53 | 8 | `outputs[0]` |
| 61 | 8 | `outputs[1]` |
| 69 | 11 | `envelopes[0]` |
| 80 | 11 | `envelopes[1]` |
| 91 | 8 | `fee_asset` |
| 99 | 3 | `amt(fee_amount)` |
| 102 | 8 | `issuance_asset` |
| 110 | 8 | `issuance_cap` |
| 118 | 8 | `exchange_binding` |
| 126 | 8 | `swap_asset_a` |
| 134 | 3 | `amt(swap_amount_a)` |
| 137 | 8 | `swap_asset_b` |
| 145 | 3 | `amt(swap_amount_b)` |
| 148 | 11 | `market_ref` |
| 159 | 8 | `value_asset` |
| 167 | 3 | `amt(value_amount)` |
| 170 | 3 | `amt(min_out)` |
| 173 | 8 | `recipient_binding` |
| 181 | 11 | `market_envelope` |
| 192 | | end |

Fixed length for every kind. The whole vector is absorbed into the proof's Fiat–Shamir transcript before any challenge, and the transcript is additionally seeded with the circuit identifier (section 12). Values the relation treats as opaque (`version`, envelope hashes, `market_ref`, `min_out`, `market_envelope`; `domain` and `expires` outside kinds 2, 3) are bound to the proof by the transcript only, exactly as v4 bound them by being in the journal the receipt commits to; every other value is additionally tied to the witness by a constraint.

## 8. Checks

Three places enforce rules. **V** = the verifier's statement validation: rules about public values only; every verifier runs them on the journal before checking the proof, and the prover's pre-check runs them too. **A** = constraints of the proof (AIR). **P** = the native witness pre-check only: witness hygiene with no effect on what a verified proof means. The pre-check reports the first failing check in this order, with these reason names (v4 names kept).

```
 0. length ≠ 3584                                   -> truncated wire / trailing wire bytes        P
 1. witness magic ≠ "LWV5"                          -> witness wire domain                         P
    statement magic ≠ "LSV5"                        -> statement wire domain                       V
 2. kind > 6                                        -> noncanonical kind                           V (+A: selectors one-hot, boolean)
    role > 1                                        -> noncanonical role                           V (+A: boolean)
 3. statement zero rules of section 5               -> noncanonical statement                      V
 4. any Digest with a limb ≥ p (journal or witness) -> noncanonical field element                  V (journal), P (witness; a non-canonical
                                                                                                     value cannot be placed in the trace at all)
 5. issuance_secret/supply/salt ≠ 0 and kind ≠ 1;
    any terms byte ≠ 0 and kind ∉ {2,3};
    recipient_owner/recipient_salt ≠ 0 and kind ∉ {4,5}
                                                    -> noncanonical witness                        P
 6. version ≠ 5 or chain = 0 or domain = 0 or expires = 0
                                                    -> invalid domain                              V
 7. (fee_amount = 0) ≠ (fee_asset = 0)              -> invalid fee                                 V
 8. any amount > MAX_AMOUNT (2 inputs, 2 outputs, fee, supply, amount_a, amount_b, value, min_out, expires)
                                                    -> amount range                                V (public), A (private: 63 boolean bits each)
 9. for i = 0, 1:
      H_1(ask_i ‖ nk_i) ≠ inputs[i].note.owner                     -> ownership                    A
      H_4(nk_i ‖ leaf_i ‖ chain) ≠ nullifiers[i]                   -> nullifier                    A
      real(i) and (asset_i = 0 or root_from_path(leaf_i) ≠ root)   -> membership                   A
      not real(i) and asset_i ≠ 0                                  -> invalid dummy input          A
      not real(i) and (index_i ≠ 0 or path_i ≠ 0)                  -> invalid dummy input          P
10. real(0) and real(1) and leaf_0 = leaf_1         -> repeated input                              P (implied by 11 and 9)
11. nullifiers[0] = nullifiers[1]                   -> duplicate note                              V
12. for j = 0, 1:
      (out_j.amount = 0) ≠ (out_j.asset = 0)        -> invalid output                              A
      leaf(out_j) ≠ outputs[j]                      -> output binding                              A
      envelopes[j] = 0                              -> output binding                              V
13. outputs[0] = outputs[1]                         -> duplicate output                            V
14. kind ≠ 1 and no real input                      -> empty spend                                 A
15. kind = 1 and some real input                    -> issuance inputs                             A
16. kind = 1 and fee_amount ≠ 0                     -> issuance fee                                V
17. kind = 1 and (issuance_supply = 0 or issuance_asset ≠ H_6(chain ‖ issuance_secret))
                                                    -> issuance identity                           A
18. kind = 1 and issuance_cap ≠ H_7(issuance_salt ‖ issuance_asset ‖ amt(supply))
                                                    -> issuance cap binding                        A
19. kind ∈ {2,3} and (amount_a = 0 or amount_b = 0 or asset_a = 0 or asset_b = 0
      or asset_a = asset_b or counter_outputs[0] = 0 or counter_outputs[1] = 0)
                                                    -> exchange terms                              A
20. kind ∈ {2,3} and exchange_binding = 0           -> exchange binding                            V
    kind ∈ {2,3} and exchange_binding ≠ recomputed  -> exchange binding                            A
21. kind = 3 and the four public swap fields ≠ the four terms
                                                    -> swap disclosure binding                     A
22. kind ∈ {4,5} and (market_ref = 0 or value_asset = 0 or value_amount = 0 or min_out = 0);
    kind = 6 and (market_ref = 0 or (value_amount = 0) ≠ (value_asset = 0))
                                                    -> market terms                                V
23. kind ∈ {4,5} and recipient_binding ≠ H_2(chain ‖ recipient_owner ‖ recipient_salt)
                                                    -> recipient binding                           A
    kind ∈ {4,5} and market_envelope = 0            -> recipient binding                           V
24. for some non-zero asset X:
      Σ inputs(X) + mint(X) + take(X)  ≠  Σ outputs(X) + give(X) + fee(X) + value(X)
                                                    -> asset conservation                          A
```

### 8.1 Statement validation: the authoritative refusal order

The numbering above groups the checks by topic and is **not** the order in which statement validation reports a refusal (it lists zero rules, step 3, before non-canonical limbs, step 4, while the decoder of section 5 meets limbs first). The authoritative order of `validateStatement(journal)` / `verify` (and of the V part of the pre-check) is this; the first failing rule's reason is returned as a string:

1. length < 668 `truncated wire`; length > 668 `trailing wire bytes`
2. bytes 0..4 ≠ `"LSV5"` → `statement wire domain`
3. `kind > 6` → `noncanonical kind`; then `role > 1` → `noncanonical role`
4. the fields in **offset order** (expires, chain, domain, root, nullifiers, outputs, fee_asset, fee_amount, issuance_asset, issuance_cap, exchange_binding, swap_asset_a, swap_amount_a, swap_asset_b, swap_amount_b, value_asset, value_amount, min_out, recipient_binding): the first `D` field with a limb ≥ p → `noncanonical field element`, or the first `A` field > `MAX_AMOUNT` → `amount range`, whichever comes first by offset (`B` fields cannot fail)
5. reserved bytes ≠ 0, or any zero rule of section 5 → `noncanonical statement`
6. `version ≠ 5`, `chain = 0`, `domain = 0` or `expires = 0` → `invalid domain`
7. `(fee_amount = 0) ≠ (fee_asset = 0)` → `invalid fee`
8. `nullifiers[0] = nullifiers[1]` → `duplicate note`
9. an envelope hash zero → `output binding`
10. `outputs[0] = outputs[1]` → `duplicate output`
11. kind 1 with `fee_amount ≠ 0` → `issuance fee`
12. kinds 2, 3 with `exchange_binding = 0` → `exchange binding`
13. kinds 4, 5 with `market_ref`, `value_asset`, `value_amount` or `min_out` zero; kind 6 with `market_ref = 0` or `(value_amount = 0) ≠ (value_asset = 0)` → `market terms`
14. kinds 4, 5 with `market_envelope = 0` → `recipient binding`

Steps 1–5 are the decoder of section 5; 6–14 are the V rules of the list above in list order. The implementation (`src/statement.rs`) and the independent JavaScript mirror (`vectors/verify-vectors.mjs`) follow it, and `vectors/journals.json` carries one rejected journal per reason with its exact expected string.

`real(i)` means `inputs[i].note.amount > 0`. In (24): mint = `(issuance_asset, issuance_supply)` for kind 1; for kinds 2, 3 give/take = `(asset_a, amount_a)` / `(asset_b, amount_b)` for role 0 and the reverse for role 1; fee = `(fee_asset, fee_amount)`; value = `(value_asset, value_amount)`. Sums are over the integers.

Differences from the v4 check list, all deliberate:

- The public-only rules moved from the guest to the verifier's statement validation. A verified (journal, proof) pair has passed exactly the v4 set of rules; the split only says where each runs. **A node must verify with the shipped `verify` (which runs V), never with the bare STARK check.**
- In the proof a real input or a non-zero output cannot have a zero asset, and a zero-amount note cannot have a non-zero asset (as v4). A non-real input's `index` and path are unconstrained in the proof (v4's guest required zeros); the pre-check still requires zeros.
- "Repeated input" has no constraint of its own: two real inputs with the same leaf have the same owner, hence (by 9) the same `nk` and the same nullifier, which V rejects.
- `POOL_BUY` and `POOL_SELL` remain the same relation apart from the kind; the ledger gives the side its meaning.

## 9. What each kind makes public

Exactly the v4 disclosure (v4 FORMAT.md section 7), nothing new: version, kind, role, expiry, chain, domain, anchor root, two nullifiers, two output commitments, two envelope hashes, the fee leg; per kind: issuance asset id and cap commitment (1); the exchange binding (2, 3) and pair + quantities (3); pool id, side, input asset and exact input amount, `min_out`, `recipient_binding`, pool-output envelope hash (4, 5); `params_hash` and launch fee (6). The proof itself has the same size and structure for every kind and every witness (one fixed circuit, fixed trace size, fixed query count). The linkage notes of v4 section 7 (public amounts of ledger-created notes, fresh `recipient_binding` per trade) apply unchanged.

## 10. Ledger-side rules relied on

As v4 FORMAT.md section 8, rules 1–11, with these substitutions and nothing else changed:

1. `version = 5`; `chain` = this chain's id (a `Digest`); `domain = PB_16(chain ‖ genesis_hash)`. A chain id must never be reused across genesis documents.
2. Root window and expiry window: unchanged.
3. Nullifiers unspent, recorded atomically, dummy nullifiers too: unchanged.
4. Never-repeat commitments, including ledger-created ones: unchanged.
5. Fee fields zero unless fees are enabled: unchanged.
6. `envelopes[j] = TH("Lathen/v5/envelope", chain ‖ u8(j) ‖ envelope_j)`; slot 2 for `market_envelope`.
7. Pairing of exchange halves (same kind 2 or 3, roles `[0, 1]`, equal non-zero binding, equal `expires`, identical swap fields): unchanged.
8. Kind 1: the asset id has never been issued or launched; the native asset id is refused.
9. Pool settlement: unchanged, with `output = H_3(recipient_binding ‖ asset_out ‖ amt(amount_out))` where `asset_out` is the asset `Digest`; `amount_out ≤ MAX_AMOUNT`; three leaves appended in the order `outputs[0]`, `outputs[1]`, `output`. The ledger compares `value_asset` with the pool's quote/token asset **as `Digest`s** (launch token: `PB_19` of its 32-byte id).
10. Kind 6: unchanged.
11. Wallet rule (fresh `salt`, fresh `recipient_salt`): unchanged.
12. **New:** every node verifies with the pinned circuit identifier (section 12) and rejects a journal that fails statement validation. The verifier is deterministic.
13. Genesis notes: `leaf = H_3(binding ‖ NATIVE_ASSET_ID ‖ amt(amount))`, bindings `H_2(chain ‖ owner ‖ salt)`; otherwise as `docs/economics/native-coin-implementation.md`.

## 11. Proof system

| Item | Value |
| --- | --- |
| Library | Plonky3, commit `0d803737b681774186cd283b1fd2d8e493655c82`, `p3-uni-stark` |
| Field / challenge field | KoalaBear / its degree-4 extension (≈ 124 bits) |
| Commitments, Fiat–Shamir | Keccak-256 Merkle trees with salted leaves (`MerkleTreeHidingMmcs`), Keccak-256 byte challenger |
| PCS | `HidingFriPcs`, 4 random codewords; FRI blowup 4, 44 queries, 16 bits query proof-of-work, folding arity 2 |
| Shape | one AIR, one trace, same for every kind |
| Proof bytes | `"LPV5"` ‖ serialised proof (postcard); **at most 262 144 bytes (256 KiB)**: a node refuses a longer proof before verifying (`proof too large`); measured proofs are about 140 KB |

## 12. Circuit identifier

`circuit_id` = SHA-256 over a fixed description: a label, the proof-system parameters of section 11, the trace width and height, the public-input count, the fixed program columns, the Poseidon2 constants, and a fingerprint of every constraint polynomial (its values at fixed pseudorandom points). It is the analogue of the v4 image id: genesis pins it; the verifier seeds the Fiat–Shamir transcript with it, so a proof made for another circuit or parameter set does not verify. The value is pinned in the chain's genesis.

The shipped module reports it through `info()`, which returns exactly this object (field names are part of the interface): `{ circuitId: <64 lowercase hex>, parameterSetId: <string, e.g. "lathen-v5/koalabear-ext4/keccak256/hiding-fri/blowup4-q44-pow16/1">, statementVersion: 5, maxProofBytes: 262144, library: <string>, version: <string> }`. A genesis pins `circuitId` and `parameterSetId`; a node compares both before opening its ledger.

## 13. Trace design (for reviewers; no effect on ledger or wallet code)

### 13.1 Shape

One row = one Poseidon2 permutation (the library's Poseidon2 AIR, 239 columns) plus glue columns. 128 rows. Estimated 356 columns:

| Columns | Count | Use |
| --- | ---: | --- |
| permutation | 239 | inputs `in[0..24]` (X = 0..7, Y = 8..15, C = 16..23), round registers, outputs `out[0..24]` |
| `bit` | 63 | always boolean; amount bits on leg rows, direction bit on tree rows, carry bits on the last row |
| `sel` | 3 | always boolean, sum boolean: the asset slot a leg is assigned to |
| `W` | 8 | free hints (inverses for non-zero / not-equal checks) |
| `T` | 24 | three asset slots, constant over the trace, each proven non-zero |
| `R` | 8 | one carried register (nullifier key, then leaf, then the running tree value) |
| `ACC` | 9 | per slot and limb: signed running balance |
| `RL`, `NR` | 2 | "current input is real" flag; number of real inputs |

A fixed public program (periodic columns, not committed, evaluated by the verifier) says what each row does:

| Rows | Content |
| --- | --- |
| 0–38, 39–77 | input 0, input 1: owner; binding (2); leaf (2); nullifier (2); 32 tree nodes |
| 78–81, 82–85 | output 0, output 1: binding (2); leaf (2) |
| 86–87 | recipient binding |
| 88; 89–90 | plain asset id; issuance cap |
| 91–96 | exchange binding |
| 97, 98 | fee leg, value leg |
| 99–101 | slot non-zero checks |
| 102–126 | idle |
| 127 | final balance and input-count checks |

Every kind runs every row; kinds differ only in which equalities with public values are switched on by the public selectors `k_i`.

### 13.2 Conservation without field wrap-around

- Every private amount is 63 boolean bit columns; its three limbs are the 21-bit sums. Public amounts are limbs computed by the verifier from a `u64 ≤ MAX_AMOUNT`.
- The prover names three asset slots `T_0, T_1, T_2` (non-zero; they need not be distinct). Every value leg (2 inputs, 2 outputs, mint, give, take, fee, value) either has amount zero or is assigned to exactly one slot whose asset equals the leg's asset. A valid v4 transaction never involves more than three assets (every asset must be funded by an input, the mint or the take leg), so nothing is lost.
- Per slot and limb a signed accumulator adds `+limb` for inputs, mint and take, `−limb` for outputs, give, fee and value. Nine legs of 21-bit limbs stay below `2^25` in absolute value: no wrap-around in a 31-bit field.
- On the last row each slot's three accumulators must represent the integer zero: `D_0 = 2^21·c_0`, `D_1 + c_0 = 2^21·c_1`, `D_2 + c_1 = 0` with carries `c ∈ [−8, 7]` given by four boolean bits each. All quantities are below `2^26` in absolute value, so equality in the field is equality over the integers. Two slots holding the same asset each balance separately, so their sum balances.

### 13.3 Security levels

- Poseidon2 sponge, capacity and digest 8 elements (≈ 247.9 bits): generic collision ≈ 2^124 classical, ≈ 2^83 quantum (BHT, impractical memory); generic preimage bounded by 2^124 classical (sponge bound). **This is 124, not 128, bits**; 128 would need 9-element digests (36 bytes). These are generic bounds: they assume no structural attack on Poseidon2 at these parameters, a younger and less analysed hash than SHA-256.
- STARK: about 100 bits conjectured, far fewer proven (the experiment measured 59 proven bits at these parameters); roughly half the conjectured figure against a quantum adversary in the query model.

### 13.4 Estimates (first freeze; measurements replace them)

128 × ~356 trace; proving 60–150 ms native on one thread, 100–300 ms in a browser tab (single-threaded wasm); verification 10–25 ms; proof 150–230 KiB; memory below 40 MB.

## 14. JSON forms of the proof host

As v4 FORMAT.md section 9 (structured witness or `{"witness_wire": hex}`; hashes as 64 lowercase hex characters = the 32 wire bytes; `u64` as decimal strings; unknown fields rejected). `prove` returns `{ "proof": base64, "journal": hex, "statement": {…}, "circuitId", "metrics" }`; `verify` reads `{ "proof": base64, "journal": hex }` and returns `{ "verified": true, "statement", "circuitId" }` or a refusal with a reason.

## 15. Changes since first freeze

No layout, tag, preimage, encoding, public-input or constraint change. Clarifications only (interface, not wire format):

- Section 8.1: the authoritative refusal order of statement validation (section 5 decoder order, then the V rules in list order).
- Section 11: the proof-size limit is 262 144 bytes.
- Section 12: the exact `info()` object.
