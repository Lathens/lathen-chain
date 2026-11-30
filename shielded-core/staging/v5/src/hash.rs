//! Poseidon2 (KoalaBear, width 24, the library's constants) and the one tagged sponge of
//! FORMAT.md section 3. No parameter is chosen in this file.
use std::sync::OnceLock;

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{Poseidon2KoalaBear, default_koalabear_poseidon2_24};
use p3_symmetric::Permutation;

use crate::field::{Digest, F, MAX_AMOUNT, amount_limbs_unchecked, digest_to_bytes};

pub const WIDTH: usize = 24;
pub const RATE: usize = 16;

pub const TAG_OWNER: u32 = 1;
pub const TAG_BIND: u32 = 2;
pub const TAG_LEAF: u32 = 3;
pub const TAG_NULLIFIER: u32 = 4;
pub const TAG_NODE: u32 = 5;
pub const TAG_ASSET: u32 = 6;
pub const TAG_CAP: u32 = 7;
pub const TAG_EXCHANGE: u32 = 8;
pub const TAG_EMPTY_LEAF: u32 = 9;
pub const TAG_PB_DOMAIN: u32 = 16;
pub const TAG_PB_CHAIN: u32 = 17;
pub const TAG_PB_NATIVE_ASSET: u32 = 18;
pub const TAG_PB_EXTERNAL_ASSET: u32 = 19;

pub const LEN_OWNER: u32 = 16;
pub const LEN_BIND: u32 = 24;
pub const LEN_LEAF: u32 = 19;
pub const LEN_NULLIFIER: u32 = 24;
pub const LEN_NODE: u32 = 16;
pub const LEN_ASSET: u32 = 16;
pub const LEN_CAP: u32 = 19;
pub const LEN_EXCHANGE: u32 = 96;

pub const DEPTH: usize = 32;
pub const NATIVE_ASSET_LABEL: &[u8] = b"Lathen native coin XLH";

/// Initial capacity word of a fixed-length hash: 256 * L + t.
pub const fn iv(tag: u32, len: u32) -> u32 {
    256 * len + tag
}

fn perm() -> &'static Poseidon2KoalaBear<24> {
    static PERM: OnceLock<Poseidon2KoalaBear<24>> = OnceLock::new();
    PERM.get_or_init(default_koalabear_poseidon2_24)
}

pub fn permute(state: &mut [F; WIDTH]) {
    perm().permute_mut(state);
}

/// Overwrite-mode sponge with initial capacity (iv0, 0, ..., 0). `m` is zero-padded to a
/// multiple of 16 elements; an empty message is one block of zeros.
pub fn sponge(iv0: u32, m: &[F]) -> Digest {
    let mut state = [F::ZERO; WIDTH];
    state[RATE] = F::new(iv0);
    let blocks = m.len().div_ceil(RATE).max(1);
    for k in 0..blocks {
        for i in 0..RATE {
            state[i] = m.get(RATE * k + i).copied().unwrap_or(F::ZERO);
        }
        permute(&mut state);
    }
    core::array::from_fn(|i| state[i])
}

/// H_t(m) for a fixed-length tag.
pub fn h_fixed(tag: u32, len: u32, m: &[F]) -> Digest {
    assert_eq!(m.len(), len as usize);
    sponge(iv(tag, len), m)
}

/// PB_t(bytes): byte hash, never used inside a proof.
pub fn pb(tag: u32, bytes: &[u8]) -> Digest {
    assert!(bytes.len() < (1 << 24));
    let mut m = Vec::with_capacity(1 + bytes.len().div_ceil(3));
    m.push(F::new(bytes.len() as u32));
    for c in bytes.chunks(3) {
        let mut v = 0u32;
        for (i, b) in c.iter().enumerate() {
            v |= (*b as u32) << (8 * i);
        }
        m.push(F::new(v));
    }
    sponge(tag, &m)
}

fn cat(parts: &[&[F]]) -> Vec<F> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

pub fn owner(ask: &Digest, nk: &Digest) -> Digest {
    h_fixed(TAG_OWNER, LEN_OWNER, &cat(&[ask, nk]))
}
pub fn binding(chain: &Digest, owner: &Digest, salt: &Digest) -> Digest {
    h_fixed(TAG_BIND, LEN_BIND, &cat(&[chain, owner, salt]))
}
/// Note leaf from limbs (the caller guarantees the limbs; see `leaf`).
pub fn leaf_limbs(binding: &Digest, asset: &Digest, amount: &[F; 3]) -> Digest {
    h_fixed(TAG_LEAF, LEN_LEAF, &cat(&[binding, asset, amount]))
}
/// Note leaf / commitment. Panics if `amount > MAX_AMOUNT` (callers range-check first).
pub fn leaf(binding: &Digest, asset: &Digest, amount: u64) -> Digest {
    assert!(amount <= MAX_AMOUNT);
    leaf_limbs(binding, asset, &amount_limbs_unchecked(amount))
}
pub fn nullifier(nk: &Digest, leaf: &Digest, chain: &Digest) -> Digest {
    h_fixed(TAG_NULLIFIER, LEN_NULLIFIER, &cat(&[nk, leaf, chain]))
}
pub fn node(l: &Digest, r: &Digest) -> Digest {
    h_fixed(TAG_NODE, LEN_NODE, &cat(&[l, r]))
}
pub fn asset_id(chain: &Digest, secret: &Digest) -> Digest {
    h_fixed(TAG_ASSET, LEN_ASSET, &cat(&[chain, secret]))
}
pub fn cap(salt: &Digest, asset: &Digest, supply: u64) -> Digest {
    assert!(supply <= MAX_AMOUNT);
    h_fixed(TAG_CAP, LEN_CAP, &cat(&[salt, asset, &amount_limbs_unchecked(supply)]))
}

/// Public terms of an exchange binding (FORMAT.md 3.3).
#[derive(Clone, Debug)]
pub struct ExchangeTerms {
    pub chain: Digest,
    pub domain: Digest,
    pub kind: u32,
    pub expires: u64,
    pub asset_a: Digest,
    pub amount_a: u64,
    pub asset_b: Digest,
    pub amount_b: u64,
    pub nonce: Digest,
    pub out_r0: [Digest; 2],
    pub out_r1: [Digest; 2],
}

/// The 96-element exchange-binding preimage. Amounts are taken modulo 2^63 (callers range-check).
pub fn exchange_preimage(t: &ExchangeTerms) -> Vec<F> {
    let z = [F::ZERO; 5];
    let m = cat(&[
        &t.chain,
        &t.domain,
        &[F::new(t.kind)],
        &amount_limbs_unchecked(t.expires),
        &z[..4],
        &t.asset_a,
        &amount_limbs_unchecked(t.amount_a),
        &z,
        &t.asset_b,
        &amount_limbs_unchecked(t.amount_b),
        &z,
        &t.nonce,
        &t.out_r0[0],
        &t.out_r1[0],
        &t.out_r0[1],
        &t.out_r1[1],
    ]);
    assert_eq!(m.len(), LEN_EXCHANGE as usize);
    m
}

pub fn exchange_binding(t: &ExchangeTerms) -> Digest {
    h_fixed(TAG_EXCHANGE, LEN_EXCHANGE, &exchange_preimage(t))
}

pub fn empty_leaf() -> Digest {
    h_fixed(TAG_EMPTY_LEAF, 0, &[])
}

/// EMPTY[0..=32].
pub fn empty_subtrees() -> &'static [Digest; DEPTH + 1] {
    static E: OnceLock<[Digest; DEPTH + 1]> = OnceLock::new();
    E.get_or_init(|| {
        let mut e = [empty_leaf(); DEPTH + 1];
        for k in 0..DEPTH {
            e[k + 1] = node(&e[k], &e[k]);
        }
        e
    })
}

/// Root reached from `leaf` at `index` with `path` (leaf level first).
pub fn merkle_root(leaf: &Digest, index: u32, path: &[Digest; DEPTH]) -> Digest {
    let mut cur = *leaf;
    for (level, sib) in path.iter().enumerate() {
        cur = if (index >> level) & 1 == 0 { node(&cur, sib) } else { node(sib, &cur) };
    }
    cur
}

pub fn statement_domain(chain: &Digest, genesis_hash: &[u8; 64]) -> Digest {
    let mut b = Vec::with_capacity(96);
    b.extend_from_slice(&digest_to_bytes(chain));
    b.extend_from_slice(genesis_hash);
    pb(TAG_PB_DOMAIN, &b)
}
pub fn chain_id(seed: &[u8]) -> Digest {
    pb(TAG_PB_CHAIN, seed)
}
pub fn native_asset_id() -> Digest {
    pb(TAG_PB_NATIVE_ASSET, NATIVE_ASSET_LABEL)
}
pub fn external_asset(id: &[u8; 32]) -> Digest {
    pb(TAG_PB_EXTERNAL_ASSET, id)
}
