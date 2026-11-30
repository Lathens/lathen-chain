//! WebAssembly API (wasm-bindgen). Prover and verifier in one module; single-threaded; runs in a
//! plain browser tab, a Web Worker, and Node 22. The JavaScript wrapper is `js/lathen-v5.mjs`.
//!
//! Masking randomness comes from `getrandom` with the `wasm_js` backend, i.e. the platform
//! CSPRNG (`crypto.getRandomValues`). There is no seeded entry point in a production build;
//! the `test-seed` feature adds one for the wasm-versus-native differential test only.
use wasm_bindgen::prelude::*;

use crate::field::{Digest, digest_from_bytes, digest_to_bytes};
use crate::hash;

fn d(b: &[u8]) -> Result<Digest, JsError> {
    let a: &[u8; 32] = b.try_into().map_err(|_| JsError::new("a digest is 32 bytes"))?;
    digest_from_bytes(a).ok_or_else(|| JsError::new("noncanonical field element"))
}
fn out(x: Digest) -> Vec<u8> {
    digest_to_bytes(&x).to_vec()
}
fn amt(a: u64) -> Result<u64, JsError> {
    if a > crate::field::MAX_AMOUNT { Err(JsError::new("amount range")) } else { Ok(a) }
}

/// Pre-checks the witness (throws the named reason), then proves with fresh randomness from the
/// platform CSPRNG. Returns journal (668 bytes) followed by the proof bytes.
#[wasm_bindgen]
pub fn prove(witness: &[u8]) -> Result<Vec<u8>, JsError> {
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).map_err(|_| JsError::new("no platform randomness"))?;
    let p = crate::stark::prove_with_seed(witness, &seed).map_err(|e| JsError::new(&e))?;
    seed.fill(0);
    let mut o = p.journal;
    o.extend_from_slice(&p.proof);
    Ok(o)
}

/// Statement validation, then the proof. Returns "" when the proof is valid for the journal,
/// otherwise the refusal reason.
#[wasm_bindgen]
pub fn verify(journal: &[u8], proof: &[u8]) -> String {
    match crate::stark::verify_journal(journal, proof) {
        Ok(_) => String::new(),
        Err(e) => e,
    }
}

/// The public-only rules alone (no proof). Returns "" or the refusal reason.
#[wasm_bindgen]
pub fn validate_statement(journal: &[u8]) -> String {
    match crate::statement::validate_journal(journal) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    }
}

/// The native witness pre-check alone. Returns "" or the first failing rule.
#[wasm_bindgen]
pub fn check_witness(witness: &[u8]) -> String {
    match crate::witness::check_witness(witness) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    }
}

#[wasm_bindgen]
pub fn circuit_id() -> String {
    crate::stark::circuit_id_hex()
}
#[wasm_bindgen]
pub fn parameter_set() -> String {
    crate::stark::PARAMETER_SET.to_string()
}
#[wasm_bindgen]
pub fn library() -> String {
    crate::stark::LIBRARY.to_string()
}
#[wasm_bindgen]
pub fn version() -> String {
    format!("lathen-stark-v5 {} (statement version 5; STAGED CANDIDATE, NOT ACTIVATED)", env!("CARGO_PKG_VERSION"))
}
#[wasm_bindgen]
pub fn wasm_memory_bytes() -> f64 {
    (core::arch::wasm32::memory_size(0) * 65536) as f64
}

// ---- hash helpers (32-byte digests in and out; throw on a non-canonical digest) ----

#[wasm_bindgen]
pub fn owner(ask: &[u8], nk: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(out(hash::owner(&d(ask)?, &d(nk)?)))
}
#[wasm_bindgen]
pub fn binding(chain: &[u8], owner: &[u8], salt: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(out(hash::binding(&d(chain)?, &d(owner)?, &d(salt)?)))
}
#[wasm_bindgen]
pub fn leaf(binding: &[u8], asset: &[u8], amount: u64) -> Result<Vec<u8>, JsError> {
    Ok(out(hash::leaf(&d(binding)?, &d(asset)?, amt(amount)?)))
}
#[wasm_bindgen]
pub fn nullifier(nk: &[u8], leaf: &[u8], chain: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(out(hash::nullifier(&d(nk)?, &d(leaf)?, &d(chain)?)))
}
#[wasm_bindgen]
pub fn node(left: &[u8], right: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(out(hash::node(&d(left)?, &d(right)?)))
}
#[wasm_bindgen]
pub fn plain_asset_id(chain: &[u8], issuance_secret: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(out(hash::asset_id(&d(chain)?, &d(issuance_secret)?)))
}
#[wasm_bindgen]
pub fn cap(issuance_salt: &[u8], asset: &[u8], supply: u64) -> Result<Vec<u8>, JsError> {
    Ok(out(hash::cap(&d(issuance_salt)?, &d(asset)?, amt(supply)?)))
}
#[wasm_bindgen]
pub fn byte_hash(tag: u32, bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    if tag > 255 || bytes.len() >= 1 << 24 {
        return Err(JsError::new("bad byte-hash input"));
    }
    Ok(out(hash::pb(tag, bytes)))
}
/// The 33 empty-subtree values, 32 bytes each.
#[wasm_bindgen]
pub fn empty_subtrees() -> Vec<u8> {
    hash::empty_subtrees().iter().flat_map(|e| digest_to_bytes(e)).collect()
}
/// Root reached from `leaf` at `index` with `path` = 32 siblings of 32 bytes, leaf level first.
#[wasm_bindgen]
pub fn merkle_root(leaf: &[u8], index: u32, path: &[u8]) -> Result<Vec<u8>, JsError> {
    if path.len() != 32 * hash::DEPTH {
        return Err(JsError::new("a path is 32 siblings of 32 bytes"));
    }
    let mut p = [crate::field::ZERO_DIGEST; hash::DEPTH];
    for (i, c) in path.chunks(32).enumerate() {
        p[i] = d(c)?;
    }
    Ok(out(hash::merkle_root(&d(leaf)?, index, &p)))
}
/// Batched tree nodes: `pairs` = n × (left 32 ‖ right 32) → n × 32 bytes, node(left, right) each.
/// One call for many nodes (the boundary crossing dominates single calls).
#[wasm_bindgen]
pub fn nodes_batch(pairs: &[u8]) -> Result<Vec<u8>, JsError> {
    if pairs.len() % 64 != 0 {
        return Err(JsError::new("pairs are 64 bytes each"));
    }
    let mut o = Vec::with_capacity(pairs.len() / 2);
    for p in pairs.chunks(64) {
        o.extend_from_slice(&digest_to_bytes(&hash::node(&d(&p[..32])?, &d(&p[32..])?)));
    }
    Ok(o)
}
/// The path of an append/update: given `leaf` at `index` and its 32 siblings (leaf level first),
/// returns the 33 values on the path from the leaf (level 0) to the root (level 32), 32 bytes each.
#[wasm_bindgen]
pub fn merkle_path_nodes(leaf: &[u8], index: u32, path: &[u8]) -> Result<Vec<u8>, JsError> {
    if path.len() != 32 * hash::DEPTH {
        return Err(JsError::new("a path is 32 siblings of 32 bytes"));
    }
    let mut cur = d(leaf)?;
    let mut o = Vec::with_capacity(33 * 32);
    o.extend_from_slice(&digest_to_bytes(&cur));
    for (level, c) in path.chunks(32).enumerate() {
        let sib = d(c)?;
        cur = if (index >> level) & 1 == 0 { hash::node(&cur, &sib) } else { hash::node(&sib, &cur) };
        o.extend_from_slice(&digest_to_bytes(&cur));
    }
    Ok(o)
}

/// Exchange binding. `out_r0`, `out_r1`: the two output commitments (64 bytes) of the role-0
/// and role-1 half.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn exchange_binding(
    chain: &[u8],
    domain: &[u8],
    kind: u32,
    expires: u64,
    asset_a: &[u8],
    amount_a: u64,
    asset_b: &[u8],
    amount_b: u64,
    nonce: &[u8],
    out_r0: &[u8],
    out_r1: &[u8],
) -> Result<Vec<u8>, JsError> {
    if kind != 2 && kind != 3 {
        return Err(JsError::new("exchange kind is 2 or 3"));
    }
    if out_r0.len() != 64 || out_r1.len() != 64 {
        return Err(JsError::new("two output commitments are 64 bytes"));
    }
    let t = hash::ExchangeTerms {
        chain: d(chain)?,
        domain: d(domain)?,
        kind,
        expires: amt(expires)?,
        asset_a: d(asset_a)?,
        amount_a: amt(amount_a)?,
        asset_b: d(asset_b)?,
        amount_b: amt(amount_b)?,
        nonce: d(nonce)?,
        out_r0: [d(&out_r0[..32])?, d(&out_r0[32..])?],
        out_r1: [d(&out_r1[..32])?, d(&out_r1[32..])?],
    };
    Ok(out(hash::exchange_binding(&t)))
}

// ---- differential-test entries: absent from production builds ----

/// TEST ONLY. Proving with a caller-supplied masking seed destroys zero knowledge if the seed
/// is predictable.
#[cfg(feature = "test-seed")]
#[wasm_bindgen]
pub fn prove_with_seed_test_only(witness: &[u8], seed: &[u8]) -> Result<Vec<u8>, JsError> {
    let s: &[u8; 64] = seed.try_into().map_err(|_| JsError::new("seed is 64 bytes"))?;
    let p = crate::stark::prove_with_seed(witness, s).map_err(|e| JsError::new(&e))?;
    let mut o = p.journal;
    o.extend_from_slice(&p.proof);
    Ok(o)
}

/// TEST ONLY. SHA-256 of the honest trace and of the public-input vector of a witness.
#[cfg(feature = "test-seed")]
#[wasm_bindgen]
pub fn trace_digest_test_only(witness: &[u8]) -> Result<String, JsError> {
    crate::stark::trace_digest(witness).map_err(|e| JsError::new(&e))
}
