//! Strict JSON forms of the statement and the witness (FORMAT.md section 14). Native only.
//! Hashes are 64 lowercase hex characters (the 32 wire bytes); u64 values are decimal strings;
//! unknown or missing fields are refused.
use serde_json::{Map, Value, json};

use crate::field::*;
use crate::hash::DEPTH;
use crate::statement::Statement;
use crate::witness::*;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err("invalid hex".into());
    }
    Ok((0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect())
}

pub fn dhex(d: &Digest) -> String {
    hex(&digest_to_bytes(d))
}

fn bytes32(v: &Value, what: &str) -> Result<[u8; 32], String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: expected a hex string"))?;
    if s.len() != 64 {
        return Err(format!("{what}: expected 64 hex characters"));
    }
    let b = unhex(s).map_err(|e| format!("{what}: {e}"))?;
    Ok(b.try_into().unwrap())
}

fn digest(v: &Value, what: &str) -> Result<Digest, String> {
    digest_from_bytes(&bytes32(v, what)?).ok_or_else(|| "noncanonical field element".to_string())
}

/// A u64 as a canonical decimal string (no sign, no leading zero). JSON numbers are refused.
pub fn amount(v: &Value, what: &str) -> Result<u64, String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: expected a decimal string"))?;
    let ok = !s.is_empty() && s.len() <= 20 && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    if !ok {
        return Err(format!("{what}: not a canonical decimal string"));
    }
    s.parse::<u64>().map_err(|_| format!("{what}: out of range"))
}

fn small(v: &Value, what: &str, max: u64) -> Result<u64, String> {
    let n = v.as_u64().ok_or_else(|| format!("{what}: expected a non-negative integer"))?;
    if n > max { Err(format!("{what}: out of range")) } else { Ok(n) }
}

fn object<'a>(v: &'a Value, what: &str, fields: &[&str]) -> Result<&'a Map<String, Value>, String> {
    let o = v.as_object().ok_or_else(|| format!("{what}: expected an object"))?;
    for k in o.keys() {
        if !fields.contains(&k.as_str()) {
            return Err(format!("{what}: unknown field {k}"));
        }
    }
    for f in fields {
        if !o.contains_key(*f) {
            return Err(format!("{what}: missing field {f}"));
        }
    }
    Ok(o)
}

fn pair<T>(v: &Value, what: &str, f: impl Fn(&Value, &str) -> Result<T, String>) -> Result<[T; 2], String> {
    let a = v.as_array().filter(|a| a.len() == 2).ok_or_else(|| format!("{what}: expected two entries"))?;
    Ok([f(&a[0], what)?, f(&a[1], what)?])
}

const STATEMENT_FIELDS: [&str; 25] = [
    "version", "kind", "role", "expires", "chain", "domain", "root", "nullifiers", "outputs", "envelopes", "fee_asset",
    "fee_amount", "issuance_asset", "issuance_cap", "exchange_binding", "swap_asset_a", "swap_amount_a", "swap_asset_b",
    "swap_amount_b", "market_ref", "value_asset", "value_amount", "min_out", "recipient_binding", "market_envelope",
];

pub fn statement_to_json(s: &Statement) -> Value {
    json!({
        "version": s.version, "kind": s.kind, "role": s.role, "expires": s.expires.to_string(),
        "chain": dhex(&s.chain), "domain": dhex(&s.domain), "root": dhex(&s.root),
        "nullifiers": [dhex(&s.nullifiers[0]), dhex(&s.nullifiers[1])],
        "outputs": [dhex(&s.outputs[0]), dhex(&s.outputs[1])],
        "envelopes": [hex(&s.envelopes[0]), hex(&s.envelopes[1])],
        "fee_asset": dhex(&s.fee_asset), "fee_amount": s.fee_amount.to_string(),
        "issuance_asset": dhex(&s.issuance_asset), "issuance_cap": dhex(&s.issuance_cap),
        "exchange_binding": dhex(&s.exchange_binding),
        "swap_asset_a": dhex(&s.swap_asset_a), "swap_amount_a": s.swap_amount_a.to_string(),
        "swap_asset_b": dhex(&s.swap_asset_b), "swap_amount_b": s.swap_amount_b.to_string(),
        "market_ref": hex(&s.market_ref),
        "value_asset": dhex(&s.value_asset), "value_amount": s.value_amount.to_string(),
        "min_out": s.min_out.to_string(),
        "recipient_binding": dhex(&s.recipient_binding), "market_envelope": hex(&s.market_envelope),
    })
}

pub fn statement_from_json(v: &Value) -> Result<Statement, String> {
    let o = object(v, "public", &STATEMENT_FIELDS)?;
    Ok(Statement {
        version: small(&o["version"], "version", u32::MAX as u64)? as u32,
        kind: small(&o["kind"], "kind", 255)? as u8,
        role: small(&o["role"], "role", 255)? as u8,
        expires: amount(&o["expires"], "expires")?,
        chain: digest(&o["chain"], "chain")?,
        domain: digest(&o["domain"], "domain")?,
        root: digest(&o["root"], "root")?,
        nullifiers: pair(&o["nullifiers"], "nullifiers", digest)?,
        outputs: pair(&o["outputs"], "outputs", digest)?,
        envelopes: pair(&o["envelopes"], "envelopes", bytes32)?,
        fee_asset: digest(&o["fee_asset"], "fee_asset")?,
        fee_amount: amount(&o["fee_amount"], "fee_amount")?,
        issuance_asset: digest(&o["issuance_asset"], "issuance_asset")?,
        issuance_cap: digest(&o["issuance_cap"], "issuance_cap")?,
        exchange_binding: digest(&o["exchange_binding"], "exchange_binding")?,
        swap_asset_a: digest(&o["swap_asset_a"], "swap_asset_a")?,
        swap_amount_a: amount(&o["swap_amount_a"], "swap_amount_a")?,
        swap_asset_b: digest(&o["swap_asset_b"], "swap_asset_b")?,
        swap_amount_b: amount(&o["swap_amount_b"], "swap_amount_b")?,
        market_ref: bytes32(&o["market_ref"], "market_ref")?,
        value_asset: digest(&o["value_asset"], "value_asset")?,
        value_amount: amount(&o["value_amount"], "value_amount")?,
        min_out: amount(&o["min_out"], "min_out")?,
        recipient_binding: digest(&o["recipient_binding"], "recipient_binding")?,
        market_envelope: bytes32(&o["market_envelope"], "market_envelope")?,
    })
}

fn note_to_json(n: &Note) -> Value {
    json!({"asset": dhex(&n.asset), "amount": n.amount.to_string(), "owner": dhex(&n.owner), "salt": dhex(&n.salt)})
}

fn note_from_json(v: &Value, what: &str) -> Result<Note, String> {
    let o = object(v, what, &["asset", "amount", "owner", "salt"])?;
    Ok(Note {
        asset: digest(&o["asset"], "asset")?,
        amount: amount(&o["amount"], "amount")?,
        owner: digest(&o["owner"], "owner")?,
        salt: digest(&o["salt"], "salt")?,
    })
}

pub fn witness_to_json(w: &Witness) -> Value {
    let input = |i: &Input| {
        json!({
            "note": note_to_json(&i.note), "ask": dhex(&i.ask), "nk": dhex(&i.nk), "index": i.index,
            "path": i.path.iter().map(dhex).collect::<Vec<_>>(),
        })
    };
    json!({
        "public": statement_to_json(&w.statement),
        "inputs": [input(&w.inputs[0]), input(&w.inputs[1])],
        "outputs": [note_to_json(&w.outputs[0]), note_to_json(&w.outputs[1])],
        "issuance_secret": dhex(&w.issuance_secret),
        "issuance_supply": w.issuance_supply.to_string(),
        "issuance_salt": dhex(&w.issuance_salt),
        "terms": {
            "asset_a": dhex(&w.terms.asset_a), "amount_a": w.terms.amount_a.to_string(),
            "asset_b": dhex(&w.terms.asset_b), "amount_b": w.terms.amount_b.to_string(),
            "counter_outputs": [dhex(&w.terms.counter_outputs[0]), dhex(&w.terms.counter_outputs[1])],
            "nonce": dhex(&w.terms.nonce),
        },
        "recipient_owner": dhex(&w.recipient_owner),
        "recipient_salt": dhex(&w.recipient_salt),
    })
}

/// Structured witness, or `{"witness_wire": hex}`. Returns the 3584 wire bytes (not yet checked
/// beyond what the JSON form itself requires).
pub fn witness_bytes_from_json(v: &Value) -> Result<Vec<u8>, String> {
    if let Some(o) = v.as_object() {
        if o.contains_key("witness_wire") {
            let o = object(v, "witness", &["witness_wire"])?;
            let s = o["witness_wire"].as_str().ok_or("witness_wire: expected a hex string")?;
            return unhex(s);
        }
    }
    let o = object(
        v,
        "witness",
        &["public", "inputs", "outputs", "issuance_secret", "issuance_supply", "issuance_salt", "terms", "recipient_owner", "recipient_salt"],
    )?;
    let input = |v: &Value, what: &str| -> Result<Input, String> {
        let o = object(v, what, &["note", "ask", "nk", "index", "path"])?;
        let p = o["path"].as_array().filter(|a| a.len() == DEPTH).ok_or("path: expected 32 entries")?;
        let mut path = [ZERO_DIGEST; DEPTH];
        for (i, e) in p.iter().enumerate() {
            path[i] = digest(e, "path")?;
        }
        Ok(Input {
            note: note_from_json(&o["note"], "note")?,
            ask: digest(&o["ask"], "ask")?,
            nk: digest(&o["nk"], "nk")?,
            index: small(&o["index"], "index", u32::MAX as u64)? as u32,
            path,
        })
    };
    let t = object(&o["terms"], "terms", &["asset_a", "amount_a", "asset_b", "amount_b", "counter_outputs", "nonce"])?;
    let w = Witness {
        statement: statement_from_json(&o["public"])?,
        inputs: pair(&o["inputs"], "inputs", input)?,
        outputs: pair(&o["outputs"], "outputs", note_from_json)?,
        issuance_secret: digest(&o["issuance_secret"], "issuance_secret")?,
        issuance_supply: amount(&o["issuance_supply"], "issuance_supply")?,
        issuance_salt: digest(&o["issuance_salt"], "issuance_salt")?,
        terms: Terms {
            asset_a: digest(&t["asset_a"], "asset_a")?,
            amount_a: amount(&t["amount_a"], "amount_a")?,
            asset_b: digest(&t["asset_b"], "asset_b")?,
            amount_b: amount(&t["amount_b"], "amount_b")?,
            counter_outputs: pair(&t["counter_outputs"], "counter_outputs", digest)?,
            nonce: digest(&t["nonce"], "nonce")?,
        },
        recipient_owner: digest(&o["recipient_owner"], "recipient_owner")?,
        recipient_salt: digest(&o["recipient_salt"], "recipient_salt")?,
    };
    Ok(w.encode())
}

// ---------------------------------------------------------------- strict base64 (standard alphabet, padded)

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(B64[(n >> 18) as usize & 63] as char);
        s.push(B64[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    s
}

/// Canonical base64 only: correct length, padding, and zero trailing bits.
pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() % 4 != 0 {
        return Err("invalid base64".into());
    }
    let val = |c: u8| B64.iter().position(|x| *x == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (i, c) in b.chunks(4).enumerate() {
        let last = i == b.len() / 4 - 1;
        let pad = if last { c.iter().rev().take_while(|x| **x == b'=').count() } else { 0 };
        if pad > 2 {
            return Err("invalid base64".into());
        }
        let mut n = 0u32;
        for (j, ch) in c.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { val(*ch).ok_or("invalid base64")? };
            n = n << 6 | v;
        }
        if (pad == 1 && n & 0xff != 0) || (pad == 2 && n & 0xffff != 0) {
            return Err("invalid base64".into());
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}
