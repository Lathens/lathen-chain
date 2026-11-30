//! The private witness (3584 bytes), its codec, and the native pre-check that names the first
//! failing rule of FORMAT.md section 8 before any proving is attempted.
use crate::field::*;
use crate::hash::{self, DEPTH, ExchangeTerms};
use crate::statement::{JOURNAL_LEN, Reader, Reason, Statement, VERSION};

pub const WITNESS_LEN: usize = 3584;
pub const WITNESS_MAGIC: &[u8; 4] = b"LWV5";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub asset: Digest,
    pub amount: u64,
    pub owner: Digest,
    pub salt: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub note: Note,
    pub ask: Digest,
    pub nk: Digest,
    pub index: u32,
    pub path: [Digest; DEPTH],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub asset_a: Digest,
    pub amount_a: u64,
    pub asset_b: Digest,
    pub amount_b: u64,
    pub counter_outputs: [Digest; 2],
    pub nonce: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub statement: Statement,
    pub inputs: [Input; 2],
    pub outputs: [Note; 2],
    pub issuance_secret: Digest,
    pub issuance_supply: u64,
    pub issuance_salt: Digest,
    pub terms: Terms,
    pub recipient_owner: Digest,
    pub recipient_salt: Digest,
}

impl Note {
    pub fn zero() -> Self {
        Self { asset: ZERO_DIGEST, amount: 0, owner: ZERO_DIGEST, salt: ZERO_DIGEST }
    }
    pub fn binding(&self, chain: &Digest) -> Digest {
        hash::binding(chain, &self.owner, &self.salt)
    }
    /// Leaf / commitment. The amount must already be range-checked.
    pub fn leaf(&self, chain: &Digest) -> Digest {
        hash::leaf(&self.binding(chain), &self.asset, self.amount)
    }
}

impl Terms {
    pub fn zero() -> Self {
        Self {
            asset_a: ZERO_DIGEST,
            amount_a: 0,
            asset_b: ZERO_DIGEST,
            amount_b: 0,
            counter_outputs: [ZERO_DIGEST; 2],
            nonce: ZERO_DIGEST,
        }
    }
    fn is_zero(&self) -> bool {
        *self == Self::zero()
    }
}

fn put_note(o: &mut Vec<u8>, n: &Note) {
    o.extend_from_slice(&digest_to_bytes(&n.asset));
    o.extend_from_slice(&n.amount.to_le_bytes());
    o.extend_from_slice(&digest_to_bytes(&n.owner));
    o.extend_from_slice(&digest_to_bytes(&n.salt));
}

fn get_note(r: &mut Reader) -> Result<Note, Reason> {
    Ok(Note { asset: r.digest()?, amount: r.u64(), owner: r.digest()?, salt: r.digest()? })
}

impl Witness {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(WITNESS_LEN);
        o.extend_from_slice(WITNESS_MAGIC);
        o.extend_from_slice(&self.statement.encode());
        for i in &self.inputs {
            put_note(&mut o, &i.note);
            o.extend_from_slice(&digest_to_bytes(&i.ask));
            o.extend_from_slice(&digest_to_bytes(&i.nk));
            o.extend_from_slice(&i.index.to_le_bytes());
            for p in &i.path {
                o.extend_from_slice(&digest_to_bytes(p));
            }
        }
        put_note(&mut o, &self.outputs[0]);
        put_note(&mut o, &self.outputs[1]);
        o.extend_from_slice(&digest_to_bytes(&self.issuance_secret));
        o.extend_from_slice(&self.issuance_supply.to_le_bytes());
        o.extend_from_slice(&digest_to_bytes(&self.issuance_salt));
        o.extend_from_slice(&digest_to_bytes(&self.terms.asset_a));
        o.extend_from_slice(&self.terms.amount_a.to_le_bytes());
        o.extend_from_slice(&digest_to_bytes(&self.terms.asset_b));
        o.extend_from_slice(&self.terms.amount_b.to_le_bytes());
        o.extend_from_slice(&digest_to_bytes(&self.terms.counter_outputs[0]));
        o.extend_from_slice(&digest_to_bytes(&self.terms.counter_outputs[1]));
        o.extend_from_slice(&digest_to_bytes(&self.terms.nonce));
        o.extend_from_slice(&digest_to_bytes(&self.recipient_owner));
        o.extend_from_slice(&digest_to_bytes(&self.recipient_salt));
        assert_eq!(o.len(), WITNESS_LEN);
        o
    }

    /// Wire decoding: checks 0-4 of FORMAT.md section 8 (lengths, magics, kind, role, canonical
    /// field elements, statement zero rules).
    pub fn decode(b: &[u8]) -> Result<Self, Reason> {
        if b.len() < WITNESS_LEN {
            return Err("truncated wire");
        }
        if b.len() > WITNESS_LEN {
            return Err("trailing wire bytes");
        }
        if &b[0..4] != WITNESS_MAGIC {
            return Err("witness wire domain");
        }
        let statement = Statement::decode(&b[4..4 + JOURNAL_LEN])?;
        let mut r = Reader { b, o: 4 + JOURNAL_LEN };
        let input = |r: &mut Reader| -> Result<Input, Reason> {
            let note = get_note(r)?;
            let ask = r.digest()?;
            let nk = r.digest()?;
            let index = r.u32();
            let mut path = [ZERO_DIGEST; DEPTH];
            for p in path.iter_mut() {
                *p = r.digest()?;
            }
            Ok(Input { note, ask, nk, index, path })
        };
        let inputs = [input(&mut r)?, input(&mut r)?];
        let outputs = [get_note(&mut r)?, get_note(&mut r)?];
        let w = Witness {
            statement,
            inputs,
            outputs,
            issuance_secret: r.digest()?,
            issuance_supply: r.u64(),
            issuance_salt: r.digest()?,
            terms: Terms {
                asset_a: r.digest()?,
                amount_a: r.u64(),
                asset_b: r.digest()?,
                amount_b: r.u64(),
                counter_outputs: [r.digest()?, r.digest()?],
                nonce: r.digest()?,
            },
            recipient_owner: r.digest()?,
            recipient_salt: r.digest()?,
        };
        debug_assert_eq!(r.o, WITNESS_LEN);
        Ok(w)
    }

    /// The exchange-binding terms as this half sees them.
    pub fn exchange_terms(&self) -> ExchangeTerms {
        let s = &self.statement;
        let (r0, r1) = if s.role == 0 {
            (s.outputs, self.terms.counter_outputs)
        } else {
            (self.terms.counter_outputs, s.outputs)
        };
        ExchangeTerms {
            chain: s.chain,
            domain: s.domain,
            kind: s.kind as u32,
            expires: s.expires,
            asset_a: self.terms.asset_a,
            amount_a: self.terms.amount_a,
            asset_b: self.terms.asset_b,
            amount_b: self.terms.amount_b,
            nonce: self.terms.nonce,
            out_r0: r0,
            out_r1: r1,
        }
    }

    /// Checks 5-24 of FORMAT.md section 8, first failure reported. A witness that passes also
    /// satisfies `Statement::validate`.
    pub fn precheck(&self) -> Result<(), Reason> {
        let s = &self.statement;
        let z = digest_is_zero;
        let kind = s.kind;
        if kind > 6 {
            return Err("noncanonical kind");
        }
        if s.role > 1 {
            return Err("noncanonical role");
        }
        s.zero_rules()?;
        let exch = kind == 2 || kind == 3;
        let pool = kind == 4 || kind == 5;
        // 5
        if (kind != 1 && (!z(&self.issuance_secret) || self.issuance_supply != 0 || !z(&self.issuance_salt)))
            || (!exch && !self.terms.is_zero())
            || (!pool && (!z(&self.recipient_owner) || !z(&self.recipient_salt)))
        {
            return Err("noncanonical witness");
        }
        // 6
        if s.version != VERSION || z(&s.chain) || z(&s.domain) || s.expires == 0 {
            return Err("invalid domain");
        }
        // 7
        if (s.fee_amount == 0) != z(&s.fee_asset) {
            return Err("invalid fee");
        }
        // 8
        for a in [
            self.inputs[0].note.amount,
            self.inputs[1].note.amount,
            self.outputs[0].amount,
            self.outputs[1].amount,
            s.fee_amount,
            self.issuance_supply,
            self.terms.amount_a,
            self.terms.amount_b,
            s.value_amount,
            s.min_out,
            s.expires,
            s.swap_amount_a,
            s.swap_amount_b,
        ] {
            if a > MAX_AMOUNT {
                return Err("amount range");
            }
        }
        // 9
        let mut leaves = [ZERO_DIGEST; 2];
        for i in 0..2 {
            let inp = &self.inputs[i];
            if hash::owner(&inp.ask, &inp.nk) != inp.note.owner {
                return Err("ownership");
            }
            let leaf = inp.note.leaf(&s.chain);
            leaves[i] = leaf;
            if hash::nullifier(&inp.nk, &leaf, &s.chain) != s.nullifiers[i] {
                return Err("nullifier");
            }
            let real = inp.note.amount > 0;
            if real && (z(&inp.note.asset) || hash::merkle_root(&leaf, inp.index, &inp.path) != s.root) {
                return Err("membership");
            }
            if !real && (!z(&inp.note.asset) || inp.index != 0 || inp.path.iter().any(|p| !z(p))) {
                return Err("invalid dummy input");
            }
        }
        let real = [self.inputs[0].note.amount > 0, self.inputs[1].note.amount > 0];
        // 10
        if real[0] && real[1] && leaves[0] == leaves[1] {
            return Err("repeated input");
        }
        // 11
        if s.nullifiers[0] == s.nullifiers[1] {
            return Err("duplicate note");
        }
        // 12
        for j in 0..2 {
            let o = &self.outputs[j];
            if (o.amount == 0) != z(&o.asset) {
                return Err("invalid output");
            }
            if o.leaf(&s.chain) != s.outputs[j] || s.envelopes[j] == [0u8; 32] {
                return Err("output binding");
            }
        }
        // 13
        if s.outputs[0] == s.outputs[1] {
            return Err("duplicate output");
        }
        // 14, 15
        if kind != 1 && !real[0] && !real[1] {
            return Err("empty spend");
        }
        if kind == 1 && (real[0] || real[1]) {
            return Err("issuance inputs");
        }
        // 16
        if kind == 1 && s.fee_amount != 0 {
            return Err("issuance fee");
        }
        // 17, 18
        if kind == 1 {
            if self.issuance_supply == 0
                || z(&s.issuance_asset)
                || s.issuance_asset != hash::asset_id(&s.chain, &self.issuance_secret)
            {
                return Err("issuance identity");
            }
            if s.issuance_cap != hash::cap(&self.issuance_salt, &s.issuance_asset, self.issuance_supply) {
                return Err("issuance cap binding");
            }
        }
        // 19, 20, 21
        if exch {
            let t = &self.terms;
            if t.amount_a == 0
                || t.amount_b == 0
                || z(&t.asset_a)
                || z(&t.asset_b)
                || t.asset_a == t.asset_b
                || z(&t.counter_outputs[0])
                || z(&t.counter_outputs[1])
            {
                return Err("exchange terms");
            }
            if z(&s.exchange_binding) || s.exchange_binding != hash::exchange_binding(&self.exchange_terms()) {
                return Err("exchange binding");
            }
            if kind == 3
                && (s.swap_asset_a != t.asset_a
                    || s.swap_amount_a != t.amount_a
                    || s.swap_asset_b != t.asset_b
                    || s.swap_amount_b != t.amount_b)
            {
                return Err("swap disclosure binding");
            }
        }
        // 22
        if pool && (s.market_ref == [0u8; 32] || z(&s.value_asset) || s.value_amount == 0 || s.min_out == 0) {
            return Err("market terms");
        }
        if kind == 6 && (s.market_ref == [0u8; 32] || (s.value_amount == 0) != z(&s.value_asset)) {
            return Err("market terms");
        }
        // 23
        if pool
            && (s.recipient_binding != hash::binding(&s.chain, &self.recipient_owner, &self.recipient_salt)
                || s.market_envelope == [0u8; 32])
        {
            return Err("recipient binding");
        }
        // 24
        let mut legs: Vec<(Digest, i128)> = vec![
            (self.inputs[0].note.asset, self.inputs[0].note.amount as i128),
            (self.inputs[1].note.asset, self.inputs[1].note.amount as i128),
            (self.outputs[0].asset, -(self.outputs[0].amount as i128)),
            (self.outputs[1].asset, -(self.outputs[1].amount as i128)),
            (s.fee_asset, -(s.fee_amount as i128)),
        ];
        if kind == 1 {
            legs.push((s.issuance_asset, self.issuance_supply as i128));
        }
        if exch {
            let sign: i128 = if s.role == 0 { 1 } else { -1 };
            legs.push((self.terms.asset_a, -sign * self.terms.amount_a as i128));
            legs.push((self.terms.asset_b, sign * self.terms.amount_b as i128));
        }
        if pool || kind == 6 {
            legs.push((s.value_asset, -(s.value_amount as i128)));
        }
        for (asset, _) in &legs {
            if z(asset) {
                continue;
            }
            let sum: i128 = legs.iter().filter(|(a, _)| a == asset).map(|(_, v)| *v).sum();
            if sum != 0 {
                return Err("asset conservation");
            }
        }
        Ok(())
    }
}

/// Decode and pre-check witness bytes.
pub fn check_witness(bytes: &[u8]) -> Result<Witness, Reason> {
    let w = Witness::decode(bytes)?;
    w.precheck()?;
    Ok(w)
}
