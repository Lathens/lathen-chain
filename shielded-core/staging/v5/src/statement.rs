//! The public statement ("journal", 668 bytes), its decoder, the verifier-side statement
//! validation (rules about public values only, marked V in FORMAT.md section 8) and the map to
//! the proof's public-input vector.
use p3_field::PrimeCharacteristicRing;

use crate::field::*;
use crate::layout::*;

pub const VERSION: u32 = 5;
pub const JOURNAL_LEN: usize = 668;
pub const JOURNAL_MAGIC: &[u8; 4] = b"LSV5";

pub const KIND_SPEND: u8 = 0;
pub const KIND_ISSUANCE: u8 = 1;
pub const KIND_EXCHANGE_PRIVATE: u8 = 2;
pub const KIND_EXCHANGE_PUBLIC: u8 = 3;
pub const KIND_POOL_BUY: u8 = 4;
pub const KIND_POOL_SELL: u8 = 5;
pub const KIND_LAUNCH: u8 = 6;

/// A rejection reason (the names of FORMAT.md section 8).
pub type Reason = &'static str;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub version: u32,
    pub kind: u8,
    pub role: u8,
    pub expires: u64,
    pub chain: Digest,
    pub domain: Digest,
    pub root: Digest,
    pub nullifiers: [Digest; 2],
    pub outputs: [Digest; 2],
    pub envelopes: [[u8; 32]; 2],
    pub fee_asset: Digest,
    pub fee_amount: u64,
    pub issuance_asset: Digest,
    pub issuance_cap: Digest,
    pub exchange_binding: Digest,
    pub swap_asset_a: Digest,
    pub swap_amount_a: u64,
    pub swap_asset_b: Digest,
    pub swap_amount_b: u64,
    pub market_ref: [u8; 32],
    pub value_asset: Digest,
    pub value_amount: u64,
    pub min_out: u64,
    pub recipient_binding: Digest,
    pub market_envelope: [u8; 32],
}

impl Default for Statement {
    fn default() -> Self {
        Self {
            version: VERSION,
            kind: 0,
            role: 0,
            expires: 0,
            chain: ZERO_DIGEST,
            domain: ZERO_DIGEST,
            root: ZERO_DIGEST,
            nullifiers: [ZERO_DIGEST; 2],
            outputs: [ZERO_DIGEST; 2],
            envelopes: [[0; 32]; 2],
            fee_asset: ZERO_DIGEST,
            fee_amount: 0,
            issuance_asset: ZERO_DIGEST,
            issuance_cap: ZERO_DIGEST,
            exchange_binding: ZERO_DIGEST,
            swap_asset_a: ZERO_DIGEST,
            swap_amount_a: 0,
            swap_asset_b: ZERO_DIGEST,
            swap_amount_b: 0,
            market_ref: [0; 32],
            value_asset: ZERO_DIGEST,
            value_amount: 0,
            min_out: 0,
            recipient_binding: ZERO_DIGEST,
            market_envelope: [0; 32],
        }
    }
}

pub(crate) struct Reader<'a> {
    pub b: &'a [u8],
    pub o: usize,
}
impl Reader<'_> {
    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut x = [0u8; 32];
        x.copy_from_slice(&self.b[self.o..self.o + 32]);
        self.o += 32;
        x
    }
    pub fn digest(&mut self) -> Result<Digest, Reason> {
        digest_from_bytes(&self.bytes32()).ok_or("noncanonical field element")
    }
    pub fn u64(&mut self) -> u64 {
        let mut x = [0u8; 8];
        x.copy_from_slice(&self.b[self.o..self.o + 8]);
        self.o += 8;
        u64::from_le_bytes(x)
    }
    pub fn amount(&mut self) -> Result<u64, Reason> {
        let v = self.u64();
        if v > MAX_AMOUNT { Err("amount range") } else { Ok(v) }
    }
    pub fn u32(&mut self) -> u32 {
        let mut x = [0u8; 4];
        x.copy_from_slice(&self.b[self.o..self.o + 4]);
        self.o += 4;
        u32::from_le_bytes(x)
    }
}

fn z32(b: &[u8; 32]) -> bool {
    b.iter().all(|x| *x == 0)
}

impl Statement {
    /// The canonical 668 bytes. Does not validate.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(JOURNAL_LEN);
        o.extend_from_slice(JOURNAL_MAGIC);
        o.extend_from_slice(&self.version.to_le_bytes());
        o.push(self.kind);
        o.push(self.role);
        o.extend_from_slice(&[0, 0]);
        o.extend_from_slice(&self.expires.to_le_bytes());
        for d in [&self.chain, &self.domain, &self.root, &self.nullifiers[0], &self.nullifiers[1], &self.outputs[0], &self.outputs[1]] {
            o.extend_from_slice(&digest_to_bytes(d));
        }
        o.extend_from_slice(&self.envelopes[0]);
        o.extend_from_slice(&self.envelopes[1]);
        o.extend_from_slice(&digest_to_bytes(&self.fee_asset));
        o.extend_from_slice(&self.fee_amount.to_le_bytes());
        o.extend_from_slice(&digest_to_bytes(&self.issuance_asset));
        o.extend_from_slice(&digest_to_bytes(&self.issuance_cap));
        o.extend_from_slice(&digest_to_bytes(&self.exchange_binding));
        o.extend_from_slice(&digest_to_bytes(&self.swap_asset_a));
        o.extend_from_slice(&self.swap_amount_a.to_le_bytes());
        o.extend_from_slice(&digest_to_bytes(&self.swap_asset_b));
        o.extend_from_slice(&self.swap_amount_b.to_le_bytes());
        o.extend_from_slice(&self.market_ref);
        o.extend_from_slice(&digest_to_bytes(&self.value_asset));
        o.extend_from_slice(&self.value_amount.to_le_bytes());
        o.extend_from_slice(&self.min_out.to_le_bytes());
        o.extend_from_slice(&digest_to_bytes(&self.recipient_binding));
        o.extend_from_slice(&self.market_envelope);
        assert_eq!(o.len(), JOURNAL_LEN);
        o
    }

    /// The journal decoder of FORMAT.md section 5: wire-level rules only.
    pub fn decode(b: &[u8]) -> Result<Self, Reason> {
        if b.len() < JOURNAL_LEN {
            return Err("truncated wire");
        }
        if b.len() > JOURNAL_LEN {
            return Err("trailing wire bytes");
        }
        if &b[0..4] != JOURNAL_MAGIC {
            return Err("statement wire domain");
        }
        let mut r = Reader { b, o: 4 };
        let version = r.u32();
        let kind = b[8];
        let role = b[9];
        if kind > 6 {
            return Err("noncanonical kind");
        }
        if role > 1 {
            return Err("noncanonical role");
        }
        let reserved = [b[10], b[11]];
        r.o = 12;
        let s = Statement {
            version,
            kind,
            role,
            expires: r.amount()?,
            chain: r.digest()?,
            domain: r.digest()?,
            root: r.digest()?,
            nullifiers: [r.digest()?, r.digest()?],
            outputs: [r.digest()?, r.digest()?],
            envelopes: [r.bytes32(), r.bytes32()],
            fee_asset: r.digest()?,
            fee_amount: r.amount()?,
            issuance_asset: r.digest()?,
            issuance_cap: r.digest()?,
            exchange_binding: r.digest()?,
            swap_asset_a: r.digest()?,
            swap_amount_a: r.amount()?,
            swap_asset_b: r.digest()?,
            swap_amount_b: r.amount()?,
            market_ref: r.bytes32(),
            value_asset: r.digest()?,
            value_amount: r.amount()?,
            min_out: r.amount()?,
            recipient_binding: r.digest()?,
            market_envelope: r.bytes32(),
        };
        debug_assert_eq!(r.o, JOURNAL_LEN);
        if reserved != [0, 0] {
            return Err("noncanonical statement");
        }
        s.zero_rules()?;
        Ok(s)
    }

    /// The zero rules ("noncanonical statement").
    pub fn zero_rules(&self) -> Result<(), Reason> {
        let exch = self.kind == 2 || self.kind == 3;
        let pool = self.kind == 4 || self.kind == 5;
        let market = pool || self.kind == 6;
        let z = digest_is_zero;
        let bad = (self.role != 0 && !exch)
            || (self.kind != 1 && (!z(&self.issuance_asset) || !z(&self.issuance_cap)))
            || (!exch && !z(&self.exchange_binding))
            || (self.kind != 3
                && (!z(&self.swap_asset_a) || self.swap_amount_a != 0 || !z(&self.swap_asset_b) || self.swap_amount_b != 0))
            || (!market && (!z32(&self.market_ref) || !z(&self.value_asset) || self.value_amount != 0))
            || (!pool && (self.min_out != 0 || !z(&self.recipient_binding) || !z32(&self.market_envelope)));
        if bad { Err("noncanonical statement") } else { Ok(()) }
    }

    /// The remaining rules about public values only (V in FORMAT.md section 8), in the order
    /// of that list.
    pub fn validate(&self) -> Result<(), Reason> {
        let z = digest_is_zero;
        if self.kind > 6 {
            return Err("noncanonical kind");
        }
        if self.role > 1 {
            return Err("noncanonical role");
        }
        for a in [self.expires, self.fee_amount, self.swap_amount_a, self.swap_amount_b, self.value_amount, self.min_out] {
            if a > MAX_AMOUNT {
                return Err("amount range");
            }
        }
        self.zero_rules()?;
        if self.version != VERSION || z(&self.chain) || z(&self.domain) || self.expires == 0 {
            return Err("invalid domain");
        }
        if (self.fee_amount == 0) != z(&self.fee_asset) {
            return Err("invalid fee");
        }
        if self.nullifiers[0] == self.nullifiers[1] {
            return Err("duplicate note");
        }
        if z32(&self.envelopes[0]) || z32(&self.envelopes[1]) {
            return Err("output binding");
        }
        if self.outputs[0] == self.outputs[1] {
            return Err("duplicate output");
        }
        if self.kind == 1 && self.fee_amount != 0 {
            return Err("issuance fee");
        }
        if (self.kind == 2 || self.kind == 3) && z(&self.exchange_binding) {
            return Err("exchange binding");
        }
        if (self.kind == 4 || self.kind == 5)
            && (z32(&self.market_ref) || z(&self.value_asset) || self.value_amount == 0 || self.min_out == 0)
        {
            return Err("market terms");
        }
        if self.kind == 6 && (z32(&self.market_ref) || (self.value_amount == 0) != z(&self.value_asset)) {
            return Err("market terms");
        }
        if (self.kind == 4 || self.kind == 5) && z32(&self.market_envelope) {
            return Err("recipient binding");
        }
        Ok(())
    }

    /// The proof's public-input vector (FORMAT.md section 7). Amounts are assumed range-checked
    /// (`decode` / `validate` do that); out-of-range bits above 2^63 are dropped here.
    pub fn public_values(&self) -> Vec<F> {
        let mut v = vec![F::ZERO; NUM_PV];
        let put = |v: &mut Vec<F>, at: usize, xs: &[F]| v[at..at + xs.len()].copy_from_slice(xs);
        v[PV_VERSION] = F::from_u32(self.version % P);
        v[PV_KIND] = F::from_u32(self.kind as u32);
        if (self.kind as usize) < 7 {
            v[PV_K + self.kind as usize] = F::ONE;
        }
        v[PV_ROLE] = F::from_u32(self.role as u32);
        put(&mut v, PV_EXPIRES, &amount_limbs_unchecked(self.expires));
        put(&mut v, PV_CHAIN, &self.chain);
        put(&mut v, PV_DOMAIN, &self.domain);
        put(&mut v, PV_ROOT, &self.root);
        for i in 0..2 {
            put(&mut v, PV_NF[i], &self.nullifiers[i]);
            put(&mut v, PV_OUT[i], &self.outputs[i]);
            put(&mut v, PV_ENV[i], &bytes32_elems(&self.envelopes[i]));
        }
        put(&mut v, PV_FEE_ASSET, &self.fee_asset);
        put(&mut v, PV_FEE_AMOUNT, &amount_limbs_unchecked(self.fee_amount));
        put(&mut v, PV_ISSUANCE_ASSET, &self.issuance_asset);
        put(&mut v, PV_ISSUANCE_CAP, &self.issuance_cap);
        put(&mut v, PV_EXCHANGE_BINDING, &self.exchange_binding);
        put(&mut v, PV_SWAP_ASSET_A, &self.swap_asset_a);
        put(&mut v, PV_SWAP_AMOUNT_A, &amount_limbs_unchecked(self.swap_amount_a));
        put(&mut v, PV_SWAP_ASSET_B, &self.swap_asset_b);
        put(&mut v, PV_SWAP_AMOUNT_B, &amount_limbs_unchecked(self.swap_amount_b));
        put(&mut v, PV_MARKET_REF, &bytes32_elems(&self.market_ref));
        put(&mut v, PV_VALUE_ASSET, &self.value_asset);
        put(&mut v, PV_VALUE_AMOUNT, &amount_limbs_unchecked(self.value_amount));
        put(&mut v, PV_MIN_OUT, &amount_limbs_unchecked(self.min_out));
        put(&mut v, PV_RECIPIENT_BINDING, &self.recipient_binding);
        put(&mut v, PV_MARKET_ENVELOPE, &bytes32_elems(&self.market_envelope));
        v
    }
}

/// Decoder plus validation: everything a verifier checks about the journal before the proof.
pub fn validate_journal(journal: &[u8]) -> Result<Statement, Reason> {
    let s = Statement::decode(journal)?;
    s.validate()?;
    Ok(s)
}
