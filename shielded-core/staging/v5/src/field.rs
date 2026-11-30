//! Field and encoding rules of FORMAT.md section 2. Every decoder rejects non-canonical input;
//! nothing is ever reduced modulo p.
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;

pub type F = KoalaBear;
pub type Digest = [F; 8];

/// KoalaBear modulus 2^31 - 2^24 + 1.
pub const P: u32 = 0x7f00_0001;
pub const MAX_AMOUNT: u64 = (1 << 63) - 1;
pub const LIMB_BITS: usize = 21;
pub const LIMB_MASK: u64 = (1 << LIMB_BITS) - 1;

pub const ZERO_DIGEST: Digest = [F::ZERO; 8];

/// 32 wire bytes -> Digest. `None` if any limb is >= p.
pub fn digest_from_bytes(b: &[u8; 32]) -> Option<Digest> {
    let mut d = ZERO_DIGEST;
    for i in 0..8 {
        let v = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        if v >= P {
            return None;
        }
        d[i] = F::new(v);
    }
    Some(d)
}

pub fn digest_to_bytes(d: &Digest) -> [u8; 32] {
    let mut b = [0u8; 32];
    for i in 0..8 {
        b[4 * i..4 * i + 4].copy_from_slice(&d[i].as_canonical_u32().to_le_bytes());
    }
    b
}

pub fn digest_is_zero(d: &Digest) -> bool {
    d.iter().all(|x| *x == F::ZERO)
}

/// Amount (<= 2^63 - 1) -> three 21-bit limbs, low limb first. `None` if out of range.
pub fn amount_limbs(a: u64) -> Option<[F; 3]> {
    if a > MAX_AMOUNT {
        return None;
    }
    Some(amount_limbs_unchecked(a))
}

/// Limbs of the low 63 bits. Only for callers that have already range-checked `a`
/// (and for the malicious-prover test harness).
pub fn amount_limbs_unchecked(a: u64) -> [F; 3] {
    [
        F::new((a & LIMB_MASK) as u32),
        F::new(((a >> 21) & LIMB_MASK) as u32),
        F::new(((a >> 42) & LIMB_MASK) as u32),
    ]
}

/// Opaque 32 bytes -> 11 elements of 24 bits (the last one 16 bits).
pub fn bytes32_elems(b: &[u8; 32]) -> [F; 11] {
    let mut e = [F::ZERO; 11];
    for j in 0..10 {
        e[j] = F::new(b[3 * j] as u32 | (b[3 * j + 1] as u32) << 8 | (b[3 * j + 2] as u32) << 16);
    }
    e[10] = F::new(b[30] as u32 | (b[31] as u32) << 8);
    e
}
