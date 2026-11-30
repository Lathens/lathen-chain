//! Trace generation: an interpreter of the fixed row program over a field-level assignment.
//!
//! `Raw::from_witness` builds the honest assignment. Tests build dishonest ones by editing a
//! `Raw` or by giving cell overrides: an *early* override replaces a cell of a row before that
//! row's permutation is computed and before the carried columns of the next row are derived, so
//! everything downstream stays consistent with the overridden value (the trace then violates
//! only the constraints that pin that cell); a *late* override replaces a cell of the finished
//! trace.
use std::collections::BTreeMap;

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::GenericPoseidon2LinearLayersKoalaBear;
use p3_matrix::Matrix;
use p3_poseidon2_air::generate_trace_rows;

use crate::air::round_constants;
use crate::field::*;
use crate::hash::permute;
use crate::layout::*;
use crate::witness::Witness;

#[derive(Clone, Debug)]
pub struct RawAmount {
    pub limbs: [F; 3],
    pub bits: [F; N_BITS],
    /// asset slot this leg is assigned to
    pub sel: Option<usize>,
}

impl RawAmount {
    pub fn new(a: u64, sel: Option<usize>) -> Self {
        Self {
            limbs: amount_limbs_unchecked(a),
            bits: core::array::from_fn(|i| F::from_u32(((a >> i) & 1) as u32)),
            sel,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RawNote {
    pub asset: Digest,
    pub amount: RawAmount,
    pub owner: Digest,
    pub salt: Digest,
}

#[derive(Clone, Debug)]
pub struct RawInput {
    pub note: RawNote,
    pub ask: Digest,
    pub nk: Digest,
    pub dir: [F; 32],
    pub siblings: [Digest; 32],
}

/// Field-level assignment of everything the prover chooses.
#[derive(Clone, Debug)]
pub struct Raw {
    pub pv: Vec<F>,
    pub inputs: [RawInput; 2],
    pub outputs: [RawNote; 2],
    pub recipient_owner: Digest,
    pub recipient_salt: Digest,
    pub issuance_secret: Digest,
    pub issuance_salt: Digest,
    pub supply: RawAmount,
    pub asset_a: Digest,
    pub amount_a: RawAmount,
    pub asset_b: Digest,
    pub amount_b: RawAmount,
    pub nonce: Digest,
    pub counter_outputs: [Digest; 2],
    pub slots: [Digest; 3],
    pub fee_sel: Option<usize>,
    pub value_sel: Option<usize>,
}

/// A non-zero filler for unused asset slots.
pub fn filler_slot() -> Digest {
    let mut d = ZERO_DIGEST;
    d[0] = F::ONE;
    d
}

struct Slots {
    slots: Vec<Digest>,
}
impl Slots {
    fn assign(&mut self, asset: &Digest, amount: u64) -> Option<usize> {
        if amount == 0 {
            return None;
        }
        if let Some(i) = self.slots.iter().position(|s| s == asset) {
            return Some(i);
        }
        if self.slots.len() < 3 {
            self.slots.push(*asset);
            return Some(self.slots.len() - 1);
        }
        None
    }
}

impl Raw {
    /// The honest assignment. Works for any decodable witness; if the witness breaks a rule
    /// the resulting trace breaks a constraint.
    pub fn from_witness(w: &Witness) -> Self {
        let s = &w.statement;
        let mut sl = Slots { slots: Vec::new() };
        let kind = s.kind;
        let exch = kind == 2 || kind == 3;
        let in_sel: [Option<usize>; 2] =
            core::array::from_fn(|i| sl.assign(&w.inputs[i].note.asset, w.inputs[i].note.amount));
        let out_sel: [Option<usize>; 2] = core::array::from_fn(|j| sl.assign(&w.outputs[j].asset, w.outputs[j].amount));
        let supply_sel = if kind == 1 { sl.assign(&s.issuance_asset, w.issuance_supply) } else { None };
        let a_sel = if exch { sl.assign(&w.terms.asset_a, w.terms.amount_a) } else { None };
        let b_sel = if exch { sl.assign(&w.terms.asset_b, w.terms.amount_b) } else { None };
        let fee_sel = sl.assign(&s.fee_asset, s.fee_amount);
        let value_sel = sl.assign(&s.value_asset, s.value_amount);
        let mut slots = [filler_slot(); 3];
        for (i, a) in sl.slots.iter().enumerate() {
            slots[i] = *a;
        }
        let note = |n: &crate::witness::Note, sel| RawNote {
            asset: n.asset,
            amount: RawAmount::new(n.amount, sel),
            owner: n.owner,
            salt: n.salt,
        };
        let input = |i: usize| {
            let inp = &w.inputs[i];
            RawInput {
                note: note(&inp.note, in_sel[i]),
                ask: inp.ask,
                nk: inp.nk,
                dir: core::array::from_fn(|l| F::from_u32((inp.index >> l) & 1)),
                siblings: inp.path,
            }
        };
        Raw {
            pv: s.public_values(),
            inputs: [input(0), input(1)],
            outputs: [note(&w.outputs[0], out_sel[0]), note(&w.outputs[1], out_sel[1])],
            recipient_owner: w.recipient_owner,
            recipient_salt: w.recipient_salt,
            issuance_secret: w.issuance_secret,
            issuance_salt: w.issuance_salt,
            supply: RawAmount::new(w.issuance_supply, supply_sel),
            asset_a: w.terms.asset_a,
            amount_a: RawAmount::new(w.terms.amount_a, a_sel),
            asset_b: w.terms.asset_b,
            amount_b: RawAmount::new(w.terms.amount_b, b_sel),
            nonce: w.terms.nonce,
            counter_outputs: w.terms.counter_outputs,
            slots,
            fee_sel,
            value_sel,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Overrides {
    pub early: BTreeMap<(usize, usize), F>,
    pub late: Vec<(usize, usize, F)>,
}

/// Hint `w` with sum v_i * w_i = 1 when some v_i is non-zero (else zeros).
fn inverse_hint(v: &[F]) -> [F; 8] {
    let mut w = [F::ZERO; 8];
    if let Some(i) = v.iter().position(|x| *x != F::ZERO) {
        w[i] = v[i].inverse();
    }
    w
}

fn signed(v: F) -> i64 {
    let u = v.as_canonical_u32();
    if u > P / 2 { u as i64 - P as i64 } else { u as i64 }
}

/// Row-major `N_ROWS x WIDTH` trace.
pub fn build_trace(raw: &Raw, ov: &Overrides) -> Vec<F> {
    let pv = &raw.pv;
    let mut t = vec![F::ZERO; N_ROWS * WIDTH];
    let k = |i: usize| pv[PV_K + i];
    let role = pv[PV_ROLE];
    let kx = k(2) + k(3);
    let role_one = role == F::ONE;
    let pvd = |at: usize| -> Digest { core::array::from_fn(|i| pv[at + i]) };

    // carried state entering the current row
    let mut car_t: [F; 24] = core::array::from_fn(|i| raw.slots[i / 8][i % 8]);
    let mut car_r = [F::ZERO; 8];
    let mut car_acc = [F::ZERO; 9];
    let mut car_rl = F::ZERO;
    let mut car_nr = F::ZERO;
    let mut prev_out = [F::ZERO; 24];
    let mut prev_cont = false;
    let mut inputs: Vec<[F; 24]> = Vec::with_capacity(N_ROWS);

    for r in 0..N_ROWS {
        let fl = flags_of(r);
        let f = |x: Fl| fl[x as usize];
        let row = &mut t[r * WIDTH..(r + 1) * WIDTH];
        row[T..T + 24].copy_from_slice(&car_t);
        row[R..R + 8].copy_from_slice(&car_r);
        row[ACC..ACC + 9].copy_from_slice(&car_acc);
        row[RL] = car_rl;
        row[NR] = car_nr;

        // capacity
        if f(Fl::ST) == 1 {
            row[C] = F::from_u32(f(Fl::IVV) as u32);
        } else if prev_cont {
            row[C..C + 8].copy_from_slice(&prev_out[16..24]);
        }
        let prev_digest: Digest = core::array::from_fn(|i| prev_out[i]);
        let set = |row: &mut [F], at: usize, v: &[F]| row[at..at + v.len()].copy_from_slice(v);
        let leg = |row: &mut [F], a: &RawAmount| {
            row[X..X + 3].copy_from_slice(&a.limbs);
            row[BIT..BIT + N_BITS].copy_from_slice(&a.bits);
            if let Some(s) = a.sel {
                row[SEL + s] = F::ONE;
                let w = inverse_hint(&a.limbs);
                row[W..W + 8].copy_from_slice(&w);
            }
        };
        let note_of = |src: usize| -> &RawNote { if src < 2 { &raw.inputs[src].note } else { &raw.outputs[src - 2] } };

        match row_op(r) {
            RowOp::Owner(i) => {
                set(row, X, &raw.inputs[i].ask);
                set(row, Y, &raw.inputs[i].nk);
            }
            RowOp::BindA(src) => {
                set(row, X, &pvd(PV_CHAIN));
                if src < 2 {
                    set(row, Y, &prev_digest);
                } else if src < 4 {
                    set(row, Y, &raw.outputs[src - 2].owner);
                } else {
                    set(row, Y, &raw.recipient_owner);
                }
            }
            RowOp::BindB(src) => {
                if src < 4 {
                    set(row, X, &note_of(src).salt);
                } else {
                    set(row, X, &raw.recipient_salt);
                }
            }
            RowOp::LeafA(src) => {
                set(row, X, &prev_digest);
                set(row, Y, &note_of(src).asset);
            }
            RowOp::LeafB(src) => leg(row, &note_of(src).amount),
            RowOp::NullA(_) => {
                set(row, X, &car_r);
                set(row, Y, &prev_digest);
            }
            RowOp::NullB(_) => set(row, X, &pvd(PV_CHAIN)),
            RowOp::Merkle(i, level) => {
                let d = raw.inputs[i].dir[level];
                let sib = raw.inputs[i].siblings[level];
                row[BIT] = d;
                if d == F::ONE {
                    set(row, X, &sib);
                    set(row, Y, &car_r);
                } else {
                    set(row, X, &car_r);
                    set(row, Y, &sib);
                }
            }
            RowOp::Asset => {
                set(row, X, &pvd(PV_CHAIN));
                set(row, Y, &raw.issuance_secret);
            }
            RowOp::CapA => {
                set(row, X, &raw.issuance_salt);
                set(row, Y, &pvd(PV_ISSUANCE_ASSET));
            }
            RowOp::CapB => leg(row, &raw.supply),
            RowOp::Exch(0) => {
                set(row, X, &pvd(PV_CHAIN));
                set(row, Y, &pvd(PV_DOMAIN));
            }
            RowOp::Exch(1) => {
                row[X] = pv[PV_KIND];
                set(row, X + 1, &pv[PV_EXPIRES..PV_EXPIRES + 3]);
                set(row, Y, &raw.asset_a);
                if kx == F::ONE {
                    let diff: [F; 8] = core::array::from_fn(|i| raw.asset_a[i] - raw.asset_b[i]);
                    set(row, W, &inverse_hint(&diff));
                }
            }
            RowOp::Exch(2) => {
                leg(row, &raw.amount_a);
                set(row, Y, &raw.asset_b);
            }
            RowOp::Exch(3) => {
                leg(row, &raw.amount_b);
                set(row, Y, &raw.nonce);
            }
            RowOp::Exch(b) => {
                let j = b - 4;
                let own = pvd(PV_OUT[j]);
                let counter = raw.counter_outputs[j];
                if role_one {
                    set(row, X, &counter);
                    set(row, Y, &own);
                } else {
                    set(row, X, &own);
                    set(row, Y, &counter);
                }
                if kx == F::ONE {
                    set(row, W, &inverse_hint(&counter));
                }
            }
            RowOp::FeeLeg => {
                if let Some(s) = raw.fee_sel {
                    row[SEL + s] = F::ONE;
                }
            }
            RowOp::ValueLeg => {
                if let Some(s) = raw.value_sel {
                    row[SEL + s] = F::ONE;
                }
            }
            RowOp::SlotNonZero(s) => {
                let w = inverse_hint(&car_t[8 * s..8 * s + 8]);
                set(row, W, &w);
            }
            RowOp::Idle => {}
            RowOp::Final => {
                // carries: D0 = 2^21 c0, D1 + c0 = 2^21 c1 (floor division; an unbalanced
                // accumulator leaves a constraint unsatisfied)
                for s in 0..3 {
                    let d0 = signed(car_acc[3 * s]);
                    let d1 = signed(car_acc[3 * s + 1]);
                    let c0 = d0.div_euclid(1 << 21);
                    let c1 = (d1 + c0).div_euclid(1 << 21);
                    for (j, c) in [c0, c1].into_iter().enumerate() {
                        let v = (c + 8).clamp(0, 15) as u32;
                        for b in 0..4 {
                            row[BIT + 8 * s + 4 * j + b] = F::from_u32((v >> b) & 1);
                        }
                    }
                }
            }
        }

        // early overrides of this row
        for ((_, col), v) in ov.early.range((r, 0)..(r, usize::MAX)) {
            row[*col] = *v;
        }

        // permutation of the (possibly overridden) inputs
        let inp: [F; 24] = core::array::from_fn(|i| row[P2_IN + i]);
        let mut out = inp;
        permute(&mut out);
        inputs.push(inp);

        // carried columns of the next row, by the transition constraints, from the actual cells
        car_t.copy_from_slice(&row[T..T + 24]);
        let sel: [F; 3] = core::array::from_fn(|s| row[SEL + s]);
        let e = sel[0] + sel[1] + sel[2];
        let ff = |x: Fl| -> F {
            let v = f(x);
            if v >= 0 { F::from_u32(v as u32) } else { -F::from_u32((-v) as u32) }
        };
        for i in 0..8 {
            let rr = row[R + i];
            car_r[i] = rr + ff(Fl::RY) * (row[Y + i] - rr) + ff(Fl::RO) * (out[i] - rr);
        }
        let sign = F::ONE - role - role;
        let coef = ff(Fl::SG) + ff(Fl::CM) * k(1) + (ff(Fl::CB) - ff(Fl::CA)) * kx * sign;
        for s in 0..3 {
            for j in 0..3 {
                let delta = coef * row[X + j]
                    - ff(Fl::LFEE) * pv[PV_FEE_AMOUNT + j]
                    - ff(Fl::LVAL) * pv[PV_VALUE_AMOUNT + j];
                car_acc[3 * s + j] = row[ACC + 3 * s + j] + sel[s] * delta;
            }
        }
        car_rl = row[RL] + ff(Fl::IL) * (e - row[RL]);
        car_nr = row[NR] + ff(Fl::IL) * e;
        prev_out = out;
        prev_cont = f(Fl::CONT) == 1;
    }

    // the Poseidon2 columns of every row, by the library's generator
    let p2 = generate_trace_rows::<F, GenericPoseidon2LinearLayersKoalaBear, 24, 3, 0, 4, 23>(
        inputs,
        &round_constants(),
        0,
    );
    assert_eq!(p2.width(), P2_COLS);
    for r in 0..N_ROWS {
        t[r * WIDTH..r * WIDTH + P2_COLS].copy_from_slice(&p2.values[r * P2_COLS..(r + 1) * P2_COLS]);
    }
    for (r, c, v) in &ov.late {
        t[r * WIDTH + c] = *v;
    }
    t
}

/// The honest trace of a witness.
pub fn honest_trace(w: &Witness) -> Vec<F> {
    build_trace(&Raw::from_witness(w), &Overrides::default())
}
