//! The one AIR of statement v5.
//!
//! One row = one Poseidon2 permutation (the library's Poseidon2 AIR, evaluated on the first 239
//! columns through `SubAirBuilder`) plus the hand-written glue constraints below. The glue is
//! grouped G1..G8; each `assert` is numbered by the order of emission, and that order is part of
//! the circuit identifier.
//!
//! Every glue constraint has degree at most 3 (the degree of the Poseidon2 S-box constraints).
//!
//! `mutation` feature (tests only): `SpendAir::mutant = Some(k)` drops the k-th glue
//! constraint (replaces it by 0 = 0). It exists to measure whether the tests notice.
use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL,
};
use p3_poseidon2_air::{Poseidon2Air, RoundConstants};
use p3_uni_stark::SubAirBuilder;

use crate::field::F;
use crate::layout::*;

pub type P2Air = Poseidon2Air<F, GenericPoseidon2LinearLayersKoalaBear, 24, 3, 0, 4, 23>;

pub fn round_constants() -> RoundConstants<F, 24, 4, 23> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_24_INTERNAL,
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    )
}

pub struct SpendAir {
    p2: P2Air,
    periodic: Vec<Vec<F>>,
    /// tests only: index of a glue constraint to drop
    pub mutant: Option<usize>,
}

impl Default for SpendAir {
    fn default() -> Self {
        Self::new()
    }
}

fn f_from_i64(v: i64) -> F {
    if v >= 0 { F::from_u32(v as u32) } else { -F::from_u32((-v) as u32) }
}

impl SpendAir {
    pub fn new() -> Self {
        let p2 = Poseidon2Air::new(round_constants());
        assert_eq!(BaseAir::<F>::width(&p2), P2_COLS);
        let mut periodic = vec![Vec::with_capacity(N_ROWS); NUM_FLAGS];
        for r in 0..N_ROWS {
            let f = flags_of(r);
            for (j, col) in periodic.iter_mut().enumerate() {
                col.push(f_from_i64(f[j]));
            }
        }
        Self { p2, periodic, mutant: None }
    }

    pub fn periodic_table(&self) -> &[Vec<F>] {
        &self.periodic
    }

    /// Tests only: an AIR with one entry of the row program changed (a "program mutant").
    /// Such an AIR has another circuit identifier; nothing in the library builds one.
    pub fn with_program_entry(mut self, row: usize, flag: Fl, value: i64) -> Self {
        self.periodic[flag as usize][row] = f_from_i64(value);
        self
    }
}

impl BaseAir<F> for SpendAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        NUM_PV
    }
    fn num_periodic_columns(&self) -> usize {
        NUM_FLAGS
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

thread_local! {
    /// When set, `eval` records the name of every glue constraint it emits (see `glue_names`).
    static NAMES: std::cell::RefCell<Option<Vec<&'static str>>> = const { std::cell::RefCell::new(None) };
}

/// Collects the glue constraints; with a mutant index set, drops that one.
struct Glue<'a, AB: AirBuilder> {
    b: &'a mut AB,
    n: usize,
    mutant: Option<usize>,
}

impl<AB: AirBuilder> Glue<'_, AB> {
    fn zero(&mut self, name: &'static str, e: AB::Expr) {
        NAMES.with(|n| {
            if let Some(v) = n.borrow_mut().as_mut() {
                v.push(name);
            }
        });
        if self.mutant == Some(self.n) {
            self.b.assert_zero(AB::Expr::ZERO);
        } else {
            self.b.assert_zero(e);
        }
        self.n += 1;
    }
    /// a constraint that reads the next row: not enforced on the last row
    fn zero_tr(&mut self, name: &'static str, e: AB::Expr) {
        let t = self.b.is_transition();
        self.zero(name, t * e);
    }
    /// a constraint enforced on the first row only
    fn zero_first(&mut self, name: &'static str, e: AB::Expr) {
        let t = self.b.is_first_row();
        self.zero(name, t * e);
    }
}

/// Names of the glue constraints in emission order, as "name#k" (k = occurrence index).
pub fn glue_names() -> Vec<String> {
    NAMES.with(|n| *n.borrow_mut() = Some(Vec::new()));
    let air = SpendAir::new();
    let z = vec![F::ZERO; WIDTH];
    let pvz = vec![F::ZERO; NUM_PV];
    let per = vec![F::ZERO; NUM_FLAGS];
    let _ = crate::check::eval_constraints(&air, &z, &z, &pvz, &per, F::ZERO, F::ZERO, F::ZERO);
    let names = NAMES.with(|n| n.borrow_mut().take().unwrap());
    let mut seen = std::collections::HashMap::new();
    names
        .into_iter()
        .map(|n| {
            let k = seen.entry(n).or_insert(0usize);
            let s = format!("{n}#{k}");
            *k += 1;
            s
        })
        .collect()
}

impl<AB: AirBuilder<F = F>> Air<AB> for SpendAir {
    fn eval(&self, builder: &mut AB) {
        // ---- the library's Poseidon2 AIR on columns 0..239 (inputs first, outputs last) ----
        {
            let mut sub = SubAirBuilder::<AB, P2Air, AB::Var>::new(builder, P2_IN..P2_COLS);
            self.p2.eval(&mut sub);
        }

        let main = builder.main();
        let l: Vec<AB::Var> = main.current_slice().to_vec();
        let n: Vec<AB::Var> = main.next_slice().to_vec();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|v| (*v).into()).collect();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|v| (*v).into()).collect();
        assert_eq!(l.len(), WIDTH);
        assert_eq!(pv.len(), NUM_PV);
        assert_eq!(per.len(), NUM_FLAGS);

        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let c = |v: u32| -> AB::Expr { AB::Expr::from_u32(v) };
        let fl = |f: Fl| -> AB::Expr { per[f as usize].clone() };
        let one = || AB::Expr::ONE;

        // public selectors
        let k = |i: usize| pv[PV_K + i].clone();
        let role = pv[PV_ROLE].clone();
        let k1 = k(1);
        let k3 = k(3);
        let kx = k(2) + k(3); // exchange kinds
        let kp = k(4) + k(5); // pool kinds

        let sel_sum = e(l[SEL]) + e(l[SEL + 1]) + e(l[SEL + 2]);
        let next_sel_sum = e(n[SEL]) + e(n[SEL + 1]) + e(n[SEL + 2]);

        let mut g = Glue { b: builder, n: 0, mutant: self.mutant };

        // ================= G1: booleans (every row) =================
        for j in 0..N_BITS {
            g.zero("G1.bit", e(l[BIT + j]).bool_check());
        }
        for s in 0..3 {
            g.zero("G1.sel", e(l[SEL + s]).bool_check());
        }
        g.zero("G1.sel_sum", sel_sum.clone().bool_check());

        // ================= G2: public selectors =================
        // (constraints on public inputs only: they make the AIR itself refuse a malformed
        //  selector vector, independently of the verifier's statement validation)
        let mut ksum = AB::Expr::ZERO;
        let mut kweighted = AB::Expr::ZERO;
        for i in 0..7 {
            g.zero("G2.k_bool", k(i).bool_check());
            ksum += k(i);
            kweighted += k(i) * c(i as u32);
        }
        g.zero("G2.k_sum", ksum - one());
        g.zero("G2.kind", kweighted - pv[PV_KIND].clone());
        g.zero("G2.role_bool", role.clone().bool_check());

        // ================= G3: sponge capacity =================
        // start row: capacity = (IVV, 0, ..., 0)
        g.zero("G3.iv", fl(Fl::ST) * e(l[C]) - fl(Fl::IVV));
        for i in 1..8 {
            g.zero("G3.iv_zero", fl(Fl::ST) * e(l[C + i]));
        }
        // continuation: next capacity = this output capacity
        for i in 0..8 {
            g.zero_tr("G3.cont", fl(Fl::CONT) * (e(n[C + i]) - e(l[OC + i])));
        }

        // ================= G4: rate wiring =================
        for i in 0..8 {
            // digest of this row feeds the next row's X or Y
            g.zero_tr("G4.px", fl(Fl::PX) * (e(n[X + i]) - e(l[O + i])));
            g.zero_tr("G4.py", fl(Fl::PY) * (e(n[Y + i]) - e(l[O + i])));
            // X sources
            g.zero("G4.xr", fl(Fl::XR) * (e(l[X + i]) - e(l[R + i])));
            g.zero("G4.x_chain", fl(Fl::XCHAIN) * (e(l[X + i]) - pv[PV_CHAIN + i].clone()));
            // Y sources
            g.zero("G4.y_zero", fl(Fl::YZ) * e(l[Y + i]));
            g.zero("G4.y_domain", fl(Fl::YDOM) * (e(l[Y + i]) - pv[PV_DOMAIN + i].clone()));
            g.zero("G4.y_issuance_asset", fl(Fl::YIA) * (e(l[Y + i]) - pv[PV_ISSUANCE_ASSET + i].clone()));
        }
        // exchange block 1: X = (kind, expires[3], 0, 0, 0, 0)
        g.zero("G4.xke_kind", fl(Fl::XKE) * (e(l[X]) - pv[PV_KIND].clone()));
        for j in 0..3 {
            g.zero("G4.xke_expires", fl(Fl::XKE) * (e(l[X + 1 + j]) - pv[PV_EXPIRES + j].clone()));
        }
        for i in 4..8 {
            g.zero("G4.xke_zero", fl(Fl::XKE) * e(l[X + i]));
        }
        // tree node: (X, Y) = (R, sibling) if the direction bit is 0, (sibling, R) if 1.
        // bit = 0 forces X = R; bit = 1 forces Y = R. The bit is boolean by G1.
        for i in 0..8 {
            let x = e(l[X + i]);
            let y = e(l[Y + i]);
            let r = e(l[R + i]);
            g.zero("G4.merkle", fl(Fl::MK) * ((x.clone() - r.clone()) - e(l[BIT]) * (x + y - r.clone() - r)));
        }
        // the carried register: R' = Y (RY), R' = output digest (RO), else R' = R
        for i in 0..8 {
            let r = e(l[R + i]);
            g.zero_tr(
                "G4.register",
                e(n[R + i]) - r.clone() - fl(Fl::RY) * (e(l[Y + i]) - r.clone()) - fl(Fl::RO) * (e(l[O + i]) - r),
            );
        }
        // output digest against public values
        for i in 0..8 {
            let o = e(l[O + i]);
            g.zero("G4.root", fl(Fl::CHKROOT) * e(l[RL]) * (o.clone() - pv[PV_ROOT + i].clone()));
            g.zero("G4.nullifier0", fl(Fl::ONF0) * (o.clone() - pv[PV_NF[0] + i].clone()));
            g.zero("G4.nullifier1", fl(Fl::ONF1) * (o.clone() - pv[PV_NF[1] + i].clone()));
            g.zero("G4.output0", fl(Fl::OOUT0) * (o.clone() - pv[PV_OUT[0] + i].clone()));
            g.zero("G4.output1", fl(Fl::OOUT1) * (o.clone() - pv[PV_OUT[1] + i].clone()));
            g.zero("G4.recipient_binding", fl(Fl::ORB) * kp.clone() * (o.clone() - pv[PV_RECIPIENT_BINDING + i].clone()));
            g.zero("G4.issuance_asset", fl(Fl::OASSET) * k1.clone() * (o.clone() - pv[PV_ISSUANCE_ASSET + i].clone()));
            g.zero("G4.issuance_cap", fl(Fl::OCAP) * k1.clone() * (o.clone() - pv[PV_ISSUANCE_CAP + i].clone()));
            g.zero("G4.exchange_binding", fl(Fl::OEXCH) * kx.clone() * (o - pv[PV_EXCHANGE_BINDING + i].clone()));
        }
        // kind 3: the terms are the public swap fields
        for i in 0..8 {
            g.zero("G4.swap_asset_a", fl(Fl::YSA) * k3.clone() * (e(l[Y + i]) - pv[PV_SWAP_ASSET_A + i].clone()));
            g.zero("G4.swap_asset_b", fl(Fl::YSB) * k3.clone() * (e(l[Y + i]) - pv[PV_SWAP_ASSET_B + i].clone()));
        }
        for j in 0..3 {
            g.zero("G4.swap_amount_a", fl(Fl::XSA) * k3.clone() * (e(l[X + j]) - pv[PV_SWAP_AMOUNT_A + j].clone()));
            g.zero("G4.swap_amount_b", fl(Fl::XSB) * k3.clone() * (e(l[X + j]) - pv[PV_SWAP_AMOUNT_B + j].clone()));
        }
        // kinds 2,3: asset_a (this Y) != asset_b (next Y): sum (a_i - b_i) * W_i = 1
        {
            let mut s = AB::Expr::ZERO;
            for i in 0..8 {
                s += (e(l[Y + i]) - e(n[Y + i])) * e(l[W + i]);
            }
            g.zero_tr("G4.assets_differ", fl(Fl::NEQ) * kx.clone() * (s - one()));
        }
        // exchange output blocks: X = role-0 output j, Y = role-1 output j.
        // own = X (role 0) or Y (role 1) must be the public output j; the other one is the
        // counterparty's and must be non-zero.
        for (flag, pv_out) in [(Fl::EO0, PV_OUT[0]), (Fl::EO1, PV_OUT[1])] {
            let mut s = AB::Expr::ZERO;
            for i in 0..8 {
                let x = e(l[X + i]);
                let y = e(l[Y + i]);
                let own = x.clone() + role.clone() * (y.clone() - x.clone());
                let counter = y.clone() + role.clone() * (x - y);
                g.zero("G4.exchange_own_output", fl(flag) * kx.clone() * (own - pv[pv_out + i].clone()));
                s += counter * e(l[W + i]);
            }
            g.zero("G4.exchange_counter_nonzero", fl(flag) * (s - kx.clone()));
        }
        // asset slots are non-zero: sum T_s,i * W_i = 1
        for (s, flag) in [Fl::TNZ0, Fl::TNZ1, Fl::TNZ2].into_iter().enumerate() {
            let mut acc = AB::Expr::ZERO;
            for i in 0..8 {
                acc += e(l[T + 8 * s + i]) * e(l[W + i]);
            }
            g.zero("G4.slot_nonzero", fl(flag) * (acc - one()));
        }

        // ================= G5: value legs =================
        // asset row (LA): the leg's asset is this row's Y; its slot selection is on the next row.
        for i in 0..8 {
            for s in 0..3 {
                g.zero_tr("G5.leg_asset_slot", fl(Fl::LA) * e(n[SEL + s]) * (e(l[Y + i]) - e(l[T + 8 * s + i])));
            }
            // unassigned => asset is zero
            g.zero_tr("G5.leg_asset_zero", fl(Fl::LA) * (one() - next_sel_sum.clone()) * e(l[Y + i]));
        }
        // amount row (LB): X[0..3] are the 21-bit limbs of the 63 bits; X[3..8] = 0
        for j in 0..3 {
            let mut limb = AB::Expr::ZERO;
            for b in 0..21 {
                limb += e(l[BIT + 21 * j + b]) * c(1 << b);
            }
            g.zero("G5.amount_limb", fl(Fl::LB) * (e(l[X + j]) - limb));
        }
        for i in 3..8 {
            g.zero("G5.amount_pad_zero", fl(Fl::LB) * e(l[X + i]));
        }
        // unassigned => amount is zero
        for j in 0..3 {
            g.zero("G5.amount_unassigned_zero", fl(Fl::LB) * e(l[X + j]) * (one() - sel_sum.clone()));
        }
        // assigned <=> amount is non-zero: sum limb_j * W_j = (sum of sel)
        {
            let mut s = AB::Expr::ZERO;
            for j in 0..3 {
                s += e(l[X + j]) * e(l[W + j]);
            }
            g.zero("G5.amount_assigned_nonzero", fl(Fl::LB) * (s - sel_sum.clone()));
        }
        // kind 1: the mint leg is present; kinds 2,3: both exchange legs are present
        g.zero("G5.leg_required", (fl(Fl::CM) * k1.clone() + (fl(Fl::CA) + fl(Fl::CB)) * kx.clone()) * (one() - sel_sum.clone()));
        // public legs (fee, value): slot asset equals the public asset; unassigned => amount zero
        for (flag, pv_asset, pv_amount) in
            [(Fl::LFEE, PV_FEE_ASSET, PV_FEE_AMOUNT), (Fl::LVAL, PV_VALUE_ASSET, PV_VALUE_AMOUNT)]
        {
            for i in 0..8 {
                for s in 0..3 {
                    g.zero("G5.public_leg_slot", fl(flag) * e(l[SEL + s]) * (pv[pv_asset + i].clone() - e(l[T + 8 * s + i])));
                }
            }
            for j in 0..3 {
                g.zero("G5.public_leg_unassigned_zero", fl(flag) * pv[pv_amount + j].clone() * (one() - sel_sum.clone()));
            }
        }
        // balance accumulators: ACC' = ACC + sel_s * (coef * limb - fee - value)
        //   coef = +1 input, -1 output, +k1 mint, exchange legs: role 0 gives A (-) and takes B (+),
        //   role 1 the reverse.
        {
            let sign = one() - role.clone() - role.clone(); // 1 - 2 * role
            let coef = fl(Fl::SG) + fl(Fl::CM) * k1.clone() + (fl(Fl::CB) - fl(Fl::CA)) * kx.clone() * sign;
            for s in 0..3 {
                for j in 0..3 {
                    let delta = coef.clone() * e(l[X + j])
                        - fl(Fl::LFEE) * pv[PV_FEE_AMOUNT + j].clone()
                        - fl(Fl::LVAL) * pv[PV_VALUE_AMOUNT + j].clone();
                    g.zero_tr("G5.acc", e(n[ACC + 3 * s + j]) - e(l[ACC + 3 * s + j]) - e(l[SEL + s]) * delta);
                }
            }
        }
        for i in 0..9 {
            g.zero_first("G5.acc_first", e(l[ACC + i]));
        }
        // slots are constant
        for i in 0..24 {
            g.zero_tr("G5.slot_const", e(n[T + i]) - e(l[T + i]));
        }

        // ================= G6: real-input flag and count =================
        g.zero_tr("G6.real", e(n[RL]) - e(l[RL]) - fl(Fl::IL) * (sel_sum.clone() - e(l[RL])));
        g.zero_tr("G6.count", e(n[NR]) - e(l[NR]) - fl(Fl::IL) * sel_sum.clone());
        g.zero_first("G6.count_first", e(l[NR]));

        // ================= G7: final row =================
        // each slot's three accumulators represent the integer 0:
        //   D0 = 2^21 c0,  D1 + c0 = 2^21 c1,  D2 + c1 = 0,  c in [-8, 7] from four bits each
        for s in 0..3 {
            let carry = |j: usize| -> AB::Expr {
                let mut v = AB::Expr::ZERO;
                for b in 0..4 {
                    v += e(l[BIT + 8 * s + 4 * j + b]) * c(1 << b);
                }
                v - c(8)
            };
            let c0 = carry(0);
            let c1 = carry(1);
            let two21 = c(1 << 21);
            g.zero("G7.balance0", fl(Fl::FIN) * (e(l[ACC + 3 * s]) - two21.clone() * c0.clone()));
            g.zero("G7.balance1", fl(Fl::FIN) * (e(l[ACC + 3 * s + 1]) + c0 - two21 * c1.clone()));
            g.zero("G7.balance2", fl(Fl::FIN) * (e(l[ACC + 3 * s + 2]) + c1));
        }
        // kind 1: no real input; other kinds: one or two real inputs
        g.zero("G7.issuance_no_input", fl(Fl::FIN) * k1.clone() * e(l[NR]));
        g.zero("G7.spend_has_input", fl(Fl::FIN) * (one() - k1) * (e(l[NR]) - one()) * (e(l[NR]) - c(2)));
    }
}

/// Number of glue constraints (for the mutation harness).
pub fn num_glue_constraints() -> usize {
    crate::check::count_glue()
}
