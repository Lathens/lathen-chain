//! Trace layout, the fixed row program and the public-input layout (FORMAT.md sections 7, 13).
//!
//! The row program is public and identical for every proof. The AIR reads it through periodic
//! columns (period = trace height, so they are plain fixed columns the verifier evaluates itself).
use crate::hash::{self, iv};

pub const N_ROWS: usize = 128;
pub const LOG_N: usize = 7;

// ---------------------------------------------------------------- main trace columns
pub const P2_COLS: usize = 239;
pub const P2_IN: usize = 0;
pub const P2_OUT: usize = P2_COLS - 24;
/// 63 boolean columns: amount bits (leg amount rows), direction bit (tree rows, bit 0),
/// carry bits (last row, bits 0..24).
pub const BIT: usize = P2_COLS;
pub const N_BITS: usize = 63;
/// 3 boolean columns with boolean sum: the asset slot of the leg on this row.
pub const SEL: usize = BIT + N_BITS;
/// 8 free hint columns (inverses).
pub const W: usize = SEL + 3;
/// 3 asset slots x 8 limbs, constant over the trace.
pub const T: usize = W + 8;
/// carried register.
pub const R: usize = T + 24;
/// balance accumulators, slot-major: ACC + 3 * slot + limb.
pub const ACC: usize = R + 8;
/// "current input is real".
pub const RL: usize = ACC + 9;
/// number of real inputs so far.
pub const NR: usize = RL + 1;
pub const WIDTH: usize = NR + 1;

pub const X: usize = P2_IN;
pub const Y: usize = P2_IN + 8;
pub const C: usize = P2_IN + 16;
pub const O: usize = P2_OUT;
pub const OC: usize = P2_OUT + 16;

// ---------------------------------------------------------------- public inputs
pub const PV_VERSION: usize = 0;
pub const PV_KIND: usize = 1;
pub const PV_K: usize = 2;
pub const PV_ROLE: usize = 9;
pub const PV_EXPIRES: usize = 10;
pub const PV_CHAIN: usize = 13;
pub const PV_DOMAIN: usize = 21;
pub const PV_ROOT: usize = 29;
pub const PV_NF: [usize; 2] = [37, 45];
pub const PV_OUT: [usize; 2] = [53, 61];
pub const PV_ENV: [usize; 2] = [69, 80];
pub const PV_FEE_ASSET: usize = 91;
pub const PV_FEE_AMOUNT: usize = 99;
pub const PV_ISSUANCE_ASSET: usize = 102;
pub const PV_ISSUANCE_CAP: usize = 110;
pub const PV_EXCHANGE_BINDING: usize = 118;
pub const PV_SWAP_ASSET_A: usize = 126;
pub const PV_SWAP_AMOUNT_A: usize = 134;
pub const PV_SWAP_ASSET_B: usize = 137;
pub const PV_SWAP_AMOUNT_B: usize = 145;
pub const PV_MARKET_REF: usize = 148;
pub const PV_VALUE_ASSET: usize = 159;
pub const PV_VALUE_AMOUNT: usize = 167;
pub const PV_MIN_OUT: usize = 170;
pub const PV_RECIPIENT_BINDING: usize = 173;
pub const PV_MARKET_ENVELOPE: usize = 181;
pub const NUM_PV: usize = 192;

// ---------------------------------------------------------------- row program
pub const INPUT_BASE: [usize; 2] = [0, 39];
pub const INPUT_ROWS: usize = 39;
pub const OUTPUT_BASE: [usize; 2] = [78, 82];
pub const ROW_RECIPIENT: usize = 86;
pub const ROW_ASSET: usize = 88;
pub const ROW_CAP: usize = 89;
pub const ROW_EXCH: usize = 91;
pub const ROW_FEE: usize = 97;
pub const ROW_VALUE: usize = 98;
pub const ROW_TNZ: usize = 99;
pub const ROW_FINAL: usize = N_ROWS - 1;

/// What a row does. Trace generation interprets this; the AIR sees only the flags derived
/// from it by [`flags_of`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowOp {
    /// owner = H_1(ask, nk), input `i`
    Owner(usize),
    /// first / second block of a note binding. `src`: 0, 1 = input, 2, 3 = output, 4 = recipient
    BindA(usize),
    BindB(usize),
    /// first / second block of a note leaf. `src`: 0, 1 = input, 2, 3 = output
    LeafA(usize),
    LeafB(usize),
    /// nullifier blocks, input `i`
    NullA(usize),
    NullB(usize),
    /// tree node at `level`, input `i`
    Merkle(usize, usize),
    Asset,
    CapA,
    CapB,
    /// exchange-binding block 0..=5
    Exch(usize),
    FeeLeg,
    ValueLeg,
    /// slot non-zero check
    SlotNonZero(usize),
    Idle,
    Final,
}

pub fn row_op(r: usize) -> RowOp {
    for i in 0..2 {
        let b = INPUT_BASE[i];
        if r >= b && r < b + INPUT_ROWS {
            return match r - b {
                0 => RowOp::Owner(i),
                1 => RowOp::BindA(i),
                2 => RowOp::BindB(i),
                3 => RowOp::LeafA(i),
                4 => RowOp::LeafB(i),
                5 => RowOp::NullA(i),
                6 => RowOp::NullB(i),
                k => RowOp::Merkle(i, k - 7),
            };
        }
        let b = OUTPUT_BASE[i];
        if r >= b && r < b + 4 {
            return match r - b {
                0 => RowOp::BindA(2 + i),
                1 => RowOp::BindB(2 + i),
                2 => RowOp::LeafA(2 + i),
                _ => RowOp::LeafB(2 + i),
            };
        }
    }
    match r {
        86 => RowOp::BindA(4),
        87 => RowOp::BindB(4),
        88 => RowOp::Asset,
        89 => RowOp::CapA,
        90 => RowOp::CapB,
        91..=96 => RowOp::Exch(r - ROW_EXCH),
        97 => RowOp::FeeLeg,
        98 => RowOp::ValueLeg,
        99..=101 => RowOp::SlotNonZero(r - ROW_TNZ),
        127 => RowOp::Final,
        _ => RowOp::Idle,
    }
}

// ---------------------------------------------------------------- periodic (program) columns
macro_rules! flags {
    ($($name:ident),* $(,)?) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(usize)]
        pub enum Fl { $($name),*, COUNT }
        pub const FLAG_NAMES: &[&str] = &[$(stringify!($name)),*];
        pub const ALL_FLAGS: &[Fl] = &[$(Fl::$name),*];
    };
}

flags!(
    ST,      // this row starts a hash: capacity = (IVV, 0, .., 0)
    IVV,     // the initial capacity word on a start row, else 0
    CONT,    // next row's capacity = this row's output capacity
    PX,      // next row's X = this row's output digest
    PY,      // next row's Y = this row's output digest
    XR,      // X = R
    XCHAIN,  // X = public chain
    YZ,      // Y = 0
    YDOM,    // Y = public domain
    YIA,     // Y = public issuance_asset
    XKE,     // X = (kind, expires[3], 0, 0, 0, 0)
    LA,      // leg asset row: Y is the asset of the leg whose amount row is the next row
    LB,      // leg amount row: X[0..3] = the 63 bits, X[3..8] = 0
    SG,      // note-leg coefficient: +1 input leaf, -1 output leaf, else 0
    CM,      // mint amount row
    CA,      // exchange leg A amount row
    CB,      // exchange leg B amount row
    LFEE,    // public fee leg row
    LVAL,    // public value leg row
    MK,      // tree node row
    RY,      // next R = Y
    RO,      // next R = output digest
    IL,      // input leaf amount row: sets RL, counts NR
    CHKROOT, // real => output digest = public root
    ONF0, ONF1,   // output digest = public nullifier
    OOUT0, OOUT1, // output digest = public output commitment
    ORB,     // kinds 4,5 => output digest = recipient_binding
    OASSET,  // kind 1 => output digest = issuance_asset
    OCAP,    // kind 1 => output digest = issuance_cap
    OEXCH,   // kinds 2,3 => output digest = exchange_binding
    YSA,     // kind 3 => Y = swap_asset_a
    YSB,     // kind 3 => Y = swap_asset_b
    XSA,     // kind 3 => X[0..3] = swap_amount_a
    XSB,     // kind 3 => X[0..3] = swap_amount_b
    NEQ,     // kinds 2,3 => Y != next row's Y
    EO0,     // exchange outputs block for output 0
    EO1,     // exchange outputs block for output 1
    TNZ0, TNZ1, TNZ2, // slot non-zero
    FIN,     // final balance / input-count checks
);

pub const NUM_FLAGS: usize = Fl::COUNT as usize;

/// Flag values of row `r` as small signed integers (SG is -1 on output leaves; IVV is the IV).
pub fn flags_of(r: usize) -> [i64; NUM_FLAGS] {
    let mut f = [0i64; NUM_FLAGS];
    let mut set = |fl: Fl| f[fl as usize] = 1;
    let mut start: Option<u32> = None;
    match row_op(r) {
        RowOp::Owner(_) => {
            start = Some(iv(hash::TAG_OWNER, hash::LEN_OWNER));
            set(Fl::PY);
            set(Fl::RY);
        }
        RowOp::BindA(_) => {
            start = Some(iv(hash::TAG_BIND, hash::LEN_BIND));
            set(Fl::XCHAIN);
            set(Fl::CONT);
        }
        RowOp::BindB(src) => {
            set(Fl::YZ);
            if src < 4 {
                set(Fl::PX);
            } else {
                set(Fl::ORB);
            }
        }
        RowOp::LeafA(_) => {
            start = Some(iv(hash::TAG_LEAF, hash::LEN_LEAF));
            set(Fl::LA);
            set(Fl::CONT);
        }
        RowOp::LeafB(src) => {
            set(Fl::LB);
            set(Fl::YZ);
            if src < 2 {
                set(Fl::IL);
                set(Fl::PY);
            } else if src == 2 {
                set(Fl::OOUT0);
            } else {
                set(Fl::OOUT1);
            }
        }
        RowOp::NullA(_) => {
            start = Some(iv(hash::TAG_NULLIFIER, hash::LEN_NULLIFIER));
            set(Fl::XR);
            set(Fl::CONT);
            set(Fl::RY);
        }
        RowOp::NullB(i) => {
            set(Fl::XCHAIN);
            set(Fl::YZ);
            set(if i == 0 { Fl::ONF0 } else { Fl::ONF1 });
        }
        RowOp::Merkle(_, level) => {
            start = Some(iv(hash::TAG_NODE, hash::LEN_NODE));
            set(Fl::MK);
            set(Fl::RO);
            if level == hash::DEPTH - 1 {
                set(Fl::CHKROOT);
            }
        }
        RowOp::Asset => {
            start = Some(iv(hash::TAG_ASSET, hash::LEN_ASSET));
            set(Fl::XCHAIN);
            set(Fl::OASSET);
        }
        RowOp::CapA => {
            start = Some(iv(hash::TAG_CAP, hash::LEN_CAP));
            set(Fl::YIA);
            set(Fl::LA);
            set(Fl::CONT);
        }
        RowOp::CapB => {
            set(Fl::LB);
            set(Fl::YZ);
            set(Fl::CM);
            set(Fl::OCAP);
        }
        RowOp::Exch(0) => {
            start = Some(iv(hash::TAG_EXCHANGE, hash::LEN_EXCHANGE));
            set(Fl::XCHAIN);
            set(Fl::YDOM);
            set(Fl::CONT);
        }
        RowOp::Exch(1) => {
            set(Fl::XKE);
            set(Fl::LA);
            set(Fl::YSA);
            set(Fl::NEQ);
            set(Fl::CONT);
        }
        RowOp::Exch(2) => {
            set(Fl::LB);
            set(Fl::CA);
            set(Fl::LA);
            set(Fl::YSB);
            set(Fl::XSA);
            set(Fl::CONT);
        }
        RowOp::Exch(3) => {
            set(Fl::LB);
            set(Fl::CB);
            set(Fl::XSB);
            set(Fl::CONT);
        }
        RowOp::Exch(4) => {
            set(Fl::EO0);
            set(Fl::CONT);
        }
        RowOp::Exch(_) => {
            set(Fl::EO1);
            set(Fl::OEXCH);
        }
        RowOp::FeeLeg => set(Fl::LFEE),
        RowOp::ValueLeg => set(Fl::LVAL),
        RowOp::SlotNonZero(s) => set([Fl::TNZ0, Fl::TNZ1, Fl::TNZ2][s]),
        RowOp::Idle => {}
        RowOp::Final => set(Fl::FIN),
    }
    if let Some(v) = start {
        f[Fl::ST as usize] = 1;
        f[Fl::IVV as usize] = v as i64;
    }
    match row_op(r) {
        RowOp::LeafB(0) | RowOp::LeafB(1) => f[Fl::SG as usize] = 1,
        RowOp::LeafB(_) => f[Fl::SG as usize] = -1,
        _ => {}
    }
    f
}

/// Program sanity that the soundness argument relies on; checked by a unit test and at
/// circuit-identifier computation.
pub fn check_program() {
    let fl = |r: usize, f: Fl| flags_of(r)[f as usize];
    for r in 0..N_ROWS {
        // flags that talk about the next row are never set on the last row
        if r == N_ROWS - 1 {
            for f in [Fl::CONT, Fl::PX, Fl::PY, Fl::LA, Fl::RY, Fl::RO, Fl::IL, Fl::NEQ, Fl::LB, Fl::LFEE, Fl::LVAL] {
                assert_eq!(fl(r, f), 0);
            }
        } else {
            // a continued row is not a start row, and a start row is never a continuation
            assert_eq!(fl(r, Fl::CONT) * fl(r + 1, Fl::ST), 0);
            // every leg asset row is followed by a leg amount row
            if fl(r, Fl::LA) == 1 {
                assert_eq!(fl(r + 1, Fl::LB), 1);
            }
            // a row whose X (Y) is wired from the previous row has no other X (Y) source
            if fl(r, Fl::PX) == 1 {
                for f in [Fl::XR, Fl::XCHAIN, Fl::XKE, Fl::LB, Fl::MK] {
                    assert_eq!(fl(r + 1, f), 0);
                }
            }
            if fl(r, Fl::PY) == 1 {
                for f in [Fl::YZ, Fl::YDOM, Fl::YIA, Fl::MK] {
                    assert_eq!(fl(r + 1, f), 0);
                }
            }
        }
        // every hashing row is either a start or a continuation of the previous row
        let hashing = !matches!(
            row_op(r),
            RowOp::FeeLeg | RowOp::ValueLeg | RowOp::SlotNonZero(_) | RowOp::Idle | RowOp::Final
        );
        if hashing {
            let cont_prev = r > 0 && fl(r - 1, Fl::CONT) == 1;
            assert!((fl(r, Fl::ST) == 1) ^ cont_prev, "row {r}");
        }
        // every leg amount row carries exactly one coefficient class
        if fl(r, Fl::LB) == 1 {
            let n = fl(r, Fl::SG).abs() + fl(r, Fl::CM) + fl(r, Fl::CA) + fl(r, Fl::CB);
            assert_eq!(n, 1, "row {r}");
        } else {
            assert_eq!(fl(r, Fl::SG).abs() + fl(r, Fl::CM) + fl(r, Fl::CA) + fl(r, Fl::CB), 0);
        }
        // at most one "output digest equals public value" flag per row
        let o: i64 = [Fl::ONF0, Fl::ONF1, Fl::OOUT0, Fl::OOUT1, Fl::ORB, Fl::OASSET, Fl::OCAP, Fl::OEXCH, Fl::CHKROOT]
            .iter()
            .map(|f| fl(r, *f))
            .sum();
        assert!(o <= 1);
    }
    // all legs are before the final row; leg counts
    let count = |f: Fl| (0..N_ROWS).filter(|r| fl(*r, f) != 0).count();
    assert_eq!(count(Fl::SG), 4);
    assert_eq!(count(Fl::LB), 7);
    assert_eq!(count(Fl::IL), 2);
    assert_eq!(count(Fl::CM) + count(Fl::CA) + count(Fl::CB) + count(Fl::LFEE) + count(Fl::LVAL), 5);
    assert_eq!(count(Fl::FIN), 1);
    assert_eq!(fl(ROW_FINAL, Fl::FIN), 1);
    assert_eq!(count(Fl::MK), 64);
    assert_eq!(count(Fl::CHKROOT), 2);
}
