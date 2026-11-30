//! A plain evaluator of the AIR on concrete values: used for the circuit-identifier fingerprint,
//! for the native "does this trace satisfy every constraint" check in tests, and by the mutation
//! harness to see exactly which constraints a trace violates. Not part of proving or verifying.
use p3_air::{Air, AirBuilder, RowWindow};
use p3_field::PrimeCharacteristicRing;

use crate::air::SpendAir;
use crate::field::F;
use crate::layout::{N_ROWS, NUM_PV, WIDTH};

pub struct CheckBuilder<'a> {
    local: &'a [F],
    next: &'a [F],
    empty: RowWindow<'a, F>,
    public: &'a [F],
    periodic: &'a [F],
    first: F,
    last: F,
    transition: F,
    pub values: Vec<F>,
}

impl<'a> AirBuilder for CheckBuilder<'a> {
    type F = F;
    type Expr = F;
    type Var = F;
    type PreprocessedWindow = RowWindow<'a, F>;
    type MainWindow = RowWindow<'a, F>;
    type PublicVar = F;
    type PeriodicVar = F;

    fn main(&self) -> Self::MainWindow {
        RowWindow::from_two_rows(self.local, self.next)
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.empty
    }
    fn is_first_row(&self) -> F {
        self.first
    }
    fn is_last_row(&self) -> F {
        self.last
    }
    fn is_transition(&self) -> F {
        self.transition
    }
    fn assert_zero<I: Into<F>>(&mut self, x: I) {
        self.values.push(x.into());
    }
    fn public_values(&self) -> &[F] {
        self.public
    }
    fn periodic_values(&self) -> &[F] {
        self.periodic
    }
}

/// All constraint values of `air` at one (local, next) pair, in emission order
/// (Poseidon2 constraints first, then the glue).
#[allow(clippy::too_many_arguments)]
pub fn eval_constraints(
    air: &SpendAir,
    local: &[F],
    next: &[F],
    public: &[F],
    periodic: &[F],
    first: F,
    last: F,
    transition: F,
) -> Vec<F> {
    static EMPTY: [F; 0] = [];
    let mut b = CheckBuilder {
        local,
        next,
        empty: RowWindow::from_two_rows(&EMPTY, &EMPTY),
        public,
        periodic,
        first,
        last,
        transition,
        values: Vec::with_capacity(1024),
    };
    air.eval(&mut b);
    b.values
}

fn counts() -> (usize, usize) {
    use std::sync::OnceLock;
    static C: OnceLock<(usize, usize)> = OnceLock::new();
    *C.get_or_init(|| {
        let air = SpendAir::new();
        let z = vec![F::ZERO; WIDTH];
        let pvz = vec![F::ZERO; NUM_PV];
        let per = vec![F::ZERO; crate::layout::NUM_FLAGS];
        let total = eval_constraints(&air, &z, &z, &pvz, &per, F::ZERO, F::ZERO, F::ZERO).len();
        // the Poseidon2 sub-AIR alone
        let p2 = p3_poseidon2_air::Poseidon2Air::<F, p3_koala_bear::GenericPoseidon2LinearLayersKoalaBear, 24, 3, 0, 4, 23>::new(
            crate::air::round_constants(),
        );
        static EMPTY: [F; 0] = [];
        let zz = vec![F::ZERO; crate::layout::P2_COLS];
        let mut b = CheckBuilder {
            local: &zz,
            next: &zz,
            empty: RowWindow::from_two_rows(&EMPTY, &EMPTY),
            public: &pvz,
            periodic: &per,
            first: F::ZERO,
            last: F::ZERO,
            transition: F::ZERO,
            values: Vec::new(),
        };
        p2.eval(&mut b);
        let n_p2 = b.values.len();
        (n_p2, total - n_p2)
    })
}

/// Number of constraints of the Poseidon2 sub-AIR (they come first).
pub fn count_p2() -> usize {
    counts().0
}
/// Number of hand-written glue constraints.
pub fn count_glue() -> usize {
    counts().1
}

/// Indices (in emission order, Poseidon2 first) of the constraints a trace violates on any row.
/// `trace` is row-major, `N_ROWS x WIDTH`.
pub fn violated(air: &SpendAir, trace: &[F], public: &[F]) -> Vec<usize> {
    assert_eq!(trace.len(), N_ROWS * WIDTH);
    let table = air.periodic_table();
    let mut bad = vec![false; count_p2() + count_glue()];
    let mut per = vec![F::ZERO; table.len()];
    for r in 0..N_ROWS {
        let local = &trace[r * WIDTH..(r + 1) * WIDTH];
        let nr = (r + 1) % N_ROWS;
        let next = &trace[nr * WIDTH..(nr + 1) * WIDTH];
        for (j, col) in table.iter().enumerate() {
            per[j] = col[r];
        }
        let first = if r == 0 { F::ONE } else { F::ZERO };
        let last = if r == N_ROWS - 1 { F::ONE } else { F::ZERO };
        let vals = eval_constraints(air, local, next, public, &per, first, last, F::ONE - last);
        for (i, v) in vals.iter().enumerate() {
            if *v != F::ZERO {
                bad[i] = true;
            }
        }
    }
    bad.iter().enumerate().filter(|(_, b)| **b).map(|(i, _)| i).collect()
}

/// (constraint index, row) of every violation of a trace.
pub fn violated_at(air: &SpendAir, trace: &[F], public: &[F]) -> Vec<(usize, usize)> {
    assert_eq!(trace.len(), N_ROWS * WIDTH);
    let table = air.periodic_table();
    let mut out = Vec::new();
    let mut per = vec![F::ZERO; table.len()];
    for r in 0..N_ROWS {
        let local = &trace[r * WIDTH..(r + 1) * WIDTH];
        let nr = (r + 1) % N_ROWS;
        let next = &trace[nr * WIDTH..(nr + 1) * WIDTH];
        for (j, col) in table.iter().enumerate() {
            per[j] = col[r];
        }
        let first = if r == 0 { F::ONE } else { F::ZERO };
        let last = if r == N_ROWS - 1 { F::ONE } else { F::ZERO };
        let vals = eval_constraints(air, local, next, public, &per, first, last, F::ONE - last);
        for (i, v) in vals.iter().enumerate() {
            if *v != F::ZERO {
                out.push((i, r));
            }
        }
    }
    out
}
