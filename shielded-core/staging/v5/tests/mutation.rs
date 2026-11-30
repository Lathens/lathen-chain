//! Mutation testing of the hand-written parts of the circuit.
//!
//! **Constraint mutants** (`constraint_mutation_score`): the AIR with one glue constraint
//! removed. A mutant is *killed* when there is a trace that violates only that constraint, the
//! real prover/verifier rejects it, and the mutant prover/verifier accepts it — i.e. removing
//! the constraint admits a forgery, and a test notices.
//!
//! **Program mutants** (`program_mutation_score`): the AIR with one entry of the fixed row
//! program changed (a flag cleared on one row, or one initial-capacity value changed). A mutant
//! is killed when a valid witness no longer satisfies it, or when it accepts a trace the real
//! AIR rejects (confirmed with the proof system).
//!
//! Candidate forgeries come from: the handcrafted malicious cases, the invalid witnesses, one
//! public input changed by one, and an exhaustive single-cell search (every input and glue cell
//! of every row of 16 base witnesses, changed before the row is hashed so that everything
//! downstream stays consistent), each with and without letting the prover re-choose the public
//! values it controls.
//!
//! Long-running: `cargo test --release --test mutation -- --ignored --nocapture`.
mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use lathen_stark_v5::air::{SpendAir, glue_names};
use lathen_stark_v5::check;
use lathen_stark_v5::field::F;
use lathen_stark_v5::fixtures::{fixture, fixtures};
use lathen_stark_v5::layout::*;
use lathen_stark_v5::trace::{Overrides, Raw, build_trace};
use p3_field::PrimeCharacteristicRing;

const BASES: [&str; 16] = [
    "transfer-dummy-input-first",
    "issuance-one-output",
    "pool-buy-with-change",
    "public-exchange-with-change-role0",
    "transfer-with-change",
    "merge-two-notes",
    "two-assets",
    "transfer-with-fee-other-asset",
    "issuance-two-outputs",
    "private-exchange-with-change-role0",
    "private-exchange-with-change-role1",
    "public-exchange-with-change-role1",
    "public-exchange-three-assets-role0",
    "pool-buy-with-fee",
    "pool-sell-with-change",
    "launch-with-fee",
];

#[derive(Clone, Debug)]
enum Cand {
    /// index into the special cases
    Special(usize),
    /// public input `i` of base `b` plus one
    Pv { b: usize, i: usize, rechoose: bool },
    /// one cell of base `b` overridden before its row is hashed
    Cell { b: usize, row: usize, col: usize, v: F, rechoose: bool },
}

struct Pool {
    raws: Vec<Raw>,
    specials: Vec<Case>,
    /// (candidate, violations under the real AIR as (constraint, row))
    cands: Vec<(Cand, Vec<(usize, usize)>)>,
}

impl Pool {
    fn describe(&self, c: &Cand) -> String {
        match c {
            Cand::Special(i) => self.specials[*i].name.clone(),
            Cand::Pv { b, i, rechoose } => {
                format!("public input {i} + 1: {}{}", BASES[*b], if *rechoose { ", public values re-chosen" } else { "" })
            }
            Cand::Cell { b, row, col, rechoose, .. } => {
                format!("single cell: {} row {row} column {col}{}", BASES[*b], if *rechoose { ", public values re-chosen" } else { "" })
            }
        }
    }

    fn realize(&self, c: &Cand) -> (Vec<F>, Vec<F>) {
        match c {
            Cand::Special(i) => (self.specials[*i].trace(), self.specials[*i].raw.pv.clone()),
            Cand::Pv { b, i, rechoose } => {
                let mut raw = self.raws[*b].clone();
                raw.pv[*i] += F::ONE;
                let t = if *rechoose { refresh_pv(&mut raw, &Overrides::default()) } else { build_trace(&raw, &Overrides::default()) };
                (t, raw.pv)
            }
            Cand::Cell { b, row, col, v, rechoose } => {
                let mut raw = self.raws[*b].clone();
                let mut ov = Overrides::default();
                ov.early.insert((*row, *col), *v);
                let t = if *rechoose { refresh_pv(&mut raw, &ov) } else { build_trace(&raw, &ov) };
                (t, raw.pv)
            }
        }
    }

    fn build() -> Self {
        let air = SpendAir::new();
        let raws: Vec<Raw> = BASES.iter().map(|n| Raw::from_witness(&fixture(n))).collect();
        let honest: Vec<Vec<F>> = raws.iter().map(|r| build_trace(r, &Overrides::default())).collect();
        for (r, t) in raws.iter().zip(&honest) {
            assert!(check::violated(&air, t, &r.pv).is_empty());
        }
        let mut specials: Vec<Case> = handcrafted().into_iter().chain(isolating()).filter(|c| !c.name.starts_with("HONEST/")).collect();
        for c in witness_cases() {
            specials.push(Case { name: format!("invalid witness: {}", c.name), raw: Raw::from_witness(&c.witness), ov: Overrides::default() });
        }
        let mut list: Vec<Cand> = (0..specials.len()).map(Cand::Special).collect();
        for b in 0..BASES.len() {
            for i in 0..NUM_PV {
                for rechoose in [false, true] {
                    list.push(Cand::Pv { b, i, rechoose });
                }
            }
        }
        let cols: Vec<usize> = (P2_IN..P2_IN + 24).chain(BIT..WIDTH).collect();
        for b in 0..BASES.len() {
            for row in 0..N_ROWS {
                for &col in &cols {
                    let cur = honest[b][row * WIDTH + col];
                    let mut values = vec![cur + F::ONE];
                    if cur != F::ZERO {
                        values.push(F::ZERO);
                    }
                    if (BIT..W).contains(&col) && cur != F::TWO {
                        values.push(F::TWO);
                    }
                    for v in values {
                        for rechoose in [false, true] {
                            list.push(Cand::Cell { b, row, col, v, rechoose });
                        }
                    }
                }
            }
        }
        let mut pool = Pool { raws, specials, cands: Vec::new() };
        let out: Mutex<Vec<(usize, Vec<(usize, usize)>)>> = Mutex::new(Vec::new());
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..threads() {
                s.spawn(|| {
                    let air = SpendAir::new();
                    let mut local = Vec::new();
                    loop {
                        let j = next.fetch_add(64, Ordering::Relaxed);
                        if j >= list.len() {
                            break;
                        }
                        for (k, c) in list.iter().enumerate().skip(j).take(64) {
                            let (t, pv) = pool.realize(c);
                            // a re-chosen variant that changed no public value duplicates the plain one
                            if let Cand::Cell { b, rechoose: true, .. } = c {
                                if pv == pool.raws[*b].pv {
                                    continue;
                                }
                            }
                            let v = check::violated_at(&air, &t, &pv);
                            if !v.is_empty() {
                                local.push((k, v));
                            }
                        }
                    }
                    out.lock().unwrap().extend(local);
                });
            }
        });
        let mut found = out.into_inner().unwrap();
        found.sort_by_key(|(k, _)| *k);
        pool.cands = found.into_iter().map(|(k, v)| (list[k].clone(), v)).collect();
        println!("candidate forgeries: {} tried, {} rejected by the real constraints", list.len(), pool.cands.len());
        pool
    }
}

fn threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16)
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[test]
#[ignore]
fn constraint_mutation_score() {
    let p2 = check::count_p2();
    let n_glue = check::count_glue();
    let names = glue_names();
    assert_eq!(names.len(), n_glue);
    let pool = Pool::build();

    // glue constraint -> first candidate that violates only it
    let mut isolating: BTreeMap<usize, usize> = BTreeMap::new();
    for (j, (_, v)) in pool.cands.iter().enumerate() {
        let k0 = v[0].0;
        if k0 >= p2 && v.iter().all(|(k, _)| *k == k0) {
            isolating.entry(k0 - p2).or_insert(j);
        }
    }
    println!("{} of {n_glue} glue constraints have an isolating trace", isolating.len());

    // confirm with the proof system: real rejects, mutant accepts
    let results: Mutex<BTreeMap<usize, (bool, bool, bool)>> = Mutex::new(BTreeMap::new());
    let keys: Vec<usize> = isolating.keys().copied().collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads() {
            s.spawn(|| {
                let real = SpendAir::new();
                loop {
                    let j = next.fetch_add(1, Ordering::Relaxed);
                    if j >= keys.len() {
                        break;
                    }
                    let k = keys[j];
                    let (trace, pv) = pool.realize(&pool.cands[isolating[&k]].0);
                    let mut mutant = SpendAir::new();
                    mutant.mutant = Some(k);
                    let native_mutant_ok = check::violated(&mutant, &trace, &pv).is_empty();
                    let real_accepts = stark_accepts(&real, &real, &trace, &pv);
                    let mutant_accepts = stark_accepts(&mutant, &mutant, &trace, &pv);
                    results.lock().unwrap().insert(k, (native_mutant_ok, real_accepts, mutant_accepts));
                }
            });
        }
    });
    let results = results.into_inner().unwrap();

    let mut killed = Vec::new();
    let mut survivors = Vec::new();
    let mut anomalies = Vec::new();
    for k in 0..n_glue {
        match results.get(&k) {
            Some((true, false, true)) => killed.push(k),
            Some(r) => anomalies.push((k, *r)),
            None => survivors.push(k),
        }
    }
    println!("\nCONSTRAINT MUTATION: {} glue constraints, {} killed, {} surviving, {} anomalies", n_glue, killed.len(), survivors.len(), anomalies.len());
    println!("score: {:.1} %", 100.0 * killed.len() as f64 / n_glue as f64);
    for k in &survivors {
        println!("  SURVIVOR {}", names[*k]);
    }
    for (k, r) in &anomalies {
        println!("  ANOMALY {k}: {} (mutant satisfies natively, real accepts, mutant accepts) = {r:?}", names[*k]);
    }
    if let Ok(dir) = std::env::var("V5_RESULTS") {
        let mut s = String::from("{\n");
        s += &format!("  \"glue_constraints\": {n_glue},\n  \"killed\": {},\n  \"surviving\": {},\n  \"anomalies\": {},\n", killed.len(), survivors.len(), anomalies.len());
        s += &format!("  \"candidates_rejected_by_real_constraints\": {},\n", pool.cands.len());
        s += &format!("  \"survivors\": [{}],\n", survivors.iter().map(|k| format!("\"{}\"", names[*k])).collect::<Vec<_>>().join(", "));
        s += "  \"killed_by\": {\n";
        let lines: Vec<String> = killed
            .iter()
            .map(|k| format!("    \"{}\": \"{}\"", names[*k], json_escape(&pool.describe(&pool.cands[isolating[k]].0))))
            .collect();
        s += &lines.join(",\n");
        s += "\n  }\n}\n";
        std::fs::write(format!("{dir}/mutation-constraints.json"), s).unwrap();
    }
    assert!(anomalies.is_empty(), "a real verifier accepted a violating trace, or a mutant did not accept its forgery");
    let surviving_names: Vec<&str> = survivors.iter().map(|k| names[*k].as_str()).collect();
    assert_eq!(surviving_names, EXPECTED_CONSTRAINT_SURVIVORS, "survivor list changed");
}

/// Constraint mutants known to survive.
///
/// `G2.k_bool#1` (k1 boolean) is an *equivalent* mutant: the two final-row constraints
/// `G7.issuance_no_input` (k1 * NR = 0) and `G7.spend_has_input` ((1 - k1)(NR - 1)(NR - 2) = 0)
/// force k1 into {0, 1} on their own, so no trace can violate only it. Proven and tested in
/// `negative.rs::k1_boolean_is_implied_by_the_final_row`.
const EXPECTED_CONSTRAINT_SURVIVORS: &[&str] = &["G2.k_bool#1"];

#[test]
#[ignore]
fn program_mutation_score() {
    let pool = Pool::build();
    // candidates whose violations all sit on one row, by that row
    let mut by_row: Vec<Vec<usize>> = vec![Vec::new(); N_ROWS];
    for (j, (_, v)) in pool.cands.iter().enumerate() {
        let r0 = v[0].1;
        if v.iter().all(|(_, r)| *r == r0) {
            by_row[r0].push(j);
        }
    }
    // mutants: every non-zero program entry cleared (a start row loses its IV too), and every
    // initial-capacity value changed by one
    let mut mutants: Vec<(usize, Fl, i64, String)> = Vec::new();
    for r in 0..N_ROWS {
        let f = flags_of(r);
        for &fl in ALL_FLAGS {
            let v = f[fl as usize];
            if v == 0 {
                continue;
            }
            if fl == Fl::IVV {
                mutants.push((r, fl, v + 1, format!("row {r} ({:?}): IVV {v} -> {}", row_op(r), v + 1)));
            } else {
                mutants.push((r, fl, 0, format!("row {r} ({:?}): {} cleared", row_op(r), FLAG_NAMES[fl as usize])));
            }
        }
    }
    let honest: Vec<(Vec<F>, Vec<F>)> = fixtures()
        .valid
        .iter()
        .map(|f| {
            let raw = Raw::from_witness(&f.witness);
            (build_trace(&raw, &Overrides::default()), raw.pv)
        })
        .collect();

    #[derive(Clone)]
    enum Outcome {
        RejectsValid,
        AcceptsForgery(String),
        Survives,
        Anomaly(String),
    }
    let results: Mutex<Vec<(usize, Outcome)>> = Mutex::new(Vec::new());
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads() {
            s.spawn(|| {
                let real = SpendAir::new();
                loop {
                    let j = next.fetch_add(1, Ordering::Relaxed);
                    if j >= mutants.len() {
                        break;
                    }
                    let (r, fl, v, _) = &mutants[j];
                    let mut mutant = SpendAir::new().with_program_entry(*r, *fl, *v);
                    if *fl == Fl::ST {
                        mutant = mutant.with_program_entry(*r, Fl::IVV, 0);
                    }
                    let outcome = if honest.iter().any(|(t, pv)| !check::violated(&mutant, t, pv).is_empty()) {
                        Outcome::RejectsValid
                    } else {
                        let mut o = Outcome::Survives;
                        for &c in &by_row[*r] {
                            let (t, pv) = pool.realize(&pool.cands[c].0);
                            if check::violated(&mutant, &t, &pv).is_empty() {
                                let real_accepts = stark_accepts(&real, &real, &t, &pv);
                                let mutant_accepts = stark_accepts(&mutant, &mutant, &t, &pv);
                                o = if !real_accepts && mutant_accepts {
                                    Outcome::AcceptsForgery(pool.describe(&pool.cands[c].0))
                                } else {
                                    Outcome::Anomaly(format!("real accepts {real_accepts}, mutant accepts {mutant_accepts}"))
                                };
                                break;
                            }
                        }
                        o
                    };
                    results.lock().unwrap().push((j, outcome));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by_key(|(j, _)| *j);
    let (mut rv, mut af, mut sv, mut an) = (0, 0, Vec::new(), Vec::new());
    for (j, o) in &results {
        match o {
            Outcome::RejectsValid => rv += 1,
            Outcome::AcceptsForgery(_) => af += 1,
            Outcome::Survives => sv.push(mutants[*j].3.clone()),
            Outcome::Anomaly(a) => an.push(format!("{}: {a}", mutants[*j].3)),
        }
    }
    println!(
        "\nPROGRAM MUTATION: {} mutants; killed {} ({} reject a valid witness, {} accept a forgery); {} surviving; {} anomalies",
        mutants.len(),
        rv + af,
        rv,
        af,
        sv.len(),
        an.len()
    );
    println!("score: {:.1} %", 100.0 * (rv + af) as f64 / mutants.len() as f64);
    for s in &sv {
        println!("  SURVIVOR {s}");
    }
    for s in &an {
        println!("  ANOMALY {s}");
    }
    if let Ok(dir) = std::env::var("V5_RESULTS") {
        let mut s = String::from("{\n");
        s += &format!(
            "  \"mutants\": {},\n  \"killed_rejects_valid_witness\": {rv},\n  \"killed_accepts_forgery\": {af},\n  \"surviving\": {},\n  \"anomalies\": {},\n",
            mutants.len(),
            sv.len(),
            an.len()
        );
        s += &format!("  \"survivors\": [{}],\n", sv.iter().map(|x| format!("\"{}\"", json_escape(x))).collect::<Vec<_>>().join(", "));
        s += "  \"forgeries\": {\n";
        let lines: Vec<String> = results
            .iter()
            .filter_map(|(j, o)| match o {
                Outcome::AcceptsForgery(d) => Some(format!("    \"{}\": \"{}\"", json_escape(&mutants[*j].3), json_escape(d))),
                _ => None,
            })
            .collect();
        s += &lines.join(",\n");
        s += "\n  }\n}\n";
        std::fs::write(format!("{dir}/mutation-program.json"), s).unwrap();
    }
    assert!(an.is_empty());
    assert_eq!(sv.iter().map(|s| s.as_str()).collect::<Vec<_>>(), EXPECTED_PROGRAM_SURVIVORS, "survivor list changed");
}

/// Program mutants known to survive.
const EXPECTED_PROGRAM_SURVIVORS: &[&str] = &[];

/// Under-constraint audit: which single cells can be changed (everything downstream recomputed,
/// public inputs untouched) with every constraint still satisfied? Each such cell must be a
/// value the prover is entitled to choose. The list is printed for review and written to
/// results/free-cells.json.
#[test]
#[ignore]
fn free_cell_audit() {
    let col_name = |c: usize| -> String {
        match c {
            c if c < 8 => "X".into(),
            c if c < 16 => "Y".into(),
            c if c < 24 => "C".into(),
            c if (BIT..SEL).contains(&c) => "BIT".into(),
            c if (SEL..W).contains(&c) => "SEL".into(),
            c if (W..T).contains(&c) => "W".into(),
            c if (T..R).contains(&c) => "T".into(),
            c if (R..ACC).contains(&c) => "R".into(),
            c if (ACC..RL).contains(&c) => "ACC".into(),
            c if c == RL => "RL".into(),
            _ => "NR".into(),
        }
    };
    let col_start = |c: usize| -> usize {
        match c {
            c if c < 8 => X,
            c if c < 16 => Y,
            c if c < 24 => C,
            c if (BIT..SEL).contains(&c) => BIT,
            c if (SEL..W).contains(&c) => SEL,
            c if (W..T).contains(&c) => W,
            c if (T..R).contains(&c) => T,
            c if (R..ACC).contains(&c) => R,
            c if (ACC..RL).contains(&c) => ACC,
            c => c,
        }
    };
    let cols: Vec<usize> = (P2_IN..P2_IN + 24).chain(BIT..WIDTH).collect();
    // class -> base -> offsets (within the column group) found free
    let all: Mutex<BTreeMap<String, BTreeMap<String, std::collections::BTreeSet<usize>>>> = Mutex::new(BTreeMap::new());
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
    for _ in 0..threads() {
    s.spawn(|| {
    let air = SpendAir::new();
    loop {
        let bi = next.fetch_add(1, Ordering::Relaxed);
        if bi >= BASES.len() {
            break;
        }
        let base = BASES[bi];
        let w = fixture(base);
        let raw = Raw::from_witness(&w);
        let honest = build_trace(&raw, &Overrides::default());
        let mut free: BTreeMap<String, std::collections::BTreeSet<usize>> = BTreeMap::new();
        for row in 0..N_ROWS {
            let op = match row_op(row) {
                RowOp::Merkle(i, _) => format!("Merkle(input {i}, {})", if w.inputs[i].note.amount > 0 { "real" } else { "dummy" }),
                RowOp::Owner(i) | RowOp::NullA(i) | RowOp::NullB(i) => {
                    format!("{:?} {}", row_op(row), if w.inputs[i].note.amount > 0 { "real" } else { "dummy" })
                }
                RowOp::BindA(s) | RowOp::BindB(s) | RowOp::LeafA(s) | RowOp::LeafB(s) if s < 2 => {
                    format!("{:?} {}", row_op(row), if w.inputs[s].note.amount > 0 { "real" } else { "dummy" })
                }
                RowOp::Idle => "Idle".into(),
                o => format!("{o:?}"),
            };
            for &col in &cols {
                let cur = honest[row * WIDTH + col];
                let mut ov = Overrides::default();
                ov.early.insert((row, col), cur + F::ONE);
                let t = build_trace(&raw, &ov);
                if check::violated(&air, &t, &raw.pv).is_empty() {
                    free.entry(format!("{op} / {}", col_name(col))).or_default().insert(col - col_start(col));
                }
            }
        }
        let mut a = all.lock().unwrap();
        for (k, offs) in free {
            a.entry(k).or_default().insert(base.to_string(), offs);
        }
    }
    });
    }
    });
    let all = all.into_inner().unwrap();
    let ranges = |s: &std::collections::BTreeSet<usize>| -> String {
        let v: Vec<usize> = s.iter().copied().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < v.len() {
            let mut j = i;
            while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
                j += 1;
            }
            out.push(if i == j { format!("{}", v[i]) } else { format!("{}-{}", v[i], v[j]) });
            i = j + 1;
        }
        out.join(",")
    };
    println!("FREE CELLS (changed by +1 with public inputs fixed, all constraints still satisfied):");
    let mut lines = Vec::new();
    for (k, per_base) in &all {
        let mut union = std::collections::BTreeSet::new();
        for offs in per_base.values() {
            union.extend(offs.iter().copied());
        }
        let bases: Vec<&str> = per_base.keys().map(|s| s.as_str()).collect();
        println!("  {k}[{}]   [{} of {} bases]", ranges(&union), bases.len(), BASES.len());
        lines.push(format!(
            "  \"{}\": {{\"bases\": {}, \"offsets\": \"{}\", \"base_names\": [{}]}}",
            json_escape(k),
            bases.len(),
            ranges(&union),
            bases.iter().map(|b| format!("\"{b}\"")).collect::<Vec<_>>().join(", ")
        ));
    }
    if let Ok(dir) = std::env::var("V5_RESULTS") {
        let s = format!("{{\n{}\n}}\n", lines.join(",\n"));
        std::fs::write(format!("{dir}/free-cells.json"), s).unwrap();
    }
}
