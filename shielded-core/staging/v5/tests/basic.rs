use lathen_stark_v5::air::SpendAir;
use lathen_stark_v5::fixtures::fixtures;
use lathen_stark_v5::stark::*;
use lathen_stark_v5::witness::Witness;
use lathen_stark_v5::{check, layout, trace};

#[test]
fn program_is_sane() {
    layout::check_program();
    let r = security_report();
    println!("{r:?} p2={} glue={} id={}", check::count_p2(), check::count_glue(), circuit_id_hex());
    assert_eq!(r.max_constraint_degree, 3);
}

#[test]
fn fixtures_satisfy_every_constraint() {
    let air = SpendAir::new();
    for f in fixtures().valid {
        let bytes = f.witness.encode();
        let w = Witness::decode(&bytes).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        assert_eq!(w, f.witness);
        w.precheck().unwrap_or_else(|e| panic!("{}: {e}", f.name));
        w.statement.validate().unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let t = trace::honest_trace(&w);
        let bad = check::violated(&air, &t, &w.statement.public_values());
        assert!(bad.is_empty(), "{}: violated {bad:?}", f.name);
    }
}

#[test]
fn prove_and_verify_one() {
    let w = lathen_stark_v5::fixtures::fixture("transfer-with-change");
    let t0 = std::time::Instant::now();
    let p = prove_with_seed(&w.encode(), &[7u8; 64]).unwrap();
    let t1 = t0.elapsed();
    let t0 = std::time::Instant::now();
    verify_journal(&p.journal, &p.proof).unwrap();
    println!("prove {t1:?} verify {:?} proof {} bytes", t0.elapsed(), p.proof.len());
    let mut bad = p.journal.clone();
    bad[12] ^= 1;
    assert!(verify_journal(&bad, &p.proof).is_err());
}
