//! Negative tests: every numbered check of FORMAT.md section 8, the malicious-prover cases,
//! public-input binding, and wire-level refusals. Run in release mode (debug builds of the
//! library's prover assert on a bad trace instead of producing a proof).
mod common;

use common::*;
use lathen_stark_v5::air::{SpendAir, glue_names};
use lathen_stark_v5::check;
use lathen_stark_v5::field::*;
use lathen_stark_v5::fixtures::{fixture, fixtures};
use lathen_stark_v5::layout::*;
use lathen_stark_v5::stark::*;
use lathen_stark_v5::statement::*;
use lathen_stark_v5::trace::{self, Raw};
use lathen_stark_v5::witness::*;
use p3_field::{Field, PrimeCharacteristicRing};

const SEED: [u8; 64] = [9u8; 64];

fn names_of(bad: &[usize]) -> Vec<String> {
    let g = glue_names();
    let p2 = check::count_p2();
    bad.iter().map(|i| if *i < p2 { format!("poseidon2#{i}") } else { g[*i - p2].clone() }).collect()
}

#[test]
fn every_fixture_proves_and_verifies() {
    let fx = fixtures();
    assert!(fx.valid.len() >= 25);
    let mut kinds = [0usize; 7];
    for f in &fx.valid {
        kinds[f.witness.statement.kind as usize] += 1;
        let bytes = f.witness.encode();
        let p = prove_with_seed(&bytes, &SEED).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        assert_eq!(p.journal, f.witness.statement.encode());
        let s = verify_journal(&p.journal, &p.proof).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        assert_eq!(s, f.witness.statement);
        // the hiding configuration is on: there is a randomisation commitment
        let proof = proof_from_bytes(&p.proof).unwrap();
        assert!(proof.commitments.random.is_some(), "not a hiding proof");
        assert!(proof.opened_values.random.is_some());
        assert_eq!(proof.degree_bits, PROOF_DEGREE_BITS);
    }
    assert!(kinds.iter().all(|k| *k >= 2), "{kinds:?}");
    // matched pairs: equal non-zero binding, roles [0, 1]
    for (a, b) in &fx.pairs {
        let (wa, wb) = (fixture(a), fixture(b));
        assert_eq!(wa.statement.exchange_binding, wb.statement.exchange_binding);
        assert!(!digest_is_zero(&wa.statement.exchange_binding));
        assert_eq!((wa.statement.role, wb.statement.role), (0, 1));
        assert_eq!(wa.statement.kind, wb.statement.kind);
    }
}

#[test]
fn proof_shape_is_the_same_for_every_kind() {
    let mut sizes = std::collections::BTreeSet::new();
    for f in fixtures().valid {
        let p = prove_with_seed(&f.witness.encode(), &SEED).unwrap();
        let proof = proof_from_bytes(&p.proof).unwrap();
        // structure (counts of everything) is fixed; the byte length varies only through the
        // variable-length integer encoding of field elements
        sizes.insert((
            proof.opened_values.trace_local.len(),
            proof.opened_values.quotient_chunks.len(),
            proof.degree_bits,
        ));
    }
    assert_eq!(sizes.len(), 1, "{sizes:?}");
}

#[test]
fn invalid_witnesses() {
    let air = SpendAir::new();
    let cases = witness_cases();
    let mut reasons = std::collections::BTreeMap::<&str, usize>::new();
    let mut p_only_accepted = Vec::new();
    let mut p_only_rejected = Vec::new();
    let mut count = [0usize; 3];
    for c in &cases {
        *reasons.entry(c.reason).or_default() += 1;
        let bytes = c.witness.encode();
        // 1. the native pre-check names the reason
        let got = check_witness(&bytes).err();
        assert_eq!(got, Some(c.reason), "{}", c.name);
        assert!(prove_with_seed(&bytes, &SEED).is_err(), "{}", c.name);
        let journal = c.witness.statement.encode();
        match c.class {
            Class::A => {
                count[0] += 1;
                // 2. with the pre-check bypassed: the statement itself is admissible ...
                validate_journal(&journal).unwrap_or_else(|e| panic!("{}: statement rejected ({e}), not a proof-level case", c.name));
                // ... the honest trace of this witness breaks a constraint ...
                let t = trace::honest_trace(&c.witness);
                let bad = check::violated(&air, &t, &c.witness.statement.public_values());
                assert!(!bad.is_empty(), "{}: trace satisfies every constraint", c.name);
                // ... and no accepted proof comes out
                match prove_witness_unchecked(&c.witness, &SEED) {
                    Err(_) => {}
                    Ok(p) => assert!(verify_journal(&p.journal, &p.proof).is_err(), "{}: FORGERY ACCEPTED", c.name),
                }
            }
            Class::V => {
                count[1] += 1;
                assert!(validate_journal(&journal).is_err(), "{}: statement validation accepted it", c.name);
                // whatever proof accompanies it, the verifier refuses
                if let Ok(p) = prove_witness_unchecked(&c.witness, &SEED) {
                    assert!(verify_journal(&p.journal, &p.proof).is_err(), "{}", c.name);
                }
            }
            Class::P => {
                count[2] += 1;
                let ok = validate_journal(&journal).is_ok()
                    && prove_witness_unchecked(&c.witness, &SEED).is_ok_and(|p| verify_journal(&p.journal, &p.proof).is_ok());
                if ok { p_only_accepted.push(c.name.clone()) } else { p_only_rejected.push(c.name.clone()) }
            }
        }
    }
    println!("invalid witnesses: {} (A {}, V {}, P {})", cases.len(), count[0], count[1], count[2]);
    println!("reasons reached: {reasons:?}");
    println!("pre-check-only cases whose proof verifies when the pre-check is bypassed: {p_only_accepted:?}");
    println!("pre-check-only cases that the proof also rejects: {p_only_rejected:?}");
    for r in [
        "noncanonical witness", "invalid domain", "invalid fee", "amount range", "ownership", "nullifier", "membership",
        "invalid dummy input", "repeated input", "invalid output", "output binding", "duplicate output", "empty spend",
        "issuance inputs", "issuance fee", "issuance identity", "issuance cap binding", "exchange terms", "exchange binding",
        "swap disclosure binding", "market terms", "recipient binding", "asset conservation",
    ] {
        assert!(reasons.contains_key(r), "reason not reached: {r}");
    }
    // the pre-check-only rules are exactly these (documented in FORMAT.md section 8)
    for n in &p_only_accepted {
        assert!(
            n.starts_with("invalid-dummy-input/index")
                || n.starts_with("invalid-dummy-input/path")
                || n.starts_with("noncanonical-witness/")
                || n.starts_with("amount-range/")
                || n.starts_with("ownership/other-owner/"),
            "unexpected pre-check-only acceptance: {n}"
        );
    }
}

#[test]
fn malicious_traces_are_rejected() {
    let air = SpendAir::new();
    let cases = handcrafted();
    let mut n = 0;
    for c in &cases {
        let t = c.trace();
        let bad = check::violated(&air, &t, &c.raw.pv);
        let accepted = stark_accepts(&air, &air, &t, &c.raw.pv);
        if c.name.starts_with("HONEST/") {
            assert!(bad.is_empty(), "{}: {:?}", c.name, names_of(&bad));
            assert!(accepted, "{}", c.name);
            continue;
        }
        n += 1;
        println!("{:55} violates {:?}", c.name, names_of(&bad));
        assert!(!bad.is_empty(), "{}: satisfies every constraint", c.name);
        assert!(!accepted, "{}: FORGERY ACCEPTED", c.name);
    }
    println!("{n} malicious traces rejected");
}

#[test]
fn every_public_input_is_bound() {
    let air = SpendAir::new();
    for name in ["transfer-with-change", "public-exchange-with-change-role1", "pool-buy-with-fee", "issuance-two-outputs"] {
        let w = fixture(name);
        let pv = w.statement.public_values();
        let proof = prove_raw(&air, trace::honest_trace(&w), &pv, &SEED, circuit_id()).unwrap();
        verify_raw(&air, &proof, &pv, circuit_id()).unwrap();
        for i in 0..NUM_PV {
            for delta in [F::ONE, -F::ONE] {
                let mut bad = pv.clone();
                bad[i] += delta;
                assert!(verify_raw(&air, &proof, &bad, circuit_id()).is_err(), "{name}: public input {i} is not bound");
            }
        }
        // wrong length
        assert!(verify_raw(&air, &proof, &pv[..NUM_PV - 1], circuit_id()).is_err());
        // another circuit / parameter identifier in the transcript
        let mut other = *circuit_id();
        other[0] ^= 1;
        assert!(verify_raw(&air, &proof, &pv, &other).is_err(), "transcript seed is not bound");
    }
}

#[test]
fn every_journal_byte_is_bound() {
    for name in ["transfer-with-change", "private-exchange-with-change-role0", "pool-sell-with-change", "launch-with-fee"] {
        let w = fixture(name);
        let p = prove_with_seed(&w.encode(), &SEED).unwrap();
        verify_journal(&p.journal, &p.proof).unwrap();
        for i in 0..JOURNAL_LEN {
            for bit in [0u8, 7] {
                let mut j = p.journal.clone();
                j[i] ^= 1 << bit;
                assert!(verify_journal(&j, &p.proof).is_err(), "{name}: journal byte {i} bit {bit} is not bound");
            }
        }
        // a proof of one statement does not verify another fixture's statement
        let other = fixture("merge-two-notes").statement.encode();
        assert!(verify_journal(&other, &p.proof).is_err());
    }
}

#[test]
fn replay_across_domains_fails() {
    // the same notes and keys under another genesis binding: every kind's proof is refused
    for f in fixtures().valid {
        let p = prove_with_seed(&f.witness.encode(), &SEED).unwrap();
        let mut s = f.witness.statement.clone();
        s.domain = lathen_stark_v5::fixtures::lab("another-genesis");
        assert!(verify_journal(&s.encode(), &p.proof).is_err(), "{}", f.name);
        let mut s = f.witness.statement.clone();
        s.chain = lathen_stark_v5::fixtures::lab("another-chain");
        assert!(verify_journal(&s.encode(), &p.proof).is_err(), "{}", f.name);
        let mut s = f.witness.statement.clone();
        s.expires += 1;
        assert!(verify_journal(&s.encode(), &p.proof).is_err(), "{}", f.name);
    }
}

#[test]
fn malformed_proofs_are_refused_without_panicking() {
    let w = fixture("transfer-with-change");
    let p = prove_with_seed(&w.encode(), &SEED).unwrap();
    let n = p.proof.len();
    let mut tried = 0;
    // bit flips spread over the whole proof
    let mut i = 0;
    while i < n {
        let mut b = p.proof.clone();
        b[i] ^= 1 << (i % 8);
        assert!(verify_journal(&p.journal, &b).is_err(), "flip at {i} accepted");
        tried += 1;
        i += 97;
    }
    for cut in [0usize, 1, 3, 4, 5, 100, n / 2, n - 1] {
        assert!(verify_journal(&p.journal, &p.proof[..cut]).is_err(), "truncation to {cut} accepted");
    }
    let mut b = p.proof.clone();
    b.push(0);
    assert!(verify_journal(&p.journal, &b).is_err(), "trailing byte accepted");
    assert!(verify_journal(&p.journal, &vec![0u8; MAX_PROOF_BYTES + 1]).is_err());
    assert!(verify_journal(&p.journal, b"LPV5").is_err());
    // pseudo-random garbage after the magic
    let mut g = b"LPV5".to_vec();
    let mut x = 1u32;
    for _ in 0..50_000 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        g.push((x >> 24) as u8);
    }
    assert!(verify_journal(&p.journal, &g).is_err());
    println!("{tried} bit flips refused");
    verify_journal(&p.journal, &p.proof).unwrap();
}

#[test]
fn proofs_are_randomised() {
    // same witness, different masking seeds: different proofs, both valid
    let w = fixture("transfer-with-change").encode();
    let a = prove_with_seed(&w, &[1u8; 64]).unwrap();
    let b = prove_with_seed(&w, &[2u8; 64]).unwrap();
    let a2 = prove_with_seed(&w, &[1u8; 64]).unwrap();
    assert_ne!(a.proof, b.proof);
    assert_eq!(a.proof, a2.proof, "proving is deterministic given the seed");
    assert_eq!(a.journal, b.journal);
    verify_journal(&a.journal, &a.proof).unwrap();
    verify_journal(&b.journal, &b.proof).unwrap();
    // the trace commitment and the opened values differ too (they are masked)
    let (pa, pb) = (proof_from_bytes(&a.proof).unwrap(), proof_from_bytes(&b.proof).unwrap());
    assert_ne!(pa.opened_values.trace_local, pb.opened_values.trace_local);
    assert_ne!(postcard::to_allocvec(&pa.commitments.trace).unwrap(), postcard::to_allocvec(&pb.commitments.trace).unwrap());
}

#[test]
fn wire_level_refusals() {
    let w = fixture("pool-buy-with-change");
    let bytes = w.encode();
    assert_eq!(bytes.len(), WITNESS_LEN);
    assert_eq!(check_witness(&bytes[..WITNESS_LEN - 1]).err(), Some("truncated wire"));
    assert_eq!(check_witness(&[]).err(), Some("truncated wire"));
    let mut b = bytes.clone();
    b.push(0);
    assert_eq!(check_witness(&b).err(), Some("trailing wire bytes"));
    for magic in [b"LWV4", b"LSV5", b"lwv5"] {
        let mut b = bytes.clone();
        b[..4].copy_from_slice(magic);
        assert_eq!(check_witness(&b).err(), Some("witness wire domain"));
    }
    for magic in [b"LSV4", b"LWV5"] {
        let mut b = bytes.clone();
        b[4..8].copy_from_slice(magic);
        assert_eq!(check_witness(&b).err(), Some("statement wire domain"));
    }
    for k in 7..=255u8 {
        let mut b = bytes.clone();
        b[4 + 8] = k;
        assert_eq!(check_witness(&b).err(), Some("noncanonical kind"));
    }
    for r in 2..=255u8 {
        let mut b = bytes.clone();
        b[4 + 9] = r;
        assert_eq!(check_witness(&b).err(), Some("noncanonical role"));
    }
    for i in [10usize, 11] {
        let mut b = bytes.clone();
        b[4 + i] = 1;
        assert_eq!(check_witness(&b).err(), Some("noncanonical statement"));
    }

    // every Digest field of the journal and of the witness: a limb equal to p, p + 1, 2^32 - 1
    let journal_digests = [20usize, 52, 84, 116, 148, 180, 212, 308, 348, 380, 412, 444, 484, 556, 604];
    let mut witness_digests: Vec<usize> = journal_digests.iter().map(|o| 4 + o).collect();
    for base in [672usize, 1868] {
        witness_digests.extend([base, base + 40, base + 72, base + 104, base + 136]);
        for l in 0..32 {
            witness_digests.push(base + 172 + 32 * l);
        }
    }
    for base in [3064usize, 3168] {
        witness_digests.extend([base, base + 40, base + 72]);
    }
    witness_digests.extend([3272, 3312, 3344, 3384, 3424, 3456, 3488, 3520, 3552]);
    for off in &witness_digests {
        for limb in [0usize, 7] {
            for v in [P, P + 1, u32::MAX] {
                let mut b = bytes.clone();
                b[off + 4 * limb..off + 4 * limb + 4].copy_from_slice(&v.to_le_bytes());
                assert_eq!(check_witness(&b).err(), Some("noncanonical field element"), "offset {off} limb {limb}");
            }
        }
    }
    // the same value written as x and as x + p is not accepted twice
    let journal = w.statement.encode();
    validate_journal(&journal).unwrap();
    for off in journal_digests {
        for limb in 0..8 {
            let at = off + 4 * limb;
            let x = u32::from_le_bytes(journal[at..at + 4].try_into().unwrap());
            for v in [P, u32::MAX].into_iter().chain(x.checked_add(P)) {
                let mut j = journal.clone();
                j[at..at + 4].copy_from_slice(&v.to_le_bytes());
                assert_eq!(validate_journal(&j).err(), Some("noncanonical field element"), "journal offset {off} limb {limb}");
            }
        }
    }
    // amounts above the maximum in the journal
    for off in [12usize, 340, 476, 516, 588, 596] {
        let mut j = journal.clone();
        j[off + 7] |= 0x80;
        assert_eq!(validate_journal(&j).err(), Some("amount range"), "journal offset {off}");
    }
    assert_eq!(validate_journal(&journal[..667]).err(), Some("truncated wire"));
    let mut j = journal.clone();
    j.push(0);
    assert_eq!(validate_journal(&j).err(), Some("trailing wire bytes"));

    // zero rules: each byte of each field that does not apply to the kind
    let spans: [(std::ops::Range<usize>, &[u8]); 7] = [
        (348..412, &[1]),          // issuance fields: only kind 1
        (412..444, &[2, 3]),       // exchange binding
        (444..524, &[3]),          // swap fields
        (524..596, &[4, 5, 6]),    // market_ref, value
        (596..668, &[4, 5]),       // min_out, recipient binding, market envelope
        (9..10, &[2, 3]),          // role
        (10..12, &[]),             // reserved
    ];
    let mut checked = 0;
    for f in fixtures().valid {
        let j = f.witness.statement.encode();
        validate_journal(&j).unwrap();
        for (span, kinds) in &spans {
            if kinds.contains(&f.witness.statement.kind) {
                continue;
            }
            for i in span.clone() {
                let mut b = j.clone();
                b[i] = 1;
                assert_eq!(validate_journal(&b).err(), Some("noncanonical statement"), "{} byte {i}", f.name);
                checked += 1;
            }
        }
    }
    println!("{checked} zero-rule bytes checked");
}

#[test]
fn statement_validation_matches_precheck() {
    // anything the pre-check accepts, statement validation accepts
    for f in fixtures().valid {
        f.witness.precheck().unwrap();
        validate_journal(&f.witness.statement.encode()).unwrap();
    }
    // public-only failures are refused by validation with a named reason
    let w = fixture("transfer-with-change");
    let mut s = w.statement.clone();
    s.nullifiers[1] = s.nullifiers[0];
    assert_eq!(validate_journal(&s.encode()).err(), Some("duplicate note"));
    let mut s = w.statement.clone();
    s.outputs[1] = s.outputs[0];
    assert_eq!(validate_journal(&s.encode()).err(), Some("duplicate output"));
    let _ = Raw::from_witness(&w);
}

// ------------------------------------------------------------------ the surviving mutant

/// `G2.k_bool#1` (k1 * (k1 - 1) = 0) survives constraint mutation. It is an equivalent mutant,
/// not a gap: on the last row (FIN = 1) the AIR has
///     G7.issuance_no_input:  k1 * NR = 0
///     G7.spend_has_input:    (1 - k1) * (NR - 1) * (NR - 2) = 0
/// If k1 is not 0 then NR = 0 by the first, and the second becomes 2 (1 - k1) = 0, so k1 = 1
/// (p is odd). Hence k1 is in {0, 1} in every satisfying trace, whatever the other selectors and
/// the rest of the trace are. Independently, the shipped verifier never builds a non-one-hot
/// selector vector: `public_values` derives k_0..k_6 from the decoded kind.
#[test]
fn k1_boolean_is_implied_by_the_final_row() {
    // 1. the algebra, over a sample of field elements (small integers of both signs, halves, large)
    let mut sample: Vec<F> = (-8i64..=8).map(fe).collect();
    sample.extend([F::TWO.inverse(), -F::TWO.inverse(), fe(123_456_789), -fe(987_654_321), fe(P as i64 - 2)]);
    for &k1 in &sample {
        let boolean = k1 == F::ZERO || k1 == F::ONE;
        for &nr in &sample {
            let g7a = k1 * nr;
            let g7b = (F::ONE - k1) * (nr - F::ONE) * (nr - F::TWO);
            if !boolean {
                assert!(g7a != F::ZERO || g7b != F::ZERO, "k1 = {k1}, NR = {nr} satisfies both final-row constraints");
            }
        }
    }
    // 2. in the real system: the AIR with G2.k_bool#1 removed still refuses a non-boolean k1, by G7
    let names = glue_names();
    let k = names.iter().position(|n| n == "G2.k_bool#1").unwrap();
    let mut mutant = SpendAir::new();
    mutant.mutant = Some(k);
    for (base, others) in [
        ("transfer-with-change", [0usize, 6]),
        ("issuance-two-outputs", [0, 6]),
        ("pool-buy-with-change", [4, 0]),
        ("private-exchange-with-change-role0", [2, 6]),
    ] {
        for extra in 0..3 {
            // k1 = 1 - m with m = 2 + extra other selectors set: every other k stays boolean and
            // the sum stays 1, so only k_bool#1 and the constraints that use k1 can notice
            let mut raw = Raw::from_witness(&fixture(base));
            for i in 0..7 {
                raw.pv[PV_K + i] = F::ZERO;
            }
            let mut set = vec![others[0], others[1]];
            for cand in [3usize, 5, 2, 4] {
                if set.len() >= 2 + extra {
                    break;
                }
                if !set.contains(&cand) {
                    set.push(cand);
                }
            }
            let mut kind = F::ZERO;
            for &i in &set {
                raw.pv[PV_K + i] = F::ONE;
                kind += F::from_u32(i as u32);
            }
            let k1 = F::ONE - F::from_u32(set.len() as u32);
            raw.pv[PV_K + 1] = k1;
            raw.pv[PV_KIND] = kind + k1;
            // whatever final input count the trace claims
            for nr in 0u32..4 {
                let mut ov = trace::Overrides::default();
                ov.late.push((ROW_FINAL, NR, F::from_u32(nr)));
                let t = trace::build_trace(&raw, &ov);
                let bad = names_of(&check::violated(&mutant, &t, &raw.pv));
                assert!(
                    bad.iter().any(|n| n.starts_with("G7.issuance_no_input") || n.starts_with("G7.spend_has_input")),
                    "{base} k1 = {k1} NR = {nr}: the final row did not refuse it ({bad:?})"
                );
            }
            let t = trace::build_trace(&raw, &trace::Overrides::default());
            assert!(!stark_accepts(&mutant, &mutant, &t, &raw.pv), "{base}: mutant accepted k1 = {k1}");
        }
    }
    // 3. the verifier's own public-input vector is one-hot for every admissible kind
    for f in fixtures().valid {
        let pv = f.witness.statement.public_values();
        let ks: Vec<F> = (0..7).map(|i| pv[PV_K + i]).collect();
        assert_eq!(ks.iter().filter(|x| **x == F::ONE).count(), 1);
        assert!(ks.iter().all(|x| *x == F::ZERO || *x == F::ONE));
        assert_eq!(ks[f.witness.statement.kind as usize], F::ONE);
    }
}

// ------------------------------------------------------------------ public-input binding, field by field

/// Every journal field, changed after proving to another value that still passes statement
/// validation, makes `verify` fail in the proof check (not in validation). Covers the opaque
/// fields bound by the transcript only as well as those tied to the witness by a constraint.
#[test]
fn every_journal_field_is_bound_by_the_proof() {
    use lathen_stark_v5::fixtures::lab;
    type M = fn(&mut Statement);
    let cases: Vec<(&str, &str, M)> = vec![
        ("kind", "pool-buy-with-change", |s| s.kind = 5),
        ("kind", "pool-sell-with-change", |s| s.kind = 4),
        ("kind", "public-exchange-with-change-role0", |s| {
            s.kind = 2;
            s.swap_asset_a = ZERO_DIGEST;
            s.swap_amount_a = 0;
            s.swap_asset_b = ZERO_DIGEST;
            s.swap_amount_b = 0;
        }),
        ("role", "private-exchange-with-change-role0", |s| s.role = 1),
        ("role", "public-exchange-with-change-role1", |s| s.role = 0),
        ("expires", "transfer-with-change", |s| s.expires += 1),
        ("expires", "private-exchange-with-change-role1", |s| s.expires -= 1),
        ("chain", "transfer-with-change", |s| s.chain = lab("other-chain")),
        ("chain", "issuance-two-outputs", |s| s.chain = lab("other-chain")),
        ("domain", "transfer-with-change", |s| s.domain = lab("other-domain")),
        ("domain", "public-exchange-with-change-role0", |s| s.domain = lab("other-domain")),
        ("root", "transfer-with-change", |s| s.root = lab("other-root")),
        ("root", "merge-two-notes", |s| s.root[7] += F::ONE),
        ("nullifiers[0]", "transfer-with-change", |s| s.nullifiers[0][0] += F::ONE),
        ("nullifiers[1]", "transfer-with-change", |s| s.nullifiers[1][5] += F::ONE),
        ("outputs[0]", "transfer-with-change", |s| s.outputs[0][3] += F::ONE),
        ("outputs[1]", "private-exchange-with-change-role1", |s| s.outputs[1][0] += F::ONE),
        ("envelopes[0]", "transfer-with-change", |s| s.envelopes[0][31] ^= 1),
        ("envelopes[1]", "pool-buy-with-change", |s| s.envelopes[1][0] ^= 0x80),
        ("fee_asset", "transfer-with-fee-other-asset", |s| s.fee_asset = lab("other-fee-asset")),
        ("fee_amount", "transfer-with-fee-other-asset", |s| s.fee_amount -= 1),
        ("fee_amount", "transfer-with-fee-same-asset", |s| s.fee_amount += 1),
        ("fee_asset", "transfer-with-change", |s| {
            s.fee_asset = lathen_stark_v5::hash::native_asset_id();
            s.fee_amount = 1;
        }),
        ("issuance_asset", "issuance-two-outputs", |s| s.issuance_asset[1] += F::ONE),
        ("issuance_cap", "issuance-two-outputs", |s| s.issuance_cap[2] += F::ONE),
        ("exchange_binding", "private-exchange-with-change-role1", |s| s.exchange_binding[4] += F::ONE),
        ("exchange_binding", "public-exchange-with-change-role0", |s| s.exchange_binding = lab("b")),
        ("swap_asset_a", "public-exchange-with-change-role0", |s| s.swap_asset_a[0] += F::ONE),
        ("swap_amount_a", "public-exchange-with-change-role0", |s| s.swap_amount_a += 1),
        ("swap_asset_b", "public-exchange-with-change-role1", |s| s.swap_asset_b[6] += F::ONE),
        ("swap_amount_b", "public-exchange-with-change-role1", |s| s.swap_amount_b -= 1),
        ("market_ref", "pool-buy-with-change", |s| s.market_ref[5] ^= 1),
        ("market_ref", "launch-with-fee", |s| s.market_ref[0] ^= 1),
        ("value_asset", "pool-sell-with-change", |s| s.value_asset[3] += F::ONE),
        ("value_asset", "launch-with-fee", |s| s.value_asset = lab("other-fee-asset")),
        ("value_amount", "pool-buy-with-change", |s| s.value_amount += 1),
        ("value_amount", "launch-with-fee", |s| s.value_amount -= 1),
        ("min_out", "pool-buy-with-change", |s| s.min_out += 1),
        ("min_out", "pool-sell-with-change", |s| s.min_out = 1),
        ("recipient_binding", "pool-buy-with-change", |s| s.recipient_binding[7] += F::ONE),
        ("market_envelope", "pool-sell-with-change", |s| s.market_envelope[17] ^= 4),
    ];
    let mut proofs = std::collections::BTreeMap::new();
    let mut covered = std::collections::BTreeSet::new();
    for (field, base, f) in &cases {
        let w = fixture(base);
        let p = proofs.entry(*base).or_insert_with(|| prove_with_seed(&w.encode(), &SEED).unwrap());
        let mut s = w.statement.clone();
        f(&mut s);
        assert_ne!(s, w.statement, "{field} on {base}: no change");
        let j = s.encode();
        validate_journal(&j).unwrap_or_else(|e| panic!("{field} on {base}: the changed statement is not admissible ({e})"));
        let e = verify_journal(&j, &p.proof).err().unwrap_or_else(|| panic!("{field} on {base}: NOT BOUND, the proof still verifies"));
        assert!(e.starts_with("invalid proof"), "{field} on {base}: refused by '{e}', expected the proof check");
        covered.insert(*field);
    }
    // version is pinned to 5 by statement validation; every other field is covered
    let all = [
        "kind", "role", "expires", "chain", "domain", "root", "nullifiers[0]", "nullifiers[1]", "outputs[0]", "outputs[1]",
        "envelopes[0]", "envelopes[1]", "fee_asset", "fee_amount", "issuance_asset", "issuance_cap", "exchange_binding",
        "swap_asset_a", "swap_amount_a", "swap_asset_b", "swap_amount_b", "market_ref", "value_asset", "value_amount",
        "min_out", "recipient_binding", "market_envelope",
    ];
    for f in all {
        assert!(covered.contains(f), "field {f} not covered");
    }
    let w = fixture("transfer-with-change");
    for v in [4u32, 6, 0, u32::MAX] {
        let mut s = w.statement.clone();
        s.version = v;
        assert_eq!(validate_journal(&s.encode()).err(), Some("invalid domain"));
    }
    println!("{} field changes refused by the proof check; {} fields covered", cases.len(), covered.len());
}
