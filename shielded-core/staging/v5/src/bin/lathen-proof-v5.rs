//! Proof host for statement v5.
//!
//!   lathen-proof-v5 prove      stdin: witness JSON            -> proof, journal, statement
//!   lathen-proof-v5 verify     stdin: {"proof", "journal"}    -> verified / refusal
//!   lathen-proof-v5 check      stdin: witness JSON            -> pre-check only (not a proof)
//!   lathen-proof-v5 validate   stdin: {"journal"}             -> statement validation only
//!   lathen-proof-v5 info                                      -> circuit id, parameters, security
//!
//! One JSON document on stdout. Exit code 0 on success, 1 on a refusal, 2 on a usage error.
use std::io::Read;
use std::time::Instant;

use lathen_stark_v5::json::*;
use lathen_stark_v5::layout::{N_ROWS, NUM_PV, WIDTH};
use lathen_stark_v5::stark::*;
use lathen_stark_v5::statement::validate_journal;
use lathen_stark_v5::witness::check_witness;
use serde_json::{Value, json};

fn refuse(reason: &str) -> ! {
    println!("{}", json!({"ok": false, "verified": false, "error": reason}));
    std::process::exit(1)
}

fn stdin_json() -> Value {
    let mut s = String::new();
    // bounded: a witness or a proof document is well below 4 MiB
    if std::io::stdin().take(4 << 20).read_to_string(&mut s).is_err() {
        refuse("unreadable input");
    }
    serde_json::from_str(&s).unwrap_or_else(|_| refuse("malformed JSON"))
}

fn info() -> Value {
    let sec = security_report();
    json!({
        "status": "STAGED CANDIDATE, NOT ACTIVATED",
        "statementVersion": 5,
        "circuitId": circuit_id_hex(),
        "parameterSet": PARAMETER_SET,
        "library": LIBRARY,
        "field": "KoalaBear p = 2^31 - 2^24 + 1",
        "challengeField": "degree-4 extension",
        "hashInProof": "Poseidon2 KoalaBear width 24 (library constants)",
        "commitments": "Keccak-256 Merkle trees, salted leaves; Keccak-256 challenger",
        "pcs": "HidingFriPcs",
        "fri": {"logBlowup": LOG_BLOWUP, "queries": NUM_QUERIES, "queryPowBits": QUERY_POW_BITS, "foldingArityLog": MAX_LOG_ARITY,
                 "randomCodewords": NUM_RANDOM_CODEWORDS, "saltElements": SALT_ELEMS},
        "trace": {"rows": N_ROWS, "columns": WIDTH, "publicInputs": NUM_PV,
                   "poseidon2Constraints": lathen_stark_v5::check::count_p2(), "glueConstraints": lathen_stark_v5::check::count_glue(),
                   "maxConstraintDegree": sec.max_constraint_degree},
        "securityBits": {"conjectured": sec.conjectured_bits, "legacyEthStark": sec.legacy_bits, "proven": sec.proven_bits},
        "journalBytes": 668, "witnessBytes": 3584, "maxProofBytes": MAX_PROOF_BYTES,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: lathen-proof-v5 prove|verify|check|validate|info");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "info" => println!("{}", info()),
        "prove" | "check" => {
            let v = stdin_json();
            let bytes = witness_bytes_from_json(&v).unwrap_or_else(|e| refuse(&e));
            // native pre-check: a named reason before any proving
            let w = check_witness(&bytes).unwrap_or_else(|r| refuse(r));
            if args[1] == "check" {
                println!(
                    "{}",
                    json!({"ok": true, "notAProof": true, "journal": hex(&w.statement.encode()),
                           "statement": statement_to_json(&w.statement), "circuitId": circuit_id_hex()})
                );
                return;
            }
            let mut seed = [0u8; 64];
            if getrandom::fill(&mut seed).is_err() {
                refuse("no operating-system randomness");
            }
            let t = Instant::now();
            let p = prove_with_seed(&bytes, &seed).unwrap_or_else(|e| refuse(&e));
            let prove_ms = t.elapsed().as_secs_f64() * 1e3;
            // never hand out a proof this build would not accept
            let t = Instant::now();
            if verify_journal(&p.journal, &p.proof).is_err() {
                refuse("internal error: proof does not verify");
            }
            let verify_ms = t.elapsed().as_secs_f64() * 1e3;
            println!(
                "{}",
                json!({"ok": true, "proof": b64_encode(&p.proof), "journal": hex(&p.journal),
                       "statement": statement_to_json(&w.statement), "circuitId": circuit_id_hex(),
                       "metrics": {"proveMs": prove_ms, "verifyMs": verify_ms, "proofBytes": p.proof.len(),
                                    "traceRows": N_ROWS, "traceColumns": WIDTH}})
            );
        }
        "verify" => {
            let v = stdin_json();
            let o = v.as_object().unwrap_or_else(|| refuse("expected an object"));
            if o.len() != 2 || !o.contains_key("proof") || !o.contains_key("journal") {
                refuse("expected exactly the fields proof and journal");
            }
            let proof = o["proof"].as_str().map(b64_decode).unwrap_or_else(|| refuse("proof: expected base64")).unwrap_or_else(|e| refuse(&e));
            let journal = o["journal"].as_str().map(unhex).unwrap_or_else(|| refuse("journal: expected hex")).unwrap_or_else(|e| refuse(&e));
            match verify_journal(&journal, &proof) {
                Ok(s) => println!(
                    "{}",
                    json!({"ok": true, "verified": true, "statement": statement_to_json(&s), "journal": hex(&journal), "circuitId": circuit_id_hex()})
                ),
                Err(e) => refuse(&e),
            }
        }
        "validate" => {
            let v = stdin_json();
            let o = v.as_object().unwrap_or_else(|| refuse("expected an object"));
            if o.len() != 1 || !o.contains_key("journal") {
                refuse("expected exactly the field journal");
            }
            let journal = o["journal"].as_str().map(unhex).unwrap_or_else(|| refuse("journal: expected hex")).unwrap_or_else(|e| refuse(&e));
            match validate_journal(&journal) {
                Ok(s) => println!("{}", json!({"ok": true, "notAProof": true, "statement": statement_to_json(&s)})),
                Err(r) => refuse(r),
            }
        }
        _ => {
            eprintln!("usage: lathen-proof-v5 prove|verify|check|validate|info");
            std::process::exit(2);
        }
    }
}
