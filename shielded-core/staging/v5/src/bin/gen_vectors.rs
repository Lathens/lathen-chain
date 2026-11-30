//! Writes the JSON vectors for the JavaScript side into the directory given as argument 1:
//! valid.json, invalid.json, journals.json, pairs.json, pool.json, genesis.json, proofs.json.
//! Deterministic (proofs use fixed masking seeds: TEST VECTORS ONLY). Every secret is the byte
//! hash PB_255 of a public label.
#[path = "../../tests/common/mod.rs"]
mod common;

use common::{Class, witness_cases};
use lathen_stark_v5::field::*;
use lathen_stark_v5::fixtures::*;
use lathen_stark_v5::hash;
use lathen_stark_v5::json::*;
use lathen_stark_v5::stark::*;
use lathen_stark_v5::statement::*;
use lathen_stark_v5::witness::*;
use p3_field::PrimeField32;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const STATUS: &str = "STAGED CANDIDATE, NOT ACTIVATED. Synthetic vectors: every secret is PB_255 of a public label.";

fn th(tag: &str, data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([tag.len() as u8]);
    h.update(tag.as_bytes());
    h.update(data);
    h.finalize().into()
}

fn us(x: &[F]) -> Vec<u32> {
    x.iter().map(|v| v.as_canonical_u32()).collect()
}

fn write(dir: &str, name: &str, v: &Value) {
    std::fs::write(format!("{dir}/{name}"), serde_json::to_string_pretty(v).unwrap() + "\n").unwrap();
    println!("wrote {name}");
}

fn intermediate(w: &Witness) -> Value {
    let s = &w.statement;
    let inputs: Vec<Value> = w
        .inputs
        .iter()
        .map(|i| {
            let owner = hash::owner(&i.ask, &i.nk);
            let binding = hash::binding(&s.chain, &owner, &i.note.salt);
            let leaf = hash::leaf(&binding, &i.note.asset, i.note.amount);
            json!({
                "owner": dhex(&owner), "binding": dhex(&binding), "leaf": dhex(&leaf),
                "amount_limbs": us(&amount_limbs(i.note.amount).unwrap()),
                "nullifier": dhex(&hash::nullifier(&i.nk, &leaf, &s.chain)),
                "root_from_path": dhex(&hash::merkle_root(&leaf, i.index, &i.path)),
                "real": i.note.amount > 0,
            })
        })
        .collect();
    let outputs: Vec<Value> = w
        .outputs
        .iter()
        .map(|o| json!({"binding": dhex(&o.binding(&s.chain)), "leaf": dhex(&o.leaf(&s.chain)), "amount_limbs": us(&amount_limbs(o.amount).unwrap())}))
        .collect();
    let mut v = json!({"inputs": inputs, "outputs": outputs});
    if s.kind == 1 {
        v["issuance_asset"] = json!(dhex(&hash::asset_id(&s.chain, &w.issuance_secret)));
        v["issuance_cap"] = json!(dhex(&hash::cap(&w.issuance_salt, &s.issuance_asset, w.issuance_supply)));
    }
    if s.kind == 2 || s.kind == 3 {
        let t = w.exchange_terms();
        v["exchange_preimage"] = json!(us(&hash::exchange_preimage(&t)));
        v["exchange_binding"] = json!(dhex(&hash::exchange_binding(&t)));
        v["outputs_role0"] = json!([dhex(&t.out_r0[0]), dhex(&t.out_r0[1])]);
        v["outputs_role1"] = json!([dhex(&t.out_r1[0]), dhex(&t.out_r1[1])]);
    }
    if s.kind == 4 || s.kind == 5 {
        v["recipient_binding"] = json!(dhex(&hash::binding(&s.chain, &w.recipient_owner, &w.recipient_salt)));
    }
    v
}

/// Model of the ledger's pairing rules (FORMAT.md section 10, rule 7): for vectors only.
fn pair_rule(a: &Statement, b: &Statement) -> Result<(), &'static str> {
    if a.kind != b.kind || (a.kind != 2 && a.kind != 3) {
        return Err("pair kinds");
    }
    if (a.role, b.role) != (0, 1) {
        return Err("pair roles");
    }
    if digest_is_zero(&a.exchange_binding) || a.exchange_binding != b.exchange_binding {
        return Err("pair binding");
    }
    if a.expires != b.expires {
        return Err("pair expiry");
    }
    if (a.swap_asset_a, a.swap_amount_a, a.swap_asset_b, a.swap_amount_b) != (b.swap_asset_a, b.swap_amount_a, b.swap_asset_b, b.swap_amount_b) {
        return Err("pair disclosure");
    }
    Ok(())
}

fn main() {
    let dir = std::env::args().nth(1).expect("output directory");
    let fx = fixtures();
    let get = |n: &str| fx.valid.iter().find(|f| f.name == n).unwrap().witness.clone();

    // ------------------------------------------------------------ valid.json
    let valid: Vec<Value> = fx
        .valid
        .iter()
        .map(|f| {
            let w = &f.witness;
            let bytes = w.encode();
            check_witness(&bytes).unwrap();
            json!({
                "name": f.name,
                "kind": w.statement.kind,
                "role": w.statement.role,
                "witness_hex": hex(&bytes),
                "journal_hex": hex(&w.statement.encode()),
                "journal": statement_to_json(&w.statement),
                "witness": witness_to_json(w),
                "public_inputs": us(&w.statement.public_values()),
                "intermediate": intermediate(w),
                "trace_sha256": trace_digest(&bytes).unwrap(),
                "transaction_id_single": hex(&th("Lathen/v5/transaction", &w.statement.encode())),
            })
        })
        .collect();
    write(&dir, "valid.json", &json!({"status": STATUS, "circuit_id": circuit_id_hex(), "count": valid.len(), "vectors": valid}));

    // ------------------------------------------------------------ invalid.json
    let cases = witness_cases();
    let invalid: Vec<Value> = cases
        .iter()
        .map(|c| {
            let bytes = c.witness.encode();
            assert_eq!(check_witness(&bytes).err(), Some(c.reason), "{}", c.name);
            let journal = c.witness.statement.encode();
            json!({
                "name": c.name,
                "expected": c.reason,
                "enforced_by": match c.class { Class::A => "proof", Class::V => "statement validation", Class::P => "pre-check only" },
                "statement_validation": validate_journal(&journal).err().unwrap_or("ok"),
                "witness_hex": hex(&bytes),
            })
        })
        .collect();
    write(
        &dir,
        "invalid.json",
        &json!({
            "status": STATUS,
            "comment": "expected = the reason of the native witness pre-check. enforced_by: 'proof' = with the pre-check bypassed no accepted proof exists (the journal itself is admissible); 'statement validation' = the verifier refuses the journal (reason in statement_validation); 'pre-check only' = witness hygiene.",
            "count": invalid.len(),
            "vectors": invalid,
        }),
    );

    // ------------------------------------------------------------ journals.json
    let mut accepted = Vec::new();
    for n in [
        "issuance-two-outputs", "transfer-with-change", "transfer-with-fee-other-asset", "private-exchange-with-change-role1",
        "public-exchange-three-assets-role0", "pool-buy-with-fee", "pool-sell-all", "launch-with-fee", "launch-zero-fee",
    ] {
        let s = get(n).statement;
        accepted.push(json!({"name": n, "journal_hex": hex(&s.encode()), "journal": statement_to_json(&s), "public_inputs": us(&s.public_values())}));
    }
    let mut rejected: Vec<Value> = Vec::new();
    let mut rej = |name: String, j: Vec<u8>| {
        let reason = validate_journal(&j).err().unwrap_or_else(|| panic!("{name} is accepted"));
        rejected.push(json!({"name": name, "journal_hex": hex(&j), "expected": reason}));
    };
    let base = get("pool-buy-with-change").statement.encode();
    rej("truncated-667".into(), base[..667].to_vec());
    rej("empty".into(), vec![]);
    rej("trailing-byte".into(), [base.clone(), vec![0]].concat());
    for m in [b"LSV4", b"LWV5"] {
        let mut j = base.clone();
        j[..4].copy_from_slice(m);
        rej(format!("magic-{}", String::from_utf8_lossy(m)), j);
    }
    for k in [7u8, 8, 255] {
        let mut j = base.clone();
        j[8] = k;
        rej(format!("kind-{k}"), j);
    }
    for r in [2u8, 255] {
        let mut j = base.clone();
        j[9] = r;
        rej(format!("role-{r}"), j);
    }
    for off in [20usize, 52, 84, 116, 148, 180, 212, 308, 348, 380, 412, 444, 484, 556, 604] {
        for (limb, v) in [(0usize, P), (7, u32::MAX)] {
            let mut j = base.clone();
            j[off + 4 * limb..off + 4 * limb + 4].copy_from_slice(&v.to_le_bytes());
            rej(format!("noncanonical-limb-offset{off}-limb{limb}"), j);
        }
    }
    for off in [12usize, 340, 476, 516, 588, 596] {
        let mut j = base.clone();
        j[off + 7] |= 0x80;
        rej(format!("amount-above-max-offset{off}"), j);
    }
    for (n, i) in [("reserved-10", 10usize), ("reserved-11", 11), ("role-with-pool-kind", 9), ("issuance-asset-in-pool", 348), ("issuance-cap-in-pool", 411), ("exchange-binding-in-pool", 412), ("swap-field-in-pool", 476)] {
        let mut j = base.clone();
        j[i] = 1;
        rej(format!("zero-rule-{n}"), j);
    }
    let t = get("transfer-with-change").statement.encode();
    for (n, i) in [("market-ref-in-spend", 524usize), ("value-asset-in-spend", 556), ("value-amount-in-spend", 588), ("min-out-in-spend", 596), ("recipient-binding-in-spend", 604), ("market-envelope-in-spend", 667)] {
        let mut j = t.clone();
        j[i] = 1;
        rej(format!("zero-rule-{n}"), j);
    }
    let l = get("launch-with-fee").statement.encode();
    for (n, i) in [("min-out-in-launch", 596usize), ("recipient-binding-in-launch", 604), ("market-envelope-in-launch", 640)] {
        let mut j = l.clone();
        j[i] = 1;
        rej(format!("zero-rule-{n}"), j);
    }
    // refusal order (FORMAT.md 8.1): journals with two faults, the first by that order wins
    {
        let mut order = |name: &str, j: Vec<u8>, want: &str| {
            assert_eq!(validate_journal(&j).err(), Some(want), "{name}");
            rej(format!("order/{name}"), j);
        };
        let mut j = base.clone();
        j[10] = 1; // reserved
        j[52..56].copy_from_slice(&P.to_le_bytes()); // domain limb 0 = p
        order("limb-before-reserved", j, "noncanonical field element");
        let mut j = base.clone();
        j[348] = 1; // issuance field in a pool kind (zero rule)
        j[596 + 7] |= 0x80; // min_out above the maximum
        order("amount-before-zero-rule", j, "amount range");
        let mut j = base.clone();
        j[12 + 7] |= 0x80; // expires above the maximum (offset 12)
        j[20..24].copy_from_slice(&u32::MAX.to_le_bytes()); // chain limb (offset 20)
        order("first-field-by-offset", j, "amount range");
        let mut j = base.clone();
        j[9] = 3; // role
        j[8] = 9; // kind
        order("kind-before-role", j, "noncanonical kind");
        let mut s = get("pool-buy-with-change").statement;
        s.version = 4;
        s.fee_amount = 3; // invalid fee as well
        s.nullifiers[1] = s.nullifiers[0];
        order("domain-before-fee-and-duplicate", s.encode(), "invalid domain");
        let mut s = get("pool-buy-with-change").statement;
        s.outputs[1] = s.outputs[0];
        s.envelopes[0] = [0; 32];
        s.min_out = 0;
        order("envelope-before-duplicate-output-and-market", s.encode(), "output binding");
        let mut s = get("pool-buy-with-change").statement;
        s.market_envelope = [0; 32];
        s.min_out = 0;
        order("market-terms-before-recipient", s.encode(), "market terms");
    }
    for c in cases.iter().filter(|c| c.class == Class::V) {
        rej(format!("validation/{}", c.name), c.witness.statement.encode());
    }
    {
        let mut s = get("transfer-with-change").statement;
        s.nullifiers[1] = s.nullifiers[0];
        rej("validation/duplicate-nullifier".into(), s.encode());
        let mut s = get("transfer-with-change").statement;
        s.outputs[1] = s.outputs[0];
        rej("validation/duplicate-output".into(), s.encode());
    }
    write(&dir, "journals.json", &json!({"status": STATUS, "accepted": accepted, "rejected": rejected}));

    // ------------------------------------------------------------ pairs.json
    let mut matched = Vec::new();
    for (a, b) in &fx.pairs {
        let (wa, wb) = (get(a), get(b));
        pair_rule(&wa.statement, &wb.statement).unwrap();
        let (ja, jb) = (wa.statement.encode(), wb.statement.encode());
        let t = wa.exchange_terms();
        matched.push(json!({
            "role0": a, "role1": b,
            "journal_role0": hex(&ja), "journal_role1": hex(&jb),
            "exchange_binding": dhex(&wa.statement.exchange_binding),
            "preimage": us(&hash::exchange_preimage(&t)),
            "terms": {
                "chain": dhex(&t.chain), "domain": dhex(&t.domain), "kind": t.kind, "expires": t.expires.to_string(),
                "asset_a": dhex(&t.asset_a), "amount_a": t.amount_a.to_string(), "asset_b": dhex(&t.asset_b), "amount_b": t.amount_b.to_string(),
                "nonce": dhex(&t.nonce),
                "outputs_role0": [dhex(&t.out_r0[0]), dhex(&t.out_r0[1])], "outputs_role1": [dhex(&t.out_r1[0]), dhex(&t.out_r1[1])],
            },
            "transaction_id": hex(&th("Lathen/v5/transaction", &[ja, jb].concat())),
        }));
    }
    let mut unmatched = Vec::new();
    let mut un = |name: &str, a: &Statement, b: &Statement| {
        let reason = pair_rule(a, b).err().unwrap_or_else(|| panic!("{name} pairs"));
        unmatched.push(json!({"name": name, "journal_role0": hex(&a.encode()), "journal_role1": hex(&b.encode()), "expected": reason}));
    };
    let s = |n: &str| get(n).statement;
    un("halves-of-different-deals", &s("private-exchange-with-change-role0"), &s("private-exchange-exact-role1"));
    un("same-role-twice", &s("private-exchange-with-change-role0"), &s("private-exchange-with-change-role0"));
    un("roles-reversed", &s("private-exchange-with-change-role1"), &s("private-exchange-with-change-role0"));
    un("private-with-public", &s("private-exchange-with-change-role0"), &s("public-exchange-with-change-role1"));
    un("two-transfers", &s("transfer-with-change"), &s("merge-two-notes"));
    un("public-halves-of-different-deals", &s("public-exchange-with-change-role0"), &s("public-exchange-three-assets-role1"));
    un("exchange-with-transfer", &s("private-exchange-with-change-role0"), &s("transfer-with-change"));
    write(
        &dir,
        "pairs.json",
        &json!({
            "status": STATUS,
            "comment": "Pairing is a ledger rule (FORMAT.md section 10, rule 7). 'expected' names of unmatched pairs come from the vector generator's model, not from the proof library.",
            "matched": matched, "unmatched": unmatched,
        }),
    );

    // ------------------------------------------------------------ pool.json
    let xlh = hash::native_asset_id();
    let tok = fx.world.asset("token");
    let mut intents = Vec::new();
    for (name, asset_out, amounts) in [
        ("pool-buy-with-change", tok, vec![31_945_788u64, 31_000_000, 1, MAX_AMOUNT]),
        ("pool-buy-exact", tok, vec![1u64, 7_986_447]),
        ("pool-sell-with-change", xlh, vec![12u64, 13, 1 << 21, (1 << 42) + 5]),
        ("pool-sell-all", xlh, vec![MAX_AMOUNT]),
        ("pool-buy-with-fee", tok, vec![2u64, 15_972_894_000]),
    ] {
        let w = get(name);
        let st = &w.statement;
        let nk = lab(&format!("{}/nk", if name == "pool-sell-all" { "bob" } else { "alice" }));
        let ask = lab(&format!("{}/ask", if name == "pool-sell-all" { "bob" } else { "alice" }));
        assert_eq!(hash::owner(&ask, &nk), w.recipient_owner);
        let settlements: Vec<Value> = amounts
            .iter()
            .map(|a| {
                let leaf = hash::leaf(&st.recipient_binding, &asset_out, *a);
                // the recipient's view: an ordinary note (asset_out, amount, owner, salt)
                let note = Note { asset: asset_out, amount: *a, owner: w.recipient_owner, salt: w.recipient_salt };
                assert_eq!(note.leaf(&st.chain), leaf);
                json!({
                    "amount_out": a.to_string(),
                    "admissible": *a >= st.min_out,
                    "asset_out": dhex(&asset_out),
                    "ledger_created_leaf": dhex(&leaf),
                    "appended_leaves_in_order": [dhex(&st.outputs[0]), dhex(&st.outputs[1]), dhex(&leaf)],
                    "recipient_note": {"asset": dhex(&asset_out), "amount": a.to_string(), "owner": dhex(&w.recipient_owner), "salt": dhex(&w.recipient_salt)},
                    "recipient_nullifier": dhex(&hash::nullifier(&nk, &leaf, &st.chain)),
                })
            })
            .collect();
        intents.push(json!({
            "name": name, "kind": st.kind, "journal_hex": hex(&st.encode()),
            "pool_id": hex(&st.market_ref), "value_asset": dhex(&st.value_asset), "value_amount": st.value_amount.to_string(),
            "min_out": st.min_out.to_string(), "expires": st.expires.to_string(), "recipient_binding": dhex(&st.recipient_binding),
            "recipient_owner": dhex(&w.recipient_owner), "recipient_salt": dhex(&w.recipient_salt), "recipient_nk": dhex(&nk),
            "settlements": settlements,
        }));
    }
    // the ledger-created note of the first intent, appended and then spent by its owner
    let spend_created = {
        let w = get("pool-buy-with-change");
        let mut world = fx.world.clone();
        let amount = 31_945_788u64;
        let leaf = hash::leaf(&w.statement.recipient_binding, &tok, amount);
        let base = 4_000u32;
        for (i, l) in [w.statement.outputs[0], w.statement.outputs[1], leaf].iter().enumerate() {
            world.tree.set(base + i as u32, *l);
        }
        let note = Note { asset: tok, amount, owner: w.recipient_owner, salt: w.recipient_salt };
        let owned = Owned { note, ask: lab("alice/ask"), nk: lab("alice/nk"), index: base + 2 };
        let sw = world.witness(
            "spend-created",
            KIND_SPEND,
            [world.input(&owned), world.dummy_input("spend-created")],
            [world.out("bob", "sc/0", tok, 31_000_000), world.out("alice", "sc/1", tok, 945_788)],
        );
        check_witness(&sw.encode()).unwrap();
        json!({
            "comment": "the three leaves of pool-buy-with-change (amount_out 31945788) appended at positions 4000..4002; the recipient spends the ledger-created note as an ordinary input",
            "positions": [base, base + 1, base + 2],
            "root_after_append": dhex(&world.tree.root()),
            "witness_hex": hex(&sw.encode()),
            "journal_hex": hex(&sw.statement.encode()),
        })
    };
    write(
        &dir,
        "pool.json",
        &json!({
            "status": STATUS,
            "comment": "Settlement amounts are examples chosen here, not market-model output: the proof binds the intent only. ledger_created_leaf = H_3(recipient_binding, asset_out, amount_out). Pool ids are label-derived stand-ins.",
            "token_asset": dhex(&tok), "native_asset": dhex(&xlh),
            "intents": intents, "spend_of_ledger_created_note": spend_created,
            "launch": {"name": "launch-with-fee", "journal_hex": hex(&get("launch-with-fee").statement.encode())},
        }),
    );

    // ------------------------------------------------------------ genesis.json
    {
        let mut world = World::new("lathen-v5-genesis-example");
        let amounts: [u64; 4] = [50_000_000_000_000_000, 30_000_000_000_000_000, 19_999_999_999_999_999, 1];
        assert_eq!(amounts.iter().sum::<u64>(), 100_000_000_000_000_000);
        let ask = lab("treasury/ask");
        let nk = lab("treasury/nk");
        let owner = hash::owner(&ask, &nk);
        let mut notes = Vec::new();
        let mut roots = Vec::new();
        let mut owned = Vec::new();
        for (i, a) in amounts.iter().enumerate() {
            let salt = lab(&format!("treasury/genesis-salt/{i}"));
            let binding = hash::binding(&world.chain, &owner, &salt);
            let leaf = hash::leaf(&binding, &xlh, *a);
            world.tree.set(i as u32, leaf);
            roots.push(dhex(&world.tree.root()));
            notes.push(json!({"position": i, "amount": a.to_string(), "binding": dhex(&binding), "leaf": dhex(&leaf), "salt_TEST_ONLY": dhex(&salt)}));
            owned.push(Owned { note: Note { asset: xlh, amount: *a, owner, salt }, ask, nk, index: i as u32 });
        }
        let sw = world.witness(
            "genesis-spend",
            KIND_SPEND,
            [world.input(&owned[1]), world.dummy_input("genesis-spend")],
            [world.out("bob", "g/0", xlh, 2_500_000_000_000), world.out("alice", "g/1", xlh, amounts[1] - 2_500_000_000_000)],
        );
        check_witness(&sw.encode()).unwrap();
        write(
            &dir,
            "genesis.json",
            &json!({
                "status": STATUS,
                "comment": "Genesis leaves are computed by the ledger from public (asset, amount, binding): leaf = H_3(binding, NATIVE_ASSET_ID, amount). They occupy positions 0..n-1.",
                "chain": dhex(&world.chain), "domain": dhex(&world.domain),
                "native_asset_id": dhex(&xlh), "total": "100000000000000000",
                "treasury_owner": dhex(&owner),
                "notes": notes,
                "root_after_each_append": roots,
                "empty_root": dhex(&hash::empty_subtrees()[hash::DEPTH]),
                "spend_of_genesis_note_1": {"witness_hex": hex(&sw.encode()), "journal_hex": hex(&sw.statement.encode())},
            }),
        );
    }

    // ------------------------------------------------------------ proofs.json
    {
        let mut proofs = Vec::new();
        for (i, n) in ["transfer-with-change", "issuance-two-outputs", "private-exchange-with-change-role0", "public-exchange-with-change-role1", "pool-buy-with-change", "launch-with-fee"].iter().enumerate() {
            let w = get(n);
            let seed = [0x40 + i as u8; 64];
            let p = prove_with_seed(&w.encode(), &seed).unwrap();
            verify_journal(&p.journal, &p.proof).unwrap();
            proofs.push(json!({"name": n, "seed_hex_TEST_ONLY": hex(&seed), "journal_hex": hex(&p.journal), "proof_base64": b64_encode(&p.proof), "proof_bytes": p.proof.len()}));
        }
        // refusals: (journal, proof) pairs that must not verify
        let w = get("transfer-with-change");
        let p = prove_with_seed(&w.encode(), &[0x40; 64]).unwrap();
        let mut bad = Vec::new();
        let mut add = |name: &str, journal: Vec<u8>, proof: Vec<u8>| {
            let e = verify_journal(&journal, &proof).err().unwrap_or_else(|| panic!("{name} verifies"));
            bad.push(json!({"name": name, "journal_hex": hex(&journal), "proof_base64": b64_encode(&proof), "native_reason": e}));
        };
        let mut j = p.journal.clone();
        j[12] ^= 1;
        add("journal-expiry-changed", j, p.proof.clone());
        let mut j = p.journal.clone();
        j[180] ^= 1;
        add("journal-output-changed", j, p.proof.clone());
        let mut j = p.journal.clone();
        j[244] ^= 1;
        add("journal-envelope-hash-changed", j, p.proof.clone());
        let mut j = p.journal.clone();
        j[52] ^= 1;
        add("journal-domain-changed", j, p.proof.clone());
        add("journal-of-another-statement", get("merge-two-notes").statement.encode(), p.proof.clone());
        let mut q = p.proof.clone();
        let mid = q.len() / 2;
        q[mid] ^= 0x10;
        add("proof-bit-flipped", p.journal.clone(), q);
        add("proof-truncated", p.journal.clone(), p.proof[..p.proof.len() - 1].to_vec());
        add("proof-trailing-byte", p.journal.clone(), [p.proof.clone(), vec![0]].concat());
        add("proof-empty", p.journal.clone(), vec![]);
        // a proof produced (pre-check bypassed) for a witness that inflates: must not verify
        let inflating = cases.iter().find(|c| c.name == "conservation/inflation-1/transfer-with-change").unwrap();
        if let Ok(fp) = prove_witness_unchecked(&inflating.witness, &[0x51; 64]) {
            add("inflation-proof-from-bypassed-precheck", fp.journal, fp.proof);
        }
        write(
            &dir,
            "proofs.json",
            &json!({
                "status": STATUS,
                "comment": "Proofs made with fixed masking seeds: test vectors only (a predictable seed removes zero knowledge). valid entries must verify; invalid entries must be refused.",
                "circuit_id": circuit_id_hex(), "parameter_set": PARAMETER_SET,
                "valid": proofs, "invalid": bad,
            }),
        );
    }
}
