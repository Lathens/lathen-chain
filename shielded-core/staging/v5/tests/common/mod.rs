//! Shared test machinery: invalid witnesses with their expected pre-check reason, and the
//! malicious-prover harness (inconsistent traces fed straight to the prover).
#![allow(dead_code)]

use lathen_stark_v5::air::SpendAir;
use lathen_stark_v5::field::*;
use lathen_stark_v5::fixtures::{Fixtures, World, fixtures, lab};
use lathen_stark_v5::hash;
use lathen_stark_v5::layout::*;
use lathen_stark_v5::stark::{circuit_id, prove_raw, verify_raw};
use lathen_stark_v5::trace::{Overrides, Raw, RawAmount, build_trace};
use lathen_stark_v5::witness::*;
use p3_field::{Field, PrimeCharacteristicRing};

pub fn fe(v: i64) -> F {
    if v >= 0 { F::from_u32(v as u32) } else { -F::from_u32((-v) as u32) }
}

/// Does the proof system accept this trace? `prover` builds the proof, `verifier` checks it
/// (they differ only in the mutation harness).
pub fn stark_accepts(prover: &SpendAir, verifier: &SpendAir, trace: &[F], pv: &[F]) -> bool {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match prove_raw(prover, trace.to_vec(), pv, &[3u8; 64], circuit_id()) {
            Ok(p) => verify_raw(verifier, &p, pv, circuit_id()).is_ok(),
            Err(_) => false,
        }
    }));
    r.unwrap_or(false)
}

// ------------------------------------------------------------------ invalid witnesses

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// enforced by the proof: with the pre-check bypassed, no accepted proof
    A,
    /// enforced by the verifier's statement validation
    V,
    /// pre-check only (witness hygiene)
    P,
}

pub struct WCase {
    pub name: String,
    pub witness: Witness,
    pub reason: &'static str,
    pub class: Class,
}

pub fn rebind(w: &mut Witness) {
    w.statement.exchange_binding = hash::exchange_binding(&w.exchange_terms());
}

pub fn witness_cases() -> Vec<WCase> {
    let fx: Fixtures = fixtures();
    let world: &World = &fx.world;
    let get = |n: &str| fx.valid.iter().find(|f| f.name == n).unwrap().witness.clone();
    let mut out: Vec<WCase> = Vec::new();
    let mut add = |name: &str, reason: &'static str, class: Class, w: Witness| {
        out.push(WCase { name: name.to_string(), witness: w, reason, class })
    };
    let other = lab("some-other-value");
    let xlh = hash::native_asset_id();
    let tok = world.asset("token");

    // ---- 5 noncanonical witness (pre-check only) ----
    for (n, f) in [
        ("issuance_secret", (|w: &mut Witness| w.issuance_secret = lab("x")) as fn(&mut Witness)),
        ("issuance_supply", |w| w.issuance_supply = 5),
        ("issuance_salt", |w| w.issuance_salt = lab("x")),
        ("terms.nonce", |w| w.terms.nonce = lab("x")),
        ("terms.amount_a", |w| w.terms.amount_a = 1),
        ("terms.asset_b", |w| w.terms.asset_b = lab("x")),
        ("terms.counter_outputs", |w| w.terms.counter_outputs[1] = lab("x")),
        ("recipient_owner", |w| w.recipient_owner = lab("x")),
        ("recipient_salt", |w| w.recipient_salt = lab("x")),
    ] {
        let mut w = get("transfer-with-change");
        f(&mut w);
        add(&format!("noncanonical-witness/{n}"), "noncanonical witness", Class::P, w);
    }
    {
        let mut w = get("issuance-two-outputs");
        w.recipient_salt = lab("x");
        add("noncanonical-witness/issuance-recipient", "noncanonical witness", Class::P, w);
        let mut w = get("pool-buy-with-change");
        w.terms.amount_b = 9;
        add("noncanonical-witness/pool-terms", "noncanonical witness", Class::P, w);
    }

    // ---- 6 invalid domain (V) ----
    for (n, f) in [
        ("version-4", (|w: &mut Witness| w.statement.version = 4) as fn(&mut Witness)),
        ("version-6", |w| w.statement.version = 6),
        ("chain-zero", |w| w.statement.chain = ZERO_DIGEST),
        ("domain-zero", |w| w.statement.domain = ZERO_DIGEST),
        ("expires-zero", |w| w.statement.expires = 0),
    ] {
        for base in ["transfer-with-change", "private-exchange-with-change-role0"] {
            let mut w = get(base);
            f(&mut w);
            add(&format!("invalid-domain/{n}/{base}"), "invalid domain", Class::V, w);
        }
    }

    // ---- 7 invalid fee (V) ----
    {
        let mut w = get("transfer-with-change");
        w.statement.fee_amount = 5;
        add("invalid-fee/amount-without-asset", "invalid fee", Class::V, w);
        let mut w = get("transfer-with-change");
        w.statement.fee_asset = xlh;
        add("invalid-fee/asset-without-amount", "invalid fee", Class::V, w);
    }

    // ---- 8 amount range ----
    // The trace carries amounts as 63 bits, so an out-of-range witness amount cannot be
    // expressed at all; the honest builder keeps the low 63 bits. These cases only document the
    // pre-check; the in-proof range attack is in `handcrafted`.
    {
        let mut w = get("transfer-with-change");
        w.outputs[0].amount |= 1 << 63;
        add("amount-range/output", "amount range", Class::P, w);
        let mut w = get("transfer-with-change");
        w.inputs[0].note.amount |= 1 << 63;
        add("amount-range/input", "amount range", Class::P, w);
        let mut w = get("issuance-two-outputs");
        w.issuance_supply |= 1 << 63;
        add("amount-range/supply", "amount range", Class::P, w);
        let mut w = get("private-exchange-with-change-role0");
        w.terms.amount_a |= 1 << 63;
        add("amount-range/terms", "amount range", Class::P, w);
        let mut w = get("pool-buy-with-change");
        w.statement.value_amount |= 1 << 63;
        add("amount-range/value", "amount range", Class::V, w);
        let mut w = get("pool-buy-with-change");
        w.statement.min_out = u64::MAX;
        add("amount-range/min-out", "amount range", Class::V, w);
        let mut w = get("transfer-with-fee-same-asset");
        w.statement.fee_amount |= 1 << 63;
        add("amount-range/fee", "amount range", Class::V, w);
        let mut w = get("transfer-with-change");
        w.statement.expires = 1 << 63;
        add("amount-range/expires", "amount range", Class::V, w);
    }

    // ---- 9 ownership / nullifier / membership / dummy ----
    for base in ["transfer-with-change", "merge-two-notes", "pool-sell-with-change"] {
        let mut w = get(base);
        w.inputs[0].ask = other;
        add(&format!("ownership/other-ask/{base}"), "ownership", Class::A, w);
        let mut w = get(base);
        w.inputs[0].nk = other;
        add(&format!("ownership/other-nk/{base}"), "ownership", Class::A, w);
        let mut w = get(base);
        w.inputs[0].note.owner = other;
        // the trace never reads an input note's `owner` field: it recomputes the owner from the
        // keys, so this witness still proves the true statement (pre-check only)
        add(&format!("ownership/other-owner/{base}"), "ownership", Class::P, w);
        let mut w = get(base);
        w.statement.nullifiers[0] = other;
        add(&format!("nullifier/changed-0/{base}"), "nullifier", Class::A, w);
        let mut w = get(base);
        w.statement.nullifiers[1][3] += F::ONE;
        add(&format!("nullifier/changed-1/{base}"), "nullifier", Class::A, w);
        // a nullifier computed from another key (the note still belongs to the first key)
        let mut w = get(base);
        let leaf = w.inputs[0].note.leaf(&w.statement.chain);
        w.statement.nullifiers[0] = hash::nullifier(&other, &leaf, &w.statement.chain);
        add(&format!("nullifier/other-key/{base}"), "nullifier", Class::A, w);
        // another chain in the nullifier
        let mut w = get(base);
        w.statement.nullifiers[0] = hash::nullifier(&w.inputs[0].nk, &leaf, &other);
        add(&format!("nullifier/other-chain/{base}"), "nullifier", Class::A, w);
        // a different nullifier key with a consistent owner: the note is not in the tree
        let mut w = get(base);
        w.inputs[0].nk = other;
        w.inputs[0].note.owner = hash::owner(&w.inputs[0].ask, &other);
        world.refresh(&mut w);
        add(&format!("membership/other-nk-consistent/{base}"), "membership", Class::A, w);
        for level in [0usize, 1, 13, 31] {
            let mut w = get(base);
            w.inputs[0].path[level][0] += F::ONE;
            add(&format!("membership/path-{level}/{base}"), "membership", Class::A, w);
        }
        for bit in [0u32, 7, 31] {
            let mut w = get(base);
            w.inputs[0].index ^= 1 << bit;
            add(&format!("membership/index-bit-{bit}/{base}"), "membership", Class::A, w);
        }
        let mut w = get(base);
        w.statement.root = other;
        add(&format!("membership/root/{base}"), "membership", Class::A, w);
        let mut w = get(base);
        w.inputs[0].note.salt = other;
        world.refresh(&mut w);
        add(&format!("membership/note-not-in-tree/{base}"), "membership", Class::A, w);
        let mut w = get(base);
        w.inputs[0].note.amount += 1;
        w.outputs[0].amount += 1;
        world.refresh(&mut w);
        add(&format!("membership/amount-not-as-committed/{base}"), "membership", Class::A, w);
    }
    {
        let mut w = get("transfer-with-change");
        w.inputs[0].note.asset = ZERO_DIGEST;
        world.refresh(&mut w);
        add("membership/real-input-zero-asset", "membership", Class::A, w);
        // a "dummy" input with a non-zero asset
        let mut w = get("transfer-with-change");
        w.inputs[1].note.asset = xlh;
        world.refresh(&mut w);
        add("invalid-dummy-input/asset", "invalid dummy input", Class::A, w);
        let mut w = get("transfer-with-change");
        w.inputs[1].index = 5;
        add("invalid-dummy-input/index", "invalid dummy input", Class::P, w);
        let mut w = get("transfer-with-change");
        w.inputs[1].path[9] = other;
        add("invalid-dummy-input/path", "invalid dummy input", Class::P, w);
    }

    // ---- 10/11 repeated input, duplicate note ----
    {
        let mut w = get("transfer-with-change");
        w.inputs[1] = w.inputs[0].clone();
        w.outputs[0].amount += w.inputs[0].note.amount;
        world.refresh(&mut w);
        add("repeated-input/same-note-twice", "repeated input", Class::V, w);
    }

    // ---- 12/13 outputs ----
    {
        let mut w = get("transfer-exact-dummy-output");
        w.outputs[1].asset = xlh;
        world.refresh(&mut w);
        add("invalid-output/zero-amount-with-asset", "invalid output", Class::A, w);
        let mut w = get("transfer-with-change");
        w.outputs[1].asset = ZERO_DIGEST;
        world.refresh(&mut w);
        add("invalid-output/amount-with-zero-asset", "invalid output", Class::A, w);
        for j in 0..2 {
            let mut w = get("transfer-with-change");
            w.statement.outputs[j] = other;
            add(&format!("output-binding/commitment-{j}"), "output binding", Class::A, w);
            let mut w = get("transfer-with-change");
            w.statement.outputs[j][7] += F::ONE;
            add(&format!("output-binding/commitment-limb-{j}"), "output binding", Class::A, w);
            let mut w = get("transfer-with-change");
            w.statement.envelopes[j] = [0; 32];
            add(&format!("output-binding/envelope-zero-{j}"), "output binding", Class::V, w);
        }
        let mut w = get("transfer-with-change");
        w.outputs[0].salt = other;
        add("output-binding/salt", "output binding", Class::A, w);
        let mut w = get("transfer-with-change");
        w.outputs[0].owner = other;
        add("output-binding/owner", "output binding", Class::A, w);
        let mut w = get("transfer-with-change");
        w.outputs[0] = Note { amount: 500_000, ..w.outputs[1].clone() };
        w.outputs[1] = w.outputs[0].clone();
        world.refresh(&mut w);
        add("duplicate-output/identical-notes", "duplicate output", Class::V, w);
    }

    // ---- 14/15 input counts ----
    {
        let mut w = get("transfer-with-change");
        w.inputs[0] = world.dummy_input("empty-spend");
        w.outputs = [world.out("bob", "es/0", ZERO_DIGEST, 0), world.out("bob", "es/1", ZERO_DIGEST, 0)];
        world.refresh(&mut w);
        add("empty-spend/no-real-input", "empty spend", Class::A, w);
        let mut w = get("pool-buy-with-change");
        w.inputs[0] = world.dummy_input("empty-pool");
        world.refresh(&mut w);
        add("empty-spend/pool", "empty spend", Class::A, w);
        let mut w = get("issuance-two-outputs");
        w.inputs[1] = get("transfer-exact-dummy-output").inputs[0].clone();
        world.refresh(&mut w);
        add("issuance-inputs/real-input", "issuance inputs", Class::A, w);
        // balanced: the real input's value passes through to the second output
        let mut w = get("issuance-one-output");
        w.inputs[1] = get("transfer-exact-dummy-output").inputs[0].clone();
        w.outputs[1] = world.out("alice", "pass-through", xlh, 250);
        world.refresh(&mut w);
        add("issuance-inputs/real-input-balanced", "issuance inputs", Class::A, w);
        let mut w = get("issuance-two-outputs");
        w.statement.fee_asset = w.statement.issuance_asset;
        w.statement.fee_amount = 1;
        w.outputs[0].amount -= 1;
        world.refresh(&mut w);
        add("issuance-fee/non-zero", "issuance fee", Class::V, w);
    }

    // ---- 17/18 issuance ----
    {
        let mut w = get("issuance-two-outputs");
        w.issuance_secret = other;
        add("issuance-identity/other-secret", "issuance identity", Class::A, w);
        let mut w = get("issuance-two-outputs");
        w.statement.issuance_asset = xlh;
        add("issuance-identity/claims-native-asset", "issuance identity", Class::A, w);
        let mut w = get("issuance-one-output");
        w.issuance_supply = 0;
        w.outputs[0] = world.out("alice", "zero-supply", ZERO_DIGEST, 0);
        w.statement.issuance_cap = hash::cap(&w.issuance_salt, &w.statement.issuance_asset, 0);
        world.refresh(&mut w);
        add("issuance-identity/zero-supply", "issuance identity", Class::A, w);
        let mut w = get("issuance-two-outputs");
        w.issuance_salt = other;
        add("issuance-cap/other-salt", "issuance cap binding", Class::A, w);
        let mut w = get("issuance-two-outputs");
        w.statement.issuance_cap = other;
        add("issuance-cap/other-cap", "issuance cap binding", Class::A, w);
        // the cap commits to another supply than the one minted
        let mut w = get("issuance-two-outputs");
        w.statement.issuance_cap = hash::cap(&w.issuance_salt, &w.statement.issuance_asset, w.issuance_supply - 1);
        add("issuance-cap/other-supply", "issuance cap binding", Class::A, w);
    }

    // ---- 19/20/21 exchange ----
    for base in [
        "private-exchange-with-change-role0",
        "private-exchange-with-change-role1",
        "public-exchange-with-change-role0",
        "public-exchange-with-change-role1",
    ] {
        let public = base.starts_with("public");
        type M = fn(&mut Witness);
        let sync_swap = |w: &mut Witness| {
            if w.statement.kind == 3 {
                w.statement.swap_asset_a = w.terms.asset_a;
                w.statement.swap_amount_a = w.terms.amount_a;
                w.statement.swap_asset_b = w.terms.asset_b;
                w.statement.swap_amount_b = w.terms.amount_b;
            }
        };
        let terms: [(&str, M); 7] = [
            ("amount_a-zero", |w| w.terms.amount_a = 0),
            ("amount_b-zero", |w| w.terms.amount_b = 0),
            ("asset_a-zero", |w| w.terms.asset_a = ZERO_DIGEST),
            ("asset_b-zero", |w| w.terms.asset_b = ZERO_DIGEST),
            ("same-asset", |w| w.terms.asset_b = w.terms.asset_a),
            ("counter0-zero", |w| w.terms.counter_outputs[0] = ZERO_DIGEST),
            ("counter1-zero", |w| w.terms.counter_outputs[1] = ZERO_DIGEST),
        ];
        for (n, f) in terms {
            let mut w = get(base);
            f(&mut w);
            sync_swap(&mut w);
            rebind(&mut w);
            add(&format!("exchange-terms/{n}/{base}"), "exchange terms", Class::A, w);
        }
        let stale: [(&str, M); 12] = [
            ("nonce", |w| w.terms.nonce = lab("n2")),
            ("counter0", |w| w.terms.counter_outputs[0] = lab("c0")),
            ("counter1", |w| w.terms.counter_outputs[1][5] += F::ONE),
            ("expires", |w| w.statement.expires += 1),
            ("domain", |w| w.statement.domain = lab("other-genesis")),
            ("amount_a", |w| w.terms.amount_a += 1),
            ("amount_b", |w| w.terms.amount_b -= 1),
            ("asset_a", |w| w.terms.asset_a = lab("aa")),
            ("asset_b", |w| w.terms.asset_b = lab("bb")),
            ("binding", |w| w.statement.exchange_binding = lab("bind")),
            ("role", |w| w.statement.role ^= 1),
            ("counter-swapped", |w| w.terms.counter_outputs.swap(0, 1)),
        ];
        for (n, f) in stale {
            let mut w = get(base);
            f(&mut w);
            sync_swap(&mut w);
            add(&format!("exchange-binding/stale-{n}/{base}"), "exchange binding", Class::A, w);
        }
        // the other kind with the same terms: another binding
        {
            let mut w = get(base);
            if public {
                w.statement.kind = 2;
                w.statement.swap_asset_a = ZERO_DIGEST;
                w.statement.swap_amount_a = 0;
                w.statement.swap_asset_b = ZERO_DIGEST;
                w.statement.swap_amount_b = 0;
            } else {
                w.statement.kind = 3;
                sync_swap(&mut w);
            }
            add(&format!("exchange-binding/other-kind/{base}"), "exchange binding", Class::A, w);
        }
        {
            let mut w = get(base);
            w.statement.exchange_binding = ZERO_DIGEST;
            add(&format!("exchange-binding/zero/{base}"), "exchange binding", Class::V, w);
        }
        if public {
            let swaps: [(&str, M); 4] = [
                ("asset_a", |w| w.statement.swap_asset_a = lab("sa")),
                ("amount_a", |w| w.statement.swap_amount_a += 1),
                ("asset_b", |w| w.statement.swap_asset_b[2] += F::ONE),
                ("amount_b", |w| w.statement.swap_amount_b += 1 << 42),
            ];
            for (n, f) in swaps {
                let mut w = get(base);
                f(&mut w);
                add(&format!("swap-disclosure/{n}/{base}"), "swap disclosure binding", Class::A, w);
            }
        }
        // unbalanced: takes one more than agreed / gives one less than agreed
        let mut w = get(base);
        w.outputs[0].amount += 1;
        world.refresh(&mut w);
        rebind(&mut w);
        add(&format!("conservation/exchange-takes-more/{base}"), "asset conservation", Class::A, w);
        let mut w = get(base);
        w.outputs[1].amount += 1;
        world.refresh(&mut w);
        rebind(&mut w);
        add(&format!("conservation/exchange-gives-less/{base}"), "asset conservation", Class::A, w);
    }
    {
        // stripping an exchange half to a plain transfer keeps the outputs but nothing gives the taken asset
        let mut w = get("private-exchange-with-change-role0");
        w.statement.kind = 0;
        w.statement.exchange_binding = ZERO_DIGEST;
        w.terms = Terms::zero();
        add("conservation/exchange-stripped-to-transfer", "asset conservation", Class::A, w);
    }

    // ---- 22/23 market ----
    for base in ["pool-buy-with-change", "pool-sell-with-change"] {
        type M = fn(&mut Witness);
        let terms: [(&str, M); 4] = [
            ("market_ref-zero", |w| w.statement.market_ref = [0; 32]),
            ("value_asset-zero", |w| w.statement.value_asset = ZERO_DIGEST),
            ("value_amount-zero", |w| w.statement.value_amount = 0),
            ("min_out-zero", |w| w.statement.min_out = 0),
        ];
        for (n, f) in terms {
            let mut w = get(base);
            f(&mut w);
            add(&format!("market-terms/{n}/{base}"), "market terms", Class::V, w);
        }
        let rb: [(&str, M); 5] = [
            ("arbitrary", |w| w.statement.recipient_binding = lab("rb")),
            ("limb", |w| w.statement.recipient_binding[0] += F::ONE),
            ("other-salt", |w| w.recipient_salt = lab("rs")),
            ("other-owner", |w| w.recipient_owner = lab("ro")),
            ("zero", |w| w.statement.recipient_binding = ZERO_DIGEST),
        ];
        for (n, f) in rb {
            let mut w = get(base);
            f(&mut w);
            add(&format!("recipient-binding/{n}/{base}"), "recipient binding", Class::A, w);
        }
        // a binding made for another chain
        let mut w = get(base);
        w.statement.recipient_binding = hash::binding(&lab("other-chain"), &w.recipient_owner, &w.recipient_salt);
        add(&format!("recipient-binding/other-chain/{base}"), "recipient binding", Class::A, w);
        let mut w = get(base);
        w.statement.market_envelope = [0; 32];
        add(&format!("recipient-binding/envelope-zero/{base}"), "recipient binding", Class::V, w);
        // value leg: the notes lose less than the public amount says / more than it says
        let mut w = get(base);
        w.outputs[0].amount += 1;
        world.refresh(&mut w);
        add(&format!("conservation/pool-change-too-large/{base}"), "asset conservation", Class::A, w);
        let mut w = get(base);
        w.statement.value_amount += 1;
        add(&format!("conservation/pool-value-larger/{base}"), "asset conservation", Class::A, w);
        let mut w = get(base);
        w.statement.value_amount -= 1;
        add(&format!("conservation/pool-value-smaller/{base}"), "asset conservation", Class::A, w);
        let mut w = get(base);
        w.statement.value_asset = if w.statement.value_asset == xlh { tok } else { xlh };
        add(&format!("conservation/pool-other-value-asset/{base}"), "asset conservation", Class::A, w);
        // stripped to a transfer: the value leg disappears, the change does not grow
        let mut w = get(base);
        w.statement.kind = 0;
        w.statement.market_ref = [0; 32];
        w.statement.value_asset = ZERO_DIGEST;
        w.statement.value_amount = 0;
        w.statement.min_out = 0;
        w.statement.recipient_binding = ZERO_DIGEST;
        w.statement.market_envelope = [0; 32];
        w.recipient_owner = ZERO_DIGEST;
        w.recipient_salt = ZERO_DIGEST;
        add(&format!("conservation/pool-stripped-to-transfer/{base}"), "asset conservation", Class::A, w);
    }
    {
        let mut w = get("launch-with-fee");
        w.statement.market_ref = [0; 32];
        add("market-terms/launch-ref-zero", "market terms", Class::V, w);
        let mut w = get("launch-with-fee");
        w.statement.value_asset = ZERO_DIGEST;
        add("market-terms/launch-amount-without-asset", "market terms", Class::V, w);
        let mut w = get("launch-zero-fee");
        w.statement.value_asset = xlh;
        add("market-terms/launch-asset-without-amount", "market terms", Class::V, w);
        let mut w = get("launch-with-fee");
        w.statement.value_amount -= 1;
        add("conservation/launch-fee-smaller", "asset conservation", Class::A, w);
    }

    // ---- 24 conservation ----
    for (base, j) in [("transfer-with-change", 1usize), ("merge-two-notes", 0), ("split-one-note", 0), ("two-assets", 1), ("transfer-max-amount", 1)] {
        for delta in [1u64, 1 << 21, 1 << 42] {
            let mut w = get(base);
            if w.outputs[j].amount.checked_add(delta).is_some_and(|v| v <= MAX_AMOUNT) {
                w.outputs[j].amount += delta;
                world.refresh(&mut w);
                add(&format!("conservation/inflation-{delta}/{base}"), "asset conservation", Class::A, w);
            }
            let mut w = get(base);
            if w.outputs[j].amount > delta {
                w.outputs[j].amount -= delta;
                world.refresh(&mut w);
                add(&format!("conservation/burn-{delta}/{base}"), "asset conservation", Class::A, w);
            }
        }
    }
    {
        let mut w = get("transfer-with-change");
        w.outputs[0].asset = tok;
        world.refresh(&mut w);
        add("conservation/asset-substitution", "asset conservation", Class::A, w);
        let mut w = get("transfer-with-fee-same-asset");
        w.outputs[0].amount += 10;
        world.refresh(&mut w);
        add("conservation/fee-not-deducted", "asset conservation", Class::A, w);
        let mut w = get("transfer-with-fee-other-asset");
        w.statement.fee_amount = 8;
        add("conservation/fee-larger-than-funded", "asset conservation", Class::A, w);
        let mut w = get("issuance-two-outputs");
        w.outputs[0].amount += 1;
        world.refresh(&mut w);
        add("conservation/issuance-more-than-supply", "asset conservation", Class::A, w);
        let mut w = get("issuance-two-outputs");
        w.outputs[1].asset = xlh;
        world.refresh(&mut w);
        add("conservation/issuance-mints-other-asset", "asset conservation", Class::A, w);
        // both outputs near the maximum from one small input
        let mut w = get("transfer-with-change");
        w.outputs[0].amount = MAX_AMOUNT;
        w.outputs[1].amount = MAX_AMOUNT;
        world.refresh(&mut w);
        add("conservation/two-max-outputs", "asset conservation", Class::A, w);
    }
    out
}

// ------------------------------------------------------------------ malicious prover

pub struct Case {
    pub name: String,
    pub raw: Raw,
    pub ov: Overrides,
}

impl Case {
    pub fn trace(&self) -> Vec<F> {
        build_trace(&self.raw, &self.ov)
    }
}

fn case(name: &str, raw: Raw) -> Case {
    Case { name: name.to_string(), raw, ov: Overrides::default() }
}

fn set_digest(pv: &mut [F], at: usize, d: &Digest) {
    pv[at..at + 8].copy_from_slice(d);
}

/// Recomputes the public output commitment `j` of a raw assignment from its (possibly
/// dishonest) output note fields.
fn refresh_output(raw: &mut Raw, j: usize) {
    let chain: Digest = core::array::from_fn(|i| raw.pv[PV_CHAIN + i]);
    let n = &raw.outputs[j];
    let b = hash::binding(&chain, &n.owner, &n.salt);
    let leaf = hash::leaf_limbs(&b, &n.asset, &n.amount.limbs);
    set_digest(&mut raw.pv, PV_OUT[j], &leaf);
}

/// Deliberately inconsistent assignments that a sound proof system must reject. Each is built so
/// that it breaks as few constraints as possible (ideally one): it is what a cheating prover
/// would submit if that one constraint were missing.
pub fn handcrafted() -> Vec<Case> {
    let fx = fixtures();
    let get = |n: &str| fx.valid.iter().find(|f| f.name == n).unwrap().witness.clone();
    let raw_of = |n: &str| Raw::from_witness(&get(n));
    let mut out = Vec::new();
    let final_carry_zero = |ov: &mut Overrides| {
        // carries of the final row forced to 0 (value 8 = bits 0001)
        for s in 0..3 {
            for j in 0..2 {
                for b in 0..4 {
                    ov.early.insert((ROW_FINAL, BIT + 8 * s + 4 * j + b), if b == 3 { F::ONE } else { F::ZERO });
                }
            }
        }
    };

    // ---- inflation through the change output, per limb and per slot ----
    for slot in 0..3 {
        for limb in 0..3 {
            let mut raw = raw_of("transfer-with-change");
            // move every leg to `slot`
            let asset = raw.slots[0];
            raw.slots = [lathen_stark_v5::trace::filler_slot(); 3];
            raw.slots[slot] = asset;
            raw.inputs[0].note.amount.sel = Some(slot);
            raw.outputs[0].amount.sel = Some(slot);
            raw.outputs[1].amount.sel = Some(slot);
            let honest = raw.clone();
            let v = 700_000u64 + (1u64 << (21 * limb));
            raw.outputs[1].amount = RawAmount::new(v, Some(slot));
            refresh_output(&mut raw, 1);
            let mut c = case(&format!("inflation/change-plus-2^{}-slot{slot}", 21 * limb), raw.clone());
            final_carry_zero(&mut c.ov);
            out.push(c);
            // the same inflation hidden by a non-zero initial accumulator
            let mut c = case(&format!("inflation/initial-accumulator-limb{limb}-slot{slot}"), raw);
            c.ov.early.insert((0, ACC + 3 * slot + limb), F::ONE);
            out.push(c);
            // sanity anchor: the relabelled honest assignment itself must be accepted
            if limb == 0 {
                out.push(case(&format!("HONEST/slot{slot}"), honest));
            }
        }
    }

    // ---- wrap-around: limbs that are field elements but not 21-bit integers ----
    {
        // outputs (p - 1) and (input + 1) in the low limb: balanced modulo p, not over the integers
        let mut raw = raw_of("transfer-with-change");
        let inp = raw.inputs[0].note.amount.limbs[0];
        raw.outputs[0].amount.limbs[0] = -F::ONE;
        raw.outputs[1].amount.limbs = [inp + F::ONE, raw.inputs[0].note.amount.limbs[1], raw.inputs[0].note.amount.limbs[2]];
        raw.outputs[0].amount.limbs[1] = F::ZERO;
        raw.outputs[0].amount.limbs[2] = F::ZERO;
        // bits of output 1 are honest for its value; bits of output 0 cannot represent p - 1
        let v1 = 1_000_001u64;
        raw.outputs[1].amount = RawAmount { limbs: raw.outputs[1].amount.limbs, ..RawAmount::new(v1, raw.outputs[1].amount.sel) };
        raw.outputs[0].amount.bits = [F::ONE; N_BITS];
        refresh_output(&mut raw, 0);
        refresh_output(&mut raw, 1);
        let mut c = case("wraparound/limb-p-minus-1", raw.clone());
        c.ov.early.insert((OUTPUT_BASE[0] + 3, W), (-F::ONE).inverse());
        out.push(c);
        // same, with a non-boolean bit so that the limb equation holds
        let mut raw2 = raw;
        raw2.outputs[0].amount.bits = [F::ZERO; N_BITS];
        raw2.outputs[0].amount.bits[0] = -F::ONE;
        let mut c = case("wraparound/non-boolean-bit", raw2);
        c.ov.early.insert((OUTPUT_BASE[0] + 3, W), (-F::ONE).inverse());
        out.push(c);
    }
    {
        // a limb of 2^21 (22 bits) in the middle limb: the integer value differs from the limbs' sum
        let mut raw = raw_of("split-one-note");
        raw.outputs[1].amount.limbs[0] = F::from_u32((1 << 21) + 5);
        raw.outputs[1].amount.limbs[1] = F::ZERO;
        refresh_output(&mut raw, 1);
        out.push(case("range/22-bit-limb", raw));
    }
    {
        // non-zero padding next to the amount: another leaf for the same accounting
        let mut raw = raw_of("transfer-with-change");
        let mut c = case("range/amount-padding-non-zero", raw.clone());
        c.ov.early.insert((OUTPUT_BASE[1] + 3, X + 3), F::ONE);
        out.push(c);
        // amount row with a non-zero Y
        let mut c = case("range/amount-row-y-non-zero", raw.clone());
        c.ov.early.insert((OUTPUT_BASE[1] + 3, Y), F::ONE);
        out.push(c);
        raw.pv[PV_K] = F::ZERO;
        out.push(case("selectors/none-set", raw));
    }

    // ---- selectors ----
    {
        let mut raw = raw_of("transfer-with-change");
        raw.pv[PV_K + 6] = F::ONE; // SPEND and LAUNCH at once
        out.push(case("selectors/two-kinds-set-0-6", raw));
        let mut raw = raw_of("transfer-with-change");
        raw.pv[PV_K + 4] = F::ONE;
        out.push(case("selectors/two-kinds-set-0-4", raw));
        let mut raw = raw_of("transfer-with-change");
        raw.pv[PV_KIND] = F::from_u32(5); // kind value disagrees with the selector
        out.push(case("selectors/kind-value-mismatch", raw));
        let mut raw = raw_of("transfer-with-change");
        raw.pv[PV_ROLE] = F::TWO;
        out.push(case("selectors/role-not-boolean", raw));
        for (name, i, j) in [("k2", 3usize, 2usize), ("k3", 2, 3), ("k4", 5, 4), ("k5", 4, 5)] {
            // k_j = -1 and k_i = 1: the pair cancels in every gate that uses their sum
            let mut raw = raw_of("transfer-with-change");
            raw.pv[PV_K + i] = F::ONE;
            raw.pv[PV_K + j] = -F::ONE;
            raw.pv[PV_KIND] = fe(i as i64 - j as i64);
            out.push(case(&format!("selectors/non-boolean-{name}"), raw));
        }
        let mut raw = raw_of("issuance-two-outputs");
        raw.pv[PV_K] = -F::ONE;
        raw.pv[PV_K + 6] = F::ONE;
        raw.pv[PV_KIND] = F::from_u32(7);
        out.push(case("selectors/non-boolean-k0", raw));
        let mut raw = raw_of("issuance-two-outputs");
        raw.pv[PV_K] = F::ONE;
        raw.pv[PV_K + 6] = -F::ONE;
        raw.pv[PV_KIND] = fe(-5);
        out.push(case("selectors/non-boolean-k6", raw));
        // an issuance that mints twice the committed supply with k1 = 2
        let mut raw = raw_of("issuance-two-outputs");
        raw.pv[PV_K + 1] = F::TWO;
        raw.pv[PV_K] = -F::ONE;
        raw.pv[PV_KIND] = F::TWO;
        raw.outputs[0].amount = RawAmount::new(1_600_000_000, raw.outputs[0].amount.sel);
        refresh_output(&mut raw, 0);
        out.push(case("selectors/k1-equals-2-double-mint", raw));
    }

    // ---- tree ----
    {
        // non-boolean direction bit on the dummy input's path (its root is not checked)
        let raw = raw_of("transfer-with-change");
        let row = INPUT_BASE[1] + 7 + 4;
        let mut c = case("merkle/non-boolean-direction", raw.clone());
        // with bit = 2: X = R + 2t, Y = R - t satisfies (X - R) = 2 (X + Y - 2R)
        let honest = build_trace(&raw, &Overrides::default());
        let r: Vec<F> = (0..8).map(|i| honest[row * WIDTH + R + i]).collect();
        c.ov.early.insert((row, BIT), F::TWO);
        for i in 0..8 {
            let t = F::from_u32(1000 + i as u32);
            c.ov.early.insert((row, X + i), r[i] + t + t);
            c.ov.early.insert((row, Y + i), r[i] - t);
        }
        out.push(c);
        // neither child is the running value (a real input: jump to another leaf's path)
        let mut c = case("merkle/child-not-running-value", raw.clone());
        let row = INPUT_BASE[0] + 7;
        c.ov.early.insert((row, X), honest[row * WIDTH + X] + F::ONE);
        out.push(c);
        // membership skipped for a real input: the "real" flag is cleared after the leaf
        let mut raw2 = raw.clone();
        raw2.inputs[0].siblings[5] = lab("not-the-sibling");
        let mut c = case("merkle/real-flag-cleared", raw2.clone());
        c.ov.early.insert((INPUT_BASE[0] + 5, RL), F::ZERO);
        out.push(c);
        // membership skipped by not counting the input as assigned while it still funds the outputs
        let mut c = case("merkle/unassigned-input-with-value", raw2.clone());
        c.ov.early.insert((INPUT_BASE[0] + 4, SEL), F::ZERO);
        out.push(c);
        // wrong root reached, claimed as the public root by overriding the last output cell
        let mut c = case("merkle/last-output-overridden", raw2);
        let last = INPUT_BASE[0] + 38;
        for i in 0..8 {
            c.ov.late.push((last, O + i, raw.pv[PV_ROOT + i]));
        }
        out.push(c);
    }

    // ---- keys and nullifiers ----
    {
        let raw = raw_of("transfer-with-change");
        let chain: Digest = core::array::from_fn(|i| raw.pv[PV_CHAIN + i]);
        let other_nk = lab("attacker-nk");
        // nullifier computed from another key than the owner's (double spend of one note)
        let honest = build_trace(&raw, &Overrides::default());
        let row = INPUT_BASE[0] + 4;
        let leaf: Digest = core::array::from_fn(|i| honest[row * WIDTH + O + i]);
        let mut raw2 = raw.clone();
        set_digest(&mut raw2.pv, PV_NF[0], &hash::nullifier(&other_nk, &leaf, &chain));
        let mut c = case("nullifier/other-key-in-trace", raw2);
        for i in 0..8 {
            c.ov.early.insert((INPUT_BASE[0] + 5, X + i), other_nk[i]);
        }
        out.push(c);
        // nullifier over another leaf
        let other_leaf = lab("another-leaf");
        let mut raw2 = raw.clone();
        set_digest(&mut raw2.pv, PV_NF[0], &hash::nullifier(&raw.inputs[0].nk, &other_leaf, &chain));
        let mut c = case("nullifier/other-leaf-in-trace", raw2);
        for i in 0..8 {
            c.ov.early.insert((INPUT_BASE[0] + 5, Y + i), other_leaf[i]);
        }
        out.push(c);
        // nullifier with another chain in the second block
        let mut raw2 = raw.clone();
        let c2 = lab("another-chain");
        set_digest(&mut raw2.pv, PV_NF[0], &hash::nullifier(&raw.inputs[0].nk, &leaf, &c2));
        let mut c = case("nullifier/other-chain-in-trace", raw2);
        for i in 0..8 {
            c.ov.early.insert((INPUT_BASE[0] + 6, X + i), c2[i]);
        }
        out.push(c);
        // spending without the key: the binding uses the victim's owner value directly
        let mut c = case("ownership/owner-not-from-keys", raw.clone());
        let victim_owner = raw.inputs[0].note.owner;
        let mut raw3 = raw.clone();
        raw3.inputs[0].ask = lab("attacker-ask");
        raw3.inputs[0].nk = other_nk;
        c.raw = raw3;
        set_digest(&mut c.raw.pv, PV_NF[0], &hash::nullifier(&other_nk, &leaf, &chain));
        for i in 0..8 {
            c.ov.early.insert((INPUT_BASE[0] + 1, Y + i), victim_owner[i]);
        }
        out.push(c);
        // register tampering: the tree starts from another value than the leaf
        let mut c = case("register/tree-starts-elsewhere", raw.clone());
        c.ov.early.insert((INPUT_BASE[0] + 7, R), honest[(INPUT_BASE[0] + 7) * WIDTH + R] + F::ONE);
        out.push(c);
    }

    // ---- dummies carrying value ----
    {
        // the dummy input carries an amount but is not assigned to a slot
        let mut raw = raw_of("transfer-with-change");
        raw.inputs[1].note.amount = RawAmount::new(5, None);
        out.push(case("dummy/unassigned-amount", raw));
        // the dummy input is assigned, funds the outputs, and its "real" flag is cleared
        let mut raw = raw_of("transfer-with-change");
        raw.inputs[1].note.asset = raw.slots[0];
        raw.inputs[1].note.amount = RawAmount::new(1_000, Some(0));
        raw.outputs[1].amount = RawAmount::new(701_000, Some(0));
        refresh_output(&mut raw, 1);
        // nullifier of the invented note
        let honest = build_trace(&raw, &Overrides::default());
        let nf: Digest = core::array::from_fn(|i| honest[(INPUT_BASE[1] + 6) * WIDTH + O + i]);
        set_digest(&mut raw.pv, PV_NF[1], &nf);
        let mut c = case("dummy/funded-real-flag-cleared", raw.clone());
        c.ov.early.insert((INPUT_BASE[1] + 5, RL), F::ZERO);
        out.push(c);
        out.push(case("dummy/funded-no-membership", raw));
        // an input counted twice in the balance
        let mut raw = raw_of("transfer-with-change");
        raw.outputs[1].amount = RawAmount::new(1_700_000, Some(0));
        refresh_output(&mut raw, 1);
        let mut c = case("balance/accumulator-jump", raw);
        c.ov.early.insert((60, ACC), F::from_u32(1_000_000 * 2));
        out.push(c);
        // empty spend hidden by a non-zero initial count
        let w = lathen_stark_v5::fixtures::fixture("transfer-with-change");
        let world = &fx.world;
        let mut w2 = w.clone();
        w2.inputs[0] = world.dummy_input("empty");
        w2.outputs = [world.out("bob", "e/0", ZERO_DIGEST, 0), world.out("bob", "e/1", ZERO_DIGEST, 0)];
        world.refresh(&mut w2);
        let mut c = case("count/initial-count-non-zero", Raw::from_witness(&w2));
        c.ov.early.insert((0, NR), F::ONE);
        out.push(c);
    }

    // ---- slots ----
    {
        // a leg assigned to a slot holding another asset (asset substitution)
        let mut raw = raw_of("two-assets");
        raw.outputs[0].amount.sel = Some(0);
        raw.outputs[1].amount.sel = Some(1);
        let a0 = raw.outputs[0].amount.clone();
        raw.outputs[0].amount = RawAmount { sel: Some(0), ..raw.outputs[1].amount.clone() };
        raw.outputs[1].amount = RawAmount { sel: Some(1), ..a0 };
        refresh_output(&mut raw, 0);
        refresh_output(&mut raw, 1);
        out.push(case("slots/leg-in-wrong-slot", raw));
        // a zero slot (zero asset with value)
        let mut raw = raw_of("transfer-with-change");
        raw.slots[1] = ZERO_DIGEST;
        out.push(case("slots/zero-slot", raw));
        // a slot that changes between its uses
        let raw = raw_of("transfer-with-change");
        let mut c = case("slots/changes-mid-trace", raw);
        c.ov.early.insert((50, T), F::from_u32(12345));
        out.push(c);
        // two slots selected on one leg
        let raw = raw_of("transfer-with-change");
        let mut c = case("slots/two-selected", raw.clone());
        c.ov.early.insert((110, SEL), F::ONE);
        c.ov.early.insert((110, SEL + 1), F::ONE);
        out.push(c);
        let mut c = case("slots/selector-not-boolean", raw);
        c.ov.early.insert((110, SEL + 2), F::TWO);
        c.ov.early.insert((110, SEL), -F::ONE);
        out.push(c);
    }

    // ---- exchange ----
    {
        let raw = raw_of("private-exchange-with-change-role0");
        // the counterparty's outputs replaced after agreeing (binding kept)
        let mut c = case("exchange/counter-output-substituted", raw.clone());
        c.raw.counter_outputs[0] = lab("substituted");
        out.push(c);
        // own output not the public one (binding kept by keeping the hashed value)
        let mut raw2 = raw.clone();
        raw2.pv[PV_OUT[0]] += F::ONE;
        let mut c = case("exchange/own-output-differs-from-binding", raw2);
        let row = ROW_EXCH + 4;
        c.ov.early.insert((row, X), raw.pv[PV_OUT[0]]);
        out.push(c);
        // role swapped inside the block: own output placed on the counterparty side
        let mut c = case("exchange/own-output-on-counter-side", raw.clone());
        for i in 0..8 {
            c.ov.early.insert((row, X + i), raw.counter_outputs[0][i]);
            c.ov.early.insert((row, Y + i), raw.pv[PV_OUT[0] + i]);
        }
        out.push(c);
        // a leg not counted: amount hashed but unassigned
        let mut raw2 = raw.clone();
        raw2.amount_a.sel = None;
        out.push(case("exchange/give-leg-not-counted", raw2));
        // kind value in the binding differs from the public kind
        let mut c = case("exchange/kind-in-binding", raw.clone());
        c.ov.early.insert((ROW_EXCH + 1, X), F::from_u32(3));
        out.push(c);
        // expiry in the binding differs from the public expiry
        let mut c = case("exchange/expiry-in-binding", raw.clone());
        c.ov.early.insert((ROW_EXCH + 1, X + 1), raw.pv[PV_EXPIRES] + F::ONE);
        out.push(c);
        // domain in the binding differs (replay across genesis documents)
        let mut c = case("exchange/domain-in-binding", raw.clone());
        c.ov.early.insert((ROW_EXCH, Y), raw.pv[PV_DOMAIN] + F::ONE);
        out.push(c);
        // chain in the binding differs
        let mut c = case("exchange/chain-in-binding", raw.clone());
        c.ov.early.insert((ROW_EXCH, X + 2), raw.pv[PV_CHAIN + 2] + F::ONE);
        out.push(c);
        // binding computed with a broken sponge chain (capacity replaced between blocks)
        let mut c = case("exchange/capacity-replaced", raw.clone());
        c.ov.early.insert((ROW_EXCH + 3, C + 1), F::ONE);
        out.push(c);
        // public exchange publishing other terms than hashed
        let rawp = raw_of("public-exchange-with-change-role1");
        let mut r2 = rawp.clone();
        r2.pv[PV_SWAP_AMOUNT_B] += F::ONE;
        out.push(case("exchange/public-amount-differs", r2));
        let mut r2 = rawp;
        r2.pv[PV_SWAP_ASSET_A + 7] += F::ONE;
        out.push(case("exchange/public-asset-differs", r2));
    }

    // ---- pool / issuance / domain separation ----
    {
        let raw = raw_of("pool-buy-with-change");
        // recipient binding copied from someone else's pending intent (no opening known)
        let mut raw2 = raw.clone();
        set_digest(&mut raw2.pv, PV_RECIPIENT_BINDING, &lab("victims-binding"));
        out.push(case("pool/recipient-binding-substituted", raw2.clone()));
        let mut c = case("pool/recipient-binding-output-overridden", raw2.clone());
        for i in 0..8 {
            c.ov.late.push((ROW_RECIPIENT + 1, O + i, raw2.pv[PV_RECIPIENT_BINDING + i]));
        }
        out.push(c);
        // value leg assigned to no slot
        let mut raw2 = raw.clone();
        raw2.value_sel = None;
        raw2.outputs[0].amount = RawAmount::new(1_000_000, Some(0));
        refresh_output(&mut raw2, 0);
        out.push(case("pool/value-leg-not-counted", raw2));
        // value leg charged to another asset's slot
        let mut raw2 = raw.clone();
        raw2.slots[1] = lab("worthless-asset");
        raw2.value_sel = Some(1);
        out.push(case("pool/value-leg-in-other-slot", raw2));
        // a hash started with another tag's initial capacity (leaf computed as a node)
        let mut c = case("domain-separation/leaf-with-node-iv", raw.clone());
        c.ov.early.insert((OUTPUT_BASE[0] + 2, C), F::from_u32(hash::iv(hash::TAG_NODE, hash::LEN_NODE)));
        out.push(c);
        let mut c = case("domain-separation/non-zero-capacity-tail", raw.clone());
        c.ov.early.insert((OUTPUT_BASE[0], C + 7), F::ONE);
        out.push(c);
        // binding hashed with another chain value than the public one
        let mut c = case("replay/binding-with-other-chain", raw.clone());
        c.ov.early.insert((OUTPUT_BASE[0], X), raw.pv[PV_CHAIN] + F::ONE);
        out.push(c);
        let mut c = case("replay/input-binding-with-other-chain", raw);
        c.ov.early.insert((INPUT_BASE[0] + 1, X + 4), F::ZERO);
        out.push(c);

        let raw = raw_of("issuance-two-outputs");
        // minting an asset id the issuer did not derive (e.g. the native coin)
        let mut raw2 = raw.clone();
        let native = hash::native_asset_id();
        set_digest(&mut raw2.pv, PV_ISSUANCE_ASSET, &native);
        raw2.slots[0] = native;
        raw2.outputs[0].asset = native;
        raw2.outputs[1].asset = native;
        refresh_output(&mut raw2, 0);
        refresh_output(&mut raw2, 1);
        let cap = hash::cap(&raw2.issuance_salt, &native, 1_000_000_000);
        set_digest(&mut raw2.pv, PV_ISSUANCE_CAP, &cap);
        out.push(case("issuance/mints-native-asset", raw2.clone()));
        let mut c = case("issuance/mints-native-asset-output-overridden", raw2.clone());
        for i in 0..8 {
            c.ov.late.push((ROW_ASSET, O + i, native[i]));
        }
        out.push(c);
        // cap computed over another asset than the public one
        let mut c = case("issuance/cap-over-other-asset", raw.clone());
        c.ov.early.insert((ROW_CAP, Y + 1), raw.pv[PV_ISSUANCE_ASSET + 1] + F::ONE);
        out.push(c);
        // mint leg in a kind that is not an issuance (selector says SPEND, supply still counted)
        let mut raw3 = raw_of("transfer-with-change");
        raw3.supply = RawAmount::new(500, Some(0));
        raw3.outputs[1].amount = RawAmount::new(700_500, Some(0));
        refresh_output(&mut raw3, 1);
        out.push(case("issuance/mint-leg-in-spend", raw3));
    }

    // ---- the permutation itself ----
    {
        let raw = raw_of("transfer-with-change");
        let honest = build_trace(&raw, &Overrides::default());
        for (name, row, col) in [
            ("output-cell", OUTPUT_BASE[0] + 1, O + 2),
            ("inner-cell", INPUT_BASE[0] + 9, 100),
            ("partial-round-cell", 3, 24 + 96 + 5),
            ("output-capacity-cell", INPUT_BASE[0] + 1, OC + 3),
        ] {
            let mut c = case(&format!("permutation/{name}"), raw.clone());
            c.ov.late.push((row, col, honest[row * WIDTH + col] + F::ONE));
            out.push(c);
        }
    }
    out
}

/// Lets the cheating prover choose the public values it is free to choose: recomputes the
/// nullifiers, output commitments and (for the kinds that use them) the recipient binding,
/// the issuance cap and the exchange binding from what the trace actually hashes. The root,
/// chain, domain and the terms stay as they are. Returns the final trace.
pub fn refresh_pv(raw: &mut Raw, ov: &Overrides) -> Vec<F> {
    for _ in 0..5 {
        let t = build_trace(raw, ov);
        let o = |row: usize| -> Digest { core::array::from_fn(|i| t[row * WIDTH + O + i]) };
        let mut pv = raw.pv.clone();
        for i in 0..2 {
            set_digest(&mut pv, PV_NF[i], &o(INPUT_BASE[i] + 6));
            set_digest(&mut pv, PV_OUT[i], &o(OUTPUT_BASE[i] + 3));
        }
        if pv[PV_K + 4] + pv[PV_K + 5] == F::ONE {
            set_digest(&mut pv, PV_RECIPIENT_BINDING, &o(ROW_RECIPIENT + 1));
        }
        if pv[PV_K + 1] == F::ONE {
            set_digest(&mut pv, PV_ISSUANCE_CAP, &o(ROW_CAP + 1));
        }
        if pv[PV_K + 2] + pv[PV_K + 3] == F::ONE {
            set_digest(&mut pv, PV_EXCHANGE_BINDING, &o(ROW_EXCH + 5));
        }
        if pv == raw.pv {
            return t;
        }
        raw.pv = pv;
    }
    build_trace(raw, ov)
}

/// More isolating cases for the mutation harness (each aims at exactly one constraint).
pub fn isolating() -> Vec<Case> {
    let fx = fixtures();
    let get = |n: &str| fx.valid.iter().find(|f| f.name == n).unwrap().witness.clone();
    let raw_of = |n: &str| Raw::from_witness(&get(n));
    let mut out = Vec::new();
    // one slot selector non-boolean while the sum of the three stays boolean
    for s in 0..3 {
        let mut c = case(&format!("isolating/selector-{s}-minus-one"), raw_of("transfer-with-change"));
        c.ov.early.insert((110, SEL + s), -F::ONE);
        c.ov.early.insert((110, SEL + (s + 1) % 3), F::ONE);
        out.push(c);
    }
    // every leg of a one-asset witness moved to slot `slot`
    let relabel = |raw: &mut Raw, slot: usize| {
        let asset = raw.slots[0];
        raw.slots = [lathen_stark_v5::trace::filler_slot(); 3];
        raw.slots[slot] = asset;
        let mv = |x: &mut Option<usize>| {
            if x.is_some() {
                *x = Some(slot)
            }
        };
        for i in 0..2 {
            mv(&mut raw.inputs[i].note.amount.sel);
            mv(&mut raw.outputs[i].amount.sel);
        }
        mv(&mut raw.fee_sel);
        mv(&mut raw.value_sel);
    };
    for slot in 0..3 {
        // inflation of 2^(21 * limb) hidden by a jump of the accumulator on an idle row
        for limb in 0..3 {
            let mut raw = raw_of("transfer-with-change");
            relabel(&mut raw, slot);
            raw.outputs[1].amount = RawAmount::new(700_000 + (1u64 << (21 * limb)), Some(slot));
            refresh_output(&mut raw, 1);
            let honest = build_trace(&raw, &Overrides::default());
            let mut c = case(&format!("isolating/accumulator-jump-slot{slot}-limb{limb}"), raw);
            let col = ACC + 3 * slot + limb;
            c.ov.early.insert((110, col), honest[110 * WIDTH + col] + F::ONE);
            out.push(c);
        }
        // fee / value paid in an asset that differs in one limb from the slot it is charged to
        for i in 0..8 {
            let mut raw = raw_of("transfer-with-fee-same-asset");
            relabel(&mut raw, slot);
            raw.pv[PV_FEE_ASSET + i] += F::ONE;
            out.push(case(&format!("isolating/fee-asset-limb{i}-slot{slot}"), raw));
            let mut raw = raw_of("launch-with-fee");
            relabel(&mut raw, slot);
            raw.pv[PV_VALUE_ASSET + i] += F::ONE;
            out.push(case(&format!("isolating/value-asset-limb{i}-slot{slot}"), raw));
        }
    }
    // a dummy input that carries an amount in one limb only, unassigned
    for limb in 0..3 {
        let mut raw = raw_of("transfer-with-change");
        raw.inputs[1].note.amount = RawAmount::new(1u64 << (21 * limb), None);
        let mut c = case(&format!("isolating/dummy-amount-limb{limb}"), raw);
        let _ = refresh_pv(&mut c.raw, &c.ov);
        out.push(c);
    }
    // an exchange half that gives nothing (zero asset, zero amount, unassigned) and still takes
    {
        let mut raw = raw_of("private-exchange-with-change-role0");
        raw.asset_a = ZERO_DIGEST;
        raw.amount_a = RawAmount::new(0, None);
        raw.outputs[1].amount = RawAmount::new(1_000_000, raw.outputs[1].amount.sel);
        let mut c = case("isolating/exchange-gives-nothing", raw);
        let _ = refresh_pv(&mut c.raw, &c.ov);
        out.push(c);
    }
    // issuance of an asset whose id differs from the public issuance_asset in one limb:
    // (a) the cap row hashes the other id (only "Y = issuance_asset" stops it)
    // (b) the public id itself is the other one (only "asset row output = issuance_asset" stops it)
    for i in 0..8 {
        for variant in 0..2 {
            let mut raw = raw_of("issuance-two-outputs");
            let mut asset: Digest = core::array::from_fn(|k| raw.pv[PV_ISSUANCE_ASSET + k]);
            asset[i] += F::ONE;
            raw.slots[0] = asset;
            raw.outputs[0].asset = asset;
            raw.outputs[1].asset = asset;
            let mut c = case(&format!("isolating/issuance-other-asset-limb{i}-{variant}"), raw);
            if variant == 0 {
                c.ov.early.insert((ROW_CAP, Y + i), asset[i]);
            } else {
                c.raw.pv[PV_ISSUANCE_ASSET + i] = asset[i];
            }
            let _ = refresh_pv(&mut c.raw, &c.ov);
            out.push(c);
        }
    }
    out
}
