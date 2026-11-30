//! Synthetic witnesses for tests, vectors and measurements. Every "secret" is the byte hash
//! PB_255 of a public label. Nothing here is used by proving or verifying.
use crate::field::*;
use crate::hash::{self, DEPTH};
use crate::statement::*;
use crate::tree::SparseTree;
use crate::witness::*;

pub fn lab(s: &str) -> Digest {
    hash::pb(255, s.as_bytes())
}

/// 32 opaque bytes from a label (stands in for a SHA-256 value).
pub fn lab32(s: &str) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(s.as_bytes()).into()
}

#[derive(Clone, Debug)]
pub struct Owned {
    pub note: Note,
    pub ask: Digest,
    pub nk: Digest,
    pub index: u32,
}

#[derive(Clone)]
pub struct World {
    pub chain: Digest,
    pub domain: Digest,
    pub tree: SparseTree,
    pub count: u32,
}

/// Positions used for fixture notes: low, high and mixed bit patterns.
const POSITIONS: [u32; 8] = [0, 1, 0x8000_0000, 0xffff_ffff, 0x5555_5555, 0xaaaa_aaaa, 77, 0x0001_0000];

impl World {
    pub fn new(name: &str) -> Self {
        let chain = hash::chain_id(name.as_bytes());
        let mut g = [0u8; 64];
        g[..32].copy_from_slice(&lab32(&format!("{name}/genesis/0")));
        g[32..].copy_from_slice(&lab32(&format!("{name}/genesis/1")));
        Self { chain, domain: hash::statement_domain(&chain, &g), tree: SparseTree::new(), count: 0 }
    }

    pub fn asset(&self, label: &str) -> Digest {
        hash::asset_id(&self.chain, &lab(&format!("asset-secret/{label}")))
    }

    /// Creates a note owned by `who` and appends its leaf.
    pub fn note(&mut self, who: &str, asset: Digest, amount: u64) -> Owned {
        let ask = lab(&format!("{who}/ask"));
        let nk = lab(&format!("{who}/nk"));
        let n = self.count;
        self.count += 1;
        let index = POSITIONS[n as usize % POSITIONS.len()].wrapping_add(1000 * (n / POSITIONS.len() as u32));
        let note = Note { asset, amount, owner: hash::owner(&ask, &nk), salt: lab(&format!("{who}/salt/{n}")) };
        self.tree.set(index, note.leaf(&self.chain));
        Owned { note, ask, nk, index }
    }

    pub fn input(&self, o: &Owned) -> Input {
        Input { note: o.note.clone(), ask: o.ask, nk: o.nk, index: o.index, path: self.tree.path(o.index) }
    }

    pub fn dummy_input(&self, label: &str) -> Input {
        let ask = lab(&format!("dummy/{label}/ask"));
        let nk = lab(&format!("dummy/{label}/nk"));
        Input {
            note: Note { asset: ZERO_DIGEST, amount: 0, owner: hash::owner(&ask, &nk), salt: lab(&format!("dummy/{label}/salt")) },
            ask,
            nk,
            index: 0,
            path: [ZERO_DIGEST; DEPTH],
        }
    }

    pub fn out(&self, who: &str, label: &str, asset: Digest, amount: u64) -> Note {
        let owner = hash::owner(&lab(&format!("{who}/ask")), &lab(&format!("{who}/nk")));
        if amount == 0 {
            Note { asset: ZERO_DIGEST, amount: 0, owner, salt: lab(&format!("{who}/out-salt/{label}")) }
        } else {
            Note { asset, amount, owner, salt: lab(&format!("{who}/out-salt/{label}")) }
        }
    }

    /// A witness of `kind` with the public values that follow from the notes filled in.
    pub fn witness(&self, label: &str, kind: u8, inputs: [Input; 2], outputs: [Note; 2]) -> Witness {
        let statement = Statement {
            kind,
            expires: 5000,
            chain: self.chain,
            domain: self.domain,
            envelopes: [lab32(&format!("{label}/env0")), lab32(&format!("{label}/env1"))],
            ..Statement::default()
        };
        let mut w = Witness {
            statement,
            inputs,
            outputs,
            issuance_secret: ZERO_DIGEST,
            issuance_supply: 0,
            issuance_salt: ZERO_DIGEST,
            terms: Terms::zero(),
            recipient_owner: ZERO_DIGEST,
            recipient_salt: ZERO_DIGEST,
        };
        self.refresh(&mut w);
        w
    }

    /// Recomputes root, nullifiers and output commitments from the witness.
    pub fn refresh(&self, w: &mut Witness) {
        w.statement.root = self.tree.root();
        for i in 0..2 {
            let leaf = w.inputs[i].note.leaf(&self.chain);
            w.statement.nullifiers[i] = hash::nullifier(&w.inputs[i].nk, &leaf, &self.chain);
            w.statement.outputs[i] = w.outputs[i].leaf(&self.chain);
        }
    }
}

#[derive(Clone)]
pub struct Fixture {
    pub name: &'static str,
    pub witness: Witness,
}

pub struct Fixtures {
    pub world: World,
    pub valid: Vec<Fixture>,
    /// (role-0 name, role-1 name)
    pub pairs: Vec<(&'static str, &'static str)>,
}

fn exchange_pair(
    world: &World,
    kind: u8,
    label: &str,
    a: (&Owned, &str),
    b: (&Owned, &str),
    amount_a: u64,
    amount_b: u64,
    fee: Option<(Digest, u64, &Owned)>,
) -> (Witness, Witness) {
    let asset_a = a.0.note.asset;
    let asset_b = b.0.note.asset;
    // role 0 gives A, takes B
    let mut w0 = world.witness(
        &format!("{label}/0"),
        kind,
        [world.input(a.0), world.dummy_input(&format!("{label}/0"))],
        [
            world.out(a.1, &format!("{label}/take"), asset_b, amount_b),
            world.out(a.1, &format!("{label}/change"), asset_a, a.0.note.amount - amount_a),
        ],
    );
    if let Some((fee_asset, fee_amount, fee_note)) = fee {
        w0.inputs[1] = world.input(fee_note);
        w0.statement.fee_asset = fee_asset;
        w0.statement.fee_amount = fee_amount;
        world.refresh(&mut w0);
    }
    let mut w1 = world.witness(
        &format!("{label}/1"),
        kind,
        [world.dummy_input(&format!("{label}/1")), world.input(b.0)],
        [
            world.out(b.1, &format!("{label}/take"), asset_a, amount_a),
            world.out(b.1, &format!("{label}/change"), asset_b, b.0.note.amount - amount_b),
        ],
    );
    w1.statement.role = 1;
    let nonce = lab(&format!("{label}/nonce"));
    for w in [&mut w0, &mut w1] {
        w.terms = Terms { asset_a, amount_a, asset_b, amount_b, counter_outputs: [ZERO_DIGEST; 2], nonce };
    }
    w0.terms.counter_outputs = w1.statement.outputs;
    w1.terms.counter_outputs = w0.statement.outputs;
    for w in [&mut w0, &mut w1] {
        w.statement.exchange_binding = hash::exchange_binding(&w.exchange_terms());
        if kind == KIND_EXCHANGE_PUBLIC {
            w.statement.swap_asset_a = asset_a;
            w.statement.swap_amount_a = amount_a;
            w.statement.swap_asset_b = asset_b;
            w.statement.swap_amount_b = amount_b;
        }
    }
    (w0, w1)
}

fn pool(world: &World, label: &str, kind: u8, who: &str, note: &Owned, amount_in: u64, min_out: u64) -> Witness {
    let mut w = world.witness(
        label,
        kind,
        [world.input(note), world.dummy_input(label)],
        [world.out(who, &format!("{label}/change"), note.note.asset, note.note.amount - amount_in), world.out(who, &format!("{label}/none"), ZERO_DIGEST, 0)],
    );
    w.recipient_owner = hash::owner(&lab(&format!("{who}/ask")), &lab(&format!("{who}/nk")));
    w.recipient_salt = lab(&format!("{label}/recipient-salt"));
    let s = &mut w.statement;
    s.market_ref = lab32(&format!("{label}/pool-id"));
    s.value_asset = note.note.asset;
    s.value_amount = amount_in;
    s.min_out = min_out;
    s.recipient_binding = hash::binding(&world.chain, &w.recipient_owner, &w.recipient_salt);
    s.market_envelope = lab32(&format!("{label}/market-envelope"));
    w
}

/// The base set of valid witnesses: every kind, both roles, dummies first and last, change,
/// fee, two assets, extreme amounts.
pub fn fixtures() -> Fixtures {
    let mut world = World::new("lathen-v5-fixture");
    let xlh = hash::native_asset_id();
    let tok = world.asset("token");
    let fee_asset = world.asset("fee");

    let a1 = world.note("alice", xlh, 1_000_000);
    let a2 = world.note("alice", xlh, 250);
    let a3 = world.note("alice", tok, 77_000);
    let b1 = world.note("bob", tok, 5_000_000_000);
    let b2 = world.note("bob", xlh, MAX_AMOUNT);
    let a4 = world.note("alice", fee_asset, 40);
    let c1 = world.note("carol", xlh, (1 << 42) + (1 << 21) + 5);
    let c2 = world.note("carol", xlh, (1 << 62) - 1);
    let world_ro = world.clone();
    let wd = &world_ro;

    let mut valid: Vec<Fixture> = Vec::new();
    let mut push = |name: &'static str, witness: Witness| valid.push(Fixture { name, witness });

    // ---- kind 1: issuance ----
    let issuance = |label: &str, supply: u64, split: u64| {
        let secret = lab(&format!("{label}/issuance-secret"));
        let asset = hash::asset_id(&wd.chain, &secret);
        let mut w = wd.witness(
            label,
            KIND_ISSUANCE,
            [wd.dummy_input(&format!("{label}/a")), wd.dummy_input(&format!("{label}/b"))],
            [wd.out("alice", &format!("{label}/0"), asset, supply - split), wd.out("bob", &format!("{label}/1"), asset, split)],
        );
        w.issuance_secret = secret;
        w.issuance_supply = supply;
        w.issuance_salt = lab(&format!("{label}/issuance-salt"));
        w.statement.issuance_asset = asset;
        w.statement.issuance_cap = hash::cap(&w.issuance_salt, &asset, supply);
        w
    };
    push("issuance-two-outputs", issuance("issuance-two-outputs", 1_000_000_000, 400_000_000));
    push("issuance-one-output", issuance("issuance-one-output", 21, 0));
    push("issuance-max-supply", issuance("issuance-max-supply", MAX_AMOUNT, 1));

    // ---- kind 0: spend ----
    push(
        "transfer-with-change",
        wd.witness("t1", KIND_SPEND, [wd.input(&a1), wd.dummy_input("t1")], [wd.out("bob", "t1/0", xlh, 300_000), wd.out("alice", "t1/1", xlh, 700_000)]),
    );
    push(
        "transfer-exact-dummy-output",
        wd.witness("t2", KIND_SPEND, [wd.input(&a2), wd.dummy_input("t2")], [wd.out("bob", "t2/0", xlh, 250), wd.out("alice", "t2/1", ZERO_DIGEST, 0)]),
    );
    push(
        "transfer-dummy-input-first",
        wd.witness("t3", KIND_SPEND, [wd.dummy_input("t3"), wd.input(&a2)], [wd.out("alice", "t3/0", ZERO_DIGEST, 0), wd.out("bob", "t3/1", xlh, 250)]),
    );
    push(
        "merge-two-notes",
        wd.witness("m1", KIND_SPEND, [wd.input(&a1), wd.input(&a2)], [wd.out("alice", "m1/0", xlh, 1_000_250), wd.out("alice", "m1/1", ZERO_DIGEST, 0)]),
    );
    push(
        "split-one-note",
        wd.witness("s1", KIND_SPEND, [wd.input(&c1), wd.dummy_input("s1")], [wd.out("carol", "s1/0", xlh, 1 << 42), wd.out("carol", "s1/1", xlh, (1 << 21) + 5)]),
    );
    push(
        "two-assets",
        wd.witness("ta", KIND_SPEND, [wd.input(&a1), wd.input(&a3)], [wd.out("bob", "ta/0", tok, 77_000), wd.out("bob", "ta/1", xlh, 1_000_000)]),
    );
    {
        let mut w = wd.witness("tf", KIND_SPEND, [wd.input(&a1), wd.input(&a4)], [wd.out("bob", "tf/0", xlh, 1_000_000), wd.out("alice", "tf/1", fee_asset, 33)]);
        w.statement.fee_asset = fee_asset;
        w.statement.fee_amount = 7;
        push("transfer-with-fee-other-asset", w);
    }
    {
        let mut w = wd.witness("tg", KIND_SPEND, [wd.input(&a1), wd.dummy_input("tg")], [wd.out("bob", "tg/0", xlh, 999_990), wd.out("alice", "tg/1", ZERO_DIGEST, 0)]);
        w.statement.fee_asset = xlh;
        w.statement.fee_amount = 10;
        push("transfer-with-fee-same-asset", w);
    }
    push(
        "transfer-max-amount",
        wd.witness("tm", KIND_SPEND, [wd.input(&b2), wd.dummy_input("tm")], [wd.out("alice", "tm/0", xlh, MAX_AMOUNT - 1), wd.out("bob", "tm/1", xlh, 1)]),
    );
    push(
        "merge-large-carries",
        wd.witness("ml", KIND_SPEND, [wd.input(&c2), wd.input(&c1)], [wd.out("carol", "ml/0", xlh, (1 << 62) - 1 + (1 << 42)), wd.out("carol", "ml/1", xlh, (1 << 21) + 5)]),
    );

    // ---- kinds 2, 3: exchange halves ----
    let mut pairs = Vec::new();
    let (p0, p1) = exchange_pair(wd, KIND_EXCHANGE_PRIVATE, "xp", (&a1, "alice"), (&b1, "bob"), 600_000, 4_000_000_000, None);
    push("private-exchange-with-change-role0", p0);
    push("private-exchange-with-change-role1", p1);
    pairs.push(("private-exchange-with-change-role0", "private-exchange-with-change-role1"));
    let (p0, p1) = exchange_pair(wd, KIND_EXCHANGE_PRIVATE, "xe", (&a2, "alice"), (&b1, "bob"), 250, 5_000_000_000, None);
    push("private-exchange-exact-role0", p0);
    push("private-exchange-exact-role1", p1);
    pairs.push(("private-exchange-exact-role0", "private-exchange-exact-role1"));
    let (p0, p1) = exchange_pair(wd, KIND_EXCHANGE_PUBLIC, "xq", (&a1, "alice"), (&b1, "bob"), 1, 2, None);
    push("public-exchange-with-change-role0", p0);
    push("public-exchange-with-change-role1", p1);
    pairs.push(("public-exchange-with-change-role0", "public-exchange-with-change-role1"));
    let (p0, p1) = exchange_pair(wd, KIND_EXCHANGE_PUBLIC, "xf", (&a3, "alice"), (&b2, "bob"), 77_000, MAX_AMOUNT, Some((fee_asset, 40, &a4)));
    push("public-exchange-three-assets-role0", p0);
    push("public-exchange-three-assets-role1", p1);
    pairs.push(("public-exchange-three-assets-role0", "public-exchange-three-assets-role1"));

    // ---- kinds 4, 5: pool intents ----
    push("pool-buy-with-change", pool(wd, "pb1", KIND_POOL_BUY, "alice", &a1, 1_000, 31_000_000));
    push("pool-buy-exact", pool(wd, "pb2", KIND_POOL_BUY, "alice", &a2, 250, 1));
    push("pool-sell-with-change", pool(wd, "ps1", KIND_POOL_SELL, "alice", &a3, 50_000, 12));
    push("pool-sell-all", pool(wd, "ps2", KIND_POOL_SELL, "bob", &b1, 5_000_000_000, MAX_AMOUNT));
    {
        let mut w = pool(wd, "pb3", KIND_POOL_BUY, "alice", &a1, 500_000, 2);
        w.inputs[1] = wd.input(&a4);
        w.outputs[1] = wd.out("alice", "pb3/fee-change", fee_asset, 39);
        w.statement.fee_asset = fee_asset;
        w.statement.fee_amount = 1;
        wd.refresh(&mut w);
        push("pool-buy-with-fee", w);
    }

    // ---- kind 6: launch ----
    {
        let mut w = wd.witness("l1", KIND_LAUNCH, [wd.input(&a1), wd.dummy_input("l1")], [wd.out("alice", "l1/0", xlh, 900_000), wd.out("alice", "l1/1", ZERO_DIGEST, 0)]);
        w.statement.market_ref = lab32("l1/params-hash");
        w.statement.value_asset = xlh;
        w.statement.value_amount = 100_000;
        push("launch-with-fee", w);
    }
    {
        let mut w = wd.witness("l2", KIND_LAUNCH, [wd.input(&a2), wd.dummy_input("l2")], [wd.out("alice", "l2/0", xlh, 250), wd.out("alice", "l2/1", ZERO_DIGEST, 0)]);
        w.statement.market_ref = lab32("l2/params-hash");
        push("launch-zero-fee", w);
    }

    Fixtures { world: world_ro, valid, pairs }
}

pub fn fixture(name: &str) -> Witness {
    fixtures().valid.into_iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no fixture {name}")).witness
}
