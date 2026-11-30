//! Writes vectors/hashes.json (argument 1) and the constants block of the JavaScript reference
//! (argument 2). Deterministic. All "secrets" are byte hashes of public labels.
use lathen_stark_v5::field::*;
use lathen_stark_v5::hash::*;
use lathen_stark_v5::tree::SparseTree;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use serde_json::{Value, json};

type LL = GenericPoseidon2LinearLayersKoalaBear;

fn u(x: &F) -> u32 {
    x.as_canonical_u32()
}
fn us(x: &[F]) -> Vec<u32> {
    x.iter().map(u).collect()
}
fn hx(d: &Digest) -> String {
    hexs(&digest_to_bytes(d))
}
fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
/// Test-only label digest (tag 255).
fn lab(s: &str) -> Digest {
    pb(255, s.as_bytes())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out_json = &args[1];
    let out_js = &args[2];

    // ---- linear layers: extract matrices from the library and check their structure ----
    let mut ext = vec![vec![0u32; 24]; 24];
    let mut int = vec![vec![0u32; 24]; 24];
    for j in 0..24 {
        let mut e = [F::ZERO; 24];
        e[j] = F::ONE;
        let mut a = e;
        <LL as GenericPoseidon2LinearLayers<24>>::external_linear_layer(&mut a);
        let mut b = e;
        <LL as GenericPoseidon2LinearLayers<24>>::internal_linear_layer(&mut b);
        for i in 0..24 {
            ext[i][j] = u(&a[i]);
            int[i][j] = u(&b[i]);
        }
    }
    // internal: all-ones plus a diagonal
    let mut diag = vec![0u32; 24];
    for i in 0..24 {
        for j in 0..24 {
            if i != j {
                assert_eq!(int[i][j], 1, "internal matrix is not J + diag");
            }
        }
        diag[i] = (int[i][i] + P - 1) % P;
    }
    // external: circ(2*M4, M4, ..., M4) with M4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
    let m4 = [[2u32, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]];
    for i in 0..24 {
        for j in 0..24 {
            let base = m4[i % 4][j % 4];
            let want = if i / 4 == j / 4 { 2 * base } else { base };
            assert_eq!(ext[i][j], want, "external matrix structure");
        }
    }
    let rc_i: Vec<Vec<u32>> = KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL.iter().map(|r| us(r)).collect();
    let rc_f: Vec<Vec<u32>> = KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL.iter().map(|r| us(r)).collect();
    let rc_p: Vec<u32> = us(&KOALABEAR_POSEIDON2_RC_24_INTERNAL);

    // ---- permutation vectors ----
    let mut perms = Vec::new();
    let mut inputs: Vec<[F; 24]> = vec![[F::ZERO; 24], core::array::from_fn(|i| F::new(i as u32))];
    inputs.push([F::new(P - 1); 24]);
    for k in 0..5 {
        let a = lab(&format!("perm/{k}/a"));
        let b = lab(&format!("perm/{k}/b"));
        let c = lab(&format!("perm/{k}/c"));
        inputs.push(core::array::from_fn(|i| [a, b, c][i / 8][i % 8]));
    }
    for i in inputs {
        let mut o = i;
        permute(&mut o);
        perms.push(json!({"input": us(&i), "output": us(&o)}));
    }

    // ---- sponge and byte-hash vectors ----
    let mut sponges = Vec::new();
    for (iv0, n) in [(9u32, 0usize), (5, 1), (300, 15), (301, 16), (302, 17), (303, 32), (304, 33), (24584, 96)] {
        let m: Vec<F> = (0..n).map(|i| F::new((i as u32 * 7919 + iv0) % P)).collect();
        sponges.push(json!({"iv0": iv0, "message": us(&m), "digest": hx(&sponge(iv0, &m))}));
    }
    let mut pbs = Vec::new();
    for (t, n) in [(16u32, 0usize), (17, 1), (18, 2), (19, 3), (20, 4), (21, 44), (22, 45), (23, 46), (24, 47), (25, 96), (26, 1000)] {
        let bytes: Vec<u8> = (0..n).map(|i| (i * 131 + 7) as u8).collect();
        pbs.push(json!({"tag": t, "bytes": hexs(&bytes), "digest": hx(&pb(t, &bytes))}));
    }
    pbs.push(json!({"tag": 255, "bytes": hexs(b"perm/0/a"), "digest": hx(&lab("perm/0/a")), "comment": "label digests of these vectors: PB_255(ascii label)"}));

    // ---- named hashes ----
    let chain = chain_id(b"lathen-v5-vectors");
    let genesis = [0x5au8; 64];
    let domain = statement_domain(&chain, &genesis);
    let ask = lab("ask");
    let nk = lab("nk");
    let salt = lab("salt");
    let own = owner(&ask, &nk);
    let bind = binding(&chain, &own, &salt);
    let asset = native_asset_id();
    let amounts: [u64; 6] = [0, 1, 2097151, 2097152, 123456789012345, MAX_AMOUNT];
    let leaves: Vec<Value> = amounts
        .iter()
        .map(|a| json!({"binding": hx(&bind), "asset": hx(&asset), "amount": a.to_string(), "limbs": us(&amount_limbs(*a).unwrap()), "leaf": hx(&leaf(&bind, &asset, *a))}))
        .collect();
    let lf = leaf(&bind, &asset, 123456789012345);
    let nf = nullifier(&nk, &lf, &chain);
    let secret = lab("issuance-secret");
    let plain = asset_id(&chain, &secret);
    let isalt = lab("issuance-salt");
    let capv = cap(&isalt, &plain, 1_000_000);
    let terms = ExchangeTerms {
        chain,
        domain,
        kind: 3,
        expires: 4242,
        asset_a: plain,
        amount_a: 700,
        asset_b: asset,
        amount_b: 9_000_000_000,
        nonce: lab("nonce"),
        out_r0: [lab("o00"), lab("o01")],
        out_r1: [lab("o10"), lab("o11")],
    };
    let ext_id = [0xabu8; 32];

    // ---- tree ----
    let empties: Vec<String> = empty_subtrees().iter().map(hx).collect();
    let mut tree = SparseTree::new();
    let positions: [u32; 4] = [0, 1, 0x8000_0000, 0xffff_ffff];
    let tl: Vec<Digest> = (0..4).map(|i| leaf(&bind, &asset, 1000 + i as u64)).collect();
    for (p, l) in positions.iter().zip(&tl) {
        tree.set(*p, *l);
    }
    let root = tree.root();
    let paths: Vec<Value> = positions
        .iter()
        .zip(&tl)
        .map(|(p, l)| {
            let path = tree.path(*p);
            assert_eq!(merkle_root(l, *p, &path), root);
            json!({"index": p, "leaf": hx(l), "path": path.iter().map(hx).collect::<Vec<_>>()})
        })
        .collect();

    // ---- encodings ----
    let mut noncanon = [0u8; 32];
    noncanon[4..8].copy_from_slice(&P.to_le_bytes());
    let mut maxcanon = [0u8; 32];
    for i in 0..8 {
        maxcanon[4 * i..4 * i + 4].copy_from_slice(&(P - 1).to_le_bytes());
    }
    let b32: [u8; 32] = core::array::from_fn(|i| (i * 37 + 1) as u8);

    let doc = json!({
        "status": "STAGED CANDIDATE, NOT ACTIVATED. Synthetic vectors: every secret is PB_255 of a public label.",
        "field": {"p": P},
        "poseidon2": {
            "width": 24, "sbox_degree": 3, "full_rounds": 8, "partial_rounds": 23,
            "source": "Plonky3 0d803737b681774186cd283b1fd2d8e493655c82, p3_koala_bear::default_koalabear_poseidon2_24",
            "rc_external_initial": rc_i, "rc_external_final": rc_f, "rc_internal": rc_p,
            "internal_diagonal": diag,
            "internal_matrix": "all-ones + diag(internal_diagonal)",
            "external_matrix": "circ(2*M4, M4, M4, M4, M4, M4), M4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]",
            "permutations": perms,
        },
        "sponge": sponges,
        "byte_hash": pbs,
        "encodings": {
            "digest_canonical_max": hexs(&maxcanon),
            "digest_noncanonical": [hexs(&noncanon), hexs(&[0xffu8; 32]), "0100007f00000000000000000000000000000000000000000000000000000000"],
            "bytes32": {"bytes": hexs(&b32), "elements": us(&bytes32_elems(&b32))},
            "amount_limbs": amounts.iter().map(|a| json!({"amount": a.to_string(), "limbs": us(&amount_limbs(*a).unwrap())})).collect::<Vec<_>>(),
            "amount_rejected": ["9223372036854775808", "18446744073709551615"],
        },
        "named": {
            "chain_seed": hexs(b"lathen-v5-vectors"), "chain": hx(&chain),
            "genesis_hash": hexs(&genesis), "domain": hx(&domain),
            "native_asset_label": String::from_utf8_lossy(NATIVE_ASSET_LABEL), "native_asset_id": hx(&asset),
            "external_asset": {"id": hexs(&ext_id), "asset": hx(&external_asset(&ext_id))},
            "ask": hx(&ask), "nk": hx(&nk), "salt": hx(&salt),
            "owner": hx(&own), "binding": hx(&bind),
            "leaves": leaves,
            "nullifier": {"nk": hx(&nk), "leaf": hx(&lf), "chain": hx(&chain), "nullifier": hx(&nf)},
            "node": {"left": hx(&lab("l")), "right": hx(&lab("r")), "node": hx(&node(&lab("l"), &lab("r")))},
            "plain_asset": {"chain": hx(&chain), "issuance_secret": hx(&secret), "asset": hx(&plain)},
            "cap": {"issuance_salt": hx(&isalt), "asset": hx(&plain), "supply": "1000000", "cap": hx(&capv)},
            "exchange": {
                "chain": hx(&terms.chain), "domain": hx(&terms.domain), "kind": terms.kind, "expires": terms.expires.to_string(),
                "asset_a": hx(&terms.asset_a), "amount_a": terms.amount_a.to_string(),
                "asset_b": hx(&terms.asset_b), "amount_b": terms.amount_b.to_string(),
                "nonce": hx(&terms.nonce),
                "outputs_role0": [hx(&terms.out_r0[0]), hx(&terms.out_r0[1])],
                "outputs_role1": [hx(&terms.out_r1[0]), hx(&terms.out_r1[1])],
                "preimage": us(&exchange_preimage(&terms)),
                "binding": hx(&exchange_binding(&terms)),
            },
        },
        "tree": {
            "depth": DEPTH, "empty_leaf": hx(&empty_leaf()), "empty": empties,
            "sparse": {"root": hx(&root), "leaves": paths},
        },
    });
    std::fs::write(out_json, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();

    let mut js = String::new();
    js.push_str("// ---- generated by src/bin/gen_hashes.rs from the pinned library; do not edit ----\n");
    js.push_str(&format!("const RC_EXT_INITIAL = {};\n", serde_json::to_string(&rc_i).unwrap()));
    js.push_str(&format!("const RC_EXT_FINAL = {};\n", serde_json::to_string(&rc_f).unwrap()));
    js.push_str(&format!("const RC_INTERNAL = {};\n", serde_json::to_string(&rc_p).unwrap()));
    js.push_str(&format!("const INTERNAL_DIAG = {};\n", serde_json::to_string(&diag).unwrap()));
    js.push_str(&format!(
        "const EMPTY_HEX = {};\n",
        serde_json::to_string(&empty_subtrees().iter().map(hx).collect::<Vec<_>>()).unwrap()
    ));
    js.push_str(&format!("const NATIVE_ASSET_ID_HEX = \"{}\";\n", hx(&asset)));
    js.push_str("// ---- end of generated block ----\n");
    std::fs::write(out_js, js).unwrap();
    println!("wrote {out_json} and {out_js}");
}
