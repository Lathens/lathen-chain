// The JavaScript codec (js/v5-codec.mjs), the JS witness relation (checkWitnessV5) and the v5
// tree against the STAGED proof module's own vectors (staging/v5/vectors) and the module
// itself (staging/v5/js/lathen-v5.mjs + pkg/). These are the authoritative cross-checks of
// FORMAT.md 5, 6, 7 and 8.1: same bytes, same public inputs, same refusal reasons in the same
// order. Nothing here is a proof check (see tests/v5-genuine.test.mjs).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import * as c5 from "../js/v5-codec.mjs";
import { checkWitnessV5 } from "../js/fixture-chain-v5.mjs";
import { rootFromPath, EMPTY, Frontier, installTreeAcceleratorV5, uninstallTreeAcceleratorV5, treeAcceleratorV5 } from "../js/v5-tree.mjs";

const VECTORS = fileURLToPath(new URL("../staging/v5/vectors/", import.meta.url));
const read = (name) => JSON.parse(fs.readFileSync(VECTORS + name, "utf8"));
const journals = read("journals.json"),
  valid = read("valid.json"),
  invalid = read("invalid.json"),
  genesisVectors = read("genesis.json"),
  pool = read("pool.json");
const reasonOf = (fn) => {
  try {
    fn();
    return "ok";
  } catch (error) {
    return error.message;
  }
};
let mod;
test.before(async () => {
  const m = await import("../staging/v5/js/lathen-v5.mjs");
  await m.init();
  mod = m.api();
});

test("v5 vectors: the module is the staged build (circuit id and parameter set of REPORT.md)", () => {
  assert.equal(mod.info().circuitId, "9d5f12d4edffd05459acfbc7f38700f7e231f74d154a5ac26d03bddc66d81048");
  assert.equal(mod.info().parameterSetId, "lathen-v5/koalabear-ext4/keccak256/hiding-fri/blowup4-q44-pow16/1");
  assert.equal(mod.info().maxProofBytes, c5.MAX_PROOF_BYTES);
  assert.equal(valid.circuit_id, mod.info().circuitId);
});

test("v5 vectors: all 109 rejected journals - codec and module give the exact expected reason (FORMAT.md 8.1 order)", () => {
  assert.equal(journals.rejected.length, 109);
  const orderCases = journals.rejected.filter((r) => r.name.startsWith("order/"));
  assert.equal(orderCases.length, 7, "the seven two-fault refusal-order cases");
  const reasons = new Set();
  for (const r of journals.rejected) {
    const bytes = c5.hexToBytes(r.journal_hex);
    assert.equal(reasonOf(() => c5.validateStatement(bytes)), r.expected, `codec: ${r.name}`);
    assert.deepEqual(mod.validateStatement(bytes), { ok: false, reason: r.expected }, `module: ${r.name}`);
    reasons.add(r.expected);
  }
  // Every reason string of FORMAT.md 8.1 is exercised.
  for (const reason of [
    "truncated wire", "trailing wire bytes", "statement wire domain", "noncanonical kind", "noncanonical role",
    "noncanonical field element", "amount range", "noncanonical statement", "invalid domain", "invalid fee",
    "duplicate note", "output binding", "duplicate output", "issuance fee", "exchange binding", "market terms", "recipient binding",
  ])
    assert.ok(reasons.has(reason), reason);
});

test("v5 vectors: accepted journals decode, re-encode byte for byte and pass both implementations", () => {
  assert.equal(journals.accepted.length, 9);
  for (const a of journals.accepted) {
    const bytes = c5.hexToBytes(a.journal_hex);
    const s = c5.validateStatement(bytes);
    assert.equal(c5.bytesToHex(c5.encodeJournal(s)), a.journal_hex, a.name);
    assert.deepEqual(c5.normalizeStatement(a.journal), s, a.name);
    assert.deepEqual(mod.validateStatement(bytes), { ok: true }, a.name);
    assert.deepEqual(c5.publicInputs(bytes), a.public_inputs, a.name);
  }
});

test("v5 vectors: 28 valid witnesses - journal, witness, public inputs, tx id and relation agree with the module", () => {
  assert.equal(valid.vectors.length, 28);
  const kinds = new Set();
  for (const v of valid.vectors) {
    const journal = c5.hexToBytes(v.journal_hex),
      wire = c5.hexToBytes(v.witness_hex);
    const s = c5.decodeJournal(journal);
    assert.equal(c5.bytesToHex(c5.encodeJournal(s)), v.journal_hex, v.name);
    assert.deepEqual(s, c5.normalizeStatement(v.journal), v.name);
    assert.deepEqual(c5.publicInputs(journal), v.public_inputs, v.name);
    assert.equal(c5.transactionId([v.journal_hex]), v.transaction_id_single, v.name);
    const w = c5.decodeWitness(wire);
    assert.equal(c5.bytesToHex(c5.encodeWitness(w)), v.witness_hex, v.name);
    assert.equal(c5.bytesToHex(wire.subarray(4, 4 + c5.JOURNAL_BYTES)), v.journal_hex, v.name);
    assert.equal(checkWitnessV5(wire), null, `JS relation: ${v.name}`);
    assert.deepEqual(mod.checkWitness(wire), { ok: true }, `module pre-check: ${v.name}`);
    // Hashes recomputed by the codec equal the vector's intermediates.
    v.intermediate.inputs.forEach((i, k) => {
      const inp = w.inputs[k];
      assert.equal(c5.ownerOf(inp.ask, inp.nk), i.owner, `${v.name} owner ${k}`);
      assert.equal(c5.noteBinding(s.chain, inp.note.owner, inp.note.salt), i.binding, `${v.name} binding ${k}`);
      assert.equal(i.leaf, c5.noteLeaf(i.binding, inp.note.asset, BigInt(inp.note.amount)), `${v.name} leaf ${k}`);
      assert.equal(c5.noteNullifier(inp.nk, i.leaf, s.chain), i.nullifier, `${v.name} nullifier ${k}`);
      assert.equal(c5.bytesToHex(rootFromPath(Buffer.from(i.leaf, "hex"), inp.index, inp.path.map((p) => Buffer.from(p, "hex")))), i.root_from_path, `${v.name} root ${k}`);
    });
    kinds.add(v.kind);
  }
  assert.deepEqual([...kinds].sort(), [0, 1, 2, 3, 4, 5, 6]);
});

test("v5 vectors: 275 invalid witnesses - the JS relation and the module's pre-check give the same reason", () => {
  assert.equal(invalid.vectors.length, 275);
  let same = 0;
  const differs = [];
  for (const v of invalid.vectors) {
    const wire = c5.hexToBytes(v.witness_hex),
      js = checkWitnessV5(wire),
      native = mod.checkWitness(wire);
    assert.deepEqual(native, { ok: false, reason: v.expected }, `module: ${v.name}`);
    assert.notEqual(js, null, `JS relation accepts ${v.name}`);
    if (js === v.expected) same++;
    else differs.push(`${v.name}: ${js} / ${v.expected}`);
  }
  // The JS relation (the fixture's transcription) names exactly the module's pre-check reason.
  assert.equal(same, 275, `JS relation differs from the module's pre-check:\n${differs.join("\n")}`);
});

test("v5 vectors: genesis leaves and roots, and the pool's ledger-created leaves", () => {
  const f = new Frontier();
  assert.equal(f.rootHex(), genesisVectors.empty_root);
  genesisVectors.notes.forEach((n, i) => {
    assert.equal(c5.noteLeaf(n.binding, genesisVectors.native_asset_id, BigInt(n.amount)), n.leaf, `genesis leaf ${i}`);
    f.append(Buffer.from(n.leaf, "hex"));
    assert.equal(f.rootHex(), genesisVectors.root_after_each_append[i], `genesis root ${i}`);
  });
  assert.equal(genesisVectors.native_asset_id, c5.NATIVE_ASSET_ID);
  for (const intent of pool.intents)
    for (const s of intent.settlements ?? [])
      if (s.ledger_created_leaf)
        assert.equal(c5.noteLeaf(intent.recipient_binding, s.asset_out, BigInt(s.amount_out)), s.ledger_created_leaf, intent.name);
});

test("v5 vectors: batched tree hashing (module merklePathNodes / nodesBatch) equals the pure-JS tree", () => {
  assert.equal(treeAcceleratorV5(), null);
  const leaves = Array.from({ length: 300 }, () => Buffer.from(c5.randomDigest(), "hex"));
  const run = () => {
    const f = new Frontier(),
      roots = [];
    for (const leaf of leaves) {
      f.append(leaf);
      roots.push(f.rootHex(), f.edges().map((e) => e.toString("hex")).join(""));
    }
    return roots;
  };
  const pure = run();
  assert.ok(installTreeAcceleratorV5(mod, { label: "staged module" }));
  try {
    assert.equal(treeAcceleratorV5(), "staged module");
    assert.deepEqual(run(), pure);
    // Non-canonical children: the pure-JS refusal message is kept.
    const bad = Buffer.alloc(32, 0xff);
    assert.throws(() => rootFromPath(bad, 0, EMPTY.slice(0, 32)), /noncanonical field element/);
  } finally {
    uninstallTreeAcceleratorV5();
  }
  // A module whose tree differs is refused outright.
  const wrong = { merklePathNodes: (l, i, s) => mod.merklePathNodes(l, i ^ 1, s) };
  assert.throws(() => installTreeAcceleratorV5(wrong), /differs/);
  assert.equal(treeAcceleratorV5(), null);
});
