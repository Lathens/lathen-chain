// node vectors/verify-vectors.mjs   (from shielded-core/staging/v5)
//
// Check of the v5 vectors in JavaScript.
// Shares no code with the Rust generator: the layouts, the statement validation and the whole
// witness pre-check are re-implemented here from FORMAT.md on top of the pure-JavaScript hash
// reference (js/poseidon2-koalabear.mjs). If pkg/ (the wasm build) is present, the same vectors
// are also run through the wasm prover/verifier API.
// Separate code from the Rust implementation.
import { readFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import * as H from "../js/poseidon2-koalabear.mjs";

const dir = new URL("./", import.meta.url);
const load = (n) => JSON.parse(readFileSync(new URL(n, dir), "utf8"));
const hex = H.toHex;
const un = H.fromHex;
let checks = 0;
const fail = (msg) => {
  console.error("FAIL: " + msg);
  process.exit(1);
};
const eq = (a, b, what) => {
  checks++;
  const sa = typeof a === "string" ? a : JSON.stringify(a);
  const sb = typeof b === "string" ? b : JSON.stringify(b);
  if (sa !== sb) fail(`${what}\n  got      ${sa.slice(0, 300)}\n  expected ${sb.slice(0, 300)}`);
};
const ok = (c, what) => {
  checks++;
  if (!c) fail(what);
};

const MAX = (1n << 63n) - 1n;
const P = H.P;
const ZERO = new Uint8Array(32);
const isZero = (b) => b.every((x) => x === 0);
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ------------------------------------------------------------------ layouts (FORMAT.md 5, 6)

const J = [
  // name, offset, type: D digest, B bytes32, A amount
  ["expires", 12, "A"], ["chain", 20, "D"], ["domain", 52, "D"], ["root", 84, "D"],
  ["nullifier0", 116, "D"], ["nullifier1", 148, "D"], ["output0", 180, "D"], ["output1", 212, "D"],
  ["envelope0", 244, "B"], ["envelope1", 276, "B"], ["fee_asset", 308, "D"], ["fee_amount", 340, "A"],
  ["issuance_asset", 348, "D"], ["issuance_cap", 380, "D"], ["exchange_binding", 412, "D"],
  ["swap_asset_a", 444, "D"], ["swap_amount_a", 476, "A"], ["swap_asset_b", 484, "D"], ["swap_amount_b", 516, "A"],
  ["market_ref", 524, "B"], ["value_asset", 556, "D"], ["value_amount", 588, "A"], ["min_out", 596, "A"],
  ["recipient_binding", 604, "D"], ["market_envelope", 636, "B"],
];

const u64at = (b, o) => {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i]);
  return v;
};
const u32at = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 16777216;

class Reject extends Error {}
const reject = (r) => {
  throw new Reject(r);
};
const digestAt = (b, o) => {
  const d = b.slice(o, o + 32);
  if (!H.isCanonicalDigest(d)) reject("noncanonical field element");
  return d;
};

// The journal decoder: wire-level rules, in the order of FORMAT.md section 5.
function decodeJournal(b) {
  if (b.length < 668) reject("truncated wire");
  if (b.length > 668) reject("trailing wire bytes");
  if (hex(b.slice(0, 4)) !== "4c535635") reject("statement wire domain");
  const s = { version: u32at(b, 4), kind: b[8], role: b[9] };
  if (s.kind > 6) reject("noncanonical kind");
  if (s.role > 1) reject("noncanonical role");
  for (const [name, off, type] of J) {
    if (type === "D") s[name] = digestAt(b, off);
    else if (type === "B") s[name] = b.slice(off, off + 32);
    else {
      s[name] = u64at(b, off);
      if (s[name] > MAX) reject("amount range");
    }
  }
  if (b[10] !== 0 || b[11] !== 0) reject("noncanonical statement");
  zeroRules(s);
  return s;
}

function zeroRules(s) {
  const exch = s.kind === 2 || s.kind === 3;
  const pool = s.kind === 4 || s.kind === 5;
  const market = pool || s.kind === 6;
  const bad =
    (s.role !== 0 && !exch) ||
    (s.kind !== 1 && (!isZero(s.issuance_asset) || !isZero(s.issuance_cap))) ||
    (!exch && !isZero(s.exchange_binding)) ||
    (s.kind !== 3 && (!isZero(s.swap_asset_a) || s.swap_amount_a !== 0n || !isZero(s.swap_asset_b) || s.swap_amount_b !== 0n)) ||
    (!market && (!isZero(s.market_ref) || !isZero(s.value_asset) || s.value_amount !== 0n)) ||
    (!pool && (s.min_out !== 0n || !isZero(s.recipient_binding) || !isZero(s.market_envelope)));
  if (bad) reject("noncanonical statement");
}

// Statement validation: the public-only rules (V in FORMAT.md section 8).
function validateStatement(s) {
  if (s.version !== 5 || isZero(s.chain) || isZero(s.domain) || s.expires === 0n) reject("invalid domain");
  if ((s.fee_amount === 0n) !== isZero(s.fee_asset)) reject("invalid fee");
  if (same(s.nullifier0, s.nullifier1)) reject("duplicate note");
  if (isZero(s.envelope0) || isZero(s.envelope1)) reject("output binding");
  if (same(s.output0, s.output1)) reject("duplicate output");
  if (s.kind === 1 && s.fee_amount !== 0n) reject("issuance fee");
  if ((s.kind === 2 || s.kind === 3) && isZero(s.exchange_binding)) reject("exchange binding");
  if ((s.kind === 4 || s.kind === 5) && (isZero(s.market_ref) || isZero(s.value_asset) || s.value_amount === 0n || s.min_out === 0n)) reject("market terms");
  if (s.kind === 6 && (isZero(s.market_ref) || (s.value_amount === 0n) !== isZero(s.value_asset))) reject("market terms");
  if ((s.kind === 4 || s.kind === 5) && isZero(s.market_envelope)) reject("recipient binding");
}

const reasonOf = (fn) => {
  try {
    fn();
    return "ok";
  } catch (e) {
    if (e instanceof Reject) return e.message;
    throw e;
  }
};
const validateJournalBytes = (b) => reasonOf(() => validateStatement(decodeJournal(b)));

// The public-input vector (FORMAT.md section 7).
function publicInputs(s) {
  const v = [s.version, s.kind];
  for (let i = 0; i < 7; i++) v.push(s.kind === i ? 1 : 0);
  v.push(s.role, ...H.amountLimbs(s.expires));
  const D = (x) => v.push(...H.digestFromBytes(x));
  const B = (x) => v.push(...H.bytes32Elems(x));
  const A = (x) => v.push(...H.amountLimbs(x));
  D(s.chain); D(s.domain); D(s.root); D(s.nullifier0); D(s.nullifier1); D(s.output0); D(s.output1);
  B(s.envelope0); B(s.envelope1); D(s.fee_asset); A(s.fee_amount); D(s.issuance_asset); D(s.issuance_cap);
  D(s.exchange_binding); D(s.swap_asset_a); A(s.swap_amount_a); D(s.swap_asset_b); A(s.swap_amount_b);
  B(s.market_ref); D(s.value_asset); A(s.value_amount); A(s.min_out); D(s.recipient_binding); B(s.market_envelope);
  if (v.length !== 192) fail("public input count " + v.length);
  return v;
}

function decodeWitness(b) {
  if (b.length < 3584) reject("truncated wire");
  if (b.length > 3584) reject("trailing wire bytes");
  if (hex(b.slice(0, 4)) !== "4c575635") reject("witness wire domain");
  const w = { statement: decodeJournal(b.slice(4, 672)) };
  const note = (o) => ({ asset: digestAt(b, o), amount: u64at(b, o + 32), owner: digestAt(b, o + 40), salt: digestAt(b, o + 72) });
  w.inputs = [672, 1868].map((o) => {
    const i = { note: note(o), ask: digestAt(b, o + 104), nk: digestAt(b, o + 136), index: u32at(b, o + 168), path: [] };
    for (let l = 0; l < 32; l++) i.path.push(digestAt(b, o + 172 + 32 * l));
    return i;
  });
  w.outputs = [note(3064), note(3168)];
  w.issuance_secret = digestAt(b, 3272);
  w.issuance_supply = u64at(b, 3304);
  w.issuance_salt = digestAt(b, 3312);
  w.terms = {
    asset_a: digestAt(b, 3344), amount_a: u64at(b, 3376), asset_b: digestAt(b, 3384), amount_b: u64at(b, 3416),
    counter_outputs: [digestAt(b, 3424), digestAt(b, 3456)], nonce: digestAt(b, 3488),
  };
  w.recipient_owner = digestAt(b, 3520);
  w.recipient_salt = digestAt(b, 3552);
  return w;
}

const leafOf = (chain, n) => H.leaf(H.binding(chain, n.owner, n.salt), n.asset, n.amount);

function exchangeTerms(w) {
  const s = w.statement;
  const own = [s.output0, s.output1];
  return {
    chain: s.chain, domain: s.domain, kind: s.kind, expires: s.expires,
    assetA: w.terms.asset_a, amountA: w.terms.amount_a, assetB: w.terms.asset_b, amountB: w.terms.amount_b, nonce: w.terms.nonce,
    outputsRole0: s.role === 0 ? own : w.terms.counter_outputs,
    outputsRole1: s.role === 0 ? w.terms.counter_outputs : own,
  };
}

// The witness pre-check: checks 5-24 of FORMAT.md section 8, first failure.
function precheck(w) {
  const s = w.statement;
  const k = s.kind;
  const exch = k === 2 || k === 3;
  const pool = k === 4 || k === 5;
  const t = w.terms;
  const termsZero = isZero(t.asset_a) && t.amount_a === 0n && isZero(t.asset_b) && t.amount_b === 0n && isZero(t.counter_outputs[0]) && isZero(t.counter_outputs[1]) && isZero(t.nonce);
  if ((k !== 1 && (!isZero(w.issuance_secret) || w.issuance_supply !== 0n || !isZero(w.issuance_salt))) || (!exch && !termsZero) || (!pool && (!isZero(w.recipient_owner) || !isZero(w.recipient_salt))))
    reject("noncanonical witness");
  if (s.version !== 5 || isZero(s.chain) || isZero(s.domain) || s.expires === 0n) reject("invalid domain");
  if ((s.fee_amount === 0n) !== isZero(s.fee_asset)) reject("invalid fee");
  for (const a of [w.inputs[0].note.amount, w.inputs[1].note.amount, w.outputs[0].amount, w.outputs[1].amount, w.issuance_supply, t.amount_a, t.amount_b])
    if (a > MAX) reject("amount range");
  const nfs = [s.nullifier0, s.nullifier1];
  const leaves = [];
  for (let i = 0; i < 2; i++) {
    const inp = w.inputs[i];
    if (!same(H.owner(inp.ask, inp.nk), inp.note.owner)) reject("ownership");
    const leaf = leafOf(s.chain, inp.note);
    leaves.push(leaf);
    if (!same(H.nullifier(inp.nk, leaf, s.chain), nfs[i])) reject("nullifier");
    const real = inp.note.amount > 0n;
    if (real && (isZero(inp.note.asset) || !same(H.merkleRoot(leaf, inp.index, inp.path), s.root))) reject("membership");
    if (!real && (!isZero(inp.note.asset) || inp.index !== 0 || inp.path.some((p) => !isZero(p)))) reject("invalid dummy input");
  }
  const real = w.inputs.map((i) => i.note.amount > 0n);
  if (real[0] && real[1] && same(leaves[0], leaves[1])) reject("repeated input");
  if (same(s.nullifier0, s.nullifier1)) reject("duplicate note");
  const outs = [s.output0, s.output1];
  const envs = [s.envelope0, s.envelope1];
  for (let j = 0; j < 2; j++) {
    const o = w.outputs[j];
    if ((o.amount === 0n) !== isZero(o.asset)) reject("invalid output");
    if (!same(leafOf(s.chain, o), outs[j]) || isZero(envs[j])) reject("output binding");
  }
  if (same(s.output0, s.output1)) reject("duplicate output");
  if (k !== 1 && !real[0] && !real[1]) reject("empty spend");
  if (k === 1 && (real[0] || real[1])) reject("issuance inputs");
  if (k === 1 && s.fee_amount !== 0n) reject("issuance fee");
  if (k === 1) {
    if (w.issuance_supply === 0n || isZero(s.issuance_asset) || !same(s.issuance_asset, H.plainAssetId(s.chain, w.issuance_secret))) reject("issuance identity");
    if (!same(s.issuance_cap, H.cap(w.issuance_salt, s.issuance_asset, w.issuance_supply))) reject("issuance cap binding");
  }
  if (exch) {
    if (t.amount_a === 0n || t.amount_b === 0n || isZero(t.asset_a) || isZero(t.asset_b) || same(t.asset_a, t.asset_b) || isZero(t.counter_outputs[0]) || isZero(t.counter_outputs[1]))
      reject("exchange terms");
    if (isZero(s.exchange_binding) || !same(s.exchange_binding, H.exchangeBinding(exchangeTerms(w)))) reject("exchange binding");
    if (k === 3 && (!same(s.swap_asset_a, t.asset_a) || s.swap_amount_a !== t.amount_a || !same(s.swap_asset_b, t.asset_b) || s.swap_amount_b !== t.amount_b))
      reject("swap disclosure binding");
  }
  if (pool && (isZero(s.market_ref) || isZero(s.value_asset) || s.value_amount === 0n || s.min_out === 0n)) reject("market terms");
  if (k === 6 && (isZero(s.market_ref) || (s.value_amount === 0n) !== isZero(s.value_asset))) reject("market terms");
  if (pool && (!same(s.recipient_binding, H.binding(s.chain, w.recipient_owner, w.recipient_salt)) || isZero(s.market_envelope))) reject("recipient binding");
  // conservation per asset, over the integers
  const legs = [
    [w.inputs[0].note.asset, w.inputs[0].note.amount], [w.inputs[1].note.asset, w.inputs[1].note.amount],
    [w.outputs[0].asset, -w.outputs[0].amount], [w.outputs[1].asset, -w.outputs[1].amount], [s.fee_asset, -s.fee_amount],
  ];
  if (k === 1) legs.push([s.issuance_asset, w.issuance_supply]);
  if (exch) {
    const sign = s.role === 0 ? 1n : -1n;
    legs.push([t.asset_a, -sign * t.amount_a], [t.asset_b, sign * t.amount_b]);
  }
  if (pool || k === 6) legs.push([s.value_asset, -s.value_amount]);
  const sums = new Map();
  for (const [asset, v] of legs) if (!isZero(asset)) sums.set(hex(asset), (sums.get(hex(asset)) ?? 0n) + v);
  for (const v of sums.values()) if (v !== 0n) reject("asset conservation");
}
const checkWitnessBytes = (b) => reasonOf(() => precheck(decodeWitness(b)));

const th = (tag, ...parts) => {
  const h = createHash("sha256");
  h.update(Uint8Array.of(tag.length));
  h.update(tag);
  for (const p of parts) h.update(p);
  return h.digest("hex");
};

// A small sparse depth-32 tree written for this check.
class Tree {
  constructor() {
    this.n = new Map();
  }
  get(level, idx) {
    return this.n.get(level + ":" + idx) ?? H.EMPTY[level];
  }
  set(index, leaf) {
    let idx = BigInt(index);
    this.n.set("0:" + idx, leaf);
    for (let level = 0; level < 32; level++) {
      const l = this.get(level, idx & ~1n);
      const r = this.get(level, idx | 1n);
      idx >>= 1n;
      this.n.set(level + 1 + ":" + idx, H.node(l, r));
    }
  }
  root() {
    return this.get(32, 0n);
  }
}

// ================================================================== valid.json
const valid = load("valid.json");
ok(valid.count === valid.vectors.length && valid.count >= 25, "valid count");
const byName = new Map();
const kinds = new Set();
for (const v of valid.vectors) {
  byName.set(v.name, v);
  const wb = un(v.witness_hex);
  const jb = un(v.journal_hex);
  eq(wb.length, 3584, v.name + " witness length");
  eq(hex(wb.slice(4, 672)), v.journal_hex, v.name + " journal inside witness");
  eq(validateJournalBytes(jb), "ok", v.name + " statement validation");
  eq(checkWitnessBytes(wb), "ok", v.name + " pre-check");
  const w = decodeWitness(wb);
  const s = w.statement;
  kinds.add(s.kind * 2 + s.role);
  eq(s.kind, v.kind, v.name + " kind");
  eq(publicInputs(s), v.public_inputs, v.name + " public inputs");
  // structured JSON forms agree with the bytes
  eq(v.journal.chain, hex(s.chain), v.name + " json chain");
  eq(v.journal.expires, s.expires.toString(), v.name + " json expires");
  eq(v.journal.nullifiers, [hex(s.nullifier0), hex(s.nullifier1)], v.name + " json nullifiers");
  eq(v.journal.outputs, [hex(s.output0), hex(s.output1)], v.name + " json outputs");
  eq(v.journal.envelopes, [hex(s.envelope0), hex(s.envelope1)], v.name + " json envelopes");
  eq(v.journal.market_ref, hex(s.market_ref), v.name + " json market_ref");
  eq(v.journal.value_amount, s.value_amount.toString(), v.name + " json value_amount");
  eq(v.witness.inputs[1].index, w.inputs[1].index, v.name + " json index");
  eq(v.witness.inputs[0].path.join(""), w.inputs[0].path.map(hex).join(""), v.name + " json path");
  eq(v.witness.outputs[1].amount, w.outputs[1].amount.toString(), v.name + " json output amount");
  // intermediate hashes
  const im = v.intermediate;
  w.inputs.forEach((inp, i) => {
    const owner = H.owner(inp.ask, inp.nk);
    const binding = H.binding(s.chain, owner, inp.note.salt);
    const leaf = H.leaf(binding, inp.note.asset, inp.note.amount);
    eq(hex(owner), im.inputs[i].owner, v.name + " owner");
    eq(hex(binding), im.inputs[i].binding, v.name + " binding");
    eq(hex(leaf), im.inputs[i].leaf, v.name + " leaf");
    eq(H.amountLimbs(inp.note.amount), im.inputs[i].amount_limbs, v.name + " limbs");
    eq(hex(H.nullifier(inp.nk, leaf, s.chain)), im.inputs[i].nullifier, v.name + " nullifier");
    eq(hex(H.merkleRoot(leaf, inp.index, inp.path)), im.inputs[i].root_from_path, v.name + " root");
    if (im.inputs[i].real) eq(im.inputs[i].root_from_path, hex(s.root), v.name + " real input reaches the root");
  });
  w.outputs.forEach((o, j) => {
    eq(hex(H.binding(s.chain, o.owner, o.salt)), im.outputs[j].binding, v.name + " output binding");
    eq(hex(leafOf(s.chain, o)), im.outputs[j].leaf, v.name + " output leaf");
  });
  if (s.kind === 1) {
    eq(hex(H.plainAssetId(s.chain, w.issuance_secret)), im.issuance_asset, v.name + " asset id");
    eq(hex(H.cap(w.issuance_salt, s.issuance_asset, w.issuance_supply)), im.issuance_cap, v.name + " cap");
  }
  if (s.kind === 2 || s.kind === 3) {
    const t = exchangeTerms(w);
    eq(H.exchangePreimage(t), im.exchange_preimage, v.name + " exchange preimage");
    eq(hex(H.exchangeBinding(t)), im.exchange_binding, v.name + " exchange binding");
    eq(im.exchange_binding, hex(s.exchange_binding), v.name + " binding in journal");
  }
  if (s.kind === 4 || s.kind === 5) eq(hex(H.binding(s.chain, w.recipient_owner, w.recipient_salt)), im.recipient_binding, v.name + " recipient binding");
  eq(th("Lathen/v5/transaction", jb), v.transaction_id_single, v.name + " transaction id");
}
ok(kinds.size === 9, "all nine kind/role combinations are present: " + [...kinds]);

// ================================================================== invalid.json
const invalid = load("invalid.json");
ok(invalid.count === invalid.vectors.length && invalid.count >= 250, "invalid count");
const reasons = new Set();
for (const v of invalid.vectors) {
  const wb = un(v.witness_hex);
  eq(checkWitnessBytes(wb), v.expected, "invalid " + v.name);
  reasons.add(v.expected);
  // statement validation of the journal inside
  eq(validateJournalBytes(wb.slice(4, 672)), v.statement_validation, "invalid " + v.name + " statement validation");
  if (v.enforced_by === "proof") eq(v.statement_validation, "ok", v.name + ": proof-level case with an admissible statement");
  if (v.enforced_by === "statement validation") ok(v.statement_validation !== "ok", v.name + ": statement validation refuses");
}
ok(reasons.size >= 23, "reasons reached: " + reasons.size);

// ================================================================== journals.json
const journals = load("journals.json");
for (const v of journals.accepted) {
  const b = un(v.journal_hex);
  eq(validateJournalBytes(b), "ok", "journal " + v.name);
  eq(publicInputs(decodeJournal(b)), v.public_inputs, "journal " + v.name + " public inputs");
}
ok(journals.rejected.length >= 100, "rejected journals");
for (const v of journals.rejected) eq(validateJournalBytes(un(v.journal_hex)), v.expected, "journal " + v.name);

// ================================================================== pairs.json
const pairs = load("pairs.json");
function pairRule(a, b) {
  if (a.kind !== b.kind || (a.kind !== 2 && a.kind !== 3)) return "pair kinds";
  if (a.role !== 0 || b.role !== 1) return "pair roles";
  if (isZero(a.exchange_binding) || !same(a.exchange_binding, b.exchange_binding)) return "pair binding";
  if (a.expires !== b.expires) return "pair expiry";
  if (!same(a.swap_asset_a, b.swap_asset_a) || a.swap_amount_a !== b.swap_amount_a || !same(a.swap_asset_b, b.swap_asset_b) || a.swap_amount_b !== b.swap_amount_b) return "pair disclosure";
  return "ok";
}
ok(pairs.matched.length >= 4, "matched pairs");
for (const m of pairs.matched) {
  const [ja, jb] = [un(m.journal_role0), un(m.journal_role1)];
  const [a, b] = [decodeJournal(ja), decodeJournal(jb)];
  eq(pairRule(a, b), "ok", "pair " + m.role0);
  const t = m.terms;
  const terms = {
    chain: un(t.chain), domain: un(t.domain), kind: t.kind, expires: t.expires, assetA: un(t.asset_a), amountA: t.amount_a,
    assetB: un(t.asset_b), amountB: t.amount_b, nonce: un(t.nonce), outputsRole0: t.outputs_role0.map(un), outputsRole1: t.outputs_role1.map(un),
  };
  eq(H.exchangePreimage(terms), m.preimage, "pair preimage " + m.role0);
  eq(hex(H.exchangeBinding(terms)), m.exchange_binding, "pair binding " + m.role0);
  eq(hex(a.exchange_binding), m.exchange_binding, "pair binding in journal 0");
  eq(hex(b.exchange_binding), m.exchange_binding, "pair binding in journal 1");
  eq(t.outputs_role0, [hex(a.output0), hex(a.output1)], "role-0 outputs are journal 0's");
  eq(t.outputs_role1, [hex(b.output0), hex(b.output1)], "role-1 outputs are journal 1's");
  eq(th("Lathen/v5/transaction", ja, jb), m.transaction_id, "pair transaction id");
  // both halves are valid witnesses of the valid set
  eq(byName.get(m.role0).journal_hex, m.journal_role0, "pair journal 0 is the valid vector");
  eq(byName.get(m.role1).journal_hex, m.journal_role1, "pair journal 1 is the valid vector");
  if (a.kind === 2) ok(isZero(a.swap_asset_a) && a.swap_amount_b === 0n && isZero(ja.slice(444, 668)), "private half publishes no pair or quantity");
}
for (const u of pairs.unmatched) eq(pairRule(decodeJournal(un(u.journal_role0)), decodeJournal(un(u.journal_role1))), u.expected, "unmatched " + u.name);

// ================================================================== pool.json
const pool = load("pool.json");
ok(pool.intents.length >= 5, "pool intents");
for (const it of pool.intents) {
  const s = decodeJournal(un(it.journal_hex));
  eq(validateJournalBytes(un(it.journal_hex)), "ok", "pool journal " + it.name);
  eq(hex(s.market_ref), it.pool_id, it.name + " pool id");
  eq(s.value_amount.toString(), it.value_amount, it.name + " value amount");
  eq(s.min_out.toString(), it.min_out, it.name + " min_out");
  eq(hex(s.recipient_binding), it.recipient_binding, it.name + " recipient binding");
  eq(hex(H.binding(s.chain, un(it.recipient_owner), un(it.recipient_salt))), it.recipient_binding, it.name + " binding opens");
  for (const st of it.settlements) {
    const leaf = H.leaf(s.recipient_binding, un(st.asset_out), st.amount_out);
    eq(hex(leaf), st.ledger_created_leaf, it.name + " ledger-created leaf " + st.amount_out);
    eq(st.appended_leaves_in_order, [hex(s.output0), hex(s.output1), hex(leaf)], it.name + " append order");
    eq(st.admissible, BigInt(st.amount_out) >= s.min_out, it.name + " slippage bound");
    // the recipient's ordinary note has the same leaf
    const n = st.recipient_note;
    eq(hex(leafOf(s.chain, { asset: un(n.asset), amount: BigInt(n.amount), owner: un(n.owner), salt: un(n.salt) })), st.ledger_created_leaf, it.name + " recipient view");
    eq(hex(H.nullifier(un(it.recipient_nk), leaf, s.chain)), st.recipient_nullifier, it.name + " recipient nullifier");
  }
}
{
  const sp = pool.spend_of_ledger_created_note;
  eq(checkWitnessBytes(un(sp.witness_hex)), "ok", "spend of the ledger-created note");
  const w = decodeWitness(un(sp.witness_hex));
  eq(hex(w.statement.root), sp.root_after_append, "spend anchors at the root after the append");
  eq(w.inputs[0].index, sp.positions[2], "spends the third appended leaf");
}
eq(validateJournalBytes(un(pool.launch.journal_hex)), "ok", "launch journal");

// ================================================================== genesis.json
const gen = load("genesis.json");
eq(gen.native_asset_id, hex(H.NATIVE_ASSET_ID), "native asset id");
eq(gen.empty_root, hex(H.EMPTY_ROOT), "empty root");
{
  const tree = new Tree();
  let total = 0n;
  gen.notes.forEach((n, i) => {
    const leaf = H.leaf(un(n.binding), H.NATIVE_ASSET_ID, n.amount);
    eq(hex(leaf), n.leaf, "genesis leaf " + i);
    eq(hex(H.binding(un(gen.chain), un(gen.treasury_owner), un(n.salt_TEST_ONLY))), n.binding, "genesis binding " + i);
    tree.set(n.position, leaf);
    eq(hex(tree.root()), gen.root_after_each_append[i], "genesis root after " + (i + 1));
    total += BigInt(n.amount);
  });
  eq(total.toString(), gen.total, "genesis total");
  const sp = gen.spend_of_genesis_note_1;
  eq(checkWitnessBytes(un(sp.witness_hex)), "ok", "spend of a genesis note");
  eq(hex(decodeWitness(un(sp.witness_hex)).statement.root), gen.root_after_each_append.at(-1), "genesis spend anchors at the genesis root");
}

// ================================================================== hashes.json (spot checks; full test in js/)
const hs = load("hashes.json");
eq(hs.tree.empty, H.EMPTY.map(hex), "empty subtrees");
{
  const tree = new Tree();
  for (const l of hs.tree.sparse.leaves) tree.set(l.index, un(l.leaf));
  eq(hex(tree.root()), hs.tree.sparse.root, "sparse tree root");
  for (const l of hs.tree.sparse.leaves) eq(hex(H.merkleRoot(un(l.leaf), l.index, l.path.map(un))), hs.tree.sparse.root, "sparse path " + l.index);
}

// ================================================================== proofs.json (shape; the STARK itself is checked by wasm below)
{
  const proofs = load("proofs.json");
  eq(proofs.circuit_id, valid.circuit_id, "one circuit id across the vectors");
  ok(proofs.valid.length >= 6, "proof vectors");
  for (const p of proofs.valid) {
    const b = new Uint8Array(Buffer.from(p.proof_base64, "base64"));
    eq(hex(b.slice(0, 4)), "4c505635", p.name + " proof magic");
    eq(b.length, p.proof_bytes, p.name + " proof length");
    ok(b.length <= 262144, p.name + " within the 262144-byte limit");
    eq(validateJournalBytes(un(p.journal_hex)), "ok", p.name + " proof journal is admissible");
    eq(byName.get(p.name).journal_hex, p.journal_hex, p.name + " proof journal is the valid vector's");
  }
  for (const p of proofs.invalid) {
    // a journal-level refusal must carry the same reason as this file's statement validation
    const v = validateJournalBytes(un(p.journal_hex));
    if (v !== "ok") eq(p.native_reason, v, p.name + " statement-level refusal");
  }
}

// ================================================================== wasm (if built)
let wasmNote = "wasm checks skipped (pkg/ not built)";
if (existsSync(new URL("../pkg/lathen_stark_v5_bg.wasm", dir))) {
  const { load: loadWasm } = await import("../js/lathen-v5.mjs");
  const v5 = await loadWasm();
  const proofs = load("proofs.json");
  eq(v5.circuitId, proofs.circuit_id, "wasm circuit id");
  eq(v5.circuitId, valid.circuit_id, "circuit id of the valid vectors");
  eq(v5.parameterSet, proofs.parameter_set, "wasm parameter set");
  const b64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
  for (const p of proofs.valid) {
    const r = v5.verify(un(p.journal_hex), b64(p.proof_base64));
    ok(r.ok, "wasm verifies " + p.name + ": " + r.reason);
    eq(byName.get(p.name).journal_hex, p.journal_hex, "proof journal is the valid vector's");
  }
  for (const p of proofs.invalid) {
    const r = v5.verify(un(p.journal_hex), b64(p.proof_base64));
    ok(!r.ok, "wasm refuses " + p.name);
    eq(r.reason, p.native_reason, "wasm and native give the same refusal for " + p.name);
  }
  // the wasm pre-check and statement validation agree with this file on every vector
  for (const v of valid.vectors) {
    eq(v5.checkWitness(un(v.witness_hex)).ok, true, "wasm pre-check " + v.name);
    eq(v5.validateStatement(un(v.journal_hex)).ok, true, "wasm validation " + v.name);
  }
  for (const v of invalid.vectors) eq(v5.checkWitness(un(v.witness_hex)).reason, v.expected, "wasm pre-check " + v.name);
  for (const v of journals.rejected) eq(v5.validateStatement(un(v.journal_hex)).reason, v.expected, "wasm validation " + v.name);
  // wasm hash helpers against the pure-JS reference
  const n = hs.named;
  eq(hex(v5.owner(un(n.ask), un(n.nk))), n.owner, "wasm owner");
  eq(hex(v5.binding(un(n.chain), un(n.owner), un(n.salt))), n.binding, "wasm binding");
  for (const l of n.leaves) eq(hex(v5.leaf(un(l.binding), un(l.asset), l.amount)), l.leaf, "wasm leaf");
  eq(hex(v5.nullifier(un(n.nullifier.nk), un(n.nullifier.leaf), un(n.nullifier.chain))), n.nullifier.nullifier, "wasm nullifier");
  eq(hex(v5.node(un(n.node.left), un(n.node.right))), n.node.node, "wasm node");
  eq(hex(v5.plainAssetId(un(n.plain_asset.chain), un(n.plain_asset.issuance_secret))), n.plain_asset.asset, "wasm asset id");
  eq(hex(v5.cap(un(n.cap.issuance_salt), un(n.cap.asset), n.cap.supply)), n.cap.cap, "wasm cap");
  eq(v5.emptySubtrees().map(hex), hs.tree.empty, "wasm empty subtrees");
  for (const b of hs.byte_hash) eq(hex(v5.byteHash(b.tag, un(b.bytes))), b.digest, "wasm byte hash");
  const x = n.exchange;
  eq(hex(v5.exchangeBinding({ chain: un(x.chain), domain: un(x.domain), kind: x.kind, expires: x.expires, assetA: un(x.asset_a), amountA: x.amount_a, assetB: un(x.asset_b), amountB: x.amount_b, nonce: un(x.nonce), outputsRole0: x.outputs_role0.map(un), outputsRole1: x.outputs_role1.map(un) })), x.binding, "wasm exchange binding");
  const l0 = hs.tree.sparse.leaves[3];
  eq(hex(v5.merkleRoot(un(l0.leaf), l0.index, l0.path.map(un))), hs.tree.sparse.root, "wasm merkle root");
  let threw = false;
  try {
    v5.owner(un(hs.encodings.digest_noncanonical[0]), un(n.nk));
  } catch {
    threw = true;
  }
  ok(threw, "wasm refuses a non-canonical digest");
  eq(v5.traps, 0, "no wasm trap");
  wasmNote = `wasm checks included (circuit ${v5.circuitId.slice(0, 16)}…)`;
}

console.log(`verify-vectors: ${checks} checks passed; ${valid.count} valid, ${invalid.count} invalid witnesses, ${journals.rejected.length} rejected journals; ${wasmNote}`);
