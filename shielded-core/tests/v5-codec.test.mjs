// Statement v5 codec (js/v5-codec.mjs): encodings, canonical-digest rules on every Digest
// field, statement rules, witness layout, SHA-256-family tags and browser safety.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import * as c from "../js/v5-codec.mjs";
import { sha256 } from "../js/sha256.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const D = () => c.randomDigest((a) => crypto.getRandomValues(a));
const NONCANONICAL = "ffffffff" + "00".repeat(28); // limb 0 = 2^32-1 >= p
const P_LIMB = "0100007f" + "00".repeat(28); // limb 0 = p exactly: rejected, never reduced
const rejects = (fn, reason) => assert.throws(fn, (e) => e instanceof c.V5CodecError && e.message === reason);

function spend(overrides = {}) {
  return {
    version: 5, kind: 0, role: 0, expires: "10", chain: D(), domain: D(), root: D(),
    nullifiers: [D(), D()], outputs: [D(), D()], envelopes: [randomBytes(32).toString("hex"), "ff".repeat(32)],
    fee_asset: c.ZERO32, fee_amount: "0", issuance_asset: c.ZERO32, issuance_cap: c.ZERO32, exchange_binding: c.ZERO32,
    swap_asset_a: c.ZERO32, swap_amount_a: "0", swap_asset_b: c.ZERO32, swap_amount_b: "0", market_ref: c.ZERO32,
    value_asset: c.ZERO32, value_amount: "0", min_out: "0", recipient_binding: c.ZERO32, market_envelope: c.ZERO32,
    ...overrides,
  };
}
const poolIntent = () =>
  spend({ kind: 4, market_ref: "ee".repeat(32), value_asset: D(), value_amount: "5", min_out: "1", recipient_binding: D(), market_envelope: "dd".repeat(32) });

test("v5 codec: file is browser-safe (no node:*, no Buffer, no process)", () => {
  for (const file of ["v5-codec.mjs", "sha256.mjs", "poseidon2-koalabear.mjs"]) {
    const text = fs.readFileSync(path.join(here, "..", "js", file), "utf8").replace(/^\s*\/\/.*$/gm, "");
    assert.doesNotMatch(text, /from\s+"node:|require\(|\bBuffer\b|\bprocess\./, file);
    for (const m of text.matchAll(/from\s+"([^"]+)"/g)) assert.match(m[1], /^\.\/(poseidon2-koalabear|sha256)\.mjs$/, file);
  }
});

test("v5 codec: synchronous SHA-256 equals node:crypto", () => {
  for (const n of [0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 127, 128, 1000, 3680, 70000]) {
    const data = randomBytes(n);
    assert.equal(Buffer.from(sha256(data)).toString("hex"), createHash("sha256").update(data).digest("hex"), `length ${n}`);
    // split updates
    assert.equal(Buffer.from(sha256(data.subarray(0, n >> 1), data.subarray(n >> 1))).toString("hex"), createHash("sha256").update(data).digest("hex"));
  }
});

test("v5 codec: base64 is canonical only", () => {
  for (const n of [1, 2, 3, 4, 100]) {
    const b = randomBytes(n);
    assert.equal(c.bytesToBase64(b), b.toString("base64"));
    assert.deepEqual(Buffer.from(c.base64ToBytes(b.toString("base64"))), b);
  }
  for (const bad of ["AQ", "AQ=", "AR==", "A===", "AQ==\n", "@@@@"]) assert.throws(() => c.base64ToBytes(bad));
});

test("v5 codec: journal round trip, 668 bytes, magic LSV5, v4 offsets", () => {
  for (const s of [spend(), poolIntent()]) {
    const bytes = c.encodeJournal(s);
    assert.equal(bytes.length, 668);
    assert.equal(Buffer.from(bytes.subarray(0, 4)).toString("latin1"), "LSV5");
    assert.equal(Buffer.from(bytes.subarray(20, 52)).toString("hex"), s.chain);
    assert.equal(Buffer.from(bytes.subarray(244, 276)).toString("hex"), s.envelopes[0]);
    assert.deepEqual(c.decodeJournal(bytes), c.normalizeStatement(s));
    assert.deepEqual(c.decodeJournal(Buffer.from(bytes).toString("hex")), c.normalizeStatement(s));
    assert.deepEqual(c.validateStatement(bytes), c.normalizeStatement(s));
    assert.equal(c.publicInputs(bytes).length, 192);
  }
  rejects(() => c.decodeJournal(new Uint8Array(667)), "truncated wire");
  rejects(() => c.decodeJournal(new Uint8Array(669)), "trailing wire bytes");
  const v4magic = c.encodeJournal(spend());
  v4magic[3] = 0x34;
  rejects(() => c.decodeJournal(v4magic), "statement wire domain");
});

test("v5 codec: a non-canonical limb is rejected in EVERY Digest field, accepted in Bytes32 fields", () => {
  const base = spend({ kind: 1, issuance_asset: D(), issuance_cap: D() }),
    cases = [];
  for (const key of c.STATEMENT_DIGESTS) cases.push([key, null]);
  for (const key of c.STATEMENT_DIGEST_PAIRS) cases.push([key, 0], [key, 1]);
  assert.equal(cases.length, 15);
  for (const [key, i] of cases)
    for (const bad of [NONCANONICAL, P_LIMB]) {
      const s = structuredClone(base);
      if (i === null) s[key] = bad;
      else s[key][i] = bad;
      const bytes = c.encodeJournal(s, { canonical: false });
      rejects(() => c.decodeJournal(bytes), "noncanonical field element");
      rejects(() => c.validateStatement(bytes), "noncanonical field element");
      rejects(() => c.encodeJournal(s), "noncanonical field element");
    }
  // Opaque SHA-256-family fields take any 32 bytes.
  const p = poolIntent();
  p.market_ref = NONCANONICAL;
  p.market_envelope = NONCANONICAL;
  p.envelopes = [NONCANONICAL, P_LIMB];
  assert.equal(c.validateStatement(c.encodeJournal(p)).market_ref, NONCANONICAL);
  // p - 1 in every limb is canonical.
  assert.ok(c.isCanonicalDigest("0000007f".repeat(8)), "p - 1 = 0x7f000000 in every limb");
  assert.ok(!c.isCanonicalDigest("0100007f".repeat(8)), "p itself");
});

test("v5 codec: amounts above 2^63-1 are refused (expires included)", () => {
  for (const key of c.STATEMENT_AMOUNTS) {
    const s = key === "expires" ? spend() : key.startsWith("swap") ? spend({ kind: 3, role: 0, exchange_binding: D(), swap_asset_a: D(), swap_amount_a: "1", swap_asset_b: D(), swap_amount_b: "1" }) : key === "fee_amount" ? spend({ fee_asset: D(), fee_amount: "1" }) : poolIntent();
    s[key] = "9223372036854775808";
    rejects(() => c.decodeJournal(c.encodeJournal(s, { canonical: false })), "amount range");
    s[key] = "9223372036854775807";
    c.decodeJournal(c.encodeJournal(s));
  }
});

test("v5 codec: zero rules and the V rules with their reasons", () => {
  const enc = (s) => c.encodeJournal(s, { canonical: false });
  rejects(() => c.decodeJournal(enc(spend({ kind: 7 }))), "noncanonical kind");
  rejects(() => c.decodeJournal(enc(spend({ role: 2 }))), "noncanonical role");
  rejects(() => c.decodeJournal(enc(spend({ role: 1 }))), "noncanonical statement");
  rejects(() => c.decodeJournal(enc(spend({ issuance_asset: D() }))), "noncanonical statement");
  rejects(() => c.decodeJournal(enc(spend({ exchange_binding: D() }))), "noncanonical statement");
  rejects(() => c.decodeJournal(enc(spend({ swap_amount_a: "1" }))), "noncanonical statement");
  rejects(() => c.decodeJournal(enc(spend({ market_ref: "11".repeat(32) }))), "noncanonical statement");
  rejects(() => c.decodeJournal(enc(spend({ kind: 6, market_ref: "11".repeat(32), min_out: "1" }))), "noncanonical statement");
  const reserved = c.encodeJournal(spend());
  reserved[10] = 1;
  rejects(() => c.decodeJournal(reserved), "noncanonical statement");
  const v = (s) => () => c.validateStatement(c.encodeJournal(s));
  rejects(v(spend({ version: 4 })), "invalid domain");
  rejects(v(spend({ chain: c.ZERO32 })), "invalid domain");
  rejects(v(spend({ domain: c.ZERO32 })), "invalid domain");
  rejects(v(spend({ expires: "0" })), "invalid domain");
  rejects(v(spend({ fee_amount: "1" })), "invalid fee");
  rejects(v(spend({ fee_asset: D() })), "invalid fee");
  const n = D();
  rejects(v(spend({ nullifiers: [n, n] })), "duplicate note");
  rejects(v(spend({ envelopes: [c.ZERO32, "11".repeat(32)] })), "output binding");
  rejects(v(spend({ outputs: [n, n] })), "duplicate output");
  rejects(v(spend({ kind: 1, issuance_asset: D(), issuance_cap: D(), fee_asset: D(), fee_amount: "1" })), "issuance fee");
  rejects(v(spend({ kind: 2, role: 1 })), "exchange binding");
  rejects(v({ ...poolIntent(), min_out: "0" }), "market terms");
  rejects(v({ ...poolIntent(), market_ref: c.ZERO32 }), "market terms");
  rejects(v(spend({ kind: 6, market_ref: "11".repeat(32), value_asset: D() })), "market terms");
  rejects(v({ ...poolIntent(), market_envelope: c.ZERO32 }), "recipient binding");
  c.validateStatement(c.encodeJournal(spend({ kind: 6, market_ref: "11".repeat(32) })));
});

test("v5 codec: witness round trip, digest checks on private fields, kind zeros", () => {
  const s = spend(),
    w = {
      public: s,
      inputs: [0, 1].map(() => ({ note: { asset: D(), amount: "5", owner: D(), salt: D() }, ask: D(), nk: D(), index: 3, path: Array.from({ length: 32 }, D) })),
      outputs: [0, 1].map(() => ({ asset: D(), amount: "5", owner: D(), salt: D() })),
      issuance_secret: c.ZERO32, issuance_supply: "0", issuance_salt: c.ZERO32,
      terms: { asset_a: c.ZERO32, amount_a: "0", asset_b: c.ZERO32, amount_b: "0", counter_outputs: [c.ZERO32, c.ZERO32], nonce: c.ZERO32 },
      recipient_owner: c.ZERO32, recipient_salt: c.ZERO32,
    };
  const bytes = c.encodeWitness(w);
  assert.equal(bytes.length, 3584);
  assert.equal(Buffer.from(bytes.subarray(0, 4)).toString("latin1"), "LWV5");
  assert.deepEqual(bytes.subarray(4, 672), c.encodeJournal(s));
  assert.deepEqual(c.decodeWitness(bytes), c.normalizeWitness(w));
  for (const mutate of [
    (x) => (x.inputs[0].ask = NONCANONICAL),
    (x) => (x.inputs[1].nk = P_LIMB),
    (x) => (x.inputs[0].path[31] = NONCANONICAL),
    (x) => (x.outputs[1].salt = NONCANONICAL),
    (x) => (x.inputs[0].note.owner = NONCANONICAL),
  ]) {
    const x = structuredClone(w);
    mutate(x);
    rejects(() => c.decodeWitness(c.encodeWitness(x, { canonical: false })), "noncanonical field element");
  }
  const z = structuredClone(w);
  z.recipient_salt = D();
  rejects(() => c.decodeWitness(c.encodeWitness(z, { canonical: false })), "noncanonical witness");
  const m = c.encodeWitness(w);
  m[0] = 0;
  rejects(() => c.decodeWitness(m), "witness wire domain");
  rejects(() => c.decodeWitness(new Uint8Array(3583)), "truncated wire");
});

test("v5 codec: hashes, tags and transaction id over journal bytes", () => {
  const chain = D(), ask = D(), nk = D(), salt = D(), asset = D();
  const owner = c.ownerOf(ask, nk),
    binding = c.noteBinding(chain, owner, salt),
    leaf = c.noteLeaf(binding, asset, "123");
  assert.ok([owner, binding, leaf].every(c.isCanonicalDigest));
  assert.equal(c.noteCommitment(chain, { asset, amount: "123", owner, salt }), leaf);
  assert.notEqual(c.noteNullifier(nk, leaf, chain), c.noteNullifier(nk, chain, leaf));
  rejects(() => c.noteLeaf(binding, NONCANONICAL, "1"), "noncanonical field element");
  rejects(() => c.noteLeaf(binding, asset, "9223372036854775808"), "amount range");
  // SHA-256-family tags are Lathen/v5/...
  const env = Buffer.alloc(64, 7);
  const manual = createHash("sha256").update(Buffer.from([18])).update("Lathen/v5/envelope").update(Buffer.from(chain, "hex")).update(Buffer.from([2])).update(env).digest("hex");
  assert.equal(c.envelopeHash(chain, 2, env.toString("base64"), 64), manual);
  const j = c.encodeJournal(spend());
  assert.equal(c.transactionId([j]), createHash("sha256").update(Buffer.from([21])).update("Lathen/v5/transaction").update(j).digest("hex"));
  assert.equal(c.transactionId([Buffer.from(j).toString("hex")]), c.transactionId([j]));
  assert.ok(c.isCanonicalDigest(c.NATIVE_ASSET_ID));
  assert.equal(c.NATIVE_ASSET_ID, "a0727d259612ff6231b6733c909ecd5ab65411379824bc5eefaf8812f1583b71");
  const genesisHash = "ab".repeat(64);
  assert.ok(c.isCanonicalDigest(c.statementDomain(chain, genesisHash)));
  assert.ok(c.isCanonicalDigest(c.externalAsset(randomBytes(32))));
  assert.ok(c.isCanonicalDigest(c.chainIdFromSeed(new TextEncoder().encode("seed"))));
  for (let i = 0; i < 100; i++) assert.ok(c.isCanonicalDigest(c.randomDigest()));
});
