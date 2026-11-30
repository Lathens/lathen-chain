// js/v5-verifier.mjs against FAKE verifier modules (written to a temp directory). The fakes
// prove nothing; they exercise the adapter's fail-closed wiring: path, exports, info() pinning,
// the strict boolean verdict, and the JS/module statement-rule cross-check.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { loadVerifierV5, V5_MODULE_ENV } from "../js/v5-verifier.mjs";
import * as c5 from "../js/v5-codec.mjs";

const CIRCUIT = "c1".repeat(32),
  PARAMS = "p3-koalabear-fri-test",
  genesis = { version: 5, circuitId: CIRCUIT, parameterSetId: PARAMS };
const D = () => c5.randomDigest();
const journalOf = (o = {}) =>
  c5.bytesToHex(
    c5.encodeJournal({
      version: 5, kind: 0, role: 0, expires: "9", chain: D(), domain: D(), root: D(), nullifiers: [D(), D()], outputs: [D(), D()],
      envelopes: ["11".repeat(32), "22".repeat(32)], fee_asset: c5.ZERO32, fee_amount: "0", issuance_asset: c5.ZERO32, issuance_cap: c5.ZERO32,
      exchange_binding: c5.ZERO32, swap_asset_a: c5.ZERO32, swap_amount_a: "0", swap_asset_b: c5.ZERO32, swap_amount_b: "0",
      market_ref: c5.ZERO32, value_asset: c5.ZERO32, value_amount: "0", min_out: "0", recipient_binding: c5.ZERO32, market_envelope: c5.ZERO32, ...o,
    }),
  );
const proof = Buffer.concat([Buffer.from("LPV5"), Buffer.alloc(40, 9)]).toString("base64");
const opts = { version: 5, circuitId: CIRCUIT, parameterSetId: PARAMS };

function fake(t, body) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-v5-fake-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, `fake-${Math.random().toString(36).slice(2)}.mjs`);
  fs.writeFileSync(file, `// FAKE v5 verifier module for tests: proves nothing.\n${body}\n`);
  return file;
}
const GOOD = `
export const calls = [];
export function info() { return JSON.stringify({ circuitId: "${CIRCUIT}", parameterSet: "${PARAMS}" }); }
export function validateStatement(j) { if (!(j instanceof Uint8Array) || j.length !== 668) throw Error("shape"); if (j[4] !== 5) throw Error("invalid domain"); return true; }
export function verify(j, p) { calls.push([j.length, p.length]); return globalThis.__fakeVerdict ?? true; }`;

test("v5 verifier: fails closed without a module, with a bad module, or with another circuit / parameter set", async (t) => {
  await assert.rejects(() => loadVerifierV5(genesis, { env: {} }), /no verifier module is configured/);
  await assert.rejects(() => loadVerifierV5(genesis, { modulePath: "relative/module.mjs" }), /no verifier module is configured/);
  await assert.rejects(() => loadVerifierV5(genesis, { modulePath: path.join(os.tmpdir(), "missing-v5-module-xyz.mjs") }), /cannot be loaded/);
  await assert.rejects(() => loadVerifierV5({ ...genesis, circuitId: undefined }, { modulePath: fake(t, GOOD) }), /does not pin/);
  await assert.rejects(() => loadVerifierV5(genesis, { modulePath: fake(t, "export function info() { return {}; }") }), /does not export verify/);
  await assert.rejects(
    () => loadVerifierV5(genesis, { modulePath: fake(t, GOOD.replace(`"${CIRCUIT}"`, `"${"d2".repeat(32)}"`)) }),
    /is for circuit d2/,
  );
  await assert.rejects(() => loadVerifierV5(genesis, { modulePath: fake(t, GOOD.replace(PARAMS, "other-params")) }), /parameter set other-params/);
  await assert.rejects(() => loadVerifierV5(genesis, { modulePath: fake(t, GOOD.replace(/export function info\(\)[^\n]*/, "export function info() { return 'x'; }")) }), /does not report/);
  const env = { [V5_MODULE_ENV]: fake(t, GOOD) };
  const v = await loadVerifierV5(genesis, { env });
  assert.equal((await v("info")).circuitId, CIRCUIT);
});

test("v5 verifier: only the boolean true verifies; journal is passed through; wrong circuit refused", async (t) => {
  // workers: 0 - the fake reads a verdict from this thread's globalThis.
  const v = await loadVerifierV5(genesis, { modulePath: fake(t, GOOD), workers: 0 }),
    journal = journalOf();
  assert.deepEqual(await v("verify", { proof, journal }, opts), { verified: true, circuitId: CIRCUIT, journal });
  for (const verdict of [false, 1, "true", {}, null]) {
    globalThis.__fakeVerdict = verdict;
    assert.equal((await v("verify", { proof, journal }, opts)).verified, verdict === null ? true : false, String(verdict));
  }
  delete globalThis.__fakeVerdict;
  await assert.rejects(() => v("verify", { proof, journal }, { ...opts, circuitId: "00".repeat(32) }), /another circuit/);
  await assert.rejects(() => v("verify", { proof, journal }, { version: 4, imageId: CIRCUIT }), /another circuit/);
  assert.equal((await v("verify", { proof: Buffer.from("LPV4xxxx").toString("base64"), journal }, opts)).verified, false);
  assert.equal((await v("verify", { proof: "not base64!", journal }, opts)).verified, false);
  assert.equal((await v("verify", { proof, journal: journal.slice(2) }, opts)).verified, false);
  // A journal failing the public rules is refused by both implementations, before verify().
  const bad = journalOf({ version: 4 });
  assert.deepEqual(await v("verify", { proof, journal: bad }, opts), { verified: false, reason: "invalid domain" });
});

test("v5 verifier: a disagreement between the JS and the module's statement rules is a verifier failure", async (t) => {
  const lax = await loadVerifierV5(genesis, { modulePath: fake(t, GOOD.replace(/if \(j\[4\] !== 5\)[^;]*;/, "")) });
  await assert.rejects(() => lax("verify", { proof, journal: journalOf({ version: 4 }) }, opts), /differs/);
  const strict = await loadVerifierV5(genesis, { modulePath: fake(t, GOOD.replace("return true; }", "return false; }")) });
  await assert.rejects(() => strict("verify", { proof, journal: journalOf() }, opts), /differs/);
});

test("v5 verifier: module with an async init and a default namespace", async (t) => {
  const file = fake(
    t,
    `let ready = false;
const api = {
  async init() { ready = true; },
  info: () => ({ circuitId: "${CIRCUIT}", parameterSetId: "${PARAMS}" }),
  validateStatement: () => { if (!ready) throw Error("not initialised"); },
  verify: async () => ready,
};
export default api;`,
  );
  const v = await loadVerifierV5(genesis, { modulePath: file });
  assert.equal((await v("verify", { proof, journal: journalOf() }, opts)).verified, true);
  await v.close();
});

test("v5 verifier: the module and the codec must give the SAME refusal reason (FORMAT.md 8.1)", async (t) => {
  const other = await loadVerifierV5(genesis, {
    modulePath: fake(t, GOOD.replace(`throw Error("invalid domain")`, `return { ok: false, reason: "invalid fee" }`)),
    workers: 0,
  });
  await assert.rejects(() => other("verify", { proof, journal: journalOf({ version: 4 }) }, opts), /differs/);
  const same = await loadVerifierV5(genesis, {
    modulePath: fake(t, GOOD.replace(`throw Error("invalid domain")`, `return { ok: false, reason: "invalid domain" }`)),
    workers: 0,
  });
  assert.deepEqual(await same("verify", { proof, journal: journalOf({ version: 4 }) }, opts), { verified: false, reason: "invalid domain" });
});

test("v5 verifier: proof size limit before verification; a module with another limit is refused", async (t) => {
  const file = fake(t, GOOD);
  const v = await loadVerifierV5(genesis, { modulePath: file, workers: 0 }),
    calls = (await import(pathToFileURL(file).href)).calls,
    before = calls.length,
    huge = Buffer.concat([Buffer.from("LPV5"), Buffer.alloc(262144 - 3)]).toString("base64");
  assert.deepEqual(await v("verify", { proof: huge, journal: journalOf() }, opts), { verified: false, reason: "proof too large" });
  assert.equal(calls.length, before, "the module never saw the oversize proof");
  const atLimit = Buffer.concat([Buffer.from("LPV5"), Buffer.alloc(262144 - 4)]).toString("base64");
  assert.equal((await v("verify", { proof: atLimit, journal: journalOf() }, opts)).verified, true);
  assert.equal(calls.length, before + 1);
  await assert.rejects(
    () => loadVerifierV5(genesis, { modulePath: fake(t, GOOD.replace(`parameterSet: "${PARAMS}"`, `parameterSet: "${PARAMS}", maxProofBytes: 524288`)), workers: 0 }),
    /proof limit is 524288/,
  );
});

test("v5 verifier: worker-thread mode with a module file; a busy queue is refused, not accepted", async (t) => {
  const v = await loadVerifierV5(genesis, { modulePath: fake(t, GOOD), workers: 2 });
  t.after(() => v.close());
  assert.equal(v.stats().mode, "worker");
  assert.equal((await v("verify", { proof, journal: journalOf() }, opts)).verified, true);
  const slow = await loadVerifierV5(genesis, {
    modulePath: fake(t, GOOD.replace("return globalThis.__fakeVerdict ?? true;", "const end = Date.now() + 50; while (Date.now() < end); return true;")),
    workers: 1,
    maxQueue: 1,
  });
  t.after(() => slow.close());
  const results = await Promise.allSettled([0, 1, 2].map(() => slow("verify", { proof, journal: journalOf() }, opts)));
  assert.equal(results.filter((r) => r.status === "fulfilled" && r.value.verified === true).length, 1);
  assert.equal(results.filter((r) => r.status === "rejected" && r.reason.busy === true).length, 2);
});
