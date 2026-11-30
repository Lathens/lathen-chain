// node js/wasm-differential.mjs <pkg-test dir> [<out.json>]     (from shielded-core/staging/v5)
//
// Differential test of the WebAssembly build against the native build, over the vectors.
// Differential checks:
//   1. production pkg/: circuit id and info() shape; every native proof of proofs.json verifies,
//      every invalid one is refused; fresh proofs of every valid witness verify; the masking
//      randomness is drawn from crypto.getRandomValues (counted by wrapping it) and differs
//      between two proofs of one witness; batched tree helpers agree with the pure-JS reference.
//   2. the seeded test build (pkg-test, never shipped): the honest trace digest equals the native
//      one for every valid witness, and a proof made with the native vector's seed is
//      byte-identical to the native proof.
//   Writes the fresh wasm proofs to <out.json> so that the native binary can verify them.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import path from "node:path";
import * as H from "./poseidon2-koalabear.mjs";
import { load, init, info, verify, validateStatement } from "./lathen-v5.mjs";

const vec = (n) => JSON.parse(readFileSync(new URL(`../vectors/${n}`, import.meta.url), "utf8"));
const un = H.fromHex;
const hex = H.toHex;
const b64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
let checks = 0;
const ok = (c, m) => {
  checks++;
  if (!c) {
    console.error("FAIL: " + m);
    process.exit(1);
  }
};

const valid = vec("valid.json");
const proofs = vec("proofs.json");
const hashes = vec("hashes.json");

// ---- 1. production build, module-level API (what a node imports) ----
await init();
const i = info();
ok(JSON.stringify(Object.keys(i).sort()) === JSON.stringify(["circuitId", "library", "maxProofBytes", "parameterSetId", "statementVersion", "version"]), "info shape " + Object.keys(i));
ok(i.circuitId === proofs.circuit_id && i.circuitId === valid.circuit_id, "circuit id");
ok(i.parameterSetId === proofs.parameter_set, "parameter set");
ok(i.maxProofBytes === 262144 && i.statementVersion === 5, "limits");
for (const p of proofs.valid) ok(verify(un(p.journal_hex), b64(p.proof_base64)) === true, "verifies native proof " + p.name);
for (const p of proofs.invalid) ok(verify(un(p.journal_hex), b64(p.proof_base64)) === false, "refuses " + p.name);
ok(verify(un(proofs.valid[0].journal_hex), new Uint8Array(262145)) === false, "oversized proof");
ok(validateStatement(un(valid.vectors[0].journal_hex)).ok === true, "validateStatement");

const v5 = await load();
// randomness source: wrap crypto.getRandomValues and count what the prover draws
const orig = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
let drawn = 0;
let calls = 0;
globalThis.crypto.getRandomValues = (a) => {
  calls++;
  drawn += a.byteLength;
  return orig(a);
};
const w0 = un(valid.vectors[0].witness_hex);
const t0 = performance.now();
const a = v5.prove(w0);
const proveMs = performance.now() - t0;
const callsA = calls;
const drawnA = drawn;
const b = v5.prove(w0);
globalThis.crypto.getRandomValues = orig;
ok(callsA >= 1 && drawnA >= 64, `prover drew ${drawnA} bytes in ${callsA} calls from crypto.getRandomValues`);
ok(hex(a.proof) !== hex(b.proof), "two proofs of one witness differ");
ok(hex(a.journal) === hex(b.journal), "same journal");
ok(v5.verify(a.journal, a.proof).ok && v5.verify(b.journal, b.proof).ok, "fresh proofs verify");

const fresh = [];
for (const v of valid.vectors) {
  const p = v5.prove(un(v.witness_hex));
  ok(hex(p.journal) === v.journal_hex, "journal of " + v.name);
  ok(v5.verify(p.journal, p.proof).ok, "wasm proof verifies in wasm: " + v.name);
  ok(p.proof.length <= 262144, "size " + v.name);
  fresh.push({ name: v.name, journal: hex(p.journal), proof: Buffer.from(p.proof).toString("base64") });
}

// batched tree helpers against the pure-JS reference
{
  const sp = hashes.tree.sparse.leaves[3];
  const nodes = v5.merklePathNodes(un(sp.leaf), sp.index, sp.path.map(un));
  ok(hex(nodes[32]) === hashes.tree.sparse.root, "merklePathNodes root");
  let cur = un(sp.leaf);
  for (let l = 0; l < 32; l++) {
    cur = (sp.index >>> l) & 1 ? H.node(un(sp.path[l]), cur) : H.node(cur, un(sp.path[l]));
    ok(hex(nodes[l + 1]) === hex(cur), "merklePathNodes level " + l);
  }
  const pairs = new Uint8Array(64 * 33);
  for (let k = 0; k < 32; k++) {
    pairs.set(H.EMPTY[k], 64 * k);
    pairs.set(H.EMPTY[k], 64 * k + 32);
  }
  pairs.set(un(hashes.named.node.left), 64 * 32);
  pairs.set(un(hashes.named.node.right), 64 * 32 + 32);
  const out = v5.nodesBatch(pairs);
  for (let k = 0; k < 32; k++) ok(hex(out.slice(32 * k, 32 * k + 32)) === hex(H.EMPTY[k + 1]), "nodesBatch empty " + k);
  ok(hex(out.slice(32 * 32)) === hashes.named.node.node, "nodesBatch named");
}

// ---- 2. seeded test build ----
const testDir = process.argv[2];
if (testDir) {
  const t = await load({ glue: pathToFileURL(path.join(testDir, "lathen_stark_v5.js")), wasm: pathToFileURL(path.join(testDir, "lathen_stark_v5_bg.wasm")) });
  ok(t.circuitId === i.circuitId, "test build has the same circuit id");
  for (const v of valid.vectors) ok(t.traceDigestTestOnly(un(v.witness_hex)) === v.trace_sha256, "trace digest " + v.name);
  const byName = new Map(valid.vectors.map((v) => [v.name, v]));
  for (const p of proofs.valid) {
    const r = t.proveWithSeedTestOnly(un(byName.get(p.name).witness_hex), un(p.seed_hex_TEST_ONLY));
    ok(Buffer.from(r.proof).toString("base64") === p.proof_base64, "byte-identical proof " + p.name);
  }
} else {
  console.log("(no pkg-test directory given: seeded differential part skipped)");
}
if (process.argv[3]) writeFileSync(process.argv[3], JSON.stringify(fresh));
console.log(`wasm-differential: ${checks} checks passed; ${fresh.length} fresh wasm proofs; first prove ${proveMs.toFixed(0)} ms; prover drew ${drawnA} bytes from crypto.getRandomValues per proof`);
