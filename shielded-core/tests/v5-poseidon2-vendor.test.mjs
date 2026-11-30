// The vendored Poseidon2 module (js/poseidon2-koalabear.mjs) against the v5 proof work's
// published vectors, when they are present in this checkout or the main checkout.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as h from "../js/poseidon2-koalabear.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
// staging/v5 lives in the main checkout; a worktree may not have it.
const worktree = here.split(`${path.sep}.claude${path.sep}worktrees${path.sep}`);
const candidates = [
  process.env.LATHEN_V5_VECTORS ?? "",
  path.join(here, "..", "staging", "v5", "vectors", "hashes.json"),
  worktree.length === 2 ? path.join(worktree[0], "shielded-core", "staging", "v5", "vectors", "hashes.json") : "",
].filter(Boolean);
const vectorFile = candidates.find((file) => fs.existsSync(file)) ?? null;
const skip = vectorFile ? false : "staging/v5/vectors/hashes.json not present (set LATHEN_V5_VECTORS to its path to run)";
const v = vectorFile ? JSON.parse(fs.readFileSync(vectorFile, "utf8")) : null;
const hex = h.toHex,
  un = h.fromHex;

test("vendored Poseidon2: permutation, sponge and byte-hash vectors", { skip }, () => {
  assert.equal(h.P, v.field.p);
  for (const p of v.poseidon2.permutations) assert.deepEqual(h.permute(p.input), p.output);
  for (const s of v.sponge) assert.equal(hex(h.digestToBytes(h.sponge(s.iv0, s.message))), s.digest);
  for (const b of v.byte_hash) assert.equal(hex(h.byteHash(b.tag, un(b.bytes))), b.digest);
});

test("vendored Poseidon2: named hashes, tree constants and encodings", { skip }, () => {
  const n = v.named;
  assert.equal(hex(h.chainId(un(n.chain_seed))), n.chain);
  assert.equal(hex(h.statementDomain(un(n.chain), un(n.genesis_hash))), n.domain);
  assert.equal(hex(h.NATIVE_ASSET_ID), n.native_asset_id);
  assert.equal(hex(h.externalAsset(un(n.external_asset.id))), n.external_asset.asset);
  assert.equal(hex(h.owner(un(n.ask), un(n.nk))), n.owner);
  assert.equal(hex(h.binding(un(n.chain), un(n.owner), un(n.salt))), n.binding);
  for (const l of n.leaves) assert.equal(hex(h.leaf(un(l.binding), un(l.asset), l.amount)), l.leaf);
  assert.equal(hex(h.nullifier(un(n.nullifier.nk), un(n.nullifier.leaf), un(n.nullifier.chain))), n.nullifier.nullifier);
  assert.equal(hex(h.node(un(n.node.left), un(n.node.right))), n.node.node);
  assert.equal(hex(h.plainAssetId(un(n.plain_asset.chain), un(n.plain_asset.issuance_secret))), n.plain_asset.asset);
  assert.equal(hex(h.cap(un(n.cap.issuance_salt), un(n.cap.asset), n.cap.supply)), n.cap.cap);
  const x = n.exchange,
    terms = {
      chain: un(x.chain), domain: un(x.domain), kind: x.kind, expires: x.expires,
      assetA: un(x.asset_a), amountA: x.amount_a, assetB: un(x.asset_b), amountB: x.amount_b, nonce: un(x.nonce),
      outputsRole0: x.outputs_role0.map(un), outputsRole1: x.outputs_role1.map(un),
    };
  assert.equal(hex(h.exchangeBinding(terms)), x.binding);
  assert.deepEqual(h.EMPTY.map(hex), v.tree.empty);
  for (const l of v.tree.sparse.leaves) assert.equal(hex(h.merkleRoot(un(l.leaf), l.index, l.path.map(un))), v.tree.sparse.root);
  for (const bad of v.encodings.digest_noncanonical) assert.equal(h.isCanonicalDigest(un(bad)), false);
});

test("vendored Poseidon2: file is the staged source plus the vendoring header", { skip: vectorFile ? false : skip }, () => {
  const source = path.join(path.dirname(path.dirname(vectorFile)), "js", "poseidon2-koalabear.mjs");
  if (!fs.existsSync(source)) return;
  const lf = (text) => text.replace(/\r\n/g, "\n"),
    vendored = lf(fs.readFileSync(path.join(here, "..", "js", "poseidon2-koalabear.mjs"), "utf8"));
  assert.ok(vendored.startsWith("// VENDORED COPY"), "header names the source");
  assert.ok(vendored.endsWith(lf(fs.readFileSync(source, "utf8"))), "vendored body differs from the staged source: copy it again");
});

test("vendored Poseidon2: self-consistency without vectors", () => {
  assert.deepEqual(h.computeEmptySubtrees().map(hex), h.EMPTY.map(hex));
  assert.equal(hex(h.byteHash(h.TAG.PB_NATIVE_ASSET, new TextEncoder().encode(h.NATIVE_ASSET_LABEL))), hex(h.NATIVE_ASSET_ID));
  for (let i = 0; i < 50; i++) assert.ok(h.isCanonicalDigest(h.randomDigest()));
});
