// A statement v5 chain served by the shared node (js/node-core.mjs routes version 5 to
// js/v4-node.mjs): routes unchanged, the v5 verifier boundary, and the browser-WALLET origin
// allow-list (--wallet-origin) next to the read-only --read-origin list.
// TEST-ONLY verifier (journal echo), temp directories, ephemeral loopback ports.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createNode, resolveNodeConfig } from "../js/node-core.mjs";
import { createGenesisV5, genesisDomainV5 } from "../js/v5-genesis.mjs";
import { FixtureWorldV5, fixtureVerifierV5, FIXTURE_CIRCUIT_ID_V5, FIXTURE_PARAMETER_SET_V5 } from "../js/fixture-chain-v5.mjs";
import * as c5 from "../js/v5-codec.mjs";

const WALLET = "https://wallet.lathens.org",
  EXPLORER = "http://127.0.0.1:5082",
  OTHER = "https://lathens.fun";

test("--wallet-origin: parsed as exact origins only, separately from --read-origin", () => {
  const c = resolveNodeConfig(["--wallet-origin", WALLET, "--read-origin", EXPLORER]);
  assert.deepEqual(c.v4.walletOrigins, [WALLET]);
  assert.deepEqual(c.v4.readOrigins, [EXPLORER]);
  for (const bad of ["*", "null", "https://wallet.lathens.org/", "https://a.example/x"])
    assert.throws(() => resolveNodeConfig(["--wallet-origin", bad]), /exact origin/, bad);
});

async function v5Node(t, options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-v5-node-"));
  const stateDir = path.join(dir, "chain");
  const made = createGenesisV5({
    directory: stateDir,
    circuitId: FIXTURE_CIRCUIT_ID_V5,
    parameterSetId: FIXTURE_PARAMETER_SET_V5,
    genesisTime: Date.now() - 60_000,
  });
  const node = await createNode({
    stateDir,
    role: "proposer",
    port: 0,
    verifier: fixtureVerifierV5,
    log: () => {},
    limits: { lingerMs: 300 },
    v4: { seeds: [], checkpoints: [], readOrigins: [EXPLORER], walletOrigins: [WALLET] },
    ...options,
  });
  t.after(async () => {
    await node.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  await node.listen();
  return { node, base: node.url(), genesis: made.genesis };
}

test("v5 node: serves a v5 chain; a listed wallet origin can submit; read origins and others cannot", async (t) => {
  const { node, base, genesis } = await v5Node(t);
  assert.equal(node.statementVersion, 5);
  const protocol = await (await fetch(base + "/protocol")).json();
  assert.equal(protocol.rule.version, 5);
  assert.equal(protocol.v5.circuitId, FIXTURE_CIRCUIT_ID_V5);
  assert.equal(protocol.v5.domain, genesisDomainV5(genesis));
  const world = new FixtureWorldV5({ genesis, domain: protocol.v5.domain, seed: "v5-node" });
  const issue = world.issuance("wallet-asset", [["alice", 1000n]]);
  const body = JSON.stringify(issue.transaction);

  // Preflight for the JSON POST.
  const pre = await fetch(base + "/transactions", {
    method: "OPTIONS",
    headers: { Origin: WALLET, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type" },
  });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get("access-control-allow-origin"), WALLET);
  assert.equal(pre.headers.get("access-control-allow-methods"), "POST");
  assert.match(pre.headers.get("access-control-allow-headers") ?? "", /Content-Type/i);
  assert.match(pre.headers.get("vary") ?? "", /Origin/);
  assert.equal(pre.headers.get("access-control-allow-credentials"), null);
  assert.equal(pre.headers.get("access-control-allow-private-network"), null);
  const pna = await fetch(base + "/effects?from=1", {
    method: "OPTIONS",
    headers: { Origin: WALLET, "Access-Control-Request-Method": "GET", "Access-Control-Request-Private-Network": "true" },
  });
  assert.equal(pna.status, 204);
  assert.equal(pna.headers.get("access-control-allow-private-network"), "true", "loopback development node");
  const badHeader = await fetch(base + "/transactions", {
    method: "OPTIONS",
    headers: { Origin: WALLET, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type, authorization" },
  });
  assert.equal(badHeader.status, 403);

  // The read origin cannot submit (neither preflight nor POST).
  const readPre = await fetch(base + "/transactions", { method: "OPTIONS", headers: { Origin: EXPLORER, "Access-Control-Request-Method": "POST" } });
  assert.equal(readPre.status, 403);
  assert.equal(readPre.headers.get("access-control-allow-origin"), null);
  const readPost = await fetch(base + "/transactions", { method: "POST", headers: { Origin: EXPLORER, "Content-Type": "application/json" }, body });
  assert.equal(readPost.status, 403);
  assert.equal(readPost.headers.get("access-control-allow-origin"), null);
  // An unlisted origin gets no CORS headers at all.
  for (const [method, route] of [["GET", "/state"], ["POST", "/transactions"]]) {
    const r = await fetch(base + route, { method, headers: { Origin: OTHER, "Content-Type": "application/json" }, ...(method === "POST" ? { body } : {}) });
    assert.equal(r.status, 403);
    assert.equal(r.headers.get("access-control-allow-origin"), null);
  }

  // The wallet submits; the answer is readable cross-origin.
  const post = await fetch(base + "/transactions", { method: "POST", headers: { Origin: WALLET, "Content-Type": "application/json" }, body });
  assert.equal(post.status, 200, await post.clone().text());
  assert.equal(post.headers.get("access-control-allow-origin"), WALLET);
  assert.equal(post.headers.get("access-control-allow-credentials"), null);
  const result = await post.json();
  assert.equal(result.id ?? result.transaction ?? result.ids?.[0] ?? c5.transactionId(issue.transaction.journals), c5.transactionId(issue.transaction.journals));
  // Wallet-sync reads.
  for (const route of ["/state", "/protocol", "/headers?from=1&limit=1", "/effects?from=1&limit=1", "/supply", "/market"]) {
    const r = await fetch(base + route, { headers: { Origin: WALLET } });
    assert.equal(r.headers.get("access-control-allow-origin"), WALLET, route);
  }
  const effects = await (await fetch(base + "/effects?from=1&limit=1")).json();
  const leaves = (effects.blocks ?? effects.effects ?? effects)[0].transactions[0].leaves;
  assert.deepEqual(leaves, issue.statements[0].outputs);
  // Not for wallets: block push, set updates, peers.
  for (const [method, route] of [["POST", "/blocks"], ["POST", "/validator-set-update"], ["GET", "/peers"]]) {
    const r = await fetch(base + route, { method, headers: { Origin: WALLET, "Content-Type": "application/json" }, ...(method === "POST" ? { body: "{}" } : {}) });
    assert.equal(r.status, 403, route);
  }
  // A body over the limit is still refused for a wallet origin.
  // (The node answers 413 and closes the connection; the client may see the reset instead.)
  const big = await fetch(base + "/transactions", { method: "POST", headers: { Origin: WALLET, "Content-Type": "application/json" }, body: "x".repeat(node.limits.maxBodyBytes + 10) }).catch(() => null);
  assert.ok(big === null || big.status === 413);
});

test("v5 node: the production verifier needs the wasm module; it fails closed without one", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-v5-node-prod-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const stateDir = path.join(dir, "chain");
  createGenesisV5({ directory: stateDir, circuitId: "ab".repeat(32), parameterSetId: "p3-test", genesisTime: Date.now() - 1000 });
  await assert.rejects(
    () => createNode({ stateDir, role: "proposer", port: 0, productionVerifier: true, env: {}, log: () => {} }),
    /no verifier module is configured/,
  );
});
