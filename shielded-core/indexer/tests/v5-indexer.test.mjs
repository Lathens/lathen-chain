// Statement-v5 indexer mode: the same public API over a verifying follower of a v5 chain
// (the v5 statement suite inside LedgerV4), fed by the TEST-ONLY v5 fixture chain.
// THE VERIFIER IS TEST-ONLY AND NOT CRYPTOGRAPHIC (labelled journal echoes).
// Fresh temp directories only; no socket, no node, no prover.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as market from "../../js/v4-market.mjs";
import { IndexerV4 } from "../v4-indexer.mjs";
import { ledgerFollowerAcceptorV4 } from "../v4-acceptor.mjs";
import { fixtureOnlyVerifierV5, productionVerifierV5, fixtureOnlyVerifierV4 } from "../v4-verifier.mjs";
import { route } from "../server.mjs";
import { lintV4 } from "../testing/privacy-lint.mjs";
import { buildFixtureChainV5, fixtureVerifierV5, FIXTURE_VERIFIER_LABEL_V5 } from "../../js/fixture-chain-v5.mjs";
import { LedgerV4 } from "../../js/v4-ledger.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-indexer-v5-test-"));
test.after(() => fs.rmSync(root, { recursive: true, force: true }));
let manifest, genesis, blocks;

test.before(async () => {
  const dir = path.join(root, "chain");
  manifest = await buildFixtureChainV5({ directory: dir, market });
  genesis = JSON.parse(fs.readFileSync(path.join(dir, "genesis.json"), "utf8"));
  const reader = await new LedgerV4(genesis, path.join(dir, "proposer"), { verifier: fixtureVerifierV5, market }).load();
  blocks = reader.blocks(1, 1000);
  reader.close();
});
const get = (indexer, url) => route(indexer, "GET", url);

async function newIndexer(upTo = blocks.length) {
  const { verifier, label } = await fixtureOnlyVerifierV5(genesis);
  const acceptor = await ledgerFollowerAcceptorV4({ genesis, verifier, label });
  const indexer = await IndexerV4.create({ acceptor, quoteAssets: [manifest.assets.quote] });
  for (const block of blocks.slice(0, upTo)) await indexer.applyBlock(block);
  return indexer;
}

test("v5 indexer: verifying follower accepts the whole fixture chain; status, pools and market root", async (t) => {
  const indexer = await newIndexer();
  t.after(() => indexer.close?.());
  const status = get(indexer, "/status").body;
  assert.equal(status.statementVersion, 5);
  assert.equal(status.tipHeight, manifest.height);
  assert.equal(status.verifier, FIXTURE_VERIFIER_LABEL_V5);
  assert.equal(indexer.acceptor.marketRoot(), manifest.marketRoot, "the signed market root is cross-checked block by block");
  const pools = get(indexer, "/pools").body.pools;
  assert.equal(pools.length, 1);
  assert.equal(pools[0].poolId, manifest.pool.poolId);
  assert.equal(get(indexer, `/pools/${manifest.pool.poolId}/trades`).body.trades.length, 3);
  assert.equal(status.trades, 1, "one public exchange");
});

test("v5 indexer: a block with a tampered market root is refused", async (t) => {
  const indexer = await newIndexer(blocks.length - 1),
    last = structuredClone(blocks.at(-1));
  t.after(() => indexer.close?.());
  last.marketRoot = "00".repeat(32);
  await assert.rejects(() => indexer.applyBlock(last));
  await indexer.applyBlock(blocks.at(-1));
  assert.equal(get(indexer, "/status").body.tipHeight, manifest.height);
});

test("v5 indexer: privacy lint over the public responses", async (t) => {
  const indexer = await newIndexer();
  t.after(() => indexer.close?.());
  const identifiers = new Set([genesis.chainId]);
  for (const a of get(indexer, "/assets").body.assets) identifiers.add(a.assetId);
  for (const p of get(indexer, "/pairs").body.pairs) identifiers.add(p.pairId);
  for (const l of get(indexer, "/launches").body.launches)
    for (const key of ["poolId", "tokenAsset", "quoteAsset", "paramsHash", "metadataHash", "launchSalt", "launchFeeAsset"]) identifiers.add(l[key]);
  let failures = [];
  for (const url of ["/status", "/assets", "/pairs", "/launches", "/pools", `/pools/${manifest.pool.poolId}`, `/pools/${manifest.pool.poolId}/trades`])
    failures = failures.concat(lintV4(get(indexer, url).body, { identifiers }).map((f) => `${url} ${f}`));
  assert.deepEqual(failures, []);
});

test("v5 indexer: verifier selection fails closed", async () => {
  await assert.rejects(() => productionVerifierV5(genesis, { env: {} }), /no verifier module is configured/);
  await assert.rejects(() => fixtureOnlyVerifierV4(genesis), /TEST-ONLY v4 fixture genesis/);
  await assert.rejects(() => fixtureOnlyVerifierV5({ ...genesis, circuitId: "ab".repeat(32) }), /TEST-ONLY v5 fixture genesis/);
});
