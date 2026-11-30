// Four validators run Lathen BFT over the in-memory P2P network on a statement-v5 chain and
// commit the full v5 fixture (issuance, spends, public and private exchange, merge, launch,
// pool buys and a sell); every node ends in the same state; a late key-less follower (store
// back end) syncs; the indexer's follower accepts every certified block.
// TEST-ONLY verifier (journal echo): proves nothing. Throwaway keys, temp directories, no socket.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { buildGenesisV5, consensusSummaryV5 } from "../js/v5-genesis.mjs";
import { LedgerV4 } from "../js/v4-ledger.mjs";
import { p2pLimitsV4 } from "../js/v4-node.mjs";
import { createConsensusNode } from "../js/consensus-node.mjs";
import { consensusAppV4 } from "../js/consensus-app-v4.mjs";
import { FileWal } from "../js/consensus-wal.mjs";
import { validatorId, orderKey } from "../js/consensus-types.mjs";
import { createMemoryNetwork } from "../js/p2p.mjs";
import { runFixtureScenarioV5, fixtureVerifierV5, FIXTURE_CIRCUIT_ID_V5, FIXTURE_PARAMETER_SET_V5, FIXTURE_VERIFIER_LABEL_V5 } from "../js/fixture-chain-v5.mjs";
import { transactionId, isCanonicalDigest } from "../js/v5-codec.mjs";
import { ledgerFollowerAcceptorV4 } from "../indexer/v4-acceptor.mjs";
import * as market from "../js/v4-market.mjs";

const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const FAST = { timeoutProposeMs: 2_000, timeoutProposeDeltaMs: 500, timeoutPrevoteMs: 500, timeoutPrevoteDeltaMs: 250, timeoutPrecommitMs: 500, timeoutPrecommitDeltaMs: 250 };
const NODE_OPTIONS = { statusIntervalMs: 250, txGossipIntervalMs: 1_000, requestTimeoutMs: 5_000 };
async function until(condition, what, ms = 60_000) {
  const deadline = Date.now() + ms;
  while (!(await condition())) {
    if (Date.now() > deadline) throw Error(`Timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

test("v5 consensus: four validators commit the full v5 fixture; a store follower and the indexer follower agree", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-v5-bft-")),
    validators = Array.from({ length: 4 }, () => {
      const consensus = ml_dsa87.keygen(),
        governance = ml_dsa87.keygen();
      return { consensusKey: b64(consensus.publicKey), governanceKey: b64(governance.publicKey), secretKey: consensus.secretKey, id: validatorId(Buffer.from(consensus.publicKey)) };
    }),
    genesis = buildGenesisV5({
      validators: validators.map((p) => ({ consensusKey: p.consensusKey, governanceKey: p.governanceKey })),
      circuitId: FIXTURE_CIRCUIT_ID_V5,
      parameterSetId: FIXTURE_PARAMETER_SET_V5,
      genesisTime: Date.now() - 60_000,
      consensusParams: FAST,
    }),
    net = createMemoryNetwork({ seed: 15, delay: [1, 4] }),
    nodes = [];
  assert.equal(consensusSummaryV5(genesis).byzantineFaultTolerant, true);
  let acceptor = null;
  t.after(async () => {
    for (const node of nodes) {
      node.consensus.stop();
      await node.p2p.stop();
      node.wal?.close();
      node.ledger.close();
    }
    acceptor?.close();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });
  async function start(index, key, ledgerOptions = {}) {
    const home = path.join(dir, `node-${index}`),
      ledger = await new LedgerV4(genesis, path.join(home, "ledger"), { verifier: fixtureVerifierV5, market, ...ledgerOptions }).load(),
      wal = key ? FileWal.open(path.join(home, "signing-state"), { chainId: ledger.chainId, genesisHash: ledger.genesisHash, validator: key.id }, { init: true }) : null,
      p2p = net.createP2P({
        listen: { host: "127.0.0.1", port: 32_000 + index }, // in-memory address, not a socket
        seeds: nodes.map((_, i) => `127.0.0.1:${32_000 + i}`),
        chainId: ledger.chainId,
        genesisHash: ledger.genesisHash,
        limits: p2pLimitsV4(genesis),
      }),
      consensus = createConsensusNode({ app: consensusAppV4(ledger), p2p, signer: key ? { consensusKey: key.consensusKey, secretKey: key.secretKey } : null, wal, options: NODE_OPTIONS });
    await p2p.start();
    consensus.start();
    const node = { ledger, wal, p2p, consensus };
    nodes.push(node);
    return node;
  }
  for (let i = 0; i < 4; i++) await start(i, validators[i]);
  await until(() => nodes.every((node) => node.p2p.peers().length === 3), "a full mesh of four");
  const ledger = nodes[0].ledger;
  let turn = 0;
  const { steps, pool } = await runFixtureScenarioV5(ledger, {
    seed: "v5-bft-fixture",
    market,
    async submit(transactions) {
      const ids = [];
      for (const transaction of transactions) ids.push((await nodes[turn++ % 4].consensus.submitTransaction(transaction)).id);
      await until(() => nodes.every((node) => ids.every((id) => node.ledger.transactions.has(id))), "finality of a fixture step");
      return ids;
    },
  });
  assert.equal(steps.length, 10);
  assert.ok(pool.tokenAssetInProof);
  await until(() => nodes.every((node) => node.ledger.height === ledger.height), "all four at the same height");
  const height = ledger.height;
  for (const node of nodes) {
    assert.deepEqual(node.ledger.state(), ledger.state());
    assert.deepEqual(node.ledger.tape, ledger.tape);
    assert.equal(node.consensus.alarms().length, 0);
  }
  assert.ok(isCanonicalDigest(ledger.state().noteRoot));
  for (let h = 1; h <= height; h++) {
    const block = ledger.block(h);
    assert.ok(block.certificate.signers.length >= 3);
    const keys = block.transactions.map((x) => orderKey(block.previous, transactionId(x.journals)));
    assert.deepEqual(keys, [...keys].sort(), "consensus order over v5 transaction ids");
  }
  // A late key-less follower with the persistent store syncs through blocks.range.
  const follower = await start(4, null, { storage: "store" });
  await until(() => follower.ledger.height === height, "the store follower to catch up");
  assert.equal(follower.ledger.frontier.rootHex(), ledger.frontier.rootHex());
  assert.equal(follower.ledger.marketRoot(), ledger.marketRoot());
  // The indexer's verifying follower.
  acceptor = await ledgerFollowerAcceptorV4({ genesis, verifier: fixtureVerifierV5, label: FIXTURE_VERIFIER_LABEL_V5, market });
  for (let h = 1; h <= height; h++) await acceptor.accept(ledger.block(h));
  assert.equal(acceptor.statementVersion, 5);
  assert.equal(acceptor.marketRoot(), ledger.marketRoot());
});
