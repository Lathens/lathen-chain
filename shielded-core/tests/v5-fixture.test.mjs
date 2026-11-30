// TEST-ONLY v5 fixture chain: every kind with the real market module, deterministic rebuild,
// follower replay, and the relation transcription on every produced witness.
// The verifier is the labelled journal echo of js/fixture-chain-v5.mjs: it PROVES NOTHING.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as market from "../js/v4-market.mjs";
import {
  buildFixtureChainV5,
  replayFixtureChainV5,
  fixtureGenesisV5,
  fixtureVerifierV5,
  encodeFixtureProofV5,
  checkWitnessV5,
  FixtureWorldV5,
  runFixtureScenarioV5,
  fixtureValidatorKeysV5,
  FIXTURE_CIRCUIT_ID_V5,
} from "../js/fixture-chain-v5.mjs";
import { LedgerV4 } from "../js/v4-ledger.mjs";
import * as c5 from "../js/v5-codec.mjs";
import { EMPTY_ROOT_HEX } from "../js/v5-tree.mjs";

const tmp = (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-v5-fixture-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};

test("v5 fixture: every kind accepted, deterministic, follower replays to the same state", async (t) => {
  const dir = tmp(t);
  const a = await buildFixtureChainV5({ directory: path.join(dir, "a"), market }),
    b = await buildFixtureChainV5({ directory: path.join(dir, "b"), market });
  assert.equal(a.height, 10);
  assert.deepEqual(a, b, "two builds from the same seed are identical (replay determinism)");
  assert.ok(c5.isCanonicalDigest(a.chainId));
  assert.ok(c5.isCanonicalDigest(a.noteRoot));
  assert.notEqual(a.noteRoot, EMPTY_ROOT_HEX);
  assert.ok(a.pool.tokenAssetInProof && a.pool.tokenAssetInProof === c5.externalAsset(a.pool.tokenAsset));
  assert.equal(a.tapeEntries, 4, "one public exchange + three pool trades");
  const replay = await replayFixtureChainV5({ directory: path.join(dir, "a"), market });
  for (const key of ["height", "tip", "noteRoot", "noteCount", "nullifierCount", "marketRoot", "tapeEntries"]) assert.equal(replay[key], a[key], key);
});

test("v5 fixture: witnesses satisfy the relation transcription; journals pass validateStatement", async (t) => {
  const dir = tmp(t),
    genesis = fixtureGenesisV5(undefined, { marketEnabled: true }),
    keys = fixtureValidatorKeysV5();
  let now = genesis.time.genesisTime;
  const ledger = await new LedgerV4(genesis, path.join(dir, "p"), {
    secretKey: keys.secretKey,
    verifier: fixtureVerifierV5,
    market,
    clock: () => (now += 1000),
  }).load();
  t.after(() => ledger.close());
  const { world } = await runFixtureScenarioV5(ledger, { market });
  assert.ok(world instanceof FixtureWorldV5 || world.kit.version === 5);
  assert.ok(world.witnesses.length >= 12);
  const kinds = new Set();
  for (const wire of world.witnesses) {
    assert.equal(checkWitnessV5(wire), null);
    const journal = wire.subarray(4, 672);
    kinds.add(c5.validateStatement(journal).kind);
  }
  assert.deepEqual([...kinds].sort(), [0, 1, 2, 3, 4, 5, 6]);
  // The transcription refuses a tampered witness.
  const bad = Uint8Array.from(world.witnesses[0]);
  bad[3064 + 40] ^= 1; // outputs[0].owner
  assert.notEqual(checkWitnessV5(bad), null);
});

test("v5 fixture verifier: needs the given journal, labels itself, never a real circuit", async () => {
  const s = {
    version: 5, kind: 0, role: 0, expires: "5", chain: c5.randomDigest(), domain: c5.randomDigest(), root: c5.randomDigest(),
    nullifiers: [c5.randomDigest(), c5.randomDigest()], outputs: [c5.randomDigest(), c5.randomDigest()], envelopes: ["11".repeat(32), "22".repeat(32)],
    fee_asset: c5.ZERO32, fee_amount: "0", issuance_asset: c5.ZERO32, issuance_cap: c5.ZERO32, exchange_binding: c5.ZERO32,
    swap_asset_a: c5.ZERO32, swap_amount_a: "0", swap_asset_b: c5.ZERO32, swap_amount_b: "0", market_ref: c5.ZERO32,
    value_asset: c5.ZERO32, value_amount: "0", min_out: "0", recipient_binding: c5.ZERO32, market_envelope: c5.ZERO32,
  };
  const journal = c5.bytesToHex(c5.encodeJournal(s)),
    proof = encodeFixtureProofV5(journal),
    opts = { version: 5, circuitId: FIXTURE_CIRCUIT_ID_V5 };
  const ok = await fixtureVerifierV5("verify", { proof, journal }, opts);
  assert.equal(ok.verified, true);
  assert.equal(ok.testOnly, true);
  const other = c5.bytesToHex(c5.encodeJournal({ ...s, expires: "6" }));
  assert.equal((await fixtureVerifierV5("verify", { proof, journal: other }, opts)).verified, false);
  await assert.rejects(() => fixtureVerifierV5("verify", { proof, journal }, { version: 4 }));
});
