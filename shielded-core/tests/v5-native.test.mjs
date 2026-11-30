// The native coin XLH on a statement-v5 chain: the v5 asset id (PB_18), the allocation hook
// (public receiving data in, genesis notes out), v5 genesis leaves, the supply constant over
// many payment blocks, reserved-id refusals, XLH-only launches and pools.
// TEST-ONLY verifier (journal echo). Throwaway keys in os.tmpdir().
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as market from "../js/v4-market.mjs";
import { NATIVE_ASSET_ID, NATIVE_TOTAL_SUPPLY, genesisLeavesV5, validateNativeV5, splitEqualV5 } from "../js/v5-native.mjs";
import { NATIVE_ASSET_ID as NATIVE_V4 } from "../js/v4-native.mjs";
import { makeGenesisAllocationV5, treasuryRecipientV5 } from "../js/v5-native-allocation.mjs";
import { buildGenesisV5, validateGenesisV5 } from "../js/v5-genesis.mjs";
import { LedgerV4 } from "../js/v4-ledger.mjs";
import * as c5 from "../js/v5-codec.mjs";
import { EMPTY_ROOT_HEX } from "../js/v5-tree.mjs";
import {
  FixtureWorldV5,
  fixtureGenesisV5,
  fixtureChainIdV5,
  fixtureValidatorKeysV5,
  fixtureVerifierV5,
  fixtureLaunchParams,
  FIXTURE_CIRCUIT_ID_V5,
  FIXTURE_PARAMETER_SET_V5,
} from "../js/fixture-chain-v5.mjs";
import { testWalletV5 } from "./helpers/v5-test-wallet.mjs";
import { tryOpenEnvelope, parsePlaintextV4 } from "../js/wallet-v4-note.mjs";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { sealEnvelope, encodeNotePlaintext } from "../js/wallet-v4-note.mjs";

const tmp = (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-v5-native-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  return dir;
};
const testSeal = ({ chainId, note, kemPublic }) => sealEnvelope(encodeNotePlaintext(note), kemPublic, chainId);

test("v5 native: the asset id is PB_18 of the label, a canonical digest, not the v4 id", () => {
  assert.equal(NATIVE_ASSET_ID, c5.NATIVE_ASSET_ID);
  assert.ok(c5.isCanonicalDigest(NATIVE_ASSET_ID));
  assert.notEqual(NATIVE_ASSET_ID, NATIVE_V4);
  assert.equal(NATIVE_TOTAL_SUPPLY, 10n ** 17n);
});

test("v5 native: allocation hook (receiving data in, genesis notes out); the wallet finds its notes; strict genesis rules", () => {
  const wallet = testWalletV5(),
    chainId = c5.chainIdFromSeed(new TextEncoder().encode("v5-native-hook")),
    { allocation, summary } = makeGenesisAllocationV5({ chainId, recipients: [treasuryRecipientV5(wallet.receiving(), 4)], sealNote: wallet.sealNote });
  assert.equal(allocation.length, 4);
  assert.deepEqual(summary, [{ owner: wallet.owner, notes: 4, amount: "100000000000000000" }]);
  for (const a of allocation) assert.ok(c5.isCanonicalDigest(a.binding));
  assert.throws(() => makeGenesisAllocationV5({ chainId, recipients: [treasuryRecipientV5(wallet.receiving())] }), /sealNote/);
  assert.throws(() => makeGenesisAllocationV5({ chainId: "ff".repeat(32), recipients: [treasuryRecipientV5(wallet.receiving())], sealNote: wallet.sealNote }), /canonical/);
  assert.throws(
    () => makeGenesisAllocationV5({ chainId, recipients: [{ ...wallet.receiving(), owner: "ff".repeat(32), amounts: ["100000000000000000"] }], sealNote: wallet.sealNote }),
    /canonical digest/,
  );
  assert.throws(() => makeGenesisAllocationV5({ chainId, recipients: [{ ...wallet.receiving(), amounts: ["99999999999999999"] }], sealNote: wallet.sealNote }), /not exactly/);
  const kp = fixtureValidatorKeysV5("v5-native"),
    genesis = buildGenesisV5({ validatorPublicKey: kp.publicKey, circuitId: FIXTURE_CIRCUIT_ID_V5, parameterSetId: FIXTURE_PARAMETER_SET_V5, chainId, native: { allocation } });
  assert.equal(genesis.native.asset, NATIVE_ASSET_ID);
  assert.equal(genesis.market.parameters.quoteAsset, NATIVE_ASSET_ID);
  const found = wallet.findGenesisNotes(genesis);
  assert.equal(found.length, 4);
  assert.deepEqual(found.map((f) => f.leaf), genesisLeavesV5(genesis));
  assert.deepEqual(validateNativeV5(genesis.native, { chainId, envelopeBytes: genesis.envelopeBytes }), genesisLeavesV5(genesis));
  const variant = (change) => {
    const g = JSON.parse(JSON.stringify(genesis));
    change(g);
    return () => validateGenesisV5(g);
  };
  for (const [change, reason] of [
    [(g) => (g.native.allocation[0].binding = "ffffffff" + g.native.allocation[0].binding.slice(8)), /canonical digest/],
    [(g) => (g.native.asset = NATIVE_V4), /native asset id/],
    [(g) => (g.native.allocation[0].amount = String(BigInt(g.native.allocation[0].amount) - 1n)), /not exactly/],
    [(g) => (g.market.parameters.quoteAsset = NATIVE_V4), /quoteAsset must be the native asset id/],
    [(g) => (g.chainId = "ffffffff" + g.chainId.slice(8)), /canonical digest/],
    [(g) => (g.circuitId = "00".repeat(32)), /circuitId/],
    [(g) => (g.parameterSetId = "Not A Label"), /parameterSetId/],
    [(g) => (g.proofImageId = "11".repeat(32)), /unexpected fields/],
    [(g) => (g.version = 4), /format or version/],
  ])
    assert.throws(variant(change), reason, String(change));
});

test("v5 native ledger: genesis leaves at height 0, supply constant over many XLH payment blocks, reserved id, XLH-only pools, store agrees", async (t) => {
  const dir = tmp(t),
    seed = "v5-native-ledger",
    chainId = fixtureChainIdV5(seed),
    probe = new FixtureWorldV5({ genesis: { chainId, envelopeBytes: 3680 }, domain: c5.ZERO32, seed }),
    kem = ml_kem1024.keygen(),
    kemPublic = Buffer.from(kem.publicKey).toString("base64"),
    { allocation } = makeGenesisAllocationV5({
      chainId,
      recipients: [{ owner: probe.keys("alice").owner, kemPublic, amounts: splitEqualV5(NATIVE_TOTAL_SUPPLY, 10) }],
      sealNote: testSeal,
    }),
    genesis = fixtureGenesisV5(seed, { native: { allocation } }),
    key = fixtureValidatorKeysV5(seed),
    open = (name, extra = {}) =>
      new LedgerV4(genesis, path.join(dir, name), { secretKey: key.secretKey, verifier: fixtureVerifierV5, market, sync: false, deterministicSignatures: true, ...extra }).load();
  const ledger = await open("log"),
    store = await open("store", { storage: "store", secretKey: null });
  const supply = ledger.supply();
  assert.equal(supply.total, "100000000000000000");
  assert.equal(supply.asset, NATIVE_ASSET_ID);
  assert.equal(supply.mintable, false);
  assert.equal(ledger.frontier.size, 10);
  assert.notEqual(ledger.genesisNoteRoot, EMPTY_ROOT_HEX);
  assert.equal(store.frontier.rootHex(), ledger.genesisNoteRoot);
  assert.equal(ledger.protocol().v5.genesisNoteRoot, ledger.genesisNoteRoot);

  // The world adopts alice's genesis notes by opening their envelopes (what a wallet does).
  const world = new FixtureWorldV5({ genesis, domain: ledger.domain, seed, skipGenesisNotes: true }),
    k = world.keys("alice");
  genesisLeavesV5(genesis).forEach((leaf, i) => {
    const { note } = parsePlaintextV4(tryOpenEnvelope(genesis.native.allocation[i].envelope, kem.secretKey, chainId));
    const position = world.tree.append(leaf, true);
    world.notes.push({ holder: "alice", note, ask: k.ask, nk: k.nk, leaf, nullifier: c5.noteNullifier(k.nk, leaf, chainId), position, spent: false });
  });
  assert.equal(world.balance("alice", NATIVE_ASSET_ID), NATIVE_TOTAL_SUPPLY);
  const include = async (built) => {
    const { block, results } = await ledger.proposeBlock([built.transaction]);
    for (const r of results) if (!r.ok) throw r.error;
    world.observe(ledger.effects(block.height), ledger.tape);
    await store.apply(ledger.block(block.height));
    return block;
  };
  // ISSUANCE of the native id is refused.
  const forged = world.issuance("forged", [["mallory", 5n]]),
    statement = c5.decodeJournal(forged.transaction.journals[0]);
  statement.issuance_asset = NATIVE_ASSET_ID;
  const journal = c5.bytesToHex(c5.encodeJournal(statement));
  assert.throws(
    () => ledger.prevalidate({ ...forged.transaction, journals: [journal], proofs: [forged.transaction.proofs[0].replace(/:.*$/, ":") + Buffer.from(journal, "hex").toString("base64")] }),
    /Asset already issued or invalid public cap/,
  );
  // A launch quoting another asset is refused; a launch in XLH and a buy are accepted.
  const q = world.issuance("other", [["alice", 1_000n]]);
  await include(q);
  const otherParams = fixtureLaunchParams(q.asset, seed, "other");
  assert.throws(
    () => ledger.prevalidate(world.launch({ holder: "alice", params: otherParams, paramsHash: market.launchIds(chainId, otherParams).paramsHash, spendAsset: q.asset }).transaction),
    /quote in the native coin only/,
  );
  const params = fixtureLaunchParams(NATIVE_ASSET_ID, seed, "xlh");
  await include(world.launch({ holder: "alice", params, paramsHash: market.launchIds(chainId, params).paramsHash, spendAsset: NATIVE_ASSET_ID }));
  const launch = ledger.launches.at(-1);
  assert.equal(launch.launch.quoteAsset, NATIVE_ASSET_ID);
  assert.equal(launch.asset, c5.externalAsset(launch.launch.tokenAsset));
  await include(world.poolIntent({ holder: "alice", side: "buy", poolId: launch.launch.poolId, valueAsset: NATIVE_ASSET_ID, amountIn: 5_000_000n, minOut: 1n }));
  assert.ok(world.balance("alice", launch.asset) > 0n);

  // XLH payments; the supply read never changes and notes + pool reserve hold the whole supply.
  const blocks = 200,
    t0 = Date.now();
  for (let i = 0; i < blocks; i++) {
    const [from, to] = i % 2 === 0 ? ["alice", "bob"] : ["bob", "alice"];
    await include(world.transfer(from, to, NATIVE_ASSET_ID, i % 2 === 0 ? 1_000n + BigInt(i) : 1n));
  }
  const elapsed = Date.now() - t0;
  assert.deepEqual({ ...ledger.supply(), height: 0 }, { ...supply, height: 0 });
  const pool = market.getPool(ledger.market, launch.launch.poolId);
  const held = world.balance("alice", NATIVE_ASSET_ID) + world.balance("bob", NATIVE_ASSET_ID);
  assert.equal(held + BigInt(pool.quoteReserve) + BigInt(pool.protocolFees ?? 0) , NATIVE_TOTAL_SUPPLY, "notes + pool reserve + protocol fees = supply");
  assert.equal(store.frontier.rootHex(), ledger.frontier.rootHex());
  assert.equal(store.marketRoot(), ledger.marketRoot());
  ledger.close();
  store.close();
  t.diagnostic(`v5 native: ${blocks} payment blocks in ${elapsed} ms (${((blocks * 1000) / elapsed).toFixed(1)} blocks/s incl. store follower)`);
});
