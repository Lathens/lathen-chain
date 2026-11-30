// Statement v5 ledger (LedgerV4 with the v5 statement suite): acceptance of every kind,
// canonical-digest refusals in every journal field, the public rules, the market boundary
// (launch token = PB_19 of the market id), verifier boundary, replay and the store back end.
//
// The verifier is the TEST-ONLY journal echo of js/fixture-chain-v5.mjs: it PROVES NOTHING.
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import * as market from "../js/v4-market.mjs";
import { v5Harness, snapshot } from "./helpers/v5-harness.mjs";
import * as c5 from "../js/v5-codec.mjs";
import { EMPTY_ROOT_HEX, WitnessSet } from "../js/v5-tree.mjs";
import { genesisTipV4 } from "../js/v4-ledger.mjs";
import { fixtureEnvelopeV4 } from "../js/fixture-chain-v4.mjs";
import { openStore, importSnapshot } from "../js/store/index.mjs";
import { storeOptionsV4, mirrorLedgerV4, compareWithLedgerV4, headerCommitmentV4 } from "../js/store/ledger-v4.mjs";

const { ZERO32 } = c5;
const BAD = "ffffffff" + "00".repeat(28); // a limb >= p

test("v5 ledger: empty chain, protocol description names the circuit, not an image", async (t) => {
  const f = await v5Harness(t),
    s = f.ledger.state(),
    p = f.ledger.protocol();
  assert.equal(s.height, 0);
  assert.equal(s.noteRoot, EMPTY_ROOT_HEX);
  assert.equal(s.noteRoot, c5.EMPTY_ROOT);
  assert.equal(s.tip, genesisTipV4(f.genesis.chainId, f.ledger.genesisHash));
  assert.deepEqual(s.rule, { version: 5, circuitId: f.genesis.circuitId, parameterSetId: f.genesis.parameterSetId });
  assert.equal(p.v5.circuitId, f.genesis.circuitId);
  assert.equal(p.v5.emptyRoot, c5.EMPTY_ROOT);
  assert.equal(p.v5.journalBytes, 668);
  assert.equal(p.v5.nativeAssetId, c5.NATIVE_ASSET_ID);
  assert.equal(p.v4, undefined);
  assert.equal(f.ledger.domain, c5.statementDomain(f.genesis.chainId, f.ledger.genesisHash));
  assert.ok(c5.isCanonicalDigest(f.genesis.chainId));
});

test("v5 ledger: issuance, spends with change, merge; header and effects; verifier is given the journal", async (t) => {
  const f = await v5Harness(t),
    { Q, X } = await f.fund();
  assert.ok(c5.isCanonicalDigest(Q) && c5.isCanonicalDigest(X));
  const transfer = f.world.transfer("alice", "carol", Q, 250_000_000n),
    block = await f.include(transfer);
  assert.equal(block.version, 4, "the block format is unchanged");
  assert.equal(block.noteRoot, f.ledger.frontier.rootHex());
  assert.ok(c5.isCanonicalDigest(block.noteRoot));
  const fx = f.ledger.effects(3);
  assert.deepEqual(fx.transactions[0].leaves, transfer.statements[0].outputs);
  assert.equal(fx.transactions[0].id, c5.transactionId(transfer.transaction.journals));
  const last = f.control.inputs.at(-1);
  assert.equal(last.input.journal, transfer.transaction.journals[0]);
  assert.deepEqual(last.options, { version: 5, circuitId: f.genesis.circuitId, parameterSetId: f.genesis.parameterSetId });
  const notes = f.world.unspent("bob", Q);
  await f.include(f.world.spend(notes.slice(0, 1), [["bob", Q, notes[0].note.amount]]));
  // A wallet following /effects reproduces the root.
  const ws = new WitnessSet();
  for (let h = 1; h <= f.ledger.height; h++) for (const tx of f.ledger.effects(h).transactions) for (const leaf of tx.leaves) ws.append(leaf);
  assert.equal(ws.rootHex(), f.ledger.frontier.rootHex());
});

test("v5 ledger: a non-canonical Digest in ANY journal field is refused before the verifier", async (t) => {
  const f = await v5Harness(t),
    { Q } = await f.fund(),
    built = f.world.transfer("alice", "bob", Q, 5n),
    calls = f.control.calls;
  for (const key of [...c5.STATEMENT_DIGESTS, "nullifiers", "outputs"]) {
    const value = Array.isArray(built.statements[0][key]) ? [BAD, built.statements[0][key][1]] : BAD;
    await f.rejects(f.retarget(built, 0, { [key]: value }, { canonical: false }), "Invalid statement shape");
  }
  await f.rejects(f.retarget(built, 0, { expires: "9223372036854775808" }, { canonical: false }), "Invalid statement shape");
  assert.equal(f.control.calls, calls, "never reached the verifier");
  await f.include(built);
});

test("v5 ledger: chain, domain, version, root, expiry, fee, envelope binding, double spend", async (t) => {
  const f = await v5Harness(t),
    { Q } = await f.fund(),
    built = f.world.transfer("alice", "bob", Q, 7n),
    H = f.ledger.height + 1;
  await f.rejects(f.retarget(built, 0, { version: 4 }), "Invalid statement shape"); // V rule: invalid domain
  await f.rejects(f.retarget(built, 0, { chain: c5.randomDigest() }), "Wrong chain or genesis domain");
  await f.rejects(f.retarget(built, 0, { domain: c5.randomDigest() }), "Wrong chain or genesis domain");
  await f.rejects(f.retarget(built, 0, { root: c5.randomDigest() }), "Unaccepted or stale root");
  await f.rejects(f.retarget(built, 0, { expires: String(H - 1) }), "Transaction expired or expiry out of range");
  await f.rejects(f.retarget(built, 0, { expires: String(H + 5000) }), "Transaction expired or expiry out of range");
  await f.rejects(f.retarget(built, 0, { fee_asset: Q, fee_amount: "1" }), "Fees are not enabled");
  await f.rejects(f.retarget(built, 0, { envelopes: [built.statements[0].envelopes[1], built.statements[0].envelopes[0]] }), "Output envelope binding mismatch");
  // A v4-tag envelope hash is not a v5 one.
  const other = { ...built.transaction, envelopes: [fixtureEnvelopeV4(f.genesis.chainId, "x", f.genesis.envelopeBytes), built.transaction.envelopes[1]] };
  await f.rejects(other, "Output envelope binding mismatch");
  await f.include(built);
  await f.rejects(built.transaction, "Nullifier already spent or repeated");
});

test("v5 ledger: exchange halves (public tape entry, private none) and pairing rules", async (t) => {
  const f = await v5Harness(t),
    { Q, X } = await f.fund(),
    pub = f.world.exchange({ a: "alice", b: "bob", assetA: Q, amountA: 1000n, assetB: X, amountB: 10n, isPublic: true });
  await f.rejects({ ...pub.transaction, proofs: [pub.transaction.proofs[0]], journals: [pub.transaction.journals[0]], envelopes: pub.transaction.envelopes.slice(0, 2) }, "Exchange half requires its counterpart");
  await f.rejects(
    { ...pub.transaction, proofs: [...pub.transaction.proofs].reverse(), journals: [...pub.transaction.journals].reverse(), envelopes: [...pub.transaction.envelopes.slice(2), ...pub.transaction.envelopes.slice(0, 2)] },
    "Mismatched exchange halves",
  );
  const mixed = f.retarget(pub, 1, { exchange_binding: c5.randomDigest() });
  await f.rejects(mixed, "Mismatched exchange halves");
  await f.include(pub);
  assert.equal(f.ledger.tape.length, 1);
  assert.deepEqual(f.ledger.tape[0].trade, { assetA: Q, amountA: "1000", assetB: X, amountB: "10" });
  const priv = f.world.exchange({ a: "carol", b: "bob", assetA: X, amountA: 5n, assetB: Q, amountB: 77n, isPublic: false });
  await f.include(priv);
  assert.equal(f.ledger.tape.length, 1, "a private exchange leaves no tape entry");
});

for (const [name, mod] of [["real market module", market], ["TEST-ONLY stub market", null]])
  test(`v5 ledger: launch, pool buy and sell with the ${name}; token asset = PB_19(market id)`, async (t) => {
    const f = await v5Harness(t, mod ? { market: mod } : {}),
      { Q } = await f.fund(),
      pool = await f.launchPool(Q);
    assert.equal(pool.token, c5.externalAsset(pool.tokenAsset));
    assert.equal(f.ledger.launches.at(-1).asset, pool.token, "the launch entry names the in-proof token asset");
    assert.equal(f.ledger.launches.at(-1).launch.tokenAsset, pool.tokenAsset, "the market's own id is unchanged");
    assert.ok(f.ledger.launchedAssets.has(pool.token));
    const buy = f.world.poolIntent({ holder: "alice", side: "buy", poolId: pool.poolId, valueAsset: Q, amountIn: 2_000_000n, minOut: 1n });
    await f.include(buy);
    const entry = f.ledger.tape.at(-1);
    assert.equal(entry.kind, "pool-trade");
    assert.equal(entry.output.asset, pool.token, "the ledger-created note holds the Digest");
    assert.equal(entry.output.commitment, c5.noteLeaf(buy.statements[0].recipient_binding, pool.token, entry.output.amount));
    assert.equal(f.ledger.effects(f.ledger.height).transactions[0].leaves[2], entry.output.commitment);
    const held = f.world.balance("alice", pool.token);
    assert.ok(held > 0n);
    // The RAW market token id is never an asset.
    const raw = f.world.poolIntent({ holder: "alice", side: "sell", poolId: pool.poolId, valueAsset: pool.token, amountIn: held / 2n, minOut: 1n });
    const rawTx = f.retarget(raw, 0, { value_asset: pool.tokenAsset }, { canonical: false });
    await f.rejects(rawTx, c5.isCanonicalDigest(pool.tokenAsset) ? "Invalid pool intent" : "Invalid statement shape");
    await f.include(raw);
    assert.equal(f.ledger.tape.at(-1).output.asset, Q);
    // Nobody can issue the launched token's Digest.
    const issue = f.world.issuance("collide", [["bob", 5n]]);
    await f.rejects(f.retarget(issue, 0, { issuance_asset: pool.token }), "Asset already issued or invalid public cap");
  });

test("v5 ledger: verifier boundary (circuit id, verdict shape, journal echo)", async (t) => {
  const f = await v5Harness(t),
    { Q } = await f.fund(),
    built = f.world.transfer("alice", "bob", Q, 3n),
    journal = built.transaction.journals[0];
  for (const [override, message] of [
    [async () => ({ verified: true, circuitId: "00".repeat(31) + "01", journal }), "Untrusted spend verifier"],
    [async () => ({ verified: "true", circuitId: f.genesis.circuitId, journal }), "Untrusted spend verifier"],
    [async () => ({ verified: true, imageId: f.genesis.circuitId, journal }), "Untrusted spend verifier"],
    [async () => ({ verified: true, circuitId: f.genesis.circuitId, journal: journal.replace(/^../, "00") }), "Proof does not match its claimed journal"],
    [async () => ({ verified: true, circuitId: f.genesis.circuitId }), "Proof does not match its claimed journal"],
    [async () => ({ verified: false }), "Untrusted spend verifier"],
  ]) {
    f.control.override = override;
    f.ledger.verified.clear();
    await f.rejects(built.transaction, message);
  }
  f.control.override = null;
  await f.include(built);
});

test("v5 ledger: replay of the block log and a follower reach the same state", async (t) => {
  const f = await v5Harness(t, { market }),
    { Q } = await f.fund(),
    pool = await f.launchPool(Q);
  await f.include(f.world.poolIntent({ holder: "alice", side: "buy", poolId: pool.poolId, valueAsset: Q, amountIn: 1_000_000n, minOut: 1n }));
  const follower = await f.open("follower");
  for (let h = 1; h <= f.ledger.height; h++) await follower.apply(f.ledger.block(h));
  assert.deepEqual(follower.state().noteRoot, f.ledger.state().noteRoot);
  assert.equal(follower.marketRoot(), f.ledger.marketRoot());
  const before = f.ledger.state();
  f.ledger.close();
  const again = await f.open("proposer");
  const after = again.state();
  for (const key of ["height", "tip", "noteRoot", "noteCount", "nullifierDigest", "marketRoot", "registryRoot"]) assert.equal(after[key], before[key], key);
});

test("v5 ledger: store back end (restart, effects, mirror) equals the log back end", async (t) => {
  const f = await v5Harness(t, { market }),
    { Q } = await f.fund(),
    pool = await f.launchPool(Q);
  await f.include(f.world.poolIntent({ holder: "alice", side: "buy", poolId: pool.poolId, valueAsset: Q, amountIn: 1_000_000n, minOut: 1n }));
  const held = f.world.balance("alice", pool.token);
  await f.include(f.world.poolIntent({ holder: "alice", side: "sell", poolId: pool.poolId, valueAsset: pool.token, amountIn: held / 3n, minOut: 1n }));
  // A store follower replays every block with verification.
  const stored = await f.open("store-follower", { storage: "store" });
  for (let h = 1; h <= f.ledger.height; h++) await stored.apply(f.ledger.block(h));
  assert.deepEqual(stored.effectsPage(1, 64), f.ledger.effectsPage(1, 64));
  assert.equal(stored.marketRoot(), f.ledger.marketRoot());
  const tapeA = stored.tapePage(0, 100),
    tapeB = f.ledger.tapePage(0, 100);
  assert.deepEqual(tapeA, tapeB);
  assert.deepEqual(stored.launchesPage(0, 10), f.ledger.launchesPage(0, 10));
  // Trusted restart adopts the checkpoint.
  const height = stored.height;
  stored.close();
  const restarted = await f.open("store-follower", { storage: "store" });
  assert.equal(restarted.height, height);
  assert.equal(restarted.frontier.rootHex(), f.ledger.frontier.rootHex());
  assert.deepEqual([...restarted.launchedAssets], [...f.ledger.launchedAssets]);
  restarted.close();
  // Deriving the store batches from the blocks alone (mirror) gives the same state.
  const store = openStore(path.join(f.dir, "mirror"), { ...storeOptionsV4(f.genesis, market), sync: false });
  assert.equal(store.meta.statementVersion, 5);
  mirrorLedgerV4(f.ledger, store);
  assert.deepEqual(compareWithLedgerV4(store, f.ledger), []);
  store.close();
  assert.equal(snapshot(f.ledger).length > 0, true);
});

test("v5 ledger: state snapshot export -> import reproduces the v5 tree and continues with the chain", async (t) => {
  const f = await v5Harness(t, { market }),
    { Q } = await f.fund(),
    pool = await f.launchPool(Q);
  await f.include(f.world.poolIntent({ holder: "alice", side: "buy", poolId: pool.poolId, valueAsset: Q, amountIn: 1_000_000n, minOut: 1n }));
  const options = { ...storeOptionsV4(f.genesis, market), sync: false },
    source = openStore(path.join(f.dir, "snap-source"), options);
  mirrorLedgerV4(f.ledger, source);
  source.checkpoint({ snapshot: true });
  const H = source.height,
    manifest = source.snapshotManifest(H);
  const result = await importSnapshot(path.join(f.dir, "snap-target"), {
    manifest,
    fetchChunk: async (part, index) => source.snapshotChunk(H, part, index),
    trustedHeader: source.tipHeader,
    headerCommitment: headerCommitmentV4,
    store: options,
  });
  assert.equal(result.height, H);
  const target = openStore(path.join(f.dir, "snap-target"), options);
  assert.equal(target.meta.statementVersion, 5);
  assert.equal(target.state().noteRoot, f.ledger.frontier.rootHex());
  assert.equal(target.checkpointDigest, source.checkpointDigest);
  // Both continue with the next block of the chain.
  await f.include(f.world.transfer("alice", "bob", Q, 9n));
  mirrorLedgerV4(f.ledger, source);
  mirrorLedgerV4(f.ledger, target);
  assert.equal(target.state().noteRoot, f.ledger.frontier.rootHex());
  assert.equal(source.state().noteRoot, target.state().noteRoot);
  target.close();
  source.close();
});
