// Sync protocol handlers (transport side): bounded block/header ranges,
// backpressure, tip announcements, and chunked snapshot transfer.
//
// "Blocks" here are synthetic JSON objects and "validity" is whatever the test
// callback says: the transport does not judge blocks. In-memory network in
// real-time mode, plus one run over loopback TCP (ephemeral ports).
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createMemoryNetwork, attachSync, syncBlocks, fetchSnapshot, SYNC_DEFAULTS } from "../js/p2p.mjs";
import { CHAIN, GENESIS, addrOf, tcpNode, waitFor } from "./p2p-harness.mjs";

const base = { chainId: CHAIN, genesisHash: GENESIS };
const sha = (b) => createHash("sha256").update(b).digest("hex");
const block = (height, bytes = 200) => ({ height, parent: height - 1, body: "x".repeat(bytes) });
function chainSource(length, { bytes = 200, corruptAt = null, log = [] } = {}) {
  return {
    getStatus: () => ({ height: length - 1, tip: sha(String(length - 1)) }),
    getBlocks(from, limit) {
      log.push([from, limit]);
      const out = [];
      for (let h = from; h < length && out.length < limit; h++) out.push(h === corruptAt ? { ...block(h, bytes), parent: 999 } : block(h, bytes));
      return out;
    },
    getHeaders: (from, limit) => Array.from({ length: Math.max(0, Math.min(limit, length - from)) }, (_, i) => ({ height: from + i })),
  };
}
// The "ledger": accepts blocks only in order with the right parent.
function ledger() {
  const state = { height: -1, applying: 0, maxConcurrent: 0, batches: [] };
  state.apply = async (blocks) => {
    state.applying++;
    state.maxConcurrent = Math.max(state.maxConcurrent, state.applying);
    await new Promise((resolve) => setTimeout(resolve, 2)); // slow consumer
    try {
      // Atomic per batch: validate everything, then commit.
      let height = state.height;
      for (const b of blocks) {
        if (b.height !== height + 1 || b.parent !== height) throw new Error("invalid block");
        height = b.height;
      }
      state.height = height;
      state.batches.push(blocks.length);
    } finally {
      state.applying--;
    }
  };
  return state;
}
async function star(t, sources, nodeOptions = {}) {
  const net = createMemoryNetwork({ seed: 4 });
  t.after(() => net.stopAll());
  const servers = [];
  for (const source of sources) {
    const node = await net.createP2P({ listen: { port: 0 }, ...base, ...nodeOptions }).start();
    servers.push({ node, sync: attachSync(node, source) });
  }
  const client = await net.createP2P({ seeds: servers.map((s) => addrOf(s.node)), ...base, limits: { tickMs: 20 }, ...nodeOptions }).start();
  await waitFor(() => client.peers().length === sources.length, { label: "peers" });
  for (const { sync, node } of servers) sync.announce(await (async () => attachedStatus(node, sources[servers.findIndex((s) => s.node === node)]))());
  await waitFor(() => client.peers().every((p) => p.height !== null), { label: "tips" });
  return { net, servers, client };
}
const attachedStatus = (_node, source) => source.getStatus();

test("blocks.range and headers.range are bounded in count and bytes, and say whether more exist", async (t) => {
  const { client, servers } = await star(t, [chainSource(100, { bytes: 1000 })]);
  const peer = servers[0].node.id;
  let r = await client.request(peer, "blocks.range", { from: 0, limit: 5 });
  assert.deepEqual([r.from, r.blocks.length, r.more, r.blocks[4].height], [0, 5, true, 4]);
  // The server's cap wins over the caller's wish.
  r = await client.request(peer, "blocks.range", { from: 10, limit: 10_000 });
  assert.equal(r.blocks.length, SYNC_DEFAULTS.maxBlocksPerRequest);
  r = await client.request(peer, "blocks.range", { from: 95 });
  assert.deepEqual([r.blocks.length, r.more], [5, false]);
  r = await client.request(peer, "blocks.range", { from: 500 });
  assert.deepEqual([r.blocks, r.more], [[], false]);
  r = await client.request(peer, "headers.range", { from: 0, limit: 1000 });
  assert.equal(r.headers.length, 100);
  assert.deepEqual(await client.request(peer, "status", undefined), { height: 99, tip: sha("99") });
  // Bad parameters are refused with a public reason.
  for (const params of [{ from: -1 }, { from: 1.5 }, { from: "0" }, { from: 0, limit: 0 }, { from: 0, limit: -3 }, {}, null])
    await assert.rejects(client.request(peer, "blocks.range", params), (e) => e.code === "EREMOTE" && /Invalid/.test(e.message), JSON.stringify(params));
  // Byte budget: with a 2.5 KB budget and ~1 KB blocks, a batch holds two.
  const net = createMemoryNetwork();
  t.after(() => net.stopAll());
  const server = await net.createP2P({ listen: { port: 0 }, ...base }).start(),
    asker = await net.createP2P({ seeds: [addrOf(server)], ...base, limits: { tickMs: 20 } }).start();
  attachSync(server, { ...chainSource(100, { bytes: 1000 }), limits: { maxBatchBytes: 2500 } });
  await waitFor(() => asker.peers().length === 1);
  r = await asker.request(server.id, "blocks.range", { from: 0, limit: 16 });
  assert.deepEqual([r.blocks.length, r.more], [2, true]);
});

test("syncBlocks pulls a whole chain in bounded batches, one batch at a time", async (t) => {
  const log = [];
  const { client } = await star(t, [chainSource(100, { log })]);
  const state = ledger();
  const result = await syncBlocks(client, { from: 0, onBlocks: state.apply });
  assert.deepEqual(result, { height: 99, batches: 7, attempts: 7, complete: true });
  assert.equal(state.height, 99);
  assert.deepEqual(state.batches, [16, 16, 16, 16, 16, 16, 4]);
  // Backpressure: the next range was never requested while a batch was being applied.
  assert.equal(state.maxConcurrent, 1);
  assert.deepEqual(log.map(([from]) => from), [0, 16, 32, 48, 64, 80, 96]);
  // Nothing to do when already at the tip; an explicit target is honoured.
  assert.deepEqual(await syncBlocks(client, { from: 100, onBlocks: state.apply }), { height: 99, batches: 0, attempts: 0, complete: true });
  const partial = ledger();
  assert.equal((await syncBlocks(client, { from: 0, to: 20, onBlocks: partial.apply })).height, 20);
  assert.equal(partial.height, 20);
});

test("syncBlocks: a peer serving a bad batch is penalised and another peer is used; with no good peer it stops", async (t) => {
  const { client, servers } = await star(t, [chainSource(60, { corruptAt: 20 }), chainSource(60)]);
  const penalties = [];
  client.on("peer:penalty", (p) => penalties.push([p.id, p.reason]));
  const state = ledger();
  const result = await syncBlocks(client, { from: 0, onBlocks: state.apply });
  assert.equal(result.complete, true);
  assert.equal(state.height, 59);
  // Only the corrupt server can have been penalised, and only for bad batches.
  for (const [id, reason] of penalties) assert.deepEqual([id, reason], [servers[0].node.id, "bad-block-batch"]);
  // All peers bad: the sync gives up at the last good height instead of looping.
  const lonely = await star(t, [chainSource(60, { corruptAt: 20 })]);
  const stuck = ledger(),
    outcome = await syncBlocks(lonely.client, { from: 0, onBlocks: stuck.apply });
  assert.deepEqual([outcome.complete, outcome.height, stuck.height], [false, 15, 15]);
  // A peer that answers with the wrong shape is treated the same way.
  const liar = await star(t, [{ getStatus: () => ({ height: 50 }), getBlocks: (from) => [block(from + 1)] }]);
  liar.servers[0].node.handle("blocks.range", ({ from }) => ({ from: from + 1, blocks: [block(from + 1)] }));
  const reasons = [];
  liar.client.on("peer:penalty", (p) => reasons.push(p.reason));
  assert.equal((await syncBlocks(liar.client, { from: 0, onBlocks: () => {} })).complete, false);
  assert.deepEqual(reasons, ["bad-sync-response"]);
});

test("serving is bounded: beyond maxConcurrentServes a peer is told to wait, and the client retries", async (t) => {
  let release,
    active = 0,
    peak = 0;
  const gate = new Promise((resolve) => (release = resolve));
  const source = {
    getStatus: () => ({ height: 9 }),
    async getBlocks(from, limit) {
      active++;
      peak = Math.max(peak, active);
      await gate;
      active--;
      return Array.from({ length: Math.min(limit, 10 - from) }, (_, i) => block(from + i));
    },
    limits: { maxConcurrentServes: 2 },
  };
  const { client, servers } = await star(t, [source], { limits: { tickMs: 20, maxInflightPerPeer: 8 } });
  const peer = servers[0].node.id;
  const outcomes = [];
  const asks = Array.from({ length: 5 }, () =>
    client.request(peer, "blocks.range", { from: 0, limit: 1 }).then(
      () => outcomes.push("ok"),
      (e) => outcomes.push(e.code),
    ),
  );
  await waitFor(() => outcomes.length === 3);
  assert.deepEqual(outcomes, ["EBUSY", "EBUSY", "EBUSY"]);
  assert.equal(peak, 2);
  // syncBlocks treats "busy" as "wait and ask again", not as a fault.
  const state = ledger(),
    penalties = [];
  client.on("peer:penalty", (p) => penalties.push(p.reason));
  const sync = syncBlocks(client, { from: 0, onBlocks: state.apply, limits: { busyRetryMs: 10 } });
  await new Promise((resolve) => setTimeout(resolve, 50));
  release();
  await Promise.all(asks);
  assert.equal((await sync).complete, true);
  assert.equal(state.height, 9);
  assert.deepEqual(penalties, []);
});

test("tip announcements update peers() and reach onTip", async (t) => {
  const net = createMemoryNetwork();
  t.after(() => net.stopAll());
  const tips = [];
  const a = await net.createP2P({ listen: { port: 0 }, ...base }).start(),
    b = await net.createP2P({ seeds: [addrOf(a)], ...base, limits: { tickMs: 20 } }).start();
  const syncA = attachSync(a, chainSource(5));
  attachSync(b, { ...chainSource(1), onTip: (peerId, tip) => tips.push([peerId === a.id, tip.height, tip.tip]) });
  await waitFor(() => b.peers().length === 1);
  assert.equal(b.peers()[0].height, null);
  syncA.announce({ height: 4, tip: "ab".repeat(32) });
  syncA.announce({ height: 5, tip: "cd".repeat(32) });
  await waitFor(() => tips.length === 2);
  assert.deepEqual(tips, [
    [true, 4, "ab".repeat(32)],
    [true, 5, "cd".repeat(32)],
  ]);
  assert.equal(b.peers()[0].height, 5);
  // A node that connects later is told the current tip at once.
  const c = await net.createP2P({ seeds: [addrOf(a)], ...base, limits: { tickMs: 20 } }).start();
  await waitFor(() => c.peers()[0]?.height === 5);
  assert.throws(() => syncA.announce({ height: -1 }), /height/i);
  assert.throws(() => syncA.announce({ height: 1, tip: "ab".repeat(65) }), /Tip/);
});

test("snapshot transfer: chunk by chunk, verified by the caller, with fallback to another peer", async (t) => {
  const chunks = Array.from({ length: 12 }, (_, i) => Buffer.alloc(50_000 + i, i + 1)),
    manifest = { id: "snap-100", height: 100, chunks: chunks.map((c) => ({ size: c.length, hash: sha(c) })) },
    served = [];
  const honest = {
    ...chainSource(1),
    snapshot: { getManifest: () => manifest, getChunk: (id, i) => (served.push(i), id === manifest.id ? (chunks[i] ?? null) : null) },
  };
  // This peer has the right manifest but serves one corrupt chunk.
  const corrupt = {
    ...chainSource(1),
    snapshot: { getManifest: () => manifest, getChunk: (id, i) => (i === 5 ? Buffer.alloc(chunks[5].length, 0xee) : chunks[i]) },
  };
  // This peer offers a different snapshot altogether.
  const other = { ...chainSource(1), snapshot: { getManifest: () => ({ id: "evil", height: 100, chunks: [] }), getChunk: () => null } };
  const { client, servers } = await star(t, [other, corrupt, honest]);
  const [otherId, corruptId, honestId] = servers.map((s) => s.node.id);
  const penalties = [];
  client.on("peer:penalty", (p) => penalties.push([p.id, p.reason]));
  // What the caller already trusts (in the real system: a state root from a finalized header).
  const trusted = sha(JSON.stringify(manifest.chunks));
  const received = [];
  const result = await fetchSnapshot(client, [otherId, corruptId, honestId], {
    onManifest(m) {
      if (sha(JSON.stringify(m.chunks)) !== trusted) throw new Error("untrusted manifest");
      return m.chunks.length;
    },
    onChunk(i, bytes) {
      assert.ok(bytes instanceof Uint8Array);
      if (sha(bytes) !== manifest.chunks[i].hash) throw new Error("chunk hash mismatch");
      received[i] = Buffer.from(bytes);
    },
  });
  assert.deepEqual([result.complete, result.chunks, result.manifest.id], [true, 12, "snap-100"]);
  assert.ok(Buffer.concat(received).equals(Buffer.concat(chunks)));
  assert.deepEqual(penalties, [
    [otherId, "bad-snapshot-manifest"],
    [corruptId, "bad-snapshot-chunk"],
  ]);
  assert.deepEqual(served, [5]); // the honest peer was asked only for the chunk the other got wrong
  // Server-side refusals.
  await assert.rejects(client.request(honestId, "snapshot.chunk", { id: "snap-100", index: 99 }), /No such chunk/);
  await assert.rejects(client.request(honestId, "snapshot.chunk", { id: "", index: 0 }), /Invalid snapshot id/);
  await assert.rejects(client.request(honestId, "snapshot.chunk", { id: "snap-100", index: -1 }), /Invalid index/);
  // Nobody has an acceptable manifest: nothing is fetched.
  const none = await fetchSnapshot(client, [otherId], { onManifest: () => assert.fail("untrusted"), onChunk: () => assert.fail("no chunks") });
  assert.deepEqual(none, { complete: false, chunks: 0, manifest: null });
});

test("TCP: catch-up of proof-sized blocks over the encrypted transport", { timeout: 60_000 }, async (t) => {
  const length = 24,
    a = await tcpNode(t, 0),
    b = await tcpNode(t, 1, { seeds: [addrOf(a)] });
  // ~330 KB per block as JSON, like a block carrying one base64 receipt.
  const syncA = attachSync(a, chainSource(length, { bytes: 330_000 }));
  await waitFor(() => b.peers().length === 1);
  syncA.announce({ height: length - 1 });
  await waitFor(() => b.peers()[0].height === length - 1);
  const state = ledger(),
    start = performance.now(),
    result = await syncBlocks(b, { from: 0, onBlocks: state.apply });
  const ms = performance.now() - start;
  assert.equal(result.complete, true);
  assert.equal(state.height, length - 1);
  assert.equal(state.maxConcurrent, 1);
  // 16 blocks would be 5.3 MB, inside the 6 MiB batch budget; all batches respect it.
  assert.ok(state.batches.every((n) => n * 330_000 <= SYNC_DEFAULTS.maxBatchBytes));
  t.diagnostic(`synced ${length} blocks (${((length * 330_000) / 1e6).toFixed(1)} MB) in ${ms.toFixed(0)} ms, batches ${state.batches.join("+")}`);
});
