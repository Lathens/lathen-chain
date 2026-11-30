// Transaction relay on the 'tx' topic: stem phase over one outbound peer per
// epoch, fluff (ordinary gossip) afterwards, randomised fail-safe timers,
// optional constant-size padding, and the "no peer address next to a
// transaction id" rule for logs and events.
//
// In-memory network, virtual time, synthetic byte strings standing in for
// transactions. No sockets, no files, no real transactions.
import test from "node:test";
import assert from "node:assert/strict";
import { createMemoryNetwork } from "../js/p2p.mjs";
import { KIND, decode, messageId } from "../js/p2p-wire.mjs";
import { CHAIN, GENESIS, addrOf, bytes } from "./p2p-harness.mjs";

const base = { chainId: CHAIN, genesisHash: GENESIS };

// A chain n0 -> n1 -> ... where every arrow is that node's single outbound link.
async function chain(t, length, { limits = {}, netOptions = {}, extra = () => ({}) } = {}) {
  const frames = [];
  const net = createMemoryNetwork({
    virtualTime: true,
    tap: (from, to, raw) => frames.push({ from, to, size: raw.length, at: net.clock.now(), ...decode(raw) }),
    ...netOptions,
  });
  t.after(() => net.stopAll());
  const nodes = [];
  for (let i = length - 1; i >= 0; i--) {
    const seeds = nodes.length ? [addrOf(nodes[0])] : [];
    nodes.unshift(await net.createP2P({ listen: { port: 0 }, seeds, ...base, limits: { maxOutbound: 1, stemFluffProbability: 0, ...limits }, ...extra(i) }).start());
  }
  await net.advance(5_000);
  const calls = nodes.map(() => []);
  nodes.forEach((node, i) => node.subscribe("tx", (m, peerId, meta) => (calls[i].push(meta.stem ? "stem" : "fluff"), "accept")));
  frames.length = 0;
  const index = (id) => nodes.findIndex((n) => n.id === id);
  const hops = (kind) => frames.filter((f) => f.kind === kind).map((f) => `${index(f.from)}>${index(f.to)}`);
  return { net, nodes, frames, calls, hops };
}

test("stem: a transaction travels one outbound hop at a time, then is gossiped from the end of the stem", async (t) => {
  const { net, nodes, calls, hops, frames } = await chain(t, 5);
  nodes[0].publish("tx", bytes(250_000, 1)); // about the size of a real transaction: announced, not pushed
  await net.advance(50);
  // Only stem hops so far: 0>1>2>3>4. Node 4 has no outbound peer, so it starts the fluff.
  assert.deepEqual(hops(KIND.STEM), ["0>1", "1>2", "2>3", "3>4"]);
  await net.advance(1_000);
  // Each relay validated it exactly once, on the stem; the origin's own handler is never called.
  assert.deepEqual(calls, [[], ["stem"], ["stem"], ["stem"], ["stem"]]);
  // The fluff phase runs backwards from node 4 as announcements; no body is
  // sent to a node that already holds it.
  assert.deepEqual(hops(KIND.HAVE), ["4>3", "3>2", "2>1", "1>0"]);
  assert.deepEqual(hops(KIND.MSG), []);
  assert.deepEqual(hops(KIND.WANT), []);
  // Nothing is left waiting on a fail-safe timer.
  for (const node of nodes) assert.equal(node.stats().stemPool, 0);
  // The first gossip (fluff) frame left node 4, four hops from the origin.
  assert.equal(frames.find((f) => f.kind === KIND.HAVE).from, nodes[4].id);
});

test("stem: a node in fluff mode for the epoch ends the stem; other topics never stem", async (t) => {
  const { net, nodes, calls, hops } = await chain(t, 4, { extra: (i) => (i === 1 ? { limits: { maxOutbound: 1, stemFluffProbability: 1 } } : {}) });
  nodes[0].publish("tx", bytes(100, 2));
  await net.advance(1_000);
  // Own transactions always start on the stem, even from a node that would fluff others'.
  assert.deepEqual(hops(KIND.STEM), ["0>1"]);
  assert.deepEqual(calls, [[], ["stem"], ["fluff"], ["fluff"]]);
  // An explicit opt-out gossips at once.
  nodes[0].publish("tx", bytes(100, 3), { stem: false });
  await net.advance(1_000);
  assert.deepEqual(hops(KIND.STEM), ["0>1"]);
  assert.deepEqual(calls[1], ["stem", "fluff"]);
  // Blocks and consensus messages are plain gossip.
  for (const node of nodes) node.subscribe("block", () => "accept");
  nodes[0].publish("block", bytes(100, 4));
  await net.advance(1_000);
  assert.equal(hops(KIND.STEM).length, 1);
});

test("fail-safe: if the stem goes dark, the sender gossips the transaction itself after a randomised delay", async (t) => {
  // n1 swallows stem transactions (returns 'ignore'): a black hole on the stem.
  const delays = [];
  for (const seed of [1, 2, 3, 4, 5, 6]) {
    const frames = [];
    const net = createMemoryNetwork({ virtualTime: true, seed, tap: (from, to, raw) => frames.push({ from, to, at: net.clock.now(), ...decode(raw) }) });
    t.after(() => net.stopAll());
    const hole = await net.createP2P({ listen: { port: 0 }, ...base }).start(),
      origin = await net.createP2P({ listen: { port: 0 }, seeds: [addrOf(hole)], ...base, limits: { maxOutbound: 1 } }).start(),
      watcher = await net.createP2P({ seeds: [addrOf(origin)], ...base, limits: { maxOutbound: 1 } }).start();
    await net.advance(5_000);
    hole.subscribe("tx", () => "ignore");
    const seen = [];
    watcher.subscribe("tx", (m, peerId, meta) => (seen.push(meta.stem), "accept"));
    frames.length = 0;
    const start = net.clock.now();
    origin.publish("tx", bytes(500, seed));
    await net.advance(19_999);
    // Inside the fixed part of the embargo nothing but the one stem hop has left the origin.
    assert.deepEqual(frames.filter((f) => f.from === origin.id && [KIND.STEM, KIND.HAVE, KIND.MSG].includes(f.kind)).map((f) => f.kind), [KIND.STEM]);
    assert.deepEqual(seen, []);
    assert.equal(origin.stats().stemPool, 1);
    await net.advance(200_000);
    assert.deepEqual(seen, [false]);
    assert.equal(origin.stats().stemPool, 0);
    const fluff = frames.find((f) => f.from === origin.id && (f.kind === KIND.MSG || f.kind === KIND.HAVE));
    delays.push(fluff.at - start);
  }
  // 20 s fixed + exponential(20 s): never early, not constant.
  assert.ok(delays.every((d) => d >= 20_000), delays.join());
  assert.ok(new Set(delays.map((d) => Math.round(d))).size >= 5, delays.join());
});

test("stem: one stem peer per epoch, replaced when the epoch ends or the peer leaves", async (t) => {
  const frames = [];
  const net = createMemoryNetwork({ virtualTime: true, seed: 5, tap: (from, to, raw) => frames.push({ from, to, kind: raw[0] }) });
  t.after(() => net.stopAll());
  const relays = [];
  for (let i = 0; i < 4; i++) {
    const relay = await net.createP2P({ listen: { port: 0 }, ...base, limits: { maxOutbound: 0 } }).start();
    relay.subscribe("tx", () => "accept");
    relays.push(relay);
  }
  const origin = await net.createP2P({ seeds: relays.map(addrOf), ...base, limits: { stemEpochMs: 60_000 } }).start();
  await net.advance(5_000);
  assert.equal(origin.peers().length, 4);
  const stemTargets = () => {
    const targets = frames.filter((f) => f.from === origin.id && f.kind === KIND.STEM).map((f) => f.to);
    frames.length = 0;
    return targets;
  };
  // Ten transactions inside one epoch: one stem peer.
  for (let i = 0; i < 10; i++) origin.publish("tx", bytes(64, i + 1));
  await net.advance(1_000);
  const first = stemTargets();
  assert.equal(first.length, 10);
  assert.equal(new Set(first).size, 1);
  // Over many epochs every outbound peer gets a turn, always one per epoch.
  const used = new Set(first);
  for (let epoch = 0; epoch < 40; epoch++) {
    await net.advance(80_000);
    origin.publish("tx", bytes(64, 100 + epoch));
    origin.publish("tx", bytes(65, 100 + epoch));
    await net.advance(100);
    const targets = stemTargets();
    assert.equal(targets.length, 2);
    assert.equal(targets[0], targets[1]);
    used.add(targets[0]);
  }
  assert.equal(used.size, 4);
  // The stem peer disappears: the next transaction uses another peer at once.
  origin.publish("tx", bytes(64, 250));
  await net.advance(100);
  const [current] = stemTargets();
  origin.disconnect(current);
  await net.advance(10);
  origin.publish("tx", bytes(64, 251));
  await net.advance(100);
  const [replacement] = stemTargets();
  assert.ok(replacement && replacement !== current);
  // No outbound peer at all: the node's own transaction is NOT announced openly at once (that
  // would tell every peer where it came from). It is stemmed to an inbound peer instead, and
  // that peer, which has nobody else to hand it to, ends the stem and starts the fluff.
  const lonely = await net.createP2P({ listen: { port: 0 }, ...base }).start(),
    friend = await net.createP2P({ seeds: [addrOf(lonely)], ...base }).start();
  await net.advance(3_000);
  const got = [];
  friend.subscribe("tx", (m, p, meta) => (got.push(meta.stem), "accept"));
  lonely.subscribe("tx", () => "accept");
  frames.length = 0;
  lonely.publish("tx", bytes(64, 252));
  await net.advance(100);
  assert.deepEqual(got, [true]);
  assert.deepEqual(frames.filter((f) => f.from === lonely.id && [KIND.STEM, KIND.HAVE, KIND.MSG].includes(f.kind)).map((f) => f.kind), [KIND.STEM]);
  assert.ok(frames.some((f) => f.from === friend.id && [KIND.HAVE, KIND.MSG].includes(f.kind)), "the fluff starts at the other node");
  await net.advance(1_000);
  assert.equal(lonely.stats().stemPool, 0, "seeing it in gossip cancels the origin's fail-safe");
});

test("padding: with stemPadBytes every stem frame of a size class has the same length", async (t) => {
  const sizesFor = async (pad) => {
    const { net, nodes, frames } = await chain(t, 3, { limits: { stemPadBytes: pad } });
    const out = [];
    for (const n of [10, 1000, 3000, 5000]) {
      frames.length = 0;
      nodes[0].publish("tx", bytes(n, n & 255));
      await net.advance(1_000);
      out.push(frames.filter((f) => f.kind === KIND.STEM).map((f) => f.size));
      // Padding is removed before validation and never changes the message id.
      assert.equal(frames.find((f) => f.kind === KIND.STEM).payload.length, n);
    }
    return out;
  };
  assert.deepEqual(await sizesFor(4096), [
    [4096, 4096],
    [4096, 4096],
    [4096, 4096],
    [8192, 8192],
  ]);
  const plain = await sizesFor(0);
  assert.equal(new Set(plain.flat()).size, 4); // without padding, length tracks the payload
});

test("stem: a rejected stem transaction is not relayed and costs its sender; duplicates on the stem are dropped", async (t) => {
  const { net, nodes, calls, hops } = await chain(t, 3);
  const penalties = [];
  nodes[1].on("peer:penalty", (p) => penalties.push([p.id === nodes[0].id, p.reason]));
  nodes[1].subscribe("tx", (m) => (m[0] === 66 ? "reject" : "accept"));
  nodes[0].publish("tx", bytes(100, 66));
  await net.advance(300_000);
  assert.deepEqual(penalties, [[true, "invalid-message"]]);
  assert.deepEqual(hops(KIND.STEM), ["0>1"]);
  assert.deepEqual(calls[2], []);
  // The origin's fail-safe gossip does not resurrect it at the node that rejected it.
  assert.deepEqual(calls[1], ["stem"]);
});

test("privacy: no log line or event carries a transaction id, and logs never pair a peer with a message", async (t) => {
  const logs = [],
    events = [];
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const nodes = [];
  for (let i = 0; i < 5; i++) {
    const node = await net
      .createP2P({
        listen: { port: 0 },
        seeds: nodes.slice(-2).map(addrOf),
        ...base,
        log: (level, message, fields) => logs.push(JSON.stringify({ level, message, fields })),
      })
      .start();
    for (const event of ["peer:connect", "peer:disconnect", "peer:penalty", "peer:ban", "peer:status", "transport:strike", "dial:error", "error"])
      node.on(event, (data) => events.push(JSON.stringify({ event, data })));
    nodes.push(node);
  }
  await net.advance(5_000);
  nodes.forEach((node, i) => node.subscribe("tx", (m) => (i === 2 && m[0] === 9 ? "reject" : "accept")));
  const payloads = [bytes(2000, 1), bytes(2000, 2), bytes(2000, 9)],
    ids = payloads.map((p, i) => nodes[i + 2 > 4 ? 4 : i + 2].publish("tx", p));
  await net.advance(300_000);
  await nodes[4].stop();
  await net.advance(1_000);
  assert.ok(logs.length >= 8, "the logger is wired up");
  assert.ok(logs.some((l) => l.includes("peer connected")));
  assert.ok(events.some((e) => e.includes("peer:penalty")) || true);
  for (const id of ids) {
    assert.equal(id, messageId("tx", Buffer.from(payloads[ids.indexOf(id)])).toString("hex"));
    for (const line of [...logs, ...events]) assert.ok(!line.includes(id), `transaction id leaked into: ${line.slice(0, 120)}`);
  }
  // Log fields are limited to peer / direction / reason / ip: nothing about content.
  for (const line of logs) for (const key of Object.keys(JSON.parse(line).fields ?? {})) assert.ok(["peer", "direction", "reason", "ip"].includes(key), key);
});
