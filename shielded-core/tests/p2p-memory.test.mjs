// In-memory P2P network: the deterministic stand-in the consensus tests use.
// No sockets, no files, no keys; virtual time unless a test says otherwise.
import test from "node:test";
import assert from "node:assert/strict";
import { createMemoryNetwork } from "../js/p2p.mjs";
import { CHAIN, GENESIS, bytes, memoryMesh } from "./p2p-harness.mjs";


test("memory nodes expose the frozen interface and connect through seeds", async (t) => {
  const { nodes } = await memoryMesh(t, 5);
  for (const node of nodes) {
    for (const method of ["start", "stop", "peers", "subscribe", "publish", "request", "handle"])
      assert.equal(typeof node[method], "function", method);
    assert.match(node.id, /^[0-9a-f]{64}$/);
    assert.ok(node.peers().length >= 1);
    for (const peer of node.peers()) {
      assert.deepEqual(Object.keys(peer).sort(), ["addr", "direction", "height", "id", "validatorKeyId"]);
      assert.ok(["inbound", "outbound"].includes(peer.direction));
      assert.equal(peer.validatorKeyId, null);
    }
  }
});

test("gossip reaches every node exactly once, small (pushed) and large (announced)", async (t) => {
  const { net, nodes } = await memoryMesh(t, 8, { net: { delay: [2, 30] } });
  const got = nodes.map(() => []);
  nodes.forEach((node, i) => {
    for (const topic of ["consensus", "block"])
      node.subscribe(topic, (msg, peerId) => {
        assert.ok(msg instanceof Uint8Array);
        assert.match(peerId, /^[0-9a-f]{64}$/);
        got[i].push(`${topic}:${msg.length}`);
        return "accept";
      });
  });
  nodes[2].publish("consensus", bytes(4627));
  nodes[5].publish("block", bytes(250_000));
  await net.advance(5_000);
  got.forEach((list, i) => {
    const expected = [];
    if (i !== 2) expected.push("consensus:4627");
    if (i !== 5) expected.push("block:250000");
    assert.deepEqual([...list].sort(), expected.sort(), `node ${i}`);
  });
  // The 250 KB body crossed the network once per receiving node, not once per link.
  assert.ok(net.stats.bytes < 250_000 * 7 + 400_000, `bytes on the wire: ${net.stats.bytes}`);
});

test("only 'accept' is relayed; 'ignore' stops quietly; 'reject' penalises the sender", async (t) => {
  // A line a - b - c: whatever c sees must have been relayed by b.
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const make = (seeds) => net.createP2P({ listen: { port: 0 }, seeds, chainId: CHAIN, genesisHash: GENESIS, limits: { maxOutbound: 1 } });
  const a = await make([]).start(),
    b = await make([`127.0.0.1:${a.address.port}`]).start(),
    c = await make([`127.0.0.1:${b.address.port}`]).start();
  await net.advance(5_000);
  assert.deepEqual(c.peers().map((p) => p.id), [b.id]);
  let verdict = "accept";
  const seenByC = [],
    penalties = [];
  b.subscribe("block", () => verdict);
  c.subscribe("block", (m) => (seenByC.push(m[0]), "accept"));
  b.on("peer:penalty", (p) => penalties.push(p));
  a.publish("block", bytes(100, 1));
  await net.advance(1_000);
  verdict = "ignore";
  a.publish("block", bytes(100, 2));
  await net.advance(1_000);
  verdict = "reject";
  a.publish("block", bytes(100, 3));
  await net.advance(1_000);
  verdict = undefined; // anything that is not exactly 'accept' is not relayed
  a.publish("block", bytes(100, 4));
  await net.advance(1_000);
  assert.deepEqual(seenByC, [1]);
  assert.deepEqual(penalties.map((p) => [p.id, p.reason]), [[a.id, "invalid-message"]]);
});

test("request/response carries JSON and bytes, reports remote errors and times out", async (t) => {
  const { net, nodes } = await memoryMesh(t, 2);
  const [a, b] = nodes;
  b.handle("status", (params, peerId) => ({ height: 7, params, from: peerId }));
  b.handle("snapshot.chunk", ({ index }) => bytes(1000, index));
  b.handle("never", () => new Promise(() => {}));
  const settle = async (promise, ms = 100) => {
    const guarded = promise.then(
      (value) => ({ value }),
      (error) => ({ error }),
    );
    await net.advance(ms);
    return guarded;
  };
  assert.deepEqual((await settle(a.request(b.id, "status", { x: 1 }))).value, { height: 7, params: { x: 1 }, from: a.id });
  const chunk = (await settle(a.request(b.id, "snapshot.chunk", { index: 9 }))).value;
  assert.ok(chunk instanceof Uint8Array);
  assert.equal(chunk.length, 1000);
  assert.equal(chunk[0], 9);
  assert.equal((await settle(a.request(b.id, "missing", {}))).error.code, "EREMOTE");
  assert.equal((await settle(a.request(b.id, "never", {}, { timeout: 500 }), 600)).error.code, "ETIMEDOUT");
  assert.equal((await settle(a.request("00".repeat(32), "status", {}))).error.code, "ENOPEER");
});

test("partition blocks traffic both ways and heal restores it", async (t) => {
  const { net, nodes } = await memoryMesh(t, 6);
  const got = nodes.map(() => 0);
  nodes.forEach((node, i) => node.subscribe("consensus", () => (got[i]++, "accept")));
  net.partition(nodes.slice(0, 3), nodes.slice(3));
  nodes[0].publish("consensus", bytes(64, 1));
  await net.advance(2_000);
  assert.deepEqual(got, [0, 1, 1, 0, 0, 0]);
  net.heal();
  nodes[0].publish("consensus", bytes(64, 2));
  await net.advance(2_000);
  assert.deepEqual(got, [0, 2, 2, 1, 1, 1]);
});

test("loss drops messages, per-link settings override, and a seed replays a run exactly", async (t) => {
  const run = async (seed) => {
    const { net, nodes } = await memoryMesh(t, 6, { net: { seed, loss: 0.3, reorder: 0.3, delay: [1, 40] } });
    const order = [];
    nodes.forEach((node, i) => node.subscribe("consensus", (m) => (order.push(`${i}:${m[0]}`), "accept")));
    for (let k = 1; k <= 20; k++) nodes[k % 6].publish("consensus", bytes(32, k));
    await net.advance(5_000);
    return { order, stats: { ...net.stats } };
  };
  const first = await run(42),
    again = await run(42),
    other = await run(43);
  assert.ok(first.stats.dropped > 0);
  assert.deepEqual(again, first);
  assert.notDeepEqual(other.order, first.order);

  const { net, nodes } = await memoryMesh(t, 2);
  let n = 0;
  nodes[1].subscribe("consensus", () => (n++, "accept"));
  net.setLink(nodes[0], nodes[1], { loss: 1 });
  nodes[0].publish("consensus", bytes(10, 1));
  await net.advance(500);
  assert.equal(n, 0);
  net.setLink(nodes[0], nodes[1], null);
  nodes[0].publish("consensus", bytes(10, 2));
  await net.advance(500);
  assert.equal(n, 1);
});

test("links are FIFO without reordering, even with random delay", async (t) => {
  const { net, nodes } = await memoryMesh(t, 2, { net: { delay: [1, 100] } });
  const order = [];
  nodes[1].subscribe("consensus", (m) => (order.push(m[0]), "accept"));
  for (let k = 1; k <= 50; k++) nodes[0].publish("consensus", bytes(16, k));
  await net.advance(2_000);
  assert.deepEqual(order, Array.from({ length: 50 }, (_, k) => k + 1));
});

test("wrong chain, wrong genesis and version mismatch never become peers", async (t) => {
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const base = await net.createP2P({ listen: { port: 0 }, chainId: CHAIN, genesisHash: GENESIS }).start();
  const addr = `127.0.0.1:${base.address.port}`;
  for (const [options, reason] of [
    [{ chainId: "33".repeat(32), genesisHash: GENESIS }, "chain-mismatch"],
    [{ chainId: CHAIN, genesisHash: "44".repeat(64) }, "genesis-mismatch"],
    [{ chainId: CHAIN, genesisHash: GENESIS, protocolVersion: 99 }, "version-mismatch"],
  ]) {
    const errors = [],
      node = await net.createP2P({ seeds: [addr], ...options }).start();
    node.on("dial:error", (e) => errors.push(e.message));
    await net.advance(3_000);
    assert.equal(node.peers().length, 0);
    assert.ok(errors.includes(reason), `${reason}: ${errors}`);
  }
  assert.equal(base.peers().length, 0);
});

test("real time mode works without advance()", async (t) => {
  const net = createMemoryNetwork();
  t.after(() => net.stopAll());
  const a = await net.createP2P({ listen: { port: 0 }, chainId: CHAIN, genesisHash: GENESIS }).start(),
    b = await net.createP2P({ chainId: CHAIN, genesisHash: GENESIS }).start();
  await b.connect(`127.0.0.1:${a.address.port}`);
  const received = new Promise((resolve) => a.subscribe("consensus", (m) => (resolve(m.length), "accept")));
  b.publish("consensus", bytes(123));
  assert.equal(await received, 123);
});
