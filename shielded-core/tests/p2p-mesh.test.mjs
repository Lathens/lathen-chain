// A 20-node mesh over real sockets: every node runs the full transport
// (ML-KEM-1024 + ML-DSA-87 handshake, AES-256-GCM records) on 127.0.0.1 with an
// ephemeral port, discovers peers from a few seeds, and a message the size of a
// real transaction (~250 KB) must reach all of them.
//
// Timings are printed as diagnostics. They are loopback numbers from one
// process on one machine: an upper bound on protocol overhead, not a network
// measurement.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { seededRng } from "../js/p2p-memory.mjs";
import { addrOf, tcpNode, waitFor } from "./p2p-harness.mjs";

const NODES = 20,
  SIZE = 250_000;
const sha = (b) => createHash("sha256").update(b).digest("hex");
const median = (list) => [...list].sort((a, b) => a - b)[Math.floor(list.length / 2)];

test(`TCP mesh: ${NODES} nodes on loopback propagate a ${SIZE}-byte message to every node`, { timeout: 120_000 }, async (t) => {
  const rng = seededRng(2026),
    nodes = [];
  const t0 = performance.now();
  for (let i = 0; i < NODES; i++) {
    // Each node knows at most three earlier nodes; the rest is peer exchange.
    const earlier = nodes.map(addrOf),
      seeds = [];
    while (seeds.length < Math.min(3, earlier.length)) {
      const pick = earlier[Math.floor(rng() * earlier.length)];
      if (!seeds.includes(pick)) seeds.push(pick);
    }
    nodes.push(await tcpNode(t, i, { seeds, limits: { maxOutbound: 4 } }));
  }
  const keysMs = performance.now() - t0;
  // Wait for a connected graph in which every node has at least two peers.
  const connected = () => {
    const seen = new Set([nodes[0].id]),
      queue = [nodes[0]];
    while (queue.length) for (const p of queue.pop().peers()) if (!seen.has(p.id)) (seen.add(p.id), queue.push(nodes.find((n) => n.id === p.id)));
    return seen.size === NODES && nodes.every((n) => n.peers().length >= 2);
  };
  await waitFor(connected, { timeout: 60_000, label: "connected mesh" });
  const meshMs = performance.now() - t0;
  // Let peer exchange finish filling outbound slots, so that the measurement
  // below is not competing with handshakes (all 20 nodes share one thread).
  const linkCount = () => nodes.reduce((n, node) => n + node.peers().length, 0);
  for (let stable = 0, last = -1; stable < 10; ) {
    await new Promise((resolve) => setTimeout(resolve, 150));
    const now = linkCount();
    stable = now === last ? stable + 1 : 0;
    last = now;
  }
  const settledMs = performance.now() - t0;
  const links = nodes.reduce((n, node) => n + node.peers().filter((p) => p.direction === "outbound").length, 0);
  // Peer ids are the hashes of 20 distinct ML-DSA-87 identity keys.
  assert.equal(new Set(nodes.map((n) => n.id)).size, NODES);

  const arrivals = new Map(); // message hash -> [ms since publish, per node]
  let published = new Map();
  nodes.forEach((node) =>
    node.subscribe("block", (m) => {
      const h = sha(m);
      if (!arrivals.has(h)) arrivals.set(h, []);
      arrivals.get(h).push(performance.now() - published.get(h));
      return "accept";
    }),
  );
  const send = (from) => {
    const payload = randomBytes(SIZE),
      h = sha(payload);
    published.set(h, performance.now());
    nodes[from].publish("block", payload);
    return h;
  };

  // One message, cold.
  const first = send(0);
  await waitFor(() => arrivals.get(first)?.length === NODES - 1, { timeout: 30_000, label: "propagation" });
  const lat = arrivals.get(first);
  assert.equal(lat.length, NODES - 1); // every other node, exactly once, with the right bytes (hash matched)

  // Twenty more, back to back, from different nodes.
  const burstStart = performance.now(),
    burst = [];
  for (let i = 0; i < 20; i++) burst.push(send(i % NODES));
  await waitFor(() => burst.every((h) => arrivals.get(h)?.length === NODES - 1), { timeout: 60_000, label: "burst" });
  const burstMs = performance.now() - burstStart,
    deliveredBytes = 20 * SIZE * (NODES - 1);
  for (const node of nodes) assert.equal(node.stats().rejected, 0);
  await new Promise((resolve) => setTimeout(resolve, 100));
  for (const h of [first, ...burst]) assert.equal(arrivals.get(h).length, NODES - 1, "no duplicate deliveries");

  const wireBytes = nodes.reduce((n, node) => n + node.stats().bytesOut, 0);
  t.diagnostic(`identities: ${NODES} ML-DSA-87 key pairs + listeners in ${keysMs.toFixed(0)} ms`);
  t.diagnostic(`mesh: connected in ${meshMs.toFixed(0)} ms, settled in ${settledMs.toFixed(0)} ms, ${links} links (${(links / NODES).toFixed(1)} outbound per node)`);
  t.diagnostic(`single ${SIZE}-byte message: first node ${Math.min(...lat).toFixed(1)} ms, median ${median(lat).toFixed(1)} ms, last node ${Math.max(...lat).toFixed(1)} ms`);
  t.diagnostic(
    `burst of 20 messages: all ${NODES} nodes in ${burstMs.toFixed(0)} ms = ${(deliveredBytes / 1e6 / (burstMs / 1000)).toFixed(1)} MB/s delivered network-wide, ` +
      `${(20 / (burstMs / 1000)).toFixed(1)} messages/s`,
  );
  t.diagnostic(`application bytes sent by all nodes: ${(wireBytes / 1e6).toFixed(1)} MB for ${((21 * SIZE * (NODES - 1)) / 1e6).toFixed(1)} MB delivered (overhead ${((wireBytes / (21 * SIZE * (NODES - 1)) - 1) * 100).toFixed(2)} %)`);
});

test("TCP: point-to-point throughput of the encrypted channel", { timeout: 60_000 }, async (t) => {
  const limits = { peerBytesPerSec: Infinity, peerMsgsPerSec: Infinity, serveBytesPerSec: Infinity };
  const a = await tcpNode(t, 0, { limits }),
    b = await tcpNode(t, 1, { limits, seeds: [addrOf(a)] });
  await waitFor(() => a.peers().length === 1 && b.peers().length === 1);
  let got = 0;
  a.subscribe("block", (m) => ((got += m.length), "accept"));
  const total = 64,
    payload = randomBytes(1024 * 1024),
    start = performance.now();
  for (let i = 0; i < total; i++) {
    payload.writeUInt32BE(i, 0);
    b.publish("block", payload);
  }
  await waitFor(() => got === total * payload.length, { timeout: 30_000, label: "bulk transfer" });
  const ms = performance.now() - start;
  a.handle("status", () => 1);
  const rtts = [];
  for (let i = 0; i < 200; i++) {
    const s = performance.now();
    await b.request(a.id, "status", null);
    rtts.push(performance.now() - s);
  }
  t.diagnostic(`bulk: ${total} MiB in ${ms.toFixed(0)} ms = ${((total * 1.048576) / (ms / 1000)).toFixed(0)} MB/s (announce + fetch, one core, loopback)`);
  t.diagnostic(`request/response round trip: median ${median(rtts).toFixed(2)} ms, max ${Math.max(...rtts).toFixed(2)} ms over 200 requests`);
  assert.equal(got, total * payload.length);
});
