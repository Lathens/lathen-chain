// The in-memory network and the real TCP transport must behave the same, since
// the consensus engine is developed against the first and deployed on the
// second. One scenario is run on both and the observable results are compared
// field by field.
//
// TCP side: 127.0.0.1, ephemeral ports, closed afterwards. Throwaway keys.
import test from "node:test";
import assert from "node:assert/strict";
import { createMemoryNetwork, createP2P, P2PError } from "../js/p2p.mjs";
import { CHAIN, GENESIS, addrOf, bytes, identity, waitFor } from "./p2p-harness.mjs";

const base = { chainId: CHAIN, genesisHash: GENESIS };
const limits = { tickMs: 50, stemEmbargoMs: 150, stemEmbargoJitterMs: 50, stemFluffProbability: 0, maxInflightPerPeer: 2 };

async function scenario(t, make) {
  const trace = {},
    nodes = [];
  t.after(async () => {
    for (const node of nodes) await node.stop();
  });
  const add = async (i, options) => {
    const node = make(i, { ...options, limits: { ...limits, ...(options.limits ?? {}) } });
    nodes.push(node);
    return node.start();
  };
  const n0 = await add(0, { listen: { port: 0 } }),
    n1 = await add(1, { listen: { port: 0 }, seeds: [addrOf(n0)] }),
    n2 = await add(2, { listen: { port: 0 }, seeds: [addrOf(n0), addrOf(n1)], limits: { maxOutbound: 2 } }),
    n3 = await add(3, { seeds: [addrOf(n2)], limits: { maxOutbound: 1 } });
  const index = (id) => nodes.findIndex((n) => n.id === id);
  const peersOf = (node) =>
    node
      .peers()
      .map((p) => `${index(p.id)}:${p.direction}:${p.validatorKeyId}:${p.height}`)
      .sort();
  await waitFor(() => n0.peers().length === 2 && n1.peers().length === 2 && n2.peers().length === 3 && n3.peers().length === 1, { label: "topology" });
  trace.address = [typeof n0.address.port, n0.address.host, n3.address];
  trace.ids = nodes.every((n) => /^[0-9a-f]{64}$/.test(n.id)) && new Set(nodes.map((n) => n.id)).size === 4;
  trace.peerKeys = Object.keys(n0.peers()[0]).sort();
  trace.topology = nodes.map(peersOf);

  // --- gossip with the three verdicts (decided by node 2, the only path to node 3)
  const delivered = nodes.map(() => []),
    events = nodes.map(() => []);
  nodes.forEach((node, i) => {
    for (const topic of ["consensus", "block", "tx"])
      node.subscribe(topic, (m, peerId, meta) => {
        delivered[i].push(`${topic}:${m.length}:${m[0]}:${m instanceof Uint8Array}:${index(peerId) >= 0}:${typeof meta.stem}`);
        if (i === 2 && m[0] === 2) return "ignore";
        if (i === 2 && m[0] === 3) return "reject";
        return "accept";
      });
    node.on("peer:penalty", (p) => events[i].push(`penalty:${p.reason}:${p.points}`));
    node.on("peer:disconnect", (d) => events[i].push(`disconnect:${index(d.id)}:${d.reason}`));
    node.on("peer:status", (s) => events[i].push(`status:${index(s.id)}:${s.height}:${s.tip}`));
  });
  const count = () => delivered.reduce((n, list) => n + list.length, 0);
  trace.publishId = n0.publish("consensus", bytes(4627, 1));
  n0.publish("block", bytes(100_000, 1));
  await waitFor(() => count() === 6, { label: "accepted gossip" });
  n0.publish("consensus", bytes(100, 2));
  n0.publish("consensus", bytes(100, 3));
  await waitFor(() => count() === 10 && events[2].length === 1, { label: "ignored and rejected gossip" });
  // --- a transaction from the edge: stem first, then everyone has it exactly once
  n3.publish("tx", bytes(20_000, 1));
  await waitFor(() => count() === 13, { label: "tx relay" });
  await waitFor(() => nodes.every((n) => n.stats().stemPool === 0), { label: "stem pools drained" });
  trace.duplicateRepublish = n1.publish("consensus", bytes(4627, 1)) === trace.publishId;
  trace.delivered = delivered.map((list) => [...list].sort());

  // --- request/response
  n2.handle("echo", (params, peerId) => ({ params, from: index(peerId) }));
  n2.handle("raw", (params) => Uint8Array.from([...params].reverse()));
  n2.handle("boom", () => {
    throw new Error("private");
  });
  n2.handle("refuse", () => {
    throw new P2PError("EBADREQUEST", "bad range");
  });
  n2.handle("never", () => new Promise(() => {}));
  const outcome = (promise) =>
    promise.then(
      (value) => ({ value: value instanceof Uint8Array ? `bytes:${[...value]}` : value }),
      (error) => ({ code: error.code, message: error.message }),
    );
  trace.requests = [
    await outcome(n3.request(n2.id, "echo", { a: [1, 2] })),
    await outcome(n3.request(n2.id, "raw", Uint8Array.from([1, 2, 3]))),
    await outcome(n3.request(n2.id, "boom", {})),
    await outcome(n3.request(n2.id, "refuse", {})),
    await outcome(n3.request(n2.id, "missing", {})),
    await outcome(n3.request(n2.id, "never", {}, { timeout: 150 })),
    await outcome(n3.request(n0.id, "echo", {})),
    await outcome(n3.request(n2.id, "echo", bytes(70_000))),
  ];
  // Backpressure: "never" above still holds one of two slots; a second fills them.
  n3.request(n2.id, "never", {}, { timeout: 60_000 }).catch(() => {});
  trace.busy = await outcome(n3.request(n2.id, "echo", 1));

  // --- tip announcement
  n0.setStatus({ height: 12, tip: "ab".repeat(32) });
  await waitFor(() => n1.peers().find((p) => p.id === n0.id)?.height === 12 && n2.peers().find((p) => p.id === n0.id)?.height === 12, { label: "status" });
  trace.afterStatus = nodes.map(peersOf);

  // --- failures to connect
  const stranger = make(4, { chainId: "77".repeat(32), limits });
  nodes.push(stranger);
  await stranger.start();
  trace.wrongChain = await outcome(stranger.connect(addrOf(n0)));
  trace.badPin = await outcome(n3.connect(`${"cd".repeat(32)}@${addrOf(n0)}`));
  trace.refused = (await outcome(n3.connect("127.0.0.1:1"))).code !== undefined;

  // --- disconnects, as seen from both ends
  n3.disconnect(n2.id);
  await waitFor(() => events[2].some((e) => e.startsWith("disconnect:3")) && events[3].some((e) => e.startsWith("disconnect:2")), { label: "disconnect" });
  await n0.stop();
  await waitFor(() => events[1].some((e) => e.startsWith("disconnect:0")) && events[2].some((e) => e.startsWith("disconnect:0")), { label: "stop" });
  trace.events = events.map((list) => [...list].sort());
  trace.stopped = [n0.running, n0.peers().length, await outcome(n0.request(n1.id, "echo", 1))];
  return trace;
}

test("memory network and TCP transport give the same observable behaviour", async (t) => {
  const net = createMemoryNetwork({ seed: 9 });
  const memory = await scenario(t, (i, options) => net.createP2P({ ...base, ...options }));
  const tcp = await scenario(t, (i, options) => createP2P({ identity: identity(i), ...base, ...options }));
  // Sanity checks on one side, so that "equal" cannot mean "equally empty".
  assert.deepEqual(memory.topology, [
    ["1:inbound:null:null", "2:inbound:null:null"],
    ["0:outbound:null:null", "2:inbound:null:null"],
    ["0:outbound:null:null", "1:outbound:null:null", "3:inbound:null:null"],
    ["2:outbound:null:null"],
  ]);
  assert.equal(memory.delivered[3].length, 2);
  assert.equal(memory.delivered[2].length, 5);
  assert.deepEqual(
    memory.requests.map((r) => r.code ?? "ok"),
    ["ok", "ok", "EREMOTE", "EREMOTE", "EREMOTE", "ETIMEDOUT", "ENOPEER", "ETOOBIG"],
  );
  assert.equal(memory.busy.code, "EBUSY");
  assert.deepEqual(memory.wrongChain, { code: "EHANDSHAKE", message: "chain-mismatch" });
  assert.deepEqual(memory.badPin, { code: "EHANDSHAKE", message: "peer-id-mismatch" });
  assert.ok(memory.events[2].includes("penalty:invalid-message:20"));
  assert.ok(memory.events[2].includes("disconnect:3:closed"));
  assert.ok(memory.events[3].includes("disconnect:2:manual"));
  // The comparison itself.
  for (const key of Object.keys(memory)) assert.deepEqual(tcp[key], memory[key], `differs: ${key}`);
  assert.deepEqual(Object.keys(tcp), Object.keys(memory));
});
