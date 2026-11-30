// Gossip (dedup, validation hook, penalties, announce/fetch) and
// request/response (timeouts, backpressure, error handling).
//
// Runs on the in-memory network with virtual time: no sockets, no files except
// one throwaway os.tmpdir() directory for the ban-persistence check.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createMemoryNetwork, P2PError, messageId } from "../js/p2p.mjs";
import { KIND, decode } from "../js/p2p-wire.mjs";
import { CHAIN, GENESIS, addrOf, bytes, memoryMesh } from "./p2p-harness.mjs";

const base = { chainId: CHAIN, genesisHash: GENESIS };
// Resolve a promise while virtual time moves.
async function settle(net, promise, ms = 200) {
  const guarded = promise.then(
    (value) => ({ value }),
    (error) => ({ error }),
  );
  await net.advance(ms);
  return guarded;
}

test("dedup: a message is validated once per node however many peers send it", async (t) => {
  const { net, nodes } = await memoryMesh(t, 6, { degree: 5 });
  const calls = nodes.map(() => 0);
  nodes.forEach((node, i) => node.subscribe("consensus", () => (calls[i]++, "accept")));
  const payload = bytes(200, 9);
  const id = nodes[0].publish("consensus", payload);
  assert.equal(id, messageId("consensus", Buffer.from(payload)).toString("hex"));
  await net.advance(1_000);
  assert.deepEqual(calls, [0, 1, 1, 1, 1, 1]);
  // Publishing the same bytes again, from the origin or from anyone else, is a no-op.
  assert.equal(nodes[0].publish("consensus", payload), id);
  assert.equal(nodes[3].publish("consensus", payload), id);
  await net.advance(1_000);
  assert.deepEqual(calls, [0, 1, 1, 1, 1, 1]);
  // In a full mesh the eager push arrives from several peers: the extras are counted, not processed.
  assert.ok(nodes.reduce((n, node) => n + node.stats().duplicates, 0) > 0);
  // The same bytes on another topic are a different message.
  nodes.forEach((node, i) => node.subscribe("block", () => (calls[i]++, "accept")));
  nodes[0].publish("block", payload);
  await net.advance(1_000);
  assert.deepEqual(calls, [0, 2, 2, 2, 2, 2]);
});

test("dedup holds while validation is still running", async (t) => {
  const { net, nodes } = await memoryMesh(t, 4, { degree: 3 });
  let calls = 0,
    release;
  const gate = new Promise((resolve) => (release = resolve));
  nodes[3].subscribe("consensus", async () => {
    calls++;
    await gate;
    return "accept";
  });
  for (const node of nodes.slice(0, 3)) node.subscribe("consensus", () => "accept");
  nodes[0].publish("consensus", bytes(64));
  await net.advance(1_000); // copies from nodes 0, 1 and 2 all reach node 3 meanwhile
  assert.equal(calls, 1);
  release();
  await net.advance(100);
  assert.equal(calls, 1);
});

test("large messages are announced and fetched once; a peer that announces and withholds is penalised", async (t) => {
  // d hears about the message from b and c, asks one, gets nothing, then asks the other.
  const frames = [];
  let withhold = null;
  const net = createMemoryNetwork({
    virtualTime: true,
    tap(from, to, raw) {
      const m = decode(raw);
      frames.push({ from, to, kind: m.kind, size: raw.length });
      // The first peer d asks is black-holed from that moment on.
      if (m.kind === KIND.WANT && from === d.id && !withhold) {
        withhold = to;
        net.setLink(from, to, { loss: 1 });
      }
    },
  });
  t.after(() => net.stopAll());
  const make = (seeds, limits = {}) => net.createP2P({ listen: { port: 0 }, seeds, ...base, limits }).start();
  const a = await make([]),
    b = await make([addrOf(a)]),
    c = await make([addrOf(a)]),
    d = await make([addrOf(b), addrOf(c)], { wantTimeoutMs: 2_000, maxOutbound: 2 });
  await net.advance(5_000);
  assert.equal(d.peers().length, 2);
  const got = [],
    penalties = [];
  for (const node of [a, b, c]) node.subscribe("block", () => "accept");
  d.subscribe("block", (m) => (got.push(m.length), "accept"));
  d.on("peer:penalty", (p) => penalties.push([p.id, p.reason]));
  a.publish("block", bytes(250_000));
  await net.advance(1_000);
  assert.deepEqual(got, []);
  assert.ok(withhold === b.id || withhold === c.id);
  await net.advance(3_000);
  assert.deepEqual(got, [250_000]);
  assert.deepEqual(penalties, [[withhold, "want-timeout"]]);
  // The body travelled a->b, a->c and exactly once to d.
  const bodies = frames.filter((f) => f.kind === KIND.MSG && f.size > 200_000);
  assert.equal(bodies.filter((f) => f.to === d.id).length, 1);
  assert.equal(bodies.length, 3);
});

test("repeated 'reject' verdicts ban the sender; the ban survives a restart", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-p2p-ban-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const options = { listen: { port: 31001 }, ...base, storeDir: dir };
  let victim = await net.createP2P(options).start();
  const spammer = await net.createP2P({ seeds: [addrOf(victim)], ...base }).start();
  await net.advance(3_000);
  const events = [];
  victim.subscribe("consensus", () => "reject");
  victim.on("peer:penalty", (p) => events.push(`penalty:${p.reason}:${p.score}`));
  victim.on("peer:ban", (p) => events.push(`ban:${p.id === spammer.id}`));
  victim.on("peer:disconnect", (p) => events.push(`disconnect:${p.reason}`));
  for (let i = 1; i <= 6; i++) spammer.publish("consensus", bytes(50, i));
  await net.advance(1_000);
  assert.deepEqual(events, [
    "penalty:invalid-message:-20",
    "penalty:invalid-message:-40",
    "penalty:invalid-message:-60",
    "penalty:invalid-message:-80",
    "penalty:invalid-message:-100",
    "ban:true",
    "disconnect:banned",
  ]);
  assert.equal(victim.peers().length, 0);
  // Reconnecting is refused while the ban lasts.
  const again = await settle(net, spammer.connect(addrOf(victim)), 500);
  assert.equal(again.error, undefined);
  await net.advance(1_000);
  assert.equal(victim.peers().length, 0);
  assert.equal(spammer.peers().length, 0);
  // The ban is in the address book on disk and applies after a restart.
  await victim.stop();
  const saved = JSON.parse(fs.readFileSync(path.join(dir, "p2p-addrbook.json"), "utf8"));
  assert.ok(saved.bans[`id:${spammer.id}`] > net.clock.now());
  victim = await net.createP2P(options).start();
  await settle(net, spammer.connect(addrOf(victim)), 500);
  await net.advance(1_000);
  assert.equal(victim.peers().length, 0);
  // ... and ends: one hour later the peer may connect again.
  await net.advance(61 * 60_000);
  await settle(net, spammer.connect(addrOf(victim)), 500);
  assert.equal(victim.peers().length, 1);
});

test("oversized and unexpected messages are penalised; unsubscribed topics are neither delivered nor relayed", async (t) => {
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const strict = await net.createP2P({ listen: { port: 0 }, ...base, limits: { topics: { consensus: { maxBytes: 1000 } } } }).start(),
    loose = await net.createP2P({ seeds: [addrOf(strict)], ...base, limits: { topics: { block: { stem: true } } } }).start(),
    behind = await net.createP2P({ seeds: [addrOf(strict)], ...base }).start();
  await net.advance(3_000);
  const penalties = [],
    seen = [];
  strict.on("peer:penalty", (p) => penalties.push([p.reason, p.points]));
  strict.subscribe("consensus", () => "accept");
  strict.subscribe("block", () => "accept");
  behind.subscribe("consensus", (m) => (seen.push(m.length), "accept"));
  behind.subscribe("other", (m) => (seen.push(m.length), "accept"));
  loose.publish("consensus", bytes(1001));
  await net.advance(500);
  assert.deepEqual(penalties, [["oversized-message", 50]]);
  // A stem hop on a topic that has no stem phase here.
  loose.publish("block", bytes(100));
  await net.advance(500);
  assert.deepEqual(penalties[1], ["unexpected-stem", 10]);
  // strict has no subscriber for "other": it drops it, without blame, and does not relay it.
  loose.publish("other", bytes(10));
  await net.advance(500);
  assert.equal(penalties.length, 2);
  assert.deepEqual(seen, []);
  // Local publish limits.
  assert.throws(() => strict.publish("consensus", bytes(1001)), (e) => e instanceof P2PError && e.code === "ETOOBIG");
  assert.throws(() => strict.publish("consensus", new Uint8Array(0)), (e) => e.code === "ETOOBIG");
  assert.throws(() => strict.publish("consensus", "text"), TypeError);
  assert.throws(() => strict.publish("Bad Topic", bytes(1)), /Invalid topic/);
});

test("per-peer rate limits drop the excess and cost score", async (t) => {
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const slow = await net.createP2P({ listen: { port: 0 }, ...base, limits: { peerMsgsPerSec: 5, peerMsgBurst: 10 } }).start(),
    fast = await net.createP2P({ seeds: [addrOf(slow)], ...base }).start();
  await net.advance(3_000);
  let delivered = 0,
    limited = 0;
  slow.subscribe("consensus", () => (delivered++, "accept"));
  slow.on("peer:penalty", (p) => p.reason === "rate-limit" && limited++);
  for (let i = 0; i < 60; i++) fast.publish("consensus", Uint8Array.from([i, 1, 2, 3]));
  await net.advance(100);
  assert.ok(delivered >= 5 && delivered <= 10, `delivered ${delivered}`);
  assert.equal(delivered + limited, 60);
  // The budget refills with time.
  await net.advance(2_000);
  fast.publish("consensus", bytes(5, 200));
  await net.advance(100);
  assert.equal(delivered + limited, 61);
  // A byte budget works the same way.
  const tight = await net.createP2P({ listen: { port: 0 }, ...base, limits: { peerBytesPerSec: 1000, peerBytesBurst: 5000 } }).start(),
    sender = await net.createP2P({ seeds: [addrOf(tight)], ...base }).start();
  await net.advance(3_000);
  let got = 0;
  tight.subscribe("consensus", () => (got++, "accept"));
  for (let i = 0; i < 10; i++) sender.publish("consensus", bytes(2000, i + 1));
  await net.advance(100);
  assert.equal(got, 2);
});

test("request/response: errors, timeouts, limits and backpressure", async (t) => {
  const { net, nodes } = await memoryMesh(t, 2, { node: { limits: { maxInflightPerPeer: 3, maxRequestBytes: 1000, maxResponseBytes: 5000 } } });
  const [a, b] = nodes;
  const penalties = [],
    errors = [];
  a.on("peer:penalty", (p) => penalties.push(p.reason));
  b.on("error", (e) => errors.push(e.message));
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  b.handle("echo", (params) => params);
  b.handle("wait", () => gate.then(() => "done"));
  b.handle("never", () => new Promise(() => {}));
  b.handle("boom", () => {
    throw new Error("secret internal detail");
  });
  b.handle("refuse", () => {
    throw new P2PError("EBADREQUEST", "from must be an integer");
  });
  b.handle("big", () => bytes(6000));
  b.handle("cyclic", () => {
    const x = {};
    x.x = x;
    return x;
  });
  const ask = (method, params, options, ms) => settle(net, a.request(b.id, method, params, options), ms);

  // Values round-trip: JSON, bytes, nothing.
  assert.deepEqual((await ask("echo", { n: 1, list: [1, "two"] })).value, { n: 1, list: [1, "two"] });
  assert.deepEqual([...(await ask("echo", Uint8Array.from([1, 2, 3]))).value], [1, 2, 3]);
  assert.equal((await ask("echo", undefined)).value, undefined);
  assert.equal((await ask("echo", null)).value, null);
  // Remote failures: the reason is given only when the handler says it is public.
  let r = await ask("boom", {});
  assert.equal(r.error.code, "EREMOTE");
  assert.equal(r.error.message, "Request failed");
  assert.deepEqual(errors, ["secret internal detail"]);
  r = await ask("refuse", {});
  assert.deepEqual([r.error.code, r.error.message], ["EREMOTE", "from must be an integer"]);
  assert.equal((await ask("nope", {})).error.message, "Unknown method");
  assert.equal((await ask("big", {})).error.message, "Response too large");
  assert.equal((await ask("cyclic", {})).error.message, "Unencodable response");
  // Local refusals.
  assert.equal((await ask("echo", bytes(1001))).error.code, "ETOOBIG");
  assert.equal((await settle(net, a.request("ff".repeat(32), "echo", {}))).error.code, "ENOPEER");
  assert.throws(() => b.handle("p2p.addrs", () => {}), /reserved/);
  // Timeout: rejects at the deadline, costs the peer a little, and a late answer is ignored.
  const started = net.clock.now();
  r = await ask("never", {}, { timeout: 700 }, 1_000);
  assert.equal(r.error.code, "ETIMEDOUT");
  assert.deepEqual(penalties, ["request-timeout"]);
  const slow = a.request(b.id, "wait", {}, { timeout: 300 }).catch((e) => e.code);
  await net.advance(400);
  assert.equal(await slow, "ETIMEDOUT");
  assert.ok(net.clock.now() - started < 2_000);
  // Backpressure: "never" and "wait" still occupy two of b's three slots for a.
  const third = a.request(b.id, "wait", {}, { timeout: 60_000 });
  await net.advance(50);
  assert.equal((await ask("echo", 1)).error.code, "EBUSY");
  release();
  assert.equal((await settle(net, third)).value, "done");
  assert.equal((await ask("echo", 1)).value, 1);
  // A request in flight when the peer goes away fails at once.
  const orphan = a.request(b.id, "never", {}, { timeout: 60_000 }).catch((e) => e.code);
  net.disconnect(a, b);
  await net.advance(50);
  assert.equal(await orphan, "EDISCONNECTED");
  // A stopped node refuses new work.
  await a.stop();
  assert.equal((await settle(net, a.request(b.id, "echo", 1))).error.code, "ESTOPPED");
  assert.throws(() => a.publish("consensus", bytes(1)), (e) => e.code === "ESTOPPED");
});

test("a silent peer is dropped by the ping timeout", async (t) => {
  const { net, nodes } = await memoryMesh(t, 2);
  const reasons = [];
  nodes[0].on("peer:disconnect", (d) => reasons.push(d.reason));
  net.partition([nodes[0]], [nodes[1]]);
  await net.advance(60_000);
  assert.deepEqual(reasons, ["ping-timeout"]);
  assert.equal(nodes[0].peers().length, 0);
  // Healing lets the dialler find its seed again (after its backoff).
  net.heal();
  await net.advance(120_000);
  assert.equal(nodes[0].peers().length, 1);
});
