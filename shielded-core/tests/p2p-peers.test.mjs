// Peer management: connection limits, per-IP rules, bans, the address book and
// peer exchange, eclipse-resistance rules (diverse outbound selection, anchors,
// protected eviction), slow peers.
//
// Mostly the in-memory network with virtual time (remote IP addresses are
// simulated; nothing is bound). The two TCP tests use 127.0.0.1 and ephemeral
// ports. Files only under a throwaway os.tmpdir() directory.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createMemoryNetwork, createP2P, loadOrCreateIdentity, peerIdOf } from "../js/p2p.mjs";
import { AddressBook, TokenBucket, isLocal, isLoopback, netGroup, parseAddr, selectEviction, selectOutbound } from "../js/p2p-peers.mjs";
import { seededRng } from "../js/p2p-memory.mjs";
import { CHAIN, GENESIS, addrOf, bytes, identity, memoryMesh, rawClient, tcpNode, waitFor } from "./p2p-harness.mjs";

const base = { chainId: CHAIN, genesisHash: GENESIS };
const ID = (n) => n.toString(16).padStart(64, "0");

test("addresses, network groups and local ranges", () => {
  assert.deepEqual(parseAddr("203.0.113.5:4000"), { id: null, host: "203.0.113.5", port: 4000 });
  assert.deepEqual(parseAddr(`${ID(7)}@node.example:9`), { id: ID(7), host: "node.example", port: 9 });
  assert.deepEqual(parseAddr("[2001:db8::1]:4000"), { id: null, host: "2001:db8::1", port: 4000 });
  for (const bad of ["", "host", "host:0", "host:70000", "a b:1", "xyz@host:1", "host:1:2", 5, "h".repeat(500) + ":1"])
    assert.throws(() => parseAddr(bad), /Invalid/, String(bad));
  assert.equal(netGroup("203.0.113.5"), netGroup("203.0.200.9"));
  assert.notEqual(netGroup("203.0.113.5"), netGroup("203.1.113.5"));
  assert.equal(netGroup("2001:db8:1::1"), netGroup("2001:db8:ffff::2"));
  assert.notEqual(netGroup("2001:db8::1"), netGroup("2001:db9::1"));
  assert.equal(netGroup("::ffff:203.0.113.5"), netGroup("203.0.1.1"));
  // Local addresses carry no topology information: each is its own group.
  assert.notEqual(netGroup("127.0.0.1", 1), netGroup("127.0.0.1", 2));
  for (const local of ["127.0.0.1", "::1", "10.1.2.3", "192.168.0.1", "172.16.0.1", "169.254.1.1", "fd00::1", "fe80::1"]) assert.ok(isLocal(local), local);
  for (const remote of ["8.8.8.8", "172.32.0.1", "2001:db8::1"]) assert.ok(!isLocal(remote), remote);
  assert.ok(isLoopback("127.5.5.5") && !isLoopback("10.0.0.1"));
  const bucket = new TokenBucket(10, 5, 0);
  assert.deepEqual([1, 2, 3, 4, 5, 6].map(() => bucket.take(1, 0)), [true, true, true, true, true, false]);
  assert.ok(bucket.take(1, 100) && !bucket.take(1, 100));
});

test("eclipse: outbound selection never puts two peers in one network group", () => {
  const rng = seededRng(7),
    book = new AddressBook({ rng });
  // An attacker floods the book with addresses from two networks it controls.
  for (let i = 0; i < 200; i++) book.add(`198.51.${i % 2}.${1 + (i % 250)}:${4000 + i}`, "seed", 0);
  for (let i = 0; i < 6; i++) book.add(`${20 + i}.7.0.1:4000`, "seed", 0);
  for (let round = 0; round < 50; round++) {
    const picked = selectOutbound({ book, want: 8, now: 0, rng });
    const groups = picked.map((e) => netGroup(e.host, e.port));
    assert.equal(new Set(groups).size, groups.length, "duplicate group");
    assert.equal(picked.length, 7); // 6 honest groups + exactly one slot for the attacker's /16
    assert.equal(picked.filter((e) => e.host.startsWith("198.51.")).length, 1);
  }
  // Existing outbound peers count; inbound peers do not use up diversity slots.
  const connected = [
    { addr: "198.51.0.9:1", host: "198.51.0.9", port: 1, direction: "outbound" },
    { addr: "20.7.0.99:1", host: "20.7.0.99", port: 1, direction: "inbound" },
  ];
  const picked = selectOutbound({ book, connected, want: 8, now: 0, rng });
  assert.equal(picked.filter((e) => e.host.startsWith("198.51.")).length, 0);
  assert.equal(picked.filter((e) => e.host.startsWith("20.7.")).length, 1);
});

test("eclipse: verified addresses are not crowded out by hearsay, anchors go first, bad entries are skipped", () => {
  const rng = seededRng(11),
    book = new AddressBook({ rng, limits: { maxNew: 5000, maxAddrsPerSource: 5000 } });
  // 4 addresses this node has really used, and 2000 hearsay addresses in 2000 different groups.
  for (let i = 0; i < 4; i++) {
    book.add(`60.${i}.0.1:4000`, "seed", 0);
    book.markGood(`60.${i}.0.1:4000`, ID(i + 1), 1);
  }
  for (let i = 0; i < 2000; i++) book.add(`${70 + (i % 100)}.${Math.floor(i / 100)}.0.1:4000`, ID(999), 0);
  for (let round = 0; round < 30; round++) {
    const picked = selectOutbound({ book, want: 8, now: 10, rng });
    assert.equal(picked.length, 8);
    assert.equal(picked.filter((e) => e.tried).length, 4, "every verified address is used");
  }
  // Anchors are taken first.
  book.setAnchors(["60.2.0.1:4000", "60.3.0.1:4000"]);
  for (let round = 0; round < 10; round++)
    assert.deepEqual(selectOutbound({ book, want: 2, now: 10, rng }).map((e) => e.addr), ["60.2.0.1:4000", "60.3.0.1:4000"]);
  // Banned, backing-off, already-connected and own addresses are never picked.
  book.ban(`id:${ID(1)}`, 1_000);
  book.ban("ip:60.1.0.1", 1_000);
  book.markAttempt("60.2.0.1:4000", 10);
  const picked = selectOutbound({ book, want: 2000, now: 10, rng, connectedIds: new Set([ID(4)]), selfAddrs: new Set(["70.0.0.1:4000"]) }).map((e) => e.addr);
  for (const addr of ["60.0.0.1:4000", "60.1.0.1:4000", "60.2.0.1:4000", "60.3.0.1:4000", "70.0.0.1:4000"]) assert.ok(!picked.includes(addr), addr);
  // Backoff grows and ends; bans expire.
  assert.ok(selectOutbound({ book, want: 2000, now: 10 + 5_001, rng }).some((e) => e.addr === "60.2.0.1:4000"));
  assert.ok(selectOutbound({ book, want: 2000, now: 2_000, rng }).some((e) => e.addr === "60.0.0.1:4000"));
});

test("eclipse: one source cannot fill the address book, and only verified addresses are shared", () => {
  const book = new AddressBook({ rng: seededRng(3), limits: { maxNew: 100, maxAddrsPerSource: 8 } });
  let added = 0;
  for (let i = 0; i < 500; i++) if (book.add(`80.${i % 250}.${Math.floor(i / 250)}.1:4000`, ID(1), 0)) added++;
  assert.equal(added, 8);
  // Many sources together still cannot exceed the table, and seeds are never evicted.
  book.add("90.0.0.1:4000", "seed", 0);
  for (let s = 2; s < 60; s++) for (let i = 0; i < 8; i++) book.add(`81.${s}.${i}.1:4000`, ID(s), 0);
  assert.equal(book.count(false), 100);
  assert.ok(book.get("90.0.0.1:4000"));
  // Peer exchange hands out verified entries only.
  assert.deepEqual(book.sample(32, 0), []);
  book.markGood("90.0.0.1:4000", ID(77), 5);
  assert.deepEqual(book.sample(32, 5), ["90.0.0.1:4000"]);
  assert.deepEqual(book.sample(32, 5, new Set(["90.0.0.1:4000"])), []);
  book.ban(`id:${ID(77)}`, 100);
  assert.deepEqual(book.sample(32, 5), []);
  // Garbage is ignored.
  for (const bad of ["nonsense", "host:99999", "", null, `${"z".repeat(64)}@1.2.3.4:5`]) assert.equal(book.add(bad, ID(1), 0), false);
});

test("eclipse: eviction protects useful peers and takes the newest peer of the most crowded network", () => {
  const peers = [];
  let n = 0;
  const add = (ip, extra = {}) => peers.push({ id: ID(++n), ip, direction: "inbound", score: 0, rtt: null, connectedAt: 1000 + n, ...extra });
  for (let i = 0; i < 4; i++) add(`30.${i}.0.1`, { score: 50 }); // best behaved
  for (let i = 0; i < 4; i++) add(`31.${i}.0.1`, { rtt: 5 }); // fastest
  for (let i = 0; i < 4; i++) add(`32.${i}.0.1`, { connectedAt: i }); // oldest
  add("33.0.0.1", { direction: "outbound" });
  const honest = peers.map((p) => p.id);
  // Nothing left to evict: the newcomer is refused instead.
  assert.equal(selectEviction(peers), null);
  // An attacker opens many connections from one network.
  for (let i = 0; i < 10; i++) add(`198.51.100.${i + 1}`, { rtt: 200 });
  add("34.0.0.1", { rtt: 300 });
  for (let round = 0; round < 9; round++) {
    const victim = selectEviction(peers);
    assert.ok(victim.ip.startsWith("198.51.100."), victim.ip);
    assert.ok(!honest.includes(victim.id));
    peers.splice(peers.indexOf(victim), 1);
  }
  // Newest first within the group.
  const fresh = [];
  for (let i = 0; i < 20; i++) fresh.push({ id: ID(500 + i), ip: `198.51.100.${i + 1}`, direction: "inbound", score: 0, rtt: null, connectedAt: i });
  assert.equal(selectEviction(fresh, { protectScore: 0, protectLatency: 0, protectAge: 0 }).connectedAt, 19);
  // Application-protected peers (for example validators) are never evicted.
  assert.equal(selectEviction(fresh, { isProtected: () => true }), null);
});

test("inbound and outbound limits are enforced; a full node refuses rather than evicts protected peers", async (t) => {
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const hub = await net.createP2P({ listen: { port: 0 }, ...base, limits: { maxInbound: 3 } }).start();
  const errors = [],
    clients = [];
  for (let i = 0; i < 6; i++) {
    const client = await net.createP2P({ seeds: [addrOf(hub)], ...base }).start();
    client.on("peer:disconnect", (d) => errors.push(d.reason));
    clients.push(client);
  }
  await net.advance(3_000);
  assert.equal(hub.peers().length, 3);
  assert.equal(clients.filter((c) => c.peers().length === 1).length, 3);
  assert.deepEqual([...errors], ["closed", "closed", "closed"]); // refused once each, no redial storm
  // Outbound: six listening seeds, two slots.
  const seeds = [];
  for (let i = 0; i < 6; i++) seeds.push(addrOf(await net.createP2P({ listen: { port: 0 }, ...base }).start()));
  const picky = await net.createP2P({ seeds, ...base, limits: { maxOutbound: 2 } }).start();
  await net.advance(10_000);
  assert.equal(picky.peers().length, 2);
  assert.ok(picky.peers().every((p) => p.direction === "outbound"));
});

test("a full node evicts an unprotected inbound peer for a newcomer", async (t) => {
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const hub = await net.createP2P({ listen: { port: 0 }, ...base, limits: { maxInbound: 14, maxPeersPerIp: 100 } }).start();
  const reasons = new Map();
  const join = async (ip) => {
    const node = await net.createP2P({ seeds: [addrOf(hub)], ...base, ip }).start();
    node.on("peer:disconnect", (d) => reasons.set(node.id, d.reason));
    await net.advance(1_000);
    return node;
  };
  // 12 honest peers on 12 networks, then 2 from one network.
  for (let i = 0; i < 12; i++) await join(`40.${i}.0.1`);
  const crowdA = await join("198.51.100.1"),
    crowdB = await join("198.51.100.2");
  assert.equal(hub.peers().length, 14);
  const newcomer = await join("50.0.0.1");
  assert.equal(hub.peers().length, 14);
  assert.ok(hub.peers().some((p) => p.id === newcomer.id));
  assert.ok(hub.peers().some((p) => p.id === crowdA.id));
  assert.ok(!hub.peers().some((p) => p.id === crowdB.id)); // the newest of the crowded group
  assert.equal(reasons.get(crowdB.id), "closed");
});

test("per-IP connection limit, connection-rate limit and IP bans apply to remote addresses", async (t) => {
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const hub = await net.createP2P({ listen: { port: 0 }, ...base, limits: { maxPeersPerIp: 2, inboundPerIpPerMinute: 6, strikesBeforeIpBan: 3 } }).start();
  const from = (ip, options = {}) => net.createP2P({ ...base, ip, ...options }).start();
  const tryConnect = async (node) => {
    const result = node.connect(addrOf(hub)).then(
      () => "ok",
      (e) => e.message,
    );
    await net.advance(200);
    return result;
  };
  // Three nodes behind one address: two get in.
  for (let i = 0; i < 3; i++) await tryConnect(await from("203.0.113.9"));
  assert.equal(hub.peers().length, 2);
  // Connection attempts from one address are rate limited before any handshake work.
  const flood = await from("203.0.113.50", { chainId: "55".repeat(32) });
  const outcomes = [];
  hub._internals.book.unban("ip:203.0.113.50");
  for (let i = 0; i < 10; i++) outcomes.push(await tryConnect(flood));
  // 3 failed handshakes -> banned; everything after is refused at the door.
  assert.deepEqual(outcomes.slice(0, 3), ["chain-mismatch", "chain-mismatch", "chain-mismatch"]);
  assert.ok(outcomes.slice(3).every((o) => o === "Connection refused by peer"), outcomes.join());
  // The ban is on the address: an honest node there is refused too, others are not.
  assert.equal(await tryConnect(await from("203.0.113.50")), "Connection refused by peer");
  assert.equal(await tryConnect(await from("203.0.113.51")), "ok");
  // Without strikes, the per-minute budget still applies (6 per minute here).
  const eager = [];
  for (let i = 0; i < 8; i++) eager.push(await tryConnect(await from("203.0.113.77")));
  assert.equal(eager.filter((o) => o === "ok").length, 6);
  assert.equal(eager.filter((o) => o === "Connection refused by peer").length, 2);
  // Loopback and private addresses are exempt by default (several local nodes on one machine).
  const local = [];
  for (let i = 0; i < 8; i++) local.push(await tryConnect(await from("127.0.0.1")));
  assert.ok(local.every((o) => o === "ok"));
});

test("peer exchange: a node finds peers beyond its seed, and a public peer cannot point it at local addresses", async (t) => {
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const b = await net.createP2P({ listen: { port: 0 }, ...base }).start(),
    a = await net.createP2P({ listen: { port: 0 }, seeds: [addrOf(b)], ...base }).start();
  await net.advance(3_000);
  // c knows only a; a has dialled b itself, so it vouches for b's address.
  const c = await net.createP2P({ seeds: [addrOf(a)], ...base }).start();
  await net.advance(10_000);
  assert.deepEqual(c.peers().map((p) => p.id).sort(), [a.id, b.id].sort());
  // b only heard a's address from a itself (inbound): hearsay, not shared.
  assert.deepEqual(b._internals.book.sample(32, net.clock.now()), []);
  // The same exchange through a peer seen at a public address: its loopback entries are dropped.
  const far = await net.createP2P({ listen: { port: 0 }, seeds: [addrOf(b)], ...base, ip: "198.51.100.20" }).start();
  await net.advance(3_000);
  const d = await net.createP2P({ seeds: [addrOf(far)], ...base }).start();
  await net.advance(10_000);
  assert.deepEqual(d.peers().map((p) => p.id), [far.id]);
  assert.equal(d._internals.book.entries.size, 1);
});

test("the address book persists verified peers, anchors and bans; a damaged file is ignored", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-p2p-book-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const seeds = [];
  for (let i = 0; i < 3; i++) seeds.push(await net.createP2P({ listen: { port: 0 }, ...base }).start());
  const options = { ...base, storeDir: dir, limits: { maxOutbound: 2, anchorAfterMs: 60_000 } };
  let node = await net.createP2P({ seeds: seeds.map(addrOf), ...options }).start();
  await net.advance(120_000);
  const first = node.peers().map((p) => p.addr).sort();
  assert.equal(first.length, 2);
  node.ban(ID(5));
  await node.stop();
  const file = path.join(dir, "p2p-addrbook.json"),
    saved = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.deepEqual([...saved.anchors].sort(), first);
  assert.equal(saved.entries.filter((e) => e.tried).length, 2);
  assert.ok(saved.bans[`id:${ID(5)}`]);
  // No secret and no message data in the file.
  assert.deepEqual(Object.keys(saved).sort(), ["anchors", "bans", "entries", "version"]);
  // Restart WITHOUT seeds: the node returns to its anchors.
  node = await net.createP2P(options).start();
  await net.advance(5_000);
  assert.deepEqual(node.peers().map((p) => p.addr).sort(), first);
  await node.stop();
  fs.writeFileSync(file, "{ not json");
  node = await net.createP2P(options).start();
  await net.advance(5_000);
  assert.equal(node.peers().length, 0);
});

test("duplicate and self connections are resolved the same way on both sides", async (t) => {
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  const a = await net.createP2P({ listen: { port: 0 }, ...base }).start(),
    b = await net.createP2P({ listen: { port: 0 }, ...base }).start();
  // Both dial at the same moment.
  const both = Promise.allSettled([a.connect(addrOf(b)), b.connect(addrOf(a))]);
  await net.advance(1_000);
  await both;
  assert.equal(a.peers().length, 1);
  assert.equal(b.peers().length, 1);
  // The surviving link is the one dialled by the smaller peer id.
  const dialler = a.id < b.id ? a : b;
  assert.equal(dialler.peers()[0].direction, "outbound");
  assert.equal((dialler === a ? b : a).peers()[0].direction, "inbound");
  // Traffic flows on the surviving link.
  let got = 0;
  a.subscribe("consensus", () => (got++, "accept"));
  b.publish("consensus", bytes(10));
  await net.advance(100);
  assert.equal(got, 1);
  // Dialling yourself is refused and forgotten.
  a.connect(addrOf(a)).catch(() => {});
  await net.advance(1_000);
  assert.equal(a.peers().length, 1);
  assert.equal(a._internals.book.get(addrOf(a)), undefined);
});

test("a penalised peer keeps its negative score across reconnects", async (t) => {
  const { net, nodes } = await memoryMesh(t, 2);
  const [a, b] = nodes;
  a.subscribe("consensus", () => "reject");
  b.publish("consensus", bytes(10, 1));
  b.publish("consensus", bytes(10, 2));
  await net.advance(200);
  assert.equal(a.peerInfo()[0].score, -40);
  net.disconnect(a, b);
  await net.advance(30_000);
  assert.equal(a.peers().length, 1);
  assert.equal(a.peerInfo()[0].score, -40);
  // One more rejection after 20 quiet minutes: decayed by a point a minute, not reset.
  net.disconnect(a, b);
  await net.advance(20 * 60_000);
  const score = a.peerInfo()[0].score;
  assert.ok(score > -40 && score <= -15, `score ${score}`);
});

test("binding a non-loopback address needs an explicit option (real and in-memory)", async (t) => {
  const real = createP2P({ identity: identity(0), listen: { host: "0.0.0.0", port: 0 }, ...base });
  await assert.rejects(real.start(), /non-loopback/);
  assert.equal(real.running, false);
  const net = createMemoryNetwork({ virtualTime: true });
  t.after(() => net.stopAll());
  await assert.rejects(net.createP2P({ listen: { host: "203.0.113.1", port: 0 }, ...base }).start(), /non-loopback/);
  const allowed = await net.createP2P({ listen: { host: "203.0.113.1", port: 0 }, allowNonLoopback: true, ...base }).start();
  assert.equal(allowed.address.host, "203.0.113.1");
  // The default host is loopback.
  const node = await tcpNode(t, 1, { listen: { port: 0 } });
  assert.equal(node.address.host, "127.0.0.1");
  assert.throws(() => createP2P({ identity: { publicKey: new Uint8Array(5), secretKey: new Uint8Array(5) }, ...base }), /ML-DSA-87/);
  assert.throws(() => createP2P({ identity: identity(0), genesisHash: GENESIS }), /chainId/);
});

test("TCP: a peer that stops reading is disconnected and the send queue stays bounded", async (t) => {
  const node = await tcpNode(t, 0, {
    limits: { stallMs: 400, maxSendQueueBytes: 2 * 1024 * 1024, topics: { block: { eagerBytes: 1024 * 1024, maxBytes: 1024 * 1024 } } },
  });
  const client = await rawClient(t, node.address.port, 1);
  await waitFor(() => node.peers().length === 1);
  client.socket.pause(); // never reads again
  const gone = new Promise((resolve) => node.on("peer:disconnect", (d) => resolve(d.reason)));
  const link = node._internals.peers.get(node.peers()[0].id).link;
  let sent = 0,
    peak = 0;
  for (let i = 0; i < 400 && node.peers().length === 1; i++) {
    node.publish("block", bytes(512 * 1024, i & 255).fill(i >> 8, 0, 1));
    sent += 512 * 1024;
    peak = Math.max(peak, link.queuedBytes);
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.equal(await gone, "slow-peer");
  assert.ok(peak <= 2 * 1024 * 1024, `queue peaked at ${peak}`);
  assert.ok(sent > 4 * 1024 * 1024);
  assert.equal(node.peers().length, 0);
});

test("TCP: control messages are not stuck behind a bulk transfer", async (t) => {
  const limits = { peerBytesPerSec: Infinity, peerMsgsPerSec: Infinity, topics: { block: { eagerBytes: 8 * 1024 * 1024 } } };
  const a = await tcpNode(t, 0, { limits }),
    b = await tcpNode(t, 1, { limits, seeds: [addrOf(a)] });
  await waitFor(() => a.peers().length === 1 && b.peers().length === 1);
  const order = [];
  a.subscribe("block", (m) => (order.push(`block:${m.length}`), "accept"));
  a.subscribe("consensus", (m) => (order.push(`vote:${m.length}`), "accept"));
  // 24 MiB of blocks queued first, then one vote.
  for (let i = 0; i < 3; i++) b.publish("block", bytes(8 * 1024 * 1024, i + 1));
  b.publish("consensus", bytes(4627));
  await waitFor(() => order.length === 4, { timeout: 30_000 });
  assert.ok(order.indexOf("vote:4627") < 2, order.join());
});

test("the node identity is created once in storeDir and reused", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-p2p-id-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const first = loadOrCreateIdentity(path.join(dir, "node")),
    again = loadOrCreateIdentity(path.join(dir, "node"));
  assert.equal(first.publicKey.length, 2592);
  assert.equal(first.secretKey.length, 4896);
  assert.deepEqual(again, first);
  const stored = JSON.parse(fs.readFileSync(path.join(dir, "node", "p2p-identity.json"), "utf8"));
  assert.equal(stored.peerId, peerIdOf(first.publicKey));
  assert.equal(stored.algorithm, "ML-DSA-87");
  // A damaged identity file is an error, never silently replaced (that would change the peer id).
  fs.writeFileSync(path.join(dir, "node", "p2p-identity.json"), JSON.stringify({ publicKey: "AAAA", secretKey: "AAAA" }));
  assert.throws(() => loadOrCreateIdentity(path.join(dir, "node")), /ML-DSA-87/);
  assert.equal(createP2P({ identity: first, chainId: CHAIN, genesisHash: GENESIS }).id, stored.peerId);
});
