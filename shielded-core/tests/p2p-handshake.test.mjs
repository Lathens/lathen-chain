// P2P secure channel: handshake success and every failure, the record layer,
// rekeying, framing limits, and the same failures over real loopback sockets.
//
// Sockets: 127.0.0.1, ephemeral ports, closed after each test. Keys: throwaway.
import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import {
  createHandshake,
  HandshakeError,
  RecordError,
  RecordOpener,
  RecordSealer,
  RECORD,
  FLAG_FIN,
  HS,
  SIZES,
  HANDSHAKE_MAX_FRAME,
} from "../js/p2p-crypto.mjs";
import { FrameDecoder, WireError, frame, peerIdOf, validatorKeyIdOf, encodeMsg, encodePing } from "../js/p2p-wire.mjs";
import { CHAIN, GENESIS, identity, tcpNode, rawClient, waitFor, addrOf, bytes, sleep } from "./p2p-harness.mjs";

const pairOf = (initiatorOptions = {}, responderOptions = {}) => ({
  I: createHandshake({ role: "initiator", identity: identity(0), chainId: CHAIN, genesisHash: GENESIS, listenPort: 1111, ...initiatorOptions }),
  R: createHandshake({ role: "responder", identity: identity(1), chainId: CHAIN, genesisHash: GENESIS, listenPort: 2222, ...responderOptions }),
});
// Run a whole handshake in memory. `mangle(name, body)` may alter a message in flight.
function run(pair, mangle = (_name, body) => body) {
  const hello = mangle("HELLO", pair.I.start()),
    r1 = pair.R.receive(hello),
    accept = mangle("ACCEPT", r1.send[0]),
    authR = mangle("AUTH_R", r1.send[1]);
  assert.deepEqual(pair.I.receive(accept).send, []);
  const i2 = pair.I.receive(authR),
    authI = mangle("AUTH_I", i2.send[0]),
    r2 = pair.R.receive(authI);
  return { initiator: i2.done, responder: r2.done, messages: { hello, accept, authR, authI } };
}
const reasonOf = (fn) => {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof HandshakeError, String(error));
    return error.reason;
  }
  return null;
};
const flip = (buffer, at) => {
  const out = Buffer.from(buffer);
  out[at < 0 ? out.length + at : at] ^= 0x01;
  return out;
};

test("handshake succeeds: both sides authenticate each other and agree on directional keys", () => {
  const { initiator, responder, messages } = run(pairOf());
  assert.ok(initiator.sendKey.equals(responder.recvKey));
  assert.ok(initiator.recvKey.equals(responder.sendKey));
  assert.ok(!initiator.sendKey.equals(initiator.recvKey));
  assert.ok(initiator.transcript.equals(responder.transcript));
  assert.equal(initiator.remote.peerId, peerIdOf(identity(1).publicKey));
  assert.equal(responder.remote.peerId, peerIdOf(identity(0).publicKey));
  assert.equal(initiator.remote.listenPort, 2222);
  assert.equal(responder.remote.listenPort, 1111);
  assert.equal(initiator.remote.validatorKeyId, null);
  // Sizes stated in docs/chain/p2p.md.
  assert.equal(messages.hello.length, 1 + 10 + 2 + 1 + 32 + 1 + 64 + 32 + SIZES.kemPublicKey);
  assert.equal(messages.accept.length, 1 + 2 + 32 + SIZES.kemCiphertext);
  assert.equal(messages.authR.length, 1 + SIZES.dsaPublicKey + SIZES.dsaSignature + 3 + SIZES.tag);
  assert.ok(messages.authR.length < HANDSHAKE_MAX_FRAME);
  // Static keys never cross the wire in the clear.
  for (const m of Object.values(messages)) {
    assert.equal(m.indexOf(Buffer.from(identity(0).publicKey.subarray(0, 32))), -1);
    assert.equal(m.indexOf(Buffer.from(identity(1).publicKey.subarray(0, 32))), -1);
  }
  // A second run uses fresh ephemeral keys: nothing repeats.
  const again = run(pairOf());
  assert.ok(!again.initiator.sendKey.equals(initiator.sendKey));
});

test("a validator key is reported only with a valid binding signature", () => {
  const withValidator = { ...identity(0), validator: identity(2) };
  const ok = run(pairOf({ identity: withValidator }));
  assert.equal(ok.responder.remote.validatorKeyId, validatorKeyIdOf(identity(2).publicKey));
  assert.ok(ok.messages.authI.length < HANDSHAKE_MAX_FRAME);
  // Claiming someone else's validator key without its secret key fails.
  const forged = { ...identity(0), validator: { publicKey: identity(2).publicKey, secretKey: identity(3).secretKey } };
  assert.equal(reasonOf(() => run(pairOf({ identity: forged }))), "bad-validator-signature");
});

test("wrong chain, wrong genesis and version mismatch are refused before any key work", () => {
  for (const [options, reason] of [
    [{ chainId: "33".repeat(32) }, "chain-mismatch"],
    [{ genesisHash: "44".repeat(64) }, "genesis-mismatch"],
    [{ version: 2 }, "version-mismatch"],
  ]) {
    const pair = pairOf(options);
    let reply = null;
    try {
      pair.R.receive(pair.I.start());
      assert.fail("accepted");
    } catch (error) {
      assert.equal(error.reason, reason);
      assert.equal(error.reply[0], HS.REJECT);
      reply = error.reply;
    }
    assert.equal(pair.R.state, "failed");
    // The initiator learns why from the (unauthenticated, advisory) REJECT.
    assert.equal(reasonOf(() => pair.I.receive(reply)), reason);
  }
  // A responder that answers with a different version is refused by the initiator.
  const pair = pairOf();
  pair.I.start();
  const accept = Buffer.alloc(3 + 32 + SIZES.kemCiphertext);
  accept[0] = HS.ACCEPT;
  accept.writeUInt16BE(7, 1);
  assert.equal(reasonOf(() => pair.I.receive(accept)), "version-mismatch");
});

test("bad signatures are refused on both sides", () => {
  const wrongSecret = (i, j) => ({ publicKey: identity(i).publicKey, secretKey: identity(j).secretKey });
  assert.equal(reasonOf(() => run(pairOf({ identity: wrongSecret(0, 2) }))), "bad-signature");
  assert.equal(reasonOf(() => run(pairOf({}, { identity: wrongSecret(1, 2) }))), "bad-signature");
});

test("a pinned peer id must match the authenticated key", () => {
  assert.equal(reasonOf(() => run(pairOf({ expectedPeerId: peerIdOf(identity(3).publicKey) }))), "peer-id-mismatch");
  assert.ok(run(pairOf({ expectedPeerId: peerIdOf(identity(1).publicKey) })).initiator);
});

test("any change to any handshake message is detected", () => {
  const cases = [
    ["HELLO", 20, "chain-mismatch"], // chain id byte
    ["HELLO", 90, "genesis-mismatch"], // genesis byte
    ["HELLO", 115, "auth-failed"], // nonce: transcript differs -> AUTH_R does not open
    ["HELLO", -1, null], // KEM key byte: either an invalid key or a transcript mismatch
    ["ACCEPT", 10, "auth-failed"], // nonce
    ["ACCEPT", -1, "auth-failed"], // KEM ciphertext: implicit rejection gives another secret
    ["AUTH_R", 1, "auth-failed"],
    ["AUTH_R", -1, "auth-failed"],
    ["AUTH_I", 1, "auth-failed"],
    ["AUTH_I", -1, "auth-failed"],
  ];
  for (const [name, at, expected] of cases) {
    const reason = reasonOf(() => run(pairOf(), (n, body) => (n === name ? flip(body, at) : body)));
    assert.ok(reason, `${name}[${at}] was accepted`);
    if (expected) assert.equal(reason, expected, `${name}[${at}]`);
    else assert.ok(["auth-failed", "malformed-handshake"].includes(reason), `${name}[${at}]: ${reason}`);
  }
  // Truncated and extended messages.
  for (const name of ["HELLO", "ACCEPT", "AUTH_R", "AUTH_I"]) {
    assert.ok(reasonOf(() => run(pairOf(), (n, body) => (n === name ? body.subarray(0, body.length - 1) : body))), `${name} truncated`);
    assert.ok(reasonOf(() => run(pairOf(), (n, body) => (n === name ? Buffer.concat([body, Buffer.alloc(1)]) : body))), `${name} extended`);
  }
  // Messages out of order.
  const pair = pairOf(),
    hello = pair.I.start(),
    r1 = pair.R.receive(hello);
  assert.equal(reasonOf(() => pair.I.receive(r1.send[1])), "unexpected-message");
  assert.equal(reasonOf(() => pairOf().R.receive(r1.send[0])), "unexpected-message");
});

test("a replayed handshake does not authenticate", () => {
  const recorded = run(pairOf()).messages;
  // Replay the initiator's side against a fresh responder: the responder's
  // new nonce and KEM ciphertext change the transcript and the keys.
  const R = pairOf().R;
  R.receive(recorded.hello);
  assert.equal(reasonOf(() => R.receive(recorded.authI)), "auth-failed");
  // Replay the responder's side against a fresh initiator.
  const I = pairOf().I;
  I.start();
  assert.equal(reasonOf(() => I.receive(recorded.accept) && I.receive(recorded.authR)), "auth-failed");
  // Reflection: the initiator's own AUTH message is not accepted as a responder's.
  const pair = pairOf(),
    r1 = pair.R.receive(pair.I.start());
  pair.I.receive(r1.send[0]);
  const authI = pair.I.receive(r1.send[1]).send[0];
  const other = pairOf(),
    o1 = other.R.receive(other.I.start());
  other.I.receive(o1.send[0]);
  assert.equal(reasonOf(() => other.I.receive(Buffer.concat([Buffer.from([HS.AUTH_R]), authI.subarray(1)]))), "auth-failed");
});

test("records: round trip, per-direction keys, and every tampering is refused", () => {
  const { initiator, responder } = run(pairOf());
  const seal = new RecordSealer(initiator.sendKey),
    open = new RecordOpener(responder.recvKey);
  const a = seal.seal(RECORD.DATA, 1, FLAG_FIN, Buffer.from("first")),
    b = seal.seal(RECORD.DATA, 0, 0, Buffer.from("second"));
  assert.deepEqual({ ...open.open(a), data: undefined }, { type: RECORD.DATA, channel: 1, flags: FLAG_FIN, data: undefined });
  assert.equal(open.open(b).data.toString(), "second");
  assert.equal(a.length, 3 + 5 + SIZES.tag);
  const fresh = () => {
    const s = new RecordSealer(initiator.sendKey),
      o = new RecordOpener(responder.recvKey);
    return { s, o };
  };
  const refused = (fn) => assert.throws(fn, RecordError);
  // Tampered ciphertext, tampered tag, truncated, extended.
  for (const mutate of [(r) => flip(r, 0), (r) => flip(r, -1), (r) => r.subarray(0, r.length - 1), (r) => Buffer.concat([r, Buffer.alloc(1)])]) {
    const { s, o } = fresh();
    refused(() => o.open(mutate(s.seal(RECORD.DATA, 1, FLAG_FIN, Buffer.from("payload")))));
  }
  // Replay, reordering and deletion all break the counter.
  let { s, o } = fresh();
  const r1 = s.seal(RECORD.DATA, 1, FLAG_FIN, Buffer.from("1")),
    r2 = s.seal(RECORD.DATA, 1, FLAG_FIN, Buffer.from("2"));
  o.open(r1);
  refused(() => o.open(r1));
  ({ s, o } = fresh());
  refused(() => o.open(s.seal(RECORD.DATA, 1, FLAG_FIN, Buffer.from("1")) && r2));
  // The wrong direction's key does not open a record (no reflection).
  refused(() => new RecordOpener(initiator.recvKey).open(new RecordSealer(initiator.sendKey).seal(RECORD.DATA, 1, 1, Buffer.from("x"))));
  // Unknown type, channel or flags inside an authentic record.
  for (const [type, channel, flags] of [
    [9, 0, 0],
    [RECORD.DATA, 3, 0],
    [RECORD.DATA, 0, 2],
  ]) {
    ({ s, o } = fresh());
    refused(() => o.open(s.seal(type, channel, flags, Buffer.from("x"))));
  }
});

test("rekey: both ends ratchet together, old keys stop working, thresholds trigger it", () => {
  const { initiator, responder } = run(pairOf());
  const seal = new RecordSealer(initiator.sendKey, { rekeyAfterRecords: 4 }),
    open = new RecordOpener(responder.recvKey),
    stale = new RecordOpener(responder.recvKey);
  let delivered = 0;
  for (let i = 0; i < 50; i++) {
    if (seal.needsRekey()) {
      const update = seal.rekey();
      assert.equal(open.open(update).type, RECORD.KEY_UPDATE);
    }
    assert.equal(open.open(seal.seal(RECORD.DATA, 1, FLAG_FIN, Buffer.from(`m${i}`))).data.toString(), `m${i}`);
    delivered++;
  }
  assert.equal(delivered, 50);
  assert.equal(seal.epoch, open.epoch);
  assert.ok(seal.epoch >= 9, `epochs: ${seal.epoch}`);
  // A receiver that missed the key updates cannot read current traffic.
  assert.throws(() => stale.open(seal.seal(RECORD.DATA, 1, FLAG_FIN, Buffer.from("late"))), RecordError);
  // Byte and time thresholds.
  const byBytes = new RecordSealer(initiator.sendKey, { rekeyAfterBytes: 1000 });
  byBytes.seal(RECORD.DATA, 1, 1, Buffer.alloc(2000));
  assert.ok(byBytes.needsRekey());
  const byTime = new RecordSealer(initiator.sendKey, { rekeyAfterMs: 1000 }, 0);
  byTime.seal(RECORD.DATA, 1, 1, Buffer.alloc(1));
  assert.ok(!byTime.needsRekey(500));
  assert.ok(byTime.needsRekey(1500));
  // A KEY_UPDATE that carries data is not a KEY_UPDATE.
  const s = new RecordSealer(initiator.sendKey),
    o = new RecordOpener(responder.recvKey);
  assert.throws(() => o.open(s.seal(RECORD.KEY_UPDATE, 0, 0, Buffer.from("x"))), RecordError);
});

test("framing: oversized, empty and split frames", () => {
  const decoder = new FrameDecoder(100),
    all = (d) => {
      const out = [];
      for (let b; (b = d.next()) !== null; ) out.push(b.toString());
      return out;
    };
  const stream = Buffer.concat([frame(Buffer.from("one")), frame(Buffer.from("two")), frame(Buffer.alloc(100, 0x61))]);
  // Byte-at-a-time delivery gives the same frames as one chunk.
  const got = [];
  for (const byte of stream) {
    decoder.push(Buffer.from([byte]));
    got.push(...all(decoder));
  }
  assert.deepEqual(got, ["one", "two", "a".repeat(100)]);
  assert.equal(decoder.buffered, 0);
  // The limit is enforced on the length prefix alone, before the body arrives.
  const big = new FrameDecoder(100);
  big.push(Buffer.from([0, 0, 0, 101]));
  assert.throws(() => big.next(), WireError);
  const empty = new FrameDecoder(100);
  empty.push(Buffer.from([0, 0, 0, 0]));
  assert.throws(() => empty.next(), WireError);
  const huge = new FrameDecoder(100);
  huge.push(Buffer.from([0xff, 0xff, 0xff, 0xff]));
  assert.throws(() => huge.next(), WireError);
});

// ---------------------------------------------------------------- sockets

test("TCP: two nodes handshake, exchange messages, and report each other", async (t) => {
  const a = await tcpNode(t, 0),
    b = await tcpNode(t, 1, { seeds: [`${a.id}@${addrOf(a)}`], identity: { ...identity(1), validator: identity(2) } });
  await waitFor(() => a.peers().length === 1 && b.peers().length === 1, { label: "connection" });
  assert.deepEqual(b.peers(), [{ id: a.id, addr: addrOf(a), direction: "outbound", validatorKeyId: null, height: null }]);
  const [seen] = a.peers();
  assert.equal(seen.id, b.id);
  assert.equal(seen.direction, "inbound");
  assert.equal(seen.validatorKeyId, validatorKeyIdOf(identity(2).publicKey));
  const got = new Promise((resolve) => a.subscribe("consensus", (m, peerId) => (resolve([m.length, peerId]), "accept")));
  b.publish("consensus", bytes(4627));
  assert.deepEqual(await got, [4627, b.id]);
  a.handle("status", () => ({ height: 3 }));
  assert.deepEqual(await b.request(a.id, "status", {}), { height: 3 });
});

test("TCP: wrong chain, wrong genesis, wrong pinned id never connect, and say why", async (t) => {
  const a = await tcpNode(t, 0),
    strikes = [];
  a.on("transport:strike", (s) => strikes.push(s.reason));
  for (const [i, options, reason] of [
    [1, { chainId: "33".repeat(32) }, "chain-mismatch"],
    [2, { genesisHash: "44".repeat(64) }, "genesis-mismatch"],
  ]) {
    const node = await tcpNode(t, i, { listen: null, ...options });
    const error = await node.connect(addrOf(a)).then(
      () => null,
      (e) => e,
    );
    assert.equal(error?.code, "EHANDSHAKE");
    assert.equal(error.message, reason);
    assert.equal(node.peers().length, 0);
  }
  const pinned = await tcpNode(t, 3, { listen: null });
  const error = await pinned.connect(`${"ab".repeat(32)}@${addrOf(a)}`).catch((e) => e);
  assert.equal(error.message, "peer-id-mismatch");
  await waitFor(() => strikes.length >= 2);
  assert.deepEqual(strikes.slice(0, 2), ["chain-mismatch", "genesis-mismatch"]);
  assert.equal(a.peers().length, 0);
});

// Open a raw socket, send bytes, optionally close, and report what the node made of it.
async function probe(t, node, send, { end = false, wait = "transport:strike" } = {}) {
  const outcome = new Promise((resolve) => {
    const off = node.on(wait, (event) => (off(), resolve(event)));
  });
  const socket = net.connect({ host: "127.0.0.1", port: node.address.port });
  t.after(() => socket.destroy());
  socket.on("error", () => {});
  socket.resume();
  const closed = new Promise((resolve) => socket.on("close", resolve));
  await new Promise((resolve) => socket.on("connect", resolve));
  socket.write(send);
  if (end) socket.end();
  const event = await outcome;
  await closed;
  return event;
}

test("TCP: truncated, oversized and malformed handshake frames are dropped with a reason", async (t) => {
  const a = await tcpNode(t, 0, { limits: { handshakeTimeoutMs: 300 } });
  const hello = createHandshake({ role: "initiator", identity: identity(1), chainId: CHAIN, genesisHash: GENESIS }).start();
  // Truncated: half a HELLO, then the connection ends.
  assert.equal((await probe(t, a, frame(hello).subarray(0, 800), { end: true })).reason, "truncated-handshake");
  // Truncated: half a HELLO, then silence. The handshake timer ends it.
  assert.equal((await probe(t, a, frame(hello).subarray(0, 800))).reason, "handshake-timeout");
  // Oversized: a length prefix above the handshake limit, refused on 4 bytes.
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(HANDSHAKE_MAX_FRAME + 1);
  assert.equal((await probe(t, a, prefix)).reason, "bad-handshake-frame");
  assert.equal((await probe(t, a, Buffer.from([0xff, 0xff, 0xff, 0xff]))).reason, "bad-handshake-frame");
  assert.equal((await probe(t, a, Buffer.alloc(4))).reason, "bad-handshake-frame");
  // Well-framed nonsense.
  assert.equal((await probe(t, a, frame(Buffer.from("GET / HTTP/1.1\r\n\r\n")))).reason, "unexpected-message");
  assert.equal((await probe(t, a, frame(Buffer.concat([Buffer.from([HS.HELLO]), Buffer.alloc(200)])))).reason, "bad-magic");
  assert.equal((await probe(t, a, frame(hello.subarray(0, hello.length - 1)))).reason, "malformed-handshake");
  assert.equal(a.peers().length, 0);
  // The node still accepts an honest peer afterwards.
  const b = await tcpNode(t, 1, { seeds: [addrOf(a)] });
  await waitFor(() => a.peers().length === 1);
  assert.equal(a.peers()[0].id, b.id);
});

test("TCP: replayed handshake bytes do not open a session", async (t) => {
  const a = await tcpNode(t, 0);
  const client = await rawClient(t, a.address.port, 1);
  await waitFor(() => a.peers().length === 1);
  client.socket.destroy();
  await waitFor(() => a.peers().length === 0);
  // Replay exactly what the honest client sent (HELLO, then AUTH_I).
  const event = await probe(t, a, Buffer.concat(client.sent.map(frame)));
  assert.equal(event.reason, "auth-failed");
  assert.equal(a.peers().length, 0);
});

test("TCP: tampered, oversized, short-fragment and truncated records end the session and penalise", async (t) => {
  const small = { maxBytes: 4096 };
  const a = await tcpNode(t, 0, { limits: { topics: { tx: small, block: small, consensus: small }, defaultTopic: { maxBytes: 4096 }, maxResponseBytes: 8192, maxRequestBytes: 4096 } });
  a.subscribe("consensus", () => "accept");
  const session = async (i, act) => {
    const client = await rawClient(t, a.address.port, i),
      penalties = [];
    await waitFor(() => a.peers().length === 1);
    const off = a.on("peer:penalty", (p) => penalties.push(p.reason)),
      gone = new Promise((resolve) => {
        const stop = a.on("peer:disconnect", (d) => (stop(), resolve(d.reason)));
      });
    await act(client);
    const reason = await gone;
    off();
    await waitFor(() => client.closed);
    return { reason, penalties };
  };
  // A valid message first, to show the raw client really speaks the protocol.
  {
    const client = await rawClient(t, a.address.port, 1);
    await waitFor(() => a.peers().length === 1);
    const before = a.stats().delivered;
    client.sendMessage(encodeMsg("consensus", Buffer.from("hello")));
    await waitFor(() => a.stats().delivered === before + 1);
    client.socket.destroy();
    await waitFor(() => a.peers().length === 0);
  }
  // Tampered record: one flipped ciphertext bit.
  assert.deepEqual(
    await session(1, (c) => c.sendRaw(frame(flip(c.sealer.seal(RECORD.DATA, 1, FLAG_FIN, encodePing(Buffer.alloc(8))), 5)))),
    { reason: "bad-record", penalties: ["bad-record"] },
  );
  // Replayed record.
  assert.equal(
    (
      await session(2, (c) => {
        const record = frame(c.sealer.seal(RECORD.DATA, 1, FLAG_FIN, encodePing(Buffer.alloc(8))));
        c.sendRaw(Buffer.concat([record, record]));
      })
    ).reason,
    "bad-record",
  );
  // Oversized frame: length prefix above the record limit.
  assert.equal((await session(3, (c) => c.sendRaw(Buffer.from([0x00, 0x20, 0x00, 0x00])))).reason, "bad-frame");
  // Oversized message: many valid fragments that never finish.
  assert.equal(
    (
      await session(4, (c) => {
        for (let i = 0; i < 12; i++) c.sendRaw(frame(c.sealer.seal(RECORD.DATA, 2, 0, Buffer.alloc(1024))));
      })
    ).reason,
    "oversized-message",
  );
  // Fragments too small to be honest.
  assert.equal((await session(5, (c) => c.sendRaw(frame(c.sealer.seal(RECORD.DATA, 1, 0, Buffer.alloc(10)))))).reason, "short-fragment");
  // Truncated frame: half a record, then the connection ends. Not attributable, so no penalty.
  assert.deepEqual(
    await session(6, (c) => {
      c.sendRaw(frame(c.sealer.seal(RECORD.DATA, 1, FLAG_FIN, Buffer.alloc(500))).subarray(0, 200));
      c.socket.end();
    }),
    { reason: "truncated-frame", penalties: [] },
  );
  // A well-formed record carrying a malformed application message: penalised, not fatal the first time.
  const client = await rawClient(t, a.address.port, 7);
  await waitFor(() => a.peers().length === 1);
  const penalty = new Promise((resolve) => a.on("peer:penalty", resolve));
  client.sendMessage(Buffer.from([0xee, 1, 2, 3]));
  assert.equal((await penalty).reason, "malformed-message");
  assert.equal(a.peers().length, 1);
});

test("TCP: sessions rekey under load in both directions without losing a message", async (t) => {
  const limits = { rekeyAfterRecords: 8, peerMsgsPerSec: Infinity, peerBytesPerSec: Infinity };
  const a = await tcpNode(t, 0, { limits }),
    b = await tcpNode(t, 1, { limits, seeds: [addrOf(a)] });
  await waitFor(() => a.peers().length === 1 && b.peers().length === 1);
  const gotA = [],
    gotB = [];
  a.subscribe("consensus", (m) => (gotA.push(m[0] * 256 + m[1]), "accept"));
  b.subscribe("consensus", (m) => (gotB.push(m[0] * 256 + m[1]), "accept"));
  for (let i = 0; i < 300; i++) {
    b.publish("consensus", Uint8Array.from([i >> 8, i & 255, 1]));
    a.publish("consensus", Uint8Array.from([i >> 8, i & 255, 2]));
  }
  // A large message crosses several key epochs mid-transfer.
  const big = new Promise((resolve) => a.subscribe("block", (m) => (resolve(m), "accept")));
  const payload = Buffer.alloc(600_000);
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 31) & 255;
  b.publish("block", payload);
  assert.ok(Buffer.from(await big).equals(payload));
  await waitFor(() => gotA.length === 300 && gotB.length === 300, { label: "all messages" });
  const expected = Array.from({ length: 300 }, (_, i) => i);
  assert.deepEqual(gotA, expected);
  assert.deepEqual(gotB, expected);
  const epochsA = a._internals.peers.get(b.id).link._epochs(),
    epochsB = b._internals.peers.get(a.id).link._epochs();
  assert.ok(epochsA.send >= 30 && epochsB.send >= 30, JSON.stringify({ epochsA, epochsB }));
  assert.equal(epochsA.send, epochsB.recv);
  assert.equal(epochsB.send, epochsA.recv);
  // An explicit key update on an idle link is harmless.
  a._internals.peers.get(b.id).link._rekey();
  a.handle("status", () => "ok");
  assert.equal(await b.request(a.id, "status", null), "ok");
  await sleep(10);
  assert.equal(b._internals.peers.get(a.id).link._epochs().recv, epochsA.send + 1);
});
