// Shared helpers for the P2P tests. Not a test file.
//
// Every real socket is bound to 127.0.0.1 on an EPHEMERAL port (port 0) and is
// closed in a t.after hook. Nothing here reads `.runtime` or any existing chain
// state; identities are throwaway ML-DSA-87 keys generated in the test process.
import net from "node:net";
import { createP2P, createMemoryNetwork, generateIdentity } from "../js/p2p.mjs";
import { createHandshake, RecordOpener, RecordSealer, RECORD, FLAG_FIN, HANDSHAKE_MAX_FRAME } from "../js/p2p-crypto.mjs";
import { FrameDecoder, frame } from "../js/p2p-wire.mjs";

export const CHAIN = "11".repeat(32),
  GENESIS = "22".repeat(64);

// ML-DSA-87 key generation costs ~30 ms; share a pool across a test file.
const pool = [];
export function identity(i) {
  while (pool.length <= i) pool.push(generateIdentity());
  return pool[i];
}
export const bytes = (n, fill = 7) => new Uint8Array(n).fill(fill);
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export async function waitFor(condition, { timeout = 10_000, label = "condition" } = {}) {
  const start = Date.now();
  for (;;) {
    const value = await condition();
    if (value) return value;
    if (Date.now() - start > timeout) throw new Error(`Timed out waiting for ${label}`);
    await sleep(5);
  }
}
export const addrOf = (node) => `127.0.0.1:${node.address.port}`;

// A started TCP node on an ephemeral loopback port, stopped after the test.
export async function tcpNode(t, i, options = {}) {
  const node = createP2P({
    identity: identity(i),
    listen: { host: "127.0.0.1", port: 0 },
    chainId: CHAIN,
    genesisHash: GENESIS,
    ...options,
    limits: { tickMs: 100, ...(options.limits ?? {}) },
  });
  t.after(() => node.stop());
  await node.start();
  return node;
}

export async function memoryMesh(t, count, { net: netOptions = {}, node: nodeOptions = {}, degree = 3 } = {}) {
  const network = createMemoryNetwork({ virtualTime: true, ...netOptions }),
    nodes = [];
  t.after(() => network.stopAll());
  for (let i = 0; i < count; i++) {
    const seeds = nodes.slice(Math.max(0, i - degree), i).map(addrOf);
    const node = network.createP2P({ listen: { port: 0 }, seeds, chainId: CHAIN, genesisHash: GENESIS, ...nodeOptions });
    await node.start();
    nodes.push(node);
  }
  await network.advance(10_000);
  return { net: network, nodes };
}

// A hand-driven client that completes the real handshake over a raw socket and
// then lets the test put arbitrary bytes on the wire.
export function rawClient(t, port, i, options = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: "127.0.0.1", port }),
      decoder = new FrameDecoder(HANDSHAKE_MAX_FRAME),
      handshake = createHandshake({ role: "initiator", identity: identity(i), chainId: CHAIN, genesisHash: GENESIS, ...options }),
      client = { socket, sealer: null, opener: null, records: [], closed: false, sent: [], received: [] };
    t.after(() => socket.destroy());
    socket.on("error", () => {});
    socket.on("close", () => {
      client.closed = true;
      reject(new Error("closed during handshake"));
    });
    socket.on("connect", () => {
      const hello = handshake.start();
      client.sent.push(hello);
      socket.write(frame(hello));
    });
    socket.on("data", (chunk) => {
      try {
        decoder.push(chunk);
        for (let body; (body = decoder.next()) !== null; ) {
          if (client.opener) {
            client.records.push(client.opener.open(body));
            continue;
          }
          client.received.push(Buffer.from(body));
          const step = handshake.receive(body);
          for (const out of step.send) {
            client.sent.push(out);
            socket.write(frame(out));
          }
          if (step.done) {
            decoder.setMax(1 << 20);
            client.sealer = new RecordSealer(step.done.sendKey);
            client.opener = new RecordOpener(step.done.recvKey);
            client.remote = step.done.remote;
            resolve(client);
          }
        }
      } catch (error) {
        reject(error);
      }
    });
    // One whole application message in one record on channel 1.
    client.sendMessage = (message, channel = 1) => socket.write(frame(client.sealer.seal(RECORD.DATA, channel, FLAG_FIN, Buffer.from(message))));
    client.sendRaw = (buffer) => socket.write(buffer);
  });
}
