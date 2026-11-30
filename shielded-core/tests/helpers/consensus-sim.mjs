// Deterministic simulation harness for Lathen BFT v1 (TEST INFRASTRUCTURE ONLY).
//
//   - a seeded virtual-time scheduler (no wall clock, no real timers);
//   - a minimal in-memory network with the frozen P2P interface
//     (createP2P -> start/stop/peers/subscribe/publish/request/handle) and
//     controllable delay, loss, duplication, reordering and partitions; a
//     message a handler ACCEPTS is forwarded to the node's other peers (flood
//     gossip with a seen-cache), as a real gossip layer does;
//   - a keyed-hash stand-in for signatures, `simCrypto`. IT IS NOT
//     CRYPTOGRAPHIC: anyone can compute a "signature". It exists so thousands
//     of seeded runs are affordable; Byzantine actors here only ever use their
//     own keys. Real ML-DSA-87 is exercised by the other consensus tests;
//   - a small in-memory chain ("SimApp") with the app interface of
//     js/consensus-node.mjs, an injected verification delay per transaction,
//     and the real validator-set tracker, certificates, evidence and
//     set-update rules of js/consensus-types.mjs;
//   - Byzantine network wrappers holding real (simulated) keys;
//   - runScenario(): builds a network, injects faults, checks agreement,
//     validity, no honest double-sign and (when asked) liveness.
import { createHash } from "node:crypto";
import { canonical } from "../../js/primitives.mjs";
import {
  ValidatorSetTracker,
  DEFAULT_CONSENSUS_PARAMS,
  sortValidatorEntries,
  validatorId,
  makeBinding,
  signMessage,
  orderKey,
  evidenceId,
  makeSetUpdatePayload,
  approveSetUpdate,
  joinSetUpdate,
} from "../../js/consensus-types.mjs";
import { createConsensusNode } from "../../js/consensus-node.mjs";
import { createMemoryNetwork as createP2PMemoryNetwork } from "../../js/p2p.mjs";
import { MemoryWal, SimulatedCrash } from "../../js/consensus-wal.mjs";

const sha = (...parts) => {
  const h = createHash("sha256");
  for (const part of parts) h.update(part);
  return h.digest();
};
const flush = () => new Promise((resolve) => setImmediate(resolve));

/** mulberry32 */
export function seededRng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---------------------------------------------------------------------------
// TEST-ONLY, NON-CRYPTOGRAPHIC signature stand-in (same interface as mlDsa87Crypto)
// ---------------------------------------------------------------------------
export const simCrypto = Object.freeze({
  name: "TEST-ONLY-NOT-A-SIGNATURE",
  publicKeyBytes: 32,
  keygen(seed) {
    const secretKey = sha("sim-secret", seed);
    return { secretKey, publicKey: sha("sim-public", secretKey) };
  },
  sign: (context, bytes, secretKey) => sha("sim-signature", context, sha("sim-public", secretKey), bytes),
  verify: (context, bytes, signature, publicKey) =>
    Buffer.from(signature).equals(sha("sim-signature", context, publicKey, bytes)),
});

// ---------------------------------------------------------------------------
// Virtual time
// ---------------------------------------------------------------------------
export function createScheduler(start = 1_900_000_000_000) {
  let now = start,
    seq = 0;
  const heap = [];
  const less = (a, b) => a.at < b.at || (a.at === b.at && a.seq < b.seq);
  function push(t) {
    let i = heap.push(t) - 1;
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (!less(heap[i], heap[p])) break;
      [heap[i], heap[p]] = [heap[p], heap[i]];
      i = p;
    }
  }
  function pop() {
    const top = heap[0],
      last = heap.pop();
    if (heap.length) {
      heap[0] = last;
      for (let i = 0; ; ) {
        const l = 2 * i + 1,
          r = l + 1;
        let m = i;
        if (l < heap.length && less(heap[l], heap[m])) m = l;
        if (r < heap.length && less(heap[r], heap[m])) m = r;
        if (m === i) break;
        [heap[i], heap[m]] = [heap[m], heap[i]];
        i = m;
      }
    }
    return top;
  }
  const clock = {
    virtual: true,
    now: () => now,
    setTimeout(fn, ms) {
      const t = { at: now + Math.max(0, Math.floor(Number(ms) || 0)), seq: seq++, fn, dead: false };
      push(t);
      return t;
    },
    clearTimeout(t) {
      if (t) t.dead = true;
    },
  };
  return {
    clock,
    events: 0,
    sleep: (ms) => new Promise((resolve) => clock.setTimeout(resolve, ms)),
    /** Runs timers in (time, creation) order until `until` (absolute ms) or stop() is true. */
    async run({ until = Infinity, stop = null } = {}) {
      await flush();
      while (heap.length) {
        if (stop?.()) return true;
        if (heap[0].at > until) break;
        const t = pop();
        if (t.dead) continue;
        now = t.at;
        this.events++;
        t.fn();
        await flush();
      }
      if (until !== Infinity && now < until) now = until;
      return stop ? stop() : false;
    },
  };
}

// ---------------------------------------------------------------------------
// In-memory network with the frozen P2P interface
// ---------------------------------------------------------------------------
export function createMemoryNetwork({ clock, rng = seededRng(1), delay = [1, 20], loss = 0, duplicate = 0, relay = true } = {}) {
  const nodes = new Map(); // id -> live endpoint
  const mutedTopics = new Set(); // topics whose gossip is silently lost (test control)
  let conf = { delay, loss, duplicate },
    groupOf = null, // id -> partition group, or null (no partition)
    counter = 0;
  const stats = { sent: 0, delivered: 0, dropped: 0, bytes: 0 };
  const latency = () => {
    const d = conf.delay;
    return Array.isArray(d) ? d[0] + rng() * (d[1] - d[0]) : d;
  };
  const reachable = (a, b) =>
    a !== b && nodes.get(a)?.up && nodes.get(b)?.up && nodes.get(a).chain === nodes.get(b).chain && (!groupOf || groupOf.get(a) === groupOf.get(b));
  function transmit(from, to, deliver, size) {
    stats.sent++;
    stats.bytes += size;
    if (!reachable(from, to) || rng() < conf.loss) return void stats.dropped++;
    const copies = rng() < conf.duplicate ? 2 : 1;
    for (let i = 0; i < copies; i++)
      clock.setTimeout(() => {
        // Each message has its own random latency: reordering is the norm.
        if (!reachable(from, to)) return void stats.dropped++;
        stats.delivered++;
        deliver(nodes.get(to));
      }, latency());
  }
  function gossip(endpoint, topic, bytes, except) {
    const key = `${topic}:${sha(bytes).toString("hex")}`;
    endpoint.seen.add(key);
    if (mutedTopics.has(topic)) return;
    for (const other of nodes.keys()) {
      if (other === endpoint.id || other === except) continue;
      transmit(endpoint.id, other, (target) => receive(target, topic, bytes, endpoint.id, key), bytes.length);
    }
  }
  function receive(target, topic, bytes, from, key) {
    if (target.seen.has(key)) return;
    target.seen.add(key);
    if (target.seen.size > 50_000) target.seen.clear();
    const handler = target.subscriptions.get(topic);
    if (!handler) return;
    Promise.resolve()
      .then(() => handler(Buffer.from(bytes), from))
      .then((verdict) => {
        if (relay && verdict === "accept" && target.up) gossip(target, topic, bytes, from);
      })
      .catch(() => {});
  }
  function createP2P({ identity = null, chainId = "", genesisHash = "" } = {}) {
    const endpoint = {
      id: identity?.id ?? `node-${counter++}`,
      chain: `${chainId}:${genesisHash}`,
      up: false,
      subscriptions: new Map(),
      methods: new Map(),
      seen: new Set(),
      status: null, // { height, tip } announced with setStatus
      heights: new Map(), // peer id -> last height it announced to this node
      listeners: new Map(),
    };
    const emit = (event, value) => {
      for (const fn of endpoint.listeners.get(event) ?? []) {
        try {
          fn(value);
        } catch {}
      }
    };
    endpoint.emit = emit;
    const node = {
      id: endpoint.id,
      async start() {
        endpoint.up = true;
        nodes.set(endpoint.id, endpoint);
      },
      async stop() {
        endpoint.up = false;
        if (nodes.get(endpoint.id) === endpoint) nodes.delete(endpoint.id);
      },
      // Same shape as the real node: [{ id, height }] (height null until announced).
      peers: () =>
        [...nodes.keys()]
          .filter((other) => reachable(endpoint.id, other))
          .map((id) => ({ id, height: endpoint.heights.get(id) ?? null })),
      subscribe: (topic, handler) => void endpoint.subscriptions.set(topic, handler),
      setStatus({ height, tip = "" }) {
        endpoint.status = { height, tip };
        if (!endpoint.up) return;
        for (const other of nodes.keys())
          if (other !== endpoint.id)
            transmit(endpoint.id, other, (target) => {
              target.heights.set(endpoint.id, height);
              target.emit("peer:status", { id: endpoint.id, height, tip });
            }, 16);
      },
      on(event, fn) {
        if (!endpoint.listeners.has(event)) endpoint.listeners.set(event, new Set());
        endpoint.listeners.get(event).add(fn);
        return () => endpoint.listeners.get(event)?.delete(fn);
      },
      penalize() {},
      publish(topic, bytes) {
        if (endpoint.up) gossip(endpoint, topic, Buffer.from(bytes), null);
      },
      handle: (method, handler) => void endpoint.methods.set(method, handler),
      request(peer, method, params, { timeout = 10_000 } = {}) {
        return new Promise((resolve, reject) => {
          let done = false;
          const finish = (fn, value) => {
            if (!done) {
              done = true;
              fn(value);
            }
          };
          clock.setTimeout(() => finish(reject, Object.assign(Error("Request timed out"), { code: "ETIMEDOUT" })), timeout);
          if (!endpoint.up || !nodes.has(peer)) return finish(reject, Object.assign(Error("No such peer"), { code: "ENOPEER" }));
          const body = JSON.stringify(params ?? null);
          transmit(
            endpoint.id,
            peer,
            (target) => {
              const handler = target.methods.get(method);
              Promise.resolve()
                .then(() => {
                  if (!handler) throw Error("Unknown method");
                  return handler(JSON.parse(body), endpoint.id);
                })
                .then(
                  (value) => {
                    const text = JSON.stringify(value ?? null);
                    transmit(peer, endpoint.id, () => finish(resolve, JSON.parse(text)), text.length);
                  },
                  () => transmit(peer, endpoint.id, () => finish(reject, Object.assign(Error("Remote error"), { code: "EREMOTE" })), 16),
                );
            },
            body.length,
          );
        });
      },
      // TEST-ONLY (not part of the frozen interface): one message to ONE peer,
      // for Byzantine actors that tell different peers different things.
      sendTo(peer, topic, bytes) {
        if (!endpoint.up) return;
        const data = Buffer.from(bytes),
          key = `${topic}:${sha(data).toString("hex")}`;
        endpoint.seen.add(key);
        transmit(endpoint.id, peer, (target) => receive(target, topic, data, endpoint.id, key), data.length);
      },
    };
    return node;
  }
  return {
    createP2P,
    stats,
    setLoss: (p) => void (conf = { ...conf, loss: p }),
    setDelay: (d) => void (conf = { ...conf, delay: d }),
    setDuplicate: (p) => void (conf = { ...conf, duplicate: p }),
    /** Gossip on `topic` is lost while muted (requests are unaffected). */
    mute: (topic) => void mutedTopics.add(topic),
    unmute: (topic) => void mutedTopics.delete(topic),
    /** partition([a, b], [c, d]): ids in different groups cannot exchange anything. */
    partition(...groups) {
      groupOf = new Map();
      groups.forEach((group, g) => group.forEach((id) => groupOf.set(id, g)));
    },
    heal() {
      groupOf = null;
    },
  };
}

// ---------------------------------------------------------------------------
// In-memory chain with the consensus app interface
// ---------------------------------------------------------------------------
const reject = (message, extra = {}) => Object.assign(Error(message), extra);
export const simTransaction = (label) => ({ id: sha("sim-tx", label).toString("hex"), payload: label });
const blockHash = ({ certificate, commitment, ...rest }) => sha("sim-block", canonical(rest)).toString("hex");

export class SimApp {
  constructor({ chainId, genesisHash, validators, params, clock, verifyMs = 300, maxTransactionsPerBlock = 8, futureDriftMs = 2_000, onCommit = () => {} }) {
    this.chainId = chainId;
    this.genesisHash = genesisHash;
    this.params = params;
    this.limits = { maxTransactionsPerBlock, maxBlockBytes: 4 * 1024 * 1024 };
    this.clock = clock;
    this.verifyMs = verifyMs;
    this.futureDriftMs = futureDriftMs;
    this.onCommit = onCommit;
    this.sets = new ValidatorSetTracker({ chainId, genesisHash, validators, crypto: simCrypto, setUpdateDelay: params.setUpdateDelay });
    this.chain = []; // certified blocks
    this.included = new Set();
    this.offences = new Set();
    this.verifiedIds = new Set();
    this.verifications = 0;
    this.queue = Promise.resolve();
  }
  serial(fn) {
    const result = this.queue.then(fn);
    this.queue = result.catch(() => {});
    return result;
  }
  height() {
    return this.chain.length;
  }
  tip() {
    return this.chain.at(-1)?.commitment ?? "00".repeat(32);
  }
  tipTime() {
    return this.chain.at(-1)?.time ?? 0;
  }
  validatorSet(height) {
    return this.sets.at(height);
  }
  precheck(transaction) {
    if (
      !transaction ||
      typeof transaction !== "object" ||
      Object.keys(transaction).sort().join() !== "id,payload" ||
      typeof transaction.payload !== "string" ||
      transaction.payload.length > 256 ||
      transaction.id !== sha("sim-tx", transaction.payload).toString("hex")
    )
      throw reject("malformed transaction", { malformed: true });
    if (this.included.has(transaction.id)) throw reject("already included");
    return { id: transaction.id, bytes: 64 + transaction.payload.length };
  }
  recheck(transaction) {
    return this.precheck(transaction);
  }
  /** The injected verification delay; a payload starting with "bad" does not verify. */
  async verify(transaction) {
    if (!this.verifiedIds.has(transaction.id)) {
      this.verifications++;
      if (this.verifyMs > 0) await new Promise((resolve) => this.clock.setTimeout(resolve, this.verifyMs));
      if (transaction.payload.startsWith("bad")) throw reject("proof does not verify", { verifier: true });
      this.verifiedIds.add(transaction.id);
    }
  }
  checkEvidence(evidence) {
    const proven = this.sets.verifyEvidence(evidence),
      next = this.height() + 1;
    if (proven.height > next || proven.height < next - this.params.evidenceMaxAge) throw reject("evidence out of range");
    if (this.offences.has(proven.key)) throw reject("already recorded", { known: true });
    return proven;
  }
  checkSetUpdate(update) {
    return this.sets.check(update, this.height() + 1);
  }
  buildBlock(transactions, { evidence = [], setUpdate = null } = {}) {
    return this.serial(async () => {
      const previous = this.tip(),
        chosen = [],
        seen = new Set();
      for (const item of evidence) this.checkEvidence(item);
      if (setUpdate) this.checkSetUpdate(setUpdate);
      const sorted = transactions
        .filter((t) => {
          try {
            this.precheck(t);
            return !seen.has(t.id) && seen.add(t.id);
          } catch {
            return false;
          }
        })
        .map((t) => ({ t, key: orderKey(previous, t.id) }))
        .sort((a, b) => (a.key < b.key ? -1 : 1));
      for (const { t } of sorted) {
        if (chosen.length >= this.limits.maxTransactionsPerBlock) break;
        try {
          await this.verify(t);
          chosen.push(t);
        } catch {}
      }
      if (!chosen.length && !evidence.length && !setUpdate) return { block: null };
      const block = {
        height: this.height() + 1,
        previous,
        time: Math.max(Math.floor(this.clock.now()), this.tipTime() + 1), // a virtual clock may be fractional
        validatorSetHash: this.sets.at(this.height() + 1).binding.setHash,
        transactions: chosen,
        evidence,
        setUpdate,
      };
      block.commitment = blockHash(block);
      return { block };
    });
  }
  async #validate(block, { clockBound }) {
    if (!block || typeof block !== "object" || block.height !== this.height() + 1 || block.previous !== this.tip())
      throw reject("block order mismatch");
    if (blockHash(block) !== block.commitment) throw reject("commitment mismatch");
    if (block.validatorSetHash !== this.sets.at(block.height).binding.setHash) throw reject("wrong validator set");
    if (!Number.isSafeInteger(block.time) || block.time <= this.tipTime()) throw reject("time does not advance");
    if (clockBound && block.time > this.clock.now() + this.futureDriftMs) throw reject("time from the future");
    if (!Array.isArray(block.transactions) || block.transactions.length > this.limits.maxTransactionsPerBlock)
      throw reject("too many transactions");
    if (!Array.isArray(block.evidence) || block.evidence.length > this.params.maxEvidencePerBlock) throw reject("too much evidence");
    if (!block.transactions.length && !block.evidence.length && !block.setUpdate) throw reject("empty block");
    const keys = new Set();
    for (const item of block.evidence) {
      const { key } = this.checkEvidence(item);
      if (keys.has(key)) throw reject("duplicate evidence");
      keys.add(key);
    }
    if (block.setUpdate) this.checkSetUpdate(block.setUpdate);
    let last = "";
    for (const t of block.transactions) {
      this.precheck(t);
      const key = orderKey(block.previous, t.id);
      if (!(last < key)) throw reject("transaction order mismatch");
      last = key;
    }
    for (const t of block.transactions) await this.verify(t);
    return keys;
  }
  validateBlock(block) {
    return this.serial(() => this.#validate(block, { clockBound: true }));
  }
  #apply(block, certificate) {
    return this.serial(async () => {
      if (block.height <= this.height()) {
        if (this.chain[block.height - 1].commitment === block.commitment) return;
        throw reject("conflicting block");
      }
      if (block.height !== this.height() + 1) throw reject("block order mismatch");
      const { certificate: carried, ...bare } = block;
      this.sets.verifyCertificate(certificate ?? carried, { height: bare.height, blockId: blockHash(bare) });
      const keys = await this.#validate(bare, { clockBound: false });
      // ---- atomic from here ----
      for (const t of bare.transactions) this.included.add(t.id);
      for (const key of keys) this.offences.add(key);
      if (bare.setUpdate) this.sets.apply(bare.setUpdate, bare.height);
      this.chain.push({ ...bare, certificate: certificate ?? carried });
      this.onCommit(this.chain.at(-1));
    });
  }
  commit(block, certificate) {
    return this.#apply(block, certificate);
  }
  applyCertified(block) {
    return this.#apply(block, null);
  }
  verifyCertified(block) {
    try {
      if (block.height > this.height() + 1) return false;
      const { certificate, ...bare } = block;
      this.sets.verifyCertificate(certificate, { height: bare.height, blockId: blockHash(bare) });
      return bare.commitment === blockHash(bare);
    } catch {
      return false;
    }
  }
  blocks(from, limit) {
    return this.chain.slice(from - 1, from - 1 + limit);
  }
  transactionsOf(block) {
    return block.transactions;
  }
  transactionIds(block) {
    return block.transactions.map((t) => t.id);
  }
}
/** A different but equally VALID block (later time), for an equivocating proposer. */
export function twinBlock(block) {
  const twin = { ...block, time: block.time + 1 };
  delete twin.certificate;
  twin.commitment = blockHash(twin);
  return twin;
}
/** An INVALID block with a correct commitment: it carries a transaction that does not verify. */
export function invalidBlock(block, tag) {
  const bad = { ...block, transactions: [...block.transactions, simTransaction(`bad-${tag}`)] };
  bad.transactions.sort((a, b) => (orderKey(block.previous, a.id) < orderKey(block.previous, b.id) ? -1 : 1));
  delete bad.certificate;
  bad.commitment = blockHash(bad);
  return bad;
}

// ---------------------------------------------------------------------------
// Byzantine behaviours (network wrappers around an otherwise normal node)
// ---------------------------------------------------------------------------
export const BYZANTINE = ["silent", "equivocate", "invalid-proposal", "withhold", "random-votes"];
/**
 * Wraps a node's network so that what leaves it is Byzantine. The node inside
 * keeps its own (honest) core and log; the wrapper signs EXTRA conflicting
 * messages with the node's key.
 */
export function byzantineP2P(inner, { strategy, app, keys, rng }) {
  const encode = (value) => Buffer.from(JSON.stringify(value), "utf8");
  const known = []; // block ids seen in own proposals / votes
  const sign = (fields) => {
    const { set } = app.validatorSet(fields.height),
      validator = set.validators.findIndex((v) => v.consensusKey === keys.consensusKey);
    if (validator < 0) return null;
    return signMessage(simCrypto, makeBinding(app.chainId, app.genesisHash, set), keys.secretKey, { ...fields, validator });
  };
  const peerIds = () => inner.peers().map((peer) => peer.id);
  const split = (first, second) => {
    // Different halves of the network are told different things.
    for (const peer of peerIds()) inner.sendTo(peer, "consensus", encode(rng() < 0.5 ? first : second));
  };
  return {
    ...inner,
    id: inner.id,
    publish(topic, bytes) {
      if (topic !== "consensus") return inner.publish(topic, bytes);
      let m;
      try {
        m = JSON.parse(Buffer.from(bytes).toString("utf8"));
      } catch {
        return;
      }
      if (m.k !== "vote" && m.k !== "proposal") return inner.publish(topic, bytes);
      if (m.blockId) known.push(m.blockId);
      if (known.length > 16) known.shift();
      const { k, block, ...fields } = m;
      switch (strategy) {
        case "silent":
          return;
        case "withhold":
          // Votes reach only a random minority; precommits reach nobody.
          if (m.type === "precommit") return;
          for (const peer of peerIds()) if (rng() < 0.4) inner.sendTo(peer, "consensus", bytes);
          return;
        case "invalid-proposal": {
          if (k !== "proposal") return inner.publish(topic, bytes);
          const bad = invalidBlock(block, `${m.height}-${m.round}-${inner.id}`),
            signed = sign({ type: "proposal", height: m.height, round: m.round, blockId: bad.commitment, validRound: m.validRound });
          return signed ? inner.publish(topic, encode({ k, ...signed, block: bad })) : undefined;
        }
        case "equivocate": {
          if (k === "proposal") {
            const twin = twinBlock(block),
              signed = sign({ type: "proposal", height: m.height, round: m.round, blockId: twin.commitment, validRound: m.validRound });
            known.push(twin.commitment);
            return signed ? split(m, { k, ...signed, block: twin }) : inner.publish(topic, bytes);
          }
          const other = m.blockId === null ? known.at(-1) ?? sha("x", String(rng())).toString("hex") : rng() < 0.5 ? null : known.find((id) => id !== m.blockId) ?? null,
            signed = sign({ type: m.type, height: m.height, round: m.round, blockId: other });
          return signed && other !== m.blockId ? split(m, { k, ...signed }) : inner.publish(topic, bytes);
        }
        case "random-votes": {
          inner.publish(topic, bytes);
          // Extra validly signed votes for random known blocks or nil, in nearby rounds.
          const round = Math.max(0, m.round + Math.floor(rng() * 3) - 1),
            blockId = rng() < 0.4 ? null : known[Math.floor(rng() * known.length)] ?? null,
            signed = sign({ type: rng() < 0.5 ? "prevote" : "precommit", height: m.height, round, blockId });
          if (signed) for (const peer of peerIds()) if (rng() < 0.6) inner.sendTo(peer, "consensus", encode({ k: "vote", ...signed }));
          return;
        }
        default:
          return inner.publish(topic, bytes);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Scenario runner
// ---------------------------------------------------------------------------
export const SIM_PARAMS = Object.freeze({
  ...DEFAULT_CONSENSUS_PARAMS,
  // Timeouts sized for the injected 0.3 s verification of up to 8 transactions.
  timeoutProposeMs: 4_000,
  timeoutProposeDeltaMs: 1_000,
  timeoutPrevoteMs: 1_000,
  timeoutPrevoteDeltaMs: 500,
  timeoutPrecommitMs: 1_000,
  timeoutPrecommitDeltaMs: 500,
});
export function simKeys(count, label = "validator") {
  return Array.from({ length: count }, (_, i) => {
    const consensus = simCrypto.keygen(`${label}-consensus-${i}`),
      governance = simCrypto.keygen(`${label}-governance-${i}`);
    return {
      name: `${label}-${i}`,
      consensusKey: Buffer.from(consensus.publicKey).toString("base64"),
      secretKey: consensus.secretKey,
      governanceKey: Buffer.from(governance.publicKey).toString("base64"),
      governanceSecretKey: governance.secretKey,
      id: validatorId(consensus.publicKey),
    };
  });
}

/**
 * Builds a simulated network. Returns a handle with the scheduler, the
 * network, the nodes and the invariant state. Nothing runs until
 * `sim.scheduler.run(...)` is awaited.
 *
 * @param config.n            validators in the genesis set
 * @param config.extra        further keys that run a node but are not (yet) validators
 * @param config.byzantine    { [index]: strategy } - those nodes are excluded from "honest" checks
 * @param config.observers    number of key-less follower nodes
 * @param config.transport    "sim" (default): the minimal network of this file, which also lets
 *                            Byzantine actors tell different peers different things;
 *                            "p2p": the P2P layer's own in-memory network (js/p2p-memory.mjs, the
 *                            same node logic as the TCP transport) on its virtual clock.
 */
export function createSimulation({
  seed = 1,
  n = 4,
  extra = 0,
  observers = 0,
  byzantine = {},
  delay = [1, 40],
  loss = 0,
  duplicate = 0,
  verifyMs = 300,
  params = SIM_PARAMS,
  nodeOptions = {},
  power = null,
  transport = "sim",
  tap = null, // transport "p2p": (fromId, toId, rawFrame) for every frame on the wire
  p2pLimits = null, // transport "p2p": overrides of the relay layer's limits
} = {}) {
  const rng = seededRng(seed),
    real = transport === "p2p" ? createP2PMemoryNetwork({ seed, delay, loss, reorder: duplicate, virtualTime: true, ...(tap ? { tap } : {}) }) : null,
    rawIds = new Map(), // node name -> current P2P node id (transport "p2p")
    scheduler = real
      ? {
          clock: real.clock,
          events: 0,
          async run({ until = Infinity, stop = null } = {}) {
            while (real.clock.now() < until) {
              if (stop?.()) return true;
              await real.advance(250);
            }
            return stop ? stop() : false;
          },
        }
      : createScheduler(),
    clock = scheduler.clock,
    network = real
      ? {
          createP2P: () => {
            throw Error("use sim.boot");
          },
          stats: real.stats,
          setLoss: real.setLoss,
          setDelay: real.setDelay,
          setDuplicate: real.setReorder,
          partition: (...groups) => real.partition(...groups.map((group) => group.map((name) => rawIds.get(name)).filter(Boolean))),
          heal: real.heal,
        }
      : createMemoryNetwork({ clock, rng, delay, loss, duplicate }),
    keys = simKeys(n + extra),
    chainId = sha("sim-chain", String(seed)).toString("hex"),
    genesisHash = sha("sim-genesis", String(seed)).toString("hex").repeat(2),
    validators = sortValidatorEntries(
      keys.slice(0, n).map((k, i) => ({ consensusKey: k.consensusKey, governanceKey: k.governanceKey, power: power?.[i] ?? 1 })),
    );
  const sim = {
    seed,
    rng,
    scheduler,
    clock,
    network,
    keys,
    chainId,
    genesisHash,
    validators,
    params,
    nodes: [],
    violations: [],
    decided: new Map(), // height -> commitment (first honest commit)
    signedByHonest: new Map(), // "name:type:height:round" -> content
    rawIds, // node name -> current P2P node id (transport "p2p")
    committedAt: new Map(), // tx id -> virtual time of the first honest commit
    submittedAt: new Map(),
    crashes: 0,
  };
  const options = { statusIntervalMs: 1_500, txGossipIntervalMs: 4_000, requestTimeoutMs: 3_000, ...nodeOptions };
  function violation(message) {
    sim.violations.push(`seed ${seed}: ${message}`);
  }
  function recordingP2P(inner, name) {
    return {
      ...inner,
      publish(topic, bytes) {
        if (topic === "consensus") {
          try {
            const m = JSON.parse(Buffer.from(bytes).toString("utf8"));
            if (m.k === "vote" || m.k === "proposal") {
              const key = `${name}:${m.type}:${m.height}:${m.round}`,
                content = `${m.blockId}:${m.validRound ?? ""}`;
              if (sim.signedByHonest.has(key) && sim.signedByHonest.get(key) !== content)
                violation(`honest ${name} signed two different ${m.type} messages at height ${m.height} round ${m.round}`);
              sim.signedByHonest.set(key, content);
            }
          } catch {}
        }
        return inner.publish(topic, bytes);
      },
    };
  }
  function makeNode(index) {
    const key = keys[index] ?? null,
      name = key ? key.name : `observer-${index - keys.length}`,
      strategy = byzantine[index] ?? null,
      honest = strategy === null;
    const node = {
      index,
      name,
      key,
      honest,
      strategy,
      up: false,
      walStore: { highestHeight: 0, heights: new Map(), appends: 0 },
      app: null,
      p2p: null,
      consensus: null,
      wal: null,
      restarts: 0,
    };
    node.app = new SimApp({
      chainId,
      genesisHash,
      validators,
      params,
      clock,
      verifyMs,
      onCommit(block) {
        if (!honest) return;
        const known = sim.decided.get(block.height);
        if (known === undefined) sim.decided.set(block.height, block.commitment);
        else if (known !== block.commitment)
          violation(`AGREEMENT: ${name} committed ${block.commitment} at height ${block.height}, another honest node committed ${known}`);
        for (const t of block.transactions) {
          if (t.payload.startsWith("bad")) violation(`VALIDITY: an invalid transaction was committed at height ${block.height}`);
          if (!sim.committedAt.has(t.id)) sim.committedAt.set(t.id, clock.now());
        }
      },
    });
    return node;
  }
  /** (Re)starts a node on its surviving app state and write-ahead log. */
  sim.boot = (node, { crashAt = null, crashMode = "lost", restartAfterMs = null } = {}) => {
    const total = sim.nodes.length,
      raw = real
        ? real.createP2P({
            listen: { host: "127.0.0.1", port: 33_000 + node.index }, // an in-memory address, not a socket
            seeds: Array.from({ length: total }, (_, i) => `127.0.0.1:${33_000 + i}`).filter((_, i) => i !== node.index),
            chainId,
            genesisHash,
            ...(p2pLimits ? { limits: p2pLimits } : {}),
          })
        : network.createP2P({ identity: { id: node.name }, chainId, genesisHash });
    if (real) rawIds.set(node.name, raw.id);
    node.p2p = node.honest
      ? recordingP2P(raw, node.name)
      : byzantineP2P(raw, { strategy: node.strategy, app: node.app, keys: node.key, rng });
    node.wal = node.key ? new MemoryWal(node.walStore) : null;
    if (node.wal && crashAt !== null) {
      node.wal.crashAt = node.walStore.appends + crashAt;
      node.wal.crashMode = crashMode;
    }
    node.consensus = createConsensusNode({
      app: node.app,
      p2p: node.p2p,
      signer: node.key ? { consensusKey: node.key.consensusKey, secretKey: node.key.secretKey } : null,
      wal: node.wal,
      clock,
      random: rng,
      crypto: simCrypto,
      options,
      onFatal(error) {
        node.up = false;
        raw.stop();
        if (!(error instanceof SimulatedCrash)) return violation(`${node.name} stopped: ${error?.stack ?? error}`);
        sim.crashes++;
        if (restartAfterMs !== null)
          clock.setTimeout(() => {
            node.restarts++;
            sim.boot(node);
          }, restartAfterMs);
      },
    });
    raw.start();
    node.consensus.start();
    node.up = true;
    return node;
  };
  /** Stops a node as a crash would (no goodbye); `sim.boot(node)` brings it back. */
  sim.kill = (node) => {
    node.up = false;
    node.consensus.stop();
    node.p2p.stop();
  };
  for (let i = 0; i < n + extra + observers; i++) sim.nodes.push(makeNode(i));
  sim.honest = () => sim.nodes.filter((node) => node.honest);
  /** Submits to one live honest node now; the "wallet" re-submits until it is committed. */
  sim.submit = (transaction, { to = null, resubmitMs = 6_000 } = {}) => {
    if (!sim.submittedAt.has(transaction.id)) sim.submittedAt.set(transaction.id, clock.now());
    const attempt = () => {
      if (sim.committedAt.has(transaction.id)) return;
      const live = sim.honest().filter((node) => node.up && (to === null || to.includes(node.index)));
      if (live.length) live[Math.floor(rng() * live.length)].consensus.submitTransaction(transaction).catch(() => {});
      if (resubmitMs) clock.setTimeout(attempt, resubmitMs);
    };
    attempt();
  };
  /** True when every live honest node has committed every one of these transactions. */
  sim.settled = (transactions) =>
    sim.honest().every((node) => !node.up || transactions.every((t) => node.app.included.has(t.id)));
  /** Final cross-checks; returns the list of violations (empty = all invariants held). */
  sim.check = () => {
    const honest = sim.honest();
    for (const node of honest) {
      const seen = new Set();
      node.app.chain.forEach((block, i) => {
        if (sim.decided.get(i + 1) !== block.commitment) violation(`AGREEMENT: ${node.name} holds a different block at height ${i + 1}`);
        for (const t of block.transactions) {
          if (seen.has(t.id)) violation(`VALIDITY: transaction included twice on ${node.name}`);
          seen.add(t.id);
        }
        try {
          node.app.sets.verifyCertificate(block.certificate, { height: block.height, blockId: block.commitment });
        } catch {
          violation(`CERTIFICATE: ${node.name} stores an invalid certificate at height ${i + 1}`);
        }
        if (i > 0 && !(block.time > node.app.chain[i - 1].time)) violation(`TIME: not monotonic at height ${i + 1}`);
      });
      for (const a of node.consensus.alarms()) if (/refused to sign|ledger refused/.test(a.message)) violation(`${node.name} alarm: ${a.message}`);
    }
    return sim.violations;
  };
  return sim;
}
export { evidenceId };

// ---------------------------------------------------------------------------
// Seeded random fault scenarios
// ---------------------------------------------------------------------------
const pick = (rng, list) => list[Math.floor(rng() * list.length)];
/**
 * One seeded run with a random mix of: message delay, loss, duplication, a
 * partition that heals, a crash at a random write-ahead-log append (record
 * lost or durable) with restart, a node killed and restarted, and up to f
 * Byzantine validators with random strategies. After 40 s of virtual time
 * the network is healthy again (Byzantine nodes stay Byzantine); the run
 * then has until 600 s to commit every submitted valid transaction on every
 * honest node (liveness).
 */
export async function runRandomScenario({ seed, n, maxByzantine = Math.floor((n - 1) / 3), verifyMs = 300, strategies = BYZANTINE, quiet = false, transport = "sim" }) {
  const plan = seededRng(seed * 7919 + n),
    byzantine = {},
    byzCount = quiet ? 0 : Math.floor(plan() * (maxByzantine + 1));
  while (Object.keys(byzantine).length < byzCount) byzantine[Math.floor(plan() * n)] = pick(plan, strategies);
  const loss = quiet ? 0 : pick(plan, [0, 0, 0.03, 0.1, 0.25]),
    delay = quiet ? [5, 60] : pick(plan, [[1, 40], [5, 200], [20, 700]]),
    duplicate = quiet ? 0 : pick(plan, [0, 0, 0.15]);
  const sim = createSimulation({ seed, n, byzantine, delay, loss, duplicate, verifyMs, transport });
  const start = sim.clock.now(),
    at = (ms, fn) => sim.clock.setTimeout(fn, ms),
    honest = sim.honest(),
    description = { seed, n, byzantine, loss, delay, duplicate, faults: [] };
  for (const node of sim.nodes) sim.boot(node);
  const transactions = Array.from({ length: 3 + Math.floor(plan() * 6) }, (_, i) => simTransaction(`tx-${seed}-${i}`));
  for (const t of transactions) at(Math.floor(plan() * 12_000), () => sim.submit(t));
  // Transactions that do not verify are offered too; they must never be committed.
  for (let i = 0; i < 2; i++) at(Math.floor(plan() * 12_000), () => sim.submit(simTransaction(`bad-${seed}-${i}`), { resubmitMs: 0 }));
  if (!quiet && plan() < 0.5) {
    const names = sim.nodes.map((node) => node.name).sort(() => plan() - 0.5),
      cut = 1 + Math.floor(plan() * (names.length - 1)),
      from = Math.floor(plan() * 8_000),
      length = 2_000 + Math.floor(plan() * 20_000);
    description.faults.push(`partition ${cut}/${names.length - cut} from ${from} for ${length}`);
    at(from, () => sim.network.partition(names.slice(0, cut), names.slice(cut)));
    at(from + length, () => sim.network.heal());
  }
  if (!quiet && plan() < 0.5) {
    const node = pick(plan, honest),
      crashAt = 1 + Math.floor(plan() * 14),
      crashMode = plan() < 0.5 ? "lost" : "durable",
      restartAfterMs = 300 + Math.floor(plan() * 9_000);
    description.faults.push(`${node.name} crashes at append ${crashAt} (${crashMode}), back after ${restartAfterMs}`);
    sim.kill(node);
    sim.boot(node, { crashAt, crashMode, restartAfterMs });
  }
  if (!quiet && plan() < 0.3) {
    const node = pick(plan, honest),
      from = Math.floor(plan() * 10_000),
      length = 500 + Math.floor(plan() * 15_000);
    description.faults.push(`${node.name} killed at ${from} for ${length}`);
    at(from, () => node.up && sim.kill(node));
    at(from + length, () => !node.up && !node.consensus.fatalError && sim.boot(node));
  }
  // After 40 s the network is healthy (no loss, modest delay); Byzantine nodes stay Byzantine.
  at(40_000, () => {
    sim.network.heal();
    sim.network.setLoss(0);
    sim.network.setDelay([5, 60]);
  });
  const live = await sim.scheduler.run({ until: start + 600_000, stop: () => sim.clock.now() - start > 40_000 && honest.every((node) => node.up) && sim.settled(transactions) });
  const violations = sim.check().slice();
  if (!live || honest.some((node) => !node.up))
    violations.push(
      `seed ${seed}: LIVENESS: not every transaction committed on every honest node within 600 s (up ${sim.nodes.map((x) => x.up)}, heights ${sim.nodes.map((x) => x.app.height())}, steps ${sim.nodes.map((x) => `${x.consensus.core.round}/${x.consensus.core.step}`)})`,
    );
  return {
    description,
    violations,
    heights: honest.map((node) => node.app.height()),
    latencies: transactions.map((t) => sim.committedAt.get(t.id) - sim.submittedAt.get(t.id)).filter(Number.isFinite),
    events: sim.scheduler.events,
    crashes: sim.crashes,
    evidence: Math.max(...honest.map((node) => node.app.offences.size)),
    sim,
  };
}

// ---------------------------------------------------------------------------
// Governance helper: a validator-set update signed by the current set's governance keys
// ---------------------------------------------------------------------------
/**
 * @param sim       a simulation
 * @param app       any honest node's app (for the current set and height)
 * @param members   the keys (from sim.keys) of the NEW set
 * @param options.effectiveHeight  default: next height + setUpdateDelay
 * @param options.approvers        keys whose governance keys sign (default: all current members)
 */
export function simSetUpdate(sim, app, members, { effectiveHeight = null, approvers = null } = {}) {
  const height = app.height() + 1,
    { set, binding } = app.validatorSet(height),
    payload = makeSetUpdatePayload({
      chainId: sim.chainId,
      genesisHash: sim.genesisHash,
      previousSetHash: binding.setHash,
      validators: members.map((k) => ({ consensusKey: k.consensusKey, governanceKey: k.governanceKey, power: 1 })),
      effectiveHeight: effectiveHeight ?? height + sim.params.setUpdateDelay,
    }),
    current = new Set(set.validators.map((v) => v.consensusKey)),
    approvals = set.validators
      .map((v, index) => ({ index, key: sim.keys.find((k) => k.consensusKey === v.consensusKey) }))
      .filter(({ key }) => (approvers ?? sim.keys).includes(key))
      .map(({ index, key }) => approveSetUpdate(simCrypto, payload, index, key.governanceSecretKey)),
    joins = members
      .filter((k) => !current.has(k.consensusKey))
      .map((k) => joinSetUpdate(simCrypto, payload, k.consensusKey, k.secretKey, k.governanceSecretKey));
  return { payload, approvals, joins };
}
