// Transaction relay and sender privacy: what a transaction's first holder reveals.
//
// Real relay layer (js/p2p-core.mjs) and real consensus node (js/consensus-node.mjs) on the
// P2P layer's in-memory network, virtual time, seeded. Synthetic ledger with 0.3 s
// "verification", NON-CRYPTOGRAPHIC signature stand-in, no sockets, no disk, no proofs.
//
// Rules under test (docs/chain/p2p.md section 7):
//   1. a waiting transaction is RE-ROUTED on the stem (another stem peer), never announced
//      openly by the node that holds it first;
//   2. every node on the stem path arms the same randomized fail-safe (20 s + Exp(20 s));
//   3. a stem that loops back is passed on to a peer that has not had it, and the node that
//      has nobody left ends the stem: origin and relays follow one rule;
//   4. liveness in the normal case does not use the open fail-safe.
//
// What is measured is stated with each test. None of this is anonymity: the first stem peer
// receives the transaction from its origin, and a global observer sees everything.
import test from "node:test";
import assert from "node:assert/strict";
import { createMemoryNetwork } from "../js/p2p.mjs";
import { KIND, decode } from "../js/p2p-wire.mjs";
import { P2P_DEFAULTS } from "../js/p2p-core.mjs";
import { NODE_DEFAULTS } from "../js/consensus-node.mjs";
import { DEFAULT_CONSENSUS_PARAMS } from "../js/consensus-types.mjs";
import { createSimulation, simTransaction, seededRng } from "./helpers/consensus-sim.mjs";
import { CHAIN, GENESIS, addrOf, bytes } from "./p2p-harness.mjs";

const OPEN = [KIND.HAVE, KIND.MSG],
  stats = (values) => {
    const sorted = [...values].sort((a, b) => a - b);
    return { n: sorted.length, median: sorted[sorted.length >> 1], p95: sorted[Math.floor(sorted.length * 0.95)], max: sorted.at(-1) };
  },
  pct = (x) => `${(100 * x).toFixed(1)} %`;

/**
 * One transaction on a network of 4 validators and 1 follower (all honest, full mesh, 5-60 ms
 * links), handed to one validator. Returns who put what on the wire for it, and when.
 */
async function oneTransaction(seed, { nodeOptions = {}, p2pLimits = null } = {}) {
  const frames = [],
    names = new Map();
  let sim = null;
  sim = createSimulation({
    seed,
    n: 4,
    observers: 1,
    transport: "p2p",
    delay: [5, 60],
    nodeOptions: { statusIntervalMs: NODE_DEFAULTS.statusIntervalMs, txGossipIntervalMs: NODE_DEFAULTS.txGossipIntervalMs, ...nodeOptions },
    params: { ...DEFAULT_CONSENSUS_PARAMS },
    ...(p2pLimits ? { p2pLimits } : {}),
    tap(from, to, raw) {
      let m;
      try {
        m = decode(raw);
      } catch {
        return;
      }
      if (m.topic === "tx" && (m.kind === KIND.STEM || OPEN.includes(m.kind))) frames.push({ from, to, kind: m.kind, at: sim.clock.now() });
    },
  });
  for (const node of sim.nodes) sim.boot(node);
  await sim.scheduler.run({ until: sim.clock.now() + 10_000 });
  for (const [name, id] of sim.rawIds) names.set(id, name);
  const rng = seededRng(seed * 7919 + 1),
    validators = sim.nodes.filter((node) => node.key),
    origin = validators[Math.floor(rng() * validators.length)],
    others = sim.nodes.filter((node) => node !== origin),
    spy = others[Math.floor(rng() * others.length)],
    tx = simTransaction(`dandelion-${seed}`);
  frames.length = 0;
  const started = sim.clock.now();
  sim.submit(tx, { to: [origin.index], resubmitMs: 0 });
  await sim.scheduler.run({ until: started + 240_000, stop: () => sim.settled([tx]) });
  const committed = sim.settled([tx]) ? sim.clock.now() - started : null;
  await sim.scheduler.run({ until: sim.clock.now() + 3_000 });
  const seen = frames.map((f) => ({ ...f, from: names.get(f.from), to: names.get(f.to), at: f.at - started })),
    open = seen.filter((f) => OPEN.includes(f.kind)),
    firstOpen = open[0] ?? null,
    // Open frames the origin sent before anybody else had announced the transaction openly.
    originFirst = firstOpen !== null && firstOpen.from === origin.name,
    toSpy = seen.find((f) => f.to === spy.name) ?? null;
  for (const node of sim.nodes) {
    node.consensus.stop();
    node.p2p.stop();
  }
  return {
    violations: sim.check(),
    committed,
    origin: origin.name,
    spy: spy.name,
    stemHops: seen.filter((f) => f.kind === KIND.STEM).length,
    fluffer: firstOpen?.from ?? null,
    fluffAt: firstOpen?.at ?? null,
    originFirst,
    // Whether the stem had come back to the origin before it announced anything openly.
    stemReturned: firstOpen !== null && seen.some((f) => f.kind === KIND.STEM && f.to === origin.name && f.at <= firstOpen.at),
    // The first-spy estimate: "whoever gave it to me first made it".
    spyGuess: toSpy?.from ?? null,
    spyFirstKind: toSpy ? (toSpy.kind === KIND.STEM ? "stem" : "open") : null,
  };
}

test("all-honest network: a transaction commits without the open fail-safe and without its origin announcing it on its own; the fluff starts at the origin only when the stem has returned to it, less often than at a relay", async (t) => {
  const RUNS = Number(process.env.LATHEN_DANDELION_RUNS ?? 300),
    runs = [];
  for (let seed = 1; seed <= RUNS; seed++) runs.push(await oneTransaction(seed, process.env.LATHEN_DANDELION_LIMITS ? { p2pLimits: JSON.parse(process.env.LATHEN_DANDELION_LIMITS) } : {}));
  for (const run of runs) assert.deepEqual(run.violations, []);
  assert.ok(runs.every((run) => run.committed !== null), "every transaction commits");
  const latency = stats(runs.map((run) => run.committed)),
    fluffAt = stats(runs.map((run) => run.fluffAt ?? 0)),
    originFirst = runs.filter((run) => run.originFirst).length / RUNS,
    spyRight = runs.filter((run) => run.spyGuess === run.origin).length / RUNS,
    onStem = runs.filter((run) => run.spyFirstKind === "stem"),
    spyRightOnStem = onStem.filter((run) => run.spyGuess === run.origin).length / Math.max(1, onStem.length),
    offStem = runs.filter((run) => run.spyFirstKind === "open"),
    spyRightOffStem = offStem.filter((run) => run.spyGuess === run.origin).length / Math.max(1, offStem.length),
    hops = stats(runs.map((run) => run.stemHops)),
    slowest = Math.max(...runs.map((run) => run.committed));
  t.diagnostic(
    `${RUNS} seeded runs, 4 validators + 1 follower, default timeouts (propose ${DEFAULT_CONSENSUS_PARAMS.timeoutProposeMs} ms, re-route ${NODE_DEFAULTS.txGossipIntervalMs} ms, fail-safe ${P2P_DEFAULTS.stemEmbargoMs} ms + Exp(${P2P_DEFAULTS.stemEmbargoJitterMs} ms)), 0.3 s verification, 5-60 ms links`,
  );
  t.diagnostic(`commit latency (submit -> committed on every node): median ${latency.median} ms, p95 ${latency.p95} ms, max ${latency.max} ms`);
  t.diagnostic(`stem hops per transaction: median ${hops.median}, max ${hops.max}; first open announcement after median ${fluffAt.median} ms, max ${fluffAt.max} ms`);
  t.diagnostic(`the node that starts the fluff is the origin in ${pct(originFirst)} of runs (a uniform guess among the 4 nodes that are not the observer: 25.0 %)`);
  t.diagnostic(
    `first-spy estimate by ONE observing neighbour ("who gave it to me first made it"): right in ${pct(spyRight)} of runs; ${onStem.length} runs where the observer was on the stem: ${pct(spyRightOnStem)}; ${offStem.length} runs where it only saw the fluff: ${pct(spyRightOffStem)}`,
  );
  // 4. Liveness without the open fail-safe: everything commits well inside its fixed part,
  //    and the first open announcement is made long before any fail-safe timer can fire.
  assert.ok(slowest < P2P_DEFAULTS.stemEmbargoMs, `slowest commit ${slowest} ms`);
  assert.ok(fluffAt.max < P2P_DEFAULTS.stemEmbargoMs, `latest first announcement ${fluffAt.max} ms`);
  assert.ok(latency.median < DEFAULT_CONSENSUS_PARAMS.timeoutProposeMs, `median ${latency.median} ms: no round is lost in the usual case`);
  // 1./3. The origin never announces its transaction openly by itself: when the fluff starts
  // at the origin, the stem had come back to it and it had no peer left to hand it to (the rule
  // every relay follows). That happens less often than a uniform guess would name the origin.
  for (const run of runs) if (run.originFirst) assert.ok(run.stemReturned, "the origin announced openly without the stem having returned to it");
  assert.ok(originFirst <= 0.25, `origin starts the fluff in ${pct(originFirst)} of runs`);
  // An observer that only sees the fluff does no better than a uniform guess (25 %), within
  // the sampling error of these runs (about 80 of the 300; two standard deviations are 10 points).
  // It is not exactly 25 %: every node that holds the transaction on the stem repeats the first
  // announcement it hears, and the origin is always one of them.
  assert.ok(spyRightOffStem <= 0.35, `first-spy estimate from the fluff alone: ${pct(spyRightOffStem)}`);
  // Overall the estimate is right when the observer happens to be the origin's own stem peer:
  // that is not hidden (docs/chain/p2p.md 7). Bound: it stays clearly below one half.
  assert.ok(spyRight < 0.45, `first-spy estimate overall: ${pct(spyRight)}`);
});

test("a stem peer that swallows transactions is routed around: the waiting transaction goes to another stem peer, nothing is announced openly by its holder, and the swallowing peer is replaced", async (t) => {
  const base = { chainId: CHAIN, genesisHash: GENESIS },
    SEEDS = 40;
  let worst = 0,
    byOrigin = 0;
  for (let seed = 1; seed <= SEEDS; seed++) {
    const frames = [];
    const net = createMemoryNetwork({ virtualTime: true, seed, tap: (from, to, raw) => frames.push({ from, to, at: net.clock.now(), ...decode(raw) }) });
    t.after(() => net.stopAll());
    // Four listening nodes; the origin dials all of them (four outbound peers).
    const others = [];
    for (let i = 0; i < 4; i++) others.push(await net.createP2P({ listen: { port: 0 }, seeds: others.map(addrOf), ...base, limits: { stemFluffProbability: 0 } }).start());
    const origin = await net.createP2P({ seeds: others.map(addrOf), ...base, limits: { stemFluffProbability: 0 } }).start();
    await net.advance(6_000);
    assert.equal(origin.peers().length, 4);
    const got = new Map(others.map((node) => [node.id, []]));
    origin.subscribe("tx", () => "accept");
    for (const node of others) node.subscribe("tx", (m, peer, meta) => (got.get(node.id).push(meta.stem ? "stem" : "open"), node.hole ? "ignore" : "accept"));
    frames.length = 0;
    const payload = bytes(300, seed),
      first = () => frames.filter((f) => f.from === origin.id && f.kind === KIND.STEM).map((f) => f.to);
    // Whoever the origin's stem peer is, it swallows what it is given.
    origin.publish("tx", bytes(64, 100 + seed));
    await net.advance(10);
    const hole = others.find((node) => node.id === first()[0]);
    hole.hole = true;
    await net.advance(30_000 + 200_000); // the probe transaction runs its course
    frames.length = 0;
    for (const list of got.values()) list.length = 0;
    origin.publish("tx", payload);
    await net.advance(3_000);
    assert.deepEqual(first(), [hole.id], "one stem hop, into the hole");
    assert.equal(frames.filter((f) => OPEN.includes(f.kind)).length, 0, "nothing is public");
    // The holders still wait: every 3 s each node that has the transaction re-routes it, as the
    // consensus node does for what is in its pool. The origin's second stem peer is another
    // one. (A later hop may lead into the hole again; then the next re-route finds a way.)
    const published = net.clock.now();
    let rounds = 0;
    const open = () => frames.filter((f) => OPEN.includes(f.kind));
    while (open().length === 0 && rounds < 5) {
      rounds++;
      origin.publish("tx", payload, { reroute: true });
      for (const node of others) if (!node.hole && got.get(node.id).length > 0) node.publish("tx", payload, { reroute: true });
      await net.advance(3_000);
    }
    const targets = first();
    assert.ok(targets.length >= 2 && targets[1] !== hole.id, "the origin's second stem hop goes to another peer");
    assert.equal(new Set(targets).size, targets.length, "never twice to the same peer");
    assert.ok(open().length > 0, "a re-routed path reached the fluff phase");
    assert.ok(open()[0].at - published < P2P_DEFAULTS.stemEmbargoMs, `after ${rounds} re-route round(s), before any fail-safe timer`);
    worst = Math.max(worst, rounds);
    if (open()[0].from === origin.id) byOrigin++;
    await net.advance(2_000);
    for (const node of others) if (node !== hole) assert.ok(got.get(node.id).length >= 1, "every other node has it");
    assert.equal(origin.stats().stemPool, 0, "seeing it in gossip cancelled the origin's fail-safe");
    // The swallowing peer was replaced as stem peer: the next transaction does not go to it.
    frames.length = 0;
    origin.publish("tx", bytes(301, seed));
    await net.advance(2_000);
    assert.notEqual(first()[0], hole.id);
    await net.stopAll();
  }
  t.diagnostic(`${SEEDS} seeded runs, 5 nodes, the origin's stem peer swallows everything: public after at most ${worst} re-route round(s) of 3 s; the fluff started at the origin in ${byOrigin} of ${SEEDS} runs (it does when the stem returns to it and it has nobody left to hand it to)`);
  assert.ok(byOrigin / SEEDS <= 0.25, "the origin is not the usual node to start the fluff");
});

test("fail-safe: when every stem path is swallowed, the node that finally announces openly is not predictably the origin, and never does so before the fixed part of the embargo", async (t) => {
  // A line origin -> relay -> hole. The hole swallows; neither origin nor relay has another
  // peer to re-route to. Both hold the transaction on the stem with their own timers.
  const base = { chainId: CHAIN, genesisHash: GENESIS },
    RUNS = 400;
  let originFirst = 0,
    earliest = Infinity;
  for (let seed = 1; seed <= RUNS; seed++) {
    const frames = [];
    const net = createMemoryNetwork({ virtualTime: true, seed, tap: (from, to, raw) => frames.push({ from, at: net.clock.now(), kind: raw[0] }) });
    const hole = await net.createP2P({ listen: { port: 0 }, ...base, limits: { maxOutbound: 0 } }).start(),
      relay = await net.createP2P({ listen: { port: 0 }, seeds: [addrOf(hole)], ...base, limits: { maxOutbound: 1, stemFluffProbability: 0 } }).start(),
      origin = await net.createP2P({ listen: { port: 0 }, seeds: [addrOf(relay)], ...base, limits: { maxOutbound: 1, stemFluffProbability: 0 } }).start();
    await net.advance(5_000);
    hole.subscribe("tx", () => "ignore");
    relay.subscribe("tx", () => "accept");
    origin.subscribe("tx", () => "accept");
    frames.length = 0;
    const start = net.clock.now();
    origin.publish("tx", bytes(200, seed));
    await net.advance(5_000);
    origin.publish("tx", bytes(200, seed), { reroute: true }); // no other stem peer: nothing is sent
    await net.advance(300_000);
    const open = frames.filter((f) => OPEN.includes(f.kind));
    assert.ok(open.length > 0);
    if (open[0].from === origin.id) originFirst++;
    earliest = Math.min(earliest, open[0].at - start);
    await net.stopAll();
  }
  t.diagnostic(`${RUNS} seeded runs, two holders (origin and one relay): the origin is the first to announce openly in ${pct(originFirst / RUNS)} (indistinguishable would be 50 %); earliest open announcement after ${Math.round(earliest)} ms`);
  assert.ok(earliest >= P2P_DEFAULTS.stemEmbargoMs, `never before ${P2P_DEFAULTS.stemEmbargoMs} ms`);
  // Binomial(400, 0.5): three standard deviations are 7.5 points.
  assert.ok(Math.abs(originFirst / RUNS - 0.5) < 0.08, `origin first in ${pct(originFirst / RUNS)}`);
});

test("defaults: the re-route interval is below the propose timeout and the fail-safe floor is above three rounds", () => {
  const p = DEFAULT_CONSENSUS_PARAMS;
  assert.ok(NODE_DEFAULTS.txGossipIntervalMs < p.timeoutProposeMs);
  const threeRounds = [0, 1, 2].reduce((sum, r) => sum + p.timeoutProposeMs + r * p.timeoutProposeDeltaMs, 0);
  assert.ok(P2P_DEFAULTS.stemEmbargoMs > threeRounds, `${P2P_DEFAULTS.stemEmbargoMs} > ${threeRounds}`);
  assert.ok(P2P_DEFAULTS.stemEmbargoJitterMs >= 10_000, "the random part is tens of seconds, not a tie-breaker");
});
