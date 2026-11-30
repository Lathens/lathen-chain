// Lathen BFT v1: the pure consensus core, driven by hand.
//
// No network, no clock, no disk: every test feeds events to ONE core and
// inspects the effects it returns. Signatures here use `simCrypto`, a keyed
// hash that IS NOT CRYPTOGRAPHIC (tests/helpers/consensus-sim.mjs); the rules
// under test (locking, proof-of-lock, quorums, never signing twice, recovery
// from the write-ahead log, bounds) do not depend on the signature scheme.
import test from "node:test";
import assert from "node:assert/strict";
import { ConsensusCore } from "../js/consensus-core.mjs";
import {
  DEFAULT_CONSENSUS_PARAMS,
  makeValidatorSet,
  makeBinding,
  sortValidatorEntries,
  signMessage,
  proposerIndex,
  verifyEvidence,
  verifyCertificate,
} from "../js/consensus-types.mjs";
import { simCrypto, simKeys } from "./helpers/consensus-sim.mjs";

const CHAIN = "c1".repeat(32),
  GENESIS = "9e".repeat(64),
  H = 5; // proposer(H, r) = (5 + r) % 4 -> rounds 0,1,2,3 are led by 1,2,3,0
const id = (label) => Buffer.from(label.padEnd(32, ".")).toString("hex");
const blockOf = (label) => ({ height: H, commitment: id(label), label });

function setup({ n = 4, me = 0, power = null } = {}) {
  const keys = simKeys(n),
    set = makeValidatorSet(
      sortValidatorEntries(keys.map((k, i) => ({ consensusKey: k.consensusKey, governanceKey: k.governanceKey, power: power?.[i] ?? 1 }))),
      { publicKeyBytes: simCrypto.publicKeyBytes },
    ),
    ordered = set.validators.map((v) => keys.find((k) => k.consensusKey === v.consensusKey)),
    binding = makeBinding(CHAIN, GENESIS, set),
    signer = me === null ? null : { consensusKey: ordered[me].consensusKey, secretKey: ordered[me].secretKey },
    make = () => new ConsensusCore({ chainId: CHAIN, genesisHash: GENESIS, params: DEFAULT_CONSENSUS_PARAMS, signer, crypto: simCrypto }),
    core = make(),
    sign = (index, fields) => signMessage(simCrypto, binding, ordered[index].secretKey, { height: H, validator: index, ...fields }),
    vote = (index, type, round, blockId) => ({ k: "vote", ...sign(index, { type, round, blockId }) }),
    proposal = (round, block, validRound = -1, by = proposerIndex(set, H, round)) => ({
      k: "proposal",
      ...sign(by, { type: "proposal", round, blockId: block.commitment, validRound }),
      block,
    });
  const log = [];
  const send = (event) => {
    const fx = core.handle(event);
    log.push(...fx);
    return fx;
  };
  return {
    keys,
    set,
    ordered,
    binding,
    core,
    make,
    sign,
    vote,
    proposal,
    log,
    send,
    msg: (message) => send({ type: "message", message }),
    verdict: (message) => (send({ type: "message", message }), core.verdict),
    begin: (options = {}) => {
      const fx = core.begin({ height: H, set, ...options });
      log.push(...fx);
      return fx;
    },
    validated: (label, valid = true) => send({ type: "validated", height: H, blockId: id(label), valid }),
    timeout: (step, round) => send({ type: "timeout", height: H, round, step }),
  };
}
const sent = (fx, type) => fx.filter((e) => e.type === "broadcast" && e.message.type === type).map((e) => e.message);
const kinds = (fx) => fx.map((e) => (e.type === "broadcast" ? `broadcast:${e.message.type}` : e.type));

test("core: no empty blocks — idle until there is work, a valid round-0 proposal, or f + 1 validators are active", () => {
  const s = setup();
  assert.deepEqual(s.begin(), [], "no timer, no message: the validator waits");
  assert.equal(s.core.status().step, "idle");
  assert.deepEqual(s.timeout("propose", 0), []);
  // An INVALID round-0 proposal does not start a round (its proposer could be Byzantine).
  s.msg(s.proposal(0, blockOf("bad")));
  s.validated("bad", false);
  assert.equal(s.core.status().step, "idle");
  // A second validator with a message: f + 1 = 2, so at least one honest validator has work.
  const fx = s.msg(s.vote(3, "prevote", 0, null));
  assert.equal(s.core.status().step, "prevote", "round 0 started, and the invalid proposal is prevoted nil at once");
  assert.deepEqual(sent(fx, "prevote").map((m) => m.blockId), [null]);
  // One validator's votes alone never start a round.
  const lone = setup();
  lone.begin();
  for (let round = 0; round < 5; round++) lone.msg(lone.vote(2, "prevote", round, null));
  assert.equal(lone.core.status().step, "idle");

  // Work (a pooled transaction) starts round 0; a non-proposer only sets the propose timeout.
  const w = setup();
  w.begin();
  assert.deepEqual(kinds(w.send({ type: "work", available: true })), ["timer"]);
  assert.equal(w.core.status().round, 0);
  // A valid round-0 proposal starts the round and is prevoted.
  const p = setup();
  p.begin();
  assert.deepEqual(kinds(p.msg(p.proposal(0, blockOf("x")))), ["validate"]);
  assert.deepEqual(kinds(p.validated("x")), ["timer", "wal", "broadcast:prevote"]);
});

test("core: the proposer builds, signs and logs before it sends; one height from proposal to commit", () => {
  const s = setup({ me: 1 }); // validator 1 leads round 0 of height 5
  s.begin();
  assert.deepEqual(kinds(s.send({ type: "work", available: true })), ["timer", "build"]);
  const block = blockOf("mine"),
    fx = s.send({ type: "built", height: H, round: 0, block });
  // Proposal then prevote; each signature is logged BEFORE it is broadcast.
  assert.deepEqual(kinds(fx), ["wal", "broadcast:proposal", "wal", "broadcast:prevote"]);
  assert.equal(fx[0].record.message.type, "proposal");
  assert.deepEqual(fx[0].record.block, block, "the proposed block is in the log, so it can be re-sent after a crash");
  assert.equal(fx[1].message.block, block);
  // Two more prevotes: quorum (3 of 4) -> lock and precommit.
  s.msg(s.vote(0, "prevote", 0, block.commitment));
  const lock = s.msg(s.vote(2, "prevote", 0, block.commitment));
  assert.deepEqual(kinds(lock), ["timer", "wal", "broadcast:precommit"]);
  assert.deepEqual(lock[1].record.block, block, "the locked block is logged with the precommit");
  assert.deepEqual([s.core.status().lockedRound, s.core.status().lockedBlockId], [0, block.commitment]);
  // Two more precommits: decided, with a certificate of all three.
  s.msg(s.vote(0, "precommit", 0, block.commitment));
  const done = s.msg(s.vote(3, "precommit", 0, block.commitment)),
    commit = done.find((e) => e.type === "commit");
  assert.equal(commit.block, block);
  assert.deepEqual(commit.certificate.signers, [0, 1, 3]);
  assert.equal(verifyCertificate(simCrypto, s.binding, s.set, commit.certificate, { height: H, blockId: block.commitment }).power, 3);
  assert.equal(s.core.status().step, "decided");
  // Nothing more is signed at a decided height.
  assert.deepEqual(s.timeout("precommit", 0), []);
  // In every effect list a "wal" precedes the broadcast of the same message.
  const logged = new Set();
  for (const e of s.log) {
    if (e.type === "wal") logged.add(e.record.message.signature);
    if (e.type === "broadcast") assert.ok(logged.has(e.message.signature), "a message was sent before it was logged");
  }
});

test("core: locking and proof-of-lock — a locked validator refuses another block until a later prevote quorum justifies it", () => {
  const s = setup({ me: 0 }),
    X = blockOf("x"),
    Y = blockOf("y");
  s.begin({ work: true });
  // Round 0: X proposed and valid; we prevote X; quorum of prevotes -> lock X, precommit X.
  s.msg(s.proposal(0, X));
  assert.deepEqual(sent(s.validated("x"), "prevote").map((m) => m.blockId), [X.commitment]);
  s.msg(s.vote(1, "prevote", 0, X.commitment));
  assert.deepEqual(sent(s.msg(s.vote(2, "prevote", 0, X.commitment)), "precommit").map((m) => m.blockId), [X.commitment]);
  // The others precommit nil (they did not see the quorum): no decision; next round after the timeout.
  s.msg(s.vote(1, "precommit", 0, null));
  assert.deepEqual(kinds(s.msg(s.vote(2, "precommit", 0, null))), ["timer"]);
  s.timeout("precommit", 0);
  assert.equal(s.core.status().round, 1);
  // Round 1: a FRESH proposal Y. Locked on X -> prevote nil, whatever Y's validity.
  s.msg(s.proposal(1, Y));
  assert.deepEqual(sent(s.validated("y"), "prevote").map((m) => m.blockId), [null]);
  // Only two prevotes for Y reach us in round 1: no quorum, so the lock on X stands.
  for (const i of [1, 2]) s.msg(s.vote(i, "prevote", 1, Y.commitment));
  assert.deepEqual([s.core.status().lockedRound, s.core.status().lockedBlockId], [0, X.commitment], "still locked on X");
  assert.deepEqual(sent(s.timeout("prevote", 1), "precommit").map((m) => m.blockId), [null]);
  for (const i of [1, 2]) s.msg(s.vote(i, "precommit", 1, null));
  s.timeout("precommit", 1);
  assert.equal(s.core.status().round, 2);
  // Round 2: Y re-proposed WITH a claimed proof of lock (validRound 1). We hold only two round-1
  // prevotes for Y: no prevote yet.
  assert.deepEqual(sent(s.msg(s.proposal(2, Y, 1)), "prevote"), []);
  // The third round-1 prevote arrives: the quorum of round 1 is newer than our lock of round 0 -> prevote Y.
  assert.deepEqual(sent(s.msg(s.vote(3, "prevote", 1, Y.commitment)), "prevote").map((m) => m.blockId), [Y.commitment]);
  // A prevote quorum for Y in the CURRENT round then moves the lock to Y (and we precommit Y).
  s.msg(s.vote(1, "prevote", 2, Y.commitment));
  assert.deepEqual(sent(s.msg(s.vote(2, "prevote", 2, Y.commitment)), "precommit").map((m) => m.blockId), [Y.commitment]);
  assert.deepEqual([s.core.status().lockedRound, s.core.status().lockedBlockId], [2, Y.commitment]);
  // No decision in round 2 either. We lead round 3: we re-propose OUR valid block Y with its
  // proof-of-lock round, never a new block.
  for (const i of [1, 2]) s.msg(s.vote(i, "precommit", 2, null));
  const mine = sent(s.timeout("precommit", 2), "proposal");
  assert.deepEqual(mine.map((m) => [m.round, m.blockId, m.validRound]), [[3, Y.commitment, 2]]);
  // A re-proposal whose proof of lock is OLDER than the lock is refused (locked Y@2; X@0 comes back in round 4).
  for (const i of [1, 2]) s.msg(s.vote(i, "precommit", 3, null));
  s.timeout("precommit", 3);
  assert.equal(s.core.status().round, 4);
  assert.deepEqual(sent(s.msg(s.proposal(4, X, 0)), "prevote").map((m) => m.blockId), [null]);
  // A re-proposal whose claimed prevote quorum we have NOT seen gets no prevote before the timeout.
  const t = setup({ me: 0 });
  t.begin({ work: true });
  t.msg(t.proposal(0, X));
  t.validated("x");
  for (const i of [1, 2]) t.msg(t.vote(i, "prevote", 0, X.commitment));
  for (const i of [1, 2]) t.msg(t.vote(i, "precommit", 0, null));
  t.timeout("precommit", 0);
  t.msg(t.proposal(1, Y, 0)); // claims a round-0 quorum for Y: there was none
  assert.deepEqual(sent(t.validated("y"), "prevote"), []);
  assert.deepEqual(sent(t.timeout("propose", 1), "prevote").map((m) => m.blockId), [null]);
});

test("core: never two different signatures for one step — in memory and across a restart from the log", () => {
  const s = setup({ me: 0 }),
    X = blockOf("x"),
    Z = blockOf("z");
  s.begin({ work: true });
  s.msg(s.proposal(0, X));
  s.validated("x");
  for (const i of [1, 2]) s.msg(s.vote(i, "prevote", 0, X.commitment));
  const records = s.log.filter((e) => e.type === "wal").map((e) => structuredClone(e.record));
  assert.deepEqual(records.map((r) => r.message.type), ["prevote", "precommit"]);
  const before = s.log.filter((e) => e.type === "broadcast").map((e) => e.message.signature);
  // ---- crash; restart with the log ----
  const again = s.make(),
    fx = again.begin({ height: H, set: s.set, records });
  assert.deepEqual(again.status(), { height: H, round: 0, step: "precommit", validator: 0, lockedRound: 0, lockedBlockId: X.commitment, validRound: 0 });
  assert.deepEqual(sent(fx, "prevote").concat(sent(fx, "precommit")).map((m) => m.signature), before, "the SAME messages are re-sent");
  assert.ok(!fx.some((e) => e.type === "wal"), "nothing new is signed on restart");
  // The restarted validator sees a different proposal for the round it already voted in: no new vote.
  const send = (message) => again.handle({ type: "message", message });
  // (round 0's proposer equivocates and now shows Z)
  assert.deepEqual(kinds(send(s.proposal(0, Z))).filter((k) => k.startsWith("broadcast") || k === "wal"), []);
  again.handle({ type: "validated", height: H, blockId: Z.commitment, valid: true });
  assert.equal(again.status().lockedBlockId, X.commitment);
  // Restart with only the prevote logged (crash before the precommit was durable): step is prevote,
  // and it can still precommit - once.
  const partial = s.make();
  partial.begin({ height: H, set: s.set, records: records.slice(0, 1) });
  assert.equal(partial.status().step, "prevote");
  assert.equal(partial.status().lockedRound, -1);
  // A log of another validator, or one holding two messages for a step, is refused outright.
  const foreign = setup({ me: 1 });
  assert.throws(() => foreign.core.begin({ height: H, set: s.set, records }), /different validator/);
  assert.throws(() => s.make().begin({ height: H, set: s.set, records: [records[0], records[0]] }), /two messages for one step/);
  // canSign: false (signing state cannot vouch for the height) -> observer, signs nothing.
  const mute = s.make();
  mute.begin({ height: H, set: s.set, canSign: false, work: true });
  mute.handle({ type: "message", message: s.proposal(0, X) });
  assert.deepEqual(kinds(mute.handle({ type: "validated", height: H, blockId: X.commitment, valid: true })).filter((k) => k !== "timer"), []);
  assert.equal(mute.status().validator, -1);
});

test("core: what is refused — wrong proposer, bad signature, wrong block, malformed, other heights", () => {
  const s = setup({ me: 0 }),
    X = blockOf("x");
  s.begin({ work: true });
  assert.equal(s.verdict(s.proposal(0, X, -1, 2)), "reject", "validator 2 does not lead round 0");
  assert.equal(s.verdict({ ...s.proposal(0, X), block: blockOf("other") }), "reject", "block does not match the signed id");
  assert.equal(s.verdict({ ...s.proposal(0, X), block: { ...X, height: H + 1 } }), "reject");
  const good = s.vote(1, "prevote", 0, X.commitment);
  assert.equal(s.verdict({ ...good, blockId: id("y") }), "reject", "signature does not cover this block");
  assert.equal(s.verdict({ ...good, validator: 2 }), "reject");
  assert.equal(s.verdict({ ...good, extra: 1 }), "reject");
  assert.equal(s.verdict({ ...good, block: X }), "reject");
  assert.equal(s.verdict({ ...good, validator: 9 }), "reject");
  assert.equal(s.verdict({ k: "other" }), "reject");
  assert.equal(s.verdict(null), "reject");
  assert.equal(s.verdict(good), "accept");
  assert.equal(s.verdict(good), "ignore", "duplicate");
  assert.equal(s.verdict({ ...good, seq: 7 }), "ignore", "a re-send differs only in the unsigned seq");
  // Lower heights are ignored; the next height is buffered (bounded) and replayed when it starts.
  assert.equal(s.verdict({ ...good, height: H - 1 }), "ignore");
  const next = { k: "vote", ...signMessage(simCrypto, s.binding, s.ordered[1].secretKey, { type: "prevote", height: H + 1, round: 0, blockId: null, validator: 1 }) };
  const fx = s.msg(next);
  assert.deepEqual(kinds(fx), ["ahead"]);
  assert.equal(s.core.future.length, 1);
  for (let i = 0; i < 1000; i++) s.msg({ ...next, seq: i });
  assert.ok(s.core.future.length <= 256, "bounded buffer");
  s.msg({ ...next, height: H + 2 });
  assert.ok(s.core.future.every((m) => m.height === H + 1), "only the next height is buffered");
});

test("core: equivocation — evidence is produced once, and BOTH votes count (needed to prove a lock to others)", () => {
  const s = setup({ me: 0 }),
    X = blockOf("x");
  s.begin({ work: true });
  s.msg(s.proposal(0, X));
  s.validated("x"); // we prevote X
  // Validator 2 equivocates: nil to us first, X later (relayed by a peer).
  assert.equal(s.verdict(s.vote(2, "prevote", 0, null)), "accept");
  const fx = s.msg(s.vote(2, "prevote", 0, X.commitment));
  assert.equal(s.core.verdict, "accept");
  const evidence = fx.find((e) => e.type === "evidence").evidence;
  assert.deepEqual(verifyEvidence(simCrypto, s.binding, s.set, evidence).validator, 2);
  // Quorum for X = us + validator 2's X vote + validator 1: we lock and precommit X.
  assert.deepEqual(sent(s.msg(s.vote(1, "prevote", 0, X.commitment)), "precommit").map((m) => m.blockId), [X.commitment]);
  // The same conflict again yields no second evidence; a third value for an unknown block is not stored.
  assert.ok(!s.msg({ ...s.vote(2, "prevote", 0, null), seq: 1 }).some((e) => e.type === "evidence"));
  assert.equal(s.verdict(s.vote(2, "prevote", 0, id("unknown"))), "ignore");
  // Equivocating proposer: the second proposal for a round is evidence, and is not adopted.
  const dup = s.msg(s.proposal(0, blockOf("twin")));
  assert.equal(dup.find((e) => e.type === "evidence").evidence.a.type, "proposal");
  assert.equal(s.core.blockOf(id("twin")), null);
});

test("core: a decision needs no proposal — precommit quorum from any round, block fetched if missing", () => {
  const s = setup({ me: null }), // an observer
    X = blockOf("x");
  s.begin();
  for (const i of [0, 1]) s.msg(s.vote(i, "precommit", 3, X.commitment));
  const fx = s.msg(s.vote(2, "precommit", 3, X.commitment));
  assert.deepEqual(fx.filter((e) => e.type === "fetchBlock"), [{ type: "fetchBlock", height: H, blockId: X.commitment }]);
  // A block that was not asked for, or for another height, is not taken.
  assert.deepEqual(s.send({ type: "block", height: H, block: blockOf("unasked") }), []);
  const commit = s.send({ type: "block", height: H, block: X }).find((e) => e.type === "commit");
  assert.equal(commit.block, X);
  assert.equal(commit.certificate.round, 3);
  assert.deepEqual(commit.certificate.signers, [0, 1, 2]);
  // Two precommits for X and two for nil decide nothing.
  const t = setup({ me: null });
  t.begin();
  t.msg(t.proposal(0, X));
  for (const i of [0, 1]) t.msg(t.vote(i, "precommit", 0, X.commitment));
  for (const i of [2, 3]) t.msg(t.vote(i, "precommit", 0, null));
  assert.ok(!t.log.some((e) => e.type === "commit"));
});

test("core: round changes — timeouts, f + 1 skip, re-proposal of the valid block, voting power", () => {
  const s = setup({ me: 3 }); // leads round 2 of height 5
  s.begin({ work: true });
  // Nothing arrives: propose timeout -> prevote nil; nil quorum -> precommit nil; precommit timeout -> round 1.
  assert.deepEqual(sent(s.timeout("propose", 0), "prevote").map((m) => m.blockId), [null]);
  assert.deepEqual(s.timeout("propose", 0), [], "a timeout fires once");
  s.msg(s.vote(0, "prevote", 0, null));
  assert.deepEqual(sent(s.msg(s.vote(1, "prevote", 0, null)), "precommit").map((m) => m.blockId), [null]);
  for (const i of [0, 1]) s.msg(s.vote(i, "precommit", 0, null));
  const next = s.timeout("precommit", 0);
  assert.equal(s.core.status().round, 1);
  assert.deepEqual(next.filter((e) => e.type === "timer").map((e) => [e.step, e.round, e.ms]), [["propose", 1, 5_000]], "timeouts grow with the round");
  // f + 1 = 2 validators already in round 2: skip to it. We lead round 2: ask for a block.
  s.msg(s.vote(0, "prevote", 2, null));
  const skip = s.msg(s.vote(1, "prevote", 2, null));
  assert.equal(s.core.status().round, 2);
  assert.ok(skip.some((e) => e.type === "build" && e.round === 2));
  // A stale answer (for another round) is ignored; a proposer with nothing proposes nothing...
  assert.deepEqual(s.send({ type: "built", height: H, round: 1, block: blockOf("late") }), []);
  assert.deepEqual(s.send({ type: "built", height: H, round: 2, block: null }), []);
  // ...and builds again as soon as there is work.
  assert.deepEqual(kinds(s.send({ type: "work", available: true })), ["build"]);

  // Voting power: 3 + 1 + 1 + 1. The heavy validator plus one other is no quorum (4 of 6); plus two is.
  const w = setup({ me: 3, power: [3, 1, 1, 1] }),
    heavy = w.set.validators.findIndex((v) => v.power === 3),
    light = [0, 1, 2, 3].filter((i) => i !== heavy && i !== 3),
    X = blockOf("x");
  w.begin({ work: true });
  w.msg(w.proposal(0, X));
  w.validated("x"); // our prevote: power 1
  assert.deepEqual(sent(w.msg(w.vote(heavy, "prevote", 0, X.commitment)), "precommit"), [], "4 of 6 is not more than two thirds");
  assert.deepEqual(sent(w.msg(w.vote(light[0], "prevote", 0, X.commitment)), "precommit").map((m) => m.blockId), [X.commitment]);
});

test("core: bounded state under a flood of validly signed messages", () => {
  const s = setup({ me: 0 });
  s.begin({ work: true });
  // One validator votes in 500 different rounds: at most 64 rounds are kept for it.
  for (let round = 0; round < 500; round++) s.msg(s.vote(2, "prevote", round, null));
  assert.ok(s.core.roundsOf.get(2).size <= 64);
  assert.equal(s.core.status().round, 0, "one validator alone cannot move the round");
  // Proposal bodies: one per round at most, and at most 8 held.
  for (let round = 0; round < 40; round++) s.msg(s.proposal(round, blockOf(`p${round}`)));
  assert.ok(s.core.blocks.size <= 8);
  // The snapshot handed to peers is bounded by the rounds that matter now.
  assert.ok(s.core.snapshot().votes.length <= 4 * 4 * 9 * 2);
});
