// Lathen BFT v1: formats, preimages, quorum arithmetic, commit certificates,
// equivocation evidence, validator-set updates, mempool and write-ahead log.
//
// Real ML-DSA-87 with freshly generated THROWAWAY keys; temp directories only.
// Nothing here starts a service or touches any `.runtime` directory.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  SIGNING_PREIMAGE_BYTES,
  ML_DSA87_SIGNATURE_BYTES,
  CONSENSUS_CONTEXTS,
  DEFAULT_CONSENSUS_PARAMS,
  ConsensusError,
  ValidatorSetTracker,
  mlDsa87Crypto,
  makeValidatorSet,
  sortValidatorEntries,
  validatorSetHash,
  makeBinding,
  signingPreimage,
  signMessage,
  verifyMessage,
  isSignedMessageShape,
  buildCertificate,
  verifyCertificate,
  makeEvidence,
  verifyEvidence,
  evidenceId,
  makeSetUpdatePayload,
  approveSetUpdate,
  joinSetUpdate,
  verifySetUpdate,
  isQuorum,
  isOneThird,
  faultTolerance,
  proposerIndex,
  timeoutMs,
  validateConsensusParams,
  orderKey,
} from "../js/consensus-types.mjs";
import { Mempool } from "../js/consensus-mempool.mjs";
import { FileWal, MemoryWal, SimulatedCrash } from "../js/consensus-wal.mjs";

const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const CHAIN = "c1".repeat(32),
  GENESIS = "9e".repeat(64),
  BLOCK = "b1".repeat(32),
  OTHER = "b2".repeat(32);
// Five throwaway validators (consensus + governance key each), generated once.
const people = Array.from({ length: 5 }, () => {
  const consensus = ml_dsa87.keygen(),
    governance = ml_dsa87.keygen();
  return {
    consensusKey: b64(consensus.publicKey),
    governanceKey: b64(governance.publicKey),
    secretKey: consensus.secretKey,
    governanceSecretKey: governance.secretKey,
  };
});
const entriesOf = (list) => sortValidatorEntries(list.map((p) => ({ consensusKey: p.consensusKey, governanceKey: p.governanceKey, power: p.power ?? 1 })));
const four = makeValidatorSet(entriesOf(people.slice(0, 4))),
  binding = makeBinding(CHAIN, GENESIS, four),
  // people in set order
  ordered = four.validators.map((v) => people.find((p) => p.consensusKey === v.consensusKey)),
  vote = (index, fields) => signMessage(mlDsa87Crypto, binding, ordered[index].secretKey, { height: 7, round: 0, validator: index, ...fields }),
  precommit = (index, blockId = BLOCK, extra = {}) => vote(index, { type: "precommit", blockId, ...extra });

test("consensus types: signing preimage is fixed-width and binds chain, genesis, set, height, round, step and block", () => {
  const base = { height: 7, round: 2, blockId: BLOCK },
    pre = signingPreimage(binding, "precommit", base);
  assert.equal(pre.length, SIGNING_PREIMAGE_BYTES);
  assert.equal(SIGNING_PREIMAGE_BYTES, 178);
  // Layout: type | chain | genesis | set | height | round | hasBlock | block | validRound.
  assert.equal(pre[0], 2);
  assert.equal(pre.subarray(1, 33).toString("hex"), CHAIN);
  assert.equal(pre.subarray(33, 97).toString("hex"), GENESIS);
  assert.equal(pre.subarray(97, 129).toString("hex"), binding.setHash);
  assert.equal(pre.readBigUInt64LE(129), 7n);
  assert.equal(pre.readUInt32LE(137), 2);
  assert.equal(pre[141], 1);
  assert.equal(pre.subarray(142, 174).toString("hex"), BLOCK);
  assert.equal(pre.readInt32LE(174), -1);
  const differs = (other) => assert.notDeepEqual(other, pre);
  differs(signingPreimage(binding, "prevote", base));
  differs(signingPreimage(binding, "precommit", { ...base, height: 8 }));
  differs(signingPreimage(binding, "precommit", { ...base, round: 3 }));
  differs(signingPreimage(binding, "precommit", { ...base, blockId: OTHER }));
  differs(signingPreimage(binding, "precommit", { ...base, blockId: null }));
  differs(signingPreimage({ ...binding, chainId: "c2".repeat(32) }, "precommit", base));
  differs(signingPreimage({ ...binding, genesisHash: "9f".repeat(64) }, "precommit", base));
  differs(signingPreimage({ ...binding, setHash: "aa".repeat(32) }, "precommit", base));
  // nil is not the all-zero block.
  assert.notDeepEqual(signingPreimage(binding, "prevote", { height: 7, round: 2, blockId: null }), signingPreimage(binding, "prevote", { height: 7, round: 2, blockId: "00".repeat(32) }));
  // A proposal binds its valid round; a vote has none; a proposal is never nil.
  assert.notDeepEqual(
    signingPreimage(binding, "proposal", { ...base, validRound: 1 }),
    signingPreimage(binding, "proposal", { ...base, validRound: -1 }),
  );
  assert.throws(() => signingPreimage(binding, "proposal", { height: 7, round: 2, blockId: null }), ConsensusError);
  assert.throws(() => signingPreimage(binding, "prevote", { ...base, validRound: 1 }), ConsensusError);
  assert.throws(() => signingPreimage(binding, "proposal", { ...base, validRound: 2 }), ConsensusError);
  assert.throws(() => signingPreimage(binding, "precommit", { ...base, height: 0 }), ConsensusError);
  assert.throws(() => signingPreimage(binding, "commit", base), ConsensusError);
  // All context strings are distinct.
  assert.equal(new Set(Object.values(CONSENSUS_CONTEXTS)).size, Object.keys(CONSENSUS_CONTEXTS).length);
});

test("consensus types: a signature for one step, round, height, block, set or chain never verifies for another", () => {
  const signed = vote(1, { type: "prevote", blockId: BLOCK });
  assert.equal(Buffer.from(signed.signature, "base64").length, ML_DSA87_SIGNATURE_BYTES);
  assert.ok(isSignedMessageShape(signed, 4));
  assert.ok(verifyMessage(mlDsa87Crypto, binding, four, signed));
  for (const changes of [
    { type: "precommit" },
    { height: 8 },
    { round: 1 },
    { blockId: OTHER },
    { blockId: null },
    { validator: 2 },
  ])
    assert.equal(verifyMessage(mlDsa87Crypto, binding, four, { ...signed, ...changes }), false, JSON.stringify(changes));
  assert.equal(verifyMessage(mlDsa87Crypto, makeBinding("c2".repeat(32), GENESIS, four), four, signed), false);
  assert.equal(verifyMessage(mlDsa87Crypto, makeBinding(CHAIN, "9f".repeat(64), four), four, signed), false);
  // The same fields signed as a proposal do not verify as a vote and vice versa.
  const proposal = signMessage(mlDsa87Crypto, binding, ordered[1].secretKey, { type: "proposal", height: 7, round: 0, blockId: BLOCK, validRound: -1, validator: 1 });
  assert.ok(verifyMessage(mlDsa87Crypto, binding, four, proposal));
  const { validRound, ...asVote } = proposal;
  assert.equal(verifyMessage(mlDsa87Crypto, binding, four, { ...asVote, type: "prevote" }), false);
  assert.equal(verifyMessage(mlDsa87Crypto, binding, four, { ...signed, signature: signed.signature + "=" }), false);
  // Shape: unknown fields, bad indices, bad rounds.
  for (const bad of [
    { ...signed, extra: 1 },
    { ...signed, validator: 4 },
    { ...signed, validator: -1 },
    { ...signed, round: -1 },
    { ...signed, blockId: "zz" },
    { ...signed, type: "commit" },
    { ...proposal, validRound: 0 },
    { ...proposal, blockId: null },
  ])
    assert.equal(isSignedMessageShape(bad, 4), false, JSON.stringify(bad).slice(0, 80));
});

test("consensus types: validator sets, quorum arithmetic for 1..16, proposer rotation, parameters", () => {
  assert.equal(four.totalPower, 4);
  assert.equal(validatorSetHash(CHAIN, four).length, 64);
  assert.notEqual(validatorSetHash(CHAIN, four), validatorSetHash("c2".repeat(32), four));
  const e = four.entries;
  assert.throws(() => makeValidatorSet([e[1], e[0], e[2], e[3]]), /sorted by id/);
  assert.throws(() => makeValidatorSet([e[0], e[0]]), /duplicate validator key|sorted/);
  assert.throws(() => makeValidatorSet([e[0], { ...e[1], governanceKey: e[0].consensusKey }]), /duplicate validator key/);
  assert.throws(() => makeValidatorSet([{ ...e[0], power: 1.5 }]), /power/);
  assert.throws(() => makeValidatorSet([{ ...e[0], extra: 1 }]), /unexpected validator fields/);
  assert.throws(() => makeValidatorSet([]), /1\.\.16/);
  // One key in both roles only for a solo set.
  assert.equal(makeValidatorSet([{ ...e[0], governanceKey: e[0].consensusKey }]).validators.length, 1);
  assert.throws(() => makeValidatorSet([{ ...e[0], governanceKey: e[0].consensusKey }, e[1]].sort((a, b) => 0)), ConsensusError);
  for (let n = 1; n <= 16; n++) {
    const f = Math.floor((n - 1) / 3),
      q = Math.floor((2 * n) / 3) + 1;
    assert.equal(faultTolerance({ totalPower: n }), f);
    for (let k = 0; k <= n; k++) {
      assert.equal(isQuorum(k, n), k >= q, `quorum n=${n} k=${k}`);
      assert.equal(isOneThird(k, n), k >= f + 1, `one third n=${n} k=${k}`);
    }
    // Two quorums always share more than f validators; a quorum survives f silent ones.
    assert.ok(2 * q - n >= f + 1);
    assert.ok(n - f >= q);
  }
  // Voting power: 3 + 1 + 1 + 1 = 6; the heavy validator alone is no quorum, with two others it is.
  assert.equal(isQuorum(3, 6), false);
  assert.equal(isQuorum(4, 6), false);
  assert.equal(isQuorum(5, 6), true);
  assert.deepEqual([0, 1, 2, 3, 4].map((r) => proposerIndex(four, 7, r)), [3, 0, 1, 2, 3]);
  assert.equal(timeoutMs(DEFAULT_CONSENSUS_PARAMS, "propose", 3), 4_000 + 3 * 1_000);
  assert.equal(timeoutMs(DEFAULT_CONSENSUS_PARAMS, "prevote", 2), 1_000 + 2 * 500);
  assert.throws(() => validateConsensusParams({ ...DEFAULT_CONSENSUS_PARAMS, setUpdateDelay: 0 }), /setUpdateDelay/);
  assert.throws(() => validateConsensusParams({ ...DEFAULT_CONSENSUS_PARAMS, extra: 1 }), /unexpected/);
  assert.notEqual(orderKey(BLOCK, "aa".repeat(32)), orderKey(OTHER, "aa".repeat(32)));
});

test("consensus types: commit certificate — valid, and every way it must be refused", () => {
  const votes = [precommit(0), precommit(1), precommit(2), precommit(3)],
    target = { height: 7, blockId: BLOCK },
    cert = buildCertificate(binding, 7, 0, BLOCK, [votes[2], votes[0], votes[3]]),
    ok = (c, t = target, set = four, bind = binding) => verifyCertificate(mlDsa87Crypto, bind, set, c, t),
    refuse = (c, pattern, t, set, bind) => assert.throws(() => ok(c, t, set, bind), pattern ?? ConsensusError);
  assert.deepEqual(cert.signers, [0, 2, 3], "signers are ascending whatever order the votes came in");
  assert.deepEqual(ok(cert), { round: 0, power: 3 });
  assert.deepEqual(ok(buildCertificate(binding, 7, 0, BLOCK, votes)), { round: 0, power: 4 });
  // Too few signers (2 of 4 is not more than two thirds).
  refuse(buildCertificate(binding, 7, 0, BLOCK, votes.slice(0, 2)), /no quorum/);
  // One bad signature among q + 1 rejects the whole certificate.
  const all = buildCertificate(binding, 7, 0, BLOCK, votes);
  refuse({ ...all, signatures: [all.signatures[0], all.signatures[1], all.signatures[2], precommit(3, OTHER).signature] }, /signature failed/);
  // A prevote is not a precommit.
  refuse({ ...cert, signatures: [vote(0, { type: "prevote", blockId: BLOCK }).signature, ...cert.signatures.slice(1)] }, /signature failed/);
  // Signatures attributed to other signers.
  refuse({ ...cert, signers: [0, 1, 3] }, /signature failed/);
  // Structure.
  refuse({ ...cert, signers: [0, 2, 4] }, /signers/);
  refuse({ ...cert, signers: [0, 2, 2] }, /signers/);
  refuse({ ...cert, signers: [2, 0, 3] }, /signers/);
  refuse({ ...cert, signers: [0, 2] }, /does not match/);
  refuse({ ...cert, signatures: [...cert.signatures, cert.signatures[0]] }, /does not match/);
  refuse({ ...cert, extra: 1 }, /malformed/);
  refuse(null, /malformed/);
  refuse({ ...cert, signatures: cert.signatures.map((s, i) => (i === 1 ? s + "=" : s)) }, /signature failed/);
  // Wrong round (signatures are for round 0), height, block, set, chain.
  refuse({ ...cert, round: 1 }, /signature failed/);
  refuse({ ...cert, round: -1 }, /does not match/);
  refuse(cert, /does not match/, { height: 8, blockId: BLOCK });
  refuse(cert, /does not match/, { height: 7, blockId: OTHER });
  refuse({ ...cert, height: 8 }, /does not match/);
  refuse({ ...cert, setHash: "aa".repeat(32) }, /does not match/);
  const five = makeValidatorSet(entriesOf(people));
  refuse(cert, /does not match/, target, five, makeBinding(CHAIN, GENESIS, five));
  refuse(cert, /does not match|signature failed/, target, four, makeBinding("c2".repeat(32), GENESIS, four));
  // Voting power, not head count: 3 + 1 + 1 + 1.
  const heavyEntries = four.entries.map((v, i) => ({ ...v, power: i === 0 ? 3 : 1 })),
    heavy = makeValidatorSet(heavyEntries),
    hb = makeBinding(CHAIN, GENESIS, heavy),
    hv = (i) => signMessage(mlDsa87Crypto, hb, ordered[i].secretKey, { type: "precommit", height: 7, round: 0, blockId: BLOCK, validator: i });
  assert.throws(() => verifyCertificate(mlDsa87Crypto, hb, heavy, buildCertificate(hb, 7, 0, BLOCK, [hv(1), hv(2), hv(3)]), target), /no quorum/);
  assert.equal(verifyCertificate(mlDsa87Crypto, hb, heavy, buildCertificate(hb, 7, 0, BLOCK, [hv(0), hv(1), hv(2)]), target).power, 5);
});

test("consensus types: equivocation evidence", () => {
  const a = vote(2, { type: "prevote", blockId: BLOCK }),
    b = vote(2, { type: "prevote", blockId: null }),
    evidence = makeEvidence(a, b),
    check = (e) => verifyEvidence(mlDsa87Crypto, binding, four, e);
  assert.ok(evidence.a.signature < evidence.b.signature);
  assert.deepEqual(makeEvidence(b, a), evidence, "canonical whatever order the votes were seen in");
  assert.deepEqual(check(evidence), { validator: 2, id: four.validators[2].id, height: 7, round: 0, kind: "prevote" });
  assert.equal(evidenceId(evidence).length, 64);
  // Not evidence: the same vote twice, different validators, rounds, heights or types; wrong order; bad signature.
  assert.throws(() => check({ ...evidence, b: evidence.a }), /conflicting/);
  assert.throws(() => check({ type: "equivocation", a: evidence.b, b: evidence.a }), /conflicting/);
  assert.throws(() => check(makeEvidence(a, vote(1, { type: "prevote", blockId: null }))), /conflicting/);
  assert.throws(() => check(makeEvidence(a, vote(2, { type: "precommit", blockId: null }))), /conflicting/);
  assert.throws(() => check(makeEvidence(a, vote(2, { type: "prevote", blockId: null, round: 1 }))), /conflicting/);
  assert.throws(() => check(makeEvidence(a, { ...b, blockId: OTHER })), /signature failed/);
  assert.throws(() => check({ ...evidence, extra: 1 }), /malformed/);
  assert.throws(() => check({ ...evidence, a: { ...evidence.a, validator: 9 } }), /malformed/);
  // Proposals: same block with a different valid round is equivocation too.
  const p = (fields) => signMessage(mlDsa87Crypto, binding, ordered[1].secretKey, { type: "proposal", height: 7, round: 2, validator: 1, blockId: BLOCK, validRound: -1, ...fields });
  assert.equal(check(makeEvidence(p({}), p({ validRound: 1 }))).kind, "proposal");
  assert.equal(check(makeEvidence(p({}), p({ blockId: OTHER }))).kind, "proposal");
  // Two hedged signatures over the SAME proposal are not evidence.
  assert.throws(() => check(makeEvidence(p({}), p({}))), /conflicting/);
});

test("consensus types: validator-set update — governance quorum, one change, joins, binding", () => {
  const newcomer = people[4],
    context = { chainId: CHAIN, genesisHash: GENESIS },
    at = { height: 10, setUpdateDelay: 2 },
    payloadFor = (members, extra = {}) =>
      makeSetUpdatePayload({ ...context, previousSetHash: binding.setHash, validators: entriesOf(members), effectiveHeight: 12, ...extra }),
    approve = (payload, indices) => indices.map((i) => approveSetUpdate(mlDsa87Crypto, payload, i, ordered[i].governanceSecretKey)),
    join = (payload, p) => joinSetUpdate(mlDsa87Crypto, payload, p.consensusKey, p.secretKey, p.governanceSecretKey),
    check = (update, where = at, current = four) => verifySetUpdate(mlDsa87Crypto, context, current, update, where);
  // Add one validator: approved by 3 of 4 governance keys, joined by the newcomer's two keys.
  const add = payloadFor([...ordered, newcomer]),
    update = { payload: add, approvals: approve(add, [0, 1, 3]), joins: [join(add, newcomer)] };
  assert.equal(check(update).validators.length, 5);
  // Remove one: no join needed.
  const remove = payloadFor(ordered.slice(1));
  assert.equal(check({ payload: remove, approvals: approve(remove, [0, 2, 3]), joins: [] }).validators.length, 3);
  // Replace one (rotation of a consensus key): one out, one in.
  const replace = payloadFor([...ordered.slice(1), newcomer]);
  assert.equal(check({ payload: replace, approvals: approve(replace, [1, 2, 3]), joins: [join(replace, newcomer)] }).validators.length, 4);
  // Refusals.
  const refuse = (u, pattern, where) => assert.throws(() => check(u, where), pattern);
  refuse({ ...update, approvals: approve(add, [0, 1]) }, /no governance quorum/);
  refuse({ ...update, approvals: [] }, /approvals missing/);
  refuse({ ...update, joins: [] }, /joins do not match/);
  refuse({ ...update, approvals: approve(add, [1, 0, 3]) }, /invalid validator-set update approval/);
  refuse({ ...update, approvals: approve(add, [0, 0, 1]) }, /invalid validator-set update approval/);
  // Approvals must be by GOVERNANCE keys: the hot consensus key cannot change the set.
  refuse(
    { ...update, approvals: [0, 1, 3].map((i) => approveSetUpdate(mlDsa87Crypto, add, i, ordered[i].secretKey)) },
    /approval signature failed/,
  );
  // An approval is for exactly this payload.
  refuse({ ...update, approvals: approve(remove, [0, 1, 3]) }, /approval signature failed/);
  // A join must be signed by both keys of the newcomer.
  refuse({ ...update, joins: [joinSetUpdate(mlDsa87Crypto, add, newcomer.consensusKey, newcomer.secretKey, ordered[0].governanceSecretKey)] }, /join signature failed/);
  refuse({ ...update, joins: [{ ...join(add, newcomer), consensusKey: ordered[0].consensusKey }] }, /not for a new validator/);
  // Bound to chain, genesis and the CURRENT set; effective height at or after height + delay.
  for (const bad of [payloadFor([...ordered, newcomer], { chainId: "c2".repeat(32) }), payloadFor([...ordered, newcomer], { previousSetHash: "aa".repeat(32) })])
    refuse({ payload: bad, approvals: approve(bad, [0, 1, 3]), joins: [join(bad, newcomer)] }, /not bound/);
  refuse(update, /effective height out of range/, { height: 11, setUpdateDelay: 2 });
  assert.equal(check(update, { height: 10, setUpdateDelay: 2 }).validators.length, 5);
  // More than one change at a time, or no change.
  const two = payloadFor(ordered.slice(2));
  refuse({ payload: two, approvals: approve(two, [0, 1, 2]), joins: [] }, /more than one validator/);
  const same = payloadFor(ordered);
  refuse({ payload: same, approvals: approve(same, [0, 1, 2]), joins: [] }, /changes nothing/);
  refuse({ ...update, extra: 1 }, /malformed/);

  // Tracker: which set certifies which height.
  const tracker = new ValidatorSetTracker({ ...context, validators: four.entries, setUpdateDelay: 2 });
  assert.equal(tracker.at(1).set.validators.length, 4);
  tracker.apply(update, 10);
  assert.equal(tracker.at(11).set.validators.length, 4, "the old set still certifies until the effective height");
  assert.equal(tracker.at(12).set.validators.length, 5);
  assert.equal(tracker.pendingAt(11).from, 12);
  assert.equal(tracker.pendingAt(12), null);
  assert.throws(() => tracker.check(update, 10), /already pending/);
  // A certificate by the old set is refused at a height of the new set, and vice versa.
  const oldCert = buildCertificate(binding, 12, 0, BLOCK, [0, 1, 2].map((i) => signMessage(mlDsa87Crypto, binding, ordered[i].secretKey, { type: "precommit", height: 12, round: 0, blockId: BLOCK, validator: i })));
  assert.throws(() => tracker.verifyCertificate(oldCert, { height: 12, blockId: BLOCK }), /does not match/);
  const oldCert11 = buildCertificate(binding, 11, 0, BLOCK, [0, 1, 2].map((i) => signMessage(mlDsa87Crypto, binding, ordered[i].secretKey, { type: "precommit", height: 11, round: 0, blockId: BLOCK, validator: i })));
  assert.equal(tracker.verifyCertificate(oldCert11, { height: 11, blockId: BLOCK }).power, 3);
  // Save / restore.
  const restored = ValidatorSetTracker.fromJSON({ ...context, validators: four.entries, setUpdateDelay: 2 }, JSON.parse(JSON.stringify(tracker.toJSON())));
  assert.equal(restored.at(12).binding.setHash, tracker.at(12).binding.setHash);
  assert.throws(
    () => ValidatorSetTracker.fromJSON({ ...context, validators: four.entries }, [{ from: 1, validators: makeValidatorSet(entriesOf(people)).entries }]),
    /do not start at this genesis/,
  );
});

test("mempool: bounded, de-duplicated, expiring, re-validated", () => {
  const pool = new Mempool({ maxTransactions: 3, maxBytes: 1000, ttlMs: 100 });
  assert.equal(pool.add("a", { n: 1 }, 300, 0), "added");
  assert.equal(pool.add("a", { n: 1 }, 300, 0), "duplicate");
  assert.equal(pool.add("b", { n: 2 }, 300, 10), "added");
  assert.equal(pool.add("big", { n: 9 }, 500, 10), "full", "byte bound");
  assert.equal(pool.add("c", { n: 3 }, 300, 20), "added");
  assert.equal(pool.add("d", { n: 4 }, 10, 20), "full", "count bound: the NEW transaction is refused, nothing is evicted");
  assert.deepEqual(pool.take(2), [{ n: 1 }, { n: 2 }], "oldest first");
  assert.equal(pool.bytes, 900);
  // Expiry makes room.
  assert.equal(pool.add("d", { n: 4 }, 10, 105), "added");
  assert.equal(pool.has("a"), false);
  assert.equal(pool.size, 3);
  // Re-validation after a commit drops what the ledger now refuses.
  const why = [];
  assert.equal(pool.revalidate((t) => { if (t.n === 3) throw Error("E_SLIPPAGE: output is below the trader's minimum"); }, 106, (id, e) => why.push([id, e.message])), 1);
  assert.deepEqual(why, [["c", "E_SLIPPAGE: output is below the trader's minimum"]], "the reason of a drop is handed to the caller");
  assert.deepEqual(pool.take(8), [{ n: 2 }, { n: 4 }]);
  assert.deepEqual(pool.dueForGossip(200, 50, 1), [{ id: "b", transaction: { n: 2 } }]);
  assert.deepEqual(pool.dueForGossip(200, 50, 8), [{ id: "d", transaction: { n: 4 } }], "an entry is re-routed once per interval");
  assert.equal(pool.remove("b"), true);
  assert.equal(pool.remove("b"), false);
  assert.equal(pool.bytes, 10);
  assert.throws(() => new Mempool({ maxTransactions: 0 }), /positive integer/);
});

test("write-ahead log: explicit initialisation, durable records, corrupt or foreign state refuses to sign", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-wal-")),
    identity = { chainId: CHAIN, genesisHash: GENESIS, validator: "ab".repeat(32) },
    state = path.join(dir, "v", "signing-state.json");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  // No signing state: refuse unless explicitly initialised.
  assert.throws(() => FileWal.open(path.join(dir, "v"), identity), /no signing state/);
  let wal = FileWal.open(path.join(dir, "v"), identity, { init: true });
  assert.deepEqual(wal.load(1), { records: [], mustNotSign: false });
  wal.append(1, { t: "signed", height: 1, message: { type: "prevote", round: 0 } });
  wal.append(1, { t: "signed", height: 1, message: { type: "precommit", round: 0 } });
  assert.throws(() => wal.append(2, {}), /not open for that height/);
  wal.close();
  // Reopen (init is not needed and changes nothing): the same records come back, in order.
  wal = FileWal.open(path.join(dir, "v"), identity, { init: true });
  assert.equal(wal.highestHeight, 1);
  assert.deepEqual(wal.load(1).records.map((r) => r.message.type), ["prevote", "precommit"]);
  // Next height; the old log is pruned.
  assert.deepEqual(wal.load(2), { records: [], mustNotSign: false });
  wal.append(2, { t: "signed", height: 2, message: { type: "prevote", round: 0 } });
  wal.prune(2);
  assert.deepEqual(fs.readdirSync(path.join(dir, "v")).sort(), ["height-2.wal", "signing-state.json"]);
  // The ledger went BACK below a height this key signed at (restored copy): must not sign there.
  assert.deepEqual(wal.load(1), { records: [], mustNotSign: true });
  wal.close();
  // This key signed at height 2 but that log is gone: must not sign at 2.
  fs.rmSync(path.join(dir, "v", "height-2.wal"));
  wal = FileWal.open(path.join(dir, "v"), identity);
  assert.equal(wal.load(2).mustNotSign, true);
  assert.equal(wal.load(3).mustNotSign, false);
  wal.append(3, { t: "signed", height: 3, message: { type: "prevote", round: 0 } });
  wal.append(3, { t: "signed", height: 3, message: { type: "precommit", round: 0 } });
  wal.close();
  // A torn FINAL record (an append whose fsync never returned) is dropped: it was never sent.
  const file = path.join(dir, "v", "height-3.wal"),
    whole = fs.readFileSync(file);
  fs.writeFileSync(file, whole.subarray(0, whole.length - 7));
  wal = FileWal.open(path.join(dir, "v"), identity);
  assert.deepEqual(wal.load(3).records.map((r) => r.message.type), ["prevote"]);
  wal.close();
  // Damage that is NOT a torn tail: refuse to start.
  const damaged = Buffer.from(whole);
  damaged[20] ^= 0xff;
  fs.writeFileSync(file, damaged);
  wal = FileWal.open(path.join(dir, "v"), identity);
  assert.throws(() => wal.load(3), /Invalid record|CorruptLog|corrupt/i);
  wal.close();
  // Foreign or corrupt signing state: refuse.
  assert.throws(() => FileWal.open(path.join(dir, "v"), { ...identity, validator: "cd".repeat(32) }), /corrupt or belongs to another/);
  assert.throws(() => FileWal.open(path.join(dir, "v"), { ...identity, chainId: "c2".repeat(32) }), /corrupt or belongs to another/);
  fs.writeFileSync(state, "{ not json");
  assert.throws(() => FileWal.open(path.join(dir, "v"), identity, { init: true }), /signing state is corrupt/);
  // Logs without a signing state: never silently re-initialised.
  fs.rmSync(state);
  assert.throws(() => FileWal.open(path.join(dir, "v"), identity, { init: true }), /no signing state/);
});

test("write-ahead log: the in-memory log used by simulations crashes before or after a record is durable", () => {
  const store = { highestHeight: 0, heights: new Map(), appends: 0 },
    wal = new MemoryWal(store);
  wal.load(1);
  wal.append(1, { n: 1 });
  wal.crashAt = 2;
  wal.crashMode = "lost";
  assert.throws(() => wal.append(1, { n: 2 }), SimulatedCrash);
  assert.deepEqual(new MemoryWal(store).load(1).records, [{ n: 1 }]);
  const again = new MemoryWal(store);
  again.crashAt = 3;
  again.crashMode = "durable";
  again.load(1);
  assert.throws(() => again.append(1, { n: 3 }), SimulatedCrash);
  assert.deepEqual(new MemoryWal(store).load(1).records, [{ n: 1 }, { n: 3 }]);
  assert.equal(new MemoryWal(store).load(0).mustNotSign, true);
});
