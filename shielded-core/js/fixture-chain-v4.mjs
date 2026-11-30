// TEST-ONLY deterministic statement-v4 fixture chain and test tooling.
//
// NOTHING HERE IS CRYPTOGRAPHIC EVIDENCE. Fixture "proofs" are labelled
// strings that carry the 668 journal bytes; the fixture verifier echoes them
// and performs NO verification. Keys are derived from a public seed and are
// throwaway. A fixture chain has no value and is not the Lathen chain.
//
// What IS real: every hash, journal, witness, tree path and ledger rule. Each
// fixture transaction is built from a full 3584-byte witness that passes a
// JavaScript transcription of the relation's checks (FORMAT.md 6.2), so a
// fixture journal is one an honest prover could have produced.
//
// Contents:
//   fixtureVerifierV4 / encodeFixtureProofV4   labelled non-cryptographic "proofs"
//   checkWitnessV4                             FORMAT.md 6.2 checks 0-23 in JS
//   FixtureWorldV4                             deterministic keys, notes, witnesses
//                                              and transaction builders
//   buildFixtureChainV4 / replayFixtureChainV4 an isolated fixture chain on disk
import fs from "node:fs";
import path from "node:path";
import { createHmac } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  KIND,
  ZERO32,
  MAX_AMOUNT,
  JOURNAL_BYTES,
  V4CodecError,
  decodeJournal,
  decodeWitness,
  encodeJournal,
  encodeWitness,
  ownerOf,
  noteBinding,
  noteLeaf,
  noteNullifier,
  assetId,
  issuanceCap,
  exchangeBinding,
  envelopeHash,
  merkleRoot,
} from "./v4-codec.mjs";
import { WitnessSet, DEPTH } from "./v4-tree.mjs";
import { buildGenesisV4, pathTouchesRuntime } from "./v4-genesis.mjs";
import { LedgerV4 } from "./v4-ledger.mjs";
import { genesisLeavesV4 } from "./v4-native.mjs";

export const FIXTURE_FORMAT_V4 = "lathen-fixture-chain/v4-1";
export const FIXTURE_NOTICE_V4 =
  "TEST-ONLY synthetic statement-v4 fixture chain. Not the Lathen chain. No genuine proofs; publicly derivable throwaway keys; no value.";
export const FIXTURE_VERIFIER_LABEL_V4 =
  "TEST-ONLY, not cryptographic: proofs are labelled journal echoes accepted by an injected test verifier, not STARK receipts";
// ':' and '-' are outside the base64 alphabet, so no genuine base64 receipt can carry this prefix.
export const FIXTURE_PROOF_PREFIX_V4 = "LATHEN-FIXTURE:TEST-ONLY:NOT-A-STARK-RECEIPT:V4:";
// ASCII "TEST-ONLY-NOT-A-RISC0-IMAGE-V4.." — deliberately not a compiled guest image.
export const FIXTURE_IMAGE_ID_V4 = Buffer.from("TEST-ONLY-NOT-A-RISC0-IMAGE-V4..").toString("hex");
export const FIXTURE_CHAIN_PREFIX_V4 = "lathen-fixture-TEST-ONLY";
export const DEFAULT_SEED_V4 = "lathen-fixture-v4-seed-1";
export const FIXTURE_GENESIS_TIME = Date.UTC(2026, 0, 1);

// ---------------------------------------------------------------------------
// Labelled non-cryptographic "proofs"
// ---------------------------------------------------------------------------
/** A labelled TEST-ONLY "proof": the prefix, base64 of the 668 journal bytes, optional ':tag'. */
export function encodeFixtureProofV4(journal, tag = "") {
  const bytes = typeof journal === "string" ? Buffer.from(journal, "hex") : Buffer.from(journal);
  if (bytes.length !== JOURNAL_BYTES) throw Error("A fixture proof carries exactly one journal");
  return FIXTURE_PROOF_PREFIX_V4 + bytes.toString("base64") + (tag ? `:${tag}` : "");
}
/** The 668 journal bytes carried by a fixture "proof" string. */
export function fixtureJournalV4(proof) {
  if (typeof proof !== "string" || !proof.startsWith(FIXTURE_PROOF_PREFIX_V4))
    throw Error("Not a labelled TEST-ONLY fixture v4 proof");
  const text = proof.slice(FIXTURE_PROOF_PREFIX_V4.length).split(":")[0],
    journal = Buffer.from(text, "base64");
  if (journal.toString("base64") !== text || journal.length !== JOURNAL_BYTES)
    throw Error("Not a labelled TEST-ONLY fixture v4 proof");
  return journal;
}
/**
 * TEST-ONLY verifier with the verifier call shape of LedgerV4. It performs NO
 * cryptographic verification: it echoes the journal embedded in a labelled
 * fixture proof. It always reports FIXTURE_IMAGE_ID_V4, so a ledger whose
 * genesis pins a real guest image rejects everything it returns.
 */
export async function fixtureVerifierV4(command, input, options) {
  if (command !== "verify" || options?.version !== 4)
    throw Error("Fixture v4 verifier only verifies statement v4");
  const journal = fixtureJournalV4(input?.proof);
  return {
    statement: decodeJournal(journal),
    journal: journal.toString("hex"),
    imageId: FIXTURE_IMAGE_ID_V4,
    verified: true,
    testOnly: true,
  };
}

// ---------------------------------------------------------------------------
// The relation's checks in JavaScript (FORMAT.md 6.2). The first failing check
// is the reported reason; null means the witness satisfies the relation.
// This is a TRANSCRIPTION for fixtures and tests. The Rust relation is the
// authority; this function is not consensus code.
// ---------------------------------------------------------------------------
export const checkWitnessV4 = (bytes) => checkWitnessWith(KIT_V4, bytes);
/**
 * The statement-version-specific pieces a fixture world and the relation transcription need
 * (hex in, hex out). KIT_V4 is the v4 codec; js/fixture-chain-v5.mjs defines KIT_V5. The
 * argument order of every kit function is the v4 one; a kit maps it to its own preimage.
 */
export const KIT_V4 = Object.freeze({
  version: 4,
  label: "v4",
  CodecError: V4CodecError,
  decodeWitness: (b) => decodeWitness(b),
  encodeWitness: (w) => encodeWitness(w),
  journalHex: (s) => encodeJournal(s).toString("hex"),
  journalOfWitness: (wire) => Buffer.from(wire.subarray(4, 4 + JOURNAL_BYTES)).toString("hex"),
  owner: (ask, nk) => hexOf(ownerOf(ask, nk)),
  binding: (chain, owner, salt) => hexOf(noteBinding(chain, owner, salt)),
  leaf: (asset, amount, binding) => hexOf(noteLeaf(asset, BigInt(amount), binding)),
  nullifier: (nk, chain, leaf) => hexOf(noteNullifier(nk, chain, leaf)),
  assetId: (chain, secret) => hexOf(assetId(chain, secret)),
  cap: (asset, supply, salt) => hexOf(issuanceCap(asset, BigInt(supply), salt)),
  exchangeBinding: (t) => hexOf(exchangeBinding(t)),
  envelopeHash: (chain, slot, env, size) => hexOf(envelopeHash(chain, slot, env, size)),
  merkleRoot: (leaf, index, path) => hexOf(merkleRoot(leaf, index, path)),
  secret: (bytes) => hexOf(bytes),
  WitnessSet,
  DEPTH,
  genesisLeaves: (g) => genesisLeavesV4(g),
  proof: (journalHex) => encodeFixtureProofV4(journalHex),
});
/** checkWitnessV4 for any kit: FORMAT.md 6.2 (v4) / 8 (v5) checks in order; null = satisfied. */
export function checkWitnessWith(kit, bytes) {
  let w;
  try {
    w = kit.decodeWitness(bytes); // checks 0-4 (v5: 0-5)
  } catch (error) {
    if (error instanceof kit.CodecError) return error.message;
    throw error;
  }
  const s = w.public,
    kind = s.kind,
    exchange = kind === KIND.EXCHANGE_PRIVATE || kind === KIND.EXCHANGE_PUBLIC,
    pool = kind === KIND.POOL_BUY || kind === KIND.POOL_SELL,
    t = w.terms,
    big = (x) => BigInt(x);
  if (s.version !== kit.version || s.chain === ZERO32 || s.domain === ZERO32 || s.expires === "0")
    return "invalid domain";
  if ((s.fee_amount === "0") !== (s.fee_asset === ZERO32)) return "invalid fee";
  for (const amount of [
    w.inputs[0].note.amount,
    w.inputs[1].note.amount,
    w.outputs[0].amount,
    w.outputs[1].amount,
    s.fee_amount,
    w.issuance_supply,
    t.amount_a,
    t.amount_b,
    s.value_amount,
    s.min_out,
    // v5 (FORMAT.md 8 step 8): expires is limited to 2^63 - 1 as well; v4 allows any u64.
    ...(kit.version === 5 ? [s.expires] : []),
  ])
    if (big(amount) > MAX_AMOUNT) return "amount range";
  const leaves = [],
    real = [];
  for (let i = 0; i < 2; i++) {
    const input = w.inputs[i],
      note = input.note;
    if (kit.owner(input.ask, input.nk) !== note.owner) return "ownership";
    const leaf = kit.leaf(note.asset, note.amount, kit.binding(s.chain, note.owner, note.salt));
    if (kit.nullifier(input.nk, s.chain, leaf) !== s.nullifiers[i]) return "nullifier";
    const isReal = big(note.amount) > 0n;
    if (
      isReal &&
      (note.asset === ZERO32 ||
        kit.merkleRoot(leaf, input.index, input.path) !== s.root)
    )
      return "membership";
    if (
      !isReal &&
      (note.asset !== ZERO32 || input.index !== 0 || input.path.some((p) => p !== ZERO32))
    )
      return "invalid dummy input";
    leaves.push(leaf);
    real.push(isReal);
  }
  if (real[0] && real[1] && leaves[0] === leaves[1]) return "repeated input";
  if (s.nullifiers[0] === s.nullifiers[1]) return "duplicate note";
  for (let j = 0; j < 2; j++) {
    const out = w.outputs[j];
    if ((out.amount === "0") !== (out.asset === ZERO32)) return "invalid output";
    if (
      kit.leaf(out.asset, out.amount, kit.binding(s.chain, out.owner, out.salt)) !== s.outputs[j] ||
      s.envelopes[j] === ZERO32
    )
      return "output binding";
  }
  if (s.outputs[0] === s.outputs[1]) return "duplicate output";
  const anyReal = real[0] || real[1];
  if (kind !== KIND.ISSUANCE && !anyReal) return "empty spend";
  if (kind === KIND.ISSUANCE) {
    if (anyReal) return "issuance inputs";
    if (s.fee_amount !== "0") return "issuance fee";
    if (
      w.issuance_supply === "0" ||
      s.issuance_asset !== kit.assetId(s.chain, w.issuance_secret)
    )
      return "issuance identity";
    if (
      s.issuance_cap !==
      kit.cap(s.issuance_asset, w.issuance_supply, w.issuance_salt)
    )
      return "issuance cap binding";
  }
  if (exchange) {
    if (
      t.amount_a === "0" ||
      t.amount_b === "0" ||
      t.asset_a === ZERO32 ||
      t.asset_b === ZERO32 ||
      t.asset_a === t.asset_b ||
      t.counter_outputs[0] === ZERO32 ||
      t.counter_outputs[1] === ZERO32
    )
      return "exchange terms";
    const binding = kit.exchangeBinding({
      chain: s.chain,
      domain: s.domain,
      kind,
      assetA: t.asset_a,
      amountA: big(t.amount_a),
      assetB: t.asset_b,
      amountB: big(t.amount_b),
      expires: big(s.expires),
      outputsRole0: s.role === 0 ? s.outputs : t.counter_outputs,
      outputsRole1: s.role === 0 ? t.counter_outputs : s.outputs,
      nonce: t.nonce,
    });
    if (s.exchange_binding === ZERO32 || s.exchange_binding !== binding) return "exchange binding";
    if (
      kind === KIND.EXCHANGE_PUBLIC &&
      (s.swap_asset_a !== t.asset_a ||
        s.swap_amount_a !== t.amount_a ||
        s.swap_asset_b !== t.asset_b ||
        s.swap_amount_b !== t.amount_b)
    )
      return "swap disclosure binding";
  }
  if (
    (pool &&
      (s.market_ref === ZERO32 ||
        s.value_asset === ZERO32 ||
        s.value_amount === "0" ||
        s.min_out === "0")) ||
    (kind === KIND.LAUNCH &&
      (s.market_ref === ZERO32 || (s.value_amount === "0") !== (s.value_asset === ZERO32)))
  )
    return "market terms";
  if (
    pool &&
    (s.recipient_binding !==
      kit.binding(s.chain, w.recipient_owner, w.recipient_salt) ||
      s.market_envelope === ZERO32)
  )
    return "recipient binding";
  // 23: exact conservation per non-zero asset.
  const left = new Map(),
    right = new Map(),
    add = (map, asset, amount) => {
      if (asset !== ZERO32) map.set(asset, (map.get(asset) ?? 0n) + big(amount));
    };
  for (const input of w.inputs) add(left, input.note.asset, input.note.amount);
  for (const out of w.outputs) add(right, out.asset, out.amount);
  if (kind === KIND.ISSUANCE) add(left, s.issuance_asset, w.issuance_supply);
  if (exchange) {
    const give = s.role === 0 ? [t.asset_a, t.amount_a] : [t.asset_b, t.amount_b],
      take = s.role === 0 ? [t.asset_b, t.amount_b] : [t.asset_a, t.amount_a];
    add(right, ...give);
    add(left, ...take);
  }
  add(right, s.fee_asset, s.fee_amount);
  if (pool || kind === KIND.LAUNCH) add(right, s.value_asset, s.value_amount);
  for (const asset of new Set([...left.keys(), ...right.keys()]))
    if ((left.get(asset) ?? 0n) !== (right.get(asset) ?? 0n)) return "asset conservation";
  return null;
}

// ---------------------------------------------------------------------------
// Deterministic world: keys, notes, witnesses, transaction builders
// ---------------------------------------------------------------------------
const derive = (seed, label) =>
  createHmac("sha256", "Lathen/fixture-chain-v4/TEST-ONLY").update(`${seed}\n${label}`).digest();
const hexOf = (buffer) => buffer.toString("hex");

/** Fixed-size envelope with the real header layout ("LNR1" ‖ chain) and filler. NOT decryptable. */
export function fixtureEnvelopeV4(chainId, label, size) {
  const out = Buffer.alloc(size);
  let block = derive("envelope", label);
  for (let i = 0; i < size; i += 32) {
    block.copy(out, i, 0, Math.min(32, size - i));
    block = derive("envelope-next", block.toString("hex"));
  }
  Buffer.from("LNR1").copy(out, 0);
  Buffer.from(chainId, "hex").copy(out, 4);
  return out.toString("base64");
}

/**
 * TEST-ONLY deterministic actor set and wallet. It holds every party's
 * secrets (derived from the public seed), follows the chain through
 * `observe(ledger.effects(height))`, keeps an incremental witness for each of
 * its notes and builds complete transactions. Everything it emits passes
 * checkWitnessV4.
 */
export class FixtureWorldV4 {
  /**
   * The XLH genesis notes of a genesis with a native coin are the first leaves of the tree;
   * the world appends them (as notes it does not hold) unless `skipGenesisNotes`, for a caller
   * that adopts some of them as its own holders' notes.
   */
  constructor({ genesis, domain, seed = DEFAULT_SEED_V4, skipGenesisNotes = false, kit = KIT_V4 }) {
    this.kit = kit;
    this.genesis = genesis;
    this.chain = genesis.chainId;
    this.domain = domain;
    this.seed = seed;
    this.counter = 0;
    this.tree = new kit.WitnessSet(kit.DEPTH);
    this.height = 0;
    this.notes = []; // { note, ask, nk, leaf, nullifier, position, spent, holder }
    this.pending = new Map(); // leaf hex -> note record awaiting its position
    this.poolPending = new Map(); // tx id -> { holder, owner, salt, ask, nk }
    this.witnesses = []; // every witness (bytes) this world produced
    if (!skipGenesisNotes && genesis.native) for (const leaf of kit.genesisLeaves(genesis)) this.tree.append(leaf, false);
  }
  random(label) {
    return this.kit.secret(derive(this.seed, `${label}#${this.counter++}`));
  }
  /** Spend keys of `holder`: { ask, nk, owner }. One address per holder is enough for a fixture. */
  keys(holder) {
    const ask = this.kit.secret(derive(this.seed, `ask:${holder}`)),
      nk = this.kit.secret(derive(this.seed, `nk:${holder}`));
    return { ask, nk, owner: this.kit.owner(ask, nk) };
  }
  envelope(label) {
    return fixtureEnvelopeV4(this.chain, `${this.seed}:${label}#${this.counter++}`, this.genesis.envelopeBytes);
  }
  /** Unspent notes of `holder` (optionally of one asset), oldest first. */
  unspent(holder, asset) {
    return this.notes.filter(
      (n) => n.holder === holder && !n.spent && n.position !== null && (!asset || n.note.asset === asset),
    );
  }
  balance(holder, asset) {
    return this.unspent(holder, asset).reduce((sum, n) => sum + BigInt(n.note.amount), 0n);
  }
  #newNote(holder, asset, amount) {
    const k = this.keys(holder),
      note = { asset, amount: BigInt(amount).toString(10), owner: k.owner, salt: this.random("salt") };
    return this.#record(holder, note);
  }
  #record(holder, note) {
    const k = this.keys(holder),
      leaf = this.kit.leaf(note.asset, note.amount, this.kit.binding(this.chain, note.owner, note.salt));
    return {
      holder,
      note,
      ask: k.ask,
      nk: k.nk,
      leaf,
      nullifier: this.kit.nullifier(k.nk, this.chain, leaf),
      position: null,
      spent: false,
    };
  }
  #dummyOutput() {
    return this.#record("dummy:" + this.counter, {
      asset: ZERO32,
      amount: "0",
      owner: this.keys("dummy-out:" + this.counter).owner,
      salt: this.random("dummy-salt"),
    });
  }
  #dummyInput() {
    const holder = `dummy-in:${this.counter++}`,
      k = this.keys(holder),
      note = { asset: ZERO32, amount: "0", owner: k.owner, salt: this.random("dummy-salt") },
      leaf = this.kit.leaf(ZERO32, "0", this.kit.binding(this.chain, note.owner, note.salt));
    return {
      witness: { note, ask: k.ask, nk: k.nk, index: 0, path: Array(this.kit.DEPTH).fill(ZERO32) },
      nullifier: this.kit.nullifier(k.nk, this.chain, leaf),
      record: null,
    };
  }
  #realInput(record) {
    if (record.spent || record.position === null) throw Error("Fixture note is not spendable");
    return {
      witness: {
        note: record.note,
        ask: record.ask,
        nk: record.nk,
        index: record.position,
        path: this.tree.path(record.position).map(hexOf),
      },
      nullifier: record.nullifier,
      record,
    };
  }
  /**
   * Assembles statement + witness, checks the relation, and returns the
   * pieces of a transaction for ONE proof.
   * @param spec.inputs   0..2 note records
   * @param spec.outputs  0..2 [holder, asset, amount]
   */
  #proof(spec) {
    const inputs = spec.inputs.map((r) => this.#realInput(r));
    while (inputs.length < 2) inputs.push(this.#dummyInput());
    const outputs = (spec.outputRecords ?? spec.outputs.map(([h, a, n]) => this.#newNote(h, a, n))).slice();
    while (outputs.length < 2) outputs.push(this.#dummyOutput());
    const envelopes = spec.envelopes ?? [this.envelope("out0"), this.envelope("out1")],
      size = this.genesis.envelopeBytes;
    const statement = {
      version: this.kit.version,
      kind: spec.kind,
      role: spec.role ?? 0,
      expires: String(spec.expires ?? this.height + 20),
      chain: this.chain,
      domain: this.domain,
      root: spec.root ?? this.tree.rootHex(),
      nullifiers: inputs.map((i) => i.nullifier),
      outputs: outputs.map((o) => o.leaf),
      envelopes: [0, 1].map((j) => this.kit.envelopeHash(this.chain, j, envelopes[j], size)),
      fee_asset: ZERO32,
      fee_amount: "0",
      issuance_asset: ZERO32,
      issuance_cap: ZERO32,
      exchange_binding: ZERO32,
      swap_asset_a: ZERO32,
      swap_amount_a: "0",
      swap_asset_b: ZERO32,
      swap_amount_b: "0",
      market_ref: ZERO32,
      value_asset: ZERO32,
      value_amount: "0",
      min_out: "0",
      recipient_binding: ZERO32,
      market_envelope: ZERO32,
      ...(spec.public ?? {}),
    };
    const witness = {
      public: statement,
      inputs: inputs.map((i) => i.witness),
      outputs: outputs.map((o) => o.note),
      issuance_secret: ZERO32,
      issuance_supply: "0",
      issuance_salt: ZERO32,
      terms: {
        asset_a: ZERO32,
        amount_a: "0",
        asset_b: ZERO32,
        amount_b: "0",
        counter_outputs: [ZERO32, ZERO32],
        nonce: ZERO32,
      },
      recipient_owner: ZERO32,
      recipient_salt: ZERO32,
      ...(spec.private ?? {}),
    };
    const wire = this.kit.encodeWitness(witness),
      reason = checkWitnessWith(this.kit, wire);
    if (reason !== null) throw Error(`Fixture witness fails the relation: ${reason}`);
    const journal = this.kit.journalHex(statement);
    if (this.kit.journalOfWitness(wire) !== journal) throw Error("Fixture journal mismatch");
    this.witnesses.push(wire);
    return {
      statement,
      journal,
      proof: this.kit.proof(journal),
      envelopes,
      outputs,
      spent: inputs.map((i) => i.record).filter(Boolean),
      witness: wire,
    };
  }
  #finish(parts, extra = {}) {
    for (const part of parts) for (const o of part.outputs) this.pending.set(o.leaf, o);
    return {
      transaction: {
        proofs: parts.map((p) => p.proof),
        journals: parts.map((p) => p.journal),
        envelopes: parts.flatMap((p) => p.envelopes),
        ...extra,
      },
      statements: parts.map((p) => p.statement),
      witnesses: parts.map((p) => p.witness),
      outputs: parts.flatMap((p) => p.outputs),
    };
  }

  /** ISSUANCE: mints `supply` of a new plain asset into up to two outputs. */
  issuance(label, outputs, options = {}) {
    const secret = this.kit.secret(derive(this.seed, `issuance-secret:${label}`)),
      salt = this.kit.secret(derive(this.seed, `issuance-salt:${label}`)),
      asset = this.kit.assetId(this.chain, secret),
      supply = outputs.reduce((sum, [, n]) => sum + BigInt(n), 0n);
    const part = this.#proof({
      kind: KIND.ISSUANCE,
      inputs: [],
      outputs: outputs.map(([holder, amount]) => [holder, asset, amount]),
      public: { issuance_asset: asset, issuance_cap: this.kit.cap(asset, supply, salt) },
      private: { issuance_secret: secret, issuance_supply: supply.toString(10), issuance_salt: salt },
      ...options,
    });
    return { asset, ...this.#finish([part]) };
  }
  /** SPEND: 1-2 inputs, up to two outputs [holder, asset, amount] (change is the caller's second output). */
  spend(inputs, outputs, options = {}) {
    return this.#finish([this.#proof({ kind: KIND.SPEND, inputs, outputs, ...options })]);
  }
  /**
   * Transfer `amount` of `asset` from `from` to `to` using one or two of the
   * sender's notes, with change back to the sender.
   */
  transfer(from, to, asset, amount, options = {}) {
    const { inputs, change } = this.select(from, asset, amount);
    return this.spend(
      inputs,
      [[to, asset, amount], ...(change > 0n ? [[from, asset, change]] : [])],
      options,
    );
  }
  /** Up to two notes of `holder` covering `amount`; returns the change. */
  select(holder, asset, amount) {
    amount = BigInt(amount);
    const notes = this.unspent(holder, asset);
    for (const n of notes)
      if (BigInt(n.note.amount) >= amount) return { inputs: [n], change: BigInt(n.note.amount) - amount };
    for (let i = 0; i < notes.length; i++)
      for (let j = i + 1; j < notes.length; j++) {
        const total = BigInt(notes[i].note.amount) + BigInt(notes[j].note.amount);
        if (total >= amount) return { inputs: [notes[i], notes[j]], change: total - amount };
      }
    throw Error(`Fixture holder ${holder} cannot cover ${amount}`);
  }
  /**
   * Both halves of one exchange: `a` gives amountA of assetA and takes
   * amountB of assetB from `b`. Each side: one output for what it receives,
   * one for its change (or a dummy).
   */
  exchange({ a, b, assetA, amountA, assetB, amountB, isPublic, expires }) {
    const kind = isPublic ? KIND.EXCHANGE_PUBLIC : KIND.EXCHANGE_PRIVATE,
      expiry = expires ?? this.height + 20,
      sides = [
        { holder: a, give: [assetA, amountA], take: [assetB, amountB] },
        { holder: b, give: [assetB, amountB], take: [assetA, amountA] },
      ].map((side) => {
        const { inputs, change } = this.select(side.holder, side.give[0], side.give[1]),
          outputs = [this.#newNote(side.holder, side.take[0], side.take[1])];
        outputs.push(change > 0n ? this.#newNote(side.holder, side.give[0], change) : this.#dummyOutput());
        return { inputs, outputs };
      }),
      nonce = this.random("exchange-nonce"),
      terms = {
        asset_a: assetA,
        amount_a: String(amountA),
        asset_b: assetB,
        amount_b: String(amountB),
      },
      leaves = sides.map((s) => s.outputs.map((o) => o.leaf)),
      binding = this.kit.exchangeBinding({
          chain: this.chain,
          domain: this.domain,
          kind,
          assetA,
          amountA: BigInt(amountA),
          assetB,
          amountB: BigInt(amountB),
          expires: BigInt(expiry),
          outputsRole0: leaves[0],
          outputsRole1: leaves[1],
          nonce,
        });
    const parts = sides.map((side, role) =>
      this.#proof({
        kind,
        role,
        expires: expiry,
        inputs: side.inputs,
        outputRecords: side.outputs,
        public: {
          exchange_binding: binding,
          ...(isPublic
            ? {
                swap_asset_a: assetA,
                swap_amount_a: String(amountA),
                swap_asset_b: assetB,
                swap_amount_b: String(amountB),
              }
            : {}),
        },
        private: { terms: { ...terms, counter_outputs: leaves[1 - role], nonce } },
      }),
    );
    return this.#finish(parts);
  }
  /**
   * POOL_BUY / POOL_SELL intent: pays exactly `amountIn` of `valueAsset` to
   * pool `poolId`, change back to the trader, and names a fresh recipient
   * binding for the note the LEDGER creates.
   */
  poolIntent({ holder, side, poolId, valueAsset, amountIn, minOut, expires }) {
    const { inputs, change } = this.select(holder, valueAsset, amountIn),
      k = this.keys(holder),
      salt = this.random("recipient-salt"),
      third = this.envelope("pool-out"),
      part = this.#proof({
        kind: side === "buy" ? KIND.POOL_BUY : KIND.POOL_SELL,
        expires: expires ?? this.height + 10,
        inputs,
        outputs: change > 0n ? [[holder, valueAsset, change]] : [],
        public: {
          market_ref: poolId,
          value_asset: valueAsset,
          value_amount: String(amountIn),
          min_out: String(minOut),
          recipient_binding: this.kit.binding(this.chain, k.owner, salt),
          market_envelope: this.kit.envelopeHash(this.chain, 2, third, this.genesis.envelopeBytes),
        },
        private: { recipient_owner: k.owner, recipient_salt: salt },
      });
    part.envelopes = [...part.envelopes, third];
    const built = this.#finish([part]);
    this.poolPending.set(built.statements[0].recipient_binding, { holder, owner: k.owner, salt });
    return built;
  }
  /**
   * LAUNCH: a shielded spend (a self-transfer of one of the holder's notes)
   * bound to `paramsHash`, paying the launch fee as the public value leg, and
   * carrying the public launch parameters.
   */
  launch({ holder, params, paramsHash, feeAsset = ZERO32, feeAmount = "0", spendAsset }) {
    const asset = feeAmount !== "0" ? feeAsset : spendAsset,
      { inputs, change } = this.select(holder, asset, BigInt(feeAmount) > 0n ? feeAmount : 1n),
      back = feeAmount !== "0" ? change : change + 1n,
      part = this.#proof({
        kind: KIND.LAUNCH,
        inputs,
        outputs: back > 0n ? [[holder, asset, back]] : [],
        public: { market_ref: paramsHash, value_asset: feeAsset, value_amount: String(feeAmount) },
      });
    return this.#finish([part], { launch: params });
  }

  /**
   * Follows one accepted block (ledger.effects(height)): appends every leaf
   * in order, starts tracking this world's own notes, marks spent notes and
   * adopts ledger-created pool outputs.
   */
  observe(effects, tape = []) {
    if (effects.height !== this.height + 1) throw Error("Fixture world must observe every block in order");
    const spent = new Set(effects.transactions.flatMap((t) => t.nullifiers));
    for (const transaction of effects.transactions) {
      const entry = tape.find((t) => t.id === transaction.id && t.output);
      transaction.leaves.forEach((leaf, i) => {
        let record = this.pending.get(leaf);
        if (!record && entry && i === 2) {
          // The ledger-created note: (asset_out, amount_out, owner, salt).
          for (const [binding, p] of this.poolPending) {
            const candidate = this.kit.leaf(entry.output.asset, entry.output.amount, binding);
            if (candidate === leaf) {
              record = this.#record(p.holder, {
                asset: entry.output.asset,
                amount: entry.output.amount,
                owner: p.owner,
                salt: p.salt,
              });
              this.poolPending.delete(binding);
              break;
            }
          }
        }
        const track = !!record && record.note.amount !== "0";
        const position = this.tree.append(leaf, track);
        if (position !== transaction.firstPosition + i) throw Error("Fixture world lost the leaf order");
        if (record) {
          this.pending.delete(leaf);
          if (track) {
            record.position = position;
            this.notes.push(record);
          }
        }
      });
    }
    for (const n of this.notes)
      if (!n.spent && spent.has(n.nullifier)) {
        n.spent = true;
        this.tree.forget(n.position);
      }
    if (this.tree.rootHex() !== effects.noteRoot) throw Error("Fixture world root differs from the block");
    this.height = effects.height;
  }
}

// ---------------------------------------------------------------------------
// Fixture chain on disk
// ---------------------------------------------------------------------------
export function fixtureChainIdV4(seed = DEFAULT_SEED_V4) {
  return Buffer.concat([
    Buffer.from(FIXTURE_CHAIN_PREFIX_V4, "ascii"),
    derive(seed, "chain-id").subarray(0, 8),
  ]).toString("hex");
}
/** Deterministic throwaway validator keys of a fixture seed (publicly derivable: TEST-ONLY). */
export const fixtureValidatorKeysV4 = (seed = DEFAULT_SEED_V4) =>
  ml_dsa87.keygen(derive(seed, "validator-key"));
export function fixtureGenesisV4(seed = DEFAULT_SEED_V4, overrides = {}) {
  return buildGenesisV4({
    validatorPublicKey: fixtureValidatorKeysV4(seed).publicKey,
    proofImageId: FIXTURE_IMAGE_ID_V4,
    chainId: fixtureChainIdV4(seed),
    genesisTime: FIXTURE_GENESIS_TIME,
    notice: FIXTURE_NOTICE_V4,
    ...overrides,
  });
}
export const isFixtureGenesisV4 = (genesis) =>
  genesis?.version === 4 &&
  genesis.proofImageId === FIXTURE_IMAGE_ID_V4 &&
  typeof genesis.chainId === "string" &&
  Buffer.from(genesis.chainId, "hex").subarray(0, 24).toString("ascii") === FIXTURE_CHAIN_PREFIX_V4;

/** Launch parameters in the market module's public JSON form. */
export const fixtureLaunchParams = (quoteAsset, seed = DEFAULT_SEED_V4, label = "launch-1") => ({
  name: "Fixture Token",
  ticker: "FIXT",
  decimals: 6,
  metadataHash: hexOf(derive(seed, `metadata:${label}`)),
  quoteAsset,
  curveSupply: "1000000000",
  virtualQuote: "5000000",
  feeBps: 100,
  protocolFeeShareBps: 2000,
  graduationQuote: "0",
  launchSalt: hexOf(derive(seed, `launch-salt:${label}`)),
});

/**
 * Runs the fixture scenario on `ledger` (a loaded LedgerV4 proposer using
 * fixtureVerifierV4). Returns the world and a public summary. With a market
 * module the scenario includes a launch, two buys and a sell.
 *
 * By default each step is sealed by `ledger` itself (SOLO sealing, a
 * single-validator chain). With `submit(transactions) -> Promise<ids>` the
 * transactions are handed to something else that gets them committed (a
 * multi-validator consensus network); `submit` must resolve once every one of
 * them is in a block `ledger` has applied.
 */
export async function runFixtureScenarioV4(ledger, { seed = DEFAULT_SEED_V4, market = null, submit = null, kit = KIT_V4 } = {}) {
  const world = new FixtureWorldV4({ genesis: ledger.genesis, domain: ledger.domain, seed, kit }),
    steps = [];
  const include = async (label, builts) => {
    const list = Array.isArray(builts) ? builts : [builts];
    if (submit) {
      const ids = await submit(list.map((b) => b.transaction));
      for (let height = world.height + 1; height <= ledger.height; height++)
        world.observe(ledger.effects(height), ledger.tape);
      steps.push({ label, height: ledger.height, transactions: ids });
      return ledger.block(ledger.height);
    }
    const { block, results } = await ledger.proposeBlock(list.map((b) => b.transaction));
    for (const r of results) if (!r.ok) throw r.error;
    world.observe(ledger.effects(block.height), ledger.tape);
    steps.push({ label, height: block.height, transactions: results.map((r) => r.id) });
    return block;
  };
  // 1-2. Two plain assets.
  const quote = world.issuance("quote", [["alice", 600_000_000n], ["bob", 400_000_000n]]);
  await include("issuance: quote asset to alice and bob", quote);
  const token = world.issuance("token-x", [["bob", 1_000_000n]]);
  await include("issuance: plain asset X to bob", token);
  const Q = quote.asset,
    X = token.asset;
  // 3. Two spends with change in ONE block.
  await include("block with two spends with change", [
    world.transfer("alice", "carol", Q, 250_000_000n),
    world.transfer("bob", "dave", X, 1_000n),
  ]);
  // 4. Public exchange (one tape entry), 5. private exchange (no tape entry).
  await include(
    "public exchange: alice gives quote, takes X from bob",
    world.exchange({ a: "alice", b: "bob", assetA: Q, amountA: 10_000_000n, assetB: X, amountB: 5_000n, isPublic: true }),
  );
  await include(
    "private exchange: carol gives quote, takes X from bob",
    world.exchange({ a: "carol", b: "bob", assetA: Q, amountA: 1_234_567n, assetB: X, amountB: 321n, isPublic: false }),
  );
  // 6. Merge two notes into one.
  const bobs = world.unspent("bob", Q);
  await include(
    "merge: two inputs, one output",
    world.spend(bobs.slice(0, 2), [
      ["bob", Q, bobs.slice(0, 2).reduce((s, n) => s + BigInt(n.note.amount), 0n)],
    ]),
  );
  let pool = null;
  if (market && ledger.marketApi) {
    const params = fixtureLaunchParams(Q, seed),
      ids = market.launchIds(ledger.chainId, params),
      fee = ledger.genesis.market.launchFee;
    await include(
      "launch: alice launches a token (public parameters)",
      world.launch({ holder: "alice", params, paramsHash: ids.paramsHash, feeAsset: fee.asset, feeAmount: fee.amount, spendAsset: Q }),
    );
    // The token as notes hold it (v5: PB_19 of the market's token id; v4: the id itself).
    const token = kit.tokenAsset ? kit.tokenAsset(ids.tokenAsset) : ids.tokenAsset;
    pool = { poolId: ids.poolId, tokenAsset: ids.tokenAsset, quoteAsset: Q, ...(token !== ids.tokenAsset ? { tokenAssetInProof: token } : {}) };
    await include(
      "pool buy: alice",
      world.poolIntent({ holder: "alice", side: "buy", poolId: ids.poolId, valueAsset: Q, amountIn: 2_000_000n, minOut: 1n }),
    );
    await include(
      "pool buy: carol",
      world.poolIntent({ holder: "carol", side: "buy", poolId: ids.poolId, valueAsset: Q, amountIn: 500_000n, minOut: 1n }),
    );
    const held = world.balance("alice", token);
    await include(
      "pool sell: alice sells part of what she bought",
      world.poolIntent({ holder: "alice", side: "sell", poolId: ids.poolId, valueAsset: token, amountIn: held / 3n, minOut: 1n }),
    );
  }
  return { world, steps, assets: { quote: Q, tokenX: X }, pool };
}

/**
 * Builds a fresh, isolated, deterministic TEST-ONLY v4 chain in an EMPTY
 * directory that is not inside any `.runtime`. Writes genesis.json,
 * proposer/signing-key.json (throwaway, publicly derivable), the block log
 * and fixture.json (public manifest).
 */
export async function buildFixtureChainV4({ directory, seed = DEFAULT_SEED_V4, market = null } = {}) {
  if (typeof directory !== "string" || !directory) throw Error("An explicit fixture directory is required");
  const dir = path.resolve(directory);
  if (pathTouchesRuntime(dir))
    throw Error("Refusing to operate inside a .runtime directory; fixture chains require an isolated directory");
  if (fs.existsSync(dir)) {
    if (!fs.statSync(dir).isDirectory()) throw Error("Fixture path is not a directory");
    if (fs.readdirSync(dir).length !== 0) throw Error("Refusing to build a fixture chain in a non-empty directory");
  }
  const keys = fixtureValidatorKeysV4(seed),
    genesis = fixtureGenesisV4(seed, { marketEnabled: !!market });
  fs.mkdirSync(path.join(dir, "proposer"), { recursive: true });
  fs.writeFileSync(path.join(dir, "genesis.json"), JSON.stringify(genesis, null, 2) + "\n", { flag: "wx" });
  fs.writeFileSync(path.join(dir, "proposer", "signing-key.json"), JSON.stringify([...keys.secretKey]), { flag: "wx" });
  let now = FIXTURE_GENESIS_TIME;
  const ledger = await new LedgerV4(genesis, path.join(dir, "proposer"), {
    secretKey: keys.secretKey,
    verifier: fixtureVerifierV4,
    market,
    clock: () => (now += 1000),
    deterministicSignatures: true,
  }).load();
  try {
    const { steps, assets, pool } = await runFixtureScenarioV4(ledger, { seed, market });
    const manifest = {
      format: FIXTURE_FORMAT_V4,
      notice: FIXTURE_NOTICE_V4,
      verifier: FIXTURE_VERIFIER_LABEL_V4,
      seed,
      chainId: genesis.chainId,
      genesisHash: ledger.genesisHash,
      height: ledger.height,
      tip: ledger.tip(),
      noteRoot: ledger.frontier.rootHex(),
      noteCount: ledger.frontier.size,
      nullifierCount: ledger.nullifiers.size,
      marketRoot: ledger.marketRoot(),
      tapeEntries: ledger.tape.length,
      assets,
      pool,
      steps,
    };
    fs.writeFileSync(path.join(dir, "fixture.json"), JSON.stringify(manifest, null, 2) + "\n", { flag: "wx" });
    return manifest;
  } finally {
    ledger.close();
  }
}

/** Replays a fixture chain as a FOLLOWER (no key) and returns its public summary. */
export async function replayFixtureChainV4({ directory, market = null } = {}) {
  const dir = path.resolve(directory);
  if (pathTouchesRuntime(dir)) throw Error("Refusing to operate inside a .runtime directory");
  const genesis = JSON.parse(fs.readFileSync(path.join(dir, "genesis.json"), "utf8"));
  if (!isFixtureGenesisV4(genesis)) throw Error("Not a TEST-ONLY v4 fixture genesis");
  const ledger = await new LedgerV4(genesis, path.join(dir, "proposer"), {
    verifier: fixtureVerifierV4,
    market,
  }).load();
  try {
    return {
      height: ledger.height,
      tip: ledger.tip(),
      noteRoot: ledger.frontier.rootHex(),
      noteCount: ledger.frontier.size,
      nullifierCount: ledger.nullifiers.size,
      marketRoot: ledger.marketRoot(),
      tapeEntries: ledger.tape.length,
    };
  } finally {
    ledger.close();
  }
}
