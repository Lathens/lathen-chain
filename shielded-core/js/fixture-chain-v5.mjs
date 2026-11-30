// TEST-ONLY deterministic statement-v5 fixture chain.
//
// NOTHING HERE IS CRYPTOGRAPHIC EVIDENCE. Fixture "proofs" are labelled strings carrying the
// 668 journal bytes; the fixture verifier checks that they carry the journal it is given and
// performs NO verification. Keys and secrets derive from a public seed. A fixture chain has no
// value and is not the Lathen chain.
//
// What IS real: every Poseidon2 hash, digest, journal, witness, tree path and ledger rule. The
// world and the scenario are those of js/fixture-chain-v4.mjs, run with the v5 kit below
// (the shared code differs only in the hash kit), so every kind is covered: issuance, spends,
// public and private exchange, merge, launch, pool buys and a pool sell.
import fs from "node:fs";
import path from "node:path";
import { createHmac } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import * as c5 from "./v5-codec.mjs";
import { WitnessSet, DEPTH } from "./v5-tree.mjs";
import { buildGenesisV5, pathTouchesRuntime } from "./v5-genesis.mjs";
import { genesisLeavesV5 } from "./v5-native.mjs";
import { LedgerV4 } from "./v4-ledger.mjs";
import { FixtureWorldV4, checkWitnessWith, runFixtureScenarioV4, fixtureLaunchParams, FIXTURE_GENESIS_TIME } from "./fixture-chain-v4.mjs";

export { fixtureLaunchParams, FIXTURE_GENESIS_TIME };
export const FIXTURE_FORMAT_V5 = "lathen-fixture-chain/v5-1";
export const FIXTURE_NOTICE_V5 =
  "TEST-ONLY synthetic statement-v5 fixture chain. Not the Lathen chain. No genuine proofs; publicly derivable throwaway keys; no value.";
export const FIXTURE_VERIFIER_LABEL_V5 =
  "TEST-ONLY, not cryptographic: proofs are labelled journal echoes accepted by an injected test verifier, not STARK proofs";
export const FIXTURE_PROOF_PREFIX_V5 = "LATHEN-FIXTURE:TEST-ONLY:NOT-A-STARK-PROOF:V5:";
// ASCII "TEST-ONLY-NOT-A-V5-CIRCUIT-ID..." - deliberately not a circuit identifier.
export const FIXTURE_CIRCUIT_ID_V5 = Buffer.from("TEST-ONLY-NOT-A-V5-CIRCUIT-ID...").toString("hex");
export const FIXTURE_PARAMETER_SET_V5 = "test-only-not-a-parameter-set";
export const FIXTURE_CHAIN_SEED_PREFIX_V5 = "lathen-fixture-TEST-ONLY-v5:";
export const DEFAULT_SEED_V5 = "lathen-fixture-v5-seed-1";

/** A labelled TEST-ONLY "proof": the prefix and base64 of the 668 journal bytes. */
export function encodeFixtureProofV5(journal, tag = "") {
  const bytes = typeof journal === "string" ? Buffer.from(journal, "hex") : Buffer.from(journal);
  if (bytes.length !== c5.JOURNAL_BYTES) throw Error("A fixture proof carries exactly one journal");
  return FIXTURE_PROOF_PREFIX_V5 + bytes.toString("base64") + (tag ? `:${tag}` : "");
}
export function fixtureJournalV5(proof) {
  if (typeof proof !== "string" || !proof.startsWith(FIXTURE_PROOF_PREFIX_V5)) throw Error("Not a labelled TEST-ONLY fixture v5 proof");
  const text = proof.slice(FIXTURE_PROOF_PREFIX_V5.length).split(":")[0],
    journal = Buffer.from(text, "base64");
  if (journal.toString("base64") !== text || journal.length !== c5.JOURNAL_BYTES) throw Error("Not a labelled TEST-ONLY fixture v5 proof");
  return journal;
}
/**
 * TEST-ONLY verifier with the v5 call shape of LedgerV4:
 *   ("verify", { proof, journal }, { version: 5, circuitId, parameterSetId })
 * It performs NO cryptographic verification. Like the shipped verifier it runs the public
 * statement rules on the journal it is GIVEN, and it "accepts" only a fixture proof carrying
 * exactly those bytes. It reports FIXTURE_CIRCUIT_ID_V5, so a genesis pinning a real circuit
 * rejects everything it returns.
 */
export async function fixtureVerifierV5(command, input, options) {
  if (command !== "verify" || options?.version !== 5) throw Error("Fixture v5 verifier only verifies statement v5");
  const carried = fixtureJournalV5(input?.proof).toString("hex");
  if (typeof input.journal !== "string" || input.journal !== carried) return { verified: false, testOnly: true };
  c5.validateStatement(input.journal);
  return { verified: true, circuitId: FIXTURE_CIRCUIT_ID_V5, journal: input.journal, testOnly: true };
}

/** The v5 hash kit for the shared fixture world (argument order of the v4 kit). */
export const KIT_V5 = Object.freeze({
  version: 5,
  label: "v5",
  CodecError: c5.V5CodecError,
  decodeWitness: (b) => c5.decodeWitness(b),
  encodeWitness: (w) => c5.encodeWitness(w),
  journalHex: (s) => c5.bytesToHex(c5.encodeJournal(s)),
  journalOfWitness: (wire) => c5.bytesToHex(wire.subarray(4, 4 + c5.JOURNAL_BYTES)),
  owner: (ask, nk) => c5.ownerOf(ask, nk),
  binding: (chain, owner, salt) => c5.noteBinding(chain, owner, salt),
  leaf: (asset, amount, binding) => c5.noteLeaf(binding, asset, BigInt(amount)),
  nullifier: (nk, chain, leaf) => c5.noteNullifier(nk, leaf, chain),
  assetId: (chain, secret) => c5.assetId(chain, secret),
  cap: (asset, supply, salt) => c5.issuanceCap(salt, asset, BigInt(supply)),
  exchangeBinding: (t) => c5.exchangeBinding(t),
  envelopeHash: (chain, slot, env, size) => c5.envelopeHash(chain, slot, env, size),
  merkleRoot: (leaf, index, path) => c5.merkleRoot(leaf, index, path),
  // A canonical digest from public seed bytes (TEST-ONLY; a wallet uses randomDigest()).
  secret: (bytes) => c5.byteHashHex(20, bytes),
  WitnessSet,
  DEPTH,
  genesisLeaves: (g) => genesisLeavesV5(g),
  proof: (journalHex) => encodeFixtureProofV5(journalHex),
  tokenAsset: (marketTokenId) => c5.externalAsset(marketTokenId),
});
export const checkWitnessV5 = (bytes) => checkWitnessWith(KIT_V5, bytes);

/** The shared deterministic world with the v5 kit. */
export class FixtureWorldV5 extends FixtureWorldV4 {
  constructor(options) {
    super({ seed: DEFAULT_SEED_V5, ...options, kit: KIT_V5 });
  }
}

const derive = (seed, label) => createHmac("sha256", "Lathen/fixture-chain-v5/TEST-ONLY").update(`${seed}\n${label}`).digest();
/** PB_17 of a labelled seed: a canonical Digest chain id. */
export const fixtureChainIdV5 = (seed = DEFAULT_SEED_V5) => c5.chainIdFromSeed(new TextEncoder().encode(FIXTURE_CHAIN_SEED_PREFIX_V5 + seed));
export const fixtureValidatorKeysV5 = (seed = DEFAULT_SEED_V5) => ml_dsa87.keygen(derive(seed, "validator-key"));
export function fixtureGenesisV5(seed = DEFAULT_SEED_V5, overrides = {}) {
  return buildGenesisV5({
    validatorPublicKey: fixtureValidatorKeysV5(seed).publicKey,
    circuitId: FIXTURE_CIRCUIT_ID_V5,
    parameterSetId: FIXTURE_PARAMETER_SET_V5,
    chainId: fixtureChainIdV5(seed),
    genesisTime: FIXTURE_GENESIS_TIME,
    notice: FIXTURE_NOTICE_V5,
    ...overrides,
  });
}
export const isFixtureGenesisV5 = (genesis) => genesis?.version === 5 && genesis.circuitId === FIXTURE_CIRCUIT_ID_V5;

/** The fixture scenario (every kind) on a loaded v5 LedgerV4 using fixtureVerifierV5. */
export const runFixtureScenarioV5 = (ledger, options = {}) =>
  runFixtureScenarioV4(ledger, { seed: DEFAULT_SEED_V5, ...options, kit: KIT_V5 });

/** A fresh, isolated, deterministic TEST-ONLY v5 chain in an EMPTY directory (not in `.runtime`). */
export async function buildFixtureChainV5({ directory, seed = DEFAULT_SEED_V5, market = null } = {}) {
  if (typeof directory !== "string" || !directory) throw Error("An explicit fixture directory is required");
  const dir = path.resolve(directory);
  if (pathTouchesRuntime(dir)) throw Error("Refusing to operate inside a .runtime directory; fixture chains require an isolated directory");
  if (fs.existsSync(dir) && (!fs.statSync(dir).isDirectory() || fs.readdirSync(dir).length !== 0))
    throw Error("Refusing to build a fixture chain in a non-empty directory");
  const keys = fixtureValidatorKeysV5(seed),
    genesis = fixtureGenesisV5(seed, { marketEnabled: !!market });
  fs.mkdirSync(path.join(dir, "proposer"), { recursive: true });
  fs.writeFileSync(path.join(dir, "genesis.json"), JSON.stringify(genesis, null, 2) + "\n", { flag: "wx" });
  fs.writeFileSync(path.join(dir, "proposer", "signing-key.json"), JSON.stringify([...keys.secretKey]), { flag: "wx" });
  let now = FIXTURE_GENESIS_TIME;
  const ledger = await new LedgerV4(genesis, path.join(dir, "proposer"), {
    secretKey: keys.secretKey,
    verifier: fixtureVerifierV5,
    market,
    clock: () => (now += 1000),
    deterministicSignatures: true,
  }).load();
  try {
    const { steps, assets, pool } = await runFixtureScenarioV5(ledger, { seed, market });
    const manifest = {
      format: FIXTURE_FORMAT_V5,
      notice: FIXTURE_NOTICE_V5,
      verifier: FIXTURE_VERIFIER_LABEL_V5,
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

/** Replays a v5 fixture chain as a FOLLOWER (no key) and returns its public summary. */
export async function replayFixtureChainV5({ directory, market = null } = {}) {
  const dir = path.resolve(directory);
  if (pathTouchesRuntime(dir)) throw Error("Refusing to operate inside a .runtime directory");
  const genesis = JSON.parse(fs.readFileSync(path.join(dir, "genesis.json"), "utf8"));
  if (!isFixtureGenesisV5(genesis)) throw Error("Not a TEST-ONLY v5 fixture genesis");
  const ledger = await new LedgerV4(genesis, path.join(dir, "proposer"), { verifier: fixtureVerifierV5, market }).load();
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
