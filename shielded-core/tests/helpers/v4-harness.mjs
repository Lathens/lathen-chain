// Shared fixture for the statement-v4 ledger and node tests.
//
// IMPORTANT: the verifier injected here PROVES NOTHING CRYPTOGRAPHIC. It
// echoes the journal carried by a labelled TEST-ONLY "proof" string
// (js/fixture-chain-v4.mjs). These tests exercise the LEDGER's own rules; they
// say nothing about the v4 relation or STARK soundness. The market module is
// the TEST-ONLY stub in v4-market-stub.mjs unless a test passes another one.
//
// All state lives in a fresh os.tmpdir() directory with freshly generated
// throwaway ML-DSA-87 keys. Nothing here reads or writes any `.runtime`
// directory, opens existing key material, starts a service or spawns a prover.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { buildGenesisV4 } from "../../js/v4-genesis.mjs";
import { LedgerV4, LedgerError, blockCommitmentV4, soloCertificateV4, genesisBindingV4 } from "../../js/v4-ledger.mjs";
import {
  FixtureWorldV4,
  fixtureVerifierV4,
  encodeFixtureProofV4,
  FIXTURE_IMAGE_ID_V4,
} from "../../js/fixture-chain-v4.mjs";
import { encodeJournal } from "../../js/v4-codec.mjs";
import * as stubMarket from "./v4-market-stub.mjs";

export { stubMarket, LedgerError, FIXTURE_IMAGE_ID_V4 };
export const START_TIME = 1_900_000_000_000; // injected test clock (ms)

/** Everything observable about a ledger, for "state unchanged" assertions. */
export function snapshot(ledger) {
  return JSON.stringify({
    state: ledger.state(),
    tape: ledger.tape,
    launches: ledger.launches,
    headers: ledger.headers,
    assets: ledger.issuedAssets(),
    transactions: [...ledger.transactions.entries()],
    market: ledger.marketApi ? ledger.marketApi.serializeMarketState(ledger.market) : null,
    window: ledger.rootWindow.toJSON(),
    file: fs.existsSync(ledger.file) ? fs.statSync(ledger.file).size : null,
  });
}

/**
 * A throwaway v4 chain: genesis, proposer ledger, deterministic world.
 * @param options.market   market module (default: the TEST-ONLY stub); null disables markets
 * @param options.genesis  overrides for buildGenesisV4
 */
export async function v4Harness(t, { market = stubMarket, genesis: overrides = {}, seed = "v4-harness" } = {}) {
  const keys = ml_dsa87.keygen(),
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-v4-")),
    clock = { now: START_TIME },
    ledgers = [];
  t.after(() => {
    for (const ledger of ledgers) ledger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const genesis = buildGenesisV4({
    validatorPublicKey: keys.publicKey,
    proofImageId: FIXTURE_IMAGE_ID_V4,
    genesisTime: START_TIME - 1,
    marketEnabled: market !== null,
    ...overrides,
  });
  // TEST-ONLY verifier with hooks for negative tests.
  const control = { calls: 0, override: null };
  const verifier = async (command, input, options) => {
    control.calls++;
    if (control.override) return control.override(command, input, options);
    return fixtureVerifierV4(command, input, options);
  };
  async function open(role, options = {}) {
    const ledger = await new LedgerV4(genesis, path.join(dir, role), {
      secretKey: role.startsWith("proposer") ? keys.secretKey : null,
      verifier,
      market,
      clock: () => clock.now,
      ...options,
    }).load();
    ledgers.push(ledger);
    return ledger;
  }
  const ledger = await open("proposer"),
    world = new FixtureWorldV4({ genesis, domain: ledger.domain, seed });
  const f = {
    dir,
    keys,
    genesis,
    clock,
    ledger,
    world,
    verifier,
    control,
    market,
    open,
    /** Proposes ONE block with the given built transactions; every one must be accepted. */
    async include(...builts) {
      clock.now += 1000;
      const { block, results } = await ledger.proposeBlock(builts.map((b) => b.transaction));
      for (const r of results) if (!r.ok) throw r.error;
      world.observe(ledger.effects(block.height), ledger.tape);
      return block;
    },
    /** Two plain assets and funded holders: a common starting point. */
    async fund() {
      const quote = world.issuance("quote", [["alice", 600_000_000n], ["bob", 400_000_000n]]);
      await f.include(quote);
      const token = world.issuance("token-x", [["bob", 1_000_000n], ["carol", 500_000n]]);
      await f.include(token);
      return { Q: quote.asset, X: token.asset };
    },
    /** Launches a pool priced in `quoteAsset` (stub or real market module). */
    async launchPool(quoteAsset, holder = "alice", label = "launch-1") {
      const params = {
          name: "Harness Token",
          ticker: "HRNS",
          decimals: 6,
          metadataHash: "ab".repeat(32),
          quoteAsset,
          curveSupply: "1000000000",
          virtualQuote: "5000000",
          feeBps: 100,
          protocolFeeShareBps: 2000,
          graduationQuote: "0",
          launchSalt: Buffer.from(label.padEnd(32, ".")).toString("hex"),
        },
        ids = market.launchIds(genesis.chainId, params),
        fee = genesis.market.launchFee,
        built = world.launch({
          holder,
          params,
          paramsHash: ids.paramsHash,
          feeAsset: fee.asset,
          feeAmount: fee.amount,
          spendAsset: quoteAsset,
        });
      await f.include(built);
      return { params, ...ids, built };
    },
    /**
     * Asserts that proposing `transaction` is refused with exactly `message`
     * (a LedgerError) and leaves the ledger untouched.
     */
    async rejects(transaction, message, target = ledger) {
      const before = snapshot(target);
      await assert.rejects(
        () => target.propose(transaction),
        (error) => {
          assert.ok(error instanceof LedgerError, `expected a LedgerError, got ${error?.stack ?? error}`);
          assert.equal(error.message, message);
          return true;
        },
      );
      assert.equal(snapshot(target), before, "a rejected transaction must not change the ledger");
    },
    /** A copy of a built transaction with statement k replaced (journal and fixture "proof" rebuilt). */
    retarget(built, k, changes, { canonical = true } = {}) {
      const statement = { ...built.statements[k], ...changes },
        journal = encodeJournal(statement, { canonical }),
        transaction = structuredClone(built.transaction);
      transaction.journals[k] = journal.toString("hex");
      transaction.proofs[k] = encodeFixtureProofV4(journal);
      return transaction;
    },
    /**
     * Certifies an arbitrary header + body with the throwaway key of this SOLO chain
     * (a one-validator commit certificate), for block-level negative tests.
     */
    sign(block) {
      const out = { ...block };
      out.commitment = blockCommitmentV4(out);
      out.certificate = soloCertificateV4(genesisBindingV4(genesis), out.height, out.commitment, keys.secretKey);
      return out;
    },
  };
  return f;
}
