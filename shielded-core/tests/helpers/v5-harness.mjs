// Shared fixture for the statement-v5 ledger tests: the v4 harness pattern with a v5 genesis,
// the v5 fixture world (js/fixture-chain-v5.mjs) and the TEST-ONLY v5 verifier.
//
// IMPORTANT: the injected verifier PROVES NOTHING CRYPTOGRAPHIC (labelled journal echoes).
// These tests exercise the LEDGER's rules on v5 statements. Temp directories, throwaway keys.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { buildGenesisV5 } from "../../js/v5-genesis.mjs";
import { LedgerV4, LedgerError, blockCommitmentV4, soloCertificateV4, genesisBindingV4 } from "../../js/v4-ledger.mjs";
import {
  FixtureWorldV5,
  fixtureVerifierV5,
  encodeFixtureProofV5,
  FIXTURE_CIRCUIT_ID_V5,
  FIXTURE_PARAMETER_SET_V5,
} from "../../js/fixture-chain-v5.mjs";
import { encodeJournal, bytesToHex, externalAsset } from "../../js/v5-codec.mjs";
import * as stubMarket from "./v4-market-stub.mjs";
import { snapshot, START_TIME } from "./v4-harness.mjs";

export { stubMarket, LedgerError, FIXTURE_CIRCUIT_ID_V5, snapshot, START_TIME };

export async function v5Harness(t, { market = stubMarket, genesis: overrides = {}, seed = "v5-harness" } = {}) {
  const keys = ml_dsa87.keygen(),
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "lathen-v5-")),
    clock = { now: START_TIME },
    ledgers = [];
  t.after(() => {
    for (const ledger of ledgers) ledger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const genesis = buildGenesisV5({
    validatorPublicKey: keys.publicKey,
    circuitId: FIXTURE_CIRCUIT_ID_V5,
    parameterSetId: FIXTURE_PARAMETER_SET_V5,
    genesisTime: START_TIME - 1,
    marketEnabled: market !== null,
    ...overrides,
  });
  const control = { calls: 0, override: null, inputs: [] };
  const verifier = async (command, input, options) => {
    control.calls++;
    control.inputs.push({ command, input, options });
    if (control.override) return control.override(command, input, options);
    return fixtureVerifierV5(command, input, options);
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
    world = new FixtureWorldV5({ genesis, domain: ledger.domain, seed });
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
    async include(...builts) {
      clock.now += 1000;
      const { block, results } = await ledger.proposeBlock(builts.map((b) => b.transaction));
      for (const r of results) if (!r.ok) throw r.error;
      world.observe(ledger.effects(block.height), ledger.tape);
      return block;
    },
    async fund() {
      const quote = world.issuance("quote", [["alice", 600_000_000n], ["bob", 400_000_000n]]);
      await f.include(quote);
      const token = world.issuance("token-x", [["bob", 1_000_000n], ["carol", 500_000n]]);
      await f.include(token);
      return { Q: quote.asset, X: token.asset };
    },
    /** Launches a pool priced in `quoteAsset`; returns the market ids and the token's in-proof Digest. */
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
        built = world.launch({ holder, params, paramsHash: ids.paramsHash, feeAsset: fee.asset, feeAmount: fee.amount, spendAsset: quoteAsset });
      await f.include(built);
      return { params, ...ids, token: externalAsset(ids.tokenAsset), built };
    },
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
    retarget(built, k, changes, { canonical = true } = {}) {
      const statement = { ...built.statements[k], ...changes },
        journal = bytesToHex(encodeJournal(statement, { canonical })),
        transaction = structuredClone(built.transaction);
      transaction.journals[k] = journal;
      transaction.proofs[k] = encodeFixtureProofV5(journal);
      return transaction;
    },
    sign(block) {
      const out = { ...block };
      out.commitment = blockCommitmentV4(out);
      out.certificate = soloCertificateV4(genesisBindingV4(genesis), out.height, out.commitment, keys.secretKey);
      return out;
    },
  };
  return f;
}
