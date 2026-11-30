// Acceptance hooks. The production acceptor IS the node's follower logic: an
// in-memory `Ledger` (js/ledger.mjs) that verifies the ML-DSA block signature,
// the proof receipt against the pinned image, and the full state transition.
// The indexer never sees a journal the ledger did not accept.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Ledger } from "../js/ledger.mjs";
import { proofProcess } from "../js/proof-process.mjs";
import { KIND, normalizeStatement } from "../js/v3-codec.mjs";

// `verifier` undefined => the ledger's real default (genuine receipt
// verification through the pinned prover binary). Tests inject a verifier and
// MUST pass a label that says so.
export function ledgerFollowerAcceptor({
  genesis,
  upgrades = [],
  verifier,
  label,
  scratchDirectory,
}) {
  if (verifier && !label)
    throw Error("An injected verifier must be labelled explicitly");
  // Ledger's constructor requires a directory; blocks are applied with
  // persist=false so nothing but the empty directory is ever created.
  const directory =
    scratchDirectory ??
    fs.mkdtempSync(path.join(os.tmpdir(), "lathen-indexer-follower-"));
  // One entry per verifier call of the block being accepted: one for a v1/v2
  // block, one or two (exchange halves) for a v3 block.
  let captured = [];
  const options = { upgrades };
  const inner = verifier ?? proofProcess;
  const capture = async (...args) => {
    const result = await inner(...args);
    captured.push(result?.statement ?? null);
    return result;
  };
  const fresh = () =>
    new Ledger(genesis, directory, { ...options, verifier: capture });
  let ledger = fresh();
  const hexOf = (x) =>
    typeof x === "string" ? x : Buffer.from(x).toString("hex");

  async function accept(block) {
    const height = ledger.blocks.length,
      trades = ledger.trades.length;
    captured = [];
    await ledger.exclusive(() => ledger.apply(block, false));
    const statements = captured;
    captured = [];
    if (
      ledger.blocks.length !== height + 1 ||
      ledger.blocks.at(-1).commitment !== block.commitment ||
      statements.length < 1 ||
      statements.some((s) => !s)
    )
      throw Error("Follower did not accept this block as its next block");
    if (ledger.ruleAt(block.height).version >= 3)
      return acceptedV3(block, statements, ledger.trades.slice(trades));
    if (statements.length !== 1)
      throw Error("Follower did not accept this block as its next block");
    const statement = statements[0];
    // Defence in depth: the journal position read by the indexer must agree
    // with the node's own `/trades` derivation for this block.
    const derived = ledger.trades.slice(trades);
    if (
      derived.length !== (statement.swap ? 1 : 0) ||
      (statement.swap &&
        (derived[0].height !== block.height ||
          derived[0].assetA !== hexOf(statement.swap.asset_a) ||
          derived[0].assetB !== hexOf(statement.swap.asset_b) ||
          derived[0].amountA !== statement.swap.amount_a ||
          derived[0].amountB !== statement.swap.amount_b))
    )
      throw Error("Journal disclosure differs from the node's trade tape");
    // Hand over ONLY the public market fields. Nullifiers, output
    // commitments, envelope hashes, roots and expiry stay inside the follower.
    return {
      statement: {
        version: statement.version,
        swap: statement.swap
          ? {
              asset_a: statement.swap.asset_a,
              amount_a: statement.swap.amount_a,
              asset_b: statement.swap.asset_b,
              amount_b: statement.swap.amount_b,
            }
          : null,
        issuance: statement.issuance
          ? { asset: statement.issuance.asset }
          : null,
      },
    };
  }
  /**
   * Statement v3 block (already accepted by the follower ledger above). The
   * market fields are read from the verified journals and must agree with the
   * node's own tape derivation: a public exchange pair yields exactly one
   * entry, everything else (spend, issuance, private exchange) yields none.
   * The block's signed time is handed over with them.
   */
  function acceptedV3(block, raw, derived) {
    const s = raw.map((x) => normalizeStatement(x));
    if (s.length !== block.transaction.proofs.length)
      throw Error("Follower did not accept this block as its next block");
    const swap =
      s.length === 2 && s[0].kind === KIND.EXCHANGE_PUBLIC
        ? {
            asset_a: s[0].swap_asset_a,
            amount_a: s[0].swap_amount_a,
            asset_b: s[0].swap_asset_b,
            amount_b: s[0].swap_amount_b,
          }
        : null;
    if (
      derived.length !== (swap ? 1 : 0) ||
      (swap &&
        (derived[0].height !== block.height ||
          derived[0].time !== block.time ||
          derived[0].assetA !== swap.asset_a ||
          derived[0].assetB !== swap.asset_b ||
          derived[0].amountA !== swap.amount_a ||
          derived[0].amountB !== swap.amount_b))
    )
      throw Error("Journal disclosure differs from the node's trade tape");
    return {
      statement: {
        version: 3,
        swap,
        issuance:
          s.length === 1 && s[0].kind === KIND.ISSUANCE
            ? { asset: s[0].issuance_asset }
            : null,
      },
      // Milliseconds, proposer-set, covered by the verified block signature.
      time: block.time,
    };
  }
  async function rollbackTo(height) {
    const kept = ledger.blocks.slice(0, height);
    ledger = fresh();
    for (const block of kept) await ledger.apply(block, false);
  }
  return {
    label: label ?? `${genesis.proofSuite} pinned-image follower verification`,
    chainId: genesis.chainId,
    get genesisHash() {
      return ledger.genesisHash;
    },
    accept,
    rollbackTo,
    close() {
      if (!scratchDirectory)
        fs.rmSync(directory, { recursive: true, force: true });
    },
  };
}
