// Acceptance hook for a statement-v4 chain: a VERIFYING follower.
//
// Every block goes through the real v4 ledger (js/v4-ledger.mjs `apply`):
// ML-DSA header signature, parent linkage, block time, transaction root, every
// proof through the supplied verifier, every rule of FORMAT.md section 8 and
// the six state fields of the signed header.
//
// Independently of the ledger's own bookkeeping, this module runs the SAME
// market module the ledger runs over the block's launch and pool-intent
// transactions and compares
//   - the market root it derived with the `marketRoot` of the signed header
//     (before the ledger is asked to accept the block), and
//   - the launch and pool-trade records it derived with the records the
//     ledger emitted for that block (after acceptance).
// Any difference refuses the block.
//
// What the indexer receives per accepted block is public market data only:
//   { height, time, swaps, issuances, launches, poolTrades }
// Transaction ids, nullifiers, note commitments, recipient bindings, envelope
// hashes, anchor roots, minimum outputs and expiries stay in here.
//
// Storage: with a state directory the follower keeps its chain in the node's
// persistent store (js/store/, <state>/generation-<n>/store). A restart adopts
// the store's checkpoint and verifies NO proof again (this follower verified
// every block before it wrote it); the public market index is then rebuilt
// from the stored block bodies, whose record checksums are checked on the way,
// and every market record is derived and cross-checked again. A directory left
// by the earlier block-log layout is verified once more in full and moved into
// the store. Without a state directory a scratch log is used and deleted.
//
// The follower verifies the commit certificate of every block against the
// validator set in force at that height and follows quorum-signed set updates,
// so it can follow ANY node (validator or follower) over the HTTP API.
//
// There is NO built-in v4 proof verifier. The caller must supply one together
// with a label that says what it is; tests inject a TEST-ONLY verifier and the
// label says so. That label is served as `/status.verifier`.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { LedgerV4, blockCommitmentV4 } from "../js/v4-ledger.mjs";
import { KIND, ZERO32 } from "../js/v4-codec.mjs";
import { EMPTY_ROOT_HEX } from "../js/v4-tree.mjs";
import { IndexerError } from "./market-state.mjs";

const GENERATION = /^generation-([0-9]{1,9})$/;
const plain = (record) => JSON.parse(JSON.stringify(record));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/**
 * @param options.genesis         v4 or v5 genesis document (public); v5 uses the ledger's v5
 *                                statement suite (Poseidon2 tree, Lathen/v5 ids, PB_19 tokens)
 * @param options.verifier        async (command, { proof }, { version: 4, imageId })
 *                                -> { verified: true, imageId, journal }; REQUIRED
 * @param options.label           what that verifier is; REQUIRED, served publicly
 * @param options.market          market module; default js/v4-market.mjs when the
 *                                genesis enables markets
 * @param options.stateDirectory  where the follower keeps its own verified block
 *                                log, so a restart does not need the node. Default:
 *                                a scratch directory in the OS temp folder that is
 *                                deleted on close (a restart then re-reads the node)
 * @param options.ledgerOptions   passed to LedgerV4 (tests inject a clock)
 */
export async function ledgerFollowerAcceptorV4({
  genesis,
  verifier,
  label,
  market,
  stateDirectory = null,
  ledgerOptions = {},
} = {}) {
  if (genesis?.version !== 4 && genesis?.version !== 5) throw Error("Not a statement v4 genesis (nor v5)");
  if (typeof verifier !== "function")
    throw Error("A statement v4 proof verifier is required: the indexer accepts no unverified block");
  if (typeof label !== "string" || !label) throw Error("The verifier must be labelled explicitly");
  if (market === undefined)
    market = genesis.market?.enabled === true ? await import("../js/v4-market.mjs") : null;
  const persistent = stateDirectory !== null;
  const root = persistent
    ? path.resolve(stateDirectory)
    : fs.mkdtempSync(path.join(os.tmpdir(), "lathen-indexer-v4-follower-"));
  fs.mkdirSync(root, { recursive: true });
  const directoryOf = (n) => path.join(root, `generation-${n}`);
  const open = (n) =>
    new LedgerV4(genesis, directoryOf(n), {
      // A scratch log is rebuilt from the node anyway: no need to fsync it.
      sync: persistent,
      // Persistent: the store (trusted restart). Scratch: the in-memory reference back end.
      storage: persistent ? "store" : "log",
      ...ledgerOptions,
      secretKey: null,
      verifier,
      market,
    }).load();

  // A rollback writes the kept history into a new generation and removes the
  // old one afterwards. After a crash in between, the newest generation is
  // the shorter of the two and the missing blocks are fetched again.
  const existing = fs
    .readdirSync(root)
    .map((name) => GENERATION.exec(name))
    .filter(Boolean)
    .map((m) => Number(m[1]))
    .sort((a, b) => a - b);
  let generation = existing.at(-1) ?? 0;
  let ledger = await open(generation);
  for (const n of existing.slice(0, -1)) fs.rmSync(directoryOf(n), { recursive: true, force: true });

  const marketConfig = () => ({
    ...genesis.market.parameters,
    maxIntentTtl: genesis.market.maxIntentTtl,
    ...(genesis.market.launchFee.amount !== "0" ? { launchFee: { ...genesis.market.launchFee } } : {}),
  });

  // ---- this module's own market derivation -------------------------------
  let shadow, anchors, cursor;
  function reset() {
    shadow = market ? market.createMarketState(marketConfig()) : null;
    // The tree at height 0 holds the genesis allocation notes when the chain has a native coin.
    anchors = new Map([[ledger?.genesisNoteRoot ?? EMPTY_ROOT_HEX, 0]]); // note root -> height it was the tip at
    cursor = { height: 0, tape: 0, launches: 0, assets: 0 };
  }
  reset();

  /** Pure: the market state and public records that follow from `block`. */
  function derive(state, block) {
    const launches = [],
      poolTrades = [];
    const S = ledger.suite;
    for (const transaction of block.transactions) {
      const first = S.decodeJournal(transaction.journals[0]);
      const launch = first.kind === KIND.LAUNCH,
        pool = first.kind === KIND.POOL_BUY || first.kind === KIND.POOL_SELL;
      if (!launch && !pool) continue;
      if (!market) throw Error("Markets are not enabled");
      const ctx = {
        height: block.height,
        time: block.time,
        chainId: genesis.chainId,
        domain: ledger.domain,
        txId: S.transactionId(transaction.journals),
      };
      if (launch) {
        const result = market.applyLaunch(state, { journal: S.market.journal(first, market, state), ctx, params: transaction.launch });
        state = result.state;
        launches.push(plain(result.public));
      } else {
        const anchorHeight = anchors.get(first.root);
        if (anchorHeight === undefined) throw Error("Unknown anchor root");
        const result = market.applyPoolIntent(state, { journal: S.market.journal(first, market, state), ctx: { ...ctx, anchorHeight } });
        state = result.state;
        poolTrades.push(plain(result.tape));
      }
    }
    return { state, launches, poolTrades, root: market ? market.marketRoot(state) : ZERO32 };
  }

  /**
   * The stored block at `height` WITHOUT its proofs (the market derivation needs
   * journals and launch parameters only). Store back end: the record checksum is
   * verified by the read; a damaged record throws.
   */
  function storedBlock(height) {
    if (!ledger.store) return ledger.block(height);
    const body = ledger.store.body(height);
    return {
      ...body.header,
      transactions: body.transactions.map((t) => ({
        journals: t.journals.map((journal) => journal.toString("hex")),
        ...(t.launch !== undefined ? { launch: t.launch } : {}),
      })),
    };
  }
  /** The ledger's own public records for the next height after the cursor. */
  function ledgerEffects(height) {
    const header = ledger.header(height),
      effects = { height, time: header.time, swaps: [], issuances: [], launches: [], poolTrades: [] };
    for (; cursor.tape < ledger.tape.length && ledger.tape[cursor.tape].height === height; cursor.tape++) {
      const entry = ledger.tape[cursor.tape];
      if (entry.kind === "exchange")
        effects.swaps.push({
          // Position of the transaction in its block; the id is not kept.
          txIndex: ledger.transactions.get(entry.id).index,
          assetA: entry.trade.assetA,
          amountA: entry.trade.amountA,
          assetB: entry.trade.assetB,
          amountB: entry.trade.amountB,
        });
      else if (entry.kind === "pool-trade") effects.poolTrades.push(plain(entry.trade));
      else throw new IndexerError("bad_journal", "Unknown tape entry kind");
    }
    for (; cursor.launches < ledger.launches.length && ledger.launches[cursor.launches].height === height; cursor.launches++)
      effects.launches.push(plain(ledger.launches[cursor.launches].launch));
    const assets = [...ledger.assets.values()];
    for (; cursor.assets < assets.length && assets[cursor.assets].height === height; cursor.assets++)
      effects.issuances.push(assets[cursor.assets].asset);
    cursor.height = height;
    return effects;
  }

  /** Cross-checks the derivation with the ledger's records and advances this module's state. */
  function absorb(block, derived) {
    const effects = ledgerEffects(block.height);
    if (
      !same(effects.launches, derived.launches) ||
      !same(effects.poolTrades, derived.poolTrades) ||
      derived.root !== block.marketRoot
    )
      throw new IndexerError(
        "market_mismatch",
        `Market records derived for block ${block.height} differ from the ledger's`,
      );
    shadow = derived.state;
    anchors.set(block.noteRoot, block.height);
    return effects;
  }

  async function accept(block) {
    // 1. An authentic header first, so nothing below runs on uncertified data: the
    //    commitment must recompute and the COMMIT CERTIFICATE (ML-DSA-87 precommits by
    //    more than two thirds of the voting power) must verify against the validator
    //    set the follower's ledger holds for that height. The set for a height beyond
    //    the next one is not known yet; such a block is out of order.
    let authentic = false,
      height = null;
    try {
      height = block.height;
      authentic = blockCommitmentV4(block) === block.commitment && Array.isArray(block.transactions);
      if (authentic && Number.isSafeInteger(height) && height >= 1 && height <= ledger.height + 1)
        ledger.sets.verifyCertificate(block.certificate, { height, blockId: block.commitment });
    } catch {
      authentic = false;
    }
    if (!authentic) throw new IndexerError("bad_signature", "Required ML-DSA block signature failed");
    if (block.height !== ledger.height + 1)
      throw new IndexerError("out_of_order", `Out-of-order block ${block.height}; expected ${ledger.height + 1}`);
    // 2. Market state from this block's transactions, by the market module,
    //    against the marketRoot the validator signed.
    let derived;
    try {
      derived = derive(shadow, block);
    } catch {
      throw new IndexerError("market_rules", `The market rules refuse block ${block.height}`);
    }
    if (derived.root !== block.marketRoot)
      throw new IndexerError(
        "market_root",
        `Market root derived for block ${block.height} does not match the signed header`,
      );
    // 3. Full ledger acceptance: every proof and every rule.
    await ledger.apply(block);
    if (ledger.height !== block.height || ledger.header(block.height).commitment !== block.commitment)
      throw Error("Follower did not accept this block as its next block");
    // 4. The ledger's records must be the derived ones.
    return absorb(block, derived);
  }

  /**
   * Hands every block the follower already holds (after a restart with a
   * persistent state directory, or after a rollback) to `onEffects`, oldest
   * first, re-deriving and cross-checking the market state on the way. Proofs
   * are NOT verified again here: the follower verified every block before it
   * stored it (trusted restart, js/store/).
   */
  async function replay(onEffects = () => {}) {
    reset();
    for (let height = 1; height <= ledger.height; height++) {
      const block = storedBlock(height);
      let derived;
      try {
        derived = derive(shadow, block);
      } catch {
        throw new IndexerError("market_rules", `The market rules refuse stored block ${height}`);
      }
      await onEffects(absorb(block, derived));
    }
  }

  async function rollbackTo(height) {
    if (!Number.isSafeInteger(height) || height < 0 || height > ledger.height)
      throw new IndexerError("bad_rollback", "Rollback height out of range");
    if (height === ledger.height) return;
    const next = generation + 1,
      fresh = await open(next);
    try {
      for (let h = 1; h <= height; h++) await fresh.apply(ledger.block(h));
    } catch (error) {
      fresh.close();
      fs.rmSync(directoryOf(next), { recursive: true, force: true });
      throw error;
    }
    const old = generation;
    ledger.close();
    ledger = fresh;
    generation = next;
    fs.rmSync(directoryOf(old), { recursive: true, force: true });
    await replay();
  }

  return {
    statementVersion: genesis.version,
    label,
    chainId: genesis.chainId,
    genesisHash: ledger.genesisHash,
    // The native coin's public constants from the genesis (asset id, ticker, name, decimals), or null.
    native:
      genesis.native && /^[0-9a-f]{64}$/.test(genesis.native.asset)
        ? { asset: genesis.native.asset, ticker: genesis.native.ticker, name: genesis.native.name, decimals: genesis.native.decimals }
        : null,
    persistent,
    /** How the follower restarted: { checkpointHeight, replayedBlocks, droppedTailBytes } or null. */
    get recovery() {
      return ledger.store ? { ...ledger.recovery } : null;
    },
    get height() {
      return ledger.height;
    },
    /** How many validators are in force for the next block (1 = a solo chain). */
    get validators() {
      return ledger.consensusState().validators.length;
    },
    /** `previous` of the block at height 1. */
    get genesisTip() {
      return ledger.genesisTip;
    },
    commitmentAt: (height) => ledger.header(height)?.commitment ?? null,
    /** The signed market root at the follower's tip. */
    marketRoot: () => ledger.marketRoot(),
    /** Public pool read model of the market module at the follower's tip (for cross-checks). */
    modulePools: () => (market && shadow ? market.listPools(shadow) : []),
    accept,
    replay,
    rollbackTo,
    close() {
      ledger.close();
      if (!persistent) fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };
}
