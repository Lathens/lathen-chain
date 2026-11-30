// Deterministic public market-data indexer core.
//
// The indexer can only be fed through an ACCEPTOR: the follower verification
// logic (see acceptors.mjs). For every block it
//   1. re-validates what is checkable from public data alone (field shape,
//      chain/genesis binding, height sequence, parent linkage),
//   2. asks the acceptor to verify the block; the acceptor returns the
//      verified proof journal ("statement") or throws,
//   3. reads the swap disclosure from exactly the journal positions the node
//      uses for `/trades` (ledger.mjs commit(), `checked.statement.swap`).
// Client requests, mempool contents and unverified blocks never reach it.
import { MarketState, IndexerError } from "./market-state.mjs";

export { IndexerError };

const BLOCK_KEYS = [
  "chain",
  "commitment",
  "genesis",
  "height",
  "previous",
  "signature",
  "stateRoot",
  "transaction",
  "version",
].join(",");
// Blocks at and after a statement-v3 activation height (block format 2) add a
// proposer-set `time` in milliseconds that the block signature covers.
const TIMED_BLOCK_KEYS = [...BLOCK_KEYS.split(","), "time"].sort().join(",");
const TIMED_BLOCK_VERSION = 2;
const HASH512 = /^[0-9a-f]{128}$/;
const DECIMAL_U63 = /^(0|[1-9][0-9]{0,18})$/;

function hex32(value) {
  if (typeof value === "string" && /^[0-9a-f]{64}$/.test(value)) return value;
  if (
    (Array.isArray(value) || value instanceof Uint8Array) &&
    value.length === 32 &&
    [...value].every((v) => Number.isInteger(v) && v >= 0 && v <= 255)
  )
    return Buffer.from(value).toString("hex");
  throw new IndexerError("bad_journal", "Invalid fixed-size byte string");
}

// The ONLY place journal fields are read. Everything else in the statement
// (nullifiers, output commitments, envelope hashes, roots, expiry) is ignored
// and never copied.
export function extractDisclosure(journal) {
  const s = journal?.statement;
  if (!s || typeof s !== "object")
    throw new IndexerError("bad_journal", "Acceptor returned no journal");
  let swap = null;
  if (s.swap) {
    // Mirrors ledger.mjs check(): swaps exist only in statement version 2 and
    // never together with an issuance.
    // Statement v3: the acceptor hands over the same four market fields,
    // taken from the verified journals of a public exchange pair, with
    // amounts as canonical decimal strings (never JSON numbers).
    if ((s.version !== 2 && s.version !== 3) || s.issuance)
      throw new IndexerError("bad_journal", "Invalid public swap journal");
    if (
      s.version === 3 &&
      ![s.swap.amount_a, s.swap.amount_b].every(
        (a) =>
          typeof a === "string" &&
          DECIMAL_U63.test(a) &&
          BigInt(a) <= 9223372036854775807n,
      )
    )
      throw new IndexerError("bad_journal", "Invalid public swap journal");
    swap = {
      assetA: hex32(s.swap.asset_a),
      amountA: s.swap.amount_a,
      assetB: hex32(s.swap.asset_b),
      amountB: s.swap.amount_b,
    };
  }
  const issuance = s.issuance ? hex32(s.issuance.asset) : null;
  return { swap, issuance };
}

/**
 * Block time in unix seconds, or null when the block has none. `time` is the
 * value the ACCEPTOR returns for a block it verified: the proposer-set
 * milliseconds of a timed block, covered by the block signature. It is never
 * read from an unverified block. Blocks before a v3 activation have no time.
 */
export function verifiedBlockSeconds(journal) {
  const time = journal?.time;
  if (time === undefined || time === null) return null;
  if (!Number.isSafeInteger(time) || time < 1)
    throw new IndexerError("bad_journal", "Invalid verified block time");
  return Math.floor(time / 1000);
}

// Deterministic logical clock: the signed block carries no timestamp, so time
// is derived from height. Identical on every replay.
export function heightClock({ genesisTime, blockSeconds }) {
  if (!Number.isSafeInteger(genesisTime) || genesisTime < 0)
    throw Error("genesisTime must be unix seconds");
  if (!Number.isSafeInteger(blockSeconds) || blockSeconds < 1)
    throw Error("blockSeconds must be a positive integer");
  return (height) => genesisTime + height * blockSeconds;
}

export class Indexer {
  constructor({ acceptor, timeSource, quoteAssets = [], finalityDepth = 0, pools = null }) {
    if (
      !acceptor ||
      typeof acceptor.accept !== "function" ||
      typeof acceptor.label !== "string" ||
      typeof acceptor.chainId !== "string" ||
      typeof acceptor.genesisHash !== "string"
    )
      throw Error("An acceptor (follower verification hook) is required");
    if (typeof timeSource !== "function")
      throw Error("An explicit deterministic timeSource is required");
    this.acceptor = acceptor;
    this.timeSource = timeSource;
    this.chainId = acceptor.chainId;
    this.genesisHash = acceptor.genesisHash;
    this.state = new MarketState({ quoteAssets, finalityDepth });
    // Optional launch-pool state (pool-state.mjs). It has its own feed and its
    // own tip; the block path above never writes to it. null = the /launches
    // and /pools endpoints answer 404 exactly as before they existed.
    if (pools !== null && typeof pools?.listPools !== "function")
      throw Error("pools must be a PoolMarketState");
    this.pools = pools;
    this.commitments = []; // linkage only; never served
    this.tail = Promise.resolve();
  }
  #exclusive(fn) {
    const result = this.tail.then(fn);
    this.tail = result.catch(() => {});
    return result;
  }
  // Height of the last accepted block (may exceed the served tipHeight when
  // finalityDepth > 0).
  get acceptedHeight() {
    return this.commitments.length;
  }
  get acceptedTip() {
    return this.commitments.at(-1) ?? this.genesisHash;
  }

  applyBlock(block) {
    return this.#exclusive(() => this.#apply(block));
  }
  async #apply(block) {
    if (
      !block ||
      typeof block !== "object" ||
      Array.isArray(block) ||
      ![BLOCK_KEYS, TIMED_BLOCK_KEYS].includes(
        Object.keys(block).sort().join(","),
      )
    )
      throw new IndexerError("bad_block", "Unexpected block fields");
    const timed = Object.hasOwn(block, "time");
    if (
      block.version !== (timed ? TIMED_BLOCK_VERSION : 1) ||
      (timed && (!Number.isSafeInteger(block.time) || block.time < 1)) ||
      block.chain !== this.chainId ||
      block.genesis !== this.genesisHash ||
      !Number.isSafeInteger(block.height) ||
      block.height < 1 ||
      typeof block.commitment !== "string" ||
      !HASH512.test(block.commitment) ||
      typeof block.previous !== "string"
    )
      throw new IndexerError("bad_block", "Invalid block header");
    const tip = this.commitments.length;
    if (block.height <= tip) {
      // Replay of an already indexed block: idempotent no-op.
      if (this.commitments[block.height - 1] === block.commitment)
        return { status: "duplicate", height: block.height };
      throw new IndexerError(
        "conflict",
        `Conflicting block at indexed height ${block.height}`,
      );
    }
    if (block.height !== tip + 1)
      throw new IndexerError(
        "out_of_order",
        `Out-of-order block ${block.height}; expected ${tip + 1}`,
      );
    if (block.previous !== this.acceptedTip)
      throw new IndexerError("bad_parent", "Block does not extend indexed tip");

    const journal = await this.acceptor.accept(block);
    try {
      const { swap, issuance } = extractDisclosure(journal);
      const before = this.state.trades.length;
      // Real block time when the verified block carries one; the operator's
      // logical clock otherwise (blocks before a v3 activation have none).
      const seconds = verifiedBlockSeconds(journal);
      if ((seconds !== null) !== timed || (timed && journal.time !== block.time))
        throw new IndexerError(
          "bad_journal",
          "Acceptor block time does not match the block format",
        );
      this.state.applyAccepted({
        height: block.height,
        time: seconds ?? this.timeSource(block.height),
        swap,
        issuance,
      });
      this.commitments.push(block.commitment);
      return {
        status: "applied",
        height: block.height,
        trade: this.state.trades.length > before,
      };
    } catch (error) {
      // Keep the acceptor in lock-step with the index when a verified block
      // cannot be indexed (fail closed; the same block can be retried).
      await this.acceptor.rollbackTo?.(tip);
      throw error;
    }
  }

  // Reorganisation hook for a future consensus. Removes every block above
  // `height` from both the index and the acceptor.
  rollbackTo(height) {
    return this.#exclusive(async () => {
      if (
        !Number.isSafeInteger(height) ||
        height < 0 ||
        height > this.commitments.length
      )
        throw new IndexerError("bad_rollback", "Rollback height out of range");
      if (height === this.commitments.length) return;
      if (typeof this.acceptor.rollbackTo !== "function")
        throw new IndexerError("bad_rollback", "Acceptor cannot roll back");
      await this.acceptor.rollbackTo(height);
      this.state.rollbackTo(height);
      this.commitments.length = height;
    });
  }

  finalityRule() {
    const d = this.state.finalityDepth;
    return (
      "single-proposer: a block is indexed only after follower verification " +
      (d
        ? `and served once ${d} later block${d === 1 ? " has" : "s have"} been accepted (depth ${d}); `
        : "and is served as final immediately (depth 0); ") +
      "conflicting history is rejected, rollback is an explicit operator/consensus action"
    );
  }

  // ---- API views ----
  status() {
    const s = this.state.summary();
    return {
      chainId: this.chainId,
      tipHeight: s.tipHeight,
      tipTime: s.tipTime,
      pairs: s.pairs,
      trades: s.trades,
      verifier: this.acceptor.label,
      finality: this.finalityRule(),
    };
  }
  get tipHeight() {
    return this.state.viewHeight;
  }
  assets() {
    return { tipHeight: this.tipHeight, assets: this.state.listAssets() };
  }
  pairs() {
    return { tipHeight: this.tipHeight, pairs: this.state.listPairs() };
  }
  hasPair(id) {
    return this.state.hasPair(id);
  }
  trades(id, options) {
    return {
      tipHeight: this.tipHeight,
      trades: this.state.listTrades(id, options),
    };
  }
  candles(id, interval, options) {
    return {
      tipHeight: this.tipHeight,
      interval,
      candles: this.state.listCandles(id, interval, options),
    };
  }
  snapshot() {
    return this.state.snapshot();
  }
}
