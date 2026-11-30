// Public market-data indexer for a statement-v4 chain.
//
// Same role and the same API views as `Indexer` (indexer.mjs), so the HTTP
// router, `syncOnce` and `follow` work with either. Differences that follow
// from the v4 chain:
//   - a block holds several transactions: several public exchanges and pool
//     trades can share a height;
//   - block time is the signed header time (milliseconds), never an operator
//     clock;
//   - launches and pool trades come from the block-verified market state
//     (v4-acceptor.mjs), so the pool endpoints are always served;
//   - launch tokens have public metadata (ticker, name, decimals), which
//     `/assets` carries for them.
//
// It can only be fed through the v4 acceptor. Output is a pure function of
// (accepted blocks, quoteAssets, finalityDepth).
import { MarketState, IndexerError } from "./market-state.mjs";
import { PoolMarketState } from "./pool-state.mjs";

export { IndexerError };

const HEX32 = /^[0-9a-f]{64}$/;

export class IndexerV4 {
  /** Creates the indexer and indexes whatever the acceptor's follower already holds. */
  static async create(options) {
    const indexer = new IndexerV4(options);
    await indexer.#exclusive(() =>
      indexer.acceptor.replay((effects) => {
        indexer.commitments.push(indexer.acceptor.commitmentAt(effects.height));
        indexer.queue.push(effects);
        indexer.#settle();
      }),
    );
    return indexer;
  }
  constructor({ acceptor, quoteAssets = [], finalityDepth = 0 }) {
    if (
      (acceptor?.statementVersion !== 4 && acceptor?.statementVersion !== 5) ||
      typeof acceptor.accept !== "function" ||
      typeof acceptor.replay !== "function" ||
      typeof acceptor.label !== "string" ||
      !acceptor.label
    )
      throw Error("A statement v4 acceptor (verifying follower, v4 or v5 statements) is required");
    if (!Number.isSafeInteger(finalityDepth) || finalityDepth < 0)
      throw Error("finalityDepth must be a non-negative integer");
    this.acceptor = acceptor;
    this.chainId = acceptor.chainId;
    this.genesisHash = acceptor.genesisHash;
    this.finalityDepth = finalityDepth;
    // Blocks are handed to the two state machines only once they are
    // `finalityDepth` deep, so both always show the same served height.
    this.state = new MarketState({ quoteAssets, finalityDepth: 0 });
    this.pools = new PoolMarketState({
      timeDivisor: 1000,
      feed: "statement-v4 blocks accepted by the follower ledger; verifier: " + acceptor.label,
    });
    this.commitments = []; // linkage only; never served
    this.queue = []; // accepted, not yet served (at most finalityDepth entries)
    this.tail = Promise.resolve();
  }
  #exclusive(fn) {
    const result = this.tail.then(fn);
    this.tail = result.catch(() => {});
    return result;
  }
  get acceptedHeight() {
    return this.commitments.length;
  }
  get acceptedTip() {
    return this.commitments.at(-1) ?? this.acceptor.genesisTip;
  }
  get tipHeight() {
    return this.state.height;
  }

  #settle() {
    while (this.queue.length > this.finalityDepth) {
      const e = this.queue[0];
      for (const record of e.launches) this.pools.applyRecord(record);
      for (const record of e.poolTrades) this.pools.applyRecord(record);
      this.pools.advanceTo(e.height, e.time);
      this.state.applyAccepted({
        height: e.height,
        time: Math.floor(e.time / 1000),
        swaps: e.swaps,
        issuances: e.issuances,
      });
      this.queue.shift();
    }
  }
  /** Brings the acceptor and both state machines back to `height` after a failure. */
  async #realign(height) {
    // Rebuilding is linear in the history, so it is done only when something
    // above `height` (or half of a block) actually reached a state machine.
    if (this.state.height > height) this.state.rollbackTo(height);
    if (this.pools.tipHeight > this.state.height) this.pools.rollbackTo(this.state.height);
    this.queue = this.queue.filter((e) => e.height <= height);
    this.commitments.length = height;
    if (this.acceptor.height !== height) await this.acceptor.rollbackTo(height);
  }

  applyBlock(block) {
    return this.#exclusive(() => this.#apply(block));
  }
  async #apply(block) {
    if (
      !block ||
      typeof block !== "object" ||
      Array.isArray(block) ||
      block.version !== 4 ||
      block.chain !== this.chainId ||
      block.genesis !== this.genesisHash ||
      !Number.isSafeInteger(block.height) ||
      block.height < 1 ||
      typeof block.commitment !== "string" ||
      !HEX32.test(block.commitment) ||
      typeof block.previous !== "string"
    )
      throw new IndexerError("bad_block", "Invalid block header");
    const tip = this.commitments.length;
    if (block.height <= tip) {
      if (this.commitments[block.height - 1] === block.commitment)
        return { status: "duplicate", height: block.height };
      throw new IndexerError("conflict", `Conflicting block at indexed height ${block.height}`);
    }
    if (block.height !== tip + 1)
      throw new IndexerError("out_of_order", `Out-of-order block ${block.height}; expected ${tip + 1}`);
    if (block.previous !== this.acceptedTip)
      throw new IndexerError("bad_parent", "Block does not extend indexed tip");
    try {
      const effects = await this.acceptor.accept(block);
      const pairTrades = this.state.trades.length,
        poolTrades = this.pools.tradeCount;
      this.commitments.push(block.commitment);
      this.queue.push(effects);
      this.#settle();
      return {
        status: "applied",
        height: block.height,
        trade: this.state.trades.length > pairTrades || this.pools.tradeCount > poolTrades,
      };
    } catch (error) {
      // Fail closed and stay in lock-step: nothing of a refused block (or of
      // a verified block that cannot be indexed) remains anywhere.
      await this.#realign(tip);
      throw error;
    }
  }

  // Reorganisation hook for a future consensus. Removes every block above
  // `height` from the index and from the follower. Never triggered automatically.
  rollbackTo(height) {
    return this.#exclusive(async () => {
      if (!Number.isSafeInteger(height) || height < 0 || height > this.commitments.length)
        throw new IndexerError("bad_rollback", "Rollback height out of range");
      if (height === this.commitments.length) return;
      await this.acceptor.rollbackTo(height);
      await this.#realign(height);
    });
  }

  finalityRule() {
    const d = this.finalityDepth,
      n = this.acceptor.validators ?? 1,
      // Says what the chain is NOW: one validator, or a validator set whose commit certificate
      // (more than two thirds of the voting power) the follower checks on every block.
      who = n === 1 ? "single-proposer" : `${n} validators (Lathen BFT; every block carries a commit certificate of more than two thirds of the voting power, checked by this follower)`;
    return (
      `${who}: a block is indexed only after follower verification ` +
      (d
        ? `and served once ${d} later block${d === 1 ? " has" : "s have"} been accepted (depth ${d}); `
        : "and is served as final immediately (depth 0); ") +
      "conflicting history is rejected, rollback is an explicit operator/consensus action"
    );
  }

  // ---- API views (same shapes as Indexer; see API.md) ----
  status() {
    const s = this.state.summary(),
      p = this.pools.summary();
    return {
      chainId: this.chainId,
      tipHeight: s.tipHeight,
      tipTime: s.tipTime,
      pairs: s.pairs,
      trades: s.trades,
      verifier: this.acceptor.label,
      finality: this.finalityRule(),
      statementVersion: this.acceptor.statementVersion,
      pools: p.pools,
      poolTrades: p.poolTrades,
      // The chain's native coin (genesis constants), so a page can show XLH amounts with their decimals.
      ...(this.acceptor.native ? { native: { ...this.acceptor.native } } : {}),
    };
  }
  assets() {
    // Plain assets publish no metadata. A launch token's ticker, name and
    // decimals are public launch parameters; neither is unique. The native
    // coin's ticker, name and decimals are fixed in the genesis.
    const byId = new Map(this.state.listAssets().map((a) => [a.assetId, a]));
    const n = this.acceptor.native;
    if (n && byId.has(n.asset)) byId.set(n.asset, { assetId: n.asset, symbol: n.ticker, name: n.name, decimals: n.decimals });
    for (const l of this.pools.listLaunches())
      byId.set(l.tokenAsset, { assetId: l.tokenAsset, symbol: l.ticker, name: l.name, decimals: l.decimals });
    return {
      tipHeight: this.tipHeight,
      assets: [...byId.keys()].sort().map((id) => byId.get(id)),
    };
  }
  pairs() {
    return { tipHeight: this.tipHeight, pairs: this.state.listPairs() };
  }
  hasPair(id) {
    return this.state.hasPair(id);
  }
  trades(id, options) {
    return { tipHeight: this.tipHeight, trades: this.state.listTrades(id, options) };
  }
  candles(id, interval, options) {
    return { tipHeight: this.tipHeight, interval, candles: this.state.listCandles(id, interval, options) };
  }
  snapshot() {
    return JSON.stringify({ pairs: JSON.parse(this.state.snapshot()), pools: JSON.parse(this.pools.snapshot()) });
  }
  close() {
    this.acceptor.close?.();
  }
}
