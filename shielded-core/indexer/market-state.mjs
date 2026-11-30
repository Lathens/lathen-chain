// Pure, synchronous, deterministic market state.
//
// Input: an ordered sequence of ACCEPTED block records, each reduced to the
// only public market facts the disclosure policy allows:
//   { height, time, swap: null | { assetA, amountA, assetB, amountB }, issuance: null | assetId }
// or, for a statement-v4 block with several transactions,
//   { height, time, swaps: [{ txIndex, assetA, amountA, assetB, amountB }], issuances: [assetId] }
// Output: pairs, trades and candles. Nothing else is ever stored here: no
// nullifiers, note commitments, owners, envelopes, proofs, signatures or
// network metadata can reach this module (see indexer.mjs extractDisclosure).
//
// All quantity and price arithmetic is BigInt. Prices are exact rationals.
//
// Candles and cumulative volumes are maintained incrementally as trades are
// derived (block time never decreases, so a new trade either extends the last
// bucket of each interval or opens a new one). Queries are binary searches
// over those arrays; `testing/reference-queries.mjs` keeps the plain
// scan-per-request definitions and the tests require both to agree exactly.
import { createHash } from "node:crypto";

export const INTERVALS = Object.freeze({
  "1m": 60,
  "5m": 300,
  "15m": 900,
  "1h": 3600,
  "4h": 14400,
  "1d": 86400,
});
export const DAY = 86400;
export const LIMITS = Object.freeze({
  tradesDefault: 50,
  tradesMax: 500,
  candlesDefault: 300,
  candlesMax: 1000,
});
const HEX32 = /^[0-9a-f]{64}$/;
const DECIMAL = /^(0|[1-9][0-9]{0,77})$/;

export class IndexerError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function assetId(value) {
  if (typeof value !== "string" || !HEX32.test(value))
    throw new IndexerError("bad_journal", "Invalid asset identifier");
  return value;
}

// Exact non-negative integer. Accepts the ledger's safe-integer numbers and
// decimal strings / bigints (for a future wider-amount journal).
export function amount(value) {
  if (typeof value === "bigint") {
    if (value < 0n) throw new IndexerError("bad_journal", "Negative amount");
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0)
      throw new IndexerError("bad_journal", "Amount is not an exact integer");
    return BigInt(value);
  }
  if (typeof value === "string" && DECIMAL.test(value)) return BigInt(value);
  throw new IndexerError("bad_journal", "Amount is not an exact integer");
}

// Canonical id of an UNORDERED asset pair: independent of journal order and
// of the base/quote orientation configuration.
export function pairIdOf(a, b) {
  const [lo, hi] = a < b ? [a, b] : [b, a];
  return createHash("sha256")
    .update(`lathen/pair/v1:${lo}:${hi}`)
    .digest("hex")
    .slice(0, 32);
}

function gcd(a, b) {
  while (b) [a, b] = [b, a % b];
  return a;
}
// Reduced rational quote/base. Caller guarantees base > 0.
export function price(quote, base) {
  const g = gcd(quote, base);
  return { num: quote / g, den: base / g };
}
// sign(p - q) for non-negative rationals with positive denominators.
export function comparePrice(p, q) {
  const d = p.num * q.den - q.num * p.den;
  return d > 0n ? 1 : d < 0n ? -1 : 0;
}
const out = (p) => ({ num: p.num.toString(), den: p.den.toString() });

// Number of leading elements of `list` (ascending in `key`) with key <= max.
function prefix(list, key, max) {
  let lo = 0,
    hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid][key] <= max) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function newCandle(t, first, p) {
  return { t, first, open: p, high: p, low: p, close: p, baseVolume: 0n, quoteVolume: 0n, trades: 0 };
}
// Trades arrive in ledger order, so the latest one is the close.
function extendCandle(candle, trade) {
  candle.close = trade.price;
  if (comparePrice(trade.price, candle.high) > 0) candle.high = trade.price;
  if (comparePrice(trade.price, candle.low) < 0) candle.low = trade.price;
  candle.baseVolume += trade.baseAmount;
  candle.quoteVolume += trade.quoteAmount;
  candle.trades++;
}

export class MarketState {
  constructor({ quoteAssets = [], finalityDepth = 0 } = {}) {
    if (!Array.isArray(quoteAssets)) throw Error("quoteAssets must be a list");
    quoteAssets.forEach(assetId);
    if (new Set(quoteAssets).size !== quoteAssets.length)
      throw Error("quoteAssets must not repeat");
    if (!Number.isSafeInteger(finalityDepth) || finalityDepth < 0)
      throw Error("finalityDepth must be a non-negative integer");
    this.quoteAssets = [...quoteAssets];
    this.finalityDepth = finalityDepth;
    this.records = [];
    this.#reset();
  }
  #reset() {
    this.blocks = []; // [{ height, time }] index = height - 1
    this.trades = []; // ascending seq
    this.pairs = new Map(); // pairId -> { pairId, baseAsset, quoteAsset, trades: [] }
    this.assets = new Map(); // assetId -> first accepted height it was public at
    this.ignoredZero = 0;
  }

  get height() {
    return this.blocks.length;
  }
  // Highest height served to API consumers.
  get viewHeight() {
    return Math.max(0, this.blocks.length - this.finalityDepth);
  }

  // Deterministic orientation. The quote asset is the one that appears
  // earliest in the operator's `quoteAssets` priority list; when neither is
  // listed the lexicographically smaller asset id is the base.
  orient(a, b) {
    const ra = this.quoteAssets.indexOf(a),
      rb = this.quoteAssets.indexOf(b);
    if (ra !== rb) {
      if (rb === -1 || (ra !== -1 && ra < rb)) return { base: b, quote: a };
      return { base: a, quote: b };
    }
    return a < b ? { base: a, quote: b } : { base: b, quote: a };
  }

  applyAccepted(record) {
    const { height, time } = record;
    if (height !== this.blocks.length + 1)
      throw new IndexerError(
        "out_of_order",
        `Expected height ${this.blocks.length + 1}`,
      );
    if (!Number.isSafeInteger(time) || time < 0)
      throw new IndexerError("bad_time", "Block time must be unix seconds");
    // Validate everything before mutating so a bad record leaves no trace.
    const cleanSwap = (raw) => {
      const assetA = assetId(raw.assetA),
        assetB = assetId(raw.assetB);
      if (assetA === assetB)
        throw new IndexerError("bad_journal", "Swap assets must differ");
      return { assetA, amountA: amount(raw.amountA), assetB, amountB: amount(raw.amountB) };
    };
    // Non-monotonic sources are clamped: effective time never decreases.
    const effective = Math.max(time, this.blocks.at(-1)?.time ?? 0);
    let clean;
    if (Array.isArray(record.swaps) || Array.isArray(record.issuances)) {
      // Statement v4: a block holds several transactions, so it can carry
      // several public exchanges, each with its transaction index.
      if (record.swap || record.issuance)
        throw new IndexerError("bad_journal", "Mixed single and multi-transaction record");
      let last = -1;
      const swaps = (record.swaps ?? []).map((raw) => {
        if (!Number.isSafeInteger(raw?.txIndex) || raw.txIndex <= last)
          throw new IndexerError("bad_journal", "Transaction indexes must ascend");
        last = raw.txIndex;
        return { ...cleanSwap(raw), txIndex: raw.txIndex };
      });
      clean = { height, time: effective, swaps, issuances: (record.issuances ?? []).map(assetId) };
    } else
      clean = {
        height,
        time: effective,
        swap: record.swap ? cleanSwap(record.swap) : null,
        issuance: record.issuance ? assetId(record.issuance) : null,
      };
    this.records.push(clean);
    this.#derive(clean);
    return clean;
  }

  #derive({ height, time, swap, issuance, swaps, issuances }) {
    this.blocks.push({ height, time });
    for (const asset of issuances ?? (issuance ? [issuance] : []))
      if (!this.assets.has(asset)) this.assets.set(asset, height);
    for (const one of swaps ?? (swap ? [swap] : []))
      this.#deriveSwap(height, time, one, one.txIndex ?? 0);
  }
  #deriveSwap(height, time, swap, txIndex) {
    // A zero quantity can define no price: it is not a trade.
    if (swap.amountA === 0n || swap.amountB === 0n) {
      this.ignoredZero++;
      return;
    }
    for (const a of [swap.assetA, swap.assetB])
      if (!this.assets.has(a)) this.assets.set(a, height);
    const { base, quote } = this.orient(swap.assetA, swap.assetB),
      id = pairIdOf(base, quote);
    let pair = this.pairs.get(id);
    if (!pair) {
      pair = {
        pairId: id,
        baseAsset: base,
        quoteAsset: quote,
        trades: [],
        // cumBase[k] / cumQuote[k] = volume of the pair's first k trades.
        cumBase: [0n],
        cumQuote: [0n],
        // interval -> ascending candles; `first` = index of the candle's
        // first trade in `trades` (internal, never served).
        candles: Object.fromEntries(Object.keys(INTERVALS).map((k) => [k, []])),
      };
      this.pairs.set(id, pair);
    } else if (pair.baseAsset !== base || pair.quoteAsset !== quote)
      throw new IndexerError("pair_collision", "Pair id collision");
    const baseAmount = base === swap.assetA ? swap.amountA : swap.amountB,
      quoteAmount = base === swap.assetA ? swap.amountB : swap.amountA;
    const trade = {
      seq: this.trades.length + 1,
      height,
      txIndex, // always 0 before statement v4 (one transaction per block)
      time,
      baseAmount,
      quoteAmount,
      price: price(quoteAmount, baseAmount),
    };
    this.trades.push(trade);
    const index = pair.trades.push(trade) - 1;
    pair.cumBase.push(pair.cumBase[index] + baseAmount);
    pair.cumQuote.push(pair.cumQuote[index] + quoteAmount);
    for (const [name, size] of Object.entries(INTERVALS)) {
      const list = pair.candles[name],
        bucket = Math.floor(time / size) * size;
      let candle = list.at(-1);
      if (!candle || candle.t !== bucket) {
        candle = newCandle(bucket, index, trade.price);
        list.push(candle);
      }
      extendCandle(candle, trade);
    }
  }

  // Drop every block above `height` and rebuild derived state from the
  // retained records. Sequence numbers above the rollback point are reused.
  rollbackTo(height) {
    if (!Number.isSafeInteger(height) || height < 0 || height > this.height)
      throw new IndexerError("bad_rollback", "Rollback height out of range");
    const kept = this.records.slice(0, height);
    this.records = kept;
    this.#reset();
    for (const record of kept) this.#derive(record);
  }

  // ---- queries (all bounded by viewHeight) ----
  #tipTime() {
    const v = this.viewHeight;
    return v ? this.blocks[v - 1].time : null;
  }
  #visible(list) {
    return prefix(list, "height", this.viewHeight);
  }
  summary() {
    let pairs = 0;
    for (const p of this.pairs.values()) if (this.#visible(p.trades)) pairs++;
    return {
      tipHeight: this.viewHeight,
      tipTime: this.#tipTime(),
      pairs,
      trades: this.#visible(this.trades),
    };
  }
  listAssets() {
    const v = this.viewHeight;
    return [...this.assets]
      .filter(([, h]) => h <= v)
      .map(([id]) => id)
      .sort()
      .map((id) => ({ assetId: id, symbol: null, name: null, decimals: 0 }));
  }
  listPairs() {
    const tipTime = this.#tipTime(),
      result = [];
    for (const id of [...this.pairs.keys()].sort()) {
      const pair = this.pairs.get(id),
        n = this.#visible(pair.trades);
      if (!n) continue;
      const last = pair.trades[n - 1],
        start = tipTime - DAY, // window is (tipTime - 24h, tipTime]
        // Trades are ascending in time: the first `older` visible trades
        // are at or before the window start.
        older = Math.min(n, prefix(pair.trades, "time", start)),
        count = n - older,
        baseVolume = pair.cumBase[n] - pair.cumBase[older],
        quoteVolume = pair.cumQuote[n] - pair.cumQuote[older],
        i = older - 1;
      // Reference = last trade at or before the window start, if any.
      let change = null;
      if (i >= 0) {
        const ref = pair.trades[i].price,
          num = last.price.num * ref.den - ref.num * last.price.den,
          den = ref.num * last.price.den,
          g = gcd(num < 0n ? -num : num, den) || 1n;
        change = { num: (num / g).toString(), den: (den / g).toString() };
      }
      result.push({
        pairId: id,
        baseAsset: pair.baseAsset,
        quoteAsset: pair.quoteAsset,
        lastPrice: out(last.price),
        lastTradeHeight: last.height,
        trades24h: count,
        baseVolume24h: baseVolume.toString(),
        quoteVolume24h: quoteVolume.toString(),
        priceChange24h: change,
      });
    }
    return result;
  }
  hasPair(id) {
    const pair = this.pairs.get(id);
    return !!pair && this.#visible(pair.trades) > 0;
  }
  listTrades(id, { limit = LIMITS.tradesDefault, before = null } = {}) {
    const pair = this.pairs.get(id);
    if (!pair) return [];
    let n = this.#visible(pair.trades);
    if (before !== null) n = Math.min(n, prefix(pair.trades, "seq", before - 1));
    const result = [];
    for (let i = n - 1; i >= 0 && result.length < limit; i--) {
      const t = pair.trades[i];
      result.push({
        seq: t.seq,
        height: t.height,
        txIndex: t.txIndex,
        time: t.time,
        baseAmount: t.baseAmount.toString(),
        quoteAmount: t.quoteAmount.toString(),
        price: out(t.price),
      });
    }
    return result;
  }
  // Sparse candles (no empty buckets), ascending by t. When more than `limit`
  // buckets match, the newest `limit` are returned.
  listCandles(
    id,
    interval,
    { from = null, to = null, limit = LIMITS.candlesDefault } = {},
  ) {
    const size = INTERVALS[interval];
    if (!size) throw new IndexerError("bad_interval", "Unknown interval");
    const pair = this.pairs.get(id);
    if (!pair) return [];
    const n = this.#visible(pair.trades),
      list = pair.candles[interval];
    // Candles whose first trade is visible, then the requested bucket range,
    // then the newest `limit` of those.
    let end = prefix(list, "first", n - 1);
    if (to !== null) end = Math.min(end, prefix(list, "t", to));
    let start = from !== null ? prefix(list, "t", from - 1) : 0;
    start = Math.max(start, end - limit);
    const result = [];
    for (let k = start; k < end; k++) {
      let candle = list[k];
      // With finalityDepth > 0 the newest visible bucket may also contain
      // trades that are not served yet: rebuild that one bucket from the
      // visible trades only.
      if (candle.first + candle.trades > n) {
        const partial = newCandle(candle.t, candle.first, pair.trades[candle.first].price);
        for (let i = candle.first; i < n; i++) extendCandle(partial, pair.trades[i]);
        candle = partial;
      }
      result.push(candle);
    }
    return result.map((c) => ({
      t: c.t,
      open: out(c.open),
      high: out(c.high),
      low: out(c.low),
      close: out(c.close),
      baseVolume: c.baseVolume.toString(),
      quoteVolume: c.quoteVolume.toString(),
      trades: c.trades,
    }));
  }

  // Canonical serialisation of the complete derived state (used to prove
  // replay determinism). Contains only market data.
  snapshot() {
    return JSON.stringify(
      {
        quoteAssets: this.quoteAssets,
        finalityDepth: this.finalityDepth,
        height: this.height,
        ignoredZero: this.ignoredZero,
        blocks: this.blocks,
        assets: [...this.assets].sort(([a], [b]) => (a < b ? -1 : 1)),
        pairs: [...this.pairs.keys()].sort().map((id) => {
          const p = this.pairs.get(id);
          return {
            pairId: id,
            baseAsset: p.baseAsset,
            quoteAsset: p.quoteAsset,
            trades: p.trades.map((t) => t.seq),
          };
        }),
        trades: this.trades,
      },
      (_, v) => (typeof v === "bigint" ? v.toString() : v),
    );
  }
}
