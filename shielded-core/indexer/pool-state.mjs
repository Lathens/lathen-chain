// Pure, synchronous, deterministic public state for LAUNCH POOLS (statement v4).
//
// Input: the ordered public records the v4 market state machine emits at block
// inclusion (js/v4-market.mjs): launch records (`kind: "launch"`) and pool
// tape records (`kind: "pool-trade"`). Output: launches, pools, pool trades
// with side, a reserves/price series and candles.
//
// Records are accepted only with EXACTLY the documented field set, so a field
// outside the disclosure policy (recipient binding, nullifier, commitment,
// min_out, expiry, transaction id, any per-trader value) cannot be stored even
// if a feed offered one. Every trade record is also checked against the pool's
// previous reserves, so a tape that no sequence of settlements could have
// produced is refused.
//
// Two feeds exist: the statement-v4 indexer (v4-indexer.mjs), which hands over
// the records of blocks its follower ledger accepted and advances the tip with
// every block, and the TEST-ONLY sample (pool-sample-feed.mjs). Nothing in
// this file verifies a block or a proof.
import {
  DAY,
  INTERVALS,
  LIMITS,
  IndexerError,
  comparePrice,
  price as reduce,
} from "./market-state.mjs";

const HEX32 = /^[0-9a-f]{64}$/;
const DEC = /^(0|[1-9][0-9]{0,19})$/;
const MAX_AMOUNT = (1n << 63n) - 1n;

export const LAUNCH_FIELDS = Object.freeze([
  "kind", "poolId", "tokenAsset", "quoteAsset", "paramsHash", "name", "ticker", "decimals",
  "metadataHash", "curveSupply", "virtualQuote", "feeBps", "protocolFeeShareBps",
  "graduationQuote", "launchSalt", "launchIndex", "height", "time", "launchFeeAsset",
  "launchFeeAmount", "assetClass",
]);
export const TRADE_FIELDS = Object.freeze([
  "kind", "poolId", "height", "time", "sequence", "tokenAsset", "quoteAsset", "side",
  "tokenAmount", "quoteAmount", "fee", "protocolFee", "phase", "graduated", "burned",
  "tokenReserve", "quoteReserve", "virtualQuote", "price",
]);

const bad = (message) => {
  throw new IndexerError("bad_record", message);
};
function exactFields(record, fields, what, optional = []) {
  if (!record || typeof record !== "object" || Array.isArray(record)) bad(`${what} must be an object`);
  const keys = Reflect.ownKeys(record).filter((k) => !optional.includes(k));
  if (keys.length !== fields.length || !fields.every((f) => Object.hasOwn(record, f)))
    bad(`${what} has unexpected or missing fields`);
}
// Optional launch metadata (docs/protocol/token-metadata.md). Anything off
// spec is rejected, never repaired: the indexer must not widen the format.
const IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/webp"]);
function cleanDescription(d) {
  if (d === undefined) return "";
  if (typeof d !== "string" || [...d].length > 500 || Buffer.byteLength(d, "utf8") > 2000 ||
      /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/u.test(d.replace(/\n/g, "")) || d !== d.normalize("NFC"))
    bad("description");
  return d;
}
function cleanImage(im) {
  if (im === undefined || im === null) return null;
  if (typeof im !== "object" || Array.isArray(im)) bad("image");
  exactFields(im, ["sha256", "mediaType", "bytes"], "image");
  if (!IMAGE_TYPES.has(im.mediaType)) bad("image media type");
  if (!Number.isSafeInteger(im.bytes) || im.bytes < 1 || im.bytes > 512000) bad("image bytes");
  return { sha256: hex(im.sha256, "image.sha256"), mediaType: im.mediaType, bytes: im.bytes };
}
const hex = (v, what) => (typeof v === "string" && HEX32.test(v) ? v : bad(`${what} must be 32 bytes of hex`));
const u64 = (v, what, max = MAX_AMOUNT) => {
  if (typeof v !== "string" || !DEC.test(v)) bad(`${what} must be a decimal string`);
  const n = BigInt(v);
  if (n > max) bad(`${what} out of range`);
  return n;
};
const small = (v, what, max) => (Number.isSafeInteger(v) && v >= 0 && v <= max ? v : bad(`${what} out of range`));
const safe = (v, what) => {
  const n = u64(v, what, BigInt(Number.MAX_SAFE_INTEGER));
  return Number(n);
};
const out = (p) => ({ num: p.num.toString(), den: p.den.toString() });

function gcd(a, b) {
  while (b) [a, b] = [b, a % b];
  return a;
}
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

export class PoolMarketState {
  // timeDivisor: record `time` units per second (v4 block time is in
  //   milliseconds, as for v3 timed blocks). feed: a label served with every
  //   response so a consumer always knows where pool data came from.
  constructor({ timeDivisor = 1000, feed } = {}) {
    if (!Number.isSafeInteger(timeDivisor) || timeDivisor < 1) throw Error("timeDivisor must be a positive integer");
    if (typeof feed !== "string" || !feed) throw Error("A feed label is required");
    this.timeDivisor = timeDivisor;
    this.feed = feed;
    this.records = [];
    this.marks = []; // accepted block tips without a record of their own (advanceTo)
    this.#reset();
  }
  #reset() {
    this.pools = new Map(); // poolId -> pool
    this.order = []; // poolIds in launch order
    this.tipHeight = 0;
    this.tipTime = null;
    this.tradeCount = 0;
  }

  // Apply one public record. Validates everything before mutating.
  applyRecord(record) {
    const clean = record?.kind === "launch" ? this.#cleanLaunch(record) : record?.kind === "pool-trade" ? this.#cleanTrade(record) : bad("unknown record kind");
    this.records.push(clean);
    this.#derive(clean);
    return clean;
  }

  /**
   * Moves the tip to an accepted block that may hold no pool record, so that
   * `tipHeight`, `tipTime` and the 24h window follow the chain and not only
   * the latest pool activity. `time` is in record units (milliseconds for v4).
   */
  advanceTo(height, time) {
    if (!Number.isSafeInteger(height) || height < this.tipHeight) bad("tip height goes backwards");
    const seconds = Math.max(this.#seconds(String(time)), this.tipTime ?? 0);
    this.marks.push({ height, time: seconds });
    this.tipHeight = height;
    this.tipTime = seconds;
  }

  #seconds(time) {
    return Math.floor(safe(time, "time") / this.timeDivisor);
  }
  #cleanLaunch(r) {
    exactFields(r, LAUNCH_FIELDS, "launch record", ["description", "image"]);
    const height = safe(r.height, "height");
    if (height < 1 || height < this.tipHeight) bad("launch height goes backwards");
    if (typeof r.name !== "string" || !r.name || r.name.length > 64) bad("name");
    if (typeof r.ticker !== "string" || !/^[A-Z][A-Z0-9]{1,11}$/.test(r.ticker)) bad("ticker");
    if (r.assetClass !== "launch") bad("asset class");
    const clean = {
      kind: "launch",
      poolId: hex(r.poolId, "poolId"),
      tokenAsset: hex(r.tokenAsset, "tokenAsset"),
      quoteAsset: hex(r.quoteAsset, "quoteAsset"),
      paramsHash: hex(r.paramsHash, "paramsHash"),
      name: r.name,
      ticker: r.ticker,
      decimals: small(r.decimals, "decimals", 18),
      metadataHash: hex(r.metadataHash, "metadataHash"),
      description: cleanDescription(r.description),
      image: cleanImage(r.image),
      curveSupply: u64(r.curveSupply, "curveSupply"),
      virtualQuote: u64(r.virtualQuote, "virtualQuote"),
      feeBps: small(r.feeBps, "feeBps", 1000),
      protocolFeeShareBps: small(r.protocolFeeShareBps, "protocolFeeShareBps", 10000),
      graduationQuote: u64(r.graduationQuote, "graduationQuote"),
      launchSalt: hex(r.launchSalt, "launchSalt"),
      launchIndex: safe(r.launchIndex, "launchIndex"),
      height,
      time: Math.max(this.#seconds(r.time), this.tipTime ?? 0),
      launchFeeAsset: hex(r.launchFeeAsset, "launchFeeAsset"),
      launchFeeAmount: u64(r.launchFeeAmount, "launchFeeAmount"),
    };
    if (clean.curveSupply < 2n || clean.virtualQuote < 1n) bad("launch parameters");
    if (clean.tokenAsset === clean.quoteAsset) bad("token and quote asset must differ");
    if (this.pools.has(clean.poolId)) bad("duplicate launch");
    for (const p of this.pools.values()) if (p.launch.tokenAsset === clean.tokenAsset) bad("duplicate launch asset");
    if (clean.launchIndex !== this.order.length) bad("launch index out of order");
    return clean;
  }
  #cleanTrade(r) {
    exactFields(r, TRADE_FIELDS, "pool trade record");
    exactFields(r.price, ["numerator", "denominator"], "price");
    const pool = this.pools.get(hex(r.poolId, "poolId")) ?? bad("trade for an unknown pool");
    const prev = pool.points.at(-1);
    const L = pool.launch;
    const height = safe(r.height, "height");
    if (height < this.tipHeight) bad("trade height goes backwards");
    if (r.tokenAsset !== L.tokenAsset || r.quoteAsset !== L.quoteAsset) bad("trade assets do not match the pool");
    if (r.side !== "buy" && r.side !== "sell") bad("side");
    if (r.phase !== "curve" && r.phase !== "graduated") bad("phase");
    if (typeof r.graduated !== "boolean") bad("graduated");
    const clean = {
      kind: "pool-trade",
      poolId: r.poolId,
      height,
      time: Math.max(this.#seconds(r.time), this.tipTime ?? 0),
      sequence: safe(r.sequence, "sequence"),
      side: r.side,
      tokenAmount: u64(r.tokenAmount, "tokenAmount"),
      quoteAmount: u64(r.quoteAmount, "quoteAmount"),
      fee: u64(r.fee, "fee"),
      protocolFee: u64(r.protocolFee, "protocolFee"),
      phase: r.phase,
      graduated: r.graduated,
      burned: u64(r.burned, "burned"),
      tokenReserve: u64(r.tokenReserve, "tokenReserve"),
      quoteReserve: u64(r.quoteReserve, "quoteReserve"),
      virtualQuote: u64(r.virtualQuote, "virtualQuote"),
    };
    if (clean.sequence !== prev.sequence + 1) bad("pool sequence is not contiguous");
    if (clean.tokenAmount < 1n || clean.quoteAmount < 1n) bad("zero trade quantity");
    if (clean.protocolFee > clean.fee) bad("fee split");
    // Reserve transition implied by the settlement rules.
    const buy = clean.side === "buy";
    if (clean.graduated !== (clean.phase !== prev.phase) || (clean.graduated && (!buy || prev.phase !== "curve")))
      bad("phase transition");
    if (!clean.graduated && clean.burned !== 0n) bad("burn without graduation");
    const tokenWant = buy ? prev.tokenReserve - clean.tokenAmount - clean.burned : prev.tokenReserve + clean.tokenAmount;
    const quoteWant = buy
      ? prev.quoteReserve + clean.quoteAmount - clean.protocolFee
      : prev.quoteReserve - clean.quoteAmount - clean.protocolFee;
    if (clean.tokenReserve !== tokenWant || clean.quoteReserve !== quoteWant || clean.tokenReserve < 1n)
      bad("reserves do not follow from the previous state");
    if (clean.virtualQuote !== (clean.phase === "curve" ? L.virtualQuote : 0n)) bad("virtual reserve");
    if (
      u64(r.price.numerator, "price numerator", (1n << 64n) - 1n) !== clean.quoteReserve + clean.virtualQuote ||
      u64(r.price.denominator, "price denominator") !== clean.tokenReserve
    )
      bad("price is not the reserve ratio");
    return clean;
  }

  #derive(r) {
    this.tipHeight = r.height;
    this.tipTime = r.time;
    if (r.kind === "launch") {
      this.pools.set(r.poolId, {
        launch: r,
        // points[k] = state after the pool's k-th trade; points[0] = launch.
        points: [{
          sequence: 0, height: r.height, time: r.time, phase: "curve",
          tokenReserve: r.curveSupply, quoteReserve: 0n, virtualQuote: r.virtualQuote,
          price: reduce(r.virtualQuote, r.curveSupply),
        }],
        trades: [],
        cumToken: [0n],
        cumQuote: [0n],
        burned: 0n,
        protocolFees: 0n,
        graduationHeight: null,
        candles: Object.fromEntries(Object.keys(INTERVALS).map((k) => [k, []])),
      });
      this.order.push(r.poolId);
      return;
    }
    const pool = this.pools.get(r.poolId);
    const before = pool.points.at(-1).price;
    const after = reduce(r.quoteReserve + r.virtualQuote, r.tokenReserve);
    const trade = { ...r, price: after };
    pool.points.push({
      sequence: r.sequence, height: r.height, time: r.time, phase: r.phase,
      tokenReserve: r.tokenReserve, quoteReserve: r.quoteReserve, virtualQuote: r.virtualQuote, price: after,
    });
    const index = pool.trades.push(trade) - 1;
    pool.cumToken.push(pool.cumToken[index] + r.tokenAmount);
    pool.cumQuote.push(pool.cumQuote[index] + r.quoteAmount);
    pool.burned += r.burned;
    pool.protocolFees += r.protocolFee;
    if (r.graduated) pool.graduationHeight = r.height;
    this.tradeCount += 1;
    for (const [name, size] of Object.entries(INTERVALS)) {
      const list = pool.candles[name];
      const bucket = Math.floor(r.time / size) * size;
      let candle = list.at(-1);
      if (!candle || candle.t !== bucket) {
        // Open = the reserve price just before the bucket's first trade.
        candle = { t: bucket, open: before, high: before, low: before, close: before, tokenVolume: 0n, quoteVolume: 0n, trades: 0, buys: 0, sells: 0 };
        list.push(candle);
      }
      candle.close = after;
      if (comparePrice(after, candle.high) > 0) candle.high = after;
      if (comparePrice(after, candle.low) < 0) candle.low = after;
      candle.tokenVolume += r.tokenAmount;
      candle.quoteVolume += r.quoteAmount;
      candle.trades += 1;
      if (r.side === "buy") candle.buys += 1;
      else candle.sells += 1;
    }
  }

  // Drop every record above `height` and rebuild.
  rollbackTo(height) {
    if (!Number.isSafeInteger(height) || height < 0) throw new IndexerError("bad_rollback", "Rollback height out of range");
    const kept = this.records.filter((r) => r.height <= height);
    this.records = kept;
    this.marks = this.marks.filter((m) => m.height <= height);
    this.#reset();
    for (const r of kept) this.#derive(r);
    const mark = this.marks.at(-1);
    if (mark && mark.height >= this.tipHeight) {
      this.tipHeight = mark.height;
      this.tipTime = Math.max(mark.time, this.tipTime ?? 0);
    }
  }

  // ---- queries ----
  hasPool(id) {
    return this.pools.has(id);
  }
  summary() {
    return { tipHeight: this.tipHeight, tipTime: this.tipTime, feed: this.feed, pools: this.pools.size, poolTrades: this.tradeCount };
  }
  #launchView(L) {
    return {
      poolId: L.poolId,
      tokenAsset: L.tokenAsset,
      quoteAsset: L.quoteAsset,
      paramsHash: L.paramsHash,
      name: L.name,
      ticker: L.ticker,
      decimals: L.decimals,
      metadataHash: L.metadataHash,
      description: L.description,
      image: L.image ? { ...L.image } : null,
      curveSupply: L.curveSupply.toString(),
      virtualQuote: L.virtualQuote.toString(),
      feeBps: L.feeBps,
      protocolFeeShareBps: L.protocolFeeShareBps,
      graduationQuote: L.graduationQuote.toString(),
      launchSalt: L.launchSalt,
      launchIndex: L.launchIndex,
      launchHeight: L.height,
      launchTime: L.time,
      launchFeeAsset: L.launchFeeAsset,
      launchFeeAmount: L.launchFeeAmount.toString(),
      assetClass: "launch",
    };
  }
  listLaunches() {
    return this.order.map((id) => this.#launchView(this.pools.get(id).launch));
  }
  #poolView(pool) {
    const L = pool.launch;
    const last = pool.points.at(-1);
    const n = pool.trades.length;
    const start = (this.tipTime ?? 0) - DAY; // window is (tipTime - 24h, tipTime]
    const older = prefix(pool.trades, "time", start);
    let buys = 0;
    for (let i = older; i < n; i++) if (pool.trades[i].side === "buy") buys += 1;
    // Reference = the reserve price at or before the window start (the launch
    // price counts), if the pool existed then.
    const refIndex = prefix(pool.points, "time", start) - 1;
    let change = null;
    if (refIndex >= 0) {
      const ref = pool.points[refIndex].price;
      const num = last.price.num * ref.den - ref.num * last.price.den;
      const den = ref.num * last.price.den;
      const g = gcd(num < 0n ? -num : num, den) || 1n;
      change = { num: (num / g).toString(), den: (den / g).toString() };
    }
    const graduated = last.phase === "graduated";
    return {
      poolId: L.poolId,
      tokenAsset: L.tokenAsset,
      quoteAsset: L.quoteAsset,
      name: L.name,
      ticker: L.ticker,
      decimals: L.decimals,
      description: L.description,
      image: L.image ? { ...L.image } : null,
      assetClass: "launch",
      feeBps: L.feeBps,
      protocolFeeShareBps: L.protocolFeeShareBps,
      launchHeight: L.height,
      launchTime: L.time,
      phase: last.phase,
      graduationQuote: L.graduationQuote.toString(),
      graduationHeight: pool.graduationHeight,
      graduationProgressBps:
        L.graduationQuote === 0n ? null : graduated ? 10000 : Number((last.quoteReserve * 10000n) / L.graduationQuote),
      curveSupply: L.curveSupply.toString(),
      circulatingSupply: (L.curveSupply - pool.burned - last.tokenReserve).toString(),
      burned: pool.burned.toString(),
      tokenReserve: last.tokenReserve.toString(),
      quoteReserve: last.quoteReserve.toString(),
      virtualQuote: last.virtualQuote.toString(),
      protocolFees: pool.protocolFees.toString(),
      price: out(last.price),
      sequence: last.sequence,
      lastTradeHeight: n ? pool.trades[n - 1].height : null,
      trades24h: n - older,
      buys24h: buys,
      sells24h: n - older - buys,
      tokenVolume24h: (pool.cumToken[n] - pool.cumToken[older]).toString(),
      quoteVolume24h: (pool.cumQuote[n] - pool.cumQuote[older]).toString(),
      priceChange24h: change,
    };
  }
  listPools() {
    return this.order.map((id) => this.#poolView(this.pools.get(id)));
  }
  getPool(id) {
    const pool = this.pools.get(id);
    return pool ? { ...this.#poolView(pool), launch: this.#launchView(pool.launch) } : null;
  }
  // Newest first. `before` is a pool sequence number.
  listTrades(id, { limit = LIMITS.tradesDefault, before = null } = {}) {
    const pool = this.pools.get(id);
    if (!pool) return [];
    let n = pool.trades.length;
    if (before !== null) n = Math.min(n, Math.max(0, before - 1));
    const result = [];
    for (let i = n - 1; i >= 0 && result.length < limit; i--) {
      const t = pool.trades[i];
      result.push({
        sequence: t.sequence,
        height: t.height,
        time: t.time,
        side: t.side,
        tokenAmount: t.tokenAmount.toString(),
        quoteAmount: t.quoteAmount.toString(),
        fee: t.fee.toString(),
        price: out(t.price),
        tokenReserve: t.tokenReserve.toString(),
        quoteReserve: t.quoteReserve.toString(),
        virtualQuote: t.virtualQuote.toString(),
        phase: t.phase,
        graduated: t.graduated,
        burned: t.burned.toString(),
      });
    }
    return result;
  }
  // Reserves and reserve price after each settlement, ascending; point 0 is
  // the launch state. When more than `limit` points match, the newest are returned.
  listSeries(id, { limit = LIMITS.candlesDefault, before = null } = {}) {
    const pool = this.pools.get(id);
    if (!pool) return [];
    let end = pool.points.length;
    if (before !== null) end = Math.min(end, before);
    return pool.points.slice(Math.max(0, end - limit), end).map((p) => ({
      sequence: p.sequence,
      height: p.height,
      time: p.time,
      phase: p.phase,
      tokenReserve: p.tokenReserve.toString(),
      quoteReserve: p.quoteReserve.toString(),
      virtualQuote: p.virtualQuote.toString(),
      price: out(p.price),
    }));
  }
  // Sparse candles of the RESERVE price (quote per token, (Q+V)/T), ascending.
  listCandles(id, interval, { from = null, to = null, limit = LIMITS.candlesDefault } = {}) {
    const size = INTERVALS[interval];
    if (!size) throw new IndexerError("bad_interval", "Unknown interval");
    const pool = this.pools.get(id);
    if (!pool) return [];
    const list = pool.candles[interval];
    let end = to !== null ? prefix(list, "t", to) : list.length;
    let start = from !== null ? prefix(list, "t", from - 1) : 0;
    start = Math.max(start, end - limit);
    return list.slice(start, end).map((c) => ({
      t: c.t,
      open: out(c.open),
      high: out(c.high),
      low: out(c.low),
      close: out(c.close),
      tokenVolume: c.tokenVolume.toString(),
      quoteVolume: c.quoteVolume.toString(),
      trades: c.trades,
      buys: c.buys,
      sells: c.sells,
    }));
  }
  // Canonical serialisation of the derived state (replay determinism).
  snapshot() {
    return JSON.stringify({
      feed: this.feed,
      summary: this.summary(),
      launches: this.listLaunches(),
      pools: this.listPools(),
      series: this.order.map((id) => this.listSeries(id, { limit: Number.MAX_SAFE_INTEGER })),
      candles: this.order.map((id) => Object.keys(INTERVALS).map((k) => this.listCandles(id, k, { limit: Number.MAX_SAFE_INTEGER }))),
    });
  }
}
