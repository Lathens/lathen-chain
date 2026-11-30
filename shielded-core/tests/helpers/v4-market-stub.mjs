// TEST-ONLY STUB of the market module interface (js/v4-market.mjs is owned by
// the market agent and is not implemented here). It exists so the v4 LEDGER
// can be tested against the frozen interface:
//
//   createMarketState(config?) / serializeMarketState / deserializeMarketState
//   marketRoot(state) -> 64 hex
//   applyLaunch(state, { journal, ctx, params })  -> { state, public }
//   applyPoolIntent(state, { journal, ctx })      -> { state, output, tape }
//   launchIds(chainId, params) -> { paramsHash, tokenAsset, poolId }
//
// The "curve" is a plain constant product with a virtual quote reserve and no
// fees. It is NOT the market model, proves nothing about it, and must never
// be used outside tests. Like the real module it is pure, strict about its
// argument keys, returns new frozen values and throws an error with a stable
// `code` leaving the state untouched.
import { createHash } from "node:crypto";

export const STUB_NOTICE = "TEST-ONLY stub market; not the Lathen market module";
const ZERO = "00".repeat(32);
const MAX_AMOUNT = (1n << 63n) - 1n;
const HEX = /^[0-9a-f]{64}$/;
const DEC = /^(0|[1-9][0-9]{0,18})$/;
const PARAM_KEYS = [
  "name",
  "ticker",
  "decimals",
  "metadataHash",
  "quoteAsset",
  "curveSupply",
  "virtualQuote",
  "feeBps",
  "protocolFeeShareBps",
  "graduationQuote",
  "launchSalt",
];

export class StubMarketError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "StubMarketError";
    this.code = code;
  }
}
const fail = (code, message) => {
  throw new StubMarketError(code, message);
};
const canonical = (value) =>
  value === null || typeof value !== "object"
    ? JSON.stringify(value)
    : Array.isArray(value)
      ? "[" + value.map(canonical).join(",") + "]"
      : "{" +
        Object.keys(value)
          .sort()
          .map((k) => JSON.stringify(k) + ":" + canonical(value[k]))
          .join(",") +
        "}";
const tagged = (tag, text) =>
  createHash("sha256").update(`TEST-ONLY/stub-market/${tag}\n`).update(text).digest("hex");
function deepFreeze(value) {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    Object.values(value).forEach(deepFreeze);
    Object.freeze(value);
  }
  return value;
}
const states = new WeakSet();
const brand = (state) => {
  deepFreeze(state);
  states.add(state);
  return state;
};
const requireState = (state) => {
  if (!states.has(state)) fail("E_STATE", "not a stub market state");
};
function exact(value, allowed, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail(code, "object required");
  for (const key of Object.keys(value)) if (!allowed.includes(key)) fail(code, "unknown field");
}

export function createMarketState(config = {}) {
  exact(config, ["quoteAsset", "launchFee", "maxIntentTtl"], "E_ARGS");
  return brand({
    chainId: null,
    config: {
      quoteAsset: config.quoteAsset ?? null,
      launchFeeAsset: config.launchFee?.asset ?? ZERO,
      launchFeeAmount: config.launchFee?.amount ?? "0",
      maxIntentTtl: Number(config.maxIntentTtl ?? 64),
    },
    launchFeesCollected: "0",
    pools: {},
  });
}
export function serializeMarketState(state) {
  requireState(state);
  return JSON.parse(canonical({ format: "TEST-ONLY-stub-market-state", ...state }));
}
export function deserializeMarketState(obj) {
  if (!obj || obj.format !== "TEST-ONLY-stub-market-state") fail("E_STATE", "format");
  const { format, ...state } = JSON.parse(JSON.stringify(obj));
  return brand(state);
}
export function marketRoot(state) {
  requireState(state);
  return tagged("root", canonical(state));
}
export function launchIds(chainId, params) {
  exact(params, PARAM_KEYS, "E_PARAMS");
  if (Object.keys(params).length !== PARAM_KEYS.length) fail("E_PARAMS", "missing field");
  const paramsHash = tagged("params", chainId + canonical(params)),
    tokenAsset = tagged("asset", chainId + paramsHash);
  return { paramsHash, tokenAsset, poolId: tagged("pool", chainId + tokenAsset) };
}
function context(ctx) {
  if (
    !ctx ||
    !Number.isSafeInteger(ctx.height) ||
    ctx.height < 1 ||
    !Number.isSafeInteger(ctx.time) ||
    ![ctx.chainId, ctx.domain, ctx.txId].every((x) => typeof x === "string" && HEX.test(x))
  )
    fail("E_CTX", "malformed block context");
  return ctx;
}
export function applyLaunch(state, args) {
  requireState(state);
  exact(args, ["journal", "ctx", "params"], "E_ARGS");
  const ctx = context(args.ctx),
    j = args.journal,
    p = args.params,
    ids = launchIds(ctx.chainId, p);
  if (
    typeof p.name !== "string" ||
    !/^[A-Z][A-Z0-9]{1,11}$/.test(p.ticker) ||
    !HEX.test(p.quoteAsset) ||
    p.quoteAsset === ZERO ||
    !DEC.test(p.curveSupply) ||
    !DEC.test(p.virtualQuote) ||
    BigInt(p.curveSupply) < 2n ||
    BigInt(p.virtualQuote) < 1n
  )
    fail("E_PARAMS", "invalid launch parameters");
  if (!j || j.kind !== 6) fail("E_KIND", "journal is not a LAUNCH");
  if (j.chain !== ctx.chainId || j.domain !== ctx.domain) fail("E_CHAIN", "chain or domain");
  if (j.market_ref !== ids.paramsHash) fail("E_PARAMS_HASH", "params do not hash to market_ref");
  if (j.value_asset !== state.config.launchFeeAsset || j.value_amount !== state.config.launchFeeAmount)
    fail("E_LAUNCH_FEE", "public value leg is not the required launch fee");
  if (state.config.quoteAsset !== null && p.quoteAsset !== state.config.quoteAsset)
    fail("E_QUOTE_POLICY", "quote asset not allowed");
  if (state.pools[ids.poolId]) fail("E_DUPLICATE", "this launch already exists");
  const pool = {
    poolId: ids.poolId,
    paramsHash: ids.paramsHash,
    tokenAsset: ids.tokenAsset,
    quoteAsset: p.quoteAsset,
    name: p.name,
    ticker: p.ticker,
    launchIndex: Object.keys(state.pools).length,
    launchHeight: ctx.height,
    tokenReserve: p.curveSupply,
    quoteReserve: "0",
    virtualQuote: p.virtualQuote,
    sequence: 0,
  };
  return {
    state: brand({
      chainId: ctx.chainId,
      config: state.config,
      launchFeesCollected: (
        BigInt(state.launchFeesCollected) + BigInt(state.config.launchFeeAmount)
      ).toString(),
      pools: { ...state.pools, [pool.poolId]: pool },
    }),
    public: Object.freeze({
      kind: "launch",
      poolId: pool.poolId,
      tokenAsset: pool.tokenAsset,
      quoteAsset: pool.quoteAsset,
      paramsHash: pool.paramsHash,
      name: pool.name,
      ticker: pool.ticker,
      curveSupply: p.curveSupply,
      virtualQuote: p.virtualQuote,
      height: String(ctx.height),
      time: String(ctx.time),
    }),
  };
}
export function applyPoolIntent(state, args) {
  requireState(state);
  exact(args, ["journal", "ctx"], "E_ARGS");
  const ctx = context(args.ctx),
    j = args.journal;
  if (!j || (j.kind !== 4 && j.kind !== 5)) fail("E_KIND", "journal is not a pool intent");
  if (j.chain !== ctx.chainId || j.domain !== ctx.domain) fail("E_CHAIN", "chain or domain");
  const pool = state.pools[j.market_ref];
  if (!pool) fail("E_POOL", "unknown pool");
  const buy = j.kind === 4;
  if (j.value_asset !== (buy ? pool.quoteAsset : pool.tokenAsset))
    fail("E_ASSET", "value_asset does not match the pool and side");
  if (BigInt(ctx.height) > BigInt(j.expires)) fail("E_EXPIRED", "intent expired");
  const amountIn = BigInt(j.value_amount),
    T = BigInt(pool.tokenReserve),
    Q = BigInt(pool.quoteReserve),
    V = BigInt(pool.virtualQuote);
  if (amountIn < 1n) fail("E_AMOUNT", "amount_in must be at least 1");
  let out, next;
  if (buy) {
    out = (T * amountIn) / (Q + V + amountIn);
    if (out < 1n || out >= T) fail("E_DUST", "output would be zero or drain the pool");
    next = { tokenReserve: T - out, quoteReserve: Q + amountIn };
  } else {
    out = ((Q + V) * amountIn) / (T + amountIn);
    if (out < 1n) fail("E_DUST", "output would be zero");
    if (out > Q) fail("E_INSOLVENT", "real quote reserve cannot pay");
    next = { tokenReserve: T + amountIn, quoteReserve: Q - out };
  }
  if (out < BigInt(j.min_out)) fail("E_SLIPPAGE", "amount_out < min_out");
  if (out > MAX_AMOUNT) fail("E_OUTPUT_RANGE", "amount_out > MAX_AMOUNT");
  const nextPool = {
    ...pool,
    tokenReserve: next.tokenReserve.toString(),
    quoteReserve: next.quoteReserve.toString(),
    sequence: pool.sequence + 1,
  };
  return {
    state: brand({ ...state, pools: { ...state.pools, [pool.poolId]: nextPool } }),
    // For the ledger only; never copied into a public record.
    output: Object.freeze({
      asset: buy ? pool.tokenAsset : pool.quoteAsset,
      amount: out.toString(),
      recipientBinding: j.recipient_binding,
    }),
    tape: Object.freeze({
      kind: "pool-trade",
      poolId: pool.poolId,
      height: String(ctx.height),
      time: String(ctx.time),
      sequence: String(nextPool.sequence),
      tokenAsset: pool.tokenAsset,
      quoteAsset: pool.quoteAsset,
      side: buy ? "buy" : "sell",
      tokenAmount: (buy ? out : amountIn).toString(),
      quoteAmount: (buy ? amountIn : out).toString(),
      tokenReserve: nextPool.tokenReserve,
      quoteReserve: nextPool.quoteReserve,
    }),
  };
}
export const listPools = (state) => {
  requireState(state);
  return Object.values(state.pools)
    .sort((a, b) => a.launchIndex - b.launchIndex)
    .map((p) => ({ ...p }));
};
export const getPool = (state, poolId) => {
  requireState(state);
  return state.pools[poolId] ? { ...state.pools[poolId] } : null;
};
