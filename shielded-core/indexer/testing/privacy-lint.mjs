// PRIVACY LINT (test helper). Walks an API response and reports every key
// that is not explicitly allow-listed, and every value that looks like an
// identifier unless it is an allow-listed asset id, pair id or the chain id.
//
//   lint(body, { assets: Set, pairs: Set, chainId }) -> string[]  (empty = clean)
import { INTERVALS } from "../market-state.mjs";

// key -> kind of value permitted under that key
export const KEYS = {
  chainId: "chain", tipHeight: "int", tipTime: "int?", pairs: "any", trades: "any",
  verifier: "text", finality: "text", error: "text",
  assets: "any", assetId: "asset", symbol: "label?", name: "label?", decimals: "int",
  pairId: "pair", baseAsset: "asset", quoteAsset: "asset",
  lastPrice: "any", lastTradeHeight: "int", trades24h: "int",
  baseVolume24h: "amount", quoteVolume24h: "amount", priceChange24h: "any",
  num: "signed", den: "amount",
  seq: "int", height: "int", txIndex: "int", time: "int",
  baseAmount: "amount", quoteAmount: "amount", price: "any",
  interval: "interval", candles: "any", t: "int",
  open: "any", high: "any", low: "any", close: "any",
  baseVolume: "amount", quoteVolume: "amount",
};
export const FORBIDDEN_KEY =
  /nullif|commit|owner|addr|trader|taker|maker|account|wallet|holder|envelope|proof|signat|secret|key|peer|client|user|sender|recipient|counterpart|root|side|^ip$|ip_|_ip|remote|agent|session|cookie|token/i;
export const IDENTIFIER_LIKE = [
  /[0-9a-fA-F]{16,}/, // hashes, commitments, nullifiers, keys
  /[A-Za-z0-9+/_-]{40,}/, // base64 / bech32-like blobs
  /\b\d{1,3}(\.\d{1,3}){3}\b/, // IPv4
  /\b[0-9a-f]{0,4}(:[0-9a-f]{0,4}){3,}\b/i, // IPv6
  /0x[0-9a-fA-F]{8,}/,
];
const DECIMAL = /^(0|[1-9][0-9]*)$/;

export function lint(value, allow, where = "$", key = null, out = []) {
  const kind = key === null ? "any" : KEYS[key];
  const fail = (why) => out.push(`${where}: ${why}`);
  if (Array.isArray(value)) {
    if (kind !== "any") fail("unexpected list");
    value.forEach((v, i) => lint(v, allow, `${where}[${i}]`, null, out));
  } else if (value && typeof value === "object") {
    if (kind !== "any") fail("unexpected object");
    for (const [k, v] of Object.entries(value)) {
      if (!Object.hasOwn(KEYS, k)) fail(`key "${k}" is not on the allow-list`);
      else if (FORBIDDEN_KEY.test(k)) fail(`key "${k}" names an identifier`);
      else lint(v, allow, `${where}.${k}`, k, out);
    }
  } else if (value === null) {
    if (!(kind === "any" || kind.endsWith("?"))) fail("unexpected null");
  } else if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) fail("non-integer number");
    else if (!kind.startsWith("int") && kind !== "any") fail("number where a string is required");
  } else if (typeof value === "string") {
    const ok =
      kind === "asset" ? allow.assets.has(value)
      : kind === "pair" ? allow.pairs.has(value)
      : kind === "chain" ? value === allow.chainId
      : kind === "amount" ? DECIMAL.test(value)
      : kind === "signed" ? DECIMAL.test(value.replace(/^-/, ""))
      : kind === "interval" ? Object.hasOwn(INTERVALS, value)
      : kind === "text" || kind === "label?"
        ? value.length <= 300 && !IDENTIFIER_LIKE.some((re) => re.test(value))
        : false;
    if (!ok) fail(`value ${JSON.stringify(value.slice(0, 24))} is not permitted for ${kind}`);
  } else fail(`unexpected ${typeof value}`);
  return out;
}

// ---- statement v4: pair endpoints plus launches and pools ------------------
// Side, reserves, price and launch parameters are public for pools (markets
// decisions D1, D2). Nothing per-participant is.
export const V4_KEYS = new Set([
  ...Object.keys(KEYS),
  "statementVersion", "poolTrades", "feed", "launches", "pools", "pool", "launch", "series",
  "poolId", "tokenAsset", "paramsHash", "ticker", "metadataHash", "description", "image", "sha256", "mediaType", "bytes", "curveSupply", "virtualQuote", "feeBps",
  "protocolFeeShareBps", "graduationQuote", "launchSalt", "launchIndex", "launchHeight", "launchTime",
  "launchFeeAsset", "launchFeeAmount", "assetClass", "phase", "graduationHeight", "graduationProgressBps",
  "circulatingSupply", "burned", "tokenReserve", "quoteReserve", "protocolFees", "sequence",
  "buys24h", "sells24h", "tokenVolume24h", "side", "tokenAmount", "fee", "graduated",
  "tokenVolume", "buys", "sells",
  "native", "asset", "decimals", // the native coin's genesis constants in /status
]);
export const V4_FORBIDDEN_KEY =
  /nullif|commit|owner|addr|trader|taker|maker|account|wallet|holder|envelope|proof|signat|secret|peer|client|user|sender|recipient|binding|counterpart|root|minout|min_out|expir|txid|^id$|intent|unique|anchor|position|^ip$|ip_|_ip|remote|agent|session|cookie/i;
const FREE_TEXT = new Set(["verifier", "finality", "feed", "error", "name", "ticker", "symbol", "description", "mediaType"]);
const WORDS = new Set(["buy", "sell", "curve", "graduated", "launch"]);

/**
 * lintV4(body, { identifiers: Set }) -> string[] (empty = clean).
 * `identifiers` holds every value that is public by design: the chain id,
 * asset ids, pair ids, pool ids and the public launch parameters. Any other
 * identifier-looking string, any key off the allow-list and any non-integer
 * number is reported.
 */
export function lintV4(value, allow, where = "$", key = null, out = []) {
  const fail = (why) => out.push(`${where}: ${why}`);
  if (Array.isArray(value)) value.forEach((v, i) => lintV4(v, allow, `${where}[${i}]`, key, out));
  else if (value && typeof value === "object")
    for (const [k, v] of Object.entries(value)) {
      if (!V4_KEYS.has(k)) fail(`key "${k}" is not on the allow-list`);
      else if (V4_FORBIDDEN_KEY.test(k)) fail(`key "${k}" names an identifier`);
      else lintV4(v, allow, `${where}.${k}`, k, out);
    }
  else if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) fail("non-integer number");
  } else if (typeof value === "string") {
    if (allow.identifiers.has(value)) return out;
    if (FREE_TEXT.has(key)) {
      if (value.length > 300 || IDENTIFIER_LIKE.some((re) => re.test(value)))
        fail(`text ${JSON.stringify(value.slice(0, 24))} looks like an identifier`);
    } else if (!/^-?(0|[1-9][0-9]*)$/.test(value) && !Object.hasOwn(INTERVALS, value) && !WORDS.has(value))
      fail(`value ${JSON.stringify(value.slice(0, 24))} is not permitted under "${key}"`);
  } else if (value !== null && typeof value !== "boolean") fail(`unexpected ${typeof value}`);
  return out;
}
