// Read-only HTTP API over an Indexer. See API.md for the contract.
//
// - GET only; every response is JSON and carries `tipHeight`.
// - Query parameters are strictly validated and bounded.
// - CORS (see API.md "CORS policy"): by default no header is sent unless the
//   request Origin exactly matches an operator-supplied allow-list entry.
//   `publicCors: true` is a separate, explicit operator decision to publish
//   this read-only market data to every web origin; it sends the literal
//   wildcard and is the only way a page opened from disk (Origin "null") can
//   read the API. "null" and "*" are never accepted as allow-list entries.
// - Nothing about a request is logged or stored (no IPs, no user agents,
//   no paths).
import http from "node:http";
import { INTERVALS, LIMITS } from "./market-state.mjs";

const PAIR_ID = /^[0-9a-f]{32}$/;
const POOL_ID = /^[0-9a-f]{64}$/;
const UINT = /^(0|[1-9][0-9]{0,15})$/;
const MAX_URL = 2048;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
function integer(params, name, { min, max, fallback }) {
  const values = params.getAll(name);
  if (!values.length) return fallback;
  if (values.length > 1) throw new HttpError(400, `Repeated parameter: ${name}`);
  const n = UINT.test(values[0]) ? Number(values[0]) : NaN;
  if (!Number.isSafeInteger(n) || n < min || n > max)
    throw new HttpError(400, `Invalid parameter: ${name}`);
  return n;
}
function only(params, allowed) {
  for (const key of params.keys())
    if (!allowed.includes(key)) throw new HttpError(400, "Unknown parameter");
}

// Pure request router: (indexer, method, rawUrl) -> { status, body }.
export function route(indexer, method, rawUrl) {
  try {
    if (method !== "GET") throw new HttpError(405, "Read-only API: GET only");
    if (typeof rawUrl !== "string" || rawUrl.length > MAX_URL)
      throw new HttpError(414, "Request URL too long");
    const url = new URL(rawUrl, "http://indexer.invalid"),
      path = url.pathname,
      q = url.searchParams;
    if (path === "/status") {
      only(q, []);
      return { status: 200, body: indexer.status() };
    }
    if (path === "/assets") {
      only(q, []);
      return { status: 200, body: indexer.assets() };
    }
    if (path === "/pairs") {
      only(q, []);
      return { status: 200, body: indexer.pairs() };
    }
    // Launch pools (statement v4). Served only when the operator attached a
    // pool state; otherwise these paths are "Not found" like any other.
    const poolPath = /^\/(launches|pools)(?:\/([^/]+)(?:\/(trades|candles|series))?)?$/.exec(path);
    if (poolPath && indexer.pools) return routePools(indexer.pools, poolPath, q);
    const match = /^\/pairs\/([^/]+)\/(trades|candles)$/.exec(path);
    if (!match) throw new HttpError(404, "Not found");
    const [, id, kind] = match;
    if (!PAIR_ID.test(id)) throw new HttpError(400, "Invalid pair id");
    if (!indexer.hasPair(id)) throw new HttpError(404, "Unknown pair");
    if (kind === "trades") {
      only(q, ["limit", "before"]);
      return {
        status: 200,
        body: indexer.trades(id, {
          limit: integer(q, "limit", {
            min: 1,
            max: LIMITS.tradesMax,
            fallback: LIMITS.tradesDefault,
          }),
          before: integer(q, "before", {
            min: 1,
            max: Number.MAX_SAFE_INTEGER,
            fallback: null,
          }),
        }),
      };
    }
    only(q, ["interval", "from", "to", "limit"]);
    const intervals = q.getAll("interval");
    if (intervals.length > 1 || (intervals.length && !Object.hasOwn(INTERVALS, intervals[0])))
      throw new HttpError(400, "Invalid parameter: interval");
    const time = { min: 0, max: 99999999999, fallback: null },
      from = integer(q, "from", time),
      to = integer(q, "to", time);
    if (from !== null && to !== null && from > to)
      throw new HttpError(400, "Invalid range: from > to");
    return {
      status: 200,
      body: indexer.candles(id, intervals[0] ?? "1h", {
        from,
        to,
        limit: integer(q, "limit", {
          min: 1,
          max: LIMITS.candlesMax,
          fallback: LIMITS.candlesDefault,
        }),
      }),
    };
  } catch (error) {
    const status = error instanceof HttpError ? error.status : 500;
    return {
      status,
      body: {
        error: status === 500 ? "Internal error" : error.message,
        tipHeight: error.tipHeight ?? indexer.tipHeight,
      },
    };
  }
}

// Pool endpoints. Every response carries the POOL feed's `tipHeight` and its
// `feed` label; errors carry that tipHeight too.
function routePools(pools, [, root, id, kind], q) {
  const tipHeight = pools.tipHeight;
  const failWith = (status, message) => {
    const error = new HttpError(status, message);
    error.tipHeight = tipHeight;
    return error;
  };
  try {
    const head = { tipHeight, feed: pools.feed };
    if (root === "launches") {
      if (id !== undefined) throw new HttpError(404, "Not found");
      only(q, []);
      return { status: 200, body: { ...head, launches: pools.listLaunches() } };
    }
    if (id === undefined) {
      only(q, []);
      return { status: 200, body: { ...head, tipTime: pools.tipTime, pools: pools.listPools() } };
    }
    if (!POOL_ID.test(id)) throw new HttpError(400, "Invalid pool id");
    if (!pools.hasPool(id)) throw new HttpError(404, "Unknown pool");
    if (kind === undefined) {
      only(q, []);
      return { status: 200, body: { ...head, tipTime: pools.tipTime, pool: pools.getPool(id) } };
    }
    if (kind === "trades" || kind === "series") {
      only(q, ["limit", "before"]);
      const options = {
        limit: integer(q, "limit", {
          min: 1,
          max: kind === "trades" ? LIMITS.tradesMax : LIMITS.candlesMax,
          fallback: kind === "trades" ? LIMITS.tradesDefault : LIMITS.candlesDefault,
        }),
        before: integer(q, "before", { min: 1, max: Number.MAX_SAFE_INTEGER, fallback: null }),
      };
      return kind === "trades"
        ? { status: 200, body: { ...head, trades: pools.listTrades(id, options) } }
        : { status: 200, body: { ...head, series: pools.listSeries(id, options) } };
    }
    only(q, ["interval", "from", "to", "limit"]);
    const intervals = q.getAll("interval");
    if (intervals.length > 1 || (intervals.length && !Object.hasOwn(INTERVALS, intervals[0])))
      throw new HttpError(400, "Invalid parameter: interval");
    const time = { min: 0, max: 99999999999, fallback: null },
      from = integer(q, "from", time),
      to = integer(q, "to", time);
    if (from !== null && to !== null && from > to) throw new HttpError(400, "Invalid range: from > to");
    const interval = intervals[0] ?? "1h";
    return {
      status: 200,
      body: {
        ...head,
        interval,
        candles: pools.listCandles(id, interval, {
          from,
          to,
          limit: integer(q, "limit", { min: 1, max: LIMITS.candlesMax, fallback: LIMITS.candlesDefault }),
        }),
      },
    };
  } catch (error) {
    if (error instanceof HttpError) throw failWith(error.status, error.message);
    throw error;
  }
}

export function createIndexerServer(
  indexer,
  { allowedOrigins = [], publicCors = false } = {},
) {
  if (typeof publicCors !== "boolean") throw Error("publicCors must be a boolean");
  for (const origin of allowedOrigins)
    if (
      typeof origin !== "string" ||
      origin.includes("*") ||
      origin === "null" ||
      new URL(origin).origin !== origin
    )
      throw Error("allowedOrigins entries must be exact origins; wildcards are refused");
  const allowed = new Set(allowedOrigins);
  return http.createServer((req, res) => {
    const { status, body } = route(indexer, req.method, req.url);
    const headers = {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      Vary: "Origin",
    };
    if (status === 405) headers.Allow = "GET";
    const origin = req.headers.origin;
    // The wildcard is safe ONLY because every response is public, read-only
    // market data served without credentials: browsers never attach cookies
    // or HTTP authentication to a wildcard-CORS response, and this server
    // has no per-client state to expose.
    if (publicCors) headers["Access-Control-Allow-Origin"] = "*";
    else if (origin && allowed.has(origin))
      headers["Access-Control-Allow-Origin"] = origin;
    res.writeHead(status, headers);
    res.end(JSON.stringify(body));
    req.resume();
  });
}
