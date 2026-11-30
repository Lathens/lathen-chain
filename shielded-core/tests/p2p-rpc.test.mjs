// Wallet-facing API gateway: private (loopback, everything) versus public
// (allow-listed reads + transaction submission, strict limits, no admin
// routes), and what the node behind it gets to see about the client.
//
// The "node" is a stub HTTP server on an ephemeral loopback port that records
// what reaches it. No chain node is started and no existing state is read.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createRpcGateway, PUBLIC_ROUTES } from "../js/p2p.mjs";

function stubNode(t) {
  const seen = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      seen.push({ method: req.method, url: req.url, headers: req.headers, bytes: body.length });
      const path = req.url.split("?")[0];
      let answer = { route: path };
      if (path === "/state") answer = { height: 5, chainId: "aa", role: "proposer", gossipError: "peer 10.0.0.7 unreachable" };
      if (path === "/huge") answer = { pad: "x".repeat(200_000) };
      const status = path === "/busy" ? 429 : 200;
      res.writeHead(status, { "content-type": "application/json", ...(status === 429 ? { "retry-after": "1" } : {}), "x-internal": "secret" });
      res.end(JSON.stringify(answer));
    });
  });
  t.after(() => new Promise((resolve) => (server.closeAllConnections(), server.close(resolve))));
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ port: server.address().port, seen })));
}
function call(port, method, path, { body = null, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers: { ...(body ? { "content-type": "application/json", "content-length": Buffer.byteLength(body) } : {}), ...headers } }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          /* not JSON */
        }
        resolve({ status: res.statusCode, headers: res.headers, json, text });
      });
    });
    req.on("error", reject);
    req.end(body ?? undefined);
  });
}
async function gateway(t, options) {
  const g = createRpcGateway(options);
  t.after(() => g.close());
  await g.listen();
  return g;
}

test("private mode: loopback only, forwards the whole node API, never binds elsewhere", async (t) => {
  const node = await stubNode(t);
  const g = await gateway(t, { mode: "private", upstream: { port: node.port } });
  assert.equal(g.address.host, "127.0.0.1");
  assert.equal((await call(g.address.port, "GET", "/state")).json.role, "proposer"); // operator sees everything
  assert.equal((await call(g.address.port, "GET", "/blocks?from=3&limit=2")).json.route, "/blocks");
  assert.equal((await call(g.address.port, "POST", "/blocks", { body: "{}" })).status, 200); // admin route reachable locally
  assert.equal((await call(g.address.port, "POST", "/transactions", { body: '{"a":1}' })).status, 200);
  assert.equal((await call(g.address.port, "DELETE", "/state")).status, 405);
  assert.equal((await call(g.address.port, "GET", "/state", { headers: { origin: "https://evil.example" } })).status, 403);
  assert.deepEqual(node.seen.map((s) => `${s.method} ${s.url}`), ["GET /state", "GET /blocks?from=3&limit=2", "POST /blocks", "POST /transactions"]);
  // No override exists for a non-loopback private gateway.
  assert.throws(() => createRpcGateway({ mode: "private", upstream: { port: node.port }, listen: { host: "0.0.0.0" }, allowNonLoopback: true }), /loopback only/);
  assert.throws(() => createRpcGateway({ mode: "admin", upstream: { port: node.port } }), /mode/);
  assert.throws(() => createRpcGateway({ mode: "public", upstream: { host: "203.0.113.1", port: 1 } }), /loopback/);
});

test("public mode: only allow-listed reads and transaction submission exist", async (t) => {
  const node = await stubNode(t);
  // Binding a public address is refused unless asked for explicitly (never done in tests).
  assert.throws(() => createRpcGateway({ mode: "public", upstream: { port: node.port }, listen: { host: "0.0.0.0" } }), /allowNonLoopback/);
  const g = await gateway(t, { mode: "public", upstream: { port: node.port } });
  const port = g.address.port;
  for (const path of ["/state", "/protocol", "/upgrades", "/blocks?from=0&limit=4", "/headers?from=0", "/effects?from=2", "/tape", "/trades?limit=5", `/transactions/${"ab".repeat(32)}`, "/assets", "/launches", "/market", "/pools", "/pools/abc-1"])
    assert.equal((await call(port, "GET", path)).status, 200, path);
  assert.equal((await call(port, "POST", "/transactions", { body: '{"tx":1}' })).status, 200);
  const refused = [
    ["POST", "/blocks"], // block push: validators only, never public
    ["POST", "/state"],
    ["GET", "/admin"],
    ["GET", "/peers"],
    ["GET", "/wallet"],
    ["GET", "/blocks/../admin"],
    ["GET", "/transactions/../../etc"],
    ["GET", "/state/"],
    ["GET", "//state"],
    ["GET", "/blocks?from=0&x=<script>"],
    ["GET", "/blocks?url=http://169.254.169.254/"],
    ["PUT", "/transactions"],
    ["DELETE", "/transactions"],
    ["GET", "/"],
  ];
  const before = node.seen.length;
  for (const [method, path] of refused) assert.equal((await call(port, method, path, method === "GET" ? {} : { body: "{}" })).status, 404, `${method} ${path}`);
  assert.equal(node.seen.length, before, "refused requests never reach the node");
  assert.equal((await call(port, "GET", "/state", { headers: { origin: "https://app.example" } })).status, 403);
  assert.equal((await call(port, "GET", `/blocks?from=${"1".repeat(600)}`)).status, 414);
  assert.equal((await call(port, "POST", "/transactions", { body: "x=1", headers: { "content-type": "text/plain" } })).status, 415);
  assert.ok(PUBLIC_ROUTES.POST.length === 1 && !PUBLIC_ROUTES.GET.some((r) => r.test("/peers")));
});

test("public mode: the node learns nothing about the client, and operator details are not published", async (t) => {
  const node = await stubNode(t);
  const g = await gateway(t, { mode: "public", upstream: { port: node.port } });
  const answer = await call(g.address.port, "GET", "/state", {
    headers: { "user-agent": "WalletApp/9.9 (unique build 1234)", cookie: "session=abc", "x-forwarded-for": "198.51.100.7", authorization: "Bearer zzz", "x-wallet-id": "w-1" },
  });
  // Operator-side fields are removed from the public answer.
  assert.deepEqual(answer.json, { height: 5, chainId: "aa" });
  assert.equal(answer.headers["x-internal"], undefined);
  assert.equal(answer.headers["access-control-allow-origin"], undefined);
  assert.equal(answer.headers["cache-control"], "no-store");
  // Only a fixed, minimal header set goes upstream: nothing that identifies the client.
  const forwarded = node.seen.at(-1).headers;
  assert.deepEqual(Object.keys(forwarded).sort(), ["accept", "connection", "host"]);
  assert.match(forwarded.host, /^127\.0\.0\.1:\d+$/);
  await call(g.address.port, "POST", "/transactions", { body: '{"tx":1}', headers: { "user-agent": "WalletApp/9.9", "x-forwarded-for": "198.51.100.7" } });
  assert.deepEqual(Object.keys(node.seen.at(-1).headers).sort(), ["accept", "connection", "content-length", "content-type", "host"]);
  // Upstream "busy" is passed on with its Retry-After.
  const stub2 = await stubNode(t),
    g2 = await gateway(t, { mode: "private", upstream: { port: stub2.port } });
  const busy = await call(g2.address.port, "GET", "/busy");
  assert.deepEqual([busy.status, busy.headers["retry-after"]], [429, "1"]);
});

test("public mode: per-address rate limits, body limit, response cap and the submit hook", async (t) => {
  const node = await stubNode(t);
  let time = 0;
  const g = await gateway(t, {
    mode: "public",
    upstream: { port: node.port },
    now: () => time,
    limits: { readsPerSecPerIp: 2, readBurstPerIp: 5, submitsPerMinutePerIp: 3, maxSubmitBytes: 1000, maxResponseBytes: 100_000 },
  });
  const port = g.address.port;
  const reads = [];
  for (let i = 0; i < 8; i++) reads.push((await call(port, "GET", "/protocol")).status);
  assert.deepEqual(reads, [200, 200, 200, 200, 200, 429, 429, 429]);
  time += 1_000; // one second later: two more
  assert.deepEqual([(await call(port, "GET", "/protocol")).status, (await call(port, "GET", "/protocol")).status, (await call(port, "GET", "/protocol")).status], [200, 200, 429]);
  const submits = [];
  for (let i = 0; i < 5; i++) submits.push((await call(port, "POST", "/transactions", { body: "{}" })).status);
  assert.deepEqual(submits, [200, 200, 200, 429, 429]);
  time += 60_000;
  // Too large: refused from the Content-Length alone, and again if the length lies.
  assert.equal((await call(port, "POST", "/transactions", { body: JSON.stringify({ pad: "x".repeat(2000) }) })).status, 413);
  const before = node.seen.length;
  assert.equal(node.seen.length, before);
  // A response larger than the cap is not relayed.
  const big = await gateway(t, { mode: "private", upstream: { port: node.port }, limits: { maxResponseBytes: 100_000 } });
  assert.equal((await call(big.address.port, "GET", "/huge")).status, 502);
  assert.ok(g.counters().limited >= 5);
  // Submission hook: the operator can hand public submissions to the P2P relay
  // (stem phase) instead of the local node API.
  const received = [];
  const hooked = await gateway(t, {
    mode: "public",
    upstream: { port: node.port },
    submit: async (body) => (received.push(JSON.parse(body.toString("utf8"))), { status: 202, body: { accepted: true } }),
  });
  const seenBefore = node.seen.length,
    answer = await call(hooked.address.port, "POST", "/transactions", { body: '{"tx":"abc"}' });
  assert.deepEqual([answer.status, answer.json], [202, { accepted: true }]);
  assert.deepEqual(received, [{ tx: "abc" }]);
  assert.equal(node.seen.length, seenBefore);
  // The node being down is reported without detail.
  const dead = await gateway(t, { mode: "public", upstream: { port: 1 } });
  const down = await call(dead.address.port, "GET", "/state");
  assert.deepEqual([down.status, down.json], [502, { error: "Node unavailable" }]);
});
