# Public market-data indexer (plan Phase 4)

Deterministic, rebuildable index of **accepted public swaps only** and, on a
statement-v4 chain, of **launches and pool trades** as well (see "Statement v4
chains"). Private transfers and private OTC exchanges produce no record of any
kind. No output or log contains a wallet address, account/trader id, owner
hash, nullifier, note commitment, recipient binding, transaction id, IP
address, or any per-trader / unique-trader / holder statistic. A trade record
is one atomic trade, not an account action.

The sample data and all tests use an injected
TEST-ONLY verifier and prove nothing about proof soundness.

## Files

| File | Purpose |
| --- | --- |
| `market-state.mjs` | Pure synchronous state machine: accepted records -> pairs, trades, incrementally maintained candles and 24h volumes (BigInt) |
| `indexer.mjs` | `Indexer`: block linkage checks, acceptor hook, journal extraction, rollback, API views |
| `acceptors.mjs` | `ledgerFollowerAcceptor`: the node's own follower logic (`js/ledger.mjs`) as the acceptance hook |
| `sources.mjs` | `fileBlockSource`, `httpBlockSource`, `syncOnce`, `follow` |
| `server.mjs` | `route` (pure router) and `createIndexerServer` |
| `cli.mjs` | Operator entry point (explicit paths only) |
| `v4-indexer.mjs`, `v4-acceptor.mjs`, `v4-verifier.mjs` | Statement-v4 mode: `IndexerV4`, the verifying follower over `js/v4-ledger.mjs` and `js/v4-market.mjs`, and the CLI's choice of proof verifier (see "Statement v4 chains") |
| `pool-state.mjs` | Pure state machine for launches and pools: launch records and pool-trade records -> pools, trades, series, candles |
| `fixture-feed.mjs` | TEST-ONLY: feeds the indexer from the shared fixture chain (`js/fixture-chain.mjs`) through the follower acceptor, with the fixture's synthetic timestamps as the operator clock |
| `testing/v4-market-chain.mjs` | TEST-ONLY statement-v4 chain with three launch pools, pool trades, public and private exchanges; used by the tests and by `demo/market-demo-v4.mjs` |
| `generate-sample.mjs`, `sample/` | TEST-ONLY example responses for that fixture chain |
| `bench.mjs` | Query-path timing on a large synthetic history |
| `testing/synthetic-chain.mjs` | TEST-ONLY scripted chain (forks, rogue proposer, malformed journals) used only by the unit tests |
| `testing/reference-queries.mjs` | TEST-ONLY scan-per-request reference the incremental aggregation is tested against |
| `testing/privacy-lint.mjs` | Response allow-list lint shared by the unit and end-to-end tests |
| `tests/` | `node --test` suites |

Run from `shielded-core` (`npm test` alone does not include these):

```
npm run test:indexer     # node --test indexer/tests/*.test.mjs
npm run test:market      # end to end, v3 and v4: chain -> (nodes ->) indexer -> terminal (demo/tests)
npm run bench:indexer    # query timing on 50,000 synthetic trades
```

Regenerate the sample responses: `node indexer/generate-sample.mjs` (temp
directory only; never touches `.runtime` or a running service).

## Where trade data comes from

A block (`ledger.mjs:247-257`) carries only `{proof, envelopes}`; the swap
disclosure exists solely inside the proof journal, which becomes readable only
after receipt verification (`ledger.mjs:163-172`). The indexer therefore cannot
and does not parse trades out of raw blocks or requests. It asks an **acceptor**
— an in-memory `Ledger` follower applying the block with `persist = false`
(`ledger.mjs:273-316`: field shape, header, ML-DSA signature, ordering, proof
verification, state root) — and receives the verified journal for that block.

| Trade / asset field | Source | Reference |
| --- | --- | --- |
| trade exists | `checked.statement.swap` is set on a committed block | `ledger.mjs:340-341` |
| asset A / asset B | `swap.asset_a`, `swap.asset_b` (32 bytes -> lowercase hex) | `ledger.mjs:344`, `:346` |
| amount A / amount B | `swap.amount_a`, `swap.amount_b` (positive safe integers) | `ledger.mjs:345`, `:347`; validated at `:226-232` |
| swap only in v2, never with issuance | `p.version !== 2 \|\| p.issuance` | `ledger.mjs:224` |
| `height` | `block.height` | `ledger.mjs:343` |
| `txIndex` | always `0` (one transaction per block) | `ledger.mjs:254` |
| `time` | NOT in the block; see "Time" | `ledger.mjs:33-47` (no timestamp is signed) |
| `baseAmount` / `quoteAmount` | amounts A/B re-ordered by the orientation rule | `market-state.mjs` `orient` |
| `price` | `quoteAmount / baseAmount`, reduced | derived |
| `seq` | 1-based count of indexed trades in `(height, txIndex)` order | derived |
| asset list | `statement.issuance.asset` of accepted blocks, plus traded assets | `ledger.mjs:329-337` |

The acceptor (`acceptors.mjs`) additionally asserts that the journal it hands
over equals the entry the node itself appended to its `/trades` tape
(`ledger.mjs:342-348`, served by `server.mjs:87-92`) and strips the journal to
`{version, swap, issuance.asset}` — nullifiers, output commitments, envelope
hashes, roots, expiry and the v2 cap commitment never enter the indexer.
`extractDisclosure` (`indexer.mjs`) is the single place journal fields are read.
There is no side/taker field: the journal defines none.

Checks the indexer repeats from public data before calling the acceptor: exact
block field set (`ledger.mjs:274-284`), version/chain/genesis/height
(`:285-293`), next-height and parent linkage (`:308-312`), duplicate vs
conflicting history (`:303-307`). It does not recompute the block commitment or
signature itself; that is the acceptor's job.

## Conventions

- **Amounts**: base-10 integer strings in the asset's smallest unit. Internally
  BigInt; nothing is ever a float. Counts, heights, sequence numbers and unix
  times are JSON integers.
- **Decimals / metadata**: the ledger publishes no symbol, name or decimal
  metadata (issuance discloses an asset id and a supply or cap commitment
  only). `symbol` and `name` are always `null`; `decimals` is always `0`
  (ledger quantities are whole units). The UI must not invent on-chain labels.
- **Pair id**: first 32 hex chars of
  `SHA-256("lathen/pair/v1:" + lo + ":" + hi)` where `lo < hi` are the two
  lowercase-hex asset ids. Independent of journal order and of orientation.
- **Orientation**: the quote asset is the one appearing earliest in the
  operator's `quoteAssets` priority list (`--quote-asset`, repeatable). If
  neither asset is listed, **base = lexicographically smaller asset id, quote =
  larger**. The rule is fixed for the life of an index; changing it requires a
  rebuild.
- **Price**: exact rational `{num, den}` = quote units per base unit,
  **reduced to lowest terms**, `den >= 1`. `priceChange24h` is a reduced signed
  fraction (`num` may be negative, e.g. `{"num":"-1","den":"8"}` is -12.5%), not
  a percentage.
- **Zero / dust**: a swap with a zero quantity defines no price; it creates no
  trade, pair, asset or sequence number (the ledger already rejects such swaps,
  `ledger.mjs:226-232`). There is no dust threshold: any positive quantities are
  an exact trade. Malformed quantities make the block un-indexable (fail closed).
- **Time, blocks from a statement-v3 activation height**: these blocks (block
  format 2) carry a proposer-set `time` in milliseconds that the block
  signature covers (`docs/protocol/phase2-ledger-implementation.md` section 6).
  The follower acceptor returns that verified value and the indexer uses
  `floor(time / 1000)`; the operator clock below is not consulted. A block whose
  acceptor time is missing, invented or different from the block's is refused.
  Statement-v3 disclosures carry amounts as decimal strings.
- **Time, earlier blocks**: the signed block has no timestamp, so the time source is an explicit
  deterministic function of height supplied by the operator. The CLI uses
  `time = genesisTime + height * blockSeconds`. This is a logical clock, not a
  wall-clock observation. If a source ever yields a time lower than the previous
  block's, it is clamped to the previous block's time (effective time never
  decreases). The fixture feed instead uses the fixture's
  `synthetic-timestamps.json` (height -> unix seconds, invented test data) and
  refuses a block that has no entry.
- **24h window**: `(tipTime - 86400, tipTime]`, relative to the tip block's
  time, never the server clock. `priceChange24h` = `(last - ref) / ref` where
  `ref` is the last trade at or before `tipTime - 86400`; `null` if the pair has
  no such trade. A pair that has a reference and no trade inside the window
  reports `{"num":"0","den":"1"}` (unchanged), with `trades24h: 0` and zero
  volumes.
- **Candles**: bucket start `t = floor(time / interval) * interval` (UTC epoch
  aligned). **Empty buckets are not emitted**; consumers carry the previous
  close forward. Ascending by `t`.
- **Duplicates / replay**: a block at an already indexed height with the same
  commitment is a no-op; a different commitment is a `conflict` error; a gap or
  wrong parent is rejected. Nothing is applied after the first refused block.
- **Finality / reorg**: single authorized proposer; the follower logic rejects
  conflicting history, so a block is treated as final once accepted
  (`finalityDepth = 0`). `finalityDepth = N` serves only blocks with N accepted
  successors. `Indexer.rollbackTo(height)` removes all blocks above `height`
  from the index and the acceptor and is the hook for a future consensus; it is
  never triggered automatically. After a rollback `seq` values above the
  rollback point are reassigned.
- **Determinism**: output is a pure function of (accepted blocks, time source,
  `quoteAssets`, `finalityDepth`). Nothing is persisted; a restart rebuilds from
  the block source.

## HTTP API

`GET` only (other methods: `405`). JSON; every response, including errors
(`{error, tipHeight}`), carries `tipHeight`. Unknown or repeated query
parameters, out-of-range values and malformed ids return `400`; unknown routes
and unknown pairs `404`; URLs over 2048 bytes `414`. Error text never echoes
request input.

| Endpoint | Response |
| --- | --- |
| `/status` | `{ chainId, tipHeight, tipTime, pairs, trades, verifier, finality }` — `tipTime` is `null` at height 0 |
| `/assets` | `{ tipHeight, assets: [{ assetId, symbol: null, name: null, decimals: 0 }] }` sorted by `assetId` |
| `/pairs` | `{ tipHeight, pairs: [{ pairId, baseAsset, quoteAsset, lastPrice, lastTradeHeight, trades24h, baseVolume24h, quoteVolume24h, priceChange24h }] }` sorted by `pairId` |
| `/pairs/:pairId/trades?limit=&before=` | `{ tipHeight, trades: [{ seq, height, txIndex, time, baseAmount, quoteAmount, price }] }` newest first |
| `/pairs/:pairId/candles?interval=&from=&to=&limit=` | `{ tipHeight, interval, candles: [{ t, open, high, low, close, baseVolume, quoteVolume, trades }] }` |

Parameters: `pairId` = 32 lowercase hex. trades `limit` 1-500 (default 50);
`before` = exclusive `seq` upper bound (pass the `seq` of the oldest row already
held to get the next page; `seq` is global across pairs, so one pair's values
increase but are not consecutive). candles `interval` one of
`1m 5m 15m 1h 4h 1d` (default `1h`); `from`/`to` = inclusive bounds on bucket
start, unix seconds, 0-99999999999; `limit` 1-1000 (default 300) — when more
buckets match, the newest `limit` are returned.

Errors: the HTTP status is authoritative. The body is `{error, tipHeight}` with
a fixed English message for people; clients must not parse it. The terminal
shows its own text per failure class and never the body.

Server policy: binds `127.0.0.1` by default. Headers `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff`, `Vary: Origin`. **Logging**: the server logs
nothing per request; the sync loop logs only heights and error text.

### CORS policy

Three modes, chosen by the operator at start-up. Requests are simple `GET`s, so
no preflight is involved; `OPTIONS` is answered `405`.

| Mode | Option | Header sent | Who can read from a browser |
| --- | --- | --- | --- |
| Closed (default) | none | none | Nobody. Non-browser clients are unaffected. |
| Exact origins | `--allow-origin <origin>` (repeatable), `allowedOrigins` | The request `Origin`, echoed, only if it equals an entry exactly | Pages served from exactly those origins, e.g. `http://127.0.0.1:4881` |
| Public | `--public-cors`, `publicCors: true` | `Access-Control-Allow-Origin: *` | Any page, including one opened from disk |

Rules and reasons:

- `*`, `null`, and anything that is not an exact origin are refused as
  allow-list entries at start-up. There is deliberately **no way to allow the
  `null` origin by itself**: a page opened from `file://` sends `Origin: null`,
  but so does any sandboxed frame or `data:` document that any website can
  create. Allowing `null` would be a wildcard that does not look like one. A
  terminal opened from disk therefore needs public mode. The recommended setup
  is to serve the terminal over http on loopback and allow that exact origin,
  which is what `demo/market-demo.mjs` does.
- The wildcard exists only for this API and only as an explicit operator
  decision. It is defensible here, and nowhere else in the project, because
  every response is public read-only market data that the disclosure policy
  already publishes, the server has no credentials, cookies, sessions or
  per-client state, it accepts only `GET`, and browsers never attach
  credentials to a wildcard response. It must never be copied to the node,
  wallet or prover services.
- Closed is still the default, also on loopback: with a wildcard, any website
  the operator visits can read their local indexer, which reveals that an
  indexer runs there, which chain it follows and how far it has synced. That is
  information about the operator, not market data.
- The terminal sends `credentials: "omit"` and no referrer, and works in both
  open modes without sending anything identifying.

## Block sources

- `fixture-feed.mjs` (TEST-ONLY): `buildFixtureIndex({dir})` builds the shared
  fixture chain in an isolated directory and indexes its `blocks.jsonl` through
  `fileBlockSource` and the follower acceptor with the fixture verifier;
  `indexFixtureDirectory({dir})` does the same for an existing fixture
  directory. Only a labelled fixture genesis is accepted and any `.runtime`
  path is refused. `/status.verifier` then starts with `TEST-ONLY`.
- `fileBlockSource(path)`: explicit path to a node's public `blocks.jsonl`
  (`ledger.mjs:319-322`, one block per line). Consumes complete lines only, so
  a concurrent append is picked up on the next poll; assumes append-only (a
  shrinking file is rescanned; an in-place rewrite of equal or larger size is
  not detected except through the linkage checks).
- `httpBlockSource(baseUrl)`: polls `GET /blocks` (`server.mjs:83-84`), which
  returns the whole block list on every poll. Sends no `Origin` header (the node
  refuses them, `server.mjs:71-75`). Tested only against a stub server.

## One fixture (TEST-ONLY)

There is one canonical fixture: the shared synthetic chain built by
`js/fixture-chain.mjs` (default seed, scenario `market-v1`; committed under
`fixtures/sample/`, documented in `fixtures/README.md`): 43 blocks, 3 assets,
11 public swaps in 3 pairs, 2 private OTC exchanges, 27 private transfers, about
9 hours of synthetic time. Three things are generated from it, and tests fail if
any of them drifts:

- `indexer/sample/`: `manifest.json` maps request URLs to files: `status.json`,
  `assets.json`, `pairs.json`, `pairs/<pairId>/trades.json` (`limit=500`) and
  `pairs/<pairId>/candles-<interval>.json` (`limit=1000`).
- `terminal/data/fixture-data.js`: the terminal's bundled fixture mode
  (`node terminal/tools/generate-fixture.mjs`).
- the live data served by `demo/market-demo.mjs`.

Every pair has `priceChange24h: null` because the chain is younger than 24
hours; assets have no symbol or name because the ledger publishes none. The
operator configuration used for the fixture puts the asset the fixture labels
`FIXQ` on the quote side. Blocks are accepted by the fixture's TEST-ONLY
verifier, which checks no proof; `/status.verifier` says so and the terminal
repeats it in its banner.

## Performance

`node indexer/bench.mjs` pushes 50,000 synthetic trades (about 59,500 blocks,
80% of the trades on one pair) straight into the market state and times every
request through the router plus JSON serialisation, 30 runs each after warm-up,
on the development machine (Node 22.12, Windows 11). Two histories: spread over
about 14 days, and dense with everything inside the 24h window.

| Request (heaviest pair) | Scan per request: median / max ms | Incremental: median / max ms |
| --- | --- | --- |
| `/pairs` (dense) | 1.3 / 5.4 | 0.007 / 0.04 |
| `/candles?interval=1d&limit=1000` (spread) | 2.3 / 3.1 | 0.02 / 0.04 |
| `/candles?interval=15m&limit=1000` (spread, 1000 candles) | 3.1 / 7.3 | 1.1 / 2.3 |
| `/candles?interval=1m&limit=1000&to=...` (dense) | 6.0 / 44.4 | 1.1 / 2.2 |
| `/trades?limit=500` (unchanged code) | 0.3 / 0.5 | 0.3 / 3.4 |
| Worst observed, any request | 44.4 | 3.4 |

The scan stayed under 50 ms at 50,000 trades but grew linearly (about 120 ms
per candle request at 500,000), so candles for every interval and cumulative
volumes are now maintained as trades are applied, and queries are binary
searches. What remains is proportional to the response size (up to 1000 candles
or 500 trades, about 215 KB of JSON). Building the 50,000-trade state takes
about 0.2 s with or without the aggregates. `tests/aggregation.test.mjs`
requires the incremental results to equal the original scan
(`testing/reference-queries.mjs`) for every query shape, at every prefix, with
a finality depth and across rollbacks. These are single-machine observations of
30 runs each, not a latency guarantee, and they exclude the HTTP socket.

## Statement v4 chains

A chain whose genesis has `version: 4` (depth-32 note tree, several
transactions per block, in-chain launches and bonding-curve pools) is indexed
by `IndexerV4` (`v4-indexer.mjs`). The CLI selects it from the genesis; there
is no flag. Everything in "Conventions" and "HTTP API" above applies unless
stated here. Status: implemented and tested against TEST-ONLY chains only. No
chain runs statement v4 yet and no genuine v4 receipt has been verified by
this code.

Files: `v4-indexer.mjs` (`IndexerV4`), `v4-acceptor.mjs`
(`ledgerFollowerAcceptorV4`), `v4-verifier.mjs` (which proof verifier the CLI
uses), `sources.mjs` `httpBlockSourceV4`, `testing/v4-market-chain.mjs`
(TEST-ONLY chain), `tests/v4-indexer.test.mjs`.

### Where v4 data comes from

The acceptor is a **verifying follower**. For every block, in this order:

1. The block commitment is recomputed and the validator's ML-DSA-87 signature
   over it is checked (`bad_signature` otherwise). Nothing below runs on an
   unsigned header.
2. The acceptor runs the market module (`js/v4-market.mjs`, the module the
   ledger runs) over the block's launch and pool-intent transactions on its own
   copy of the market state, and compares the resulting market root with the
   `marketRoot` of the signed header. A difference is `market_root`; a
   transaction the market rules refuse is `market_rules`.
3. The block is applied to a follower `LedgerV4` (`js/v4-ledger.mjs` `apply`):
   parent linkage, block time, transaction root, **every proof through the
   supplied verifier**, every rule of FORMAT.md section 8, and the six state
   fields of the header (note root and count, nullifier digest and count,
   market root, registry root).
4. The launch and pool-trade records the ledger emitted for the block must
   equal the ones derived in step 2 (`market_mismatch`).

A refused block changes nothing: not the index, not the follower.

There is **no built-in v4 proof verifier**. `ledgerFollowerAcceptorV4` requires
`verifier` and a `label` that says what it is; the label is served as
`/status.verifier` and is part of the pool `feed` text. Production wiring is
`proofProcess("verify", { proof }, { version: 4, imageId })` from
`js/proof-process.mjs`; `v4-verifier.mjs` `productionVerifierV4` returns it only
if `js/prover-settings.mjs` exports `resolveV4Host` and that resolves a host for
this process (environment variable named by its `V4_HOST_ENV`, expected
`LATHEN_PROOF_V4_HOST`). Otherwise the CLI stops with a message and opens no
socket. At the time of writing `js/prover-settings.mjs` has no v4 host, so the
CLI refuses every real v4 genesis. `--test-only-fixture-verifier` selects the
fixture's journal-echo verifier and works only with a labelled TEST-ONLY
fixture genesis; `/status.verifier` then starts with `TEST-ONLY`.

What leaves the acceptor per block is `{ height, time, swaps, issuances,
launches, poolTrades }`. Transaction ids, nullifiers, note commitments
(including the ledger-created pool output), recipient bindings, envelope
hashes, anchor roots, `min_out` and expiry stay inside it.

### Differences from v1-v3

| Point | Statement v4 |
| --- | --- |
| Transactions per block | Several. Public exchanges of one block share its `height` and differ in `txIndex` (the transaction's position in the block). Pool trades of one block share its `height` and are ordered by `sequence` |
| Time | Always the header `time` the validator signed (milliseconds), served as `floor(time / 1000)`. There is no operator clock and no `--genesis-time` / `--block-seconds` |
| `/status` | The seven fields above, then `statementVersion: 4`, `pools` (launch pools), `poolTrades` (pool settlements). A client may take `pools` being present as "this indexer serves the pool endpoints" |
| `/assets` | Issued plain assets and publicly exchanged assets as before (`symbol`, `name` `null`, `decimals` 0), plus every launch token with its public launch metadata: `symbol` = ticker, `name`, `decimals`. Tickers and names are not unique |
| `/pairs`, pair trades and candles | Public exchanges only (kind `EXCHANGE_PUBLIC`). Pool trades are not merged into pairs |
| Pool endpoints | Always served (next section), from block-verified records. `tipHeight` of pool responses is the served block height, the same as everywhere else |
| Finality depth | Applies to pairs and pools alike: a block reaches neither until `finalityDepth` later blocks were accepted |
| Block source | The node's paged `GET /blocks?from=&limit=` (`httpBlockSourceV4`, at most 16 blocks per request, only blocks after the tip). There is no file source: the v4 block log is a checksummed binary log owned by its node |
| Persistence | With `--state-dir` (`stateDirectory`) the follower keeps its own verified block log there (`generation-<n>/blocks-v4.log`). On restart the ledger replays it through every rule, proofs included, and the index is rebuilt from it before the node is contacted. A damaged log stops start-up. Without the option a scratch directory is used and deleted on exit, and a restart reads everything from the node again |
| Rollback | `IndexerV4.rollbackTo(height)` replays the kept blocks into a new follower generation, then removes the old one. Linear in the kept history, proofs included. Never automatic |

What produces no record of any kind: spends (transfers), issuances (an issued
asset appears in `/assets` only) and private exchanges. A launch produces a
launch record (public parameters, including the configured launch fee) and a
pool; nothing in it says who launched.

### CLI

```
node indexer/cli.mjs --genesis <v4 genesis.json> --node <http://host:port>
     [--state-dir <directory>] [--port 4880] [--host 127.0.0.1]
     [--quote-asset <assetId>]... [--allow-origin <origin>]... [--public-cors]
     [--poll-ms 5000] [--finality-depth 0] [--test-only-fixture-verifier]
```

`--node` is a v4 node (proposer or follower). `--blocks`, `--upgrades`,
`--genesis-time` and `--block-seconds` do not apply. Pass the designated quote
asset with `--quote-asset` so that it is on the quote side of every pair.

## Launch pools — contract

Served by `IndexerV4` for every statement-v4 chain. (A v1-v3 `Indexer` serves
them only when constructed with `pools: <PoolMarketState>`, which only tests
do with the TEST-ONLY sample of `pool-sample-feed.mjs`; the CLI never does, so
a v1-v3 indexer answers `404 Not found` on all of them.) **Every v1-v3
endpoint and response above is unchanged** (`tests/pools.test.mjs`).

Files: `pool-state.mjs` (`PoolMarketState`, pure), `pool-sample-feed.mjs`
(TEST-ONLY), `tests/pools.test.mjs`, `tests/v4-indexer.test.mjs`.

Input: the ordered public records of the market state machine
(`docs/protocol/v4-market-implementation.md` section 7) — `kind: "launch"` and
`kind: "pool-trade"`. A record is accepted only with exactly the documented
field set, and each trade must follow from the pool's previous reserves
(contiguous `sequence`, reserve transition, phase transition, price = reserve
ratio); anything else is `bad_record` and changes nothing.

Every pool response carries `tipHeight` and `feed` (a label saying where pool
data came from; for a v4 chain it names the verifier, for the sample it starts
with `TEST-ONLY`). For a v4 chain `tipHeight` is the served block height. For
the sample feed it is the sample's own tip, not the pair index's. Errors are
`{ error, tipHeight }` as elsewhere.

| Endpoint | Response |
| --- | --- |
| `/launches` | `{ tipHeight, feed, launches: [{ poolId, tokenAsset, quoteAsset, paramsHash, name, ticker, decimals, description, image, metadataHash, curveSupply, virtualQuote, feeBps, protocolFeeShareBps, graduationQuote, launchSalt, launchIndex, launchHeight, launchTime, launchFeeAsset, launchFeeAmount, assetClass }] }` in launch order |
| `/pools` | `{ tipHeight, feed, tipTime, pools: [pool] }` in launch order |
| `/pools/:poolId` | `{ tipHeight, feed, tipTime, pool: { ...pool, launch } }` |
| `/pools/:poolId/trades?limit=&before=` | `{ tipHeight, feed, trades: [{ sequence, height, time, side, tokenAmount, quoteAmount, fee, price, tokenReserve, quoteReserve, virtualQuote, phase, graduated, burned }] }` newest first |
| `/pools/:poolId/series?limit=&before=` | `{ tipHeight, feed, series: [{ sequence, height, time, phase, tokenReserve, quoteReserve, virtualQuote, price }] }` ascending; `sequence` 0 is the launch state |
| `/pools/:poolId/candles?interval=&from=&to=&limit=` | `{ tipHeight, feed, interval, candles: [{ t, open, high, low, close, tokenVolume, quoteVolume, trades, buys, sells }] }` |

`pool` = `{ poolId, tokenAsset, quoteAsset, name, ticker, decimals, assetClass:
"launch", feeBps, protocolFeeShareBps, launchHeight, launchTime, phase
("curve" | "graduated"), graduationQuote, graduationHeight,
graduationProgressBps, curveSupply, circulatingSupply, burned, tokenReserve,
quoteReserve, virtualQuote, protocolFees, price, sequence, lastTradeHeight,
trades24h,
buys24h, sells24h, tokenVolume24h, quoteVolume24h, priceChange24h }`.

Conventions specific to pools:

- `poolId` = 64 lowercase hex. Amounts are decimal strings in base units.
  `time` is unix seconds (`floor(record time / 1000)`, clamped non-decreasing).
- **Price is the reserve price** `(quoteReserve + virtualQuote) / tokenReserve`
  after the settlement, as a reduced `{ num, den }` (quote base units per token
  base unit). It is not `quoteAmount / tokenAmount`: trade quantities include
  the fee, so a buy and a sell at the same reserves would show different
  prices.
- **Candles** are built from the reserve price: `open` is the reserve price
  just before the bucket's first trade (so consecutive candles join), `close`
  the price after its last, `high`/`low` over those points. Sparse; same
  intervals, bounds and "newest `limit`" rule as pair candles.
- `side` is public for pool trades (markets decision D2). It is the side of the
  intent against the pool: `buy` pays quote and receives the token.
- `sequence` is the pool's settlement count: a count of trades, not of
  participants. trades `before` = exclusive `sequence` upper bound; series
  `before` = exclusive upper bound on `sequence` as well.
- `graduationProgressBps` = `floor(10000 x quoteReserve / graduationQuote)`,
  `10000` once graduated, `null` when graduation is disabled.
- 24h window `(tipTime - 86400, tipTime]` as for pairs. `priceChange24h`
  compares the current reserve price with the reserve price at or before the
  window start (the launch price counts); `null` if the pool did not exist then.
- Supply figures exist only because a launch asset's supply is public by
  design (D1). Plain assets still have no supply or valuation anywhere.

Not served, by construction: recipient bindings, nullifiers, note commitments
(including the ledger-created output note), envelope hashes, anchor roots,
`min_out`, expiry, transaction ids, and any per-participant count, list or
history. There is no query parameter other than pool, time and paging.

A quote is not an endpoint. The terminal computes it in the page from
`/pools` (a tested port of the market module's `quote`), so the amount someone
is thinking of trading is never sent to the indexer.

Gaps: tested with a TEST-ONLY verifier only (no genuine v4 receipt has passed
through this code); the derived index itself is in memory and rebuilt at
start-up; rollback and restart are linear in the history and re-verify every
proof; no merge of pool trades into `/pairs` (a pool and a bilateral pair for
the same two assets are separate markets here); no all-time volume field (24h
only); the pool list is not paged (one entry per launch).

## Limitations and proposals (not implemented)

- Block time is a height-derived logical clock for every block before a
  statement-v3 activation height (which today is every block of every real
  chain: no v3 upgrade has been signed). Timed blocks exist only on TEST-ONLY
  fixture chains so far.
- No public asset metadata exists. Proposal: define public issuance metadata
  (symbol, name, decimals) in the launch design; until then the contract's
  `symbol`/`name` stay `null`.
- Running against real blocks needs the real receipt verifier (prover tooling)
  and re-verifies every proof on each start; there is no persisted index.
- All state is in memory: every trade, plus one candle per pair, interval and
  non-empty bucket. There is no persistence and no response cache. A rollback
  rebuilds the aggregates from the retained records.
- `docs/chain/consensus.md` section 5.4 proposes a consensus block `time` in
  milliseconds in a v2 header. When it exists the `timeSource` hook reads it;
  the contract's seconds would be `floor(time / 1000)`. Until then legacy and
  fixture blocks have no consensus time and any time shown is operator-supplied.
- `GET /blocks` has no paging; the HTTP adapter downloads the full list.
