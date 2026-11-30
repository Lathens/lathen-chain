// Operator entry point for the public market-data indexer.
//
// Statement v1-v3 chain (genesis without `version: 4`):
//   node indexer/cli.mjs --genesis <genesis.json> (--blocks <blocks.jsonl> | --node <http://host:port>)
//        --genesis-time <unix seconds> --block-seconds <n>
//        [--upgrades <upgrades.json>] [--port 4880] [--host 127.0.0.1]
//        [--quote-asset <assetId>]... [--allow-origin <origin>]... [--public-cors]
//        [--poll-ms 5000] [--finality-depth 0]
//
// Statement v4 chain (genesis with `version: 4`; selected from the genesis, there is no flag):
//   node indexer/cli.mjs --genesis <genesis.json> --node <http://host:port>
//        [--state-dir <directory>] [--port 4880] [--host 127.0.0.1]
//        [--quote-asset <assetId>]... [--allow-origin <origin>]... [--public-cors]
//        [--poll-ms 5000] [--finality-depth 0]
//        [--test-only-fixture-verifier]
//   A v4 chain needs the v4 proof host (see indexer/v4-verifier.mjs): without a
//   configured v4 verifier the indexer refuses to start. Block time is the
//   signed header time, so no clock options exist.
//
// Every input path is explicit; nothing is discovered implicitly. Only PUBLIC
// files are needed (genesis, signed upgrade manifest, block journal); never
// pass wallet or signing-key files. For v1-v3 nothing is written except an
// empty scratch directory in the OS temp folder; for v4 the follower keeps its
// own verified chain in the persistent store under --state-dir (a restart loads
// it without verifying proofs again) or in a scratch directory that is deleted
// on exit. --node may be ANY node of the chain (validator or follower): every
// block's commit certificate is verified here. Blocks are verified with the ledger's real receipt
// verifier, which requires the pinned prover tooling. The indexer makes no
// state changes on the node and submits nothing.
import fs from "node:fs";
import { parseArgs } from "node:util";
import { Indexer, heightClock } from "./indexer.mjs";
import { ledgerFollowerAcceptor } from "./acceptors.mjs";
import { fileBlockSource, httpBlockSource, httpBlockSourceV4, follow } from "./sources.mjs";
import { createIndexerServer } from "./server.mjs";
import { resolveV3Host, V3_HOST_ENV } from "../js/prover-settings.mjs";

const { values: o } = parseArgs({
  options: {
    genesis: { type: "string" },
    upgrades: { type: "string" },
    blocks: { type: "string" },
    node: { type: "string" },
    "genesis-time": { type: "string" },
    "block-seconds": { type: "string" },
    port: { type: "string", default: "4880" },
    host: { type: "string", default: "127.0.0.1" },
    "quote-asset": { type: "string", multiple: true, default: [] },
    "allow-origin": { type: "string", multiple: true, default: [] },
    // Explicit opt-in: publish the read-only market data to every web origin
    // (needed for a terminal page opened from disk). See API.md "CORS policy".
    "public-cors": { type: "boolean", default: false },
    "poll-ms": { type: "string", default: "5000" },
    "finality-depth": { type: "string", default: "0" },
    // Statement v4 only.
    "state-dir": { type: "string" },
    "test-only-fixture-verifier": { type: "boolean", default: false },
  },
});
const int = (name) => {
  if (!/^[0-9]+$/.test(o[name] ?? "")) throw Error(`--${name} must be an integer`);
  return Number(o[name]);
};
if (!o.genesis) throw Error("Usage: --genesis <file> is required; see indexer/API.md");
const genesis = JSON.parse(fs.readFileSync(o.genesis, "utf8"));

let indexer, source, acceptor;
if (genesis?.version === 4 || genesis?.version === 5) {
  if (!o.node || o.blocks)
    throw Error("A statement v4 chain is followed through its node: pass --node <url> (and not --blocks)");
  if (o.upgrades) throw Error("A statement v4 chain has no upgrade schedule: --upgrades is not accepted");
  const { ledgerFollowerAcceptorV4 } = await import("./v4-acceptor.mjs");
  const { IndexerV4 } = await import("./v4-indexer.mjs");
  const { productionVerifierV4, fixtureOnlyVerifierV4, productionVerifierV5, fixtureOnlyVerifierV5 } = await import("./v4-verifier.mjs");
  // Fail closed: no configured verifier, no indexer. v5: the shipped wasm module in this process.
  const v5 = genesis.version === 5;
  const { verifier, label } = o["test-only-fixture-verifier"]
    ? await (v5 ? fixtureOnlyVerifierV5 : fixtureOnlyVerifierV4)(genesis)
    : await (v5 ? productionVerifierV5 : productionVerifierV4)(genesis);
  if (o["test-only-fixture-verifier"])
    console.log("TEST-ONLY: blocks are accepted by the fixture verifier, which checks no proof. " + label);
  acceptor = await ledgerFollowerAcceptorV4({
    genesis,
    verifier,
    label,
    stateDirectory: o["state-dir"] ?? null,
  });
  indexer = await IndexerV4.create({
    acceptor,
    quoteAssets: o["quote-asset"],
    finalityDepth: int("finality-depth"),
  });
  if (indexer.acceptedHeight)
    console.log(`restored to height ${indexer.acceptedHeight} from the follower's own store; no proof was verified again (this follower verified every block before it stored it)`);
  source = httpBlockSourceV4(o.node);
} else {
  if (!o.blocks === !o.node)
    throw Error("Usage: --genesis <file> and exactly one of --blocks <file> / --node <url>; see indexer/API.md");
  if (o["state-dir"] || o["test-only-fixture-verifier"])
    throw Error("--state-dir and --test-only-fixture-verifier apply to a statement v4 chain only");
  const upgrades = o.upgrades ? JSON.parse(fs.readFileSync(o.upgrades, "utf8")) : [];
  // A schedule that activates statement v3 can only be followed when this process knows
  // where the v3 proof host is (js/proof-process.mjs takes it from LATHEN_PROOF_V3_HOST;
  // verification never reads it from a settings file). Without it every v3 block would be
  // refused with "Invalid local prover configuration" and the index would silently stop at
  // the last v2 height, so refuse to start instead.
  if (
    Array.isArray(upgrades) &&
    upgrades.some((u) => u?.payload?.statementVersion >= 3) &&
    !resolveV3Host({}, process.env).host
  )
    throw Error(
      `The upgrade schedule activates statement v3 but ${V3_HOST_ENV} is not set: set it to the v3 proof host path (as seen where the host runs) before starting the indexer`,
    );
  acceptor = ledgerFollowerAcceptor({ genesis, upgrades });
  indexer = new Indexer({
    acceptor,
    timeSource: heightClock({
      genesisTime: int("genesis-time"),
      blockSeconds: int("block-seconds"),
    }),
    quoteAssets: o["quote-asset"],
    finalityDepth: int("finality-depth"),
  });
  source = o.blocks ? fileBlockSource(o.blocks) : httpBlockSource(o.node);
}
// Operational log lines contain heights and error text only.
follow(indexer, source, {
  intervalMs: int("poll-ms"),
  onEvent: (e) =>
    console.log(e.error ? `indexer sync error: ${e.error}` : `indexed to height ${e.height}`),
});
createIndexerServer(indexer, {
  allowedOrigins: o["allow-origin"],
  publicCors: o["public-cors"],
}).listen(
  int("port"),
  o.host,
  () => console.log(`Public market indexer: http://${o.host}:${o.port}`),
);
process.on("exit", () => acceptor.close());
