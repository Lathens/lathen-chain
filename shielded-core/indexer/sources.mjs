// Block source adapters. A source only TRANSPORTS candidate public blocks;
// nothing it returns is trusted until the indexer's acceptor verifies it.
//
//   source.read(afterHeight) -> Promise<block[]>  (ascending, may be empty)
import fs from "node:fs";

const MAX_LINE = 64 * 1024 * 1024; // proofs are capped at 44 MiB by the ledger

// Reads the append-only public `blocks.jsonl` written by a node
// (ledger.mjs commit(): one JSON block per line, line N = height N).
// The path must be given explicitly by the operator. Only complete lines are
// consumed, so a concurrent in-progress append is simply picked up later.
export function fileBlockSource(file, { maxBlocksPerRead = 32 } = {}) {
  if (typeof file !== "string" || !file)
    throw Error("An explicit blocks.jsonl path is required");
  let starts = [0], // byte offset of each known line start
    scanned = 0;
  function scan(fd, size) {
    if (size < scanned) {
      // File was truncated or replaced: forget the index and rescan.
      starts = [0];
      scanned = 0;
    }
    const chunk = Buffer.alloc(1 << 20);
    while (scanned < size) {
      const n = fs.readSync(fd, chunk, 0, Math.min(chunk.length, size - scanned), scanned);
      if (n <= 0) break;
      for (let i = 0; i < n; i++)
        if (chunk[i] === 10) starts.push(scanned + i + 1);
      scanned += n;
    }
  }
  return {
    describe: () => "file",
    async read(afterHeight) {
      if (!fs.existsSync(file)) return [];
      const fd = fs.openSync(file, "r");
      try {
        scan(fd, fs.fstatSync(fd).size);
        const blocks = [];
        // starts[i]..starts[i+1] is complete line i (height i + 1).
        for (
          let i = afterHeight;
          i + 1 < starts.length && blocks.length < maxBlocksPerRead;
          i++
        ) {
          const length = starts[i + 1] - starts[i] - 1;
          if (length > MAX_LINE) throw Error("Block line too large");
          const buffer = Buffer.alloc(length);
          fs.readSync(fd, buffer, 0, length, starts[i]);
          const text = buffer.toString("utf8").trim();
          if (!text) throw Error("Blank line in block journal");
          blocks.push(JSON.parse(text));
        }
        return blocks;
      } finally {
        fs.closeSync(fd);
      }
    },
  };
}

// Polls a node's public block endpoint: `GET <baseUrl>/blocks`
// (server.mjs: returns the full JSON array `ledger.blocks`, index i = height
// i + 1). No Origin header is sent (the node refuses browser origins) and no
// identifying headers are added.
export function httpBlockSource(
  baseUrl,
  { timeoutMs = 120000, maxBytes = 512 * 1024 * 1024, fetchImpl = fetch } = {},
) {
  const url = new URL("blocks", baseUrl.endsWith("/") ? baseUrl : baseUrl + "/");
  if (url.protocol !== "http:" && url.protocol !== "https:")
    throw Error("Node URL must be http(s)");
  return {
    describe: () => "http",
    async read(afterHeight) {
      const response = await fetchImpl(url, {
        headers: { Accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) throw Error(`Node block endpoint returned ${response.status}`);
      const parts = [];
      let size = 0;
      for await (const chunk of response.body) {
        size += chunk.length;
        if (size > maxBytes) throw Error("Node block response too large");
        parts.push(chunk);
      }
      const blocks = JSON.parse(Buffer.concat(parts).toString("utf8"));
      if (!Array.isArray(blocks)) throw Error("Node block response is not a list");
      blocks.forEach((block, i) => {
        if (block?.height !== i + 1) throw Error("Node block list is not contiguous");
      });
      return blocks.slice(afterHeight);
    },
  };
}

// Polls a statement-v4 node: `GET <baseUrl>/blocks?from=<height>&limit=<n>`
// (js/v4-node.mjs: bounded pages of full signed blocks, ascending). Only the
// blocks after the indexer's tip are requested. No Origin header is sent (the
// node refuses browser origins) and no identifying headers are added.
export function httpBlockSourceV4(
  baseUrl,
  { timeoutMs = 120000, maxBytes = 96 * 1024 * 1024, pageSize = 16, fetchImpl = fetch } = {},
) {
  const base = new URL("blocks", baseUrl.endsWith("/") ? baseUrl : baseUrl + "/");
  if (base.protocol !== "http:" && base.protocol !== "https:")
    throw Error("Node URL must be http(s)");
  if (!Number.isSafeInteger(pageSize) || pageSize < 1 || pageSize > 16)
    throw Error("pageSize must be between 1 and 16");
  return {
    describe: () => "http-v4",
    async read(afterHeight) {
      const url = new URL(base);
      url.searchParams.set("from", String(afterHeight + 1));
      url.searchParams.set("limit", String(pageSize));
      const response = await fetchImpl(url, {
        headers: { Accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
      // 410: the node says it does not hold these blocks with proofs (it pruned them or it
      // started from a snapshot). The indexer verifies every proof itself, so it needs a node
      // that keeps them; it never continues from a later height.
      if (response.status === 410)
        throw Error(
          `The node does not hold full blocks from height ${afterHeight + 1} (it pruned old proofs or started from a snapshot). The indexer verifies every proof itself: point it at an archive node`,
        );
      if (!response.ok) throw Error(`Node block endpoint returned ${response.status}`);
      const parts = [];
      let size = 0;
      for await (const chunk of response.body) {
        size += chunk.length;
        if (size > maxBytes) throw Error("Node block response too large");
        parts.push(chunk);
      }
      const blocks = JSON.parse(Buffer.concat(parts).toString("utf8"));
      if (!Array.isArray(blocks) || blocks.length > pageSize)
        throw Error("Node block response is not a bounded list");
      blocks.forEach((block, i) => {
        if (block?.height !== afterHeight + 1 + i) throw Error("Node block list is not contiguous");
      });
      return blocks;
    },
  };
}

// Pull everything currently available from a source into the indexer.
// Returns the number of newly applied blocks. Throws on the first block the
// acceptor or the linkage checks refuse; nothing after it is applied.
export async function syncOnce(indexer, source) {
  let applied = 0;
  for (;;) {
    const blocks = await source.read(indexer.acceptedHeight);
    if (!blocks.length) return applied;
    let progressed = false;
    for (const block of blocks) {
      const result = await indexer.applyBlock(block);
      if (result.status === "applied") {
        applied++;
        progressed = true;
      }
    }
    if (!progressed) return applied;
  }
}

// Periodic follower. `onEvent` receives only { applied, height } or
// { error } — never block contents or network metadata.
export function follow(indexer, source, { intervalMs = 5000, onEvent = () => {} } = {}) {
  let busy = false,
    stopped = false;
  async function tick() {
    if (busy || stopped) return;
    busy = true;
    try {
      const applied = await syncOnce(indexer, source);
      if (applied) onEvent({ applied, height: indexer.acceptedHeight });
    } catch (error) {
      onEvent({ error: error.message });
    } finally {
      busy = false;
    }
  }
  let current = Promise.resolve();
  const run = () => (current = tick());
  const timer = setInterval(run, intervalMs);
  timer.unref();
  const first = run();
  return {
    ready: first,
    // Returns a promise that resolves once a pass that is already running has
    // ended (it is not interrupted between blocks; no new pass starts).
    stop() {
      stopped = true;
      clearInterval(timer);
      return current;
    },
  };
}
