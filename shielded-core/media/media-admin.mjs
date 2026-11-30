#!/usr/bin/env node
// Operator moderation for the media host: node media-admin.mjs <command> --dir <storage>
//   block <sha256> --reason "text"   add to the blocklist and delete the stored bytes
//   unblock <sha256>                 remove from the blocklist (bytes are not restored)
//   list                             show blocked hashes with reason and date
// A blocked hash answers 451 on GET and is refused on upload. Takes effect at
// once, no restart. The chain cannot delete a token's image descriptor; this
// only changes what THIS operator's host serves.

import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { readBlocklist, writeBlocklist, storedFile } from "./media-server.mjs";

const { values: o, positionals } = parseArgs({
  allowPositionals: true,
  options: { dir: { type: "string" }, reason: { type: "string" } },
});
const [cmd, sha] = positionals;
if (!o.dir || !["block", "unblock", "list"].includes(cmd)) {
  console.error("usage: media-admin.mjs block|unblock|list [<sha256>] --dir <storage> [--reason <text>]");
  process.exit(2);
}
const dir = path.resolve(o.dir);
const list = readBlocklist(dir);
if (cmd === "list") {
  const rows = Object.entries(list.blocked);
  if (!rows.length) console.log("(nothing blocked)");
  for (const [h, v] of rows) console.log(`${h}  ${v.at}  ${v.reason}`);
} else {
  if (!/^[0-9a-f]{64}$/.test(sha || "")) {
    console.error("give the image's 64-character lowercase sha256");
    process.exit(2);
  }
  if (cmd === "block") {
    if (!o.reason) {
      console.error("--reason is required (kept in the blocklist as your moderation record)");
      process.exit(2);
    }
    list.blocked[sha] = { reason: o.reason, at: new Date().toISOString() };
    writeBlocklist(dir, list);
    const f = storedFile(dir, sha);
    if (f) fs.rmSync(f);
    console.log(`blocked ${sha}${f ? " (stored bytes deleted)" : ""}`);
  } else {
    if (!list.blocked[sha]) console.log("was not blocked");
    delete list.blocked[sha];
    writeBlocklist(dir, list);
    console.log(`unblocked ${sha} (the image must be uploaded again)`);
  }
}
