// First-run preparation of a FRESH statement v4 chain, called by start-v4.ps1.
//
//   node js/launch-v4-init.mjs --state-dir <dir> --secrets-dir <dir> --image-id <64 hex>
//        --wallet <name> [--wallet <name> ...] [--validators <n>]
//
// --validators 1 (default): a SOLO chain. One key orders, censors or halts everything.
//   It is NOT Byzantine fault tolerant and the output says so. Layout as before:
//   <state>/genesis.json, <state>/proposer/signing-key.json.
// --validators n (2..16; 4 or more to tolerate one faulty validator): an n-validator chain.
//   <state>/genesis.json                              shared, public
//   <state>/validators.json                           public: who is who, where each directory is
//   <state>/validator-<i>/genesis.json                copy; this directory is validator i's --state-dir
//   <state>/validator-<i>/proposer/signing-key.json   its CONSENSUS key (hot), owner-only
//   <state>/validator-<i>/proposer/signing-state/     its signing state, initialised here ONCE
//   <secrets>/governance/<state name>-validator-<i>.governance-key.json
//                                                     its GOVERNANCE key (cold): never on a validator host
//   The follower uses <state> itself (role follower -> <state>/follower).
//   On one PC all of this is one operator; the layout is the one separate operators would use.
//
// Validator-set updates (add or remove ONE validator), offline signing flow:
//   node js/launch-v4-init.mjs set-update propose --node <url> | --current <validators.json from GET /validators>
//        (--add <public keys .json> | --remove <validator id>) [--effective-height <h>] --out <update.json>
//   node js/launch-v4-init.mjs set-update approve --update <update.json> --governance-key <file>    (offline, per validator)
//   node js/launch-v4-init.mjs set-update join --update <update.json> --validator-key <file> --governance-key <file>
//   node js/launch-v4-init.mjs set-update status --update <update.json>
//   node js/launch-v4-init.mjs set-update submit --update <update.json> --node <url>
//   node js/launch-v4-init.mjs validator-keys --dir <new validator state dir> --governance-out <file> --genesis <genesis.json>
//        [--role proposer|follower]   (which node directory holds the key and its signing state; default proposer)
// The update file holds public values and signatures only. A governance key is read by
// `approve` and `join` only, from the file named, and is never printed.
//
// Idempotent, and it never replaces anything:
//   - no genesis in <state-dir>: creates the genesis (pinned to --image-id) and a new
//     ML-DSA-87 validator key with js/v4-genesis.mjs, which refuses a non-empty directory,
//     a `.runtime` directory and any existing genesis, key or block log;
//   - a genesis exists: it is validated and must pin --image-id; nothing is written;
//   - for every wallet without a store: a passphrase file with 256 random bits in
//     <secrets-dir> (created exclusively, owner-only access) and an encrypted single-party
//     store <state-dir>/wallet-<name> made by the `create` procedure of js/wallet-v4-cli.mjs;
//   - a wallet whose store exists keeps it; its passphrase file must exist.
//   - NATIVE COIN (new chains): the genesis allocates the whole XLH supply (10^9 XLH, js/v4-native.mjs).
//     Default: to a NEW treasury wallet "Treasury" (store <state>/wallet-treasury, passphrase file
//     <secrets>/<state name>-wallet-treasury.passphrase) in --genesis-notes equal notes (default 10).
//     --allocation <file>: to the recipients listed there instead (public receiving data only:
//     [{ "owner": hex, "kemPublic": base64 } or { "card": "lathen-card-v4..." }, "amounts": [...]]).
//     These wallet files hold the entire supply of the chain.
// Before anything is created the proof host named in LATHEN_PROOF_V4_HOST must answer `info`
// with exactly the image the genesis pins (through js/proof-process.mjs, version 4).
//
// It refuses a state or secrets directory inside this repository (keys must never be
// committable) or with a `.runtime` component. Prints ONE JSON document with public values
// and file locations. A passphrase or key is never printed, logged or returned.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { createGenesisV4, validateGenesisV4, genesisHashV4, pathTouchesRuntime, consensusSummaryV4 } from "./v4-genesis.mjs";
import {
  mlDsa87Crypto,
  validatorId,
  makeValidatorSet,
  validatorSetHash,
  makeSetUpdatePayload,
  approveSetUpdate,
  joinSetUpdate,
  verifySetUpdate,
  isQuorum,
  MAX_VALIDATORS,
} from "./consensus-types.mjs";
import { FileWal } from "./consensus-wal.mjs";
import { STORE_FILES_V4, generateKeysV4, publicKeysV4, createStoreV4 } from "./wallet-v4-keys.mjs";
import { makeGenesisAllocationV4, treasuryRecipientV4 } from "./v4-native-allocation.mjs";
import { nativeSupplyV4, DEFAULT_GENESIS_NOTES, MAX_GENESIS_NOTES } from "./v4-native.mjs";
import { main as walletCli } from "./wallet-v4-cli.mjs";
import { developmentModeRequested, V4_HOST_ENV } from "./prover-settings.mjs";

const REPOSITORY = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const IMAGE = /^[0-9a-f]{64}$/;
export const WALLET_NAME = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;

/** True when `target` (or the real location of its nearest existing ancestor) is inside `root`. */
export function isInside(target, root) {
  const within = (a, b) => {
    const relative = path.relative(b, a);
    return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
  };
  const resolved = path.resolve(target);
  if (within(resolved, root)) return true;
  let probe = resolved;
  while (!fs.existsSync(probe)) {
    const up = path.dirname(probe);
    if (up === probe) return false;
    probe = up;
  }
  const real = fs.realpathSync.native(probe),
    realRoot = fs.existsSync(root) ? fs.realpathSync.native(root) : root,
    fold = (p) => (process.platform === "win32" ? p.toLowerCase() : p);
  return within(fold(path.join(real, path.relative(probe, resolved))), fold(realRoot));
}

/**
 * Owner-only access. On Windows: inheritance removed and one entry, full control for the
 * current user (icacls). Elsewhere: mode 700 / 600. Throws when it cannot be applied.
 */
export function restrictToOwner(target, { directory = false, platform = process.platform, run = spawnSync } = {}) {
  if (platform !== "win32") return void fs.chmodSync(target, directory ? 0o700 : 0o600);
  const user = `${process.env.USERDOMAIN ? process.env.USERDOMAIN + "\\" : ""}${os.userInfo().username}`,
    done = run("icacls", [target, "/inheritance:r", "/grant:r", `${user}:${directory ? "(OI)(CI)F" : "F"}`], { encoding: "utf8", windowsHide: true });
  if (done.status !== 0) throw Error(`Could not restrict access to ${target}`);
}

export const VALIDATORS_FILE = "validators.json";
export const GOVERNANCE_KEY_FORMAT = "lathen-governance-key/1";
export const validatorDirFor = (stateDir, index) => path.join(stateDir, `validator-${index}`);
export const governanceKeyFileFor = (secretsDir, stateDir, index) =>
  path.join(secretsDir, "governance", `${path.basename(stateDir)}-validator-${index}.governance-key.json`);
const b64 = (bytes) => Buffer.from(bytes).toString("base64");

/**
 * Creates one validator's key material: a CONSENSUS key in
 * <directory>/proposer/signing-key.json (hot, on the validator host), its
 * signing state (initialised once, here), and a GOVERNANCE key in
 * `governanceFile` (cold). Never replaces a file. Returns public values only.
 */
export function createValidatorKeysV4({ directory, governanceFile, identity = null, restrict = restrictToOwner, role = "proposer" }) {
  if (role !== "proposer" && role !== "follower") throw Error("Role must be proposer or follower");
  // The node keeps a validator's signing state in <state>/<role>/signing-state; the key sits beside it.
  const keyFile = path.join(directory, role, "signing-key.json");
  for (const file of [keyFile, governanceFile])
    if (fs.existsSync(file)) throw Error(`Refusing to replace an existing key file: ${file}`);
  const consensus = ml_dsa87.keygen(),
    governance = ml_dsa87.keygen();
  try {
    const id = validatorId(Buffer.from(consensus.publicKey));
    fs.mkdirSync(path.dirname(keyFile), { recursive: true });
    fs.writeFileSync(keyFile, JSON.stringify([...consensus.secretKey]), { flag: "wx", mode: 0o600 });
    restrict(keyFile);
    fs.mkdirSync(path.dirname(governanceFile), { recursive: true });
    restrict(path.dirname(governanceFile), { directory: true });
    fs.writeFileSync(
      governanceFile,
      JSON.stringify({ format: GOVERNANCE_KEY_FORMAT, validatorId: id, publicKey: b64(governance.publicKey), secretKey: b64(governance.secretKey) }) + "\n",
      { flag: "wx", mode: 0o600 },
    );
    restrict(governanceFile);
    const made = { validatorId: id, consensusKey: b64(consensus.publicKey), governanceKey: b64(governance.publicKey), keyFile, governanceKeyFile: governanceFile };
    if (identity) initSigningStateV4(directory, { ...identity, validator: id }, role);
    return made;
  } finally {
    consensus.secretKey.fill(0);
    governance.secretKey.fill(0);
  }
}
/** First and only initialisation of a validator's signing state (a key that has never signed on this chain). */
export function initSigningStateV4(directory, identity, role = "proposer") {
  FileWal.open(path.join(directory, role, "signing-state"), identity, { init: true }).close();
}
export function readGovernanceKeyV4(file) {
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw Error("The governance key file cannot be read");
  }
  const secretKey = new Uint8Array(Buffer.from(String(doc?.secretKey ?? ""), "base64"));
  if (doc?.format !== GOVERNANCE_KEY_FORMAT || secretKey.length !== 4896) throw Error("Not a governance key file");
  return { secretKey, publicKey: b64(ml_dsa87.getPublicKey(secretKey)) };
}
function readConsensusKey(file) {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw Error("The validator key file cannot be read");
  }
  const raw = Array.isArray(parsed) ? parsed : parsed?.secretKey,
    secretKey = typeof raw === "string" ? new Uint8Array(Buffer.from(raw, "base64")) : Uint8Array.from(raw ?? []);
  if (secretKey.length !== 4896) throw Error("The validator key file does not hold an ML-DSA-87 secret key");
  return { secretKey, publicKey: b64(ml_dsa87.getPublicKey(secretKey)) };
}

// ---------------------------------------------------------------------------
// Validator-set updates: build, approve offline, join, check, submit
// ---------------------------------------------------------------------------
/**
 * A new update document { payload, approvals: [], joins: [] } that adds ONE
 * validator (`add`: { consensusKey, governanceKey, power? }) or removes ONE
 * (`remove`: validator id or consensus key). `current` is the answer of the
 * node's GET /validators.
 */
export function proposeSetUpdateV4({ current, add = null, remove = null, effectiveHeight = null }) {
  if (!current || !Array.isArray(current.validators) || !Number.isSafeInteger(current.height))
    throw Error("The current validator set (GET /validators of a node) is required");
  if ((add === null) === (remove === null)) throw Error("Give exactly one of: a validator to add, a validator to remove");
  const set = makeValidatorSet(current.validators);
  if (validatorSetHash(current.chainId, set) !== current.validatorSetHash) throw Error("The current validator set does not match its hash");
  let validators;
  if (add) {
    if (set.validators.length >= MAX_VALIDATORS) throw Error(`A validator set has at most ${MAX_VALIDATORS} validators`);
    validators = [...set.entries, { consensusKey: add.consensusKey, governanceKey: add.governanceKey, power: add.power ?? 1 }];
  } else {
    const gone = set.validators.find((v) => v.id === remove || v.consensusKey === remove);
    if (!gone) throw Error("The validator to remove is not in the current set");
    if (set.validators.length === 1) throw Error("The last validator cannot be removed");
    validators = set.entries.filter((entry) => entry.consensusKey !== gone.consensusKey);
  }
  // The block that carries the update must be at least `setUpdateDelay` below this height;
  // the margin leaves room for the blocks that are committed while signatures are collected.
  const delay = current.setUpdateDelay ?? 2,
    height = effectiveHeight ?? current.height + delay + 8;
  if (!Number.isSafeInteger(height) || height < current.height + 1 + delay)
    throw Error(`The effective height must be at least ${current.height + 1 + delay}`);
  const payload = makeSetUpdatePayload({
    chainId: current.chainId,
    genesisHash: current.genesisHash,
    previousSetHash: current.validatorSetHash,
    validators,
    effectiveHeight: height,
  });
  makeValidatorSet(payload.validators);
  return { payload, approvals: [], joins: [] };
}
/** Adds the approval of the current validator whose GOVERNANCE key is given. Offline: needs `current` and the key only. */
export function approveSetUpdateV4(update, current, governanceSecretKey) {
  const set = makeValidatorSet(current.validators),
    publicKey = b64(ml_dsa87.getPublicKey(governanceSecretKey)),
    index = set.validators.findIndex((v) => v.governanceKey === publicKey);
  if (index < 0) throw Error("This governance key does not belong to a validator of the current set");
  if (validatorSetHash(current.chainId, set) !== update.payload.previousSetHash)
    throw Error("The update was built for another validator set");
  const approvals = update.approvals.filter((a) => a.validator !== index);
  approvals.push(approveSetUpdate(mlDsa87Crypto, update.payload, index, governanceSecretKey));
  approvals.sort((a, b) => a.validator - b.validator);
  return { ...update, approvals };
}
/** Adds the consent of the NEW validator: both of its keys sign the payload. */
export function joinSetUpdateV4(update, consensusSecretKey, governanceSecretKey) {
  const consensusKey = b64(ml_dsa87.getPublicKey(consensusSecretKey)),
    entry = update.payload.validators.find((v) => v.consensusKey === consensusKey);
  if (!entry) throw Error("This validator key is not in the proposed set");
  if (entry.governanceKey !== b64(ml_dsa87.getPublicKey(governanceSecretKey)))
    throw Error("This governance key is not the one the proposed set names for that validator");
  return {
    ...update,
    joins: [
      ...update.joins.filter((j) => j.consensusKey !== consensusKey),
      joinSetUpdate(mlDsa87Crypto, update.payload, consensusKey, consensusSecretKey, governanceSecretKey),
    ],
  };
}
/** What an update still needs, and whether a node at `current.height` would accept it now. */
export function setUpdateStatusV4(update, current) {
  const set = makeValidatorSet(current.validators),
    power = update.approvals.reduce((sum, a) => sum + (set.validators[a.validator]?.power ?? 0), 0),
    before = new Set(set.validators.map((v) => v.consensusKey)),
    fresh = update.payload.validators.filter((v) => !before.has(v.consensusKey)),
    status = {
      effectiveHeight: update.payload.effectiveHeight,
      approvals: update.approvals.map((a) => set.validators[a.validator]?.id ?? null),
      approvedPower: power,
      totalPower: set.totalPower,
      quorum: isQuorum(power, set.totalPower),
      joinsNeeded: fresh.length,
      joins: update.joins.length,
      adds: fresh.map((v) => validatorId(Buffer.from(v.consensusKey, "base64"))),
      removes: set.validators.filter((v) => !update.payload.validators.some((x) => x.consensusKey === v.consensusKey)).map((v) => v.id),
      valid: false,
      reason: null,
    };
  try {
    verifySetUpdate(mlDsa87Crypto, { chainId: current.chainId, genesisHash: current.genesisHash }, set, update, {
      height: current.height + 1,
      setUpdateDelay: current.setUpdateDelay ?? 2,
    });
    status.valid = true;
  } catch (error) {
    status.reason = String(error?.message ?? error);
  }
  return status;
}
async function fetchCurrentSet(node, fetchImpl = fetch) {
  const response = await fetchImpl(`${String(node).replace(/\/+$/, "")}/validators`, { signal: AbortSignal.timeout(15_000) });
  if (!response.ok) throw Error(`The node answered GET /validators with status ${response.status}`);
  return response.json();
}
export async function submitSetUpdateV4(update, node, fetchImpl = fetch) {
  const response = await fetchImpl(`${String(node).replace(/\/+$/, "")}/validator-set-update`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(update),
    signal: AbortSignal.timeout(30_000),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw Error(`The node refused the validator-set update: ${String(body?.error ?? response.status).slice(0, 300)}`);
  return body;
}

export const passphraseFileFor = (secretsDir, stateDir, name) =>
  path.join(secretsDir, `${path.basename(stateDir)}-wallet-${name.toLowerCase()}.passphrase`);
export const walletStoreFor = (stateDir, name) => path.join(stateDir, `wallet-${name.toLowerCase()}`);
export const TREASURY_WALLET = "Treasury";

/** Reads an allocation file: [{ owner, kemPublic | card, amounts: [base units] }] (public data only). */
export function readAllocationFileV4(file) {
  let list;
  try {
    list = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw Error(`The allocation file ${file} is not readable JSON`);
  }
  if (!Array.isArray(list) || list.length < 1) throw Error("The allocation file must hold a non-empty list of recipients");
  return list;
}

/**
 * @param options.hostInfo  async () => the proof host's `info` for the image (injectable for
 *                          tests; default: js/proof-process.mjs, version 4)
 * @param options.restrict  restrictToOwner (injectable for tests)
 */
export async function initChainV4({
  stateDir,
  secretsDir,
  imageId,
  wallets = [],
  env = process.env,
  repository = REPOSITORY,
  hostInfo,
  restrict = restrictToOwner,
  genesisOptions = {},
  validators = 1,
  // The native coin XLH (js/v4-native.mjs; docs/economics/native-coin-implementation.md). For a
  // NEW chain the whole supply (10^9 XLH) is allocated at genesis:
  //   { allocation: [{ owner, kemPublic | card, amounts }] }  to the given recipients, or, by default,
  //   to a TREASURY wallet created here (keys made BEFORE the genesis, store written after it)
  //   in `notes` equal notes (default 10) plus a remainder note when the division is not exact.
  // false: a chain without a native coin (development only). Ignored for an existing genesis.
  native = {},
} = {}) {
  if (!Number.isSafeInteger(validators) || validators < 1 || validators > MAX_VALIDATORS)
    throw Error(`--validators expects 1..${MAX_VALIDATORS}`);
  if (typeof stateDir !== "string" || !stateDir || typeof secretsDir !== "string" || !secretsDir)
    throw Error("A state directory and a secrets directory are required");
  if (!IMAGE.test(imageId ?? "")) throw Error("The proof image ID must be 64 lowercase hex characters");
  const state = path.resolve(stateDir),
    secrets = path.resolve(secretsDir);
  for (const [label, dir] of [["state", state], ["secrets", secrets]]) {
    if (isInside(dir, repository)) throw Error(`Refusing a ${label} directory inside the repository (${repository}): chain keys must never be committable`);
    if (pathTouchesRuntime(dir)) throw Error(`Refusing a ${label} directory with a .runtime component`);
  }
  if (isInside(secrets, state) || isInside(state, secrets)) throw Error("The secrets directory must be outside the state directory, and the state directory outside it");
  if (!Array.isArray(wallets) || wallets.some((name) => typeof name !== "string" || !WALLET_NAME.test(name)))
    throw Error("Unusable wallet name");
  const lower = wallets.map((name) => name.toLowerCase());
  if (new Set(lower).size !== lower.length) throw Error("Wallet names must differ");
  if (developmentModeRequested(env)) throw Error("RISC0_DEV_MODE is set; refusing");
  if (!env[V4_HOST_ENV]) throw Error(`${V4_HOST_ENV} must name the statement v4 proof host (tooling/install-v4-host.sh)`);

  const genesisFile = path.join(state, "genesis.json"),
    existing = fs.existsSync(genesisFile);
  let genesis = null;
  if (existing) {
    genesis = validateGenesisV4(JSON.parse(fs.readFileSync(genesisFile, "utf8")));
    if (genesis.proofImageId !== imageId)
      throw Error(`The existing genesis pins proof image ${genesis.proofImageId}, not ${imageId}. Nothing was changed`);
    const count = genesis.consensus.validators.length,
      multi = fs.existsSync(path.join(state, VALIDATORS_FILE));
    if (multi ? JSON.parse(fs.readFileSync(path.join(state, VALIDATORS_FILE), "utf8")).validators?.length !== validators : validators !== 1)
      throw Error(`The existing chain in ${state} was not created with --validators ${validators} (its genesis names ${count} validator(s)). Nothing was changed`);
    if (!multi && !fs.existsSync(path.join(state, "proposer", "signing-key.json")))
      throw Error("The existing genesis has no validator key beside it (proposer/signing-key.json). Nothing was changed");
    if (multi)
      for (let i = 1; i <= validators; i++)
        if (!fs.existsSync(path.join(validatorDirFor(state, i), "proposer", "signing-key.json")))
          throw Error(`The existing chain has no consensus key for validator ${i} (${validatorDirFor(state, i)}). Nothing was changed`);
  }
  // The host must be the one for this image before a genesis is pinned to it or reused.
  hostInfo ??= async () => (await import("./proof-process.mjs")).proofProcess("info", {}, { version: 4, imageId });
  let info;
  try {
    info = await hostInfo();
  } catch (error) {
    throw Error(`The proof host in ${V4_HOST_ENV} did not answer as a host for image ${imageId} (${String(error?.message ?? error).slice(0, 200)})`);
  }
  if (info?.imageId !== imageId || info.statementVersion !== 4 || info.proof !== "composite-stark" || info.devModeAllowed !== false)
    throw Error(`The proof host in ${V4_HOST_ENV} does not report image ${imageId} (statement v4, composite STARK, no development mode)`);

  // Existing stores need their passphrase files BEFORE anything new is written.
  const plan = wallets.map((name) => {
    const store = walletStoreFor(state, name),
      passphraseFile = passphraseFileFor(secrets, state, name),
      hasStore = fs.existsSync(path.join(store, STORE_FILES_V4.meta));
    if (hasStore && !fs.existsSync(passphraseFile))
      throw Error(`Wallet store ${store} exists but its passphrase file ${passphraseFile} does not. Restore the file; nothing was changed`);
    if (!hasStore && fs.existsSync(store) && fs.readdirSync(store).length !== 0)
      throw Error(`${store} is not empty and is not a statement v4 wallet store. Nothing was changed`);
    return { name, store, passphraseFile, hasStore };
  });

  // Native coin: the allocation is built for the chain id BEFORE the genesis exists. The
  // treasury's keys live in memory only until its encrypted store is written, right after the
  // genesis; every check that could stop that write is made here, before anything is created.
  let treasury = null,
    allocationSummary = null;
  if (!existing && native !== false) {
    if (!native || typeof native !== "object") throw Error("Native coin options must be an object or false");
    const chainId = genesisOptions.chainId ?? randomBytes(32).toString("hex");
    let recipients = native.allocation ?? null;
    if (!recipients) {
      const name = native.treasury ?? TREASURY_WALLET,
        notes = native.notes ?? DEFAULT_GENESIS_NOTES;
      if (!WALLET_NAME.test(name)) throw Error("Unusable treasury wallet name");
      if (lower.includes(name.toLowerCase())) throw Error(`The treasury wallet name ${name} is also given as --wallet`);
      if (!Number.isSafeInteger(notes) || notes < 1 || notes >= MAX_GENESIS_NOTES) throw Error(`--genesis-notes expects 1..${MAX_GENESIS_NOTES - 1}`);
      const store = walletStoreFor(state, name),
        passphraseFile = passphraseFileFor(secrets, state, name);
      if (fs.existsSync(store) && fs.readdirSync(store).length !== 0) throw Error(`${store} exists and is not empty. Nothing was changed`);
      if (fs.existsSync(passphraseFile)) throw Error(`${passphraseFile} already exists; a new treasury needs a new passphrase file. Nothing was changed`);
      const keys = generateKeysV4();
      treasury = { name, store, passphraseFile, keys, notes };
      recipients = [treasuryRecipientV4(publicKeysV4(keys), notes)];
    }
    const made = makeGenesisAllocationV4({ chainId, recipients });
    allocationSummary = made.summary;
    genesisOptions = { ...genesisOptions, chainId, native: { allocation: made.allocation } };
  }

  let createdGenesis = false,
    members = null;
  if (!existing && validators === 1) {
    // createGenesisV4 refuses a non-empty directory, a .runtime path and any existing chain file.
    const made = createGenesisV4({ ...genesisOptions, directory: state, proofImageId: imageId });
    genesis = made.genesis;
    createdGenesis = true;
    restrict(made.keyFile);
  }
  fs.mkdirSync(secrets, { recursive: true });
  // The directory is closed first, so a passphrase file is never readable by others, not
  // even between its creation and its own access change.
  restrict(secrets, { directory: true });
  // The treasury's passphrase file is made before its store (and, for several validators, before
  // the genesis). A failure between the genesis and the treasury store would leave a chain whose
  // allocation no store opens: such a directory must be deleted and the chain created again.
  if (treasury) {
    fs.writeFileSync(treasury.passphraseFile, randomBytes(32).toString("base64url") + "\n", { flag: "wx", mode: 0o600 });
    restrict(treasury.passphraseFile);
  }
  if (!existing && validators > 1) {
    // Keys first, in a staging directory beside the state directory; the genesis is created from
    // their PUBLIC halves only (createGenesisV4 still refuses a non-empty directory), and each
    // validator directory is moved into place afterwards.
    if (fs.existsSync(state) && fs.readdirSync(state).length !== 0)
      throw Error(`Refusing to create a chain in a non-empty directory: ${state}. Nothing was changed`);
    const staging = `${state}.creating-${randomBytes(6).toString("hex")}`,
      made = [];
    try {
      for (let i = 1; i <= validators; i++)
        made.push(
          createValidatorKeysV4({ directory: path.join(staging, `validator-${i}`), governanceFile: governanceKeyFileFor(secrets, state, i), restrict }),
        );
      const created = createGenesisV4({
        ...genesisOptions,
        directory: state,
        proofImageId: imageId,
        validators: made.map((v) => ({ consensusKey: v.consensusKey, governanceKey: v.governanceKey })),
      });
      genesis = created.genesis;
      createdGenesis = true;
      const identity = { chainId: genesis.chainId, genesisHash: genesisHashV4(genesis) };
      made.forEach((v, index) => {
        const directory = validatorDirFor(state, index + 1);
        fs.renameSync(path.join(staging, `validator-${index + 1}`), directory);
        fs.writeFileSync(path.join(directory, "genesis.json"), JSON.stringify(genesis, null, 2) + "\n", { flag: "wx" });
        // The one and only initialisation of this key's signing state.
        initSigningStateV4(directory, { ...identity, validator: v.validatorId });
        v.stateDir = directory;
        v.keyFile = path.join(directory, "proposer", "signing-key.json");
        restrict(v.keyFile);
      });
      fs.writeFileSync(
        path.join(state, VALIDATORS_FILE),
        JSON.stringify(
          {
            notice: "Public. Lists where each validator's directory and cold governance key file are; holds no key.",
            validators: made.map((v, index) => ({
              name: `validator-${index + 1}`,
              validatorId: v.validatorId,
              index: genesis.consensus.validators.findIndex((g) => g.consensusKey === v.consensusKey),
              stateDir: v.stateDir,
              consensusKeyFile: v.keyFile,
              governanceKeyFile: v.governanceKeyFile,
            })),
          },
          null,
          2,
        ) + "\n",
        { flag: "wx" },
      );
    } finally {
      fs.rmSync(staging, { recursive: true, force: true });
    }
  }
  if (fs.existsSync(path.join(state, VALIDATORS_FILE))) members = JSON.parse(fs.readFileSync(path.join(state, VALIDATORS_FILE), "utf8")).validators;
  let treasuryOut = null;
  if (treasury) {
    // The keys the genesis allocation was made for, sealed with the new passphrase.
    const passphrase = fs.readFileSync(treasury.passphraseFile, "utf8").split(/\r?\n/)[0];
    createStoreV4({ directory: treasury.store, genesis, name: treasury.name, passphrase, keys: treasury.keys });
    for (const key of Object.keys(treasury.keys)) treasury.keys[key] = null;
    treasuryOut = { name: treasury.name, store: treasury.store, passphraseFile: treasury.passphraseFile, createdStore: true, createdPassphrase: true };
  } else if (genesis.native) {
    // An existing chain: report the treasury store if this tool made one.
    const name = (native && native.treasury) || TREASURY_WALLET,
      store = walletStoreFor(state, name);
    if (fs.existsSync(path.join(store, STORE_FILES_V4.meta)))
      treasuryOut = { name, store, passphraseFile: passphraseFileFor(secrets, state, name), createdStore: false, createdPassphrase: false };
  }
  const summary = consensusSummaryV4(genesis);
  const out = [];
  for (const w of plan) {
    let createdPassphrase = false,
      createdStore = false;
    if (!w.hasStore) {
      if (!fs.existsSync(w.passphraseFile)) {
        fs.writeFileSync(w.passphraseFile, randomBytes(32).toString("base64url") + "\n", { flag: "wx", mode: 0o600 });
        createdPassphrase = true;
      }
      restrict(w.passphraseFile);
      await walletCli(["create", "--genesis", genesisFile, "--state-dir", w.store, "--name", w.name], {
        env: { LATHEN_WALLET_PASSPHRASE_FILE: w.passphraseFile },
        log: () => {},
      });
      createdStore = true;
    }
    out.push({ name: w.name, store: w.store, passphraseFile: w.passphraseFile, createdStore, createdPassphrase });
  }
  return {
    stateDir: state,
    secretsDir: secrets,
    genesisFile,
    validatorKeyFile: members ? members[0].consensusKeyFile : path.join(state, "proposer", "signing-key.json"),
    validators: members ?? [],
    solo: summary.validators === 1,
    byzantineFaultTolerant: summary.byzantineFaultTolerant,
    consensusNotice: summary.notice,
    createdGenesis,
    chainId: genesis.chainId,
    genesisHash: genesisHashV4(genesis),
    proofImageId: genesis.proofImageId,
    wallets: out,
    native: genesis.native
      ? {
          ...nativeSupplyV4(genesis),
          treasury: treasuryOut,
          ...(allocationSummary ? { recipients: allocationSummary } : {}),
        }
      : null,
  };
}

function parseFlags(args, valued, repeated = []) {
  const out = {};
  for (let i = 0; i < args.length; i += 2) {
    const name = args[i],
      value = args[i + 1];
    if (!valued.includes(name) && !repeated.includes(name)) throw Error(`Unknown argument: ${name}`);
    if (value === undefined) throw Error(`${name} needs a value`);
    const key = name.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    if (repeated.includes(name)) (out[key] ??= []).push(value);
    else out[key] = value;
  }
  return out;
}
const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));
/** The `set-update` and `validator-keys` commands. Prints public values only. */
export async function toolV4(args, { log = console.log, fetchImpl = fetch } = {}) {
  if (args[0] === "validator-keys") {
    const o = parseFlags(args.slice(1), ["--dir", "--governance-out", "--genesis", "--role"]);
    if (!o.dir || !o.governanceOut || !o.genesis) throw Error("validator-keys needs --dir, --governance-out and --genesis");
    const directory = path.resolve(o.dir);
    if (isInside(directory, REPOSITORY) || isInside(path.resolve(o.governanceOut), REPOSITORY))
      throw Error("Refusing to write keys inside the repository");
    if (isInside(path.resolve(o.governanceOut), directory)) throw Error("The governance key must not be stored in the validator's directory");
    const genesis = validateGenesisV4(readJson(o.genesis)),
      made = createValidatorKeysV4({
        directory,
        governanceFile: path.resolve(o.governanceOut),
        identity: { chainId: genesis.chainId, genesisHash: genesisHashV4(genesis) },
        role: o.role ?? "proposer",
      });
    if (!fs.existsSync(path.join(directory, "genesis.json")))
      fs.writeFileSync(path.join(directory, "genesis.json"), JSON.stringify(genesis, null, 2) + "\n", { flag: "wx" });
    const publicFile = path.join(directory, "validator-public.json");
    fs.writeFileSync(publicFile, JSON.stringify({ consensusKey: made.consensusKey, governanceKey: made.governanceKey, power: 1 }, null, 2) + "\n", { flag: "wx" });
    return void log(JSON.stringify({ validatorId: made.validatorId, stateDir: directory, publicKeysFile: publicFile, consensusKeyFile: made.keyFile, governanceKeyFile: made.governanceKeyFile }));
  }
  if (args[0] !== "set-update") throw Error("Unknown command");
  const action = args[1],
    o = parseFlags(args.slice(2), ["--node", "--current", "--add", "--remove", "--effective-height", "--out", "--update", "--governance-key", "--validator-key"]);
  const current = async () => {
    if (o.current) return readJson(o.current);
    if (o.node) return fetchCurrentSet(o.node, fetchImpl);
    throw Error("Give --node <url> or --current <file saved from GET /validators>");
  };
  const save = (update, file) => {
    const temporary = `${file}.tmp`;
    fs.writeFileSync(temporary, JSON.stringify(update, null, 2) + "\n");
    fs.renameSync(temporary, file);
  };
  if (action === "propose") {
    if (!o.out) throw Error("--out <update.json> is required");
    const set = await current(),
      update = proposeSetUpdateV4({
        current: set,
        add: o.add ? readJson(o.add) : null,
        remove: o.remove ?? null,
        effectiveHeight: o.effectiveHeight ? Number(o.effectiveHeight) : null,
      });
    fs.writeFileSync(o.out, JSON.stringify(update, null, 2) + "\n", { flag: "wx" });
    // The set it was built for travels with it, so approvals can be made on a machine without a node.
    fs.writeFileSync(`${o.out}.current.json`, JSON.stringify(set, null, 2) + "\n", { flag: "wx" });
    return void log(JSON.stringify({ update: o.out, current: `${o.out}.current.json`, ...setUpdateStatusV4(update, set) }));
  }
  if (!o.update) throw Error("--update <update.json> is required");
  const update = readJson(o.update),
    set = o.current || o.node ? await current() : readJson(`${o.update}.current.json`);
  if (action === "approve") {
    if (!o.governanceKey) throw Error("--governance-key <file> is required");
    const next = approveSetUpdateV4(update, set, readGovernanceKeyV4(o.governanceKey).secretKey);
    save(next, o.update);
    return void log(JSON.stringify(setUpdateStatusV4(next, set)));
  }
  if (action === "join") {
    if (!o.governanceKey || !o.validatorKey) throw Error("--validator-key <file> and --governance-key <file> are required");
    const next = joinSetUpdateV4(update, readConsensusKey(o.validatorKey).secretKey, readGovernanceKeyV4(o.governanceKey).secretKey);
    save(next, o.update);
    return void log(JSON.stringify(setUpdateStatusV4(next, set)));
  }
  if (action === "status") return void log(JSON.stringify(setUpdateStatusV4(update, set)));
  if (action === "submit") {
    if (!o.node) throw Error("--node <url> is required");
    return void log(JSON.stringify(await submitSetUpdateV4(update, o.node, fetchImpl)));
  }
  throw Error("set-update expects propose, approve, join, status or submit");
}

const entry = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (entry && entry.toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase()) {
  const args = process.argv.slice(2),
    options = { wallets: [] };
  try {
    if (args[0] === "set-update" || args[0] === "validator-keys") await toolV4(args);
    else {
      for (let i = 0; i < args.length; i += 2) {
        const value = args[i + 1];
        if (value === undefined) throw Error(`${args[i]} needs a value`);
        if (args[i] === "--state-dir") options.stateDir = value;
        else if (args[i] === "--secrets-dir") options.secretsDir = value;
        else if (args[i] === "--image-id") options.imageId = value;
        else if (args[i] === "--wallet") options.wallets.push(value);
        else if (args[i] === "--genesis-notes") {
          if (!/^[0-9]{1,3}$/.test(value)) throw Error("--genesis-notes expects a number");
          options.native = { ...(options.native || {}), notes: Number(value) };
        } else if (args[i] === "--allocation") options.native = { ...(options.native || {}), allocation: readAllocationFileV4(value) };
        else if (args[i] === "--treasury-name") options.native = { ...(options.native || {}), treasury: value };
        else if (args[i] === "--validators") {
          if (!/^[0-9]{1,2}$/.test(value)) throw Error("--validators expects a number");
          options.validators = Number(value);
        } else throw Error(`Unknown argument: ${args[i]}`);
      }
      console.log(JSON.stringify(await initChainV4(options)));
    }
  } catch (error) {
    console.error(String(error?.message ?? error));
    process.exit(1);
  }
}
