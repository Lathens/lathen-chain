// First-run preparation of a FRESH statement-v5 chain, called by start-v5.ps1. The v5
// counterpart of js/launch-v4-init.mjs with the same directory layout (so the same node,
// follower, indexer and site tooling run on it), the same validator-key handling and the same
// refusals; what differs:
//   - NO native proof host, NO WSL, NO .tools: nodes verify with the shipped WebAssembly
//     module inside Node (js/v5-verifier.mjs). The genesis pins the module's circuit id and
//     parameter set: --verifier-module <abs path> reads them from its info() (and refuses a
//     module that disagrees with --circuit-id / --parameter-set when those are also given);
//     without a module both must be given explicitly.
//   - the XLH allocation (1,000,000,000 XLH, all at genesis) goes to PUBLIC receiving data
//     through the hook of js/v5-native-allocation.mjs; wallet stores are NOT created here (the
//     v5 wallet tooling owns them):
//       --treasury <file>     { "owner": <Digest hex>, "kemPublic": <base64> } (public only)
//       --seal-module <file>  absolute path of an ES module exporting sealNote() (the v5 wallet
//                             tooling's note sealing); required with --treasury
//       --allocation <file>   instead: a ready { "chainId", "allocation": [...] } made by the
//                             wallet tooling for --chain-id (then --chain-id must match)
//       --no-native           a chain without a native coin (development only)
//
//   node js/launch-v5-init.mjs --state-dir <dir> --secrets-dir <dir>
//        (--verifier-module <abs path> | --circuit-id <64 hex> --parameter-set <label>)
//        [--validators <n>] [--chain-id <digest hex>] [--genesis-notes <n>]
//        (--treasury <file> --seal-module <abs path> | --allocation <file> | --no-native)
//
// Idempotent and never replaces anything: an existing genesis is validated (v5, same circuit
// and parameter set, same validator count) and nothing is written. Prints ONE JSON document of
// public values. A key is never printed, logged or returned.
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  isInside,
  restrictToOwner,
  createValidatorKeysV4,
  initSigningStateV4,
  validatorDirFor,
  governanceKeyFileFor,
  VALIDATORS_FILE,
} from "./launch-v4-init.mjs";
import { createGenesisV5, validateGenesisV5, genesisHashV5, genesisDomainV5, consensusSummaryV5, pathTouchesRuntime } from "./v5-genesis.mjs";
import { makeGenesisAllocationV5, treasuryRecipientV5 } from "./v5-native-allocation.mjs";
import { nativeSupplyV5, DEFAULT_GENESIS_NOTES, MAX_GENESIS_NOTES } from "./v5-native.mjs";
import { chainIdFromSeed, isCanonicalDigest } from "./v5-codec.mjs";
import { loadVerifierV5 } from "./v5-verifier.mjs";

const REPOSITORY = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const MAX_VALIDATORS = 16;
const HEX32 = /^[0-9a-f]{64}$/;

/** circuit id and parameter set: from the module's info(), checked against explicit values. */
async function pinnedProofSystem({ verifierModule, circuitId, parameterSetId, importModule }) {
  if (verifierModule) {
    if (!path.isAbsolute(verifierModule)) throw Error("--verifier-module must be an absolute path");
    // loadVerifierV5 needs a genesis-shaped pin; read info() with a probe first.
    let mod;
    try {
      mod = await (importModule ?? ((u) => import(u)))(pathToFileURL(verifierModule).href);
    } catch (error) {
      throw Error(`The v5 verifier module cannot be loaded (${String(error?.message ?? error).slice(0, 200)})`);
    }
    const api = mod?.verify ? mod : mod?.default ?? mod;
    if (typeof api?.init === "function") await api.init();
    let info = typeof api?.info === "function" ? await api.info() : null;
    if (typeof info === "string") info = JSON.parse(info);
    const id = info?.circuitId,
      params = info?.parameterSetId ?? info?.parameterSet;
    if (!HEX32.test(id ?? "") || typeof params !== "string") throw Error("The v5 verifier module's info() reports no circuit id / parameter set");
    if (circuitId && circuitId !== id) throw Error(`--circuit-id ${circuitId} differs from the module's ${id}`);
    if (parameterSetId && parameterSetId !== params) throw Error(`--parameter-set ${parameterSetId} differs from the module's ${params}`);
    // The node's own loader must accept the same module for the same pin (fail closed now, not at start).
    await loadVerifierV5({ version: 5, circuitId: id, parameterSetId: params }, { modulePath: verifierModule, ...(importModule ? { importModule } : {}) });
    return { circuitId: id, parameterSetId: params, verifierModule };
  }
  if (!HEX32.test(circuitId ?? "") || typeof parameterSetId !== "string" || !parameterSetId)
    throw Error("Give --verifier-module <abs path>, or both --circuit-id <64 hex> and --parameter-set <label>");
  return { circuitId, parameterSetId, verifierModule: null };
}

/**
 * @param native  { treasury: { owner, kemPublic }, sealNote, notes? } | { chainId, allocation } | false
 */
export async function initChainV5({
  stateDir,
  secretsDir,
  verifierModule = null,
  circuitId = null,
  parameterSetId = null,
  validators = 1,
  chainId = null,
  native = {},
  genesisOptions = {},
  repository = REPOSITORY,
  restrict = restrictToOwner,
  importModule,
} = {}) {
  if (!Number.isSafeInteger(validators) || validators < 1 || validators > MAX_VALIDATORS) throw Error(`--validators expects 1..${MAX_VALIDATORS}`);
  if (typeof stateDir !== "string" || !stateDir || typeof secretsDir !== "string" || !secretsDir)
    throw Error("A state directory and a secrets directory are required");
  const state = path.resolve(stateDir),
    secrets = path.resolve(secretsDir);
  for (const [label, dir] of [["state", state], ["secrets", secrets]]) {
    if (isInside(dir, repository)) throw Error(`Refusing a ${label} directory inside the repository (${repository}): chain keys must never be committable`);
    if (pathTouchesRuntime(dir)) throw Error(`Refusing a ${label} directory with a .runtime component`);
  }
  if (isInside(secrets, state) || isInside(state, secrets)) throw Error("The secrets directory must be outside the state directory, and the state directory outside it");
  const pin = await pinnedProofSystem({ verifierModule, circuitId, parameterSetId, importModule });

  const genesisFile = path.join(state, "genesis.json");
  if (fs.existsSync(genesisFile)) {
    const genesis = validateGenesisV5(JSON.parse(fs.readFileSync(genesisFile, "utf8")));
    if (genesis.circuitId !== pin.circuitId || genesis.parameterSetId !== pin.parameterSetId)
      throw Error(`The existing genesis pins circuit ${genesis.circuitId} / ${genesis.parameterSetId}, not ${pin.circuitId} / ${pin.parameterSetId}. Nothing was changed`);
    const multi = fs.existsSync(path.join(state, VALIDATORS_FILE));
    if (multi ? JSON.parse(fs.readFileSync(path.join(state, VALIDATORS_FILE), "utf8")).validators?.length !== validators : validators !== 1)
      throw Error(`The existing chain in ${state} was not created with --validators ${validators}. Nothing was changed`);
    return summaryOf(state, secrets, genesis, false, pin, null);
  }

  // Chain id first: the allocation (bindings, envelope headers) is made FOR it.
  chainId ??= native && native.chainId ? native.chainId : chainIdFromSeed(randomBytes(32));
  if (!HEX32.test(chainId) || !isCanonicalDigest(chainId) || chainId === "00".repeat(32)) throw Error("--chain-id must be a canonical non-zero v5 digest");
  let allocationSummary = null;
  if (native !== false) {
    if (!native || typeof native !== "object") throw Error("Native coin options must be an object or false");
    let allocation;
    if (native.allocation) {
      if (native.chainId !== chainId) throw Error("The allocation file was made for another chain id");
      allocation = native.allocation;
    } else {
      const notes = native.notes ?? DEFAULT_GENESIS_NOTES;
      if (!Number.isSafeInteger(notes) || notes < 1 || notes >= MAX_GENESIS_NOTES) throw Error(`--genesis-notes expects 1..${MAX_GENESIS_NOTES - 1}`);
      if (!native.treasury) throw Error("A new v5 chain needs the treasury's public receiving data (--treasury) or a ready --allocation (or --no-native)");
      const made = makeGenesisAllocationV5({
        chainId,
        recipients: [treasuryRecipientV5(native.treasury, notes)],
        sealNote: native.sealNote,
        envelopeBytes: genesisOptions.envelopeBytes,
      });
      allocation = made.allocation;
      allocationSummary = made.summary;
    }
    genesisOptions = { ...genesisOptions, native: { allocation } };
  }
  genesisOptions = { ...genesisOptions, chainId, circuitId: pin.circuitId, parameterSetId: pin.parameterSetId };

  let genesis;
  if (validators === 1) {
    const made = createGenesisV5({ ...genesisOptions, directory: state });
    genesis = made.genesis;
    restrict(made.keyFile);
    fs.mkdirSync(secrets, { recursive: true });
    restrict(secrets, { directory: true });
  } else {
    if (fs.existsSync(state) && fs.readdirSync(state).length !== 0) throw Error(`Refusing to create a chain in a non-empty directory: ${state}. Nothing was changed`);
    fs.mkdirSync(secrets, { recursive: true });
    restrict(secrets, { directory: true });
    const staging = `${state}.creating-${randomBytes(6).toString("hex")}`,
      made = [];
    try {
      for (let i = 1; i <= validators; i++)
        made.push(createValidatorKeysV4({ directory: path.join(staging, `validator-${i}`), governanceFile: governanceKeyFileFor(secrets, state, i), restrict }));
      genesis = createGenesisV5({
        ...genesisOptions,
        directory: state,
        validators: made.map((v) => ({ consensusKey: v.consensusKey, governanceKey: v.governanceKey })),
      }).genesis;
      const identity = { chainId: genesis.chainId, genesisHash: genesisHashV5(genesis) };
      made.forEach((v, index) => {
        const directory = validatorDirFor(state, index + 1);
        fs.renameSync(path.join(staging, `validator-${index + 1}`), directory);
        fs.writeFileSync(path.join(directory, "genesis.json"), JSON.stringify(genesis, null, 2) + "\n", { flag: "wx" });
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
  return summaryOf(state, secrets, genesis, true, pin, allocationSummary);
}

function summaryOf(state, secrets, genesis, createdGenesis, pin, allocationSummary) {
  const members = fs.existsSync(path.join(state, VALIDATORS_FILE)) ? JSON.parse(fs.readFileSync(path.join(state, VALIDATORS_FILE), "utf8")).validators : null,
    summary = consensusSummaryV5(genesis);
  return {
    statementVersion: 5,
    stateDir: state,
    secretsDir: secrets,
    genesisFile: path.join(state, "genesis.json"),
    validatorKeyFile: members ? members[0].consensusKeyFile : path.join(state, "proposer", "signing-key.json"),
    validators: members ?? [],
    solo: summary.validators === 1,
    byzantineFaultTolerant: summary.byzantineFaultTolerant,
    consensusNotice: summary.notice,
    createdGenesis,
    chainId: genesis.chainId,
    genesisHash: genesisHashV5(genesis),
    domain: genesisDomainV5(genesis),
    circuitId: genesis.circuitId,
    parameterSetId: genesis.parameterSetId,
    verifierModule: pin.verifierModule,
    native: genesis.native ? { ...nativeSupplyV5(genesis), ...(allocationSummary ? { recipients: allocationSummary } : {}) } : null,
  };
}

const entry = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (entry && entry.toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase()) {
  const args = process.argv.slice(2),
    options = { native: {} };
  let sealModule = null;
  try {
    for (let i = 0; i < args.length; i++) {
      const flag = args[i];
      if (flag === "--no-native") {
        options.native = false;
        continue;
      }
      const value = args[++i];
      if (value === undefined) throw Error(`${flag} needs a value`);
      if (flag === "--state-dir") options.stateDir = value;
      else if (flag === "--secrets-dir") options.secretsDir = value;
      else if (flag === "--verifier-module") options.verifierModule = value;
      else if (flag === "--circuit-id") options.circuitId = value;
      else if (flag === "--parameter-set") options.parameterSetId = value;
      else if (flag === "--chain-id") options.chainId = value;
      else if (flag === "--validators") {
        if (!/^[0-9]{1,2}$/.test(value)) throw Error("--validators expects a number");
        options.validators = Number(value);
      } else if (flag === "--genesis-notes") {
        if (!/^[0-9]{1,3}$/.test(value)) throw Error("--genesis-notes expects a number");
        options.native = { ...(options.native || {}), notes: Number(value) };
      } else if (flag === "--treasury") options.native = { ...(options.native || {}), treasury: JSON.parse(fs.readFileSync(value, "utf8")) };
      else if (flag === "--seal-module") sealModule = value;
      else if (flag === "--allocation") {
        const doc = JSON.parse(fs.readFileSync(value, "utf8"));
        options.native = { ...(options.native || {}), chainId: doc.chainId, allocation: doc.allocation };
      } else throw Error(`Unknown argument: ${flag}`);
    }
    if (options.native && options.native.treasury) {
      if (!sealModule || !path.isAbsolute(sealModule)) throw Error("--treasury needs --seal-module <absolute path> (the v5 wallet tooling's sealNote)");
      const mod = await import(pathToFileURL(sealModule).href);
      if (typeof mod.sealNote !== "function") throw Error("The seal module does not export sealNote()");
      options.native.sealNote = mod.sealNote;
    }
    console.log(JSON.stringify(await initChainV5(options)));
  } catch (error) {
    console.error(String(error?.message ?? error));
    process.exit(1);
  }
}
