// Which proof verifier the indexer CLI uses for a statement-v4 chain.
//
// The indexer never accepts an unverified block, and it has no verifier of its
// own: v4 receipts are checked by the v4 proof host through
// js/proof-process.mjs (`proofProcess("verify", { proof }, { version: 4, imageId })`).
// This module only decides whether that path is available in this build and
// configured in this process, and refuses to continue otherwise (fail closed).
//
// The TEST-ONLY fixture verifier is a separate, explicit choice that works
// only for a labelled TEST-ONLY fixture genesis (whose pinned "image" is not a
// compiled guest); it checks no proof and its label says so.
export const V4_HOST_ENV_FALLBACK = "LATHEN_PROOF_V4_HOST";

const loadProver = () => Promise.all([import("../js/prover-settings.mjs"), import("../js/proof-process.mjs")]);

/**
 * @returns {{ verifier, label }} for a real v4 chain. Throws with a message
 *   that says what is missing. `env` and `load` are injectable for tests.
 */
export async function productionVerifierV4(genesis, { env = process.env, load = loadProver } = {}) {
  const [settings, process_] = await load();
  if (typeof settings.resolveV4Host !== "function" || typeof process_.proofProcess !== "function")
    throw Error(
      "This build has no statement v4 proof verifier: js/prover-settings.mjs does not export resolveV4Host, " +
        "so js/proof-process.mjs cannot check a v4 receipt. The indexer accepts no unverified block and will not start.",
    );
  const name = typeof settings.V4_HOST_ENV === "string" ? settings.V4_HOST_ENV : V4_HOST_ENV_FALLBACK;
  let configured = null;
  try {
    configured = settings.resolveV4Host({}, env);
  } catch {
    configured = null;
  }
  if (!configured?.host)
    throw Error(
      `This is a statement v4 chain but ${name} is not set: set it to the v4 proof host path (as seen where the host runs) ` +
        "before starting the indexer. Without it every block would be refused.",
    );
  if (configured.imageId && configured.imageId !== genesis.proofImageId)
    throw Error("The configured v4 proof image differs from the image pinned in this genesis");
  return {
    verifier: (command, input, options) => process_.proofProcess(command, input, options),
    label: `${genesis.proofSuite} pinned-image follower verification (statement v4)`,
  };
}

/** TEST-ONLY: the fixture's journal-echo verifier, for a labelled fixture genesis only. */
export async function fixtureOnlyVerifierV4(genesis) {
  const fixture = await import("../js/fixture-chain-v4.mjs");
  if (!fixture.isFixtureGenesisV4(genesis))
    throw Error("--test-only-fixture-verifier works only with a labelled TEST-ONLY v4 fixture genesis");
  return { verifier: fixture.fixtureVerifierV4, label: fixture.FIXTURE_VERIFIER_LABEL_V4 };
}

/**
 * Statement v5: the shipped WebAssembly verifier module, loaded in this process through
 * js/v5-verifier.mjs (LATHEN_PROOF_V5_MODULE, pinned circuit id and parameter set). No native
 * host. Fails closed exactly like the node.
 */
export async function productionVerifierV5(genesis, { env = process.env, importModule } = {}) {
  const { loadVerifierV5 } = await import("../js/v5-verifier.mjs");
  const verifier = await loadVerifierV5(genesis, { env, ...(importModule ? { importModule } : {}) });
  return { verifier, label: `${genesis.proofSuite} pinned-circuit follower verification (statement v5, circuit ${genesis.circuitId})` };
}

/** TEST-ONLY: the v5 fixture's journal-echo verifier, for a labelled v5 fixture genesis only. */
export async function fixtureOnlyVerifierV5(genesis) {
  const fixture = await import("../js/fixture-chain-v5.mjs");
  if (!fixture.isFixtureGenesisV5(genesis))
    throw Error("--test-only-fixture-verifier works only with a labelled TEST-ONLY v5 fixture genesis");
  return { verifier: fixture.fixtureVerifierV5, label: fixture.FIXTURE_VERIFIER_LABEL_V5 };
}
