// MINIMAL TEST-ONLY v5 wallet: enough key material and note sealing to exercise the genesis
// allocation hook (js/v5-native-allocation.mjs) and find genesis notes again. It is NOT the v5
// wallet (another work item delivers that, with its own plaintext format); it borrows the v4
// ML-KEM note envelope and its LNP4 plaintext layout only because those are byte-level and
// already reviewed. Throwaway keys, nothing persisted.
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { randomDigest, ownerOf, noteBinding, noteLeaf, NATIVE_ASSET_ID } from "../../js/v5-codec.mjs";
import { sealEnvelope, encodeNotePlaintext, tryOpenEnvelope, parsePlaintextV4 } from "../../js/wallet-v4-note.mjs";

export function testWalletV5() {
  const kem = ml_kem1024.keygen(),
    ask = randomDigest(),
    nk = randomDigest(),
    kemPublic = Buffer.from(kem.publicKey).toString("base64"),
    kemSecret = kem.secretKey;
  return {
    ask,
    nk,
    owner: ownerOf(ask, nk),
    kemPublic,
    /** Public receiving data for the allocation hook. */
    receiving() {
      return { owner: this.owner, kemPublic };
    },
    /** The `sealNote` hook implementation (TEST-ONLY format). */
    sealNote: ({ chainId, note, kemPublic: to }) => sealEnvelope(encodeNotePlaintext(note), to, chainId),
    /** Trial-decrypts genesis envelopes; returns the notes it owns with their recomputed leaves. */
    findGenesisNotes(genesis) {
      const found = [];
      genesis.native.allocation.forEach((entry, position) => {
        const plaintext = tryOpenEnvelope(entry.envelope, kemSecret, genesis.chainId);
        if (!plaintext) return;
        const parsed = parsePlaintextV4(plaintext);
        const note = parsed.note ?? parsed;
        if (note.owner !== this.owner || note.asset !== NATIVE_ASSET_ID) return;
        const binding = noteBinding(genesis.chainId, note.owner, note.salt);
        if (binding !== entry.binding) return;
        found.push({ position, note, leaf: noteLeaf(binding, NATIVE_ASSET_ID, BigInt(note.amount)) });
      });
      return found;
    },
  };
}
