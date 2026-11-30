// Builds the XLH genesis allocation (`genesis.native.allocation`) for a chain id that is
// fixed BEFORE the genesis document is written.
//
// Input per recipient: its PUBLIC receiving data - the owner value and the ML-KEM-1024 public
// key - and the amounts (base units) of its genesis notes. Accepted forms:
//   { owner: <64 hex>, kemPublic: <base64>, amounts: ["...", ...] }
//   { card: <v4 receiving card, text or object, of ANY chain>, amounts: [...] }
// (owner and KEM key are properties of a wallet's keys, not of a chain; a card made for another
// chain names the same keys; its chain fields are ignored here.)
//
// For each note a FRESH random salt is drawn, binding = TH(note-bind, chain || owner || salt),
// and the opening (asset, amount, owner, salt) is sealed to the recipient's KEM key in an
// ordinary note envelope - the same envelope a payment carries. The creator therefore knows
// what any payer knows (owner, salt). It never sees `ask` (spend authority) or `nk` (the
// nullifier key, needed to see a spend): spend authority stays entirely with the wallet.
// The salts are not returned or written anywhere: only the envelope carries them.
import { noteBinding } from "./v4-codec.mjs";
import { makeOutput } from "./wallet-v4-note.mjs";
import { validateReceivingCardV4 } from "./wallet-v4-keys.mjs";
import { NATIVE_ASSET_ID, NATIVE_TOTAL_SUPPLY, MAX_GENESIS_NOTES, splitEqualV4, DEFAULT_GENESIS_NOTES } from "./v4-native.mjs";

const HEX32 = /^[0-9a-f]{64}$/;
const CARD_PREFIX = "lathen-card-v4.";

function recipientKeys(r) {
  if (r && r.card !== undefined) {
    let card = r.card;
    if (typeof card === "string") {
      const text = card.trim();
      if (!text.startsWith(CARD_PREFIX)) throw Error("Genesis allocation: not a v4 receiving card");
      try {
        card = JSON.parse(Buffer.from(text.slice(CARD_PREFIX.length), "base64url").toString("utf8"));
      } catch {
        throw Error("Genesis allocation: receiving card is damaged");
      }
    }
    validateReceivingCardV4(card);
    return { owner: card.owner, kemPublic: card.kemPublic };
  }
  if (!r || typeof r.owner !== "string" || !HEX32.test(r.owner)) throw Error("Genesis allocation: recipient owner must be 64 lowercase hex");
  const kem = Buffer.from(String(r.kemPublic ?? ""), "base64");
  if (kem.length !== 1568 || kem.toString("base64") !== r.kemPublic)
    throw Error("Genesis allocation: recipient kemPublic must be an ML-KEM-1024 public key in base64");
  return { owner: r.owner, kemPublic: r.kemPublic };
}

/**
 * @param chainId     the chain id the genesis will carry (64 hex)
 * @param recipients  [{ owner, kemPublic | card, amounts: [base units as strings] }]
 * @returns { allocation: [{ amount, binding, envelope }], summary: [{ owner, notes, amount }] }
 * Refuses an allocation that does not sum to exactly 10^17 base units (validated again,
 * with everything else, by validateGenesisV4 when the genesis is built).
 */
export function makeGenesisAllocationV4({ chainId, recipients }) {
  if (typeof chainId !== "string" || !HEX32.test(chainId)) throw Error("Genesis allocation: chain id required");
  if (!Array.isArray(recipients) || recipients.length < 1) throw Error("Genesis allocation: at least one recipient");
  const allocation = [],
    summary = [];
  let total = 0n;
  for (const r of recipients) {
    const { owner, kemPublic } = recipientKeys(r);
    if (!Array.isArray(r.amounts) || r.amounts.length < 1) throw Error("Genesis allocation: each recipient needs at least one amount");
    let sub = 0n;
    for (const text of r.amounts) {
      if (typeof text !== "string" || !/^[1-9][0-9]*$/.test(text)) throw Error("Genesis allocation: amounts are positive base-unit decimal strings");
      const amount = BigInt(text);
      const out = makeOutput(chainId, { asset: NATIVE_ASSET_ID, amount, owner, kemPublic });
      allocation.push({
        amount: amount.toString(10),
        binding: noteBinding(chainId, owner, out.note.salt).toString("hex"),
        envelope: out.envelope,
      });
      sub += amount;
    }
    total += sub;
    summary.push({ owner, notes: r.amounts.length, amount: sub.toString(10) });
  }
  if (allocation.length > MAX_GENESIS_NOTES) throw Error(`Genesis allocation: at most ${MAX_GENESIS_NOTES} notes`);
  if (total !== NATIVE_TOTAL_SUPPLY)
    throw Error(`Genesis allocation: the amounts sum to ${total} base units, not exactly ${NATIVE_TOTAL_SUPPLY} (1,000,000,000 XLH)`);
  return { allocation, summary };
}

/** The default: everything to ONE wallet, in `notes` equal notes plus a remainder note if needed. */
export const treasuryRecipientV4 = (publicKeys, notes = DEFAULT_GENESIS_NOTES) => ({
  owner: publicKeys.owner,
  kemPublic: publicKeys.kemPublic,
  amounts: splitEqualV4(NATIVE_TOTAL_SUPPLY, notes),
});
