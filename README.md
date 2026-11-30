# Lathen

A privacy blockchain. Transfers hide the sender, the recipient, the asset and the amount; token
launches and pool trades settle on public curves, priced in XLH.

- **Post-quantum:** ML-DSA-87 block signatures, ML-KEM-1024 note encryption, hash-based STARK proofs.
- **Proofs:** Plonky3 over KoalaBear with Poseidon2, about 140 KB, verified by every node.
- **Consensus:** Lathen BFT, final blocks, validators sign every one.
- **Full verification:** a node replays every block and verifies every proof; it trusts nobody.

| Folder | What |
| --- | --- |
| `shielded-core/js` | node, ledger, consensus, peer-to-peer network, wallet core |
| `shielded-core/staging/v5` | the proof system: circuit (Rust), format, test vectors, WebAssembly build |
| `shielded-core/indexer`, `shielded-core/media` | public market indexer, image and address directory |
| `shielded-core/tests` | tests |

Wallets live in the `lathen-wallet` repository.

## Run the tests

Node.js 22.

    npm ci --prefix privacy-research
    npm ci --prefix shielded-core
    npm test --prefix shielded-core

## Build the proof module

    cd shielded-core/staging/v5 && bash scripts/build.sh wasm

The result is compared with `pkg/SHA256SUMS`. `FORMAT.md` is the specification.

## Status

Pre-launch. Built with automated tests against real nodes and real proofs, and AI-assisted code
review. The source is open so you can check it yourself. To report a vulnerability, see `SECURITY.md`.
