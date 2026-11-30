/* tslint:disable */
/* eslint-disable */

export function binding(chain: Uint8Array | number[], owner: Uint8Array | number[], salt: Uint8Array | number[]): Uint8Array;

export function byte_hash(tag: number, bytes: Uint8Array | number[]): Uint8Array;

export function cap(issuance_salt: Uint8Array | number[], asset: Uint8Array | number[], supply: bigint): Uint8Array;

/**
 * The native witness pre-check alone. Returns "" or the first failing rule.
 */
export function check_witness(witness: Uint8Array | number[]): string;

export function circuit_id(): string;

/**
 * The 33 empty-subtree values, 32 bytes each.
 */
export function empty_subtrees(): Uint8Array;

/**
 * Exchange binding. `out_r0`, `out_r1`: the two output commitments (64 bytes) of the role-0
 * and role-1 half.
 */
export function exchange_binding(chain: Uint8Array | number[], domain: Uint8Array | number[], kind: number, expires: bigint, asset_a: Uint8Array | number[], amount_a: bigint, asset_b: Uint8Array | number[], amount_b: bigint, nonce: Uint8Array | number[], out_r0: Uint8Array | number[], out_r1: Uint8Array | number[]): Uint8Array;

export function leaf(binding: Uint8Array | number[], asset: Uint8Array | number[], amount: bigint): Uint8Array;

export function library(): string;

/**
 * The path of an append/update: given `leaf` at `index` and its 32 siblings (leaf level first),
 * returns the 33 values on the path from the leaf (level 0) to the root (level 32), 32 bytes each.
 */
export function merkle_path_nodes(leaf: Uint8Array | number[], index: number, path: Uint8Array | number[]): Uint8Array;

/**
 * Root reached from `leaf` at `index` with `path` = 32 siblings of 32 bytes, leaf level first.
 */
export function merkle_root(leaf: Uint8Array | number[], index: number, path: Uint8Array | number[]): Uint8Array;

export function node(left: Uint8Array | number[], right: Uint8Array | number[]): Uint8Array;

/**
 * Batched tree nodes: `pairs` = n × (left 32 ‖ right 32) → n × 32 bytes, node(left, right) each.
 * One call for many nodes (the boundary crossing dominates single calls).
 */
export function nodes_batch(pairs: Uint8Array | number[]): Uint8Array;

export function nullifier(nk: Uint8Array | number[], leaf: Uint8Array | number[], chain: Uint8Array | number[]): Uint8Array;

export function owner(ask: Uint8Array | number[], nk: Uint8Array | number[]): Uint8Array;

export function parameter_set(): string;

export function plain_asset_id(chain: Uint8Array | number[], issuance_secret: Uint8Array | number[]): Uint8Array;

/**
 * Pre-checks the witness (throws the named reason), then proves with fresh randomness from the
 * platform CSPRNG. Returns journal (668 bytes) followed by the proof bytes.
 */
export function prove(witness: Uint8Array | number[]): Uint8Array;

/**
 * The public-only rules alone (no proof). Returns "" or the refusal reason.
 */
export function validate_statement(journal: Uint8Array | number[]): string;

/**
 * Statement validation, then the proof. Returns "" when the proof is valid for the journal,
 * otherwise the refusal reason.
 */
export function verify(journal: Uint8Array | number[], proof: Uint8Array | number[]): string;

export function version(): string;

export function wasm_memory_bytes(): number;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly binding: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly byte_hash: (a: number, b: number, c: number) => [number, number, number, number];
    readonly cap: (a: number, b: number, c: number, d: number, e: bigint) => [number, number, number, number];
    readonly check_witness: (a: number, b: number) => [number, number];
    readonly circuit_id: () => [number, number];
    readonly empty_subtrees: () => [number, number];
    readonly exchange_binding: (a: number, b: number, c: number, d: number, e: number, f: bigint, g: number, h: number, i: bigint, j: number, k: number, l: bigint, m: number, n: number, o: number, p: number, q: number, r: number) => [number, number, number, number];
    readonly leaf: (a: number, b: number, c: number, d: number, e: bigint) => [number, number, number, number];
    readonly library: () => [number, number];
    readonly merkle_path_nodes: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly merkle_root: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly node: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly nodes_batch: (a: number, b: number) => [number, number, number, number];
    readonly nullifier: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly owner: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly parameter_set: () => [number, number];
    readonly plain_asset_id: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly prove: (a: number, b: number) => [number, number, number, number];
    readonly validate_statement: (a: number, b: number) => [number, number];
    readonly verify: (a: number, b: number, c: number, d: number) => [number, number];
    readonly version: () => [number, number];
    readonly wasm_memory_bytes: () => number;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
