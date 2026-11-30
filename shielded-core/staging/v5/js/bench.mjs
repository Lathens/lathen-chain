// node js/bench.mjs — throughput of the pure-JS permutation and tree node (single thread).
import { permuteInPlace, nodeElems, node, EMPTY } from "./poseidon2-koalabear.mjs";

function rate(label, fn, seconds = 1.5) {
  for (let i = 0; i < 20000; i++) fn(); // warm-up
  let n = 0;
  const t0 = performance.now();
  let t = t0;
  while (t - t0 < seconds * 1000) {
    for (let i = 0; i < 5000; i++) fn();
    n += 5000;
    t = performance.now();
  }
  const perSec = Math.round((n / (t - t0)) * 1000);
  console.log(`${label}: ${perSec} per second (${((t - t0) / n * 1000).toFixed(2)} microseconds each)`);
  return perSec;
}

const s = Array.from({ length: 24 }, (_, i) => i + 1);
const a = [1, 2, 3, 4, 5, 6, 7, 8];
let b = [8, 7, 6, 5, 4, 3, 2, 1];
const out = {
  node: process.version,
  permutations_per_second: rate("permutation", () => permuteInPlace(s)),
  tree_nodes_per_second_elems: rate("tree node (element arrays)", () => { b = nodeElems(a, b); }),
  tree_nodes_per_second_bytes: rate("tree node (32-byte digests)", () => node(EMPTY[3], EMPTY[4])),
};
out.leaf_appends_per_second_estimate = Math.round(out.tree_nodes_per_second_elems / 32);
console.log(JSON.stringify(out));
