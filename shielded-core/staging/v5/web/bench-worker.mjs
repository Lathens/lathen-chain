// Module Web Worker for web/bench.html: proves the given witnesses `reps` times each.
// Benchmark worker.
import { load } from "../js/lathen-v5.mjs";
const median = (a) => { const s = [...a].sort((x, y) => x - y); return s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2; };
const fromHex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
self.onmessage = async (e) => {
  try {
    const { witnesses, reps } = e.data;
    const t0 = performance.now();
    const v5 = await load();
    const byName = {};
    for (const [n, hex] of witnesses) {
      const w = fromHex(hex);
      v5.prove(w);
      const prove = [];
      for (let i = 0; i < reps; i++) {
        const a = performance.now();
        const p = v5.prove(w);
        prove.push(performance.now() - a);
        if (!v5.verify(p.journal, p.proof).ok) throw new Error("own proof refused");
      }
      byName[n] = { proveMs: prove, proveMedian: median(prove), proveMin: Math.min(...prove), proveMax: Math.max(...prove) };
    }
    self.postMessage({ loadMs: performance.now() - t0, byName, wasmMemoryBytes: v5.memoryBytes() });
  } catch (err) {
    self.postMessage({ error: String(err && err.stack || err) });
  }
};
