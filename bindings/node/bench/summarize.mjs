// Median and min over runs of each backend's per-run medians.
import { readFileSync } from 'node:fs';

const rows = readFileSync(process.argv[2], 'utf8').trim().split('\n').map((line) => JSON.parse(line));
const backends = [...new Set(rows.map((row) => row.backend))];
const keys = Object.keys(rows[0]).filter((key) => key.endsWith('_ms'));
const stats = (values) => {
  const sorted = values.slice().sort((a, b) => a - b);
  return { median: sorted[Math.floor(sorted.length / 2)], min: sorted[0], runs: sorted.length };
};
const table = {};
for (const key of keys) {
  table[key] = {};
  for (const backend of backends) table[key][backend] = stats(rows.filter((row) => row.backend === backend).map((row) => row[key]));
  if (backends.includes('c') && backends.includes('native')) {
    table[key].overhead_median_pct = 100 * (table[key].native.median / table[key].c.median - 1);
    table[key].overhead_min_pct = 100 * (table[key].native.min / table[key].c.min - 1);
  }
}
console.log(JSON.stringify(table, null, 1));
