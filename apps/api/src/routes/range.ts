import { nowS } from "../db/index.js";

/** Chart bucket per range keeps every chart at ~120–360 points. ≤ 6 h read raw samples, ≥ 24 h the 5-minute rollups. */
const RANGES: Record<string, { sec: number; bin: number; rollup: boolean }> = {
  "1h": { sec: 3600, bin: 10, rollup: false },
  "6h": { sec: 21600, bin: 60, rollup: false },
  "24h": { sec: 86400, bin: 300, rollup: true },
  "3d": { sec: 259200, bin: 900, rollup: true },
  "7d": { sec: 604800, bin: 1800, rollup: true },
};
export const rangeOf = (r: unknown) => RANGES[String(r)] ?? RANGES["6h"];

/** Bar charts: about 12 stacked bars per range — 1h → 5 min, 6h → 30 min, 24h → 2 h, 3d → 6 h, 7d → 12 h. */
export const barBin = (sec: number) => (sec <= 3600 ? 300 : sec <= 6 * 3600 ? 1800 : sec <= 86400 ? 7200 : sec <= 3 * 86400 ? 21600 : 43200);

/** Line charts (response time): finer slots so the line has points — 1h → 1 min, 6h → 5 min, 24h → 15 min, 3d → 1 h, 7d → 2 h. */
export const lineBin = (sec: number) => (sec <= 3600 ? 60 : sec <= 6 * 3600 ? 300 : sec <= 86400 ? 900 : sec <= 3 * 86400 ? 3600 : 7200);

export interface Window { from: number; to: number; sec: number; bin: number; rollup: boolean }

/** The exact time window of a request, in unix seconds:
 *  `range=6h` → [now − 6 h, now]; `from`/`to` (epoch ms or s) → that window (used by drill-downs).
 *  `minBin` raises the bucket size for tables that only have minute resolution. */
export function windowOf(qs: { range?: string; from?: string | number; to?: string | number }, minBin = 1): Window {
  const now = nowS();
  const toS = (v: unknown) => { const n = Number(v); return !Number.isFinite(n) || n <= 0 ? null : n > 1e11 ? Math.floor(n / 1000) : Math.floor(n); };
  const f = toS(qs.from), t = toS(qs.to);
  if (f != null) {
    const to = Math.min(t ?? now, now + 60), from = Math.max(Math.min(f, to - 1), now - 8 * 86400);
    const sec = to - from;
    const bin = [10, 60, 300, 900, 1800, 3600].find((b) => sec / b <= 360) ?? 3600;
    return { from, to, sec, bin: Math.max(minBin, bin), rollup: from < now - 6 * 3600 - 60 && bin >= 300 };
  }
  const r = rangeOf(qs.range);
  return { from: now - r.sec, to: now, sec: r.sec, bin: Math.max(minBin, r.bin), rollup: r.rollup };
}

/** Zero-filled series over the whole window (missing minute = no requests), so the x-axis always spans the selected range. */
export function fillSeries<T extends { t: number }>(rows: T[], w: Window, zero: (t: number) => T, notBefore = 0): T[] {
  const byT = new Map(rows.map((r) => [r.t, r]));   // rows come back with t in ms
  const out: T[] = [];
  const nb = notBefore > 1e11 ? Math.floor(notBefore / 1000) : notBefore;   // accepts ms or s
  const start = Math.floor(Math.max(w.from, nb) / w.bin) * w.bin;
  for (let t = start; t <= w.to; t += w.bin) out.push(byT.get(t * 1000) ?? zero(t * 1000));
  return out;
}
