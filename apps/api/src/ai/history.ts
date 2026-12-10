// Long-term server history for VM sizing: hourly figures kept 400 days, and what they say over months — the busiest
// 5 minutes of the hours, memory at its highest, each month's peaks and the growth — since the VM's last resize.
import { q, one, run, nowS, retentionHooks } from "../db/index.js";

const DAY = 86400;
export const SIZING_MIN_DAYS = 30;     // a resize is suggested only on at least this much history
const HISTORY_DAYS = 180;              // judged on at most the last 6 months

/** Fold the recent 5-minute rollups into hours (cheap: the last few hours; run every few minutes). */
export function rollupHours(sinceS = nowS() - 3 * 3600) {
  run(`INSERT OR REPLACE INTO server_metrics_1h(server_id, ts, n, cpu_avg, cpu_busy, cpu_max, ram_avg, ram_max, disk_max)
    SELECT server_id, ts - ts % 3600, count(*), avg(cpu_sum * 1.0 / n) / 10, max(cpu_sum * 1.0 / n) / 10, max(cpu_max) / 10.0,
           avg(ram_sum * 1.0 / n) / 10, max(ram_sum * 1.0 / n) / 10, max(disk_sum * 1.0 / n) / 10
    FROM server_metrics_5m WHERE ts >= $1 AND n > 0 AND cpu_sum IS NOT NULL GROUP BY server_id, ts - ts % 3600`, [sinceS - (sinceS % 3600)]);
}

/** Remember the VM's size; a different one than last time is a resize (from now on). */
export function noteVmSize(vm: string, size: string) {
  const last = one<{ size: string }>("SELECT size FROM azure_vm_sizes WHERE resource=$1 ORDER BY since DESC LIMIT 1", [vm]);
  if (!last || last.size !== size) run("INSERT OR IGNORE INTO azure_vm_sizes(resource, size, since) VALUES ($1,$2,$3)", [vm, size, nowS()]);
}
/** When the VM got its current size, if a resize was seen (null: no change seen since the dashboard started watching). */
export function resizedAt(vm: string): number | null {
  const rows = q<{ size: string; since: number }>("SELECT size, since FROM azure_vm_sizes WHERE resource=$1 ORDER BY since DESC LIMIT 2", [vm]);
  return rows.length === 2 ? Number(rows[0].since) : null;
}

export interface History {
  days: number; from: number;
  cpuAvg: number;          // average over all hours
  busyP95: number; busyP99: number; busyMax: number;   // busiest 5 minutes of the hours
  spike: number;           // highest single sample (seconds-long spikes; informational)
  ramP95: number; ramMax: number; diskMax: number;
  months: { month: string; cpu: number; ram: number }[];   // each month's busiest 5 minutes and highest memory
  growth: number;          // CPU growth per month (fraction, ≥ 0)
  busy: number[];          // every hour's busiest 5 minutes (for "how often would it be over X% on another size")
}

/** History since `fromS` (and at most 6 months), or null when there is none. */
export function sizingHistory(serverId: number, fromS = 0): History | null {
  const from = Math.max(fromS, nowS() - HISTORY_DAYS * DAY);
  const rows = q<{ hr: number; cpu_avg: number; cpu_busy: number; cpu_max: number; ram_avg: number; ram_max: number; disk_max: number }>(
    `SELECT ts AS hr, cpu_avg, cpu_busy, cpu_max, ram_avg, ram_max, disk_max FROM server_metrics_1h WHERE server_id=$1 AND ts >= $2 AND n >= 6 ORDER BY ts`, [serverId, from]);
  if (!rows.length) return null;
  const pct = (xs: number[], p: number) => { const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(s.length * p))]; };
  const days = new Set(rows.map((r) => Math.floor(Number(r.hr) / DAY))).size;
  const busy = rows.map((r) => r.cpu_busy ?? 0), ram = rows.map((r) => r.ram_max ?? 0);
  const byMonth = new Map<string, { cpu: number; ram: number }>();
  for (const r of rows) {
    const k = new Date(Number(r.hr) * 1000).toISOString().slice(0, 7);
    const e = byMonth.get(k) ?? { cpu: 0, ram: 0 };
    byMonth.set(k, { cpu: Math.max(e.cpu, r.cpu_busy ?? 0), ram: Math.max(e.ram, r.ram_max ?? 0) });
  }
  // growth: the trend of the daily average CPU (only when there is enough history to tell)
  const perDay = new Map<number, number[]>();
  for (const r of rows) (perDay.get(Math.floor(Number(r.hr) / DAY)) ?? perDay.set(Math.floor(Number(r.hr) / DAY), []).get(Math.floor(Number(r.hr) / DAY))!).push(r.cpu_avg ?? 0);
  const pts = [...perDay].map(([d, xs]) => [d, xs.reduce((a, b) => a + b, 0) / xs.length] as const);
  let growth = 0;
  if (pts.length >= 28) {
    const n = pts.length, mx = pts.reduce((a, p) => a + p[0], 0) / n, my = pts.reduce((a, p) => a + p[1], 0) / n;
    const slope = pts.reduce((a, p) => a + (p[0] - mx) * (p[1] - my), 0) / Math.max(1e-9, pts.reduce((a, p) => a + (p[0] - mx) ** 2, 0));
    growth = my > 0 ? Math.min(0.3, Math.max(0, (slope * 30) / my)) : 0;
  }
  return {
    days, from: Number(rows[0].hr), cpuAvg: rows.reduce((a, r) => a + (r.cpu_avg ?? 0), 0) / rows.length,
    busyP95: pct(busy, 0.95), busyP99: pct(busy, 0.99), busyMax: Math.max(...busy), spike: Math.max(...rows.map((r) => r.cpu_max ?? 0)),
    ramP95: pct(ram, 0.95), ramMax: Math.max(...ram), diskMax: Math.max(...rows.map((r) => r.disk_max ?? 0)),
    months: [...byMonth].map(([month, v]) => ({ month, ...v })), growth, busy,
  };
}

retentionHooks.push(() => { run("DELETE FROM server_metrics_1h WHERE ts < $1", [nowS() - 400 * DAY]); });
