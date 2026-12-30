// Decisions: findings that carry what a system administrator would put in front of the team — why (the numbers), the
// options (each with its monthly list price or change, effort and risk), the recommended one, the steps in a safe order
// and how the dashboard checks it afterwards. Worked out by rules from the stored numbers, the daily scan and the Azure
// facts read at night (sizes, disks, list prices); no model.
//
//   capacity  — hour by hour: is the server tight at its peak? First what can be optimised (the process that takes the
//               CPU / memory then, a memory leak, failing APIs), then which larger size and its price; growth headroom
//   cost      — right size with priced alternatives (smaller, AMD, newer generation, burstable, memory / compute
//               optimised), the same size cheaper, reserved instances, stopping a non-production VM at quiet hours, disk tier
//   APIs      — failures pinned to a client IP, an endpoint, a value in the URL (e.g. one map unit) or an hour
//   security  — what is new since the previous scan: a port opened to the network, an admin added, a jump in failed logins
//   alerts    — servers going unreachable in the same minutes: the dashboard's own connection, not the servers
import { q, one, nowS } from "../db/index.js";
import { normalizeEndpoint } from "../omn/endpoint.js";
import { maskSecrets } from "../omn/tailer.js";
import { parseSize, candidates, vmPrice, diskPrice, monthly, resInfo, diskTierAs, type VmInfo, type DiskInfo } from "../cloud/prices.js";
import type { ScanData } from "./scan.js";
import { dbAccess, limited } from "../sec/dbaccess.js";
import { sizingHistory, resizedAt, SIZING_MIN_DAYS, type History } from "./history.js";
import type { Item } from "./storage.js";
import type { Finding, Role } from "./insights.js";

export type Level = "low" | "medium" | "high";
export interface Option { option: string; monthly?: number | null; change?: number | null; effort: Level; risk: Level; note?: string; pick?: boolean }
export interface HourRow { h: number; cpu: number; ram: number; users: number | null; req: number | null }
export interface Detail { why?: string[]; options?: Option[]; steps?: string[]; verify?: string; hours?: HourRow[]; target?: string;
  /** everything the finding is about (files, folders, processes), largest first */
  items?: Item[] }
type Find = (f: Omit<Finding, "facts"> & { facts?: string[]; detail?: Detail }) => void;

const DAY = 86400;
const r0 = (v: number) => Math.round(v);
const r1 = (v: number) => Math.round(v * 10) / 10;
const hh = (h: number) => `${String(((h % 24) + 24) % 24).padStart(2, "0")}:00`;
const span = (hs: number[]) => (hs.length === 1 ? `${hh(hs[0])}–${hh(hs[0] + 1)}` : `${hh(hs[0])}–${hh(hs[hs.length - 1] + 1)}`);
const pctile = (xs: number[], p: number) => { if (!xs.length) return 0; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(s.length * p))]; };
export const fmtMoney = (v: number | null | undefined, cur: string) => (v == null ? "—" : `${Math.round(v).toLocaleString("en-IN")} ${cur}`.trim());

/** Where a server runs: decides which firewall, snapshot, disk and resize steps apply (never Azure's for an on-premises server). */
export type Hosting = "azure" | "onprem" | "cloud" | "unknown";
export const HOSTING_LABEL: Record<Hosting, string> = { azure: "Azure VM", onprem: "on-premises", cloud: "another cloud provider", unknown: "not linked to a cloud VM" };
export function where(h: Hosting) {
  const fw = { azure: "the Azure network security group", onprem: "the network firewall in front of the server", cloud: "the cloud provider's security group",
    unknown: "the firewall in front of the server" }[h];
  return {
    fw,
    /** a step: allow `port` only from known addresses at the network edge */
    allowOnly: (port: string | number, who = "those addresses") => h === "azure"
      ? `Azure portal → the VM's network security group → inbound rule for ${port} → source: ${who}.`
      : `On ${fw}: allow port ${port} only from ${who}.`,
    snapshot: { azure: "Take a snapshot of the OS disk in Azure (or check the last backup).", onprem: "Take a snapshot of the VM on its hypervisor, or check the last backup.",
      cloud: "Take a snapshot of the disk at the cloud provider (or check the last backup).", unknown: "Take a snapshot or check the last backup." }[h],
    growDisk: { azure: "Or grow the disk in Azure (disk → Size + performance), then grow the partition and file system.",
      onprem: "Or add disk space (hypervisor / storage), then grow the partition and file system.",
      cloud: "Or grow the disk at the cloud provider, then grow the partition and file system.", unknown: "Or grow the disk, then grow the partition and file system." }[h],
    resize: (size?: string) => h === "azure" ? `Azure portal → the VM → Size → ${size ?? "a larger size"} → Resize (it restarts).`
      : h === "onprem" ? "Give the VM more vCPUs / memory on its hypervisor (or move it to larger hardware); it needs a restart."
      : "Resize the VM at its provider (it restarts).",
  };
}

export interface ServerCtx {
  serverId: number; name: string; cores: number; ramGb: number; days: number; hosting: Hosting;
  m: { hod: number; dn: number; cpu: number; cmax: number; ram: number }[];
  cpuP95: number; ramP95: number; cpuAvg: number; cpuMax: number;
  logIds: number[]; vm: string | null; computeBill: number; currency: string;
  quiet: { share: number; start: number } | null; nonProd: boolean; since: number;
}

// ---------------- hour by hour ----------------
/** Per hour of the day (UTC): CPU and memory under which the server stays 95% of the time, users and requests per hour. */
export function hourly(c: ServerCtx): HourRow[] {
  const by = new Map<number, { cpu: number[]; ram: number[] }>();
  for (const x of c.m) { const e = by.get(x.hod) ?? by.set(x.hod, { cpu: [], ram: [] }).get(x.hod)!; e.cpu.push(x.cpu); e.ram.push(x.ram); }
  const users = new Map<number, number>(), req = new Map<number, number>();
  if (c.logIds.length) {
    const L = c.logIds.join(",");
    for (const r of q<{ hod: number; u: number }>(`SELECT (hour/3600)%24 AS hod, avg(u) AS u FROM (SELECT hour, count(DISTINCT ip) AS u FROM client_stats
        WHERE service_id=0 AND log_id IN (${L}) AND hour >= $1 GROUP BY hour) GROUP BY 1`, [c.since])) users.set(r.hod, r.u);
    const days = Math.max(1, c.days);
    for (const r of q<{ hod: number; n: number }>(`SELECT (bucket/3600)%24 AS hod, sum(total) AS n FROM access_log_stats WHERE log_id IN (${L}) AND bucket >= $1 GROUP BY 1`, [c.since])) req.set(r.hod, r.n / days);
  }
  return [...Array(24).keys()].filter((h) => by.has(h)).map((h) => ({ h, cpu: r0(pctile(by.get(h)!.cpu, 0.95)), ram: r0(pctile(by.get(h)!.ram, 0.95)),
    users: users.has(h) ? r1(users.get(h)!) : null, req: req.has(h) ? r0(req.get(h)!) : null }));
}
/** Runs of neighbouring hours (wrapping at midnight) that match. */
function runsOf(hours: number[]): number[][] {
  const set = new Set(hours), out: number[][] = [];
  const starts = hours.filter((h) => !set.has((h + 23) % 24)).sort((a, b) => a - b);
  for (const s of starts) { const run = [s]; while (set.has((run[run.length - 1] + 1) % 24) && run.length < 24) run.push((run[run.length - 1] + 1) % 24); out.push(run); }
  if (!out.length && hours.length) out.push([...hours].sort((a, b) => a - b));   // all 24 hours
  return out;
}

// ---------------- prices of the server's VM ----------------
interface Priced { size: string; label: string; kind: string; vcpu: number; ramGb: number; monthly: number; r1: number | null; r3: number | null; spot: number | null;
  fits: boolean; burst: boolean; cpuPeak: number; ramPeak: number }
/** The VM's size, list prices and alternatives, each judged against the server's history since its last resize (at most
 *  6 months): it fits when the hours' busiest 5 minutes stay under 75% in 99% of hours and under 95% at their highest,
 *  memory's highest point stays under 85% — all 6 months ahead at the present growth — and it takes the data disks. */
function vmOptions(c: ServerCtx) {
  if (!c.vm) return null;
  const info = resInfo<VmInfo>(c.vm)?.info;
  if (!info?.size || !info.location) return null;
  const spec = parseSize(info.size);
  const cur = vmPrice(info.location, info.size, c.currency, info.os);
  const resized = resizedAt(c.vm);
  const H = sizingHistory(c.serverId, resized ?? 0);
  if (!spec || !cur?.payg) return { info, spec, current: null, alts: [] as Priced[], H, resized };
  const cores = c.cores || spec.vcpu, ram = c.ramGb || spec.ramGb;
  const g = 1 + (H?.growth ?? 0) * 6;
  const vcpuNeed = H ? Math.max(1, (cores * H.busyP99 / 100) * g / 0.75, (cores * H.busyMax / 100) * g / 0.95) : Infinity;
  const ramNeed = H ? (ram * H.ramMax / 100) * g / 0.85 : Infinity;
  const dataDisks = Math.max(0, info.disks.length - 1);
  const price = (size: string, label: string, kind: string): Priced | null => {
    const s = parseSize(size), p = vmPrice(info.location, size, c.currency, info.os);
    if (!s || !p?.payg) return null;
    const cpuPeak = H ? (H.busyMax * cores) / s.vcpu : 0, ramPeak = H ? (H.ramMax * ram) / s.ramGb : 0;
    // a B-series runs at a baseline: only for a load that is low on average and rarely busy
    const busyShare = H ? H.busy.filter((b) => (b * cores) / s.vcpu > 70).length / Math.max(1, H.busy.length) : 1;
    const burstOk = !s.burst || (!!H && (H.cpuAvg * cores) / s.vcpu <= 30 && busyShare < 0.05);
    const disksOk = dataDisks <= Math.max(s.burst ? 2 : 4, 2 * s.vcpu);
    return { size, label, kind, vcpu: s.vcpu, ramGb: s.ramGb, monthly: monthly(p.payg)!, r1: monthly(p.r1), r3: monthly(p.r3), spot: monthly(p.spot), burst: s.burst,
      cpuPeak, ramPeak, fits: !!H && s.vcpu >= vcpuNeed && s.ramGb >= ramNeed && burstOk && disksOk };
  };
  const current = price(info.size, "current size", "current")!;
  const alts = candidates(spec).map((x) => price(x.size, x.label, x.kind)).filter((x): x is Priced => !!x);
  return { info, spec, current, alts, vcpuNeed, ramNeed, H, resized, g, dataDisks };
}
/** a VM looks larger than its load over months (the same history the sizing uses) */
export const oversizedByHistory = (H: History | null) => !!H && H.days >= SIZING_MIN_DAYS && H.busyP95 < 25 && H.busyMax < 70 && H.ramMax < 50;
const fmtDay = (s: number) => new Date(s * 1000).toISOString().slice(0, 10);
const sizeText = (p: { size: string; vcpu: number; ramGb: number }) => `${p.size.replace(/^Standard_/, "")} (${p.vcpu} vCPU, ${p.ramGb} GB)`;

// ---------------- capacity: tight at peak hours? growth ----------------
export function capacityDecisions(c: ServerCtx, hours: HourRow[], find: Find, facts: (role: Role, text: string) => string) {
  if (c.days < 3 || !hours.length) return;
  const tight = hours.filter((x) => x.cpu >= 80 || x.ram >= 90).map((x) => x.h);
  const usersAll = hours.filter((x) => x.users != null);
  const quietest = [...hours].sort((a, b) => (a.users ?? a.cpu) - (b.users ?? b.cpu))[0];
  const priced = vmOptions(c);
  if (tight.length) {
    const run = runsOf(tight).sort((a, b) => b.length - a.length)[0];
    const at = hours.filter((x) => run.includes(x.h)), other = hours.filter((x) => !run.includes(x.h));
    const cpuAt = Math.max(...at.map((x) => x.cpu)), ramAt = Math.max(...at.map((x) => x.ram));
    const uAt = at.some((x) => x.users != null) ? r1(at.reduce((a, x) => a + (x.users ?? 0), 0) / at.length) : null;
    const uOther = other.some((x) => x.users != null) ? r1(other.reduce((a, x) => a + (x.users ?? 0), 0) / Math.max(1, other.length)) : null;
    const why = [`${span(run)} UTC: CPU stays under ${cpuAt}% and memory under ${ramAt}% only 95% of the time (the rest of the day: CPU ${Math.max(0, ...other.map((x) => x.cpu))}%, memory ${Math.max(0, ...other.map((x) => x.ram))}%)`];
    if (uAt != null) why.push(`users then: ${uAt} an hour vs ${uOther ?? "?"} an hour otherwise`);
    // who takes it at those hours (a process's CPU is its share of the whole server)
    const top = q<{ name: string; cpu: number; mem: number }>(`SELECT p.display_name AS name, avg(m.cpu_sum*1.0/m.n)/10 AS cpu, avg(m.mem_sum*1.0/m.n) AS mem
      FROM processes p JOIN process_metrics_5m m ON m.process_id=p.id WHERE p.server_id=$1 AND NOT p.hidden AND m.ts >= $2 AND m.n > 0 AND (m.ts/3600)%24 IN (${run.join(",")})
      GROUP BY p.id ORDER BY cpu DESC LIMIT 3`, [c.serverId, c.since]).filter((x) => x.cpu >= 1);
    const serverCpuAt = at.reduce((a, x) => a + x.cpu, 0) / at.length;
    if (top.length) why.push(`at those hours: ${top.map((x) => `${x.name} ${r0(x.cpu)}% of the server's CPU, ${r0(x.mem)} MB`).join("; ")}`);
    const leaks = memoryGrowth(c);
    if (leaks.length) why.push(`memory growing day by day: ${leaks.map((l) => `${l.name} ${l.from} → ${l.to} MB in ${c.days} days`).join("; ")}`);
    const options: Option[] = [];
    const heavy = top[0] && top[0].cpu >= serverCpuAt * 0.4 ? top[0] : null;
    if (heavy) options.push({ option: `Optimise ${heavy.name} first: it takes ${r0(heavy.cpu)}% of the server at peak — fewer workers / threads, cache, or move its batch work out of ${span(run)}`, change: 0, effort: "medium", risk: "low", pick: true });
    if (leaks.length) options.push({ option: `Fix the memory growth of ${leaks[0].name}; until then restart it in a quiet hour (${hh(quietest.h)} UTC)`, change: 0, effort: "medium", risk: "low", pick: !heavy });
    const up = priced?.alts.filter((a) => a.kind === "larger").sort((a, b) => a.monthly - b.monthly)[0];
    if (up && priced?.current) options.push({ option: `Upscale to ${sizeText(up)}`, monthly: up.monthly, change: up.monthly - priced.current.monthly, effort: "low", risk: "medium",
      note: "a restart: a few minutes down", pick: !heavy && !leaks.length });
    else options.push({ option: `Upscale to more ${cpuAt >= 80 ? "vCPUs" : "memory"} (${c.cores * 2} vCPU)`, effort: "low", risk: "medium", note: c.hosting === "azure" ? "price: link the server to its Azure VM" : "a restart: a few minutes down", pick: !heavy && !leaks.length });
    find({ role: "performance", key: "peak-tight", severity: cpuAt >= 95 || ramAt >= 97 ? "critical" : "warning",
      title: `Tight at ${span(run)} UTC: CPU up to ${cpuAt}%, memory ${ramAt}%`, evidence: why.join("; "),
      action: heavy || leaks.length ? "Optimise what takes the server at peak first; upscale only if that is not enough." : "Nothing on the server stands out at peak: give it more capacity.",
      detail: { why, options, hours,
        steps: heavy || leaks.length ? [
          `Open the busiest process on the server page and look at ${span(run)} UTC yesterday: CPU, memory, its log.`,
          "Reduce its work at peak (workers / threads, slow queries, cache, scheduled jobs moved to a quiet hour).",
          "Watch the next 2–3 days here; if the peak still passes 80%, take the upscale option.",
        ] : [
          `Pick the quietest hour (${hh(quietest.h)} UTC${quietest.users != null ? `, ${quietest.users} users an hour` : ""}).`,
          where(c.hosting).resize(up?.size.replace(/^Standard_/, "")),
          "Check on the server page that every process came back.",
        ],
        verify: `Each night the dashboard checks ${span(run)} UTC again; this closes when CPU stays under 80% and memory under 90% there.` } });
  }
  // growth: requests per day over 30 days → when does the peak reach 80% CPU?
  if (c.logIds.length) {
    const days = q<{ d: number; n: number }>(`SELECT bucket/86400 AS d, sum(total) AS n FROM access_log_stats WHERE log_id IN (${c.logIds.join(",")}) AND bucket >= $1 GROUP BY 1 ORDER BY 1`, [nowS() - 30 * DAY]);
    const peakCpu = Math.max(0, ...hours.map((x) => x.cpu));
    if (days.length >= 14 && peakCpu >= 40 && peakCpu < 80) {
      const n = days.length, mx = days.reduce((a, x) => a + x.d, 0) / n, my = days.reduce((a, x) => a + x.n, 0) / n;
      const slope = days.reduce((a, x) => a + (x.d - mx) * (x.n - my), 0) / Math.max(1e-9, days.reduce((a, x) => a + (x.d - mx) ** 2, 0));
      if (slope > 0 && my > 0) {
        const growth = slope / my;   // per day
        const daysLeft = (80 / peakCpu - 1) / growth;
        facts("capacity", `Requests grow ${r1(growth * 100)}% a day over 30 days; at that rate the busiest hour reaches 80% CPU in about ${r0(daysLeft)} days`);
        if (daysLeft < 60) find({ role: "capacity", key: "headroom", severity: daysLeft < 21 ? "warning" : "info",
          title: `At this growth the peak reaches 80% CPU in about ${r0(daysLeft)} days`, evidence: `requests +${r1(growth * 100)}% a day; busiest hour now under ${peakCpu}% CPU 95% of the time`,
          action: "Plan it now: optimise the busiest process, or schedule the upscale before then.",
          detail: { why: [`requests per day: ${r0(days[0].n)} → ${r0(days[n - 1].n)} over ${n} days`, `busiest hour CPU (95th percentile): ${peakCpu}%`], hours,
            verify: "Re-estimated every night from the last 30 days of requests." } });
      }
    }
  }
}

/** Monitored processes whose memory grows steadily over the window (a leak, or a cache without a limit). */
function memoryGrowth(c: ServerCtx): { name: string; from: number; to: number }[] {
  const rows = q<{ id: number; name: string; dn: number; mem: number }>(`SELECT p.id, p.display_name AS name, m.ts/86400 AS dn, avg(m.mem_sum*1.0/m.n) AS mem
    FROM processes p JOIN process_metrics_5m m ON m.process_id=p.id WHERE p.server_id=$1 AND NOT p.hidden AND m.ts >= $2 AND m.n > 0 GROUP BY p.id, dn ORDER BY p.id, dn`, [c.serverId, c.since]);
  const by = new Map<number, { name: string; xs: number[] }>();
  for (const r of rows) (by.get(r.id) ?? by.set(r.id, { name: r.name, xs: [] }).get(r.id)!).xs.push(r.mem);
  const out: { name: string; from: number; to: number }[] = [];
  for (const { name, xs } of by.values()) {
    if (xs.length < 4) continue;
    const ups = xs.slice(1).filter((x, i) => x >= xs[i] * 0.98).length;   // rises (or holds) almost every day
    if (xs[xs.length - 1] >= xs[0] * 1.3 && xs[xs.length - 1] - xs[0] >= 200 && ups >= xs.length - 2) out.push({ name, from: r0(xs[0]), to: r0(xs[xs.length - 1]) });
  }
  return out.sort((a, b) => (b.to - b.from) - (a.to - a.from)).slice(0, 3);
}

// ---------------- cost: the VM and its disks ----------------
export function vmDecisions(c: ServerCtx, hours: HourRow[], find: Find): { rightsized: boolean; priced: boolean } {
  const p = vmOptions(c);
  if (!p?.current) { nightStop(c, null, find); return { rightsized: false, priced: false }; }
  const cur = p.current, curr = c.currency, H = p.H;
  // a VM is not resized on a few days of data, nor again soon after a resize: one change, on months of history
  const settled = !p.resized || nowS() - p.resized >= 30 * DAY;
  const enough = !!H && H.days >= SIZING_MIN_DAYS && settled;
  const bill = c.computeBill > 0 ? ` (your bill for its compute, last 30 days: ${fmtMoney(c.computeBill, curr)})` : "";
  const quiet = [...hours].sort((a, b) => (a.users ?? a.cpu) - (b.users ?? b.cpu))[0] ?? { h: 2, users: null };
  /** a "b" size (E8bs_v5) has more remote-disk throughput than the same size without it; a "d" size has a local temp disk */
  const lostB = (a: { size: string }) => {
    const f = parseSize(a.size)?.flags ?? "", own = p.spec?.flags ?? "";
    return [own.includes("b") && !f.includes("b") ? "without the higher disk throughput of the \"b\" size" : null,
      own.includes("d") && !f.includes("d") ? "no local temp disk (/mnt): check nothing is kept there" : null].filter(Boolean).join("; ") || null;
  };
  let rightsized = false;
  if (enough && H) {
    const loadWhy = `over ${H.days} days${p.resized ? " since its last resize" : ""} on ${sizeText(cur)}: the busiest 5 minutes stay under ${r0(H.busyP95)}% in 95% of hours (highest ${r0(H.busyMax)}%), memory at most ${r0(H.ramMax)}%`;
    // 1. a smaller size that fits months of peaks and the growth, at least 15% cheaper; the same target as before while it still fits
    const smaller = p.alts.filter((a) => a.fits && a.monthly <= cur.monthly * 0.85 && (a.vcpu < cur.vcpu || a.ramGb < cur.ramGb)).sort((a, b) => a.monthly - b.monthly);
    if (smaller.length) {
      const prior = one<{ detail: unknown }>("SELECT detail FROM ai_findings WHERE server_id=$1 AND key='rightsize' AND status <> 'resolved'", [c.serverId]);
      let priorTarget: string | undefined;
      try { priorTarget = (typeof prior?.detail === "string" ? JSON.parse(prior.detail) : prior?.detail as any)?.target; } catch { /* none */ }
      const steady = smaller.find((a) => !a.burst), cheapest = smaller[0];
      const pick = smaller.find((a) => a.size === priorTarget) ?? (steady && cheapest.burst && cheapest.monthly > steady.monthly * 0.85 ? steady : cheapest);
      const saving = cur.monthly - pick.monthly;
      const peaks = (a: Priced) => `peaks on it: CPU about ${r0(a.cpuPeak)}%, memory ${r0(a.ramPeak)}%`;
      const options: Option[] = [{ option: `Keep ${sizeText(cur)}`, monthly: cur.monthly, change: 0, effort: "low", risk: "low", note: peaks(cur) },
        ...smaller.slice(0, 4).map((a) => ({ option: `${sizeText(a)} — ${a.label}`, monthly: a.monthly, change: a.monthly - cur.monthly, effort: "low" as Level,
          risk: (a.burst || lostB(a) ? "medium" : "low") as Level,
          note: [peaks(a), a.burst ? "burstable" : a.size.includes("as_") ? "AMD" : null, lostB(a)].filter(Boolean).join("; "), pick: a === pick }))];
      if (pick.r1) options.push({ option: `${sizeText(pick)} reserved for 1 year`, monthly: pick.r1, change: pick.r1 - cur.monthly, effort: "low", risk: "medium", note: "a 1-year commitment" });
      rightsized = true;
      const months = H.months.slice(-6).map((m) => `${m.month} ${r0(m.cpu)}% / ${r0(m.ram)}%`).join(", ");
      find({ role: "cost", key: "rightsize", severity: saving >= cur.monthly * 0.25 ? "warning" : "info", saving,
        title: `${sizeText(pick)} instead of ${cur.size.replace(/^Standard_/, "")} saves about ${fmtMoney(saving, curr)} a month`,
        evidence: `${loadWhy[0].toUpperCase()}${loadWhy.slice(1)}; list price now ${fmtMoney(cur.monthly, curr)} a month${bill}`,
        action: `Resize once to ${pick.size.replace(/^Standard_/, "")} in a quiet hour.`,
        detail: { target: pick.size,
          why: [loadWhy,
            `each month's peak (busiest 5 minutes / memory): ${months}`,
            H.growth > 0.005 ? `CPU grows about ${r0(H.growth * 100)}% a month: sized for 6 months ahead` : "no growth trend in the history",
            `it needs ${r1(p.vcpuNeed!)} vCPU and ${r1(p.ramNeed!)} GB: the busiest 5 minutes under 75% in 99% of hours and under 95% at the highest, memory's highest point under 85%${p.dataDisks ? `, ${p.dataDisks} data disk(s)` : ""}`,
            `disk ${r0(H.diskMax)}% full: the disks stay as they are`,
            `list prices (pay as you go, ${p.info.location}, ${p.info.os})${bill}`],
          options, hours,
          steps: [`The size is judged on ${H.days} days (since ${fmtDay(H.from)}): a job that runs less often (quarter end, yearly) is not in it — check before resizing.`,
            `Pick a quiet hour: ${hh(quiet.h)} UTC${quiet.users != null ? ` (${quiet.users} users an hour)` : ""}.`,
            `Azure portal → the VM → Size → ${pick.size.replace(/^Standard_/, "")} → Resize. It restarts; if the size is not offered while running, stop (deallocate) it first.`,
            "Check on the server page that every process came back."],
          verify: "After the resize no size change is suggested for 30 days; the nights compare CPU and memory on the new size and the history starts again from the resize." } });
    }
  }
  // 2. the same size, cheaper (AMD / newer generation)
  const same = p.alts.filter((a) => (a.kind === "amd" || a.kind === "newer") && a.vcpu >= cur.vcpu && a.ramGb >= cur.ramGb).sort((a, b) => a.monthly - b.monthly)[0];
  const cheaper = !rightsized && settled && !!H && H.days >= 14 && !!same && same.monthly <= cur.monthly * 0.9;
  if (cheaper) find({ role: "cost", key: "vm-cheaper", severity: "info", saving: cur.monthly - same.monthly,
    title: `The same size as ${same.size.replace(/^Standard_/, "")} costs ${fmtMoney(cur.monthly - same.monthly, curr)} a month less`,
    evidence: `${sizeText(cur)} ${fmtMoney(cur.monthly, curr)} vs ${sizeText(same)} ${fmtMoney(same.monthly, curr)} (list, ${p.info.location})${bill}`,
    action: `Resize to ${same.size.replace(/^Standard_/, "")} in a quiet hour (same vCPUs and memory).`,
    detail: { why: [`same vCPUs and memory, ${same.label}`, `list prices (pay as you go, ${p.info.location}, ${p.info.os})${bill}`],
      options: [{ option: `Keep ${sizeText(cur)}`, monthly: cur.monthly, change: 0, effort: "low", risk: "low" },
        { option: `${sizeText(same)} — ${same.label}`, monthly: same.monthly, change: same.monthly - cur.monthly, effort: "low", risk: lostB(same) ? "medium" : "low", note: lostB(same) ?? "a restart", pick: true }],
      steps: [...(lostB(same) ? [`${cur.size.replace(/^Standard_/, "")} is a "b" size (higher remote-disk throughput): check the disk load in Azure (VM → Metrics → Data disk bandwidth consumed %) stays well under half first.`] : []),
        `Pick a quiet hour: ${hh(quiet.h)} UTC.`, `Azure portal → the VM → Size → ${same.size.replace(/^Standard_/, "")} → Resize (stop / deallocate first if it is not offered).`, "Check the processes came back."],
      verify: "The VM's compute cost per day drops on the Cloud cost page." } });
  // 3. reserve a VM that runs all month: the current size, or the cheaper same size
  const since30 = new Date(Date.now() - 30 * DAY * 1000).toISOString().slice(0, 10);
  const daysBilled = Math.min(30, one<{ n: number }>("SELECT count(DISTINCT day) AS n FROM azure_cost_res_daily WHERE resource=$1 AND cost > 0 AND day > $2", [c.vm, since30])?.n ?? 0);
  const reserve = [cur, ...(same && same.monthly < cur.monthly ? [same] : [])].filter((x) => x.r1).sort((a, b) => a.r1! - b.r1!);
  if (!rightsized && enough && daysBilled >= 28 && reserve.length && reserve[0].r1! < cur.monthly * 0.85) {
    const best = reserve[0];
    const options: Option[] = [{ option: `Pay as you go, ${cur.size.replace(/^Standard_/, "")} (now)`, monthly: cur.monthly, change: 0, effort: "low", risk: "low" }];
    for (const x of reserve) {
      const resize = x !== cur ? `resize to ${x.size.replace(/^Standard_/, "")}, then ` : "";
      options.push({ option: `${resize}reserve ${x.size.replace(/^Standard_/, "")} for 1 year`, monthly: x.r1!, change: x.r1! - cur.monthly, effort: "low", risk: "medium",
        note: [x !== cur ? lostB(x) : null, "paid for the year even if stopped; can be exchanged"].filter(Boolean).join("; "), pick: x === best });
      if (x.r3) options.push({ option: `${resize}reserve ${x.size.replace(/^Standard_/, "")} for 3 years`, monthly: x.r3, change: x.r3 - cur.monthly, effort: "low", risk: "high", note: "3-year commitment" });
    }
    const saving = cur.monthly - best.r1!;
    // with the resize above it, count only what the reservation adds (the page sums the savings)
    const overlap = cheaper && best === same ? cur.monthly - same!.monthly : 0;
    find({ role: "cost", key: "vm-reserve", severity: saving >= cur.monthly * 0.3 ? "warning" : "info", saving: saving - overlap,
      title: `${best === cur ? "A 1-year reservation" : `${best.size.replace(/^Standard_/, "")} reserved for 1 year`} saves about ${fmtMoney(saving, curr)} a month`
        + (overlap ? ` (${fmtMoney(overlap, curr)} of it from the resize above)` : ""),
      evidence: `billed on ${daysBilled} of the last 30 days (it runs all month); pay as you go ${fmtMoney(cur.monthly, curr)} vs ${fmtMoney(best.r1!, curr)} a month reserved (list)${bill}`,
      action: best === cur ? "Buy a 1-year reservation for this size and region." : `Resize to ${best.size.replace(/^Standard_/, "")}, then buy a 1-year reservation for it.`,
      detail: { why: [`billed on ${daysBilled} of the last 30 days`, `a reservation is paid for the whole term: only for a VM that stays on and keeps its size family`, `list prices (${p.info.location}, ${p.info.os})${bill}`],
        options, steps: [...(best !== cur ? [`Resize to ${best.size.replace(/^Standard_/, "")} first, in a quiet hour (${hh(quiet.h)} UTC), and run it a week.`] : []),
          "Settle the size first (no right-size finding open).", `Azure portal → Reservations → Add → Virtual machine → ${p.info.location}, ${best.size} → 1 year → scope: this subscription.`],
        verify: "The VM's compute cost per day drops from the next day on the Cloud cost page." } });
  }
  nightStop(c, cur.spot, find);
  // 5. Premium SSD where the load is light
  for (const d of p.info.disks) {
    const di = resInfo<DiskInfo>(d)?.info;
    if (!di?.sku || !/^premium/i.test(di.sku)) continue;
    if (!c.nonProd && c.cpuP95 >= 30) continue;
    const region = di.location || p.info.location;
    const prem = diskTierAs(di.sku, di.tier, di.sizeGb, "P"), std = diskTierAs(di.sku, di.tier, di.sizeGb, "E");
    const pm = prem ? diskPrice(region, prem, curr) : null, sm = std ? diskPrice(region, std, curr) : null;
    if (pm == null || sm == null || pm - sm < 100) continue;
    const name = d.split("/").pop()!;
    find({ role: "cost", key: `disk-tier:${name}`, severity: "info", saving: pm - sm,
      title: `Disk ${name}: Standard SSD instead of Premium saves about ${fmtMoney(pm - sm, curr)} a month`,
      evidence: `${prem} ${fmtMoney(pm, curr)} vs ${std} ${fmtMoney(sm, curr)} a month (list); ${c.nonProd ? "non-production server" : `light load (CPU under ${r0(c.cpuP95)}%)`}`,
      action: "Change the disk type to Standard SSD while the VM is stopped.",
      detail: { options: [{ option: `Keep Premium SSD ${prem}`, monthly: pm, change: 0, effort: "low", risk: "low" },
        { option: `Standard SSD ${std}`, monthly: sm, change: sm - pm, effort: "medium", risk: c.nonProd ? "low" : "medium", note: "fewer IOPS: fine for light use", pick: true }],
        steps: ["Stop (deallocate) the VM in a quiet hour.", `Azure portal → disk ${name} → Size + performance → Standard SSD → Save.`, "Start the VM; check the processes came back."],
        verify: "The disk's daily cost drops on the Cloud cost page." } });
  }
  return { rightsized, priced: true };
}

/** A non-production VM nearly idle 8 hours a day: stop it then (Azure auto-shutdown + a start schedule). */
function nightStop(c: ServerCtx, spot: number | null, find: Find) {
  const curr = c.currency;
  if (c.nonProd && c.quiet && c.quiet.share < 0.03 && c.computeBill > 0) {
    const daily = c.computeBill * 8 / 24, weekend = c.computeBill * (8 * 5 + 48) / 168;
    const options: Option[] = [{ option: "Run all the time (now)", monthly: c.computeBill, change: 0, effort: "low", risk: "low" },
      { option: `Stop ${hh(c.quiet.start)}–${hh(c.quiet.start + 8)} UTC every day`, monthly: c.computeBill - daily, change: -daily, effort: "low", risk: "low", pick: true },
      { option: `Stop ${hh(c.quiet.start)}–${hh(c.quiet.start + 8)} UTC and all weekend`, monthly: c.computeBill - weekend, change: -weekend, effort: "low", risk: "medium", note: "nobody can test at weekends" }];
    if (spot) options.push({ option: "Spot VM of the same size", monthly: spot, change: spot - c.computeBill, effort: "medium", risk: "high", note: "Azure can evict it at any time: only for throw-away environments" });
    find({ role: "cost", key: "night-stop", severity: "info", saving: daily,
      title: `Stopping it ${hh(c.quiet.start)}–${hh(c.quiet.start + 8)} UTC saves about ${fmtMoney(daily, curr)} a month`,
      evidence: `those 8 hours get ${r1(c.quiet.share * 100)}% of its requests; "${c.name}" looks like a non-production server; compute ${fmtMoney(c.computeBill, curr)} in 30 days`,
      action: "Use Azure auto-shutdown at the quiet hour and a start schedule.",
      detail: { options, steps: [`Azure portal → the VM → Auto-shutdown → ${hh(c.quiet.start)} UTC.`, `Start it at ${hh(c.quiet.start + 8)} UTC with "Start/Stop VMs v2" or an Automation schedule.`, "Tell the team the hours."],
        verify: "The VM's compute cost per day drops by about a third on the Cloud cost page." } });
  }
}

// ---------------- APIs: pin the failures down ----------------
const SECRET_PARAM = /token|key|secret|pass|auth|sig|session|cookie|jwt|code|otp|email|phone/i;
export interface Pinpoint { why: string[]; options: Option[]; steps: string[]; top4xxIp?: { ip: string; n: number } | null }
/** Where an API's failures (last 7 days) concentrate: a client IP, an endpoint, a value in the URL, an hour. */
export function pinpoint(serviceId: number, since: number, minFails = 10, until = nowS() + 60): Pinpoint | null {
  const fails = q<{ ip: string | null; status: number; ep: string | null; path: string | null; hod: number }>(`SELECT r.client_ip AS ip, r.status, e.endpoint AS ep, COALESCE(r.path, e.endpoint) AS path,
      (r.ts/3600)%24 AS hod FROM api_requests r LEFT JOIN api_endpoints e ON e.id=r.ep_id WHERE r.service_id=$1 AND r.ts >= $2 AND r.ts < $3 AND r.status >= 400 AND NOT r.retried ORDER BY r.ts DESC LIMIT 5000`, [serviceId, since, until]);
  if (fails.length < minFails) return null;
  const total = fails.length, e5 = fails.filter((f) => f.status >= 500).length;
  const why: string[] = [], options: Option[] = [], steps: string[] = [];
  const count = <K>(xs: K[]) => { const m = new Map<K, number>(); for (const x of xs) m.set(x, (m.get(x) ?? 0) + 1); return [...m].sort((a, b) => b[1] - a[1]); };
  const codes = count(fails.map((f) => f.status)).slice(0, 4);
  const span = until - since >= 6 * DAY ? `${Math.round((until - since) / DAY)} days` : until - since > DAY + 120 ? `${Math.round((until - since) / 3600)} hours` : "the day";
  why.push(`${total} failed requests in ${span} (5xx ${e5}, 4xx ${total - e5}): ${codes.map(([s, n]) => `${s} ×${n}`).join(", ")}`);
  // a client IP
  const ips = count(fails.map((f) => f.ip ?? "?"));
  let top4xxIp: Pinpoint["top4xxIp"] = null;
  if (ips[0] && ips[0][1] >= Math.max(5, total * 0.4) && ips[0][0] !== "?") {
    const [ip, n] = ips[0];
    const all = one<{ n: number }>("SELECT sum(total) AS n FROM client_stats WHERE service_id=$1 AND ip=$2 AND hour >= $3 AND hour < $4", [serviceId, ip, since, until])?.n ?? 0;
    const own4xx = fails.filter((f) => f.ip === ip && f.status < 500).length;
    why.push(`${r0((n / total) * 100)}% of the failures come from one client, ${ip}: ${n} failed${all ? ` of its ${all} requests (${r0((n / all) * 100)}%)` : ""}`);
    if (own4xx >= n * 0.8) {
      top4xxIp = { ip, n };
      options.push({ option: `Find who runs ${ip}: it sends requests the API rejects (${own4xx} × 4xx) — a client bug, an old app version or a scanner; rate-limit or block it if unknown`, effort: "low", risk: "low", pick: e5 < total * 0.3 });
    } else options.push({ option: `Reproduce the failing calls of ${ip} (their exact URLs are on the API page → Failed requests, filter the IP)`, effort: "low", risk: "low" });
  }
  // an endpoint
  const eps = count(fails.map((f) => f.ep ?? "?"));
  if (eps[0] && eps[0][1] >= total * 0.5 && eps.length > 1) why.push(`${r0((eps[0][1] / total) * 100)}% of the failures are on ${eps[0][0]}`);
  else if (eps.length === 1) why.push(`all on ${eps[0][0]}`);
  // a value in the URL: an id in the path (where the endpoint has :id) or a query parameter
  const vals: string[] = [];
  for (const f of fails) {
    if (!f.path) continue;
    const [p, qs] = f.path.split("?");
    const segs = p.split("/"), norm = normalizeEndpoint(p).split("/");
    segs.forEach((s, i) => { if (norm[i] === ":id" && s && s.length <= 80) vals.push(`${segs[i - 1] || "path"}/${s}`); });
    for (const kv of (qs ?? "").split("&")) { const [k, v] = kv.split("="); if (k && v && v.length <= 80 && !SECRET_PARAM.test(k)) vals.push(`${decodeURIComponentSafe(k)}=${decodeURIComponentSafe(v)}`); }
  }
  const byVal = count(vals);
  const topVal = byVal[0] && byVal[0][1] >= Math.max(5, total * 0.3) ? byVal[0] : null;
  if (topVal) {
    const needle = topVal[0].includes("=") ? topVal[0] : topVal[0].split("/").pop()!;
    const all = one<{ n: number; f: number }>("SELECT count(*) AS n, sum(status >= 400 AND NOT retried) AS f FROM api_requests WHERE service_id=$1 AND ts >= $2 AND ts < $4 AND path LIKE $3",
      [serviceId, since, `%${needle.replace(/[%_]/g, "")}%`, until]);
    const rate = all?.n ? r0(((all.f ?? 0) / all.n) * 100) : null;
    why.push(`${r0((topVal[1] / total) * 100)}% of the failures are for ${maskSecrets(topVal[0])}${rate != null ? ` — ${rate}% of its ${all!.n} requests fail` : ""}`);
    options.push({ option: `Check the backend for ${maskSecrets(topVal[0])}: its data or handling fails (look it up in the backend's error log)`, effort: "low", risk: "low", pick: !options.some((o) => o.pick) });
  }
  // an hour
  const hrs = count(fails.map((f) => f.hod));
  const two = hrs.slice(0, 2).reduce((a, x) => a + x[1], 0);
  if (hrs.length >= 3 && two >= total * 0.6) why.push(`${r0((two / total) * 100)}% of the failures at ${hrs.slice(0, 2).map(([h]) => hh(h)).join(" and ")} UTC`);
  if (options.length && !options.some((o) => o.pick)) options[0].pick = true;
  if (!options.length) options.push({ option: "Open the failed requests on the API page and read the backend's error log for the same minutes", effort: "low", risk: "low", pick: true });
  steps.push("API page → Failed requests: filter by the IP / endpoint above to see the exact URLs and times.",
    "Read the backend's log at those times (Logs on the process page).", "Fix the cause, then watch the failure rate here for a day.");
  return { why, options, steps, top4xxIp };
}
function decodeURIComponentSafe(s: string) { try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; } }

// ---------------- security: new since the previous scan ----------------
export function securityChanges(serverId: number, scan: ScanData | null, find: Find, hosting: Hosting = "unknown") {
  if (!scan || scan.skipped) return;
  const W = where(hosting);
  const prevRow = q<{ data: unknown; ts: number }>("SELECT data, ts FROM ai_scans WHERE server_id=$1 AND ok ORDER BY id DESC LIMIT 2", [serverId])[1];
  if (!prevRow) return;
  let prev: ScanData;
  try { prev = typeof prevRow.data === "string" ? JSON.parse(prevRow.data) : (prevRow.data as ScanData); } catch { return; }
  if (!prev?.ports || prev.skipped) return;
  const when = new Date(Number(prevRow.ts)).toISOString().slice(0, 10);
  const was = new Set(prev.ports.filter((p) => !p.local).map((p) => `${p.proto}/${p.port}`));
  const access = dbAccess(serverId);
  for (const p of scan.ports.filter((x) => !x.local && !was.has(`${x.proto}/${x.port}`))) {
    if (prev.ports.length === 0) break;   // the previous scan could not list ports
    if (limited(access.get(p.port))) continue;   // a database shared on purpose with listed addresses / a private network
    find({ role: "security", key: `new-port:${p.port}`, severity: "warning", title: `New: port ${p.port}/${p.proto} opened to the network${p.proc ? ` (${p.proc})` : ""}`,
      evidence: `not listening on all networks in the scan of ${when}`, action: `Check it is meant to be public; otherwise bind it to 127.0.0.1 or block it in ${W.fw}.`,
      detail: { options: [{ option: `It must be public: allow it only from the addresses that need it (${W.fw})`, effort: "low", risk: "low" },
        { option: "It is internal: bind it to 127.0.0.1 / a private address in its config", effort: "low", risk: "low", pick: true }],
        steps: [`Find the program: sudo ss -tlnp 'sport = :${p.port}'.`, `Change its listen address (or the rule in ${W.fw}), restart it in a quiet hour.`, "Check from outside that the port is closed."],
        verify: "The next scan shows the port on 127.0.0.1 only (or closed)." } });
  }
  const members = (s: ScanData) => new Set(s.groups.flatMap((g) => g.members.split(",").map((m) => `${g.group}:${m.trim()}`)).filter((x) => !x.endsWith(":")));
  const before = members(prev), added = [...members(scan)].filter((m) => !before.has(m));
  const newRoot = scan.uid0.filter((u) => !prev.uid0.includes(u));
  if (added.length || newRoot.length) find({ role: "security", key: "new-admin", severity: "critical",
    title: `New admin account(s): ${[...newRoot.map((u) => `${u} (uid 0)`), ...added.map((m) => m.replace(":", " group: "))].join(", ")}`,
    evidence: `not there in the scan of ${when}`, action: "Confirm who added them and why; remove them if nobody knows.",
    detail: { steps: ["Check who added it: sudo grep -E 'useradd|usermod|gpasswd' /var/log/auth.log* (or journalctl).", "If unknown: lock it (sudo usermod -L <user>), remove it from the group, rotate keys and passwords."],
      verify: "The next scan no longer lists it, or you mark this Done when it is expected." } });
  if (scan.auth && prev.auth && scan.auth.total >= 200 && scan.auth.total >= prev.auth.total * 3) find({ role: "security", key: "auth-jump", severity: "warning",
    title: `Failed SSH logins jumped: ${scan.auth.total} in 24 h (was ${prev.auth.total})`, evidence: scan.auth.ips.slice(0, 3).map(([ip, n]) => `${ip}: ${n}`).join(", "),
    action: `Allow SSH only from known addresses in ${W.fw}; keys only; fail2ban.`,
    detail: { options: [{ option: `Allow port 22 only from your office / VPN addresses (${W.fw})`, effort: "low", risk: "medium", note: "keep a working session open while changing it", pick: true },
      { option: "Install fail2ban (bans an address after failed logins)", effort: "low", risk: "low" }],
      steps: ["Note the addresses you connect from.", W.allowOnly(22), "Open a new SSH session to test before closing the old one."],
      verify: "The next scan's failed logins drop." } });
}

// ---------------- alerts: unreachable at the same time ----------------
/** Servers that went unreachable within 3 minutes of each other: the dashboard lost its own connection (its host,
 *  network or VPN) rather than every server failing at once. */
export function alertBursts(fromS: number, toS: number): { at: number; servers: string[] }[] {
  // "at" is not one of the columns the db layer turns into ms: it stays in seconds here
  const rows = q<{ s: string; at: number }>(`SELECT v.name AS s, a.created_at AS at FROM alerts a JOIN servers v ON v.id=a.server_id
    WHERE a.category='offline' AND a.created_at >= $1 AND a.created_at < $2 ORDER BY a.created_at`, [fromS, toS]);
  const out: { at: number; end: number; servers: string[] }[] = [];
  for (const r of rows) {
    const t = Number(r.at), last = out[out.length - 1];
    if (last && t - last.end <= 180) { last.end = t; if (!last.servers.includes(r.s)) last.servers.push(r.s); } else out.push({ at: t, end: t, servers: [r.s] });
  }
  return out.filter((b) => b.servers.length >= 2).map((b) => ({ at: b.at * 1000, servers: b.servers }));   // at: ms
}

// ---------------- steps for the standard findings (safe order) ----------------
/** Numbered steps and the check for findings whose rule gives only an action: each in the order that cannot lock anyone
 *  out or lose data (allow SSH before a firewall, test sshd_config, snapshot before updates or deletes). */
export function standardDetail(key: string, quiet: string, hosting: Hosting = "unknown"): Detail | null {
  const [k, arg] = [key.split(":")[0], key.slice(key.indexOf(":") + 1)];
  const W = where(hosting);
  const keep = "Keep your current SSH session open until a new one logs in.";
  switch (k) {
    case "port": return { steps: [`See who connects from outside: sudo ss -tn state established '( sport = :${arg} )'.`,
      `Meanwhile allow port ${arg} only from the addresses that need it in ${W.fw}.`,
      "If only apps on this server use it: set its listen address to 127.0.0.1 (MySQL bind-address, PostgreSQL listen_addresses, Redis bind, MongoDB net.bindIp).",
      `Restart it at a quiet hour (${quiet}) and check the apps still connect.`], verify: "The next scan shows the port on 127.0.0.1 only." };
    case "firewall": return { steps: ["First allow SSH: sudo ufw allow OpenSSH (and the other ports that must stay public, e.g. 80, 443).", keep,
      "sudo ufw enable, then open a new SSH session to test.", "sudo ufw status verbose: check the list."], verify: "The next scan shows the firewall active." };
    case "ssh-root": return { steps: ["Check a normal sudo user can log in with its key.", "Set PermitRootLogin prohibit-password (or no) in /etc/ssh/sshd_config.",
      "sudo sshd -t (no output = valid), then sudo systemctl reload ssh.", keep], verify: "The next scan shows root login off." };
    case "ssh-password": return { steps: ["Check every person who logs in has an SSH key in ~/.ssh/authorized_keys.", "Set PasswordAuthentication no in /etc/ssh/sshd_config (and in files under sshd_config.d).",
      "sudo sshd -t, then sudo systemctl reload ssh.", keep], verify: "The next scan shows password login off." };
    case "ssh-bruteforce": return { steps: [W.allowOnly(22, "your office / VPN addresses"), keep,
      "Security page → switch on automatic blocking for this server: an address that keeps guessing is blocked on the SSH port only, for an hour, longer when it comes back."], verify: "The next scan's failed logins drop." };
    case "updates": return { steps: [W.snapshot, `At a quiet hour (${quiet}): sudo apt-get update && sudo apt-get upgrade (security only: sudo unattended-upgrade).`,
      "If a reboot is required, see the reboot steps; check every process came back.", "To keep up: enable unattended security upgrades."], verify: "The next scan shows no pending security updates." };
    case "reboot": return { steps: ["Check everything starts on boot: pm2 save after pm2 startup; systemctl is-enabled for the services.", `Reboot at a quiet hour (${quiet}): sudo reboot.`,
      "Check on the server page that every process came back."], verify: "The next scan no longer finds /var/run/reboot-required." };
    case "cert": return { steps: ["sudo certbot renew --dry-run (or get the new certificate from the provider).", "sudo certbot renew.", "sudo nginx -t && sudo systemctl reload nginx (or apache2ctl configtest && reload)."],
      verify: "The next scan shows the new expiry date." };
    case "disk": case "disk-growth": return { steps: ["Find what is big: the largest folders and files are on the AI insights page (Capacity).", "Free the safe ones first: sudo journalctl --vacuum-size=500M, sudo apt-get clean, old rotated logs.",
      "Delete or move old dumps / backups only after checking they are copied elsewhere.", W.growDisk],
      verify: "Checked every night: this closes under 80% full." };
    case "restarts": return { steps: ["Read its error log around the restarts (Logs on the process page, or pm2 logs <name> --err --lines 200).", "Check memory at the restarts: a max_memory_restart limit restarts it silently.",
      "Fix the cause (crash, leak, limit), then watch the restart count."], verify: "Checked every night: this closes when it stops restarting." };
    case "down": return { steps: ["Read the last lines of its log for why it stopped.", "Start it again (pm2 start / systemctl start).", "If it stops again, keep it stopped and fix the cause first."],
      verify: "The process shows online on the server page." };
    case "units-failed": return { steps: ["systemctl status <unit> and journalctl -u <unit> -n 50 for each.", "Fix and restart it, or if it is not needed: sudo systemctl disable --now <unit>; sudo systemctl reset-failed."],
      verify: "The next scan finds no failed units." };
    case "api-slow": return { steps: ["API page → endpoints sorted by slowest: find the few that make the p95.", "Look at their database queries (indexes), external calls and missing cache.", "Fix one at a time and compare the p95 the next day."],
      verify: "Checked every night: this closes when the p95 is under 2 s." };
    case "rotate-none": case "rotate-pm2": case "rotate-big": return { steps: ["Add the entry shown in the action (check it first with logrotate -d).", "Run it once: sudo logrotate -f <file>.", "Check the next day that the files rotated."],
      verify: "The next scan no longer lists these files as never rotated." };
    case "logs-stale": return { steps: ["For each file: sudo lsof <file> — no output means nothing uses it.", "If it may be needed later, copy it off the server first (or compress it: sudo gzip <file>).",
      "Delete it: sudo rm <file>. A file a program still holds open frees its space only when emptied instead: sudo truncate -s 0 <file>.",
      "If the program writes a new file every day or month, add a nightly cleanup so they do not pile up again: find <folder> -name '*.log' -mtime +30 -delete (in root's crontab)."],
      verify: "The next scan no longer lists these files." };
    case "disk-jump": return { steps: ["Open the list of what grew and find the program that writes it (sudo lsof +D <folder>).", "A log: rotate it. Uploads or dumps: move them off the server or delete old ones.", "Check the folder's size again the next day: sudo du -sh <folder>."],
      verify: "This closes once the disk has not jumped for a week." };
    case "open-deleted": return { steps: [`Restart the program at a quiet hour (${quiet}).`, "If it is a log: rotate it with copytruncate, or let logrotate reload the program after rotating."], verify: "The next scan finds no large deleted file held open." };
    case "big-files": return { steps: ["Check nothing uses it: sudo lsof <file>.", "If it may be needed later, copy it off the server first.", "Delete it: sudo rm <file>."], verify: "The next scan no longer lists these files." };
    case "unused-dirs": return { steps: ["Ask the folder's owner: ls -ld <folder>.", "Keep a copy: sudo tar czf <name>.tar.gz <folder>, and move it off the server.", "Rename the folder for a week to be sure nothing needs it, then delete it."], verify: "The next scan no longer lists these folders." };
    case "unused-procs": return { steps: ["Ask its owner whether it is still needed (a job that runs once a month also looks unused).", "PM2: pm2 stop <name>; after a week without complaints pm2 delete <name> && pm2 save.",
      "tmux: tmux kill-session -t <name>. A service: sudo systemctl disable --now <name>.", "Then remove its folder, its Apache site and its database if nothing else uses them."], verify: "The process is gone from the server page." };
    case "orphan": return { steps: ["Azure portal → the resource group → check nothing in it is still needed.", "A data disk may hold data: take a snapshot of it first (a snapshot costs much less than the disk).",
      "Delete in this order: network card, then public IP, then the disks.", "If the resource group held only the old VM, delete the whole group instead."],
      verify: "The resources' cost stops on the Cloud cost page within two days." };
  }
  return null;
}
