// AI insights: what a system administrator would check on each server, every night.
//
//   1. facts    — worked out by the dashboard from what it already stores (last 7 days) and the daily scan: numbers only
//   2. findings — rules over the facts (no model): each with its evidence, an action and, for cost, an estimated saving.
//                 One row per (server, rule key): Done / Ignore stick while it stays true.
//   3. "Do first" — the local model, one short call over the open findings of all servers: which to do first. Asked only
//                 when they changed; every line must cite a finding, others are dropped. Tokens are counted per month
//                 against a limit. What to do on a server always comes from its findings (rules), never from the model.
import { createHash } from "node:crypto";
import { q, one, run, tx, nowS, retentionHooks } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { vmParents, knownVms } from "../routes/cloud.js";
import { generate, aiSettings, providerReady } from "./providers.js";
import { scanServer, latestScan, serverConfig, type ScanData } from "./scan.js";
import { hourly, capacityDecisions, vmDecisions, pinpoint, securityChanges, standardDetail, oversizedByHistory, where, HOSTING_LABEL, type Detail, type ServerCtx, type Hosting } from "./decide.js";
import { processFindings, storageFindings, topOf, withDiskLists, type Item } from "./storage.js";
import { webAttackFinding, sshPortFinding, dbFacts } from "../sec/findings.js";
import { accessText, dbAccess, limited } from "../sec/dbaccess.js";
import { checksOf, hardeningFindings, rootAppsOf } from "./hardening.js";
import { sizingHistory, resizedAt, rollupHours } from "./history.js";
import { applyChoices, choicesText, chosen } from "./choices.js";
import { prefetchAzure, pruneAzureCache, readParts, partOwner, resInfo, type VmInfo } from "../cloud/prices.js";

export type Role = "security" | "performance" | "capacity" | "cost";
export const ROLES: Role[] = ["security", "performance", "capacity", "cost"];
export type Severity = "critical" | "warning" | "info";
export interface Fact { id: string; text: string }
export interface Finding { role: Role; key: string; severity: Severity; title: string; evidence: string; action: string; saving?: number | null; facts: string[]; detail?: Detail | null }
interface Built { serverId: number; name: string; facts: Record<Role, Fact[]>; findings: Finding[]; hosting?: Hosting }

const DAY = 86400;
const WINDOW_DAYS = 7;
const r0 = (v: number) => Math.round(v);
const r1 = (v: number) => Math.round(v * 10) / 10;
const gb = (kb: number) => r1(kb / 1048576);
const pctile = (xs: number[], p: number) => { if (!xs.length) return 0; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(s.length * p))]; };
const hh = (h: number) => `${String(h).padStart(2, "0")}:00`;
/** amounts in the facts are rounded so a note is asked again only when something really changed */
const money = (v: number, cur: string) => `${v >= 100 ? r0(v) : r1(v)} ${cur}`.trim();

const DB_PORTS: Record<number, string> = { 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached",
  5672: "RabbitMQ", 15672: "RabbitMQ admin", 2375: "Docker API", 2379: "etcd", 8086: "InfluxDB", 5984: "CouchDB", 9042: "Cassandra" };
/** the program each of them runs as; another program on that port is not it (e.g. a Node app on 9200) */
const SVC_PROC: Record<number, RegExp> = { 3306: /^(mysqld|mariadbd)$/, 5432: /^(postgres|postmaster)$/, 6379: /^(redis|valkey)-server$/, 27017: /^mongod$/,
  9200: /^java$/, 11211: /^memcached$/, 5672: /^beam\.smp$/, 15672: /^beam\.smp$/, 2375: /^dockerd$/, 2379: /^etcd$/, 8086: /^influxd$/, 5984: /^beam\.smp$/, 9042: /^java$/ };
const CONTAINER = /^(docker-proxy|rootlessport|conmon|containerd|podman|slirp4netns|pasta)/;
/** The service behind a port open to the network: by its program when known, by the port only when the program is not known. */
const svcName = (p: { port: number; proc: string }) => !DB_PORTS[p.port] ? null : !p.proc || SVC_PROC[p.port]?.test(p.proc) || CONTAINER.test(p.proc) ? DB_PORTS[p.port] : null;

// ---------------- the Azure side, read once per run ----------------
interface AzureCtx { currency: string; month: Map<string, number>; recent: Map<string, number>; parent: Map<string, string>; vms: string[] }
function azureCtx(): AzureCtx {
  const day = (n: number) => new Date(Date.now() - n * DAY * 1000).toISOString().slice(0, 10);
  const month = new Map(q<{ k: string; c: number }>("SELECT resource AS k, sum(cost) AS c FROM azure_cost_res_daily WHERE day >= $1 GROUP BY resource", [day(30)]).map((r) => [r.k, r.c]));
  // Azure cost arrives ~1 day late: "recent" = the 3 days before yesterday
  const recent = new Map(q<{ k: string; c: number }>("SELECT resource AS k, sum(cost) AS c FROM azure_cost_res_daily WHERE day >= $1 AND day <= $2 GROUP BY resource", [day(4), day(2)]).map((r) => [r.k, r.c]));
  const ids = [...month.keys()];
  const currency = one<{ c: string }>("SELECT currency AS c FROM azure_cost_months WHERE currency<>'' ORDER BY month DESC LIMIT 1")?.c ?? "";
  return { currency, month, recent, parent: vmParents(ids), vms: ids.filter((k) => /\/providers\/microsoft\.compute\/virtualmachines\/[^/]+$/.test(k)) };
}
const resName = (id: string) => id.split("/").pop() ?? id;
const resType = (id: string) => /\/disks\//.test(id) ? "disk" : /\/publicipaddresses\//.test(id) ? "public IP" : /\/networkinterfaces\//.test(id) ? "network card"
  : /\/snapshots\//.test(id) ? "snapshot" : "resource";

/** Where a server runs: as set in its insights settings, else an Azure VM when one is linked / matched, else unknown. */
export function hostingOf(serverId: number, az: AzureCtx): Hosting {
  const h = serverConfig(serverId)?.hosting ?? "auto";
  return h === "auto" ? (vmOf(serverId, az) ? "azure" : "unknown") : h;
}

/** The Azure VM of a server: the one set on the page, else the VM named like the server or its host name. */
export function vmOf(serverId: number, az: AzureCtx): string | null {
  const cfg = serverConfig(serverId);
  if (cfg?.hosting === "onprem" || cfg?.hosting === "cloud") return null;   // set as not Azure: never matched by name
  const set = cfg?.azure_vm;
  if (set) return set.toLowerCase();
  const s = one<{ name: string; info: any }>("SELECT name, info FROM servers WHERE id=$1", [serverId]);
  const names = [s?.name, s?.info?.hostname].filter(Boolean).map((x) => String(x).toLowerCase());
  return az.vms.find((v) => names.includes(resName(v))) ?? null;
}

// ---------------- facts + rules for one server ----------------
export function buildServer(serverId: number, az: AzureCtx, lastScan: ScanData | null): Built {
  const scan = withDiskLists(serverId, lastScan);
  const srv = one<{ name: string; info: any }>("SELECT name, info FROM servers WHERE id=$1", [serverId])!;
  const live = manager.get(serverId)?.live;
  const since = nowS() - WINDOW_DAYS * DAY;
  const facts: Record<Role, Fact[]> = { security: [], performance: [], capacity: [], cost: [] };
  const findings: Finding[] = [];
  const fact = (role: Role, text: string) => { const f = { id: `F${facts[role].length + 1}`, text }; facts[role].push(f); return f.id; };
  const find = (f: Omit<Finding, "facts"> & { facts?: string[] }) => findings.push({ ...f, facts: f.facts ?? [] });

  const cores = Number(scan?.info.cores) || Number(live?.cores) || Number(srv.info?.cores) || 0;
  const ramGb = scan?.info.mem_kb ? gb(Number(scan.info.mem_kb)) : Number(live?.ramTotalGb) || 0;

  // ---- load over the last 7 days (5-minute averages) ----
  const m = q<{ hod: number; dn: number; hr: number; cpu: number; cmax: number; ram: number; disk: number }>(
    `SELECT (ts/3600)%24 AS hod, ts/86400 AS dn, ts/3600 AS hr, cpu_sum*1.0/n/10 AS cpu, cpu_max/10.0 AS cmax, ram_sum*1.0/n/10 AS ram, disk_sum*1.0/n/10 AS disk
     FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND n > 0`, [serverId, since]);
  const days = new Set(m.map((x) => x.dn)).size;
  const cpuP95 = pctile(m.map((x) => x.cpu), 0.95), ramP95 = pctile(m.map((x) => x.ram), 0.95);
  const cpuMax = m.reduce((a, x) => Math.max(a, x.cmax ?? x.cpu), 0), cpuAvg = m.length ? m.reduce((a, x) => a + x.cpu, 0) / m.length : 0;
  const ramAvg = m.length ? m.reduce((a, x) => a + x.ram, 0) / m.length : 0;
  const byHod = new Map<number, number[]>();
  for (const x of m) (byHod.get(x.hod) ?? byHod.set(x.hod, []).get(x.hod)!).push(x.cpu);
  const hodAvg = [...byHod].map(([h, xs]) => ({ h, v: xs.reduce((a, b) => a + b, 0) / xs.length })).sort((a, b) => b.v - a.v);
  const busy = hodAvg.slice(0, 2).map((x) => x.h);
  const hot = m.length ? m.filter((x) => x.cpu >= 85).length / m.length : 0;
  const size = `${cores || "?"} vCPU, ${ramGb || "?"} GB RAM`;

  let fCpu = "", fRam = "", fBusy = "";
  if (m.length) {
    fCpu = fact("performance", `CPU over ${days} days: average ${r0(cpuAvg)}%, 95% of the time under ${r0(cpuP95)}%, highest ${r0(cpuMax)}%; over 85% for ${r0(hot * 100)}% of the time (${size})`);
    fRam = fact("performance", `Memory: average ${r0(ramAvg)}%, 95% of the time under ${r0(ramP95)}% of ${ramGb || "?"} GB`);
    if (hodAvg.length) fBusy = fact("performance", `Busiest hours (UTC): ${busy.map((h) => `${hh(h)} avg CPU ${r0(hodAvg.find((x) => x.h === h)!.v)}%`).join(", ")}`);
  } else {
    fact("performance", "No CPU / memory history stored for the last 7 days (server offline or just added)");
  }

  // ---- processes (the dashboard's monitored ones; the scan's whole-server top list) ----
  const procs = q<{ id: number; name: string; kind: string; status: string; monitored: number; cpu: number; cpu_max: number; mem: number; rs: number }>(
    `SELECT p.id, p.display_name AS name, p.kind, p.status, p.monitored, avg(m.cpu_sum*1.0/m.n)/10 AS cpu, max(m.cpu_sum*1.0/m.n)/10 AS cpu_max,
            avg(m.mem_sum*1.0/m.n) AS mem, max(m.restarts) - min(m.restarts) AS rs
     FROM processes p JOIN process_metrics_5m m ON m.process_id = p.id
     WHERE p.server_id=$1 AND NOT p.hidden AND m.ts >= $2 AND m.n > 0 GROUP BY p.id`, [serverId, since]);
  let busyProc = "";
  if (busy.length) {
    const top = q<{ name: string; cpu: number }>(
      `SELECT p.display_name AS name, avg(m.cpu_sum*1.0/m.n)/10 AS cpu FROM processes p JOIN process_metrics_5m m ON m.process_id = p.id
       WHERE p.server_id=$1 AND NOT p.hidden AND m.ts >= $2 AND m.n > 0 AND (m.ts/3600)%24 IN (${busy.map(Number).join(",")})
       GROUP BY p.id ORDER BY cpu DESC LIMIT 3`, [serverId, since]).filter((x) => x.cpu >= 1);
    if (top.length) busyProc = fact("performance", `Processes using most CPU in the busiest hours: ${top.map((x) => `${x.name} ${r0(x.cpu)}%`).join(", ")}`);
  }
  if (scan?.topCpu.length) {
    const top = scan.topCpu.filter((p) => p.cpu >= 1).slice(0, 5);
    if (top.length) fact("performance", `Whole server, average CPU of each process over its run time (100% = one core): ${top.map((p) => `${p.name} ${p.cpu}% (${p.user}, up ${r0(p.ageS / DAY)} d)`).join(", ")}`);
  }
  const topMem = scan?.mem?.length ? scan.mem.slice(0, 5).map((g) => ({ name: g.count > 1 ? `${g.name} ×${g.count}` : g.name, rssMb: Math.round(g.kb / 1024) }))
    : scan?.topMem.slice(0, 5) ?? [];
  const fMem = topMem.length ? fact("performance", `Memory by program: ${topMem.map((p) => `${p.name} ${p.rssMb} MB`).join(", ")}`) : "";

  if (m.length && days >= 2 && cpuP95 >= 85) find({ role: "performance", key: "cpu-high", severity: cpuP95 >= 95 ? "critical" : "warning",
    title: `CPU is high (95% of the time under ${r0(cpuP95)}%)`, evidence: `Busiest ${busy.map(hh).join(", ")} UTC${busyProc ? "; " + facts.performance.find((f) => f.id === busyProc)!.text.split(": ")[1] : ""}`,
    action: "Find what runs in the busy hours: move batch / cron jobs to quiet hours, limit the busiest process's workers, or add CPU.", facts: [fCpu, fBusy, busyProc].filter(Boolean) });
  if (m.length && days >= 2 && ramP95 >= 90) find({ role: "performance", key: "ram-high", severity: ramP95 >= 97 ? "critical" : "warning",
    title: `Memory nearly full (95% of the time under ${r0(ramP95)}%)`, evidence: topMem.length ? `Largest: ${topMem.slice(0, 3).map((p) => `${p.name} ${p.rssMb} MB`).join(", ")}` : `${ramGb} GB RAM`,
    action: "Check the largest processes for leaks or too many workers; restart or limit them, or add memory.", facts: [fRam, fMem].filter(Boolean) });
  for (const p of procs) {
    if (p.rs >= 3) {
      const id = fact("performance", `${p.name} (${p.kind}) restarted ${p.rs} times in ${WINDOW_DAYS} days`);
      find({ role: "performance", key: `restarts:${p.id}`, severity: p.rs >= 20 ? "critical" : "warning", title: `${p.name} restarted ${p.rs} times`,
        evidence: `${p.rs} restarts in ${WINDOW_DAYS} days, average CPU ${r0(p.cpu)}%, memory ${r0(p.mem)} MB`, action: "Read its error log around the restarts (crash, out of memory, a memory limit that restarts it).", facts: [id] });
    }
    if (p.monitored && (p.status === "failed" || p.status === "stopped")) {
      const id = fact("performance", `${p.name} (${p.kind}) is ${p.status}`);
      find({ role: "performance", key: `down:${p.id}`, severity: "critical", title: `${p.name} is ${p.status}`, evidence: `Monitored ${p.kind} process, status ${p.status}`,
        action: "Start it again and read its log for why it stopped.", facts: [id] });
    }
  }
  if (scan?.failed.length) {
    const id = fact("performance", `Failed systemd units: ${scan.failed.slice(0, 8).join(", ")}`);
    find({ role: "performance", key: "units-failed", severity: "warning", title: `${scan.failed.length} systemd unit(s) failed`, evidence: scan.failed.slice(0, 5).join(", "),
      action: "Check them with systemctl status; fix or disable the ones not needed.", facts: [id] });
  }

  // ---- APIs on this server: errors, slowness, and whether they fail when the server is loaded ----
  const svcs = q<{ id: number; name: string }>("SELECT id, name FROM omn_services WHERE server_id=$1 AND enabled AND NOT deleting", [serverId]);
  const hotHours = new Set(q<{ h: number }>(`SELECT ts/3600 AS h FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND n > 0 GROUP BY 1
    HAVING avg(cpu_sum*1.0/n)/10 >= 80 OR avg(ram_sum*1.0/n)/10 >= 90`, [serverId, since]).map((x) => x.h));
  for (const s of svcs) {
    const hours = q<{ h: number; tot: number; e5: number; e4: number; p95: number | null }>(
      "SELECT bucket/3600 AS h, sum(total) AS tot, sum(err_5xx) AS e5, sum(err_4xx) AS e4, max(p95_ms) AS p95 FROM api_stats WHERE service_id=$1 AND bucket >= $2 GROUP BY 1", [s.id, since]);
    const tot = hours.reduce((a, x) => a + x.tot, 0);
    if (tot < 100) continue;
    const e5 = hours.reduce((a, x) => a + x.e5, 0), e4 = hours.reduce((a, x) => a + x.e4, 0);
    const lat = one<{ p: number | null }>("SELECT sum(p95_ms*total)*1.0/NULLIF(sum(CASE WHEN p95_ms IS NOT NULL THEN total END),0) AS p FROM api_stats WHERE service_id=$1 AND bucket >= $2", [s.id, since])?.p ?? null;
    const hotT = hours.filter((x) => hotHours.has(x.h)), hotTot = hotT.reduce((a, x) => a + x.tot, 0), hotE5 = hotT.reduce((a, x) => a + x.e5, 0);
    const rate = (e5 / tot) * 100, hotRate = hotTot ? (hotE5 / hotTot) * 100 : 0, calmRate = tot - hotTot ? ((e5 - hotE5) / (tot - hotTot)) * 100 : 0;
    const pin = e5 + e4 >= 10 ? pinpoint(s.id, since) : null;
    const id = fact("performance", `API ${s.name}: ${tot} requests in ${WINDOW_DAYS} days, server errors (5xx) ${r1(rate)}%, client errors (4xx) ${r1((e4 / tot) * 100)}%`
      + `${lat != null ? `, typical slowest (p95) ${r0(lat)} ms` : ""}${hotTot ? `; 5xx ${r1(hotRate)}% in hours with CPU ≥ 80% or memory ≥ 90% vs ${r1(calmRate)}% otherwise` : ""}`);
    if (hotTot >= 50 && hotRate >= 2 && hotRate >= calmRate * 2)
      find({ role: "performance", key: `api-load:${s.id}`, severity: hotRate >= 10 ? "critical" : "warning", title: `${s.name} fails when the server is busy`,
        evidence: `5xx ${r1(hotRate)}% in loaded hours vs ${r1(calmRate)}% otherwise (${hotE5} failures)`,
        action: "The failures follow the load: reduce what runs in those hours (see CPU / memory) or give the API more capacity.", facts: [id, fCpu].filter(Boolean),
        detail: pin ? { why: [`5xx ${r1(hotRate)}% in hours with CPU ≥ 80% or memory ≥ 90% vs ${r1(calmRate)}% otherwise`, ...pin.why], options: pin.options, steps: pin.steps,
          verify: "Checked every night: this closes when the 5xx rate in loaded hours is back near the rest of the day." } : null });
    else if (rate >= 1 && e5 >= 20)
      find({ role: "performance", key: `api-5xx:${s.id}`, severity: rate >= 5 ? "critical" : "warning", title: `${s.name}: ${r1(rate)}% server errors`,
        evidence: `${e5} of ${tot} requests answered 5xx in ${WINDOW_DAYS} days, not tied to server load${pin?.why[1] ? `; ${pin.why[1]}` : ""}`, action: "Look at the failed requests on the API page and its error log: the cause is in the application, not the server size.", facts: [id],
        detail: pin ? { why: pin.why, options: pin.options, steps: pin.steps, verify: "Checked every night: this closes when 5xx stays under 1%." } : null });
    // client errors (4xx) that concentrate on one client or one value: a client bug, an old app, a scanner, or data missing for one id
    if (pin && e4 >= 50 && (e4 / tot) >= 0.05 && pin.why.length > 1 && !findings.some((f) => f.key === `api-5xx:${s.id}`))
      find({ role: "performance", key: `api-4xx:${s.id}`, severity: "info", title: `${s.name}: ${r1((e4 / tot) * 100)}% of requests rejected (4xx)${pin.top4xxIp ? `, mostly from ${pin.top4xxIp.ip}` : ""}`,
        evidence: pin.why.slice(1).join("; "), action: pin.options.find((o) => o.pick)?.option ?? pin.options[0].option, facts: [id],
        detail: { why: pin.why, options: pin.options, steps: pin.steps, verify: "Checked every night: this closes when 4xx falls under 5% of requests." } });
    if (lat != null && lat >= 2000)
      find({ role: "performance", key: `api-slow:${s.id}`, severity: lat >= 5000 ? "warning" : "info", title: `${s.name} is slow (p95 ${r1(lat / 1000)} s)`,
        evidence: `typical slowest 5% of requests take ${r0(lat)} ms`, action: "Check its slowest endpoints on the API page (queries, external calls, missing cache).", facts: [id] });
  }

  // ---- users (client IPs in the server's access logs) ----
  const logIds = q<{ id: number }>("SELECT id FROM log_sources WHERE server_id=$1", [serverId]).map((x) => Number(x.id));
  let fUsers = "", peakUsers = 0, quietShare: number | null = null, quietStart = 0;
  if (logIds.length) {
    const L = logIds.join(",");
    const perDay = q<{ u: number }>(`SELECT count(DISTINCT ip) AS u FROM client_stats WHERE service_id=0 AND log_id IN (${L}) AND hour >= $1 GROUP BY hour/86400`, [since]).map((x) => x.u);
    const peak = one<{ hour: number; u: number }>(`SELECT hour, count(DISTINCT ip) AS u FROM client_stats WHERE service_id=0 AND log_id IN (${L}) AND hour >= $1 GROUP BY hour ORDER BY u DESC LIMIT 1`, [since]);
    const hodU = q<{ hod: number; u: number }>(`SELECT (hour/3600)%24 AS hod, avg(u) AS u FROM (SELECT hour, count(DISTINCT ip) AS u FROM client_stats
      WHERE service_id=0 AND log_id IN (${L}) AND hour >= $1 GROUP BY hour) GROUP BY 1 ORDER BY 2 DESC`, [since]);
    const req = q<{ hod: number; r: number }>(`SELECT (bucket/3600)%24 AS hod, sum(total) AS r FROM access_log_stats WHERE log_id IN (${L}) AND bucket >= $1 GROUP BY 1`, [since]);
    const reqTot = req.reduce((a, x) => a + x.r, 0);
    if (perDay.length) {
      peakUsers = peak?.u ?? 0;
      fUsers = fact("capacity", `Users (distinct client IPs): ${r0(perDay.reduce((a, b) => a + b, 0) / perDay.length)} a day on average, most ${Math.max(...perDay)};`
        + ` peak ${peakUsers} in one hour; usually busiest ${hodU[0] ? hh(hodU[0].hod) : "?"} UTC; ${r0(reqTot / Math.max(1, days || WINDOW_DAYS))} requests a day`);
    }
    if (reqTot > 0) {
      // the quietest 8 hours in a row (UTC): could the server be stopped then?
      const by = new Map(req.map((x) => [x.hod, x.r]));
      let best = Infinity;
      for (let h = 0; h < 24; h++) { let s = 0; for (let k = 0; k < 8; k++) s += by.get((h + k) % 24) ?? 0; if (s < best) { best = s; quietStart = h; } }
      quietShare = best / reqTot;
    }
  }
  if (!fUsers) fact("capacity", "No access log tailed on this server: user numbers unknown");

  // ---- capacity: oversized? disks ----
  fact("capacity", `Size ${size}; CPU 95% of the time under ${r0(cpuP95)}%, highest 1-hour average ${r0(hodAvg[0]?.v ?? 0)}%; memory 95% of the time under ${r0(ramP95)}%`);
  const vm = vmOf(serverId, az), own = vm ? az.month.get(vm) ?? 0 : 0;
  const hosting = hostingOf(serverId, az);
  // "larger than its load needs" only on months of history (since the VM's last resize), never on one week
  const hist = sizingHistory(serverId, vm ? resizedAt(vm) ?? 0 : 0);
  const oversized = cores >= 2 && oversizedByHistory(hist);
  const ctx: ServerCtx = { serverId, name: srv.name, cores, ramGb, days, hosting, m, cpuP95, ramP95, cpuAvg, cpuMax, logIds, vm, computeBill: own, currency: az.currency || "USD",
    quiet: quietShare != null ? { share: quietShare, start: quietStart } : null, nonProd: /dev|test|stag|uat|qa|demo/i.test(srv.name), since };
  const hours = m.length ? hourly(ctx) : [];
  capacityDecisions(ctx, hours, find, fact);
  if (findings.some((f) => f.key === "peak-tight")) for (let i = findings.length - 1; i >= 0; i--) if (findings[i].key === "cpu-high" || findings[i].key === "ram-high") findings.splice(i, 1);
  const dec = vm && az.month.has(vm) ? vmDecisions(ctx, hours, find) : { rightsized: false, priced: false };
  if (oversized && !dec.priced) find({ role: "capacity", key: "oversized", severity: "info", title: "Larger than its load needs",
    evidence: `over ${hist!.days} days: the busiest 5 minutes under ${r0(hist!.busyP95)}% in 95% of hours (highest ${r0(hist!.busyMax)}%), memory at most ${r0(hist!.ramMax)}% (${size})${peakUsers ? `, peak ${peakUsers} users an hour` : ""}`,
    action: `About half the size (${Math.max(1, cores / 2)} vCPU) would still leave room for peaks. Resize in a quiet hour after checking monthly peaks.`, facts: [facts.capacity[facts.capacity.length - 1].id, fUsers].filter(Boolean) });

  for (const d of scan?.df ?? []) {
    if (!d.sizeKb) continue;
    const pct = (d.usedKb / d.sizeKb) * 100;
    const id = fact("capacity", `Disk ${d.mount}: ${r0(pct)}% used (${gb(d.usedKb)} of ${gb(d.sizeKb)} GB), inodes ${d.inodePct}%`);
    if (pct >= 80) find({ role: "capacity", key: `disk:${d.mount}`, severity: pct >= 90 ? "critical" : "warning", title: `Disk ${d.mount} is ${r0(pct)}% full`,
      evidence: `${gb(d.usedKb)} of ${gb(d.sizeKb)} GB used`, action: "Free space (old logs, backups, large files below) or grow the disk.", facts: [id] });
    if (d.inodePct >= 90) find({ role: "capacity", key: `inodes:${d.mount}`, severity: "critical", title: `Disk ${d.mount} is out of file entries (${d.inodePct}% inodes)`,
      evidence: `${d.inodePct}% of inodes used`, action: "Delete the many small files (cache, session or mail queue folders).", facts: [id] });
  }
  // growth of the dashboard's disk figure over the week → days until full
  const perDayDisk = [...m.reduce((mp, x) => mp.set(x.dn, [...(mp.get(x.dn) ?? []), x.disk]), new Map<number, number[]>())]
    .map(([dn, xs]) => [dn, xs.reduce((a, b) => a + b, 0) / xs.length] as const).sort((a, b) => a[0] - b[0]);
  if (perDayDisk.length >= 4) {
    const n = perDayDisk.length, mx = perDayDisk.reduce((a, x) => a + x[0], 0) / n, my = perDayDisk.reduce((a, x) => a + x[1], 0) / n;
    const slope = perDayDisk.reduce((a, x) => a + (x[0] - mx) * (x[1] - my), 0) / Math.max(1e-9, perDayDisk.reduce((a, x) => a + (x[0] - mx) ** 2, 0));
    const last = perDayDisk[n - 1][1];
    if (slope > 0.05) {
      const daysLeft = (100 - last) / slope;
      const id = fact("capacity", `Disk use grows ${r1(slope)}% a day (now ${r0(last)}%): full in about ${r0(daysLeft)} days`);
      if (daysLeft < 30) find({ role: "capacity", key: "disk-growth", severity: daysLeft < 10 ? "critical" : "warning", title: `Disk full in about ${r0(daysLeft)} days`,
        evidence: `+${r1(slope)}% a day, now ${r0(last)}%`, action: "Find what grows (largest folders below) and rotate / move it, or grow the disk.", facts: [id] });
    }
  }
  if (scan?.du.length) fact("capacity", `Largest folders: ${scan.du.filter((x) => !["/var", "/home", "/opt", "/srv", "/tmp", "/root", "/usr/local"].includes(x.path) || x.kb > 1048576)
    .slice(0, 6).map((x) => `${x.path} ${gb(x.kb)} GB`).join(", ")}`);
  if (scan?.oldLogs && scan.oldLogs.kb > 1048576) {
    const id = fact("capacity", `Rotated / compressed old logs in /var/log: ${scan.oldLogs.count} files, ${gb(scan.oldLogs.kb)} GB`);
    find({ role: "capacity", key: "old-logs", severity: scan.oldLogs.kb > 10 * 1048576 ? "warning" : "info", title: `${gb(scan.oldLogs.kb)} GB of old logs`,
      evidence: `${scan.oldLogs.count} rotated files in /var/log`, action: "Keep fewer rotations (logrotate rotate / maxage) or move them to cheap storage.", facts: [id] });
  }
  logRotation(scan, fact, find);
  const staleLogs = new Set((scan?.rotate ?? []).filter(isStaleLog).map((r) => r.path));   // already in the "old logs to delete" finding
  if (scan?.busy?.length) fact("capacity", `Skipped in the last scan because the server was busy: ${scan.busy.join(", ")}`);
  const big = scan?.big ?? [];
  if (big.length) fact("capacity", `Largest files: ${big.slice(0, 6).map((b) => `${b.path} ${gb(b.kb)} GB (changed ${new Date(b.mtime * 1000).toISOString().slice(0, 10)})`).join(", ")}`);
  storageFindings(serverId, scan, staleLogs, (t) => fact("capacity", t), find);
  processFindings(serverId, (t) => fact("capacity", t), find);
  if (scan && Number(scan.info.swap_kb) > 0) {
    const used = 1 - Number(scan.info.swap_free_kb) / Number(scan.info.swap_kb);
    if (used >= 0.5) {
      const id = fact("capacity", `Swap ${r0(used * 100)}% used of ${gb(Number(scan.info.swap_kb))} GB`);
      find({ role: "capacity", key: "swap", severity: "warning", title: `Swap ${r0(used * 100)}% used`, evidence: `${gb(Number(scan.info.swap_kb))} GB swap`,
        action: "The server ran out of memory at some point: check the largest processes or add memory.", facts: [id, fMem].filter(Boolean) });
    }
  }

  // ---- cost (Azure) ----
  if (vm && az.month.has(vm)) {
    const parts = [...az.parent].filter(([, p]) => p === vm).map(([k]) => k);
    const partsCost = parts.reduce((a, k) => a + (az.month.get(k) ?? 0), 0);
    const id = fact("cost", `Azure VM ${resName(vm)}: ${money(own + partsCost, az.currency)} in the last 30 days (compute ${money(own, az.currency)}, disks / network / IP ${money(partsCost, az.currency)})`);
    const users = facts.capacity.find((f) => f.id === fUsers);
    if (users) fact("cost", users.text);
    if (oversized && own > 0 && !dec.priced) find({ role: "cost", key: "rightsize", severity: "warning", title: `Half the VM size saves about ${money(own * 0.5, az.currency)} a month`, saving: own * 0.5,
      evidence: `CPU 95% of the time under ${r0(cpuP95)}%, memory under ${r0(ramP95)}% on ${size}; compute costs ${money(own, az.currency)} a month`,
      action: "Resize to the next smaller size in the same family (price scales with vCPUs) in a quiet hour.", facts: [id, facts.capacity.find((f) => f.text.startsWith("Size"))!.id] });
    for (const f of findings) if (f.role === "cost" && !f.facts.length) f.facts = [id];
  } else {
    fact("cost", hosting === "onprem" ? "On-premises server: no cloud bill" : hosting === "cloud" ? "Hosted at another cloud provider: its bill is not on this dashboard"
      : az.vms.length ? "Not linked to an Azure VM: no cloud bill for it here" : "No cloud cost data");
  }

  // ---- security (daily scan) ----
  const W = where(hosting);
  fact("security", `Hosting: ${HOSTING_LABEL[hosting]}`);
  if (!scan) fact("security", "No daily scan yet: security checks need it");
  else if (scan.skipped) fact("security", `The last scan was skipped: ${scan.skipped}`);
  else {
    const root = scan.info.root === "yes";
    const pub = scan.ports.filter((p) => !p.local);
    const id = fact("security", `Ports open to the network: ${pub.length ? [...new Map(pub.map((p) => [`${p.proto}/${p.port}`, p])).values()].slice(0, 20).map((p) => `${p.port}/${p.proto}${p.proc ? ` ${p.proc}` : ""}`).join(", ") : "none"}`);
    const access = dbAccess(serverId);
    for (const p of pub) {
      const svc = svcName(p);
      if (!svc || findings.some((f) => f.key === `port:${p.port}`)) continue;
      // shared on purpose (the firewall or the database itself lets in only listed addresses / a private network): a fact, not a finding
      const a = access.get(p.port);
      if (limited(a)) { fact("security", `${svc} port ${p.port}: ${accessText(a)}`); continue; }
      find({ role: "security", key: `port:${p.port}`, severity: "critical", title: `${svc} port ${p.port} listens on all networks`,
        evidence: `${p.proc || svc} on ${p.addr}:${p.port}`, action: `Bind it to 127.0.0.1 (or a private address) in its config, and block ${p.port} in the host firewall / ${W.fw}.`, facts: [id] });
    }
    const fwOn = /^active/i.test(scan.fw.ufw ?? "") || /running/i.test(scan.fw.firewalld ?? "") || Number(scan.fw.nft_rules) > 0 || Number(scan.fw.iptables_rules) > 0;
    const fwId = fact("security", `Host firewall: ${Object.entries(scan.fw).map(([k, v]) => `${k} ${v || "?"}`).join(", ") || "none found"}`);
    if (!fwOn && pub.length && root) find({ role: "security", key: "firewall", severity: "warning", title: "No host firewall active",
      evidence: `${pub.length} port(s) listen on all networks`, action: `Enable ufw (or firewalld) allowing only the ports that must be public, or confirm ${W.fw} blocks the rest.`, facts: [fwId, id] });
    if (Object.keys(scan.sshd).length) {
      const sid = fact("security", `SSH: root login ${scan.sshd.permitrootlogin ?? "?"}, password login ${scan.sshd.passwordauthentication ?? "?"}, port ${scan.sshd.port ?? "?"}`);
      if (scan.sshd.permitrootlogin === "yes") find({ role: "security", key: "ssh-root", severity: "warning", title: "SSH allows root login", evidence: "PermitRootLogin yes",
        action: "Set PermitRootLogin no (or prohibit-password) in /etc/ssh/sshd_config and reload sshd.", facts: [sid] });
      if (scan.sshd.passwordauthentication === "yes") find({ role: "security", key: "ssh-password", severity: (scan.auth?.total ?? 0) >= 500 ? "critical" : "warning",
        title: "SSH accepts passwords", evidence: `PasswordAuthentication yes${scan.auth?.total ? `; ${scan.auth.total} failed logins in 24 h` : ""}`,
        action: "Use SSH keys only: PasswordAuthentication no, then reload sshd (keep a working key session open while testing).", facts: [sid] });
    // passwords kept on purpose (ai/choices.ts): the advice below does not ask for keys only
    } else if (!root) fact("security", "SSH settings not readable without sudo");
    if (scan.auth) {
      const aid = fact("security", `Failed SSH logins in 24 h: ${scan.auth.total}${scan.auth.ips.length ? `; most from ${scan.auth.ips.slice(0, 3).map(([ip, n]) => `${ip} (${n})`).join(", ")}` : ""}`);
      if (scan.auth.total >= 200) find({ role: "security", key: "ssh-bruteforce", severity: "warning", title: `${scan.auth.total} failed SSH logins in 24 h`,
        evidence: scan.auth.ips.slice(0, 3).map(([ip, n]) => `${ip}: ${n}`).join(", "), action: `Switch on automatic blocking for this server (Security page), allow SSH only from known addresses (${W.fw})${chosen("ssh-password") ? "" : ", use keys only"}.`, facts: [aid] });
    }
    if (scan.upd) {
      const uid = fact("security", `Pending package updates: ${scan.upd.total}, of them security: ${scan.upd.security}${scan.info.reboot_required ? "; a reboot is required" : ""}`);
      if (scan.upd.security > 0) find({ role: "security", key: "updates", severity: scan.upd.security >= 20 ? "critical" : "warning", title: `${scan.upd.security} security update(s) not installed`,
        evidence: `${scan.upd.total} updates pending (${scan.upd.mgr})`, action: "Install the security updates in a quiet hour (or enable unattended security upgrades).", facts: [uid] });
      if (scan.info.reboot_required) find({ role: "security", key: "reboot", severity: "info", title: "Reboot required", evidence: "/var/run/reboot-required exists",
        action: "Reboot in a quiet hour so the installed kernel / library fixes take effect.", facts: [uid] });
    }
    for (const c of scan.certs) {
      const left = Math.floor((c.end - nowS()) / DAY);
      const cid = fact("security", `Certificate ${c.file} (${c.subject})${c.sites ? `, used by the enabled site(s) ${c.sites},` : ""} expires in ${left} days`);
      if (left < 30) find({ role: "security", key: `cert:${c.file}`, severity: left < 14 ? "critical" : "warning", title: left < 0 ? `Certificate expired ${-left} days ago` : `Certificate expires in ${left} days`,
        evidence: `${c.subject} — ${c.file}${c.sites ? ` — site(s): ${c.sites}` : ""}`, action: "Renew it (certbot renew, or the provider's new certificate) and reload the web server.", facts: [cid] });
    }
    if (scan.uid0.length) {
      const uid = fact("security", `Accounts with root rights (uid 0) besides root: ${scan.uid0.join(", ")}`);
      find({ role: "security", key: "uid0", severity: "critical", title: `Extra root account(s): ${scan.uid0.join(", ")}`, evidence: "uid 0 in /etc/passwd",
        action: "Check who created them; remove or give them a normal uid.", facts: [uid] });
    }
    securityChanges(serverId, scan, find, hosting);
    // the hardening checklist: each measure not in place, with its fix (ai/hardening.ts)
    hardeningFindings(checksOf(scan, rootAppsOf(serverId)), (t) => fact("security", t), find);
    if (scan.groups.length) fact("security", `Admin groups: ${scan.groups.map((g) => `${g.group}: ${g.members}`).join("; ")}`);
    if (!root) find({ role: "security", key: "scan-sudo", severity: "info", title: "Some checks need sudo", evidence: "the scan ran without root: process names of ports, SSH settings and logins may be missing",
      action: "Allow the monitoring user sudo (as for the probe) to complete the security checks.", facts: [id] });
  }

  // attacks seen in the web-server logs (last 7 days)
  webAttackFinding(serverId, (t) => fact("security", t), find);
  sshPortFinding(serverId, scan, hosting, (t) => fact("security", t), find);
  dbFacts(serverId, (t) => fact("security", t));

  // steps in a safe order for the findings whose rule gives only an action
  const q0 = hours.length ? [...hours].sort((x, y) => (x.users ?? x.cpu) - (y.users ?? y.cpu))[0] : null;
  const quietTxt = q0 ? `${hh(q0.h)} UTC` : "a quiet hour";
  for (const f of findings) {
    const std = !f.detail || !(f.detail.steps || f.detail.options) ? standardDetail(f.key, quietTxt, hosting) : null;
    if (std) f.detail = { ...std, ...f.detail };
  }
  return { serverId, name: srv.name, facts, findings, hosting };
}

/** A log file nothing has written for this long is finished: it needs deleting (or archiving), not rotation. */
const STALE_LOG_DAYS = 30;
const isStaleLog = (r: { mtime: number }) => r.mtime > 0 && r.mtime < nowS() - STALE_LOG_DAYS * DAY;

/** Log files over 100 MB: the ones still written that are never rotated (or rotated but still huge), with the exact files
 *  and a ready logrotate entry; and the ones nothing has written for 30+ days, which need deleting instead. */
function logRotation(scan: ScanData | null, fact: (role: Role, text: string) => string, find: (f: Omit<Finding, "facts"> & { facts?: string[] }) => void) {
  const all = scan?.rotate ?? [];
  if (!all.length) return;
  const size = (kb: number) => (kb >= 1048576 ? `${gb(kb)} GB` : `${Math.round(kb / 1024)} MB`);
  const items = (rs: typeof all): Item[] => rs.map((r) => ({ name: r.path, kb: r.kb, at: r.mtime }));
  const day = (t: number) => new Date(t * 1000).toISOString().slice(0, 10);
  const id = fact("capacity", `Log files over 100 MB: ${all.slice(0, 8).map((r) => `${r.path} ${size(r.kb)} (rotated by: ${r.by}; last written ${day(r.mtime)})`).join(", ")}`);
  const old = all.filter(isStaleLog);
  if (old.length) {
    const total = old.reduce((a, r) => a + r.kb, 0);
    const newest = Math.max(...old.map((r) => r.mtime));
    find({ role: "capacity", key: "logs-stale", severity: total >= 5 * 1048576 ? "warning" : "info",
      title: `${old.length} old log file(s) to delete (${size(total)}): not written for ${Math.floor((nowS() - newest) / DAY)}+ days`,
      evidence: topOf(items(old)),
      action: "Delete them: nothing writes them any more. Check first that no program holds them open (sudo lsof <file>).",
      facts: [id], detail: { items: items(old) } });
  }
  const rot = all.filter((r) => !isStaleLog(r));
  const none = rot.filter((r) => r.by === "none" && !r.path.includes("/.pm2/logs/"));
  if (none.length) {
    const total = none.reduce((a, r) => a + r.kb, 0);
    // one pattern per folder and extension (app/*.log, app/*.err), a single file by its name; quoted when it has spaces
    const groups = new Map<string, typeof none>();
    for (const r of none) {
      const name = r.path.slice(r.path.lastIndexOf("/") + 1), dot = name.lastIndexOf(".");
      const k = `${r.path.slice(0, r.path.lastIndexOf("/")) || ""}/*${dot > 0 ? name.slice(dot) : ""}`;
      (groups.get(k) ?? groups.set(k, []).get(k)!).push(r);
    }
    const quote = (x: string) => (/\s/.test(x) ? `"${x}"` : x);
    const paths = [...groups].slice(0, 6).map(([k, fs]) => quote(fs.length === 1 ? fs[0].path : k));
    find({ role: "capacity", key: "rotate-none", severity: total >= 5 * 1048576 ? "warning" : "info",
      title: `${none.length} log file(s) need rotation (${size(total)}): still written, never rotated`,
      evidence: topOf(items(none)), detail: { items: items(none) },
      action: `Add /etc/logrotate.d/app-logs with:\n${paths.join(" ")} {\n  daily\n  rotate 7\n  maxsize 200M\n  compress\n  delaycompress\n  missingok\n  notifempty\n  copytruncate\n}\nCheck it first: logrotate -d /etc/logrotate.d/app-logs`, facts: [id] });
  }
  const pm2 = rot.filter((r) => r.by === "none" && r.path.includes("/.pm2/logs/"));
  if (pm2.length) find({ role: "capacity", key: "rotate-pm2", severity: "info",
    title: `${pm2.length} PM2 log file(s) need rotation (${size(pm2.reduce((a, r) => a + r.kb, 0))}): still written, never rotated`,
    evidence: topOf(items(pm2)), detail: { items: items(pm2) },
    action: "As the PM2 user: pm2 install pm2-logrotate, then pm2 set pm2-logrotate:max_size 100M and pm2 set pm2-logrotate:retain 7", facts: [id] });
  const huge = rot.filter((r) => r.by !== "none" && r.kb >= 1048576);
  if (huge.length) find({ role: "capacity", key: "rotate-big", severity: "info", title: `${huge.length} rotated log file(s) still over 1 GB`,
    evidence: topOf(items(huge)), detail: { items: items(huge).map((x, i) => ({ ...x, note: `rotated by ${huge[i].by}` })) },
    action: "Rotate by size too: add maxsize 500M (and daily) to its logrotate entry, or pm2 set pm2-logrotate:max_size 100M.", facts: [id] });
}

/** The parts (and their VMs) that look left behind: still billed while the VM they are matched to is not. */
function leftoverSuspects(az: AzureCtx): string[] {
  const out = new Set<string>();
  for (const [part, vm] of az.parent) if ((az.recent.get(part) ?? 0) > 0 && !((az.recent.get(vm) ?? 0) > 0)) { out.add(part); out.add(vm); }
  return [...out];
}

/** Ask Azure again what uses the suspected leftovers, and rebuild the cost findings from its answers (someone says one is deleted). */
export async function recheckCloud() {
  const sus = leftoverSuspects(azureCtx());
  if (sus.length) await readParts(sus);
  saveFindings(0, buildCloud(azureCtx()), ["cost"]);
}

/** Azure resources still billed after their VM stopped or was deleted (not about one server): one finding per VM, with
 *  the day its compute was last billed, what its leftovers cost since, and a VM of the same name elsewhere (replaced?).
 *  A part Azure shows attached to a running VM is never one (az.parent already follows Azure's answer); a part whose
 *  owner Azure could not tell is marked "matched by name only". */
export function buildCloud(az: AzureCtx): Finding[] {
  const out: Finding[] = [];
  const byVm = new Map<string, { part: string; recent: number; state: string }[]>();
  // the newest day of the copied bill: a part with no cost on it nor the day before is no longer billed (deleted, most
  // likely) — the cost of the days before it was deleted is history, not a reason to delete it
  const lastDay = one<{ d: string | null }>("SELECT max(day) AS d FROM azure_cost_res_daily")?.d ?? null;
  const prevDay = lastDay ? new Date(Date.parse(`${lastDay}T00:00:00Z`) - DAY * 1000).toISOString().slice(0, 10) : null;
  const billedNow = (id: string) => !lastDay || !!one("SELECT 1 AS x FROM azure_cost_res_daily WHERE resource=$1 AND day IN ($2, $3) AND cost > 0 LIMIT 1", [id, lastDay, prevDay]);
  for (const [part, vm] of az.parent) {
    const partRecent = az.recent.get(part) ?? 0;
    if (partRecent <= 0 || (az.recent.get(vm) ?? 0) > 0) continue;
    const own = partOwner(part);
    if (own.state === "deleted" || !billedNow(part)) continue;   // Azure says it is gone, or its bill stopped
    (byVm.get(vm) ?? byVm.set(vm, []).get(vm)!).push({ part, recent: partRecent, state: own.state });
  }
  const known = knownVms();
  const rgOfId = (id: string) => /\/resourcegroups\/([^/]+)/.exec(id)?.[1] ?? "?";
  for (const [vm, parts] of byVm) {
    const perMonth = (parts.reduce((t, p) => t + p.recent, 0) / 3) * 30;
    if (perMonth < 1) continue;
    const last = known.get(vm);
    const since = last ? one<{ c: number }>(`SELECT sum(cost) AS c FROM azure_cost_res_daily WHERE day > $1 AND resource IN (${parts.map((_, i) => `$${i + 2}`).join(",")})`, [last, ...parts.map((p) => p.part)])?.c ?? 0 : 0;
    const twin = [...known.keys()].filter((k) => k !== vm && resName(k) === resName(vm) && (az.recent.get(k) ?? 0) > 0);
    const list = parts.sort((x, y) => y.recent - x.recent).map((p) => `${resType(p.part)} ${resName(p.part)} ≈ ${money((p.recent / 3) * 30, az.currency)}/month`
      + (p.state === "free" ? " (Azure: attached to nothing)" : p.state === "used" ? " (Azure: attached to this VM)" : ""));
    // the VM itself: still there but stopped (its disks are what a stopped VM costs) or deleted
    const vmI = resInfo<VmInfo>(vm);
    const exists = !!vmI?.info?.size, gone = vmI?.error === "deleted";
    const unsure = parts.filter((p) => p.state === "unknown");
    const why = unsure.length ? (partOwner(unsure[0].part).why ?? "not read yet") : "";
    const what = parts.length === 1 ? resType(parts[0].part) : `${parts.length} parts`;
    out.push({ role: "cost", key: `orphan:${vm}`, severity: unsure.length === parts.length ? "info" : "warning", saving: perMonth, facts: [],
      detail: exists ? { steps: ["Ask its owner whether the VM is still needed.", "Not needed: take a snapshot of any data disk, then delete the VM and tick its disks, network card and IP in the delete dialog.",
        "Kept for later: nothing to do — this is what it costs while stopped (a smaller disk tier lowers it)."], verify: "The resources' cost stops on the Cloud cost page within two days." }
        : standardDetail("orphan", ""),
      title: exists
        ? `VM ${resName(vm)} (resource group ${rgOfId(vm)}) is stopped, but its ${what} still cost about ${money(perMonth, az.currency)} a month`
        : `VM ${resName(vm)} (resource group ${rgOfId(vm)}) is ${gone ? "deleted" : last ? "stopped or deleted" : "gone"}, but its ${what} still cost about ${money(perMonth, az.currency)} a month`,
      evidence: `${last ? `its compute was last billed on ${last}; since then its leftovers cost ${money(since, az.currency)}` : "no compute billed for it in the copied history"}. Still billed: ${list.join(", ")}`
        + (twin.length ? `. A running VM has the same name in resource group ${twin.map(rgOfId).join(", ")}: this one looks replaced` : "")
        + (unsure.length ? `. ${unsure.map((p) => resName(p.part)).join(", ")}: matched by name only — Azure could not say what uses ${unsure.length === 1 ? "it" : "them"} (${why}); check before deleting` : ""),
      action: exists
        ? `Decide whether VM ${resName(vm)} is still needed: if not, delete it together with its disks / IP (snapshot a data disk first); if it is kept, this is its cost while stopped.`
        : `In the Azure portal check that nothing in resource group ${rgOfId(vm)} is still needed (a data disk may hold data: take a snapshot first), then delete the leftovers${twin.length ? ", or the whole resource group if it only held the old VM" : ""}.` });
  }
  return out;
}

// ---------------- storage ----------------
/** Keep this run's findings: same key = same row (its status kept); a "done" one still true is opened again; gone = resolved.
 *  An ignored one stays ignored for good, also when a run does not find it for a while: it never comes back by itself. */
export function saveFindings(serverId: number, list: Finding[], roles: Role[] = ROLES) {
  tx(() => {
    const keys = new Set(list.map((f) => f.key));
    for (const f of list) run(`INSERT INTO ai_findings(server_id, role, key, severity, title, evidence, action, saving, detail) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
      ON CONFLICT(server_id, key) DO UPDATE SET role=excluded.role, severity=excluded.severity, title=excluded.title, evidence=excluded.evidence, action=excluded.action,
        saving=excluded.saving, detail=excluded.detail, last_seen=unixepoch(), resolved_at=NULL, status=CASE WHEN status IN ('done','resolved') THEN 'open' ELSE status END`,
      [serverId, f.role, f.key, f.severity, f.title.slice(0, 300), f.evidence.slice(0, 1000), f.action.slice(0, 1500), f.saving ?? null, f.detail ? JSON.stringify(f.detail) : null]);
    const open = q<{ id: number; key: string; role: string }>("SELECT id, key, role FROM ai_findings WHERE server_id=$1 AND status IN ('open','done')", [serverId]);
    for (const o of open) if (!keys.has(o.key) && roles.includes(o.role as Role)) run("UPDATE ai_findings SET status='resolved', resolved_at=unixepoch() WHERE id=$1", [o.id]);
    // what the admins chose elsewhere holds here too (ai/choices.ts)
    applyChoices(serverId);
  });
}

// ---------------- the local model ----------------
const SYSTEM = `You are an experienced Linux system administrator and cloud cost engineer.
Use only the facts given; never invent numbers, names or causes. Reply with at most 5 lines, most important first, each exactly:
- [F<n>] <what to do> — <expected effect>
No introduction, no summary. If nothing needs action reply exactly: - No action needed.
Safety: never give a step that could cut off remote access, lose data or stop a service without the safe order in the same line
(e.g. allow SSH before enabling a firewall; test sshd_config with sshd -t and keep a session open; back up before deleting).`;
const TASK = `Area: the whole estate. From the findings below pick the 5 to do first; cite them as [F<n>]. Start every line with the server's
name (or Azure). Use the fix given with the finding, shortened; never propose another one, and never refer to another line or a fact number in the text.`;
const CTX = 4096, MAX_OUT = 320;

interface InsightsSettings { monthlyTokens: number; lastRun: number | null; /** "Do first": [F<n>] → finding id */ doFirst?: Record<string, number> }
/** Findings of servers that still exist (0 = Azure, not of one server). */
const LIVE = "(f.server_id = 0 OR EXISTS (SELECT 1 FROM servers s2 WHERE s2.id = f.server_id AND NOT s2.deleting))";
export function insightsSettings(): InsightsSettings {
  const r = one<{ json: unknown }>("SELECT json FROM settings WHERE key='ai_insights'");
  let s: any = {};
  try { s = !r ? {} : typeof r.json === "string" ? JSON.parse(r.json) : r.json; } catch { s = {}; }
  return { monthlyTokens: 5_000_000, lastRun: null, ...s };
}
export function saveInsightsSettings(p: Partial<InsightsSettings>) {
  run("INSERT INTO settings(key, json) VALUES ('ai_insights', $1) ON CONFLICT(key) DO UPDATE SET json=excluded.json", [JSON.stringify({ ...insightsSettings(), ...p })]);
}
const month = () => new Date().toISOString().slice(0, 7);
/** Count a model call's tokens against this month. */
export function recordUsage(tokensIn: number, tokensOut: number) {
  run(`INSERT INTO ai_usage(month, tokens_in, tokens_out, calls) VALUES ($1,$2,$3,1) ON CONFLICT(month) DO UPDATE SET tokens_in=tokens_in+excluded.tokens_in,
    tokens_out=tokens_out+excluded.tokens_out, calls=calls+1`, [month(), tokensIn, tokensOut]);
}
export const tokensUsed = () => { const u = one<{ i: number; o: number }>("SELECT tokens_in AS i, tokens_out AS o FROM ai_usage WHERE month=$1", [month()]); return (u?.i ?? 0) + (u?.o ?? 0); };

/** The model's answer kept only where it cites facts it was given ([F1], [F1, F3], (F2) …); written back as "- [F1, F3] text". */
export function cleanNote(text: string, ids: Set<string>): string {
  const out: string[] = [];
  for (const raw of text.split("\n")) {
    const l = raw.trim().replace(/^(?:[-*•]|\d+[.)])\s*/, "");
    if (!l || l === raw.trim() && !/^[[(]?[A-Z]\d+/.test(l)) continue;   // a list line, or one starting with a citation
    const cites = [...l.matchAll(/[[(]\s*([A-Z]\d+(?:\s*[,;&]\s*[A-Z]\d+)*)\s*[\])]/g)];
    const refs = cites.flatMap((c) => c[1].split(/\s*[,;&]\s*/));
    if (!refs.length || !refs.every((r) => ids.has(r))) continue;
    const body = l.replace(/[[(]\s*[A-Z]\d+(?:\s*[,;&]\s*[A-Z]\d+)*\s*[\])]\s*/g, "").trim();
    if (body.length < 8) continue;
    out.push(`- [${[...new Set(refs)].join(", ")}] ${body}`.slice(0, 320));
  }
  if (!out.length && /no action needed/i.test(text)) return "- No action needed.";
  return out.slice(0, 5).join("\n");
}

/** Ask the local model what to do first, unless the findings did not change or the monthly limit is reached. */
async function note(header: string, facts: Fact[]): Promise<"asked" | "same" | "limit" | "none"> {
  const text = `${header}\n${facts.map((f) => `[${f.id}] ${f.text}`).join("\n")}`;
  const hash = createHash("sha1").update(text).digest("hex");
  const prev = one<{ facts_hash: string }>("SELECT facts_hash FROM ai_notes WHERE server_id=0 AND role='overall'");
  if (prev?.facts_hash === hash) return "same";
  if (!providerReady("local")) return "none";
  if (tokensUsed() >= insightsSettings().monthlyTokens) return "limit";
  const a = await generate("local", SYSTEM, `${TASK}\n\n${text}`, undefined, { ctx: CTX, maxTokens: MAX_OUT, direct: true });
  const ti = a.tokensIn ?? Math.ceil((SYSTEM.length + text.length) / 3.5), to = a.tokensOut ?? Math.ceil(a.text.length / 3.5);
  recordUsage(ti, to);
  // nothing usable: an empty note, which the page does not show
  const clean = cleanNote(a.text, new Set(facts.map((f) => f.id)));
  run(`INSERT INTO ai_notes(server_id, role, text, facts, facts_hash, model, tokens_in, tokens_out) VALUES (0,'overall',$1,$2,$3,$4,$5,$6)
    ON CONFLICT(server_id, role) DO UPDATE SET text=excluded.text, facts=excluded.facts, facts_hash=excluded.facts_hash, model=excluded.model,
      tokens_in=excluded.tokens_in, tokens_out=excluded.tokens_out, created_at=unixepoch()`, [clean, text, hash, a.model, ti, to]);
  return "asked";
}

// ---------------- a run ----------------
export const state = { running: false, startedAt: 0, server: "" as string, done: 0, total: 0, lastError: null as string | null, limitHit: false };
const SEV_ORDER: Record<string, number> = { critical: 0, warning: 1, info: 2 };

/** Scan (when the last one is older than 20 h, or `force`) and work out the findings of one server. */
async function runServer(id: number, az: AzureCtx, force: boolean) {
  const last = latestScan(id);
  let scan = last?.data ?? null;
  const cfg = serverConfig(id);
  if ((cfg?.scan ?? 1) && (force || !last || Date.now() - last.ts > 20 * 3600_000)) {
    try { scan = await scanServer(id); } catch (e: any) { state.lastError = `${state.server}: scan failed — ${e?.message ?? e}`; }
  }
  const b = buildServer(id, az, scan);
  saveFindings(id, b.findings);
}

/** What to do first: the open findings of every server, most severe first (at most 15), each with its fix. */
async function runOverall() {
  // a server that was removed leaves no findings behind
  run("DELETE FROM ai_findings WHERE server_id <> 0 AND server_id NOT IN (SELECT id FROM servers)");
  const rows = q<{ id: number; server: string | null; title: string; evidence: string; action: string; severity: string; saving: number | null }>(
    `SELECT f.id, s.name AS server, f.title, f.evidence, f.action, f.severity, f.saving FROM ai_findings f LEFT JOIN servers s ON s.id = f.server_id
     WHERE f.status='open' AND f.severity <> 'info' AND ${LIVE} ORDER BY CASE f.severity WHEN 'critical' THEN 0 ELSE 1 END, COALESCE(f.saving,0) DESC LIMIT 15`);
  const facts = rows.map((r, i) => ({ id: `F${i + 1}`, text: `${r.severity.toUpperCase()} ${r.server ?? "Azure"}: ${r.title} — ${r.evidence.slice(0, 160)}. Fix: ${r.action.split("\n")[0].slice(0, 200)}` }));
  if (!facts.length) { run("DELETE FROM ai_notes WHERE server_id=0 AND role='overall'"); return; }
  try {
    const kept = choicesText();
    const r = await note(`ALL SERVERS — open findings${kept.length ? `\nCHOSEN BY THE ADMINS, never suggest these, also not as part of another fix:\n${kept.map((k) => `- ${k}`).join("\n")}` : ""}`, facts);
    // which finding each [F<n>] is: a line goes from the page once its finding is no longer open
    if (r === "asked" || r === "same") saveInsightsSettings({ doFirst: Object.fromEntries(rows.map((x, i) => [`F${i + 1}`, x.id])) });
    if (r === "limit") state.limitHit = true;
    if (r === "asked") {
      const where = new Map(rows.map((x, i) => [`F${i + 1}`, x.server ?? "Azure"]));
      const cur = one<{ text: string }>("SELECT text FROM ai_notes WHERE server_id=0 AND role='overall'")?.text ?? "";
      const named = cur.split("\n").map((l) => {
        const m = /^- \[([^\]]+)\]\s*(.*)$/.exec(l);
        if (!m) return l;
        const names = [...new Set(m[1].split(/,\s*/).map((id) => where.get(id)).filter(Boolean))] as string[];
        const body = m[2].replace(/\s*\(?\b(?:same as|see|like|as in)\s+F\d+\)?[;:,.]?/gi, "").replace(/\s*\(F\d+(?:,\s*F\d+)*\)/g, "").replace(/\bF\d+\b/g, "").trim();
        const missing = names.filter((n) => !body.toLowerCase().includes(n.toLowerCase()));
        return `- [${m[1]}] ${missing.length ? `${missing.join(", ")}: ` : ""}${body}`;
      }).join("\n");
      run("UPDATE ai_notes SET text=$1 WHERE server_id=0 AND role='overall'", [named]);
    }
  } catch (e: any) { state.lastError = `overall: ${e?.message ?? e}`; }
}

/** One server (`serverId`) or all of them. Runs one at a time; a second call while running is refused. */
export async function runInsights(opts: { serverId?: number; force?: boolean } = {}): Promise<boolean> {
  if (state.running) return false;
  const ids = opts.serverId ? [opts.serverId]
    : q<{ id: number }>("SELECT id FROM servers WHERE enabled AND NOT deleting ORDER BY sort_order, name").map((r) => r.id);
  Object.assign(state, { running: true, startedAt: Date.now(), done: 0, total: ids.length, lastError: null, limitHit: false, server: "" });
  try {
    rollupHours();
    const az = azureCtx();
    const linked = [...new Set(ids.map((id) => vmOf(id, az)).filter((v): v is string => !!v))];
    if (linked.length) await prefetchAzure(linked, az.currency).then((r) => { if (r.errors.length) state.lastError = `Azure sizes / prices: ${r.errors.slice(0, 2).join("; ")}`; })
      .catch((e) => { state.lastError = `Azure sizes / prices: ${e?.message ?? e}`; });
    for (const id of ids) {
      state.server = one<{ name: string }>("SELECT name FROM servers WHERE id=$1", [id])?.name ?? `#${id}`;
      await runServer(id, az, !!opts.force).catch((e) => { state.lastError = `${state.server}: ${e?.message ?? e}`; });
      state.done++;
    }
    if (!opts.serverId) {
      // before calling anything a leftover, ask Azure what really uses each suspected part (a disk in this resource group
      // may be attached to a running VM in another one); then match again with those answers
      const sus = leftoverSuspects(az);
      if (sus.length) await readParts(sus).catch((e) => { state.lastError = `Azure leftovers: ${e?.message ?? e}`; });
      saveFindings(0, buildCloud(sus.length ? azureCtx() : az), ["cost"]);
      await runOverall();
    }
    if (!opts.serverId) saveInsightsSettings({ lastRun: Date.now() });
  } finally { state.running = false; state.server = ""; }
  return true;
}

/** Every 10 minutes: the nightly run, once a day after the report hour (UTC). */
export function startInsights(log: (m: string) => void) {
  const retried = new Map<number, number>();
  const tick = () => {
    try { rollupHours(); } catch (e: any) { log(`AI insights history: ${e?.message ?? e}`); }
    const s = aiSettings(), last = insightsSettings().lastRun, now = new Date();
    if (state.running) return;
    // "Do first" written before it kept which finding each line is about: written again once, so ignored ones leave it
    if (!insightsSettings().doFirst) { void runOverall().catch((e) => log(`AI insights: ${e?.message ?? e}`)); saveInsightsSettings({ doFirst: {} }); }
    if (now.getUTCHours() >= s.reportHour && !(last && new Date(last).toISOString().slice(0, 10) === now.toISOString().slice(0, 10))) {
      void runInsights().catch((e) => log(`AI insights: ${e?.message ?? e}`));
      return;
    }
    // a server whose last scan failed is scanned again once it is reachable (at most once an hour each)
    const failed = q<{ server_id: number }>(`SELECT a.server_id FROM ai_scans a JOIN servers v ON v.id=a.server_id JOIN (SELECT server_id, max(id) AS id FROM ai_scans GROUP BY server_id) m ON m.id=a.id
      WHERE NOT a.ok AND v.enabled AND NOT v.deleting`).map((r) => r.server_id)
      .filter((id) => manager.get(id)?.live.online && Date.now() - (retried.get(id) ?? 0) > 3600_000 && (serverConfig(id)?.scan ?? 1));
    if (!failed.length) return;
    void (async () => {
      for (const id of failed) { retried.set(id, Date.now()); await runInsights({ serverId: id, force: true }).catch((e) => log(`AI insights: ${e?.message ?? e}`)); }
    })();
  };
  setTimeout(tick, 120_000);
  setInterval(tick, 10 * 60_000);
}

/** For the page: every server's findings, notes and scan state. */
export function insightsView() {
  const servers = q<{ id: number; name: string; group_name: string | null; info: any }>(
    "SELECT s.id, s.name, g.name AS group_name, s.info FROM servers s LEFT JOIN server_groups g ON g.id = s.group_id WHERE NOT s.deleting ORDER BY g.sort_order, s.sort_order, s.name");
  const findings = q<any>(`SELECT id, server_id, role, key, severity, title, evidence, action, saving, detail, status, learned, first_seen, last_seen FROM ai_findings f
    WHERE status <> 'resolved' AND ${LIVE} ORDER BY server_id, CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, COALESCE(saving,0) DESC, id`)
    .map((f) => ({ ...f, detail: parseDetail(f.detail) }));
  const first = one<{ text: string; created_at: number }>("SELECT text, created_at FROM ai_notes WHERE server_id=0 AND role='overall'");
  const scans = q<{ server_id: number; ts: number; ok: number; error: string | null }>("SELECT server_id, ts, ok, error FROM ai_scans WHERE id IN (SELECT max(id) FROM ai_scans GROUP BY server_id)");
  const cfg = q<{ server_id: number; scan: number; azure_vm: string | null }>("SELECT server_id, scan, azure_vm FROM ai_server_config");
  const by = <T extends { server_id: number }>(xs: T[], id: number) => xs.filter((x) => x.server_id === id);
  const open = (xs: any[]) => xs.filter((f) => f.status === "open");
  const sum = (xs: any[]) => xs.reduce((a, f) => a + (f.saving ?? 0), 0);
  const currency = one<{ c: string }>("SELECT currency AS c FROM azure_cost_months WHERE currency<>'' ORDER BY month DESC LIMIT 1")?.c ?? "";
  const s = insightsSettings();
  return {
    state: { ...state }, lastRun: s.lastRun, currency,
    usage: { month: month(), used: tokensUsed(), limit: s.monthlyTokens },
    overall: { note: doFirst(first, new Set(findings.filter((f) => f.status === "open").map((f) => f.id)), s.doFirst),
      critical: findings.filter((f) => f.status === "open" && f.severity === "critical").length, warning: findings.filter((f) => f.status === "open" && f.severity === "warning").length,
      saving: sum(open(findings)) },
    cloud: by(findings, 0),
    servers: servers.map((sv) => {
      const fs = by(findings, sv.id), sc = scans.find((x) => x.server_id === sv.id), c = cfg.find((x) => x.server_id === sv.id);
      return { id: sv.id, name: sv.name, group: sv.group_name, findings: fs,
        counts: { critical: open(fs).filter((f) => f.severity === "critical").length, warning: open(fs).filter((f) => f.severity === "warning").length },
        saving: sum(open(fs)),
        scan: sc ? { ts: sc.ts, ok: !!sc.ok, error: sc.error } : null, config: { scan: c ? !!c.scan : true, azureVm: c?.azure_vm ?? null } };
    }).sort((a, b) => (b.counts.critical - a.counts.critical) || (b.counts.warning - a.counts.warning)),
  };
}

/** "Do first" without the lines whose findings were ignored, done or solved since it was written. */
export function doFirst(n: { text: string; created_at: number } | null | undefined, open: Set<number>, ids: Record<string, number> = {}) {
  if (!n || !/^- \[/.test(n.text)) return null;
  const text = n.text.split("\n").filter((l) => {
    const m = /^- \[([^\]]+)\]/.exec(l);
    if (!m) return false;
    const refs = m[1].split(/,\s*/).map((r) => ids[r.trim()]);
    return refs.some((x) => x == null || open.has(x));   // written before the ids were kept: shown as it is
  }).join("\n");
  return text ? { ...n, text } : null;
}

export function parseDetail(v: unknown): Detail | null {
  if (v == null || v === "") return null;
  if (typeof v === "object") return v as Detail;
  try { return JSON.parse(String(v)); } catch { return null; }
}

export { azureCtx, SEV_ORDER, SYSTEM as ADMIN_SYSTEM };

// resolved findings are kept 90 days
retentionHooks.push(() => { run("DELETE FROM ai_findings WHERE status='resolved' AND resolved_at < unixepoch() - 90 * 86400"); pruneAzureCache(); });
