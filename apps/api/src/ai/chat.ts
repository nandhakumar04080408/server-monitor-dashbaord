// The AI chat pane: questions about what the user is looking at (a server, a process, an API, Azure cost, alerts, or
// everything). A first short model call reads the question and picks what to look at from fixed lists (ai/plan.ts: which
// read-only checks on which servers, which stored numbers, whether the user corrects something); the dashboard gathers
// exactly that, and the model answers from it. The model never writes a command.
import { accessText } from "../sec/dbaccess.js";
import { q, one, run, nowS } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { maskSecrets } from "../omn/tailer.js";
import { windowSummary, endpointTable, statusCodes } from "../omn/analytics.js";
import { monthTotals } from "../cloud/budget.js";
import { generate, providerReady, AiError } from "./providers.js";
import { buildSnapshot } from "./snapshot.js";
import { runScanScript, parseScan, scanServer, latestScan, type ScanData } from "./scan.js";
import { alertBursts, HOSTING_LABEL, where } from "./decide.js";
import { buildServer, saveFindings, azureCtx, insightsSettings, tokensUsed, recordUsage, ROLES, hostingOf, recheckCloud, runInsights } from "./insights.js";
import { cleanup, sizeText, topOf, withDiskLists, type Cleanup } from "./storage.js";
import { behaviourText } from "./behaviour.js";
import { failureText } from "./causes.js";
import { whyFailing } from "./failwhy.js";
import { choicesText } from "./choices.js";
import { addMemory, memories, type Memory } from "./memory.js";
import { CHECKS, FULL, makePlan, scopeServer, type Plan, type Topic } from "./plan.js";
import { topView } from "./top.js";
import { guardState, openThreats } from "../sec/guard.js";
import { autoBlocks, KIND_TEXT } from "../sec/store.js";

export type ScopeKind = "server" | "process" | "service" | "azure" | "alerts" | "global";
export interface Scope { kind: ScopeKind; id?: number }
export interface ChatTurn { q: string; a: string }
export interface Check { title: string; text: string; ok: boolean }
export interface ChatAnswer {
  answer: string | null; checks: Check[]; scope: string; model: string | null; tokensIn: number | null; tokensOut: number | null; ms: number; note?: string;
  /** what can be cleared, with every path (per server) */
  clear: { server: string; groups: Cleanup[] }[];
  /** what the assistant will keep in mind from this message */
  memory: Memory | null;
}

const DAY = 86400;
const r0 = (v: number | null | undefined) => (v == null ? "?" : String(Math.round(v)));
const r1 = (v: number | null | undefined) => (v == null ? "?" : String(Math.round(v * 10) / 10));
const gb = (kb: number) => `${Math.round((kb / 1048576) * 10) / 10} GB`;
const mb = (kb: number) => (kb >= 1048576 ? gb(kb) : `${Math.round(kb / 1024)} MB`);
const ts = (s: number) => new Date(s * 1000).toISOString().slice(0, 16).replace("T", " ");
const list = (items: string[]) => items.map((x) => `\n  - ${x}`).join("");

// ---------------- what the pane shows for each page ----------------
export function scopeInfo(s: Scope): { title: string; suggestions: string[] } {
  if (s.kind === "server" && s.id) {
    const r = one<{ name: string }>("SELECT name FROM servers WHERE id=$1", [s.id]);
    return { title: r ? `Server ${r.name}` : "Server",
      suggestions: ["What needs attention here?", "What can be cleared from the disk?", "Why is RAM high?", "Is anyone attacking this server?", "Is this server too big for its load?"] };
  }
  if (s.kind === "process" && s.id) {
    const r = one<{ name: string; server: string }>("SELECT p.display_name AS name, s.name AS server FROM processes p JOIN servers s ON s.id=p.server_id WHERE p.id=$1", [s.id]);
    return { title: r ? `${r.name} on ${r.server}` : "Process",
      suggestions: ["Why does it restart?", "What are its recent errors about?", "Is its memory growing?", "How much CPU does it use?"] };
  }
  if (s.kind === "service" && s.id) {
    const r = one<{ name: string }>("SELECT name FROM omn_services WHERE id=$1", [s.id]);
    return { title: r ? `API ${r.name}` : "API",
      suggestions: ["Why are requests failing?", "Which endpoints are slowest?", "When is traffic highest?", "Is its server the cause?"] };
  }
  if (s.kind === "azure") return { title: "Azure cost",
    suggestions: ["Why did the cost go up?", "What can we cut this month?", "Which VMs are too big?", "Which resources are left without a VM?"] };
  if (s.kind === "alerts") return { title: "Alerts",
    suggestions: ["What needs attention now?", "Which alerts repeat most?", "Which server causes most alerts?"] };
  return { title: "All servers",
    suggestions: ["What should I do first?", "Who is attacking us?", "Where can we save money?", "Which disks fill up, and what can be cleared?", "Which APIs fail most?"] };
}

// ---------------- live checks on a server (sections of probe/omn-scan.sh; which ones: ai/plan.ts) ----------------
/** Readable text of the scan sections that ran (what the model and the user see). */
export function describeScan(d: ScanData): string {
  const L: string[] = [];
  const cores = Number(d.info.cores) || 0;
  const share = (cpu: number) => (cores > 1 ? ` = ${Math.round(cpu / cores)}% of the whole server` : "");
  if (d.info.cores) L.push(`Size: ${d.info.cores} vCPU, ${d.info.mem_kb ? gb(+d.info.mem_kb) : "?"} RAM; load now ${d.info.load1 ?? "?"}${d.info.mem_avail_kb ? `; memory available ${gb(+d.info.mem_avail_kb)}` : ""}`
    + `${+d.info.swap_kb ? `; swap used ${gb(+d.info.swap_kb - +(d.info.swap_free_kb ?? 0))} of ${gb(+d.info.swap_kb)}` : ""}`);
  if (d.mem.length) L.push(`Memory by program (all its processes):${list(d.mem.slice(0, 10).map((g) => `${g.name}: ${mb(g.kb)}${g.count > 1 ? ` in ${g.count} processes` : ""}`))}`);
  if (d.topMem.length) L.push(`Largest processes:${list(d.topMem.slice(0, 8).map((p) => `pid ${p.pid} ${p.name} (user ${p.user}): ${p.rssMb} MB, running ${Math.round(p.ageS / 3600)} h`))}`);
  if (d.cpuNow) {
    const busy = d.cpuNow.procs.filter((p) => p.cpu >= 5).slice(0, 8);   // the small ones only distract the model
    L.push(`CPU right now (1 s sample; 100% = one core): ${d.cpuNow.summary}${busy.length ? list(busy.map((p) => `pid ${p.pid} ${p.name} (user ${p.user}): ${p.cpu}%${share(p.cpu)}`)) : "; no process above 5%"}`);
  }
  if (d.topCpu.length) L.push(`Average CPU over each process's life (100% = one core):${list(d.topCpu.slice(0, 8).map((p) => `pid ${p.pid} ${p.name} (user ${p.user}): ${p.cpu}%${share(p.cpu)}, running ${Math.round(p.ageS / 3600)} h`))}`);
  if (d.df.length) L.push(`Disks: ${d.df.map((x) => `${x.mount} ${x.sizeKb ? Math.round((x.usedKb / x.sizeKb) * 100) : "?"}% of ${gb(x.sizeKb)} (inodes ${x.inodePct}%)`).join(", ")}`);
  if (d.du.length) L.push(`Largest folders:${list(d.du.slice(0, 12).map((x) => `${x.path}: ${mb(x.kb)}`))}`);
  if (d.big.length) L.push(`Files over 100 MB:${list(d.big.slice(0, 10).map((b) => `${b.path}: ${mb(b.kb)}, changed ${ts(b.mtime).slice(0, 10)}`))}`);
  if (d.open?.length) L.push(`Deleted files still held open (space not freed until the program restarts):${list(d.open.slice(0, 8).map((o) => `${o.path}: ${mb(o.kb)}, held by ${o.proc}`))}`);
  if (d.rotate.length) L.push(`Log files over 100 MB:${list(d.rotate.slice(0, 15).map((r) => `${r.path}: ${mb(r.kb)}, rotated by ${r.by === "none" ? "nothing (never rotated)" : r.by}`))}`);
  if (d.idle?.length) L.push(`Folders nobody changed or used for 90+ days:${list(d.idle.slice(0, 10).map((x) => `${x.path}: ${mb(x.kb)}, changed ${ts(x.mtime).slice(0, 10)}`))}`);
  if (d.cache?.length) L.push(`Caches and journals that can be emptied:${list(d.cache.slice(0, 10).map((x) => `${x.path}: ${mb(x.kb)} (${x.kind})`))}`);
  if (d.oldLogs) L.push(`Rotated old logs in /var/log: ${d.oldLogs.count} files, ${mb(d.oldLogs.kb)}`);
  if (d.net) L.push(`Connections: ${Object.entries(d.net.states).map(([k, v]) => `${k} ${v}`).join(", ")}; most connections from: ${d.net.peers.slice(0, 8).map(([ip, n]) => `${ip} (${n})`).join(", ") || "none"}`);
  if (d.ports.length) L.push(`Listening ports: ${[...new Map(d.ports.map((p) => [`${p.port}/${p.proto}/${p.local}`, p])).values()].slice(0, 25).map((p) => `${p.port}/${p.proto} ${p.proc || "?"} on ${p.local ? "localhost only" : "all networks"}`).join(", ")}`);
  if (Object.keys(d.fw).length) L.push(`Firewall: ${Object.entries(d.fw).map(([k, v]) => `${k} ${v || "unknown (needs sudo)"}`).join(", ")}`);
  if (Object.keys(d.sshd).length) L.push(`SSH: ${Object.entries(d.sshd).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  if (d.auth) L.push(`Failed SSH logins in 24 h: ${d.auth.total}${d.auth.ips.length ? ` (most from ${d.auth.ips.map(([ip, n]) => `${ip} ${n}`).join(", ")})` : ""}`);
  if (d.upd) L.push(`Pending updates: ${d.upd.total}, security ${d.upd.security}${d.info.reboot_required ? "; reboot required" : ""}`);
  if (d.certs.length) L.push(`Certificates of the enabled sites: ${d.certs.map((c) => `${c.subject}${c.sites ? ` (${c.sites})` : ""} expires ${ts(c.end).slice(0, 10)}`).join(", ")}`);
  if (d.uid0.length) L.push(`Extra uid-0 accounts: ${d.uid0.join(", ")}`);
  if (d.groups.length) L.push(`Admin groups: ${d.groups.map((g) => `${g.group}: ${g.members}`).join("; ")}`);
  if (d.failed.length) L.push(`Failed systemd units: ${d.failed.join(", ")}`);
  if (d.busy?.length) L.push(`Skipped because the server is busy right now: ${d.busy.join(", ")}`);
  if (d.info.root === "no") L.push("(checked without root: process names of ports, SSH settings and logs may be missing)");
  return L.join("\n");
}

// ---------------- the dashboard's stored numbers ----------------
/** `topics`: only what the question is about (null = everything). */
function serverStored(id: number, topics: Topic[] | null = null, withFacts = true): string {
  const about = (...t: Topic[]) => !topics || t.some((x) => topics.includes(x));
  const s = one<{ name: string; status: string; info: any }>("SELECT name, status, info FROM servers WHERE id=$1", [id]);
  if (!s) return "Server not found.";
  const live = manager.get(id)?.live;
  const L: string[] = [`Server ${s.name}: status ${s.status}${live ? `; now CPU ${live.cpu}%, memory ${live.ram}% (${live.ramUsedGb} of ${live.ramTotalGb} GB), disk ${live.disk}%, load ${live.load1} on ${live.cores} cores, up ${Math.round(live.uptimeS / DAY)} days` : ""}`];
  // where it runs: an answer about ports / firewall names the right place (never Azure for an on-premises server)
  try { const h = hostingOf(id, azureCtx()); L.push(`Hosting: ${HOSTING_LABEL[h]}; network-level blocking is done in ${where(h).fw}`); } catch { /* no Azure data */ }
  if (live?.disks.length && about("capacity")) L.push(`Disks now: ${live.disks.map((d) => `${d.mount} ${Math.round(d.pct)}% (${Math.round(d.usedGb)} of ${Math.round(d.totalGb)} GB)`).join(", ")}`);
  const since = nowS() - DAY;
  const m = !about("performance", "processes", "capacity", "cost") ? null : one<any>(`SELECT avg(cpu_sum*1.0/n)/10 AS cpu, max(cpu_max)/10.0 AS cmax, avg(ram_sum*1.0/n)/10 AS ram, max(ram_sum*1.0/n)/10 AS rmax FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND n > 0`, [id, since]);
  if (m?.cpu != null) {
    const busy = one<{ h: number; c: number }>(`SELECT (ts/3600)%24 AS h, avg(cpu_sum*1.0/n)/10 AS c FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND n > 0 GROUP BY 1 ORDER BY 2 DESC LIMIT 1`, [id, nowS() - 7 * DAY]);
    L.push(`Last 24 h: CPU average ${r0(m.cpu)}%, highest ${r0(m.cmax)}%; memory average ${r0(m.ram)}%, highest ${r0(m.rmax)}%${busy ? `; busiest hour over 7 days ${String(busy.h).padStart(2, "0")}:00 UTC (CPU ${r0(busy.c)}%)` : ""}`);
  }
  // monitored processes: memory now and 24 h ago (growth = leak?), CPU, restarts
  const procs = !about("processes", "performance") ? [] : q<any>(`SELECT p.display_name AS name, p.kind, p.status,
      (SELECT m.mem_sum*1.0/m.n FROM process_metrics_5m m WHERE m.process_id=p.id AND m.ts >= $2 ORDER BY m.ts LIMIT 1) AS mem0,
      (SELECT m.mem_sum*1.0/m.n FROM process_metrics_5m m WHERE m.process_id=p.id ORDER BY m.ts DESC LIMIT 1) AS mem1,
      (SELECT avg(m.cpu_sum*1.0/m.n)/10 FROM process_metrics_5m m WHERE m.process_id=p.id AND m.ts >= $2) AS cpu,
      (SELECT max(m.restarts) - min(m.restarts) FROM process_metrics_5m m WHERE m.process_id=p.id AND m.ts >= $2) AS rs
    FROM processes p WHERE p.server_id=$1 AND NOT p.hidden AND p.status <> 'missing' AND (p.monitored OR p.kind='pm2')`, [id, since]);
  const top = procs.filter((p) => p.mem1 != null).sort((a, b) => b.mem1 - a.mem1).slice(0, 8);
  if (top.length) L.push(`Monitored processes (memory 24 h ago → now, average CPU, restarts in 24 h): ${top.map((p) => `${p.name} ${r0(p.mem0)}→${r0(p.mem1)} MB, CPU ${r1(p.cpu)}%, restarts ${p.rs ?? 0}${p.status !== "running" ? `, ${p.status}` : ""}`).join("; ")}`);
  const down = procs.filter((p) => p.status === "failed" || p.status === "stopped");
  if (down.length) L.push(`Not running: ${down.map((p) => `${p.name} (${p.status})`).join(", ")}`);
  const f = q<any>(`SELECT role, severity, title, evidence, action FROM ai_findings WHERE server_id=$1 AND status='open' ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END LIMIT 40`, [id])
    .filter((x) => about(x.role)).slice(0, 12);
  const kept = choicesText();
  if (kept.length) L.push(`Chosen by the admins, never suggest these (also not inside another fix):${list(kept)}`);
  if (f.length) L.push(`Open findings of the nightly check:\n${f.map((x) => `- ${x.severity} ${x.role}: ${x.title} — ${x.evidence}`.slice(0, 260) + ` FIX: ${x.action.split("\n")[0].slice(0, 200)}`).join("\n")}`);
  // what the nightly check works out (VM cost and parts, users a day, oversized?, busiest hours, disks, ports …),
  // rebuilt now from the stored numbers and the last scan: no command on the server
  if (withFacts) {
    try {
      const sc = latestScan(id);
      const b = buildServer(id, azureCtx(), sc?.data ?? null);
      for (const r of ROLES) if (about(r) && b.facts[r].length)
        L.push(`${r[0].toUpperCase()}${r.slice(1)} facts${r !== "cost" && sc ? ` (last scan ${new Date(sc.ts).toISOString().slice(0, 16).replace("T", " ")} UTC)` : ""}:${list(b.facts[r].map((f) => f.text))}`);
    } catch { /* no facts: the rest still answers */ }
  }
  const apis = !about("apis") ? [] : q<any>(`SELECT o.name, sum(a.total) AS tot, sum(a.err_5xx) AS e5, sum(a.err_4xx) AS e4 FROM api_stats a JOIN omn_services o ON o.id=a.service_id WHERE o.server_id=$1 AND a.bucket >= $2 AND NOT o.deleting GROUP BY a.service_id HAVING tot > 0 ORDER BY tot DESC LIMIT 10`, [id, since]);
  if (apis.length) L.push(`APIs on this server (24 h): ${apis.map((x) => `${x.name} ${x.tot} requests, 5xx ${x.e5}, 4xx ${x.e4}`).join("; ")}`);
  const why = about("apis") ? failureText({ serverId: id }) : [];
  if (why.length) L.push(`Failing calls by place, and why (looked up on the server):${list(why)}`);
  // per app: what its failing calls of the day have in common, and what happened to it and the server then
  if (about("apis")) for (const p of q<{ pid: number; name: string }>(`SELECT p.id AS pid, p.display_name AS name FROM api_stats a JOIN omn_services o ON o.id=a.service_id JOIN processes p ON p.id=o.process_id
      WHERE o.server_id=$1 AND a.bucket >= $2 AND NOT o.deleting GROUP BY p.id HAVING sum(a.err_4xx + a.err_5xx) > 0 ORDER BY sum(a.err_4xx + a.err_5xx) DESC LIMIT 4`, [id, since])) {
    const w = whyFailing(p.pid, since, nowS());
    if (w.length) L.push(`What the failing calls of ${p.name} (24 h) have in common:${list(w.map((x) => x.at ? `${new Date(x.at).toISOString().slice(0, 16).replace("T", " ")} UTC ${x.text}` : x.text))}`);
  }
  const a = !about("alerts", "performance", "processes") ? [] : q<any>("SELECT severity, title, created_at FROM alerts WHERE server_id=$1 AND status IN ('open','acknowledged') ORDER BY created_at DESC LIMIT 5", [id]);
  if (a.length) L.push(`Open alerts: ${a.map((x) => `${x.severity} ${x.title} (since ${new Date(x.created_at).toISOString().slice(0, 16).replace("T", " ")})`).join("; ")}`);
  return L.join("\n");
}

function processStored(id: number): { text: string; serverId: number | null; p: any } {
  const p = one<any>("SELECT p.*, s.name AS server FROM processes p JOIN servers s ON s.id=p.server_id WHERE p.id=$1", [id]);
  if (!p) return { text: "Process not found.", serverId: null, p: null };
  const L = [`Process ${p.display_name} (${p.kind}${p.space === "sudo" ? ", root" : ""}) on ${p.server}: status ${p.status}${p.raw_status ? ` (${p.raw_status})` : ""}, CPU now ${r1(p.cpu)}%, memory ${r0(p.mem_mb)} MB, restarts ${p.restarts}`];
  for (const [label, since] of [["24 h", nowS() - DAY], ["7 days", nowS() - 7 * DAY]] as const) {
    const m = one<any>(`SELECT avg(cpu_sum*1.0/n)/10 AS cpu, max(cpu_sum*1.0/n)/10 AS cmax, min(mem_sum*1.0/n) AS mmin, max(mem_sum*1.0/n) AS mmax,
        max(restarts) - min(restarts) AS rs FROM process_metrics_5m WHERE process_id=$1 AND ts >= $2 AND n > 0`, [id, since]);
    const first = one<any>("SELECT mem_sum*1.0/n AS m FROM process_metrics_5m WHERE process_id=$1 AND ts >= $2 AND n > 0 ORDER BY ts LIMIT 1", [id, since]);
    if (m?.cpu != null) L.push(`Last ${label}: CPU average ${r1(m.cpu)}%, highest ${r1(m.cmax)}%; memory ${r0(m.mmin)}–${r0(m.mmax)} MB (at the start ${r0(first?.m)} MB, now ${r0(p.mem_mb)} MB); restarts ${m.rs ?? 0}`);
  }
  const starts = q<any>("SELECT ts FROM process_launches WHERE process_id=$1 ORDER BY ts DESC LIMIT 5", [id]).map((x) => ts(Math.floor(Number(x.ts) / 1000)));
  if (starts.length) L.push(`Last starts: ${starts.join(", ")}`);
  const w = whyFailing(id, nowS() - DAY, nowS());
  if (w.length) L.push(`What its failing API calls (24 h) have in common: ${w.map((x) => x.at ? `${new Date(x.at).toISOString().slice(0, 16).replace("T", " ")} UTC ${x.text}` : x.text).join("; ")}`);
  return { text: L.join("\n"), serverId: p.server_id, p };
}

function serviceStored(id: number): string {
  const s = one<any>("SELECT s.name, s.server_id, v.name AS server FROM omn_services s LEFT JOIN servers v ON v.id=s.server_id WHERE s.id=$1", [id]);
  if (!s) return "API not found.";
  const now = nowS(), L: string[] = [];
  const day = windowSummary([id], now - DAY, now), prev = windowSummary([id], now - 2 * DAY, now - DAY), week = windowSummary([id], now - 7 * DAY, now);
  const line = (w: typeof day) => `${w.total} requests, failed ${r1(w.error_rate)}% (5xx ${w.err_5xx}, 4xx ${w.err_4xx}, empty 200 ${w.empty_200}), average ${r0(w.avg_ms)} ms, p95 ${w.p95_ms != null ? `${r0(w.p95_ms)} ms` : "n/a"}`;
  L.push(`API ${s.name} on server ${s.server ?? "?"}`, `Last 24 h: ${line(day)}`, `24 h before: ${line(prev)}`, `Last 7 days: ${line(week)}`);
  const codes = statusCodes([id], now - DAY, now).slice(0, 8);
  if (codes.length) L.push(`Status codes (24 h): ${codes.map((c) => `${c.status} ×${c.n}`).join(", ")}`);
  const failing = endpointTable([id], now - DAY, now, { sort: "failed", limit: 8 }).rows.filter((r: any) => r.failed > 0);
  if (failing.length) L.push(`Endpoints failing most (24 h): ${failing.map((r: any) => `${r.endpoint} ${r.failed} of ${r.total} (5xx ${r.err_5xx})`).join("; ")}`);
  const slow = endpointTable([id], now - DAY, now, { sort: "slow", limit: 6 }).rows.filter((r: any) => r.avg_ms != null);
  if (slow.length) L.push(`Slowest endpoints (24 h, average / max ms): ${slow.map((r: any) => `${r.endpoint} ${r0(r.avg_ms)}/${r0(r.max_ms)}`).join("; ")}`);
  const hours = q<any>(`SELECT (bucket/3600)%24 AS h, sum(total) AS tot, sum(err_5xx) AS e FROM api_stats WHERE service_id=$1 AND bucket >= $2 GROUP BY 1 ORDER BY tot DESC LIMIT 3`, [id, now - 7 * DAY]);
  if (hours.length) L.push(`Busiest hours over 7 days (UTC): ${hours.map((x) => `${String(x.h).padStart(2, "0")}:00 ${x.tot} requests (${x.e} 5xx)`).join(", ")}`);
  const why = failureText({ serviceId: id });
  if (why.length) L.push(`Why its calls fail (looked up on the server):${list(why)}`);
  const normal = behaviourText(id);
  if (normal.length) L.push(`What is normal for this app (learned from its requests):${list(normal)}`);
  if (s.server_id) {
    const m = one<any>(`SELECT avg(cpu_sum*1.0/n)/10 AS cpu, max(cpu_max)/10.0 AS cmax, avg(ram_sum*1.0/n)/10 AS ram FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND n > 0`, [s.server_id, now - DAY]);
    if (m?.cpu != null) L.push(`Its server, last 24 h: CPU average ${r0(m.cpu)}%, highest ${r0(m.cmax)}%, memory average ${r0(m.ram)}%`);
  }
  return L.join("\n");
}

function azureStored(): string {
  const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
  const snap = buildSnapshot({ scope: "cost", from: iso(Date.now() - 30 * DAY * 1000), to: iso(Date.now() - DAY * 1000) });
  const orphans = q<any>("SELECT title, evidence FROM ai_findings WHERE server_id=0 AND status='open' LIMIT 8");
  return `${snap.slice(0, 9000)}${orphans.length ? `\nResources billed without their VM:\n${orphans.map((o) => `- ${o.title} — ${o.evidence}`).join("\n")}` : ""}`;
}

function alertsStored(): string {
  const open = q<any>(`SELECT a.severity, a.title, s.name AS server, a.created_at FROM alerts a LEFT JOIN servers s ON s.id=a.server_id
    WHERE a.status IN ('open','acknowledged') ORDER BY CASE a.severity WHEN 'critical' THEN 0 ELSE 1 END, a.created_at DESC LIMIT 25`);
  const rep = q<any>(`SELECT a.title, s.name AS server, count(*) AS n FROM alerts a LEFT JOIN servers s ON s.id=a.server_id WHERE a.created_at >= $1
    GROUP BY a.title, a.server_id ORDER BY n DESC LIMIT 10`, [nowS() - 7 * DAY]);
  const bursts = alertBursts(nowS() - 7 * DAY, nowS() + 60);
  return [`Open alerts (${open.length}): ${open.map((a) => `${a.severity} ${a.server ?? ""} ${a.title} (since ${new Date(a.created_at).toISOString().slice(0, 16).replace("T", " ")})`).join("; ") || "none"}`,
    `Most repeated alerts, 7 days: ${rep.map((r) => `${r.title}${r.server ? ` on ${r.server}` : ""} ×${r.n}`).join("; ") || "none"}`,
    ...(bursts.length ? [`Several servers unreachable at the same time, 7 days (the dashboard's own connection, not the servers): ${bursts.slice(-5).map((b) => `${new Date(b.at).toISOString().slice(0, 16).replace("T", " ")} UTC ${b.servers.join(", ")}`).join("; ")}`] : [])].join("\n");
}

function globalStored(topics: Topic[] | null): string {
  const about = (...t: Topic[]) => !topics || t.some((x) => topics.includes(x));
  const servers = q<any>("SELECT id, name, status FROM servers WHERE NOT deleting AND enabled ORDER BY name");
  const L = [`Servers (${servers.length}): ${servers.map((s) => { const l = manager.get(s.id)?.live; return `${s.name} ${s.status}${l?.online ? ` CPU ${l.cpu}% RAM ${l.ram}% disk ${l.disk}%` : ""}`; }).join("; ")}`];
  // nothing specific asked: what the dashboard ranks first right now, with what to do
  if (!topics) L.push(`Most urgent now, ranked:\n${topView({ limit: 12 }).items.map((i) => `- ${i.severity} ${i.server?.name ?? "Azure"}: ${i.title}${i.text ? ` — ${i.text.slice(0, 200)}` : ""} DO: ${i.action.split("\n")[0].slice(0, 220)}`).join("\n") || "nothing"}`);
  else {
    const f = q<any>(`SELECT s.name AS server, f.severity, f.role, f.title, f.evidence, f.action, f.saving FROM ai_findings f LEFT JOIN servers s ON s.id=f.server_id WHERE f.status='open' AND (f.severity <> 'info' OR f.saving > 0) AND (f.server_id = 0 OR (s.id IS NOT NULL AND NOT s.deleting))
      ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, COALESCE(f.saving,0) DESC LIMIT 200`).filter((x) => about(x.role)).slice(0, 18);
    if (f.length) L.push(`Open findings:\n${f.map((x) => `- ${x.severity} ${x.server ?? "Azure"} ${x.role}: ${x.title}${x.saving ? ` (about ${r0(x.saving)} a month)` : ""} — ${x.evidence.slice(0, 160)} FIX: ${x.action.split("\n")[0].slice(0, 160)}`).join("\n")}`);
  }
  const kept = choicesText();
  if (kept.length) L.push(`Chosen by the admins, never suggest these (also not inside another fix):${list(kept)}`);
  const al = one<{ n: number }>("SELECT count(*) AS n FROM alerts WHERE status IN ('open','acknowledged')")?.n ?? 0;
  L.push(`Open alerts: ${al}`);
  const apis = !about("apis") ? [] : q<any>(`SELECT o.name, sum(a.total) AS tot, sum(a.err_5xx) AS e FROM api_stats a JOIN omn_services o ON o.id=a.service_id WHERE a.bucket >= $1 AND NOT o.deleting
    GROUP BY a.service_id HAVING tot > 0 ORDER BY e * 1.0 / tot DESC LIMIT 6`, [nowS() - DAY]);
  if (apis.length) L.push(`APIs by 5xx rate (24 h): ${apis.map((a) => `${a.name} ${r1((a.e / a.tot) * 100)}% of ${a.tot}`).join("; ")}`);
  if (about("cost")) try { const mt = monthTotals(); if (mt.mtd) L.push(`Azure this month so far ${r0(mt.mtd)}, forecast ${r0(mt.forecast)}`); } catch { /* no Azure */ }
  return L.join("\n");
}

// ---------------- a process's recent errors (read-only, capped, secrets masked) ----------------
async function processLogs(p: any): Promise<Check | null> {
  const agent = manager.get(p.server_id);
  if (!agent?.live.online) return null;
  const sq = (x: string) => `'${x.replace(/'/g, `'\\''`)}'`;
  const pick = "grep -aiE 'error|exception|fatal|fail|warn|denied|refused|timeout|killed' | tail -n 40";
  let cmd = "";
  if (p.kind === "pm2") { const f = [p.state?.err_log, p.state?.out_log].filter(Boolean).map(sq).join(" "); if (f) cmd = `tail -q -n 400 ${f} 2>/dev/null | ${pick}`; }
  else if (p.kind === "systemd") cmd = `journalctl -u ${sq(p.key)} -n 400 --no-pager -o short-iso 2>/dev/null | ${pick}`;
  if (!cmd) return p.last_capture ? { title: "Last screen of the tmux pane", ok: true, text: maskSecrets(String(p.last_capture)).split("\n").slice(-30).join("\n") } : null;
  const r = await agent.exec(`timeout 20 nice -n 19 bash -c ${sq(cmd)}`, 30000);
  return { title: "Recent error / warning lines", ok: true, text: maskSecrets(r.stdout).split("\n").map((l) => l.slice(0, 300)).join("\n").trim() || "none in the last 400 lines" };
}

// ---------------- attacks, and what can be cleared ----------------
/** Who attacks what right now and what was done about it, from the security watch (no command on a server). */
export function attackText(serverId?: number): string {
  const name = new Map(q<{ id: number; name: string }>("SELECT id, name FROM servers").map((s) => [s.id, s.name]));
  const list = openThreats(serverId, 200), L: string[] = [];
  const ids = serverId ? [serverId] : [...manager.agents.keys()];
  L.push(`Blocking attackers automatically: ${ids.every((i) => autoBlocks(i)) && ids.length ? "on" : ids.some((i) => autoBlocks(i)) ? `on for ${ids.filter((i) => autoBlocks(i)).map((i) => name.get(i)).join(", ")}` : "off (they are offered on the Security page with a Block button)"}`);
  if (list.length) L.push(`Attackers of the last 24 h (${list.length}${list.length > 15 ? ", the 15 busiest" : ""}):${[...list].sort((a, b) => b.hits - a.hits).slice(0, 15).map((t) => `\n  - ${t.ip} on ${name.get(t.server_id)}: ${KIND_TEXT[t.kind]}, ${t.target}; ${t.facts.slice(0, 2).join("; ")}; ${t.state === "blocked" ? "BLOCKED" : t.state === "cloudflare" ? "not blocked (arrives through Cloudflare)" : "not blocked"}`).join("")}`);
  else L.push("No attackers in the last 24 h.");
  for (const id of ids) {
    const g = guardState(id);
    if (!g) { if (serverId) L.push("The security watch has not looked at this server yet (it starts a minute after the dashboard)."); continue; }
    if (!serverId && !g.ssh.tries && !g.db.some((d) => !d.local)) continue;
    L.push(`${name.get(id)}: SSH on port ${g.sshPorts.join(", ")}, ${g.ssh.tries} failed logins from ${g.ssh.ips} addresses in 24 h${g.db.length ? `; databases: ${g.db.map((d) => `${d.name} ${d.port} ${d.local ? "localhost only" : `listens on ${d.addr}${d.access && d.access.reach !== "unknown" ? `, ${accessText({ ...d.access, port: d.port, name: d.name, at: 0 })}` : ""}${d.outside.length ? `, connected from addresses it is not shared with: ${d.outside.slice(0, 5).join(", ")}` : ", no unexpected outside connection now"}`}`).join("; ")}` : ""}`);
  }
  const judged = q<{ ip: string; why: string | null; note: string | null; server_id: number }>(`SELECT ip, verdict_why AS why, note, server_id FROM sec_threats WHERE state='ok' AND last_s > $1${serverId ? " AND server_id=$2" : ""} ORDER BY last_s DESC LIMIT 6`, serverId ? [nowS() - DAY, serverId] : [nowS() - DAY]);
  if (judged.length) L.push(`Looked at and judged normal: ${judged.map((j) => `${j.ip} (${j.note ?? j.why ?? "marked as ours"})`).join("; ")}`);
  return L.join("\n");
}

const FRESH_S = 3 * 3600;
/** What can be cleared on a server: from a check now, or from the scan when that is at most three hours old (no need to search the disk twice). */
async function clearable(serverId: number): Promise<{ check: Check; groups: Cleanup[] }> {
  const last = latestScan(serverId), age = last ? nowS() - Math.floor(new Date(last.ts).getTime() / 1000) : Infinity;
  let scan: ScanData | null = withDiskLists(serverId, last?.data ?? null), title = "What can be cleared (read-only check)", ok = true, failed = "";
  if (age > FRESH_S) {
    try {
      const d = parseScan(await runScanScript(serverId, CHECKS.find((c) => c.name === "cleanup")!.sections, 150));
      scan = { ...withDiskLists(serverId, d)!, cache: d.cache ?? last?.data.cache };
    } catch (e: any) { failed = String(e?.message ?? e); ok = !!scan; title = scan ? "What can be cleared (last scan)" : "What can be cleared"; }
  }
  const groups = cleanup(serverId, scan);
  const disks = (scan?.df ?? []).map((x) => `${x.mount} ${x.sizeKb ? Math.round((x.usedKb / x.sizeKb) * 100) : "?"}% of ${gb(x.sizeKb)}`).join(", ");
  const text = [failed ? `The check could not run now (${failed})${scan ? `: from the scan of ${ts(Math.floor(new Date(last!.ts).getTime() / 1000))} UTC` : ""}` : "", disks ? `Disks: ${disks}` : "",
    ...groups.map((g) => `${g.title}${g.kb ? ` (${sizeText(g.kb)} in ${g.items.length})` : ` (${g.items.length})`}, how: ${g.how}${list(g.items.slice(0, 8).map((i) => `${i.name}${i.kb ? ` ${sizeText(i.kb)}` : ""}${i.note ? ` (${i.note})` : ""}`))}${g.items.length > 8 ? `\n  - and ${g.items.length - 8} more` : ""}`),
    groups.length || !scan ? "" : "Nothing unused was found."].filter(Boolean).join("\n");
  return { check: { title, ok, text: text || failed }, groups };
}

/** The user says findings were dealt with: look again instead of repeating the old answer. Returns what came out of it. */
async function dealtWith(p: Plan): Promise<string[]> {
  const out: string[] = [];
  if (p.cloud) {
    const before = q<{ id: number; title: string }>("SELECT id, title FROM ai_findings WHERE server_id=0 AND status='open'");
    try {
      await recheckCloud();
      const open = new Set(q<{ id: number }>("SELECT id FROM ai_findings WHERE server_id=0 AND status='open'").map((x) => x.id));
      const gone = before.filter((b) => !open.has(b.id));
      out.push(`Asked Azure again just now: ${gone.length ? `no longer there, removed from the findings: ${gone.map((g) => g.title).join("; ")}` : "nothing changed there"}${open.size ? `. Azure still lists: ${before.filter((b) => open.has(b.id)).slice(0, 5).map((b) => b.title).join("; ")}` : ""}`);
    } catch (e: any) { out.push(`Azure could not be asked again (${String(e?.message ?? e).slice(0, 120)})`); }
  }
  const mine = p.done.map((id) => one<{ id: number; server_id: number; title: string }>("SELECT id, server_id, title FROM ai_findings WHERE id=$1 AND status='open'", [id])).filter((x): x is { id: number; server_id: number; title: string } => !!x && (x.server_id > 0 || !p.cloud));
  for (const f of mine) run("UPDATE ai_findings SET status='done' WHERE id=$1", [f.id]);
  if (mine.length) {
    out.push(`Marked as done: ${mine.map((f) => f.title).join("; ")}. The server is checked again in the background; what is still true comes back`);
    const sid = mine.find((f) => f.server_id)?.server_id;
    if (sid) void runInsights({ serverId: sid, force: true }).catch(() => undefined);
  }
  return out;
}

// ---------------- the answer ----------------
const SYSTEM = `You are the operations assistant of a server monitoring dashboard: an experienced Linux system administrator, security engineer and cloud cost engineer who looks after these servers.
Answer exactly the QUESTION, in the form it needs: a yes / no or a number first when that is asked, a list of the exact files when files are asked, cause then fix when something is wrong. Short: at most 7 markdown bullets; a table only to compare several items (its own block, the header row, then one row per line, never inside a bullet).
Numbers, names, paths and causes about these servers come only from the DATA; keep each pid with its own user and name exactly as listed. If the DATA cannot answer it, say in one sentence what is missing. For general how-to questions use your own knowledge and fit it to the server in the DATA.
WHAT THE TEAM SAID is true and stronger than the DATA: never suggest something they said is done, deleted or wanted that way.
Do not repeat an answer given EARLIER IN THIS CHAT: go deeper, or say what is new. Leave out what is normal and what was not asked.
Give the decision: what to do, in which order, with the exact command or setting, and what it changes.
Safety: these are production servers. Never suggest kill, reboot or stopping a process as the fix; if a restart is truly needed, through its manager (pm2 / systemctl) at a quiet hour.
Never give a step that could cut off remote access or lose data without the safe order in the same line. Files: say how to check nothing uses them before deleting.
Map apps: thousands of tile requests from one address are normal use, not an attack. A 401 followed by success is a token renewal, not a fault.
Azure: suggest deleting only what the DATA marks as left over (billed without its VM, or parts of a VM marked STOPPED OR DELETED), always with "snapshot a data disk first". A disk, IP or account of a running VM or service is never "unused": for those suggest a smaller size or tier, reserved instances, or checking what grew, not deleting.
Size: judge a VM only by the CPU / RAM and the verdict in the DATA; a VM without them cannot be judged: say so. Never judge size from its cost, and never name a disk tier, SKU or price that is not in the DATA.`;
const MAX_DATA = 15000;
let inflight = 0;

export async function ask(scope: Scope, question: string, history: ChatTurn[], admin: boolean, by = "admin"): Promise<ChatAnswer> {
  const t0 = Date.now(), info = scopeInfo(scope), home = scopeServer(scope), known = memories(scope);
  const checks: Check[] = [], data: string[] = [], clear: ChatAnswer["clear"] = [];
  let note: string | undefined;
  const ready = providerReady("local");
  if (ready && tokensUsed() >= insightsSettings().monthlyTokens) throw new AiError("The monthly token limit is reached (AI insights → Settings)", 429);
  if (ready && inflight >= 2) throw new AiError("The model is answering two questions already — try again in a moment", 429);
  if (ready) inflight++;
  try {
    const plan = await makePlan({ scope, title: info.title, serverId: home, question, history, memories: known, ready });
    const names = new Map(q<{ id: number; name: string }>("SELECT id, name FROM servers").map((s) => [s.id, s.name]));
    const targets = scope.kind === "azure" ? [] : [...new Set([...(home ? [home] : []), ...plan.servers])].slice(0, 2);
    // ---- what the user tells us ----
    let memory: Memory | null = null;
    if (admin && (plan.done.length || plan.cloud)) { const r = await dealtWith(plan); if (r.length) data.push(`JUST CHECKED BECAUSE OF THE USER'S MESSAGE:\n${r.map((x) => `- ${x}`).join("\n")}`); }
    // about one server, said on a page for all of them: kept with that server
    if (admin && plan.remember) memory = addMemory(!scope.id && targets.length === 1 ? { kind: "server", id: targets[0] } : scope, plan.remember, by);

    // ---- live checks ----
    const picked = new Set(plan.checks);
    // nothing specific on a server's page and no model to choose: memory and CPU now
    if (!picked.size && plan.by === "words" && scope.kind === "server") { picked.add("memory"); picked.add("cpu"); }
    if (scope.kind === "process" && plan.by === "words") picked.delete("services");
    const attacks = picked.delete("attacks"), clean = picked.delete("cleanup");
    if (clean) { picked.delete("disk"); picked.delete("log rotation"); }   // the cleanup check has their lists
    const needLive = plan.full || picked.size > 0 || clean;
    const liveOn = async (serverId: number) => {
      const on = targets.length > 1 || !home ? `${names.get(serverId)}: ` : "";
      if (plan.full) {
        try {
          const scan = await scanServer(serverId), b = buildServer(serverId, azureCtx(), scan);
          saveFindings(serverId, b.findings);
          checks.push({ title: `${on}Full scan (read-only)`, ok: true, text: describeScan(scan) });
          data.push(`${on}FINDINGS OF THE FULL SCAN:\n${b.findings.map((f) => `- ${f.severity} ${f.role}: ${f.title} — ${f.evidence} FIX: ${f.action.split("\n")[0].slice(0, 200)}`).join("\n") || "none"}`);
          for (const r of ROLES) data.push(`${on}${r.toUpperCase()} FACTS:\n${b.facts[r].map((f) => `- ${f.text}`).join("\n")}`);
        } catch (e: any) { checks.push({ title: `${on}Full scan`, ok: false, text: String(e?.message ?? e) }); }
        return;
      }
      if (clean) { const c = await clearable(serverId); checks.push({ ...c.check, title: on + c.check.title }); if (c.groups.length) clear.push({ server: names.get(serverId) ?? "", groups: c.groups }); }
      const use = CHECKS.filter((c) => picked.has(c.name) && c.sections.length);
      if (!use.length) return;
      const title = `${on}Live check: ${use.map((c) => c.name).join(", ")}`;
      try { checks.push({ title: `${title} (read-only)`, ok: true, text: describeScan(parseScan(await runScanScript(serverId, [...new Set(use.flatMap((c) => c.sections))], 150))) }); }
      catch (e: any) { checks.push({ title, ok: false, text: String(e?.message ?? e) }); }
    };
    if (needLive && targets.length) {
      if (admin) await Promise.all(targets.map(liveOn));
      else note = "Live checks on servers are for admins: this answer uses the dashboard's stored numbers.";
    }
    if (!home && !targets.length && clean) {
      // no server named: what the last scans found, the fullest disks first
      const all = [...names.keys()].map((id) => ({ id, pct: Math.max(0, ...(manager.get(id)?.live.disks ?? []).map((d) => d.pct)), groups: cleanup(id, withDiskLists(id, latestScan(id)?.data ?? null)).filter((g) => g.kb > 0) }))
        .filter((x) => x.groups.length).sort((a, b) => b.pct - a.pct).slice(0, 6);
      for (const x of all) clear.push({ server: names.get(x.id)!, groups: x.groups });
      if (all.length) data.push(`WHAT CAN BE CLEARED (last scan of each server):\n${all.map((x) => `- ${names.get(x.id)} (fullest disk ${Math.round(x.pct)}%): ${x.groups.slice(0, 4).map((g) => `${g.title} ${sizeText(g.kb)}: ${topOf(g.items, 3)}`).join("; ")}`).join("\n")}`);
    }
    if (attacks || plan.topics?.includes("security") || scope.kind === "global" && !plan.topics) {
      const t = attackText(targets[0]);
      if (attacks) checks.push({ title: "Attacks and blocks, last 24 h", ok: true, text: t }); else data.push(`ATTACKS:\n${t}`);
    }

    // ---- stored numbers ----
    if (scope.kind === "process" && scope.id) {
      const st = processStored(scope.id);
      data.push(`STORED:\n${st.text}`);
      if (st.p && admin) { try { const c = await processLogs(st.p); if (c) checks.push(c); } catch (e: any) { checks.push({ title: "Recent errors", ok: false, text: String(e?.message ?? e) }); } }
      else if (!admin) note = "Live checks are for admins: this answer uses the dashboard's stored numbers.";
    } else if (scope.kind === "service" && scope.id) data.push(`STORED:\n${serviceStored(scope.id)}`);
    else if (scope.kind === "azure") data.push(azureStored());
    else if (scope.kind === "alerts") data.push(alertsStored());
    else if (scope.kind === "global" && !targets.length) { data.push(globalStored(plan.topics)); if (plan.topics?.includes("cost")) data.push(azureStored().slice(0, 6000)); }
    for (const id of scope.kind === "process" || scope.kind === "service" ? targets.filter((t) => t !== home) : targets) data.push(`STORED:\n${serverStored(id, plan.topics, !(admin && plan.full))}`);
    for (const c of checks) if (c.ok) data.unshift(`LIVE — ${c.title}:\n${c.text}`); else data.unshift(`LIVE — ${c.title}: failed (${c.text})`);

    const base = { checks, scope: info.title, note, clear, memory };
    if (!ready) return { ...base, answer: null, model: null, tokensIn: null, tokensOut: null, ms: Date.now() - t0, note: "The AI model is not connected: the checks are shown without an answer." };

    const past = history.slice(-4).map((h) => `Q: ${h.q.slice(0, 300)}\nA: ${h.a.slice(0, 500)}`).join("\n");
    const told = memory && !known.some((k) => k.id === memory!.id) ? [memory, ...known] : known;
    let text = data.join("\n\n");
    if (text.length > MAX_DATA) text = `${text.slice(0, MAX_DATA)}\n… (cut)`;
    const prompt = `SCOPE: ${info.title}\nNOW: ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC\n${told.length ? `WHAT THE TEAM SAID:\n${told.map((m) => `- ${m.text}`).join("\n")}\n` : ""}${past ? `EARLIER IN THIS CHAT:\n${past}\n` : ""}\nDATA:\n${text}\n\nQUESTION: ${question}`;
    const a = await generate("local", SYSTEM, prompt, undefined, { ctx: 8192, maxTokens: 650, direct: true });
    const ti = a.tokensIn ?? Math.ceil((SYSTEM.length + prompt.length) / 3.5), to = a.tokensOut ?? Math.ceil(a.text.length / 3.5);
    recordUsage(ti, to);
    return { ...base, answer: a.text.trim() || "The model gave an empty answer — ask again or rephrase.", model: a.model, tokensIn: ti + plan.tokens[0], tokensOut: to + plan.tokens[1], ms: Date.now() - t0 };
  } finally { if (ready) inflight--; }
}

export const _test = { CHECKS, FULL, SYSTEM };
export { SYSTEM as CHAT_SYSTEM };
