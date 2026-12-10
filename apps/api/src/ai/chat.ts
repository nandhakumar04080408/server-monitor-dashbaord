// The AI chat pane: questions about what the user is looking at (a server, a process, an API, Azure cost, alerts, or
// everything). The dashboard gathers the facts first — its stored numbers and, for a server, read-only live checks
// chosen from the question's words (memory, CPU now, disk, log rotation, network, security, failed units, a full scan) —
// then the local model answers from those facts only. The model never chooses or writes a command.
import { q, one, nowS } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { maskSecrets } from "../omn/tailer.js";
import { windowSummary, endpointTable, statusCodes } from "../omn/analytics.js";
import { monthTotals } from "../cloud/budget.js";
import { generate, providerReady, AiError } from "./providers.js";
import { buildSnapshot } from "./snapshot.js";
import { runScanScript, parseScan, scanServer, latestScan, type ScanData } from "./scan.js";
import { alertBursts } from "./decide.js";
import { buildServer, saveFindings, azureCtx, insightsSettings, tokensUsed, recordUsage, ROLES } from "./insights.js";

export type ScopeKind = "server" | "process" | "service" | "azure" | "alerts" | "global";
export interface Scope { kind: ScopeKind; id?: number }
export interface ChatTurn { q: string; a: string }
export interface Check { title: string; text: string; ok: boolean }
export interface ChatAnswer { answer: string | null; checks: Check[]; scope: string; model: string | null; tokensIn: number | null; tokensOut: number | null; ms: number; note?: string }

const DAY = 86400;
const r0 = (v: number | null | undefined) => (v == null ? "?" : String(Math.round(v)));
const r1 = (v: number | null | undefined) => (v == null ? "?" : String(Math.round(v * 10) / 10));
const gb = (kb: number) => `${Math.round((kb / 1048576) * 10) / 10} GB`;
const mb = (kb: number) => (kb >= 1048576 ? gb(kb) : `${Math.round(kb / 1024)} MB`);
const ts = (s: number) => new Date(s * 1000).toISOString().slice(0, 16).replace("T", " ");
const list = (items: string[]) => items.map((x) => `\n  - ${x}`).join("");

// ---------------- what the pane shows for each page ----------------
export function scopeInfo(s: Scope): { title: string; hint: string; suggestions: string[] } {
  if (s.kind === "server" && s.id) {
    const r = one<{ name: string }>("SELECT name FROM servers WHERE id=$1", [s.id]);
    return { title: r ? `Server ${r.name}` : "Server", hint: "Ask about this server — the answer checks it live (read-only).",
      suggestions: ["Why is RAM high?", "What uses CPU right now?", "Which log files need rotation?", "Find issues on this server", "Is this server too big for its load?"] };
  }
  if (s.kind === "process" && s.id) {
    const r = one<{ name: string; server: string }>("SELECT p.display_name AS name, s.name AS server FROM processes p JOIN servers s ON s.id=p.server_id WHERE p.id=$1", [s.id]);
    return { title: r ? `${r.name} on ${r.server}` : "Process", hint: "Ask about this process: its memory, CPU, restarts and recent errors.",
      suggestions: ["Why does it restart?", "Show its recent errors", "Is its memory growing?", "How much CPU does it use?"] };
  }
  if (s.kind === "service" && s.id) {
    const r = one<{ name: string }>("SELECT name FROM omn_services WHERE id=$1", [s.id]);
    return { title: r ? `API ${r.name}` : "API", hint: "Ask about this API: failures, slow endpoints, traffic.",
      suggestions: ["Why are requests failing?", "Which endpoints are slowest?", "When is traffic highest?", "Is its server the cause?"] };
  }
  if (s.kind === "azure") return { title: "Azure cost", hint: "Ask about Azure cost: what changed, what to cut, per resource.",
    suggestions: ["Why did the cost go up?", "What can we cut this month?", "Which VMs are too big?", "Which resources are left without a VM?"] };
  if (s.kind === "alerts") return { title: "Alerts", hint: "Ask about the alerts: what needs attention, what repeats.",
    suggestions: ["What needs attention now?", "Which alerts repeat most?", "Which server causes most alerts?"] };
  return { title: "All servers", hint: "Ask about the whole estate: servers, APIs, cost and findings.",
    suggestions: ["Which server needs attention first?", "Where can we save money?", "Any security risks?", "Which APIs fail most?"] };
}

// ---------------- live checks on a server (sections of probe/omn-scan.sh) ----------------
const CHECKS: { name: string; words: RegExp; sections: string[] }[] = [
  { name: "memory", words: /\b(ram|memory|mem|swap|oom|leak)/i, sections: ["info", "mem", "topmem"] },
  { name: "cpu", words: /\b(cpu|load|slow|busy|hang|spike|lag|iowait|performance)/i, sections: ["info", "cpunow", "topcpu"] },
  { name: "disk", words: /\b(disk|space|storage|full|inode|folder|large file|big file|du)\b/i, sections: ["df", "du", "big"] },
  { name: "log rotation", words: /(rotat|logs? (size|are big|are large|grow)|big logs?|large logs?)/i, sections: ["rotate", "oldlogs", "df"] },
  { name: "network", words: /\b(network|connection|traffic|bandwidth|socket|ddos|port|listen)/i, sections: ["net", "ports"] },
  { name: "security", words: /\b(secur|vulnerab|harden|ssh|firewall|attack|brute|login|patch|cert|ssl|tls|update)/i, sections: ["ports", "fw", "sshd", "auth", "upd", "cert", "users"] },
  { name: "services", words: /\b(service|down|stopped|crash|restart|failed|unit)/i, sections: ["failed"] },
];
const FULL = /(find (the )?(issues|problems)|full (scan|check)|scan (this|the) server|health ?check|audit|check (everything|all)|what('?s| is) wrong)/i;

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
  if (d.big.length) L.push(`Files over 200 MB:${list(d.big.slice(0, 10).map((b) => `${b.path}: ${mb(b.kb)}, changed ${ts(b.mtime).slice(0, 10)}`))}`);
  if (d.rotate.length) L.push(`Log files over 100 MB:${list(d.rotate.slice(0, 15).map((r) => `${r.path}: ${mb(r.kb)}, rotated by ${r.by === "none" ? "nothing (never rotated)" : r.by}`))}`);
  if (d.oldLogs) L.push(`Rotated old logs in /var/log: ${d.oldLogs.count} files, ${mb(d.oldLogs.kb)}`);
  if (d.net) L.push(`Connections: ${Object.entries(d.net.states).map(([k, v]) => `${k} ${v}`).join(", ")}; most connections from: ${d.net.peers.slice(0, 8).map(([ip, n]) => `${ip} (${n})`).join(", ") || "none"}`);
  if (d.ports.length) L.push(`Listening ports: ${[...new Map(d.ports.map((p) => [`${p.port}/${p.proto}/${p.local}`, p])).values()].slice(0, 25).map((p) => `${p.port}/${p.proto} ${p.proc || "?"} on ${p.local ? "localhost only" : "all networks"}`).join(", ")}`);
  if (Object.keys(d.fw).length) L.push(`Firewall: ${Object.entries(d.fw).map(([k, v]) => `${k} ${v || "unknown (needs sudo)"}`).join(", ")}`);
  if (Object.keys(d.sshd).length) L.push(`SSH: ${Object.entries(d.sshd).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  if (d.auth) L.push(`Failed SSH logins in 24 h: ${d.auth.total}${d.auth.ips.length ? ` (most from ${d.auth.ips.map(([ip, n]) => `${ip} ${n}`).join(", ")})` : ""}`);
  if (d.upd) L.push(`Pending updates: ${d.upd.total}, security ${d.upd.security}${d.info.reboot_required ? "; reboot required" : ""}`);
  if (d.certs.length) L.push(`Certificates: ${d.certs.map((c) => `${c.subject} expires ${ts(c.end).slice(0, 10)}`).join(", ")}`);
  if (d.uid0.length) L.push(`Extra uid-0 accounts: ${d.uid0.join(", ")}`);
  if (d.groups.length) L.push(`Admin groups: ${d.groups.map((g) => `${g.group}: ${g.members}`).join("; ")}`);
  if (d.failed.length) L.push(`Failed systemd units: ${d.failed.join(", ")}`);
  if (d.busy?.length) L.push(`Skipped because the server is busy right now: ${d.busy.join(", ")}`);
  if (d.info.root === "no") L.push("(checked without root: process names of ports, SSH settings and logs may be missing)");
  return L.join("\n");
}

// ---------------- the dashboard's stored numbers ----------------
function serverStored(id: number, withFacts = true): string {
  const s = one<{ name: string; status: string; info: any }>("SELECT name, status, info FROM servers WHERE id=$1", [id]);
  if (!s) return "Server not found.";
  const live = manager.get(id)?.live;
  const L: string[] = [`Server ${s.name}: status ${s.status}${live ? `; now CPU ${live.cpu}%, memory ${live.ram}% (${live.ramUsedGb} of ${live.ramTotalGb} GB), disk ${live.disk}%, load ${live.load1} on ${live.cores} cores, up ${Math.round(live.uptimeS / DAY)} days` : ""}`];
  const since = nowS() - DAY;
  const m = one<any>(`SELECT avg(cpu_sum*1.0/n)/10 AS cpu, max(cpu_max)/10.0 AS cmax, avg(ram_sum*1.0/n)/10 AS ram, max(ram_sum*1.0/n)/10 AS rmax FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND n > 0`, [id, since]);
  if (m?.cpu != null) {
    const busy = one<{ h: number; c: number }>(`SELECT (ts/3600)%24 AS h, avg(cpu_sum*1.0/n)/10 AS c FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND n > 0 GROUP BY 1 ORDER BY 2 DESC LIMIT 1`, [id, nowS() - 7 * DAY]);
    L.push(`Last 24 h: CPU average ${r0(m.cpu)}%, highest ${r0(m.cmax)}%; memory average ${r0(m.ram)}%, highest ${r0(m.rmax)}%${busy ? `; busiest hour over 7 days ${String(busy.h).padStart(2, "0")}:00 UTC (CPU ${r0(busy.c)}%)` : ""}`);
  }
  // monitored processes: memory now and 24 h ago (growth = leak?), CPU, restarts
  const procs = q<any>(`SELECT p.display_name AS name, p.kind, p.status,
      (SELECT m.mem_sum*1.0/m.n FROM process_metrics_5m m WHERE m.process_id=p.id AND m.ts >= $2 ORDER BY m.ts LIMIT 1) AS mem0,
      (SELECT m.mem_sum*1.0/m.n FROM process_metrics_5m m WHERE m.process_id=p.id ORDER BY m.ts DESC LIMIT 1) AS mem1,
      (SELECT avg(m.cpu_sum*1.0/m.n)/10 FROM process_metrics_5m m WHERE m.process_id=p.id AND m.ts >= $2) AS cpu,
      (SELECT max(m.restarts) - min(m.restarts) FROM process_metrics_5m m WHERE m.process_id=p.id AND m.ts >= $2) AS rs
    FROM processes p WHERE p.server_id=$1 AND NOT p.hidden AND p.status <> 'missing' AND (p.monitored OR p.kind='pm2')`, [id, since]);
  const top = procs.filter((p) => p.mem1 != null).sort((a, b) => b.mem1 - a.mem1).slice(0, 8);
  if (top.length) L.push(`Monitored processes (memory 24 h ago → now, average CPU, restarts in 24 h): ${top.map((p) => `${p.name} ${r0(p.mem0)}→${r0(p.mem1)} MB, CPU ${r1(p.cpu)}%, restarts ${p.rs ?? 0}${p.status !== "running" ? `, ${p.status}` : ""}`).join("; ")}`);
  const down = procs.filter((p) => p.status === "failed" || p.status === "stopped");
  if (down.length) L.push(`Not running: ${down.map((p) => `${p.name} (${p.status})`).join(", ")}`);
  const f = q<any>(`SELECT role, severity, title, evidence FROM ai_findings WHERE server_id=$1 AND status='open' ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END LIMIT 12`, [id]);
  if (f.length) L.push(`Open findings of the nightly check:\n${f.map((x) => `- ${x.severity} ${x.role}: ${x.title} — ${x.evidence}`.slice(0, 260)).join("\n")}`);
  // what the nightly check works out (VM cost and parts, users a day, oversized?, busiest hours, disks, ports …),
  // rebuilt now from the stored numbers and the last scan: no command on the server
  if (withFacts) {
    try {
      const sc = latestScan(id);
      const b = buildServer(id, azureCtx(), sc?.data ?? null);
      for (const r of ROLES) if (b.facts[r].length)
        L.push(`${r[0].toUpperCase()}${r.slice(1)} facts${r !== "cost" && sc ? ` (last scan ${new Date(sc.ts).toISOString().slice(0, 16).replace("T", " ")} UTC)` : ""}:${list(b.facts[r].map((f) => f.text))}`);
    } catch { /* no facts: the rest still answers */ }
  }
  const a = q<any>("SELECT severity, title, created_at FROM alerts WHERE server_id=$1 AND status IN ('open','acknowledged') ORDER BY created_at DESC LIMIT 5", [id]);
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

function globalStored(): string {
  const servers = q<any>("SELECT id, name, status FROM servers WHERE NOT deleting AND enabled ORDER BY name");
  const L = [`Servers (${servers.length}): ${servers.map((s) => { const l = manager.get(s.id)?.live; return `${s.name} ${s.status}${l?.online ? ` CPU ${l.cpu}% RAM ${l.ram}% disk ${l.disk}%` : ""}`; }).join("; ")}`];
  const f = q<any>(`SELECT s.name AS server, f.severity, f.role, f.title, f.saving FROM ai_findings f LEFT JOIN servers s ON s.id=f.server_id WHERE f.status='open' AND f.severity <> 'info'
    ORDER BY CASE f.severity WHEN 'critical' THEN 0 ELSE 1 END, COALESCE(f.saving,0) DESC LIMIT 15`);
  if (f.length) L.push(`Open findings:\n${f.map((x) => `- ${x.severity} ${x.server ?? "Azure"} ${x.role}: ${x.title}`).join("\n")}`);
  const al = one<{ n: number }>("SELECT count(*) AS n FROM alerts WHERE status IN ('open','acknowledged')")?.n ?? 0;
  L.push(`Open alerts: ${al}`);
  const apis = q<any>(`SELECT o.name, sum(a.total) AS tot, sum(a.err_5xx) AS e FROM api_stats a JOIN omn_services o ON o.id=a.service_id WHERE a.bucket >= $1 AND NOT o.deleting
    GROUP BY a.service_id HAVING tot > 0 ORDER BY e * 1.0 / tot DESC LIMIT 6`, [nowS() - DAY]);
  if (apis.length) L.push(`APIs by 5xx rate (24 h): ${apis.map((a) => `${a.name} ${r1((a.e / a.tot) * 100)}% of ${a.tot}`).join("; ")}`);
  try { const mt = monthTotals(); if (mt.mtd) L.push(`Azure this month so far ${r0(mt.mtd)}, forecast ${r0(mt.forecast)}`); } catch { /* no Azure */ }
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

// ---------------- the answer ----------------
const SYSTEM = `You are the operations assistant of a server monitoring dashboard: an experienced Linux system administrator and cloud cost engineer.
Answer the QUESTION using only the DATA (live checks and the dashboard's stored numbers). Name the exact processes, files, resources and numbers.
Give the cause first, then what to do (commands or settings), most important first. If the data cannot answer it, say which check is missing.
Answer only what is asked: leave out other servers, resources and topics. A table only to compare several items: its own block, the header row, then one row per line — never inside a bullet.
Never invent numbers, names or causes; keep each pid with its own user and name exactly as listed. Be brief: at most 6 short markdown bullets; mention only what matters, skip what is normal.
Safety: these are production servers. Find the cause first (what the process does, its threads, logs, recent deploys, schedules).
Never suggest kill, reboot or stopping a process as the fix; if a restart is truly needed, say restart it through its manager (pm2 / systemctl) at a quiet hour.
Never give a step that could cut off remote access or lose data without the safe order in the same line.
Azure: suggest deleting only what the DATA marks as left over (billed without its VM, or parts of a VM marked STOPPED OR DELETED), always with "snapshot a data disk first". A disk, IP or account of a running VM or service is never "unused": for those suggest a smaller size or tier, reserved instances, or checking what grew — not deleting.
Size: judge a VM only by the CPU / RAM and the verdict in the DATA; a VM without them cannot be judged — say so. Never judge size from its cost, and never name a disk tier, SKU or price that is not in the DATA.`;
const MAX_DATA = 11000;
let inflight = 0;

export async function ask(scope: Scope, question: string, history: ChatTurn[], admin: boolean): Promise<ChatAnswer> {
  const t0 = Date.now();
  const info = scopeInfo(scope);
  const checks: Check[] = [];
  const data: string[] = [];
  let note: string | undefined;

  const liveServer = async (serverId: number) => {
    if (!admin) { note = "Live checks on servers are for admins: this answer uses the dashboard's stored numbers."; return; }
    if (FULL.test(question)) {
      try {
        const scan = await scanServer(serverId);
        const b = buildServer(serverId, azureCtx(), scan);
        saveFindings(serverId, b.findings);
        checks.push({ title: "Full scan (read-only)", ok: true, text: describeScan(scan) });
        data.push(`FINDINGS OF THE FULL SCAN:\n${b.findings.map((f) => `- ${f.severity} ${f.role}: ${f.title} — ${f.evidence}`).join("\n") || "none"}`);
        for (const r of ROLES) data.push(`${r.toUpperCase()} FACTS:\n${b.facts[r].map((f) => `- ${f.text}`).join("\n")}`);
      } catch (e: any) { checks.push({ title: "Full scan", ok: false, text: String(e?.message ?? e) }); }
      return;
    }
    const picked = CHECKS.filter((c) => c.words.test(question));
    const use = picked.length ? picked.slice(0, 3) : [CHECKS[0], CHECKS[1]];   // nothing specific: memory + CPU now
    const sections = [...new Set(use.flatMap((c) => c.sections))];
    try {
      const d = parseScan(await runScanScript(serverId, sections, 150));
      checks.push({ title: `Live check: ${use.map((c) => c.name).join(", ")} (read-only)`, ok: true, text: describeScan(d) });
    } catch (e: any) { checks.push({ title: `Live check: ${use.map((c) => c.name).join(", ")}`, ok: false, text: String(e?.message ?? e) }); }
  };

  if (scope.kind === "server" && scope.id) { data.push(`STORED:\n${serverStored(scope.id, !(admin && FULL.test(question)))}`); await liveServer(scope.id); }
  else if (scope.kind === "process" && scope.id) {
    const st = processStored(scope.id);
    data.push(`STORED:\n${st.text}`);
    if (st.p && admin) {
      try { const c = await processLogs(st.p); if (c) checks.push(c); } catch (e: any) { checks.push({ title: "Recent errors", ok: false, text: String(e?.message ?? e) }); }
      if (st.serverId && CHECKS.some((c) => c.words.test(question) && c.name !== "services")) await liveServer(st.serverId);
    } else if (!admin) note = "Live checks are for admins: this answer uses the dashboard's stored numbers.";
  }
  else if (scope.kind === "service" && scope.id) data.push(`STORED:\n${serviceStored(scope.id)}`);
  else if (scope.kind === "azure") data.push(azureStored());
  else if (scope.kind === "alerts") data.push(alertsStored());
  else data.push(globalStored());
  for (const c of checks) if (c.ok) data.unshift(`LIVE — ${c.title}:\n${c.text}`); else data.unshift(`LIVE — ${c.title}: failed (${c.text})`);

  const base = { checks, scope: info.title, note };
  if (!providerReady("local")) return { ...base, answer: null, model: null, tokensIn: null, tokensOut: null, ms: Date.now() - t0, note: "The local model is not set up (AI_LOCAL_URL): the checks are shown, no answer." };
  if (tokensUsed() >= insightsSettings().monthlyTokens) throw new AiError("The monthly token limit is reached (AI insights → Settings)", 429);
  if (inflight >= 2) throw new AiError("The model is answering two questions already — try again in a moment", 429);

  const past = history.slice(-2).map((h) => `Q: ${h.q.slice(0, 300)}\nA: ${h.a.slice(0, 500)}`).join("\n");
  let text = data.join("\n\n");
  if (text.length > MAX_DATA) text = `${text.slice(0, MAX_DATA)}\n… (cut)`;
  const prompt = `SCOPE: ${info.title}\n${past ? `EARLIER IN THIS CHAT:\n${past}\n` : ""}\nDATA:\n${text}\n\nQUESTION: ${question}`;
  inflight++;
  try {
    const a = await generate("local", SYSTEM, prompt, undefined, { ctx: 8192, maxTokens: 500, direct: true });
    const ti = a.tokensIn ?? Math.ceil((SYSTEM.length + prompt.length) / 3.5), to = a.tokensOut ?? Math.ceil(a.text.length / 3.5);
    recordUsage(ti, to);
    return { ...base, answer: a.text.trim() || "The model gave an empty answer — ask again or rephrase.", model: a.model, tokensIn: ti, tokensOut: to, ms: Date.now() - t0 };
  } finally { inflight--; }
}

export const _test = { CHECKS, FULL, SYSTEM };
export { SYSTEM as CHAT_SYSTEM };
