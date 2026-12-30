// The daily scan of a server for the AI insights: probe/omn-scan.sh (read-only, nice 19 / ionice idle, time-limited,
// skipped when the server is busy), run once a day over the server's monitoring connection.
import { readFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { one, q, run } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { shQuote } from "../ssh/transport.js";

const here = dirname(fileURLToPath(import.meta.url));
const SCAN_PATH = [join(here, "../probe/omn-scan.sh"), resolve(here, "../../../../probe/omn-scan.sh"), resolve(process.cwd(), "../../probe/omn-scan.sh")]
  .find((p) => existsSync(p));
const SCAN_SRC = SCAN_PATH ? readFileSync(SCAN_PATH, "utf8").replace(/\r\n/g, "\n") : "";
const KEEP_DAYS = 14;   // one scan a day is kept this long (what grew is worked out by comparing them)

export interface Proc { pid: number; user: string; cpu: number; rssMb: number; ageS: number; name: string }
export interface Port { proto: string; addr: string; port: number; proc: string; local: boolean }
export interface ScanData {
  /** heavy sections skipped because the server was busy */
  busy?: string[];
  /** old scans only (the whole scan used to be skipped when busy) */
  skipped?: string;
  mem: { kb: number; count: number; name: string }[];
  cpuNow: { summary: string; procs: { pid: number; user: string; cpu: number; mem: number; name: string }[] } | null;
  net: { states: Record<string, number>; peers: [string, number][] } | null;
  rotate: { kb: number; mtime: number; by: string; path: string }[];
  info: Record<string, string>;
  ports: Port[]; fw: Record<string, string>; sshd: Record<string, string>;
  auth: { total: number; ips: [string, number][] } | null;
  upd: { mgr: string; total: number; security: number } | null;
  certs: { file: string; end: number; subject: string; sites: string }[];   // sites: the enabled site configs using it
  uid0: string[]; groups: { group: string; members: string }[];
  topCpu: Proc[]; topMem: Proc[]; failed: string[];
  df: { mount: string; type: string; sizeKb: number; usedKb: number; inodePct: number }[];
  du: { kb: number; path: string }[]; big: { kb: number; mtime: number; /** last read */ atime?: number; /** 1 = open now, 2 = in a folder a running program or site uses */ use?: number; path: string }[];
  /** sections stopped by a time limit: their lists are not complete */
  cut?: string[];
  /** folders nobody changed, read or runs anything from for 90 days; deleted files a program still holds open */
  idle?: { kb: number; mtime: number; path: string }[]; open?: { kb: number; proc: string; path: string }[];
  oldLogs: { count: number; kb: number } | null;
  /** caches and journals that can be emptied safely */
  cache?: { kb: number; kind: string; path: string }[];
  /** who may reach a database listening on the network: firewall rules per port (key = port) and the database's own
   *  settings (key = MySQL, PostgreSQL, Redis, MongoDB); `src` = ufw, iptables, nft, firewalld or the config file */
  dbconf?: { key: string; src: string; line: string }[];
  /** the hardening checklist's settings (ai/hardening.ts): key → value; `secrets` = secret files inside served folders */
  harden?: Record<string, string>; secrets?: string[];
}

const num = (s: string | undefined) => { const n = Number(s); return Number.isFinite(n) ? n : 0; };
// loopback, also as Java lists it (::ffff:127.0.0.1) and with the interface (%lo)
const isLocalAddr = (a: string) => /^(127\.|::1$|::ffff:127\.|localhost)/i.test(a.replace(/^\[|\]$/g, "").replace(/%lo$/, "")) || /%lo$/.test(a);

/** Parse the scan's output (sections "@@NAME", tab-separated lines). */
export function parseScan(out: string): ScanData {
  const d: ScanData = { mem: [], cpuNow: null, net: null, rotate: [], info: {}, ports: [], fw: {}, sshd: {}, auth: null, upd: null, certs: [], uid0: [], groups: [], topCpu: [], topMem: [],
    failed: [], df: [], du: [], big: [], oldLogs: null };
  let sec = "";
  const seen = new Set<string>();
  const proc = (f: string[]): Proc => ({ pid: num(f[0]), user: f[1] ?? "", cpu: num(f[2]), rssMb: Math.round(num(f[3]) / 1024), ageS: num(f[4]), name: f[5] ?? "" });
  for (const raw of out.split("\n")) {
    const line = raw.replace(/\r$/, "");
    if (line.startsWith("@@")) { sec = line.slice(2).trim(); seen.add(sec); continue; }
    if (!line.trim()) continue;
    const f = line.split("\t");
    switch (sec) {
      case "BUSY": (d.busy ??= []).push(f[0]); break;
      case "SKIP": d.skipped = `the server was busy (load ${f[1]} on ${f[2]} cores)`; break;
      case "MEM": d.mem.push({ kb: num(f[0]), count: num(f[1]), name: f[2] ?? "" }); break;
      case "CPUNOW":
        d.cpuNow ??= { summary: "", procs: [] };
        if (f[0] === "summary") d.cpuNow.summary = (f[1] ?? "").replace(/^%Cpu\(s\):\s*/, "").trim();
        else d.cpuNow.procs.push({ pid: num(f[0]), user: f[1] ?? "", cpu: num(f[2]), mem: num(f[3]), name: f[4] ?? "" });
        break;
      case "NET":
        d.net ??= { states: {}, peers: [] };
        if (f[0] === "state") d.net.states[f[1]] = num(f[2]); else if (f[0] === "peer") d.net.peers.push([f[1], num(f[2])]);
        break;
      case "ROTATE": d.rotate.push({ kb: num(f[0]), mtime: num(f[1]), by: f[2] ?? "none", path: f[3] ?? "" }); break;
      case "INFO": d.info[f[0]] = f[1] ?? ""; break;
      case "PORTS": {
        const local = f[1] ?? "", i = local.lastIndexOf(":");
        const port = num(local.slice(i + 1)), addr = local.slice(0, i);
        if (port) d.ports.push({ proto: f[0], addr, port, proc: /"([^"]+)"/.exec(f[2] ?? "")?.[1] ?? "", local: isLocalAddr(addr) });
        break;
      }
      case "FW": d.fw[f[0]] = (f[1] ?? "").trim(); break;
      case "SSHD": d.sshd[f[0].toLowerCase()] = /^allow(users|groups)$/i.test(f[0]) ? (f[1] ?? "") : (f[1] ?? "").toLowerCase(); break;
      case "AUTH":
        d.auth ??= { total: 0, ips: [] };
        if (f[0] === "total") d.auth.total = num(f[1]); else if (f[0] === "ip") d.auth.ips.push([f[1], num(f[2])]);
        break;
      case "UPD": d.upd = { mgr: f[0], total: num(f[1]), security: num(f[2]) }; break;
      case "CERT": if (num(f[1])) d.certs.push({ file: f[0], end: num(f[1]), subject: f[2] ?? "", sites: f[3] ?? "" }); break;
      case "USERS": if (f[0] === "uid0") d.uid0.push(f[1]); else if (f[0] === "group") d.groups.push({ group: f[1], members: f[2] ?? "" }); break;
      // a process started a moment ago (the scan's own ps) shows a meaningless lifetime average
      case "TOPCPU": { const p = proc(f); if (p.ageS >= 60) d.topCpu.push(p); break; }
      case "TOPMEM": d.topMem.push(proc(f)); break;
      case "FAILED": d.failed.push(f[0]); break;
      case "DF": d.df.push({ mount: f[0], type: f[1], sizeKb: num(f[2]), usedKb: num(f[3]), inodePct: num(f[4]) }); break;
      case "DU": d.du.push({ kb: num(f[0]), path: f[1] }); break;
      case "BIG": d.big.push({ kb: num(f[0]), mtime: num(f[1]), ...(f.length > 3 ? { atime: num(f[2]), use: num(f[3]) } : {}), path: f[f.length > 3 ? 4 : 2] ?? "" }); break;
      case "CUT": (d.cut ??= []).push(f[0]); break;
      case "IDLE": (d.idle ??= []).push({ kb: num(f[0]), mtime: num(f[1]), path: f[2] ?? "" }); break;
      case "OPEN": (d.open ??= []).push({ kb: num(f[0]), proc: f[1] ?? "", path: f[2] ?? "" }); break;
      case "CACHE": (d.cache ??= []).push({ kb: num(f[0]), kind: f[1] ?? "", path: f[2] ?? "" }); break;
      case "OLDLOGS": d.oldLogs = { count: num(f[0]), kb: num(f[1]) }; break;
      case "HARDEN":
        if (f[0] === "webroot_secret") (d.secrets ??= []).push((f[1] ?? "").slice(0, 300));
        else { d.harden ??= {}; d.harden[f[0]] = d.harden[f[0]] ? `${d.harden[f[0]]}; ${(f[1] ?? "").trim()}` : (f[1] ?? "").trim(); }
        break;
      case "DBCONF": if (f.length >= 3) (d.dbconf ??= []).push({ key: f[0], src: f[1], line: f.slice(2).join(" ").slice(0, 300) }); break;
    }
  }
  // stopped as a whole by its time limit: what it did not get to is missing, not empty
  if (Number(d.info.scan_v) >= 2 && !seen.has("END")) for (const s of ["du", "big", "oldlogs", "rotate"]) if (!seen.has(s.toUpperCase()) && !d.busy?.includes(s)) (d.cut ??= []).push(s);
  return d;
}

export interface AiServerConfig { server_id: number; scan: number; azure_vm: string | null; hosting: "auto" | "azure" | "onprem" | "cloud" }
export const serverConfig = (id: number): AiServerConfig | null => one<AiServerConfig>("SELECT server_id, scan, azure_vm, hosting FROM ai_server_config WHERE server_id=$1", [id]);

/** One scan at a time per server (the nightly scan and chat checks never overlap on a server). */
const busyServers = new Set<number>();
export const scanning = (serverId: number) => busyServers.has(serverId);

/** Run the scan script on a server — all sections, or `only` (e.g. ["mem", "cpunow"]) — and return its output. */
export async function runScanScript(serverId: number, only: string[] | null, timeoutS = 300): Promise<string> {
  const agent = manager.get(serverId);
  if (!agent) throw new Error("the server is not monitored (disabled or removed)");
  if (!agent.live.online) throw new Error("the server is offline");
  if (!SCAN_SRC) throw new Error("probe/omn-scan.sh is missing from this installation");
  if (busyServers.has(serverId)) throw new Error("a check is already running on this server — try again in a moment");
  busyServers.add(serverId);
  try {
    const up = await agent.transport.exec(
      `mkdir -p "$HOME/.omn-monitor" && cat > "$HOME/.omn-monitor/omn-scan.sh" && chmod 700 "$HOME/.omn-monitor/omn-scan.sh" && echo "$HOME/.omn-monitor/omn-scan.sh"`,
      { stdin: SCAN_SRC, timeoutMs: 20000 });
    const path = up.stdout.trim().split("\n").pop();
    if (up.code !== 0 || !path) throw new Error(`could not copy the scan script: ${up.stderr.trim() || "no permission to write in the home directory"}`);
    const args = only?.length ? ` --only ${shQuote(only.filter((x) => /^[a-z]+$/.test(x)).join(","))}` : "";
    // lowest CPU and disk priority, a time limit (it stops itself; the dashboard stops waiting 30 s later)
    const cmd = `IO=; command -v ionice >/dev/null 2>&1 && IO="ionice -c3"; exec nice -n 19 $IO timeout -k 10 ${Math.round(timeoutS)} bash ${shQuote(path)}${args}`;
    const r = await agent.exec(cmd, (timeoutS + 30) * 1000);
    if (!r.stdout.includes("@@END") && !r.stdout.includes("@@")) throw new Error(`the check gave no data: ${(r.stderr || r.stdout).trim().slice(0, 300) || `exit ${r.code}`}`);
    return r.stdout;
  } finally { busyServers.delete(serverId); }
}

/** Run the daily scan of one server (all sections) and keep it. Throws when the server cannot be scanned. */
export async function scanServer(serverId: number): Promise<ScanData> {
  // just after the dashboard (re)starts its SSH sessions are still connecting: wait up to a minute rather than fail
  for (let i = 0; i < 12 && manager.get(serverId) && !manager.get(serverId)!.live.online; i++) await new Promise((r) => setTimeout(r, 5000));
  // still unreachable: nothing to record (the last good scan stays shown); it is tried again once the server is back
  if (!manager.get(serverId)?.live.online) throw new Error("the server is offline");
  const t0 = Date.now();
  try {
    const data = parseScan(await runScanScript(serverId, null));
    run("INSERT INTO ai_scans(server_id, ok, data, ms) VALUES ($1, 1, $2, $3)", [serverId, JSON.stringify(data), Date.now() - t0]);
    // who may reach each database on the network, read from the configs (sec/dbaccess.ts)
    await import("../sec/dbaccess.js").then((m) => m.judgeDbAccess(serverId, data)).catch((e) => console.error("db access", e));
    return data;
  } catch (e: any) {
    run("INSERT INTO ai_scans(server_id, ok, error, ms) VALUES ($1, 0, $2, $3)", [serverId, String(e?.message ?? e).slice(0, 500), Date.now() - t0]);
    throw e;
  } finally {
    // the last 3 scans, and the last one of each day
    run(`DELETE FROM ai_scans WHERE server_id=$1 AND id NOT IN (SELECT id FROM ai_scans WHERE server_id=$1 ORDER BY id DESC LIMIT 3)
      AND (ts < unixepoch() - ${KEEP_DAYS} * 86400 OR id NOT IN (SELECT max(id) FROM ai_scans WHERE server_id=$1 AND ok GROUP BY ts / 86400))`, [serverId]);
  }
}

/** The newest successful scan of a server (and when it ran, epoch ms), or null. */
export function latestScan(serverId: number): { ts: number; data: ScanData } | null {
  const r = one<{ ts: number; data: string }>("SELECT ts, data FROM ai_scans WHERE server_id=$1 AND ok ORDER BY id DESC LIMIT 1", [serverId]);
  if (!r) return null;
  try { return { ts: r.ts, data: typeof r.data === "string" ? JSON.parse(r.data) : r.data }; } catch { return null; }
}

/** The last scan attempt per server (for the page: when, ok, why it failed). */
export function scanStatus(): Map<number, { ts: number; ok: boolean; error: string | null }> {
  const rows = q<{ server_id: number; ts: number; ok: number; error: string | null }>(
    "SELECT server_id, ts, ok, error FROM ai_scans WHERE id IN (SELECT max(id) FROM ai_scans GROUP BY server_id)");
  return new Map(rows.map((r) => [r.server_id, { ts: r.ts, ok: !!r.ok, error: r.error }]));
}
