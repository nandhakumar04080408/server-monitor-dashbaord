import { q, one, run } from "../db/index.js";
import { shQuote } from "../ssh/transport.js";
import { parseApacheProxyRoutes, apacheLogDomains, hostOf, isLoopback, PROXY_GREP } from "./proxy.js";
import { tailers, parseAccessLine } from "./tailer.js";

type ExecFn = (cmd: string, timeoutMs?: number) => Promise<{ stdout: string; stderr: string; code: number | null }>;
type Owner = { id: number; name: string };

const CATCH_ALL = new Set(["^/", "^/.*", "^/(.*)$", "^/(.*)"]);

/**
 * What each monitored server is known by (its host as added, hostnames, IP addresses) and which PM2 app / tmux pane
 * owns each of its listening ports. Filled by each server's own sync; used to follow a ProxyPass to a private IP
 * (Apache on one server, the app on another) to the process that serves it.
 */
const known = new Map<number, { names: Set<string>; ports: Map<number, Owner> }>();
const execs = new Map<number, ExecFn>();
/** web servers with a ProxyPass to an address no monitored server has reported yet: looked at again when another server syncs */
const waiting = new Set<number>();

/** the other monitored server that has this name / address */
function serverWithName(host: string, except: number): number | null {
  for (const [id, k] of known) if (id !== except && k.names.has(host)) return id;
  return null;
}

/**
 * Automatically discover Apache reverse-proxy routes for all running PM2 / tmux processes on a server,
 * connect them to their CustomLog (or default Apache access log), and start tailing them in TailerManager.
 * A ProxyPass to another monitored server's private address (not 127.0.0.1) is mapped to the PM2 app / tmux pane
 * that listens on that port there.
 */
export async function syncServerProxies(serverId: number, exec: ExecFn, rerun = false): Promise<number> {
  execs.set(serverId, exec);
  const procs = q<{ id: number; kind: string; display_name: string; state: string }>(
    "SELECT id, kind, display_name, state FROM processes WHERE server_id=$1 AND kind IN ('pm2','tmux') AND status='running'",
    [serverId],
  );

  const command = [
    "printf '@@LISTEN\\n'; if command -v ss >/dev/null 2>&1; then ss -ltnpH 2>&1; else echo '@@NO_SS'; fi",
    "printf '\\n@@PROCS\\n'; ps -eo pid=,ppid= 2>/dev/null",
    "printf '\\n@@NAMES\\n'; hostname 2>/dev/null; hostname -f 2>/dev/null; hostname -I 2>/dev/null | tr ' ' '\\n'",
    `printf '\\n@@APACHE\\n'; grep -R -n -E '^[[:space:]]*(<VirtualHost([[:space:]>])|</VirtualHost[[:space:]]*>|Server(Name|Alias)[[:space:]]|CustomLog[[:space:]]|ErrorLog[[:space:]]|ProxyPass([[:space:]]|Match[[:space:]])|${PROXY_GREP})' /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/apache2.conf /etc/httpd/conf.d /etc/httpd/conf/httpd.conf 2>/dev/null || true`,
    "printf '\\n@@DEFAULT_LOGS\\n'; ls -1t /var/log/apache2/*access*.log /var/log/httpd/*access* 2>/dev/null | head -n 5 || true",
  ].join("; ");

  const res = await exec(command, 30000);
  const sections = new Map<string, string[]>();
  let section = "";
  for (const line of res.stdout.split("\n")) {
    const marker = line.match(/^@@(LISTEN|PROCS|NAMES|APACHE|DEFAULT_LOGS|NO_SS)$/);
    if (marker) { section = marker[1]; sections.set(section, []); continue; }
    if (section) sections.get(section)!.push(line);
  }
  // the sites that write to each access log this server's logs are read from (the Rate limits page names them by it)
  // (again after new APIs started their tails below: a log read for the first time has its row only then)
  const domains = apacheLogDomains(sections.get("APACHE") ?? []);
  const saveDomains = () => {
    for (const l of q<{ id: number; path: string; domains: string }>("SELECT id, path, domains FROM log_sources WHERE server_id=$1", [serverId])) {
      const v = domains.has(l.path) ? JSON.stringify(domains.get(l.path)) : "";
      if (v !== l.domains) run("UPDATE log_sources SET domains=$1 WHERE id=$2", [v, l.id]);
    }
  };
  saveDomains();
  if (sections.has("NO_SS")) return 0;

  const ppid = new Map<number, number>();
  for (const line of sections.get("PROCS") ?? []) {
    const [pid, parent] = line.trim().split(/\s+/).map(Number);
    if (pid > 0 && parent >= 0) ppid.set(pid, parent);
  }

  const listenLines = sections.get("LISTEN") ?? [];
  const apacheLines = sections.get("APACHE") ?? [];
  const defaultLog = (sections.get("DEFAULT_LOGS") ?? []).map((s) => s.trim()).find((s) => s.startsWith("/")) ?? "";
  const host = one<{ host: string }>("SELECT host FROM servers WHERE id=$1", [serverId])?.host ?? "";
  const ownNames = new Set([host, ...(sections.get("NAMES") ?? [])].map((h) => h.trim().toLowerCase()).filter(Boolean));

  // the ports each running PM2 app / tmux pane listens on
  const portOwner = new Map<number, Owner>();
  const procPorts: { proc: (typeof procs)[number]; state: any; ports: Set<number> }[] = [];
  for (const proc of procs) {
    const state = typeof proc.state === "string" ? JSON.parse(proc.state || "{}") : (proc.state ?? {});
    const roots = new Set<number>();
    if (proc.kind === "pm2" && Number(state.pid) > 0) roots.add(Number(state.pid));
    if (proc.kind === "tmux") {
      for (const child of state.processes ?? []) if (Number(child.pid) > 0) roots.add(Number(child.pid));
    }
    if (!roots.size) continue;

    let changed = true;
    while (changed) {
      changed = false;
      for (const [pid, parent] of ppid) {
        if (roots.has(parent) && !roots.has(pid)) { roots.add(pid); changed = true; }
      }
    }

    const ports = new Set<number>();
    for (const line of listenLines) {
      const local = line.match(/^\s*LISTEN\s+\S+\s+\S+\s+(\S+)\s+/)?.[1];
      const port = Number(local?.slice(local.lastIndexOf(":") + 1));
      if (port > 0 && [...line.matchAll(/pid=(\d+)/g)].some((m) => roots.has(Number(m[1])))) ports.add(port);
    }
    for (const p of ports) portOwner.set(p, { id: proc.id, name: proc.display_name });
    if (ports.size) procPorts.push({ proc, state, ports });
  }
  const before = known.get(serverId);
  known.set(serverId, { names: ownNames, ports: portOwner });

  type Candidate = { procId: number; procName: string; vhost: string; path: string; path_regex: string; logPath: string; extraLogs: { path: string; type: "error" | "app" }[] };
  const candidates: Candidate[] = [];
  const uniqueLogs = new Set<string>();
  const add = (r: ReturnType<typeof parseApacheProxyRoutes>[number], owner: Owner, pm2Logs: { path: string; type: "error" | "app" }[]) => {
    const logPath = r.access_log || defaultLog;
    if (!logPath) return;
    uniqueLogs.add(logPath);
    const extraLogs = [...pm2Logs];
    if (r.error_log && !extraLogs.some((x) => x.path === r.error_log)) extraLogs.push({ path: r.error_log, type: "error" });
    candidates.push({ procId: owner.id, procName: owner.name, vhost: r.vhost, path: r.path, path_regex: r.path_regex, logPath, extraLogs });
  };
  /** a backend on another monitored server: the target names it, not this machine */
  const elsewhere = (h: string) => !isLoopback(h) && !ownNames.has(h) && serverWithName(h, serverId) != null;

  // apps on this server
  for (const { proc, state, ports } of procPorts) {
    const pm2Logs: { path: string; type: "error" | "app" }[] = [];
    if (proc.kind === "pm2") {
      if (typeof state.err_log === "string" && state.err_log.startsWith("/")) pm2Logs.push({ path: state.err_log, type: "error" });
      if (typeof state.out_log === "string" && state.out_log.startsWith("/")) pm2Logs.push({ path: state.out_log, type: "app" });
    }
    for (const r of parseApacheProxyRoutes(apacheLines, ports)) if (!elsewhere(hostOf(r.target))) add(r, { id: proc.id, name: proc.display_name }, pm2Logs);
  }

  // apps on another server: ProxyPass http://<its private address>:<port>/ → the PM2 app / tmux pane listening there
  // (only Apache's logs are read here: the app's own PM2 logs are on the other server)
  let unresolved = false;
  for (const r of parseApacheProxyRoutes(apacheLines, null)) {
    const h = hostOf(r.target);
    if (isLoopback(h) || ownNames.has(h)) continue;
    const other = serverWithName(h, serverId);
    if (other == null) { unresolved = true; continue; }
    const owner = known.get(other)!.ports.get(r.port);
    if (owner) add(r, owner, []);
  }
  if (unresolved) waiting.add(serverId); else waiting.delete(serverId);

  // this server's addresses or ports are new: web servers that proxy to it can be mapped now
  const changedHere = !before || [...ownNames].some((n) => !before.names.has(n)) || [...portOwner].some(([p, o]) => before.ports.get(p)?.id !== o.id);
  if (!rerun && changedHere) {
    for (const id of [...waiting]) {
      if (id === serverId) continue;
      const ex = execs.get(id);
      if (ex) void syncServerProxies(id, ex, true).catch((e) => console.error(`auto-proxy sync of server ${id}`, e));
    }
  }

  if (!candidates.length) return 0;

  // Check which access logs include a virtual host field
  const logList = [...uniqueLogs];
  const logHasVhost = new Map<string, boolean>();
  const sampleCmd = logList.map((p, i) => `echo "@@LOG ${i}"; tail -n 30 -- ${shQuote(p)} 2>/dev/null`).join("; ");
  const sampleOut = (await exec(sampleCmd, 20000)).stdout.split("\n");
  let cur = -1;
  for (const line of sampleOut) {
    const m = line.match(/^@@LOG (\d+)$/);
    if (m) { cur = Number(m[1]); continue; }
    if (cur >= 0 && parseAccessLine(line)?.vhost) logHasVhost.set(logList[cur], true);
  }

  const createdIds: number[] = [];
  let updated = false;
  // an address whose routes go to two processes (e.g. two sites in one log without a vhost field) has no single owner
  const owners = new Map<string, Set<number>>();
  for (const c of candidates) {
    const k = `${c.path_regex}|${logHasVhost.get(c.logPath) ? c.vhost.trim().toLowerCase() : ""}`;
    (owners.get(k) ?? owners.set(k, new Set()).get(k)!).add(c.procId);
  }

  for (const c of candidates) {
    const apiVhost = logHasVhost.get(c.logPath) ? c.vhost.trim().toLowerCase() : "";
    if (CATCH_ALL.has(c.path_regex) && !apiVhost) continue;

    const logFilesArr = [{ path: c.logPath, type: "access" as const }, ...c.extraLogs];
    const logFiles = JSON.stringify(logFilesArr);

    const existing = one<{ id: number; kind: string; process_id: number | null; log_files: string | null }>(
      "SELECT id, kind, process_id, log_files FROM omn_services WHERE server_id=$1 AND path_regex=$2 AND vhost=$3 LIMIT 1",
      [serverId, c.path_regex, apiVhost],
    );
    if (existing) {
      // the port its route forwards to belongs to another process now: the app moved (a tmux pane → PM2, a new name …), and
      // the API follows it, also one added by hand (its route is the same address). Never when two processes share it.
      if (existing.process_id !== c.procId && owners.get(`${c.path_regex}|${apiVhost}`)?.size === 1) {
        const was = existing.process_id == null ? null : one<{ name: string }>("SELECT display_name AS name FROM processes WHERE id=$1", [existing.process_id])?.name;
        run("UPDATE omn_services SET process_id=$1 WHERE id=$2", [c.procId, existing.id]);
        if (was) console.log(`[auto-proxy] ${c.vhost || "server"} ${c.path}: served by ${c.procName} now (was ${was})`);
        updated = true;
      }
      if (existing.kind === "auto_proxy" && existing.log_files !== logFiles) {
        run("UPDATE omn_services SET log_files=$1 WHERE id=$2", [logFiles, existing.id]);
        updated = true;
      }
      continue;
    }

    const name = `${c.vhost || c.procName} ${c.path}`.slice(0, 80);
    const row = one<{ id: number }>(
      `INSERT INTO omn_services(name, kind, icon, server_id, log_path, path_regex, exclude_regex, empty_200_bytes, latency_unit, enabled, sort_order, product_id, process_id, log_files, vhost, refresh_sec)
       VALUES ($1,'auto_proxy','activity',$2,$3,$4,'',0,'us',1,0,NULL,$5,$6,$7,0) RETURNING id`,
      [name, serverId, c.logPath, c.path_regex, c.procId, logFiles, apiVhost],
    );
    if (row?.id) createdIds.push(row.id);
  }

  if (createdIds.length || updated) {
    await tailers.reload(createdIds);
    saveDomains();
  }
  return createdIds.length;
}
