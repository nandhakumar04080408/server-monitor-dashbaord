import { q, one, run } from "../db/index.js";
import { shQuote } from "../ssh/transport.js";
import { parseApacheProxyRoutes } from "./proxy.js";
import { tailers, parseAccessLine } from "./tailer.js";

type ExecFn = (cmd: string, timeoutMs?: number) => Promise<{ stdout: string; stderr: string; code: number | null }>;

const CATCH_ALL = new Set(["^/", "^/.*", "^/(.*)$", "^/(.*)"]);

/**
 * Automatically discover Apache reverse-proxy routes for all running PM2 / tmux processes on a server,
 * connect them to their CustomLog (or default Apache access log), and start tailing them in TailerManager.
 */
export async function syncServerProxies(serverId: number, exec: ExecFn): Promise<number> {
  const procs = q<{ id: number; kind: string; display_name: string; state: string }>(
    "SELECT id, kind, display_name, state FROM processes WHERE server_id=$1 AND kind IN ('pm2','tmux') AND status='running'",
    [serverId],
  );
  if (!procs.length) return 0;

  const command = [
    "printf '@@LISTEN\\n'; if command -v ss >/dev/null 2>&1; then ss -ltnpH 2>&1; else echo '@@NO_SS'; fi",
    "printf '\\n@@PROCS\\n'; ps -eo pid=,ppid= 2>/dev/null",
    "printf '\\n@@APACHE\\n'; grep -R -n -E '^[[:space:]]*(<VirtualHost([[:space:]>])|</VirtualHost[[:space:]]*>|ServerName[[:space:]]|CustomLog[[:space:]]|ErrorLog[[:space:]]|ProxyPass([[:space:]]|Match[[:space:]]))' /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/apache2.conf /etc/httpd/conf.d /etc/httpd/conf/httpd.conf 2>/dev/null || true",
    "printf '\\n@@DEFAULT_LOGS\\n'; ls -1t /var/log/apache2/*access*.log /var/log/httpd/*access* 2>/dev/null | head -n 5 || true",
  ].join("; ");

  const res = await exec(command, 30000);
  const sections = new Map<string, string[]>();
  let section = "";
  for (const line of res.stdout.split("\n")) {
    const marker = line.match(/^@@(LISTEN|PROCS|APACHE|DEFAULT_LOGS|NO_SS)$/);
    if (marker) { section = marker[1]; sections.set(section, []); continue; }
    if (section) sections.get(section)!.push(line);
  }
  if (sections.has("NO_SS")) return 0;

  const ppid = new Map<number, number>();
  for (const line of sections.get("PROCS") ?? []) {
    const [pid, parent] = line.trim().split(/\s+/).map(Number);
    if (pid > 0 && parent >= 0) ppid.set(pid, parent);
  }

  const listenLines = sections.get("LISTEN") ?? [];
  const apacheLines = sections.get("APACHE") ?? [];
  const defaultLog = (sections.get("DEFAULT_LOGS") ?? []).map((s) => s.trim()).find((s) => s.startsWith("/")) ?? "";

  type Candidate = { procId: number; procName: string; vhost: string; path: string; path_regex: string; logPath: string; extraLogs: { path: string; type: "error" | "app" }[] };
  const candidates: Candidate[] = [];
  const uniqueLogs = new Set<string>();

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
    if (!ports.size) continue;

    const routes = parseApacheProxyRoutes(apacheLines, ports);
    const pm2Logs: { path: string; type: "error" | "app" }[] = [];
    if (proc.kind === "pm2") {
      if (typeof state.err_log === "string" && state.err_log.startsWith("/")) pm2Logs.push({ path: state.err_log, type: "error" });
      if (typeof state.out_log === "string" && state.out_log.startsWith("/")) pm2Logs.push({ path: state.out_log, type: "app" });
    }
    for (const r of routes) {
      const logPath = r.access_log || defaultLog;
      if (!logPath) continue;
      uniqueLogs.add(logPath);
      const extraLogs: { path: string; type: "error" | "app" }[] = [...pm2Logs];
      if (r.error_log && !extraLogs.some((x) => x.path === r.error_log)) extraLogs.push({ path: r.error_log, type: "error" });
      candidates.push({ procId: proc.id, procName: proc.display_name, vhost: r.vhost, path: r.path, path_regex: r.path_regex, logPath, extraLogs });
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
      if (existing.process_id == null) {
        run("UPDATE omn_services SET process_id=$1 WHERE id=$2", [c.procId, existing.id]);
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
  }
  return createdIds.length;
}
