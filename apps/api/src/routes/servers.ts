import { pauseUntilRuns } from "../monitor/pause.js";
import { whyFailing } from "../ai/failwhy.js";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { q, one, run, nowS } from "../db/index.js";
import { purgeInBackground } from "../db/purge.js";

/** a server being deleted: hidden at once with its APIs, nothing collected for it any more */
const hideServer = (id: number) => {
  run("UPDATE servers SET deleting=1, enabled=0 WHERE id=$1", [id]);
  run("UPDATE omn_services SET deleting=1, enabled=0 WHERE server_id=$1", [id]);
};
import { encrypt } from "../crypto.js";
import { config } from "../config.js";
import { manager } from "../monitor/manager.js";
import { Transport } from "../ssh/transport.js";
import { tailers, logFilesOf, parseAccessLine } from "../omn/tailer.js";
import { findLogLine } from "./misc.js";
import { methodSql } from "../omn/endpoint.js";
import { windowOf, fillSeries, barBin, lineBin, type Window } from "./range.js";
import { windowSummary, statusCodes, endpointTable, authFailures } from "../omn/analytics.js";
import { parseApacheProxyRoutes, PROXY_GREP } from "../omn/proxy.js";
import { shQuote } from "../ssh/transport.js";
import { TEXT_ROW_LIMIT, newestFirst, cutLine, statusText, zoneOf, textTable, sendText, alertsSql, alertLines, bodyNote, bodyHeader, type AlertRow } from "./textReport.js";
import { payloadSql, parsePayload, payloadOf, bodyCaptureIds } from "../omn/payloads.js";
export { rangeOf } from "./range.js";

type RangeQ = { range?: string; from?: string; to?: string };
/** Status tabs of a process's request list (and its download). */
const PROC_STATUS: Record<string, { cond: string; label: string }> = {
  all: { cond: "", label: "all requests" },
  ok: { cond: "AND (r.status < 400 OR r.retried)", label: "successful requests" },
  "4xx": { cond: "AND r.status BETWEEN 400 AND 499 AND NOT r.retried", label: "4xx only" },
  "5xx": { cond: "AND r.status >= 500", label: "5xx only" },
  failed: { cond: "AND r.status >= 400 AND NOT r.retried", label: "all failed requests (4xx and 5xx)" },
};
const ms = (w: Window) => ({ from: w.from * 1000, to: w.to * 1000, bin: w.bin * 1000 });

const groupBody = z.object({
  name: z.string().trim().min(1).max(80),
  description: z.string().max(500).optional().default(""),
  color: z.string().max(20).optional().default("#3b82f6"),
  sort_order: z.number().int().optional(),   // set with the arrows on the Servers & groups page; a new group goes last
});

const serverBody = z.object({
  // a server always lives inside a group
  group_id: z.number({ required_error: "Choose a group for this server", invalid_type_error: "Choose a group for this server" }).int().positive(),
  name: z.string().trim().min(1).max(100),
  host: z.string().trim().min(1).max(255),
  port: z.number().int().min(1).max(65535).default(22),
  username: z.string().trim().min(1).max(64),
  auth_type: z.enum(["key", "password", "local"]),
  secret: z.string().max(20000).optional(),          // password or PEM text; omitted on edit = keep existing
  passphrase: z.string().max(500).optional(),
  // Two privileges in the UI: "none" = normal user, "sudo" = sudo user. Stored as nopasswd / password (see sudoModeFor).
  sudo_mode: z.enum(["none", "sudo", "nopasswd", "password"]).default("sudo"),
  sudo_password: z.string().max(500).optional(),
  interval_sec: z.number().int().min(2).max(300).default(5),
  monitor_pm2: z.boolean().default(true),
  monitor_tmux: z.boolean().default(true),
  monitor_systemd: z.boolean().default(true),
  show_network: z.boolean().default(false),       // display only: network in/out chart (off by default)
  systemd_show_all: z.boolean().default(true),    // display only: every unit vs only monitored ones
  enabled: z.boolean().default(true),
  notes: z.string().max(2000).optional().default(""),
});

const PUBLIC_SERVER_COLS = `s.id, s.group_id, s.name, s.host, s.port, s.username, s.auth_type, s.sudo_mode, s.interval_sec,
  s.monitor_pm2, s.monitor_tmux, s.monitor_systemd, s.show_network, s.systemd_show_all, s.enabled, s.notes, s.status, s.last_error, s.last_seen, s.info, s.created_at, s.sort_order,
  (s.secret_enc IS NOT NULL) AS has_secret, (s.sudo_password_enc IS NOT NULL) AS has_sudo_password`;

/** Sudo user → send a password to sudo when one is known (sudo password, or the SSH password), else sudo -n (NOPASSWD). */
function sudoModeFor(b: { sudo_mode: string; sudo_password?: string; auth_type: string }, hasStoredSudoPw = false): "none" | "nopasswd" | "password" {
  if (b.sudo_mode === "none") return "none";
  return b.sudo_password || hasStoredSudoPw || b.auth_type === "password" ? "password" : "nopasswd";
}

export async function serverRoutes(app: FastifyInstance) {
  // ---------------- groups ----------------
  app.get("/api/groups", async () =>
    q(`SELECT g.*, (SELECT count(*) FROM servers s WHERE s.group_id=g.id AND NOT s.deleting) AS server_count FROM server_groups g ORDER BY sort_order, name`));

  app.post("/api/groups", { preHandler: app.adminOnly }, async (req) => {
    const b = groupBody.parse(req.body);
    return one(`INSERT INTO server_groups(name, description, color, sort_order)
      VALUES ($1,$2,$3, coalesce($4, (SELECT coalesce(max(sort_order) + 1, 0) FROM server_groups))) RETURNING *`, [b.name, b.description, b.color, b.sort_order ?? null]);
  });
  app.put<{ Params: { id: string } }>("/api/groups/:id", { preHandler: app.adminOnly }, async (req) => {
    const b = groupBody.parse(req.body);
    return one("UPDATE server_groups SET name=$2, description=$3, color=$4, sort_order=coalesce($5, sort_order) WHERE id=$1 RETURNING *", [Number(req.params.id), b.name, b.description, b.color, b.sort_order ?? null]);
  });
  /** Arrange groups, or the servers of one group: ids in the wanted order. */
  const orderBody = z.object({ ids: z.array(z.number().int().positive()).max(5000) });
  app.put("/api/groups/order", { preHandler: app.adminOnly }, async (req) => {
    const { ids } = orderBody.parse(req.body);
    ids.forEach((id, i) => q("UPDATE server_groups SET sort_order=$2 WHERE id=$1", [id, i]));
    return { ok: true };
  });
  app.put<{ Params: { id: string } }>("/api/groups/:id/order", { preHandler: app.adminOnly }, async (req) => {
    const { ids } = orderBody.parse(req.body);
    ids.forEach((id, i) => q("UPDATE servers SET sort_order=$3 WHERE id=$1 AND group_id=$2", [id, Number(req.params.id), i]));
    return { ok: true };
  });
  app.delete<{ Params: { id: string }; Querystring: { deleteServers?: string; moveTo?: string } }>("/api/groups/:id", { preHandler: app.adminOnly }, async (req, reply) => {
    const id = Number(req.params.id);
    const count = one<{ n: number }>("SELECT count(*) AS n FROM servers WHERE group_id=$1 AND NOT deleting", [id])?.n ?? 0;
    if (req.query.deleteServers === "true") {
      const ids = await q<{ id: number }>("SELECT id FROM servers WHERE group_id=$1", [id]);
      for (const s of ids) await manager.remove(s.id);
      for (const s of ids) hideServer(s.id);
      await tailers.reload();
      for (const s of ids) void purgeInBackground("servers", s.id, (m) => app.log.warn(m));
    } else if (count) {
      // servers are never left without a group: they move to the group chosen
      const to = Number(req.query.moveTo);
      if (!to || to === id || !one("SELECT id FROM server_groups WHERE id=$1", [to]))
        return reply.code(400).send({ error: "Choose the group its servers move to (or delete them too)" });
      await q("UPDATE servers SET group_id=$2 WHERE group_id=$1", [id, to]);
      for (const s of q<{ id: number }>("SELECT id FROM servers WHERE group_id=$1", [to])) manager.get(s.id) && (manager.get(s.id)!.row.group_id = to);
    }
    await q("DELETE FROM server_groups WHERE id=$1", [id]);
    return { ok: true };
  });

  // ---------------- servers ----------------
  app.get("/api/servers", async () => {
    const rows = await q(`SELECT ${PUBLIC_SERVER_COLS} FROM servers s WHERE NOT s.deleting ORDER BY s.sort_order, s.name`);
    return rows.map((r: any) => ({ ...r, live: manager.get(r.id)?.live ?? null }));
  });

  app.get<{ Params: { id: string } }>("/api/servers/:id", async (req, reply) => {
    const r: any = await one(`SELECT ${PUBLIC_SERVER_COLS} FROM servers s WHERE s.id=$1`, [Number(req.params.id)]);
    if (!r) return reply.code(404).send({ error: "Not found" });
    const apis = q(`SELECT o.id, o.name, o.process_id, pr.name AS product_name FROM omn_services o LEFT JOIN products pr ON pr.id=o.product_id
                    WHERE o.server_id=$1 AND o.kind <> 'auto_proxy' AND NOT o.deleting ORDER BY o.name`, [r.id]);
    return { ...r, apis, live: manager.get(r.id)?.live ?? null };
  });

  app.post("/api/servers", { preHandler: app.adminOnly }, async (req, reply) => {
    const b = serverBody.parse(req.body);
    if (!one("SELECT id FROM server_groups WHERE id=$1", [b.group_id])) return reply.code(400).send({ error: "That group does not exist — create the group first" });
    b.sudo_mode = sudoModeFor(b);
    const row = await one<{ id: number }>(
      `INSERT INTO servers(group_id, name, host, port, username, auth_type, secret_enc, passphrase_enc, sudo_mode, sudo_password_enc,
        interval_sec, monitor_pm2, monitor_tmux, monitor_systemd, enabled, notes, show_network, systemd_show_all, sort_order)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,
         (SELECT coalesce(max(sort_order) + 1, 0) FROM servers WHERE group_id=$1)) RETURNING id`,
      [b.group_id ?? null, b.name, b.host, b.port, b.username, b.auth_type, encrypt(b.secret), encrypt(b.passphrase), b.sudo_mode,
       encrypt(b.sudo_password), b.interval_sec, b.monitor_pm2, b.monitor_tmux, b.monitor_systemd, b.enabled, b.notes, b.show_network, b.systemd_show_all]);
    await manager.reload(row!.id);
    return one(`SELECT ${PUBLIC_SERVER_COLS} FROM servers s WHERE s.id=$1`, [row!.id]);
  });

  app.put<{ Params: { id: string } }>("/api/servers/:id", { preHandler: app.adminOnly }, async (req, reply) => {
    const id = Number(req.params.id);
    const b = serverBody.parse(req.body);
    if (!one("SELECT id FROM server_groups WHERE id=$1", [b.group_id])) return reply.code(400).send({ error: "That group does not exist" });
    const stored = one<{ has: number }>("SELECT sudo_password_enc IS NOT NULL AS has FROM servers WHERE id=$1", [id]);
    b.sudo_mode = sudoModeFor(b, !!stored?.has);
    // moved to another group: it goes to the end of that group
    await q(`UPDATE servers SET sort_order = (SELECT coalesce(max(sort_order) + 1, 0) FROM servers WHERE group_id=$2)
             WHERE id=$1 AND group_id IS NOT $2`, [id, b.group_id]);
    await q(
      `UPDATE servers SET group_id=$2, name=$3, host=$4, port=$5, username=$6, auth_type=$7,
        secret_enc = COALESCE($8, secret_enc), passphrase_enc = COALESCE($9, passphrase_enc), sudo_mode=$10,
        sudo_password_enc = COALESCE($11, sudo_password_enc), interval_sec=$12, monitor_pm2=$13, monitor_tmux=$14,
        monitor_systemd=$15, enabled=$16, notes=$17, show_network=$18, systemd_show_all=$19 WHERE id=$1`,
      [id, b.group_id ?? null, b.name, b.host, b.port, b.username, b.auth_type, encrypt(b.secret), encrypt(b.passphrase), b.sudo_mode,
       encrypt(b.sudo_password), b.interval_sec, b.monitor_pm2, b.monitor_tmux, b.monitor_systemd, b.enabled, b.notes, b.show_network, b.systemd_show_all]);
    await manager.reload(id);
    await tailers.reload();
    return one(`SELECT ${PUBLIC_SERVER_COLS} FROM servers s WHERE s.id=$1`, [id]);
  });

  app.delete<{ Params: { id: string } }>("/api/servers/:id", { preHandler: app.adminOnly }, async (req) => {
    const id = Number(req.params.id);
    await manager.remove(id);
    // gone from the dashboard at once; its metrics, APIs and logs are removed in the background (db/purge.ts)
    hideServer(id);
    await tailers.reload();
    void purgeInBackground("servers", id, (m) => app.log.warn(m));
    return { ok: true };
  });

  /** Test connection + sudo before saving. */
  app.post("/api/servers/test", { preHandler: app.adminOnly }, async (req) => {
    const b = serverBody.partial({ name: true }).parse(req.body);
    let secret = b.secret ?? null;
    const existingId = Number((req.body as any)?.id) || 0;
    if (!secret && existingId) {
      const r = await manager.transportFor(existingId);
      secret = r?.auth.secret ?? null;
    }
    let sudoPassword = b.sudo_password ?? null;
    if (!sudoPassword && existingId) sudoPassword = (await manager.transportFor(existingId))?.auth.sudoPassword ?? null;
    const t = new Transport({
      host: b.host!, port: b.port ?? 22, username: b.username!, authType: b.auth_type!,
      secret, passphrase: b.passphrase ?? null,
      sudoMode: sudoModeFor({ sudo_mode: b.sudo_mode ?? "none", sudo_password: sudoPassword ?? undefined, auth_type: b.auth_type! }), sudoPassword,
    });
    // level: ok | info (fine, just so you know) | warn (works, with a limitation) | error (cannot monitor)
    const steps: { step: string; ok: boolean; level: "ok" | "info" | "warn" | "error"; detail: string }[] = [];
    const add = (step: string, level: "ok" | "info" | "warn" | "error", detail: string) => steps.push({ step, ok: level !== "error", level, detail });
    let sudoOk = false;
    try {
      const r = await t.exec("echo ok; hostname; (. /etc/os-release && echo $PRETTY_NAME); command -v tmux >/dev/null && echo tmux:yes || echo tmux:no; command -v systemctl >/dev/null && echo systemd:yes || echo systemd:no", { timeoutMs: 20000 });
      const lines = r.stdout.trim().split("\n");
      if (lines[0] !== "ok") { add("Connect & login", "error", r.stderr.trim() || "No response from the server"); }
      else {
        add("Connect & login", "ok", `Connected to ${lines[1]} (${lines[2] ?? ""})`);
        add("Tools found", "ok", lines.slice(3).join(", "));
        if ((b.sudo_mode ?? "none") !== "none") {
          const s = await t.exec("id -un", { sudo: true, timeoutMs: 15000 });
          sudoOk = s.stdout.trim() === "root";
          add("Sudo user", sudoOk ? "ok" : "warn", sudoOk ? "sudo works" : `sudo is not permitted (${s.stderr.trim().slice(0, 160) || "no permission"}) — root PM2 / root tmux will not be visible; everything else is monitored`);
        }
        if (b.monitor_pm2 !== false) {
          const user = await t.exec(pm2Check('"$HOME"'), { timeoutMs: 20000 });
          add(`PM2 (${b.username})`, ...pm2Verdict(user.stdout, user.stderr, b.username ?? "the login user"));
          if (sudoOk) {
            const root = await t.exec(pm2Check('"$(getent passwd root | cut -d: -f6)"'), { sudo: true, timeoutMs: 20000 });
            add("PM2 (root, via sudo)", ...pm2Verdict(root.stdout, root.stderr, "root"));
          }
        }
      }
    } catch (e: any) {
      add("Connect & login", "error", friendlySshError(e));
    } finally {
      t.close();
    }
    return { ok: steps.every((s) => s.level !== "error"), steps };
  });

  /** The web server's own log files (Apache's log folder, written to in the last week), newest first — for picking an API's
   *  log file by hand. Nothing else on the disk is searched: a PM2 app / tmux pane's routes name their access log themselves
   *  (proxy-mappings, from the site's CustomLog), and a log kept elsewhere is typed in. */
  app.get<{ Params: { id: string } }>("/api/servers/:id/log-files", async (req, reply) => {
    const a = manager.get(Number(req.params.id));
    if (!a) return reply.code(409).send({ error: "Server is not being monitored" });
    const r = await a.exec("find /var/log/apache2 /var/log/httpd -maxdepth 1 -type f \\( -name '*.log' -o -name '*_log' \\) -mtime -7 -size +0c " +
      "-printf '%T@\\t%s\\t%p\\n' 2>/dev/null | sort -rn | head -200", 15000);
    return r.stdout.split("\n").filter(Boolean).map((l) => {
      const [t, size, path] = l.split("\t");
      return { path, size: Number(size), mtime: Math.round(Number(t) * 1000), type: guessLogType(path ?? "") };
    }).filter((f) => f.path);
  });

  /** Apache reverse-proxy routes whose backend port is owned by a selected PM2 app or tmux pane, each with the log files of its
   *  site (its CustomLog / ErrorLog, and the app's own PM2 logs): the API form fills itself in from them.
   *  :id is the web server (Apache config, access logs); the app may run on another server: its ports are read there,
   *  and only ProxyPass targets that point at that server's names / addresses count. */
  app.get<{ Params: { id: string }; Querystring: { processId?: string; logPaths?: string } }>("/api/servers/:id/proxy-mappings", async (req, reply) => {
    const serverId = Number(req.params.id), processId = Number(req.query.processId);
    const proc = one<any>("SELECT id, server_id, kind, state FROM processes WHERE id=$1 AND kind IN ('pm2','tmux')", [processId]);
    if (!proc) return reply.code(404).send({ error: "PM2 app or tmux pane not found" });
    const agent = manager.get(serverId);
    if (!agent) return reply.code(409).send({ error: "The web server is not connected" });
    const remote = proc.server_id !== serverId;
    const procAgent = remote ? manager.get(proc.server_id) : agent;
    if (!procAgent) return reply.code(409).send({ error: "The server the process runs on is not connected" });

    const state = typeof proc.state === "string" ? JSON.parse(proc.state || "{}") : (proc.state ?? {});
    const roots = new Set<number>();
    if (proc.kind === "pm2" && Number(state.pid) > 0) roots.add(Number(state.pid));
    if (proc.kind === "tmux") for (const child of state.processes ?? []) if (Number(child.pid) > 0) roots.add(Number(child.pid));
    const portsCmd = [
      "printf '@@LISTEN\\n'; if command -v ss >/dev/null 2>&1; then ss -ltnpH 2>&1; else echo '@@NO_SS'; fi",
      "printf '\\n@@PROCS\\n'; ps -eo pid=,ppid= 2>/dev/null",
      ...(remote ? ["printf '\\n@@NAMES\\n'; hostname 2>/dev/null; hostname -f 2>/dev/null; hostname -I 2>/dev/null | tr ' ' '\\n'"] : []),
    ];
    const apacheCmd = `printf '\\n@@APACHE\\n'; grep -R -n -E '^[[:space:]]*(<VirtualHost([[:space:]>])|</VirtualHost[[:space:]]*>|ServerName[[:space:]]|CustomLog[[:space:]]|ErrorLog[[:space:]]|ProxyPass([[:space:]]|Match[[:space:]])|${PROXY_GREP})' /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/apache2.conf /etc/httpd/conf.d /etc/httpd/conf/httpd.conf 2>/dev/null || true`
      + "; printf '\\n@@DEFAULT_LOGS\\n'; ls -1t /var/log/apache2/*access*.log /var/log/httpd/*access*log 2>/dev/null | head -n 5 || true";
    const output = remote
      ? (await Promise.all([procAgent.exec(portsCmd.join("; "), 30000), agent.exec(apacheCmd, 30000)])).map((r) => r.stdout).join("\n")
      : (await agent.exec([...portsCmd, apacheCmd].join("; "), 30000)).stdout;
    const sections = new Map<string, string[]>();
    let section = "";
    for (const line of output.split("\n")) {
      const marker = line.match(/^@@(LISTEN|PROCS|APACHE|NO_SS|NAMES|DEFAULT_LOGS)$/);
      if (marker) { section = marker[1]; sections.set(section, []); continue; }
      if (section) sections.get(section)!.push(line);
    }
    if (sections.has("NO_SS")) return reply.code(409).send({ error: "The server needs `ss` (iproute2) to discover process listening ports" });

    const ppid = new Map<number, number>();
    for (const line of sections.get("PROCS") ?? []) {
      const [pid, parent] = line.trim().split(/\s+/).map(Number);
      if (pid > 0 && parent >= 0) ppid.set(pid, parent);
    }
    let changed = true;
    while (changed) {
      changed = false;
      for (const [pid, parent] of ppid) if (roots.has(parent) && !roots.has(pid)) { roots.add(pid); changed = true; }
    }
    const ports = new Set<number>();
    for (const line of sections.get("LISTEN") ?? []) {
      const local = line.match(/^\s*LISTEN\s+\S+\s+\S+\s+(\S+)\s+/)?.[1];
      const port = Number(local?.slice(local.lastIndexOf(":") + 1));
      if (port > 0 && [...line.matchAll(/pid=(\d+)/g)].some((m) => roots.has(Number(m[1])))) ports.add(port);
    }

    // another server: the ProxyPass target must name it (its host as added here, its hostnames or one of its addresses)
    let hosts: Set<string> | undefined;
    if (remote) {
      const host = one<{ host: string }>("SELECT host FROM servers WHERE id=$1", [proc.server_id])?.host ?? "";
      hosts = new Set([host, ...(sections.get("NAMES") ?? [])].map((h) => h.trim().toLowerCase()).filter(Boolean));
    }
    const routes = parseApacheProxyRoutes(sections.get("APACHE") ?? [], ports, hosts, true);

    // the access log of each route: its site's CustomLog, else the one Apache writes to by default
    const defaultLog = (sections.get("DEFAULT_LOGS") ?? []).map((x) => x.trim()).find((x) => x.startsWith("/")) ?? "";
    const accessOf = (r: (typeof routes)[number]) => r.access_log || defaultLog;
    const chosen = (req.query.logPaths ?? "").split("\n").filter((path) => path.startsWith("/"));
    const logPaths = [...new Set([...chosen, ...routes.map(accessOf).filter(Boolean)])].slice(0, 20);
    const withVhostLog = new Set<string>();
    if (logPaths.length) {
      const sampleCommand = logPaths.map((path, i) => `echo "@@LOG ${i}"; tail -n 30 -- ${shQuote(path)} 2>/dev/null`).join("; ");
      const samples = (await agent.exec(sampleCommand, 20000)).stdout.split("\n");
      let current = -1;
      for (const line of samples) {
        const marker = line.match(/^@@LOG (\d+)$/);
        if (marker) { current = Number(marker[1]); continue; }
        if (current >= 0 && parseAccessLine(line)?.vhost) withVhostLog.add(logPaths[current]);
      }
    }
    const logHasVhost = chosen.length > 0 && chosen.every((path) => withVhostLog.has(path));
    // the app's own PM2 logs, for search (only when it runs on this server: that is where the files are)
    const pm2Logs = remote || proc.kind !== "pm2" ? [] : [["error", state.err_log], ["app", state.out_log]]
      .filter(([, path]) => typeof path === "string" && path.startsWith("/")).map(([type, path]) => ({ type, path }));
    const proxies = routes.map((route) => {
      const access = accessOf(route);
      const apiVhost = access && withVhostLog.has(access) ? route.vhost : "";
      const logs = [...(access ? [{ type: "access", path: access }] : []), ...(route.error_log ? [{ type: "error", path: route.error_log }] : []), ...pm2Logs]
        .filter((x, i, all) => all.findIndex((y) => y.path === x.path) === i);
      const existing = one<{ id: number; name: string }>("SELECT id, name FROM omn_services WHERE server_id=$1 AND process_id=$2 AND path_regex=$3 AND vhost=$4 AND kind <> 'auto_proxy' AND NOT deleting LIMIT 1",
        [serverId, processId, route.path_regex, apiVhost]);
      return { ...route, id: `${route.vhost}|${route.path_regex}|${route.port}`, whole: route.path_regex === "^/", api_vhost: apiVhost, logs, configured: existing ?? null };
    });
    return { ports: [...ports].sort((a, b) => a - b), log_has_vhost: logHasVhost, remote, hosts: hosts ? [...hosts] : [], proxies };
  });

  app.post<{ Params: { id: string } }>("/api/servers/:id/reconnect", { preHandler: app.adminOnly }, async (req) => {
    await manager.reload(Number(req.params.id));
    return { ok: true };
  });

  /** Samples inside the exact window [now − range, now] (or from/to). Returns the window so the chart spans it fully. */
  app.get<{ Params: { id: string }; Querystring: RangeQ }>("/api/servers/:id/metrics", async (req) => {
    const w = windowOf(req.query);
    // PK(server_id, ts) → one contiguous index range scan. Bin is a constant (inlined so SQLite does integer math).
    const id = Number(req.params.id), B = w.bin;
    const points = !w.rollup ? q(`SELECT (ts / ${B}) * ${B} AS t, round(avg(cpu) / 10.0, 1) AS cpu, round(max(cpu) / 10.0, 1) AS cpu_max,
        round(avg(ram) / 10.0, 1) AS ram, round(avg(disk) / 10.0, 1) AS disk, round(avg(load1) / 100.0, 2) AS load1,
        round(avg(rx)) AS rx, round(avg(tx)) AS tx
      FROM server_metrics WHERE server_id = $1 AND ts >= $2 AND ts <= $3 GROUP BY 1 ORDER BY 1`, [id, w.from, w.to])
      : q(`SELECT (ts / ${B}) * ${B} AS t, round(sum(cpu_sum) * 0.1 / sum(n), 1) AS cpu, round(max(cpu_max) / 10.0, 1) AS cpu_max,
        round(sum(ram_sum) * 0.1 / sum(n), 1) AS ram, round(sum(disk_sum) * 0.1 / sum(n), 1) AS disk, round(sum(load_sum) * 0.01 / sum(n), 2) AS load1,
        round(sum(rx_sum) * 1.0 / sum(n)) AS rx, round(sum(tx_sum) * 1.0 / sum(n)) AS tx
      FROM server_metrics_5m WHERE server_id = $1 AND ts >= $2 AND ts <= $3 GROUP BY 1 ORDER BY 1`, [id, w.from - (w.from % 300), w.to]);
    return { ...ms(w), points };
  });

  /** Summary of failed API requests on this server — the web server (Apache, access logs) the APIs are logged on — grouped by the
   *  process (PM2 / tmux) that serves them, wherever it runs. `processId`: only the APIs that process serves (its own page), which
   *  can be logged on another server. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { processId?: string } }>("/api/servers/:id/failed-summary", async (req) => {
    const id = Number(req.params.id), pid = Number(req.query.processId) || null;
    const scope = "(CASE WHEN $4 IS NULL THEN o.server_id = $1 ELSE o.process_id = $4 END)";
    const w = windowOf({ range: req.query.range ?? "24h", from: req.query.from, to: req.query.to });
    const rows = q<{ process_id: number; process_name: string; process_kind: string; total: number; failed: number; err_4xx: number; err_5xx: number }>(`
      SELECT p.id AS process_id, p.display_name AS process_name, p.kind AS process_kind, p.server_id AS process_server_id, ps.name AS process_server_name,
        COALESCE(sum(a.total), 0) AS total,
        COALESCE(sum(a.err_4xx + a.err_5xx + a.empty_200), 0) AS failed,
        COALESCE(sum(a.err_4xx), 0) AS err_4xx,
        COALESCE(sum(a.err_5xx), 0) AS err_5xx
      FROM omn_services o
      JOIN processes p ON p.id = o.process_id
      LEFT JOIN servers ps ON ps.id = p.server_id
      LEFT JOIN api_stats a ON a.service_id = o.id AND a.bucket >= $2 AND a.bucket <= $3
      WHERE ${scope} AND NOT o.deleting
      GROUP BY p.id
      HAVING failed > 0
      ORDER BY failed DESC, total DESC
    `, [id, w.from, w.to, pid]);
    const totals = one<{ total: number; failed: number; err_4xx: number; err_5xx: number }>(`
      SELECT COALESCE(sum(a.total), 0) AS total,
        COALESCE(sum(a.err_4xx + a.err_5xx + a.empty_200), 0) AS failed,
        COALESCE(sum(a.err_4xx), 0) AS err_4xx,
        COALESCE(sum(a.err_5xx), 0) AS err_5xx
      FROM omn_services o
      JOIN processes p ON p.id = o.process_id
      LEFT JOIN api_stats a ON a.service_id = o.id AND a.bucket >= $2 AND a.bucket <= $3
      WHERE ${scope} AND NOT o.deleting
    `, [id, w.from, w.to, pid]) ?? { total: 0, failed: 0, err_4xx: 0, err_5xx: 0 };
    return { ...ms(w), range: req.query.from ? null : req.query.range ?? "24h", ...totals, by_process: rows };
  });

  /** Why each process's APIs failed in the period (ai/failwhy.ts): `processes` = ids, at most 10. Asked only while the list is open. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { processes?: string } }>("/api/servers/:id/failed-why", async (req) => {
    const w = windowOf({ range: req.query.range ?? "24h", from: req.query.from, to: req.query.to });
    const ids = String(req.query.processes ?? "").split(",").map(Number).filter((x) => x > 0).slice(0, 10);
    return Object.fromEntries(ids.map((pid) => [pid, whyFailing(pid, w.from, w.to)]));
  });

  /** Failed requests of every API logged on this server in a chosen period, with the alerts raised for those APIs, as a text file.
   *  status: failed (default) | 4xx | 5xx. `tz`: the viewer's UTC offset in minutes, so times read as on their clock. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { tz?: string; status?: string } }>("/api/servers/:id/failed-requests.txt", async (req, reply) => {
    const id = Number(req.params.id);
    const srv = one<{ name: string; host: string }>("SELECT name, host FROM servers WHERE id=$1 AND NOT deleting", [id]);
    if (!srv) return reply.code(404).send({ error: "Server not found" });
    const w = windowOf({ range: req.query.range ?? "24h", from: req.query.from, to: req.query.to });
    const z = zoneOf(req.query.tz);
    const st = req.query.status === "4xx" || req.query.status === "5xx" ? req.query.status : "failed";
    const cond = st === "4xx" ? "r.status BETWEEN 400 AND 499 AND NOT r.retried" : st === "5xx" ? "r.status >= 500"
      : "((r.status >= 400 AND NOT r.retried) OR (o.empty_200_bytes > 0 AND r.status = 200 AND r.bytes < o.empty_200_bytes))";
    // q() returns ts in epoch ms
    const cap = bodyCaptureIds(q<{ id: number }>("SELECT id FROM omn_services WHERE server_id=$1 AND NOT deleting", [id]).map((s) => s.id));
    const rows = q<{ ts: number; status: number; method: string; api: string; vhost: string | null; path: string | null; ms: number | null; bytes: number | null; ip: string | null; payload: string | null }>(`
      SELECT r.ts, r.status, ${methodSql("r.method")} AS method, o.name AS api, r.vhost, COALESCE(r.path, e.endpoint) AS path,
        r.duration_ms AS ms, r.bytes, r.client_ip AS ip, ${cap.size ? payloadSql() : "NULL"} AS payload
      FROM omn_services o
      JOIN api_requests r ON r.service_id = o.id AND r.ts >= $2 AND r.ts <= $3
      LEFT JOIN api_endpoints e ON e.id = r.ep_id
      WHERE o.server_id = $1 AND NOT o.deleting AND ${cond}
      ORDER BY r.ts DESC, r.seq DESC LIMIT ${TEXT_ROW_LIMIT + 1}`, [id, w.from, w.to]);
    const c = one<{ failed: number; e4: number; e5: number; empty: number; apis: number }>(`
      SELECT COALESCE(sum(a.err_4xx + a.err_5xx + a.empty_200), 0) AS failed, COALESCE(sum(a.err_4xx), 0) AS e4, COALESCE(sum(a.err_5xx), 0) AS e5,
        COALESCE(sum(a.empty_200), 0) AS empty, count(DISTINCT o.id) AS apis
      FROM omn_services o LEFT JOIN api_stats a ON a.service_id = o.id AND a.bucket >= $2 AND a.bucket <= $3
      WHERE o.server_id = $1 AND NOT o.deleting`, [id, w.from, w.to])!;
    const alerts = q<AlertRow>(alertsSql("a.service_id IN (SELECT id FROM omn_services WHERE server_id = $3 AND NOT deleting)"), [w.from, w.to, id]);
    const { shown, cut } = newestFirst(rows, (r) => (r.path?.length ?? 0) + (r.payload?.length ?? 0));
    const counted = st === "4xx" ? c.e4 : st === "5xx" ? c.e5 : c.failed;
    // in short, before the list: which API answered what, and the clients and paths failing most (of the stored requests)
    const top = (col: string, lim: number) => q<{ k: string | null; n: number }>(`SELECT ${col} AS k, count(*) AS n
      FROM omn_services o JOIN api_requests r ON r.service_id = o.id AND r.ts >= $2 AND r.ts <= $3 LEFT JOIN api_endpoints e ON e.id = r.ep_id
      WHERE o.server_id = $1 AND NOT o.deleting AND ${cond} GROUP BY 1 ORDER BY n DESC LIMIT ${lim}`, [id, w.from, w.to]);
    const inShort = (title: string, l: { k: string | null; n: number }[]) => l.length ? [title, ...l.map((x) => `  ${String(x.n).padStart(8)}  ${x.k ?? "-"}`)] : [];
    const body = textTable([
      `Failed API requests — ${srv.name} (${srv.host})`,
      `Period: ${z.at(w.from * 1000)} → ${z.at(w.to * 1000)} (${z.zone})`,
      `Showing: ${st === "failed" ? "all failed requests (4xx, 5xx and empty 200 answers)" : `${st} only`}`,
      `APIs logged on this server: ${c.apis} · failed requests counted: ${c.failed} (4xx ${c.e4}, 5xx ${c.e5}${c.empty ? `, empty 200 ${c.empty}` : ""}) · listed below: ${shown.length}`,
      bodyHeader(cap.size > 0),
      !cut && shown.length < counted ? `The dashboard keeps up to ${config.failedSamplePerMin} failed requests per API per minute: in busier minutes the rest are counted above but not listed.` : null,
      cut ? cutLine(z, shown) : null,
      "", ...inShort("By API and answer:", top(`o.name || ' · ' || r.status`, 30)),
      ...inShort("Clients failing most:", top("r.client_ip", 10)),
      ...inShort("Paths failing most:", top("COALESCE(e.endpoint, r.path)", 10)),
      "", ...alertLines(z, alerts),
    ], [`TIME (${z.zone})`, "APACHE ANSWERED", "METHOD", "API", "TIME TAKEN", "BYTES", "CLIENT IP", "REQUEST"],
    shown.map((r) => [z.at(r.ts), r.status === 200 ? "200 OK (empty)" : statusText(r.status), r.method, r.api, r.ms != null ? `${r.ms} ms` : null, r.bytes, r.ip, `${r.vhost ?? ""}${r.path ?? ""}`]),
    "(no failed requests in this period)", shown.map((r) => bodyNote(parsePayload(r.payload))));
    return sendText(reply, `failed-requests_${srv.name}_${z.stamp(w.from * 1000)}_to_${z.stamp(w.to * 1000)}.txt`, body);
  });

  /** One chart point clicked: resources in that bucket, the processes that used the most, and the APIs served meanwhile. */
  app.get<{ Params: { id: string }; Querystring: { t?: string; bin?: string } }>("/api/servers/:id/point", async (req, reply) => {
    const id = Number(req.params.id);
    const from = Math.floor(Number(req.query.t) / 1000), bin = Math.max(10, Math.floor(Number(req.query.bin) / 1000) || 60), to = from + bin;
    if (!from) return reply.code(400).send({ error: "t is required" });
    const raw = from > nowS() - 47 * 3600;
    const m = raw ? one(`SELECT count(*) AS samples, round(avg(cpu)/10.0,1) AS cpu, round(max(cpu)/10.0,1) AS cpu_max, round(avg(ram)/10.0,1) AS ram, round(max(ram)/10.0,1) AS ram_max,
        round(avg(disk)/10.0,1) AS disk, round(avg(load1)/100.0,2) AS load1 FROM server_metrics WHERE server_id=$1 AND ts >= $2 AND ts < $3`, [id, from, to])
      : one(`SELECT sum(n) AS samples, round(sum(cpu_sum)*0.1/sum(n),1) AS cpu, round(max(cpu_max)/10.0,1) AS cpu_max, round(sum(ram_sum)*0.1/sum(n),1) AS ram, NULL AS ram_max,
        round(sum(disk_sum)*0.1/sum(n),1) AS disk, round(sum(load_sum)*0.01/sum(n),2) AS load1 FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND ts < $3`, [id, from - (from % 300), to]);
    // process samples are every 60 s: widen a short bucket so it contains at least one sample
    const pf = bin < 60 ? from - 60 + bin : from;
    const top = raw ? q(`SELECT p.id, p.kind, p.display_name, p.space, round(avg(m.cpu)/10.0,1) AS cpu, round(max(m.cpu)/10.0,1) AS cpu_max, round(avg(m.mem_mb)) AS mem_mb, max(m.mem_mb) AS mem_max
        FROM process_metrics m JOIN processes p ON p.id=m.process_id WHERE p.server_id=$1 AND m.ts >= $2 AND m.ts < $3 GROUP BY p.id ORDER BY cpu DESC, mem_mb DESC LIMIT 10`, [id, pf, to])
      : q(`SELECT p.id, p.kind, p.display_name, p.space, round(sum(m.cpu_sum)*0.1/sum(m.n),1) AS cpu, NULL AS cpu_max, round(sum(m.mem_sum)*1.0/sum(m.n)) AS mem_mb, NULL AS mem_max
        FROM process_metrics_5m m JOIN processes p ON p.id=m.process_id WHERE p.server_id=$1 AND m.ts >= $2 AND m.ts < $3 GROUP BY p.id ORDER BY cpu DESC, mem_mb DESC LIMIT 10`, [id, from - (from % 300), to]);
    const svcs = q<{ id: number; name: string }>("SELECT id, name FROM omn_services WHERE server_id=$1 AND kind <> 'auto_proxy'", [id]);
    const af = Math.floor(from / 60) * 60, at = Math.max(af + 60, Math.ceil(to / 60) * 60);
    const apis = svcs.map((s) => ({ ...s, ...windowSummary([s.id], af, at) }));
    return { from: from * 1000, to: to * 1000, metrics: m, top, apis, api_window: { from: af * 1000, to: at * 1000 } };
  });

  /** Whole Apache / Nginx traffic of every access log configured on this server (all virtual hosts) — separate from any one API. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { tz?: string } }>("/api/servers/:id/apache-traffic", async (req) => {
    // bars: about 60–100 per range (1h → 1 min, 6h → 5 min, 24h → 15 min, 3d → 1 h, 7d → 2 h) so each one is visible
    const w = windowOf(req.query, barBin(windowOf(req.query, 60).sec)), B = w.bin, id = Number(req.params.id);
    const logs = q<{ id: number; path: string }>(`SELECT DISTINCT l.id, l.path FROM log_sources l WHERE l.server_id=$1
      AND l.path IN (SELECT json_extract(f.value, '$.path') FROM omn_services o, json_each(o.log_files) f WHERE o.server_id=$1 AND json_extract(f.value, '$.type')='access')`, [id]);
    const ids = logs.map((l) => l.id).join(",") || "NULL";
    const points = q(`SELECT (bucket / ${B}) * ${B} AS t, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx
      FROM access_log_stats WHERE log_id IN (${ids}) AND bucket >= $1 AND bucket < $2 GROUP BY 1 ORDER BY 1`, [w.from, w.to]);
    const perLog = q(`SELECT log_id, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx, sum(err_4xx + err_5xx) AS failed FROM access_log_stats
      WHERE log_id IN (${ids}) AND bucket >= $1 AND bucket < $2 GROUP BY log_id`, [w.from, w.to]);
    const vhosts = q(`SELECT vhost, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx, sum(err_4xx + err_5xx) AS failed FROM access_log_stats
      WHERE log_id IN (${ids}) AND bucket >= $1 AND bucket < $2 GROUP BY vhost ORDER BY total DESC LIMIT 50`, [w.from, w.to]);
    const tz = Math.max(-840, Math.min(840, Number(req.query.tz) || 0)) * 60;
    const busiest = one(`SELECT h AS hour_start, total, max_rpm FROM (SELECT ((bucket + ${tz}) / 3600) * 3600 - ${tz} AS h, sum(t) AS total, max(t) AS max_rpm
        FROM (SELECT bucket, sum(total) AS t FROM access_log_stats WHERE log_id IN (${ids}) AND bucket >= $1 AND bucket < $2 GROUP BY bucket) GROUP BY h)
      ORDER BY total DESC LIMIT 1`, [w.from, w.to]);
    // zero-filled: a minute without requests is 0 on the chart, not a line drawn across it
    const filled = fillSeries(points as any[], w, (t) => ({ t, total: 0, ok: 0, err_4xx: 0, err_5xx: 0 }));
    // where the requests went, by path group found in the log (/api/v1/, /search/, /): the 8 busiest groups of the window, the rest together
    const grpTotals = q<{ grp: string; total: number; ok: number; err_4xx: number; err_5xx: number }>(`SELECT grp, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx
      FROM access_group_stats WHERE log_id IN (${ids}) AND bucket >= $1 AND bucket < $2 GROUP BY grp ORDER BY total DESC`, [w.from, w.to]);
    const topGroups = grpTotals.slice(0, 8).map((g) => g.grp);
    const grpRows = q<{ t: number; grp: string; total: number }>(`SELECT (bucket / ${B}) * ${B} AS t, grp, sum(total) AS total FROM access_group_stats
      WHERE log_id IN (${ids}) AND bucket >= $1 AND bucket < $2 GROUP BY 1, 2`, [w.from, w.to]);
    const groupSeries = [...topGroups, ...(grpTotals.length > topGroups.length ? ["other paths"] : [])].map((name) => ({
      name, total: name === "other paths" ? grpTotals.slice(8).reduce((a, g) => a + g.total, 0) : grpTotals.find((g) => g.grp === name)!.total,
      points: fillSeries(Object.values(grpRows.filter((r) => (name === "other paths" ? !topGroups.includes(r.grp) : r.grp === name))
        .reduce((acc: Record<number, { t: number; total: number }>, r) => { (acc[r.t] ??= { t: r.t, total: 0 }).total += r.total; return acc; }, {})),
        w, (t) => ({ t, total: 0 })),
    }));
    // response time by path group (Apache %D): the slowest request per slot (lines) + when each group's slowest request happened
    const latTop = q<{ grp: string; max_ms: number }>(`SELECT grp, max(lat_max) AS max_ms FROM access_group_stats WHERE log_id IN (${ids}) AND bucket >= $1 AND bucket < $2 AND lat_max IS NOT NULL
      GROUP BY grp ORDER BY max_ms DESC LIMIT 8`, [w.from, w.to]);
    // finer slots for the response-time lines than for the request bars
    const wl = windowOf(req.query, lineBin(w.sec)), BL = wl.bin;
    const srvLine = fillSeries(q<any>(`SELECT (bucket / ${BL}) * ${BL} AS t, sum(total) AS total FROM access_log_stats WHERE log_id IN (${ids}) AND bucket >= $1 AND bucket < $2 GROUP BY 1`, [wl.from, wl.to]),
      wl, (t) => ({ t, total: 0 }));
    const latency = latTop.map((g) => {
      const pts = fillSeries(q<any>(`SELECT (bucket / ${BL}) * ${BL} AS t, max(lat_max) AS max_ms, sum(total) AS total FROM access_group_stats
        WHERE log_id IN (${ids}) AND grp=$1 AND bucket >= $2 AND bucket < $3 GROUP BY 1`, [g.grp, wl.from, wl.to]), wl, (t) => ({ t, max_ms: null, total: 0 }));
      const pk = one<{ bucket: number; lat_max: number; total: number }>(`SELECT bucket, lat_max, sum(total) AS total FROM access_group_stats WHERE log_id IN (${ids}) AND grp=$1 AND bucket >= $2 AND bucket < $3
        AND lat_max IS NOT NULL GROUP BY bucket ORDER BY lat_max DESC, bucket DESC LIMIT 1`, [g.grp, w.from, w.to]);
      const m = pk ? (Number(pk.bucket) > 1e11 ? Math.floor(Number(pk.bucket) / 1000) : Number(pk.bucket)) : 0;
      const srv = pk ? Number(one<{ n: number }>(`SELECT sum(total) AS n FROM access_log_stats WHERE log_id IN (${ids}) AND bucket=$1`, [m])?.n ?? 0) : 0;
      return { name: g.grp, max_ms: g.max_ms, points: pts, peak: pk ? { t: m * 1000, max_ms: pk.lat_max, group_requests: pk.total, server_requests: srv } : null };
    });
    // which API the requests went to: one series per API of this server (same bins), the rest = "not an API"
    const svcs = q<{ id: number; name: string; path_regex: string }>("SELECT id, name, path_regex FROM omn_services WHERE server_id=$1 ORDER BY sort_order, name", [id]);
    // a plain endpoint prefix of each API ("^/api/v1" → "/api/v1"), to tag the path groups that belong to it
    const apiPrefixes = Object.fromEntries(svcs.map((s) => [s.id, /^\^?(\/[\w\-./]*)$/.exec(s.path_regex)?.[1] ?? null]).filter(([, p]) => p && p !== "/"));
    const apis = svcs.map((s) => {
      const rows = q<any>(`SELECT (bucket / ${B}) * ${B} AS t, sum(total) AS total, sum(ok) AS ok, sum(err_4xx + err_5xx + empty_200) AS failed
        FROM api_stats WHERE service_id=$1 AND bucket >= $2 AND bucket < $3 GROUP BY 1 ORDER BY 1`, [s.id, w.from, w.to]);
      return { id: s.id, name: s.name, total: rows.reduce((a: number, r: any) => a + r.total, 0),
        points: fillSeries(rows, w, (t) => ({ t, total: 0, ok: 0, failed: 0 })) };
    });
    return { ...ms(w), logs: logs.map((l) => ({ ...l, ...(perLog.find((p: any) => p.log_id === l.id) ?? { total: 0, err_4xx: 0, err_5xx: 0 }) })), points: filled, apis, apiPrefixes, latency, latency_bin: BL * 1000, latency_server: srvLine, groups: groupSeries,
      log_apis: Object.fromEntries(logs.map((l) => [l.id, svcs.filter((s) => logFilesOf(one<any>("SELECT log_files, log_path FROM omn_services WHERE id=$1", [s.id])).some((f) => f.path === l.path && f.type === "access")).map((s) => ({ id: s.id, name: s.name }))])), groupTable: grpTotals.slice(0, 50), vhosts,
      busiest: busiest ? { ...busiest, hour_start: (busiest as any).hour_start * 1000 } : null };
  });

  /** Failed requests of the whole web server (every access log, every site / URL — also the ones no API owns), newest first, paged. */
  /** One path group of the web server's traffic (a row of its table clicked): every address that called it in the period, with
   *  how many of its calls failed. Its failed calls themselves: access-failures with `prefix`. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { grp?: string } }>("/api/servers/:id/path-group", async (req, reply) => {
    const w = windowOf(req.query, 60), id = Number(req.params.id), grp = String(req.query.grp ?? "");
    if (!grp) return reply.code(400).send({ error: "grp is required" });
    const args = [id, grp, Math.floor(w.from / 3600) * 3600, w.to];
    const where = "FROM access_group_ips g JOIN log_sources l ON l.id=g.log_id WHERE l.server_id=$1 AND g.grp=$2 AND g.hour >= $3 AND g.hour < $4";
    const sum = one<{ ips: number; total: number; failed: number }>(`SELECT count(DISTINCT ip) AS ips, COALESCE(sum(total),0) AS total, COALESCE(sum(failed),0) AS failed ${where} AND g.ip <> '(other)'`, args);
    const callers = q(`SELECT ip, sum(total) AS total, sum(failed) AS failed, max(last_ts) AS last_s ${where} GROUP BY ip ORDER BY total DESC LIMIT 200`, args)
      .map((r: any) => ({ ...r, last: Number(r.last_s) * 1000 }));
    return { ...ms(w), grp, ...sum, callers };
  });

  app.get<{ Params: { id: string }; Querystring: RangeQ & { page?: string; pageSize?: string; status?: string; logId?: string; vhost?: string; q?: string; prefix?: string; ip?: string } }>(
    "/api/servers/:id/access-failures", async (req) => {
      const w = windowOf(req.query, 60), id = Number(req.params.id);
      const args: unknown[] = [id, w.from, w.to + 60];
      let extra = "";
      const st = req.query.status;
      if (st === "4xx") extra += " AND f.status BETWEEN 400 AND 499";
      else if (st === "5xx") extra += " AND f.status >= 500";
      else if (/^\d{3}$/.test(st ?? "")) { args.push(Number(st)); extra += ` AND f.status = $${args.length}`; }
      if (req.query.logId) { args.push(Number(req.query.logId)); extra += ` AND f.log_id = $${args.length}`; }
      if (req.query.vhost) { args.push(req.query.vhost); extra += ` AND f.vhost = $${args.length}`; }
      if (req.query.q) { args.push(`%${req.query.q}%`); extra += ` AND f.path LIKE $${args.length}`; }
      // one path group (as the traffic table counts it): the paths that start with it, and are in no narrower group
      if (req.query.prefix) { args.push(req.query.prefix); extra += ` AND substr(f.path, 1, length($${args.length})) = $${args.length} AND ep_group(f.path) = $${args.length}`; }
      if (req.query.ip) { args.push(req.query.ip); extra += ` AND f.client_ip = $${args.length}`; }
      const from = `FROM access_failures f JOIN log_sources l ON l.id = f.log_id WHERE l.server_id = $1 AND f.ts >= $2 AND f.ts < $3 ${extra}`;
      const total = one<{ n: number }>(`SELECT count(*) AS n ${from}`, args)?.n ?? 0;
      const pageSize = Math.min(100, Number(req.query.pageSize) || 10);
      const page = Math.min(Math.max(1, Math.ceil(total / pageSize)), Math.max(1, Number(req.query.page) || 1));
      const rows = q(`SELECT f.log_id, l.path AS log_file, f.ts, f.seq, f.status, ${methodSql("f.method")} AS method, f.path, f.vhost, f.client_ip, f.bytes
        ${from} ORDER BY f.ts DESC, f.seq DESC LIMIT ${pageSize} OFFSET ${(page - 1) * pageSize}`, args);
      const codes = q(`SELECT f.status, count(*) AS n ${from} GROUP BY f.status ORDER BY n DESC`, args);
      return { rows, total, page, pageSize, codes, from: w.from * 1000, to: w.to * 1000, sampling: { failed_per_min: config.failedSamplePerMin } };
    });

  /** The raw line of one server-level failed request (5 lines before / 10 after, unfiltered: it is the whole web server's log). */
  app.get<{ Params: { id: string }; Querystring: { logId?: string; ts?: string; seq?: string } }>("/api/servers/:id/access-log-entry", async (req, reply) => {
    const id = Number(req.params.id);
    const r = one<any>(`SELECT f.ts, f.seq, f.status, ${methodSql("f.method")} AS method, f.path, f.vhost, f.client_ip, f.bytes, f.tzo, l.path AS log_file
      FROM access_failures f JOIN log_sources l ON l.id = f.log_id WHERE l.server_id=$1 AND f.log_id=$2 AND f.ts=$3 AND f.seq=$4`,
      [id, Number(req.query.logId), Math.floor(Number(req.query.ts) / 1000), Number(req.query.seq)]);
    if (!r) return reply.code(404).send({ error: "Request not found (it may be older than the retention period)" });
    const agent = manager.get(id);
    if (!agent) return reply.code(409).send({ error: "Server is not connected" });
    const ids = q<{ id: number }>("SELECT id FROM omn_services WHERE server_id=$1 AND NOT deleting", [id]).map((s) => s.id);
    return { request: { ...r, ...payloadOf(ids, { ...r, ts: Math.floor(Number(r.ts) / 1000) }) }, ...(await findLogLine(agent, [r.log_file], r)) };
  });

  // ---------------- processes ----------------
  /** Without `page`: every process (array). With `page`: one page of the filtered list + counts per view (server-side pagination). */
  app.get<{ Params: { id: string }; Querystring: { kind?: string; page?: string; pageSize?: string; q?: string; view?: string } }>("/api/servers/:id/processes", async (req) => {
    const sid = Number(req.params.id);
    const rows = q(`SELECT id, server_id, kind, key, display_name, space, monitored, hidden, paused, status, raw_status, restarts, cpu, mem_mb, state,
                first_seen, last_seen, (last_capture IS NOT NULL) AS has_capture,
                (SELECT json_group_array(json_object('id', o.id, 'name', o.name)) FROM omn_services o WHERE o.process_id = processes.id AND o.kind <> 'auto_proxy' AND NOT o.deleting) AS apis,
                (SELECT count(*) FROM alerts a WHERE a.process_id = processes.id AND a.status = 'open') AS active_alerts
              FROM processes WHERE server_id=$1 AND ($2 IS NULL OR kind=$2)
              ORDER BY hidden, monitored DESC, (status IN ('failed','stopped','missing')) DESC, display_name`,
      [sid, req.query.kind ?? null]);
    // overlay the agent's in-memory values (DB rows are only rewritten when their state changes)
    const agent = manager.get(sid);
    if (agent) for (const r of rows as any[]) {
      const l = agent.liveProc(r.id);
      if (l) Object.assign(r, { status: l.status, raw_status: l.raw_status ?? r.raw_status, restarts: l.restarts, cpu: l.cpu ?? r.cpu, mem_mb: l.mem_mb ?? r.mem_mb, state: l.state, last_seen: Date.now() });
    }
    // Sort highest resource consumers (CPU, then memory) to the top
    (rows as any[]).sort((a, b) =>
      (Number(!!a.hidden) - Number(!!b.hidden))
      || ((Number(b.cpu) || 0) - (Number(a.cpu) || 0))
      || ((Number(b.mem_mb) || 0) - (Number(a.mem_mb) || 0))
      || String(a.display_name ?? "").localeCompare(String(b.display_name ?? ""))
    );
    if (!req.query.page) return rows;
    const srv = one<{ systemd_show_all: boolean }>("SELECT systemd_show_all FROM servers WHERE id=$1", [sid]);
    const onlyMonitored = req.query.kind === "systemd" && srv && !srv.systemd_show_all;
    const visible = (rows as any[]).filter((p) => !p.hidden && (!onlyMonitored || p.monitored));
    const isProblem = (p: any) => p.monitored && ["failed", "stopped", "missing"].includes(p.status);
    const counts = { all: visible.length, monitored: visible.filter((p) => p.monitored).length, problems: visible.filter(isProblem).length, hidden: (rows as any[]).filter((p) => p.hidden).length };
    const view = req.query.view ?? "all";
    const needle = (req.query.q ?? "").trim().toLowerCase();
    const filtered = (view === "hidden" ? (rows as any[]).filter((p) => p.hidden) : visible).filter((p) =>
      (view === "all" || view === "hidden" || (view === "monitored" ? p.monitored : isProblem(p))) &&
      (!needle || p.display_name.toLowerCase().includes(needle) || String(p.state?.script ?? p.state?.description ?? "").toLowerCase().includes(needle)));
    const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize) || 10));
    const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
    const page = Math.min(pages, Math.max(1, Number(req.query.page) || 1));
    return { rows: filtered.slice((page - 1) * pageSize, page * pageSize), total: filtered.length, page, pageSize, counts, onlyMonitored: !!onlyMonitored };
  });

  app.patch<{ Params: { id: string } }>("/api/processes/:id", { preHandler: app.adminOnly }, async (req) => {
    // monitored: raise alerts for it · hidden: leave it out of the dashboard (hiding also stops monitoring; un-hide brings it back)
    const b = z.object({ monitored: z.boolean().optional(), hidden: z.boolean().optional() })
      .refine((x) => x.monitored !== undefined || x.hidden !== undefined, "monitored or hidden is required").parse(req.body);
    const p = await one<{ id: number; server_id: number; kind: string; monitored: boolean; hidden: boolean }>(
      `UPDATE processes SET hidden = COALESCE($3, hidden), paused = 0,
         monitored = CASE WHEN $3 = 1 THEN 0 ELSE COALESCE($2, monitored) END
       WHERE id=$1 RETURNING id, server_id, kind, monitored, hidden`, [Number(req.params.id), b.monitored ?? null, b.hidden ?? null]);
    if (p) {
      const a = manager.get(p.server_id);
      a?.setMonitored(p.id, p.monitored);
      a?.setHidden(p.id, p.hidden);
      a?.setPaused(p.id, false);
      // switched off while it is down: it was stopped on purpose; monitored again once it runs
      if (b.monitored === false && !b.hidden) await pauseUntilRuns(p.id, true);
    }
    return p && { ...p, paused: !!one<{ paused: boolean }>("SELECT paused FROM processes WHERE id=$1", [p.id])?.paused };
  });

  app.post<{ Params: { id: string } }>("/api/servers/:id/processes/bulk-monitor", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({ kind: z.enum(["pm2", "tmux", "systemd"]), monitored: z.boolean(), ids: z.array(z.number()).optional() }).parse(req.body);
    const rows = q<{ id: number }>(
      "UPDATE processes SET monitored=$3, paused=0 WHERE server_id=$1 AND kind=$2 AND ($4 IS NULL OR id IN (SELECT value FROM json_each($4))) RETURNING id",
      [Number(req.params.id), b.kind, b.monitored, b.ids ?? null]);
    const a = manager.get(Number(req.params.id));
    for (const r of rows) { a?.setMonitored(r.id, b.monitored); a?.setPaused(r.id, false); if (!b.monitored) await pauseUntilRuns(r.id, true); }
    return { updated: rows.length };
  });

  app.delete<{ Params: { id: string } }>("/api/processes/:id", { preHandler: app.adminOnly }, async (req) => {
    // forget a process that no longer exists (status=missing); it re-appears automatically if seen again
    await q("DELETE FROM processes WHERE id=$1 AND status='missing'", [Number(req.params.id)]);
    return { ok: true };
  });

  app.get<{ Params: { id: string }; Querystring: RangeQ }>("/api/processes/:id/metrics", async (req) => {
    const w = windowOf(req.query, 60);
    const id = Number(req.params.id), B = w.bin;
    const points = !w.rollup ? q(`SELECT (ts / ${B}) * ${B} AS t, round(avg(cpu) / 10.0, 1) AS cpu, round(max(cpu) / 10.0, 1) AS cpu_max, round(avg(mem_mb), 1) AS mem_mb, max(mem_mb) AS mem_max, max(restarts) AS restarts
      FROM process_metrics WHERE process_id = $1 AND ts >= $2 AND ts <= $3 GROUP BY 1 ORDER BY 1`, [id, w.from, w.to])
      : q(`SELECT (ts / ${B}) * ${B} AS t, round(sum(cpu_sum) * 0.1 / sum(n), 1) AS cpu, NULL AS cpu_max, round(sum(mem_sum) * 1.0 / sum(n), 1) AS mem_mb, NULL AS mem_max, max(restarts) AS restarts
      FROM process_metrics_5m WHERE process_id = $1 AND ts >= $2 AND ts <= $3 GROUP BY 1 ORDER BY 1`, [id, w.from - (w.from % 300), w.to]);
    // requests to the APIs this process serves, per slot — marked on its CPU / memory graphs
    const sids = q<{ id: number }>("SELECT id FROM omn_services WHERE process_id=$1", [id]).map((s) => s.id);
    const requests = sids.length ? q(`SELECT (bucket / ${B}) * ${B} AS t, sum(total) AS total, sum(err_4xx + err_5xx + empty_200) AS failed
      FROM api_stats WHERE service_id IN (${sids.join(",")}) AND bucket >= $1 AND bucket <= $2 GROUP BY 1 HAVING sum(total) > 0 ORDER BY 1`, [w.from - (w.from % B), w.to]) : [];
    return { ...ms(w), points, requests, has_api: sids.length > 0 };
  });

  /** How the process was started, and every change of it (newest first). */
  app.get<{ Params: { id: string } }>("/api/processes/:id/launches", async (req) =>
    q<any>("SELECT ts, launch AS lj FROM process_launches WHERE process_id=$1 ORDER BY ts DESC LIMIT 50", [Number(req.params.id)])
      .map((r) => { let l: any = {}; try { l = JSON.parse(r.lj); } catch { /* keep */ } return { ts: r.ts, ...l }; }));

  /** Requests to the APIs this process serves in a window, each with the process's CPU / memory at that moment (nearest 60 s sample). */
  app.get<{ Params: { id: string }; Querystring: { from?: string; to?: string; status?: string; page?: string; pageSize?: string } }>("/api/processes/:id/requests", async (req, reply) => {
    const id = Number(req.params.id);
    const from = Math.floor(Number(req.query.from) / 1000), to = Math.ceil(Number(req.query.to) / 1000);
    if (!from || !to || to <= from) return reply.code(400).send({ error: "from and to are required" });
    const sids = q<{ id: number }>("SELECT id FROM omn_services WHERE process_id=$1", [id]).map((s) => s.id);
    if (!sids.length) return { rows: [], total: 0, page: 1, pageSize: 10, has_api: false };
    const cap = bodyCaptureIds(sids);
    const cond = PROC_STATUS[req.query.status ?? "all"]?.cond ?? "";
    const base = `FROM api_requests r LEFT JOIN api_endpoints e ON e.id = r.ep_id LEFT JOIN omn_services o ON o.id = r.service_id
      WHERE r.service_id IN (${sids.join(",")}) AND r.ts >= $1 AND r.ts < $2 AND NOT r.retried ${cond}`;
    const total = one<{ n: number }>(`SELECT count(*) AS n ${base}`, [from, to])?.n ?? 0;
    const pageSize = Math.min(100, Number(req.query.pageSize) || 10);
    const page = Math.min(Math.max(1, Math.ceil(total / pageSize)), Math.max(1, Number(req.query.page) || 1));
    const rows = q(`SELECT r.service_id, o.name AS api, r.ts, r.seq, r.status, r.tzo, ${methodSql("r.method")} AS method, COALESCE(r.path, e.endpoint) AS path, e.endpoint,
        r.client_ip, r.vhost, r.duration_ms, r.bytes, r.retried, ${cap.size ? payloadSql() : "NULL"} AS payload,
        -- the process sample nearest the request: the last one at / before it (within 90 s), else the first one after it
        COALESCE((SELECT round(m.cpu / 10.0, 1) FROM process_metrics m WHERE m.process_id = ${id} AND m.ts BETWEEN r.ts - 90 AND r.ts ORDER BY m.ts DESC LIMIT 1),
                 (SELECT round(m.cpu / 10.0, 1) FROM process_metrics m WHERE m.process_id = ${id} AND m.ts > r.ts AND m.ts <= r.ts + 90 ORDER BY m.ts LIMIT 1)) AS cpu,
        COALESCE((SELECT m.mem_mb FROM process_metrics m WHERE m.process_id = ${id} AND m.ts BETWEEN r.ts - 90 AND r.ts ORDER BY m.ts DESC LIMIT 1),
                 (SELECT m.mem_mb FROM process_metrics m WHERE m.process_id = ${id} AND m.ts > r.ts AND m.ts <= r.ts + 90 ORDER BY m.ts LIMIT 1)) AS mem_mb
      ${base} ORDER BY r.ts DESC, r.seq DESC LIMIT ${pageSize} OFFSET ${(page - 1) * pageSize}`, [from, to]);
    return { rows: rows.map((r: any) => ({ ...r, payload: parsePayload(r.payload), body_capture: cap.has(r.service_id) })), total, page, pageSize, has_api: true };
  });

  /** Who gets the 401s in a period, per endpoint: of one API (`service`) or of the APIs a process serves (`process`). */
  app.get<{ Querystring: RangeQ & { service?: string; process?: string } }>("/api/auth-failures", async (req) => {
    const w = windowOf({ range: req.query.range ?? "24h", from: req.query.from, to: req.query.to });
    const ids = req.query.process ? q<{ id: number }>("SELECT id FROM omn_services WHERE process_id=$1 AND NOT deleting", [Number(req.query.process)]).map((s) => s.id)
      : req.query.service ? [Number(req.query.service)] : [];
    return ids.length ? authFailures(ids, w.from, w.to) : { total: 0, server_id: null, ips: [], rows: [] };
  });

  /** The API requests of a process in a chosen period (from / to epoch ms), with the process CPU and memory at each one, as a text file. */
  app.get<{ Params: { id: string }; Querystring: { from?: string; to?: string; status?: string; tz?: string } }>("/api/processes/:id/requests.txt", async (req, reply) => {
    const id = Number(req.params.id);
    const p = one<{ display_name: string; kind: string; server_name: string }>(
      "SELECT p.display_name, p.kind, s.name AS server_name FROM processes p JOIN servers s ON s.id = p.server_id WHERE p.id=$1", [id]);
    if (!p) return reply.code(404).send({ error: "Process not found" });
    const from = Math.floor(Number(req.query.from) / 1000), to = Math.ceil(Number(req.query.to) / 1000);
    if (!from || !to || to <= from) return reply.code(400).send({ error: "from and to are required" });
    const z = zoneOf(req.query.tz);
    const st = PROC_STATUS[req.query.status ?? "all"] ? (req.query.status ?? "all") : "all";
    const svcs = q<{ id: number; name: string }>("SELECT id, name FROM omn_services WHERE process_id=$1 AND NOT deleting ORDER BY name", [id]);
    // q() returns ts in epoch ms
    const cap = bodyCaptureIds(svcs.map((s) => s.id));
    const rows = svcs.length ? q<{ ts: number; status: number; method: string; api: string; vhost: string | null; path: string | null; ms: number | null; bytes: number | null; ip: string | null; retried: number; payload: string | null }>(`
      SELECT r.ts, r.status, ${methodSql("r.method")} AS method, o.name AS api, r.vhost, COALESCE(r.path, e.endpoint) AS path, r.duration_ms AS ms, r.bytes, r.client_ip AS ip, r.retried,
        ${cap.size ? payloadSql() : "NULL"} AS payload
      FROM api_requests r LEFT JOIN api_endpoints e ON e.id = r.ep_id JOIN omn_services o ON o.id = r.service_id
      WHERE r.service_id IN (${svcs.map((s) => s.id).join(",")}) AND r.ts >= $1 AND r.ts < $2 AND NOT r.retried ${PROC_STATUS[st].cond}
      ORDER BY r.ts DESC, r.seq DESC LIMIT ${TEXT_ROW_LIMIT + 1}`, [from, to]) : [];
    const alerts = q<AlertRow>(alertsSql("a.process_id = $3 OR a.service_id IN (SELECT id FROM omn_services WHERE process_id = $3)"), [from, to, id]);
    const { shown, cut } = newestFirst(rows, (r) => (r.path?.length ?? 0) + (r.payload?.length ?? 0));

    // the process sample nearest each request, as on screen: the last one at / before it (within 90 s), else the first one after it;
    // past the raw retention, the 5-minute average around it
    const raw = q<{ ts: number; cpu: number | null; mem_mb: number | null }>("SELECT ts, cpu, mem_mb FROM process_metrics WHERE process_id=$1 AND ts >= $2 AND ts <= $3 ORDER BY ts", [id, from - 90, to + 90]);
    const roll = from < nowS() - config.rawRetentionHours * 3600 + 3600
      ? q<{ ts: number; cpu: number | null; mem: number | null }>("SELECT ts, round(cpu_sum * 1.0 / n) AS cpu, round(mem_sum * 1.0 / n) AS mem FROM process_metrics_5m WHERE process_id=$1 AND ts >= $2 AND ts <= $3 ORDER BY ts", [id, from - 300, to])
      : [];
    const nearest = <T extends { ts: number }>(list: T[], t: number, before: number, after: number): T | undefined => {
      let lo = 0, hi = list.length - 1, at = -1;                            // last sample at / before t
      while (lo <= hi) { const mid = (lo + hi) >> 1; if (list[mid].ts <= t) { at = mid; lo = mid + 1; } else hi = mid - 1; }
      if (at >= 0 && t - list[at].ts <= before) return list[at];
      if (at + 1 < list.length && list[at + 1].ts - t <= after) return list[at + 1];
      return undefined;
    };
    const proc = (tMs: number) => {
      const m = nearest(raw, tMs, 90_000, 90_000);
      if (m) return { cpu: m.cpu != null ? `${(m.cpu / 10).toFixed(1)}%` : null, mem: m.mem_mb != null ? `${m.mem_mb} MB` : null };
      const r = nearest(roll, tMs, 300_000, 0);
      return r ? { cpu: r.cpu != null ? `${(r.cpu / 10).toFixed(1)}% (5-min avg)` : null, mem: r.mem != null ? `${r.mem} MB (5-min avg)` : null } : { cpu: null, mem: null };
    };

    const body = textTable([
      `API requests — ${p.display_name} (${p.kind}) on ${p.server_name}`,
      `Period: ${z.at(from * 1000)} → ${z.at(to * 1000)} (${z.zone})`,
      `Showing: ${PROC_STATUS[st].label} · listed: ${shown.length}`,
      `APIs answered by this process: ${svcs.length ? svcs.map((s) => s.name).join(", ") : "none mapped"}`,
      `The dashboard keeps up to ${config.failedSamplePerMin} failed and ${config.okSamplePerMin} successful requests per API per minute: in busier minutes not every request is listed.`,
      "Process CPU / memory: the sample nearest each request. Responses: only their status, size and time are logged, never the response body.",
      bodyHeader(cap.size > 0),
      cut ? cutLine(z, shown) : null,
      "", ...alertLines(z, alerts),
    ], [`TIME (${z.zone})`, "API", "METHOD", "APACHE ANSWERED", "TIME TAKEN", "BYTES", "PROCESS CPU", "PROCESS MEMORY", "CLIENT IP", "REQUEST"],
    shown.map((r) => { const m = proc(r.ts); return [z.at(r.ts), r.api, r.method, statusText(r.status), r.ms != null ? `${r.ms} ms` : null, r.bytes, m.cpu, m.mem, r.ip, `${r.vhost ?? ""}${r.path ?? ""}`]; }),
    svcs.length ? "(no requests in this period)" : "(no API is mapped to this process)", shown.map((r) => bodyNote(parsePayload(r.payload))));
    return sendText(reply, `api-requests_${p.display_name}_${st}_${z.stamp(from * 1000)}_to_${z.stamp(to * 1000)}.txt`, body);
  });

  /** One CPU / memory point clicked: the process at that time + the requests its APIs handled in that interval (if it serves any). */
  app.get<{ Params: { id: string }; Querystring: { t?: string; bin?: string; from?: string; to?: string } }>("/api/processes/:id/point", async (req, reply) => {
    const id = Number(req.params.id);
    const p = one<any>("SELECT id, server_id, kind, display_name, space FROM processes WHERE id=$1", [id]);
    if (!p) return reply.code(404).send({ error: "Not found" });
    // a clicked moment (t + bin) or a chosen / dragged range (from + to, epoch ms)
    const ranged = !!(req.query.from && req.query.to);
    const from = Math.floor(Number(ranged ? req.query.from : req.query.t) / 1000);
    const bin = ranged ? Math.max(60, Math.ceil(Number(req.query.to) / 1000) - from) : Math.max(60, Math.floor(Number(req.query.bin) / 1000) || 60), to = from + bin;
    if (!from) return reply.code(400).send({ error: "t or from / to is required" });
    const raw = from > nowS() - 47 * 3600;
    const m = raw ? one(`SELECT count(*) AS samples, round(avg(cpu)/10.0,1) AS cpu, round(max(cpu)/10.0,1) AS cpu_max, round(avg(mem_mb),1) AS mem_mb, max(mem_mb) AS mem_max, max(restarts) AS restarts
        FROM process_metrics WHERE process_id=$1 AND ts >= $2 AND ts < $3`, [id, from, to])
      : one(`SELECT sum(n) AS samples, round(sum(cpu_sum)*0.1/sum(n),1) AS cpu, NULL AS cpu_max, round(sum(mem_sum)*1.0/sum(n),1) AS mem_mb, NULL AS mem_max, max(restarts) AS restarts
        FROM process_metrics_5m WHERE process_id=$1 AND ts >= $2 AND ts < $3`, [id, from - (from % 300), to]);
    const svcs = q<{ id: number; name: string }>("SELECT id, name FROM omn_services WHERE process_id=$1", [id]);
    const ids = svcs.map((s) => s.id);
    const apiFrom = Math.floor(from / 60) * 60, apiTo = Math.max(apiFrom + 60, Math.ceil(to / 60) * 60);
    const requests = ids.length ? { ...windowSummary(ids, apiFrom, apiTo), codes: statusCodes(ids, apiFrom, apiTo), endpoints: endpointTable(ids, apiFrom, apiTo, { limit: 5 }).rows } : null;
    return { process: p, from: from * 1000, to: to * 1000, api_window: { from: apiFrom * 1000, to: apiTo * 1000 }, metrics: m, apis: svcs, requests };
  });

  app.get<{ Params: { id: string } }>("/api/processes/:id/snapshot", async (req, reply) => {
    const p: any = await one("SELECT * FROM processes WHERE id=$1", [Number(req.params.id)]);
    if (!p) return reply.code(404).send({ error: "Not found" });
    const a = manager.get(p.server_id);
    if (!a) return reply.code(409).send({ error: "Server is not being monitored" });
    return a.snapshot(p);
  });
}

/** Read-only PM2 check: binary, daemon (pid file + live pid), number of running apps — never starts a daemon. */
const pm2Check = (home: string) => `H=${home}
B=$(command -v pm2 2>/dev/null || ls "$H"/.nvm/versions/node/*/bin/pm2 /usr/local/bin/pm2 /usr/bin/pm2 /opt/node*/bin/pm2 2>/dev/null | head -1)
echo "bin:\${B:-none}"
P="$H/.pm2"
if [ ! -d "$P" ]; then echo "home:none"; exit 0; fi
pid=$(cat "$P/pm2.pid" 2>/dev/null)
if [ -z "$pid" ]; then echo "daemon:down"; exit 0; fi
if kill -0 "$pid" 2>/dev/null; then
  if tr '\\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q PM2; then echo "daemon:up"; else echo "daemon:stale"; fi
elif [ -d "/proc/$pid" ]; then echo "daemon:noperm"; else echo "daemon:down"; fi
n=0; for f in "$P"/pids/*.pid; do [ -f "$f" ] && kill -0 "$(cat "$f" 2>/dev/null)" 2>/dev/null && n=$((n+1)); done; echo "apps:$n"
[ -S "$P/rpc.sock" ] && echo "sock:yes" || echo "sock:no"`;

/** Turn the PM2 check into a clear verdict — PM2 states are never a connection failure. */
function pm2Verdict(out: string, err: string, who: string): ["ok" | "info" | "warn" | "error", string] {
  const kv = Object.fromEntries(out.trim().split("\n").map((l) => [l.split(":")[0], l.slice(l.indexOf(":") + 1)]));
  const bin = kv.bin && kv.bin !== "none";
  if (!out.trim()) return ["warn", `Could not check PM2 for ${who}: ${err.trim().slice(0, 160) || "no output"}`];
  if (kv.home === "none") return ["info", bin ? `PM2 is installed but never used by ${who} — nothing to monitor` : `PM2 is not installed for ${who}`];
  if (kv.daemon === "noperm") return ["warn", `PM2 daemon of ${who} exists but cannot be read (permission) — use a sudo user`];
  if (kv.daemon === "down" || kv.daemon === "stale") return ["info", `PM2 installed for ${who}, but its daemon is not running (no apps to monitor)`];
  const apps = Number(kv.apps) || 0;
  if (kv.sock !== "yes") return ["warn", `PM2 daemon of ${who} is running but its socket is missing — apps may not be readable`];
  return ["ok", apps ? `PM2 running for ${who} with ${apps} running app${apps > 1 ? "s" : ""}` : `PM2 running for ${who} — no app is running`];
}

function guessLogType(path: string): "access" | "error" | "app" | "body" {
  const f = path.split("/").pop()!.toLowerCase();
  if (/modsec|audit/.test(f)) return "body";
  if (/err/.test(f)) return "error";
  if (/access|_log$|request|vhost|ssl_|other_vhosts/.test(f) || /\/(apache2|httpd|nginx)\//.test(path)) return "access";
  return "app";
}

export function friendlySshError(e: any): string {
  const m = String(e?.message ?? e);
  if (/ENOTFOUND|EAI_AGAIN/.test(m)) return `Host name not found (${m}). Check the hostname / IP.`;
  if (/ECONNREFUSED/.test(m)) return "Connection refused — SSH is not listening on that port.";
  if (/ETIMEDOUT|Timed out/i.test(m)) return "Timed out — server is down, or a firewall blocks this dashboard's IP.";
  if (/authentication methods failed/i.test(m)) return "Login rejected — wrong username, password or PEM key.";
  if (/privateKey|Cannot parse/i.test(m)) return "The PEM key could not be read. Paste the full key including BEGIN/END lines (and passphrase if it has one).";
  return m;
}
