import { pauseForAlerts } from "../monitor/pause.js";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import bcrypt from "bcryptjs";
import { q, one, run, nowS, dbStats } from "../db/index.js";
import { purgeInBackground } from "../db/purge.js";
import { encrypt } from "../crypto.js";
import { tailers, logFilesOf, maskSecrets, apiMatcher, parseAccessLine } from "../omn/tailer.js";
import { payloadSql, parsePayload, payloadOf, bodyCaptureIds } from "../omn/payloads.js";
import { loadRules, ACTIVE, SHOWN } from "../alerts/engine.js";
import { config } from "../config.js";
import { sendPush, getServiceAccount } from "../notify/fcm.js";
import { sendEmail, smtpPublic, saveSmtp, parseScope } from "../notify/email.js";
import { manager } from "../monitor/manager.js";
import { hub } from "../realtime.js";
import { windowOf, fillSeries, barBin, lineBin } from "./range.js";
import { windowSummary, statusCodes, endpointTable, statusCond, endpointId } from "../omn/analytics.js";
import { emptyHist, mergeHist, histPercentile, methodCode, methodSql } from "../omn/endpoint.js";
import { shQuote } from "../ssh/transport.js";
import { isIp, remember } from "../sec/store.js";
import { isCloudflare, isInternal } from "../omn/rate.js";
export { normalizeEndpoint } from "../omn/endpoint.js";

type RangeQ = { range?: string; from?: string; to?: string };

const logFile = z.object({ path: z.string().trim().min(1).max(500), type: z.enum(["access", "error", "app", "body"]) });
const CATCH_ALL = new Set(["/", "^/", "^/.*", "^/.+", ".*", ".+", "^", "^.*", "^/?", "^/?.*", "/.*"]);
const svcBody = z.object({
  name: z.string().trim().min(1).max(80),
  kind: z.enum(["search", "route", "tile", "offline", "custom"]).default("custom"),
  icon: z.string().max(40).optional().default("activity"),
  server_id: z.number().int().nullable(),
  product_id: z.number().int().nullable().optional().default(null),
  process_id: z.number().int().nullable().optional().default(null),   // PM2 app / tmux pane that serves this API
  log_path: z.string().trim().max(500).optional().default(""),
  // access logs are counted as requests; error / app logs are only for diagnostics (search, compare)
  log_files: z.array(logFile).max(20).optional(),
  // the API's own endpoints only: "/api/v1/" means "paths starting with /api/v1/"; a filter matching every request is refused
  path_regex: z.string().trim().min(1, "Enter the API's endpoint prefix, e.g. /api/v1/").max(500)
    .transform((s) => (/^\/[\w\-./:~%]*$/.test(s) ? `^${s}` : s))
    .refine((s) => { try { new RegExp(s); return true; } catch { return false; } }, "Invalid regular expression"),
  // chosen from the reverse proxy: the whole site is this one app ("ProxyPass / …")
  whole_site: z.boolean().optional().default(false),
  exclude_regex: z.string().max(500).optional().default("").refine((s) => { try { new RegExp(s); return true; } catch { return false; } }, "Invalid regular expression"),
  vhost: z.string().max(300).optional().default(""),
  empty_200_bytes: z.number().int().min(0).default(0),
  latency_unit: z.enum(["us", "ms", "s"]).default("us"),
  enabled: z.boolean().default(true),
  sort_order: z.number().int().default(0),
  // how often the dashboard fetches this API's data (the log itself is read continuously)
  refresh_sec: z.number().int().min(5, "At least 5 seconds").max(3600, "At most 1 hour").default(15),
}).refine((b) => b.whole_site || !!b.vhost.trim() || !CATCH_ALL.has(b.path_regex.replace(/\s+/g, "")),
  "This matches every request of the log, not one API — enter the API's endpoint prefix, e.g. /api/v1/")
.transform((b) => {
  const files = (b.log_files?.length ? b.log_files : b.log_path ? [{ path: b.log_path, type: "access" as const }] : [])
    .filter((f, i, a) => a.findIndex((x) => x.path === f.path) === i);
  return { ...b, log_files: files, log_path: files.find((f) => f.type === "access")?.path ?? "" };
}).refine((b) => b.log_files.some((f) => f.type === "access"), "Select at least one access log — requests are counted from access logs");

const productBody = z.object({
  name: z.string().trim().min(1).max(80),
  description: z.string().max(500).optional().default(""),
  color: z.string().max(20).optional().default("#3b82f6"),
  sort_order: z.number().int().optional().default(0),
});

// ---------------- alert rules ----------------
const EVENT_METRICS = ["server_offline", "process_stopped", "process_failed", "process_restarted", "attack_ok", "threat"];
const ATTACK_METRICS = ["attack_ok", "attack_min", "threat"];
const PERCENT_METRICS = ["cpu", "ram", "disk", "error_rate", "process_cpu"];
const PROCESS_METRICS = ["process_stopped", "process_failed", "process_restarted", "process_cpu", "process_mem"];
const API_METRICS = ["failed_requests", "error_rate", "latency_p95", "latency_avg", "err_5xx", "requests_low"];
const ruleBody = z.object({
  name: z.string().trim().min(1).max(120),
  description: z.string().max(500).optional().default(""),
  scope_type: z.enum(["global", "group", "server", "process", "service"]).default("global"),
  scope_id: z.number().int().nullable().optional(),
  endpoint: z.string().max(200).optional().default(""),
  metric: z.enum(["cpu", "ram", "disk", "load1", "server_offline", "process_stopped", "process_failed", "process_restarted", "process_cpu", "process_mem",
    "failed_requests", "error_rate", "latency_p95", "latency_avg", "err_5xx", "requests_low", "attack_ok", "attack_min", "threat"]),
  operator: z.enum([">=", ">", "<=", "<", "=="]).default(">="),
  threshold: z.number().finite().default(0),
  duration_sec: z.number().int().min(0).max(86400).default(0),
  severity: z.enum(["info", "warning", "critical"]).default("warning"),
  notify_push: z.boolean().default(true),
  cooldown_sec: z.number().int().min(0).max(86400).default(300),
  enabled: z.boolean().default(true),
}).transform((b) => EVENT_METRICS.includes(b.metric) ? { ...b, operator: ">=" as const, threshold: 1 } : b)
  .superRefine((b, ctx) => {
    const bad = (message: string, path: string) => ctx.addIssue({ code: z.ZodIssueCode.custom, message, path: [path] });
    if (PERCENT_METRICS.includes(b.metric) && (b.threshold < 0 || b.threshold > 100)) bad("A percentage must be between 0 and 100", "threshold");
    if (b.threshold < 0) bad("The value cannot be negative", "threshold");
    if (b.scope_type !== "global" && !b.scope_id) bad("Choose what this rule applies to", "scope_id");
    if (b.scope_type === "process" && !PROCESS_METRICS.includes(b.metric)) bad("A single process can only have process rules (stopped, crashed, restarted, CPU, memory)", "metric");
    if (b.scope_type === "service" && !API_METRICS.includes(b.metric)) bad("An API can only have request rules", "metric");
    if (API_METRICS.includes(b.metric) && b.scope_type === "group") bad("API rules apply to all APIs, the APIs of one server, or one API", "scope_type");
    if (ATTACK_METRICS.includes(b.metric) && !["global", "group", "server"].includes(b.scope_type)) bad("Attack rules apply to everything, a server group or one server", "scope_type");
    if (b.endpoint && b.scope_type !== "service") bad("An endpoint can only be chosen for one API", "endpoint");
    if (b.endpoint && b.metric === "latency_p95") bad("Per-endpoint rules use the average response time — choose 'Average response time'", "metric");
    if (b.metric === "requests_low" && !b.operator.startsWith("<") && b.operator !== "==") bad("'Too few requests' needs < or <=", "operator");
  });

function scopeExists(scope: string, id: number | null | undefined): boolean {
  if (scope === "global") return true;
  const table = ({ group: "server_groups", server: "servers", process: "processes", service: "omn_services" } as Record<string, string>)[scope];
  return !!(table && id && one(`SELECT id FROM ${table} WHERE id=$1`, [id]));
}

/** Request rows of an API as a page (server-side pagination). */
function requestPage(svcId: number, emptyBytes: number, w: { from: number; to: number }, f: { status?: string; endpoint?: string; method?: string; q?: string }, page: number, pageSize: number) {
  const cond = statusCond(f.status, emptyBytes).replace(/\b(status|bytes|retried)\b/g, "r.$1");
  const args: unknown[] = [svcId, w.from, w.to];
  let extra = "";
  if (f.endpoint) { args.push(endpointId(svcId, f.endpoint) ?? -1); extra += ` AND r.ep_id = $${args.length}`; }
  if (f.method) { args.push(methodCode(f.method)); extra += ` AND r.method = $${args.length}`; }
  if (f.q) { args.push(`%${f.q}%`); extra += ` AND COALESCE(r.path, e.endpoint) LIKE $${args.length}`; }
  const from = "FROM api_requests r LEFT JOIN api_endpoints e ON e.id = r.ep_id WHERE r.service_id=$1 AND r.ts >= $2 AND r.ts < $3 AND NOT r.retried";
  const total = one<{ n: number }>(`SELECT count(*) AS n ${from} ${cond} ${extra}`, args)?.n ?? 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const p = Math.min(pages, Math.max(1, page));
  args.push(pageSize, (p - 1) * pageSize);
  const eb = emptyBytes | 0;
  const capture = bodyCaptureIds([svcId]).has(svcId);
  const rows = q(`SELECT r.ts, r.seq, r.status, r.tzo, ${methodSql("r.method")} AS method, COALESCE(r.path, e.endpoint) AS path, e.endpoint, r.client_ip, r.vhost, r.duration_ms, r.bytes, r.retried,
      ${capture ? payloadSql() : "NULL"} AS payload,
      CASE WHEN r.status >= 500 THEN '5xx' WHEN r.status >= 400 AND NOT r.retried THEN '4xx' WHEN r.status = 200 AND ${eb} > 0 AND r.bytes < ${eb} THEN 'empty_200' ELSE 'ok' END AS reason
    ${from} ${cond} ${extra}
    ORDER BY r.ts DESC, r.seq DESC LIMIT $${args.length - 1} OFFSET $${args.length}`, args)
    .map((r: any) => ({ ...r, payload: parsePayload(r.payload), body_capture: capture }));
  return { rows, total, page: p, pageSize };
}

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** "03/Dec/2026:15:40:12" — how Apache wrote this instant with the given UTC offset (minutes). */
export function apacheTime(tsS: number, tzo: number) {
  const d = new Date((tsS + tzo * 60) * 1000), p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
}

type Agentish = { exec: (cmd: string, timeoutMs?: number) => Promise<{ stdout: string }> };

/** Find one request's line in the access log (current file, then .1) and return it with context lines.
 *  `keep`: only lines passing it are shown around the match (an API's own requests); the match itself always is. */
export async function findLogLine(agent: Agentish, files: string[], r: { ts: number; status: number; path: string | null; tzo: number | null }, keep?: (line: string) => boolean) {
  let tzo = r.tzo;
  if (tzo == null) {
    const d = await agent.exec("date +%z", 10000);
    const m = d.stdout.trim().match(/^([+-])(\d{2})(\d{2})$/);
    tzo = m ? (+m[2] * 60 + +m[3]) * (m[1] === "+" ? 1 : -1) : 0;
  }
  const time = `[${apacheTime(Math.floor(Number(r.ts) / 1000), tzo)}`;
  const pathStart = String(r.path ?? "").split(/[?*]/)[0];
  const candidates = files.flatMap((f) => [f, `${f}.1`]);
  const cmd = candidates.map((f, i) => `echo "@@F ${i}"; timeout 20 grep -a -n -F -e ${shQuote(time)} -- ${shQuote(f)} 2>/dev/null | grep -F -e ${shQuote(` ${pathStart}`)} | grep -F -e ${shQuote(`" ${r.status} `)} | head -5`).join("; ");
  const res = await agent.exec(cmd, 30000);
  let found: { f: string; n: number } | null = null, count = 0, cur = -1;
  for (const l of res.stdout.split("\n")) {
    const fm = l.match(/^@@F (\d+)$/);
    if (fm) { cur = Number(fm[1]); continue; }
    const m = l.match(/^(\d+):/);
    if (m && cur >= 0) { count++; found ??= { f: candidates[cur], n: Number(m[1]) }; }
  }
  if (!found) return { file: files[0], found: false, message: `No line with ${time}] and ${pathStart} was found in ${candidates.join(", ")} — the log may have been rotated.` };
  // with a filter, read a wider window so 5 / 10 of the API's own lines are around the match
  const before = keep ? 400 : 5, after = keep ? 800 : 10;
  const a = Math.max(1, found.n - before), b = found.n + after;
  const ctx = await agent.exec(`sed -n -e ${shQuote(`${a},${b}{=;p}`)} -e ${shQuote(`${b}q`)} -- ${shQuote(found.f)} | cut -c1-12000`, 20000);
  const out = ctx.stdout.split("\n"), all: { n: number; text: string; match: boolean }[] = [];
  for (let i = 0; i + 1 < out.length; i += 2) if (/^\d+$/.test(out[i])) all.push({ n: Number(out[i]), text: maskSecrets(out[i + 1]), match: Number(out[i]) === found.n });
  const shown = keep ? all.filter((l) => l.match || keep(l.text)) : all;
  const at = shown.findIndex((l) => l.match);
  const lines = at < 0 ? shown : shown.slice(Math.max(0, at - 5), at + 11);
  return { file: found.f, found: true, line: found.n, candidates: count, lines, filtered: !!keep };
}

/** The visitor's address: what the proxy in front of the dashboard wrote last (its own and Cloudflare's addresses skipped). */
function clientIp(req: { ip: string; headers: Record<string, unknown> }): string {
  const via = String(req.headers["x-forwarded-for"] ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  return [...via, req.ip].reverse().map((x) => x.replace(/^::ffff:/i, "")).find((x) => isIp(x) && !isInternal(x) && !isCloudflare(x)) ?? "";
}

export async function miscRoutes(app: FastifyInstance) {
  // ---------------- auth ----------------
  app.post("/api/auth/login", { config: { public: true } }, async (req, reply) => {
    const b = z.object({ username: z.string(), password: z.string() }).parse(req.body);
    const u = await one<{ id: number; username: string; password_hash: string; role: string }>("SELECT * FROM users WHERE username=$1", [b.username]);
    if (!u || !(await bcrypt.compare(b.password, u.password_hash))) return reply.code(401).send({ error: "Wrong username or password" });
    remember(0, clientIp(req), u.username);   // never blocked by the security watch
    const token = app.jwt.sign({ sub: u.id, username: u.username, role: u.role }, { expiresIn: "7d" });
    return { token, user: { username: u.username, role: u.role } };
  });
  app.get("/api/auth/me", async (req) => { remember(0, clientIp(req), (req.user as any).username); return req.user; });
  app.post("/api/auth/password", async (req, reply) => {
    const b = z.object({ current: z.string(), next: z.string().min(8) }).parse(req.body);
    const u = await one<{ id: number; password_hash: string }>("SELECT * FROM users WHERE id=$1", [(req.user as any).sub]);
    if (!u || !(await bcrypt.compare(b.current, u.password_hash))) return reply.code(400).send({ error: "Current password is wrong" });
    await q("UPDATE users SET password_hash=$2 WHERE id=$1", [u.id, await bcrypt.hash(b.next, 10)]);
    return { ok: true };
  });
  app.get("/api/users", { preHandler: app.adminOnly }, async () => q(`SELECT id, username, role, is_primary, created_at,
      (role='admin' AND (SELECT count(*) FROM users WHERE role='admin') = 1) AS last_admin FROM users ORDER BY id`));
  app.post("/api/users", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({ username: z.string().trim().min(2), password: z.string().min(8), role: z.enum(["admin", "viewer"]) }).parse(req.body);
    return one("INSERT INTO users(username, password_hash, role) VALUES ($1,$2,$3) RETURNING id, username, role", [b.username, await bcrypt.hash(b.password, 10), b.role]);
  });
  app.delete<{ Params: { id: string } }>("/api/users/:id", { preHandler: app.adminOnly }, async (req, reply) => {
    const id = Number(req.params.id);
    const u = one<{ id: number; role: string; is_primary: boolean }>("SELECT id, role, is_primary FROM users WHERE id=$1", [id]);
    if (!u) return reply.code(404).send({ error: "User not found" });
    if (u.is_primary) return reply.code(403).send({ error: "The primary admin account cannot be deleted" });
    if (id === (req.user as any).sub) return reply.code(400).send({ error: "You cannot delete yourself" });
    if (u.role === "admin" && (one<{ n: number }>("SELECT count(*) AS n FROM users WHERE role='admin'")?.n ?? 0) <= 1)
      return reply.code(403).send({ error: "The last administrator cannot be deleted" });
    // the guard is repeated in the statement itself, so no race can remove the primary / last admin
    const r = q("DELETE FROM users WHERE id=$1 AND is_primary=0 AND (role<>'admin' OR (SELECT count(*) FROM users WHERE role='admin') > 1) RETURNING id", [id]);
    if (!r.length) return reply.code(403).send({ error: "This account cannot be deleted" });
    return { ok: true };
  });

  // ---------------- overview ----------------
  app.get("/api/overview", async () => {
    const groups = await q(`SELECT g.*, (SELECT count(*) FROM servers s WHERE s.group_id=g.id AND NOT s.deleting) AS server_count FROM server_groups g ORDER BY sort_order, name`);
    const servers = await q(`SELECT s.id, s.group_id, s.name, s.host, s.status, s.last_seen, s.last_error, s.enabled, s.info,
        (SELECT count(*) FROM alerts a WHERE a.server_id = s.id AND a.status IN ${SHOWN}) AS active_alerts
      FROM servers s WHERE NOT s.deleting ORDER BY s.sort_order, s.name`);
    const alertCounts = await q<{ category: string; severity: string; n: number }>(
      `SELECT category, severity, count(*) AS n FROM alerts WHERE status IN ${SHOWN} GROUP BY 1,2`);
    const withLive = servers.map((s: any) => ({ ...s, live: manager.get(s.id)?.live ?? null }));
    const st = (s: any) => (s.enabled === false ? "unknown" : s.live?.status ?? s.status);
    const by = (x: string) => withLive.filter((s: any) => st(s) === x).length;
    return {
      groups, servers: withLive, alertCounts,
      totals: { servers: servers.length, healthy: by("healthy"), warning: by("warning"), critical: by("critical"), offline: by("offline") + by("unknown") },
      levels: { warning: 85, critical: 95 },
      wsClients: hub.count(), db: dbStats(),
    };
  });

  // ---------------- products (groups of APIs) ----------------
  app.get("/api/products", async () =>
    q(`SELECT p.*, (SELECT count(*) FROM omn_services o WHERE o.product_id=p.id AND NOT o.deleting) AS api_count FROM products p ORDER BY sort_order, name`));
  app.post("/api/products", { preHandler: app.adminOnly }, async (req) => {
    const b = productBody.parse(req.body);
    return one("INSERT INTO products(name, description, color, sort_order) VALUES ($1,$2,$3,$4) RETURNING *", [b.name, b.description, b.color, b.sort_order]);
  });
  app.put<{ Params: { id: string } }>("/api/products/:id", { preHandler: app.adminOnly }, async (req) => {
    const b = productBody.parse(req.body);
    return one("UPDATE products SET name=$2, description=$3, color=$4, sort_order=$5 WHERE id=$1 RETURNING *", [Number(req.params.id), b.name, b.description, b.color, b.sort_order]);
  });
  app.delete<{ Params: { id: string } }>("/api/products/:id", { preHandler: app.adminOnly }, async (req) => {
    await q("DELETE FROM products WHERE id=$1", [Number(req.params.id)]);   // its APIs stay, without a product
    return { ok: true };
  });

  // ---------------- API services ----------------
  app.get<{ Querystring: { includeAuto?: string } }>("/api/omn-services", async (req) => {
    const includeAuto = req.query.includeAuto === "1" || req.query.includeAuto === "true";
    return q(`SELECT o.*, s.name AS server_name, pr.name AS product_name,
         p.display_name AS process_name, p.kind AS process_kind, p.space AS process_space, p.status AS process_status,
         p.server_id AS process_server_id, ps.name AS process_server_name,
         (SELECT count(*) FROM omn_services x WHERE x.server_id = o.server_id AND x.id <> o.id AND x.log_path = o.log_path) AS shares_log
       FROM omn_services o LEFT JOIN servers s ON s.id=o.server_id LEFT JOIN products pr ON pr.id=o.product_id
       LEFT JOIN processes p ON p.id=o.process_id LEFT JOIN servers ps ON ps.id=p.server_id
       WHERE NOT o.deleting ${includeAuto ? "" : "AND o.kind <> 'auto_proxy'"}
       ORDER BY pr.sort_order, pr.name, o.sort_order, o.name`);
  });
  const saveSvc = async (id: number | null, raw: unknown) => {
    const b = svcBody.parse(raw);
    const old = id == null ? null : one<any>("SELECT * FROM omn_services WHERE id=$1", [id]);
    const args = [b.name, b.kind, b.icon, b.server_id, b.log_path, b.path_regex, b.exclude_regex, b.empty_200_bytes, b.latency_unit, b.enabled, b.sort_order,
      b.product_id, b.process_id, JSON.stringify(b.log_files), b.vhost.trim().toLowerCase(), b.refresh_sec];
    const r = id == null
      ? one(`INSERT INTO omn_services(name, kind, icon, server_id, log_path, path_regex, exclude_regex, empty_200_bytes, latency_unit, enabled, sort_order, product_id, process_id, log_files, vhost, refresh_sec)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING *`, args)
      : one(`UPDATE omn_services SET name=$1, kind=$2, icon=$3, server_id=$4, log_path=$5, path_regex=$6, exclude_regex=$7, empty_200_bytes=$8, latency_unit=$9,
          enabled=$10, sort_order=$11, product_id=$12, process_id=$13, log_files=$14, vhost=$15, refresh_sec=$16 WHERE id=$17 RETURNING *`, [...args, id]);
    // which requests belong to the API changed (an access log added / removed, the endpoint filter, ...): its data is collected
    // again — deleted, then read back from the whole history of its access logs (every rotation within the retention period)
    const oldAccess = old ? logFilesOf(old).filter((f) => f.type === "access").map((f) => f.path) : [];
    const newAccess = b.log_files.filter((f) => f.type === "access").map((f) => f.path);
    const changedLogs = oldAccess.length !== newAccess.length || oldAccess.some((p) => !newAccess.includes(p));
    const reset = !old || old.server_id !== b.server_id || changedLogs || old.path_regex !== b.path_regex
      || (old.exclude_regex ?? "") !== b.exclude_regex || (old.vhost ?? "") !== b.vhost.trim().toLowerCase() || old.latency_unit !== b.latency_unit || old.empty_200_bytes !== b.empty_200_bytes;
    const id2 = (r as any)?.id;
    // an API found automatically (Apache proxy discovery, hidden from API Visualization) for the same route is replaced by this one:
    // it would count the same requests a second time
    const autos = id2 ? q<{ id: number }>(`SELECT id FROM omn_services WHERE kind = 'auto_proxy' AND id <> $1 AND server_id = $2
      AND path_regex = $3 AND vhost = $4 AND NOT deleting`, [id2, b.server_id, (r as any).path_regex, (r as any).vhost ?? ""]) : [];
    for (const a of autos) run("UPDATE omn_services SET deleting=1, enabled=0 WHERE id=$1", [a.id]);
    await tailers.reload(reset && id2 ? [id2] : []);
    for (const a of autos) void purgeInBackground("omn_services", a.id, (m) => app.log.warn(m));
    return { ...(r as any), data_reset: !!old && reset };
  };
  app.post("/api/omn-services", { preHandler: app.adminOnly }, async (req) => saveSvc(null, req.body));
  app.put<{ Params: { id: string } }>("/api/omn-services/:id", { preHandler: app.adminOnly }, async (req) => saveSvc(Number(req.params.id), req.body));
  /** Sync now: write what the log reader has counted so far (it writes every 15 s otherwise) — nothing is deleted or re-read.
   *  rebuild=true (admin): delete everything collected for the API and read its whole log history again (every rotation of its
   *  access logs within the retention period); answers when done, or after 2 minutes while the rest is still being read. */
  app.post<{ Params: { id: string }; Body: { rebuild?: boolean } }>("/api/omn-services/:id/refresh", async (req, reply) => {
    const id = Number(req.params.id);
    if (!svcOf(id)) return reply.code(404).send({ error: "Not found" });
    if (req.body?.rebuild) {
      if ((req.user as any)?.role !== "admin") return reply.code(403).send({ error: "Only an admin can rebuild an API's data" });
      await tailers.reload([id]);
      // answer once the log has been read back (at most 2 minutes), so the page refetches complete numbers
      await Promise.race([tailers.whenIdle(id), new Promise((r) => setTimeout(r, 120000))]);
      return { ok: true, rebuilt: true, at: Date.now(), collecting: tailers.collecting(id) };
    }
    await tailers.flushNow();
    return { ok: true, at: Date.now() };
  });
  app.delete<{ Params: { id: string } }>("/api/omn-services/:id", { preHandler: app.adminOnly }, async (req) => {
    // gone from the dashboard at once; its stored requests are removed in the background (db/purge.ts)
    const id = Number(req.params.id);
    run("UPDATE omn_services SET deleting=1, enabled=0 WHERE id=$1", [id]);
    await tailers.reload();
    void purgeInBackground("omn_services", id, (m) => app.log.warn(m));
    return { ok: true };
  });

  /** Side panel: last 15 minutes vs previous 15 minutes per service. */
  app.get("/api/omn-services/summary", async () => {
    const now = nowS(), since15 = now - 900;
    const rows = q(`
      SELECT o.id, o.name, o.kind, o.icon, o.enabled, o.product_id, o.server_id, s.name AS server_name,
        COALESCE(sum(a.total) FILTER (WHERE a.bucket > $1), 0) AS total,
        COALESCE(sum(a.err_4xx + a.err_5xx + a.empty_200) FILTER (WHERE a.bucket > $1), 0) AS failed,
        COALESCE(sum(a.err_5xx) FILTER (WHERE a.bucket > $1), 0) AS err_5xx,
        round(sum(a.avg_ms * a.total) FILTER (WHERE a.bucket > $1 AND a.avg_ms IS NOT NULL) * 1.0
              / NULLIF(sum(a.total) FILTER (WHERE a.bucket > $1 AND a.avg_ms IS NOT NULL), 0)) AS avg_ms,
        COALESCE(sum(a.total) FILTER (WHERE a.bucket <= $1), 0) AS prev_total,
        max(a.bucket) AS last_bucket
      FROM omn_services o LEFT JOIN servers s ON s.id = o.server_id
      LEFT JOIN api_stats a ON a.service_id = o.id AND a.bucket > $2
      WHERE o.kind <> 'auto_proxy' AND NOT o.deleting
      GROUP BY o.id ORDER BY o.sort_order, o.name`, [since15, now - 1800]);
    const spark = q<{ service_id: number; total: number }>(`
      SELECT service_id, (bucket / 300) * 300 AS t, sum(total) AS total FROM api_stats
      WHERE service_id IN (SELECT id FROM omn_services) AND bucket > $1 GROUP BY 1, 2 ORDER BY 1, 2`, [now - 7200]);
    // minutes in a row (most recent complete minutes) in which most requests failed — 5+ = the API keeps failing (critical)
    const lastMin = Math.floor(now / 60) * 60 - 60;
    const recent = q<{ service_id: number; bucket: number; total: number; failed: number }>(`SELECT service_id, bucket, total, err_4xx + err_5xx + empty_200 AS failed
      FROM api_stats WHERE service_id IN (SELECT id FROM omn_services) AND bucket > $1 AND bucket <= $2`, [lastMin - 600, lastMin]);
    const streak = (id: number) => {
      let n = 0;
      for (let b = lastMin; b > lastMin - 600; b -= 60) {
        const r = recent.find((x) => x.service_id === id && Math.floor(Number(x.bucket) / 1000) === b);
        if (!r || !r.total || r.failed * 2 < r.total) break;
        n++;
      }
      return n;
    };
    const tails = tailers.status();
    return rows.map((r: any) => ({ ...r, fail_streak: streak(r.id), spark: spark.filter((x) => x.service_id === r.id).map((x) => x.total), tail: tails.find((t) => t.services.includes(r.id))?.connected ?? false }));
  });

  const svcOf = (id: number) => one<any>("SELECT * FROM omn_services WHERE id=$1", [id]);

  /** Chart series over the exact window + the summary tiles for the same window. */
  app.get<{ Params: { id: string }; Querystring: RangeQ }>("/api/omn-services/:id/stats", async (req, reply) => {
    const id = Number(req.params.id), svc = svcOf(id);
    if (!svc) return reply.code(404).send({ error: "Not found" });
    const w = windowOf(req.query, req.query.from ? 60 : barBin(windowOf(req.query, 60).sec)), B = w.bin;
    const rows = q<any>(`SELECT (bucket / ${B}) * ${B} AS t, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx,
                sum(empty_200) AS empty_200,
                round(sum(avg_ms * total) FILTER (WHERE avg_ms IS NOT NULL) * 1.0 / NULLIF(sum(total) FILTER (WHERE avg_ms IS NOT NULL), 0), 1) AS avg_ms,
                CASE WHEN count(*) = 1 AND max(lat_n) >= 20 THEN max(p95_ms) END AS p95_ms, max(max_ms) AS max_ms, sum(lat_n) AS lat_n
              FROM api_stats WHERE service_id = $1 AND bucket >= $2 AND bucket <= $3 GROUP BY 1 ORDER BY 1`, [id, w.from - (w.from % B), w.to]);
    // p95 of multi-minute points: merge that point's histograms (real durations, ≥ 20 timed requests)
    if (B > 60) {
      const hs = q<{ t: number; hist: string; max_ms: number }>(`SELECT (bucket / ${B}) * ${B} AS t, hist, max_ms FROM api_stats WHERE service_id=$1 AND bucket >= $2 AND bucket <= $3 AND hist IS NOT NULL`, [id, w.from - (w.from % B), w.to]);
      const by = new Map<number, { h: number[]; max: number }>();
      for (const h of hs) { const e = by.get(h.t) ?? { h: emptyHist(), max: 0 }; mergeHist(e.h, h.hist); e.max = Math.max(e.max, h.max_ms ?? 0); by.set(h.t, e); }
      for (const r of rows) { const e = by.get(r.t); r.p95_ms = e ? histPercentile(e.h, 0.95, e.max).value : null; }
    }
    const zero = (t: number) => ({ t, total: 0, ok: 0, err_4xx: 0, err_5xx: 0, empty_200: 0, avg_ms: null, p95_ms: null, max_ms: null, lat_n: 0 });
    // no zeros before the API existed — but requests read back from the log can be older than the API: start at the earliest data
    const created = Math.min(Number(svc.created_at) || 0, rows.length ? Number(rows[0].t) : Infinity);
    // collecting: the API's log history is being read (after "Re-read logs", a changed log file, or a start-up repair) — numbers still filling in
    return { from: w.from * 1000, to: w.to * 1000, bin: B * 1000, summary: windowSummary([id], w.from, w.to + 60), points: fillSeries(rows, w, zero, created),
      collecting: tailers.collecting(id) };
  });

  /** Exact request count per HTTP status code + totals for the window (the "Requests" tile). */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { failed?: string } }>("/api/omn-services/:id/status-codes", async (req) => {
    const id = Number(req.params.id), w = windowOf(req.query, 60);
    return { from: w.from * 1000, to: w.to * 1000, summary: windowSummary([id], w.from, w.to + 60), codes: statusCodes([id], w.from, w.to + 60) };
  });

  /** One chart point / hour clicked: the totals and status codes of that interval (whole minutes, the same window as its request list). */
  app.get<{ Params: { id: string }; Querystring: { from?: string; to?: string } }>("/api/omn-services/:id/interval", async (req, reply) => {
    const id = Number(req.params.id);
    const from = Math.floor(Number(req.query.from) / 1000), to = Math.floor(Number(req.query.to) / 1000);
    if (!from || !to || to <= from) return reply.code(400).send({ error: "from and to are required" });
    const af = Math.floor(from / 60) * 60, at = Math.max(af + 60, Math.ceil(to / 60) * 60);
    return { from: af * 1000, to: at * 1000, summary: windowSummary([id], af, at), codes: statusCodes([id], af, at) };
  });

  /** Individual requests (paginated): status class or exact code, endpoint, method, path text, any window. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { status?: string; endpoint?: string; method?: string; q?: string; page?: string; pageSize?: string } }>(
    "/api/omn-services/:id/requests", async (req, reply) => {
      const id = Number(req.params.id), svc = svcOf(id);
      if (!svc) return reply.code(404).send({ error: "Not found" });
      const w = windowOf(req.query, 60);
      const to = req.query.from ? w.to : w.to + 60;
      const r = requestPage(id, svc.empty_200_bytes, { from: w.from, to }, req.query, Number(req.query.page) || 1, Math.min(100, Number(req.query.pageSize) || 10));
      return { ...r, from: w.from * 1000, to: to * 1000,
        sampling: { failed_per_min: config.failedSamplePerMin, ok_per_min: config.okSamplePerMin } };
    });
  /** Legacy (failed calls log) → requests with a failure status. */
  app.get<{ Params: { id: string }; Querystring: { page?: string; reason?: string; endpoint?: string; range?: string } }>("/api/omn-services/:id/failed", async (req) => {
    const id = Number(req.params.id), svc = svcOf(id), w = windowOf({ range: req.query.range ?? "7d" }, 60);
    const status = !req.query.reason || req.query.reason === "all" ? "failed" : req.query.reason;
    return requestPage(id, svc?.empty_200_bytes ?? 0, { from: w.from, to: w.to + 60 }, { status, endpoint: req.query.endpoint }, Number(req.query.page) || 1, 25);
  });

  /** Every endpoint of the API with its traffic (exact), paginated. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { page?: string; pageSize?: string; q?: string; sort?: string } }>("/api/omn-services/:id/endpoints", async (req) => {
    const id = Number(req.params.id), w = windowOf(req.query, 60);
    const pageSize = Math.min(100, Number(req.query.pageSize) || 10), page = Math.max(1, Number(req.query.page) || 1);
    const r = endpointTable([id], w.from, w.to + 60, { limit: pageSize, offset: (page - 1) * pageSize, q: req.query.q, sort: req.query.sort });
    return { ...r, page, pageSize };
  });

  /** One endpoint over time (exact per-minute endpoint stats). */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { endpoint?: string } }>("/api/omn-services/:id/endpoint-series", async (req) => {
    const id = Number(req.params.id), w = windowOf(req.query, barBin(windowOf(req.query, 60).sec)), B = w.bin;
    const rows = q<any>(`SELECT (bucket / ${B}) * ${B} AS t, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx, sum(empty_200) AS empty_200,
        sum(err_4xx + err_5xx + empty_200) AS failed, round(sum(lat_sum) * 1.0 / NULLIF(sum(lat_n), 0), 1) AS avg_ms
      FROM api_endpoint_stats WHERE service_id = $1 AND ep_id = $2 AND bucket >= $3 AND bucket <= $4 GROUP BY 1 ORDER BY 1`,
      [id, endpointId(id, req.query.endpoint ?? "/") ?? -1, w.from - (w.from % B), w.to]);
    const zero = (t: number) => ({ t, total: 0, ok: 0, err_4xx: 0, err_5xx: 0, empty_200: 0, failed: 0, avg_ms: null });
    return { from: w.from * 1000, to: w.to * 1000, bin: B * 1000, points: fillSeries(rows, w, zero, Math.min(Number(svcOf(id)?.created_at) || 0, rows.length ? Number(rows[0].t) : Infinity)) };
  });

  /** Response time per endpoint: the slowest request of each endpoint per time slot (line chart), and for each endpoint the moment
   *  of its slowest request with how many requests that endpoint, the whole API and the whole web server handled in that minute. */
  app.get<{ Params: { id: string }; Querystring: RangeQ }>("/api/omn-services/:id/latency", async (req, reply) => {
    const id = Number(req.params.id), svc = svcOf(id);
    if (!svc) return reply.code(404).send({ error: "Not found" });
    const w = windowOf(req.query, lineBin(windowOf(req.query, 60).sec)), B = w.bin, lo = w.from - (w.from % B);
    const logIds = q<{ id: number }>(`SELECT l.id FROM log_sources l WHERE l.server_id=$1 AND l.path IN (SELECT json_extract(f.value, '$.path') FROM json_each($2) f WHERE json_extract(f.value, '$.type')='access')`,
      [svc.server_id, JSON.stringify(logFilesOf(svc))]).map((r) => r.id).join(",") || "NULL";
    const top = q<{ ep_id: number; endpoint: string; max_ms: number }>(`SELECT s.ep_id, e.endpoint, max(s.max_ms) AS max_ms FROM api_endpoint_stats s JOIN api_endpoints e ON e.id = s.ep_id
      WHERE s.service_id=$1 AND s.bucket >= $2 AND s.bucket <= $3 AND s.max_ms IS NOT NULL GROUP BY s.ep_id ORDER BY max_ms DESC LIMIT 8`, [id, lo, w.to]);
    // the whole API per slot: requests + its slowest request (one line)
    const apiPts = fillSeries(q<any>(`SELECT (bucket / ${B}) * ${B} AS t, sum(total) AS total, max(max_ms) AS max_ms FROM api_stats WHERE service_id=$1 AND bucket >= $2 AND bucket <= $3 GROUP BY 1`, [id, lo, w.to]), w, (t) => ({ t, total: 0, max_ms: null }));
    const srvPts = fillSeries(q<any>(`SELECT (bucket / ${B}) * ${B} AS t, sum(total) AS total FROM access_log_stats WHERE log_id IN (${logIds}) AND bucket >= $1 AND bucket <= $2 GROUP BY 1`, [lo, w.to]), w, (t) => ({ t, total: 0 }));
    const minuteTotal = (sql: string, args: unknown[]) => Number(one<{ n: number }>(sql, args)?.n ?? 0);
    const endpoints = top.map((e) => {
      const points = fillSeries(q<any>(`SELECT (bucket / ${B}) * ${B} AS t, max(max_ms) AS max_ms, sum(total) AS total FROM api_endpoint_stats
        WHERE service_id=$1 AND ep_id=$2 AND bucket >= $3 AND bucket <= $4 GROUP BY 1`, [id, e.ep_id, lo, w.to]), w, (t) => ({ t, max_ms: null, total: 0 }));
      const pk = one<{ bucket: number; max_ms: number; total: number }>(`SELECT bucket, max_ms, total FROM api_endpoint_stats WHERE service_id=$1 AND ep_id=$2 AND bucket >= $3 AND bucket <= $4
        AND max_ms IS NOT NULL ORDER BY max_ms DESC, bucket DESC LIMIT 1`, [id, e.ep_id, lo, w.to]);
      const m = pk ? (Number(pk.bucket) > 1e11 ? Math.floor(Number(pk.bucket) / 1000) : Number(pk.bucket)) : 0;
      return { endpoint: e.endpoint, max_ms: e.max_ms, points, peak: pk ? {
        t: m * 1000, max_ms: pk.max_ms, endpoint_requests: pk.total,
        api_requests: minuteTotal("SELECT sum(total) AS n FROM api_stats WHERE service_id=$1 AND bucket=$2", [id, m]),
        server_requests: minuteTotal(`SELECT sum(total) AS n FROM access_log_stats WHERE log_id IN (${logIds}) AND bucket=$1`, [m]),
      } : null };
    });
    return { from: w.from * 1000, to: w.to * 1000, bin: B * 1000, timed: top.length > 0, endpoints, api_points: apiPts, server_points: srvPts };
  });

  /** Busiest hours (local clock hours: tz = browser UTC offset in minutes) from real request timestamps — whole API and per endpoint. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { tz?: string } }>("/api/omn-services/:id/peak-hours", async (req) => {
    const id = Number(req.params.id), w = windowOf(req.query, 60);
    const tz = Math.max(-840, Math.min(840, Math.round(Number(req.query.tz) || 0))) * 60;
    const H = `((bucket + ${tz}) / 3600) * 3600 - ${tz}`;
    const minutesIn = (h: number) => Math.max(1, Math.round((Math.min(w.to + 60, h + 3600) - Math.max(w.from, h)) / 60));
    const hours = q<any>(`SELECT ${H} AS h, sum(total) AS total, max(total) AS max_rpm, sum(ok) AS ok, sum(err_4xx + err_5xx + empty_200) AS failed,
        sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx,
        round(sum(avg_ms * total) FILTER (WHERE avg_ms IS NOT NULL) * 1.0 / NULLIF(sum(total) FILTER (WHERE avg_ms IS NOT NULL), 0), 1) AS avg_ms, max(max_ms) AS max_ms
      FROM api_stats WHERE service_id=$1 AND bucket >= $2 AND bucket < $3 GROUP BY h HAVING sum(total) > 0 ORDER BY total DESC LIMIT 24`, [id, w.from, w.to + 60])
      .map((r) => ({ ...r, hour_start: r.h * 1000, hour_end: (r.h + 3600) * 1000, avg_rpm: Math.round((r.total / minutesIn(r.h)) * 10) / 10 }));
    const epRows = q<any>(`SELECT e.endpoint, x.* FROM (SELECT ep_id, ${H} AS h, sum(total) AS total, max(total) AS max_rpm, sum(ok) AS ok, sum(err_4xx + err_5xx + empty_200) AS failed,
          round(sum(lat_sum) * 1.0 / NULLIF(sum(lat_n), 0), 1) AS avg_ms, max(max_ms) AS max_ms
        FROM api_endpoint_stats WHERE service_id=$1 AND bucket >= $2 AND bucket < $3 GROUP BY ep_id, h) x JOIN api_endpoints e ON e.id = x.ep_id`, [id, w.from, w.to + 60]);
    const best = new Map<string, any>(), sums = new Map<string, number>();
    for (const r of epRows) {
      sums.set(r.endpoint, (sums.get(r.endpoint) ?? 0) + r.total);
      if (!best.has(r.endpoint) || best.get(r.endpoint).total < r.total) best.set(r.endpoint, r);
    }
    const endpoints = [...best.values()].sort((a, b) => (sums.get(b.endpoint) ?? 0) - (sums.get(a.endpoint) ?? 0)).slice(0, 50)
      .map((r) => ({ ...r, range_total: sums.get(r.endpoint), hour_start: r.h * 1000, hour_end: (r.h + 3600) * 1000, avg_rpm: Math.round((r.total / minutesIn(r.h)) * 10) / 10 }));
    return { from: w.from * 1000, to: w.to * 1000, hours, endpoints };
  });

  /** From when this API has data: never older than the retention period, never before its first collected request. */
  const dataRange = (id: number) => {
    const retentionFrom = nowS() - config.retentionDays * 86400;
    const first = one<{ b: number | null }>("SELECT min(bucket) AS b FROM api_stats WHERE service_id=$1", [id])?.b;
    const firstS = first == null ? null : Number(first) > 1e11 ? Math.floor(Number(first) / 1000) : Number(first);
    const createdRaw = Number(svcOf(id)?.created_at) || 0, created = createdRaw > 1e11 ? Math.floor(createdRaw / 1000) : createdRaw;
    const from = Math.max(retentionFrom, firstS ?? created ?? retentionFrom);
    return { available_from: from * 1000, retention_days: config.retentionDays, first_data: firstS == null ? null : firstS * 1000, now: nowS() * 1000 };
  };
  app.get<{ Params: { id: string } }>("/api/omn-services/:id/data-range", async (req, reply) => {
    const id = Number(req.params.id);
    if (!svcOf(id)) return reply.code(404).send({ error: "Not found" });
    return dataRange(id);
  });

  /** Two periods of the same API (optionally one endpoint): volume, status codes, failure rate, response time. */
  app.get<{ Params: { id: string }; Querystring: { aFrom?: string; aTo?: string; bFrom?: string; bTo?: string; endpoint?: string } }>("/api/omn-services/:id/compare-periods", async (req, reply) => {
    const id = Number(req.params.id);
    const sec = (v: unknown) => Math.floor(Number(v) / 1000);
    const P = [[sec(req.query.aFrom), sec(req.query.aTo)], [sec(req.query.bFrom), sec(req.query.bTo)]].map(([f, t]) => [Math.floor(f / 60) * 60, Math.ceil(t / 60) * 60]);
    if (P.some(([f, t]) => !f || !t || t <= f)) return reply.code(400).send({ error: "Both periods need a start and an end" });
    // only the days that have data can be compared (retention + when collection started)
    const range = dataRange(id), availS = Math.floor(range.available_from / 1000);
    const day = (s: number) => new Date(s * 1000).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
    if (P.some(([, t]) => t <= availS))
      return reply.code(400).send({ error: `No data before ${day(availS)} — data is kept ${range.retention_days} days and this API's collection started then. Choose periods after that.` });
    const ep = req.query.endpoint?.trim();
    const epId = ep ? endpointId(id, ep) ?? -1 : -1;
    const period = ([f, t]: number[]) => {
      if (!ep) return { from: f * 1000, to: t * 1000, summary: windowSummary([id], f, t), codes: statusCodes([id], f, t), endpoints: endpointTable([id], f, t, { limit: 10 }).rows, codes_exact: true };
      const s = one<any>(`SELECT COALESCE(sum(total),0) AS total, COALESCE(sum(ok),0) AS ok, COALESCE(sum(err_4xx),0) AS err_4xx, COALESCE(sum(err_5xx),0) AS err_5xx,
          COALESCE(sum(empty_200),0) AS empty_200, round(sum(lat_sum)*1.0/NULLIF(sum(lat_n),0),1) AS avg_ms, max(max_ms) AS max_ms
        FROM api_endpoint_stats WHERE service_id=$1 AND ep_id=$2 AND bucket >= $3 AND bucket < $4`, [id, epId, f, t]);
      const failed = s.err_4xx + s.err_5xx + s.empty_200;
      // per-code numbers of a single endpoint come from the stored request rows (sampled under heavy traffic)
      const codes = q(`SELECT status, count(*) AS n FROM api_requests WHERE service_id=$1 AND ep_id=$2 AND ts >= $3 AND ts < $4 GROUP BY status ORDER BY n DESC`, [id, epId, f, t]);
      return { from: f * 1000, to: t * 1000, codes, codes_exact: false, endpoints: [],
        summary: { ...s, failed, success_rate: s.total ? ((s.total - failed) / s.total) * 100 : null, error_rate: s.total ? (failed / s.total) * 100 : null,
          p95_ms: null, p95_note: "Per-endpoint percentiles are not stored — compare the average", p95_samples: 0, timed: 0 } };
    };
    const mark = (p: any, [f]: number[]) => ({ ...p, partial: f < availS, covered_from: Math.max(f, availS) * 1000 });
    return { a: mark(period(P[0]), P[0]), b: mark(period(P[1]), P[1]), endpoint: ep ?? null, ...range };
  });

  /** The raw access-log line of one stored request, with the API's own lines around it (5 before / 10 after) — other sites and URLs are left out. */
  app.get<{ Params: { id: string }; Querystring: { ts?: string; seq?: string } }>("/api/omn-services/:id/log-entry", async (req, reply) => {
    const id = Number(req.params.id), svc = svcOf(id);
    const tsS = Math.floor(Number(req.query.ts) / 1000);
    const r = one<any>(`SELECT r.ts, r.seq, r.status, ${methodSql("r.method")} AS method, COALESCE(r.path, e.endpoint) AS path, e.endpoint, r.client_ip, r.vhost,
        r.duration_ms, r.bytes, r.tzo, r.retried, l.path AS log_file
      FROM api_requests r LEFT JOIN api_endpoints e ON e.id = r.ep_id LEFT JOIN log_sources l ON l.id = r.log_id
      WHERE r.service_id=$1 AND r.ts=$2 AND r.seq=$3`, [id, tsS, Number(req.query.seq)]);
    if (!svc || !r) return reply.code(404).send({ error: "Request not found (it may be older than the retention period)" });
    const agent = manager.get(svc.server_id);
    if (!agent) return reply.code(409).send({ error: "Server is not connected" });
    const files = r.log_file ? [r.log_file as string] : logFilesOf(svc).filter((f) => f.type === "access").map((f) => f.path);
    const match = apiMatcher(svc);
    const found = await findLogLine(agent, files, r, (l) => { const a = parseAccessLine(l); return !!a && match(a.path, a.vhost); });
    return { request: { ...r, ...payloadOf([id], { ...r, ts: tsS }) }, ...found };
  });

  // ---------------- alerts ----------------
  /** status: active (= open: not acknowledged yet) | open | acknowledged | resolved | dismissed | all. With `page`: {rows,total,page,pageSize}. */
  app.get<{ Querystring: { status?: string; category?: string; serverId?: string; processId?: string; serviceId?: string; severity?: string; limit?: string; page?: string; pageSize?: string } }>("/api/alerts", async (req) => {
    const st = req.query.status ?? "active";
    const where = `WHERE ($1='all' OR ($1='active' AND a.status IN ${SHOWN}) OR a.status=$1)
        AND ($2 IS NULL OR a.category=$2) AND ($3 IS NULL OR a.server_id=$3) AND ($4 IS NULL OR a.process_id=$4) AND ($5 IS NULL OR a.service_id=$5) AND ($6 IS NULL OR a.severity=$6)`;
    const args = [st, req.query.category ?? null, req.query.serverId ? Number(req.query.serverId) : null, req.query.processId ? Number(req.query.processId) : null,
      req.query.serviceId ? Number(req.query.serviceId) : null, req.query.severity ?? null];
    const sel = `SELECT a.*, COALESCE(a.process_id, o.process_id) AS process_id, s.name AS server_name, p.display_name AS process_name, p.kind AS process_kind, p.server_id AS process_server_id, o.name AS service_name, r.name AS rule_name
              FROM alerts a LEFT JOIN servers s ON s.id=a.server_id LEFT JOIN omn_services o ON o.id=a.service_id LEFT JOIN processes p ON p.id=COALESCE(a.process_id, o.process_id)
              LEFT JOIN alert_rules r ON r.id=a.rule_id ${where}
              ORDER BY (a.status='open') DESC, (a.status='acknowledged') DESC, a.updated_at DESC`;
    if (!req.query.page) return q(`${sel} LIMIT $7`, [...args, Math.min(500, Number(req.query.limit ?? 200))]);
    const pageSize = Math.min(100, Number(req.query.pageSize) || 10);
    const total = one<{ n: number }>(`SELECT count(*) AS n FROM alerts a ${where}`, args)?.n ?? 0;
    const page = Math.min(Math.max(1, Math.ceil(total / pageSize)), Math.max(1, Number(req.query.page) || 1));
    return { rows: q(`${sel} LIMIT $7 OFFSET $8`, [...args, pageSize, (page - 1) * pageSize]), total, page, pageSize };
  });
  /** Counts for the Alert history cards — the same source as the lists. */
  app.get<{ Querystring: { status?: string } }>("/api/alerts/counts", async (req) => {
    const st = req.query.status ?? "active";
    const w = `WHERE ($1='all' OR ($1='active' AND status IN ${SHOWN}) OR status=$1)`;
    return {
      byCategory: q(`SELECT category, count(*) AS n FROM alerts ${w} GROUP BY category`, [st]),
      byStatus: q("SELECT status, count(*) AS n FROM alerts GROUP BY status"),
    };
  });
  app.get<{ Params: { id: string } }>("/api/alerts/:id", async (req) =>
    one(`SELECT a.*, COALESCE(a.process_id, o.process_id) AS process_id, s.name AS server_name, p.display_name AS process_name, p.kind AS process_kind, p.server_id AS process_server_id, o.name AS service_name, r.name AS rule_name, r.description AS rule_description
         FROM alerts a LEFT JOIN servers s ON s.id=a.server_id LEFT JOIN omn_services o ON o.id=a.service_id LEFT JOIN processes p ON p.id=COALESCE(a.process_id, o.process_id)
         LEFT JOIN alert_rules r ON r.id=a.rule_id WHERE a.id=$1`, [Number(req.params.id)]));
  const transition = (sql: string, seen = false) => async (req: any) => {
    const r = await one<any>(sql, [Number(req.params.id), (req.user as any).username]);
    if (r) hub.broadcast("alert:update", r);
    // a person has seen that the process stopped or went away: it is not monitored while it stays down (monitor/pause.ts)
    if (r && seen) await pauseForAlerts([r]);
    return r ?? { ok: true };
  };
  app.post<{ Params: { id: string } }>("/api/alerts/:id/ack", transition("UPDATE alerts SET status='acknowledged', acked_by=$2, updated_at=unixepoch() WHERE id=$1 AND status='open' RETURNING *", true));
  app.post<{ Params: { id: string } }>("/api/alerts/:id/resolve", transition(`UPDATE alerts SET status='resolved', resolved_at=unixepoch(), acked_by=COALESCE(acked_by,$2), updated_at=unixepoch()
    WHERE id=$1 AND status IN ${ACTIVE} RETURNING *`));
  // dismissed = "not a real problem": leaves every active count, stays in the history
  app.post<{ Params: { id: string } }>("/api/alerts/:id/dismiss", transition(`UPDATE alerts SET status='dismissed', resolved_at=unixepoch(), acked_by=COALESCE(acked_by,$2), updated_at=unixepoch()
    WHERE id=$1 AND status IN ${ACTIVE} RETURNING *`, true));
  app.post("/api/alerts/ack-all", async (req) => {
    const rows = await q<any>("UPDATE alerts SET status='acknowledged', acked_by=$1, updated_at=unixepoch() WHERE status='open' RETURNING *", [(req.user as any).username]);
    for (const r of rows) hub.broadcast("alert:update", r);
    await pauseForAlerts(rows);
    return { updated: rows.length };
  });

  // ---------------- alert rules ----------------
  app.get("/api/rules", async () => q(`SELECT r.*,
      CASE r.scope_type WHEN 'group' THEN (SELECT name FROM server_groups WHERE id=r.scope_id)
                        WHEN 'server' THEN (SELECT name FROM servers WHERE id=r.scope_id)
                        WHEN 'process' THEN (SELECT p.display_name || ' @ ' || s.name FROM processes p JOIN servers s ON s.id=p.server_id WHERE p.id=r.scope_id)
                        WHEN 'service' THEN (SELECT name FROM omn_services WHERE id=r.scope_id) END AS scope_name,
      CASE WHEN r.scope_type='process' THEN (SELECT server_id FROM processes WHERE id=r.scope_id) END AS scope_server_id,
      (SELECT count(*) FROM alerts a WHERE a.rule_id = r.id AND a.status IN ${SHOWN}) AS active_alerts
    FROM alert_rules r ORDER BY r.is_system DESC, r.metric, r.scope_type, r.threshold`));
  const saveRule = async (id: number | null, raw: unknown, reply: any) => {
    const b = ruleBody.parse(raw);
    if (!scopeExists(b.scope_type, b.scope_id)) return reply.code(400).send({ error: "The server / group / process / API this rule applies to does not exist" });
    const scopeId = b.scope_type === "global" ? null : b.scope_id ?? null;
    const dup = one<{ id: number; name: string }>(`SELECT id, name FROM alert_rules WHERE metric=$1 AND scope_type=$2 AND scope_id IS $3 AND operator=$4 AND threshold=$5 AND endpoint=$6 AND id IS NOT $7`,
      [b.metric, b.scope_type, scopeId, b.operator, b.threshold, b.endpoint, id]);
    if (dup) return reply.code(409).send({ error: `The same rule already exists: "${dup.name}"` });
    const args = [b.name, b.scope_type, scopeId, b.metric, b.operator, b.threshold, b.duration_sec, b.severity, b.notify_push, b.cooldown_sec, b.enabled, b.description, b.endpoint];
    const r = id == null
      ? one(`INSERT INTO alert_rules(name, scope_type, scope_id, metric, operator, threshold, duration_sec, severity, notify_push, cooldown_sec, enabled, description, endpoint)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`, args)
      : one(`UPDATE alert_rules SET name=$1, scope_type=$2, scope_id=$3, metric=$4, operator=$5, threshold=$6, duration_sec=$7,
          severity=$8, notify_push=$9, cooldown_sec=$10, enabled=$11, description=$12, endpoint=$13 WHERE id=$14 RETURNING *`, [...args, id]);
    await loadRules();
    return r;
  };
  app.post("/api/rules", { preHandler: app.adminOnly }, async (req, reply) => saveRule(null, req.body, reply));
  app.put<{ Params: { id: string } }>("/api/rules/:id", { preHandler: app.adminOnly }, async (req, reply) => {
    const cur = one<{ is_system: boolean; metric: string; scope_type: string }>("SELECT is_system, metric, scope_type FROM alert_rules WHERE id=$1", [Number(req.params.id)]);
    if (!cur) return reply.code(404).send({ error: "Rule not found" });
    const b: any = req.body ?? {};
    if (cur.is_system && (b.metric !== cur.metric || b.scope_type !== cur.scope_type))
      return reply.code(400).send({ error: "A built-in rule keeps what it watches and applies to everything — change its limit or severity, or switch it off" });
    return saveRule(Number(req.params.id), req.body, reply);
  });
  app.delete<{ Params: { id: string } }>("/api/rules/:id", { preHandler: app.adminOnly }, async (req, reply) => {
    const cur = one<{ is_system: boolean }>("SELECT is_system FROM alert_rules WHERE id=$1", [Number(req.params.id)]);
    if (cur?.is_system) return reply.code(403).send({ error: "Built-in rules cannot be deleted — switch the rule off instead" });
    await q("DELETE FROM alert_rules WHERE id=$1", [Number(req.params.id)]);
    await loadRules();
    return { ok: true };
  });

  // ---------------- FCM ----------------
  app.get("/api/fcm/subscribers", async () => q("SELECT id, name, platform, min_severity, enabled, last_success, last_error, created_at FROM fcm_subscribers ORDER BY id"));
  app.post("/api/fcm/subscribers", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({ name: z.string().min(1), token: z.string().min(20), platform: z.string().default("android"), min_severity: z.enum(["info", "warning", "critical"]).default("warning") }).parse(req.body);
    return one(`INSERT INTO fcm_subscribers(name, token, platform, min_severity) VALUES ($1,$2,$3,$4)
                ON CONFLICT (token) DO UPDATE SET name=EXCLUDED.name, enabled=true RETURNING id, name`, [b.name, b.token, b.platform, b.min_severity]);
  });
  app.patch<{ Params: { id: string } }>("/api/fcm/subscribers/:id", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({ enabled: z.boolean().optional(), min_severity: z.enum(["info", "warning", "critical"]).optional(), name: z.string().optional() }).parse(req.body);
    return one(`UPDATE fcm_subscribers SET enabled=COALESCE($2,enabled), min_severity=COALESCE($3,min_severity), name=COALESCE($4,name) WHERE id=$1 RETURNING id`,
      [Number(req.params.id), b.enabled ?? null, b.min_severity ?? null, b.name ?? null]);
  });
  app.delete<{ Params: { id: string } }>("/api/fcm/subscribers/:id", { preHandler: app.adminOnly }, async (req) => {
    await q("DELETE FROM fcm_subscribers WHERE id=$1", [Number(req.params.id)]);
    return { ok: true };
  });
  app.post<{ Body: { id?: number } }>("/api/fcm/test", { preHandler: app.adminOnly }, async (req) => {
    try {
      return await sendPush({ title: "✅ Server Monitor test", body: "Push notifications are working.", severity: "critical" }, null, req.body?.id ? [req.body.id] : undefined);
    } catch (e: any) {
      return { sent: 0, failed: 0, configured: true, error: String(e.message ?? e) };
    }
  });
  app.get("/api/settings/fcm", async () => {
    const sa = await getServiceAccount();
    return { configured: !!sa, project_id: sa?.project_id ?? null, client_email: sa?.client_email ?? null };
  });
  app.put("/api/settings/fcm", { preHandler: app.adminOnly }, async (req, reply) => {
    const b = z.object({ service_account_json: z.string().min(50) }).parse(req.body);
    let sa: any;
    try { sa = JSON.parse(b.service_account_json); } catch { return reply.code(400).send({ error: "Not valid JSON" }); }
    if (!sa.project_id || !sa.client_email || !sa.private_key) return reply.code(400).send({ error: "JSON must contain project_id, client_email and private_key" });
    q(`INSERT INTO settings(key, json) VALUES ('fcm_service_account', $1) ON CONFLICT(key) DO UPDATE SET json=excluded.json`,
      [JSON.stringify({ enc: encrypt(b.service_account_json) })]);
    return { configured: true, project_id: sa.project_id };
  });

  // ---------------- email alerts ----------------
  const sev = z.enum(["info", "warning", "critical"]);
  const ids = z.array(z.number().int().positive()).max(1000).optional();
  const scopeBody = z.object({ servers: ids, processes: ids, services: ids, cost: z.boolean().optional() });
  app.get("/api/settings/email", { preHandler: app.adminOnly }, async () => smtpPublic());
  app.put("/api/settings/email", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({
      host: z.string().trim().min(1).max(200), port: z.number().int().min(1).max(65535),
      user: z.string().trim().max(200).default(""), password: z.string().max(500).optional(),
      from: z.string().trim().max(200).default(""), dashboard_url: z.string().trim().max(300).default(""),
    }).parse(req.body);
    if (b.dashboard_url && !/^https?:\/\//i.test(b.dashboard_url)) throw Object.assign(new Error("The dashboard link must start with http:// or https://"), { statusCode: 400 });
    saveSmtp(b);
    return smtpPublic();
  });
  app.get("/api/email/recipients", { preHandler: app.adminOnly }, async () =>
    q<any>("SELECT id, name, email, min_severity, enabled, scoped, scope, last_success, last_error, created_at FROM email_recipients ORDER BY id")
      .map((r) => ({ ...r, scoped: !!r.scoped, scope: parseScope(r.scope) })));
  app.post("/api/email/recipients", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({ name: z.string().trim().min(1).max(100), email: z.string().trim().email().max(200), min_severity: sev.default("warning"),
      scoped: z.boolean().default(false), scope: scopeBody.default({}) }).parse(req.body);
    return one(`INSERT INTO email_recipients(name, email, min_severity, scoped, scope) VALUES ($1,$2,$3,$4,$5)
                ON CONFLICT (email) DO UPDATE SET name=excluded.name, min_severity=excluded.min_severity, scoped=excluded.scoped, scope=excluded.scope, enabled=1 RETURNING id, name`,
      [b.name, b.email.toLowerCase(), b.min_severity, b.scoped ? 1 : 0, JSON.stringify(b.scope)]);
  });
  app.patch<{ Params: { id: string } }>("/api/email/recipients/:id", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({ enabled: z.boolean().optional(), min_severity: sev.optional(), name: z.string().trim().min(1).max(100).optional(),
      scoped: z.boolean().optional(), scope: scopeBody.optional() }).parse(req.body);
    return one(`UPDATE email_recipients SET enabled=COALESCE($2,enabled), min_severity=COALESCE($3,min_severity), name=COALESCE($4,name),
                  scoped=COALESCE($5,scoped), scope=COALESCE($6,scope) WHERE id=$1 RETURNING id`,
      [Number(req.params.id), b.enabled ?? null, b.min_severity ?? null, b.name ?? null, b.scoped == null ? null : b.scoped ? 1 : 0, b.scope ? JSON.stringify(b.scope) : null]);
  });
  app.delete<{ Params: { id: string } }>("/api/email/recipients/:id", { preHandler: app.adminOnly }, async (req) => {
    q("DELETE FROM email_recipients WHERE id=$1", [Number(req.params.id)]);
    return { ok: true };
  });
  app.post<{ Body: { id?: number } }>("/api/email/test", { preHandler: app.adminOnly }, async (req) => {
    try {
      return await sendEmail({ title: "Server Monitor test", body: "Email alerts are working. You get alerts here from now on.", severity: "critical" }, req.body?.id ? [req.body.id] : undefined);
    } catch (e: any) {
      return { sent: 0, failed: 0, configured: true, error: String(e?.message ?? e) };
    }
  });
}
