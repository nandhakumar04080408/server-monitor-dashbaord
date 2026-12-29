import Database from "better-sqlite3";
import { readdirSync, readFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import bcrypt from "bcryptjs";
import { config } from "../config.js";
import { normalizeEndpoint, emptyHist, mergeHist, histPercentile, endpointGroup } from "../omn/endpoint.js";

mkdirSync(dirname(config.dbPath), { recursive: true });
export const db = new Database(config.dbPath);

// --- Tuning for a write-heavy monitoring workload on a single file ---
db.pragma("journal_mode = WAL");          // readers never block the writer
db.pragma("synchronous = NORMAL");        // safe with WAL, no fsync per commit
db.pragma("foreign_keys = ON");
db.pragma("busy_timeout = 5000");
db.pragma("cache_size = -32000");         // 32 MB page cache
db.pragma("temp_store = MEMORY");
db.pragma("mmap_size = 268435456");       // 256 MB memory-mapped reads
db.pragma("wal_autocheckpoint = 2000");
// auto_vacuum can only be switched on for a new (empty) DB
if ((db.pragma("page_count", { simple: true }) as number) <= 1) db.pragma("auto_vacuum = INCREMENTAL");

export const nowS = () => Math.floor(Date.now() / 1000);
// usable from SQL (migrations, queries): normalize_ep('/v1/users/12?x') → '/v1/users/:id'
db.function("normalize_ep", { deterministic: true }, (p: unknown) => normalizeEndpoint(String(p ?? "/")));
// the path group of a path, as the web server traffic counts it: ep_group('/neapi/v1/x?y') → '/neapi/v1/'
db.function("ep_group", { deterministic: true }, (p: unknown) => endpointGroup(String(p ?? "/")));
// response-time histograms (JSON arrays) of one minute added together: hist_add('[1,2]', '[0,1]') → '[1,3]' (NULL = none)
db.function("hist_add", { deterministic: true }, (a: unknown, b: unknown) => {
  if (a == null && b == null) return null;
  const h = emptyHist();
  mergeHist(h, a); mergeHist(h, b);
  return JSON.stringify(h);
});
// 95th percentile of a minute's histogram (used when a minute was written in more than one part)
db.function("hist_p95", { deterministic: true }, (h: unknown, max: unknown) => {
  if (h == null) return null;
  const x = emptyHist();
  mergeHist(x, h);
  const v = histPercentile(x, 0.95, max == null ? null : Number(max), 1).value;
  return v == null ? null : Math.round(v);
});

// --- Row mapping: SQLite stores booleans as 0/1, JSON as TEXT, times as unix seconds ---
const BOOL = new Set(["monitored", "enabled", "monitor_pm2", "monitor_tmux", "monitor_systemd", "notify_push", "has_secret", "has_sudo_password", "has_capture", "show_network", "systemd_show_all", "hidden", "paused", "is_system", "is_primary", "last_admin", "sampled"]);
const JSON_COLS = new Set(["state", "info", "snapshot", "json", "apis", "log_files", "launch"]);
const TIME = new Set(["created_at", "updated_at", "resolved_at", "last_seen", "first_seen", "last_success", "ts", "t", "bucket", "last_bucket"]);

function mapRow(r: any) {
  if (!r || typeof r !== "object") return r;
  for (const k in r) {
    const v = r[k];
    if (v === null) continue;
    if (BOOL.has(k)) r[k] = !!v;
    else if (JSON_COLS.has(k) && typeof v === "string") { try { r[k] = JSON.parse(v); } catch { /* keep */ } }
    else if (TIME.has(k) && typeof v === "number") r[k] = v * 1000;   // API returns epoch milliseconds
  }
  return r;
}

function toParam(v: unknown): unknown {
  if (v === undefined) return null;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (v instanceof Date) return Math.floor(v.getTime() / 1000);
  if (v !== null && typeof v === "object" && !Buffer.isBuffer(v)) return JSON.stringify(v);
  return v;
}

// Statements are compiled once and cached. `$1, $2 …` placeholders become named params.
const cache = new Map<string, Database.Statement>();
function stmt(sql: string) {
  let s = cache.get(sql);
  if (!s) {
    s = db.prepare(sql.replace(/\$(\d+)/g, "@p$1"));
    cache.set(sql, s);
  }
  return s;
}
function bind(params: unknown[]) {
  const o: Record<string, unknown> = {};
  params.forEach((v, i) => (o[`p${i + 1}`] = toParam(v)));
  return o;
}

/** Run any statement. Returns rows for SELECT / RETURNING, otherwise []. */
export function q<T = any>(sql: string, params: unknown[] = []): T[] {
  const s = stmt(sql);
  const b = bind(params);
  if (s.reader) return (params.length ? s.all(b) : s.all()).map(mapRow) as T[];
  params.length ? s.run(b) : s.run();
  return [];
}
export function one<T = any>(sql: string, params: unknown[] = []): T | null {
  return (q<T>(sql, params)[0] ?? null) as T | null;
}
export function run(sql: string, params: unknown[] = []) {
  const s = stmt(sql);
  return params.length ? s.run(bind(params)) : s.run();
}
/** Wrap many writes in one transaction (one WAL commit instead of hundreds). */
export function tx<T>(fn: () => T): T { return db.transaction(fn)(); }

export function migrate(log: (m: string) => void) {
  const dir = join(dirname(fileURLToPath(import.meta.url)), "migrations");
  db.exec("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL DEFAULT (unixepoch())) WITHOUT ROWID");
  const done = new Set(q<{ name: string }>("SELECT name FROM schema_migrations").map((r) => r.name));
  for (const f of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
    if (done.has(f)) continue;
    log(`Applying migration ${f}`);
    tx(() => { db.exec(readFileSync(join(dir, f), "utf8")); run("INSERT INTO schema_migrations(name) VALUES ($1)", [f]); });
  }
  seed();
}

function seed() {
  if (!one("SELECT id FROM users LIMIT 1")) {
    run("INSERT INTO users(username, password_hash, role, is_primary) VALUES ($1,$2,'admin',1)", [config.adminUser, bcrypt.hashSync(config.adminPassword, 10)]);
  }
  // (the attack and threat rules come with migrations 031 and 033, also on a new install)
  if (!one("SELECT id FROM alert_rules WHERE metric NOT IN ('attack_ok', 'attack_min', 'threat') LIMIT 1")) {
    const rules: [string, string, string, number, number, string][] = [
      ["CPU is very busy", "cpu", ">=", 90, 120, "warning"],
      ["Memory almost full", "ram", ">=", 90, 120, "warning"],
      ["Disk almost full", "disk", ">=", 90, 0, "critical"],
      ["Server not reachable", "server_offline", ">=", 1, 60, "critical"],
      ["Monitored process stopped", "process_stopped", ">=", 1, 0, "critical"],
      ["Monitored process failed / crashed", "process_failed", ">=", 1, 0, "critical"],
      ["Monitored process restarted", "process_restarted", ">=", 1, 0, "warning"],
      ["Many failed API requests", "failed_requests", ">=", 20, 0, "warning"],
      ["High API error rate", "error_rate", ">=", 5, 120, "critical"],
      ["Slow API responses", "latency_p95", ">=", 2000, 180, "warning"],
    ];
    tx(() => {
      for (const [name, metric, op, th, dur, sev] of rules)
        run("INSERT INTO alert_rules(name, scope_type, metric, operator, threshold, duration_sec, severity, is_system) VALUES ($1,'global',$2,$3,$4,$5,$6,1)", [name, metric, op, th, dur, sev]);
    });
  }
}

/** Called after retention ran (e.g. the tailer drops its endpoint-id cache). */
export const retentionHooks: (() => void)[] = [];

/** Retention: raw samples RAW_RETENTION_HOURS, everything else RETENTION_DAYS.
 *  Deletes walk the clustered primary keys per entity (index range scans), then free pages are returned. */
export function retention(days: number, rawHours = config.rawRetentionHours) {
  // on a whole hour: a minute's counts, its request rows and its hour of client IPs are always deleted together
  const cutoff = Math.floor((nowS() - days * 86400) / 3600) * 3600;
  const rawCutoff = nowS() - rawHours * 3600;
  const deleted = {
    server_metrics: run("DELETE FROM server_metrics WHERE server_id IN (SELECT id FROM servers) AND ts < $1", [rawCutoff]).changes,
    server_metrics_5m: run("DELETE FROM server_metrics_5m WHERE server_id IN (SELECT id FROM servers) AND ts < $1", [cutoff]).changes,
    process_metrics: run("DELETE FROM process_metrics WHERE process_id IN (SELECT id FROM processes) AND ts < $1", [rawCutoff]).changes,
    process_metrics_5m: run("DELETE FROM process_metrics_5m WHERE process_id IN (SELECT id FROM processes) AND ts < $1", [cutoff]).changes,
    api_stats: run("DELETE FROM api_stats WHERE service_id IN (SELECT id FROM omn_services) AND bucket < $1", [cutoff]).changes,
    failed_requests: run("DELETE FROM failed_requests WHERE service_id IN (SELECT id FROM omn_services) AND ts < $1", [cutoff]).changes,
    api_requests: run("DELETE FROM api_requests WHERE service_id IN (SELECT id FROM omn_services) AND ts < $1", [cutoff]).changes,
    api_status_counts: run("DELETE FROM api_status_counts WHERE service_id IN (SELECT id FROM omn_services) AND bucket < $1", [cutoff]).changes,
    api_endpoint_stats: run("DELETE FROM api_endpoint_stats WHERE service_id IN (SELECT id FROM omn_services) AND bucket < $1", [cutoff]).changes,
    access_log_stats: run("DELETE FROM access_log_stats WHERE log_id IN (SELECT id FROM log_sources) AND bucket < $1", [cutoff]).changes,
    rate_stats: run("DELETE FROM rate_stats WHERE log_id IN (SELECT id FROM log_sources) AND bucket < $1", [cutoff]).changes,
    rate_ips: run("DELETE FROM rate_ips WHERE log_id IN (SELECT id FROM log_sources) AND hour < $1", [cutoff]).changes,
    rate_probes: run("DELETE FROM rate_probes WHERE log_id IN (SELECT id FROM log_sources) AND hour < $1", [cutoff]).changes,
    attack_hits: run("DELETE FROM attack_hits WHERE hour < $1", [cutoff]).changes,
    attack_responses: run("DELETE FROM attack_responses WHERE ts < $1", [cutoff]).changes,
    api_payloads: run("DELETE FROM api_payloads WHERE service_id IN (SELECT id FROM omn_services) AND ts < $1", [cutoff]).changes,
    access_failures: run("DELETE FROM access_failures WHERE log_id IN (SELECT id FROM log_sources) AND ts < $1", [cutoff]).changes,
    access_group_stats: run("DELETE FROM access_group_stats WHERE log_id IN (SELECT id FROM log_sources) AND bucket < $1", [cutoff]).changes,
    access_group_ips: run("DELETE FROM access_group_ips WHERE hour < $1", [cutoff]).changes,
    client_stats: run("DELETE FROM client_stats WHERE hour < $1", [cutoff]).changes,
    // launch history: older entries go, the latest one of each process always stays
    process_launches: run(`DELETE FROM process_launches WHERE ts < $1
      AND ts < (SELECT max(l2.ts) FROM process_launches l2 WHERE l2.process_id = process_launches.process_id)`, [cutoff]).changes,
    // endpoint names no request / minute row points to any more
    api_endpoints: run(`DELETE FROM api_endpoints WHERE NOT EXISTS (SELECT 1 FROM api_endpoint_stats s WHERE s.service_id = api_endpoints.service_id AND s.ep_id = api_endpoints.id)
      AND NOT EXISTS (SELECT 1 FROM api_requests r WHERE r.service_id = api_endpoints.service_id AND r.ep_id = api_endpoints.id)`).changes,
    alerts: run("DELETE FROM alerts WHERE status IN ('resolved','dismissed') AND updated_at < $1", [cutoff]).changes,
    notifications: run("DELETE FROM notifications WHERE created_at < $1", [cutoff]).changes,
    processes: run("DELETE FROM processes WHERE status = 'missing' AND last_seen < $1", [cutoff]).changes,
  };
  for (const h of retentionHooks) h();
  db.pragma("incremental_vacuum");
  db.pragma("optimize");
  db.pragma("wal_checkpoint(TRUNCATE)");
  return deleted;
}

export function dbStats() {
  const pageSize = db.pragma("page_size", { simple: true }) as number;
  const pages = db.pragma("page_count", { simple: true }) as number;
  const free = db.pragma("freelist_count", { simple: true }) as number;
  return { sizeMb: Math.round((pageSize * pages) / 1048576 * 10) / 10, freeMb: Math.round((pageSize * free) / 1048576 * 10) / 10 };
}
