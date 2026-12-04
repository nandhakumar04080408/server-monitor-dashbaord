import { config } from "../config.js";
import { q, one, run, tx, retentionHooks } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import type { Transport, RemoteStream } from "../ssh/transport.js";
import { shQuote } from "../ssh/transport.js";
import { hub } from "../realtime.js";
import { evaluateService, evaluateEndpoints } from "../alerts/engine.js";
import { normalizeEndpoint, endpointGroup, histIndex, emptyHist, histPercentile, methodCode } from "./endpoint.js";

export interface LogFile { path: string; type: "access" | "error" | "app" }
export interface Svc {
  id: number; name: string; kind: string; server_id: number; log_path: string; log_files: LogFile[] | string;
  path_regex: string; exclude_regex: string; vhost: string;
  empty_200_bytes: number; latency_unit: string; enabled: boolean;
}

/** Every request is COUNTED exactly (api_stats, api_status_counts, api_endpoint_stats, access_log_stats);
 *  individual request rows are kept for drill-down: every failure up to FAILED_SAMPLE_PER_MIN and successes
 *  up to OK_SAMPLE_PER_MIN per API per minute — bounded DB size even under traffic or error storms. */
let seq = Date.now() % 1_000_000;
const KEEP_FAILED_PER_MIN = config.failedSamplePerMin;
const KEEP_OK_PER_MIN = config.okSamplePerMin;
const MAX_ENDPOINTS_PER_MIN = 300;

// Apache combined (+ optional %D) / Nginx combined (+ optional $request_time); optional leading "vhost:port" (vhost_combined)
const LINE = /^(?:(\S+) )?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)(?: "[^"]*" "[^"]*")?(.*)$/;
const MONTHS: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const SECRET_PARAMS = /([?&](?:access_token|token|key|apikey|api_key|password|auth)=)[^&\s]*/gi;

export const maskSecrets = (s: string) => s.replace(SECRET_PARAMS, "$1***");

export interface AccessLine { vhost: string; ip: string; when: number; tzo: number; method: string; path: string; status: number; bytes: number; tail: string }

/** Parse one access-log line; null when the line is not in combined / vhost_combined format. */
export function parseAccessLine(line: string): AccessLine | null {
  const m = line.match(LINE);
  if (!m) return null;
  const [, vh, ip, ts, method, path, statusS, bytesS, rest] = m;
  const t = ts.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/);
  let when = Date.now(), tzo = 0;
  if (t) {
    tzo = (+t[8] * 60 + +t[9]) * (t[7] === "+" ? 1 : -1);
    when = Date.UTC(+t[3], MONTHS[t[2]] ?? 0, +t[1], +t[4], +t[5], +t[6]) - tzo * 60000;
  }
  return { vhost: (vh ?? "").replace(/:\d+$/, "").toLowerCase(), ip, when, tzo, method, path, status: Number(statusS), bytes: bytesS === "-" ? 0 : Number(bytesS), tail: rest };
}

export function logFilesOf(s: { log_files?: LogFile[] | string | null; log_path: string }): LogFile[] {
  let f: unknown = s.log_files;
  if (typeof f === "string") { try { f = JSON.parse(f); } catch { f = []; } }
  const list = Array.isArray(f) ? (f as LogFile[]).filter((x) => x && typeof x.path === "string" && x.path) : [];
  return list.length ? list : s.log_path ? [{ path: s.log_path, type: "access" }] : [];
}

/** Does an access-log request belong to this API? (virtual host + URL filter + ignore filter) */
export function apiMatcher(s: Pick<Svc, "path_regex" | "exclude_regex" | "vhost">): (path: string, vhost: string) => boolean {
  let re: RegExp | null = null, ex: RegExp | null = null;
  try { re = new RegExp(s.path_regex || "^/", "i"); } catch { re = null; }
  try { ex = s.exclude_regex ? new RegExp(s.exclude_regex, "i") : null; } catch { ex = null; }
  const hosts = (s.vhost ?? "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
  return (path, vhost) => (!hosts.length || hosts.includes(vhost)) && (!re || re.test(path)) && !(ex && ex.test(path));
}

/** How to `tail -F` a (possibly root-only) log file with this server's sudo setting. */
export function tailSpec(t: Transport, path: string, lines = 0): { cmd: string; sudo: boolean } {
  const tail = `tail -n${lines} -F ${shQuote(path)}`;
  if (t.auth.sudoMode === "password") return { cmd: tail, sudo: true };
  // readable as the login user first, fall back to sudo -n (Apache logs are usually root:adm 640)
  return { cmd: `if [ -r ${shQuote(path)} ]; then exec ${tail}; else exec sudo -n ${tail}; fi`, sudo: false };
}

export function logSourceId(serverId: number, path: string): number {
  run("INSERT OR IGNORE INTO log_sources(server_id, path) VALUES ($1,$2)", [serverId, path]);
  return one<{ id: number }>("SELECT id FROM log_sources WHERE server_id=$1 AND path=$2", [serverId, path])!.id;
}

interface EpB { total: number; ok: number; e4: number; e5: number; empty: number; latSum: number; latN: number; max: number }
interface Bucket {
  total: number; ok: number; e4: number; e5: number; empty: number;
  lat: number[]; latSum: number; latN: number; max: number; hist: number[];
  keptFail: number; keptOk: number; codes: Map<number, number>; eps: Map<string, EpB>;
  /** filled only from re-read (backfill) lines: never raises alerts for those past minutes */
  quiet?: boolean;
}
interface LogB { total: number; ok: number; e4: number; e5: number; keptFail: number; latMax?: number; latSum?: number; latN?: number }
interface Req { sid: number; ts: number; status: number; method: string; path: string; endpoint: string; ip: string; vhost: string; ms: number | null; bytes: number; tzo: number; logId: number }
interface Fail { logId: number; ts: number; status: number; method: string; path: string; vhost: string; ip: string; bytes: number; tzo: number }
interface Compiled { svc: Svc; match: (path: string, vhost: string) => boolean }
interface Sink { buckets: Map<string, Bucket>; reqs: Req[]; clients: Map<string, Cl> }
/** Which collected data a read-back writes: the per-minute counts, the sampled request rows, the client IPs. */
interface Parts { counts: boolean; reqs: boolean; clients: boolean }
const ALL_PARTS: Parts = { counts: true, reqs: true, clients: true };
/** Requests of one client IP in one hour (per API, or service 0 = whole log); counters are cumulative, f* = already written. */
interface Cl { total: number; ok: number; e4: number; e5: number; ft: number; fok: number; f4: number; f5: number; eps: Set<string>; first: number; last: number }
const MAX_CLIENTS_PER_HOUR = 5000, MAX_PATHS_PER_CLIENT = 1000;
const clientCounts = new WeakMap<Map<string, Cl>, Map<string, number>>();

/** Count one request for a client IP (`sid` 0 = the whole log). */
function countClient(map: Map<string, Cl>, sid: number, logId: number, a: AccessLine, ep: string) {
  const hour = Math.floor(a.when / 3600000) * 3600, tsS = Math.floor(a.when / 1000);
  let key = `${sid}|${logId}|${hour}|${a.ip}`;
  let c = map.get(key);
  if (!c) {
    // at most MAX_CLIENTS_PER_HOUR distinct IPs per API / log / hour; the rest are counted together as "(other)"
    const prefix = `${sid}|${logId}|${hour}|`;
    const counts = clientCounts.get(map) ?? clientCounts.set(map, new Map()).get(map)!;
    const n = counts.get(prefix) ?? 0;
    if (n >= MAX_CLIENTS_PER_HOUR) { key = `${prefix}(other)`; c = map.get(key); }
    else counts.set(prefix, n + 1);
  }
  if (!c) { c = { total: 0, ok: 0, e4: 0, e5: 0, ft: 0, fok: 0, f4: 0, f5: 0, eps: new Set(), first: tsS, last: tsS }; map.set(key, c); }
  c.total++;
  if (a.status >= 500) c.e5++; else if (a.status >= 400) c.e4++; else c.ok++;
  if (c.eps.size < MAX_PATHS_PER_CLIENT) c.eps.add(ep);
  c.first = Math.min(c.first, tsS); c.last = Math.max(c.last, tsS);
}

/** Count one request into the per-minute path-group buckets (at most 100 groups per log per minute; the rest = "(other)"). */
const groupCounts = new WeakMap<Map<string, LogB>, Map<string, number>>();
function countGroup(map: Map<string, LogB>, logId: number, minute: number, a: AccessLine) {
  let key = `${logId}|${minute}|${endpointGroup(a.path)}`;
  if (!map.has(key)) {
    const counts = groupCounts.get(map) ?? groupCounts.set(map, new Map()).get(map)!;
    const pk = `${logId}|${minute}`, n = counts.get(pk) ?? 0;
    if (n >= 100) key = `${pk}|(other)`; else counts.set(pk, n + 1);
  }
  const g = map.get(key) ?? { total: 0, ok: 0, e4: 0, e5: 0, keptFail: 0, latMax: 0, latSum: 0, latN: 0 };
  map.set(key, g);
  g.total++;
  if (a.status >= 500) g.e5++; else if (a.status >= 400) g.e4++; else g.ok++;
  // Apache %D: the response time in microseconds as the last field of the line
  const last = a.tail.trim().split(/\s+/).pop();
  if (last && /^\d+$/.test(last)) { const ms = Number(last) / 1000; g.latN = (g.latN ?? 0) + 1; g.latSum = (g.latSum ?? 0) + ms; g.latMax = Math.max(g.latMax ?? 0, ms); }
}

/** Add one client map into another (re-read lines + live ones). */
function mergeClients(dst: Map<string, Cl>, src: Map<string, Cl>) {
  for (const [k, c] of src) {
    const d = dst.get(k);
    if (!d) { dst.set(k, { ...c, ft: 0, fok: 0, f4: 0, f5: 0 }); continue; }
    d.total += c.total; d.ok += c.ok; d.e4 += c.e4; d.e5 += c.e5;
    for (const e of c.eps) if (d.eps.size < MAX_PATHS_PER_CLIENT) d.eps.add(e);
    d.first = Math.min(d.first, c.first); d.last = Math.max(d.last, c.last);
  }
}

const BACKFILL_LINES = config.backfillLines;
const newBucket = (): Bucket => ({ total: 0, ok: 0, e4: 0, e5: 0, empty: 0, lat: [], latSum: 0, latN: 0, max: 0, hist: emptyHist(), keptFail: 0, keptOk: 0, codes: new Map(), eps: new Map() });

/** One `tail -F` per (server, access log file); every line is counted for the whole log and dispatched to the APIs it belongs to. */
class TailerManager {
  private tails = new Map<string, { stream: RemoteStream | null; transport: Transport | null; services: Compiled[]; logId: number; retry?: NodeJS.Timeout; stopped: boolean }>();
  private buckets = new Map<string, Bucket>();   // `${svcId}|${minute}`
  private logBuckets = new Map<string, LogB>(); // `${logId}|${minute}|${vhost}`
  private logKept = new Map<string, number>();
  private groupBuckets = new Map<string, LogB>(); // `${logId}|${minute}|${group}` — whole-log traffic by path group  // `${logId}|${minute}` → failed requests stored (server level)
  private reqs: Req[] = [];
  private fails: Fail[] = [];
  private clients = new Map<string, Cl>();      // `${svcId or 0}|${logId}|${hour}|${ip}`
  private epIds = new Map<string, number>();    // `${svcId}|${endpoint}` → api_endpoints.id
  private flushTimer: NodeJS.Timeout | null = null;
  private backfillRuns = new Map<number, Promise<void>>();   // the read-back queue of each API
  private generation = new Map<number, number>();            // bumped by purge()

  constructor() { retentionHooks.push(() => this.epIds.clear()); }

  /** `skip`: APIs the caller reads back itself (reload). */
  async startAll(skip: Set<number> = new Set()) {
    const svcs = q<Svc>("SELECT * FROM omn_services WHERE enabled AND server_id IS NOT NULL");
    // decided (and an inconsistent API cleared) before any tail runs; `since` too: a line is either read back or tailed, never both
    const plan = svcs.filter((s) => !skip.has(s.id)).map((s) => ({ id: s.id, parts: this.missingParts(s.id) })).filter((p): p is { id: number; parts: Parts } => !!p.parts);
    const since = Date.now();
    const groups = new Map<string, Compiled[]>();
    for (const s of svcs) {
      const c: Compiled = { svc: s, match: apiMatcher(s) };
      for (const f of logFilesOf(s)) {
        if (f.type !== "access") continue;   // error / app logs are for diagnostics, never counted as requests
        const k = `${s.server_id}|${f.path}`;
        (groups.get(k) ?? groups.set(k, []).get(k)!).push(c);
      }
    }
    for (const [k, list] of groups) await this.startTail(k, list);
    // read back what an API is missing (new API, or after an upgrade): lines before `since` only, the tails count the rest
    for (const { id, parts } of plan) void this.backfill(id, since, undefined, parts).catch((e) => console.error("tailer backfill", e));
    this.flushTimer ??= setInterval(() => void this.flush().catch((e) => console.error("tailer flush", e)), 15000);
  }

  /** What an API is missing. Counts, request rows and client IPs come from the same log lines, so they are only ever
   *  filled together — except request rows / IPs alone for an API whose counts are complete (e.g. after an upgrade).
   *  Request rows or IPs WITHOUT counts (left by an older re-read) mean the API is collected again as a whole. */
  private missingParts(id: number): Parts | null {
    const has = (t: string) => !!one(`SELECT 1 AS x FROM ${t} WHERE service_id=$1 LIMIT 1`, [id]);
    const counts = has("api_stats"), reqs = has("api_requests"), clients = has("client_stats");
    if (counts && reqs && clients) return null;
    if (!counts) {
      if (reqs || clients) this.purge(id);
      return ALL_PARTS;
    }
    return { counts: false, reqs: !reqs, clients: !clients };
  }

  /** Restart every tail with the current API settings. `resetIds`: APIs whose log files / endpoint filter changed —
   *  everything collected for them is deleted and re-collected from their (new) log files: recent lines are read back now, new ones as they come. */
  async reload(resetIds: number[] = [], added: { id: number; files: string[] }[] = []) {
    await this.flush();
    for (const t of this.tails.values()) { t.stopped = true; if (t.retry) clearTimeout(t.retry); t.stream?.kill(); t.transport?.close(); }
    this.tails.clear();
    for (const id of resetIds) this.purge(id);
    const since = Date.now();
    // these APIs are read back right below, in full: the start-up check must not start a second, partial read for them
    await this.startAll(new Set([...resetIds, ...added.map((a) => a.id)]));
    for (const id of resetIds) void this.backfill(id, since).catch((e) => console.error("tailer backfill", e));
    // an access log ADDED to an API: keep what was collected, read only the new file's recent lines
    for (const a of added) void this.backfill(a.id, since, a.files).catch((e) => console.error("tailer backfill", e));
  }

  /** Resolves when the read-backs queued for an API so far are done (used by "Re-read log" to answer with the data in place). */
  whenIdle(serviceId: number): Promise<void> {
    return (this.backfillRuns.get(serviceId) ?? Promise.resolve()).catch(() => undefined);
  }

  /** Forget all collected data of one API (database rows + what is still in memory). */
  purge(serviceId: number) {
    // a read-back still running for this API belongs to the data being deleted: it drops its lines when it finishes
    this.generation.set(serviceId, (this.generation.get(serviceId) ?? 0) + 1);
    for (const k of [...this.buckets.keys()]) if (Number(k.split("|")[0]) === serviceId) this.buckets.delete(k);
    this.reqs = this.reqs.filter((r) => r.sid !== serviceId);
    for (const k of [...this.clients.keys()]) if (Number(k.split("|")[0]) === serviceId) this.clients.delete(k);
    for (const k of [...this.epIds.keys()]) if (Number(k.split("|")[0]) === serviceId) this.epIds.delete(k);
    tx(() => {
      for (const t of ["api_stats", "api_status_counts", "api_endpoint_stats", "api_requests", "api_endpoints", "failed_requests", "client_stats"])
        run(`DELETE FROM ${t} WHERE service_id = $1`, [serviceId]);
    });
  }

  /** Read the last BACKFILL_LINES lines of the API's access logs once (lines written before `before`), count them for this API only.
   *  One read-back per API at a time: a second one waits for the first instead of being skipped. */
  backfill(serviceId: number, before: number, only?: string[], parts: Parts = ALL_PARTS): Promise<void> {
    const prev = this.backfillRuns.get(serviceId) ?? Promise.resolve();
    const job = prev.catch(() => undefined).then(() => this.readBackInto(serviceId, before, only, parts));
    this.backfillRuns.set(serviceId, job);
    job.catch(() => undefined).finally(() => { if (this.backfillRuns.get(serviceId) === job) this.backfillRuns.delete(serviceId); });
    return job;
  }

  private async readBackInto(serviceId: number, before: number, only: string[] | undefined, parts: Parts) {
    const s = one<Svc>("SELECT * FROM omn_services WHERE id=$1 AND enabled AND server_id IS NOT NULL", [serviceId]);
    if (!s || !BACKFILL_LINES) return;
    const gen = this.generation.get(serviceId) ?? 0;
    const transport = await manager.transportFor(s.server_id).catch(() => null);
    if (!transport) return;
    try {
      const c: Compiled = { svc: s, match: apiMatcher(s) };
      const sink: Sink = { buckets: new Map(), reqs: [], clients: new Map() };
      for (const f of logFilesOf(s).filter((x) => x.type === "access" && (!only || only.includes(x.path)))) {
        const logId = logSourceId(s.server_id, f.path);
        await readBack(transport, f.path, (l) => {
          const a = parseAccessLine(l);
          if (a && a.when < before && c.match(a.path, a.vhost)) this.count(sink, s, a, logId);
        });
      }
      if ((this.generation.get(serviceId) ?? 0) !== gen) return;   // the API's data was deleted while reading
      // merge in one go (no flush can see half a minute); minutes that only hold re-read lines never raise alerts
      if (parts.counts) for (const [k, b] of sink.buckets) {
        const cur = this.buckets.get(k);
        if (!cur) { b.quiet = true; this.buckets.set(k, b); continue; }
        mergeBucket(cur, b);
      }
      if (parts.reqs) this.reqs.push(...sink.reqs);
      if (parts.clients) mergeClients(this.clients, sink.clients);   // only lines before the live tail started: nothing counted twice
      await this.flush();
    } finally {
      transport.close();
    }
  }

  /** First time a log is watched: read its recent failed requests back (the web-server view would start empty otherwise). */
  private async backfillFailures(serverId: number, path: string, logId: number, before: number) {
    if (!BACKFILL_LINES) return;
    const transport = await manager.transportFor(serverId).catch(() => null);
    if (!transport) return;
    try {
      const kept = new Map<number, number>();
      const out: Fail[] = [];
      // whole-log traffic: only minutes the live tail has not stored (e.g. before monitoring started, or while the app was down) — nothing counted twice
      const stored = new Set(q<{ b: number }>("SELECT DISTINCT bucket AS b FROM access_log_stats WHERE log_id=$1", [logId]).map((r) => Number(r.b)));
      const liveFrom = Math.floor(before / 60000) * 60;   // the current minute belongs to the live tail
      const traffic = new Map<string, LogB>();
      const needFails = !one("SELECT 1 AS x FROM access_failures WHERE log_id=$1 LIMIT 1", [logId]);
      const needClients = !one("SELECT 1 AS x FROM client_stats WHERE service_id=0 AND log_id=$1 LIMIT 1", [logId]);
      const groupStored = new Set(q<{ b: number }>("SELECT DISTINCT bucket AS b FROM access_group_stats WHERE log_id=$1", [logId]).map((r) => Number(r.b)));
      const groups = new Map<string, LogB>();
      const clients = new Map<string, Cl>();
      await readBack(transport, path, (l) => {
        const a = parseAccessLine(l);
        if (!a || a.when >= before) return;
        const minute = Math.floor(a.when / 60000) * 60;
        if (minute < liveFrom && !stored.has(minute)) {
          const k = `${minute}|${a.vhost}`;
          const t = traffic.get(k) ?? { total: 0, ok: 0, e4: 0, e5: 0, keptFail: 0 };
          traffic.set(k, t);
          t.total++;
          if (a.status >= 500) t.e5++; else if (a.status >= 400) t.e4++; else t.ok++;
        }
        if (minute < liveFrom && !groupStored.has(minute)) countGroup(groups, logId, minute, a);
        if (needClients) countClient(clients, 0, logId, a, normalizeEndpoint(a.path));
        if (a.status < 400 || !needFails) return;
        const fm = Math.floor(a.when / 60000);
        const n = kept.get(fm) ?? 0;
        if (n >= KEEP_FAILED_PER_MIN) return;
        kept.set(fm, n + 1);
        out.push({ logId, ts: Math.floor(a.when / 1000), status: a.status, method: a.method, path: maskSecrets(a.path).slice(0, 600), vhost: a.vhost, ip: a.ip, bytes: a.bytes, tzo: a.tzo });
      });
      this.fails.push(...out);
      mergeClients(this.clients, clients);
      tx(() => {
        for (const [k, g] of groups) {
          const [, minute] = k.split("|").map(Number), grp = k.split("|").slice(2).join("|");
          run(`INSERT INTO access_group_stats(log_id, bucket, grp, total, ok, err_4xx, err_5xx, lat_max, lat_sum, lat_n) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
               ON CONFLICT(log_id, bucket, grp) DO UPDATE SET total=total+excluded.total, ok=ok+excluded.ok, err_4xx=err_4xx+excluded.err_4xx, err_5xx=err_5xx+excluded.err_5xx,
                 lat_max=max(COALESCE(lat_max, 0), COALESCE(excluded.lat_max, 0)), lat_sum=lat_sum+excluded.lat_sum, lat_n=lat_n+excluded.lat_n`,
            [logId, minute, grp, g.total, g.ok, g.e4, g.e5, g.latN ? Math.round(g.latMax ?? 0) : null, Math.round(g.latSum ?? 0), g.latN ?? 0]);
        }
        for (const [k, t] of traffic) {
          const minute = Number(k.split("|")[0]), vhost = k.slice(k.indexOf("|") + 1);
          run(`INSERT INTO access_log_stats(log_id, bucket, vhost, total, ok, err_4xx, err_5xx) VALUES ($1,$2,$3,$4,$5,$6,$7)
               ON CONFLICT(log_id, bucket, vhost) DO UPDATE SET total=total+excluded.total, ok=ok+excluded.ok, err_4xx=err_4xx+excluded.err_4xx, err_5xx=err_5xx+excluded.err_5xx`,
            [logId, minute, vhost, t.total, t.ok, t.e4, t.e5]);
        }
      });
      await this.flush();
    } finally { transport.close(); }
  }

  private async startTail(key: string, services: Compiled[]) {
    const [serverId, path] = [Number(key.split("|")[0]), key.slice(key.indexOf("|") + 1)];
    const entry = this.tails.get(key) ?? { stream: null, transport: null, services, logId: logSourceId(serverId, path), stopped: false };
    entry.services = services;
    this.tails.set(key, entry);
    try {
      entry.transport ??= await manager.transportFor(serverId);
      if (!entry.transport) return;
      const spec = tailSpec(entry.transport, path, 0);
      entry.stream = await entry.transport.stream(spec.cmd, { sudo: spec.sudo });
      entry.stream.on("line", (l: string) => this.onLine(entry.services, entry.logId, l));
      if (!one("SELECT 1 AS x FROM access_failures WHERE log_id=$1 LIMIT 1", [entry.logId]) || !one("SELECT 1 AS x FROM client_stats WHERE service_id=0 AND log_id=$1 LIMIT 1", [entry.logId])
        || !one("SELECT 1 AS x FROM access_group_stats WHERE log_id=$1 LIMIT 1", [entry.logId]))
        void this.backfillFailures(serverId, path, entry.logId, Date.now()).catch(() => undefined);
      entry.stream.on("close", () => {
        entry.stream = null;
        entry.transport?.close();
        entry.transport = null;
        if (!entry.stopped) entry.retry = setTimeout(() => void this.startTail(key, entry.services), 15000);
      });
    } catch {
      entry.transport?.close();
      entry.transport = null;
      if (!entry.stopped) entry.retry = setTimeout(() => void this.startTail(key, entry.services), 30000);
    }
  }

  private onLine(services: Compiled[], logId: number, line: string) {
    const a = parseAccessLine(line);
    if (!a) return;
    const minute = Math.floor(a.when / 60000) * 60;   // unix seconds
    // whole-log traffic (server level, all virtual hosts)
    const lk = `${logId}|${minute}|${a.vhost}`;
    const lb = this.logBuckets.get(lk) ?? { total: 0, ok: 0, e4: 0, e5: 0, keptFail: 0 };
    this.logBuckets.set(lk, lb);
    lb.total++;
    if (a.status >= 500) lb.e5++; else if (a.status >= 400) lb.e4++; else lb.ok++;
    countGroup(this.groupBuckets, logId, minute, a);
    // every failed request of the log (any site, any URL) for the web-server view — bounded per log per minute
    if (a.status >= 400) {
      const kk = `${logId}|${minute}`, kept = this.logKept.get(kk) ?? 0;
      if (kept < KEEP_FAILED_PER_MIN) {
        this.logKept.set(kk, kept + 1);
        this.fails.push({ logId, ts: Math.floor(a.when / 1000), status: a.status, method: a.method, path: maskSecrets(a.path).slice(0, 600), vhost: a.vhost, ip: a.ip, bytes: a.bytes, tzo: a.tzo });
      }
    }
    // the APIs: only requests matching their endpoints / virtual host
    countClient(this.clients, 0, logId, a, normalizeEndpoint(a.path));
    for (const { svc: s, match } of services) if (match(a.path, a.vhost)) this.count({ buckets: this.buckets, reqs: this.reqs, clients: this.clients }, s, a, logId);
  }

  /** Count one request for one API into a bucket set. */
  private count(sink: Sink, s: Svc, a: AccessLine, logId: number) {
    const minute = Math.floor(a.when / 60000) * 60;
    const lastNum = a.tail.trim().split(/\s+/).pop();
    let ms: number | null = null;
    if (lastNum && /^\d+(\.\d+)?$/.test(lastNum)) {
      const v = Number(lastNum);
      ms = s.latency_unit === "s" ? v * 1000 : s.latency_unit === "ms" ? v : v / 1000;
    }
    const bk = `${s.id}|${minute}`;
    let b = sink.buckets.get(bk);
    if (!b) { b = newBucket(); sink.buckets.set(bk, b); }
    b.total++;
    b.codes.set(a.status, (b.codes.get(a.status) ?? 0) + 1);
    let failed = true;
    const empty = a.status === 200 && s.empty_200_bytes > 0 && a.bytes < s.empty_200_bytes;
    if (a.status >= 500) b.e5++;
    else if (a.status >= 400) b.e4++;
    else if (empty) b.empty++;
    else { b.ok++; failed = false; }
    if (ms !== null) {
      b.latSum += ms; b.latN++; b.max = Math.max(b.max, ms); b.hist[histIndex(ms)]++;
      if (b.lat.length < 5000) b.lat.push(ms); else b.lat[Math.floor(Math.random() * b.latN) % 5000] = ms;
    }
    let ep = normalizeEndpoint(a.path);
    if (!b.eps.has(ep) && b.eps.size >= MAX_ENDPOINTS_PER_MIN) ep = "(other)";
    const e = b.eps.get(ep) ?? { total: 0, ok: 0, e4: 0, e5: 0, empty: 0, latSum: 0, latN: 0, max: 0 };
    b.eps.set(ep, e);
    e.total++;
    if (a.status >= 500) e.e5++; else if (a.status >= 400) e.e4++; else if (empty) e.empty++; else e.ok++;
    if (ms !== null) { e.latSum += ms; e.latN++; e.max = Math.max(e.max, ms); }

    countClient(sink.clients, s.id, logId, a, ep);
    const keep = failed ? b.keptFail < KEEP_FAILED_PER_MIN : b.keptOk < KEEP_OK_PER_MIN;
    if (keep) {
      if (failed) b.keptFail++; else b.keptOk++;
      sink.reqs.push({ sid: s.id, ts: Math.floor(a.when / 1000), status: a.status, method: a.method.slice(0, 16), path: maskSecrets(a.path).slice(0, 600),
        endpoint: ep, ip: a.ip, vhost: a.vhost, ms, bytes: a.bytes, tzo: a.tzo, logId });
    }
  }

  /** api_endpoints id of an endpoint name (created on first use). */
  private epId(sid: number, ep: string): number {
    const k = `${sid}|${ep}`;
    let id = this.epIds.get(k);
    if (id == null) {
      run("INSERT OR IGNORE INTO api_endpoints(service_id, endpoint) VALUES ($1,$2)", [sid, ep]);
      id = one<{ id: number }>("SELECT id FROM api_endpoints WHERE service_id=$1 AND endpoint=$2", [sid, ep])!.id;
      this.epIds.set(k, id);
    }
    return id;
  }

  /** Every 15 s: upsert the open minute buckets and insert request rows — all in ONE transaction. */
  /** Write the open buckets now (hard refresh from the dashboard). */
  flushNow() { return this.flush(); }

  private async flush() {
    const nowMin = Math.floor(Date.now() / 60000) * 60;
    const svcInfo = new Map<number, Svc>();
    for (const t of this.tails.values()) for (const c of t.services) svcInfo.set(c.svc.id, c.svc);
    const closed: { svc: Svc; b: Bucket; p95: number | null; minute: number }[] = [];
    const live: unknown[] = [];
    const reqs = this.reqs, fails = this.fails;
    this.reqs = [];
    this.fails = [];

    tx(() => {
      for (const [k, b] of this.buckets) {
        const sid = Number(k.split("|")[0]), minute = Number(k.split("|")[1]);
        if (!one("SELECT 1 AS x FROM omn_services WHERE id=$1", [sid])) { this.buckets.delete(k); continue; }   // API deleted meanwhile
        const sorted = [...b.lat].sort((a, c) => a - c);
        const p95 = sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] : null;
        const avg = b.latN ? b.latSum / b.latN : null;
        run(`INSERT INTO api_stats(service_id, bucket, total, ok, err_4xx, err_5xx, empty_200, avg_ms, p95_ms, max_ms, lat_n, hist)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
             ON CONFLICT(service_id, bucket) DO UPDATE SET total=excluded.total, ok=excluded.ok, err_4xx=excluded.err_4xx,
               err_5xx=excluded.err_5xx, empty_200=excluded.empty_200, avg_ms=excluded.avg_ms, p95_ms=excluded.p95_ms, max_ms=excluded.max_ms,
               lat_n=excluded.lat_n, hist=excluded.hist`,
          [sid, minute, b.total, b.ok, b.e4, b.e5, b.empty, avg == null ? null : Math.round(avg), p95 == null ? null : Math.round(p95),
           b.latN ? Math.round(b.max) : null, b.latN, b.latN ? JSON.stringify(b.hist) : null]);
        for (const [status, n] of b.codes)
          run(`INSERT INTO api_status_counts(service_id, bucket, status, n) VALUES ($1,$2,$3,$4) ON CONFLICT(service_id, bucket, status) DO UPDATE SET n=excluded.n`, [sid, minute, status, n]);
        for (const [ep, e] of b.eps)
          run(`INSERT INTO api_endpoint_stats(service_id, bucket, ep_id, total, ok, err_4xx, err_5xx, empty_200, lat_sum, lat_n, max_ms)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
               ON CONFLICT(service_id, bucket, ep_id) DO UPDATE SET total=excluded.total, ok=excluded.ok, err_4xx=excluded.err_4xx, err_5xx=excluded.err_5xx,
                 empty_200=excluded.empty_200, lat_sum=excluded.lat_sum, lat_n=excluded.lat_n, max_ms=excluded.max_ms`,
            [sid, minute, this.epId(sid, ep), e.total, e.ok, e.e4, e.e5, e.empty, Math.round(e.latSum), e.latN, e.latN ? Math.round(e.max) : null]);
        if (!b.quiet) live.push({ serviceId: sid, bucket: minute * 1000, total: b.total, ok: b.ok, err4xx: b.e4, err5xx: b.e5, empty200: b.empty, avgMs: avg, p95Ms: p95 });
        if (minute < nowMin) {
          this.buckets.delete(k);
          const svc = svcInfo.get(sid);
          if (svc && !b.quiet) closed.push({ svc, b, p95, minute });
        }
      }
      for (const [k, b] of this.logBuckets) {
        const [logId, minute] = k.split("|").map(Number);
        const vhost = k.split("|").slice(2).join("|");
        run(`INSERT INTO access_log_stats(log_id, bucket, vhost, total, ok, err_4xx, err_5xx) VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT(log_id, bucket, vhost) DO UPDATE SET total=excluded.total, ok=excluded.ok, err_4xx=excluded.err_4xx, err_5xx=excluded.err_5xx`,
          [logId, minute, vhost, b.total, b.ok, b.e4, b.e5]);
        if (minute < nowMin) this.logBuckets.delete(k);
      }
      for (const [k, b] of this.groupBuckets) {
        const [logId, minute] = k.split("|").map(Number);
        const grp = k.split("|").slice(2).join("|");
        run(`INSERT INTO access_group_stats(log_id, bucket, grp, total, ok, err_4xx, err_5xx, lat_max, lat_sum, lat_n) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             ON CONFLICT(log_id, bucket, grp) DO UPDATE SET total=excluded.total, ok=excluded.ok, err_4xx=excluded.err_4xx, err_5xx=excluded.err_5xx,
               lat_max=excluded.lat_max, lat_sum=excluded.lat_sum, lat_n=excluded.lat_n`,
          [logId, minute, grp, b.total, b.ok, b.e4, b.e5, b.latN ? Math.round(b.latMax ?? 0) : null, Math.round(b.latSum ?? 0), b.latN ?? 0]);
        if (minute < nowMin) this.groupBuckets.delete(k);
      }
      for (const k of [...this.logKept.keys()]) if (Number(k.split("|")[1]) < nowMin - 120) this.logKept.delete(k);
      for (const r of reqs) {
        if (!one("SELECT 1 AS x FROM omn_services WHERE id=$1", [r.sid])) continue;
        const epId = this.epId(r.sid, r.endpoint);
        run(`INSERT OR IGNORE INTO api_requests(service_id, ts, seq, status, method, ep_id, path, client_ip, vhost, duration_ms, bytes, tzo, log_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
          [r.sid, r.ts, (seq = (seq + 1) % 1_000_000_000), r.status, methodCode(r.method), epId, r.path === r.endpoint ? null : r.path, r.ip, r.vhost || null,
           r.ms == null ? null : Math.round(r.ms), r.bytes, r.tzo, r.logId]);
      }
      const nowHour = Math.floor(Date.now() / 3600000) * 3600;
      for (const [k, c] of this.clients) {
        const [sid, logId, hour] = k.split("|").map(Number), ip = k.split("|").slice(3).join("|");
        const d = { total: c.total - c.ft, ok: c.ok - c.fok, e4: c.e4 - c.f4, e5: c.e5 - c.f5 };
        if (d.total > 0 && (sid === 0 || one("SELECT 1 AS x FROM omn_services WHERE id=$1", [sid]))) {
          run(`INSERT INTO client_stats(service_id, log_id, hour, ip, total, ok, err_4xx, err_5xx, paths, first_ts, last_ts) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
               ON CONFLICT(service_id, log_id, hour, ip) DO UPDATE SET total=total+excluded.total, ok=ok+excluded.ok, err_4xx=err_4xx+excluded.err_4xx,
                 err_5xx=err_5xx+excluded.err_5xx, paths=max(paths, excluded.paths), first_ts=min(first_ts, excluded.first_ts), last_ts=max(last_ts, excluded.last_ts)`,
            [sid, logId, hour, ip, d.total, d.ok, d.e4, d.e5, c.eps.size, c.first, c.last]);
          c.ft = c.total; c.fok = c.ok; c.f4 = c.e4; c.f5 = c.e5;
        }
        if (hour < nowHour) this.clients.delete(k);
      }
      for (const f of fails)
        run(`INSERT OR IGNORE INTO access_failures(log_id, ts, seq, status, method, path, vhost, client_ip, bytes, tzo) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
          [f.logId, f.ts, (seq = (seq + 1) % 1_000_000_000), f.status, methodCode(f.method), f.path, f.vhost || null, f.ip, f.bytes, f.tzo]);
    });

    for (const l of live) hub.broadcast("api:stats", l);
    for (const { svc, b, p95, minute } of closed) {
      const failed = b.e4 + b.e5 + b.empty;
      const bucket = new Date(minute * 1000).toISOString().slice(11, 16) + " UTC";
      await evaluateService(svc, { total: b.total, failed, errRate: b.total ? (failed / b.total) * 100 : 0,
        p95: b.latN >= 20 ? p95 : histPercentile(b.hist, 0.95, b.max, 20).value, avg: b.latN ? b.latSum / b.latN : null, err5xx: b.e5, bucket });
      await evaluateEndpoints(svc, [...b.eps.entries()].map(([endpoint, e]) => ({
        endpoint, total: e.total, failed: e.e4 + e.e5 + e.empty, err5xx: e.e5, avg: e.latN ? e.latSum / e.latN : null,
      })), bucket);
    }
  }

  status() {
    return [...this.tails.entries()].map(([k, t]) => ({ key: k, connected: !!t.stream, services: t.services.map((c) => c.svc.id) }));
  }
}

/** Add a re-read (backfill) bucket into a live one of the same minute. */
function mergeBucket(d: Bucket, s: Bucket) {
  d.total += s.total; d.ok += s.ok; d.e4 += s.e4; d.e5 += s.e5; d.empty += s.empty;
  d.latSum += s.latSum; d.latN += s.latN; d.max = Math.max(d.max, s.max);
  for (let i = 0; i < d.hist.length; i++) d.hist[i] += s.hist[i] ?? 0;
  d.lat.push(...s.lat.slice(0, Math.max(0, 5000 - d.lat.length)));
  d.keptFail += s.keptFail; d.keptOk += s.keptOk;
  for (const [c, n] of s.codes) d.codes.set(c, (d.codes.get(c) ?? 0) + n);
  for (const [ep, e] of s.eps) {
    const x = d.eps.get(ep);
    if (!x) { d.eps.set(ep, e); continue; }
    x.total += e.total; x.ok += e.ok; x.e4 += e.e4; x.e5 += e.e5; x.empty += e.empty; x.latSum += e.latSum; x.latN += e.latN; x.max = Math.max(x.max, e.max);
  }
}

export const tailers = new TailerManager();

/** Stream the last BACKFILL_LINES lines of a log and of its first rotation (.1) once, oldest first; resolves when done. */
async function readBack(transport: Transport, path: string, onLine: (l: string) => void) {
  const inner = `{ cat ${shQuote(`${path}.1`)} 2>/dev/null; cat ${shQuote(path)}; } | tail -n ${BACKFILL_LINES}`;
  const sudo = transport.auth.sudoMode === "password";
  const cmd = sudo ? `sh -c ${shQuote(inner)}` : `if [ -r ${shQuote(path)} ]; then ${inner}; else sudo -n sh -c ${shQuote(inner)}; fi`;
  const stream = await transport.stream(cmd, { sudo });
  await new Promise<void>((resolve) => {
    stream.on("line", onLine);
    stream.on("close", () => resolve());
  });
}
