import { config } from "../config.js";
import { RateAcc, writeRates } from "./rate.js";
import { AttackAcc, writeAttacks, alertAttacks } from "./attacks.js";
import { WebAcc } from "../sec/web.js";
import { PathAcc, IgnoreList } from "./failures.js";
import { q, one, run, tx, retentionHooks } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import type { Transport, RemoteStream } from "../ssh/transport.js";
import { shQuote } from "../ssh/transport.js";
import { hub } from "../realtime.js";
import { evaluateService, evaluateEndpoints } from "../alerts/engine.js";
import { normalizeEndpoint, endpointGroup, histIndex, emptyHist, histPercentile, methodCode } from "./endpoint.js";
import { literalPrefix } from "./proxy.js";
import { payloadTails } from "./payloads.js";

/** access: counted as requests · error / app: for search · body: ModSecurity audit log with request bodies (see omn/payloads.ts) */
export interface LogFile { path: string; type: "access" | "error" | "app" | "body" }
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
const LINE = /^(?:(\S+) )?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)(?: "[^"]*" "([^"]*)")?(.*)$/;
const MONTHS: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const SECRET_PARAMS = /([?&](?:access_?token|refresh_?token|id_?token|token|key|api_?key|password|passwd|pwd|auth|otp|pin|secret|jwt|session_?id|signature)=)[^&\s]*/gi;
/** the same names inside JSON sent in a URL (?data={"password":"…"}), plain or percent-encoded */
const SECRET_JSON = /((?:%22|")(?:access_?token|refresh_?token|id_?token|token|api_?key|password|passwd|pwd|otp|pin|secret|jwt)(?:%22|")(?:\s|%20)*(?::|%3A)(?:\s|%20)*(?:%22|"))(?:(?!%22|").)*/gi;

export const maskSecrets = (s: string) => s.replace(SECRET_PARAMS, "$1***").replace(SECRET_JSON, "$1***");
/** Longest URL kept: what Apache itself accepts (LimitRequestLine, 8190 bytes), so no URL is ever cut. */
export const MAX_PATH = 8190;
export const keepPath = (path: string) => maskSecrets(path).slice(0, MAX_PATH);

export interface AccessLine { vhost: string; ip: string; when: number; tzo: number; method: string; path: string; status: number; bytes: number; tail: string;
  /** the user agent (combined format); null when the log format has none */
  ua?: string | null;
  /** a 401 retried with success soon after (see AuthRetries): the status of that retry. Counted as a success, never listed. */
  retried?: number }

/** Parse one access-log line; null when the line is not in combined / vhost_combined format. */
export function parseAccessLine(line: string): AccessLine | null {
  const m = line.match(LINE);
  if (!m) return null;
  const [, vh, ip, ts, method, path, statusS, bytesS, ua, rest] = m;
  const t = ts.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/);
  let when = Date.now(), tzo = 0;
  if (t) {
    tzo = (+t[8] * 60 + +t[9]) * (t[7] === "+" ? 1 : -1);
    when = Date.UTC(+t[3], MONTHS[t[2]] ?? 0, +t[1], +t[4], +t[5], +t[6]) - tzo * 60000;
  }
  return { vhost: (vh ?? "").replace(/:\d+$/, "").toLowerCase(), ip, when, tzo, method, path, status: Number(statusS), bytes: bytesS === "-" ? 0 : Number(bytesS), tail: rest, ua: ua ?? null };
}

/**
 * 401 answers of a token being renewed: the app gets a 401, refreshes its token and calls the
 * same endpoint again. Such a 401 is not a failed call. Every 401 therefore waits in memory before it is counted: a good answer
 * to the same client (IP + browser) for the same method and endpoint within RETRY_WINDOW_MS marks it as retried (counted as a
 * success, not listed anywhere); otherwise it is counted and listed as the failure it is. Nothing is looked up in the database,
 * and other requests cost nothing while no 401 waits.
 * An app may take longer to renew its token: how long is measured per API (`onGap`), and an accepted longer time is used for it.
 */
const RETRY_WINDOW_MS = 10_000;      // longest time between the 401 and the start of its retry
const RETRY_HOLD_MS = 20_000;        // how long a 401 waits (a request is logged when it ends: the retry may take a while)
const GAP_MS = 300_000;              // a success of the same call up to 5 minutes later is still measured
const MAX_HELD = 5000;               // waiting 401s at most; past that (a 401 storm) they are counted as failed at once
export class AuthRetries<T> {
  private queue: { a: AccessLine; ctx: T; key: string; at: number; done: boolean; window: number }[] = [];
  private byKey = new Map<string, AuthRetries<T>["queue"]>();
  private late = new Map<string, { a: AccessLine; ctx: T }>();   // 401s counted as failed, still measured
  /** `windowOf`: the time this API gives its apps to renew a token (default 10 s). `onGap`: null = a 401, else ms until its success. */
  constructor(private release: (a: AccessLine, ctx: T) => void, private windowOf?: (a: AccessLine, ctx: T) => number, private onGap?: (a: AccessLine, ctx: T, gapMs: number | null) => void) {}

  /** Take one request in log order (`at`: the clock used by `settle`). true = a 401 that waits: `release` gets it later. */
  hold(a: AccessLine, ctx: T, at: number): boolean {
    if (a.status === 401) {
      if (this.queue.length >= MAX_HELD) return false;
      const h = { a, ctx, key: this.keyOf(a), at, done: false, window: this.windowOf?.(a, ctx) ?? RETRY_WINDOW_MS };
      this.onGap?.(a, ctx, null);
      this.queue.push(h);
      (this.byKey.get(h.key) ?? this.byKey.set(h.key, []).get(h.key)!).push(h);
      return true;
    }
    if ((this.byKey.size || this.late.size) && (a.status < 300 || a.status === 304)) {
      const key = this.keyOf(a), list = this.byKey.get(key), old = this.late.get(key);
      if (old) { this.late.delete(key); const gap = a.when - old.a.when; if (gap >= 0 && gap <= GAP_MS) this.onGap?.(old.a, old.ctx, gap); }
      if (list) {
        const left = list.filter((h) => {
          const gap = a.when - h.a.when;
          if (gap < 0 || gap > h.window) return true;
          h.done = true; h.a.retried = a.status;
          this.onGap?.(h.a, h.ctx, gap);
          this.release(h.a, h.ctx);
          return false;
        });
        if (left.length) this.byKey.set(key, left); else this.byKey.delete(key);
      }
    }
    return false;
  }

  /** Count the 401s that waited since `before` or earlier, or were made before `madeBefore` (ms), without a retry. */
  settle(before: number, madeBefore = -Infinity) {
    let n = 0;
    for (; n < this.queue.length; n++) {
      const h = this.queue[n];
      if (h.done) continue;
      if (h.at > before && h.a.when >= madeBefore) break;
      h.done = true;
      const left = (this.byKey.get(h.key) ?? []).filter((x) => x !== h);
      if (left.length) this.byKey.set(h.key, left); else this.byKey.delete(h.key);
      if (this.onGap) {
        for (const [k, x] of this.late) { if (this.late.size < MAX_HELD && x.a.when > h.a.when - GAP_MS) break; this.late.delete(k); }
        this.late.delete(h.key); this.late.set(h.key, { a: h.a, ctx: h.ctx });
      }
      this.release(h.a, h.ctx);
    }
    if (n) this.queue.splice(0, n);
  }

  /** the same call again: an API may put the operation in the query (?op=list), so the plain words of it count too —
   *  not ids, times, tokens or data, which a retry may change */
  private keyOf(a: AccessLine) {
    const i = a.path.indexOf("?");
    const words = i < 0 ? "" : a.path.slice(i + 1, i + 1000).split("&").filter((kv) => /^[\w.-]{1,40}=[A-Za-z_.-]{1,40}$/.test(kv)).join("&");
    return `${a.ip}|${a.method}|${a.vhost}|${normalizeEndpoint(a.path)}|${words}|${a.ua ?? ""}`;
  }
}

/** Count log lines read in log order: `count` gets every request, the 401s once it is known whether they were retried. */
export function withRetries(count: (a: AccessLine) => void) {
  const r = new AuthRetries<null>(count);
  return {
    add(a: AccessLine) { r.settle(a.when - RETRY_HOLD_MS); if (!r.hold(a, null, a.when)) count(a); },
    end() { r.settle(Infinity); },
  };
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
  /** filled only from re-read (backfill) lines, or a late line of a minute already closed: never raises alerts */
  quiet?: boolean;
  /** what of this bucket is already in the database: every write ADDS only what came since (see flush) */
  w?: Written;
  /** the database had no row for this minute when this bucket first wrote it: the row is this bucket's alone */
  fresh?: boolean;
}
interface Written { total: number; ok: number; e4: number; e5: number; empty: number; latSum: number; latN: number; hist: number[]; codes: Map<number, number>; eps: Map<string, EpB> }
interface LogB { total: number; ok: number; e4: number; e5: number; keptFail: number; latMax?: number; latSum?: number; latN?: number }
interface Req { sid: number; ts: number; status: number; method: string; path: string; endpoint: string; ip: string; vhost: string; ms: number | null; bytes: number; tzo: number; logId: number; retried: boolean }
interface Fail { logId: number; ts: number; status: number; method: string; path: string; vhost: string; ip: string; bytes: number; tzo: number }
interface Compiled { svc: Svc; match: (path: string, vhost: string) => boolean }
interface Sink { buckets: Map<string, Bucket>; reqs: Req[]; clients: Map<string, Cl> }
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
  if (a.status >= 500) c.e5++; else if (a.status >= 400 && !a.retried) c.e4++; else c.ok++;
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
  if (a.status >= 500) g.e5++; else if (a.status >= 400 && !a.retried) g.e4++; else g.ok++;
  // Apache %D: the response time in microseconds as the last field of the line
  const last = a.tail.trim().split(/\s+/).pop();
  if (last && /^\d+$/.test(last)) { const ms = Number(last) / 1000; g.latN = (g.latN ?? 0) + 1; g.latSum = (g.latSum ?? 0) + ms; g.latMax = Math.max(g.latMax ?? 0, ms); }
}

/** Calls per address and path group in an hour (access_group_ips): `${logId}|${hour}|${group}|${ip}`. */
type GroupIp = { total: number; failed: number; last: number };
const IPS_PER_GROUP = 300;
const ipCounts = new WeakMap<Map<string, GroupIp>, Map<string, number>>();
function countGroupIp(map: Map<string, GroupIp>, logId: number, a: AccessLine) {
  if (!a.ip) return;
  const hour = Math.floor(a.when / 3600000) * 3600, gk = `${logId}|${hour}|${endpointGroup(a.path)}`;
  let key = `${gk}|${a.ip}`;
  if (!map.has(key)) {
    const counts = ipCounts.get(map) ?? ipCounts.set(map, new Map()).get(map)!, n = counts.get(gk) ?? 0;
    if (n >= IPS_PER_GROUP) key = `${gk}|(other)`; else counts.set(gk, n + 1);
  }
  const c = map.get(key) ?? { total: 0, failed: 0, last: 0 };
  map.set(key, c);
  c.total++;
  if (a.status >= 500 || (a.status >= 400 && !a.retried)) c.failed++;
  c.last = Math.max(c.last, Math.floor(a.when / 1000));
}
function writeGroupIps(map: Map<string, GroupIp>, alive: (logId: number) => boolean) {
  for (const [k, c] of map) {
    const p = k.split("|"), logId = Number(p[0]), hour = Number(p[1]), ip = p[p.length - 1], grp = p.slice(2, -1).join("|");
    if (!alive(logId)) continue;
    run(`INSERT INTO access_group_ips(log_id, hour, grp, ip, total, failed, last_ts) VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT(log_id, hour, grp, ip) DO UPDATE SET total=total+excluded.total, failed=failed+excluded.failed, last_ts=max(last_ts, excluded.last_ts)`,
      [logId, hour, grp, ip, c.total, c.failed, c.last]);
  }
  map.clear();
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
/** A read-back hands over what it counted every so many request rows / minutes / client-hours: memory stays bounded on busy APIs. */
const COMMIT_REQS = 5000, COMMIT_MINUTES = 1440, COMMIT_CLIENTS = 20000;

interface TailEntry {
  stream: RemoteStream | null; services: Compiled[]; logId: number; retry?: NodeJS.Timeout; stopped: boolean;
  /** a start is in progress (connecting / opening the channel): never a second one meanwhile */
  starting?: boolean;
  /** failed or short-lived starts in a row: the wait before the next one grows (15 s … 5 min) */
  fails: number;
  /** size of the file when this tail started: the bytes before are history (read back), the bytes after are counted live */
  startSize?: number | null;
}
/** A live log view watching an access log through its collector (no second tail of the file). */
interface Watcher { line: (l: string) => void; end: () => void }

/** Wait before restarting a tail that ended / failed `fails` times in a row: 15 s, 30 s, 60 s … at most 5 min, ±20 %. */
const retryDelay = (fails: number) => Math.min(300_000, 15_000 * 2 ** Math.max(0, fails - 1)) * (0.8 + Math.random() * 0.4);

/** One `tail -F` per (server, access log file); every line is counted for the whole log and dispatched to the APIs it belongs to. */
class TailerManager {
  private tails = new Map<string, TailEntry>();
  /** live log views of each tailed file (`serverId|path`) */
  private watchers = new Map<string, Set<Watcher>>();
  /** start / reload run one at a time: two at once would start a second tail of the same file */
  private serial: Promise<unknown> = Promise.resolve();
  private failureReads = new Set<number>();   // logs whose recent failures are being read back
  private buckets = new Map<string, Bucket>();   // `${svcId}|${minute}`
  private logBuckets = new Map<string, LogB>(); // `${logId}|${minute}|${vhost}`
  private logKept = new Map<string, number>();
  private groupBuckets = new Map<string, LogB>(); // `${logId}|${minute}|${group}` — whole-log traffic by path group
  private groupIps = new Map<string, GroupIp>();  // calls per address and path group since the last write  // `${logId}|${minute}` → failed requests stored (server level)
  private reqs: Req[] = [];
  private fails: Fail[] = [];
  private clients = new Map<string, Cl>();      // `${svcId or 0}|${logId}|${hour}|${ip}`
  // rate-limit numbers per log, domain and minute (omn/rate.ts) and attacks per log, hour, IP and path (omn/attacks.ts).
  // Made on first use, not when this module loads: those modules import this one, so either may load first.
  private _rates?: RateAcc;
  private _attacks?: AttackAcc;
  private get rates() { return (this._rates ??= new RateAcc()); }
  private get attacks() { return (this._attacks ??= new AttackAcc()); }
  private _web?: WebAcc;
  private get web() { return (this._web ??= new WebAcc()); }
  /** what a web client does this hour that nobody normal does (src/sec/web.ts) */
  webSuspects() { return this.web.suspects(); }
  // normal behaviour of an app that was accepted (ai/behaviour.ts): how long it takes to renew a token (ms, per API), and
  // answers that are part of the app (`${svcId}|${endpoint}|${status}`)
  private renew = new Map<number, number>();
  private expected = new Set<string>();
  // failing calls per place (omn/failures.ts), and the places a person said to ignore
  private _paths?: PathAcc;
  private get paths() { return (this._paths ??= new PathAcc()); }
  private _ignored?: IgnoreList;
  private get ignored() { return (this._ignored ??= new IgnoreList()); }
  loadIgnored() { this.ignored.load(); }
  private gaps = new Map<string, { n: number; s10: number; s30: number; s60: number; s300: number }>();   // `${svcId}|${day}`
  private get holdMs() { return Math.max(RETRY_HOLD_MS, Math.max(0, ...this.renew.values()) + 10_000); }
  loadPatterns() {
    this.ignored.load();
    this.renew.clear(); this.expected.clear();
    for (const p of q<{ service_id: number; kind: string; endpoint: string; status: number; window_s: number }>("SELECT service_id, kind, endpoint, status, window_s FROM app_patterns WHERE state='accepted'")) {
      if (p.kind === "refresh") this.renew.set(p.service_id, Math.min(60, p.window_s) * 1000);
      else this.expected.add(`${p.service_id}|${p.endpoint}|${p.status}`);
    }
  }
  /** A call of an ignored place, in a log that is read back. */
  private leftOut(logId: number, a: AccessLine) { return this.ignored.has(logId) && this.ignored.match(logId, a, normalizeEndpoint(a.path), false); }
  /** An accepted normal answer of this API (e.g. 404 for a record that does not exist)? */
  private isExpected(sid: number, a: AccessLine, ep: string) { return this.expected.size > 0 && a.status >= 400 && a.status < 500 && this.expected.has(`${sid}|${ep}|${a.status}`); }
  private noteGap(services: Compiled[], a: AccessLine, gap: number | null) {
    const day = Math.floor(a.when / 86400000) * 86400;
    for (const { svc, match } of services) {
      if (!match(a.path, a.vhost)) continue;
      const k = `${svc.id}|${day}`, g = this.gaps.get(k) ?? { n: 0, s10: 0, s30: 0, s60: 0, s300: 0 };
      this.gaps.set(k, g);
      if (gap == null) g.n++; else if (gap <= 10_000) g.s10++; else if (gap <= 30_000) g.s30++; else if (gap <= 60_000) g.s60++; else g.s300++;
    }
  }
  private epIds = new Map<string, number>();    // `${svcId}|${endpoint}` → api_endpoints.id
  private retries = new AuthRetries<{ services: Compiled[]; logId: number }>((a, c) => this.record(c.services, c.logId, a),
    (a, c) => { let w = RETRY_WINDOW_MS; if (this.renew.size) for (const s of c.services) { const x = this.renew.get(s.svc.id) ?? 0; if (x > w && s.match(a.path, a.vhost)) w = x; } return w; },
    (a, c, gap) => this.noteGap(c.services, a, gap));   // 401s waiting for their retry
  private closedMin = Math.floor(Date.now() / 60000) * 60;   // minutes before this one are closed: written and judged
  private flushTimer: NodeJS.Timeout | null = null;
  private backfillRuns = new Map<number, Promise<void>>();   // the read-back queue of each API
  private generation = new Map<number, number>();            // bumped by purge()
  private checked = new Set<number>();                       // APIs whose stored data was checked since start-up
  private progress = new Map<number, { lines: number; files: number; startedAt: number }>();   // read-backs running

  constructor() { retentionHooks.push(() => this.epIds.clear()); }

  /** Run one start / reload after the others. */
  private queue<T>(job: () => Promise<T>): Promise<T> {
    const run = this.serial.then(job, job);
    this.serial = run.catch(() => undefined);
    return run;
  }

  /** Start a tail for every access log of the enabled APIs (one per server and file, shared by the APIs logging to it). */
  startAll() { return this.queue(() => this.sync()); }

  /** Make the running tails match the API settings: a tail per (server, access log) — one already running keeps running
   *  (its APIs updated), one no API needs any more is stopped, a missing one is started. `skip`: APIs the caller reads back itself. */
  private async sync(skip: Set<number> = new Set()) {
    this.loadPatterns();
    const svcs = q<Svc>("SELECT * FROM omn_services WHERE enabled AND NOT deleting AND server_id IS NOT NULL AND server_id NOT IN (SELECT id FROM servers WHERE deleting)");
    // Once after start-up, before any tail runs, each API's stored data is checked: data that does not add up (left by an
    // older version, or a read-back cut short) is deleted and collected again from the API's whole log history.
    const plan: number[] = [];
    for (const s of svcs) {
      if (this.checked.has(s.id)) continue;
      this.checked.add(s.id);
      if (skip.has(s.id) || !BACKFILL_LINES) continue;
      const why = this.incomplete(s.id);
      if (!why) continue;
      console.log(`[tailer] API ${s.id} "${s.name}": ${why} — collecting it again from its log files`);
      this.purge(s.id);
      plan.push(s.id);
    }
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
    for (const [k, t] of [...this.tails]) if (!groups.has(k)) this.stopTail(k, t);
    for (const [k, list] of groups) await this.startTail(k, list);
    payloadTails.sync(svcs);
    for (const id of plan) void this.backfill(id, since).catch((e) => console.error("tailer backfill", e));
    this.flushTimer ??= setInterval(() => void this.flush().catch((e) => console.error("tailer flush", e)), 15000);
  }

  /** Why an API's stored data does not add up, or null. Counts, request rows and client IPs come from the same log lines:
   *  every kept request and every client hour belongs to a counted minute, and a minute with failures keeps its failed calls. */
  private incomplete(id: number): string | null {
    const has = (sql: string) => !!one(sql, [id]);
    if (!has("SELECT 1 AS x FROM api_stats WHERE service_id=$1 LIMIT 1")) return "nothing collected yet";
    if (has(`SELECT 1 AS x FROM api_requests r WHERE r.service_id=$1
             AND NOT EXISTS (SELECT 1 FROM api_stats s WHERE s.service_id = r.service_id AND s.bucket = (r.ts / 60) * 60) LIMIT 1`))
      return "requests kept for minutes that have no counts";
    if (has(`SELECT 1 AS x FROM api_stats s WHERE s.service_id=$1
             AND (SELECT count(*) FROM api_requests r WHERE r.service_id = s.service_id AND r.ts >= s.bucket AND r.ts < s.bucket + 60) > s.total LIMIT 1`))
      return "more requests kept than counted";
    // client IPs are counted per hour from the same lines (one transaction): an hour's IP total equals its counted requests
    if (has(`SELECT 1 AS x FROM (SELECT hour, sum(total) AS t FROM client_stats WHERE service_id=$1 GROUP BY hour) h
             WHERE h.t <> (SELECT coalesce(sum(s.total), 0) FROM api_stats s WHERE s.service_id=$1 AND s.bucket >= h.hour AND s.bucket < h.hour + 3600) LIMIT 1`))
      return "client IPs that do not add up to the counts of their hour";
    if (KEEP_FAILED_PER_MIN > 0 && has(`SELECT 1 AS x FROM api_stats s WHERE s.service_id=$1 AND s.err_4xx + s.err_5xx > 0
             AND NOT EXISTS (SELECT 1 FROM api_requests r WHERE r.service_id = s.service_id AND r.ts >= s.bucket AND r.ts < s.bucket + 60 AND r.status >= 400) LIMIT 1`))
      return "failed calls counted but not kept";
    if (has(`SELECT 1 AS x FROM api_stats s WHERE s.service_id=$1 AND s.total > 0
             AND NOT EXISTS (SELECT 1 FROM client_stats c WHERE c.service_id = s.service_id AND c.hour = (s.bucket / 3600) * 3600) LIMIT 1`))
      return "counts without client IPs";
    return null;
  }

  /** Restart every tail with the current API settings. `resetIds`: APIs collected again ("Re-read logs", or their log files /
   *  endpoint filter changed): everything collected for them is deleted, their whole log history is read back now, new lines as they come. */
  reload(resetIds: number[] = []) { return this.queue(() => this.doReload(resetIds)); }

  private async doReload(resetIds: number[]) {
    this.retries.settle(Infinity);   // a 401 still waiting was logged before the new start of its tail: the read-back counts it
    await this.flush();
    // The tails of the APIs collected again start over: their start position is where the read-back of the history ends.
    // Every other tail keeps running — no restart, nothing new on the server.
    const reset = new Set(resetIds);
    for (const [k, t] of [...this.tails]) if (t.services.some((c) => reset.has(c.svc.id))) this.stopTail(k, t, false);
    for (const id of resetIds) this.purge(id);
    const since = Date.now();
    // these APIs are read back right below: the start-up check must not start a second read for them
    await this.sync(reset);
    for (const id of resetIds) void this.backfill(id, since).catch((e) => console.error("tailer backfill", e));
  }

  /** Stop one tail (on the server too: see Transport.stream). `final`: its file is no longer tailed — live views of it end. */
  private stopTail(key: string, t: TailEntry, final = true) {
    t.stopped = true;
    if (t.retry) clearTimeout(t.retry);
    t.retry = undefined;
    t.stream?.kill();
    t.stream = null;
    if (this.tails.get(key) === t) this.tails.delete(key);
    if (final) { for (const w of this.watchers.get(key) ?? []) w.end(); this.watchers.delete(key); }
  }

  /** Follow the lines of a tailed access log (a live log view): null when the file has no tail. Returns the unsubscribe. */
  watch(serverId: number, path: string, w: Watcher): (() => void) | null {
    const key = `${serverId}|${path}`;
    if (!this.tails.has(key)) return null;
    const set = this.watchers.get(key) ?? this.watchers.set(key, new Set()).get(key)!;
    set.add(w);
    return () => { set.delete(w); if (!set.size && this.watchers.get(key) === set) this.watchers.delete(key); };
  }

  /** Resolves when the read-backs queued for an API so far are done. */
  whenIdle(serviceId: number): Promise<void> {
    return (this.backfillRuns.get(serviceId) ?? Promise.resolve()).catch(() => undefined);
  }

  /** The log-history read running for an API (requests counted so far, files), or null. */
  collecting(serviceId: number) {
    const p = this.progress.get(serviceId);
    return p ? { ...p } : this.backfillRuns.has(serviceId) ? { lines: 0, files: 0, startedAt: Date.now() } : null;
  }

  /** Forget all collected data of one API (database rows + what is still in memory). */
  purge(serviceId: number) {
    // a read-back still running for this API belongs to the data being deleted: it stops and drops its lines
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

  /** Read the API's whole log history once (see readBackInto). One read-back per API at a time: a second one waits for the first. */
  backfill(serviceId: number, before: number): Promise<void> {
    const prev = this.backfillRuns.get(serviceId) ?? Promise.resolve();
    const job = prev.catch(() => undefined).then(() => this.readBackInto(serviceId, before));
    this.backfillRuns.set(serviceId, job);
    job.catch(() => undefined).finally(() => { if (this.backfillRuns.get(serviceId) === job) this.backfillRuns.delete(serviceId); });
    return job;
  }

  /** Count an API's whole log history once: every rotation of its access logs written within the retention period
   *  (x.log.N.gz … x.log.1), then the live file up to where its tail started — the tail counts the rest, so each line is
   *  counted exactly once. Handed to the writer in parts as it goes; every write adds to its minute / hour. */
  private async readBackInto(serviceId: number, before: number) {
    const s = one<Svc>("SELECT * FROM omn_services WHERE id=$1 AND enabled AND server_id IS NOT NULL", [serviceId]);
    if (!s || !BACKFILL_LINES) return;
    const gen = this.generation.get(serviceId) ?? 0;
    const stale = () => (this.generation.get(serviceId) ?? 0) !== gen;   // the API's data was deleted meanwhile
    const prog = { lines: 0, files: 0, startedAt: Date.now() };
    this.progress.set(serviceId, prog);
    const cutoff = Date.now() - config.retentionDays * 86400000;   // older lines would be deleted by retention anyway
    const match = apiMatcher(s);
    const sink: Sink = { buckets: new Map(), reqs: [], clients: new Map() };
    const commit = () => {
      if (stale()) return;
      for (const [k, b] of sink.buckets) {
        const cur = this.buckets.get(k);
        if (cur) mergeBucket(cur, b); else { b.quiet = true; this.buckets.set(k, b); }   // past minutes never raise alerts
      }
      sink.buckets.clear();
      for (const r of sink.reqs) this.reqs.push(r);
      sink.reqs = [];
      mergeClients(this.clients, sink.clients);
      sink.clients.clear();
      void this.flush().catch((e) => console.error("tailer flush", e));
    };
    try {
      const grep = fixedText(s.path_regex);
      for (const f of logFilesOf(s).filter((x) => x.type === "access")) {
        if (stale()) return;
        const logId = logSourceId(s.server_id, f.path);
        const size = await this.startSizeOf(`${s.server_id}|${f.path}`);
        prog.files++;
        const lines = withRetries((a) => {
          this.count(sink, s, a, logId);
          if (sink.reqs.length >= COMMIT_REQS || sink.buckets.size >= COMMIT_MINUTES || sink.clients.size >= COMMIT_CLIENTS) commit();
        });
        await readHistory(s.server_id, f.path, { size, maxAgeMin: config.retentionDays * 1440 + 60, grep }, (l) => {
          const a = parseAccessLine(l);
          if (!a || a.when < cutoff || !match(a.path, a.vhost) || this.leftOut(logId, a)) return;
          // the tail's start position unknown (not connected): the lines logged before the moment it started
          if (size == null && a.when >= before) return;
          prog.lines++;
          lines.add(a);
        }, stale);
        lines.end();
      }
      if (stale()) return;
      commit();
      await this.flush();
      console.log(`[tailer] API ${serviceId} "${s.name}": log history read — ${prog.lines} requests from ${prog.files} access log(s) in ${Math.round((Date.now() - prog.startedAt) / 1000)} s`);
    } finally {
      if (this.progress.get(serviceId) === prog) this.progress.delete(serviceId);
    }
  }

  /** Byte size of a log file when its live tail started (waits up to 10 s for a tail that is starting); null = not tailed. */
  private async startSizeOf(key: string): Promise<number | null> {
    for (let i = 0; i < 100; i++) {
      const t = this.tails.get(key);
      if (!t || t.stopped || (t.retry && !t.starting)) return null;
      if (t.startSize != null) return t.startSize;
      await new Promise((r) => setTimeout(r, 100));
    }
    return null;
  }

  /** First time a log is watched: read its recent failed requests back (the web-server view would start empty otherwise). */
  private async backfillFailures(serverId: number, path: string, logId: number, before: number) {
    if (!BACKFILL_LINES || this.failureReads.has(logId)) return;   // one read at a time per log
    this.failureReads.add(logId);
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
      const groupIps = one("SELECT 1 AS x FROM access_group_ips WHERE log_id=$1 LIMIT 1", [logId]) ? null : new Map<string, GroupIp>();
      const clients = new Map<string, Cl>();
      const rates = one("SELECT 1 AS x FROM rate_stats WHERE log_id=$1 LIMIT 1", [logId]) ? null : new RateAcc();
      const attacks = one("SELECT 1 AS x FROM attack_hits WHERE log_id=$1 LIMIT 1", [logId]) ? null : new AttackAcc();
      const lines = withRetries((a) => {
        if (this.leftOut(logId, a)) return;
        const minute = Math.floor(a.when / 60000) * 60;
        if (minute < liveFrom && !stored.has(minute)) {
          const k = `${minute}|${a.vhost}`;
          const t = traffic.get(k) ?? { total: 0, ok: 0, e4: 0, e5: 0, keptFail: 0 };
          traffic.set(k, t);
          t.total++;
          if (a.status >= 500) t.e5++; else if (a.status >= 400 && !a.retried) t.e4++; else t.ok++;
        }
        if (minute < liveFrom && !groupStored.has(minute)) countGroup(groups, logId, minute, a);
        if (groupIps && minute < liveFrom) countGroupIp(groupIps, logId, a);
        if (rates && minute < liveFrom) rates.add(logId, a);
        if (attacks && minute < liveFrom) attacks.add(logId, a);
        if (needClients) countClient(clients, 0, logId, a, normalizeEndpoint(a.path));
        if (a.status < 400 || a.retried || !needFails) return;
        const fm = Math.floor(a.when / 60000);
        const n = kept.get(fm) ?? 0;
        if (n >= KEEP_FAILED_PER_MIN) return;
        kept.set(fm, n + 1);
        out.push({ logId, ts: Math.floor(a.when / 1000), status: a.status, method: a.method, path: keepPath(a.path), vhost: a.vhost, ip: a.ip, bytes: a.bytes, tzo: a.tzo });
      });
      await readBack(serverId, path, (l) => {
        const a = parseAccessLine(l);
        if (a && a.when < before) lines.add(a);
      });
      lines.end();
      this.fails.push(...out);
      mergeClients(this.clients, clients);
      tx(() => {
        if (!one("SELECT 1 AS x FROM log_sources l JOIN servers s ON s.id=l.server_id WHERE l.id=$1 AND NOT s.deleting", [logId])) return;   // its server was deleted while the log was read
        for (const [k, g] of groups) {
          const [, minute] = k.split("|").map(Number), grp = k.split("|").slice(2).join("|");
          run(`INSERT INTO access_group_stats(log_id, bucket, grp, total, ok, err_4xx, err_5xx, lat_max, lat_sum, lat_n) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
               ON CONFLICT(log_id, bucket, grp) DO UPDATE SET total=total+excluded.total, ok=ok+excluded.ok, err_4xx=err_4xx+excluded.err_4xx, err_5xx=err_5xx+excluded.err_5xx,
                 lat_max=max(COALESCE(lat_max, 0), COALESCE(excluded.lat_max, 0)), lat_sum=lat_sum+excluded.lat_sum, lat_n=lat_n+excluded.lat_n`,
            [logId, minute, grp, g.total, g.ok, g.e4, g.e5, g.latN ? Math.round(g.latMax ?? 0) : null, Math.round(g.latSum ?? 0), g.latN ?? 0]);
        }
        if (attacks) writeAttacks(attacks.take());   // history: no alerts
        if (groupIps) writeGroupIps(groupIps, () => true);
        for (const [k, t] of traffic) {
          const minute = Number(k.split("|")[0]), vhost = k.slice(k.indexOf("|") + 1);
          run(`INSERT INTO access_log_stats(log_id, bucket, vhost, total, ok, err_4xx, err_5xx) VALUES ($1,$2,$3,$4,$5,$6,$7)
               ON CONFLICT(log_id, bucket, vhost) DO UPDATE SET total=total+excluded.total, ok=ok+excluded.ok, err_4xx=err_4xx+excluded.err_4xx, err_5xx=err_5xx+excluded.err_5xx`,
            [logId, minute, vhost, t.total, t.ok, t.e4, t.e5]);
        }
      });
      await this.flush();
      // after the flush: the scanners are judged on the hourly client counts just written; never over a live minute
      if (rates?.size) { const rows = rates.take(); tx(() => writeRates(rows, false)); }
    } finally { this.failureReads.delete(logId); }
  }

  /** Start the tail of one (server, access log) unless it runs or is starting: ONE tail per file, whatever calls this. */
  private async startTail(key: string, services: Compiled[]) {
    const [serverId, path] = [Number(key.split("|")[0]), key.slice(key.indexOf("|") + 1)];
    let entry = this.tails.get(key);
    if (!entry) { entry = { stream: null, services, logId: logSourceId(serverId, path), stopped: false, fails: 0 }; this.tails.set(key, entry); }
    entry.services = services;
    if (entry.stream || entry.starting) return;
    const e = entry;
    if (e.retry) { clearTimeout(e.retry); e.retry = undefined; }
    e.starting = true;
    e.startSize = null;
    // this entry is stopped or replaced meanwhile (reload, API / server deleted): whatever it started must end at once
    const gone = () => e.stopped || this.tails.get(key) !== e;
    const again = () => {
      if (gone() || e.retry) return;
      e.fails++;
      e.retry = setTimeout(() => { e.retry = undefined; if (!gone()) void this.startTail(key, e.services); }, retryDelay(e.fails));
    };
    try {
      const stream = await manager.logStream(serverId, (t) => liveTailSpec(t, path));
      if (!stream) return again();
      if (gone()) { stream.kill(); return; }
      e.stream = stream;
      const startedAt = Date.now();
      stream.on("line", (l: string) => {
        // first line: the file's size where the tail starts (everything before it is history, read back once)
        if (e.startSize == null && l.startsWith("@@START ")) { e.startSize = Number(l.slice(8)) || 0; return; }
        this.onLine(e.services, e.logId, l);
        const ws = this.watchers.get(key);
        if (ws) for (const w of ws) w.line(l);
      });
      stream.on("close", () => {
        if (e.stream === stream) e.stream = null;
        if (Date.now() - startedAt > 120_000) e.fails = 0;   // it ran fine for a while: the next restart is a quick one
        again();
      });
      if (!one("SELECT 1 AS x FROM access_failures WHERE log_id=$1 LIMIT 1", [e.logId]) || !one("SELECT 1 AS x FROM client_stats WHERE service_id=0 AND log_id=$1 LIMIT 1", [e.logId])
        || !one("SELECT 1 AS x FROM access_group_stats WHERE log_id=$1 LIMIT 1", [e.logId]) || !one("SELECT 1 AS x FROM rate_stats WHERE log_id=$1 LIMIT 1", [e.logId])
        || !one("SELECT 1 AS x FROM access_group_ips WHERE log_id=$1 LIMIT 1", [e.logId]))
        void this.backfillFailures(serverId, path, e.logId, Date.now()).catch(() => undefined);
    } catch {
      again();
    } finally {
      e.starting = false;
    }
  }

  private onLine(services: Compiled[], logId: number, line: string) {
    const a = parseAccessLine(line);
    // a 401 waits a moment for its retry (see AuthRetries); every other request is counted at once
    if (a && !this.retries.hold(a, { services, logId }, Date.now())) this.record(services, logId, a);
  }

  /** Count one request: for its whole log, and for the APIs it belongs to. */
  private record(services: Compiled[], logId: number, a: AccessLine) {
    // a place that is switched off on purpose: its failing calls count nowhere, only for the traffic and attack numbers
    if (this.ignored.has(logId) && this.ignored.match(logId, a, normalizeEndpoint(a.path))) {
      const quiet = { ...a, retried: a.status };
      this.rates.add(logId, quiet);
      this.web.add(logId, quiet, this.attacks.add(logId, a));
      return;
    }
    const raw = a;
    if (this.expected.size && a.status >= 400 && !a.retried) {
      const ep = normalizeEndpoint(a.path);
      if (services.some((s) => this.isExpected(s.svc.id, a, ep) && s.match(a.path, a.vhost))) a = { ...a, retried: a.status };
    }
    const minute = Math.floor(a.when / 60000) * 60;   // unix seconds
    // whole-log traffic (server level, all virtual hosts)
    const lk = `${logId}|${minute}|${a.vhost}`;
    const lb = this.logBuckets.get(lk) ?? { total: 0, ok: 0, e4: 0, e5: 0, keptFail: 0 };
    this.logBuckets.set(lk, lb);
    lb.total++;
    if (a.status >= 500) lb.e5++; else if (a.status >= 400 && !a.retried) lb.e4++; else lb.ok++;
    countGroup(this.groupBuckets, logId, minute, a);
    countGroupIp(this.groupIps, logId, a);
    this.rates.add(logId, a);
    const attack = this.attacks.add(logId, a);
    this.web.add(logId, a, attack);
    if (!attack) this.paths.add(logId, a, normalizeEndpoint(a.path));
    // every failed request of the log (any site, any URL) for the web-server view — bounded per log per minute
    if (a.status >= 400 && !a.retried) {
      const kk = `${logId}|${minute}`, kept = this.logKept.get(kk) ?? 0;
      if (kept < KEEP_FAILED_PER_MIN) {
        this.logKept.set(kk, kept + 1);
        this.fails.push({ logId, ts: Math.floor(a.when / 1000), status: a.status, method: a.method, path: keepPath(a.path), vhost: a.vhost, ip: a.ip, bytes: a.bytes, tzo: a.tzo });
      }
    }
    // the APIs: only requests matching their endpoints / virtual host
    countClient(this.clients, 0, logId, a, normalizeEndpoint(a.path));
    for (const { svc: s, match } of services) if (match(a.path, a.vhost)) this.count({ buckets: this.buckets, reqs: this.reqs, clients: this.clients }, s, raw, logId);
  }

  /** Count one request for one API into a bucket set. */
  private count(sink: Sink, s: Svc, a: AccessLine, logId: number) {
    if (!a.retried && this.expected.size && this.isExpected(s.id, a, normalizeEndpoint(a.path))) a = { ...a, retried: a.status };
    const minute = Math.floor(a.when / 60000) * 60;
    const lastNum = a.tail.trim().split(/\s+/).pop();
    let ms: number | null = null;
    if (lastNum && /^\d+(\.\d+)?$/.test(lastNum)) {
      const v = Number(lastNum);
      ms = s.latency_unit === "s" ? v * 1000 : s.latency_unit === "ms" ? v : v / 1000;
    }
    const bk = `${s.id}|${minute}`;
    let b = sink.buckets.get(bk);
    if (!b) {
      b = newBucket(); sink.buckets.set(bk, b);
      // a line of a minute already closed and written (a slow request is logged when it ends): it adds to that minute,
      // but never raises an alert on its own
      if (sink.buckets === this.buckets && minute < this.closedMin) b.quiet = true;
    }
    b.total++;
    const code = a.retried ?? a.status;   // the answer the client ended up with
    b.codes.set(code, (b.codes.get(code) ?? 0) + 1);
    let failed = true;
    const empty = a.status === 200 && s.empty_200_bytes > 0 && a.bytes < s.empty_200_bytes;
    if (a.status >= 500) b.e5++;
    else if (a.status >= 400 && !a.retried) b.e4++;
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
    if (a.status >= 500) e.e5++; else if (a.status >= 400 && !a.retried) e.e4++; else if (empty) e.empty++; else e.ok++;
    if (ms !== null) { e.latSum += ms; e.latN++; e.max = Math.max(e.max, ms); }

    countClient(sink.clients, s.id, logId, a, ep);
    // a 401 retried with success is not worth a row: the retry that worked is the call
    const keep = !a.retried && (failed ? b.keptFail < KEEP_FAILED_PER_MIN : b.keptOk < KEEP_OK_PER_MIN);
    if (keep) {
      if (failed) b.keptFail++; else b.keptOk++;
      sink.reqs.push({ sid: s.id, ts: Math.floor(a.when / 1000), status: a.status, method: a.method.slice(0, 16), path: keepPath(a.path),
        endpoint: ep, ip: a.ip, vhost: a.vhost, ms, bytes: a.bytes, tzo: a.tzo, logId, retried: !!a.retried });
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

  /** Add what a bucket counted since its last write to its minute's rows. A minute can be written in several parts — the live
   *  tail, a late line of a slow request, a second access log, the history read back — and every part ADDS to it, so no write
   *  ever replaces counts another one made (request rows and client IPs are added the same way). Runs inside flush's transaction. */
  private writeBucket(sid: number, minute: number, b: Bucket, p95: number | null) {
    const w = b.w ?? { total: 0, ok: 0, e4: 0, e5: 0, empty: 0, latSum: 0, latN: 0, hist: emptyHist(), codes: new Map<number, number>(), eps: new Map<string, EpB>() };
    // the row is this bucket's alone (its exact 95th percentile from the samples), or shared (from the merged histogram)
    b.fresh ??= !one("SELECT 1 AS x FROM api_stats WHERE service_id=$1 AND bucket=$2", [sid, minute]);
    const dN = b.latN - w.latN, dSum = b.latSum - w.latSum;
    const maxOf = (col: string) => `CASE WHEN excluded.${col} IS NULL THEN ${col} WHEN ${col} IS NULL THEN excluded.${col} ELSE max(${col}, excluded.${col}) END`;
    run(`INSERT INTO api_stats(service_id, bucket, total, ok, err_4xx, err_5xx, empty_200, avg_ms, p95_ms, max_ms, lat_n, lat_sum, hist)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
         ON CONFLICT(service_id, bucket) DO UPDATE SET total=total+excluded.total, ok=ok+excluded.ok, err_4xx=err_4xx+excluded.err_4xx,
           err_5xx=err_5xx+excluded.err_5xx, empty_200=empty_200+excluded.empty_200, lat_n=lat_n+excluded.lat_n, lat_sum=lat_sum+excluded.lat_sum,
           avg_ms=CASE WHEN lat_n+excluded.lat_n > 0 THEN round((lat_sum+excluded.lat_sum) / (lat_n+excluded.lat_n)) END,
           max_ms=${maxOf("max_ms")}, hist=hist_add(hist, excluded.hist),
           p95_ms=CASE WHEN $14 THEN excluded.p95_ms ELSE hist_p95(hist_add(hist, excluded.hist), ${maxOf("max_ms")}) END`,
      [sid, minute, b.total - w.total, b.ok - w.ok, b.e4 - w.e4, b.e5 - w.e5, b.empty - w.empty, dN ? Math.round(dSum / dN) : null,
       p95 == null ? null : Math.round(p95), b.latN ? Math.round(b.max) : null, dN, dSum, dN ? JSON.stringify(b.hist.map((n, i) => n - (w.hist[i] ?? 0))) : null, b.fresh ? 1 : 0]);
    for (const [status, n] of b.codes) {
      const d = n - (w.codes.get(status) ?? 0);
      if (d > 0) run(`INSERT INTO api_status_counts(service_id, bucket, status, n) VALUES ($1,$2,$3,$4) ON CONFLICT(service_id, bucket, status) DO UPDATE SET n=n+excluded.n`, [sid, minute, status, d]);
    }
    for (const [ep, e] of b.eps) {
      const x = w.eps.get(ep) ?? { total: 0, ok: 0, e4: 0, e5: 0, empty: 0, latSum: 0, latN: 0, max: 0 };
      if (e.total <= x.total) continue;
      run(`INSERT INTO api_endpoint_stats(service_id, bucket, ep_id, total, ok, err_4xx, err_5xx, empty_200, lat_sum, lat_n, max_ms)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
           ON CONFLICT(service_id, bucket, ep_id) DO UPDATE SET total=total+excluded.total, ok=ok+excluded.ok, err_4xx=err_4xx+excluded.err_4xx,
             err_5xx=err_5xx+excluded.err_5xx, empty_200=empty_200+excluded.empty_200, lat_sum=lat_sum+excluded.lat_sum, lat_n=lat_n+excluded.lat_n,
             max_ms=${maxOf("max_ms")}`,
        [sid, minute, this.epId(sid, ep), e.total - x.total, e.ok - x.ok, e.e4 - x.e4, e.e5 - x.e5, e.empty - x.empty,
         Math.round(e.latSum) - Math.round(x.latSum), e.latN - x.latN, e.latN ? Math.round(e.max) : null]);
    }
    b.w = { total: b.total, ok: b.ok, e4: b.e4, e5: b.e5, empty: b.empty, latSum: b.latSum, latN: b.latN, hist: [...b.hist], codes: new Map(b.codes),
      eps: new Map([...b.eps].map(([k, e]) => [k, { ...e }])) };
  }

  /** Every 15 s: write what the open minute buckets counted since and insert request rows — all in ONE transaction. */
  /** Write the open buckets now (hard refresh from the dashboard). */
  flushNow() { return this.flush(); }

  private async flush() {
    // an API or a server can be deleted while its numbers wait here: those are dropped, never written (foreign keys)
    const seen = new Map<string, boolean>();
    const memo = (k: string, f: () => boolean) => { let v = seen.get(k); if (v === undefined) { v = f(); seen.set(k, v); } return v; };
    const logAlive = (id: number) => memo(`l${id}`, () => !!one("SELECT 1 AS x FROM log_sources l JOIN servers s ON s.id=l.server_id WHERE l.id=$1 AND NOT s.deleting", [id]));
    const svcAlive = (id: number) => memo(`s${id}`, () => !!one("SELECT 1 AS x FROM omn_services WHERE id=$1 AND NOT deleting", [id]));
    // a minute closes RETRY_HOLD_MS after its end, once the 401s of it that waited for a retry are counted
    const nowMin = Math.floor((Date.now() - this.holdMs) / 60000) * 60;
    this.retries.settle(Date.now() - this.holdMs, nowMin * 1000);
    this.closedMin = Math.max(this.closedMin, nowMin);
    const svcInfo = new Map<number, Svc>();
    for (const t of this.tails.values()) for (const c of t.services) svcInfo.set(c.svc.id, c.svc);
    const closed: { svc: Svc; b: Bucket; p95: number | null; minute: number }[] = [];
    const live: unknown[] = [];
    const reqs = this.reqs, fails = this.fails, attacks = this.attacks.take();
    this.reqs = [];
    this.fails = [];

    tx(() => {
      for (const [k, b] of this.buckets) {
        const sid = Number(k.split("|")[0]), minute = Number(k.split("|")[1]);
        if (!svcAlive(sid)) { this.buckets.delete(k); continue; }   // API deleted meanwhile
        const sorted = [...b.lat].sort((a, c) => a - c);
        const p95 = sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] : null;
        const avg = b.latN ? b.latSum / b.latN : null;
        if (b.total > (b.w?.total ?? 0)) this.writeBucket(sid, minute, b, p95);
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
        if (!logAlive(logId)) { this.logBuckets.delete(k); continue; }   // its server was deleted meanwhile
        run(`INSERT INTO access_log_stats(log_id, bucket, vhost, total, ok, err_4xx, err_5xx) VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT(log_id, bucket, vhost) DO UPDATE SET total=excluded.total, ok=excluded.ok, err_4xx=excluded.err_4xx, err_5xx=excluded.err_5xx`,
          [logId, minute, vhost, b.total, b.ok, b.e4, b.e5]);
        if (minute < nowMin) this.logBuckets.delete(k);
      }
      for (const [k, b] of this.groupBuckets) {
        const [logId, minute] = k.split("|").map(Number);
        const grp = k.split("|").slice(2).join("|");
        if (!logAlive(logId)) { this.groupBuckets.delete(k); continue; }
        run(`INSERT INTO access_group_stats(log_id, bucket, grp, total, ok, err_4xx, err_5xx, lat_max, lat_sum, lat_n) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             ON CONFLICT(log_id, bucket, grp) DO UPDATE SET total=excluded.total, ok=excluded.ok, err_4xx=excluded.err_4xx, err_5xx=excluded.err_5xx,
               lat_max=excluded.lat_max, lat_sum=excluded.lat_sum, lat_n=excluded.lat_n`,
          [logId, minute, grp, b.total, b.ok, b.e4, b.e5, b.latN ? Math.round(b.latMax ?? 0) : null, Math.round(b.latSum ?? 0), b.latN ?? 0]);
        if (minute < nowMin) this.groupBuckets.delete(k);
      }
      writeGroupIps(this.groupIps, logAlive);
      for (const k of [...this.logKept.keys()]) if (Number(k.split("|")[1]) < nowMin - 120) this.logKept.delete(k);
      for (const r of reqs) {
        if (!svcAlive(r.sid)) continue;
        const epId = this.epId(r.sid, r.endpoint);
        run(`INSERT OR IGNORE INTO api_requests(service_id, ts, seq, status, method, ep_id, path, client_ip, vhost, duration_ms, bytes, tzo, log_id, retried)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
          [r.sid, r.ts, (seq = (seq + 1) % 1_000_000_000), r.status, methodCode(r.method), epId, r.path === r.endpoint ? null : r.path, r.ip, r.vhost || null,
           r.ms == null ? null : Math.round(r.ms), r.bytes, r.tzo, r.logId, r.retried ? 1 : 0]);
      }
      const nowHour = Math.floor(Date.now() / 3600000) * 3600;
      for (const [k, c] of this.clients) {
        const [sid, logId, hour] = k.split("|").map(Number), ip = k.split("|").slice(3).join("|");
        const d = { total: c.total - c.ft, ok: c.ok - c.fok, e4: c.e4 - c.f4, e5: c.e5 - c.f5 };
        if (d.total > 0 && (sid === 0 ? logAlive(logId) : svcAlive(sid))) {
          run(`INSERT INTO client_stats(service_id, log_id, hour, ip, total, ok, err_4xx, err_5xx, paths, first_ts, last_ts) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
               ON CONFLICT(service_id, log_id, hour, ip) DO UPDATE SET total=total+excluded.total, ok=ok+excluded.ok, err_4xx=err_4xx+excluded.err_4xx,
                 err_5xx=err_5xx+excluded.err_5xx, paths=max(paths, excluded.paths), first_ts=min(first_ts, excluded.first_ts), last_ts=max(last_ts, excluded.last_ts)`,
            [sid, logId, hour, ip, d.total, d.ok, d.e4, d.e5, c.eps.size, c.first, c.last]);
          c.ft = c.total; c.fok = c.ok; c.f4 = c.e4; c.f5 = c.e5;
        }
        if (hour < nowHour) this.clients.delete(k);
      }
      // a minute is written once the next one is over too (late lines); scanners judged on the client counts above
      writeRates(this.rates.take(nowMin - 60), true);
      writeAttacks(attacks.filter((h) => logAlive(h.logId)));
      this.web.write(logAlive);
      this.paths.write(logAlive);
      this.ignored.write();
      for (const [k, g] of this.gaps) {
        const [sid, day] = k.split("|").map(Number);
        if (svcAlive(sid)) run(`INSERT INTO retry_gaps(service_id, day, n401, s10, s30, s60, s300) VALUES ($1,$2,$3,$4,$5,$6,$7)
          ON CONFLICT(service_id, day) DO UPDATE SET n401=n401+excluded.n401, s10=s10+excluded.s10, s30=s30+excluded.s30, s60=s60+excluded.s60, s300=s300+excluded.s300`, [sid, day, g.n, g.s10, g.s30, g.s60, g.s300]);
      }
      this.gaps.clear();
      for (const f of fails) if (logAlive(f.logId))
        run(`INSERT OR IGNORE INTO access_failures(log_id, ts, seq, status, method, path, vhost, client_ip, bytes, tzo) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
          [f.logId, f.ts, (seq = (seq + 1) % 1_000_000_000), f.status, methodCode(f.method), f.path, f.vhost || null, f.ip, f.bytes, f.tzo]);
    });

    for (const l of live) hub.broadcast("api:stats", l);
    await alertAttacks(attacks.filter((h) => logAlive(h.logId)), this.attacks.recent()).catch(() => { /* an alert failing never stops the counts */ });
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

/** `tail -F` of an access log from its current end, printing the file's size first ("@@START <bytes>"): the bytes before
 *  that are the log's history (read back once by readHistory), the bytes after it are counted live — no line twice, none lost. */
function liveTailSpec(t: Transport, path: string): { cmd: string; sudo: boolean } {
  const p = shQuote(path);
  const inner = `S=$(stat -c %s ${p} 2>/dev/null || echo 0); echo "@@START $S"; exec tail -c +$((S + 1)) -F ${p}`;
  if (t.auth.sudoMode === "password") return { cmd: `sh -c ${shQuote(inner)}`, sudo: true };
  return { cmd: `if [ -r ${p} ]; then ${inner}; else exec sudo -n sh -c ${shQuote(inner)}; fi`, sudo: false };
}

/** The last `n` lines of a log file, read once (no follow): the history shown when a live view opens on a tailed file. */
export function recentLines(serverId: number, path: string, n: number): Promise<RemoteStream | null> {
  return manager.logStream(serverId, (t) => readSpec(t, path, `tail -n ${Math.max(0, Math.floor(n))} -- ${shQuote(path)}`));
}

/** A one-off shell command reading a (possibly root-only) log file, with this server's sudo setting. */
function readSpec(t: Transport, path: string, inner: string): { cmd: string; sudo: boolean } {
  if (t.auth.sudoMode === "password") return { cmd: `sh -c ${shQuote(inner)}`, sudo: true };
  return { cmd: `if [ -r ${shQuote(path)} ]; then ${inner}; else sudo -n sh -c ${shQuote(inner)}; fi`, sudo: false };
}

/** A fixed text that every request of an API holds (its endpoint prefix: "^/search" → "/search"), used to filter the log on the
 *  server so only the API's lines cross the network; null when the filter has alternatives or no fixed start. */
function fixedText(pathRegex: string): string | null {
  if (!pathRegex || pathRegex.includes("|")) return null;
  const p = literalPrefix(pathRegex);
  return p.length >= 2 ? p : null;
}

/** An access log's whole history, oldest first: its rotations written within the last `maxAgeMin` minutes (x.log.14.gz …
 *  x.log.2.gz, x.log.1, or dated x.log-20261203[.gz]), then the live file — only its first `size` bytes when given (the part
 *  before the live tail started). `grep`: fixed text every wanted line holds (case-insensitive, like the API's filter). */
export async function readHistory(serverId: number, path: string, opts: { size: number | null; maxAgeMin: number; grep: string | null },
  onLine: (l: string) => void, cancelled: () => boolean) {
  const slash = path.lastIndexOf("/");
  const dir = slash > 0 ? path.slice(0, slash) : "/", base = path.slice(slash + 1);
  const rotations = `find ${shQuote(dir)} -maxdepth 1 -type f \\( -name ${shQuote(`${base}.[0-9]*`)} -o -name ${shQuote(`${base}-[0-9]*`)} \\) -mmin -${Math.round(opts.maxAgeMin)}`
    + ` -printf '%T@ %p\\n' 2>/dev/null | sort -n | cut -d' ' -f2- | while IFS= read -r f; do case "$f" in *.gz) gzip -dc -- "$f" 2>/dev/null;; *) cat -- "$f";; esac; done`;
  const live = opts.size != null ? `head -c ${Math.max(0, Math.floor(opts.size))} -- ${shQuote(path)}` : `cat -- ${shQuote(path)}`;
  const inner = `{ ${rotations}; ${live}; }${opts.grep ? ` | grep -a -i -F -e ${shQuote(opts.grep)}` : ""}`;
  const stream = await manager.logStream(serverId, (t) => readSpec(t, path, inner));
  if (!stream) throw new Error("server not found");
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => stream.kill(), 30 * 60000);   // a stuck connection must not hold the API's read-back queue forever
    stream.on("line", (l: string) => { if (cancelled()) { stream.kill(); return; } onLine(l); });
    stream.on("close", () => { clearTimeout(timer); resolve(); });
  });
}

/** Stream the last BACKFILL_LINES lines of a log and of its first rotation (.1) once, oldest first; resolves when done. */
async function readBack(serverId: number, path: string, onLine: (l: string) => void) {
  const inner = `{ cat ${shQuote(`${path}.1`)} 2>/dev/null; cat ${shQuote(path)}; } | tail -n ${BACKFILL_LINES}`;
  const stream = await manager.logStream(serverId, (t) => readSpec(t, path, inner));
  if (!stream) return;
  await new Promise<void>((resolve) => {
    stream.on("line", onLine);
    stream.on("close", () => resolve());
  });
}
