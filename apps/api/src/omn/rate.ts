// Rate-limit numbers per domain: for every minute, the real visitors apart from scanners and scripts — how many IPs, and
// how many requests one IP made in the minute and in its busiest 10 seconds (the periods Cloudflare rate rules count).
// Counted in memory from the access-log lines the tailer reads anyway; a minute is written once it is over.
//   - real visitor: an IP that is not a scanner (the API pages' rule, judged on its whole hour), whose user agent is not
//     a crawler / script, and whose address is public (private / loopback traffic never passes through Cloudflare)
//   - requests from Cloudflare's own addresses or the monitored servers' own addresses are counted apart: behind them the
//     visitor's address is hidden (a Cloudflare edge carries many visitors) or it is not a visitor at all
// Each IP's busiest minute / 10 seconds is kept per hour (rate_ips): the limit is set from what 99 % of the visitors stay
// under, and the few above it are named, so they can be allowed or left to the limit.
//   - scanner: an IP that asks for a path only scanners ask for (/.env, /.git/…, wp-login.php …; whatever the answer —
//     a proxy may answer them 503, not 404) in the hour, or the API pages' 4xx rule. What it probed is kept (rate_probes)
//     and becomes a block rule: scanners are slow (a few requests a minute), a per-IP rate limit does not stop them.
import { q, one, run } from "../db/index.js";
import type { AccessLine } from "./tailer.js";
import { attackKind } from "./attacks.js";

/** the limits each minute is measured against (requests per IP per minute / per 10 seconds) */
export const MIN_EDGES = [10, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 2000, 5000];
export const S10_EDGES = [5, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 1000];

/** A client that looks like a scan: it keeps asking for things that do not exist / are refused —
 *  30+ requests with at least half answered 4xx, or 20+ different URLs with at least a third answered 4xx.
 *  A busy client whose requests succeed (e.g. a map app loading many tiles) is never a scan. */
export const isScan = (c: { total: number; err_4xx: number; paths: number }) =>
  c.total >= 30 && (c.err_4xx / c.total >= 0.5 || (c.paths >= 20 && c.err_4xx / c.total >= 0.33));

/** crawlers, scanners and scripts by their user agent (an app's own HTTP library is not one of them) */
const BOT_UA = /bot\b|bot\/|crawl|spider|slurp|curl\/|wget\/|python-requests|python-urllib|aiohttp|go-http-client|libwww|scrapy|zgrab|masscan|nmap|nikto|sqlmap|censys|expanse|headlesschrome|phantomjs/i;

/** a script the site does not serve (answered 4xx / 5xx, and never answered OK on that log): a probe for software that is not there */
const PROBE_EXT = /\.(php\d?|asp|aspx|jsp|cgi)$/i;
const extOf = (path: string) => (path.match(PROBE_EXT)?.[1] ?? "").toLowerCase().replace(/\d$/, "");
/** the URL prefix a client mostly asks for (ids collapsed, at most 3 segments): "/services/zone/offline/" */
export function urlPrefix(path: string): string {
  const segs = (path.split("?")[0] || "/").split("/").filter(Boolean).map((x) => (/\d/.test(x) && x.length >= 4) || /^\d+$/.test(x) ? ":id" : x.slice(0, 40));
  return segs.length > 3 ? `/${segs.slice(0, 3).join("/")}/` : `/${segs.join("/")}`;
}

/** The Cloudflare WAF expression (custom rule, action Block) for the probes seen: one clause per kind of probe. */
const RULES: [RegExp, string][] = [
  [/\/\.(?!well-known\/)[^/]/i, '(http.request.uri.path contains "/." and not starts_with(http.request.uri.path, "/.well-known/"))'],
  [/\/wp-|\/xmlrpc\.php/i, '(http.request.uri.path contains "/wp-" or ends_with(http.request.uri.path, "/xmlrpc.php"))'],
  [/phpmyadmin|\/pma\//i, '(lower(http.request.uri.path) contains "phpmyadmin" or starts_with(http.request.uri.path, "/pma/"))'],
  [/phpunit/i, '(http.request.uri.path contains "/phpunit")'],
  [/\/cgi-bin\//i, '(starts_with(http.request.uri.path, "/cgi-bin/"))'],
  [/\/server-status/i, '(starts_with(http.request.uri.path, "/server-status"))'],
  [/\/actuator/i, '(http.request.uri.path contains "/actuator")'],
  [/\/boaform|\/HNAP1/i, '(starts_with(http.request.uri.path, "/boaform") or starts_with(http.request.uri.path, "/HNAP1"))'],
];
export function blockRule(paths: string[], servedExt: Set<string>): string {
  const clauses = RULES.filter(([re]) => paths.some((p) => re.test(p))).map(([, c]) => c);
  const exts = [...new Set(paths.map(extOf).filter((e) => e && !servedExt.has(e)))].sort();
  if (exts.length) clauses.push(`(http.request.uri.path.extension in {${exts.map((e) => `"${e}"`).join(" ")}})`);
  return clauses.join("\nor ");
}

const v4 = (ip: string) => { const p = ip.split("."); return p.length === 4 ? p.reduce((a, x) => a * 256 + (Number(x) & 255), 0) : null; };
const cidr = (s: string): [number, number] => { const [b, n] = s.split("/"); const size = 2 ** (32 - Number(n)); return [Math.floor(v4(b)! / size) * size, size]; };
/** Cloudflare's published address ranges (https://www.cloudflare.com/ips/) */
const CF4 = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20",
  "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"].map(cidr);
const CF6 = /^(2400:cb00|2606:4700|2803:f800|2405:b500|2405:8100|2a06:98c[0-7]|2c0f:f248):/i;
export function isCloudflare(ip: string): boolean {
  const n = v4(ip);
  return n == null ? CF6.test(ip) : CF4.some(([b, size]) => n >= b && n < b + size);
}
export function isInternal(ip: string): boolean {
  const n = v4(ip);
  if (n == null) return /^(::1$|fc|fd|fe80:)/i.test(ip);
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254);
}

interface IpMin { n: number; s: number[]; ua: number; probe: number; urls: Map<string, number> }
interface Probe { ip: string; path: string; status: number; n: number }
interface MinAcc { total: number; internal: number; cf: number; ips: Map<string, IpMin>; probes: Map<string, Probe> }
const MAX_IPS_PER_MINUTE = 20000;   // a flood beyond this is counted in total only

/** the monitored servers' own addresses (one server calling another is not a visitor); read again every 10 minutes */
let own: { at: number; set: Set<string> } | null = null;
export function ownAddress(ip: string): boolean {
  if (!own || Date.now() - own.at > 600_000)
    own = { at: Date.now(), set: new Set(q<{ host: string }>("SELECT host FROM servers").map((r) => String(r.host ?? "").trim().toLowerCase()).filter((h) => /^[\d.]+$|:/.test(h))) };
  return own.set.has(ip.toLowerCase());
}

export interface RateRow {
  log_id: number; bucket: number; vhost: string; total: number; legit: number; ips: number; w10: number; bots: number; bot_req: number;
  internal: number; cf: number; top_min: number; top_10s: number; top_ip: string | null; bot_top_min: number; bot_top_10s: number;
  over_min: string; over_10s: string; bot_over_min: string; bot_over_10s: string;
  /** every counted IP of the minute: [ip, requests, requests in its busiest 10 s, main URL prefix, 0 visitor / 1 scanner / 2 crawler] (rate_ips) */
  visitors?: [string, number, number, string, number][];
  /** probes: [ip, path, last status, hits]; ip "" = a script extension the log answered OK ("*.php") (rate_probes) */
  probes?: [string, string, number, number][];
}

/** The per-minute counts of one or more logs: add lines, then take the finished minutes as rows. */
export class RateAcc {
  private acc = new Map<string, MinAcc>();   // `${logId}|${minute}|${vhost}`
  private doneBefore = 0;                    // minutes before this were taken: a late line for one of them is dropped
  private probers = new Map<string, Set<string>>();   // `${logId}|${hour}` → IPs that probed in the hour
  private servedExt = new Map<number, Set<string>>();  // per log: script extensions answered OK (not probes there)
  add(logId: number, a: AccessLine) {
    const minute = Math.floor(a.when / 60000) * 60;
    if (minute < this.doneBefore) return;
    const k = `${logId}|${minute}|${a.vhost}`;
    let m = this.acc.get(k);
    if (!m) { m = { total: 0, internal: 0, cf: 0, ips: new Map(), probes: new Map() }; this.acc.set(k, m); }
    m.total++;
    if (isInternal(a.ip) || ownAddress(a.ip)) { m.internal++; return; }
    if (isCloudflare(a.ip)) { m.cf++; return; }
    let c = m.ips.get(a.ip);
    if (!c) { if (m.ips.size >= MAX_IPS_PER_MINUTE) return; c = { n: 0, s: [0, 0, 0, 0, 0, 0], ua: 0, probe: 0, urls: new Map() }; m.ips.set(a.ip, c); }
    c.n++;
    c.s[Math.min(5, Math.floor((a.when / 1000 - minute) / 10))]++;
    if (a.ua != null && BOT_UA.test(a.ua)) c.ua++;   // a log format without the agent: nobody is judged by it
    const u = urlPrefix(a.path);
    if (c.urls.has(u) || c.urls.size < 20) c.urls.set(u, (c.urls.get(u) ?? 0) + 1);
    const path = (a.path.split("?")[0] || "/").slice(0, 160), ext = extOf(path);
    if (ext && a.status < 400) {
      (this.servedExt.get(logId) ?? this.servedExt.set(logId, new Set()).get(logId)!).add(ext);
      const pk = `|*.${ext}`, p = m.probes.get(pk);
      if (p) p.n++; else m.probes.set(pk, { ip: "", path: `*.${ext}`, status: a.status, n: 1 });
      return;
    }
    if (attackKind(a.path) || (ext && !this.servedExt.get(logId)?.has(ext))) {
      c.probe++;
      const hk = `${logId}|${Math.floor(minute / 3600) * 3600}`;
      (this.probers.get(hk) ?? this.probers.set(hk, new Set()).get(hk)!).add(a.ip);
      const pk = `${a.ip}|${path}`, p = m.probes.get(pk);
      if (p) { p.n++; p.status = a.status; } else if (m.probes.size < 500) m.probes.set(pk, { ip: a.ip, path, status: a.status, n: 1 });
    }
  }
  get size() { return this.acc.size; }
  /** The minutes before `beforeMinute` (unix s; all when omitted) as rows, removed from memory. Scans are judged on the
   *  IP's hour in client_stats (written before this is called). */
  take(beforeMinute = Infinity): RateRow[] {
    const rows: RateRow[] = [];
    this.doneBefore = Math.max(this.doneBefore, beforeMinute);
    const hourStat = new Map<string, boolean>();
    for (const [k, m] of this.acc) {
      const [logId, minute] = k.split("|").map(Number);
      if (minute >= beforeMinute) continue;
      this.acc.delete(k);
      const vhost = k.split("|").slice(2).join("|"), hour = Math.floor(minute / 3600) * 3600;
      const scan = (ip: string) => {
        const hk = `${logId}|${hour}|${ip}`;
        let v = hourStat.get(hk);
        if (v === undefined) {
          const c = one<{ total: number; err_4xx: number; paths: number }>("SELECT total, err_4xx, paths FROM client_stats WHERE service_id=0 AND log_id=$1 AND hour=$2 AND ip=$3", [logId, hour, ip]);
          v = !!c && isScan(c);
          hourStat.set(hk, v);
        }
        return v;
      };
      const r: RateRow = { log_id: logId, bucket: minute, vhost, total: m.total, legit: 0, ips: 0, w10: 0, bots: 0, bot_req: 0, internal: m.internal, cf: m.cf,
        top_min: 0, top_10s: 0, top_ip: null, bot_top_min: 0, bot_top_10s: 0, over_min: "", over_10s: "", bot_over_min: "", bot_over_10s: "", visitors: [],
        probes: [...m.probes.values()].map((p) => [p.ip, p.path, p.status, p.n]) };
      const probers = this.probers.get(`${logId}|${hour}`);
      const oMin = MIN_EDGES.map(() => 0), o10 = S10_EDGES.map(() => 0), bMin = MIN_EDGES.map(() => 0), b10 = S10_EDGES.map(() => 0);
      for (const [ip, c] of m.ips) {
        const top10 = Math.max(...c.s);
        const url = [...c.urls].reduce((a, b) => (b[1] > a[1] ? b : a), ["", 0])[0];
        const scanner = c.probe > 0 || !!probers?.has(ip) || scan(ip);
        if (scanner || c.ua * 2 > c.n) {
          r.visitors!.push([ip, c.n, top10, url, scanner ? 1 : 2]);
          r.bots++; r.bot_req += c.n;
          r.bot_top_min = Math.max(r.bot_top_min, c.n); r.bot_top_10s = Math.max(r.bot_top_10s, top10);
          MIN_EDGES.forEach((e, i) => { if (c.n > e) bMin[i]++; });
          for (const s of c.s) S10_EDGES.forEach((e, i) => { if (s > e) b10[i]++; });
          continue;
        }
        r.ips++; r.legit += c.n;
        r.visitors!.push([ip, c.n, top10, url, 0]);
        if (c.n > r.top_min) { r.top_min = c.n; r.top_ip = ip; }
        r.top_10s = Math.max(r.top_10s, top10);
        MIN_EDGES.forEach((e, i) => { if (c.n > e) oMin[i]++; });
        for (const s of c.s) { if (s > 0) r.w10++; S10_EDGES.forEach((e, i) => { if (s > e) o10[i]++; }); }
      }
      Object.assign(r, { over_min: oMin.join(","), over_10s: o10.join(","), bot_over_min: bMin.join(","), bot_over_10s: b10.join(",") });
      rows.push(r);
    }
    if (Number.isFinite(beforeMinute)) for (const k of this.probers.keys()) if (Number(k.split("|")[1]) < beforeMinute - 7200) this.probers.delete(k);
    return rows;
  }
}

/** Store rows: a live minute replaces what was there; a read-back minute never overwrites one the live tail wrote (and
 *  then adds nothing to its visitors' hour either). */
export function writeRates(rows: RateRow[], replace: boolean) {
  for (const r of rows) {
    if (!one("SELECT 1 AS x FROM log_sources WHERE id=$1", [r.log_id])) continue;
    const res = run(`INSERT ${replace ? "OR REPLACE" : "OR IGNORE"} INTO rate_stats(log_id, bucket, vhost, total, legit, ips, w10, bots, bot_req, internal, cf, top_min, top_10s, top_ip,
           bot_top_min, bot_top_10s, over_min, over_10s, bot_over_min, bot_over_10s)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
      [r.log_id, r.bucket, r.vhost, r.total, r.legit, r.ips, r.w10, r.bots, r.bot_req, r.internal, r.cf, r.top_min, r.top_10s, r.top_ip,
       r.bot_top_min, r.bot_top_10s, r.over_min, r.over_10s, r.bot_over_min, r.bot_over_10s]);
    if (!res.changes) continue;
    const hour = Math.floor(r.bucket / 3600) * 3600;
    for (const [ip, n, s10, url, bot] of r.visitors ?? [])
      run(`INSERT INTO rate_ips(log_id, hour, vhost, ip, max_min, max_10s, req, mins, bot, top_url) VALUES ($1,$2,$3,$4,$5,$6,$5,1,$7,$8)
           ON CONFLICT(log_id, hour, vhost, ip) DO UPDATE SET top_url=CASE WHEN excluded.max_min > max_min THEN excluded.top_url ELSE top_url END,
             max_min=max(max_min, excluded.max_min), max_10s=max(max_10s, excluded.max_10s), req=req+excluded.req, mins=mins+1, bot=max(bot, excluded.bot)`,
        [r.log_id, hour, r.vhost, ip, n, s10, bot, url ?? ""]);
    for (const [ip, path, status, n] of r.probes ?? [])
      run(`INSERT INTO rate_probes(log_id, hour, vhost, ip, path, status, hits) VALUES ($1,$2,$3,$4,$5,$6,$7)
           ON CONFLICT(log_id, hour, vhost, ip, path) DO UPDATE SET status=excluded.status, hits=hits+excluded.hits`, [r.log_id, hour, r.vhost, ip, path, status, n]);
  }
}

// ---------------- the numbers for one period ----------------
const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);
const pct = (xs: number[], p: number) => { if (!xs.length) return 0; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(s.length * p))]; };
const addList = (acc: number[], s: string) => s.split(",").forEach((v, i) => { acc[i] = (acc[i] ?? 0) + (Number(v) || 0); });
/** a limit to set: at least 1.5× the value, rounded up to a plain number */
export function niceLimit(v: number, floor: number): number {
  const x = Math.max(floor, Math.ceil(v * 1.5));
  const p = 10 ** Math.floor(Math.log10(x));
  return [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map((m) => m * p).find((c) => c >= x)!;
}
/** what 99 % of the visitors stay at or under — never the single busiest one (it is named instead) */
const p99Visitors = (sorted: number[]) => (sorted.length ? sorted[Math.max(0, Math.min(sorted.length - 2, Math.floor((sorted.length - 1) * 0.99)))] : 0);
/** the value `p` of the visitors stay at or under (sorted ascending) */
const at = (sorted: number[], p: number) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p))] : 0);

export interface Spread { typical: number; p95: number; p99: number; max: number; maxIp: string | null }
export interface Visitor { ip: string; maxMin: number; max10s: number; requests: number; minutes: number; urls: number; url: string; last: number }
export interface Scans {
  /** scanner IPs, all their requests, the busiest one's minute / 10 s, how many of them the suggested rate limit would stop */
  ips: number; requests: number; maxMin: number; max10s: number; caught: number;
  /** 9 in 10 scanner IPs send at most this many requests in their busiest minute */
  p90Min: number;
  paths: { path: string; hits: number; ips: number; status: number }[];
  top: { ip: string; requests: number; probes: number; paths: number; maxMin: number; last: number }[];
  /** Cloudflare WAF custom rule expression (action Block) for the kinds of probes seen; "" = none */
  rule: string;
}
export interface DomainRates {
  key: string; title: string; names: string[]; servers: string[]; logs: string[]; minutes: number; from: number; to: number;
  requests: { typical: number; p95: number; peak: number; peakAt: number };
  users: { typical: number; p95: number; peak: number; peakAt: number };
  /** distinct real visitor IPs, and their busiest minute / 10 seconds */
  visitors: number; perMin: Spread; per10s: Spread;
  bots: { ipsPeak: number; requests: number; maxMin: number; max10s: number };
  share: { cloudflare: number; internal: number; bots: number };
  /** the limits, and how many visitors went over each at least once */
  suggest: { perMin: number; per10s: number; overMin: number; over10s: number };
  /** the visitors over a suggested limit (busiest first, at most 10) and how many there are */
  above: Visitor[]; aboveCount: number;
  scans: Scans;
  /** per limit: real visitors that went over it at least once; scanner / bot IPs that went over it */
  /** per limit: the real IPs it would block and the scanners it would stop (the same scanners as `scans`; crawlers are neither) */
  limitsMin: { limit: number; ips: number; scanners: number }[];
  limits10s: { limit: number; ips: number; scanners: number }[];
}

const domainList = (v: unknown): string[] => { try { const a = JSON.parse(String(v || "[]")); return Array.isArray(a) ? a.map(String) : []; } catch { return []; } };

/** Every domain's rate-limit numbers in [from, to) (unix s), busiest first. A domain is the virtual host of the line
 *  (logs with %v), else the sites Apache writes to the log (log_sources.domains), else the log file; the logs of one
 *  domain are counted together. */
export function domainRates(from: number, to: number): DomainRates[] {
  const logs = new Map(q<{ id: number; path: string; domains: string; server: string }>(`SELECT l.id, l.path, l.domains, s.name AS server FROM log_sources l
    JOIN servers s ON s.id=l.server_id WHERE NOT s.deleting`).map((l) => [Number(l.id), { ...l, names: domainList(l.domains) }]));
  /** the domain of a log's line: its key and the names it goes by */
  const domainOf = (logId: number, vhost: string): { key: string; names: string[] } | null => {
    const l = logs.get(logId);
    if (!l) return null;
    if (vhost) return { key: vhost, names: [vhost] };
    const named = l.names.filter(Boolean);
    return named.length ? { key: named[0], names: named } : { key: `log:${logId}`, names: [] };
  };
  type Ip = Visitor & { bot: number };
  type P = { hits: number; ips: Set<string>; status: number };
  type G = { key: string; names: Set<string>; logIds: Set<number>; mins: Map<number, RateRow>; ips: Map<string, Ip>;
    paths: Map<string, P>; probeIps: Map<string, { hits: number; paths: Set<string> }>; served: Set<string> };
  const groups = new Map<string, G>();
  const group = (logId: number, vhost: string) => {
    const d = domainOf(logId, vhost);
    if (!d) return null;
    let g = groups.get(d.key);
    if (!g) { g = { key: d.key, names: new Set(), logIds: new Set(), mins: new Map(), ips: new Map(), paths: new Map(), probeIps: new Map(), served: new Set() }; groups.set(d.key, g); }
    d.names.forEach((n) => g!.names.add(n));
    g.logIds.add(logId);
    return g;
  };

  // the minutes: one domain's logs added together
  // (the db layer gives `bucket` in ms: back to unix s)
  for (const r of q<RateRow>("SELECT * FROM rate_stats WHERE bucket >= $1 AND bucket < $2 ORDER BY bucket", [from, to]).map((x) => ({ ...x, bucket: Math.round(x.bucket / 1000) }))) {
    const g = group(Number(r.log_id), r.vhost);
    if (!g) continue;
    const m = g.mins.get(r.bucket);
    if (!m) { g.mins.set(r.bucket, { ...r }); continue; }
    for (const k of ["total", "legit", "ips", "w10", "bots", "bot_req", "internal", "cf"] as const) m[k] += r[k];
    if (r.top_min > m.top_min) { m.top_min = r.top_min; m.top_ip = r.top_ip; }
    m.top_10s = Math.max(m.top_10s, r.top_10s); m.bot_top_min = Math.max(m.bot_top_min, r.bot_top_min); m.bot_top_10s = Math.max(m.bot_top_10s, r.bot_top_10s);
    for (const k of ["over_min", "over_10s", "bot_over_min", "bot_over_10s"] as const) { const acc: number[] = []; addList(acc, m[k]); addList(acc, r[k]); m[k] = acc.join(","); }
  }
  // the IPs: each one's busiest minute / 10 seconds over the period, and what it is
  const fromH = Math.floor(from / 3600) * 3600;
  for (const v of q<{ log_id: number; vhost: string; ip: string; max_min: number; max_10s: number; req: number; mins: number; hour: number; bot: number; top_url: string }>(
    "SELECT log_id, vhost, ip, max_min, max_10s, req, mins, hour, bot, top_url FROM rate_ips WHERE hour >= $1 AND hour < $2", [fromH, to])) {
    const g = group(Number(v.log_id), v.vhost);
    if (!g) continue;
    const x = g.ips.get(v.ip);
    if (!x) { g.ips.set(v.ip, { ip: v.ip, maxMin: v.max_min, max10s: v.max_10s, requests: v.req, minutes: v.mins, urls: 0, url: v.top_url, last: v.hour, bot: v.bot }); continue; }
    if (v.max_min > x.maxMin) { x.maxMin = v.max_min; x.url = v.top_url; }
    x.max10s = Math.max(x.max10s, v.max_10s); x.requests += v.req; x.minutes += v.mins; x.last = Math.max(x.last, v.hour);
    x.bot = x.bot === 1 || v.bot === 1 ? 1 : Math.max(x.bot, v.bot);   // once a scanner, a scanner
  }
  // what the scanners probed
  for (const p of q<{ log_id: number; vhost: string; ip: string; path: string; status: number; hits: number }>(
    "SELECT log_id, vhost, ip, path, status, hits FROM rate_probes WHERE hour >= $1 AND hour < $2 ORDER BY hour", [fromH, to])) {
    const g = group(Number(p.log_id), p.vhost);
    if (!g) continue;
    if (!p.ip) { g.served.add(p.path.replace(/^\*\./, "")); continue; }
    const x = g.paths.get(p.path) ?? g.paths.set(p.path, { hits: 0, ips: new Set(), status: p.status }).get(p.path)!;
    x.hits += p.hits; x.ips.add(p.ip); x.status = p.status;
    const y = g.probeIps.get(p.ip) ?? g.probeIps.set(p.ip, { hits: 0, paths: new Set() }).get(p.ip)!;
    y.hits += p.hits; y.paths.add(p.path);
  }

  const out: DomainRates[] = [];
  for (const g of groups.values()) {
    const rows = [...g.mins.values()].sort((a, b) => a.bucket - b.bucket);
    if (!rows.length) continue;
    const tot = rows.map((r) => r.total), users = rows.map((r) => r.ips), all = sum(tot);
    const peakReq = rows.reduce((a, r) => (r.total > a.total ? r : a)), peakUsers = rows.reduce((a, r) => (r.ips > a.ips ? r : a));

    const vis = [...g.ips.values()].filter((v) => v.bot === 0);
    const scanners = [...g.ips.values()].filter((v) => v.bot === 1 || g.probeIps.has(v.ip));
    const spread = (val: (v: Visitor) => number): Spread => {
      const s = vis.map(val).sort((a, b) => a - b);
      const top = vis.reduce<Visitor | null>((a, v) => (!a || val(v) > val(a) ? v : a), null);
      return { typical: at(s, 0.5), p95: at(s, 0.95), p99: at(s, 0.99), max: top ? val(top) : 0, maxIp: top?.ip ?? null };
    };
    const perMin = spread((v) => v.maxMin), per10s = spread((v) => v.max10s);
    const suggest = vis.length
      ? { perMin: niceLimit(p99Visitors(vis.map((v) => v.maxMin).sort((a, b) => a - b)), 20), per10s: niceLimit(p99Visitors(vis.map((v) => v.max10s).sort((a, b) => a - b)), 5), overMin: 0, over10s: 0 }
      : { perMin: 0, per10s: 0, overMin: 0, over10s: 0 };
    if (vis.length) { suggest.overMin = vis.filter((v) => v.maxMin > suggest.perMin).length; suggest.over10s = vis.filter((v) => v.max10s > suggest.per10s).length; }
    const over = vis.filter((v) => v.maxMin > suggest.perMin || v.max10s > suggest.per10s).sort((a, b) => b.maxMin - a.maxMin || b.max10s - a.max10s);
    const above = over.slice(0, 10);
    const ids = [...g.logIds];
    for (const v of above)
      v.urls = Number(one<{ p: number }>(`SELECT max(paths) AS p FROM client_stats WHERE service_id=0 AND ip=$1 AND hour >= $2 AND hour < $3
        AND log_id IN (${ids.map((_, i) => `$${i + 4}`).join(",")})`, [v.ip, fromH, to, ...ids])?.p ?? 0);

    const scans: Scans = {
      ips: scanners.length, requests: sum(scanners.map((v) => v.requests)),
      maxMin: Math.max(0, ...scanners.map((v) => v.maxMin)), max10s: Math.max(0, ...scanners.map((v) => v.max10s)),
      caught: suggest.perMin ? scanners.filter((v) => v.maxMin > suggest.perMin || v.max10s > suggest.per10s).length : 0,
      p90Min: at(scanners.map((v) => v.maxMin).sort((a, b) => a - b), 0.9),
      paths: [...g.paths].map(([path, x]) => ({ path, hits: x.hits, ips: x.ips.size, status: x.status })).sort((a, b) => b.ips - a.ips || b.hits - a.hits).slice(0, 15),
      top: scanners.map((v) => ({ ip: v.ip, requests: v.requests, probes: g.probeIps.get(v.ip)?.hits ?? 0, paths: g.probeIps.get(v.ip)?.paths.size ?? 0, maxMin: v.maxMin, last: v.last }))
        .sort((a, b) => b.requests - a.requests).slice(0, 10),
      rule: blockRule([...g.paths.keys()], g.served),
    };
    const named = [...g.names];
    const logInfo = ids.map((id) => logs.get(id)!);
    out.push({
      key: g.key, names: named,
      title: named.length ? named[0] : logInfo.some((l) => l.names.length) ? "Default site" : logInfo[0].path.split("/").pop()!,
      servers: [...new Set(logInfo.map((l) => l.server))], logs: [...new Set(logInfo.map((l) => l.path))],
      minutes: rows.length, from: rows[0].bucket, to: rows[rows.length - 1].bucket + 60,
      requests: { typical: pct(tot, 0.5), p95: pct(tot, 0.95), peak: peakReq.total, peakAt: peakReq.bucket },
      users: { typical: pct(users, 0.5), p95: pct(users, 0.95), peak: peakUsers.ips, peakAt: peakUsers.bucket },
      visitors: vis.length, perMin, per10s,
      bots: { ipsPeak: Math.max(...rows.map((r) => r.bots)), requests: sum(rows.map((r) => r.bot_req)), maxMin: Math.max(...rows.map((r) => r.bot_top_min)), max10s: Math.max(...rows.map((r) => r.bot_top_10s)) },
      share: { cloudflare: all ? sum(rows.map((r) => r.cf)) / all : 0, internal: all ? sum(rows.map((r) => r.internal)) / all : 0, bots: all ? sum(rows.map((r) => r.bot_req)) / all : 0 },
      suggest, above, aboveCount: over.length, scans,
      limitsMin: MIN_EDGES.map((limit) => ({ limit, ips: vis.filter((v) => v.maxMin > limit).length, scanners: scanners.filter((v) => v.maxMin > limit).length })),
      limits10s: S10_EDGES.map((limit) => ({ limit, ips: vis.filter((v) => v.max10s > limit).length, scanners: scanners.filter((v) => v.max10s > limit).length })),
    });
  }
  return out.sort((a, b) => b.requests.peak - a.requests.peak);
}
