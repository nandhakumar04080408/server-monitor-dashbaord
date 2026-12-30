// Attacks in the access logs: requests only scanners and attackers make —
//   secrets    secret and backup files: /.env, /.git/, /.aws/, wp-config.php.bak, backup.zip, dump.sql …
//   admin      admin consoles and known weak spots: wp-login.php, phpMyAdmin, /actuator, phpinfo, /cgi-bin/ …
//   traversal  reading files outside the site: ../, /etc/passwd, win.ini
//   injection  code / SQL / script injection in the URL: union select, ${jndi:, <script, eval(, ;wget …
//   script     a script the site does not serve (.php / .asp / .jsp on a site without them), answered 4xx / 5xx
// Counted in memory from the lines the tailer reads anyway, written at each flush (one row per log, hour, domain, IP,
// path and answer). Live lines can raise two alerts (rules attack_ok / attack_min): an attack answered OK — something
// may have been served — and a flood: many attack requests on one server within a minute.
import { q, one, run } from "../db/index.js";
import { keepPath, type AccessLine } from "./tailer.js";
import { raise, rulesFor } from "../alerts/engine.js";
import { attackResponse, auditServers } from "./payloads.js";

export type AttackKind = "secrets" | "admin" | "traversal" | "injection" | "script";
export const KIND_LABEL: Record<AttackKind, string> = {
  secrets: "Secret files", admin: "Admin / login pages", traversal: "Path tricks (../)", injection: "Code injection", script: "Script probes",
};

const SECRETS = [
  /\/\.(env|git|github|svn|hg|bzr|aws|ssh|htaccess|htpasswd|ds_store|dockerenv|docker|kube|npmrc|pypirc|netrc|vscode|idea|bash_history|ftpconfig|circleci|terraform|azure|s3cfg|boto|travis\.yml|gitlab-ci\.yml)([/.?~_\x00-]|$)/i,
  /\.env(\.[\w-]+)*~?(\x00)?(\?|$)/i,
  /\/(jenkinsfile|kubesec\.ya?ml|parameters\.ya?ml|master\.key|laravel\.log|debug\.log|error_log)(\?|$)|\/namespaces\/[^/]+\/(secrets|configmaps)|\/kube-system\/secrets/i,
  /\/(wp-config\.(php\.)?(bak|old|orig|save|swp|txt|tmp)|web\.config|appsettings(\.[\w-]+)?\.json|docker-compose\.ya?ml|credentials(\.json)?|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|sftp-config\.json)(\?|$)/i,
  /\.(sql|sqlite3?|db|mdb|bak|old|orig|swp|backup|dump|pem|p12|pfx|kdbx)(\?|$)/i,
  /\/(backup|backups|www|site|website|db|database|dump|html|public_html|wwwroot|web|old|archive|htdocs|sql|data)\.(zip|tar|tgz|tar\.gz|rar|7z|gz|bz2)(\?|$)/i,
];
const ADMIN = /\/wp-(admin|login)|\/xmlrpc\.php|phpmyadmin|\/pma\/|\/myadmin\/|\/adminer(\.php)?(\?|$)|phpunit|\/cgi-bin\/|\/server-(status|info)(\?|$)|\/actuator(\/|\?|$)|\/boaform|\/HNAP1|phpinfo|\/_profiler|\/telescope(\/|$)|\/solr\/admin|\/manager\/html|\/jmx-console|\/druid\/index|\/owa\/auth|\/ecp\/|\/autodiscover\/autodiscover\.xml|\/remote\/login|\/geoserver\/web|\/setup\.cgi|\/eval-stdin|\/goform\/|\/\+CSCOE\+|\/global-protect|\/dana-na\//i;
const OVERLONG = /%c0%af|%c1%9c|%e0%80%af/i;   // an encoded "/" that some servers decode: a traversal
const TRAVERSAL = /\.\.[/\\]|[/\\]\.\.([/\\?]|$)|\/etc\/(passwd|shadow|hosts)|\/proc\/self\/|win\.ini|boot\.ini|c:[/\\]windows/i;
const INJECTION = /<script|javascript:|on(error|load)\s*=|union(\s|\/\*.*?\*\/)+(all\s+)?select|information_schema|sleep\(\s*\d|benchmark\(|waitfor\s+delay|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1\b|\$\{jndi:|\$\{(\$|::|lower:|env:)|base64_decode|\beval\(|\bsystem\(|passthru|shell_exec|cmd\.exe|\/bin\/(ba)?sh|powershell|\b(wget|curl)\s+https?:|;\s*(wget|curl|cat|id|uname|whoami)\b|\|\s*(sh|bash)\b|allow_url_include|auto_prepend_file|php:\/\/(input|filter)|data:\/\/text|expect:\/\/|system\.environment|response\.write|__proto__|constructor\[|xp_cmdshell|\{\{\s*\d+\s*\*\s*\d+\s*\}\}/i;
const SCRIPT_EXT = /\.(php\d?|asp|aspx|jsp|cgi)$/i;
/** the script extension of a path ("php", "aspx" …), "" for none */
export const scriptExt = (path: string) => ((path.split("?")[0] || "").match(SCRIPT_EXT)?.[1] ?? "").toLowerCase().replace(/\d$/, "");

/** %-decoded twice (attackers encode once or twice), + as a space; never throws */
function decoded(url: string): string {
  let s = url;
  for (let i = 0; i < 2 && /%[0-9a-f]{2}/i.test(s); i++) s = s.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return s.replace(/\+/g, " ");
}

/** What kind of attack a URL is (path and query), null for none. A script the site does not serve is judged by the caller. */
export function attackKind(url: string): Exclude<AttackKind, "script"> | null {
  const u = decoded(url);
  if (TRAVERSAL.test(u) || OVERLONG.test(url)) return "traversal";
  if (INJECTION.test(u)) return "injection";
  const path = u.split("?")[0];
  if (SECRETS.some((re) => re.test(path))) return "secrets";
  if (ADMIN.test(path)) return "admin";
  return null;
}

export interface Hit { logId: number; hour: number; vhost: string; ip: string; path: string; status: number; kind: AttackKind; method: string; hits: number; bytes: number; last: number; ua: string | null;
  /** the answer is the page's normal one: the attack sat in a parameter the page ignores (/?file=../.env answered with the home page) */
  normal: boolean }
/** One minute of attacks on one log: requests, and the top IPs / paths */
export interface Minute { logId: number; minute: number; n: number; ips: Map<string, number>; paths: Map<string, number> }
const MAX_HELD = 20000;   // rows held between two writes; a flood beyond this is not listed
const MAX_NORMAL = 5000;  // pages per log whose normal answer size is remembered
/** two answer sizes of the same page (a date, a token or a nonce in it changes a few bytes) */
const near = (a: number, b: number) => Math.abs(a - b) <= Math.max(64, b * 0.02);

/** The attacks of one or more logs: add lines, take the rows to write. */
export class AttackAcc {
  private hits = new Map<string, Hit>();
  private served = new Map<number, Set<string>>();   // per log: script extensions answered OK (not attacks there)
  private normalSize = new Map<number, Map<string, number>>();   // per log: page (no query) → size of its last OK answer
  private minutes = new Map<string, Minute>();      // `${logId}|${minute}` (live floods)
  add(logId: number, a: AccessLine): AttackKind | null {
    const ext = scriptExt(a.path), page = a.path.split("?")[0] || "/";
    if (ext && a.status < 400) (this.served.get(logId) ?? this.served.set(logId, new Set()).get(logId)!).add(ext);
    const kind: AttackKind | null = attackKind(a.path) ?? (ext && a.status >= 400 && !this.served.get(logId)?.has(ext) ? "script" : null);
    if (!kind) {
      if (a.status === 200 && a.method === "GET") {
        const m = this.normalSize.get(logId) ?? this.normalSize.set(logId, new Map()).get(logId)!;
        if (m.has(page) || m.size < MAX_NORMAL) m.set(page, a.bytes);
      }
      return null;
    }
    const minute = Math.floor(a.when / 60000) * 60, mk = `${logId}|${minute}`;
    const mm = this.minutes.get(mk) ?? this.minutes.set(mk, { logId, minute, n: 0, ips: new Map(), paths: new Map() }).get(mk)!;
    mm.n++;
    if (mm.ips.has(a.ip) || mm.ips.size < 50) mm.ips.set(a.ip, (mm.ips.get(a.ip) ?? 0) + 1);
    if (mm.paths.has(page) || mm.paths.size < 50) mm.paths.set(page, (mm.paths.get(page) ?? 0) + 1);
    // answered with the page's usual content: the attack was in a parameter the page ignores
    const usual = this.normalSize.get(logId)?.get(page), home = this.normalSize.get(logId)?.get("/");
    const normal = a.status >= 200 && a.status < 300 && ((usual != null && near(a.bytes, usual) && !attackKind(page) && !ext)
      // sent on to the site's home page (a rewrite or a single-page app): the home page was served, not the file asked for
      || (home != null && home >= 512 && near(a.bytes, home)));
    const hour = Math.floor(a.when / 3600000) * 3600, path = keepPath(a.path).slice(0, 1000);
    const k = `${logId}|${hour}|${a.vhost}|${a.ip}|${a.status}|${path}`;
    const h = this.hits.get(k);
    if (h) { h.hits++; h.bytes = Math.max(h.bytes, a.bytes); h.last = Math.max(h.last, Math.floor(a.when / 1000)); h.ua = a.ua ?? h.ua; h.normal &&= normal; return kind; }
    if (this.hits.size >= MAX_HELD) return kind;
    this.hits.set(k, { logId, hour, vhost: a.vhost, ip: a.ip, path, status: a.status, kind, method: a.method.slice(0, 16), hits: 1, bytes: a.bytes, last: Math.floor(a.when / 1000), ua: a.ua?.slice(0, 200) ?? null, normal });
    return kind;
  }
  /** the minutes of the last two (older ones dropped) */
  recent(nowMs = Date.now()): Minute[] {
    const from = Math.floor(nowMs / 60000) * 60 - 120;
    for (const [k, m] of this.minutes) if (m.minute < from) this.minutes.delete(k);
    return [...this.minutes.values()];
  }
  get size() { return this.hits.size; }
  take(): Hit[] { const out = [...this.hits.values()]; this.hits.clear(); return out; }
}

/** Add rows to attack_hits (inside the caller's transaction). */
export function writeAttacks(hits: Hit[]) {
  for (const h of hits)
    run(`INSERT INTO attack_hits(log_id, hour, vhost, ip, path, status, kind, method, hits, bytes, last_s, ua, normal) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
         ON CONFLICT(log_id, hour, vhost, ip, path, status) DO UPDATE SET hits=hits+excluded.hits, bytes=max(bytes, excluded.bytes),
           last_s=max(last_s, excluded.last_s), ua=COALESCE(excluded.ua, ua), normal=min(normal, excluded.normal)`,
      [h.logId, h.hour, h.vhost, h.ip, h.path, h.status, h.kind, h.method, h.hits, h.bytes, h.last, h.ua, h.normal ? 1 : 0]);
}

const domainList = (v: unknown): string[] => { try { const a = JSON.parse(String(v || "[]")); return Array.isArray(a) ? a.map(String).filter(Boolean) : []; } catch { return []; } };
const ok = (status: number) => status >= 200 && status < 300;
const sizeText = (b: number) => (b >= 1048576 ? `${(b / 1048576).toFixed(1)} MB` : b >= 1024 ? `${Math.round(b / 1024)} KB` : `${b} bytes`);
/** An answer of (about) the same size to two other attack paths of the log in the last 7 days: the site's own default page
 *  (a rewrite, a redirect to the home page, a single-page app answering every unknown path), not the file asked for. */
export function defaultPage(logId: number, path: string, bytes: number, now = Date.now() / 1000): boolean {
  const d = Math.max(64, bytes * 0.02);
  return Number(one<{ n: number }>(`SELECT count(DISTINCT path) AS n FROM attack_hits WHERE log_id=$1 AND hour >= $2 AND status BETWEEN 200 AND 299
    AND bytes BETWEEN $3 AND $4 AND path<>$5`, [logId, Math.floor(now / 3600) * 3600 - 7 * 86400, bytes - d, bytes + d, path])?.n ?? 0) >= 2;
}

/** server-minutes already reported: `${serverId}|${minute}` */
const reported = new Set<string>();
const top = (m: Map<string, number>, n: number) => [...m].sort((a, b) => b[1] - a[1]).slice(0, n);
/** Alerts for live rows (just written) and the live minutes: an attack answered OK, and a flood on a server. */
export async function alertAttacks(hits: Hit[], minutes: Minute[] = []) {
  if (!hits.length && !minutes.length) return;
  const logs = new Map(q<{ id: number; sid: number; name: string; group_id: number | null; path: string; domains: string }>(
    "SELECT l.id, s.id AS sid, s.name, s.group_id, l.path, l.domains FROM log_sources l JOIN servers s ON s.id=l.server_id WHERE NOT s.deleting").map((l) => [Number(l.id), l]));
  const site = (h: Hit, l: { path: string; domains: string }) => h.vhost || domainList(l.domains)[0] || l.path.split("/").pop();
  for (const h of hits) {
    const l = logs.get(h.logId);
    // the page's normal answer (same size) is the page ignoring the attack in its parameter
    if (!l || !ok(h.status) || h.normal) continue;
    const rule = rulesFor("attack_ok", { serverId: l.sid, groupId: l.group_id })[0];
    if (!rule || defaultPage(h.logId, h.path, h.bytes)) continue;
    await raise({ rule, fingerprint: `attack:ok:${h.logId}:${h.path.slice(0, 300)}`, category: "security", severity: rule.severity, serverId: l.sid, event: true,
      value: h.bytes, title: `${site(h, l)}: ${h.path.slice(0, 80)} answered ${h.status}`,
      message: `${h.ip} asked for ${h.path.slice(0, 300)} (${KIND_LABEL[h.kind]}) on ${l.name} and got ${h.status}, ${sizeText(h.bytes)}.`,
      snapshot: { ip: h.ip, path: h.path, status: h.status, bytes: h.bytes, kind: h.kind, ua: h.ua } });
  }
  // floods: a server's attack requests in one minute (all its logs together)
  const now = Math.floor(Date.now() / 60000) * 60;
  for (const k of reported) if (Number(k.split("|")[1]) < now - 600) reported.delete(k);
  const perServer = new Map<string, { sid: number; name: string; group_id: number | null; minute: number; n: number; ips: Map<string, number>; paths: Map<string, number> }>();
  for (const m of minutes) {
    const l = logs.get(m.logId);
    if (!l) continue;
    const k = `${l.sid}|${m.minute}`;
    const x = perServer.get(k) ?? perServer.set(k, { sid: l.sid, name: l.name, group_id: l.group_id, minute: m.minute, n: 0, ips: new Map(), paths: new Map() }).get(k)!;
    x.n += m.n;
    for (const [ip, n] of m.ips) x.ips.set(ip, (x.ips.get(ip) ?? 0) + n);
    for (const [p, n] of m.paths) x.paths.set(p, (x.paths.get(p) ?? 0) + n);
  }
  for (const [k, x] of perServer) {
    if (reported.has(k)) continue;
    const rule = rulesFor("attack_min", { serverId: x.sid, groupId: x.group_id })[0];
    if (!rule || x.n < rule.threshold) continue;
    reported.add(k);
    const ips = top(x.ips, 3), at = new Date(x.minute * 1000).toISOString().slice(11, 16);
    await raise({ rule, fingerprint: `attack:min:${x.sid}`, category: "security", severity: rule.severity, serverId: x.sid, event: true, value: x.n,
      title: `${x.name}: ${x.n} attack requests in a minute`,
      message: `${at} UTC: ${x.n} attack requests from ${x.ips.size} IP(s) — ${ips.map(([ip, n]) => `${ip} ×${n}`).join(", ")}. Most asked: ${top(x.paths, 4).map(([p]) => p.slice(0, 60)).join(", ")}.`,
      snapshot: { minute: x.minute, requests: x.n, ips: ips } });
  }
}

// ---------------- the page ----------------
export interface AttackView {
  from: number; to: number;
  totals: { requests: number; ips: number; ok: number; sites: number };
  kinds: { kind: AttackKind; requests: number; ips: number }[];
  /** attacks answered 2xx: what may have been served */
  ok: { site: string; server: string; path: string; status: number; bytes: number; hits: number; ips: string[]; kind: AttackKind; last: number; defaultPage: boolean;
    /** why an answer served nothing, from its size: the page's usual size (the attack text was ignored), or the size the site
     *  answers every unknown path with (`sameAs` other attack paths). null: no such evidence, it may have served something */
    why: "normal" | "catchall" | null; sameAs: number;
    /** the reply itself, when the server's ModSecurity audit log keeps the replies to attacks (masked, cut at 8 KB) */
    response: { ts: number; contentType: string | null; body: string; truncated: boolean } | null;
    /** the server's audit log is read (replies can be captured there) */
    capture: boolean }[];
  /** per server and site: the attacks it got */
  sites: { site: string; server: string; requests: number; ips: number; paths: number; ok: number; last: number }[];
  ips: { ip: string; requests: number; kinds: AttackKind[]; paths: number; codes: [number, number][]; sites: string[]; servers: string[]; first: number; last: number; ok: number; ua: string | null;
    /** `served`: a 2xx that may have served what was asked for (not the site's default page) */
    items: { path: string; status: number; hits: number; kind: AttackKind; served?: boolean }[] }[];
  paths: { path: string; kind: AttackKind; requests: number; ips: number; codes: [number, number][]; sites: string[]; servers: string[]; last: number; served: boolean }[];
  servers: { id: number; name: string }[];
}
const addCode = (m: Map<number, number>, c: number, n: number) => m.set(c, (m.get(c) ?? 0) + n);
const codeList = (m: Map<number, number>) => [...m].sort((a, b) => b[1] - a[1]);

/** The attacks of [from, to) (unix s), of one server or all. Times in the result are ms. */
export function attackView(from: number, to: number, serverId?: number): AttackView {
  const logs = new Map(q<{ id: number; path: string; domains: string; server: string; sid: number }>(`SELECT l.id, l.path, l.domains, s.name AS server, s.id AS sid
    FROM log_sources l JOIN servers s ON s.id=l.server_id WHERE NOT s.deleting`).map((l) => [Number(l.id), l]));
  const siteOf = (logId: number, vhost: string) => { const l = logs.get(logId)!; return vhost || domainList(l.domains)[0] || l.path.split("/").pop()!; };
  const rows = q<{ log_id: number; vhost: string; ip: string; path: string; status: number; kind: AttackKind; hits: number; bytes: number; last_s: number; hour: number; ua: string | null; normal: number }>(
    `SELECT log_id, vhost, ip, path, status, kind, hits, bytes, last_s, hour, ua, normal FROM attack_hits WHERE hour >= $1 AND hour < $2 ORDER BY last_s DESC LIMIT 100000`,
    [Math.floor(from / 3600) * 3600, to]).filter((r) => logs.has(Number(r.log_id)) && (!serverId || logs.get(Number(r.log_id))!.sid === serverId));

  type IpA = AttackView["ips"][number] & { kindSet: Set<AttackKind>; pathSet: Set<string>; siteSet: Set<string>; serverSet: Set<string>; codeMap: Map<number, number>; itemMap: Map<string, { path: string; status: number; hits: number; kind: AttackKind }> };
  type PathA = { path: string; kind: AttackKind; requests: number; ipSet: Set<string>; codeMap: Map<number, number>; siteSet: Set<string>; serverSet: Set<string>; last: number };
  type SiteA = { site: string; server: string; requests: number; ipSet: Set<string>; pathSet: Set<string>; last: number };
  const siteMap = new Map<string, SiteA>();
  type OkA = AttackView["ok"][number] & { ipSet: Set<string>; logId: number; sid: number; normal: boolean };
  const ips = new Map<string, IpA>(), paths = new Map<string, PathA>(), oks = new Map<string, OkA>();
  const kinds = new Map<AttackKind, { requests: number; ips: Set<string> }>();
  const sites = new Set<string>();
  let requests = 0;
  for (const r of rows) {
    const logId = Number(r.log_id), site = siteOf(logId, r.vhost), server = logs.get(logId)!.server;
    requests += r.hits; sites.add(site);
    const k = kinds.get(r.kind) ?? kinds.set(r.kind, { requests: 0, ips: new Set() }).get(r.kind)!;
    k.requests += r.hits; k.ips.add(r.ip);

    let ip = ips.get(r.ip);
    if (!ip) {
      ip = { ip: r.ip, requests: 0, kinds: [], paths: 0, codes: [], sites: [], servers: [], first: r.hour, last: r.last_s, ok: 0, ua: r.ua, items: [],
        kindSet: new Set(), pathSet: new Set(), siteSet: new Set(), serverSet: new Set(), codeMap: new Map(), itemMap: new Map() };
      ips.set(r.ip, ip);
    }
    ip.requests += r.hits; ip.kindSet.add(r.kind); ip.pathSet.add(r.path); ip.siteSet.add(site); ip.serverSet.add(server); addCode(ip.codeMap, r.status, r.hits);
    ip.first = Math.min(ip.first, r.hour); ip.last = Math.max(ip.last, r.last_s); if (ok(r.status)) ip.ok += r.hits;
    const ik = `${r.path}|${r.status}`, it = ip.itemMap.get(ik);
    if (it) it.hits += r.hits; else ip.itemMap.set(ik, { path: r.path, status: r.status, hits: r.hits, kind: r.kind });

    const p = paths.get(r.path) ?? paths.set(r.path, { path: r.path, kind: r.kind, requests: 0, ipSet: new Set(), codeMap: new Map(), siteSet: new Set(), serverSet: new Set(), last: 0 }).get(r.path)!;
    p.requests += r.hits; p.ipSet.add(r.ip); addCode(p.codeMap, r.status, r.hits); p.siteSet.add(site); p.serverSet.add(server); p.last = Math.max(p.last, r.last_s);
    const sk = `${server}|${site}`;
    const sa = siteMap.get(sk) ?? siteMap.set(sk, { site, server, requests: 0, ipSet: new Set(), pathSet: new Set(), last: 0 }).get(sk)!;
    sa.requests += r.hits; sa.ipSet.add(r.ip); sa.pathSet.add(r.path); sa.last = Math.max(sa.last, r.last_s);

    if (ok(r.status)) {
      const okk = `${logId}|${site}|${r.path}|${r.status}`;
      const o = oks.get(okk) ?? oks.set(okk, { site, server, path: r.path, status: r.status, bytes: 0, hits: 0, ips: [], kind: r.kind, last: 0, defaultPage: false, why: null, sameAs: 0, response: null, capture: false, ipSet: new Set(), logId, sid: logs.get(logId)!.sid, normal: true }).get(okk)!;
      o.hits += r.hits; o.normal &&= !!r.normal; o.bytes = Math.max(o.bytes, r.bytes); o.ipSet.add(r.ip); o.last = Math.max(o.last, r.last_s);
    }
  }
  // the site's default page: (about) the same size answered to three or more attack paths of one log
  const perLog = new Map<number, OkA[]>();
  for (const o of oks.values()) (perLog.get(o.logId) ?? perLog.set(o.logId, []).get(o.logId)!).push(o);
  const sameN = new Map<OkA, number>();
  for (const l of perLog.values()) for (const o of l) sameN.set(o, new Set(l.filter((x) => x.path !== o.path && near(x.bytes, o.bytes)).map((x) => x.path)).size);
  const same = (o: OkA) => sameN.get(o) ?? 0;
  const why = (o: OkA): AttackView["ok"][number]["why"] => (o.normal ? "normal" : same(o) >= 2 ? "catchall" : null);
  const capturing = auditServers();
  const harmless = (o: OkA) => why(o) != null;
  const exposedPer = new Map<string, number>(), served = new Set<string>();
  for (const o of oks.values()) if (!harmless(o)) { exposedPer.set(`${o.server}|${o.site}`, (exposedPer.get(`${o.server}|${o.site}`) ?? 0) + 1); served.add(`${o.path}|${o.status}`); }
  const isServed = (path: string, status: number) => served.has(`${path}|${status}`);

  return {
    from: from * 1000, to: to * 1000,
    totals: { requests, ips: ips.size, ok: [...oks.values()].filter((o) => !harmless(o)).length, sites: sites.size },
    kinds: [...kinds].map(([kind, k]) => ({ kind, requests: k.requests, ips: k.ips.size })).sort((a, b) => b.requests - a.requests),
    ok: [...oks.values()].map((o) => ({ site: o.site, server: o.server, path: o.path, status: o.status, bytes: o.bytes, hits: o.hits, kind: o.kind,
      ips: [...o.ipSet].slice(0, 20), last: o.last * 1000, defaultPage: harmless(o), why: why(o), sameAs: same(o),
      response: attackResponse(o.sid, o.path, from, to), capture: capturing.has(o.sid) }))
      .sort((a, b) => Number(a.defaultPage) - Number(b.defaultPage) || b.last - a.last),
    ips: [...ips.values()].sort((a, b) => b.requests - a.requests).slice(0, 1000).map((v) => ({
      ip: v.ip, requests: v.requests, kinds: [...v.kindSet], paths: v.pathSet.size, codes: codeList(v.codeMap), sites: [...v.siteSet], servers: [...v.serverSet],
      first: v.first * 1000, last: v.last * 1000, ok: [...v.itemMap.values()].filter((x) => isServed(x.path, x.status)).reduce((a, x) => a + x.hits, 0), ua: v.ua,
      items: [...v.itemMap.values()].sort((a, b) => b.hits - a.hits).slice(0, 100).map((x) => ({ ...x, served: isServed(x.path, x.status) })) })),
    paths: [...paths.values()].sort((a, b) => b.ipSet.size - a.ipSet.size || b.requests - a.requests).slice(0, 1000).map((p) => ({
      path: p.path, kind: p.kind, requests: p.requests, ips: p.ipSet.size, codes: codeList(p.codeMap), sites: [...p.siteSet], servers: [...p.serverSet], last: p.last * 1000,
      served: [...p.codeMap.keys()].some((c) => isServed(p.path, c)) })),
    sites: [...siteMap.values()].map((s) => ({ site: s.site, server: s.server, requests: s.requests, ips: s.ipSet.size, paths: s.pathSet.size,
      ok: exposedPer.get(`${s.server}|${s.site}`) ?? 0, last: s.last * 1000 })).sort((a, b) => b.ok - a.ok || b.requests - a.requests),
    servers: [...new Map([...logs.values()].map((l) => [l.sid, l.server]))].map(([id, name]) => ({ id: Number(id), name })).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

// ---------------- a rule for what was seen (used by sec/findings.ts) ----------------
/** Cloudflare expression matching the kinds of attack seen (never a site's own pages: dot-folders by name only) */
export function attackExpression(kinds: Set<AttackKind>, scriptExts: string[]): string {
  const c: string[] = [];
  const has = (k: AttackKind) => kinds.has(k);
  if (has("secrets")) c.push('(http.request.uri.path contains "/.env" or http.request.uri.path contains "/.git" or http.request.uri.path contains "/.aws" or http.request.uri.path contains "/.svn" or http.request.uri.path contains "/.ssh" or http.request.uri.path contains "/.htaccess")');
  if (has("admin")) c.push('(http.request.uri.path contains "phpinfo" or http.request.uri.path contains "/wp-" or http.request.uri.path contains "phpunit" or http.request.uri.path contains "/actuator" or http.request.uri.path contains "/cgi-bin/")');
  if (has("traversal")) c.push('(http.request.uri contains "../" or lower(http.request.uri) contains "..%2f" or lower(http.request.uri) contains "%2e%2e")');
  if (scriptExts.length) c.push(`(http.request.uri.path.extension in {${scriptExts.map((e) => `"${e}"`).join(" ")}})`);
  return c.join("\nor ");
}
