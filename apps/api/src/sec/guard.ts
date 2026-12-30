// Security watch of the servers themselves: who tries to log in over SSH, who tries or reaches a database, and whether web
// traffic arrives directly or through Cloudflare. Every two minutes one short read-only command per server (lowest priority,
// only what was logged since the last look), one server after the other. Nothing runs on a server in between.
import { one, nowS } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { shQuote } from "../ssh/transport.js";
import { isCloudflare, isInternal, ownAddress } from "../omn/rate.js";
import { tailers } from "../omn/tailer.js";
import { handle, settle, type ActOpts } from "./act.js";
import { isIp, protectedIp, remember, threats, type ThreatIn } from "./store.js";
import { webThreats } from "./web.js";
import { allowedFrom, dbAccess, refreshDbAccess, type DbAccess } from "./dbaccess.js";

export const DB_PORTS: Record<number, string> = {
  3306: "MySQL", 33060: "MySQL X", 5432: "PostgreSQL", 5433: "PostgreSQL", 6432: "PgBouncer", 6379: "Redis", 27017: "MongoDB", 27018: "MongoDB", 1433: "SQL Server", 1521: "Oracle",
  9042: "Cassandra", 9200: "Elasticsearch", 5984: "CouchDB", 11211: "Memcached", 8123: "ClickHouse", 7687: "Neo4j",
};
const DB_PROC: [RegExp, string][] = [[/^(mysqld|mariadbd)$/, "MySQL"], [/^(postgres|postmaster)$/, "PostgreSQL"], [/^(redis|valkey)-server$/, "Redis"], [/^mongod$/, "MongoDB"], [/^clickhouse/, "ClickHouse"],
  [/^pgbouncer$/, "PgBouncer"], [/^memcached$/, "Memcached"], [/^sqlservr$/, "SQL Server"], [/^(tnslsnr|oracle)/, "Oracle"], [/^beam\.smp$/, "CouchDB"]];
/** programs that may run a database on its usual port: Java (Elasticsearch, OpenSearch, Cassandra, Neo4j) and the ones a
 *  container's port is published through */
const MAY_BE_DB = /^(java|docker-proxy|rootlessport|conmon|containerd|podman|slirp4netns|pasta)/;
/** IPv4 loopback written the IPv6 way (Java lists a localhost-only port as ::ffff:127.0.0.1) */
export const isLoopback = (addr: string) => /^(127\.|::1$|::ffff:127\.|localhost$)/i.test(addr.replace(/^\[|\]$/g, "").replace(/%.*$/, ""));
const DB_LOGS = ["/var/log/mysql/error.log", "/var/log/mysqld.log", "/var/log/mariadb/mariadb.log", "/var/log/mongodb/mongod.log"];
const DB_LOG_LINES = "Access denied for user|password authentication failed|no pg_hba.conf entry|connection received: host=|Authentication failed|Failed to authenticate";
const SSH_LINES = "Failed (password|keyboard)|Invalid user |Accepted |Connection closed by (authenticating|invalid) user |message repeated";

// ---------------- parsing (pure) ----------------
export interface Try { at: number; ip: string; user: string; n: number; ok: boolean; pid: string; kind: "failed" | "invalid" | "closed" | "ok" }
const IP = "([0-9a-fA-F.:]+)";
const SSH_RE: [RegExp, Try["kind"]][] = [
  [new RegExp(`^Accepted \\S+ for (\\S+) from ${IP} port \\d+`), "ok"],
  [new RegExp(`^Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?(.*) from ${IP} port \\d+(?: ssh2.*)?$`), "failed"],
  [new RegExp(`^Invalid user (.*) from ${IP}(?: port \\d+)?$`), "invalid"],
  [new RegExp(`^Connection closed by (?:authenticating|invalid) user (.*) ${IP} port \\d+ \\[preauth\\]$`), "closed"],
];
/** One sshd log line ("<unix time> host sshd[pid]: …", journalctl -o short-unix) as a login try. The address is always the LAST
 *  one of the line: the text before it holds the user name, which the attacker chooses. */
export function sshTry(line: string): Try | null {
  const m = line.match(/^(\d{9,})(?:\.\d+)? \S+ (?:sshd|sshd-session)\[(\d+)\]: (.*)$/);
  if (!m) return null;
  let text = m[3].trim(), n = 1;
  const rep = text.match(/^message repeated (\d+) times: \[ (.*)\]$/);
  if (rep) { n = Math.min(1000, Number(rep[1])); text = rep[2].trim(); }
  for (const [re, kind] of SSH_RE) {
    const x = text.match(re);
    if (!x) continue;
    const ip = x[2].replace(/^::ffff:/i, "");
    return isIp(ip) ? { at: Number(m[1]), ip, user: x[1].slice(0, 64), n, ok: kind === "ok", pid: m[2], kind } : null;
  }
  return null;
}

export interface SshIp { n10: number; day: number; users: number; names: string[]; first: number; last: number; gotIn: boolean }
const countFrom = (t: [number, number][], from: number) => { let n = 0; for (const [at, k] of t) if (at >= from) n += k; return n; };
/** The login tries of one server over a day, per address. */
export class SshWatch {
  private ips = new Map<string, { t: [number, number][]; users: Set<string>; pids: Map<string, string>; gotIn: boolean }>();
  last = 0;
  /** Take new lines. Returns the accepted logins among them, with the failed tries of that address in the day before. */
  feed(lines: string[]): { ip: string; user: string; at: number; failedBefore: number }[] {
    const ok: { ip: string; user: string; at: number; failedBefore: number }[] = [];
    for (const l of lines) {
      const t = sshTry(l);
      if (!t) continue;
      this.last = Math.max(this.last, t.at);
      let c = this.ips.get(t.ip);
      if (t.ok) {
        const failedBefore = c ? countFrom(c.t, t.at - 86400) : 0;
        ok.push({ ip: t.ip, user: t.user, at: t.at, failedBefore });
        if (c && failedBefore >= 10) c.gotIn = true;
        continue;
      }
      if (!c) { if (this.ips.size >= 20000) continue; c = { t: [], users: new Set(), pids: new Map(), gotIn: false }; this.ips.set(t.ip, c); }
      if (t.user && c.users.size < 200) c.users.add(t.user);
      // one connection logs the same try up to three times: "Invalid user x", "Failed password for invalid user x", "Connection closed by invalid user x"
      const before = c.pids.get(t.pid);
      if (c.pids.size > 2000) c.pids.clear();
      c.pids.set(t.pid, t.kind);
      if (t.kind === "closed" && before) continue;
      if (t.kind === "failed" && before === "invalid") { if (t.n > 1) c.t.push([t.at, t.n - 1]); continue; }
      c.t.push([t.at, t.n]);
      if (c.t.length > 3000) c.t.splice(0, 1000);
    }
    return ok;
  }
  list(now = nowS()): Map<string, SshIp> {
    const out = new Map<string, SshIp>();
    for (const [ip, c] of this.ips) {
      c.t = c.t.filter(([at]) => at > now - 86400);
      if (!c.t.length) { this.ips.delete(ip); continue; }
      out.set(ip, { n10: countFrom(c.t, now - 600), day: countFrom(c.t, 0), users: c.users.size, names: [...c.users].slice(0, 6), first: c.t[0][0], last: c.t[c.t.length - 1][0], gotIn: c.gotIn });
    }
    return out;
  }
}
/** Guessing, not a person who mistyped: many tries in minutes, over a day, or with many user names. */
export const sshAttack = (s: SshIp) => s.n10 >= 10 || s.day >= 30 || (s.users >= 5 && s.day >= 8);

export interface DbFail { ip: string; user: string; name: string }
/** Refused database logins from the databases' own logs. `pids`: PostgreSQL names the address only when the connection starts. */
export function dbFails(lines: string[], pids = new Map<string, string>()): DbFail[] {
  const out: DbFail[] = [];
  for (const l of lines) {
    let m = l.match(/Access denied for user '(.*)'@'([^']+)' \(using password/);
    if (m) { if (isIp(m[2])) out.push({ ip: m[2], user: m[1].slice(0, 64), name: "MySQL" }); continue; }
    const pid = l.match(/\[(\d+)\]/)?.[1] ?? "";
    m = l.match(/connection received: host=([0-9a-fA-F.:]+)/);
    if (m) { if (pids.size > 5000) pids.clear(); if (isIp(m[1])) pids.set(pid, m[1]); continue; }
    m = l.match(/password authentication failed for user "(.*)"/);
    if (m) { const ip = pids.get(pid); if (ip) out.push({ ip, user: m[1].slice(0, 64), name: "PostgreSQL" }); continue; }
    m = l.match(/no pg_hba\.conf entry for host "([0-9a-fA-F.:]+)", user "(.*?)"/);
    if (m) { if (isIp(m[1])) out.push({ ip: m[1], user: m[2].slice(0, 64), name: "PostgreSQL" }); continue; }
    m = l.match(/Authentication failed.*"(?:client|remote)":"([0-9a-fA-F.:]+):\d+"/) ?? l.match(/Failed to authenticate .* from client ([0-9a-fA-F.]+):\d+/);
    if (m && isIp(m[1])) out.push({ ip: m[1], user: "", name: "MongoDB" });
  }
  return out;
}

export interface Listen { port: number; addr: string; proc: string; local: boolean }
/** One line of `ss -ltnpH`. */
export function parseListen(line: string): Listen | null {
  const m = line.trim().match(/^LISTEN\s+\d+\s+\d+\s+(\S+):(\d+)\s+\S+(?:\s+users:\(\("([^"]+)")?/);
  if (!m) return null;
  const addr = m[1].replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  return { port: Number(m[2]), addr, proc: m[3] ?? "", local: isLoopback(addr) };
}
/** The database behind a listening port: by its program when that is known; by the port only when the program is not
 *  known (no sudo) or may be one (Java, a container). Another program on a database's usual port is not that database. */
export const dbName = (l: { port: number; proc: string }) => DB_PROC.find(([re]) => re.test(l.proc))?.[1]
  ?? (DB_PORTS[l.port] && (!l.proc || MAY_BE_DB.test(l.proc)) ? DB_PORTS[l.port] : null);

// ---------------- state per server ----------------
export interface GuardState {
  at: number; error: string | null;
  sshPorts: number[]; ssh: { ips: number; tries: number; top: { ip: string; tries: number; users: string[] }[] };
  db: { port: number; name: string; addr: string; local: boolean; outside: string[];
    /** who may reach it, from the server's own config (dbaccess.ts); outside = connections it does not allow */
    access?: Pick<DbAccess, "reach" | "allowed" | "why" | "by"> }[];
  /** web connections seen open: from Cloudflare, from visitors directly */
  web: { cloudflare: number; direct: number };
}
interface Mem {
  state: GuardState | null; ssh: SshWatch;
  /** database logs: bytes read so far */
  offsets: Map<string, number>; pids: Map<string, string>; dbTries: Map<string, { t: number[]; users: Set<string>; name: string }>;
  /** outside addresses seen on a database port, and when they were last acted on */
  seenDb: Map<string, number>;
  direct: Set<string>; cf: number; plain: number; busy: boolean; fails: number; next: number;
}
const mem = new Map<number, Mem>();
const memOf = (id: number): Mem => mem.get(id) ?? mem.set(id, { state: null, ssh: new SshWatch(), offsets: new Map(), pids: new Map(), dbTries: new Map(), seenDb: new Map(), direct: new Set(), cf: 0, plain: 0, busy: false, fails: 0, next: 0 }).get(id)!;
export const guardState = (serverId: number): GuardState | null => mem.get(serverId)?.state ?? null;

/** Does this web client reach the server itself? null: not known yet. */
export function reachesDirectly(serverId: number, ip: string): boolean | null {
  const m = mem.get(serverId);
  if (!m) return null;
  if (m.direct.has(ip)) return true;
  if (m.cf + m.plain < 20) return null;
  return m.cf / (m.cf + m.plain) < 0.2;
}

/** The read-only command: sections @@SSH, @@LISTEN, @@PEERS, @@LOG <path> <size>. A log never read before is only measured. */
export function guardCommand(sinceS: number, offsets: Map<string, number>, dbPorts: number[], first = true): string {
  const ports = [...new Set([80, 443, ...Object.keys(DB_PORTS).map(Number), ...dbPorts])].join("|"), lines = shQuote(DB_LOG_LINES);
  const pg = [...offsets].filter(([p]) => p.startsWith("/var/log/postgresql/")).map(([p, o]) => `${shQuote(p)}) rd "$f" ${Math.floor(o)} ${lines};;`).join(" ");
  return ["renice -n 19 $$ >/dev/null 2>&1",
    `rd() { s=$(stat -c %s "$1" 2>/dev/null) || return; echo "@@LOG $1 $s"; o=$2; [ "$o" -lt 0 ] && return; [ "$s" -lt "$o" ] && o=0; [ "$s" -eq "$o" ] && return; tail -c +$((o+1)) "$1" 2>/dev/null | head -c 4000000 | grep -aE "$3" | tail -n 2000 | cut -c1-600; }`,
    "echo @@SSH",
    `command -v journalctl >/dev/null 2>&1 && timeout 40 journalctl -q --no-pager -o short-unix --since "@${Math.floor(sinceS)}" _COMM=sshd _COMM=sshd-session 2>/dev/null | grep -aE ${shQuote(SSH_LINES)} | tail -n 5000 | cut -c1-400`,
    "echo @@LISTEN; ss -ltnpH 2>/dev/null | cut -c1-300 | head -n 300",
    `echo @@PEERS; ss -tnH state established 2>/dev/null | awk '{l=$3;p=$4;sub(/.*:/,"",l);if(l !~ /^(${ports})$/)next;sub(/:[0-9]+$/,"",p);c[l" "p]++}END{for(k in c)print c[k],k}' | sort -rn | head -n 500`,
    ...DB_LOGS.map((p) => `rd ${p} ${Math.floor(offsets.get(p) ?? -1)} ${lines}`),
    `for f in $(ls -1t /var/log/postgresql/*.log 2>/dev/null | head -n 2); do case "$f" in ${pg} *) rd "$f" ${first ? -1 : 0} ${lines};; esac; done`,
    "true"].join("\n");
}

const EVERY_MS = 120_000;
/** Look at one server once. */
export async function watchServer(serverId: number, now = nowS()) {
  const agent = manager.get(serverId), m = memOf(serverId);
  if (!agent?.live.online || m.busy) return;
  m.busy = true;
  try {
    const first = !m.state;
    const r = await agent.exec(guardCommand(first ? now - 86400 : Math.max(m.ssh.last, now - 86400), m.offsets, m.state?.db.map((d) => d.port) ?? [], first), 60000);
    // nothing usable came back: what is known stays, and it is asked again later
    if (!r.stdout.includes("@@LISTEN")) throw new Error((r.stderr || "no answer").trim().split("\n").pop()!.slice(0, 200));
    await digest(serverId, r.stdout, agent.row.port, now);
    m.fails = 0;
    // a database on the network: who it is shared with, read from the configs once a day (not in this 2-minute look)
    const open = m.state?.db.filter((d) => !d.local).map((d) => d.port) ?? [];
    if (open.length) void refreshDbAccess(serverId, open).catch(() => undefined);
  } catch (e: any) {
    m.fails++;
    if (m.state) m.state = { ...m.state, error: String(e?.message ?? e).slice(0, 200) };
  } finally { m.busy = false; m.next = Date.now() + Math.min(30 * 60000, EVERY_MS * 2 ** Math.min(4, m.fails)); }
}

const names = (l: Iterable<string>, max = 6) => [...l].filter(Boolean).slice(0, max).map((n) => n.replace(/[^\w.@-]/g, "?")).join(", ");
/** Read one answer of guardCommand: update the state, and act on what stands out. */
export async function digest(serverId: number, out: string, sshPort: number, now = nowS()) {
  const m = memOf(serverId), first = !m.state;
  const sec = new Map<string, string[]>(), logs: string[][] = [];
  let cur: string[] = [];
  for (const l of out.split("\n")) {
    const h = l.match(/^@@(SSH|LISTEN|PEERS|LOG)(?: (\S+) (\d+))?$/);
    if (h) { cur = []; if (h[1] === "LOG") { m.offsets.set(h[2], Number(h[3])); logs.push(cur); } else sec.set(h[1], cur); continue; }
    if (l) cur.push(l);
  }
  const acts: [ThreatIn, ActOpts][] = [];

  // ---- SSH ----
  const seenTo = m.ssh.last;
  const listens = (sec.get("LISTEN") ?? []).map(parseListen).filter((x): x is Listen => !!x);
  const sshPorts = [...new Set(listens.filter((l) => l.proc.startsWith("sshd")).map((l) => l.port))];
  if (!sshPorts.length) sshPorts.push(sshPort);
  const sshTarget = `SSH port ${sshPorts.join(", ")}`;
  for (const l of m.ssh.feed((sec.get("SSH") ?? []).filter((x) => first || parseInt(x) > seenTo))) {
    // a login after many wrong passwords is no reason to trust the address, unless it was known before
    if (l.failedBefore < 10 || protectedIp(l.ip)) { remember(serverId, l.ip, l.user); continue; }
    acts.push([{ serverId, kind: "ssh", ip: l.ip, target: sshTarget, ports: sshPorts, level: "high", hits: l.failedBefore,
      facts: [`${l.ip} logged in over SSH as ${l.user} after ${l.failedBefore} wrong tries`, "Find out who it was. If nobody knows: change that password and look at what runs under that user"] },
      { critical: true, noAuto: "someone got in: check first who it was" }]);
  }
  const ssh = m.ssh.list(now);
  for (const [ip, s] of ssh) {
    if (!sshAttack(s) || s.gotIn || s.last < now - 1800) continue;
    acts.push([{ serverId, kind: "ssh", ip, target: sshTarget, ports: sshPorts, level: "high", hits: s.day,
      facts: [`${s.day} failed SSH logins in a day, ${s.n10} in the last 10 minutes`, `User names tried: ${names(s.names)}${s.users > s.names.length ? ` and ${s.users - s.names.length} more` : ""}`] }, {}]);
  }

  // ---- databases ----
  const byPort = new Map<number, GuardState["db"][number]>(), access = dbAccess(serverId);
  for (const l of listens) {
    const name = dbName(l);
    if (!name) continue;
    const d = byPort.get(l.port), a = access.get(l.port);
    if (!d) byPort.set(l.port, { port: l.port, name, addr: l.addr, local: l.local, outside: [], ...(a ? { access: { reach: a.reach, allowed: a.allowed, why: a.why, by: a.by } } : {}) });
    else if (d.local && !l.local) { d.local = false; d.addr = l.addr; }
  }
  for (const line of sec.get("PEERS") ?? []) {
    const p = line.match(/^\s*(\d+) (\d+) (\S+)$/);
    if (!p) continue;
    const n = Number(p[1]), port = Number(p[2]), ip = p[3].replace(/^\[|\]$/g, "").replace(/^::ffff:/i, "");
    if (!isIp(ip) || isInternal(ip)) continue;
    if (port === 80 || port === 443) {
      if (isCloudflare(ip)) m.cf += n; else { m.plain += n; if (m.direct.size > 5000) m.direct.clear(); m.direct.add(ip); }
      continue;
    }
    const d = byPort.get(port);
    // one of your servers, or an address the database is shared with on purpose (its firewall / pg_hba.conf)
    if (!d || ownAddress(ip) || allowedFrom(access.get(port), ip)) continue;
    d.outside.push(ip);
    const k = `${port}|${ip}`;
    if (now - (m.seenDb.get(k) ?? 0) < 3600) continue;
    m.seenDb.set(k, now);
    acts.push([{ serverId, kind: "db", ip, target: `${d.name} port ${port}`, ports: [port], level: "high", hits: n,
      facts: [`${ip} is connected to the ${d.name} database from the internet`, `Port ${port} listens on ${d.addr === "*" || d.addr === "::" ? "every address" : d.addr}`, "Mark it as yours if it is one of your apps. If not: block it, and close the port to the internet"] },
      { critical: true, noAuto: "it may be one of your own apps" }]);
  }
  if (m.cf + m.plain > 20000) { m.cf /= 4; m.plain /= 4; }   // recent traffic counts most
  for (const f of logs.flatMap((l) => dbFails(l, m.pids))) {
    if (isInternal(f.ip) || ownAddress(f.ip)) continue;
    const k = `${f.name}|${f.ip}`, t = m.dbTries.get(k) ?? m.dbTries.set(k, { t: [], users: new Set(), name: f.name }).get(k)!;
    t.t.push(now); if (t.users.size < 50) t.users.add(f.user);
  }
  for (const [k, t] of m.dbTries) {
    t.t = t.t.filter((x) => x > now - 86400).slice(-5000);
    if (!t.t.length) { m.dbTries.delete(k); continue; }
    const n10 = t.t.filter((x) => x > now - 600).length;
    if ((n10 < 10 && t.t.length < 30) || t.t[t.t.length - 1] < now - 1800) continue;
    const ports = [...byPort.values()].filter((d) => d.name === t.name).map((d) => d.port);
    if (!ports.length) ports.push(Number(Object.entries(DB_PORTS).find(([, n]) => n === t.name)![0]));
    acts.push([{ serverId, kind: "db", ip: k.slice(k.indexOf("|") + 1), target: `${t.name} port ${ports.join(", ")}`, ports, level: "high", hits: t.t.length,
      facts: [`${t.t.length} refused ${t.name} logins in a day, ${n10} in the last 10 minutes`, ...(names(t.users) ? [`User names tried: ${names(t.users)}`] : [])] }, {}]);
  }

  const top = [...ssh].filter(([ip]) => !isInternal(ip)).sort((a, b) => b[1].day - a[1].day);
  m.state = { at: now, error: null, sshPorts,
    ssh: { ips: top.length, tries: top.reduce((a, [, s]) => a + s.day, 0), top: top.slice(0, 5).map(([ip, s]) => ({ ip, tries: s.day, users: s.names })) },
    db: [...byPort.values()], web: { cloudflare: Math.round(m.cf), direct: Math.round(m.plain) } };
  for (const [t, o] of acts) await handle(t, o);
}

/** The web clients that stand out right now, from the access logs. */
export async function watchWeb() {
  for (const t of webThreats(tailers.webSuspects())) {
    const direct = reachesDirectly(t.serverId, t.ip);
    await handle(t, direct == null ? { noAuto: "not known yet whether it arrives through Cloudflare" } : { direct });
  }
}

let timer: NodeJS.Timeout | null = null, running = false;
export function startGuard(log: (m: string) => void) {
  if (timer) return;
  const tick = async () => {
    if (running) return;
    running = true;
    try {
      for (const id of [...mem.keys()]) if (!manager.get(id)) mem.delete(id);
      for (const id of [...manager.agents.keys()]) if (Date.now() >= memOf(id).next) await watchServer(id).catch((e) => log(`security watch of server ${id}: ${e?.message ?? e}`));
      await watchWeb();
      await settle();
    } catch (e: any) { log(`security watch: ${e?.message ?? e}`); } finally { running = false; }
  };
  setTimeout(() => void tick(), 45_000).unref();
  timer = setInterval(() => void tick(), 30_000);
  timer.unref();
}

/** The attacks of the last day, for the AI and the overview. */
export const openThreats = (serverId?: number, limit = 50) => threats(
  `state IN ('suggested','blocked','cloudflare') AND last_s > $1${serverId ? " AND server_id=$2" : ""} ORDER BY level, last_s DESC LIMIT ${Math.floor(limit)}`,
  serverId ? [nowS() - 86400, serverId] : [nowS() - 86400]);
/** Is the address of a known login? (30 days) */
export const knownLogin = (ip: string) => !!one("SELECT 1 AS x FROM sec_known WHERE ip=$1 AND last_s > $2", [ip, nowS() - 30 * 86400]);
