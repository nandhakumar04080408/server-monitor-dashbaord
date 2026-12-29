// What happened on a server at a given time, as short facts (for ai/why.ts): services and apps that stopped, were killed or
// came back, memory, disk, updates, commands somebody ran, and the error lines a program wrote then. The commands are fixed,
// read-only and run at the lowest priority; the text they return is stripped of secrets before anything else sees it.
import { q, one, nowS } from "../db/index.js";
import { shQuote } from "../ssh/transport.js";
import { maskSecrets } from "../omn/tailer.js";

const MIN = 60;
export interface Fact {
  at: number | null;                       // unix s; null: a state, or a log line without a time
  kind: "call" | "event" | "log" | "state" | "found";   // found: what the failing address itself leads to
  text: string; server?: string; n?: number;
}

/** No passwords, tokens or logins inside addresses; no colours; one line. */
export const scrub = (s: string, max = 220) => maskSecrets(s.replace(/\x1b\[[0-9;]*m/g, "")).replace(/:\/\/[^\s/@]*@/g, "://***@")
  .replace(/\bbearer\s+[\w.~+/-]+=*/gi, "Bearer ***")
  .replace(/\b([\w-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|authorization))(["']?\s*[=:]\s*["']?)(?:basic\s+)?[^\s"',;}]+/gi, "$1$2***")
  .replace(/\s+/g, " ").trim().slice(0, max);
const BAD = "error|exception|fatal|refused|time[d]? ?out|killed|econn|enotfound|epipe|heap|denied|no space|cannot|unable|unhandled|disconnect|closed|shut(ting)? ?down|signal|crash|out of memory|corrupt|exited|fail";
const zone = (z: string) => { const m = z.match(/^([+-])(\d{2})(\d{2})$/); return m ? (Number(m[2]) * 60 + Number(m[3])) * (m[1] === "+" ? 1 : -1) : 0; };
const two = (n: number) => String(n).padStart(2, "0");
/** A date and time in a log line as unix seconds: its own zone, else local time or UTC, whichever falls in the window. */
export function lineTime(l: string, tzo: number, from: number, to: number): number | null {
  const m = l.match(/(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:[.,]\d+)?\s?(Z|UTC|[+-]\d{2}:?\d{2})?/);
  if (!m) return null;
  const utc = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000;
  if (m[7]) return /^[ZU]/.test(m[7]) ? utc : utc - zone(m[7].replace(":", "")) * MIN;
  const here = utc - tzo * MIN, inside = (x: number) => x >= from && x <= to;
  return inside(here) || !inside(utc) ? here : utc;
}
/** The same line again and again (a crash loop, a reconnect): once, with how often and since when. */
export function fold(facts: Fact[], max = 999): Fact[] {
  const by = new Map<string, Fact>();
  for (const f of facts) {
    const k = `${f.server ?? ""}|${f.kind}|${f.text.replace(/0x[0-9a-f]+|[0-9a-f]{8,}|\d+/gi, "#")}`, o = by.get(k);
    if (!o) by.set(k, { ...f, n: f.n ?? 1 });
    else { o.n = (o.n ?? 1) + (f.n ?? 1); if (f.at != null && (o.at == null || f.at < o.at)) { o.at = f.at; o.text = f.text; } }
  }
  return [...by.values()].sort((a, b) => (a.at ?? Infinity) - (b.at ?? Infinity)).slice(0, max);
}

// ---------------- the server's own record ----------------
const VERBS = "systemctl|service|pm2|reboot|shutdown|poweroff|kill|killall|pkill|docker|rm|mv|apt|apt-get|dnf|yum|a2ensite|a2dissite|a2enmod|a2dismod|apachectl|ufw";
/** Read-only: what systemd, the kernel, PM2, Docker and the package manager noted in a stretch of time, and who ran what. */
export function eventsCommand(from: number, to: number, pm2Logs: string[]): string {
  const a = Math.floor(from), b = Math.ceil(to), j = `timeout 20 journalctl -q --no-pager -o short-unix --since @${a} --until @${b}`;
  return ["renice -n 19 $$ >/dev/null 2>&1", "export LC_ALL=C", `echo "@@NOW $(date +%s) $(date +%z) $(cut -d. -f1 /proc/uptime 2>/dev/null)"`,
    "echo @@UNITS", "timeout 15 systemctl show '*.service' -p Id -p ActiveState -p Result -p ExecMainStatus -p ActiveEnterTimestampMonotonic -p InactiveEnterTimestampMonotonic 2>/dev/null",
    "if command -v journalctl >/dev/null 2>&1; then",
    `echo @@JOURNAL; ${j} _PID=1 2>/dev/null | grep -aE 'Stopp|Started|[Ff]ail|exited|killed|oom' | grep -avE 'session|user@|User Manager|slice' | head -n 600 | cut -c1-300`,
    `echo @@KERNEL; ${j} -k 2>/dev/null | grep -aiE 'out of memory|killed process|I/O error|segfault|no space|read-only' | head -n 40 | cut -c1-300`,
    `echo @@SUDO; ${j} _COMM=sudo 2>/dev/null | grep -aE 'COMMAND=(/[a-z/]*/)?(${VERBS}) ' | head -n 40 | cut -c1-300`, "fi",
    "echo @@PKG; grep -h -aE '^[-0-9]+ [:0-9]+ (upgrade|install|remove) ' /var/log/dpkg.log 2>/dev/null | tail -n 400 | cut -c1-200",
    // only where Docker runs already: asking it must never start it
    `echo @@DOCKER; if pgrep -x dockerd >/dev/null 2>&1; then timeout 8 docker events --since ${a} --until ${b} --filter type=container --filter event=die --filter event=start --filter event=oom --filter event=stop --format '{{.Time}} {{.Action}} {{index .Actor.Attributes "name"}} {{index .Actor.Attributes "exitCode"}}' 2>/dev/null | head -n 200; fi`,
    ...pm2Logs.slice(0, 4).map((f) => `echo @@PM2; tail -c 20000000 -- ${shQuote(f)} 2>/dev/null | grep -aE 'exited with code|Stopping app|starting in|max memory|Change detected|Reloading|New PM2 Daemon' | tail -n 2000 | cut -c1-240`),
    `echo @@LISTEN; ss -ltnpH 2>/dev/null | awk '{p=$4;sub(/.*:/,"",p);n=$0;if(!sub(/.*users:\\(\\("/,"",n))n="";sub(/".*/,"",n);print p,n}' | sort -u | head -n 300`,
    `echo @@DISK; df -P -k 2>/dev/null | awk 'NR>1&&$1~/^\\//{sub(/%/,"",$5);if($5>=95)print $5,$6}'; df -P -i 2>/dev/null | awk 'NR>1&&$1~/^\\//{sub(/%/,"",$5);if($5>=95)print $5,$6,"inodes"}'`, "true"].join("\n");
}

export interface Seen { tzo: number; facts: Fact[]; listens: Map<number, string> }
const SERVES = /mongo|mysql|maria|postgres|redis|apache|nginx|node|php|docker|systemd|libc6|openssl/;
/** Read the answer of eventsCommand. `near`: the times that matter (around the first and the last failure). */
export function readEvents(out: string, near: (at: number) => boolean, server?: string): Seen {
  const sec = new Map<string, string[]>();
  let cur: string[] = [];
  const head = out.match(/^@@NOW (\d+) (\S+) ?(\d*)$/m), now = Number(head?.[1]) || nowS(), tzo = zone(head?.[2] ?? ""), up = Number(head?.[3]) || 0, boot = up ? now - up : 0;
  for (const l of out.split("\n")) { const h = l.match(/^@@([A-Z0-9]+)\b/); if (h) { cur = sec.get(h[1]) ?? []; sec.set(h[1], cur); } else cur.push(l); }
  const facts: Fact[] = [], add = (at: number | null, text: string, kind: Fact["kind"] = "event") => { if (at == null || near(at)) facts.push({ at: at == null ? null : Math.round(at), kind, text: scrub(text), server }); };
  const stamped = (k: string) => (sec.get(k) ?? []).map((l) => l.match(/^(\d{9,})(?:\.\d+)? \S+ (?:[^:\s]+(?:\[\d+\])?: )?(.*)$/)).filter((m): m is RegExpMatchArray => !!m).map((m) => ({ at: Number(m[1]), msg: m[2] }));
  if (boot) add(boot, "The server was started (reboot)");

  // systemd: timers and one-shot jobs start and finish all day; what stopped, failed or came back is what counts
  const lines = stamped("JOURNAL"), stopped = new Set(lines.map((l) => l.msg.match(/^(?:Stopped|Stopping|Failed to start) (.+?)\.*$/)?.[1]).filter(Boolean));
  for (const l of lines) { const s = l.msg.match(/^Started (.+?)\.*$/); if (!s || stopped.has(s[1])) add(l.at, l.msg); }
  for (const l of stamped("KERNEL")) add(l.at, /killed process/i.test(l.msg) ? l.msg.replace(/^.*?killed process (\d+) \(([^)]+)\).*$/i, "The server ran out of memory: the kernel killed $2 (pid $1)") : `Kernel: ${l.msg}`);
  for (const l of stamped("SUDO")) {
    const m = l.msg.match(/^\s*(\S+) : .*?COMMAND=(.+)$/);
    if (m) add(l.at, `${m[1]} ran: ${m[2].replace(/^\/\S*\//, "").split(" ").slice(0, 8).join(" ")}`);
  }
  const pk = new Map<number, Set<string>>();
  for (const l of sec.get("PKG") ?? []) {
    const m = l.match(/ (upgrade|install|remove) ([^:\s]+)/), at = lineTime(l, tzo, 0, 0);
    if (m && at != null && near(at)) { const k = Math.floor(at / 300) * 300; (pk.get(k) ?? pk.set(k, new Set()).get(k)!).add(`${m[2]}${m[1] === "remove" ? " (removed)" : ""}`); }
  }
  // the ones that carry services first: a hundred libraries say little
  for (const [at, set] of pk) { const s = [...set].sort((a, b) => Number(SERVES.test(b)) - Number(SERVES.test(a))); facts.push({ at, kind: "event", text: `Packages were updated: ${s.slice(0, 6).join(", ")}${s.length > 6 ? ` and ${s.length - 6} more` : ""}`, server }); }
  for (const l of sec.get("DOCKER") ?? []) { const m = l.match(/^(\d{9,}) (\w+) (\S+) ?(\d*)/); if (m) add(Number(m[1]), `Container ${m[3]} ${m[2] === "die" ? `exited${m[4] ? ` with code ${m[4]}` : ""}` : m[2] === "oom" ? "ran out of memory" : m[2] === "stop" ? "was stopped" : "was started"}`); }
  for (const l of sec.get("PM2") ?? []) { const at = lineTime(l, tzo, 0, 0); if (at != null) add(at, `PM2: ${l.replace(/^\S*?\d{2}:\d{2}:\d{2}\S*\s*/, "").replace(/^PM2 (log|error): /, "")}`); }

  // how the services that changed then are now
  for (const b of (sec.get("UNITS") ?? []).join("\n").split(/\n\s*\n/)) {
    const v = (k: string) => b.match(new RegExp(`^${k}=(.*)$`, "m"))?.[1] ?? "", id = v("Id");
    if (!id || !boot) continue;
    const at = (k: string) => { const x = Number(v(k)); return x > 0 ? boot + x / 1e6 : 0; }, off = at("InactiveEnterTimestampMonotonic"), on = at("ActiveEnterTimestampMonotonic"), state = v("ActiveState"), res = v("Result");
    const bad = res && res !== "success" ? ` (${res}${v("ExecMainStatus") && v("ExecMainStatus") !== "0" ? `, exit status ${v("ExecMainStatus")}` : ""})` : "";
    if (off && on && near(off)) { add(off, `${id} stopped${bad}`); if (state === "active") add(null, `${id} runs now`, "state"); }
    if (state === "failed" || (state !== "active" && off && on && near(off))) add(null, `${id} is not running now: ${state}${bad}`, "state");
    else if (state === "active" && on && near(on)) add(on, `${id} was started`);
  }
  for (const l of sec.get("DISK") ?? []) { const m = l.match(/^(\d+) (\S+)( inodes)?/); if (m) add(null, m[3] ? `${m[2]} has no room for more files now (${m[1]}% of its inodes used)` : `Disk ${m[2]} is ${m[1]}% full now`, "state"); }
  const listens = new Map<number, string>();
  for (const l of sec.get("LISTEN") ?? []) { const m = l.match(/^(\d+) ?(.*)$/); if (m) listens.set(Number(m[1]), m[2]); }
  return { tzo, facts: fold(facts), listens };
}

/** What the dashboard itself stored about a server at that time: alerts, apps that stopped or restarted, load. */
export function storedEvents(serverId: number, from: number, near: (at: number) => boolean, server?: string): Fact[] {
  const out: Fact[] = [];
  for (const a of q<{ title: string; message: string; at_s: number }>("SELECT title, message, created_at AS at_s FROM alerts WHERE server_id=$1 AND service_id IS NULL AND created_at BETWEEN $2 AND $3 ORDER BY id LIMIT 60", [serverId, from - 3600, from + 7 * 3600]))
    if (near(a.at_s)) out.push({ at: a.at_s, kind: "event", text: scrub(`${a.title}. ${a.message.split("\n")[0]}`), server });
  const last = new Map<string, { mem: number; restarts: number }>();
  for (const m of q<{ name: string; at_s: number; mem: number | null; restarts: number | null }>(`SELECT p.display_name AS name, m.ts AS at_s, m.mem_mb AS mem, m.restarts FROM process_metrics m JOIN processes p ON p.id=m.process_id
      WHERE p.server_id=$1 AND m.ts BETWEEN $2 AND $3 ORDER BY m.ts`, [serverId, from - 25 * MIN, from + 15 * MIN])) {
    const p = last.get(m.name), mem = m.mem ?? 0, restarts = m.restarts ?? 0;
    if (p && restarts > p.restarts) out.push({ at: m.at_s, kind: "event", text: `${m.name} was restarted${restarts - p.restarts > 1 ? ` ${restarts - p.restarts} times within a minute` : ""}`, server });
    else if (p && p.mem > 0 && !mem) out.push({ at: m.at_s, kind: "event", text: `${m.name} stopped running`, server });
    else if (p && !p.mem && mem > 0) out.push({ at: m.at_s, kind: "event", text: `${m.name} runs again`, server });
    last.set(m.name, { mem, restarts });
  }
  const then = one<{ cpu: number | null; ram: number | null; disk: number | null }>("SELECT max(cpu_sum*1.0/n)/10 AS cpu, max(ram_sum*1.0/n)/10 AS ram, max(disk_sum*1.0/n)/10 AS disk FROM server_metrics_5m WHERE server_id=$1 AND ts BETWEEN $2 AND $3 AND n > 0", [serverId, from - 10 * MIN, from + 5 * MIN]);
  const avg = one<{ cpu: number | null; ram: number | null }>("SELECT avg(cpu_sum*1.0/n)/10 AS cpu, avg(ram_sum*1.0/n)/10 AS ram FROM server_metrics_5m WHERE server_id=$1 AND ts BETWEEN $2 AND $3 AND n > 0", [serverId, from - 86400, from - 10 * MIN]);
  if (then?.cpu != null) out.push({ at: null, kind: "state", server, text: `Load when it began: CPU ${Math.round(then.cpu)}%${avg?.cpu != null ? ` (usual ${Math.round(avg.cpu)}%)` : ""}, memory ${Math.round(then.ram ?? 0)}%${avg?.ram != null ? ` (usual ${Math.round(avg.ram)}%)` : ""}, fullest disk ${Math.round(then.disk ?? 0)}%` });
  return out;
}

// ---------------- the log of one program at that time ----------------
export interface Proc { id: number; name: string; kind: string; key: string; state: any }
const DB_FILES: [RegExp, string][] = [[/^mongo/, "/var/log/mongodb/mongod.log"], [/^(mysql|mariadb)/, "/var/log/mysql/error.log /var/log/mysqld.log /var/log/mariadb/mariadb.log"], [/^postgres/, "$(ls -1t /var/log/postgresql/*.log 2>/dev/null | head -n 2)"]];
/** Read-only: the lines about trouble a program wrote from three minutes before to six minutes after a moment. */
export function logCommand(p: Pick<Proc, "kind" | "key" | "state">, from: number, tzo: number): string | null {
  const pats = new Set<string>();
  for (let t = from - 3 * MIN; t <= from + 6 * MIN; t += MIN) for (const off of new Set([tzo, 0])) {
    const d = new Date((t + off * MIN) * 1000), day = `${d.getUTCFullYear()}-${two(d.getUTCMonth() + 1)}-${two(d.getUTCDate())}`, hm = `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}`;
    pats.add(`${day} ${hm}`).add(`${day}T${hm}`);
  }
  const e = [...pats].map((x) => `-e ${shQuote(x)}`).join(" "), bad = `grep -aiE ${shQuote(BAD)}`;
  const files = p.kind === "pm2" ? [p.state?.err_log, p.state?.out_log].filter(Boolean).map((f: string) => shQuote(f)).join(" ") : p.kind === "systemd" ? DB_FILES.find(([r]) => r.test(p.key))?.[1] ?? "" : "";
  const L = ["renice -n 19 $$ >/dev/null 2>&1"];
  if (p.kind === "systemd") L.push("echo @@UNIT", `timeout 20 journalctl -q --no-pager -o short-unix -u ${shQuote(p.key)} --since @${Math.floor(from - 3 * MIN)} --until @${Math.ceil(from + 6 * MIN)} 2>/dev/null | ${bad} | head -n 150 | cut -c1-500`);
  // a log is read from its end, 100 MB at most
  if (files) L.push("echo @@FILE", `for f in ${files}; do [ -f "$f" ] && timeout 20 tail -c 100000000 -- "$f" 2>/dev/null | grep -aF ${e} | ${bad} | head -n 150 | cut -c1-500; done`);
  if (files && p.kind === "pm2") L.push(`for f in ${files}; do [ -s "$f" ] && echo "@@TAIL $(stat -c %Y -- "$f" 2>/dev/null)" && tail -n 300 -- "$f" 2>/dev/null | ${bad} | tail -n 12 | cut -c1-500; done`);
  return L.length > 1 ? [...L, "true"].join("\n") : null;
}
/** Read the answer of logCommand; `to`: when the failures ended (or now). */
export function readLog(out: string, name: string, from: number, to: number, tzo: number, server?: string): Fact[] {
  const dated: Fact[] = [], tails: Fact[] = [];
  let sec = "", wrote = 0;
  const clean = (l: string) => l.replace(/^\[?\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}[^\s\]]*\]?:?\s*/, "");
  for (const l of out.split("\n")) {
    const h = l.match(/^@@(UNIT|FILE|TAIL)(?: (\d+))?$/);
    if (h) { sec = h[1]; wrote = Number(h[2]) || 0; continue; }
    if (!l.trim()) continue;
    if (sec === "UNIT") { const m = l.match(/^(\d{9,})(?:\.\d+)? \S+ [^:]+: (.*)$/); if (m) dated.push({ at: Number(m[1]), kind: "log", text: `${name} log: ${scrub(clean(m[2]))}`, server }); }
    else if (sec === "FILE") { const at = lineTime(l, tzo, from - 5 * MIN, from + 8 * MIN); if (at != null) dated.push({ at, kind: "log", text: `${name} log: ${scrub(clean(l))}`, server }); }
    // lines without a time say something only when the log was last written while the calls failed
    else if (sec === "TAIL" && wrote >= from - 5 * MIN && wrote <= to + 15 * MIN && !/\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}/.test(l)) tails.push({ at: null, kind: "log", text: `${name} log: ${scrub(l)}`, server });
  }
  return dated.length ? fold(dated, 8) : fold(tails, 6);
}
