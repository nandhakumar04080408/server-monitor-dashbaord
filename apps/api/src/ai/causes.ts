// What a group of failing calls (omn/failures.ts) leads to, found out on its server with read-only looks: where the web
// server's config sends the address (a folder, or an app behind a port), what is there and what lies next to it.
// These looks only collect facts (`observe`); why the calls fail is reasoned from them by the local model (why.ts), also
// whether someone switched the place off on purpose. `decide` is the plain reading of the same looks, shown until the model
// has answered, or when it cannot. An ignored place is counted again by itself once it works (or its folder is back).
import { q, run, nowS } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { shQuote } from "../ssh/transport.js";
import { hostOf, isLoopback, proxyLines, PROXY_GREP } from "../omn/proxy.js";
import { normalizeEndpoint, METHODS } from "../omn/endpoint.js";
import { apiMatcher, tailers } from "../omn/tailer.js";
import { failGroups, failTimes, isOver, refreshGroups, whyOld, worksAgain, type Cause, type GroupRow } from "../omn/failures.js";
import { latestScan } from "./scan.js";
import { failingItems, repeatsOf, tookOf, type Items } from "../omn/items.js";
import { whyTick } from "./why.js";

// ---------------- the web server's config ----------------
interface Rule { path: string; target: string; regex: boolean }
export interface Site { names: string[]; logs: string[]; root: string; alias: Rule[]; proxy: Rule[] }
const bare = (s: string) => s.replace(/^["']|["']$/g, "");
const site = (): Site => ({ names: [], logs: [], root: "", alias: [], proxy: [] });

/** Sites of the Apache config, from "file:line:content" lines; the first one is what is set outside every <VirtualHost>. */
export function parseSites(lines: string[]): Site[] {
  const global = site(), out = [global], open = new Map<string, Site>();
  for (const raw of proxyLines(lines)) {
    const m = raw.match(/^(.+?):\d+:\s*(.*)$/);
    if (!m) continue;
    const [, file, text] = m;
    if (/^<VirtualHost[\s>]/i.test(text)) { const s = site(); open.set(file, s); out.push(s); continue; }
    if (/^<\/VirtualHost/i.test(text)) { open.delete(file); continue; }
    const s = open.get(file) ?? global, w = (text.match(/"[^"]*"|'[^']*'|\S+/g) ?? []).map(bare), d = w[0]?.toLowerCase();
    if (d === "servername" || d === "serveralias") s.names.push(...w.slice(1).map((n) => n.replace(/^https?:\/\//i, "").replace(/:\d+$/, "").toLowerCase()));
    else if (d === "customlog" && w[1]) s.logs.push(w[1].replace(/\$\{APACHE_LOG_DIR\}/g, "/var/log/apache2"));
    else if (d === "documentroot" && w[1]) s.root = w[1];
    else if ((d === "alias" || d === "aliasmatch") && w[2]) s.alias.push({ path: w[1], target: w[2], regex: d === "aliasmatch" });
    else if ((d === "proxypass" || d === "proxypassmatch") && w[2]) s.proxy.push({ path: w[1], target: w[2], regex: d === "proxypassmatch" });
  }
  return out;
}
const starts = (url: string, p: string) => url === p || url.startsWith(p.endsWith("/") ? p : `${p}/`);
const re = (s: string) => { try { return new RegExp(s); } catch { return null; } };

/** Where a site sends an address: to a file (absolute path) or to a backend (URL). null: not known.
 *  The sites that may have answered are the one named in the log line, else every site writing to that log (a site without
 *  its own CustomLog writes to the one set outside every <VirtualHost>). Their proxy rules come first, for all of them: the
 *  http site that only redirects and the https site that proxies often share a log, and a DocumentRoot of the one must not
 *  hide a proxy of the other. */
export function resolveUrl(sites: Site[], vhost: string, logPath: string, url: string): { file: string } | { proxy: string } | null {
  let path = url.split("?")[0];
  try { path = decodeURIComponent(path); } catch { /* as it is */ }
  if (!path.startsWith("/") || path.split("/").includes("..") || /[\0-\x1f]/.test(path) || path.length > 1000) return null;
  path = path.replace(/\/{2,}/g, "/");
  const global = sites[0], own = sites.slice(1);
  const byName = own.filter((s) => vhost && s.names.includes(vhost)), byLog = own.filter((s) => s.logs.length ? s.logs.includes(logPath) : global.logs.includes(logPath));
  const pick = byName.length ? byName : byLog.length ? byLog : own.length === 1 ? own : [];
  const list = own.length ? [...pick.filter((x) => x.proxy.length || x.alias.length), ...pick.filter((x) => !x.proxy.length && !x.alias.length)] : [global];
  const excluded = new Set<Site>();   // "ProxyPass /x !": that site serves it itself
  for (const s of list) for (const p of [...s.proxy, ...(s === global ? [] : global.proxy)]) {
    if (!(p.regex ? re(p.path)?.test(path) : starts(path, p.path))) continue;
    if (p.target === "!") { excluded.add(s); break; }
    return { proxy: p.target };
  }
  for (const s of list) for (const a of [...s.alias, ...(s === global ? [] : global.alias)]) {
    let file: string | null = null;
    if (a.regex) { const r = re(a.path), m = r && path.match(r); if (m) file = a.target.replace(/\$(\d)/g, (_, i) => m[Number(i)] ?? ""); }
    else if (starts(path, a.path)) file = a.target.replace(/\/$/, "") + "/" + path.slice(a.path.length).replace(/^\//, "");
    if (file && !file.includes("${")) return { file: file.replace(/\/$/, "") || "/" };
  }
  for (const s of [...list.filter((x) => excluded.has(x)), ...list]) {
    const root = s.root || global.root;
    if (root && !root.includes("${")) return { file: `${root.replace(/\/$/, "")}${path}`.replace(/\/$/, "") || "/" };
  }
  return null;
}

// ---------------- names ----------------
const OFF = /([ ._(-]+(disabled?|off|old|bak|backup|orig(inal)?|unused|inactive|stopped|hold|hidden|removed|deleted|not[ _-]?used|donotuse|copy|x|\d{6,8}|\d{4}-\d{2}-\d{2})\)?|(disabled|backup|old))+$/i;
const OFF_START = /^([._-]+|(disabled?|old|bak|backup|unused|inactive|removed|deleted|x)[ ._-]+)+/i;
/** letters that differ between two names (Levenshtein), at most `max` + 1 */
export function distance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length];
}
/** Is `found` the missing `name` under another name? "off": switched off by its name, "like": nearly the same name. */
export function sameThing(name: string, found: string): "off" | "like" | null {
  if (name === found) return null;
  const n = name.toLowerCase(), f = found.toLowerCase(), near = (x: string) => distance(n, x) <= (n.length >= 8 ? 2 : n.length >= 5 ? 1 : 0);
  const core = f.replace(OFF, "").replace(OFF_START, "");
  if (core && core !== f && near(core)) return "off";
  return near(f) ? "like" : null;
}

// ---------------- looking on the server ----------------
/** Read-only: the deepest part of a path that exists, the first part that does not, and names like it next to it. */
export function pathCommand(path: string): string {
  return ["renice -n 19 $$ >/dev/null 2>&1", `p=${shQuote(path)}; d=$p; m=''`,
    `while [ ! -e "$d" ] && [ "$d" != / ] && [ -n "$d" ]; do m=\${d##*/}; d=\${d%/*}; [ -n "$d" ] || d=/; done`,
    `printf '@@HAVE %s\\n@@MISS %s\\n' "$d" "$m"`, `stat -L -c '@@STAT %A %U' "$d" 2>/dev/null`,
    // a folder this user may not look into: nothing can be said about what is in it
    `if [ -d "$d" ] && { [ ! -r "$d" ] || [ ! -x "$d" ]; }; then echo @@DENY; exit 0; fi`,
    `if [ -n "$m" ] && [ -d "$d" ]; then s=$(printf %s "$m" | cut -c1-5 | tr -c 'A-Za-z0-9 ._\\n-' '?'); timeout 10 find "$d" -mindepth 1 -maxdepth 1 -iname "*$s*" -printf '@@SIB %y %C@ %p\\n' 2>/dev/null | head -n 100`,
    // whatever its name is now: what changed last in that folder
    `timeout 10 find "$d" -mindepth 1 -maxdepth 1 -printf '@@NEW %y %C@ %p\\n' 2>/dev/null | head -n 2000 | sort -k3,3 -rn | head -n 12`,
    `[ -n "$(ls -A "$d" 2>/dev/null | head -n 1)" ] || echo @@EMPTY; fi`, "true"].join("\n");
}
/** Read-only: does something listen on the port, and where in that program's folder is a folder or file like `name`? */
export function portCommand(port: number, name: string | null): string {
  const p = Math.floor(port), s = name ? name.slice(0, 5).replace(/[^A-Za-z0-9 ._-]/g, "?") : "";
  return ["renice -n 19 $$ >/dev/null 2>&1", `l=$(ss -ltnpH "sport = :${p}" 2>/dev/null | head -n 5)`, `[ -n "$l" ] && echo @@LISTEN || echo @@NONE`,
    ...(name ? [`pid=$(printf %s "$l" | grep -o 'pid=[0-9]*' | head -n 1 | cut -d= -f2)`, `c=''; [ -n "$pid" ] && c=$(readlink "/proc/$pid/cwd" 2>/dev/null)`,
      `case "$c" in ''|/|/home|/root|/usr|/var|/opt|/srv) ;; *) timeout 15 find "$c" -maxdepth 6 \\( -name node_modules -o -name .git -o -name venv \\) -prune -o -iname ${shQuote(`*${s}*`)} -printf '@@SIB %y %C@ %p\\n' 2>/dev/null | head -n 100;; esac`] : []), "true"].join("\n");
}
interface Seen { have: string; miss: string; mode: string; owner: string; denied: boolean; empty: boolean; listens: boolean | null; near: { dir: boolean; at: number; path: string }[]; recent?: { dir: boolean; at: number; path: string }[] }
export function readSeen(out: string): Seen {
  const v = (k: string) => out.match(new RegExp(`^@@${k} (.*)$`, "m"))?.[1] ?? "", st = v("STAT").split(" ");
  const list = (k: string) => [...out.matchAll(new RegExp(`^@@${k} (\\S) (\\d+)\\S* (.+)$`, "gm"))].map((m) => ({ dir: m[1] === "d", at: Number(m[2]), path: m[3] }));
  return { have: v("HAVE"), miss: v("MISS"), mode: st[0] ?? "", owner: st[1] ?? "", denied: /^@@DENY$/m.test(out), empty: /^@@EMPTY$/m.test(out),
    listens: /^@@LISTEN$/m.test(out) ? true : /^@@NONE$/m.test(out) ? false : null,
    near: list("SIB"), recent: list("NEW") };
}
const base = (p: string) => p.replace(/\/+$/, "").split("/").pop() ?? "";
const date = (s: number) => new Date(s * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** The missing `name` under another name, among what lies next to it. */
function renamed(name: string, near: Seen["near"]): Cause | null {
  const all = near.map((x) => ({ ...x, how: sameThing(name, base(x.path)) }));
  const off = all.filter((x) => x.how === "off").sort((a, b) => b.at - a.at)[0], like = all.filter((x) => x.how === "like").sort((a, b) => b.at - a.at)[0];
  const x = off ?? like;
  if (!x) return null;
  const what = x.dir ? "folder" : "file", path = `${x.path.slice(0, x.path.length - base(x.path).length)}${name}`;
  return off ? { kind: "disabled", path, found: x.path, text: `The ${what} ${name} is now called ${base(x.path)} (changed ${date(x.at)}). It looks switched off on purpose.`, check: `Not on purpose? Rename ${x.path} back to ${name}.` }
    : { kind: "similar", path, found: x.path, text: `The ${what} ${name} does not exist, but ${base(x.path)} does.`, check: `Correct the name in the app that calls it, or rename ${x.path}.` };
}

export interface AppInfo { port: number | null; name: string | null; status: string | null; remote: string | null }
/** What the looks showed, one plain sentence each and without a conclusion: that is the model's part (why.ts). */
export function observe(g: { status: number; example: string; prefix: string }, to: { file: string } | { proxy: string } | null, seen: Seen | null, app: AppInfo | null, extra: Seen["near"] = []): string[] {
  const out: string[] = [], day = (s: number) => `${new Date(s * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;
  if (!to) out.push("Where the web server sends this address could not be read from its config");
  else if ("file" in to) out.push(`The web server looks for this address on its disk, at ${to.file}`);
  else if (!to.proxy) out.push(`An app answers this address${app?.name ? `: ${app.name}` : ""}`);
  else out.push(app?.remote ? `The web server sends this address on to ${app.remote}, another machine` : `The web server sends this address to ${app?.name ? `the app ${app.name}` : "an app"}${app?.port ? ` on port ${app.port}` : ""}`);
  if (app?.name && !app.remote) out.push(`${app.name} is ${app.status ?? "in an unknown state"} now`);
  if (app?.port && !app.remote && seen?.listens != null) out.push(`${seen.listens ? "Something" : "Nothing"} listens on port ${app.port} now`);
  let name = seen?.miss || null;
  if (seen?.have) {
    if (seen.denied) out.push(`This dashboard's login may not look into ${seen.have}, so what is in it is not known`);
    else if (!seen.miss) out.push(`${seen.have} exists now (rights ${seen.mode}, owner ${seen.owner})`);
    else out.push(`The folder ${seen.have} exists, but nothing named ${seen.miss} is in it now${seen.empty ? "; that folder is empty" : ""}`);
  } else if (app && g.status === 404) name = named(g.prefix, g.example);
  if (name && !seen?.denied) {
    // the nearest names first, then what changed last: a renamed folder is one of them, whatever it is called now
    const n = name.toLowerCase(), all = [...(seen?.near ?? []), ...extra], close = all.filter((x) => { const b = base(x.path).toLowerCase(); return b.includes(n.slice(0, 5)) || sameThing(name!, base(x.path)); })
      .sort((a, b) => distance(n, base(a.path).toLowerCase().slice(0, n.length)) - distance(n, base(b.path).toLowerCase().slice(0, n.length)) || b.at - a.at).slice(0, 5);
    for (const x of new Map([...close, ...(seen?.recent ?? []).slice(0, 6)].map((x) => [x.path, x])).values()) out.push(`There is a ${x.dir ? "folder" : "file"} ${x.path}${x.at ? `, last changed ${day(x.at)}` : ""}`);
  }
  return out;
}
/** The plain reading, from what the server showed. `seg`: the part of the address after which only ids and file names follow. */
export function decide(g: { prefix: string; status: number; whole: boolean; example: string }, seen: Seen | null, app: AppInfo | null, extra: Seen["near"] = []): Cause {
  const who = app?.name ? `${app.name}${app.port ? ` (port ${app.port})` : ""}` : app?.port ? `the app on port ${app.port}` : "the app";
  const The = who.replace(/^the/, "The");
  if (g.status === 502) {
    if (app?.remote) return { kind: "down", text: `The calls are sent on to ${app.remote}, which does not answer.`, check: `Check that machine and the app on it, and that this server may reach it.` };
    if (seen?.listens === false) return { kind: "down", text: `Nothing runs on port ${app?.port}${app?.name ? `: ${app.name} is ${app.status ?? "not running"}` : ""}.`, check: `Start ${app?.name ?? "the app"}; its last log lines show why it stopped.` };
    if (seen?.listens) return { kind: "slow", text: `${The} runs, but did not answer in time or closed the connection.`, check: "Its CPU, memory and error log at the times of these calls." };
    return { kind: "slow", text: `${The} did not answer the web server in time, or closed the connection.`, check: "Whether it runs, and its CPU, memory and error log at the times of these calls." };
  }
  if (g.status >= 500) return { kind: "app", text: `${The} itself fails on these calls.`, check: `Its error log at the times of these calls${g.whole ? "" : "; compare a call that works with one that fails"}.` };
  if (g.status === 401) return { kind: "client", text: "The calls come without a valid login, and no renewed login follows.", check: "Whether the app that calls it still sends its token, or a key has run out." };
  if (g.status === 429) return { kind: "client", text: "A request limit refuses them.", check: "The limit, or how often the app calls." };
  if (g.status === 405) return { kind: "client", text: "The address does not accept this kind of request (GET, POST …).", check: "The method the calling app uses." };
  if (g.status === 413) return { kind: "client", text: "What is sent is larger than allowed.", check: "The upload limit of the web server and the app." };
  if (g.status === 499) return { kind: "client", text: "The callers gave up before the answer came.", check: "How long these calls take." };
  if (g.status !== 404 && g.status !== 403 && g.status !== 410) return { kind: "client", text: `${The} refuses what is sent.`, check: "The values the calling app sends: compare a call that works with one that fails." };

  if (seen && seen.have) {
    if (seen.denied) return { kind: "unknown", path: seen.have, text: `The dashboard's login may not look into ${seen.have}.`, check: `Whether ${g.example} is there.` };
    if (seen.miss) {
      // which part of the address is missing: a folder named in it, or one of the numbered files below
      const segs = g.example.split("/").filter(Boolean), eps = normalizeEndpoint(g.example).split("/").filter(Boolean);
      let i = segs.length - 1;
      while (i > 0 && dec(segs[i]) !== seen.miss) i--;
      const numbered = eps[i]?.startsWith(":") ?? false, other = renamed(seen.miss, seen.near);
      const isFile = i === segs.length - 1 && /\.\w{1,6}$/.test(seen.miss);
      if (!numbered || (other?.kind === "disabled" && !isFile)) return other ?? (g.whole || !isFile
        ? { kind: "gone", path: `${seen.have.replace(/\/$/, "")}/${seen.miss}`, text: `${isFile ? "The file" : "The folder"} ${seen.miss} is not on the server (looked in ${seen.have}).`, check: "Put it back, or stop the app from calling it." }
        : { kind: "files", path: seen.have, text: `Some of the files asked for are not in ${seen.have}.`, check: "Which files are missing, and whether the app should ask for them." });
      return seen.empty ? { kind: "files", path: seen.have, text: `The folder ${seen.have} is empty.`, check: "Copy its files back." }
        : { kind: "files", path: seen.have, text: `The folder is there, but these files are not in it (looked in ${seen.have}).`, check: "Whether these files should exist." };
    }
    return g.status === 403 ? { kind: "denied", path: seen.have, text: `The file is there, but the web server may not hand it out (${seen.mode}, owner ${seen.owner}).`, check: "Its permissions and those of the folders above it, and the Require rules of the site." }
      : { kind: "unknown", path: seen.have, text: `The file asked for last is there now (${seen.have}).`, check: "Whether it was added a moment ago, or the site has a rewrite rule." };
  }
  if (g.status === 403) return { kind: "denied", text: `${The} refuses these callers.`, check: "Who may use it, and which rule says no." };
  // an app answers 404: the folder it serves may be there under another name
  const name = named(g.prefix, g.example), near = [...(seen?.near ?? []), ...extra];
  if (name && !near.some((x) => base(x.path) === name)) { const r = renamed(name, near); if (r) return r; }
  return app ? { kind: "app", text: `${The} answers that it does not have ${g.whole ? "this address" : "some of these"}.`, check: g.whole ? "Whether the address changed in a newer version of the app, or its data is missing." : "Which ids are asked for that do not exist." }
    : { kind: "unknown", text: "The dashboard could not see where this address leads on the server.", check: "The rule for it in the web server's config." };
}
const dec = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };
/** The last name in the group's address that is a word, not an id: the folder that may have been renamed. */
export function named(prefix: string, example: string): string | null {
  const real = example.split("/").filter(Boolean), ep = prefix.split("/").filter(Boolean);
  for (let i = ep.length - 1; i >= 0; i--) if (!ep[i].startsWith(":")) { const n = dec(real[i] ?? ep[i]); return n.length >= 4 && !/^(api|rest|graphql|index|search|data)$/i.test(n) ? n : null; }
  return null;
}

/** Calls an app should answer, for which the config read shows no proxy rule. A gateway error proves the rule exists (in a
 *  file the dashboard does not read); otherwise the rule may be missing, or the callers use an address the app never had. */
export function noRoute(g: { status: number; prefix: string }, onDisk: string, app: AppInfo): Cause {
  const who = app.name ?? "the app behind it";
  if (g.status === 502 || g.status === 504) return { kind: "down", text: `The web server gets no answer from ${who}.`, check: `Whether ${who} runs and answers, and its error log at the times of these calls.` };
  if (g.status >= 500) return { kind: "app", text: `${who.replace(/^the/, "The")} fails on these calls.`, check: "Its error log at the times of these calls." };
  if (g.status === 404 || g.status === 405) return { kind: "route", path: onDisk, text: `These are calls for an app, but no enabled Apache site sends ${g.prefix} to one, so Apache looks for it on its disk and does not find it.`,
    check: `Whether the proxy rule for ${g.prefix} was removed or is in a site that is not enabled, or whether the callers use an old address.` };
  return decide({ ...g, whole: false, example: g.prefix }, null, app);
}

const CONFIG = `grep -R -n -h -H -i -E '^[[:space:]]*(<VirtualHost([[:space:]>])|</VirtualHost[[:space:]]*>|Server(Name|Alias)[[:space:]]|CustomLog[[:space:]]|DocumentRoot[[:space:]]|Alias(Match)?[[:space:]]|ProxyPass(Match)?[[:space:]]|${PROXY_GREP})' /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/mods-enabled /etc/apache2/apache2.conf /etc/httpd/conf.d /etc/httpd/conf/httpd.conf 2>/dev/null || true`;
const configs = new Map<number, { at: number; sites: Site[] }>();
async function sitesOf(serverId: number): Promise<Site[]> {
  const c = configs.get(serverId);
  if (c && Date.now() - c.at < 10 * 60000) return c.sites;
  const r = await manager.get(serverId)!.exec(CONFIG, 20000), sites = parseSites(r.stdout.split("\n"));
  configs.set(serverId, { at: Date.now(), sites });
  return sites;
}

/** The API (and the process behind it) a group belongs to. */
export function serviceOf(g: GroupRow): { id: number; name: string; process: string | null; status: string | null } | null {
  for (const s of q<any>(`SELECT o.id, o.name, o.path_regex, o.exclude_regex, o.vhost, o.log_path, o.log_files, p.display_name AS process, p.status FROM omn_services o LEFT JOIN processes p ON p.id=o.process_id
      WHERE o.server_id=$1 AND NOT o.deleting ORDER BY length(o.path_regex) DESC`, [g.server_id])) {
    if (!`${s.log_path} ${typeof s.log_files === "string" ? s.log_files : JSON.stringify(s.log_files ?? "")}`.includes(g.log_path)) continue;
    if (apiMatcher(s)(g.example || g.prefix, g.vhost)) return { id: s.id, name: s.name, process: s.process, status: s.status };
  }
  return null;
}

/** How causes are looked at now: a cause stored by an older way of looking is looked at again at once. */
export const CAUSE_V = 3;
const WRITES = new Set(["POST", "PUT", "PATCH", "DELETE"]);
/** What the calls themselves show about who answers them, whatever the config read says: an app behind the web server, not a
 *  file. A 502 / 504 only ever comes from a proxy; files on disk take no POST / PUT; an API mapped to a PM2 app or tmux pane
 *  is that app's. One sentence per sign, for the model; none: nothing says so. */
export function appSigns(status: number, svc: { name: string; process: string | null } | null, methods: Map<string, number>): string[] {
  const out: string[] = [], all = [...methods.values()].reduce((a, b) => a + b, 0), writes = [...methods].filter(([m]) => WRITES.has(m));
  const w = writes.reduce((a, [, n]) => a + n, 0);
  if (status === 502 || status === 504) out.push(`The web server answers these calls with ${status}, which it only gives when the app behind it does not answer; a file on disk never gives it`);
  if (all >= 3 && w / all >= 0.5) out.push(`${Math.round((w / all) * 100)}% of these calls are ${writes.sort((a, b) => b[1] - a[1]).map(([m]) => m).join(" / ")} requests, which only an app takes; files on disk do not`);
  if (svc?.process) out.push(`These calls belong to the API ${svc.name}, which runs as ${svc.process}`);
  return out;
}
/** The failing calls of a group in the last day (at most 3000, newest first). */
const callsOf = (g: GroupRow) => q<{ ip: string; path: string; m: number }>("SELECT client_ip AS ip, path, method AS m FROM access_failures WHERE log_id=$1 AND ts >= $2 AND status=$3 ORDER BY ts DESC LIMIT 3000", [g.log_id, nowS() - 86400, g.status])
  .filter((x) => { const e = normalizeEndpoint(x.path); return e === g.prefix || e.startsWith(`${g.prefix}/`); });

/** What a group's failing calls of the last day ask for, who keeps asking, and how long they took. From the dashboard's
 *  own records only: nothing is read on the server. Calls answered well come from the API's request list, when it has one. */
export function itemsOf(g: GroupRow, serviceId: number | null, now = nowS()): Items {
  const codes = g.status === 502 ? "502,503,504" : String(Math.floor(g.status));
  const mine = (path: string) => { const e = normalizeEndpoint(path); return e === g.prefix || e.startsWith(`${g.prefix}/`); };
  const fails = q<{ ip: string | null; path: string; at: number }>(`SELECT client_ip AS ip, path, ts AS at FROM access_failures WHERE log_id=$1 AND ts >= $2 AND status IN (${codes}) AND COALESCE(vhost,'')=$3 ORDER BY ts DESC LIMIT 3000`,
    [g.log_id, now - 86400, g.vhost]).filter((x) => mine(x.path));
  let oks: string[] | null = null, failMs: number[] = [], okMs: number[] = [];
  if (serviceId) {
    const l = q<{ path: string | null; ms: number | null; status: number }>(`SELECT COALESCE(r.path, e.endpoint) AS path, r.duration_ms AS ms, r.status FROM api_requests r LEFT JOIN api_endpoints e ON e.id=r.ep_id
      WHERE r.service_id=$1 AND r.ts >= $2 ORDER BY r.ts DESC LIMIT 6000`, [serviceId, now - 86400]).filter((x) => x.path && mine(x.path));
    const isFail = (st: number) => (g.status === 502 ? st >= 502 && st <= 504 : st === g.status);
    oks = l.filter((x) => x.status < 400).map((x) => x.path!);
    failMs = l.filter((x) => isFail(x.status) && x.ms != null).map((x) => x.ms!);
    okMs = l.filter((x) => x.status < 400 && x.ms != null).map((x) => x.ms!);
    if (!oks.length) oks = null;   // the list keeps no calls that work: not known
  }
  return { slots: failingItems(fails.map((x) => x.path), g.whole ? null : oks), repeats: repeatsOf(fails.map((x) => ({ ip: x.ip, path: x.path, ts: x.at }))), took: tookOf(failMs, okMs) };
}

/** Look at one group on its server and store what was found. */
export async function findCause(g: GroupRow): Promise<Cause | null> {
  const agent = manager.get(g.server_id);
  if (!agent?.live.online) return null;
  let to = resolveUrl(await sitesOf(g.server_id), g.vhost, g.log_path, g.example);
  const svc = serviceOf(g), calls = callsOf(g), methods = new Map<string, number>();
  for (const c of calls) { const m = METHODS[c.m] ?? "OTHER"; methods.set(m, (methods.get(m) ?? 0) + 1); }
  // the config read sends it to the disk, but the calls show an app answers them: the disk is not where to look
  const signs = to && "file" in to ? appSigns(g.status, svc, methods) : [];
  const onDisk = to && "file" in to ? to.file : "";
  if (signs.length) to = { proxy: "" };
  let seen: Seen | null = null, app: AppInfo | null = null;
  const extra: Seen["near"] = [];
  if (to && "file" in to) { if (g.status === 404 || g.status === 403) seen = readSeen((await agent.exec(pathCommand(to.file), 20000)).stdout); }
  else if (to && !to.proxy) app = { port: null, name: svc?.process ?? null, status: svc?.status ?? null, remote: null };
  else if (to) {
    const host = hostOf(to.proxy), port = Number(to.proxy.match(/:(\d+)(?:\/|$)/)?.[1]) || null, local = isLoopback(host);
    app = { port, name: svc?.process ?? null, status: svc?.status ?? null, remote: local ? null : `${host}${port ? `:${port}` : ""}` };
    const name = g.status === 404 ? named(g.prefix, g.example) : null;
    if (local && port && (name || g.status === 502)) seen = readSeen((await agent.exec(portCommand(port, name), 25000)).stdout);
    // the largest folders are known from the daily scan: no search needed for them
    if (name) for (const d of latestScan(g.server_id)?.data.du ?? []) extra.push({ dir: true, at: 0, path: d.path });
  }
  const cause: Cause = signs.length ? noRoute(g, onDisk, app!) : decide({ ...g, whole: !!g.whole }, seen, app, extra);
  cause.facts = signs.length ? [
    `Apache's enabled sites, as the dashboard reads them, have no proxy rule that sends this address to an app; by them Apache would look on its disk at ${onDisk}`,
    ...signs, ...observe(g, to, seen, app, extra).slice(1)] : observe(g, to, seen, app, extra);
  cause.v = CAUSE_V;
  const it = itemsOf(g, svc?.id ?? null);
  if (it.slots.length || it.repeats.length || it.took) cause.items = it;
  if (cause.found && cause.text.includes("1 Jan 1970")) cause.text = cause.text.replace(/ \(changed 1 Jan 1970\)/, "");
  // looked at after it came back: it runs now, but did not then
  if (cause.kind === "slow" && isOver(g)) { cause.text = `${app?.name ?? (app?.port ? `The app on port ${app.port}` : "The app")} answers again; it did not at that time.`; cause.check = "Its error log at that time."; }
  // one client alone: it is that client, not the site
  if (cause.kind === "client" || cause.kind === "app") {
    const l = calls;
    const by = new Map<string, number>();
    for (const x of l) by.set(x.ip, (by.get(x.ip) ?? 0) + 1);
    const top = [...by].sort((a, b) => b[1] - a[1])[0];
    if (l.length >= 20 && top[1] / l.length >= 0.8) cause.text += ` ${Math.round((top[1] / l.length) * 100)}% of them come from one address, ${top[0]}.`;
  }
  run("UPDATE fail_groups SET cause=$2, checked_s=$3 WHERE id=$1", [g.id, JSON.stringify(cause), nowS()]);
  return cause;
}

/** Ignored because of a renamed or missing folder: is it back? One `test -e` per server for all of them. */
export async function checkBack() {
  const by = new Map<number, GroupRow[]>();
  for (const g of failGroups("g.state='ignored'")) if (g.cause?.path && ["disabled", "similar", "gone"].includes(g.cause.kind)) (by.get(g.server_id) ?? by.set(g.server_id, []).get(g.server_id)!).push(g);
  let n = 0;
  for (const [sid, l] of by) {
    const agent = manager.get(sid);
    if (!agent?.live.online) continue;
    const r = await agent.exec(l.map((g) => `[ -e ${shQuote(g.cause!.path!)} ] && echo "@@${g.id}"`).join("\n") + "\ntrue", 15000).catch(() => null);
    for (const g of l) if (r && r.stdout.split("\n").includes(`@@${g.id}`) && worksAgain(g.id, `${g.cause!.path} is back`)) n++;
  }
  if (n) tailers.loadIgnored();
}

/** A person's decision about a group. */
export async function decideGroup(id: number, ignore: boolean, by: string): Promise<boolean> {
  const g = failGroups("g.id=$1", [id])[0];
  if (!g) return false;
  run(`UPDATE fail_groups SET state=$2, decided_by=$3, decided_s=$4, note=NULL${ignore ? ", ignored=0" : ""} WHERE id=$1`, [id, ignore ? "ignored" : "kept", by, nowS()]);
  tailers.loadIgnored();
  if (ignore) {
    // its open alerts are judged again on the next minute, without these calls
    const s = serviceOf(g);
    if (s) {
      const { resolveByFingerprint } = await import("../alerts/engine.js");
      for (const a of q<{ fingerprint: string }>("SELECT fingerprint FROM alerts WHERE service_id=$1 AND status IN ('open','acknowledged') AND (fingerprint LIKE '%:failed' OR fingerprint LIKE '%:rate' OR fingerprint LIKE '%:5xx' OR fingerprint LIKE '%:ep:%')", [s.id]))
        await resolveByFingerprint(a.fingerprint, `${g.prefix} is ignored now`);
    }
  }
  return true;
}

const STATUS = (s: number) => (s === 502 ? "502 / 503 / 504" : String(s));
export const siteName = (g: GroupRow) => { if (g.vhost) return g.vhost; try { const a = JSON.parse(g.domains || "[]"); return Array.isArray(a) && a[0] ? String(a[0]) : ""; } catch { return ""; } };
/** What the page says about a group: the reason the model worked out, else the plain reading of what is there now. */
function causeView(g: GroupRow) {
  if (!g.cause) return null;
  const w = g.why?.text && !whyOld(g) ? g.why : null;
  // "switched off on purpose" is the model's to say; it never turns a stopped app into something to ignore
  const kind: Cause["kind"] = !w || g.status >= 500 ? g.cause.kind : w.purpose ? "disabled" : g.cause.kind === "disabled" ? "gone" : g.cause.kind;
  const items = g.cause.items ?? null;
  return w ? { kind, text: w.text, check: w.check || g.cause.check, likely: w.sure !== "proven", steps: w.steps, items } : { kind: g.cause.kind, text: g.cause.text, check: g.cause.check, likely: false, steps: [], items };
}
/** The groups for the pages: one API's (`serviceId`), one server's, or all. */
export function groupView(o: { serverId?: number; serviceId?: number } = {}) {
  let list = failGroups(`(g.state IN ('ignored','back') OR g.n > 0)${o.serverId ? " AND l.server_id=$1" : ""}`, o.serverId ? [o.serverId] : []).map((g) => ({ g, svc: serviceOf(g) }));
  if (o.serviceId) list = list.filter((x) => x.svc?.id === o.serviceId);
  return list.map(({ g, svc }) => ({ id: g.id, server: { id: g.server_id, name: g.server }, site: siteName(g), address: g.prefix, status: STATUS(g.status), whole: !!g.whole, n: g.n, total: g.total, cause: causeView(g),
    over: isOver(g), times: g.times && { from: g.times.known ? g.times.from * 1000 : null, to: g.times.to * 1000, count: g.times.count },
    state: g.state, by: g.decided_by, at: g.decided_s ? g.decided_s * 1000 : null, ignored: g.ignored, note: g.note, service: svc && { id: svc.id, name: svc.name } }));
}
export type GroupView = ReturnType<typeof groupView>[number];
const clock = (ms: number) => `${new Date(ms).toISOString().slice(5, 16).replace("T", " ")} UTC`;
const when = (g: GroupView) => (!g.times ? "" : g.over ? `, from ${g.times.from ? clock(g.times.from) : "before"} to ${clock(g.times.to)}, over now` : g.times.from ? `, since ${clock(g.times.from)}` : "");
/** One line per group, for the AI. */
export const failureText = (o: { serverId?: number; serviceId?: number }) => groupView(o).slice(0, 12).map((g) => {
  const at = `${g.site}${g.address}${g.whole ? "/…" : ""}`;
  return g.state === "ignored" ? `${at}: ignored on purpose by ${g.by}, ${g.ignored} calls left out since` : g.state === "back" ? `${at}: works again (${g.note}), counted again`
    : `${at}: ${g.n} of ${g.total} calls in 24 h answered ${g.status}${when(g)}. ${g.cause ? `${g.cause.likely ? "MOST LIKELY CAUSE" : "CAUSE"}: ${g.cause.text}${g.cause.steps.length ? ` SHOWN BY: ${g.cause.steps.map((s) => `${s.at ? `${clock(s.at)} ` : ""}${s.server ? `on ${s.server}: ` : ""}${s.text}`).join(" | ")}.` : ""} CHECK: ${g.cause.check}` : "Cause not looked at yet."}`;
});

let timer: NodeJS.Timeout | null = null, busy = false, turns = 0;
export async function causesTick() {
  refreshGroups();
  const now = nowS();
  // looked at once when it appears, then now and then: a stopped app or a renamed folder changes, a missing file rarely does
  const due: GroupRow[] = [];
  let fresh = 0;
  for (const g of failGroups("g.state IN ('open','kept') AND g.n > 0")) {
    if (g.checked_s && g.checked_s >= now - (g.status === 502 ? 300 : 900) && g.times) continue;
    if (!g.times && ++fresh > 8) continue;   // the first look reads a whole day of the log: a few at a time
    const t = failTimes(g, now);
    if (JSON.stringify(t) !== JSON.stringify(g.times)) run("UPDATE fail_groups SET times=$2 WHERE id=$1", [g.id, JSON.stringify(g.times = t)]);
    // once the calls work again there is nothing left to see: what was found while they failed stays
    const quiet = g.cause && (g.ended || (g.status === 502 && !!t && t.to < now - 300));
    if (g.cause && (g.cause.v ?? 1) < CAUSE_V && due.length < 10) { due.push(g); continue; }
    if (!quiet && (!g.checked_s || g.checked_s < now - (g.status === 502 ? 300 : g.cause?.kind === "disabled" ? 1800 : 6 * 3600)) && due.length < 10) due.push(g);
    else if (quiet) run("UPDATE fail_groups SET checked_s=$2 WHERE id=$1", [g.id, now]);
  }
  for (const g of due) await findCause(g).catch(() => run("UPDATE fail_groups SET checked_s=$2 WHERE id=$1", [g.id, now]));
  if (turns++ % 3 === 0) await checkBack();
}
export function startCauses(log: (m: string) => void) {
  if (timer) return;
  // the reasoning waits for the model: it runs beside the rest and never holds it up
  const tick = async () => { if (busy) return; busy = true; try { await causesTick(); void whyTick(log); } catch (e: any) { log(`failing calls: ${e?.message ?? e}`); } finally { busy = false; } };
  setTimeout(() => void tick(), 90_000).unref();
  timer = setInterval(() => void tick(), 120_000);
  timer.unref();
}
