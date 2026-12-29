/** Apache reverse-proxy routes (ProxyPass / ProxyPassMatch) from `grep -R -n` output of the Apache config. */

export interface ProxyRoute {
  /** ServerName of the <VirtualHost> the route is in ("" = main server config) */
  vhost: string;
  /** URL path as written in ProxyPass ("/api/v1/"), or the fixed start of a ProxyPassMatch regex ("/tiles/") */
  path: string;
  /** the API endpoint filter for it: "^/api/v1/" (ProxyPass) or the anchored ProxyPassMatch regex */
  path_regex: string;
  /** backend URL ("http://127.0.0.1:3001/") and its port */
  target: string;
  port: number;
  /** where it is configured */
  file: string;
  line: number;
  match: boolean;
  /** CustomLog access log path for this <VirtualHost> (if found in the Apache config) */
  access_log?: string;
  /** ErrorLog path for this <VirtualHost> (if found in the Apache config) */
  error_log?: string;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The fixed text a regex starts with: "^/v2/items/([0-9]+)$" → "/v2/items/" (escaped characters kept as text). */
export function literalPrefix(re: string): string {
  let out = "";
  for (let i = re.startsWith("^") ? 1 : 0; i < re.length; i++) {
    const ch = re[i];
    if (ch === "\\" && i + 1 < re.length && !/[A-Za-z0-9]/.test(re[i + 1])) { out += re[++i]; continue; }
    if (/[.*+?()[\]{}|$\\]/.test(ch)) {
      // a quantifier binds to the character before it: "^/items?" → "/item"
      if (/[*?{]/.test(ch)) out = out.slice(0, -1);
      break;
    }
    out += ch;
  }
  return out;
}

/** The Apache config lines (grep -R -n) that send addresses to a backend, besides "ProxyPass /path target":
 *  `grep -E` pattern for them, to add to every config read. */
export const PROXY_GREP = "<Location([[:space:]]|Match[[:space:]])|</Location|RewriteRule[[:space:]]";
const isUrl = (s: string) => /^[a-z][a-z0-9+.-]*:\/\//i.test(s);

/** "ProxyPass target" inside <Location /x> or <LocationMatch re>, and "RewriteRule re target [P]", written as the
 *  "ProxyPass /x target" / "ProxyPassMatch re target" they amount to, so every reader of the config sees them.
 *  The <Location> lines themselves and other RewriteRules are left out; every other line is kept as it is. */
export function proxyLines(lines: string[]): string[] {
  const loc = new Map<string, { path: string; match: boolean }>();
  const out: string[] = [];
  for (const raw of lines) {
    const m = raw.match(/^(.+?):(\d+):(.*)$/);
    if (!m) { out.push(raw); continue; }
    const [, file, ln, content] = m, text = content.trim();
    const open = text.match(/^<Location(Match)?\s+(~\s+)?("[^"]*"|'[^']*'|[^\s>]+)\s*>/i);
    if (open) { loc.set(file, { path: open[3].replace(/^["']|["']$/g, ""), match: !!open[1] || !!open[2] }); continue; }
    if (/^<\/Location/i.test(text)) { loc.delete(file); continue; }
    const l = loc.get(file), pp = text.match(/^ProxyPass(Match)?\s+(\S+)/i);
    if (l && pp && (pp[2] === "!" || isUrl(pp[2]))) { out.push(`${file}:${ln}:ProxyPass${l.match ? "Match" : ""} ${l.path} ${text.slice(pp[0].length - pp[2].length)}`); continue; }
    const rw = text.match(/^RewriteRule\s+("[^"]*"|\S+)\s+("[^"]*"|\S+)(?:\s+\[([^\]]*)\])?/i);
    if (rw) {
      const [from, to] = [rw[1], rw[2]].map((x) => x.replace(/^"|"$/g, ""));
      if (!from.startsWith("!") && isUrl(to) && (rw[3] ?? "").split(",").some((f) => /^\s*(P|proxy)\s*$/i.test(f))) out.push(`${file}:${ln}:ProxyPassMatch ${from} ${to}`);
      continue;
    }
    out.push(raw);
  }
  return out;
}

/** Port of a backend URL: explicit, or 80 / 443 from the scheme. */
function portOf(url: string): number | null {
  const m = url.match(/^(?:https?|wss?|h2c?|fcgi|ajp):\/\/(?:\[[^\]]+\]|[^/:]+)(?::(\d+))?/i);
  if (!m) return null;
  if (m[1]) return Number(m[1]);
  return /^(https|wss):/i.test(url) ? 443 : /^ajp:/i.test(url) ? 8009 : 80;
}

/** A backend host on Apache's own machine: localhost, 127.x, ::1 (or no host). */
export const isLoopback = (h: string) => !h || h === "localhost" || h.startsWith("127.") || h === "::1" || h === "0.0.0.0" || h === "[::1]";

/** Host of a backend URL, lowercased, without brackets: "http://[::1]:3001/" → "::1". */
export function hostOf(url: string): string {
  const m = url.match(/^[a-z0-9+]+:\/\/(?:\[([^\]]+)\]|([^/:]+))/i);
  return (m?.[1] ?? m?.[2] ?? "").toLowerCase();
}

function resolveLogPath(raw: string, file: string): string {
  const unquoted = raw.replace(/^["']|["']$/g, "");
  if (unquoted.startsWith("|")) return ""; // piped log
  const logDir = file.startsWith("/etc/httpd") ? "/var/log/httpd" : "/var/log/apache2";
  const resolved = unquoted.replace(/\$\{APACHE_LOG_DIR\}/g, logDir);
  if (resolved.startsWith("/")) return resolved;
  return `${logDir}/${resolved}`;
}

/**
 * The sites that write to each access log: `lines` as for parseApacheProxyRoutes (with ServerAlias). A <VirtualHost>
 * without its own CustomLog writes to the CustomLog set outside every <VirtualHost> (e.g. other_vhosts_access.log).
 * Names in config order (ServerName first, then its aliases); a site without ServerName is "" (the default site).
 */
export function apacheLogDomains(lines: string[]): Map<string, string[]> {
  type Block = { names: string[]; log: string };
  const open = new Map<string, Block>();
  const blocks: Block[] = [];
  const global: string[] = [];
  for (const raw of lines) {
    const m = raw.match(/^(.+?):(\d+):(.*)$/);
    if (!m) continue;
    const [, file, , content] = m;
    const text = content.trim();
    if (/^<VirtualHost[\s>]/i.test(text)) { open.set(file, { names: [], log: "" }); continue; }
    const b = open.get(file);
    if (/^<\/VirtualHost/i.test(text)) { if (b) blocks.push(b); open.delete(file); continue; }
    const sn = text.match(/^Server(Name|Alias)\s+(.+)$/i);
    if (sn && b) {
      const names = sn[2].split(/\s+/).map((n) => n.replace(/^https?:\/\//i, "").replace(/:\d+$/, "").toLowerCase()).filter((n) => n && !n.includes("*"));
      if (sn[1].toLowerCase() === "name") b.names.unshift(...names); else b.names.push(...names);
      continue;
    }
    const cl = text.match(/^CustomLog\s+("[^"]+"|'[^']+'|\S+)/i);
    if (cl) { const lp = resolveLogPath(cl[1], file); if (!lp) continue; if (b) b.log = lp; else global.push(lp); }
  }
  const out = new Map<string, string[]>();
  for (const b of blocks) {
    for (const log of b.log ? [b.log] : global) {
      const list = out.get(log) ?? out.set(log, []).get(log)!;
      for (const n of b.names.length ? b.names : [""]) if (!list.includes(n)) list.push(n);
    }
  }
  return out;
}

/**
 * `lines`: "file:line:content" (grep -R -n) of <VirtualHost …>, </VirtualHost>, ServerName, CustomLog, ProxyPass, ProxyPassMatch.
 * `ports`: backend ports owned by the selected PM2 app / tmux pane — only routes to those ports are returned (null: every port).
 * `hosts`: when the app runs on another server than Apache, the names / addresses of that server: only routes whose
 *   backend host is one of them are returned (a route to 127.0.0.1 goes to Apache's own server, not to it).
 * `whole`: also a site proxied as a whole (ProxyPass /), inside a <VirtualHost> only — the API form offers it.
 */
export function parseApacheProxyRoutes(lines: string[], ports: Set<number> | null, hosts?: Set<string>, whole = false): ProxyRoute[] {
  const out: ProxyRoute[] = [];
  const vhostOf = new Map<string, string>();   // file → ServerName of the open <VirtualHost>
  const logOf = new Map<string, string>();     // file → CustomLog of the open <VirtualHost>
  const errLogOf = new Map<string, string>();  // file → ErrorLog of the open <VirtualHost>
  const pending = new Map<string, ProxyRoute[]>();   // routes seen before their block's ServerName / CustomLog / ErrorLog
  let globalLog = "";   // the CustomLog set outside every <VirtualHost>: where a site without its own writes
  for (const raw of proxyLines(lines)) {
    const m = raw.match(/^(.+?):(\d+):(.*)$/);
    if (!m) continue;
    const [, file, lineS, content] = m;
    const text = content.trim();
    if (/^<VirtualHost[\s>]/i.test(text)) { vhostOf.set(file, ""); logOf.set(file, ""); errLogOf.set(file, ""); pending.set(file, []); continue; }
    if (/^<\/VirtualHost/i.test(text)) {
      const name = vhostOf.get(file) ?? "";
      const log = logOf.get(file) ?? "";
      const errLog = errLogOf.get(file) ?? "";
      for (const r of pending.get(file) ?? []) { r.vhost = name; if (log) r.access_log = log; if (errLog) r.error_log = errLog; }
      vhostOf.delete(file); logOf.delete(file); errLogOf.delete(file); pending.delete(file);
      continue;
    }
    const sn = text.match(/^ServerName\s+(\S+)/i);
    if (sn) {
      const name = sn[1].replace(/^https?:\/\//i, "").replace(/:\d+$/, "").toLowerCase();
      if (vhostOf.has(file)) vhostOf.set(file, name);
      continue;
    }
    const cl = text.match(/^CustomLog\s+("[^"]+"|'[^']+'|\S+)/i);
    if (cl) {
      const lp = resolveLogPath(cl[1], file);
      if (lp && logOf.has(file)) logOf.set(file, lp);
      else if (lp && !globalLog && !vhostOf.has(file)) globalLog = lp;
      continue;
    }
    const el = text.match(/^ErrorLog\s+("[^"]+"|'[^']+'|\S+)/i);
    if (el) {
      const lp = resolveLogPath(el[1], file);
      if (lp && errLogOf.has(file)) errLogOf.set(file, lp);
      continue;
    }
    const pp = text.match(/^ProxyPass(Match)?\s+(\S+)\s+(\S+)/i);
    if (!pp) continue;
    const [, isMatch, rawPath, target] = pp;
    if (target === "!" || rawPath === "!") continue;   // exclusion rule, not a backend
    const port = portOf(target);
    if (port == null || (ports && !ports.has(port))) continue;
    if (hosts && !hosts.has(hostOf(target))) continue;
    let path_regex: string;
    if (isMatch) path_regex = rawPath.startsWith("^") ? rawPath : `^${rawPath.replace(/^\.\*/, "")}`;
    else path_regex = `^${escapeRe(rawPath.replace(/\/+$/, "") || "/")}${rawPath.endsWith("/") && rawPath !== "/" ? "/" : ""}`;
    // shown as its literal start: "^/v2/items/([0-9]+)$" → "/v2/items/"
    let path = isMatch ? literalPrefix(path_regex) : rawPath;
    // the whole site proxied ("/", "^/", "^/.*"): that is not one API, unless it is asked for
    if (/^\/*$/.test(path)) {
      if (!whole || !vhostOf.has(file)) continue;
      path = "/"; path_regex = "^/";
    }
    const route: ProxyRoute = { vhost: vhostOf.get(file) ?? "", path, path_regex, target, port, file, line: Number(lineS), match: !!isMatch, access_log: logOf.get(file) || undefined, error_log: errLogOf.get(file) || undefined };
    out.push(route);
    if (vhostOf.has(file)) pending.get(file)!.push(route);
  }
  if (globalLog) for (const r of out) r.access_log ??= globalLog;
  // one entry per (vhost, path, port)
  const seen = new Set<string>();
  return out.filter((r) => { const k = `${r.vhost}|${r.path_regex}|${r.port}`; if (seen.has(k)) return false; seen.add(k); return true; });
}
