/** Apache reverse-proxy routes (ProxyPass / ProxyPassMatch) from `grep -R -n` output of the Apache config. */

export interface ProxyRoute {
  /** ServerName of the <VirtualHost> the route is in ("" = main server config) */
  vhost: string;
  /** URL path as written in ProxyPass ("/neapi/v2/"), or the ProxyPassMatch regex */
  path: string;
  /** the API endpoint filter for it: "^/neapi/v2/" (ProxyPass) or the anchored ProxyPassMatch regex */
  path_regex: string;
  /** backend URL ("http://127.0.0.1:3001/") and its port */
  target: string;
  port: number;
  /** where it is configured */
  file: string;
  line: number;
  match: boolean;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Port of a backend URL: explicit, or 80 / 443 from the scheme. */
function portOf(url: string): number | null {
  const m = url.match(/^(?:https?|wss?|h2c?|fcgi|ajp):\/\/(?:\[[^\]]+\]|[^/:]+)(?::(\d+))?/i);
  if (!m) return null;
  if (m[1]) return Number(m[1]);
  return /^(https|wss):/i.test(url) ? 443 : /^ajp:/i.test(url) ? 8009 : 80;
}

/**
 * `lines`: "file:line:content" (grep -R -n) of <VirtualHost …>, </VirtualHost>, ServerName, ProxyPass, ProxyPassMatch.
 * `ports`: backend ports owned by the selected PM2 app / tmux pane — only routes to those ports are returned.
 */
export function parseApacheProxyRoutes(lines: string[], ports: Set<number>): ProxyRoute[] {
  const out: ProxyRoute[] = [];
  const vhostOf = new Map<string, string>();   // file → ServerName of the open <VirtualHost>
  const pending = new Map<string, ProxyRoute[]>();   // routes seen before their block's ServerName
  for (const raw of lines) {
    const m = raw.match(/^(.+?):(\d+):(.*)$/);
    if (!m) continue;
    const [, file, lineS, content] = m;
    const text = content.trim();
    if (/^<VirtualHost[\s>]/i.test(text)) { vhostOf.set(file, ""); pending.set(file, []); continue; }
    if (/^<\/VirtualHost/i.test(text)) {
      const name = vhostOf.get(file) ?? "";
      for (const r of pending.get(file) ?? []) r.vhost = name;
      vhostOf.delete(file); pending.delete(file);
      continue;
    }
    const sn = text.match(/^ServerName\s+(\S+)/i);
    if (sn) {
      const name = sn[1].replace(/^https?:\/\//i, "").replace(/:\d+$/, "").toLowerCase();
      if (vhostOf.has(file)) vhostOf.set(file, name);
      continue;
    }
    const pp = text.match(/^ProxyPass(Match)?\s+(\S+)\s+(\S+)/i);
    if (!pp) continue;
    const [, isMatch, path, target] = pp;
    if (target === "!") continue;   // exclusion rule, not a backend
    const port = portOf(target);
    if (port == null || !ports.has(port)) continue;
    let path_regex: string;
    if (isMatch) path_regex = path.startsWith("^") ? path : `^${path.replace(/^\.\*/, "")}`;
    else path_regex = `^${escapeRe(path.replace(/\/+$/, "") || "/")}${path.endsWith("/") && path !== "/" ? "/" : ""}`;
    const route: ProxyRoute = { vhost: vhostOf.get(file) ?? "", path, path_regex, target, port, file, line: Number(lineS), match: !!isMatch };
    out.push(route);
    if (vhostOf.has(file)) pending.get(file)!.push(route);
  }
  // one entry per (vhost, path, port)
  const seen = new Set<string>();
  return out.filter((r) => { const k = `${r.vhost}|${r.path_regex}|${r.port}`; if (seen.has(k)) return false; seen.add(k); return true; });
}
