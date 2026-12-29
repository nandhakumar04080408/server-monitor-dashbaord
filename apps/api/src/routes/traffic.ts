import type { FastifyInstance } from "fastify";
import { q, one } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { shQuote } from "../ssh/transport.js";
import { parseAccessLine, maskSecrets, apiMatcher, logFilesOf, withRetries, type AccessLine } from "../omn/tailer.js";
import { normalizeEndpoint, methodSql } from "../omn/endpoint.js";
import { windowOf } from "./range.js";
import { isScan, domainRates } from "../omn/rate.js";
import { attackView } from "../omn/attacks.js";

type RangeQ = { range?: string; from?: string; to?: string };
import { apacheTime } from "./misc.js";


const LINE_CAP = 20000;   // lines read from the log per request (newest kept)

/** Clients (IPs) of a scope in a window, exact, from the hourly client_stats. */
function clientTable(scope: string, args: unknown[], from: number, to: number, opts: { page: number; pageSize: number; sort?: string; q?: string; scans?: boolean }) {
  const a = [...args, Math.floor(from / 3600) * 3600, to, from, to];
  let f = "";
  if (opts.q) { a.push(`%${opts.q}%`); f += ` AND ip LIKE $${a.length}`; }
  const base = `SELECT ip, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx, max(paths) AS paths,
      min(first_ts) AS first_ts, max(last_ts) AS last_ts
    FROM client_stats WHERE ${scope} AND hour >= $${args.length + 1} AND hour < $${args.length + 2}
      AND last_ts >= $${args.length + 3} AND first_ts < $${args.length + 4} ${f} GROUP BY ip`;
  const all = q<any>(base, a).map((c) => ({ ...c, first: c.first_ts * 1000, last: c.last_ts * 1000, scan: c.ip !== "(other)" && isScan(c) }));
  const list = opts.scans ? all.filter((c) => c.scan) : all;
  const key = opts.sort === "failed" ? (c: any) => c.err_4xx + c.err_5xx : opts.sort === "paths" ? (c: any) => c.paths : (c: any) => c.total;
  list.sort((x, y) => key(y) - key(x) || y.total - x.total);
  const start = (opts.page - 1) * opts.pageSize;
  return { rows: list.slice(start, start + opts.pageSize), total: list.length, page: opts.page, pageSize: opts.pageSize, scans: all.filter((c) => c.scan).length,
    // the flagged IPs themselves (busiest first) — shown when "View" is clicked
    scan_ips: all.filter((c) => c.scan).sort((x, y) => y.total - x.total).slice(0, 50)
      .map((c) => ({ ip: c.ip, total: c.total, err_4xx: c.err_4xx, err_5xx: c.err_5xx, paths: c.paths, first: c.first, last: c.last })) };
}

/** Run a grep over log files (+ their .1 rotation), oldest first, keeping the newest LINE_CAP lines. */
async function grepLogs(agent: { exec: (c: string, t?: number) => Promise<{ stdout: string }> }, files: string[], patterns: string[]) {
  const pats = patterns.map((p) => `-e ${shQuote(p)}`).join(" ");
  const parts = files.flatMap((f) => [`${f}.1`, f]).map((f) => `timeout 25 grep -a -h -F ${pats} -- ${shQuote(f)} 2>/dev/null`);
  const res = await agent.exec(`{ ${parts.join("; ")}; } | tail -n ${LINE_CAP} | cut -c1-12000`, 40000);
  return res.stdout.split("\n").filter(Boolean);
}

/** Lines → parsed requests in [from, to), newest first, with summaries by status / endpoint / client / minute. */
function summarize(lines: string[], from: number, to: number, keep: (a: ReturnType<typeof parseAccessLine> & {}) => boolean = () => true) {
  const reqs: any[] = [], text = new Map<AccessLine, string>();
  const counted = withRetries((a) => {
    const l = text.get(a)!;
    const last = a.tail.trim().split(/\s+/).pop();
    reqs.push({ ts: a.when, tzo: a.tzo, status: a.status, retried: a.retried, method: a.method, path: maskSecrets(a.path), endpoint: normalizeEndpoint(a.path), ip: a.ip, vhost: a.vhost || null,
      bytes: a.bytes, duration_us: last && /^\d+$/.test(last) ? Number(last) : null, text: maskSecrets(l) });
  });
  for (const l of lines) {
    const a = parseAccessLine(l);
    if (!a || a.when < from || a.when >= to || !keep(a)) continue;
    text.set(a, l);
    counted.add(a);
  }
  counted.end();
  reqs.sort((x, y) => y.ts - x.ts);
  const listed = reqs.filter((r) => !r.retried);   // a 401 retried with success is counted as a success, never listed
  const codes = new Map<number, number>(), eps = new Map<string, any>(), ips = new Map<string, any>(), minutes = new Map<number, any>();
  for (const r of reqs) {
    const code = r.retried ?? r.status;
    codes.set(code, (codes.get(code) ?? 0) + 1);
    const cls = r.status >= 500 ? "e5" : r.status >= 400 && !r.retried ? "e4" : "ok";
    for (const [m, k] of [[eps, r.endpoint], [ips, r.ip]] as const) {
      const x = m.get(k) ?? { key: k, total: 0, ok: 0, e4: 0, e5: 0 };
      x.total++; x[cls]++; m.set(k, x);
    }
    const mk = Math.floor(r.ts / 60000) * 60000;
    const mm = minutes.get(mk) ?? { t: mk, total: 0, ok: 0, e4: 0, e5: 0 };
    mm.total++; mm[cls]++; minutes.set(mk, mm);
  }
  const top = (m: Map<string, any>) => [...m.values()].sort((a, b) => b.total - a.total).slice(0, 50);
  return {
    total: reqs.length, requests: listed.slice(0, 3000), truncated: listed.length > 3000,
    codes: [...codes.entries()].map(([status, n]) => ({ status, n })).sort((a, b) => b.n - a.n),
    endpoints: top(eps), clients: top(ips), perMinute: [...minutes.values()].sort((a, b) => a.t - b.t),
  };
}

/** UTC offset (minutes) the server writes its access-log times with. */
async function logTzo(agent: { exec: (c: string, t?: number) => Promise<{ stdout: string }> }, logIds: number[]) {
  const r = logIds.length ? one<{ tzo: number }>(`SELECT tzo FROM access_failures WHERE log_id IN (${logIds.map(Number).join(",")}) AND tzo IS NOT NULL ORDER BY ts DESC LIMIT 1`) : null;
  if (r) return Number(r.tzo);
  const d = await agent.exec("date +%z", 10000);
  const m = d.stdout.trim().match(/^([+-])(\d{2})(\d{2})$/);
  return m ? (+m[2] * 60 + +m[3]) * (m[1] === "+" ? 1 : -1) : 0;
}

function serverLogs(serverId: number, logId?: number) {
  return q<{ id: number; path: string }>(`SELECT DISTINCT l.id, l.path FROM log_sources l WHERE l.server_id=$1 ${logId ? "AND l.id=$2" : ""}
    AND l.path IN (SELECT json_extract(f.value, '$.path') FROM omn_services o, json_each(o.log_files) f WHERE o.server_id=$1 AND json_extract(f.value, '$.type')='access')`,
    logId ? [serverId, logId] : [serverId]);
}

const IPV = /^[0-9a-fA-F.:]{3,45}$/;

const pad = (n: number) => String(n).padStart(2, "0");
/** "2026-12-04 06:26:27" for an instant shown with a UTC offset (minutes). */
const stamp = (ms: number, tzo: number, sep: string) => {
  const d = new Date(ms + tzo * 60000);
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}${sep}${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
};

/** "mysite-access.log" / "mysiteerror.log" / "mysite.log" → "mysite" */
const logStem = (p: string) => (p.split("/").pop() ?? "").replace(/\.log(\.\d+)?$/, "").replace(/[-_.]?(access|error|err|ssl_access|ssl_error)$/i, "").toLowerCase();
const QUIET_MS = 15 * 60000;

export async function trafficRoutes(app: FastifyInstance) {
  /** Rate-limit numbers per domain over 24 h / 3 d / 7 d: real visitors per minute and requests per IP (minute, 10 s). */
  app.get<{ Querystring: { range?: string } }>("/api/rate-limits", async (req) => {
    const sec = ({ "24h": 86400, "3d": 3 * 86400, "7d": 7 * 86400 } as Record<string, number>)[req.query.range ?? "7d"] ?? 7 * 86400;
    const to = Math.floor(Date.now() / 1000);
    return domainRates(to - sec, to);
  });

  /** Attacks seen in the access logs over 24 h / 3 d / 7 d: attacker IPs, the paths they asked for, the answers. */
  app.get<{ Querystring: { range?: string; server?: string } }>("/api/attacks", async (req) => {
    const sec = ({ "24h": 86400, "3d": 3 * 86400, "7d": 7 * 86400 } as Record<string, number>)[req.query.range ?? "7d"] ?? 7 * 86400;
    const to = Math.floor(Date.now() / 1000);
    return attackView(to - sec, to, req.query.server ? Number(req.query.server) : undefined);
  });

  /** Are the API's log files still written, do their lines carry a response time (%D), and did Apache move the site to
   *  another file in the same folder (same base name, written more recently)? → the API page offers to add it. */
  app.get<{ Params: { id: string } }>("/api/omn-services/:id/log-health", async (req, reply) => {
    const svc = one<any>("SELECT * FROM omn_services WHERE id=$1", [Number(req.params.id)]);
    if (!svc) return reply.code(404).send({ error: "Not found" });
    const agent = manager.get(svc.server_id);
    if (!agent) return { connected: false, files: [], suggestions: [] };
    const files = logFilesOf(svc);
    const dirs = [...new Set(files.map((f) => f.path.slice(0, f.path.lastIndexOf("/")) || "/"))];
    const listCmd = dirs.map((d) => `find ${shQuote(d)} -maxdepth 1 -type f -name '*.log' -printf '%T@\\t%s\\t%p\\n' 2>/dev/null`).join("; ");
    const res = await agent.exec(`{ ${listCmd}; } | head -500`, 25000);
    const onDisk = res.stdout.split("\n").filter(Boolean).map((l) => { const [t, size, path] = l.split("\t"); return { path, size: Number(size), mtime: Math.round(Number(t) * 1000) }; });
    // response time present? the last field of the newest parsable lines is a number (%D, µs)
    const timedOf = async (paths: string[]) => {
      if (!paths.length) return {} as Record<string, boolean | null>;
      const r = await agent.exec(paths.map((p, i) => `echo "@@F ${i}"; tail -n 30 ${shQuote(p)} 2>/dev/null | cut -c1-4000`).join("; "), 20000);
      const out: Record<string, boolean | null> = {};
      let cur = -1;
      const seen: Record<number, { n: number; timed: number }> = {};
      for (const l of r.stdout.split("\n")) {
        const m = l.match(/^@@F (\d+)$/);
        if (m) { cur = Number(m[1]); seen[cur] = { n: 0, timed: 0 }; continue; }
        const a = cur >= 0 ? parseAccessLine(l) : null;
        if (!a) continue;
        seen[cur].n++;
        if (/^\d+(\.\d+)?$/.test(a.tail.trim().split(/\s+/).pop() ?? "")) seen[cur].timed++;
      }
      paths.forEach((p, i) => { const s = seen[i]; out[p] = !s || !s.n ? null : s.timed >= Math.ceil(s.n / 2); });
      return out;
    };
    const now = Date.now();
    const configured = files.map((f) => ({ ...f, ...(onDisk.find((d) => d.path === f.path) ?? { size: null, mtime: null }), exists: onDisk.some((d) => d.path === f.path) }));
    const suggestions: { path: string; type: "access" | "error"; mtime: number; size: number; replaces: string; quiet_for: number | null }[] = [];
    for (const f of configured) {
      const quiet = !f.exists || (f.mtime != null && now - f.mtime > QUIET_MS);
      if (!quiet) continue;
      const stem = logStem(f.path), dir = f.path.slice(0, f.path.lastIndexOf("/"));
      for (const d of onDisk) {
        if (d.path === f.path || files.some((x) => x.path === d.path) || suggestions.some((s) => s.path === d.path)) continue;
        if (d.path.slice(0, d.path.lastIndexOf("/")) !== dir || logStem(d.path) !== stem || !d.size) continue;
        if (f.mtime != null && d.mtime <= f.mtime) continue;
        const isErr = /error|err\.log$/i.test(d.path.split("/").pop() ?? "");
        if ((f.type === "access") !== !isErr) continue;   // access ↔ access, error ↔ error
        suggestions.push({ path: d.path, type: isErr ? "error" : "access", mtime: d.mtime, size: d.size, replaces: f.path, quiet_for: f.mtime != null ? now - f.mtime : null });
      }
    }
    const timed = await timedOf([...configured.filter((f) => f.type === "access" && f.exists).map((f) => f.path), ...suggestions.filter((s) => s.type === "access").map((s) => s.path)]);
    return {
      connected: true,
      files: configured.map((f) => {
        const quiet = !f.exists || (f.mtime != null && now - f.mtime > QUIET_MS);
        // a quiet file whose successor (same folder + base name, same kind, written later) is already configured: it was replaced
        const succ = quiet ? configured.find((x) => x.path !== f.path && x.type === f.type && logStem(x.path) === logStem(f.path) && x.mtime != null && (f.mtime == null || x.mtime > f.mtime)) : undefined;
        return { path: f.path, type: f.type, exists: f.exists, mtime: f.mtime, size: f.size, timed: f.type === "access" ? timed[f.path] ?? null : null, quiet, replaced_by: succ?.path ?? null };
      }),
      suggestions: suggestions.map((s) => ({ ...s, timed: s.type === "access" ? timed[s.path] ?? null : null })),
    };
  });

  /** The response side of a request: the access log only has status / size / time, so show what the API's own process
   *  (PM2 app logs, systemd journal) wrote around that second — apps often log the response there. */
  /** Requests of an API in a window next to what its process logged in that window (PM2 out / err logs, systemd journal):
   *  one grep per log file for the minutes of the window (local time and UTC) — the page pairs every request with the app's
   *  lines within a few seconds of it. Window: at most 60 minutes. */
  app.get<{ Params: { id: string }; Querystring: { from?: string; to?: string } }>("/api/omn-services/:id/correlate", async (req, reply) => {
    const svc = one<any>("SELECT * FROM omn_services WHERE id=$1", [Number(req.params.id)]);
    if (!svc) return reply.code(404).send({ error: "Not found" });
    let from = Math.floor(Number(req.query.from) / 60000) * 60000, to = Math.ceil(Number(req.query.to) / 60000) * 60000;
    if (!from || !to || to <= from) return reply.code(400).send({ error: "from and to are required" });
    const limited = to - from > 3600e3;
    if (limited) from = to - 3600e3;
    const requests = q<any>(`SELECT r.ts, r.seq, r.status, r.tzo, ${methodSql("r.method")} AS method, COALESCE(r.path, e.endpoint) AS path, e.endpoint, r.client_ip, r.duration_ms, r.bytes
      FROM api_requests r LEFT JOIN api_endpoints e ON e.id = r.ep_id WHERE r.service_id=$1 AND r.ts >= $2 AND r.ts < $3 ORDER BY r.ts, r.seq LIMIT 1000`,
      [svc.id, Math.floor(from / 1000), Math.floor(to / 1000)]);
    const base = { from, to, limited, requests, requests_truncated: requests.length >= 1000 };
    const p = svc.process_id ? one<any>("SELECT id, kind, key, display_name, state FROM processes WHERE id=$1", [svc.process_id]) : null;
    if (!p) return { ...base, process: null, lines: [], note: "No process is mapped to this API (Edit API → Runs on), so only Apache's side is shown." };
    const proc = { id: p.id, name: p.display_name, kind: p.kind };
    if (p.kind === "tmux") return { ...base, process: proc, lines: [], note: "tmux screens carry no timestamps, so their lines cannot be placed in time." };
    const agent = manager.get(svc.server_id);
    if (!agent) return reply.code(409).send({ error: "Server is not connected" });
    const lines: { t: number; src: string; text: string }[] = [];
    let truncated = false;
    if (p.kind === "systemd") {
      const r = await agent.exec(`journalctl -u ${shQuote(p.key)} --since @${Math.floor(from / 1000)} --until @${Math.floor(to / 1000)} -o short-iso --no-pager 2>&1 | tail -n 5000 | cut -c1-2000`, 30000);
      for (const l of r.stdout.split("\n")) {
        const m = l.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2}|Z))/);
        if (m) lines.push({ t: Date.parse(m[1]), src: "journal", text: maskSecrets(l) });
      }
      truncated = lines.length >= 5000;
    } else {
      const st = typeof p.state === "string" ? JSON.parse(p.state || "{}") : (p.state ?? {});
      const files = ([["out", st.out_log], ["err", st.err_log]] as [string, string][]).filter(([, f]) => f);
      if (!files.length) return { ...base, process: proc, lines: [], note: "PM2 did not report log files for this app." };
      const tzo = Number(requests[0]?.tzo ?? (await logTzo(agent, []))) || 0;
      // every minute of the window as the app may write it: local time or UTC, "YYYY-MM-DD HH:MM" or "…THH:MM"
      const pats = new Set<string>();
      for (let t = from; t < to; t += 60000) for (const off of [tzo, 0]) for (const sep of [" ", "T"]) pats.add(stamp(t, off, sep).slice(0, 16));
      const e = [...pats].map((x) => `-e ${shQuote(x)}`).join(" ");
      const r = await agent.exec(files.map(([k, f]) => `echo "@@F ${k}"; timeout 20 grep -a -h -F ${e} -- ${shQuote(f)} 2>/dev/null | tail -n 4000 | cut -c1-2000`).join("; "), 40000);
      let src = "out";
      for (const l of r.stdout.split("\n")) {
        const fm = l.match(/^@@F (out|err)$/);
        if (fm) { src = fm[1]; continue; }
        const m = l.match(/(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
        if (!m) continue;
        const utc = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
        // the line is local time or UTC — the reading that falls in the window is the right one (offset ≥ window size otherwise)
        const asLocal = utc - tzo * 60000, inWin = (x: number) => x >= from - 60000 && x <= to + 60000;
        const t = inWin(asLocal) ? asLocal : inWin(utc) ? utc : null;
        if (t != null) lines.push({ t, src, text: maskSecrets(l) });
      }
      truncated = lines.length >= 8000;
      lines.sort((a, b) => a.t - b.t);
    }
    let note: string | null = null, no_timestamps = false;
    if (!lines.length && p.kind === "pm2") {
      // does the app write a time on its lines at all? (PM2 adds one with --time)
      const st = typeof p.state === "string" ? JSON.parse(p.state || "{}") : (p.state ?? {});
      const sample = await agent.exec(`tail -n 40 -- ${shQuote(st.out_log ?? "")} 2>/dev/null; tail -n 40 -- ${shQuote(st.err_log ?? "")} 2>/dev/null`, 15000);
      const ls = sample.stdout.split("\n").filter((l) => l.trim());
      no_timestamps = ls.length > 0 && !ls.some((l) => /\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}/.test(l));
      note = no_timestamps
        ? `${p.display_name}'s log lines carry no time, so past lines cannot be placed next to requests. Run \`pm2 restart ${p.display_name} --time\` on the server (PM2 then writes the time on every line); until then the live matching on this page pairs requests with the lines as they arrive.`
        : `${p.display_name} wrote no timestamped line in this window.`;
    } else if (!lines.length) note = `${p.display_name} wrote no timestamped line in this window.`;
    return { ...base, process: proc, lines, truncated, note, no_timestamps };
  });

  app.get<{ Params: { id: string }; Querystring: { ts?: string; tzo?: string } }>("/api/omn-services/:id/app-log", async (req, reply) => {
    const svc = one<any>("SELECT * FROM omn_services WHERE id=$1", [Number(req.params.id)]);
    if (!svc) return reply.code(404).send({ error: "Not found" });
    const ts = Number(req.query.ts), tzo = Math.max(-840, Math.min(840, Number(req.query.tzo) || 0));
    if (!ts) return reply.code(400).send({ error: "ts is required" });
    const p = svc.process_id ? one<any>("SELECT id, kind, key, display_name, state FROM processes WHERE id=$1", [svc.process_id]) : null;
    if (!p) return { process: null, lines: [], note: "No process is mapped to this API (Edit API → Runs on), so the app's own log cannot be shown." };
    const agent = manager.get(svc.server_id);
    if (!agent) return reply.code(409).send({ error: "Server is not connected" });
    const proc = { id: p.id, name: p.display_name, kind: p.kind };
    if (p.kind === "tmux") {
      const captures = agent.tmuxScreensAt(p.id, ts);
      return {
        process: proc,
        lines: captures.map((c) => `=== tmux screen sampled ${new Date(c.ts * 1000).toISOString()} ===\n${c.screen}`),
        note: captures.length ? null : "No timestamped tmux screen was captured within 90 seconds of this request. Pane screens are kept in memory for 15 minutes while monitoring is connected.",
      };
    }
    let out = "";
    if (p.kind === "systemd") {
      const r = await agent.exec(`journalctl -u ${shQuote(p.key)} --since @${Math.floor(ts / 1000) - 3} --until @${Math.floor(ts / 1000) + 4} -o short-iso --no-pager 2>&1 | tail -n 80 | cut -c1-2000`, 20000);
      out = r.stdout;
    } else {
      const st = typeof p.state === "string" ? JSON.parse(p.state || "{}") : (p.state ?? {});
      const files = [st.out_log, st.err_log].filter(Boolean) as string[];
      if (!files.length) return { process: proc, lines: [], note: "PM2 did not report log files for this app." };
      // the seconds around the request, as the app may write them: local time or UTC, "2026-12-04 06:26:27" or "…T06:26:27"
      const pats = new Set<string>();
      for (let s = -2; s <= 3; s++) {
        const t = ts + s * 1000;
        pats.add(stamp(t, tzo, " ")); pats.add(stamp(t, tzo, "T")); pats.add(stamp(t, 0, "T")); pats.add(stamp(t, 0, " "));
      }
      const e = [...pats].map((x) => `-e ${shQuote(x)}`).join(" ");
      const r = await agent.exec(files.map((f) => `timeout 15 grep -a -h -F -A3 ${e} -- ${shQuote(f)} 2>/dev/null | grep -v '^--$'`).join("; ") + " | tail -n 80 | cut -c1-2000", 25000);
      out = r.stdout;
    }
    const lines = out.split("\n").filter((l) => l.trim() && !/^-- (No entries|Logs begin)/.test(l)).map((l) => maskSecrets(l));
    return { process: proc, lines, note: lines.length ? null : `${p.display_name} wrote nothing to its log within ±3 s of this request (or its log lines have no timestamps).` };
  });

  // ---------------- whole web server (every site / URL of the access logs) ----------------
  /** A web-traffic chart point clicked: every request of that interval, read from the access log itself. */
  app.get<{ Params: { id: string }; Querystring: { from?: string; to?: string; logId?: string } }>("/api/servers/:id/access-interval", async (req, reply) => {
    const id = Number(req.params.id);
    const from = Math.floor(Number(req.query.from) / 60000) * 60000, to = Math.ceil(Number(req.query.to) / 60000) * 60000;
    if (!from || !to || to <= from) return reply.code(400).send({ error: "from and to are required" });
    const agent = manager.get(id);
    if (!agent) return reply.code(409).send({ error: "Server is not connected" });
    const logs = serverLogs(id, Number(req.query.logId) || undefined);
    if (!logs.length) return { from, to, total: 0, requests: [], codes: [], endpoints: [], clients: [], perMinute: [], truncated: false };
    const minutes = Math.min(180, (to - from) / 60000);   // at most 3 hours of minute patterns
    const tzo = await logTzo(agent, logs.map((l) => l.id));
    const patterns = Array.from({ length: minutes }, (_, i) => `[${apacheTime(Math.floor((from + i * 60000) / 1000), tzo).slice(0, 17)}`);
    const lines = await grepLogs(agent, logs.map((l) => l.path), patterns);
    return { from, to: from + minutes * 60000, limited: minutes * 60000 < to - from, files: logs.map((l) => l.path), ...summarize(lines, from, from + minutes * 60000) };
  });

  /** Client IPs of the whole web server (exact per hour). */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { page?: string; pageSize?: string; sort?: string; q?: string; scans?: string } }>("/api/servers/:id/clients", async (req) => {
    const id = Number(req.params.id), w = windowOf(req.query, 60);
    const ids = serverLogs(id).map((l) => l.id).join(",") || "NULL";
    return { from: w.from * 1000, to: w.to * 1000, ...clientTable(`service_id = 0 AND log_id IN (${ids})`, [], w.from, w.to + 60, {
      page: Math.max(1, Number(req.query.page) || 1), pageSize: Math.min(100, Number(req.query.pageSize) || 10), sort: req.query.sort, q: req.query.q, scans: req.query.scans === "1" }) };
  });

  /** One client IP on the web server: hourly totals (exact) + its requests read from the log (when, what, status, size, time). */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { ip?: string } }>("/api/servers/:id/client", async (req, reply) => {
    const id = Number(req.params.id), ip = String(req.query.ip ?? "");
    if (!IPV.test(ip)) return reply.code(400).send({ error: "Not an IP address" });
    const w = windowOf(req.query, 60);
    const logs = serverLogs(id);
    const ids = logs.map((l) => l.id).join(",") || "NULL";
    const hours = q<any>(`SELECT hour, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx, max(paths) AS paths FROM client_stats
      WHERE ip=$1 AND service_id=0 AND log_id IN (${ids}) AND hour >= $2 AND hour < $3 GROUP BY hour ORDER BY hour`, [ip, Math.floor(w.from / 3600) * 3600, w.to + 60])
      .map((h) => ({ ...h, t: h.hour * 1000 }));
    const agent = manager.get(id);
    const lines = agent && logs.length ? await grepLogs(agent, logs.map((l) => l.path), [`${ip} `]) : [];
    return { ip, from: w.from * 1000, to: w.to * 1000, hours, connected: !!agent, ...summarize(lines, w.from * 1000, (w.to + 60) * 1000, (a) => a.ip === ip) };
  });

  // ---------------- one API ----------------
  /** Client IPs of one API (only its own endpoints), exact per hour. */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { page?: string; pageSize?: string; sort?: string; q?: string; scans?: string } }>("/api/omn-services/:id/clients", async (req) => {
    const id = Number(req.params.id), w = windowOf(req.query, 60);
    return { from: w.from * 1000, to: w.to * 1000, ...clientTable("service_id = $1", [id], w.from, w.to + 60, {
      page: Math.max(1, Number(req.query.page) || 1), pageSize: Math.min(100, Number(req.query.pageSize) || 10), sort: req.query.sort, q: req.query.q, scans: req.query.scans === "1" }) };
  });

  /** One client IP of an API: hourly totals (exact) + its requests to this API read from the log (only the API's endpoints). */
  app.get<{ Params: { id: string }; Querystring: RangeQ & { ip?: string } }>("/api/omn-services/:id/client", async (req, reply) => {
    const id = Number(req.params.id), ip = String(req.query.ip ?? "");
    if (!IPV.test(ip)) return reply.code(400).send({ error: "Not an IP address" });
    const svc = one<any>("SELECT * FROM omn_services WHERE id=$1", [id]);
    if (!svc) return reply.code(404).send({ error: "Not found" });
    const w = windowOf(req.query, 60);
    const hours = q<any>(`SELECT hour, sum(total) AS total, sum(ok) AS ok, sum(err_4xx) AS err_4xx, sum(err_5xx) AS err_5xx, max(paths) AS paths FROM client_stats
      WHERE ip=$1 AND service_id=$2 AND hour >= $3 AND hour < $4 GROUP BY hour ORDER BY hour`, [ip, id, Math.floor(w.from / 3600) * 3600, w.to + 60])
      .map((h) => ({ ...h, t: h.hour * 1000 }));
    const agent = manager.get(svc.server_id);
    const files = logFilesOf(svc).filter((f) => f.type === "access").map((f) => f.path);
    const match = apiMatcher(svc);
    const lines = agent && files.length ? await grepLogs(agent, files, [`${ip} `]) : [];
    return { ip, from: w.from * 1000, to: w.to * 1000, hours, connected: !!agent, ...summarize(lines, w.from * 1000, (w.to + 60) * 1000, (a) => a.ip === ip && match(a.path, a.vhost)) };
  });
}
