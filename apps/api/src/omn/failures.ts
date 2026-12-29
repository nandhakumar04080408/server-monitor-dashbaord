// Failing calls grouped by where they fail, for every site a watched access log holds (also static folders no API covers):
//   - a whole part of a site answers the same error while its neighbours work: one group, at the highest such folder;
//   - part of the calls to some endpoints fail: one group per status and area of the site.
// A group can be ignored: its calls then count nowhere (requests, failures, alerts) until they are answered well again.
// Why a group fails: ai/causes.ts looks on the server, ai/why.ts lets the local model reason over what was found.
import { q, one, run, nowS } from "../db/index.js";
import type { AccessLine } from "./tailer.js";
import { endpointGroup } from "./endpoint.js";

const HOUR = 3600, MAX_PATHS = 1500;
/** 502, 503 and 504 all say the same: the program behind the web server did not answer */
export const statusClass = (s: number) => (s === 503 || s === 504 ? 502 : s);
const under = (ep: string, prefix: string) => ep === prefix || ep.startsWith(`${prefix}/`);

// ---------------- counting ----------------
export class PathAcc {
  private rows = new Map<string, { n: number; example: string | null }>();
  private seen = new Map<string, Set<string>>();   // `${logId}|${hour}` → endpoints
  add(logId: number, a: AccessLine, ep: string) {
    const hour = Math.floor(a.when / 3600000) * HOUR, sk = `${logId}|${hour}`;
    let set = this.seen.get(sk);
    if (!set) {
      this.seen.set(sk, (set = new Set()));
      for (const k of this.seen.keys()) if (Number(k.split("|")[1]) < hour - 2 * HOUR) this.seen.delete(k);
    }
    if (!set.has(ep)) { if (set.size >= MAX_PATHS) ep = endpointGroup(a.path).replace(/(.)\/$/, "$1"); else set.add(ep); }
    const status = a.status >= 400 && !a.retried ? a.status : 0;
    const k = [logId, hour, status, a.vhost, ep].join("|"), r = this.rows.get(k);
    if (r) r.n++; else this.rows.set(k, { n: 1, example: status ? (a.path.split("?")[0] || "/").slice(0, 500) : null });
  }
  /** Write what was counted since the last time (inside the caller's transaction). */
  write(alive: (logId: number) => boolean) {
    for (const [k, r] of this.rows) {
      const p = k.split("|"), logId = Number(p[0]);
      if (alive(logId)) run(`INSERT INTO path_stats(log_id, hour, status, vhost, path, n, example) VALUES ($1,$2,$3,$4,$5,$6,$7)
        ON CONFLICT(log_id, hour, vhost, path, status) DO UPDATE SET n=n+excluded.n, example=COALESCE(excluded.example, example)`, [logId, Number(p[1]), Number(p[2]), p[3], p.slice(4).join("|"), r.n, r.example]);
    }
    this.rows.clear();
  }
}

// ---------------- grouping ----------------
export interface PathRow { vhost: string; path: string; status: number; n: number; example?: string | null }
export interface FailGroup { vhost: string; prefix: string; status: number; whole: boolean; n: number; total: number; example: string }
const MIN = 20, WHOLE = 0.9;
interface Node { path: string; total: number; fails: Map<number, number>; kids: Map<string, Node>; example: Map<number, string> }
const node = (path: string): Node => ({ path, total: 0, fails: new Map(), kids: new Map(), example: new Map() });

export function groupFailures(rows: PathRow[]): FailGroup[] {
  const out: FailGroup[] = [], sites = new Map<string, PathRow[]>();
  for (const r of rows) (sites.get(r.vhost) ?? sites.set(r.vhost, []).get(r.vhost)!).push(r);
  for (const [vhost, list] of sites) {
    const root = node("");
    for (const r of list) {
      const c = r.status ? statusClass(r.status) : 0;
      let at = root;
      const hit = () => { at.total += r.n; if (c) { at.fails.set(c, (at.fails.get(c) ?? 0) + r.n); if (r.example) at.example.set(c, r.example); } };
      hit();
      for (const seg of r.path.split("/").filter(Boolean)) {
        at = at.kids.get(seg) ?? at.kids.set(seg, node(`${at.path}/${seg}`)).get(seg)!;
        hit();
      }
    }
    // 1. everything under a folder fails the same way
    const taken: { prefix: string; status: number }[] = [];
    const walk = (x: Node) => {
      const top = [...x.fails].sort((a, b) => b[1] - a[1])[0];
      if (x !== root && top && top[1] >= MIN && top[1] / x.total >= WHOLE) {
        // all of it goes to one folder inside: that one is meant, not the folders above it
        let at = x;
        for (;;) {
          const kid = [...at.kids].sort((a, b) => b[1].total - a[1].total)[0];
          if (!kid || kid[0].startsWith(":") || (kid[1].fails.get(top[0]) ?? 0) < (at.fails.get(top[0]) ?? 0) * 0.99) break;
          at = kid[1];
        }
        taken.push({ prefix: at.path, status: top[0] });
        out.push({ vhost, prefix: at.path, status: top[0], whole: true, n: at.fails.get(top[0])!, total: at.total, example: at.example.get(top[0]) ?? at.path });
        return;
      }
      for (const k of x.kids.values()) walk(k);
    };
    walk(root);
    // 2. what is left: part of the calls fail
    const parts = new Map<string, { status: number; eps: Map<string, number>; n: number; example: string }>();
    for (const r of list) {
      if (!r.status) continue;
      const c = statusClass(r.status);
      if (taken.some((t) => t.status === c && under(r.path, t.prefix))) continue;
      const k = `${c}|${endpointGroup(r.path)}`, g = parts.get(k) ?? parts.set(k, { status: c, eps: new Map(), n: 0, example: "" }).get(k)!;
      g.eps.set(r.path, (g.eps.get(r.path) ?? 0) + r.n); g.n += r.n; g.example ||= r.example ?? r.path;
    }
    for (const g of parts.values()) {
      if (g.n < MIN) continue;
      // the endpoints that make up nearly all of it, and the folder they share
      let sum = 0;
      const main: string[] = [];
      for (const [ep, n] of [...g.eps].sort((a, b) => b[1] - a[1])) { main.push(ep); if ((sum += n) >= g.n * 0.95) break; }
      const segs = main.map((m) => m.split("/").filter(Boolean)), common: string[] = [];
      for (let i = 0; i < segs[0].length && segs.every((s) => s[i] === segs[0][i]); i++) common.push(segs[0][i]);
      if (!common.length) continue;
      const prefix = `/${common.join("/")}`;
      const n = [...g.eps].reduce((a, [ep, v]) => a + (under(ep, prefix) ? v : 0), 0);
      const total = list.reduce((a, r) => a + (under(r.path, prefix) ? r.n : 0), 0);
      if (n < MIN || n / total < 0.01) continue;
      out.push({ vhost, prefix, status: g.status, whole: false, n, total, example: g.example });
    }
  }
  return out.sort((a, b) => b.n - a.n);
}

// ---------------- the stored groups ----------------
export type GroupState = "open" | "ignored" | "kept" | "back";
export interface Cause {
  kind: "disabled" | "similar" | "gone" | "files" | "denied" | "down" | "slow" | "app" | "client" | "route" | "unknown";
  text: string; check: string;
  /** how it was looked at (CAUSE_V in ai/causes.ts): an older look is done again */
  v?: number;
  /** the path the web server looks for, and what is there instead */
  path?: string; found?: string;
  /** what the looks on the server showed, for the model */
  facts?: string[];
  /** what the failing calls ask for, who repeats them, how long they took (omn/items.ts) */
  items?: import("./items.js").Items;
}
/** The last stretch of failures: unix s of its first and last one, how many, and how many stretches there were.
 *  known: calls were seen before it, so its beginning is really one. */
export interface Times { from: number; to: number; n: number; count: number; known: boolean }
/** The reason the model worked out from the facts (ai/why.ts). */
export interface Why {
  purpose?: boolean;   // someone switched it off deliberately
  sure: "proven" | "likely" | "unknown"; text: string; check: string;
  steps: { at: number | null; text: string; n: number; server?: string }[];   // the facts that show it (at: ms)
  from: number; to: number; kind: string; at: number;
}
export interface GroupRow {
  id: number; log_id: number; vhost: string; prefix: string; status: number; whole: number; n: number; total: number; example: string; cause: Cause | null; checked_s: number | null;
  state: GroupState; decided_by: string | null; decided_s: number | null; ignored: number; note: string | null; first_s: number; last_s: number;
  times: Times | null; ended: number; why: Why | null;
  server_id: number; server: string; log_path: string; domains: string;
}
const obj = (x: unknown) => { try { return typeof x === "string" ? JSON.parse(x) : x ?? null; } catch { return null; } };
const parse = (r: any): GroupRow => ({ ...r, cause: obj(r.cause), times: obj(r.times), why: obj(r.why) });
/** Is it over? An app that is down fails at every call, so a quarter of an hour without one means it is back. */
export const isOver = (g: Pick<GroupRow, "ended" | "status" | "times">, now = nowS()) => !!g.ended || (g.status >= 500 && !!g.times && g.times.to < now - 900);
/** Does the stored reason belong to an earlier stretch of failures? An outage has its own reason each time; an address that
 *  is asked for wrongly now and then keeps its reason for a day. */
export const whyOld = (g: Pick<GroupRow, "status" | "times" | "why">, now = nowS()) => !!g.why && !!g.times && g.times.from > g.why.to + 900 && (g.status >= 500 || now - g.why.at > 86400);
export const failGroups = (where = "1=1", args: unknown[] = []): GroupRow[] => q<any>(`SELECT g.*, l.server_id, l.path AS log_path, l.domains, s.name AS server
  FROM fail_groups g JOIN log_sources l ON l.id=g.log_id JOIN servers s ON s.id=l.server_id WHERE NOT s.deleting AND ${where}
  ORDER BY g.n DESC, g.ignored DESC`, args).map(parse);

const overlap = (a: { vhost: string; prefix: string; status: number }, b: { vhost: string; prefix: string; status: number }) =>
  a.vhost === b.vhost && a.status === b.status && (under(a.prefix, b.prefix) || under(b.prefix, a.prefix));

/** When a group failed, to the second, from the failures kept one by one. Read once in full, then only what came since. */
export function failTimes(g: Pick<GroupRow, "log_id" | "vhost" | "prefix" | "status" | "times">, now = nowS()): Times | null {
  const old = g.times, day = now - 86400, codes = g.status === 502 ? "502,503,504" : String(Math.floor(g.status));
  const like = g.prefix.replace(/[\\%_]/g, "\\$&").split("/").map((s) => (s.startsWith(":") ? "%" : s)).join("/");
  const mins = q<{ a: number; b: number; n: number }>(`SELECT min(ts) AS a, max(ts) AS b, count(*) AS n FROM access_failures WHERE log_id=$1 AND ts > $2 AND status IN (${codes}) AND COALESCE(vhost,'')=$3
    AND (path LIKE $4 ESCAPE '\\' OR path LIKE $4 || '/%' ESCAPE '\\' OR path LIKE $4 || '?%' ESCAPE '\\') GROUP BY ts/60 ORDER BY 1`, [g.log_id, Math.max(day, old?.to ?? 0), g.vhost, like]);
  if (!mins.length) return old;
  // a place that is asked for once in a while has longer gaps between its failures
  const gaps = mins.slice(1).map((m, i) => m.a - mins[i].b).sort((a, b) => a - b), gap = Math.min(7200, Math.max(600, 4 * (gaps[Math.floor(gaps.length / 2)] ?? 0)));
  const spans: { from: number; to: number; n: number }[] = old ? [{ from: old.from, to: old.to, n: old.n }] : [];
  for (const m of mins) { const l = spans[spans.length - 1]; if (l && m.a - l.to <= gap) { l.to = m.b; l.n += m.n; } else spans.push({ from: m.a, to: m.b, n: m.n }); }
  // a few stray failures after it are no new stretch
  const most = Math.max(...spans.map((s) => s.n)), real = spans.filter((s, i) => (old && i === 0) || s.n >= Math.min(10, most)), last = real[real.length - 1];
  const known = old && last.from === old.from ? old.known : !!one("SELECT 1 AS x FROM path_stats WHERE log_id=$1 AND hour < $2 LIMIT 1", [g.log_id, Math.floor(last.from / HOUR) * HOUR]) && last.from > day + 900;
  return { ...last, count: (old?.count ?? 0) + real.length - (old ? 1 : 0), known };
}

/** Group what fails now. The last two hours decide (a folder switched off an hour ago worked all day before); where little is
 *  asked for, the last 24. A group is gone once nothing failed there for an hour or two. */
export function refreshGroups(now = nowS()) {
  const hour = Math.floor(now / HOUR) * HOUR, day = hour - 24 * HOUR, recent = hour - HOUR;
  const old = failGroups();
  for (const { log_id } of q<{ log_id: number }>("SELECT DISTINCT log_id FROM path_stats WHERE hour >= $1 UNION SELECT log_id FROM fail_groups", [day])) {
    const read = (from: number) => q<PathRow & { last: number }>("SELECT vhost, path, status, sum(n) AS n, max(hour) AS last, max(example) AS example FROM path_stats WHERE log_id=$1 AND hour >= $2 GROUP BY vhost, path, status", [log_id, from]);
    const all = read(day), found = groupFailures(read(recent));
    const stored = old.filter((o) => o.log_id === log_id), past: (FailGroup & { last: number })[] = [];
    for (const g of groupFailures(all)) {
      if (found.some((f) => overlap(f, g))) continue;
      const lastOf = (x: { vhost: string; prefix: string; status: number }) => Math.max(0, ...all.filter((r) => r.status && r.vhost === x.vhost && statusClass(r.status) === x.status && under(r.path, x.prefix)).map((r) => r.last));
      if (lastOf(g) >= recent - HOUR) { found.push(g); continue; }
      // an outage that is over stays for the day, as the group it was: what failed at night is looked at in the morning
      const o = stored.find((x) => overlap(x, g));
      if (g.status >= 500 ? !o || o.state === "open" : o?.state === "open" && !!o.why?.text) past.push(o ? { ...g, prefix: o.prefix, whole: !!o.whole, example: o.example, last: lastOf(o) } : { ...g, last: lastOf(g) });
    }
    const seen = new Set<number>();
    for (const g of [...found.slice(0, 40), ...past.slice(0, 10)]) {
      const ended = "last" in g ? Number(g.last) + HOUR : 0;
      let n = 0, total = 0;
      for (const r of all) if (r.vhost === g.vhost && under(r.path, g.prefix)) { total += r.n; if (r.status && statusClass(r.status) === g.status) n += r.n; }
      // one that was ignored, worked again and fails again is asked about again
      const again = "state='back' AND decided_s < $10";
      const r = q<{ id: number }>(`INSERT INTO fail_groups(log_id, vhost, prefix, status, whole, n, total, example, first_s, last_s, ended) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$11)
        ON CONFLICT(log_id, vhost, prefix, status) DO UPDATE SET whole=excluded.whole, n=excluded.n, total=excluded.total, example=excluded.example, last_s=excluded.last_s, ended=excluded.ended,
          checked_s=CASE WHEN ${again} THEN NULL ELSE checked_s END, note=CASE WHEN ${again} THEN NULL ELSE note END, first_s=CASE WHEN ${again} THEN excluded.first_s ELSE first_s END,
          state=CASE WHEN ${again} THEN 'open' ELSE state END RETURNING id`,
        [log_id, g.vhost, g.prefix, g.status, g.whole ? 1 : 0, n, total, g.example, ended || now, now - 3 * HOUR, ended ? 1 : 0]);
      seen.add(r[0].id);
    }
    for (const o of q<any>("SELECT id, vhost, prefix, status, state, last_s FROM fail_groups WHERE log_id=$1 AND state IN ('open','kept')", [log_id])) {
      if (seen.has(o.id)) continue;
      if (o.state === "kept") run("UPDATE fail_groups SET n=0 WHERE id=$1", [o.id]);
      else if (o.last_s < now - HOUR || found.some((f) => overlap(f, o))) run("DELETE FROM fail_groups WHERE id=$1", [o.id]);
    }
  }
  run("DELETE FROM fail_groups WHERE (state='kept' AND last_s < $1) OR (state='back' AND decided_s < $2)", [now - 30 * 86400, now - 3 * 86400]);
  run("DELETE FROM path_stats WHERE hour < $1", [now - 3 * 86400]);
}

// ---------------- ignored groups ----------------
interface Ign { id: number; vhost: string; prefix: string; status: number; dead: boolean; n: number; last: number; good: boolean[]; okSince: number; since: number }
/** The ignored groups, asked for every request: is this one of theirs? Also notices when they work again. */
export class IgnoreList {
  private byLog = new Map<number, Ign[]>();
  private pending = new Map<number, string>();   // groups that work again, with the reason
  load() {
    const old = new Map([...this.byLog.values()].flat().map((g) => [g.id, g]));
    this.byLog.clear();
    for (const g of q<any>("SELECT id, log_id, vhost, prefix, status, whole, n, total, last_s, decided_s FROM fail_groups WHERE state='ignored'"))
      (this.byLog.get(g.log_id) ?? this.byLog.set(g.log_id, []).get(g.log_id)!).push(old.get(g.id)
        ?? { id: g.id, vhost: g.vhost, prefix: g.prefix, status: g.status, dead: !!g.whole && g.n >= g.total * 0.995, n: 0, last: g.last_s, good: [], okSince: 0, since: Math.max(g.decided_s ?? 0, g.last_s) });
  }
  has(logId: number) { return this.byLog.has(logId); }
  /** `count`: a live request (a log read back again is left out too, but not counted twice). */
  match(logId: number, a: AccessLine, ep: string, count = true): boolean {
    for (const g of this.byLog.get(logId) ?? []) {
      if (g.vhost !== a.vhost || !under(ep, g.prefix)) continue;
      const hit = !a.retried && a.status >= 400 && statusClass(a.status) === g.status;
      if (count && a.method !== "OPTIONS") this.note(g, a, hit);
      if (hit) return true;
    }
    return false;
  }
  private note(g: Ign, a: AccessLine, hit: boolean) {
    const at = Math.floor(a.when / 1000);
    if (hit) { g.n++; g.last = Math.max(g.last, at); g.okSince = 0; } else if (a.status < 400) g.okSince++;
    if (hit || a.status < 400) { g.good.push(!hit); if (g.good.length > 20) g.good.shift(); }
    // nothing worked there before: a few good answers in a row, or half of the last ones, say it is on again
    if (g.dead && ((g.good.length >= 5 && g.good.slice(-5).every(Boolean)) || (g.good.length === 20 && g.good.filter(Boolean).length >= 10))) this.pending.set(g.id, "Calls are answered again");
    // some calls worked all along: a day of good answers without one failure
    else if (g.okSince >= 100 && at - Math.max(g.last, g.since) > 86400) this.pending.set(g.id, "No call failed for a day");
  }
  /** Write the counts, and end the ignoring of what works again (inside the caller's transaction). */
  write() {
    for (const l of this.byLog.values()) for (const g of l) if (g.n) { run("UPDATE fail_groups SET ignored=ignored+$2, last_s=max(last_s, $3) WHERE id=$1", [g.id, g.n, g.last]); g.n = 0; }
    if (!this.pending.size) return;
    for (const [id, why] of this.pending) worksAgain(id, why);
    this.pending.clear();
    this.load();
  }
}
export function worksAgain(id: number, why: string, now = nowS()) {
  return run("UPDATE fail_groups SET state='back', note=$2, decided_s=$3 WHERE id=$1 AND state='ignored'", [id, why, now]).changes > 0;
}
