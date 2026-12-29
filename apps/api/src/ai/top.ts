// What needs a decision now, for the top of a page: what is wrong at this moment (live), who attacks and what was done about
// it, the nightly findings, savings, and behaviour the dashboard learned. Ranked; every row says what to do. Read from
// memory and the database: no model call, nothing runs on a server.
import { q, one, nowS } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { KIND_TEXT, autoBlocks, type Threat } from "../sec/store.js";
import { openThreats } from "../sec/guard.js";
import { patterns } from "./behaviour.js";
import { groupView } from "./causes.js";
import { parseDetail } from "./insights.js";
import { cleanup, sizeText, type Cleanup } from "./storage.js";
import { latestScan } from "./scan.js";
import type { Detail } from "./decide.js";

export interface TopItem {
  id: string; type: "live" | "threat" | "finding" | "pattern" | "failure"; severity: "critical" | "warning" | "info" | "done";
  server: { id: number; name: string } | null; title: string; text: string; action: string;
  detail: Detail | null; saving: number | null; link: string;
  finding?: { id: number; status: string }; pattern?: number; failure?: number;
  /** a monitored process that is down: how it was started, and Ignore (removed or stopped on purpose) */
  process?: { id: number; name: string; kind: string; status: string; cmd: string | null; cwd: string | null; user: string | null };
  threats?: Pick<Threat, "id" | "ip" | "hits" | "state" | "target" | "facts" | "verdict_why" | "note">[];
  cleanup?: Cleanup[];
  rank: number;
}
export interface TopView { items: TopItem[]; total: number; counts: { critical: number; warning: number; blocked: number; saving: number }; currency: string }

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function topView(o: { serverId?: number; serviceId?: number; limit?: number } = {}): TopView {
  const serverId = o.serverId ?? (o.serviceId ? one<{ s: number | null }>("SELECT server_id AS s FROM omn_services WHERE id=$1", [o.serviceId])?.s ?? undefined : undefined);
  const items: TopItem[] = [];
  const servers = new Map(q<{ id: number; name: string }>("SELECT id, name FROM servers WHERE enabled AND NOT deleting").map((s) => [s.id, s]));
  const ref = (id: number | null) => (id && servers.has(id) ? { id, name: servers.get(id)!.name } : null);
  const push = (i: Partial<TopItem> & Pick<TopItem, "id" | "type" | "severity" | "server" | "title" | "action" | "link" | "rank">) =>
    items.push({ text: "", detail: null, saving: null, ...i });

  // ---- right now ----
  if (!o.serviceId) for (const [id, s] of servers) {
    if (serverId && id !== serverId) continue;
    const l = manager.get(id)?.live;
    if (!l || !l.ts) continue;
    const me = { id, name: s.name };
    if (!l.online) { push({ id: `off:${id}`, type: "live", severity: "critical", server: me, title: "Not reachable", text: l.error ?? "", action: "Check the machine and its network; monitoring continues by itself once it answers.", link: `/servers/${id}`, rank: 100 }); continue; }
    for (const p of l.problems.slice(0, 5)) {
      const kind = p.kind === "pm2" ? "PM2 app" : p.kind === "tmux" ? "tmux session" : "service", gone = p.status === "missing";
      push({ id: `proc:${p.id}`, type: "live", severity: "critical", server: me, title: `${kind} ${p.name} ${gone ? "is gone (deleted or killed)" : `is ${p.status}`}`, text: "",
        action: gone ? "Start it again with its command, or Ignore it if it was removed on purpose." : "Open it: its last log lines show why it stopped. Ignore it if it was stopped on purpose.",
        link: `/servers/${id}/processes/${p.id}`, rank: 98, process: { id: p.id, name: p.name, kind: p.kind, status: p.status, cmd: p.cmd ?? null, cwd: p.cwd ?? null, user: p.user ?? null } });
    }
    for (const r of l.reasons) {
      const value = Math.round(r.value), crit = r.level === "critical";
      if (r.resource === "disk") {
        const c = cleanup(id, latestScan(id)?.data ?? null).filter((x) => x.kb > 0), kb = c.filter((x) => !/never rotated|held open/.test(x.title)).reduce((a, x) => a + x.kb, 0);
        push({ id: `disk:${id}`, type: "live", severity: crit ? "critical" : "warning", server: me, title: `Disk is ${value}% full`, text: l.disks.filter((d) => d.pct >= r.threshold).map((d) => `${d.mount} ${Math.round(d.usedGb)} of ${Math.round(d.totalGb)} GB`).join(", "),
          action: kb ? `About ${sizeText(kb)} can be cleared: ${c.slice(0, 2).map((x) => `${x.title.toLowerCase()} ${sizeText(x.kb)}`).join(", ")}.` : "No unused files found in the last scan: grow the disk, or check what grew on AI insights.", link: `/ai-insights?server=${id}`, cleanup: c, rank: crit ? 97 : 70 });
      } else {
        const top = q<{ name: string; v: number }>(`SELECT display_name AS name, ${r.resource === "cpu" ? "cpu" : "mem_mb"} AS v FROM processes WHERE server_id=$1 AND NOT hidden AND status NOT IN ('missing','stopped') AND ${r.resource === "cpu" ? "cpu" : "mem_mb"} > 0 ORDER BY 2 DESC LIMIT 3`, [id]);
        push({ id: `${r.resource}:${id}`, type: "live", severity: crit ? "critical" : "warning", server: me, title: `${r.resource === "cpu" ? "CPU" : "Memory"} is at ${value}%`,
          text: top.length ? `Most used by ${top.map((t) => `${t.name} ${r.resource === "cpu" ? `${Math.round(t.v)}%` : `${Math.round(t.v)} MB`}`).join(", ")}` : "", action: "Ask the assistant on the server page what is causing it: it looks at the server live.", link: `/servers/${id}`, rank: crit ? 96 : 68 });
      }
    }
  }

  // ---- attacks, one row per server and kind ----
  const groups = new Map<string, Threat[]>();
  if (!o.serviceId) for (const t of openThreats(serverId, 500)) (groups.get(`${t.server_id}|${t.kind}`) ?? groups.set(`${t.server_id}|${t.kind}`, []).get(`${t.server_id}|${t.kind}`)!).push(t);
  let blockedAll = 0;
  for (const [k, l] of groups) {
    const sid = Number(k.split("|")[0]), server = ref(sid);
    if (!server) continue;
    const list = l.sort((a, b) => b.hits - a.hits), blocked = list.filter((t) => t.state === "blocked").length, open = list.length - blocked, top = list[0];
    blockedAll += blocked;
    const urgent = list.find((t) => t.state === "suggested" && /logged in over SSH|is connected to the/.test(t.facts[0] ?? ""));
    push({ id: `threat:${k}`, type: "threat", severity: urgent ? "critical" : open ? "warning" : "done", server,
      title: urgent ? urgent.facts[0] : `${KIND_TEXT[top.kind]}: ${list.length === 1 ? top.ip : plural(list.length, "address", "addresses")}${open ? "" : list.length === 1 ? " blocked" : ", all blocked"}`,
      text: urgent ? (urgent.facts.length > 2 ? urgent.facts[1] : urgent.target) : `${top.target}. ${list.length > 1 ? `Most: ${top.ip}, ` : ""}${top.facts[0] ?? ""}`,
      action: !open ? "Nothing to do: they are blocked for a limited time." : list.every((t) => t.state !== "suggested") ? "They arrive through Cloudflare: use the rate rule in this server's security findings."
        : urgent ? `${urgent.facts[urgent.facts.length - 1]}.`
        // judged by the model, or possibly one of your own apps: automatic blocking never covers these
        : list.every((t) => t.state === "blocked" || t.level === "medium") ? `Check ${open === 1 ? "it" : "them"}, then block or mark as yours.` : autoBlocks(sid) ? `${plural(open, "address", "addresses")} could not be blocked automatically: decide yourself.` : `Block ${open === 1 ? "it" : "them"}, or switch on automatic blocking.`,
      link: `/security?server=${sid}`, threats: list.slice(0, 8).map(({ id, ip, hits, state, target, facts, verdict_why, note }) => ({ id, ip, hits, state, target, facts, verdict_why, note })), rank: urgent ? 99 : open ? 80 : 30 });
  }

  // ---- the nightly findings (what is shown live above is not repeated) ----
  const live = new Set(items.filter((i) => i.type === "live").map((i) => i.id));
  const f = o.serviceId ? q<any>("SELECT * FROM ai_findings WHERE status='open' AND server_id=$1 AND key LIKE 'api-%:' || $2", [serverId ?? 0, String(o.serviceId)])
    : q<any>(`SELECT * FROM ai_findings WHERE status='open'${serverId ? " AND server_id=$1" : " AND (severity <> 'info' OR saving > 0)"}`, serverId ? [serverId] : []);
  for (const x of f) {
    if (x.server_id && !servers.has(x.server_id)) continue;
    if ((/^disk:/.test(x.key) && live.has(`disk:${x.server_id}`)) || (x.key === "cpu-high" && live.has(`cpu:${x.server_id}`)) || (x.key === "ram-high" && live.has(`ram:${x.server_id}`)) || (/^down:/.test(x.key) && live.has(`proc:${x.key.slice(5)}`))
      || (x.key === "ssh-bruteforce" && groups.has(`${x.server_id}|ssh`))) continue;
    const rank = x.severity === "critical" ? 90 : x.saving ? 58 + Math.min(10, Math.log10(1 + x.saving) * 2) : x.severity === "warning" ? 60 : 20;
    push({ id: `finding:${x.id}`, type: "finding", severity: x.severity, server: ref(x.server_id), title: x.title, text: x.evidence, action: x.action, detail: parseDetail(x.detail), saving: x.saving ?? null,
      link: x.server_id ? `/ai-insights?server=${x.server_id}` : "/ai-insights", finding: { id: x.id, status: x.status }, rank });
  }

  // ---- places where calls fail, with what the server showed ----
  const fails = groupView({ serverId, serviceId: o.serviceId }).filter((g) => g.state === "open" && g.cause && !g.over);
  for (const g of fails) {
    const off = g.cause!.kind === "disabled", down = g.cause!.kind === "down";
    // the rest is on the server's page, behind its failed calls: only what is broken as a whole, or often, needs someone now
    if (!off && !down && !(g.whole && g.n >= 100) && !(g.n >= 500 && g.n / g.total >= 0.1)) continue;
    push({ id: `failure:${g.id}`, type: "failure", severity: down ? "critical" : off ? "info" : "warning", server: ref(g.server.id), title: `${g.site}${g.address}${g.whole ? "/…" : ""}: ${g.n.toLocaleString("en-US")} calls answered ${g.status} in 24 h`,
      text: `${g.cause!.likely ? "Most likely: " : ""}${g.cause!.text}`, action: off ? "Ignore these calls? They are counted again by themselves when it is switched back on." : g.cause!.check, link: `/servers/${g.server.id}?failed=1`, failure: g.id, rank: down ? 95 : off ? 78 : 64 });
  }

  // ---- learned behaviour waiting for a yes or no ----
  for (const p of patterns(o.serviceId).filter((x) => x.state === "suggested" && (!serverId || x.server_id === serverId)
    && !fails.some((g) => g.service?.id === x.service_id && g.status === String(x.status) && x.endpoint.startsWith(g.address))))
    push({ id: `pattern:${p.id}`, type: "pattern", severity: "info", server: ref(p.server_id), title: `${p.service}: ${p.title}`, text: p.why ? `${p.evidence}. ${p.why}` : p.evidence,
      action: "If this is how the app works, accept it: these answers are then no longer counted as failed.", link: `/api-viz/${p.service_id}`, pattern: p.id, rank: 55 });

  items.sort((a, b) => b.rank - a.rank || (b.saving ?? 0) - (a.saving ?? 0));
  return { items: items.slice(0, o.limit ?? 8), total: items.length,
    counts: { critical: items.filter((i) => i.severity === "critical").length, warning: items.filter((i) => i.severity === "warning").length, blocked: blockedAll, saving: Math.round(items.reduce((a, i) => a + (i.saving ?? 0), 0)) },
    currency: one<{ c: string }>("SELECT currency AS c FROM azure_cost_months WHERE currency<>'' ORDER BY month DESC LIMIT 1")?.c ?? "" };
}
/** Blocks set in the last 24 h (all servers), newest first. */
export const recentBlocks = (limit = 10) => q("SELECT b.*, s.name AS server FROM sec_blocks b JOIN servers s ON s.id=b.server_id WHERE b.error IS NULL AND b.from_s > $1 ORDER BY b.id DESC LIMIT $2", [nowS() - 86400, limit]);
