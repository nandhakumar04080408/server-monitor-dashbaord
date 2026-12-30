// "Needs you now", at the top of the Overview, a server and an API: what is wrong at this moment, who attacks and what was
// done about it, what can be saved or cleared, each with the decision one click away. Ranked by the dashboard.
import { useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { ArrowUpRight, Ban, Check, CheckCircle2, ChevronDown, ChevronRight, EyeOff, MessageCircleQuestion, ShieldCheck, Sparkles, UserCheck, X } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { isCancelled } from "../lib/confirm";
import { askAi } from "../lib/ask";
import { num } from "../lib/format";
import { Action, DetailView, money, type Detail } from "./FindingDetail";
import { ItemTable } from "./ItemTable";
import { CleanupList, type Cleanup } from "./CleanupList";

interface TopThreat { id: number; ip: string; hits: number; state: string; target: string; facts: string[]; verdict_why: string | null; note: string | null }
interface TopItem {
  id: string; type: "live" | "threat" | "finding" | "pattern" | "failure"; severity: "critical" | "warning" | "info" | "done"; server: { id: number; name: string } | null;
  title: string; text: string; action: string; detail: Detail | null; saving: number | null; link: string; finding?: { id: number; status: string }; pattern?: number; failure?: number; threats?: TopThreat[]; cleanup?: Cleanup[];
  process?: { id: number; name: string; kind: string; status: string; cmd: string | null; cwd: string | null; user: string | null };
}
interface TopView { items: TopItem[]; total: number; counts: { critical: number; warning: number; blocked: number; saving: number }; currency: string }
const DOT: Record<TopItem["severity"], string> = { critical: "bg-crit", warning: "bg-warn", info: "bg-accent", done: "bg-good" };
const SEV_NAME: Record<TopItem["severity"], string> = { critical: "Critical", warning: "Warning", info: "Suggestion", done: "Handled" };

const RANK: Record<TopItem["severity"], number> = { critical: 0, warning: 1, info: 2, done: 3 };

export function AiTop({ serverId, serviceId, limit = 5 }: { serverId?: number; serviceId?: number; limit?: number }) {
  // the home page: everything, one line per server; a server or API page: its own list
  if (!serverId && !serviceId) return <AiTopByServer />;
  return <AiTopList serverId={serverId} serviceId={serviceId} limit={limit} />;
}

/** Every server's insights in one line each (how bad, what first), opened on a click; the full list is on AI insights. */
function AiTopByServer() {
  const { data } = useQuery<TopView>({ queryKey: ["ai-top", "all"], queryFn: () => api("/api/ai/top?limit=200"), refetchInterval: 30_000 });
  const [open, setOpen] = useState<string | null>(null);
  if (!data) return null;
  const by = new Map<string, { server: TopItem["server"]; items: TopItem[] }>();
  for (const i of data.items) { const k = i.server ? String(i.server.id) : "-"; (by.get(k) ?? by.set(k, { server: i.server, items: [] }).get(k)!).items.push(i); }
  const groups = [...by.entries()].map(([k, g]) => ({ k, ...g, items: g.items.sort((a, b) => RANK[a.severity] - RANK[b.severity]) }))
    .sort((a, b) => RANK[a.items[0].severity] - RANK[b.items[0].severity] || b.items.length - a.items.length);
  const c = data.counts;
  return (
    <section className="card">
      <div className="px-4 py-2.5 flex flex-wrap items-center gap-x-3 gap-y-1">
        <h2 className="font-semibold flex items-center gap-2"><Sparkles size={16} className="text-accent" />Needs you now</h2>
        <div className="ml-auto flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
          {c.critical > 0 && <span className="text-crit font-medium">{c.critical} critical</span>}
          {c.warning > 0 && <span className="text-warn font-medium">{c.warning} warning{c.warning > 1 ? "s" : ""}</span>}
          {c.saving > 0 && <span className="text-good">{money(c.saving, data.currency)} a month to save</span>}
          <Link to="/ai-insights" className="text-accent hover:underline inline-flex items-center gap-0.5">AI insights<ArrowUpRight size={12} /></Link>
        </div>
      </div>
      <div className="border-t border-line divide-y divide-line">
        {!groups.length && <div className="px-4 py-3 text-sm flex items-center gap-2 text-muted"><CheckCircle2 size={15} className="text-good" />Nothing needs a decision right now.</div>}
        {groups.map((g) => {
          const isOpen = open === g.k, n = (s: TopItem["severity"]) => g.items.filter((i) => i.severity === s).length;
          const saving = g.items.reduce((a, i) => a + (i.saving ?? 0), 0);
          return (
            <div key={g.k}>
              <div className="px-4 py-2.5 flex items-center gap-3 text-sm cursor-pointer hover:bg-panel2/60" onClick={() => setOpen(isOpen ? null : g.k)}>
                {isOpen ? <ChevronDown size={14} className="text-muted shrink-0" /> : <ChevronRight size={14} className="text-muted shrink-0" />}
                <span className={clsx("h-2.5 w-2.5 rounded-full shrink-0", DOT[g.items[0].severity])} />
                <span className="font-medium shrink-0">{g.server?.name ?? "Azure / all servers"}</span>
                <span className="text-xs text-muted min-w-0 truncate">{g.items[0].title}{g.items.length > 1 ? ` · and ${g.items.length - 1} more` : ""}</span>
                <span className="ml-auto flex items-center gap-2 text-xs shrink-0">
                  {n("critical") > 0 && <span className="text-crit">{n("critical")} critical</span>}
                  {n("warning") > 0 && <span className="text-warn">{n("warning")} warning{n("warning") > 1 ? "s" : ""}</span>}
                  {saving > 0 && <span className="text-good">{money(saving, data.currency)}/month</span>}
                  <Link to={g.server ? `/ai-insights?server=${g.server.id}` : "/ai-insights"} onClick={(e) => e.stopPropagation()} className="text-accent hover:underline inline-flex items-center gap-0.5">Insights<ArrowUpRight size={12} /></Link>
                </span>
              </div>
              {isOpen && <div className="border-t border-line divide-y divide-line bg-panel2/30">{g.items.map((i) => <Row key={i.id} i={i} currency={data.currency} here={g.server?.id} />)}</div>}
            </div>
          );
        })}
      </div>
    </section>
  );
}

function AiTopList({ serverId, serviceId, limit }: { serverId?: number; serviceId?: number; limit: number }) {
  const [all, setAll] = useState(false);
  const qs = new URLSearchParams({ ...(serverId ? { server: String(serverId) } : {}), ...(serviceId ? { service: String(serviceId) } : {}), limit: String(all ? 30 : limit) });
  const { data } = useQuery<TopView>({ queryKey: ["ai-top", qs.toString()], queryFn: () => api(`/api/ai/top?${qs}`), refetchInterval: 30_000 });
  if (!data || (serviceId && !data.items.length)) return null;
  const c = data.counts;
  return (
    <section className="card">
      <div className="px-4 py-2.5 flex flex-wrap items-center gap-x-3 gap-y-1">
        <h2 className="font-semibold flex items-center gap-2"><Sparkles size={16} className="text-accent" />Needs you now</h2>
        <div className="ml-auto flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
          {c.critical > 0 && <span className="text-crit font-medium">{c.critical} critical</span>}
          {c.warning > 0 && <span className="text-warn font-medium">{c.warning} warning{c.warning > 1 ? "s" : ""}</span>}
          {c.blocked > 0 && <span className="inline-flex items-center gap-1 text-good"><Ban size={12} />{num(c.blocked)} attacker{c.blocked > 1 ? "s" : ""} blocked</span>}
          {c.saving > 0 && <span className="text-good">{money(c.saving, data.currency)} a month to save</span>}
        </div>
      </div>
      <div className="border-t border-line divide-y divide-line">
        {data.items.map((i) => <Row key={i.id} i={i} currency={data.currency} here={serverId} />)}
        {!data.items.length && <div className="px-4 py-3 text-sm flex items-center gap-2 text-muted"><CheckCircle2 size={15} className="text-good" />Nothing needs a decision right now.</div>}
      </div>
      {data.total > limit && <button className="w-full border-t border-line px-4 py-2 text-xs text-accent hover:bg-panel2" onClick={() => setAll(!all)}>{all ? "Show less" : `Show ${Math.min(30, data.total) - limit} more`}</button>}
    </section>
  );
}

type Act = (r: { path: string; method?: string; body: unknown; confirm?: string | false }) => void;

function Row({ i, currency, here }: { i: TopItem; currency: string; here?: number }) {
  const [open, setOpen] = useState(false);
  const qc = useQueryClient(), admin = isAdmin(), { pathname } = useLocation();
  const act = useMutation({
    mutationFn: (r: Parameters<Act>[0]) => api(r.path, { method: r.method ?? "POST", body: r.body, confirm: r.confirm ?? false }),
    onSettled: () => { for (const k of ["failures", "ai-top", "ai-insights", "ai-hardening", "security", "alerts", "processes", "overview"]) qc.invalidateQueries({ queryKey: [k] }); },
  });
  const one = i.threats?.length === 1 && i.threats[0].state !== "blocked" ? i.threats[0] : null;
  const d = i.detail, items = d?.items ?? [];
  const more = !!(i.threats?.length || i.cleanup?.length || items.length || d?.why?.length || d?.options?.length || d?.steps?.length || d?.verify);
  const ask = () => askAi(i.type === "live" ? `${i.title}: what causes it and what should I do?` : `${i.title}: explain it and tell me what to do first.`, i.server && !here ? `/servers/${i.server.id}` : undefined);
  return (
    <div className="px-4 py-3 flex gap-3 text-sm">
      <span className={clsx("mt-1.5 h-2.5 w-2.5 rounded-full shrink-0", DOT[i.severity])} title={SEV_NAME[i.severity]} />
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
        <div className="flex flex-wrap items-baseline gap-x-2">
          {i.server && !here && <Link to={`/servers/${i.server.id}`} className="rounded bg-panel2 border border-line px-1.5 text-[11px] font-medium hover:text-accent">{i.server.name}</Link>}
          <span className="font-medium">{i.title}</span>
          {!!i.saving && <span className="text-good text-xs">≈ {money(i.saving, currency)}/month</span>}
        </div>
        {i.text && <div className={clsx("text-xs text-muted mt-0.5", !open && "line-clamp-2")}>{i.text}</div>}
        {i.process && <div className="mt-1 text-xs grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
          {i.server && <><span className="text-muted">Server</span><span>{i.server.name}</span></>}
          <span className="text-muted">Process</span><span className="font-mono">{i.process.name}</span>
          <span className="text-muted">Folder</span><span className="font-mono">{i.process.cwd || "—"}</span>
          <span className="text-muted">Start command</span><span className="font-mono">{i.process.cmd || "—"}{i.process.user ? <span className="text-muted font-sans"> as {i.process.user}</span> : null}</span>
        </div>}
        {open ? <Action text={i.action} /> : <div className="mt-1 line-clamp-2">{i.action.split("\n")[0]}</div>}
        <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
          {more && <button className="inline-flex items-center gap-1 text-accent hover:underline" onClick={() => setOpen(!open)}>{open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            {open ? "Less" : i.threats ? "Addresses and evidence" : i.cleanup?.length ? "What can be cleared" : d?.options?.length ? "Options and steps" : d?.steps?.length ? "Steps" : "Details"}</button>}
          <button className="inline-flex items-center gap-1 text-accent hover:underline" onClick={ask}><MessageCircleQuestion size={13} />Ask</button>
          {(i.type === "failure" || i.link.split("?")[0] !== pathname) && <Link to={i.link} className="text-accent hover:underline">Open</Link>}
        </div>
        {open && <div className="mt-2 space-y-2">
          {i.threats?.map((t) => <ThreatLine key={t.id} t={t} admin={admin} busy={act.isPending} onAct={act.mutate} />)}
          {!!i.cleanup?.length && <CleanupList groups={i.cleanup} />}
          {items.length > 0 && <div className="rounded-lg border border-line"><ItemTable items={items} /></div>}
          {d && !!(d.why?.length || d.options?.length || d.steps?.length || d.verify || d.hours?.length) && <DetailView d={d} currency={currency} />}
        </div>}
        {act.error && !isCancelled(act.error) && <div className="mt-1 text-xs text-crit">{String((act.error as any).message)}</div>}
      </div>
      <div className="flex flex-col sm:flex-row gap-1 shrink-0 h-fit">
        {admin && one && <ThreatButtons t={one} busy={act.isPending} onAct={act.mutate} />}
        {admin && i.process && <button className="btn text-xs px-2" title="Removed or stopped on purpose: no alerts while it is down, monitored again when it runs" disabled={act.isPending}
          onClick={() => act.mutate({ path: `/api/processes/${i.process!.id}`, method: "PATCH", body: { monitored: false },
            confirm: `Ignore ${i.process!.name}${i.server ? ` on ${i.server.name}` : ""}? It is monitored again by itself as soon as it runs.` })}><EyeOff size={13} />Ignore</button>}
        {admin && i.failure && <>
          <button className="btn text-xs px-2" title="Not counted as failing; counted again when it works" disabled={act.isPending} onClick={() => act.mutate({ path: `/api/failures/${i.failure}`, method: "PUT", body: { ignore: true } })}><EyeOff size={13} />Ignore</button>
          <button className="btn text-xs px-2" title="Keep counting them, and do not ask again" disabled={act.isPending} onClick={() => act.mutate({ path: `/api/failures/${i.failure}`, method: "PUT", body: { ignore: false } })}><X size={13} /></button></>}
        {admin && i.pattern && <>
          <button className="btn text-xs px-2" disabled={act.isPending} onClick={() => act.mutate({ path: `/api/ai/behaviour/${i.pattern}`, method: "PUT", body: { state: "accepted" } })}><Check size={13} />Accept</button>
          <button className="btn text-xs px-2" title="This is a fault: keep counting it" disabled={act.isPending} onClick={() => act.mutate({ path: `/api/ai/behaviour/${i.pattern}`, method: "PUT", body: { state: "rejected" } })}><X size={13} /></button></>}
        {i.finding && <>
          <button className="btn text-xs px-2" title="Done: checked again on the next run" disabled={act.isPending} onClick={() => act.mutate({ path: `/api/ai/findings/${i.finding!.id}`, method: "PUT", body: { status: "done" } })}><Check size={13} />Done</button>
          <button className="btn text-xs px-2" title="Not shown again on any page; a server setting is kept as it is on every server" disabled={act.isPending} onClick={() => act.mutate({ path: `/api/ai/findings/${i.finding!.id}`, method: "PUT", body: { status: "ignored" } })}><EyeOff size={13} />Ignore</button></>}
      </div>
    </div>
  );
}

/** Decide about one address: block it (after a question), or say it is ours. */
function ThreatButtons({ t, busy, onAct }: { t: TopThreat; busy: boolean; onAct: Act }) {
  return <>
    {t.state === "suggested" && <button className="btn text-xs px-2" disabled={busy} onClick={() => onAct({ path: `/api/security/threats/${t.id}/block`, body: {}, confirm: `Block ${t.ip} on this server? Only the attacked ports, and it ends by itself.` })}><Ban size={13} />Block</button>}
    {t.state !== "blocked" && <button className="btn text-xs px-2" title="One of ours: not shown as an attacker again" disabled={busy} onClick={() => onAct({ path: `/api/security/threats/${t.id}/verdict`, body: { verdict: "legitimate" }, confirm: `${t.ip} is yours? It is not shown as an attacker here any more.` })}><UserCheck size={13} />Ours</button>}
  </>;
}
function ThreatLine({ t, admin, busy, onAct }: { t: TopThreat; admin: boolean; busy: boolean; onAct: Act }) {
  return (
    <div className="rounded-lg border border-line px-3 py-2 text-xs flex gap-3">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2"><span className="font-mono font-medium">{t.ip}</span><span className="text-muted">{t.target}</span>
          {t.state === "blocked" && <span className="inline-flex items-center gap-1 text-good"><ShieldCheck size={12} />blocked</span>}
          {t.state === "cloudflare" && <span className="text-muted">arrives through Cloudflare</span>}</div>
        <ul className="mt-1 list-disc pl-4 text-muted space-y-0.5">{t.facts.map((f, k) => <li key={k}>{f}</li>)}{t.verdict_why && !t.facts.includes(t.verdict_why) && <li className="text-ink">{t.verdict_why}</li>}</ul>
        {t.note && t.state !== "blocked" && <div className="mt-1 text-warn">Not blocked: {t.note.replace(/^Not blocked: /, "")}</div>}
      </div>
      {admin && <div className="flex flex-col gap-1 h-fit"><ThreatButtons t={t} busy={busy} onAct={onAct} /></div>}
    </div>
  );
}
