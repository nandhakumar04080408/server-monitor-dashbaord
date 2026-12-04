import { useState, memo, useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import clsx from "clsx";
import { Plus, Pencil, Server as ServerIcon, Search, Route, Map, Download, Activity, ArrowUpRight, Boxes, TerminalSquare, Cog, FolderPlus, ChevronDown, ChevronRight, BellRing } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { useLive, useServerLive } from "../lib/live";
import type { Group, Live, Status } from "../lib/types";
import { StatusBadge, Meter, Spinner, Empty, STATUS_META, Modal, Severity } from "../components/ui";
import { Sparkline } from "../components/Sparkline";
import { ServerForm, GroupForm } from "../components/forms";
import { Pager, usePaged } from "../components/Pager";
import { ago, ms, num, dateTime } from "../lib/format";
import { useActiveAlerts, AlertList } from "../components/alerts";

export const SERVICE_ICONS: Record<string, any> = { search: Search, route: Route, map: Map, tile: Map, download: Download, offline: Download, activity: Activity };

type Kpi = "healthy" | "busy" | "attention" | "alerts";
const COLLAPSED_KEY = "sm.collapsedGroups";

export default function Overview() {
  const live = useLive();
  const { data, isLoading } = useQuery<any>({ queryKey: ["overview"], queryFn: () => api("/api/overview"), refetchInterval: 30000 });
  const { data: alerts = [] } = useActiveAlerts();
  const [addServer, setAddServer] = useState<{ groupId: number } | null>(null);
  const [editGroup, setEditGroup] = useState<Group | null | "new">(null);
  const [kpi, setKpi] = useState<Kpi | null>(null);
  const [collapsed, setCollapsed] = useState<number[]>(() => { try { return JSON.parse(localStorage.getItem(COLLAPSED_KEY) ?? "[]"); } catch { return []; } });
  useEffect(() => { localStorage.setItem(COLLAPSED_KEY, JSON.stringify(collapsed)); }, [collapsed]);
  if (isLoading || !data) return <Spinner />;

  const servers = data.servers.map((s: any) => ({ ...s, live: live[s.id] ?? s.live })) as any[];
  const rawById = new globalThis.Map<number, any>(data.servers.map((s: any) => [s.id, s]));   // stable props for memoised cards
  const st = (s: any): Status => (s.enabled === false ? "unknown" : s.live?.status ?? s.status);
  const healthy = servers.filter((s) => st(s) === "healthy");
  const bad = servers.filter((s) => ["critical", "offline"].includes(st(s)));
  const warn = servers.filter((s) => st(s) === "warning");
  const alertsBy = (id: number) => alerts.filter((a) => a.server_id === id).length;

  const headline = !data.groups.length ? "Create a group to start adding servers."
    : !servers.length ? "No servers yet — add your first one inside a group."
    : bad.length ? `${bad.length} of ${servers.length} servers need attention now`
    : warn.length ? `All servers are up — ${warn.length} ${warn.length > 1 ? "need" : "needs"} inspection`
    : `All ${servers.length} servers are healthy`;
  const headColor = bad.length ? "#dc3c3d" : warn.length ? "#fbb315" : "#0aac23";
  // every server belongs to a group (migration 004 moved old ungrouped ones into "Ungrouped servers"); a stray one still shows
  const orphans = servers.filter((s) => !s.group_id || !data.groups.some((g: Group) => g.id === s.group_id));
  const toggle = (gid: number) => setCollapsed((c) => (c.includes(gid) ? c.filter((x) => x !== gid) : [...c, gid]));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <div className="text-xs text-muted mb-1">Right now</div>
          <h1 className="text-2xl font-semibold flex items-center gap-2"><span className="h-3 w-3 rounded-full" style={{ background: headColor }} />{headline}</h1>
          {bad.length > 0 && <div className="text-sm text-muted mt-1">{bad.map((s) => `${s.name}: ${reasonOf(s, st(s))}`).join(" · ")}</div>}
        </div>
        {isAdmin() && <div className="ml-auto flex gap-2">
          <button className="btn-primary" onClick={() => setEditGroup("new")}><FolderPlus size={15} />New group</button>
        </div>}
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <KpiCard label="Healthy servers" value={healthy.length} total={servers.length} color="#0aac23" onClick={() => setKpi("healthy")} />
        <KpiCard label="Needs inspection" value={warn.length} color="#fbb315" sub={`CPU / RAM / disk ≥ ${data.levels?.warning ?? 85}%`} onClick={() => setKpi("busy")} />
        <KpiCard label="Critical" value={bad.length} color="#dc3c3d" sub={bad.length ? `${bad.filter((s) => st(s) === "offline").length} offline · ${bad.filter((s) => st(s) === "critical").length} with a process down` : "no process down"} onClick={() => setKpi("attention")} />
        <KpiCard label="Active alerts" value={alerts.length} color={alerts.length ? "#dc3c3d" : undefined} sub={alerts.length ? `${alerts.filter((a) => a.status === "open").length} new · ${alerts.filter((a) => a.status === "acknowledged").length} acknowledged` : "all quiet"} onClick={() => setKpi("alerts")} />
      </div>

      <div className="grid 2xl:grid-cols-[1fr_340px] lg:grid-cols-[1fr_300px] gap-6 items-start">
        <div className="space-y-4">
          {!data.groups.length && (
            <div className="card"><Empty icon={FolderPlus} title="Create a group first">
              Servers live inside groups (e.g. Production, Staging). Create one, then use "Add server" inside it.
              {isAdmin() && <div className="mt-3"><button className="btn-primary" onClick={() => setEditGroup("new")}><FolderPlus size={15} />New group</button></div>}
            </Empty></div>
          )}
          {data.groups.map((g: Group) => {
            const list = servers.filter((s) => s.group_id === g.id);
            const isOpen = !collapsed.includes(g.id);
            const h = list.filter((s) => st(s) === "healthy").length, w = list.filter((s) => st(s) === "warning").length, b = list.filter((s) => ["critical", "offline"].includes(st(s))).length;
            const al = list.reduce((a, s) => a + alertsBy(s.id), 0);
            return (
              <section key={g.id} className="card">
                <div className="flex flex-wrap items-center gap-2 px-4 py-3 cursor-pointer select-none" onClick={() => toggle(g.id)}>
                  {isOpen ? <ChevronDown size={15} className="text-muted" /> : <ChevronRight size={15} className="text-muted" />}
                  <span className="h-2.5 w-2.5 rounded-sm" style={{ background: g.color ?? "#9c9c9c" }} />
                  <h2 className="font-semibold">{g.name}</h2>
                  <span className="text-xs text-muted">{list.length} server{list.length !== 1 && "s"}</span>
                  {g.description && <span className="text-xs text-muted hidden md:inline">· {g.description}</span>}
                  <div className="ml-auto flex items-center gap-2 text-[11px]">
                    {list.length > 0 && <>
                      <Pill n={h} color="#0aac23" label="healthy" /><Pill n={w} color="#fbb315" label="busy" /><Pill n={b} color="#dc3c3d" label="need attention" />
                    </>}
                    {al > 0 && <span className="inline-flex items-center gap-1 rounded-full bg-crit text-white px-2 py-0.5" title="Active alerts in this group"><BellRing size={11} />{al}</span>}
                    {isAdmin() && <>
                      <button className="btn text-xs px-2 py-1" onClick={(e) => { e.stopPropagation(); setAddServer({ groupId: g.id }); }}><Plus size={12} />Add server</button>
                      <button className="text-muted hover:text-ink p-1" title="Edit group" onClick={(e) => { e.stopPropagation(); setEditGroup(g); }}><Pencil size={13} /></button>
                    </>}
                  </div>
                </div>
                {isOpen && (
                  <div className="px-4 pb-4">
                    {!list.length ? <div className="text-sm text-muted py-4 text-center">No servers in this group yet.{isAdmin() && <> <button className="text-accent hover:underline" onClick={() => setAddServer({ groupId: g.id })}>Add one</button>.</>}</div> : (
                      <div className="grid grid-cols-[repeat(auto-fill,minmax(250px,1fr))] gap-3">
                        {list.map((s) => <ServerCard key={s.id} s={rawById.get(s.id)} alerts={alertsBy(s.id)} />)}
                      </div>
                    )}
                  </div>
                )}
              </section>
            );
          })}
          {orphans.length > 0 && (
            <section className="card p-4">
              <div className="font-semibold mb-1">Servers without a group</div>
              <div className="text-xs text-muted mb-3">Edit each one and choose a group.</div>
              <div className="grid grid-cols-[repeat(auto-fill,minmax(250px,1fr))] gap-3">{orphans.map((s) => <ServerCard key={s.id} s={rawById.get(s.id)} alerts={alertsBy(s.id)} />)}</div>
            </section>
          )}
        </div>
        <OmnPanel />
      </div>

      {kpi && <KpiModal kind={kpi} servers={kpi === "healthy" ? healthy : kpi === "busy" ? warn : bad} st={st} alerts={alerts} levels={data.levels} onClose={() => setKpi(null)} />}
      {addServer && <ServerForm defaultGroupId={addServer.groupId} onClose={() => setAddServer(null)} />}
      {editGroup && <GroupForm group={editGroup === "new" ? null : editGroup} onClose={() => setEditGroup(null)} />}
    </div>
  );
}

const Pill = ({ n, color, label }: { n: number; color: string; label: string }) => n ? <span className="inline-flex items-center gap-1 text-muted" title={`${n} ${label}`}><span className="h-2 w-2 rounded-full" style={{ background: color }} />{n}</span> : null;

function reasonOf(s: any, status: Status): string {
  if (status === "offline") return "not reachable";
  const l = s.live; if (!l) return STATUS_META[status].plain.toLowerCase();
  const r: string[] = [];
  for (const p of l.problems ?? []) r.push(`${p.name} ${p.status}`);
  if (!r.length) for (const [k, c] of Object.entries<any>(l.counts ?? {})) if (c.problem) r.push(`${c.problem} ${k === "systemd" ? "service" : k} down`);
  return r.join(", ") || "needs attention";
}

function KpiCard({ label, value, total, color, sub, onClick }: { label: string; value: number; total?: number; color?: string; sub?: string; onClick: () => void }) {
  return (
    <button onClick={onClick} className="card p-4 text-left hover:border-accent/60 transition" title="Show the details">
      <div className="text-xs text-muted flex items-center">{label}<ArrowUpRight size={12} className="ml-auto" /></div>
      <div className="text-2xl font-semibold mt-1 tabular-nums" style={{ color }}>{value}{total !== undefined && <span className="text-sm text-muted font-normal"> / {total}</span>}</div>
      {sub && <div className="text-[11px] text-muted mt-0.5">{sub}</div>}
    </button>
  );
}

const pctCell = (v: number | undefined | null, lv?: { warning: number; critical: number }) =>
  <td className={clsx("td tabular-nums text-right", v != null && lv && (v >= lv.critical ? "text-crit font-semibold" : v >= lv.warning ? "text-serious font-medium" : ""))}>{v == null ? "—" : `${Math.round(v)}%`}</td>;

function KpiModal({ kind, servers, st, alerts, levels, onClose }: { kind: Kpi; servers: any[]; st: (s: any) => Status; alerts: any[]; levels: { warning: number; critical: number }; onClose: () => void }) {
  const nav = useNavigate();
  const go = (id: number) => { onClose(); nav(`/servers/${id}`); };
  // "Need attention": one row per problem (offline / critical resource / stopped process / alert)
  const issues = kind !== "attention" ? [] : servers.flatMap((s) => {
    const out: { server: any; issue: string; severity: string; at: number | null }[] = [];
    if (st(s) === "offline") out.push({ server: s, issue: `Not reachable — ${s.live?.error ?? s.last_error ?? "connection lost"}`, severity: "critical", at: s.last_seen });
    for (const p of s.live?.problems ?? []) out.push({ server: s, issue: `${p.kind} ${p.name}: ${p.status}${p.detail ? ` (${p.detail})` : ""}`, severity: "critical", at: s.live?.ts ?? null });
    for (const a of alerts.filter((a) => a.server_id === s.id)) out.push({ server: s, issue: `Alert: ${a.title}`, severity: a.severity, at: a.updated_at });
    if (!out.length) out.push({ server: s, issue: STATUS_META[st(s)].plain, severity: "critical", at: s.live?.ts ?? null });
    return out;
  });
  const busy = kind !== "busy" ? [] : servers.flatMap((s) => {
    const r = (s.live?.reasons ?? []) as any[];
    return r.length ? r.map((x) => ({ server: s, ...x })) : [{ server: s, resource: "—", value: null, threshold: levels.warning, level: "warning" }];
  });
  const list: any[] = kind === "attention" ? issues : kind === "busy" ? busy : servers;
  const pg = usePaged(list, kind);
  const title = { healthy: "Healthy servers", busy: "Needs inspection", attention: "Critical — offline or a monitored process down", alerts: "Active alerts" }[kind];
  return (
    <Modal wide="xl" title={title} onClose={onClose}>
      {kind === "alerts" ? <AlertList query="status=active" empty="No active alerts — all quiet" /> : !list.length ? <Empty title={kind === "healthy" ? "No healthy servers right now" : kind === "busy" ? "No server is busy" : "Nothing needs attention"} /> : <>
        <div className="overflow-x-auto"><table className="w-full">
          {kind === "healthy" && <>
            <thead><tr>{["Server", "Host", "CPU", "RAM", "Disk", "Connection"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{pg.rows.map((s) => (
              <tr key={s.id} className="hover:bg-panel2/60 cursor-pointer" onClick={() => go(s.id)}>
                <td className="td font-medium">{s.name}</td><td className="td font-mono text-xs">{s.host}</td>
                {pctCell(s.live?.cpu, levels)}{pctCell(s.live?.ram, levels)}{pctCell(s.live?.disk, levels)}
                <td className="td text-xs">{s.live?.online ? <span className="text-good">connected · {ago(s.live.ts)}</span> : `seen ${ago(s.last_seen)}`}</td>
              </tr>))}</tbody>
          </>}
          {kind === "busy" && <>
            <thead><tr>{["Server", "Resource", "Value", "Threshold", "CPU", "RAM", "Disk"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{pg.rows.map((r, i) => (
              <tr key={`${r.server.id}${r.resource}${i}`} className="hover:bg-panel2/60 cursor-pointer" onClick={() => go(r.server.id)}>
                <td className="td font-medium">{r.server.name}<div className="text-[11px] text-muted font-mono">{r.server.host}</div></td>
                <td className="td font-medium uppercase">{r.resource}</td>
                <td className="td tabular-nums text-serious font-semibold">{r.value == null ? "—" : `${Math.round(r.value)}%`}</td>
                <td className="td text-xs text-muted">inspect ≥ {levels.warning}% · very high ≥ {levels.critical}%</td>
                {pctCell(r.server.live?.cpu, levels)}{pctCell(r.server.live?.ram, levels)}{pctCell(r.server.live?.disk, levels)}
              </tr>))}</tbody>
          </>}
          {kind === "attention" && <>
            <thead><tr>{["Issue", "Server", "Severity", "Since", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{pg.rows.map((r, i) => (
              <tr key={i} className="hover:bg-panel2/60">
                <td className="td text-sm">{r.issue}</td>
                <td className="td font-medium">{r.server.name}<div className="text-[11px] text-muted font-mono">{r.server.host}</div></td>
                <td className="td"><Severity s={r.severity} /></td>
                <td className="td text-xs text-muted whitespace-nowrap">{r.at ? dateTime(r.at) : "—"}</td>
                <td className="td text-right"><button className="btn text-xs px-2 py-1" onClick={() => go(r.server.id)}>Details<ArrowUpRight size={12} /></button></td>
              </tr>))}</tbody>
          </>}
        </table></div>
        <Pager page={pg.page} total={pg.total} onPage={pg.setPage} noun={kind === "attention" ? "issues" : "servers"} />
      </>}
    </Modal>
  );
}

/** Memoised + subscribed to its own server only → a live update repaints one card, not the whole grid. */
const ServerCard = memo(function ServerCard({ s, alerts = 0 }: { s: any; alerts?: number }) {
  const nav = useNavigate();
  const live: Live | null = useServerLive(s.id) ?? s.live;
  const status: Status = s.enabled === false ? "unknown" : live?.status ?? s.status;
  const c = live?.counts ?? {};
  const chip = (Icon: any, label: string, k: string) => c[k] ? (
    <span className={clsx("inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px]", c[k].problem ? "bg-crit/10 text-crit" : "bg-panel2 text-muted")} title={`${c[k].running} running of ${c[k].total} · ${c[k].monitored} monitored`}>
      <Icon size={11} />{label} {c[k].running}/{c[k].total}
    </span>
  ) : null;
  return (
    <div onClick={() => nav(`/servers/${s.id}`)} className="card p-4 cursor-pointer hover:border-accent/60 transition group">
      <div className="flex items-start gap-2">
        <div className="min-w-0">
          <div className="font-medium truncate flex items-center gap-1">{s.name}<ArrowUpRight size={13} className="text-muted opacity-0 group-hover:opacity-100" /></div>
          <div className="text-xs text-muted font-mono truncate">{s.host}</div>
        </div>
        <div className="ml-auto flex items-center gap-1.5">
          {alerts > 0 && <span className="inline-flex items-center gap-0.5 rounded-full bg-crit text-white text-[10px] px-1.5 py-0.5" title={`${alerts} active alert${alerts > 1 ? "s" : ""}`}><BellRing size={10} />{alerts}</span>}
          <StatusBadge status={status} />
        </div>
      </div>
      {live?.online ? (
        <div className="grid grid-cols-3 gap-3 mt-4">
          <Meter compact label="CPU" value={live.cpu} />
          <Meter compact label="RAM" value={live.ram} />
          <Meter compact label="Disk" value={live.disk} />
        </div>
      ) : (
        <div className="text-xs text-muted mt-4 line-clamp-2 min-h-[38px]">{s.enabled === false ? "Monitoring paused" : live?.error ?? s.last_error ?? "Connecting…"}</div>
      )}
      <div className="flex flex-wrap items-center gap-1.5 mt-3">
        {chip(Boxes, "PM2", "pm2")}{chip(TerminalSquare, "tmux", "tmux")}{chip(Cog, "services", "systemd")}
        <span className="ml-auto text-[11px] text-muted">{live?.online ? "live" : `seen ${ago(s.last_seen)}`}</span>
      </div>
    </div>
  );
});

/** Health of an API: critical only when it keeps failing (most requests failed in each of the last 5 minutes);
 *  any other failure in the last 15 minutes = needs inspection. Shared by this panel and the side navigation. */
export function omnStatus(s: { enabled: boolean; tail: boolean; total: number; failed: number; fail_streak?: number }): Status {
  return !s.enabled ? "unknown" : !s.tail ? "offline" : (s.fail_streak ?? 0) >= 5 ? "critical" : s.failed > 0 ? "warning" : "healthy";
}
export const useOmnSummary = () => useQuery<any[]>({ queryKey: ["omn-summary"], queryFn: () => api("/api/omn-services/summary"), refetchInterval: 15000 });

/** OMN services at a side: Search / Offline / Route / Tile (all configurable). */
export function OmnPanel() {
  const { data = [] } = useOmnSummary();
  return (
    <aside className="card">
      <div className="px-4 py-3 border-b border-line flex items-center">
        <div><div className="font-semibold">API Visualization</div><div className="text-[11px] text-muted">Last 15 minutes</div></div>
        <Link to="/api-viz" className="ml-auto text-xs text-accent hover:underline">Manage</Link>
      </div>
      {!data.length && <Empty icon={Activity} title="No APIs yet" />}
      {data.map((s) => {
        const Icon = SERVICE_ICONS[s.icon] ?? SERVICE_ICONS[s.kind] ?? Activity;
        const rate = s.total ? (s.failed / s.total) * 100 : 0;
        const status = omnStatus(s);
        return (
          <Link key={s.id} to={`/api-viz/${s.id}`} className="block px-4 py-3 border-b border-line/60 hover:bg-panel2">
            <div className="flex items-center gap-2">
              <div className="h-8 w-8 rounded-lg bg-accent/10 text-accent flex items-center justify-center"><Icon size={16} /></div>
              <div className="min-w-0"><div className="font-medium text-sm">{s.name}</div><div className="text-[11px] text-muted truncate">{s.server_name ?? "no server"}</div></div>
              <div className="ml-auto"><StatusBadge status={status} /></div>
            </div>
            <div className="grid grid-cols-3 gap-2 mt-2 text-center">
              <Stat k="Requests" v={num(s.total)} />
              <Stat k="Failed" v={`${num(s.failed)}${s.total ? ` · ${rate.toFixed(1)}%` : ""}`} warn={s.failed > 0} />
              <Stat k="Avg time" v={ms(s.avg_ms)} />
            </div>
            <div className="mt-2"><Sparkline values={s.spark} /></div>
            {!s.tail && s.enabled && <div className="text-[11px] text-serious mt-1">Not receiving log lines</div>}
          </Link>
        );
      })}
    </aside>
  );
}
const Stat = ({ k, v, warn }: { k: string; v: string; warn?: boolean }) => (
  <div className="rounded-md bg-panel2 py-1"><div className="text-[10px] text-muted">{k}</div><div className={clsx("text-xs font-semibold tabular-nums", warn && "text-crit")}>{v}</div></div>
);
