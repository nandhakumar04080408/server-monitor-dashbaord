import { useCallback, useEffect, useMemo, useState, memo } from "react";
import { useParams, useNavigate, Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import clsx from "clsx";
import { ArrowLeft, Pencil, RefreshCw, Trash2, BellPlus, FileText, LineChart, ChevronDown, ChevronRight, Boxes, TerminalSquare, Cog, BellRing, ShieldCheck, ShieldOff, Search, X, Eye, EyeOff, Activity, LineChart as LineChartIcon } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { useServerLive } from "../lib/live";
import type { Server, Proc, Rule, Alert } from "../lib/types";
import { privilegeLabel } from "../lib/types";
import { StatusBadge, STATUS_META, Meter, Toggle, Tabs, Segmented, Spinner, Empty, ProcStatus, Modal } from "../components/ui";
import { TimeChart, seriesColor } from "../components/Chart";
import { ServerForm, RuleForm } from "../components/forms";
import { LogViewer, AlertRow, AlertDetail } from "../components/alerts";
import { Pager } from "../components/Pager";
import { ClientsTable, AccessIntervalModal } from "../components/clients";
import { ServerPointModal, ProcPointModal, LogEntryModal, statusColor, CodeTable } from "../components/drill";
import type { Paged } from "../lib/types";
import { bytesRate, duration, ago, dateTime, num, slot } from "../lib/format";

type Range = "1h" | "6h" | "24h" | "3d" | "7d";
const RANGES = [{ id: "1h", label: "1h" }, { id: "6h", label: "6h" }, { id: "24h", label: "24h" }, { id: "3d", label: "3d" }, { id: "7d", label: "7d" }] as const;

export default function ServerDetail() {
  const id = Number(useParams().id);
  const nav = useNavigate();
  const qc = useQueryClient();
  const { data: s } = useQuery<Server>({ queryKey: ["server", id], queryFn: () => api(`/api/servers/${id}`), refetchInterval: 60000 });
  const { data: rules = [] } = useQuery<Rule[]>({ queryKey: ["rules"], queryFn: () => api("/api/rules") });
  const [range, setRange] = useState<Range>("1h");
  const { data: mres } = useQuery<{ from: number; to: number; bin: number; points: any[] }>({ queryKey: ["metrics", id, range], queryFn: () => api(`/api/servers/${id}/metrics?range=${range}`), refetchInterval: range === "1h" ? 60000 : 120000, placeholderData: keepPreviousData });
  const fetched = mres?.points ?? [];
  const [point, setPoint] = useState<number | null>(null);
  const liveNow = useServerLive(id);
  // 1h view: append every live sample so the chart moves in real time between fetches
  const [tail, setTail] = useState<any[]>([]);
  useEffect(() => { setTail([]); }, [id, range]);
  useEffect(() => {
    if (range !== "1h" || !liveNow?.online || !liveNow.ts) return;
    setTail((t) => (t.length && t[t.length - 1].t >= liveNow.ts ? t : [...t.slice(-400), { t: liveNow.ts, cpu: liveNow.cpu, ram: liveNow.ram, disk: liveNow.disk, rx: liveNow.netRxBps, tx: liveNow.netTxBps }]));
  }, [liveNow, range]);
  const metrics = useMemo(() => {
    const last = fetched.length ? fetched[fetched.length - 1].t : 0;
    const cut = Date.now() - 3600_000;
    return range === "1h" ? [...fetched.filter((m) => m.t > cut), ...tail.filter((m) => m.t > last)] : fetched;
  }, [mres, tail, range]); // eslint-disable-line
  // highest CPU / RAM moments of the range: click one to see which process caused it
  const spikes = useMemo(() => {
    const out: { t: number; what: string; v: number }[] = [];
    for (const m of fetched) { const c = m.cpu_max ?? m.cpu; if (c >= 70) out.push({ t: m.t, what: "CPU", v: c }); if (m.ram >= 85) out.push({ t: m.t, what: "RAM", v: m.ram }); }
    return out.sort((a, b) => b.v - a.v).slice(0, 6);
  }, [fetched]);
  const [tab, setTab] = useState<"pm2" | "tmux" | "systemd" | "alerts">("pm2");
  const [edit, setEdit] = useState(false);
  const [ruleFor, setRuleFor] = useState<string | null>(null);
  const [confirmDel, setConfirmDel] = useState(false);
  const del = useMutation({ mutationFn: () => api(`/api/servers/${id}`, { method: "DELETE", confirm: false }), onSuccess: () => { qc.invalidateQueries(); nav("/"); } });
  const reconnect = useMutation({ mutationFn: () => api(`/api/servers/${id}/reconnect`, { body: {}, confirm: `Reconnect to ${s?.name ?? "this server"}?` }) });

  const resourceSeries = useMemo(() => [
    { name: "CPU", data: metrics.map((m) => [m.t, m.cpu] as [number, number]) },
    { name: "RAM", data: metrics.map((m) => [m.t, m.ram] as [number, number]) },
    { name: "Disk", data: metrics.map((m) => [m.t, m.disk] as [number, number]) },
  ], [metrics]);
  const netSeries = useMemo(() => [
    { name: "Download (in)", data: metrics.map((m) => [m.t, m.rx] as [number, number]) },
    { name: "Upload (out)", data: metrics.map((m) => [m.t, m.tx] as [number, number]) },
  ], [metrics]);
  if (!s) return <Spinner />;
  const live = liveNow ?? s.live;
  const status = live?.status ?? s.status;

  // which limit applies to this server (most specific wins, like the backend)
  const limitFor = (metric: string) => {
    const rank: Record<string, number> = { server: 3, group: 2, global: 1 };
    const m = rules.filter((r) => r.enabled && r.metric === metric && (r.scope_type === "global" || (r.scope_type === "server" && r.scope_id === id) || (r.scope_type === "group" && r.scope_id === s.group_id)));
    const best = Math.max(0, ...m.map((r) => rank[r.scope_type] ?? 0));
    return m.filter((r) => rank[r.scope_type] === best);
  };
  const thresholds = (["cpu", "ram", "disk"] as const).flatMap((k) => limitFor(k).map((r) => ({ value: r.threshold, label: `${k.toUpperCase()} alert ${r.threshold}%` })));
  const uniqThresholds = thresholds.filter((t, i) => thresholds.findIndex((x) => x.value === t.value) === i);

  return (
    <div className="space-y-5">
      <div>
        <Link to="/" className="text-xs text-muted hover:text-ink inline-flex items-center gap-1 mb-2"><ArrowLeft size={13} />Overview</Link>
        <div className="flex flex-wrap items-start gap-3">
          <div>
            <h1 className="text-2xl font-semibold flex items-center gap-3">{s.name}<StatusBadge status={status} size="lg" /></h1>
            <div className="text-sm text-muted mt-1 flex flex-wrap gap-x-4 gap-y-1">
              <span className="font-mono">{s.username}@{s.host}{s.port !== 22 && `:${s.port}`}</span>
              {live?.os && <span>{live.os}</span>}
              {live?.uptimeS ? <span>Up {duration(live.uptimeS)}</span> : null}
              {live?.cores ? <span>{live.cores} CPU cores</span> : null}
              <span className="inline-flex items-center gap-1" title={s.sudo_mode !== "none" && live?.online && !live.sudo ? "sudo is not working on this server" : undefined}>
                {s.sudo_mode === "none" ? <ShieldOff size={13} /> : <ShieldCheck size={13} className={live?.online && !live.sudo ? "text-serious" : "text-good"} />}
                {privilegeLabel(s.sudo_mode)}{s.sudo_mode !== "none" && live?.online && !live.sudo && " (sudo failing)"}
              </span>
              <span>Refresh {s.interval_sec}s</span>
            </div>
          </div>
          {isAdmin() && <div className="ml-auto flex gap-2">
            <button className="btn" onClick={() => reconnect.mutate()}><RefreshCw size={14} className={reconnect.isPending ? "animate-spin" : ""} />Reconnect</button>
            <button className="btn" onClick={() => setEdit(true)}><Pencil size={14} />Edit</button>
            <button className="btn-danger" onClick={() => setConfirmDel(true)}><Trash2 size={14} />Delete</button>
          </div>}
        </div>
        {!!s.apis?.length && (
          <div className="mt-3 flex flex-wrap items-center gap-2">
            {s.apis.map((a) => (
              <span key={a.id} className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-panel pl-2.5 pr-1 py-1 text-sm">
                <Activity size={13} className="text-accent" /><span className="font-medium">{a.name}</span>
                {a.product_name && <span className="text-[11px] text-muted">{a.product_name}</span>}
                <Link to={`/api-viz/${a.id}`} className="btn text-xs px-2 py-0.5 ml-1"><LineChartIcon size={12} />Visualize API endpoint</Link>
              </span>
            ))}
          </div>
        )}
        <div className="mt-3 text-sm rounded-lg px-3 py-2" style={{ background: `${STATUS_META[status]?.color}14` }}>
          <b style={{ color: STATUS_META[status]?.color }}>{STATUS_META[status]?.plain}.</b>{" "}
          {status === "offline" && <span className="text-muted">{live?.error ?? s.last_error}</span>}
          {status === "critical" && live?.online && <span className="text-muted">{explainCritical(live)}</span>}
          {live?.online && live.error && <span className="text-serious"> {live.error}</span>}
          {!!live?.reasons?.length && <span className="text-muted"> Inspect: {live.reasons.map((r) => `${r.resource.toUpperCase()} ${Math.round(r.value)}% (≥ ${r.threshold}%${r.level === "critical" ? ", very high" : ""})`).join(" · ")}</span>}
        </div>
        {s.monitor_pm2 && !!live?.pm2?.length && (
          <div className="mt-2 flex flex-wrap gap-2 text-xs">
            {live.pm2.map((p) => (
              <span key={p.space} className={clsx("inline-flex items-center gap-1.5 rounded-lg border px-2 py-1", p.state === "running" ? "border-line" : "border-crit/40 bg-crit/5")} title={p.detail}>
                <Boxes size={12} className={p.state === "running" ? "text-good" : "text-crit"} />
                <b>PM2 {p.space === "sudo" ? "(root)" : "(login user)"}</b>
                <span className="text-muted">{p.detail}</span>
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Resource tiles */}
      <div className="grid md:grid-cols-3 gap-3">
        {([["cpu", "CPU", live?.cpu, live ? `${live.cores} cores · load ${live.load1}` : ""], ["ram", "Memory (RAM)", live?.ram, live ? `${live.ramUsedGb} of ${live.ramTotalGb} GB used` : ""], ["disk", "Disk", live?.disk, live ? `${live.diskUsedGb} of ${live.diskTotalGb} GB used` : ""]] as const).map(([k, label, v, sub]) => {
          const lim = limitFor(k);
          return (
            <div key={k} className="card p-4">
              <div className="flex items-center"><span className="text-sm text-muted">{label}</span>
                <span className="ml-auto text-2xl font-semibold tabular-nums">{v == null ? "—" : `${Math.round(v)}%`}</span></div>
              <div className="mt-2"><Meter label="" value={v} sub={sub} /></div>
              <div className="flex items-center gap-2 mt-3 text-xs">
                <span className="text-muted">{lim.length ? `Alert when ${lim.map((r) => `${r.operator} ${r.threshold}%`).join(" / ")}${lim[0].scope_type !== "server" ? " (default)" : ""}` : "No alert set"}</span>
                {isAdmin() && <button className="ml-auto btn text-xs px-2 py-1 whitespace-nowrap" onClick={() => setRuleFor(k)}><BellPlus size={12} />Set alert</button>}
              </div>
            </div>
          );
        })}
      </div>

      <div className="card p-4">
        <div className="flex items-center mb-2">
          <div className="font-semibold">Resource usage over time</div>
          <div className="ml-auto"><Segmented value={range} onChange={setRange} options={RANGES as any} /></div>
        </div>
        {metrics.length ? (
          <TimeChart unit="%" yMax={100} thresholds={uniqThresholds} series={resourceSeries} xMin={range === "1h" ? Date.now() - 3600_000 : mres?.from} xMax={range === "1h" ? Date.now() : mres?.to} onPick={setPoint} />
        ) : <Empty title="No history yet" />}
        {spikes.length > 0 && (
          <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
            <span className="text-muted">Spikes:</span>
            {spikes.map((p) => <button key={`${p.what}${p.t}`} className="rounded-full border border-line px-2 py-0.5 hover:border-accent/60" onClick={() => setPoint(p.t)} title="Which processes used it then">
              <b className={p.v >= 95 ? "text-crit" : "text-serious"}>{p.what} {Math.round(p.v)}%</b> <span className="text-muted">{new Date(p.t).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" })}</span></button>)}
          </div>
        )}
        <div className={clsx("grid gap-4 mt-4", s.show_network && "lg:grid-cols-[1fr_320px]")}>
          {s.show_network && <div>
            <div className="text-sm font-medium mb-1">Network traffic</div>
            <TimeChart height={160} valueFormat={bytesRate} series={netSeries} xMin={range === "1h" ? Date.now() - 3600_000 : mres?.from} xMax={range === "1h" ? Date.now() : mres?.to} onPick={setPoint} />
          </div>}
          <div>
            <div className="text-sm font-medium mb-2">Disks</div>
            <div className={clsx("gap-3", s.show_network ? "space-y-3" : "grid md:grid-cols-2 xl:grid-cols-3")}>{(live?.disks ?? []).map((d) => <Meter key={d.mount} label={d.mount} value={d.pct} sub={`${d.usedGb} of ${d.totalGb} GB`} />)}</div>
            {live && s.show_network && <div className="text-xs text-muted mt-3">Now: ↓ {bytesRate(live.netRxBps)} · ↑ {bytesRate(live.netTxBps)}</div>}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="px-4 pt-3">
          <Tabs value={tab} onChange={setTab} tabs={[
            { id: "pm2", label: <span className="inline-flex items-center gap-1.5"><Boxes size={14} />PM2 {countLabel(live?.counts?.pm2)}</span> },
            { id: "tmux", label: <span className="inline-flex items-center gap-1.5"><TerminalSquare size={14} />tmux {countLabel(live?.counts?.tmux)}</span> },
            { id: "systemd", label: <span className="inline-flex items-center gap-1.5"><Cog size={14} />systemd {countLabel(live?.counts?.systemd)}</span> },
            { id: "alerts", label: <span className="inline-flex items-center gap-1.5"><BellRing size={14} />Alerts</span> },
          ]} />
        </div>
        {tab === "alerts" ? <ServerAlerts serverId={id} /> : <ProcessTable server={s} kind={tab} />}
      </div>

      <ApacheTraffic serverId={id} />

      {point != null && <ServerPointModal serverId={id} t={point} bin={mres?.bin ?? 60000} onClose={() => setPoint(null)} />}
      {edit && <ServerForm server={s} onClose={() => { setEdit(false); qc.invalidateQueries({ queryKey: ["server", id] }); }} />}
      {ruleFor && <RuleForm preset={{ metric: ruleFor, scope_type: "server", scope_id: id, threshold: limitFor(ruleFor)[0]?.threshold ?? 85, duration_sec: ruleFor === "disk" ? 0 : 60, severity: "warning" } as any} onClose={() => setRuleFor(null)} />}
      {confirmDel && (
        <Modal title={`Delete ${s.name}?`} onClose={() => setConfirmDel(false)}
          footer={<><button className="btn" onClick={() => setConfirmDel(false)}>Cancel</button><button className="btn-danger" onClick={() => del.mutate()}>Yes, delete</button></>}>
          <p className="text-sm">Its history and alerts are removed. Nothing changes on the server.</p>
        </Modal>
      )}
    </div>
  );
}

const countLabel = (c?: { total: number; running: number; problem: number }) =>
  c ? <span className={clsx("text-xs rounded-full px-1.5", c.problem ? "bg-crit text-white" : "bg-panel2 text-muted")}>{c.problem ? `${c.problem} down` : `${c.running}/${c.total}`}</span> : null;

/** Critical = a monitored process is down: name each one. */
function explainCritical(l: any) {
  const list = (l.problems ?? []) as { kind: string; name: string; status: string }[];
  if (list.length) return list.map((p) => `${p.kind === "systemd" ? "service" : p.kind} ${p.name} is ${p.status}`).join("; ") + ".";
  const p = Object.entries<any>(l.counts ?? {}).filter(([, c]) => c.problem).map(([k, c]) => `${c.problem} monitored ${k === "systemd" ? "service" : k} process${c.problem > 1 ? "es are" : " is"} stopped or failed`);
  return p.join("; ") + ".";
}

// ----------------------------------------------------------------------------
type ProcPage = Paged<Proc> & { counts: { all: number; monitored: number; problems: number; hidden: number }; onlyMonitored: boolean };

function ProcessTable({ server, kind }: { server: Server; kind: "pm2" | "tmux" | "systemd" }) {
  const qc = useQueryClient();
  const [view, setView] = useState<"all" | "monitored" | "problems" | "hidden">(kind === "systemd" ? "monitored" : "all");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [view, q, kind]);
  // server-side pagination: 10 per page, the filter and search apply to the whole list
  const { data, isLoading } = useQuery<ProcPage>({
    queryKey: ["processes", server.id, kind, view, q, page],
    queryFn: () => api(`/api/servers/${server.id}/processes?kind=${kind}&view=${view}&q=${encodeURIComponent(q)}&page=${page}&pageSize=10`),
    refetchInterval: Math.max(3000, server.interval_sec * 1000), placeholderData: keepPreviousData,
  });
  const [logs, setLogs] = useState<{ p: Proc; tab: "live" | "search" } | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const rows = data?.rows ?? [];
  const toggle = useMutation({
    mutationFn: ({ id, monitored }: { id: number; monitored: boolean }) => api(`/api/processes/${id}`, { method: "PATCH", body: { monitored } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["processes", server.id] }),
  });
  const bulk = useMutation({
    mutationFn: (monitored: boolean) => api(`/api/servers/${server.id}/processes/bulk-monitor`, { body: { kind, monitored, ids: rows.map((r) => r.id) } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["processes", server.id] }),
  });
  const forget = useMutation({ mutationFn: (id: number) => api(`/api/processes/${id}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["processes", server.id] }) });
  const hide = useMutation({
    mutationFn: ({ id, hidden }: { id: number; hidden: boolean }) => api(`/api/processes/${id}`, { method: "PATCH", body: { hidden } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["processes", server.id] }); qc.invalidateQueries({ queryKey: ["server", server.id] }); },
  });

  // stable callbacks so memoised rows are not re-rendered on every poll
  const onExpand = useCallback((pid: number) => setExpanded((e) => (e === pid ? null : pid)), []);
  const onToggle = useCallback((pid: number, monitored: boolean) => toggle.mutate({ id: pid, monitored }), []); // eslint-disable-line
  const onForget = useCallback((pid: number) => forget.mutate(pid), []); // eslint-disable-line
  const onHide = useCallback((pid: number, hidden: boolean) => hide.mutate({ id: pid, hidden }), []); // eslint-disable-line
  const onLogs = useCallback((p: Proc, tab: "live" | "search" = "live") => setLogs({ p, tab }), []);
  const enabled = kind === "pm2" ? server.monitor_pm2 : kind === "tmux" ? server.monitor_tmux : server.monitor_systemd;
  const counts = data?.counts;
  const onlyMonitored = !!data?.onlyMonitored;
  useEffect(() => { if (counts && ((view === "hidden" && !counts.hidden) || (view === "all" && onlyMonitored))) setView("monitored"); }, [view, counts, onlyMonitored]);

  if (!enabled) return <Empty icon={kind === "pm2" ? Boxes : kind === "tmux" ? TerminalSquare : Cog} title={`${kind} monitoring is switched off for this server`}>Turn it on with Edit → "What to watch on this server".</Empty>;
  if (isLoading) return <Spinner />;

  return (
    <div>
      <div className="px-4 py-3 flex flex-wrap items-center gap-2 border-b border-line">
        <Segmented value={view} onChange={setView} options={[
          ...(onlyMonitored ? [] : [{ id: "all" as const, label: `All (${counts?.all ?? 0})` }]),
          { id: "monitored" as const, label: `Monitored (${counts?.monitored ?? 0})` }, { id: "problems" as const, label: `Problems (${counts?.problems ?? 0})` },
          ...(counts?.hidden ? [{ id: "hidden" as const, label: `Hidden (${counts.hidden})` }] : []),
        ]} />
        <div className="relative"><Search size={13} className="absolute left-2.5 top-2.5 text-muted" /><input className="input pl-7 py-1.5 w-48" placeholder="Find…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        {isAdmin() && rows.length > 0 && view !== "hidden" && <div className="ml-auto flex gap-1">
          <button className="btn text-xs" onClick={() => bulk.mutate(true)}>Monitor this page</button>
          <button className="btn text-xs" onClick={() => bulk.mutate(false)}>Stop monitoring this page</button>
        </div>}
      </div>
      {!rows.length ? <Empty title={counts?.all ? "Nothing matches this filter" : `No ${kind} processes found`} /> : (
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead><tr>
              <th className="th w-6"></th><th className="th">Name</th><th className="th">Status</th>
              {kind !== "tmux" && <th className="th text-right">Restarts</th>}
              <th className="th text-right">CPU</th>
              <th className="th text-right">Memory</th>
              {kind === "pm2" && <th className="th text-right">Uptime</th>}
              <th className="th text-center">Monitor</th><th className="th"></th>
            </tr></thead>
            <tbody>
              {rows.map((p) => (
                <ProcRow key={p.id} p={p} kind={kind} open={expanded === p.id} onExpand={onExpand} onToggle={onToggle} onLogs={onLogs} onForget={onForget} onHide={onHide} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pager page={data?.page ?? 1} total={data?.total ?? 0} onPage={setPage} noun={kind === "systemd" ? "services" : kind === "tmux" ? "sessions" : "processes"} />
      {logs && <LogViewer processId={logs.p.id} initialTab={logs.tab} title={`${server.name} · ${logs.p.display_name}`} onClose={() => setLogs(null)} />}
    </div>
  );
}

/** Rows re-render only when their own data changes (React Query keeps unchanged objects identical). */
const ProcRow = memo(function ProcRow({ p, kind, open, onExpand, onToggle, onLogs, onForget, onHide }: { p: Proc; kind: string; open: boolean; onExpand: (id: number) => void; onToggle: (id: number, v: boolean) => void; onLogs: (p: Proc, tab?: "live" | "search") => void; onForget: (id: number) => void; onHide: (id: number, hidden: boolean) => void }) {
  const st = p.state ?? {};
  const uptime = kind === "pm2" && p.status === "running" && st.uptime ? (Date.now() - st.uptime) / 1000 : 0;
  const cols = kind === "pm2" ? 9 : kind === "tmux" ? 7 : 8;
  return (
    <>
      <tr className={clsx("hover:bg-panel2/60", ["failed", "missing"].includes(p.status) && p.monitored && "bg-crit/5")}>
        <td className="td"><button onClick={() => onExpand(p.id)} className="text-muted" title="Details and performance">{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</button></td>
        <td className="td">
          <div className="font-medium flex items-center gap-1.5 cursor-pointer" onClick={() => onExpand(p.id)}>{p.display_name}
            {p.space === "sudo" && <span className="text-[10px] rounded bg-serious/15 text-serious px-1">{kind === "tmux" ? "root" : "sudo"}</span>}
            {!!p.active_alerts && <Link to={`/alerts?processId=${p.id}`} onClick={(e) => e.stopPropagation()} className="text-[10px] rounded-full bg-crit text-white px-1.5 inline-flex items-center gap-0.5" title="Active alerts for this process"><BellRing size={10} />{p.active_alerts}</Link>}
            {p.apis?.map((a) => <Link key={a.id} to={`/api-viz/${a.id}`} onClick={(e) => e.stopPropagation()} className="text-[10px] rounded bg-accent/15 text-accent px-1.5 hover:underline" title="API served by this process">API: {a.name}</Link>)}
          </div>
          <div className="text-[11px] text-muted font-mono truncate max-w-[380px]">
            {kind === "pm2" ? `${st.script ?? ""}${st.exec_mode === "cluster_mode" ? ` · cluster ×${st.instances}` : ""}` : kind === "tmux" ? `${st.owner} · ${st.path ?? ""}` : st.description}
          </div>
        </td>
        <td className="td"><ProcStatus status={p.status} detail={kind === "pm2" ? (p.raw_status !== "online" ? p.raw_status : undefined) : p.raw_status} /></td>
        {kind !== "tmux" && <td className={clsx("td text-right tabular-nums", p.restarts > 0 && "text-serious")}>{p.restarts}</td>}
        <td className="td text-right tabular-nums">{kind === "systemd" && !p.monitored ? "—" : `${p.cpu}%`}</td>
        <td className="td text-right tabular-nums">{p.mem_mb ? `${p.mem_mb} MB` : "—"}</td>
        {kind === "pm2" && <td className="td text-right text-muted">{uptime ? duration(uptime) : "—"}</td>}
        <td className="td text-center"><Toggle checked={p.monitored} disabled={!isAdmin() || p.hidden} onChange={(v) => onToggle(p.id, v)} title={p.hidden ? "Show it again to monitor it" : "Raise alerts for this process"} /></td>
        <td className="td text-right whitespace-nowrap">
          {p.hidden ? (isAdmin() && <button className="btn text-xs px-2 py-1" onClick={() => onHide(p.id, false)} title="Bring it back to the dashboard"><Eye size={12} />Show again</button>) : <>
            {p.status === "missing" ? (isAdmin() && <button className="btn text-xs px-2 py-1" onClick={() => onForget(p.id)}><X size={12} />Forget</button>) : <>
              <button className="btn text-xs px-2 py-1" onClick={() => onLogs(p)}><FileText size={12} />{kind === "tmux" ? "Screen" : "Logs"}</button>
              <button className="btn text-xs px-2 py-1 ml-1" onClick={() => onLogs(p, "search")} title="Search the logs (grep)"><Search size={12} /></button>
            </>}
            {isAdmin() && <button className="btn text-xs px-2 py-1 ml-1" onClick={() => onHide(p.id, true)} title="Hide from the dashboard (also stops alerts). Find it again under 'Hidden'."><EyeOff size={12} /></button>}
          </>}
        </td>
      </tr>
      {open && <tr><td colSpan={cols} className="bg-panel2/40 px-6 py-4 border-b border-line"><ProcDetail p={p} kind={kind} /></td></tr>}
    </>
  );
});

function ProcDetail({ p, kind }: { p: Proc; kind: string }) {
  const [range, setRange] = useState<Range>("6h");
  const [alertFor, setAlertFor] = useState<"process_cpu" | "process_mem" | null>(null);
  const [point, setPoint] = useState<number | null>(null);
  const { data } = useQuery<{ from: number; to: number; bin: number; points: any[] }>({ queryKey: ["pmetrics", p.id, range], queryFn: () => api(`/api/processes/${p.id}/metrics?range=${range}`), enabled: kind !== "systemd" || p.monitored, refetchInterval: 60000, placeholderData: keepPreviousData });
  const pts = data?.points ?? [];
  const st = p.state ?? {};
  const spikes = useMemo(() => {
    if (pts.length < 3) return [];
    const avgMem = pts.reduce((a, b) => a + (b.mem_mb ?? 0), 0) / pts.length;
    const out: { t: number; label: string; score: number }[] = [];
    for (const m of pts) {
      const c = m.cpu_max ?? m.cpu;
      if (c >= 50) out.push({ t: m.t, label: `CPU ${Math.round(c)}%`, score: c });
      const mm = m.mem_max ?? m.mem_mb;
      if (avgMem > 0 && mm >= avgMem * 1.5 && mm - avgMem > 50) out.push({ t: m.t, label: `Memory ${Math.round(mm)} MB`, score: (mm / avgMem) * 40 });
    }
    return out.sort((a, b) => b.score - a.score).slice(0, 6);
  }, [pts]);
  const cpuSeries = useMemo(() => [{ name: "CPU", data: pts.map((d) => [d.t, d.cpu] as [number, number]), color: seriesColor(1) }, ...(pts.some((d) => d.cpu_max != null) ? [{ name: "CPU peak", data: pts.map((d) => [d.t, d.cpu_max] as [number, number]), color: "#f18a59" }] : [])], [pts]);
  const memSeries = useMemo(() => [{ name: "Memory", data: pts.map((d) => [d.t, d.mem_mb] as [number, number]), color: seriesColor(2) }], [pts]);
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
        <Kv k="First seen" v={dateTime(p.first_seen)} /><Kv k="Last update" v={ago(p.last_seen)} />
        {kind === "pm2" && <><Kv k="PID / pm_id" v={`${st.pid} / ${st.pm_id}`} /><Kv k="Last exit code" v={st.exit_code ?? "—"} />
          <Kv k="Node" v={st.node_version} /><Kv k="Auto-restart" v={String(st.autorestart)} /><Kv k="Out log" v={st.out_log} mono /><Kv k="Error log" v={st.err_log} mono /></>}
        {kind === "systemd" && <><Kv k="Main PID" v={st.mainPid ?? "—"} /><Kv k="Active / sub" v={`${st.active} / ${st.sub}`} /></>}
        {kind === "tmux" && <><Kv k="Socket" v={st.socket} mono /><Kv k="Attached" v={st.attached ? "yes (someone is connected)" : "no"} /></>}
      </div>
      {kind === "tmux" && st.processes?.length > 0 && (
        <table className="w-full text-xs"><thead><tr>{["PID", "Command", "State", "CPU", "Mem", "Running for"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{st.processes.map((x: any) => <tr key={x.pid}><td className="td font-mono">{x.pid}</td><td className="td font-mono truncate max-w-md" title={x.args}>{x.args || x.comm}</td><td className="td">{x.stat}</td><td className="td">{x.cpu}%</td><td className="td">{(x.rssKb / 1024).toFixed(0)} MB</td><td className="td">{duration(x.etimes)}</td></tr>)}</tbody></table>
      )}
      {isAdmin() && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-muted">Alerts for this {kind === "systemd" ? "service" : "process"}:</span>
          <button className="btn text-xs px-2 py-1" onClick={() => setAlertFor("process_cpu")}><BellPlus size={12} />Alert on CPU</button>
          <button className="btn text-xs px-2 py-1" onClick={() => setAlertFor("process_mem")}><BellPlus size={12} />Alert on memory</button>
          {!p.monitored && <span className="text-serious">turn Monitor on — alerts and graphs only run for monitored {kind === "systemd" ? "services" : "processes"}</span>}
        </div>
      )}
      {kind !== "pm2" && !p.monitored && <div className="text-xs text-muted">CPU and memory graphs are recorded for monitored {kind === "systemd" ? "services" : "panes"} only — switch Monitor on in the list to start collecting (every 60 s).</div>}
      {(kind === "pm2" || p.monitored) && (
        <div>
          <div className="flex items-center mb-1"><span className="text-xs font-medium inline-flex items-center gap-1"><LineChart size={13} />Performance <span className="text-muted font-normal">· click a point for that moment{p.apis?.length ? " and the API requests served then" : ""}</span></span><div className="ml-auto"><Segmented value={range} onChange={setRange} options={RANGES as any} /></div></div>
          {pts.length < 2 ? <div className="text-xs text-muted py-4">Collecting samples (every 60 s){kind === "systemd" ? " — CPU and memory come from systemd's accounting of the unit" : ""}…</div> : (
            <div className="grid md:grid-cols-2 gap-3">
              <div><div className="text-[11px] text-muted">CPU %</div><TimeChart height={140} unit="%" series={cpuSeries} xMin={data?.from} xMax={data?.to} onPick={setPoint} /></div>
              <div><div className="text-[11px] text-muted">Memory MB</div><TimeChart height={140} unit=" MB" legend={false} series={memSeries} xMin={data?.from} xMax={data?.to} onPick={setPoint} /></div>
            </div>
          )}
          {spikes.length > 0 && <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs"><span className="text-muted">Spikes:</span>
            {spikes.map((x) => <button key={`${x.label}${x.t}`} className="rounded-full border border-line px-2 py-0.5 hover:border-accent/60" onClick={() => setPoint(x.t)}><b className="text-serious">{x.label}</b> <span className="text-muted">{new Date(x.t).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" })}</span></button>)}
          </div>}
        </div>
      )}
      {point != null && <ProcPointModal processId={p.id} t={point} bin={data?.bin ?? 60000} onClose={() => setPoint(null)} />}
      {alertFor && <RuleForm preset={{ metric: alertFor, scope_type: "process", scope_id: p.id, scope_server_id: p.server_id, threshold: alertFor === "process_cpu" ? 80 : Math.max(256, Math.ceil(((p.mem_mb ?? 0) * 1.5) / 64) * 64),
        duration_sec: 120, severity: "warning", name: `${p.display_name} ${alertFor === "process_cpu" ? "CPU" : "memory"} high` } as any} onClose={() => setAlertFor(null)} />}
    </div>
  );
}
const Kv = ({ k, v, mono }: { k: string; v: any; mono?: boolean }) => <div><div className="text-muted">{k}</div><div className={clsx("truncate", mono && "font-mono")} title={String(v ?? "")}>{v ?? "—"}</div></div>;

function ServerAlerts({ serverId }: { serverId: number }) {
  const [status, setStatus] = useState("active");
  const [page, setPage] = useState(1);
  const { data } = useQuery<Paged<Alert>>({ queryKey: ["alerts", "server", serverId, status, page], queryFn: () => api(`/api/alerts?status=${status}&serverId=${serverId}&page=${page}&pageSize=10`), placeholderData: keepPreviousData });
  const [open, setOpen] = useState<number | null>(null);
  return (
    <div>
      <div className="px-4 py-3 border-b border-line"><Segmented value={status} onChange={(v) => { setStatus(v); setPage(1); }} options={[{ id: "active", label: "Active" }, { id: "all", label: "History" }]} /></div>
      {!data?.rows.length ? <Empty icon={BellRing} title={status === "active" ? "No active alerts on this server" : "No alerts for this server yet"} />
        : <div className="grid md:grid-cols-2">{data.rows.map((a) => <AlertRow key={a.id} a={a} onOpen={() => setOpen(a.id)} />)}</div>}
      <Pager page={data?.page ?? 1} total={data?.total ?? 0} onPage={setPage} noun="alerts" />
      {open && <AlertDetail id={open} onClose={() => setOpen(null)} />}
    </div>
  );
}

const tzOff = -new Date().getTimezoneOffset();
/** Whole web-server traffic of this machine (every access log, every virtual host) — kept apart from any single API. */
function ApacheTraffic({ serverId }: { serverId: number }) {
  const [range, setRange] = useState<Range>("6h");
  const [open, setOpen] = useState(false);
  const { data } = useQuery<any>({ queryKey: ["apache-traffic", serverId, range], queryFn: () => api(`/api/servers/${serverId}/apache-traffic?range=${range}&tz=${tzOff}`), refetchInterval: 60000, placeholderData: keepPreviousData, enabled: open });
  const { data: probe } = useQuery<any>({ queryKey: ["apache-traffic", serverId, "1h"], queryFn: () => api(`/api/servers/${serverId}/apache-traffic?range=1h&tz=${tzOff}`), staleTime: 60000 });
  const [vpage, setVpage] = useState(1);
  const [pick, setPick] = useState<number | null>(null);
  const [by, setBy] = useState<"path" | "status">("path");
  const [view, setView] = useState<"requests" | "latency">("requests");
  const [gpage, setGpage] = useState(1);
  if (!probe?.logs?.length) return null;
  const pts = data?.points ?? [];
  const total = (data?.logs ?? []).reduce((a: number, l: any) => a + l.total, 0);
  // bars, one per time bin: a bin without requests has no bar (flat at 0); stacked by path group found in the log, or by status
  const groups: { name: string; total: number; points: { t: number; total: number }[] }[] = data?.groups ?? [];
  const GROUP_COLORS = ["#257de0", "#7c5cff", "#0aac23", "#00a3bf", "#d4a72c", "#c2478f", "#e86f2d", "#5b8c5a", "#9c9c9c"];
  const series = by === "status" || !groups.length ? [
    { name: "2xx / 3xx", type: "bar" as const, stack: "req", data: pts.map((p: any) => [p.t, p.total - p.err_4xx - p.err_5xx] as [number, number]), color: "#0aac23" },
    { name: "4xx", type: "bar" as const, stack: "req", data: pts.map((p: any) => [p.t, p.err_4xx] as [number, number]), color: "#fbb315" },
    { name: "5xx", type: "bar" as const, stack: "req", data: pts.map((p: any) => [p.t, p.err_5xx] as [number, number]), color: "#dc3c3d" },
  ] : groups.map((g, i) => ({ name: g.name, type: "bar" as const, stack: "req", data: g.points.map((x) => [x.t, x.total] as [number, number]),
    color: g.name === "other paths" ? "#9c9c9c" : GROUP_COLORS[i % GROUP_COLORS.length] }));
  const apis: { id: number; name: string; total: number }[] = data?.apis ?? [];
  const vh: any[] = data?.vhosts ?? [];
  return (
    <div className="card">
      <button className="w-full px-4 py-3 flex items-center gap-2 text-left" onClick={() => setOpen(!open)}>
        {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}<span className="font-semibold">Web server traffic (all sites)</span>
        <span className="text-xs text-muted">every access log on this server, not one API · {num(probe.logs.reduce((a: number, l: any) => a + l.total, 0))} requests in the last hour</span>
      </button>
      {open && data && (
        <div className="px-4 pb-4 space-y-3 border-t border-line pt-3">
          <div className="text-xs">
            <span className="text-muted">Log files read: </span>
            {(data.logs ?? []).map((l: any) => (
              <span key={l.id} className="inline-flex items-center gap-1 mr-2 mb-1 rounded border border-line px-1.5 py-0.5 align-middle">
                <span className="text-[10px] rounded px-1 font-medium uppercase bg-accent/15 text-accent">access</span>
                <span className="font-mono">{l.path}</span>
                {(data.log_apis?.[l.id] ?? []).length > 0 && <span className="text-muted">· used by {(data.log_apis[l.id] as any[]).map((a) => a.name).join(", ")}</span>}
              </span>
            ))}
            <span className="text-muted">— the access logs configured on this server's APIs (API Visualization → Edit API → Log files).</span>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <span><b>{num(total)}</b> <span className="text-muted">requests</span></span>
            {data.busiest && <span className="text-muted">busiest hour <b className="text-ink">{new Date(data.busiest.hour_start).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" })}</b> · {num(data.busiest.total)} requests · max {num(data.busiest.max_rpm)}/min</span>}
            <div className="ml-auto"><Segmented value={range} onChange={setRange} options={RANGES as any} /></div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-muted">{view === "latency" ? `Response time: slowest request per path group, per ${slot(data.latency_bin)} — hover for the numbers, click a point for its requests`
              : `Requests per ${slot(data.bin)}, stacked ${by === "status" ? "by status" : "by path group (the first part of the URL, found in the log)"} — hover for the numbers, click a bar for its requests`}</span>
            <div className="ml-auto flex flex-wrap gap-2">
              <Segmented value={view} onChange={setView} options={[{ id: "requests", label: "Requests (bars)" }, { id: "latency", label: "Response time (lines)" }]} />
              {view === "requests" && <Segmented value={by} onChange={setBy} options={[{ id: "path", label: "By path" }, { id: "status", label: "By status" }]} />}
            </div>
          </div>
          {view === "requests" && <TimeChart key={`${by}-${range}`} stackTotal height={200} valueFormat={(v) => (Number.isInteger(v) ? num(v) : "")} series={series} xMin={data.from} xMax={data.to} onPick={(t) => setPick(t)} />}
          {view === "latency" && <WebLatency data={data} onPick={(t) => setPick(t)} />}
          {!!data.groupTable?.length && (
            <div className="overflow-x-auto"><table className="w-full text-xs">
              <thead><tr>{["Path group", ...COUNT_COLS].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody>{data.groupTable.slice((gpage - 1) * 10, gpage * 10).map((g: any) => {
                const api = apis.find((a) => (data.apiPrefixes ?? {})[a.id] && g.grp.startsWith((data.apiPrefixes ?? {})[a.id]));
                return (
                  <tr key={g.grp}><td className="td font-mono">{g.grp}{api && <Link to={`/api-viz/${api.id}`} className="ml-2 text-[10px] rounded bg-accent/15 text-accent px-1.5 font-sans">API {api.name}</Link>}</td>
                    <CountCells r={g} /></tr>
                );
              })}</tbody>
            </table><Pager page={gpage} total={data.groupTable.length} onPage={setGpage} noun="path groups" /></div>
          )}
          <div className="grid lg:grid-cols-2 gap-4">
            <table className="w-full text-xs"><thead><tr>{["Access log", ...COUNT_COLS].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody>{data.logs.map((l: any) => <tr key={l.id}><td className="td font-mono break-all">{l.path}</td><CountCells r={l} /></tr>)}</tbody></table>
            <div>
              <table className="w-full text-xs"><thead><tr>{["Virtual host", ...COUNT_COLS].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
                <tbody>{vh.slice((vpage - 1) * 10, vpage * 10).map((v) => <tr key={v.vhost ?? "-"}><td className="td font-mono break-all">{v.vhost || <span className="text-muted">(not in the log format)</span>}</td><CountCells r={v} /></tr>)}</tbody></table>
              <Pager page={vpage} total={vh.length} onPage={setVpage} noun="hosts" />
            </div>
          </div>
          <AccessFailures serverId={serverId} range={range} logs={data.logs} />
          {pick != null && <AccessIntervalModal serverId={serverId} from={pick} to={pick + (data.bin ?? 60000)} onClose={() => setPick(null)} />}
          <div className="border-t border-line pt-3"><ClientsTable base={`/api/servers/${serverId}`} range={range} hint="every site and URL — find scanners and heavy clients" /></div>
        </div>
      )}
    </div>
  );
}

/** Every failed request of the web server (all sites and URLs, also those no API owns), paged; a row opens its log line. */
function AccessFailures({ serverId, range, logs }: { serverId: number; range: string; logs: { id: number; path: string }[] }) {
  const [status, setStatus] = useState("all");
  const [logId, setLogId] = useState("");
  const [qtext, setQ] = useState("");
  const [page, setPage] = useState(1);
  const [entry, setEntry] = useState<any | null>(null);
  useEffect(() => setPage(1), [status, logId, qtext, range]);
  const p = new URLSearchParams({ range, page: String(page), pageSize: "10" });
  if (status !== "all") p.set("status", status);
  if (logId) p.set("logId", logId);
  if (qtext) p.set("q", qtext);
  const { data } = useQuery<any>({ queryKey: ["access-failures", serverId, p.toString()], queryFn: () => api(`/api/servers/${serverId}/access-failures?${p}`), placeholderData: keepPreviousData, refetchInterval: 60000 });
  return (
    <div className="border-t border-line pt-3">
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <span className="text-sm font-medium">Failed requests</span><span className="text-xs text-muted">every site and URL in these logs — including the ones that belong to no API</span>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <Segmented value={/^\d{3}$/.test(status) ? "all" : status} onChange={setStatus} options={[{ id: "all", label: "All" }, { id: "4xx", label: "4xx" }, { id: "5xx", label: "5xx" }]} />
          {logs.length > 1 && <select className="input py-1 w-auto text-xs" value={logId} onChange={(e) => setLogId(e.target.value)}><option value="">Every log</option>{logs.map((l) => <option key={l.id} value={l.id}>{l.path.split("/").pop()}</option>)}</select>}
          <input className="input py-1 w-48 text-xs" placeholder="Path contains…" value={qtext} onChange={(e) => setQ(e.target.value)} />
        </div>
      </div>
      {!!data?.codes?.length && <div className="max-w-xl mb-2"><CodeTable codes={data.codes.slice(0, 8)} onPick={setStatus} /></div>}
      {/^\d{3}$/.test(status) && <span className="text-xs rounded bg-accent/10 px-2 py-1">HTTP {status} <button className="ml-1 text-muted" onClick={() => setStatus("all")}>×</button></span>}
      <div className="overflow-x-auto"><table className="w-full text-xs">
        <thead><tr>{["Time", "Status", "Method", "Request", "Host", "Client", "Log"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{(data?.rows ?? []).map((r: any) => (
          <tr key={`${r.log_id}-${r.ts}-${r.seq}`} className="hover:bg-panel2/60 cursor-pointer" onClick={() => setEntry(r)} title="Open the raw log line">
            <td className="td whitespace-nowrap">{dateTime(r.ts)}</td>
            <td className="td"><span className="font-semibold" style={{ color: statusColor(r.status) }}>{r.status}</span></td>
            <td className="td font-mono">{r.method}</td><td className="td font-mono break-all max-w-md">{r.path}</td>
            <td className="td font-mono">{r.vhost ?? "—"}</td><td className="td font-mono">{r.client_ip}</td><td className="td font-mono text-muted">{String(r.log_file).split("/").pop()}</td>
          </tr>))}</tbody>
      </table></div>
      {data && !data.rows.length && <div className="text-xs text-muted py-3 text-center">No failed requests in the last {range}.</div>}
      <Pager page={data?.page ?? 1} total={data?.total ?? 0} onPage={setPage} noun="failed requests" />
      {entry && <LogEntryModal ts={entry.ts} seq={entry.seq} url={`/api/servers/${serverId}/access-log-entry?logId=${entry.log_id}&ts=${entry.ts}&seq=${entry.seq}`} onClose={() => setEntry(null)} />}
    </div>
  );
}

/** The same count columns everywhere: Requests = 2xx/3xx + 4xx + 5xx, Failed = 4xx + 5xx. */
const COUNT_COLS = ["Requests", "2xx / 3xx", "4xx", "5xx", "Failed"];
const CountCells = ({ r }: { r: { total: number; ok?: number; err_4xx?: number; err_5xx?: number; failed?: number } }) => <>
  <td className="td tabular-nums font-medium">{num(r.total)}</td><td className="td tabular-nums">{num(r.ok ?? 0)}</td>
  <td className="td tabular-nums" style={{ color: r.err_4xx ? "#d99a0b" : undefined }}>{num(r.err_4xx ?? 0)}</td>
  <td className="td tabular-nums" style={{ color: r.err_5xx ? "#dc3c3d" : undefined }}>{num(r.err_5xx ?? 0)}</td>
  <td className="td tabular-nums">{num(r.failed ?? (r.err_4xx ?? 0) + (r.err_5xx ?? 0))}</td>
</>;

const LAT_COLORS = ["#257de0", "#7c5cff", "#e86f2d", "#00a3bf", "#c2478f", "#d4a72c", "#5b8c5a", "#9c9c9c"];
/** Response time of the whole web server by path group (Apache %D): slowest request per slot (lines) + when each group's slowest happened. */
function WebLatency({ data, onPick }: { data: any; onPick: (t: number) => void }) {
  const lat: any[] = data.latency ?? [];
  const series = lat.map((g, i) => ({ name: g.name, data: g.points.map((p: any) => [p.t, p.max_ms] as [number, number | null]), color: LAT_COLORS[i % LAT_COLORS.length] }));
  const extra = (t: number) => {
    const rows = lat.map((g) => ({ n: g.name, c: g.points.find((p: any) => p.t === t)?.total ?? 0 })).filter((x) => x.c > 0);
    const srv = (data.latency_server ?? []).find((p: any) => p.t === t)?.total ?? 0;
    return (rows.length ? rows.map((x) => `${x.n}: <b>${num(x.c)}</b> requests`).join("<br/>") + "<br/>" : "") + `Whole server: <b>${num(srv)}</b> requests`;
  };
  const msFmt = (v: number) => (v >= 1000 ? `${(v / 1000).toFixed(2)} s` : `${Math.round(v)} ms`);
  return (
    <div className="border-t border-line pt-3">
      <div className="text-sm font-medium mb-1">Response time <span className="text-xs text-muted font-normal">a line per path group — slots without a timed request are bridged</span></div>
      {!lat.length ? <div className="text-xs text-muted py-3">No response times in these access logs ({(data.logs ?? []).map((l: any) => l.path).join(", ")}). Apache writes them with <code>%D</code> as the last field of the LogFormat, and the access log must be added to an API on this server (API Visualization → Edit API → Log files).</div> : <>
        <TimeChart dots connect height={220} unit=" ms" valueFormat={msFmt} series={series} xMin={data.from} xMax={data.to} onPick={onPick} tooltipExtra={extra} />
        <div className="overflow-x-auto mt-2"><table className="w-full text-xs">
          <thead><tr>{["Path group", "Slowest request", "When", "Requests to this group then", "Requests to the whole server then"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{lat.map((g, i) => (
            <tr key={g.name} className="hover:bg-panel2/60 cursor-pointer" onClick={() => g.peak && onPick(g.peak.t)} title="Open the requests of that minute">
              <td className="td font-mono whitespace-nowrap"><span className="inline-block h-2 w-2 rounded-full mr-1.5" style={{ background: LAT_COLORS[i % LAT_COLORS.length] }} />{g.name}</td>
              <td className="td font-semibold">{msFmt(g.max_ms)}</td>
              <td className="td whitespace-nowrap">{g.peak ? dateTime(g.peak.t) : "—"}</td>
              <td className="td tabular-nums">{num(g.peak?.group_requests)}</td><td className="td tabular-nums">{num(g.peak?.server_requests)}</td>
            </tr>))}</tbody>
        </table></div>
      </>}
    </div>
  );
}
