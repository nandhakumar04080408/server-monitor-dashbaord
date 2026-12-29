import { Fragment, useCallback, useEffect, useMemo, useRef, useState, memo } from "react";
import { useParams, useNavigate, Link, useLocation, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import clsx from "clsx";
import { ArrowLeft, Pencil, RefreshCw, Trash2, BellPlus, FileText, LineChart, ChevronDown, ChevronRight, Boxes, TerminalSquare, Cog, BellRing, ShieldCheck, ShieldOff, Search, X, Download, Eye, EyeOff, Activity, LineChart as LineChartIcon, MessageCircleQuestion } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { askAi } from "../lib/ask";
import { DownloadDialog } from "../components/DownloadDialog";
import { useServerLive } from "../lib/live";
import type { Server, Proc, Rule, Alert } from "../lib/types";
import { privilegeLabel } from "../lib/types";
import { StatusBadge, STATUS_META, Meter, Toggle, Tabs, Segmented, Spinner, Empty, ProcStatus, Modal } from "../components/ui";
import { TimeChart, seriesColor } from "../components/Chart";
import { ServerForm, RuleForm } from "../components/forms";
import { LogViewer, AlertRow, AlertDetail } from "../components/alerts";
import { Pager } from "../components/Pager";
import { AiTop } from "../components/AiTop";
import { FailGroups, useFailGroups } from "../components/FailGroups";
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
  // opened from another view with ?proc=<id>&kind=<pm2|tmux|systemd>&name=<name>: show that process
  const [sp] = useSearchParams();
  const focus = sp.get("proc") ? { id: Number(sp.get("proc")), kind: sp.get("kind") as "pm2" | "tmux" | "systemd", name: sp.get("name") ?? "" } : null;
  useEffect(() => { if (focus && ["pm2", "tmux", "systemd"].includes(focus.kind)) setTab(focus.kind); }, [sp.toString()]); // eslint-disable-line
  const [edit, setEdit] = useState(false);
  const [ruleFor, setRuleFor] = useState<string | null>(null);
  const [showFailed, setShowFailed] = useState(false);
  const failing = useFailGroups(id).filter((g) => !g.over && (g.state === "open" || g.state === "kept")).length;
  const failedBox = useRef<HTMLDivElement>(null), loc = useLocation();
  // opened with ?failed=1 ("Needs you now"): the failed calls, in view
  useEffect(() => { if (sp.get("failed") && s) { setShowFailed(true); setTimeout(() => failedBox.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 100); } }, [loc.key, !!s]); // eslint-disable-line
  const [dl, setDl] = useState(false);
  const { data: failedSum } = useQuery<any>({
    queryKey: ["server-failed-summary", id, range],
    queryFn: () => api(`/api/servers/${id}/failed-summary?range=${range}`),
    refetchInterval: 60_000,
    enabled: id > 0,
  });
  // why each process's APIs failed: asked only while the list is open
  const failPids = (failedSum?.by_process ?? []).slice(0, 10).map((r: any) => r.process_id).join(",");
  const { data: failWhy } = useQuery<Record<string, { text: string; at?: number | null }[]>>({
    queryKey: ["server-failed-why", id, range, failPids],
    queryFn: () => api(`/api/servers/${id}/failed-why?range=${range}&processes=${failPids}`),
    enabled: id > 0 && showFailed && !!failPids, refetchInterval: 120_000,
  });
  const [confirmDel, setConfirmDel] = useState(false);
  const del = useMutation({ mutationFn: () => api(`/api/servers/${id}`, { method: "DELETE", confirm: false }),
    onMutate: () => { qc.setQueriesData({ queryKey: ["servers"] }, (old: any) => Array.isArray(old) ? old.filter((x: any) => x.id !== id) : old); nav("/"); }, onSettled: () => qc.invalidateQueries() });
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

      <AiTop serverId={id} limit={4} />

      {/* Resource tiles */}
      <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-3">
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
        <button
          type="button"
          onClick={() => setShowFailed((v) => !v)}
          className={clsx("card p-4 text-left transition-colors hover:border-accent/60 cursor-pointer", showFailed && "border-accent", ((failedSum?.failed ?? 0) > 0 || failing > 0) && "border-crit/40")}
        >
          <div className="flex items-center">
            <span className="text-sm text-muted">Failed APIs ({range})</span>
            <span className={clsx("ml-auto text-2xl font-semibold tabular-nums", (failedSum?.failed ?? 0) > 0 ? "text-crit" : "text-good")}>
              {num(failedSum?.failed ?? 0)}
            </span>
          </div>
          <div className="mt-2 text-xs text-muted flex items-center gap-3">
            <span>4xx: <b className="text-ink tabular-nums">{num(failedSum?.err_4xx ?? 0)}</b></span>
            <span>5xx: <b className={clsx("tabular-nums", (failedSum?.err_5xx ?? 0) > 0 ? "text-crit" : "text-ink")}>{num(failedSum?.err_5xx ?? 0)}</b></span>
          </div>
          <div className="mt-3 text-xs text-muted flex items-center justify-between">
            <span>{failedSum?.by_process?.length ? `${failedSum.by_process.length} service${failedSum.by_process.length > 1 ? "s" : ""} with errors` : failing ? "" : "No failed requests"}{failing > 0 && <>{failedSum?.by_process?.length ? " · " : ""}<b className="text-ink">{failing} place{failing > 1 ? "s" : ""} failing</b></>}</span>
            <span className="text-accent">{showFailed ? "Hide" : "See why →"}</span>
          </div>
        </button>
      </div>

      {showFailed && (
        <div ref={failedBox} className="card p-4 space-y-3 border-accent/40 scroll-mt-20">
          <div className="flex items-center justify-between">
            <div className="text-sm font-semibold">Failed API requests</div>
            <div className="flex items-center gap-2">
              <button className="btn text-xs px-2 py-1" onClick={() => setDl(true)} title="Save this server's failed API requests and the alerts of the period as a text file">
                <Download size={12} /> Download .txt</button>
              {dl && <DownloadDialog title="Download failed API requests" path={`/api/servers/${id}/failed-requests.txt`}
                shown={failedSum?.from && failedSum?.to ? { from: failedSum.from, to: failedSum.to } : undefined}
                statuses={[{ id: "failed", label: "All failed" }, { id: "4xx", label: "4xx" }, { id: "5xx", label: "5xx" }]}
                what="Each failed request of the APIs logged on this server, with its time, API, method, URL, Apache's answer, time taken, size and client IP, plus the alerts raised for those APIs in the period."
                onClose={() => setDl(false)} />}
              <button className="btn text-xs px-2 py-1" onClick={() => setShowFailed(false)}><X size={12} /> Close</button>
            </div>
          </div>
          <FailGroups serverId={id} />
          <div className="text-xs text-muted">By service, last {range}</div>
          {!failedSum?.by_process?.length ? (
            <div className="text-xs text-muted py-3 text-center">No services have failed API requests in the last {range}.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr>
                    <th className="th">Service / Process</th>
                    <th className="th">Type</th>
                    <th className="th text-right">Total requests</th>
                    <th className="th text-right">4xx</th>
                    <th className="th text-right">5xx</th>
                    <th className="th text-right">Failed</th>
                  </tr>
                </thead>
                <tbody>
                  {failedSum.by_process.map((r: any) => (<Fragment key={r.process_id}>
                    <tr
                      onClick={() => nav(`/servers/${r.process_server_id ?? id}/processes/${r.process_id}?filter=failed&range=${range}`)}
                      className="hover:bg-panel2/70 cursor-pointer"
                    >
                      <td className="td font-medium text-accent hover:underline">{r.process_name}{r.process_server_id && r.process_server_id !== id && <span className="text-muted font-normal"> · on {r.process_server_name}</span>}</td>
                      <td className="td uppercase text-[10px] text-muted">{r.process_kind}</td>
                      <td className="td text-right tabular-nums">{num(r.total)}</td>
                      <td className="td text-right tabular-nums text-serious">{num(r.err_4xx)}</td>
                      <td className="td text-right tabular-nums text-crit">{num(r.err_5xx)}</td>
                      <td className="td text-right tabular-nums font-semibold text-crit">{num(r.failed)}</td>
                    </tr>
                    <tr>
                      <td colSpan={6} className="px-3 pb-2.5 pt-0 border-b border-line">
                        {!failWhy ? <span className="text-muted">Working out why…</span> : <>
                          {!failWhy[r.process_id]?.length ? <span className="text-muted">Nothing in common between these failures.</span>
                            : <ul className="space-y-0.5">{failWhy[r.process_id].map((w, i) => <li key={i} className="flex gap-2"><span className="text-muted tabular-nums shrink-0">{w.at ? dateTime(w.at) : "•"}</span><span className="[overflow-wrap:anywhere]">{w.text}</span></li>)}</ul>}
                          <button className="mt-1 text-accent hover:underline inline-flex items-center gap-1" onClick={() => askAi(`Why did the API calls of ${r.process_name} fail in the last ${range} (${num(r.err_4xx)} × 4xx, ${num(r.err_5xx)} × 5xx)? What do the failures have in common, and what should I check or fix?`, `/servers/${r.process_server_id ?? id}`)}>
                            <MessageCircleQuestion size={12} />Ask AI why</button>
                        </>}
                      </td>
                    </tr>
                  </Fragment>))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <div className="card p-4">
        <div className="flex items-center mb-2">
          <div className="font-semibold">Resource usage over time</div>
          <div className="ml-auto"><Segmented value={range} onChange={setRange} options={RANGES as any} /></div>
        </div>
        {metrics.length ? (
          <div className="grid md:grid-cols-2 gap-4">
            <div>
              <div className="text-xs text-muted mb-1">CPU %</div>
              <TimeChart
                height={210}
                unit="%"
                yScale="auto"
                series={[{ name: "CPU", data: metrics.map((p) => [p.t, p.cpu] as [number, number]), color: seriesColor(1), area: true }]}
                xMin={range === "1h" ? Date.now() - 3600_000 : mres?.from}
                xMax={range === "1h" ? Date.now() : mres?.to}
                onPick={setPoint}
              />
            </div>
            <div>
              <div className="text-xs text-muted mb-1">Memory (RAM %)</div>
              <TimeChart
                height={210}
                unit="%"
                yMax={100}
                yScale="tight"
                series={[{ name: "RAM", data: metrics.map((p) => [p.t, p.ram] as [number, number]), color: seriesColor(2), area: true }]}
                xMin={range === "1h" ? Date.now() - 3600_000 : mres?.from}
                xMax={range === "1h" ? Date.now() : mres?.to}
                onPick={setPoint}
              />
            </div>
          </div>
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
        {tab === "alerts" ? <ServerAlerts serverId={id} /> : <ProcessTable server={s} kind={tab} focus={focus && focus.kind === tab ? focus : null} />}
      </div>

      <ApacheTraffic serverId={id} />

      {point != null && <ServerPointModal serverId={id} t={point} bin={mres?.bin ?? 60000} onClose={() => setPoint(null)} />}
      {edit && <ServerForm server={s} onClose={() => { setEdit(false); qc.invalidateQueries({ queryKey: ["server", id] }); }} />}
      {ruleFor && (() => {
        const existing = limitFor(ruleFor).find((r) => r.scope_type === "server");
        return (
          <RuleForm
            rule={existing}
            preset={existing ? undefined : { metric: ruleFor, scope_type: "server", scope_id: id, threshold: limitFor(ruleFor)[0]?.threshold ?? 85, duration_sec: ruleFor === "disk" ? 0 : 60, severity: "warning" } as any}
            onClose={() => setRuleFor(null)}
          />
        );
      })()}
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

function ProcessTable({ server, kind, focus }: { server: Server; kind: "pm2" | "tmux" | "systemd"; focus?: { id: number; name: string } | null }) {
  const qc = useQueryClient();
  const [view, setView] = useState<"all" | "monitored" | "problems" | "hidden">(kind === "systemd" ? "monitored" : "all");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [view, q, kind]);
  // server-side pagination: 10 per page, the filter and search apply to the whole list
  const { data, isLoading } = useQuery<ProcPage>({
    queryKey: ["processes", server.id, kind, view, q, page],
    queryFn: () => api(`/api/servers/${server.id}/processes?kind=${kind}&view=${view}&q=${encodeURIComponent(q)}&page=${page}&pageSize=10`),
    refetchInterval: Math.max(15_000, server.interval_sec * 1000), placeholderData: keepPreviousData,
  });
  const [logs, setLogs] = useState<{ p: Proc; tab: "live" | "search" } | null>(null);
  const [expanded, setExpanded] = useState<number | null>(focus?.id ?? null);
  // a process opened from elsewhere: go to the page of the list that holds it (search box stays empty), expand it, scroll to it
  useEffect(() => {
    if (!focus) return;
    let cancelled = false;
    const v = kind === "systemd" ? "monitored" : "all";
    setView(v); setQ(""); setExpanded(focus.id);
    (async () => {
      const r: any = await api(`/api/servers/${server.id}/processes?kind=${kind}&view=${v}&page=1&pageSize=100`).catch(() => null);
      if (cancelled) return;
      const idx = (r?.rows ?? []).findIndex((x: any) => x.id === focus.id);
      if (idx >= 0) setTimeout(() => setPage(Math.floor(idx / 10) + 1), 0);   // after the filter reset above
      else setQ(focus.name);   // beyond the first 100: fall back to finding it by name
      setTimeout(() => document.getElementById(`proc-${focus.id}`)?.scrollIntoView({ block: "center", behavior: "smooth" }), 900);
    })();
    return () => { cancelled = true; };
  }, [focus?.id]); // eslint-disable-line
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
      <tr id={`proc-${p.id}`} className={clsx("hover:bg-panel2/60", ["failed", "missing"].includes(p.status) && p.monitored && "bg-crit/5")}>
        <td className="td"><button onClick={() => onExpand(p.id)} className="text-muted" title="Details and performance">{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</button></td>
        <td className="td">
          <div className="font-medium flex items-center gap-1.5">
            <Link to={`/servers/${p.server_id}/processes/${p.id}`} className="hover:text-accent hover:underline">{p.display_name}</Link>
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
        <td className="td text-center"><Toggle checked={p.monitored} disabled={!isAdmin() || p.hidden} onChange={(v) => onToggle(p.id, v)} title={p.paused ? "Monitored again once it runs" : p.hidden ? "Show it again to monitor it" : "Raise alerts for this process"} />
          {p.paused && <div className="text-[10px] text-muted whitespace-nowrap">until it runs</div>}</td>
        <td className="td text-right whitespace-nowrap">
          {p.hidden ? (isAdmin() && <button className="btn text-xs px-2 py-1" onClick={() => onHide(p.id, false)} title="Bring it back to the dashboard"><Eye size={12} />Show again</button>) : <>
            {p.status === "missing" ? (isAdmin() && <button className="btn text-xs px-2 py-1" onClick={() => onForget(p.id)}><X size={12} />Forget</button>) : <>
              <Link className="btn text-xs px-2 py-1 inline-flex items-center gap-1" to={`/servers/${p.server_id}/processes/${p.id}`}><FileText size={12} />{kind === "tmux" ? "Screen & Graphs" : "Logs & Graphs"}</Link>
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
  const [sel, setSel] = useState<{ from: number; to: number } | null>(null);
  const [fromS, setFromS] = useState(""), [toS, setToS] = useState("");
  const { data } = useQuery<{ from: number; to: number; bin: number; points: any[]; requests?: { t: number; total: number; failed: number }[]; has_api?: boolean }>({ queryKey: ["pmetrics", p.id, range], queryFn: () => api(`/api/processes/${p.id}/metrics?range=${range}`), enabled: kind !== "systemd" || p.monitored, refetchInterval: 60000, placeholderData: keepPreviousData });
  const reqs = data?.requests ?? [];
  // API requests on the graphs: a marker line per slot with requests (red when some failed) + a point on the CPU / memory line
  const marks = useMemo(() => reqs.map((r) => ({ t: r.t, color: r.failed ? "#dc3c3d" : "#0aac23" })), [reqs]);
  const reqAt = (t: number) => { const r = reqs.find((x) => x.t === t); return r ? `API requests: <b>${num(r.total)}</b>${r.failed ? ` · <span style="color:#dc3c3d">${num(r.failed)} failed</span>` : ""}` : ""; };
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
  const atReq = (key: "cpu" | "mem_mb") => pts.map((d) => [d.t, reqs.some((r) => r.t === d.t) ? d[key] : null] as [number, number | null]);
  const cpuSeries = useMemo(() => [{ name: "CPU", data: pts.map((d) => [d.t, d.cpu] as [number, number]), color: seriesColor(1) },
    ...(pts.some((d) => d.cpu_max != null) ? [{ name: "CPU peak", data: pts.map((d) => [d.t, d.cpu_max] as [number, number]), color: "#f18a59" }] : []),
    ...(reqs.length ? [{ name: "API requests", points: true, data: atReq("cpu"), color: "#0aac23" }] : [])], [pts, reqs]); // eslint-disable-line
  const memSeries = useMemo(() => [{ name: "Memory", data: pts.map((d) => [d.t, d.mem_mb] as [number, number]), color: seriesColor(2) },
    ...(reqs.length ? [{ name: "API requests", points: true, data: atReq("mem_mb"), color: "#0aac23" }] : [])], [pts, reqs]); // eslint-disable-line
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-muted">
        {kind === "pm2" && (
          <>
            <span>PID <b className="text-ink font-mono">{st.pid ?? "—"}</b></span>
            {st.node_version && <span>Node <b className="text-ink">{st.node_version}</b></span>}
            {st.exit_code != null && st.exit_code !== 0 && <span>Exit code <b className="text-serious">{st.exit_code}</b></span>}
          </>
        )}
        {kind === "systemd" && (
          <>
            <span>Main PID <b className="text-ink font-mono">{st.mainPid ?? "—"}</b></span>
            <span>State <b className="text-ink">{st.active} / {st.sub}</b></span>
          </>
        )}
        {kind === "tmux" && (
          <span>Attached <b className="text-ink">{st.attached ? "yes" : "no"}</b></span>
        )}
        {isAdmin() && (
          <div className="ml-auto flex items-center gap-1.5">
            <button className="btn text-xs px-2 py-0.5" onClick={() => setAlertFor("process_cpu")}><BellPlus size={12} />Alert on CPU</button>
            <button className="btn text-xs px-2 py-0.5" onClick={() => setAlertFor("process_mem")}><BellPlus size={12} />Alert on memory</button>
          </div>
        )}
      </div>
      {kind === "tmux" && st.processes?.length > 0 && (
        <table className="w-full text-xs"><thead><tr>{["PID", "Command", "State", "CPU", "Mem", "Running for"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{st.processes.map((x: any) => <tr key={x.pid}><td className="td font-mono">{x.pid}</td><td className="td font-mono truncate max-w-md" title={x.args}>{x.args || x.comm}</td><td className="td">{x.stat}</td><td className="td">{x.cpu}%</td><td className="td">{(x.rssKb / 1024).toFixed(0)} MB</td><td className="td">{duration(x.etimes)}</td></tr>)}</tbody></table>
      )}
      {kind !== "pm2" && !p.monitored && <div className="text-xs text-muted">Turn Monitor on to collect CPU and memory graphs.</div>}
      {(kind === "pm2" || p.monitored) && (
        <div>
          <div className="flex flex-wrap items-center gap-2 mb-2">
            <span className="text-xs font-medium inline-flex items-center gap-1"><LineChart size={13} />Performance</span>
            <div className="ml-auto"><Segmented value={range} onChange={setRange} options={RANGES as any} /></div>
          </div>
          {pts.length < 2 ? <div className="text-xs text-muted py-4">Collecting samples…</div> : (
            <div className="grid md:grid-cols-2 gap-3">
              <div><div className="text-[11px] text-muted">CPU %</div><TimeChart height={160} unit="%" series={cpuSeries} xMin={data?.from} xMax={data?.to} onPick={setPoint} onRange={(f, t) => setSel({ from: f, to: t })} marks={marks} tooltipExtra={reqAt} /></div>
              <div><div className="text-[11px] text-muted">Memory MB</div><TimeChart height={160} unit=" MB" series={memSeries} xMin={data?.from} xMax={data?.to} onPick={setPoint} onRange={(f, t) => setSel({ from: f, to: t })} marks={marks} tooltipExtra={reqAt} /></div>
            </div>
          )}
          {spikes.length > 0 && <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs"><span className="text-muted">Spikes:</span>
            {spikes.map((x) => <button key={`${x.label}${x.t}`} className="rounded-full border border-line px-2 py-0.5 hover:border-accent/60" onClick={() => setPoint(x.t)}><b className="text-serious">{x.label}</b> <span className="text-muted">{new Date(x.t).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" })}</span></button>)}
          </div>}
        </div>
      )}
      {point != null && <ProcPointModal processId={p.id} t={point} bin={data?.bin ?? 60000} onClose={() => setPoint(null)} />}
      {sel && <ProcPointModal processId={p.id} from={sel.from} to={sel.to} onClose={() => setSel(null)} />}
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
  const [grpOpen, setGrpOpen] = useState<string | null>(null);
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
                const isOpen = grpOpen === g.grp, can = g.grp !== "(other)";
                return (
                  <Fragment key={g.grp}>
                    <tr className={clsx(can && "cursor-pointer hover:bg-panel2/60", isOpen && "bg-panel2/60")} onClick={() => can && setGrpOpen(isOpen ? null : g.grp)} title={can ? "Who called it, and its failed calls" : undefined}>
                      <td className="td font-mono">{can && (isOpen ? <ChevronDown size={12} className="inline mr-1 text-muted" /> : <ChevronRight size={12} className="inline mr-1 text-muted" />)}{g.grp}
                        {api && <Link to={`/api-viz/${api.id}`} onClick={(e) => e.stopPropagation()} className="ml-2 text-[10px] rounded bg-accent/15 text-accent px-1.5 font-sans">API {api.name}</Link>}</td>
                      <CountCells r={g} /></tr>
                    {isOpen && <tr><td colSpan={COUNT_COLS.length + 1} className="p-0"><PathGroupDetail serverId={serverId} grp={g.grp} range={range} logs={data.logs} /></td></tr>}
                  </Fragment>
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
          <div className="border-t border-line pt-3"><ClientsTable base={`/api/servers/${serverId}`} range={range} /></div>
        </div>
      )}
    </div>
  );
}

/** Every failed request of the web server (all sites and URLs, also those no API owns), paged; a row opens its log line. */
/** One path group: every address that called it in the period (all calls counted), and its failed calls. */
function PathGroupDetail({ serverId, grp, range, logs }: { serverId: number; grp: string; range: string; logs: { id: number; path: string }[] }) {
  const [ip, setIp] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const { data } = useQuery<any>({ queryKey: ["path-group", serverId, grp, range], queryFn: () => api(`/api/servers/${serverId}/path-group?grp=${encodeURIComponent(grp)}&range=${range}`), refetchInterval: 60000, placeholderData: keepPreviousData });
  const rows: any[] = data?.callers ?? [];
  return (
    <div className="border-l-2 border-accent/50 bg-panel2/30 px-3 py-3 space-y-3">
      <div className="text-xs"><span className="font-medium">Who called {grp}</span>
        {data && <span className="text-muted"> · {num(data.ips ?? 0)} address{data.ips === 1 ? "" : "es"} · {num(data.total ?? 0)} calls · {num(data.failed ?? 0)} failed · last {range}</span>}</div>
      {!data ? <Spinner /> : !rows.length ? <div className="text-xs text-muted">No calls recorded by address in this period yet.</div> : <>
        <table className="w-full text-xs">
          <thead><tr>{["Address", "Calls", "Failed", "Last call", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{rows.slice((page - 1) * 10, page * 10).map((r) => (
            <tr key={r.ip} className={clsx(ip === r.ip && "bg-accent/10")}>
              <td className="td font-mono">{r.ip === "(other)" ? <span className="text-muted font-sans">other addresses</span> : r.ip}</td>
              <td className="td tabular-nums">{num(r.total)}</td>
              <td className="td tabular-nums" style={{ color: r.failed ? "#dc3c3d" : undefined }}>{num(r.failed)}</td>
              <td className="td whitespace-nowrap text-muted">{dateTime(r.last)}</td>
              <td className="td text-right">{r.failed > 0 && r.ip !== "(other)" && <button className="text-accent hover:underline" onClick={() => setIp(ip === r.ip ? null : r.ip)}>{ip === r.ip ? "All failed calls" : "Its failed calls"}</button>}</td>
            </tr>))}</tbody>
        </table>
        <Pager page={page} total={rows.length} onPage={setPage} noun="addresses" />
      </>}
      <AccessFailures key={`${grp}|${ip ?? ""}`} serverId={serverId} range={range} logs={logs} prefix={grp} ip={ip ?? undefined} title={ip ? `Failed calls to ${grp} from ${ip}` : `Failed calls to ${grp}`} />
    </div>
  );
}

function AccessFailures({ serverId, range, logs, prefix, ip, title }: { serverId: number; range: string; logs: { id: number; path: string }[]; prefix?: string; ip?: string; title?: string }) {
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
  if (prefix) p.set("prefix", prefix);
  if (ip) p.set("ip", ip);
  const { data } = useQuery<any>({ queryKey: ["access-failures", serverId, p.toString()], queryFn: () => api(`/api/servers/${serverId}/access-failures?${p}`), placeholderData: keepPreviousData, refetchInterval: 60000 });
  return (
    <div className="border-t border-line pt-3">
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <span className="text-sm font-medium">{title ?? "Failed requests"}</span>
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
      <div className="text-sm font-medium mb-1">Response time</div>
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

/** How the process was started — the exact command, folder and user — and every change of it. */
function LaunchInfo({ p, kind }: { p: Proc; kind: string }) {
  const { data = [] } = useQuery<{ ts: number; cmd: string; cwd: string; user: string }[]>({ queryKey: ["launches", p.id], queryFn: () => api(`/api/processes/${p.id}/launches`), refetchInterval: 120000 });
  const [all, setAll] = useState(false);
  const cur = data[0];
  if (!cur) return <div className="text-xs text-muted">Start command: not seen yet ({kind === "systemd" ? "read from the unit's ExecStart" : kind === "pm2" ? "read from PM2" : "read from the program in the pane"} on the next refresh).</div>;
  return (
    <div className="rounded-lg border border-line p-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">Started with</span>
        <code className="font-mono bg-panel2 rounded px-1.5 py-0.5 break-all">{cur.cmd}</code>
        {cur.cwd && <span className="text-muted">in <code className="font-mono">{cur.cwd}</code></span>}
        {cur.user && <span className="text-muted">as {cur.user}</span>}
        <span className="text-muted">· since {dateTime(cur.ts)}</span>
        {data.length > 1 && <button className="text-accent hover:underline ml-auto" onClick={() => setAll(!all)}>{all ? "Hide" : `${data.length - 1} earlier start command${data.length > 2 ? "s" : ""}`}</button>}
      </div>
      {all && <table className="w-full mt-2"><tbody>{data.slice(1).map((l) => (
        <tr key={l.ts}><td className="td whitespace-nowrap text-muted">until {dateTime(l.ts)}</td><td className="td font-mono break-all">{l.cmd}</td><td className="td font-mono text-muted">{l.cwd}</td></tr>))}</tbody></table>}
    </div>
  );
}

/** Apache reverse proxies that point at this PM2 app / tmux pane's ports; checked routes can be added to API Visualization (off by default). */
function ProxyMappings({ p }: { p: Proc }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  // each route brings its own logs: its site's CustomLog (else Apache's default access log), its ErrorLog and the app's PM2 logs
  const { data, isFetching, error, refetch } = useQuery<any>({
    queryKey: ["proxy-mappings", p.id], queryFn: () => api(`/api/servers/${p.server_id}/proxy-mappings?processId=${p.id}`),
    enabled: open, retry: false,
  });
  const accessOf = (r: any): string | undefined => (r.logs ?? []).find((l: any) => l.type === "access")?.path;
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [addToViz, setAddToViz] = useState(false);   // off by default
  const [msg, setMsg] = useState<string | null>(null);
  const keyOf = (r: any) => `${r.vhost}|${r.path_regex}|${r.port}`;
  const proxies: any[] = data?.proxies ?? [];
  useEffect(() => { setChecked(new Set(proxies.filter((r) => !r.configured).map(keyOf))); }, [data]); // eslint-disable-line
  const catchAll = (r: any) => (["^/", "^/.*", "^/(.*)$", "^/(.*)"].includes(r.path_regex) && !r.api_vhost) || !accessOf(r);
  const add = async () => {
    setMsg(null);
    const todo = proxies.filter((r) => checked.has(keyOf(r)) && !r.configured && !catchAll(r));
    if (!todo.length) return;
    try {
      for (const r of todo) {
        await api("/api/omn-services", { method: "POST", confirm: false, body: {
          name: `${r.vhost || "server"} ${r.path}`.slice(0, 80), kind: "custom", icon: "activity", server_id: p.server_id, process_id: p.id,
          log_files: r.logs, path_regex: r.path_regex, vhost: r.api_vhost ?? "", empty_200_bytes: 0, latency_unit: "us", enabled: true, sort_order: 0,
        } });
      }
      setMsg(`${todo.length} API${todo.length > 1 ? "s" : ""} added to API Visualization.`);
      setAddToViz(false);   // back off: adding again needs a deliberate switch
      await qc.invalidateQueries();
      refetch();
    } catch (e: any) { if (!e?.cancelled) setMsg(String(e?.message ?? e)); }
  };
  return (
    <div className="rounded-lg border border-line p-2.5 text-xs">
      <button className="font-medium inline-flex items-center gap-1" onClick={() => setOpen(!open)}>{open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}Reverse proxies to this {p.kind === "tmux" ? "pane" : "app"}</button>
      {open && <div className="mt-2 space-y-2">
        {isFetching ? <Spinner /> : error ? <div className="text-crit">{String((error as any).message)}</div> : data && <>
          <div><span className="text-muted">Listening ports:</span> {data.ports.length ? data.ports.map((x: number) => <code key={x} className="font-mono bg-panel2 rounded px-1 mr-1">{x}</code>) : "none found"}</div>
          {!proxies.length ? <div className="text-muted">No Apache ProxyPass / ProxyPassMatch route points at {data.ports.length ? "these ports" : "this process"}.</div> : <>
            <table className="w-full"><thead><tr>{["", "Site (ServerName)", "Path", "Forwards to", "Access log", "Configured in", "API Visualization"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody>{proxies.map((r) => {
                const k = keyOf(r), dis = !!r.configured || catchAll(r);
                return (
                  <tr key={k}>
                    <td className="td"><input type="checkbox" disabled={dis} checked={!dis && checked.has(k)} onChange={(e) => { const n = new Set(checked); if (e.target.checked) n.add(k); else n.delete(k); setChecked(n); }} /></td>
                    <td className="td font-mono">{r.vhost || <span className="text-muted">(main server)</span>}</td>
                    <td className="td font-mono">{r.path} <span className="text-muted">→ {r.path_regex}</span></td>
                    <td className="td font-mono">{r.target}</td>
                    <td className="td font-mono text-muted break-all">{accessOf(r) ?? "—"}</td>
                    <td className="td font-mono text-muted">{String(r.file).split("/").pop()}:{r.line}</td>
                    <td className="td">{r.configured ? <Link className="text-accent hover:underline" to={`/api-viz/${r.configured.id}`}>{r.configured.name}</Link>
                      : !accessOf(r) ? <span className="text-muted">no access log</span> : catchAll(r) ? <span className="text-muted">whole site — set a vhost in the log format to separate it</span> : <span className="text-muted">not added</span>}</td>
                  </tr>
                );
              })}</tbody></table>
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-1.5"><Toggle checked={addToViz} onChange={setAddToViz} />Add the checked routes to API Visualization</label>
              {addToViz && <button className="btn-primary text-xs py-1" disabled={!proxies.some((r) => checked.has(keyOf(r)) && !r.configured && !catchAll(r))} onClick={add}>Add {proxies.filter((r) => checked.has(keyOf(r)) && !r.configured && !catchAll(r)).length} API(s)</button>}
              {msg && <span className={msg.includes("added") ? "text-good" : "text-crit"}>{msg}</span>}
            </div>
          </>}
        </>}
      </div>}
    </div>
  );
}
