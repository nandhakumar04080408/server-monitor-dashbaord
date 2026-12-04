import { useState, useMemo } from "react";
import { useParams, Link } from "react-router-dom";
import { useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import clsx from "clsx";
import { ArrowLeft, BellPlus, Pencil, Columns2, Boxes, TerminalSquare, X, AlertTriangle, Clock, Search as SearchIcon, MousePointerClick, RefreshCw, DatabaseZap } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import type { OmnService, Paged } from "../lib/types";
import { Segmented, Spinner, Empty, ProcStatus } from "../components/ui";
import { TimeChart, seriesColor } from "../components/Chart";
import { RuleForm, ServiceForm } from "../components/forms";
import { Pager } from "../components/Pager";
import { ClientsTable } from "../components/clients";
import { LogSearch, LogTypeBadge } from "../components/LogSearch";
import { IntervalModal, RequestsModal, RequestsTable, type Summary } from "../components/drill";
import { ms, num, ago, slot } from "../lib/format";

type Range = "1h" | "6h" | "24h" | "3d" | "7d";
const RANGES = [{ id: "1h", label: "1h" }, { id: "6h", label: "6h" }, { id: "24h", label: "24h" }, { id: "3d", label: "3d" }, { id: "7d", label: "7d" }] as { id: Range; label: string }[];
// status colours of every stacked bar: 2xx / 3xx green (bottom), 4xx yellow, 5xx red (top)
const RED = "#dc3c3d", ORANGE = "#fbb315", GREY = "#9c9c9c";
const tz = -new Date().getTimezoneOffset();

interface Stats { from: number; to: number; bin: number; summary: Summary; points: any[] }

export default function ServiceDetail() {
  const id = Number(useParams().id);
  const [range, setRange] = useState<Range>("6h");
  const [endpoint, setEndpoint] = useState<string | null>(null);
  const [epPage, setEpPage] = useState(1);
  const [epSort, setEpSort] = useState("total");
  const [epQ, setEpQ] = useState("");
  const [rule, setRule] = useState<string | null>(null);
  const [edit, setEdit] = useState(false);
  const [interval, setInterval_] = useState<{ from: number; to: number; title?: string } | null>(null);
  const [tile, setTile] = useState<{ status: string; title: string } | null>(null);
  const qc = useQueryClient();
  const { data: services = [] } = useQuery<OmnService[]>({ queryKey: ["omn-services"], queryFn: () => api("/api/omn-services") });
  // how often this page fetches the API's data: the API's own setting (Edit → "Refresh data every"), or chosen here
  const [every, setEvery] = useState("auto");
  const svcCfg = services.find((s) => s.id === id);
  const refreshMs: number | false = every === "off" ? false : every === "auto" ? Math.max(5, svcCfg?.refresh_sec ?? 15) * 1000 : Number(every) * 1000;
  const [busy, setBusy] = useState<"" | "refresh" | "rebuild">("");
  const [refreshErr, setRefreshErr] = useState<string | null>(null);
  // auto-refresh keeps the selected range: the window always ends "now"
  const { data: stats, dataUpdatedAt } = useQuery<Stats>({ queryKey: ["svc-stats", id, range], queryFn: () => api(`/api/omn-services/${id}/stats?range=${range}`), refetchInterval: refreshMs, placeholderData: keepPreviousData });
  /** Every query of this API page (charts, tiles, endpoints, requests, clients, peak hours). */
  const mine = (k: readonly unknown[]) => (typeof k[0] === "string" && k[0].startsWith("svc-") && k[1] === id) || (k[0] === "clients" && k[1] === `/api/omn-services/${id}`)
    || (k[0] === "client" && k[1] === `/api/omn-services/${id}`) || k[0] === "omn-services" || k[0] === "omn-summary";
  /** Hard refresh: the server writes what it has read from the log so far, then every number on the page is fetched again. */
  const hardRefresh = async (rebuild = false) => {
    setBusy(rebuild ? "rebuild" : "refresh"); setRefreshErr(null);
    try {
      await api(`/api/omn-services/${id}/refresh`, { body: { rebuild }, confirm: rebuild
        ? `Delete all data collected for ${svcCfg?.name ?? "this API"} and read it again from its log files? The charts are empty for a moment while the log is read.`
        : false });
      await qc.invalidateQueries({ predicate: (q) => mine(q.queryKey) });
    } catch (e: any) { if (!e?.cancelled) setRefreshErr(String(e?.message ?? e)); }
    finally { setBusy(""); }
  };
  const { data: endpoints } = useQuery<Paged<any>>({
    queryKey: ["svc-endpoints", id, range, epPage, epSort, epQ], queryFn: () => api(`/api/omn-services/${id}/endpoints?range=${range}&page=${epPage}&pageSize=10&sort=${epSort}&q=${encodeURIComponent(epQ)}`),
    refetchInterval: refreshMs, placeholderData: keepPreviousData,
  });
  const { data: epSeries } = useQuery<{ from: number; to: number; bin: number; points: any[] }>({
    queryKey: ["svc-ep-series", id, range, endpoint], queryFn: () => api(`/api/omn-services/${id}/endpoint-series?range=${range}&endpoint=${encodeURIComponent(endpoint!)}`),
    enabled: !!endpoint, refetchInterval: refreshMs, placeholderData: keepPreviousData,
  });
  const { data: peaks } = useQuery<any>({ queryKey: ["svc-peaks", id, range], queryFn: () => api(`/api/omn-services/${id}/peak-hours?range=${range}&tz=${tz}`), refetchInterval: refreshMs === false ? false : Math.max(refreshMs, 60000), placeholderData: keepPreviousData });
  const svc = services.find((s) => s.id === id);
  const pts = stats?.points ?? [];
  const charts = useMemo(() => ({
    // counts are bars (one per time slot, stacked: the bar height is the slot's total); response time is lines
    failed: [
      { name: "4xx", type: "bar" as const, stack: "f", data: pts.map((s) => [s.t, s.err_4xx] as [number, number]), color: ORANGE },
      { name: "5xx", type: "bar" as const, stack: "f", data: pts.map((s) => [s.t, s.err_5xx] as [number, number]), color: RED },
      ...(pts.some((s) => s.empty_200) ? [{ name: "Empty 200", type: "bar" as const, stack: "f", data: pts.map((s) => [s.t, s.empty_200] as [number, number]), color: GREY }] : []),
    ],
    traffic: [
      { name: "2xx / 3xx", type: "bar" as const, stack: "t", data: pts.map((s) => [s.t, s.ok] as [number, number]), color: "#0aac23" },
      { name: "4xx", type: "bar" as const, stack: "t", data: pts.map((s) => [s.t, s.err_4xx] as [number, number]), color: ORANGE },
      { name: "5xx", type: "bar" as const, stack: "t", data: pts.map((s) => [s.t, s.err_5xx] as [number, number]), color: RED },
      ...(pts.some((s) => s.empty_200) ? [{ name: "Empty 200", type: "bar" as const, stack: "t", data: pts.map((s) => [s.t, s.empty_200] as [number, number]), color: GREY }] : []),
    ],
    endpoint: [
      { name: "2xx / 3xx", type: "bar" as const, stack: "e", data: (epSeries?.points ?? []).map((s) => [s.t, s.ok] as [number, number]), color: "#0aac23" },
      { name: "4xx", type: "bar" as const, stack: "e", data: (epSeries?.points ?? []).map((s) => [s.t, s.err_4xx] as [number, number]), color: ORANGE },
      { name: "5xx", type: "bar" as const, stack: "e", data: (epSeries?.points ?? []).map((s) => [s.t, s.err_5xx] as [number, number]), color: RED },
    ],
  }), [pts, epSeries]);
  if (!svc || !stats) return <Spinner />;

  const S = stats.summary;
  const bin = stats.bin;
  const pick = (t: number) => setInterval_({ from: t, to: t + bin });
  const PI = svc.process_kind === "tmux" ? TerminalSquare : Boxes;
  const hasTraffic = pts.some((p) => p.total > 0) || S.total > 0;
  const catchAll = (svc.path_regex === "^/" || svc.path_regex === "^/.*" || svc.path_regex === ".*") && !svc.vhost;
  const success = S.success_rate;

  return (
    <div className="space-y-5">
      <div>
        <Link to="/api-viz" className="text-xs text-muted hover:text-ink inline-flex items-center gap-1 mb-2"><ArrowLeft size={13} />API Visualization</Link>
        <div className="flex flex-wrap items-center gap-2">
          <div>
            <h1 className="text-2xl font-semibold">{svc.name}{svc.product_name && <span className="ml-2 text-sm font-normal text-muted">{svc.product_name}</span>}</h1>
            <div className="text-xs text-muted flex flex-wrap items-center gap-x-3 gap-y-1 mt-1">
              {svc.server_id && <Link className="hover:text-ink" to={`/servers/${svc.server_id}`}>{svc.server_name}</Link>}
              {svc.process_name ? <span className="inline-flex items-center gap-1"><PI size={12} />{svc.process_name}<ProcStatus status={svc.process_status ?? "unknown"} /></span> : <span>not mapped to a process</span>}
              <span>endpoints <code className="bg-panel2 rounded px-1">{svc.path_regex}</code></span>
              {svc.vhost && <span>host <code className="bg-panel2 rounded px-1">{svc.vhost}</code></span>}
            </div>
            <div className="flex flex-wrap gap-1.5 mt-1.5">{(svc.log_files ?? []).map((f) => <span key={f.path} className="inline-flex items-center gap-1 text-[11px] font-mono rounded border border-line px-1.5 py-0.5"><LogTypeBadge type={f.type} />{f.path}</span>)}</div>
          </div>
          <div className="ml-auto flex flex-wrap gap-2 items-center">
            <Segmented value={range} onChange={(r) => { setRange(r); setEpPage(1); }} options={RANGES} />
            <select className="input py-1.5 w-auto text-xs" value={every} onChange={(e) => setEvery(e.target.value)} title="How often this page fetches new data">
              <option value="auto">Refresh: every {svc.refresh_sec ?? 15}s (API setting)</option>
              <option value="10">Refresh: every 10s</option><option value="30">Refresh: every 30s</option>
              <option value="60">Refresh: every 1 min</option><option value="300">Refresh: every 5 min</option><option value="off">Refresh: off</option>
            </select>
            <button className="btn" disabled={!!busy} onClick={() => hardRefresh(false)} title="Write what the server has read from the log so far and fetch everything on this page again now">
              <RefreshCw size={14} className={busy === "refresh" ? "animate-spin" : ""} />Hard refresh</button>
            {isAdmin() && <button className="btn" disabled={!!busy} onClick={() => hardRefresh(true)} title="Delete this API's collected data and read it again from its log files">
              <DatabaseZap size={14} className={busy === "rebuild" ? "animate-pulse" : ""} />Re-read log</button>}
            <Link className="btn" to={`/api-viz/${id}/compare`}><Columns2 size={14} />Compare logs</Link>
            {isAdmin() && <><button className="btn" onClick={() => setRule("failed_requests")}><BellPlus size={14} />Alert</button><button className="btn" onClick={() => setEdit(true)}><Pencil size={14} />Edit</button></>}
          </div>
        </div>
        <LogHealth svc={svc} />
        {catchAll && (
          <div className="mt-3 text-xs rounded-lg bg-serious/10 text-serious px-3 py-2 inline-flex items-center gap-2"><AlertTriangle size={13} />
            This API counts every request of its access log{svc.shares_log ? ", which other APIs also use" : ""}. Set its endpoint prefix (Edit → Endpoints) so other endpoints and sites are not counted as this API.
          </div>
        )}
      </div>

      {refreshErr && <div className="text-sm text-crit">{refreshErr}</div>}
      <div className="text-[11px] text-muted -mb-3 inline-flex items-center gap-1"><Clock size={11} />{new Date(stats.from).toLocaleString()} → now · updated {new Date(dataUpdatedAt).toLocaleTimeString()}{refreshMs === false ? " · auto-refresh off" : ` · every ${refreshMs / 1000}s`} · click any number or chart point for the requests behind it</div>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Tile k="Requests" v={num(S.total)} sub={`${num(S.ok)} ok · ${num(S.failed)} failed`} onClick={() => setTile({ status: "all", title: `All requests · last ${range}` })} />
        <Tile k="Successful" v={success == null ? "—" : `${success.toFixed(1)}%`} sub={`${num(S.ok)} requests`} color={success == null ? undefined : success >= 99 ? "#0aac23" : success >= 95 ? "#fbb315" : RED} onClick={() => setTile({ status: "ok", title: `Successful requests · last ${range}` })} />
        <Tile k="Failed calls" v={num(S.failed)} sub={`${num(S.err_4xx)} 4xx · ${num(S.err_5xx)} 5xx${S.empty_200 ? ` · ${num(S.empty_200)} empty` : ""}`} color={S.failed ? RED : undefined} onClick={() => setTile({ status: "failed", title: `Failed calls · last ${range}` })} />
        <Tile k="Average response" v={ms(S.avg_ms)} sub={S.timed ? `${num(S.timed)} timed requests` : "no response time in the log"} />
      </div>

      {!hasTraffic ? <div className="card"><Empty title={`No requests for this API in the last ${range}`}>{catchAll ? "" : `Only requests matching ${svc.path_regex}${svc.vhost ? ` on ${svc.vhost}` : ""} are counted.`}</Empty></div> : <>
        <div className="card p-4">
          <div className="flex items-center mb-1"><div className="font-semibold">Failed calls <span className="text-xs text-muted font-normal">per {slot(bin)}</span></div><span className="ml-auto text-[11px] text-muted inline-flex items-center gap-1"><MousePointerClick size={12} />click a point for its requests</span></div>
          <TimeChart stackTotal height={240} valueFormat={countFmt} series={charts.failed} xMin={stats.from} xMax={stats.to} onPick={pick} />
        </div>
        <div className="card p-4"><div className="font-semibold mb-1">Traffic <span className="text-xs text-muted font-normal">requests per {slot(bin)} — 2xx / 3xx, 4xx, 5xx stacked · click a bar for its requests</span></div>
          <TimeChart stackTotal valueFormat={countFmt} series={charts.traffic} xMin={stats.from} xMax={stats.to} onPick={pick} /></div>
        <Latency id={id} range={range} refreshMs={refreshMs} onPick={pick} files={(svc.log_files ?? []).filter((f) => f.type === "access").map((f) => f.path)}
          label={svc.path_regex.replace(/^\^/, "").replace(/[$]$/, "") || svc.name} />
      </>}

      <div className="card">
        <div className="px-4 py-3 border-b border-line flex flex-wrap items-center gap-2">
          <div className="font-semibold">Endpoints</div><span className="text-xs text-muted">{num(endpoints?.total)} in the last {range}</span>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <Segmented value={epSort} onChange={(v) => { setEpSort(v); setEpPage(1); }} options={[{ id: "total", label: "Busiest" }, { id: "failed", label: "Most failures" }, { id: "slow", label: "Slowest" }]} />
            <div className="relative"><SearchIcon size={13} className="absolute left-2.5 top-2.5 text-muted" /><input className="input pl-7 py-1.5 w-48" placeholder="Find endpoint…" value={epQ} onChange={(e) => { setEpQ(e.target.value); setEpPage(1); }} /></div>
            {endpoint && <button className="btn text-xs" onClick={() => setEndpoint(null)}><X size={12} />Clear selection</button>}
          </div>
        </div>
        {!endpoints?.rows.length ? <div className="text-sm text-muted px-4 py-4">No endpoint traffic in this period.</div> : (
          <div className="overflow-x-auto"><table className="w-full">
            <thead><tr>{["Endpoint", "Requests", "Successful", "Failed", "5xx", "4xx", "Average", "Slowest", "Last"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{endpoints.rows.map((e) => (
              <tr key={e.endpoint} onClick={() => setEndpoint(endpoint === e.endpoint ? null : e.endpoint)} className={clsx("cursor-pointer hover:bg-panel2/60", endpoint === e.endpoint && "bg-accent/10")}>
                <td className="td font-mono text-xs break-all">{e.endpoint}</td>
                <td className="td tabular-nums">{num(e.total)}</td><td className="td tabular-nums">{num(e.ok)}</td>
                <td className={clsx("td tabular-nums", e.failed && "text-crit font-medium")}>{num(e.failed)}</td>
                <td className="td tabular-nums">{num(e.err_5xx)}</td><td className="td tabular-nums">{num(e.err_4xx)}</td>
                <td className="td text-xs">{ms(e.avg_ms)}</td><td className="td text-xs">{ms(e.max_ms)}</td><td className="td text-xs text-muted">{ago(e.last_ms)}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
        <Pager page={endpoints?.page ?? 1} total={endpoints?.total ?? 0} onPage={setEpPage} noun="endpoints" />
        {endpoint && epSeries && (
          <div className="p-4 border-t border-line space-y-3">
            <div className="text-sm font-medium font-mono break-all">{endpoint}</div>
            <TimeChart stackTotal height={200} valueFormat={countFmt} series={charts.endpoint} xMin={epSeries.from} xMax={epSeries.to} onPick={pick} />
            <RequestsTable key={endpoint} serviceId={id} range={range} endpoint={endpoint} lockEndpoint />
          </div>
        )}
      </div>

      <div className="card p-4"><ClientsTable base={`/api/omn-services/${id}`} range={range} title="Clients of this API" hint="only requests to this API's endpoints — click an IP for what it asked and got back" /></div>

      <PeakHours peaks={peaks} range={range} onPick={(h, ep) => setInterval_({ from: h.hour_start, to: h.hour_end, title: `${ep ? `${ep} · ` : ""}${hourLabel(h.hour_start)} — ${num(h.total)} requests` })} />

      <div className="card">
        <div className="px-4 py-3 border-b border-line font-semibold">Requests <span className="text-xs text-muted font-normal">last {range} · newest first · click one for its access-log line</span></div>
        <div className="p-4 pt-3"><RequestsTable key={range} serviceId={id} range={range} /></div>
      </div>

      <div className="card p-4">
        <div className="font-semibold mb-2">Search this API's logs</div>
        <LogSearch source={{ serviceId: id }} files={svc.log_files ?? []} apiScoped />
      </div>

      {interval && <IntervalModal serviceId={id} from={interval.from} to={interval.to} title={interval.title} onClose={() => setInterval_(null)} />}
      {tile && <RequestsModal serviceId={id} range={range} status={tile.status} title={tile.title} onClose={() => setTile(null)} />}
      {rule && <RuleForm preset={{ metric: rule, scope_type: "service", scope_id: id, threshold: 20, duration_sec: 0 } as any} onClose={() => setRule(null)} />}
      {edit && <ServiceForm service={svc} onClose={() => setEdit(false)} />}
    </div>
  );
}

const hourLabel = (t: number) => {
  const a = new Date(t), b = new Date(t + 3600e3), f = (d: Date) => d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  return `${a.toLocaleDateString(undefined, { month: "short", day: "2-digit" })} ${f(a)}–${f(b)}`;
};

function PeakHours({ peaks, range, onPick }: { peaks: any; range: string; onPick: (h: any, endpoint?: string) => void }) {
  const [tab, setTab] = useState<"hours" | "endpoints">("hours");
  const [page, setPage] = useState(1);
  const list: any[] = (tab === "hours" ? peaks?.hours : peaks?.endpoints) ?? [];
  const rows = list.slice((page - 1) * 10, page * 10);
  const top = peaks?.hours?.[0];
  return (
    <div className="card">
      <div className="px-4 py-3 border-b border-line flex flex-wrap items-center gap-2">
        <div className="font-semibold">Peak hours</div>
        {top && <span className="text-xs text-muted">busiest: <b className="text-ink">{hourLabel(top.hour_start)} — {num(top.total)} requests</b></span>}
        <div className="ml-auto"><Segmented value={tab} onChange={(t) => { setTab(t); setPage(1); }} options={[{ id: "hours", label: "Busiest hours" }, { id: "endpoints", label: "Per endpoint" }]} /></div>
      </div>
      {!list.length ? <div className="text-sm text-muted px-4 py-4">No requests in the last {range}.</div> : (
        <div className="overflow-x-auto"><table className="w-full">
          <thead><tr>{[...(tab === "endpoints" ? ["Endpoint"] : []), "Hour", "Requests", "Avg / min", "Max / min", "Successful", "Failed", "Average", "Slowest"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{rows.map((h) => (
            <tr key={`${h.endpoint ?? ""}${h.hour_start}`} className="hover:bg-panel2/60 cursor-pointer" onClick={() => onPick(h, h.endpoint)} title="Open the requests of this hour">
              {tab === "endpoints" && <td className="td font-mono text-xs break-all">{h.endpoint}<div className="text-[10px] text-muted font-sans">{num(h.range_total)} in the last {range}</div></td>}
              <td className="td text-xs whitespace-nowrap font-medium">{hourLabel(h.hour_start)}</td>
              <td className="td tabular-nums font-medium">{num(h.total)}</td><td className="td tabular-nums">{h.avg_rpm}</td><td className="td tabular-nums">{num(h.max_rpm)}</td>
              <td className="td tabular-nums">{num(h.ok)}</td><td className={clsx("td tabular-nums", h.failed && "text-crit")}>{num(h.failed)}</td>
              <td className="td text-xs">{ms(h.avg_ms)}</td><td className="td text-xs">{ms(h.max_ms)}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      {list.length > 0 && <Pager page={page} total={list.length} onPage={setPage} noun={tab === "hours" ? "hours" : "endpoints"} />}
    </div>
  );
}

const msFmt = (v: number) => ms(v);
// counts are whole numbers: no repeated "1 1 1 0 0" axis labels on small values
const countFmt = (v: number) => (Number.isInteger(v) ? num(v) : "");
const Tile = ({ k, v, sub, color, onClick }: { k: React.ReactNode; v: string; sub?: string; color?: string; onClick?: () => void }) => (
  <button disabled={!onClick} onClick={onClick} className={clsx("card p-4 text-left", onClick && "hover:border-accent/60 transition")}>
    <div className="text-xs text-muted">{k}</div><div className="text-xl font-semibold mt-1 tabular-nums" style={{ color }}>{v}</div>{sub && <div className="text-[11px] text-muted mt-0.5 line-clamp-2">{sub}</div>}
  </button>
);

const LAT_COLORS = ["#257de0", "#7c5cff", "#e86f2d", "#00a3bf", "#c2478f", "#d4a72c", "#5b8c5a", "#9c9c9c"];
/** Response time: the slowest request of each endpoint per time slot (lines), and when each endpoint's slowest request happened —
 *  with how many requests that endpoint, this API and the whole web server handled in that minute. */
function Latency({ id, range, refreshMs, onPick, files, label }: { id: number; range: string; refreshMs: number | false; onPick: (t: number) => void; files: string[]; label: string }) {
  const logs = files.length ? files.join(", ") : "the access log";
  // one line for the whole API by default; one per endpoint on demand
  const [per, setPer] = useState<"api" | "endpoint">("api");
  const { data } = useQuery<any>({ queryKey: ["svc-latency", id, range], queryFn: () => api(`/api/omn-services/${id}/latency?range=${range}`), refetchInterval: refreshMs, placeholderData: keepPreviousData });
  const series = useMemo(() => per === "api"
    ? [{ name: label, data: (data?.api_points ?? []).map((p: any) => [p.t, p.max_ms] as [number, number | null]), color: LAT_COLORS[0] }]
    : (data?.endpoints ?? []).map((e: any, i: number) => ({ name: e.endpoint, data: e.points.map((p: any) => [p.t, p.max_ms] as [number, number | null]), color: LAT_COLORS[i % LAT_COLORS.length] })), [data, per, label]);
  // whole API: its slowest moments, with the API's and the whole server's requests in that slot
  const slowest = useMemo(() => (data?.api_points ?? []).filter((p: any) => p.max_ms != null).sort((a: any, b: any) => b.max_ms - a.max_ms).slice(0, 8)
    .map((p: any) => ({ ...p, server: (data?.server_points ?? []).find((x: any) => x.t === p.t)?.total ?? 0 })), [data]);
  const extra = (t: number) => {
    if (!data) return "";
    const eps = per === "api" ? [] : data.endpoints.map((e: any) => ({ n: e.endpoint, c: e.points.find((p: any) => p.t === t)?.total ?? 0 })).filter((x: any) => x.c > 0);
    const api_ = data.api_points.find((p: any) => p.t === t)?.total ?? 0, srv = data.server_points.find((p: any) => p.t === t)?.total ?? 0;
    return (eps.length ? eps.map((x: any) => `${x.n}: <b>${num(x.c)}</b> requests`).join("<br/>") + "<br/>" : "") + `This API: <b>${num(api_)}</b> · whole server: <b>${num(srv)}</b> requests`;
  };
  return (
    <div className="card p-4">
      <div className="flex flex-wrap items-center gap-2 mb-1">
        <span className="font-semibold">Response time</span>
        <span className="text-xs text-muted">slowest request {per === "api" ? "of the API" : "per endpoint"}, per {data ? slot(data.bin) : "slot"} — slots without a timed request are bridged by the line</span>
        <div className="ml-auto"><Segmented value={per} onChange={setPer} options={[{ id: "api", label: `Whole API (${label})` }, { id: "endpoint", label: "Per endpoint" }]} /></div>
      </div>
      {!data ? <Spinner /> : !data.timed ? <Empty title="No response times yet">None of the lines read from {logs} end with a response time. Apache adds it with <code>%D</code> as the last field of the LogFormat (e.g. <code>{'LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\" %D"'}</code>) — and the API must read the file that CustomLog writes with that format (Edit API → Log files).</Empty> : <>
        <TimeChart dots connect unit=" ms" valueFormat={msFmt} series={series} xMin={data.from} xMax={data.to} onPick={onPick} tooltipExtra={extra} />
        {per === "api" ? (
          <div className="overflow-x-auto mt-3"><table className="w-full text-xs">
            <thead><tr>{["Slowest moments", "Slowest request", "Requests to this API then", "Requests to the whole server then"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{slowest.map((p: any) => (
              <tr key={p.t} className="hover:bg-panel2/60 cursor-pointer" onClick={() => onPick(p.t)} title="Open the requests of that slot">
                <td className="td whitespace-nowrap">{new Date(p.t).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" })}</td>
                <td className="td font-semibold">{ms(p.max_ms)}</td><td className="td tabular-nums">{num(p.total)}</td><td className="td tabular-nums">{num(p.server)}</td>
              </tr>))}</tbody>
          </table></div>
        ) : <div className="overflow-x-auto mt-3"><table className="w-full text-xs">
          <thead><tr>{["Endpoint", "Slowest request", "When", "Requests to this endpoint then", "Requests to this API then", "Requests to the whole server then"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data.endpoints.map((e: any, i: number) => (
            <tr key={e.endpoint} className="hover:bg-panel2/60 cursor-pointer" onClick={() => e.peak && onPick(e.peak.t)} title="Open the requests of that minute">
              <td className="td font-mono whitespace-nowrap"><span className="inline-block h-2 w-2 rounded-full mr-1.5" style={{ background: LAT_COLORS[i % LAT_COLORS.length] }} />{e.endpoint}</td>
              <td className="td font-semibold">{ms(e.max_ms)}</td>
              <td className="td whitespace-nowrap">{e.peak ? new Date(e.peak.t).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—"}</td>
              <td className="td tabular-nums">{num(e.peak?.endpoint_requests)}</td><td className="td tabular-nums">{num(e.peak?.api_requests)}</td><td className="td tabular-nums">{num(e.peak?.server_requests)}</td>
            </tr>))}</tbody>
        </table></div>}
      </>}
    </div>
  );
}

/** Is each log file of the API still written, and does Apache now write this site to another file? Offers to add it (history kept). */
function LogHealth({ svc }: { svc: OmnService }) {
  const qc = useQueryClient();
  const { data } = useQuery<any>({ queryKey: ["svc-log-health", svc.id, (svc.log_files ?? []).map((f) => f.path).join("|")], queryFn: () => api(`/api/omn-services/${svc.id}/log-health`), refetchInterval: 120000, retry: false });
  const [err, setErr] = useState<string | null>(null);
  if (!data?.connected) return null;
  const ago = (t: number | null) => (t == null ? "never" : `${Math.max(1, Math.round((Date.now() - t) / 60000))} min ago`);
  const add = async (s: any) => {
    setErr(null);
    try {
      const body = { ...svc, log_files: [...(svc.log_files ?? []), { path: s.path, type: s.type }] };
      await api(`/api/omn-services/${svc.id}`, { method: "PUT", body, confirm: `Add ${s.path} as ${s.type} log of ${svc.name}? The data collected so far is kept; its recent lines are read in now and new ones as they come.` });
      await qc.invalidateQueries();
    } catch (e: any) { if (!e?.cancelled) setErr(String(e?.message ?? e)); }
  };
  const quietNoMove = (data.files ?? []).filter((f: any) => f.quiet && !f.replaced_by && !data.suggestions.some((s: any) => s.replaces === f.path));
  const replaced = (data.files ?? []).filter((f: any) => f.replaced_by);
  const untimed = (data.files ?? []).filter((f: any) => f.type === "access" && f.timed === false && !f.quiet);
  if (!data.suggestions.length && !quietNoMove.length && !untimed.length && !replaced.length) return null;
  return (
    <div className="mt-3 space-y-2">
      {data.suggestions.map((s: any) => (
        <div key={s.path} className="text-xs rounded-lg bg-serious/10 px-3 py-2 flex flex-wrap items-center gap-2">
          <AlertTriangle size={13} className="text-serious" />
          <span><b className="font-mono">{s.replaces}</b> was last written {ago(s.replaces ? (data.files.find((f: any) => f.path === s.replaces)?.mtime ?? null) : null)} — Apache now writes this site to <b className="font-mono">{s.path}</b> (written {ago(s.mtime)}{s.type === "access" ? (s.timed ? ", lines carry response times" : s.timed === false ? ", no response times in its lines" : "") : ""}).</span>
          {isAdmin() && <button className="btn text-xs py-1 ml-auto" onClick={() => add(s)}>Add as {s.type} log</button>}
        </div>
      ))}
      {quietNoMove.map((f: any) => <div key={f.path} className="text-xs rounded-lg bg-panel2 px-3 py-2"><b className="font-mono">{f.path}</b> {f.exists ? `was last written ${ago(f.mtime)}` : "does not exist on the server"} — check the site's CustomLog / ErrorLog in Apache.</div>)}
      {replaced.map((f: any) => <div key={f.path} className="text-[11px] text-muted px-1"><span className="font-mono">{f.path}</span> is no longer written (Apache moved to <span className="font-mono">{f.replaced_by}</span>, which is already read). It still holds the earlier history; removing it from the API would reset the collected data.</div>)}
      {untimed.map((f: any) => <div key={f.path} className="text-xs rounded-lg bg-panel2 px-3 py-2"><b className="font-mono">{f.path}</b> has no response time in its lines — add <code>%D</code> as the last field of its LogFormat to see response times.</div>)}
      {err && <div className="text-xs text-crit">{err}</div>}
    </div>
  );
}
