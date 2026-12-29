import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useParams, Link, useSearchParams } from "react-router-dom";
import { useQuery, keepPreviousData } from "@tanstack/react-query";
import { ArrowLeft, LineChart, FileText, Pause, Play, Download, Activity, ExternalLink, Search, X } from "lucide-react";
import { api } from "../lib/api";
import type { Proc, Server } from "../lib/types";
import { duration, num, dateTime } from "../lib/format";
import { Segmented, ProcStatus, Spinner, Severity } from "../components/ui";
import { TimeChart, seriesColor } from "../components/Chart";
import { useLogStream } from "../components/logs";
import { LogSearch } from "../components/LogSearch";
import { ProcRequestsTable } from "../components/drill";

type Range = "1h" | "6h" | "24h" | "3d" | "7d";
const RANGES = [
  { id: "1h", label: "1h" },
  { id: "6h", label: "6h" },
  { id: "24h", label: "24h" },
  { id: "3d", label: "3d" },
  { id: "7d", label: "7d" },
] as const;

export default function ProcessDetail() {
  const { id, processId } = useParams();
  const [sp, setSp] = useSearchParams();
  const serverId = Number(id);
  const procId = Number(processId);
  const alertId = Number(sp.get("alertId") || 0);
  const [hideAlertBanner, setHideAlertBanner] = useState(false);
  const { data: alertData } = useQuery<any>({
    queryKey: ["alerts", "one", alertId],
    queryFn: () => api(`/api/alerts/${alertId}`),
    enabled: alertId > 0,
  });
  const initRange = (["1h", "6h", "24h", "3d", "7d"].includes(sp.get("range") ?? "") ? sp.get("range") : "6h") as Range;
  const [range, setRangeState] = useState<Range>(initRange);
  // the range is kept in the address too: back / reload keep what was chosen
  const setRange = (r: Range) => { setRangeState(r); const n = new URLSearchParams(sp); n.set("range", r); setSp(n, { replace: true }); };
  const [paused, setPaused] = useState(true);
  const [logTab, setLogTab] = useState<"live" | "search">("live");
  const [filter, setFilter] = useState("");
  /** `range`: the list is the whole chosen period (the failed card, or the link from the server page) and follows it when
   *  the period changes; without it, a point or stretch picked on a graph, which stays as picked. */
  const [picked, setPicked] = useState<{ from: number; to: number; label: string; status?: string; range?: Range } | null>(null);
  const logBoxRef = useRef<HTMLPreElement | null>(null);
  const scrollStateRef = useRef<{ atBottom: boolean; scrollTop: number }>({ atBottom: true, scrollTop: 0 });

  const { data: failedSum } = useQuery<any>({
    // this process's APIs only, also when they are logged on another server (Apache there, the app here)
    queryKey: ["server-failed-summary", serverId, range, procId],
    queryFn: () => api(`/api/servers/${serverId}/failed-summary?range=${range}&processId=${procId}`),
    refetchInterval: 30000,
    enabled: serverId > 0,
  });
  const procFail = useMemo(() => (failedSum?.by_process ?? []).find((r: any) => r.process_id === procId), [failedSum, procId]);

  // the failed requests of the whole period: opened from the link, and moved along when another period is chosen
  // (only when the period changes, not on each refresh: the list would start again from its first page)
  const sumRange: Range | null = failedSum?.range ?? null;
  useEffect(() => {
    if (!failedSum?.from || !failedSum?.to || sumRange !== range) return;
    if ((sp.get("filter") === "failed" && !picked) || (picked?.range && picked.range !== range))
      setPicked({ from: failedSum.from, to: failedSum.to, label: `Failed API requests (${range})`, status: picked?.status ?? "failed", range });
  }, [range, sumRange, failedSum?.from]); // eslint-disable-line

  const pickPoint = (t: number, binMs: number, label: string, status = "all") => {
    const half = Math.max(30000, binMs || 60000);
    setPicked({ from: t - half, to: t + half, label, status });
  };
  const pickRange = (from: number, to: number, label: string, status = "all") => {
    setPicked({ from, to, label, status });
  };

  const { data: srv } = useQuery<Server>({
    queryKey: ["server", serverId],
    queryFn: () => api(`/api/servers/${serverId}`),
    enabled: serverId > 0,
  });

  const { data: procs = [], isLoading: loadingProc } = useQuery<Proc[]>({
    queryKey: ["processes", serverId],
    queryFn: () => api(`/api/servers/${serverId}/processes`),
    refetchInterval: 15_000,
    enabled: serverId > 0,
  });
  const proc = procs.find((p) => p.id === procId);

  const { data: metrics, isLoading: loadingMetrics } = useQuery<any>({
    queryKey: ["proc-metrics", procId, range],
    queryFn: () => api(`/api/processes/${procId}/metrics?range=${range}`),
    refetchInterval: 30000,
    enabled: procId > 0,
  });

  const { data: services = [] } = useQuery<any[]>({
    queryKey: ["omn-services", "all"],
    queryFn: () => api("/api/omn-services?includeAuto=1"),
    refetchInterval: 30000,
  });
  const mappedApis = useMemo(() => {
    const mine = services.filter((s) => s.process_id === procId);
    const manualKeys = new Set(mine.filter((s) => s.kind !== "auto_proxy").map((s) => `${s.path_regex}|${s.vhost ?? ""}`));
    return mine.filter((s) => s.kind !== "auto_proxy" || !manualKeys.has(`${s.path_regex}|${s.vhost ?? ""}`));
  }, [services, procId]);

  const { lines, error: logError } = useLogStream(procId > 0 && logTab === "live" ? { processId: procId } : null, paused);
  const visibleLines = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return q ? lines.filter((l) => l.text.toLowerCase().includes(q)) : lines;
  }, [lines, filter]);

  useLayoutEffect(() => {
    const el = logBoxRef.current;
    if (!el) return;
    if (scrollStateRef.current.atBottom) {
      el.scrollTop = el.scrollHeight;
    } else {
      el.scrollTop = Math.min(scrollStateRef.current.scrollTop, el.scrollHeight);
    }
  }, [visibleLines]);

  const pts: { t: number; cpu: number; cpu_max?: number; mem_mb: number }[] = metrics?.points ?? [];
  const cpuSeries = useMemo(() => [
    { name: "CPU", data: pts.map((d) => [d.t, d.cpu] as [number, number]), color: seriesColor(1), area: true },
    ...(pts.some((d) => d.cpu_max != null) ? [{ name: "CPU peak", data: pts.map((d) => [d.t, d.cpu_max!] as [number, number]), color: "#f18a59", dashed: true }] : []),
  ], [pts]);
  const memSeries = useMemo(() => [
    { name: "Memory", data: pts.map((d) => [d.t, d.mem_mb] as [number, number]), color: seriesColor(2), area: true },
  ], [pts]);

  const st: any = proc?.state ?? {};
  const uptime = proc?.kind === "pm2" && proc.status === "running" && st.uptime ? (Date.now() - st.uptime) / 1000 : 0;

  const downloadLogs = () => {
    const blob = new Blob([visibleLines.map((l) => l.text).join("\n")], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${proc?.display_name || `process-${procId}`}-logs.txt`;
    a.click();
  };

  if (loadingProc && !proc) return <div className="p-6"><Spinner /></div>;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center gap-3">
        <Link to={`/servers/${serverId}`} className="btn px-2.5 py-1.5 text-xs inline-flex items-center gap-1">
          <ArrowLeft size={14} /> {srv?.name ?? "Server"}
        </Link>
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <h1 className="text-lg font-semibold truncate">{proc?.display_name ?? `Process #${procId}`}</h1>
            {proc && <ProcStatus status={proc.status} />}
            {proc && <span className="text-[11px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-panel2 text-muted">{proc.kind}</span>}
          </div>
          {st.script && <div className="text-xs text-muted font-mono truncate">{st.script}</div>}
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-4 text-xs text-muted">
          {st.pid && <span>PID <b className="text-ink font-mono">{st.pid}</b></span>}
          {proc && <span>CPU <b className="text-ink">{proc.cpu ?? 0}%</b></span>}
          {proc && <span>Memory <b className="text-ink">{proc.mem_mb ? `${proc.mem_mb} MB` : "—"}</b></span>}
          {uptime > 0 && <span>Uptime <b className="text-ink">{duration(uptime)}</b></span>}
          {proc && <span>Restarts <b className={proc.restarts > 0 ? "text-serious" : "text-ink"}>{proc.restarts}</b></span>}
        </div>
      </div>

      {/* Alert context & captured logs when navigated from an alert */}
      {alertData && !hideAlertBanner && (
        <div className="card p-4 space-y-2.5 border-crit/50 bg-crit/5">
          <div className="flex flex-wrap items-center gap-2">
            <Severity s={alertData.severity} />
            <span className="font-semibold text-sm">{alertData.title}</span>
            <span className="text-xs text-muted">{dateTime(alertData.created_at)}</span>
            <button className="ml-auto btn text-xs px-2 py-1 inline-flex items-center gap-1" onClick={() => setHideAlertBanner(true)}>
              <X size={12} /> Close
            </button>
          </div>
          <div className="text-xs text-muted">{alertData.message}</div>
          {alertData.snapshot?.logs && (
            <div>
              <div className="text-xs font-medium mb-1">Captured logs at the time of this alert</div>
              <pre className="max-h-72 overflow-auto rounded-lg bg-panel border border-line p-3 text-xs font-mono leading-relaxed whitespace-pre-wrap break-all">
                {alertData.snapshot.logs}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* Summary KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="card p-3.5">
          <div className="text-xs text-muted">Total Requests ({range})</div>
          <div className="text-2xl font-semibold tabular-nums mt-1">{num(procFail?.total ?? 0)}</div>
        </div>
        <button
          type="button"
          onClick={() => {
            const from = failedSum?.from ?? metrics?.from ?? Date.now() - 6 * 3600_000;
            const to = failedSum?.to ?? metrics?.to ?? Date.now();
            setPicked({ from, to, label: `Failed API requests (${range})`, status: "failed", range });
          }}
          className={`card p-3.5 text-left transition-colors hover:border-accent/60 cursor-pointer ${(procFail?.failed ?? 0) > 0 ? "border-crit/40" : ""}`}
        >
          <div className="text-xs text-muted flex items-center justify-between">
            <span>Failed Requests ({range})</span>
            <span className="text-accent text-[11px]">Inspect →</span>
          </div>
          <div className={`text-2xl font-semibold tabular-nums mt-1 ${(procFail?.failed ?? 0) > 0 ? "text-crit" : "text-good"}`}>
            {num(procFail?.failed ?? 0)}
          </div>
          <div className="text-[11px] text-muted mt-0.5 flex gap-3">
            <span>4xx: <b className="text-ink">{num(procFail?.err_4xx ?? 0)}</b></span>
            <span>5xx: <b className={(procFail?.err_5xx ?? 0) > 0 ? "text-crit" : "text-ink"}>{num(procFail?.err_5xx ?? 0)}</b></span>
          </div>
        </button>
        <div className="card p-3.5">
          <div className="text-xs text-muted">Error Rate ({range})</div>
          <div className="text-2xl font-semibold tabular-nums mt-1">
            {procFail?.total ? `${((procFail.failed / procFail.total) * 100).toFixed(1)}%` : "0.0%"}
          </div>
        </div>
        <div className="card p-3.5">
          <div className="text-xs text-muted">Current CPU / Memory</div>
          <div className="text-2xl font-semibold tabular-nums mt-1">
            {proc?.cpu ?? 0}% <span className="text-sm font-normal text-muted">/ {proc?.mem_mb ? `${proc.mem_mb} MB` : "—"}</span>
          </div>
        </div>
      </div>

      {/* Performance Graphs */}
      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold inline-flex items-center gap-1.5"><LineChart size={15} /> Performance</span>
          <div className="ml-auto"><Segmented value={range} onChange={setRange} options={RANGES as any} /></div>
        </div>
        {loadingMetrics && !pts.length ? <Spinner /> : pts.length < 2 ? (
          <div className="text-xs text-muted py-6 text-center">Collecting samples…</div>
        ) : (
          <div className="grid md:grid-cols-2 gap-4">
            <div>
              <div className="text-xs text-muted mb-1">CPU % <span className="opacity-70">· click a peak to inspect API calls</span></div>
              <TimeChart
                height={200}
                unit="%"
                yScale="auto"
                series={cpuSeries}
                xMin={metrics?.from}
                xMax={metrics?.to}
                onPick={(t) => pickPoint(t, metrics?.bin ?? 60000, "CPU peak")}
                onRange={(f, t) => pickRange(f, t, "CPU range")}
              />
            </div>
            <div>
              <div className="text-xs text-muted mb-1">Memory MB <span className="opacity-70">· click a peak to inspect API calls</span></div>
              <TimeChart
                height={200}
                unit=" MB"
                yScale="tight"
                series={memSeries}
                xMin={metrics?.from}
                xMax={metrics?.to}
                onPick={(t) => pickPoint(t, metrics?.bin ?? 60000, "Memory peak")}
                onRange={(f, t) => pickRange(f, t, "Memory range")}
              />
            </div>
          </div>
        )}
      </div>

      {/* Inline API Requests & Responses for clicked graph point / range */}
      {picked && (
        <div className="card p-4 space-y-3 border-accent/40">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-semibold">{picked.label}</span>
            <span className="text-xs text-muted">
              {dateTime(picked.from)} → {dateTime(picked.to)}
            </span>
            <button className="ml-auto btn text-xs px-2 py-1 inline-flex items-center gap-1" onClick={() => setPicked(null)}>
              <X size={12} /> Close
            </button>
          </div>
          <ProcRequestsTable
            key={`${picked.from}-${picked.to}-${picked.status}`}
            processId={procId}
            from={picked.from}
            to={picked.to}
            initialStatus={picked.status}
          />
        </div>
      )}

      {/* Reverse Proxy / API Traffic Graphs (automatically shown when mapped) */}
      {mappedApis.map((svc) => (
        <MappedApiGraphs
          key={svc.id}
          svc={svc}
          range={range}
          hideIfEmpty={mappedApis.length > 1}
          onPick={(t, bin, label, status) => pickPoint(t, bin, label, status)}
          onRange={(f, t, label, status) => pickRange(f, t, label, status)}
        />
      ))}

      {/* Logs */}
      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold inline-flex items-center gap-1.5"><FileText size={15} /> Logs</span>
          <Segmented
            value={logTab}
            onChange={(v) => setLogTab(v as "live" | "search")}
            options={[{ id: "live", label: "Live tail" }, { id: "search", label: "Search history" }]}
          />
          {logTab === "live" && (
            <>
              <span className="text-xs text-muted">{num(visibleLines.length)} lines</span>
              <div className="ml-auto flex items-center gap-2">
                <div className="relative">
                  <Search size={12} className="absolute left-2 top-1/2 -translate-y-1/2 text-muted" />
                  <input
                    className="input py-1 pl-7 pr-2 text-xs w-44"
                    placeholder="Filter live lines..."
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                  />
                </div>
                <button className="btn text-xs py-1 px-2.5 inline-flex items-center gap-1" onClick={() => setPaused((p) => !p)}>
                  {paused ? <><Play size={12} /> Play</> : <><Pause size={12} /> Pause</>}
                </button>
                <button className="btn text-xs py-1 px-2.5 inline-flex items-center gap-1" disabled={!visibleLines.length} onClick={downloadLogs}>
                  <Download size={12} /> Download
                </button>
              </div>
            </>
          )}
        </div>
        {logTab === "live" ? (
          <>
            {logError && <div className="text-xs text-crit">{logError}</div>}
            <pre
              ref={logBoxRef}
              onScroll={(e) => {
                const el = e.currentTarget;
                const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
                scrollStateRef.current = { atBottom, scrollTop: el.scrollTop };
              }}
              className="h-[460px] overflow-auto rounded-lg bg-panel2/70 border border-line p-3 text-xs font-mono leading-relaxed whitespace-pre-wrap break-all"
            >
              {visibleLines.length ? visibleLines.map((l) => l.text).join("\n") : paused ? "Paused. Press Play to watch live." : "Waiting for log lines…"}
            </pre>
          </>
        ) : (
          <LogSearch source={{ processId: procId }} />
        )}
      </div>
    </div>
  );
}

function MappedApiGraphs({
  svc,
  range,
  hideIfEmpty,
  onPick,
  onRange,
}: {
  svc: any;
  range: Range;
  hideIfEmpty?: boolean;
  onPick: (t: number, bin: number, label: string, status?: string) => void;
  onRange: (from: number, to: number, label: string, status?: string) => void;
}) {
  // live: the zoom reached "now" — it keeps its width and moves with the clock on every refresh
  const [zoomWin, setZoomWin] = useState<{ from: number; to: number; live: boolean } | null>(null);
  useEffect(() => { setZoomWin(null); }, [range]);
  const RANGE_MS: Record<Range, number> = { "1h": 3600_000, "6h": 6 * 3600_000, "24h": 86400_000, "3d": 3 * 86400_000, "7d": 7 * 86400_000 };
  const handleZoom = (f: number, t: number) => {
    if (t - f >= RANGE_MS[range] * 0.95) setZoomWin(null);
    else { const now = Date.now(); setZoomWin({ from: f, to: Math.min(t, now), live: t >= now - Math.max(60_000, (t - f) * 0.05) }); }
  };

  const key = zoomWin ? (zoomWin.live ? `live=${zoomWin.to - zoomWin.from}` : `from=${zoomWin.from}&to=${zoomWin.to}`) : `range=${range}`;
  const qs = () => !zoomWin ? `range=${range}` : zoomWin.live ? `from=${Date.now() - (zoomWin.to - zoomWin.from)}&to=${Date.now()}` : `from=${zoomWin.from}&to=${zoomWin.to}`;
  const { data, isLoading } = useQuery<any>({
    queryKey: ["omn-stats", svc.id, key],
    queryFn: () => api(`/api/omn-services/${svc.id}/stats?${qs()}`),
    refetchInterval: 30000,
    placeholderData: keepPreviousData,
  });

  const pts: any[] = data?.points ?? [];
  const hasTraffic = pts.some((d) => Number(d.total) > 0);
  const trafficSeries = useMemo(() => [
    { name: "2xx / 3xx", type: "bar" as const, stack: "req", data: pts.map((d) => [d.t, Math.max(0, (d.total ?? 0) - (d.err_4xx ?? 0) - (d.err_5xx ?? 0))] as [number, number]), color: "#0aac23" },
    { name: "4xx", type: "bar" as const, stack: "req", data: pts.map((d) => [d.t, d.err_4xx ?? 0] as [number, number]), color: "#fbb315" },
    { name: "5xx", type: "bar" as const, stack: "req", data: pts.map((d) => [d.t, d.err_5xx ?? 0] as [number, number]), color: "#dc3c3d" },
  ], [pts]);
  const latencySeries = useMemo(() => [
    { name: "Avg ms", data: pts.map((d) => [d.t, d.avg_ms] as [number, number]), color: seriesColor(1), area: true },
    { name: "P95 ms", data: pts.map((d) => [d.t, d.p95_ms] as [number, number]), color: "#f18a59", dashed: true },
  ], [pts]);
  const errorSeries = useMemo(() => [
    { name: "4xx", type: "bar" as const, stack: "err", data: pts.map((d) => [d.t, d.err_4xx] as [number, number]), color: "#fbb315" },
    { name: "5xx", type: "bar" as const, stack: "err", data: pts.map((d) => [d.t, d.err_5xx] as [number, number]), color: "#dc3c3d" },
  ], [pts]);

  if (hideIfEmpty && !zoomWin && !isLoading && !hasTraffic) return null;

  return (
    <div className="card p-4 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold inline-flex items-center gap-1.5"><Activity size={15} /> {svc.name}</span>
        <span className="text-xs font-mono text-muted">{svc.path_regex}</span>
        {zoomWin && (
          <button className="btn text-xs py-0.5 px-2" onClick={() => setZoomWin(null)}>
            Reset zoom
          </button>
        )}
        <Link to={`/api-viz/${svc.id}`} className="ml-auto text-xs text-accent hover:underline inline-flex items-center gap-1">
          Full API details <ExternalLink size={12} />
        </Link>
      </div>
      {isLoading && !pts.length ? <Spinner /> : !pts.length ? (
        <div className="text-xs text-muted py-4 text-center">No reverse-proxy requests recorded in this time range yet.</div>
      ) : (
        <div className="grid md:grid-cols-3 gap-4">
          <div>
            <div className="text-xs text-muted mb-1">Requests <span className="opacity-70">· 2xx/3xx · 4xx · 5xx</span></div>
            <TimeChart
              height={180}
              unit=" req"
              yScale="auto"
              intY
              stackTotal
              series={trafficSeries}
              xMin={data?.from}
              xMax={data?.to}
              onPick={(t, sName) => {
                const st = sName === "4xx" || sName === "5xx" ? sName : sName === "2xx / 3xx" ? "ok" : "all";
                onPick(t, data?.bin ?? 60000, `${svc.name} · ${sName || "Requests"}`, st);
              }}
              onRange={(f, t) => onRange(f, t, `${svc.name} · Requests`, "all")}
              onZoom={handleZoom}
              onResetZoom={() => setZoomWin(null)}
            />
          </div>
          <div>
            <div className="text-xs text-muted mb-1">Response time (ms)</div>
            <TimeChart
              height={180}
              unit=" ms"
              yScale="auto"
              connect
              series={latencySeries}
              xMin={data?.from}
              xMax={data?.to}
              onPick={(t) => onPick(t, data?.bin ?? 60000, `${svc.name} · Response time`, "all")}
              onRange={(f, t) => onRange(f, t, `${svc.name} · Response time`, "all")}
              onZoom={handleZoom}
              onResetZoom={() => setZoomWin(null)}
            />
          </div>
          <div>
            <div className="text-xs text-muted mb-1">Failed requests <span className="opacity-70">· click a 4xx or 5xx bar</span></div>
            <TimeChart
              height={180}
              unit=""
              yScale="auto"
              intY
              stackTotal
              series={errorSeries}
              xMin={data?.from}
              xMax={data?.to}
              onPick={(t, sName) => {
                const st = sName === "4xx" || sName === "5xx" ? sName : "failed";
                onPick(t, data?.bin ?? 60000, `${svc.name} · ${sName || "Failed"} requests`, st);
              }}
              onRange={(f, t) => onRange(f, t, `${svc.name} · Failed requests`, "failed")}
              onZoom={handleZoom}
              onResetZoom={() => setZoomWin(null)}
            />
          </div>
        </div>
      )}
    </div>
  );
}
