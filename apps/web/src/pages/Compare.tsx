import { useEffect, useMemo, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { useQuery, keepPreviousData } from "@tanstack/react-query";
import clsx from "clsx";
import { ArrowLeft, Pause, Play, Globe, Boxes, ArrowRight } from "lucide-react";
import { api } from "../lib/api";
import type { OmnService, Proc } from "../lib/types";
import { Spinner, Toggle, Segmented, Empty } from "../components/ui";
import { TimeChart, seriesColor } from "../components/Chart";
import { useLogStream, LogBox, perInterval, IntervalInput, isAccessFailure, isErrorLine } from "../components/logs";
import { FileSelect, LogSearch, LogTypeBadge } from "../components/LogSearch";
import { RequestsTable, statusColor } from "../components/drill";
import { ms, num } from "../lib/format";

type Range = "1h" | "6h" | "24h" | "3d" | "7d";
const RANGES = [{ id: "1h", label: "1h" }, { id: "6h", label: "6h" }, { id: "24h", label: "24h" }, { id: "3d", label: "3d" }, { id: "7d", label: "7d" }] as { id: Range; label: string }[];
const HOURS: Record<Range, number> = { "1h": 1, "6h": 6, "24h": 24, "3d": 72, "7d": 168 };

/** Side by side: the API's own requests (access / error log) and the logs of the PM2 app / tmux pane that serves it. */
export default function ComparePage() {
  const id = Number(useParams().id);
  const { data: services = [] } = useQuery<OmnService[]>({ queryKey: ["omn-services"], queryFn: () => api("/api/omn-services") });
  const svc = services.find((s) => s.id === id);
  const { data: procs = [] } = useQuery<Proc[]>({ queryKey: ["processes", svc?.server_id, "map"], queryFn: () => api(`/api/servers/${svc!.server_id}/processes`), enabled: !!svc?.server_id });
  const [procId, setProcId] = useState<number | null>(null);
  const pid = procId ?? svc?.process_id ?? null;
  const [paused, setPaused] = useState(false);
  const [endpoint, setEndpoint] = useState("");
  const [failOnly, setFailOnly] = useState(false);
  const [search, setSearch] = useState("");
  const [sec, setSec] = useState(10);
  const [file, setFile] = useState<string | null>(null);
  const apiOnly = true;
  const [range, setRange] = useState<Range>("1h");
  const files = svc?.log_files ?? [];
  const cur = files.find((f) => f.path === file) ?? files.find((f) => f.type === "access") ?? files[0];
  const isAccess = cur?.type === "access";

  const access = useLogStream(svc ? { serviceId: svc.id, file: cur?.path, apiOnly } : null, paused);
  const proc = useLogStream(pid ? { processId: pid } : null, paused);
  const epMatch = (l: string) => !endpoint || l.toLowerCase().includes(endpoint.toLowerCase());
  const bad = isAccess ? isAccessFailure : isErrorLine;
  const accessShown = useMemo(() => access.lines.filter((l) => (!failOnly || bad(l.text)) && epMatch(l.text)), [access.lines, failOnly, endpoint, isAccess]); // eslint-disable-line

  const series = useMemo(() => [
    { name: isAccess ? "API calls" : "Error-log lines", data: perInterval(access.lines, sec, epMatch), color: seriesColor(1) },
    ...(isAccess ? [{ name: "API failed calls", data: perInterval(access.lines, sec, (l) => isAccessFailure(l) && epMatch(l)), color: "#dc3c3d" }] : []),
    { name: "Process error lines", data: perInterval(proc.lines, sec, isErrorLine), color: "#f18a59" },
  ], [access.lines, proc.lines, sec, endpoint, isAccess]); // eslint-disable-line

  if (!svc) return <Spinner />;
  const mappable = procs.filter((p) => (p.kind === "pm2" || p.kind === "tmux") && !p.hidden);
  const procName = mappable.find((p) => p.id === pid)?.display_name;

  return (
    <div className="space-y-4">
      <div>
        <Link to={`/api-viz/${id}`} className="text-xs text-muted hover:text-ink inline-flex items-center gap-1 mb-2"><ArrowLeft size={13} />{svc.name}</Link>
        <div className="flex flex-wrap items-center gap-2">
          <div>
            <h1 className="text-2xl font-semibold">Compare logs · {svc.name}</h1>
            <div className="text-xs text-muted mt-0.5">{svc.server_name} · endpoints <code>{svc.path_regex}</code>{svc.vhost && <> · host <code>{svc.vhost}</code></>} · only this API's requests are shown</div>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <input className="input w-56 py-1.5" placeholder="Endpoint (e.g. /routing/route)" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />
            <label className="inline-flex items-center gap-1.5 text-xs text-muted">Failures only <Toggle checked={failOnly} onChange={setFailOnly} /></label>
            <IntervalInput value={sec} onChange={setSec} />
            <button className="btn" onClick={() => setPaused(!paused)}>{paused ? <><Play size={14} />Resume</> : <><Pause size={14} />Pause</>}</button>
          </div>
        </div>
      </div>

      <div className="card p-4">
        <div className="text-sm font-medium mb-1">Live</div>
        {series.some((s) => s.data.length > 1) ? <TimeChart height={200} valueFormat={(v) => (Number.isInteger(v) ? String(v) : "")} series={series} />
          : <div className="text-xs text-muted py-6 text-center">The chart fills as log lines arrive.</div>}
      </div>

      <div className="grid xl:grid-cols-2 gap-4">
        <div className="card p-3">
          <div className="flex flex-wrap items-center gap-2 mb-2 text-sm font-medium">
            <Globe size={15} />{isAccess ? "Access log" : "Error log"}{cur && <LogTypeBadge type={cur.type} />}
            <div className="ml-auto flex items-center gap-2">
              {isAccess && <span className="text-[11px] text-muted font-normal">only this API's requests</span>}
              {files.length > 1 && <FileSelect single files={files} value={cur ? [cur.path] : []} onChange={(v) => setFile(v[0] ?? null)} />}
            </div>
          </div>
          {access.error && <div className="text-crit text-sm mb-2">{access.error}</div>}
          <LogBox lines={accessShown} paused={paused} height="52vh" isBad={bad} empty={isAccess ? "Waiting for this API's requests…" : "Waiting for error-log lines…"} />
        </div>
        <div className="card p-3">
          <div className="flex items-center gap-2 mb-2 text-sm font-medium">
            <Boxes size={15} />Process log
            <select className="input py-1 ml-auto max-w-[60%]" value={pid ?? ""} onChange={(e) => setProcId(e.target.value ? Number(e.target.value) : null)}>
              <option value="">— choose PM2 app / tmux pane —</option>
              {(["pm2", "tmux"] as const).map((k) => {
                const list = mappable.filter((p) => p.kind === k);
                return list.length ? <optgroup key={k} label={k === "pm2" ? "PM2" : "tmux"}>{list.map((p) => <option key={p.id} value={p.id}>{p.display_name}{p.space === "sudo" ? " (sudo)" : ""}{p.id === svc.process_id ? " · mapped" : ""}</option>)}</optgroup> : null;
              })}
            </select>
          </div>
          {proc.error && <div className="text-crit text-sm mb-2">{proc.error}</div>}
          {pid ? <LogBox lines={proc.lines} filter={search} paused={paused} height="52vh" empty={`Waiting for ${procName ?? "process"} log lines…`} />
            : <div className="h-[52vh] flex items-center justify-center text-sm text-muted border border-dashed border-line rounded-lg">Choose the PM2 app or tmux pane that serves this API.</div>}
          {pid && <input className="input mt-2 py-1.5" placeholder="Filter process log…" value={search} onChange={(e) => setSearch(e.target.value)} />}
        </div>
      </div>

      <PeriodCompare serviceId={id} endpoint={endpoint} />

      <div className="card">
        <div className="px-4 py-3 border-b border-line flex flex-wrap items-center gap-2">
          <span className="font-semibold">This API's requests</span><span className="text-xs text-muted">{endpoint ? <>endpoint <code>{endpoint}</code> · </> : null}click one for its access-log line</span>
          <div className="ml-auto"><Segmented value={range} onChange={setRange} options={RANGES} /></div>
        </div>
        <div className="p-4 pt-3"><RequestsTable key={`${range}${endpoint}`} serviceId={id} range={range} endpoint={endpoint} /></div>
      </div>

      <div className="card p-4">
        <div className="font-semibold mb-2">Search the API's logs <span className="text-xs text-muted font-normal">access and error logs · 5 lines before / 10 after each match</span></div>
        <LogSearch source={{ serviceId: id }} files={files} apiScoped />
        {pid && <div className="mt-4 pt-4 border-t border-line"><div className="font-semibold mb-2">Search the process logs <span className="text-xs text-muted font-normal">{procName}</span></div><ProcSearch processId={pid} /></div>}
      </div>
    </div>
  );
}

function ProcSearch({ processId }: { processId: number }) {
  const { data: files = [] } = useQuery<any[]>({ queryKey: ["log-sources", "proc", processId], queryFn: () => api(`/api/log-sources?processId=${processId}`) });
  return <LogSearch key={processId} source={{ processId }} files={files} compact />;
}

// ------------------------------------------------------------------ period comparison
const toLocal = (t: number) => { const d = new Date(t - new Date(t).getTimezoneOffset() * 60000); return d.toISOString().slice(0, 16); };
const fromLocal = (v: string) => new Date(v).getTime();

function PeriodCompare({ serviceId, endpoint }: { serviceId: number; endpoint: string }) {
  // data is kept RETENTION_DAYS (7) and only exists since this API's collection started: offer periods that fit inside that
  const [preset, setPreset] = useState<"1h" | "24h" | "3d" | "custom">("1h");
  const now = useMemo(() => Math.floor(Date.now() / 60000) * 60000, [preset]); // eslint-disable-line
  const span = { "1h": 3600e3, "24h": 86400e3, "3d": 3 * 86400e3, custom: 3600e3 }[preset];
  const { data: range } = useQuery<{ available_from: number; retention_days: number; first_data: number | null; now: number }>({
    queryKey: ["svc-data-range", serviceId], queryFn: () => api(`/api/omn-services/${serviceId}/data-range`), staleTime: 60000 });
  // a preset is offered only when its earlier period (B) ends after the data starts
  const presetOptions = ([{ id: "1h", label: "Last hour vs previous", span: 3600e3 }, { id: "24h", label: "Last 24 h vs previous 24 h", span: 86400e3 }, { id: "3d", label: "Last 3 days vs previous 3", span: 3 * 86400e3 }] as const)
    .filter((o) => !range || now - o.span > range.available_from).map(({ id, label }) => ({ id, label }) as { id: typeof preset; label: string }).concat([{ id: "custom", label: "Custom" }]);
  useEffect(() => { if (range && preset !== "custom" && !presetOptions.some((o) => o.id === preset)) setPreset(presetOptions[0].id); }, [range]); // eslint-disable-line
  const minLocal = range ? toLocal(Math.ceil(range.available_from / 60000) * 60000) : undefined, maxLocal = toLocal(now);
  const [custom, setCustom] = useState(() => ({ aFrom: toLocal(now - 3600e3), aTo: toLocal(now), bFrom: toLocal(now - 2 * 3600e3), bTo: toLocal(now - 3600e3) }));
  const P = preset === "custom"
    ? { aFrom: fromLocal(custom.aFrom), aTo: fromLocal(custom.aTo), bFrom: fromLocal(custom.bFrom), bTo: fromLocal(custom.bTo) }
    : { aFrom: now - span, aTo: now, bFrom: now - 2 * span, bTo: now - span };
  const valid = [P.aFrom, P.aTo, P.bFrom, P.bTo].every(Number.isFinite) && P.aTo > P.aFrom && P.bTo > P.bFrom;
  const qs = `aFrom=${P.aFrom}&aTo=${P.aTo}&bFrom=${P.bFrom}&bTo=${P.bTo}${endpoint ? `&endpoint=${encodeURIComponent(endpoint)}` : ""}`;
  const { data, isFetching, error } = useQuery<any>({ queryKey: ["compare-periods", serviceId, qs], queryFn: () => api(`/api/omn-services/${serviceId}/compare-periods?${qs}`), enabled: valid, placeholderData: keepPreviousData });
  const fmt = (t: number) => new Date(t).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  const rows: [string, (s: any) => number | null, (v: number | null) => string, boolean][] = [
    ["Requests", (s) => s.total, (v) => num(v), false],
    ["Successful", (s) => s.ok, (v) => num(v), false],
    ["Failed", (s) => s.failed, (v) => num(v), true],
    ["Failure rate", (s) => s.error_rate, (v) => (v == null ? "—" : `${v.toFixed(2)}%`), true],
    ["4xx", (s) => s.err_4xx, (v) => num(v), true],
    ["5xx", (s) => s.err_5xx, (v) => num(v), true],
    ["Average response", (s) => s.avg_ms, (v) => ms(v), true],
  ];
  const codes = data ? [...new Set([...data.a.codes, ...data.b.codes].map((c: any) => c.status))].sort((x: any, y: any) => x - y) as number[] : [];
  return (
    <div className="card">
      <div className="px-4 py-3 border-b border-line flex flex-wrap items-center gap-2">
        <span className="font-semibold">Compare two periods</span>
        <span className="text-xs text-muted">{endpoint ? <>endpoint <code>{endpoint}</code></> : "whole API"}{isFetching ? " · loading…" : ""}</span>
        <div className="ml-auto"><Segmented value={preset} onChange={setPreset} options={presetOptions} /></div>
      </div>
      {range && (
        <div className="px-4 py-2 border-b border-line text-[11px] text-muted">
          Data available from <b className="text-ink">{fmt(range.available_from)}</b> to now — request data is kept {range.retention_days} days{range.first_data && range.first_data > range.now - range.retention_days * 86400e3 ? ", and this API's collection started then" : ""}. Periods before that cannot be compared.
        </div>
      )}
      {preset === "custom" && (
        <div className="px-4 py-3 border-b border-line grid md:grid-cols-2 gap-3 text-xs">
          {(["a", "b"] as const).map((k) => (
            <div key={k} className="flex flex-wrap items-center gap-1.5"><b className="w-16">Period {k.toUpperCase()}</b>
              <input type="datetime-local" className="input py-1 w-auto" min={minLocal} max={maxLocal} value={(custom as any)[`${k}From`]} onChange={(e) => setCustom({ ...custom, [`${k}From`]: e.target.value })} />
              <ArrowRight size={12} className="text-muted" />
              <input type="datetime-local" className="input py-1 w-auto" min={minLocal} max={maxLocal} value={(custom as any)[`${k}To`]} onChange={(e) => setCustom({ ...custom, [`${k}To`]: e.target.value })} />
            </div>
          ))}
          {!valid && <div className="text-crit md:col-span-2">Each period needs a start before its end.</div>}
          {valid && range && [P.aFrom, P.bFrom].some((t) => t < range.available_from) && <div className="text-serious md:col-span-2">A period starts before {fmt(range.available_from)} — only the part after that has data.</div>}
        </div>
      )}
      {error ? <div className="text-sm text-crit px-4 py-3">{String((error as any).message)}</div> : !data ? <div className="p-4"><Spinner /></div> : (
        <div className="grid 2xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)] gap-6 p-4">
          <div className="overflow-x-auto min-w-0"><table className="w-full text-sm">
            <thead><tr><th className="th"></th>
              {(["a", "b"] as const).map((k) => <th key={k} className="th text-right">{k.toUpperCase()} · {fmt(data[k].from)} – {fmt(data[k].to)}{data[k].partial && <div className="text-[10px] text-serious font-normal normal-case">data only from {fmt(data[k].covered_from)}</div>}</th>)}
              <th className="th text-right">Change</th></tr></thead>
            <tbody>{rows.map(([label, get, f, lowerIsBetter]) => {
              const a = get(data.a.summary), b = get(data.b.summary);
              const d = a != null && b != null && b !== 0 ? ((a - b) / b) * 100 : null;
              const worse = d != null && (lowerIsBetter ? d > 0 : d < 0);
              return (
                <tr key={label}><td className="td text-muted">{label}</td><td className="td text-right tabular-nums font-medium">{f(a)}</td><td className="td text-right tabular-nums">{f(b)}</td>
                  <td className={clsx("td text-right tabular-nums text-xs", d == null ? "text-muted" : Math.abs(d) < 1 ? "text-muted" : worse ? "text-crit" : "text-good")}>{d == null ? "—" : `${d > 0 ? "+" : ""}${d.toFixed(1)}%`}</td></tr>
              );
            })}</tbody>
          </table></div>
          <div>
            <div className="text-xs text-muted mb-1">Status codes{data.a.codes_exact ? "" : " (from stored request rows — sampled under heavy traffic)"}</div>
            {!codes.length ? <Empty title="No requests in either period" /> : (
              <table className="w-full text-sm"><thead><tr><th className="th">Code</th><th className="th text-right">A</th><th className="th text-right">B</th></tr></thead>
                <tbody>{codes.map((c) => (
                  <tr key={c}><td className="td"><span className="font-mono font-semibold" style={{ color: statusColor(c) }}>{c}</span></td>
                    <td className="td text-right tabular-nums">{num(data.a.codes.find((x: any) => x.status === c)?.n ?? 0)}</td>
                    <td className="td text-right tabular-nums">{num(data.b.codes.find((x: any) => x.status === c)?.n ?? 0)}</td></tr>
                ))}</tbody></table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
