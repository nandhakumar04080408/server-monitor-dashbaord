import { useState, type ReactNode } from "react";
import { useQuery, keepPreviousData } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import clsx from "clsx";
import { Info, FileText, Loader2, Boxes, TerminalSquare, Cog, ExternalLink, CheckCheck } from "lucide-react";
import { api } from "../lib/api";
import type { Paged } from "../lib/types";
import { Modal, Segmented, Spinner, Empty } from "./ui";
import { Pager } from "./Pager";
import { dateTime, ms, num } from "../lib/format";
import { AppLogAt, RequestResponse } from "./clients";

const RED = "#dc3c3d", ORANGE = "#f18a59", GREY = "#9c9c9c", GREEN = "#0aac23";
export const statusColor = (s: number) => (s >= 500 ? RED : s >= 400 ? ORANGE : s >= 300 ? GREY : GREEN);
const fmtT = (t: number) => new Date(t).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
export const windowLabel = (from: number, to: number) => `${fmtT(from)} – ${new Date(to).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}`;

export interface Summary {
  total: number; ok: number; err_4xx: number; err_5xx: number; empty_200: number; failed: number;
  success_rate: number | null; error_rate: number | null; avg_ms: number | null; p95_ms: number | null; p95_samples: number; p95_note: string | null; max_ms: number | null; timed: number;
}

/** "What is P95?" — shown next to every 95th-percentile number. */
export function P95Info({ note }: { note?: string | null }) {
  return (
    <span className="relative group inline-flex align-middle">
      <Info size={12} className="text-muted cursor-help" />
      <span className="pointer-events-none absolute z-40 left-1/2 -translate-x-1/2 top-5 w-64 rounded-lg bg-ink text-panel text-[11px] leading-snug p-2.5 shadow-xl opacity-0 group-hover:opacity-100 transition font-normal normal-case">
        95th percentile (P95): 95% of requests finished within this time; only 1 in 20 was slower. It shows what nearly every user experiences, unlike the
        average, which a few very slow or very fast requests can distort. Calculated from the real response times in the access log, and only shown with at least 20 timed requests.
        {note && <span className="block mt-1.5 text-[#fbb315]">{note}</span>}
      </span>
    </span>
  );
}

export function SummaryGrid({ s, onStatus }: { s?: Summary; onStatus?: (status: string) => void }) {
  if (!s) return null;
  const C = ({ k, v, color, st }: { k: ReactNode; v: ReactNode; color?: string; st?: string }) => (
    <button disabled={!onStatus || !st} onClick={() => st && onStatus?.(st)} className={clsx("rounded-lg bg-panel2 px-3 py-2 text-left", onStatus && st && "hover:ring-1 hover:ring-accent")}>
      <div className="text-[11px] text-muted inline-flex items-center gap-1">{k}</div><div className="font-semibold tabular-nums" style={{ color }}>{v}</div>
    </button>
  );
  return (
    <div className="grid grid-cols-3 md:grid-cols-5 gap-2 text-sm">
      <C k="Requests" v={num(s.total)} st="all" />
      <C k="Successful" v={num(s.ok)} color={GREEN} st="ok" />
      <C k="4xx" v={num(s.err_4xx)} color={s.err_4xx ? ORANGE : undefined} st="4xx" />
      <C k="5xx" v={num(s.err_5xx)} color={s.err_5xx ? RED : undefined} st="5xx" />
      <C k="Failed" v={`${num(s.failed)}${s.total ? ` · ${(s.error_rate ?? 0).toFixed(1)}%` : ""}`} color={s.failed ? RED : undefined} st="failed" />
      <C k="Average" v={ms(s.avg_ms)} />
      <C k="Slowest" v={ms(s.max_ms)} />
      {s.empty_200 > 0 && <C k="Empty 200" v={num(s.empty_200)} st="empty_200" />}
      <C k="Timed requests" v={num(s.timed)} />
    </div>
  );
}

export function CodeTable({ codes, onPick, exact = true }: { codes: { status: number; n: number }[]; onPick?: (status: string) => void; exact?: boolean }) {
  const total = codes.reduce((a, c) => a + c.n, 0);
  if (!codes.length) return <div className="text-xs text-muted py-2">No status codes recorded in this period.</div>;
  return (
    <div className="space-y-1">
      {codes.map((c) => (
        <button key={c.status} disabled={!onPick} onClick={() => onPick?.(String(c.status))} className="w-full flex items-center gap-2 text-xs rounded px-1 py-0.5 hover:bg-panel2">
          <span className="w-12 font-semibold tabular-nums text-left" style={{ color: statusColor(c.status) }}>{c.status}</span>
          <span className="flex-1 h-2 rounded bg-panel2 overflow-hidden"><span className="block h-full rounded" style={{ width: `${(c.n / Math.max(1, total)) * 100}%`, background: statusColor(c.status) }} /></span>
          <span className="w-24 text-right tabular-nums">{num(c.n)} <span className="text-muted">({((c.n / Math.max(1, total)) * 100).toFixed(1)}%)</span></span>
        </button>
      ))}
      {!exact && <div className="text-[10px] text-muted">Counted from stored request rows (sampled under heavy traffic).</div>}
    </div>
  );
}

const STATUS_TABS = [{ id: "all", label: "All" }, { id: "ok", label: "Successful" }, { id: "4xx", label: "4xx" }, { id: "5xx", label: "5xx" }, { id: "failed", label: "All failed" }];
/** The failed calls view never lists successful requests. */
const FAILED_TABS = [{ id: "failed", label: "All failed" }, { id: "4xx", label: "4xx" }, { id: "5xx", label: "5xx" }];

/** Individual API requests (server-side pages of 10). Click a row → its raw access-log line. */
export function RequestsTable({ serviceId, window: w, range, status: initialStatus = "all", endpoint: initialEndpoint = "", lockEndpoint, failedOnly }: {
  serviceId: number; window?: { from: number; to: number } | null; range?: string; status?: string; endpoint?: string; lockEndpoint?: boolean; failedOnly?: boolean;
}) {
  const [status, setStatus] = useState(initialStatus);
  const [endpoint, setEndpoint] = useState(initialEndpoint);
  const [qtext, setQ] = useState("");
  const [page, setPage] = useState(1);
  const [entry, setEntry] = useState<{ ts: number; seq: number } | null>(null);
  const p = new URLSearchParams({ page: String(page), pageSize: "10" });
  if (w) { p.set("from", String(w.from)); p.set("to", String(w.to)); } else p.set("range", range ?? "6h");
  if (status !== "all") p.set("status", status);
  if (endpoint) p.set("endpoint", endpoint);
  if (qtext) p.set("q", qtext);
  const { data, isLoading } = useQuery<Paged<any> & { sampling: { failed_per_min: number; ok_per_min: number } }>({
    queryKey: ["svc-requests", serviceId, p.toString()], queryFn: () => api(`/api/omn-services/${serviceId}/requests?${p}`), placeholderData: keepPreviousData,
    refetchInterval: w ? false : 30000,
  });
  const isCode = /^\d{3}$/.test(status);
  const tabs = failedOnly ? (status === "empty_200" ? [...FAILED_TABS, { id: "empty_200", label: "Empty 200" }] : FAILED_TABS) : STATUS_TABS;
  const base = failedOnly ? "failed" : "all";
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <Segmented value={isCode ? base : status} onChange={(v) => { setStatus(v); setPage(1); }} options={tabs} />
        {isCode && <span className="text-xs rounded bg-accent/10 px-2 py-1">HTTP {status} <button className="ml-1 text-muted" onClick={() => setStatus(base)}>×</button></span>}
        {endpoint && <span className="text-xs rounded bg-accent/10 px-2 py-1 font-mono">{endpoint}{!lockEndpoint && <button className="ml-1 text-muted" onClick={() => { setEndpoint(""); setPage(1); }}>×</button>}</span>}
        <input className="input py-1 w-52 text-xs ml-auto" placeholder="Path contains…" value={qtext} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      </div>
      {isLoading ? <Spinner /> : (
        <div className="overflow-x-auto"><table className="w-full">
          <thead><tr>{["Time", "Status", "Method", "Request", "Time taken", "Bytes", "Client", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{(data?.rows ?? []).map((r: any) => (
            <tr key={`${r.ts}-${r.seq}`} className="hover:bg-panel2/60 cursor-pointer" onClick={() => setEntry({ ts: r.ts, seq: r.seq })} title="Open the raw access-log line">
              <td className="td text-xs whitespace-nowrap">{dateTime(r.ts)}</td>
              <td className="td"><span className="text-xs font-semibold rounded px-1.5 py-0.5 bg-panel2" style={{ color: statusColor(r.status) }}>{r.status}{r.reason === "empty_200" && " empty"}</span></td>
              <td className="td text-xs font-mono">{r.method}</td>
              <td className="td font-mono text-xs break-all max-w-xl">{r.path}{r.vhost && <span className="text-muted"> @{r.vhost}</span>}</td>
              <td className="td text-xs">{ms(r.duration_ms)}</td><td className="td text-xs tabular-nums">{num(r.bytes)}</td>
              <td className="td font-mono text-xs">{r.client_ip}</td>
              <td className="td text-right"><FileText size={13} className="text-muted inline" /></td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      {!isLoading && !data?.rows.length && <div className="text-xs text-muted py-3 text-center">No requests match.</div>}
      <Pager page={data?.page ?? page} total={data?.total ?? 0} onPage={setPage} noun="requests" />
      {data?.sampling && <div className="text-[10px] text-muted px-4 -mt-1 pb-1">Counts in the tiles and charts are exact. This list keeps every failure (up to {data.sampling.failed_per_min}/min) and up to {data.sampling.ok_per_min} successful requests per minute.</div>}
      {entry && <LogEntryModal serviceId={serviceId} ts={entry.ts} seq={entry.seq} onClose={() => setEntry(null)} />}
    </div>
  );
}

/** The raw access-log line of one request, with 5 lines before and 10 after, read from the server. */
export function LogEntryModal({ serviceId, ts, seq, url, onClose }: { serviceId?: number; ts: number; seq: number; url?: string; onClose: () => void }) {
  const src = url ?? `/api/omn-services/${serviceId}/log-entry?ts=${ts}&seq=${seq}`;
  const { data, isLoading, error } = useQuery<any>({ queryKey: ["log-entry", src], queryFn: () => api(src), retry: false });
  return (
    <Modal wide="xl" title={<span className="inline-flex items-center gap-2"><FileText size={15} />Access-log entry</span>} onClose={onClose}>
      {isLoading ? <div className="flex items-center gap-2 text-sm text-muted"><Loader2 size={14} className="animate-spin" />Reading the log file on the server…</div>
        : error ? <div className="text-sm text-crit">{(error as any).message}</div> : data && <>
          <div className="grid grid-cols-2 md:grid-cols-6 gap-2 text-xs mb-3">
            <KV k="Time" v={dateTime(data.request.ts)} /><KV k="Status" v={<span style={{ color: statusColor(data.request.status) }}>{data.request.status}</span>} />
            <KV k="Method" v={data.request.method} /><KV k={data.request.endpoint ? "Endpoint" : "Request"} v={data.request.endpoint ?? data.request.path} mono /><KV k="Time taken" v={ms(data.request.duration_ms)} /><KV k="Client" v={data.request.client_ip} mono />
          </div>
          <div className="text-xs text-muted mb-1 font-mono">{data.file}{data.found && ` · line ${num(data.line)}`}{data.candidates > 1 && ` · ${data.candidates} identical requests in that second, showing the first`}{data.filtered && <span className="font-sans"> · only this API's lines are shown around it</span>}</div>
          {data.found ? (
            <pre className="bg-black/85 text-[#d4d4d4] rounded-lg p-2 text-[11px] leading-relaxed font-mono whitespace-pre-wrap break-all max-h-[55vh] overflow-auto">
              {data.lines.map((l: any) => <div key={l.n} className={clsx("flex", l.match && "bg-[#fbb315]/20")}><span className={clsx("w-16 shrink-0 text-right pr-3 select-none", l.match ? "text-[#fbb315] font-bold" : "text-[#666]")}>{l.match ? "▶" : ""}{l.n}</span><span className={clsx("flex-1", !l.match && "opacity-70")}>{l.text}</span></div>)}
            </pre>
          ) : <div className="text-sm text-serious">{data.message}</div>}
          {serviceId != null && <div className="mt-3 rounded-lg border border-line p-2.5">
            <div className="text-xs font-semibold mb-1">Response <span className="font-normal text-muted">— {data.request.status} · {num(data.request.bytes)} bytes · {data.request.duration_ms != null ? ms(data.request.duration_ms) : "time not in the log format"}. The access log never stores the response body.</span></div>
            <AppLogAt serviceId={serviceId} ts={data.request.ts} tzo={data.request.tzo} />
          </div>}
        </>}
    </Modal>
  );
}
const KV = ({ k, v, mono }: { k: string; v: ReactNode; mono?: boolean }) => <div><div className="text-muted text-[11px]">{k}</div><div className={clsx("font-medium truncate", mono && "font-mono")}>{v ?? "—"}</div></div>;

/** One clickable number of a summary. */
const Stat = ({ k, v, color, st, onPick }: { k: ReactNode; v: ReactNode; color?: string; st?: string; onPick?: (status: string) => void }) => (
  <button disabled={!onPick || !st} onClick={() => st && onPick?.(st)} className={clsx("rounded-lg bg-panel2 px-3 py-2 text-left", onPick && st && "hover:ring-1 hover:ring-accent")}>
    <div className="text-[11px] text-muted inline-flex items-center gap-1">{k}</div><div className="font-semibold tabular-nums" style={{ color }}>{v}</div>
  </button>
);

/** The failed calls of a period and nothing else: how many failed (and their share of all requests), the failing status codes,
 *  the endpoints that failed and the failed requests themselves. */
function FailedView({ serviceId, data, window: w, range }: { serviceId: number; data: any; window?: { from: number; to: number }; range?: string }) {
  const [st, setSt] = useState("failed");
  const [endpoint, setEndpoint] = useState("");
  const s: Summary = data.summary;
  const codes = (data.codes ?? []).filter((c: any) => c.status >= 400);
  const eps: any[] = data.endpoints ?? [];
  if (!s.failed) return <Empty icon={CheckCheck} title="No failed calls in this period">{s.total ? `All ${num(s.total)} requests succeeded.` : "There were no requests."}</Empty>;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-5 gap-2 text-sm">
        <Stat k="Failed calls" v={num(s.failed)} color={RED} st="failed" onPick={setSt} />
        <Stat k="4xx (client errors)" v={num(s.err_4xx)} color={s.err_4xx ? ORANGE : undefined} st="4xx" onPick={setSt} />
        <Stat k="5xx (server errors)" v={num(s.err_5xx)} color={s.err_5xx ? RED : undefined} st="5xx" onPick={setSt} />
        {s.empty_200 > 0 && <Stat k="Empty 200" v={num(s.empty_200)} st="empty_200" onPick={setSt} />}
        <Stat k="Share of all requests" v={`${(s.error_rate ?? 0).toFixed(1)}% of ${num(s.total)}`} />
      </div>
      <div className="grid lg:grid-cols-2 gap-4">
        <div><div className="text-sm font-medium mb-1">Failing status codes</div><CodeTable codes={codes} onPick={setSt} /></div>
        <div>
          <div className="text-sm font-medium mb-1">Endpoints that failed</div>
          {!eps.length ? <div className="text-xs text-muted">None.</div> : <table className="w-full text-xs">
            <thead><tr><th className="text-left text-muted font-normal pb-1">Endpoint</th><th className="text-right text-muted font-normal pb-1">Failed</th><th className="text-right text-muted font-normal pb-1">4xx</th><th className="text-right text-muted font-normal pb-1">5xx</th></tr></thead>
            <tbody>{eps.map((e: any) => (
              <tr key={e.endpoint} className={clsx("hover:bg-panel2 cursor-pointer", endpoint === e.endpoint && "bg-accent/10")} onClick={() => setEndpoint(endpoint === e.endpoint ? "" : e.endpoint)} title="List only this endpoint's failed calls">
                <td className="py-1 font-mono break-all">{e.endpoint}</td><td className="py-1 text-right tabular-nums" style={{ color: RED }}>{num(e.failed)}</td>
                <td className="py-1 text-right tabular-nums">{num(e.err_4xx)}</td><td className="py-1 text-right tabular-nums">{num(e.err_5xx)}</td>
              </tr>))}</tbody></table>}
        </div>
      </div>
      <div>
        <div className="text-sm font-medium mb-1">Failed requests</div>
        <RequestsTable key={`${st}|${endpoint}`} serviceId={serviceId} window={w} range={range} status={st} endpoint={endpoint} failedOnly />
      </div>
    </div>
  );
}

/** A chart point / peak hour clicked: one time window for everything in it. `failedOnly` (Failed calls chart): only the failed calls. */
export function IntervalModal({ serviceId, from, to, title, failedOnly, onClose }: { serviceId: number; from: number; to: number; title?: string; failedOnly?: boolean; onClose: () => void }) {
  const { data, isLoading } = useQuery<any>({ queryKey: ["svc-interval", serviceId, from, to, !!failedOnly], queryFn: () => api(`/api/omn-services/${serviceId}/interval?from=${from}&to=${to}${failedOnly ? "&failed=1" : ""}`) });
  const [status, setStatus] = useState("all");
  const [endpoint, setEndpoint] = useState("");
  const w = data ? { from: data.from, to: data.to } : { from, to };
  const head = failedOnly ? "Failed calls" : title ?? "Requests";
  return (
    <Modal wide="xl" title={`${head} · ${windowLabel(w.from, w.to)}`} onClose={onClose}>
      {isLoading ? <Spinner /> : data && (failedOnly ? <FailedView serviceId={serviceId} data={data} window={w} /> : <div className="space-y-4">
        <SummaryGrid s={data.summary} onStatus={(s) => setStatus(s)} />
        <div className="grid lg:grid-cols-2 gap-4">
          <div><div className="text-sm font-medium mb-1">HTTP status codes</div><CodeTable codes={data.codes} onPick={setStatus} /></div>
          <div>
            <div className="text-sm font-medium mb-1">Most requested endpoints</div>
            {!data.endpoints.length ? <div className="text-xs text-muted">None.</div> : <table className="w-full text-xs"><tbody>{data.endpoints.map((e: any) => (
              <tr key={e.endpoint} className="hover:bg-panel2 cursor-pointer" onClick={() => setEndpoint(e.endpoint)}>
                <td className="py-1 font-mono break-all">{e.endpoint}</td><td className="py-1 text-right tabular-nums">{num(e.total)}</td>
                <td className="py-1 text-right tabular-nums" style={{ color: e.failed ? RED : undefined }}>{num(e.failed)} failed</td><td className="py-1 text-right">{ms(e.avg_ms)}</td>
              </tr>))}</tbody></table>}
          </div>
        </div>
        <div>
          <div className="text-sm font-medium mb-1">Requests <span className="text-xs text-muted font-normal">{windowLabel(w.from, w.to)} — the same period as the numbers above</span></div>
          <RequestsTable key={`${status}|${endpoint}`} serviceId={serviceId} window={w} status={status} endpoint={endpoint} />
        </div>
      </div>)}
    </Modal>
  );
}

/** Requests tile / Successful / Failed clicked: status codes + list, for the selected range. Failed → only the failed calls. */
export function RequestsModal({ serviceId, range, window: w, status = "all", title, onClose }: { serviceId: number; range: string; window?: { from: number; to: number }; status?: string; title: string; onClose: () => void }) {
  const failedOnly = status === "failed";
  const qs = (w ? `from=${w.from}&to=${w.to}` : `range=${range}`) + (failedOnly ? "&failed=1" : "");
  const { data } = useQuery<any>({ queryKey: ["svc-codes", serviceId, qs], queryFn: () => api(`/api/omn-services/${serviceId}/status-codes?${qs}`) });
  const [st, setSt] = useState(status);
  return (
    <Modal wide="xl" title={title} onClose={onClose}>
      {failedOnly ? (data ? <FailedView serviceId={serviceId} data={data} window={w} range={range} /> : <Spinner />) : <div className="space-y-4">
        <SummaryGrid s={data?.summary} onStatus={setSt} />
        <div><div className="text-sm font-medium mb-1">HTTP status codes</div>{data ? <CodeTable codes={data.codes} onPick={setSt} /> : <Spinner />}</div>
        <RequestsTable key={st} serviceId={serviceId} range={range} window={w} status={st} />
      </div>}
    </Modal>
  );
}

const KIND_ICON: Record<string, any> = { pm2: Boxes, tmux: TerminalSquare, systemd: Cog };

/** The API calls themselves in a window (one tab per API), each row opens its access-log line. */
function ApiCalls({ apis, window: w, onOpen }: { apis: { id: number; name: string; total?: number }[]; window: { from: number; to: number }; onOpen: (id: number) => void }) {
  const first = apis.find((a) => (a.total ?? 0) > 0) ?? apis[0];
  const [sel, setSel] = useState<number | null>(first?.id ?? null);
  if (!apis.length || sel == null) return null;
  return (
    <div className="rounded-lg border border-line p-3">
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <span className="text-sm font-medium">API calls {windowLabel(w.from, w.to)}</span>
        {apis.length > 1 && <Segmented value={String(sel)} onChange={(v) => setSel(Number(v))} options={apis.map((a) => ({ id: String(a.id), label: `${a.name}${a.total != null ? ` (${num(a.total)})` : ""}` }))} />}
        <button className="btn text-xs ml-auto" onClick={() => onOpen(sel)}><ExternalLink size={12} />Status codes and endpoints</button>
      </div>
      <RequestsTable key={sel} serviceId={sel} window={w} />
    </div>
  );
}

/** CPU / memory point of a process clicked: that moment + the requests its APIs handled (or why there are none). */
export function ProcPointModal({ processId, t, bin, from: rFrom, to: rTo, onClose }: { processId: number; t?: number; bin?: number; from?: number; to?: number; onClose: () => void }) {
  const qs = rFrom != null && rTo != null ? `from=${rFrom}&to=${rTo}` : `t=${t}&bin=${bin}`;
  const { data, isLoading } = useQuery<any>({ queryKey: ["proc-point", processId, qs], queryFn: () => api(`/api/processes/${processId}/point?${qs}`) });
  const [drill, setDrill] = useState<number | null>(null);
  const win = data ? (data.api_window ?? { from: data.from, to: data.to }) : null;
  return (
    <Modal wide="xl" title={data ? `${data.process.display_name} · ${windowLabel(data.from, data.to)}` : "Loading…"} onClose={onClose}>
      {isLoading || !data ? <Spinner /> : <div className="space-y-4">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-sm">
          <Box k="CPU (average)" v={data.metrics?.cpu != null ? `${data.metrics.cpu}%` : "—"} /><Box k="CPU (peak)" v={data.metrics?.cpu_max != null ? `${data.metrics.cpu_max}%` : "—"} />
          <Box k="Memory (average)" v={data.metrics?.mem_mb != null ? `${data.metrics.mem_mb} MB` : "—"} /><Box k="Memory (peak)" v={data.metrics?.mem_max != null ? `${data.metrics.mem_max} MB` : "—"} />
        </div>
        {!data.metrics?.samples && <div className="text-xs text-muted">No sample was recorded in this interval (process samples are taken every 60 s).</div>}
        {data.requests ? <>
          <div className="text-sm font-medium">Requests handled by {data.apis.map((a: any) => a.name).join(", ")} · {windowLabel(win.from, win.to)}</div>
          <SummaryGrid s={data.requests} />
          <div className="grid md:grid-cols-2 gap-4">
            <div><div className="text-xs font-medium mb-1">Status codes (what Apache answered)</div><CodeTable codes={data.requests.codes} /></div>
            <div><div className="text-xs font-medium mb-1">Top endpoints</div>{data.requests.endpoints.map((e: any) => <div key={e.endpoint} className="flex text-xs gap-2"><span className="font-mono truncate flex-1">{e.endpoint}</span><span className="tabular-nums">{num(e.total)}</span></div>)}</div>
          </div>
          <div className="rounded-lg border border-line p-3">
            <div className="flex flex-wrap items-center gap-2 mb-2">
              <span className="text-sm font-medium">API calls with this process's CPU / memory at that moment</span>
              <span className="text-[11px] text-muted">expand a call: Apache's answer next to what the app logged — e.g. the app returned 200 but Apache answered 404</span>
              {data.apis.length === 1 && <button className="btn text-xs ml-auto" onClick={() => setDrill(data.apis[0].id)}><ExternalLink size={12} />Status codes and endpoints</button>}
            </div>
            <ProcRequestsTable processId={processId} from={win.from} to={win.to} />
          </div>
        </> : <div className="rounded-lg bg-panel2 px-3 py-2 text-sm text-muted">Request-level metrics are not available: no API is mapped to this process. Map one in API Visualization → Edit API → "Runs on", or use "Reverse proxies" below the graphs.</div>}
      </div>}
      {drill && win && <IntervalModal serviceId={drill} from={win.from} to={win.to} onClose={() => setDrill(null)} />}
    </Modal>
  );
}

/** The API calls a process served in a window (pages of 10), with its CPU / memory at each call; a row expands to request + response. */
export function ProcRequestsTable({ processId, from, to }: { processId: number; from: number; to: number }) {
  const [status, setStatus] = useState("all");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<string | null>(null);
  const p = new URLSearchParams({ from: String(from), to: String(to), page: String(page), pageSize: "10" });
  if (status !== "all") p.set("status", status);
  const { data, isLoading } = useQuery<any>({ queryKey: ["proc-requests", processId, p.toString()], queryFn: () => api(`/api/processes/${processId}/requests?${p}`), placeholderData: keepPreviousData });
  return (
    <div>
      <Segmented value={status} onChange={(v) => { setStatus(v); setPage(1); }} options={STATUS_TABS} />
      {isLoading ? <Spinner /> : (
        <div className="overflow-x-auto mt-2"><table className="w-full text-xs">
          <thead><tr>{["", "Time", "API", "Method", "Request", "Apache answered", "Time taken", "Process CPU", "Process memory"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{(data?.rows ?? []).map((r: any) => {
            const k = `${r.service_id}-${r.ts}-${r.seq}`;
            return [
              <tr key={k} className="hover:bg-panel2/60 cursor-pointer" onClick={() => setOpen(open === k ? null : k)} title="Show the request and the response">
                <td className="td w-5 text-muted">{open === k ? "▾" : "▸"}</td>
                <td className="td whitespace-nowrap">{dateTime(r.ts)}</td><td className="td">{r.api}</td><td className="td font-mono">{r.method}</td>
                <td className="td font-mono break-all max-w-md">{r.path}</td>
                <td className="td"><b style={{ color: statusColor(r.status) }}>{r.status}</b></td>
                <td className="td">{ms(r.duration_ms)}</td>
                <td className="td tabular-nums">{r.cpu != null ? `${r.cpu}%` : "—"}</td><td className="td tabular-nums">{r.mem_mb != null ? `${num(r.mem_mb)} MB` : "—"}</td>
              </tr>,
              open === k && <tr key={`${k}-o`}><td colSpan={9} className="px-3 pb-3"><RequestResponse r={{ ...r, ip: r.client_ip }} serviceId={r.service_id} /></td></tr>,
            ];
          })}</tbody>
        </table></div>
      )}
      {!isLoading && !data?.rows?.length && <div className="text-xs text-muted py-3 text-center">No API calls in this window.</div>}
      <Pager page={data?.page ?? 1} total={data?.total ?? 0} onPage={setPage} noun="calls" />
    </div>
  );
}

/** Server CPU / RAM point clicked: resources at that time, the processes that used the most, and the APIs it served. */
export function ServerPointModal({ serverId, t, bin, onClose }: { serverId: number; t: number; bin: number; onClose: () => void }) {
  const { data, isLoading } = useQuery<any>({ queryKey: ["server-point", serverId, t, bin], queryFn: () => api(`/api/servers/${serverId}/point?t=${t}&bin=${bin}`) });
  const [drill, setDrill] = useState<number | null>(null);
  const m = data?.metrics ?? {};
  return (
    <Modal wide="xl" title={data ? `Server at ${windowLabel(data.from, data.to)}` : "Loading…"} onClose={onClose}>
      {isLoading || !data ? <Spinner /> : <div className="space-y-4">
        <div className="grid grid-cols-3 md:grid-cols-6 gap-2 text-sm">
          <Box k="CPU avg" v={m.cpu != null ? `${m.cpu}%` : "—"} /><Box k="CPU peak" v={m.cpu_max != null ? `${m.cpu_max}%` : "—"} /><Box k="RAM avg" v={m.ram != null ? `${m.ram}%` : "—"} />
          <Box k="RAM peak" v={m.ram_max != null ? `${m.ram_max}%` : "—"} /><Box k="Disk" v={m.disk != null ? `${m.disk}%` : "—"} /><Box k="Load" v={m.load1 ?? "—"} />
        </div>
        <div>
          <div className="text-sm font-medium mb-1">Processes using the most CPU / memory then <span className="text-xs text-muted font-normal">sorted by average CPU, then memory · click one to open it</span></div>
          {!data.top.length ? <div className="text-xs text-muted">No process samples in this interval (PM2 apps and monitored processes are sampled every 60 s).</div> : (
            <table className="w-full text-xs"><thead><tr>{["Process", "CPU avg", "CPU peak", "Memory avg", "Memory peak"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody>{data.top.map((p: any) => { const I = KIND_ICON[p.kind] ?? Boxes; return (
                <tr key={p.id} className="hover:bg-panel2/60"><td className="td"><Link to={`/servers/${serverId}?proc=${p.id}&kind=${p.kind}&name=${encodeURIComponent(p.display_name)}`} onClick={onClose}
                  className="inline-flex items-center gap-1.5 hover:text-accent hover:underline" title={`Open ${p.display_name}`}><I size={12} />{p.display_name}{p.space === "sudo" && <span className="text-[10px] text-serious">sudo</span>}</Link></td>
                  <td className="td tabular-nums">{p.cpu ?? "—"}%</td><td className="td tabular-nums">{p.cpu_max != null ? `${p.cpu_max}%` : "—"}</td>
                  <td className="td tabular-nums">{p.mem_mb ?? "—"} MB</td><td className="td tabular-nums">{p.mem_max != null ? `${p.mem_max} MB` : "—"}</td></tr>); })}</tbody></table>
          )}
        </div>
        {data.apis.length > 0 && <div>
          <div className="text-sm font-medium mb-1">APIs on this server, {windowLabel(data.api_window.from, data.api_window.to)}</div>
          <table className="w-full text-xs"><thead><tr>{["API", "Requests", "Successful", "4xx", "5xx", "Average", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{data.apis.map((a: any) => (
              <tr key={a.id}><td className="td font-medium">{a.name}</td><td className="td tabular-nums">{num(a.total)}</td><td className="td tabular-nums">{num(a.ok)}</td>
                <td className="td tabular-nums">{num(a.err_4xx)}</td><td className="td tabular-nums">{num(a.err_5xx)}</td><td className="td">{ms(a.avg_ms)}</td>
                <td className="td text-right"><button className="btn text-xs" onClick={() => setDrill(a.id)}>Details</button> <Link className="btn text-xs" to={`/api-viz/${a.id}`} onClick={onClose}>Open API</Link></td></tr>))}</tbody></table>
          <div className="mt-3"><ApiCalls apis={data.apis} window={data.api_window} onOpen={setDrill} /></div>
        </div>}
      </div>}
      {drill && data && <IntervalModal serviceId={drill} from={data.api_window.from} to={data.api_window.to} onClose={() => setDrill(null)} />}
    </Modal>
  );
}
const Box = ({ k, v }: { k: string; v: ReactNode }) => <div className="rounded-lg bg-panel2 px-3 py-2"><div className="text-[11px] text-muted">{k}</div><div className="font-semibold tabular-nums">{v}</div></div>;
