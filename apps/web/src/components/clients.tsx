import { useMemo, useState } from "react";
import { useQuery, keepPreviousData } from "@tanstack/react-query";
import clsx from "clsx";
import { ShieldAlert, Search, Loader2, ChevronDown, ChevronRight } from "lucide-react";
import { api } from "../lib/api";
import { Modal, Segmented, Spinner, Empty, Toggle } from "./ui";
import { Pager } from "./Pager";
import { TimeChart, seriesColor } from "./Chart";
import { CodeTable, statusColor, windowLabel } from "./drill";
import { dateTime, ms, num } from "../lib/format";

const RED = "#dc3c3d", ORANGE = "#f18a59", GREEN = "#0aac23";
const countFmt = (v: number) => (Number.isInteger(v) ? num(v) : "");

/** Client IPs (exact per hour): requests, 2xx / 4xx / 5xx, distinct endpoints; scanners flagged. `base`: /api/servers/:id or /api/omn-services/:id */
export function ClientsTable({ base, range, title = "Clients (IP addresses)", hint }: { base: string; range: string; title?: string; hint?: string }) {
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState("total");
  const [scans, setScans] = useState(false);
  const [qtext, setQ] = useState("");
  const [ip, setIp] = useState<string | null>(null);
  const [showScans, setShowScans] = useState(false);
  const p = new URLSearchParams({ range, page: String(page), pageSize: "10", sort });
  if (scans) p.set("scans", "1");
  if (qtext) p.set("q", qtext);
  const { data, isLoading } = useQuery<any>({ queryKey: ["clients", base, p.toString()], queryFn: () => api(`${base}/clients?${p}`), placeholderData: keepPreviousData, refetchInterval: 60000 });
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <span className="text-sm font-medium">{title}</span>
        {hint && <span className="text-xs text-muted">{hint}</span>}
        {!!data?.scans && <button type="button" onClick={() => setShowScans(!showScans)} className="inline-flex items-center gap-1 text-xs rounded-full bg-crit/10 text-crit px-2 py-0.5 hover:bg-crit/20" title="Show the flagged IP addresses">
          <ShieldAlert size={12} />{data.scans} possible scan{data.scans > 1 ? "s" : ""} · {showScans ? "hide" : "view IPs"}</button>}
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <label className="inline-flex items-center gap-1.5 text-xs text-muted" title="On: the list shows only the IPs flagged as a possible scan. Off: every client.">Show only possible scans <Toggle checked={scans} onChange={(v) => { setScans(v); setPage(1); }} /></label>
          <Segmented value={sort} onChange={(v) => { setSort(v); setPage(1); }} options={[{ id: "total", label: "Most requests" }, { id: "failed", label: "Most failures" }, { id: "paths", label: "Most URLs" }]} />
          <div className="relative"><Search size={12} className="absolute left-2.5 top-2.5 text-muted" /><input className="input pl-7 py-1.5 w-40 text-xs" placeholder="IP…" value={qtext} onChange={(e) => { setQ(e.target.value); setPage(1); }} /></div>
        </div>
      </div>
      {showScans && !!data?.scan_ips?.length && (
        <div className="mb-3 rounded-lg border border-crit/30 bg-crit/5 p-2.5">
          <div className="text-xs font-medium mb-1.5 inline-flex items-center gap-1 text-crit"><ShieldAlert size={12} />Possible scan IPs in the last {range} <span className="text-muted font-normal">— click one for what it requested</span></div>
          <div className="overflow-x-auto"><table className="w-full text-xs">
            <thead><tr>{["IP address", "Requests", "4xx (refused)", "5xx", "Different URLs", "First seen", "Last seen"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{data.scan_ips.map((c: any) => (
              <tr key={c.ip} className="cursor-pointer hover:bg-panel2/60" onClick={() => setIp(c.ip)}>
                <td className="td font-mono font-medium text-crit">{c.ip}</td><td className="td tabular-nums">{num(c.total)}</td>
                <td className="td tabular-nums">{num(c.err_4xx)} <span className="text-muted">({Math.round((c.err_4xx / Math.max(1, c.total)) * 100)}%)</span></td>
                <td className="td tabular-nums">{num(c.err_5xx)}</td><td className="td tabular-nums">{num(c.paths)}</td>
                <td className="td whitespace-nowrap">{dateTime(c.first)}</td><td className="td whitespace-nowrap">{dateTime(c.last)}</td>
              </tr>))}</tbody>
          </table></div>
        </div>
      )}
      {isLoading ? <Spinner /> : !data?.rows?.length ? <div className="text-xs text-muted py-3 text-center">No clients in the last {range}.</div> : (
        <div className="overflow-x-auto"><table className="w-full text-xs">
          <thead><tr>{["Client IP", "Requests", "2xx / 3xx", "4xx", "5xx", "Different URLs", "First seen", "Last seen"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data.rows.map((c: any) => (
            <tr key={c.ip} className={clsx("cursor-pointer hover:bg-panel2/60", c.scan && "bg-crit/5")} onClick={() => c.ip !== "(other)" && setIp(c.ip)} title="What did this client request?">
              <td className="td font-mono">{c.ip}{c.scan && <span className="ml-2 inline-flex items-center gap-0.5 text-[10px] rounded bg-crit/15 text-crit px-1.5"><ShieldAlert size={10} />possible scan</span>}</td>
              <td className="td tabular-nums font-medium">{num(c.total)}</td><td className="td tabular-nums">{num(c.ok)}</td>
              <td className="td tabular-nums" style={{ color: c.err_4xx ? ORANGE : undefined }}>{num(c.err_4xx)}</td>
              <td className="td tabular-nums" style={{ color: c.err_5xx ? RED : undefined }}>{num(c.err_5xx)}</td>
              <td className="td tabular-nums">{num(c.paths)}</td>
              <td className="td whitespace-nowrap">{dateTime(c.first)}</td><td className="td whitespace-nowrap">{dateTime(c.last)}</td>
            </tr>))}</tbody>
        </table></div>
      )}
      <Pager page={data?.page ?? 1} total={data?.total ?? 0} onPage={setPage} noun="clients" />
      {ip && <ClientModal base={base} ip={ip} range={range} onClose={() => setIp(null)} />}
    </div>
  );
}

/** Requests read from the log (newest first, pages of 10); a row expands to its raw line. */
const HTTP_TEXT: Record<number, string> = { 200: "OK", 201: "Created", 204: "No Content", 206: "Partial Content", 301: "Moved Permanently", 302: "Found", 304: "Not Modified",
  400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout", 409: "Conflict", 413: "Payload Too Large",
  429: "Too Many Requests", 499: "Client Closed Request", 500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout" };

/** What the API's own process logged within ±3 s of a request (often the response it sent). */
export function AppLogAt({ serviceId, ts, tzo }: { serviceId: number; ts: number; tzo?: number | null }) {
  const { data, isLoading, error } = useQuery<any>({ queryKey: ["app-log", serviceId, ts, tzo], queryFn: () => api(`/api/omn-services/${serviceId}/app-log?ts=${ts}&tzo=${tzo ?? 0}`), retry: false });
  if (isLoading) return <div className="text-[11px] text-muted inline-flex items-center gap-1"><Loader2 size={11} className="animate-spin" />Reading the app's log at that moment…</div>;
  if (error) return <div className="text-[11px] text-crit">{(error as any).message}</div>;
  return (
    <div>
      <div className="text-[11px] text-muted mb-1">
        {data.process?.kind === "tmux"
          ? <>Timestamped screen captures near this request from <b className="text-ink">{data.process.name}</b> (they show pane output, not a response-specific log):</>
          : <>What {data.process ? <b className="text-ink">{data.process.name}</b> : "the app"} logged within ±3 s{data.process ? ` (${data.process.kind} log)` : ""}:</>}
      </div>
      {data.lines.length ? <pre className="bg-black/85 text-[#d4d4d4] rounded p-2 text-[11px] whitespace-pre-wrap break-all max-h-60 overflow-auto">{data.lines.join("\n")}</pre>
        : <div className="text-[11px] text-muted">{data.note}</div>}
    </div>
  );
}

/** The request's body (POST / PUT payload), read from Apache's ModSecurity audit log when the API has one set. */
function RequestBody({ r }: { r: any }) {
  const p = r.payload as { content_type: string | null; truncated: boolean; body: string } | null | undefined;
  if (p) {
    let text = p.body;
    // a large body is shown as it came: laying out megabytes of JSON would hold up the page
    if (/^[[{]/.test(text) && text.length < 1_000_000) { try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* cut: show as kept */ } }
    return (
      <div className="mb-2">
        <div className="text-[11px] text-muted mb-0.5">Request body{p.content_type ? ` · ${p.content_type}` : ""}{p.body.length >= 10_240 ? ` · ${Math.round(p.body.length / 1024).toLocaleString()} KB` : ""}{p.truncated ? " · cut: larger than the server logs" : ""}</div>
        <pre className="bg-black/85 text-[#d4d4d4] rounded p-2 text-[11px] whitespace-pre-wrap break-all max-h-60 overflow-auto">{text}</pre>
      </div>
    );
  }
  if (r.payload === undefined || /^(GET|HEAD|OPTIONS)$/i.test(r.method ?? "")) return null;   // no body expected, or a list that never has them
  return <div className="text-[11px] text-muted mb-2">Request body: {r.body_capture ? "not captured for this request" : "not logged — add a “bodies” log file to this API"}</div>;
}

/** The parameters sent in the URL, decoded and readable (JSON values laid out); nothing for a URL without any. */
function QueryParams({ path }: { path?: string | null }) {
  const i = path?.indexOf("?") ?? -1;
  if (i < 0) return null;
  const decode = (s: string) => { try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; } };
  const rows = path!.slice(i + 1).split("&").filter(Boolean).map((kv) => {
    const e = kv.indexOf("=");
    let v = decode(e < 0 ? "" : kv.slice(e + 1));
    if (/^[[{]/.test(v)) { try { v = JSON.stringify(JSON.parse(v), null, 2); } catch { /* not JSON: as sent */ } }
    return [decode(e < 0 ? kv : kv.slice(0, e)), v] as const;
  });
  return (
    <div className="mb-2">
      <div className="text-[11px] text-muted mb-0.5">Parameters</div>
      <pre className="bg-black/85 text-[#d4d4d4] rounded p-2 text-[11px] whitespace-pre-wrap break-all max-h-60 overflow-auto">{rows.map(([k, v]) => `${k} = ${v}`).join("\n")}</pre>
    </div>
  );
}

/** What a request carried: its URL parameters and its body. */
export const Payload = ({ r }: { r: any }) => <><QueryParams path={r.path} /><RequestBody r={r} /></>;

/** A status code. (A 401 the client retried with success is a success and never listed.) */
export const StatusCode = ({ r }: { r: any }) => <b style={{ color: statusColor(r.status) }}>{r.status}</b>;

type AuthRow = { endpoint: string; api: string; calls: number; clients: number; callers: number; ip: string; ips: { ip: string; n: number }[]; who: "one" | "some" | "all" };
type AuthIp = { ip: string; n: number; endpoints: number; last: number };

/** The 401s of a period that were not retried with success: per endpoint (one client, some of them, or everyone) and per client IP.
 *  An IP opens its requests read from the log: of that endpoint only, or every path it asked for. Nothing when there are none. */
export function Unauthorized({ query, win, range, serviceId }: { query: string; win?: { from: number; to: number } | null; range?: string; serviceId?: number }) {
  const { data } = useQuery<{ total: number; server_id: number | null; ips: AuthIp[]; rows: AuthRow[] }>({
    queryKey: ["auth-failures", query], queryFn: () => api(`/api/auth-failures?${query}`) });
  const [view, setView] = useState("endpoints");
  const [open, setOpen] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [pick, setPick] = useState<{ ip: string; endpoint?: string } | null>(null);
  if (!data?.rows.length) return null;
  const canOpen = data.server_id != null;
  const IpLink = ({ ip, endpoint, children }: { ip: string; endpoint?: string; children: React.ReactNode }) => canOpen
    ? <button type="button" className="font-mono hover:underline text-accent" onClick={(e) => { e.stopPropagation(); setPick({ ip, endpoint }); }}>{children}</button>
    : <span className="font-mono">{children}</span>;
  return (
    <div className="rounded-lg border border-line p-3">
      <div className="flex items-center gap-2 mb-1">
        <span className="text-sm font-medium">401 Unauthorized</span>
        <div className="ml-auto"><Segmented value={view} onChange={(v) => { setView(v); setPage(1); }}
          options={[{ id: "endpoints", label: `Endpoints · ${num(data.total)}` }, { id: "ips", label: `IPs · ${num(data.ips.length)}` }]} /></div>
      </div>
      {view === "endpoints" ? (
        <div className="overflow-x-auto"><table className="w-full text-xs">
          <thead><tr>{["", "Endpoint", "401s", "Who"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data.rows.map((r) => {
            const k = `${r.api}|${r.endpoint}`;
            return [
              <tr key={k} className="cursor-pointer hover:bg-panel2/60" onClick={() => setOpen(open === k ? null : k)}>
                <td className="td w-5 text-muted">{open === k ? <ChevronDown size={12} /> : <ChevronRight size={12} />}</td>
                <td className="td font-mono break-all">{r.endpoint}</td><td className="td tabular-nums">{num(r.calls)}</td>
                <td className="td whitespace-nowrap">{r.who === "one" ? <>Only <IpLink ip={r.ip} endpoint={r.endpoint}>{r.ip}</IpLink>{r.callers > 1 && <span className="text-muted"> of {num(r.callers)} clients</span>}</>
                  : r.who === "all" ? <b className="text-crit">Everyone ({num(r.clients)} clients)</b> : <>{num(r.clients)} of {num(r.callers)} clients</>}</td>
              </tr>,
              open === k && <tr key={`${k}-o`}><td colSpan={4} className="px-3 pb-2">
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">{r.ips.map((x) => <span key={x.ip}><IpLink ip={x.ip} endpoint={r.endpoint}>{x.ip}</IpLink> <span className="text-muted">× {num(x.n)}</span></span>)}</div>
              </td></tr>,
            ];
          })}</tbody>
        </table></div>
      ) : (<>
        <div className="overflow-x-auto"><table className="w-full text-xs">
          <thead><tr>{["Client IP", "401s", "Endpoints", "Last 401"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data.ips.slice((page - 1) * 10, page * 10).map((x) => (
            <tr key={x.ip} className={clsx(canOpen && "cursor-pointer hover:bg-panel2/60")} onClick={() => canOpen && setPick({ ip: x.ip })}>
              <td className="td font-mono">{x.ip}</td><td className="td tabular-nums font-medium">{num(x.n)}</td>
              <td className="td tabular-nums">{num(x.endpoints)}</td><td className="td whitespace-nowrap">{dateTime(x.last)}</td>
            </tr>))}</tbody>
        </table></div>
        <Pager page={page} total={data.ips.length} onPage={setPage} noun="IPs" />
      </>)}
      {pick && data.server_id != null && <ClientModal base={`/api/servers/${data.server_id}`} ip={pick.ip} range={range ?? "24h"} win={win} endpoint={pick.endpoint} serviceId={serviceId} onClose={() => setPick(null)} />}
    </div>
  );
}

/** One request in two halves: what the client asked (access-log line) and what it got back (status, size, time + the app's own log). */
export function RequestResponse({ r, serviceId }: { r: any; serviceId?: number }) {
  return (
    <div className="grid lg:grid-cols-2 gap-3 text-xs">
      <div className="rounded-lg border border-line p-2.5">
        <div className="font-semibold mb-1">Request</div>
        <div className="grid grid-cols-[90px_1fr] gap-y-0.5 mb-2">
          <span className="text-muted">Method</span><span className="font-mono">{r.method}</span>
          <span className="text-muted">URL</span><span className="font-mono break-all">{r.path}</span>
          <span className="text-muted">Client</span><span className="font-mono">{r.ip ?? r.client_ip}{r.vhost ? ` → ${r.vhost}` : ""}</span>
          <span className="text-muted">Time</span><span>{dateTime(r.ts)}</span>
        </div>
        <Payload r={r} />
        {r.text && <><div className="text-[11px] text-muted mb-0.5">Access-log line</div><pre className="bg-black/85 text-[#d4d4d4] rounded p-2 text-[11px] whitespace-pre-wrap break-all">{r.text}</pre></>}
      </div>
      <div className="rounded-lg border border-line p-2.5">
        <div className="font-semibold mb-1">Response</div>
        <div className="grid grid-cols-[90px_1fr] gap-y-0.5 mb-2">
          <span className="text-muted">Status</span><span><StatusCode r={r} /> {HTTP_TEXT[r.status] ?? ""}</span>
          <span className="text-muted">Size</span><span>{num(r.bytes)} bytes</span>
          <span className="text-muted">Time taken</span><span>{r.duration_us != null ? ms(r.duration_us / 1000) : r.duration_ms != null ? ms(r.duration_ms) : "not in the log format (%D)"}</span>
        </div>
        {serviceId ? <AppLogAt serviceId={serviceId} ts={r.ts} tzo={r.tzo} /> : <div className="text-[11px] text-muted">No app log.</div>}
      </div>
    </div>
  );
}

export function RequestLines({ requests, truncated, serviceId }: { requests: any[]; truncated?: boolean; serviceId?: number }) {
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState("all");
  const [open, setOpen] = useState<number | null>(null);
  const list = useMemo(() => requests.filter((r) => status === "all" || (status === "ok" ? r.status < 400 || r.retried : status === "4xx" ? r.status >= 400 && r.status < 500 && !r.retried : status === "5xx" ? r.status >= 500 : String(r.status) === status)), [requests, status]);
  const rows = list.slice((page - 1) * 10, page * 10);
  return (
    <div>
      <div className="flex items-center gap-2 mb-2">
        <Segmented value={/^\d{3}$/.test(status) ? "all" : status} onChange={(v) => { setStatus(v); setPage(1); }} options={[{ id: "all", label: "All" }, { id: "ok", label: "2xx / 3xx" }, { id: "4xx", label: "4xx" }, { id: "5xx", label: "5xx" }]} />
        {truncated && <span className="text-[11px] text-muted">showing the newest 3,000</span>}
      </div>
      <div className="overflow-x-auto"><table className="w-full text-xs">
        <thead><tr>{["", "Time", "Method", "Request (URL)", "Client", "Response status", "Response size", "Time taken"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => {
          const k = (page - 1) * 10 + i;
          return [
            <tr key={`r${k}`} className="hover:bg-panel2/60 cursor-pointer" onClick={() => setOpen(open === k ? null : k)} title="Show the request and its response">
              <td className="td w-5 text-muted">{open === k ? <ChevronDown size={12} /> : <ChevronRight size={12} />}</td>
              <td className="td whitespace-nowrap">{dateTime(r.ts)}</td>
              <td className="td font-mono">{r.method}</td><td className="td font-mono break-all max-w-lg"><div className="line-clamp-3">{r.path}{r.vhost && <span className="text-muted"> @{r.vhost}</span>}</div></td>
              <td className="td font-mono">{r.ip}</td>
              <td className="td"><StatusCode r={r} /> <span className="text-muted">{HTTP_TEXT[r.status] ?? ""}</span></td>
              <td className="td tabular-nums">{num(r.bytes)} B</td><td className="td">{r.duration_us != null ? ms(r.duration_us / 1000) : "—"}</td>
            </tr>,
            open === k && <tr key={`o${k}`}><td colSpan={8} className="px-3 pb-3"><RequestResponse r={r} serviceId={serviceId} /></td></tr>,
          ];
        })}</tbody>
      </table></div>
      {!list.length && <div className="text-xs text-muted py-3 text-center">No requests.</div>}
      <Pager page={page} total={list.length} onPage={setPage} noun="requests" />
    </div>
  );
}

const ClassTable = ({ rows, label, onPick }: { rows: any[]; label: string; onPick?: (k: string) => void }) => (
  <table className="w-full text-xs"><thead><tr>{[label, "Requests", "2xx / 3xx", "4xx", "5xx"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
    <tbody>{rows.slice(0, 15).map((e) => (
      <tr key={e.key} className={clsx(onPick && "cursor-pointer hover:bg-panel2/60")} onClick={() => onPick?.(e.key)}>
        <td className="td font-mono break-all">{e.key}</td><td className="td tabular-nums font-medium">{num(e.total)}</td><td className="td tabular-nums" style={{ color: e.ok ? GREEN : undefined }}>{num(e.ok)}</td>
        <td className="td tabular-nums" style={{ color: e.e4 ? ORANGE : undefined }}>{num(e.e4)}</td><td className="td tabular-nums" style={{ color: e.e5 ? RED : undefined }}>{num(e.e5)}</td>
      </tr>))}</tbody></table>
);

const perMinuteSeries = (pm: any[]) => [
  { name: "Requests", data: pm.map((m) => [m.t, m.total] as [number, number]), color: seriesColor(1), area: true },
  { name: "4xx", data: pm.map((m) => [m.t, m.e4] as [number, number]), color: ORANGE },
  { name: "5xx", data: pm.map((m) => [m.t, m.e5] as [number, number]), color: RED },
];

/** One client IP: when it came, what it asked for, what it got back. `win` (ms) instead of `range` for a chosen period;
 *  `endpoint`: list only its requests to that endpoint at first (one click shows every path). */
export function ClientModal({ base, ip, range, win, endpoint, serviceId, onClose }: { base: string; ip: string; range: string; win?: { from: number; to: number } | null; endpoint?: string; serviceId?: number; onClose: () => void }) {
  const when = win ? `from=${win.from}&to=${win.to}` : `range=${range}`;
  const { data, isLoading, error } = useQuery<any>({ queryKey: ["client", base, ip, when], queryFn: () => api(`${base}/client?ip=${encodeURIComponent(ip)}&${when}`) });
  const [ep, setEp] = useState<string | null>(endpoint ?? null);
  const shown = useMemo(() => (ep ? (data?.requests ?? []).filter((r: any) => r.endpoint === ep) : data?.requests ?? []), [data, ep]);
  const exact = (data?.hours ?? []).reduce((a: any, h: any) => ({ total: a.total + h.total, ok: a.ok + h.ok, e4: a.e4 + h.err_4xx, e5: a.e5 + h.err_5xx, paths: Math.max(a.paths, h.paths) }), { total: 0, ok: 0, e4: 0, e5: 0, paths: 0 });
  return (
    <Modal wide="xl" title={<span className="font-mono">{ip} <span className="font-sans text-sm text-muted font-normal">· {win ? windowLabel(win.from, win.to) : `last ${range}`}</span></span>} onClose={onClose}>
      {isLoading ? <div className="flex items-center gap-2 text-sm text-muted"><Loader2 size={14} className="animate-spin" />Reading this client's requests from the log…</div>
        : error ? <div className="text-sm text-crit">{(error as any).message}</div> : data && <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-2 text-sm">
            {[["Requests", exact.total], ["2xx / 3xx", exact.ok], ["4xx", exact.e4], ["5xx", exact.e5], ["Different URLs (max / hour)", exact.paths]].map(([k, v]) => (
              <div key={k as string} className="rounded-lg bg-panel2 px-3 py-2"><div className="text-[11px] text-muted">{k}</div><div className="font-semibold tabular-nums">{num(v as number)}</div></div>))}
          </div>
          {data.perMinute.length > 0 && <div><div className="text-sm font-medium mb-1">Requests per minute</div><TimeChart dots height={170} valueFormat={countFmt} series={perMinuteSeries(data.perMinute)} /></div>}
          <div className="grid lg:grid-cols-2 gap-4">
            <div><div className="text-sm font-medium mb-1">Endpoints it requested</div>{data.endpoints.length ? <ClassTable rows={data.endpoints} label="Endpoint" onPick={setEp} /> : <div className="text-xs text-muted">None found in the log.</div>}</div>
            <div><div className="text-sm font-medium mb-1">Status codes</div><CodeTable codes={data.codes} /></div>
          </div>
          <div><div className="flex flex-wrap items-center gap-2 mb-1"><span className="text-sm font-medium">Its requests</span>
              {ep ? <span className="inline-flex items-center gap-1.5 text-xs rounded-full bg-panel2 px-2 py-0.5">only <span className="font-mono break-all">{ep}</span>
                <button type="button" className="text-accent hover:underline" onClick={() => setEp(null)}>show all paths</button></span>
                : <span className="text-xs text-muted">· every path</span>}</div>
            {!data.connected ? <div className="text-xs text-serious">The server is not connected — only the hourly totals above are available.</div>
              : <RequestLines key={ep ?? ""} requests={shown} truncated={data.truncated} serviceId={serviceId ?? (/^\/api\/omn-services\/(\d+)$/.exec(base) ? Number(/(\d+)$/.exec(base)![1]) : undefined)} />}
          </div>
        </div>}
    </Modal>
  );
}

/** Web-traffic chart point clicked: every request of that interval (all sites / URLs), read from the access log. */
export function AccessIntervalModal({ serverId, from, to, onClose }: { serverId: number; from: number; to: number; onClose: () => void }) {
  const { data, isLoading, error } = useQuery<any>({ queryKey: ["access-interval", serverId, from, to], queryFn: () => api(`/api/servers/${serverId}/access-interval?from=${from}&to=${to}`) });
  const [ip, setIp] = useState<string | null>(null);
  return (
    <Modal wide="xl" title={`Web server requests ${windowLabel(from, to)}`} onClose={onClose}>
      {isLoading ? <div className="flex items-center gap-2 text-sm text-muted"><Loader2 size={14} className="animate-spin" />Reading the access log…</div>
        : error ? <div className="text-sm text-crit">{(error as any).message}</div> : data && <div className="space-y-4">
          {data.limited && <div className="text-xs text-serious">Showing the first 3 hours of this interval.</div>}
          {!data.total ? <Empty title="No requests in this interval" /> : <>
            <div className="grid lg:grid-cols-3 gap-4">
              <div><div className="text-sm font-medium mb-1">{num(data.total)} requests · status codes</div><CodeTable codes={data.codes} /></div>
              <div><div className="text-sm font-medium mb-1">Endpoints</div><ClassTable rows={data.endpoints} label="Endpoint" /></div>
              <div><div className="text-sm font-medium mb-1">Clients <span className="text-xs text-muted font-normal">· click an IP</span></div><ClassTable rows={data.clients} label="IP" onPick={setIp} /></div>
            </div>
            {data.perMinute.length > 1 && <TimeChart dots height={150} valueFormat={countFmt} series={perMinuteSeries(data.perMinute)} />}
            <div><div className="text-sm font-medium mb-1">Requests</div><RequestLines requests={data.requests} truncated={data.truncated} /></div>
          </>}
        </div>}
      {ip && <ClientModal base={`/api/servers/${serverId}`} ip={ip} range="24h" onClose={() => setIp(null)} />}
    </Modal>
  );
}
