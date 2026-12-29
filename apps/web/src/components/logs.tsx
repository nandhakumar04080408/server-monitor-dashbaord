import { useEffect, useMemo, useRef, useState } from "react";
import { FileText, Pause, Play, Download } from "lucide-react";
import { send, useWsMessages } from "../lib/live";
import { useQuery } from "@tanstack/react-query";
import { Modal, Segmented, NumberInput } from "./ui";
import { api } from "../lib/api";
import type { LogFile } from "../lib/types";
import { LogSearch } from "./LogSearch";
import { TimeChart, seriesColor } from "./Chart";

export interface LogLine { t: number; text: string; /** when it reached this page (live matching uses one clock for both sides) */ at?: number }
type Source = { processId?: number; serviceId?: number; file?: string; apiOnly?: boolean };

const MONTHS: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
/** Time written in the line itself (ISO / PM2 "time: true" / Apache [03/Dec/2026:10:00:00 +0530]); else arrival time. */
export function lineTime(text: string, fallback: number): number {
  const iso = text.match(/(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?/);
  if (iso) { const t = Date.parse(`${iso[1]}T${iso[2]}${iso[3] ?? ""}${iso[4] ?? ""}`); if (Number.isFinite(t)) return t; }
  const ap = text.match(/\[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\]/);
  if (ap) {
    const utc = Date.UTC(+ap[3], MONTHS[ap[2]] ?? 0, +ap[1], +ap[4], +ap[5], +ap[6]);
    return utc - (+ap[8] * 60 + +ap[9]) * 60000 * (ap[7] === "+" ? 1 : -1);
  }
  return fallback;
}
export const accessStatus = (l: string) => Number(l.match(/" (\d{3}) /)?.[1] ?? 0);
export const isAccessFailure = (l: string) => accessStatus(l) >= 400;
export const isErrorLine = (l: string) => /error|exception|fail|fatal|unhandled|ECONN|EADDR|ETIMEDOUT|\b5\d\d\b/i.test(l);

/** Live lines from a process (PM2 log files / journalctl / tmux screen) or an API access log, via the WebSocket.
 *  Paused (the default on every page) means not subscribed at all: nothing is read on the server until Play. */
export function useLogStream(src: Source | null, paused = true) {
  const [lines, setLines] = useState<LogLine[]>([]);
  const [error, setError] = useState<string | null>(null);
  const key = src ? (src.serviceId ? `svc-${src.serviceId}-${src.file ?? ""}-${src.apiOnly === false ? "all" : "api"}` : `proc-${src.processId}`) : "";
  const subId = useMemo(() => `logs-${key}-${Math.random().toString(36).slice(2)}`, [key]);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  useEffect(() => { setLines([]); setError(null); }, [subId]);
  useEffect(() => {
    if (!src || paused) return;
    // Play starts afresh with the recent lines the server sends first
    setLines([]); setError(null);
    send({ type: "logs:subscribe", subId, ...src });
    return () => send({ type: "logs:unsubscribe", subId });
  }, [subId, paused]); // eslint-disable-line
  useWsMessages((type, data) => {
    if (data?.subId !== subId) return;
    if (type === "logs:error") setError(data.error);
    if (type === "logs:lines" && !pausedRef.current) {
      const now = Date.now();
      setLines((prev) => {
        let next = prev.slice();
        for (const l of data.lines as string[]) { if (l === "@@CLEAR") next = []; else next.push({ t: lineTime(l, now), text: l, at: now }); }
        return next.slice(-5000);
      });
    }
  }, [subId]);
  return { lines, error };
}

/** Lines per interval (seconds), as [t, count] points for a line chart. */
export function perInterval(lines: LogLine[], sec: number, pick: (l: string) => boolean): [number, number][] {
  const step = Math.max(1, sec) * 1000;
  const by = new Map<number, number>();
  for (const l of lines) if (pick(l.text)) { const b = Math.floor(l.t / step) * step; by.set(b, (by.get(b) ?? 0) + 1); }
  if (!by.size) return [];
  const keys = [...by.keys()].sort((a, b) => a - b);
  const from = Math.max(keys[0], keys[keys.length - 1] - step * 300);   // at most 300 points
  const out: [number, number][] = [];
  for (let b = from; b <= keys[keys.length - 1]; b += step) out.push([b, by.get(b) ?? 0]);
  return out;
}

export function IntervalInput({ value, onChange }: { value: number; onChange: (v: number) => void }) {
  return (
    <label className="inline-flex items-center gap-1.5 text-xs text-muted whitespace-nowrap">
      Interval
      <NumberInput min={1} max={3600} className="input w-20 py-1" placeholder="60" value={value} onChange={(v) => v != null && v >= 1 && onChange(Math.min(3600, v))} />
      sec
    </label>
  );
}

export function LogBox({ lines, filter, height = "60vh", paused, isBad = isErrorLine, empty }: { lines: LogLine[]; filter?: string; height?: string; paused?: boolean; isBad?: (l: string) => boolean; empty?: string }) {
  const box = useRef<HTMLPreElement>(null);
  const shown = filter ? lines.filter((l) => l.text.toLowerCase().includes(filter.toLowerCase())) : lines;
  useEffect(() => { if (!paused && box.current) box.current.scrollTop = box.current.scrollHeight; }, [shown.length, paused]);
  return (
    <pre ref={box} style={{ height }} className="bg-black/85 text-[#d4d4d4] rounded-lg p-3 text-[11px] leading-relaxed font-mono overflow-auto whitespace-pre-wrap">
      {shown.length ? shown.slice(-2000).map((l, i) => <div key={i} className={isBad(l.text) ? "text-[#ff8a8a]" : /warn/i.test(l.text) ? "text-[#ffd479]" : ""}>{l.text}</div>)
        : <span className="text-[#888]">{paused ? "Paused. Press Play to watch live." : empty ?? "Waiting for log lines…"}</span>}
    </pre>
  );
}

const download = (lines: LogLine[], name: string) => {
  const url = URL.createObjectURL(new Blob([lines.map((l) => l.text).join("\n")], { type: "text/plain" }));
  Object.assign(document.createElement("a"), { href: url, download: `${name.replace(/[^\w.-]+/g, "_")}.log` }).click();
};

/** Live log viewer with an activity chart (lines and error lines per N seconds). */
export function LogViewer({ processId, title, onClose, initialTab = "live" }: { processId: number; title: string; onClose: () => void; initialTab?: "live" | "search" }) {
  const [tab, setTab] = useState<"live" | "search">(initialTab);
  const { data: files = [] } = useQuery<LogFile[]>({ queryKey: ["log-sources", "proc", processId], queryFn: () => api(`/api/log-sources?processId=${processId}`) });
  const [paused, setPaused] = useState(true);
  const [filter, setFilter] = useState("");
  const [sec, setSec] = useState(10);
  const { lines, error } = useLogStream(tab === "live" ? { processId } : null, paused);
  const series = useMemo(() => [
    { name: "Lines", data: perInterval(lines, sec, () => true), color: seriesColor(1) },
    { name: "Error lines", data: perInterval(lines, sec, isErrorLine), color: "#dc3c3d" },
  ], [lines, sec]);
  return (
    <Modal wide="xl" title={<span className="flex items-center gap-2"><FileText size={16} /> {title}</span>} onClose={onClose}>
      <div className="mb-3"><Segmented value={tab} onChange={setTab} options={[{ id: "live", label: "Live tail" }, { id: "search", label: "Search (grep)" }]} /></div>
      {tab === "search" ? <LogSearch source={{ processId }} files={files} /> : <>
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <input className="input flex-1 min-w-[160px]" placeholder="Filter…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <IntervalInput value={sec} onChange={setSec} />
        <button className="btn" onClick={() => setPaused(!paused)}>{paused ? <><Play size={14} />Play</> : <><Pause size={14} />Pause</>}</button>
        <button className="btn" onClick={() => download(lines, title)}><Download size={14} />Save</button>
      </div>
      {series[0].data.length > 1 && <TimeChart height={140} valueFormat={(v) => (Number.isInteger(v) ? String(v) : "")} series={series} />}
      {error && <div className="text-crit text-sm mb-2">{error}</div>}
      <LogBox lines={lines} filter={filter} paused={paused} height="50vh" />
      </>}
    </Modal>
  );
}
