import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useQuery, keepPreviousData } from "@tanstack/react-query";
import clsx from "clsx";
import { Search, X, ChevronUp, ChevronDown, Loader2, FileText, Check } from "lucide-react";
import { api } from "../lib/api";
import type { LogFile } from "../lib/types";
import { Pager } from "./Pager";
import { Toggle } from "./ui";
import { dateTime, num } from "../lib/format";

type Mode = "phrase" | "word" | "regex";
export interface SearchBlock { file: string; label: string; type: string; line: number; time: number | null; skipped?: number; lines: { n: number; text: string; match: boolean }[] }
interface SearchRes { total: number; truncated: boolean; page: number; pageSize: number; blocks: SearchBlock[]; errors: string[] }

const TYPE_LABEL: Record<string, string> = { access: "access", error: "error", app: "app", body: "bodies" };
const TYPE_COLOR: Record<string, string> = { access: "bg-accent/15 text-accent", error: "bg-crit/15 text-crit", app: "bg-panel2 text-muted", body: "bg-good/15 text-good" };
export const LogTypeBadge = ({ type }: { type: string }) => <span className={clsx("text-[10px] rounded px-1.5 py-px font-medium uppercase", TYPE_COLOR[type] ?? TYPE_COLOR.app)}>{TYPE_LABEL[type] ?? type}</span>;

/** Dropdown of log files with checkboxes. Closes after every pick and on an outside click / Esc. */
export function FileSelect({ files, value, onChange, single, placeholder = "Log files" }: { files: LogFile[]; value: string[]; onChange: (v: string[]) => void; single?: boolean; placeholder?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", esc); };
  }, [open]);
  const pick = (p: string) => {
    if (single) onChange([p]);
    else onChange(value.includes(p) ? (value.length > 1 ? value.filter((x) => x !== p) : value) : [...value, p]);
    setOpen(false);
  };
  const shown = files.filter((f) => value.includes(f.path));
  return (
    <div className="relative" ref={ref}>
      <button type="button" className="input py-1.5 text-left flex items-center gap-1.5 min-w-[180px] max-w-[340px]" onClick={() => setOpen(!open)}>
        <FileText size={13} className="text-muted shrink-0" />
        <span className="truncate text-xs">{shown.length ? shown.map((f) => f.path.split("/").pop()).join(", ") : placeholder}</span>
        <ChevronDown size={13} className="ml-auto text-muted shrink-0" />
      </button>
      {open && (
        <div className="absolute z-30 mt-1 w-[min(460px,90vw)] card shadow-xl py-1 max-h-72 overflow-y-auto">
          {files.map((f) => (
            <button key={f.path} type="button" onClick={() => pick(f.path)} className="w-full flex items-center gap-2 px-3 py-1.5 text-left text-xs hover:bg-panel2">
              <span className={clsx("h-4 w-4 rounded border flex items-center justify-center shrink-0", value.includes(f.path) ? "bg-accent border-accent text-white" : "border-line")}>{value.includes(f.path) && <Check size={11} />}</span>
              <LogTypeBadge type={f.type} /><span className="font-mono truncate" title={f.path}>{f.path}</span>
            </button>
          ))}
          {!files.length && <div className="px-3 py-2 text-xs text-muted">No log files configured</div>}
        </div>
      )}
    </div>
  );
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
export function highlighter(q: string, mode: Mode, caseSensitive: boolean): RegExp | null {
  if (!q) return null;
  try { return new RegExp(mode === "regex" ? q : mode === "word" ? `\\b${escapeRe(q)}\\b` : escapeRe(q), caseSensitive ? "g" : "gi"); } catch { return null; }
}
export function Highlight({ text, re }: { text: string; re: RegExp | null }): ReactNode {
  if (!re) return text;
  const out: ReactNode[] = [];
  let last = 0, m: RegExpExecArray | null, guard = 0;
  re.lastIndex = 0;
  while ((m = re.exec(text)) && guard++ < 200) {
    if (!m[0]) { re.lastIndex++; continue; }
    out.push(text.slice(last, m.index), <mark key={m.index} className="bg-[#fbb315] text-black rounded-sm px-px">{m[0]}</mark>);
    last = m.index + m[0].length;
  }
  out.push(text.slice(last));
  return <>{out}</>;
}

/** Access logs by default (API requests); every file when there is no access log (PM2 out / error logs). */
const defaultSel = (files: LogFile[], d?: string[]) => {
  if (d?.length) return d;
  const acc = files.filter((f) => f.type === "access").map((f) => f.path);
  return acc.length ? acc : files.map((f) => f.path);
};

const RANGES = [{ id: "", label: "Any time" }, { id: "1h", label: "Last 1h" }, { id: "6h", label: "Last 6h" }, { id: "24h", label: "Last 24h" }, { id: "3d", label: "Last 3d" }, { id: "7d", label: "Last 7d" }];
const SPAN: Record<string, number> = { "1h": 3600e3, "6h": 21600e3, "24h": 86400e3, "3d": 259200e3, "7d": 604800e3 };

/** grep-like search with context: 5 lines before, the match, 10 after; highlighted; next / previous match; server-side, paginated. */
export function LogSearch({ source, files = [], defaultFiles, apiScoped, window: win, compact }: {
  source: { serviceId?: number; processId?: number }; files?: LogFile[]; defaultFiles?: string[];
  apiScoped?: boolean; window?: { from: number; to: number } | null; compact?: boolean;
}) {
  const [text, setText] = useState("");
  const [mode, setMode] = useState<Mode>("phrase");
  const [cs, setCs] = useState(false);
  const [range, setRange] = useState("");
  const [sel, setSel] = useState<string[]>(() => defaultSel(files, defaultFiles));
  const apiOnly = true; // an API's access-log lines only (enforced by the server too)
  const [submitted, setSubmitted] = useState<null | { q: string; mode: Mode; cs: boolean; range: string; files: string[]; apiOnly: boolean; at: number }>(null);
  const [page, setPage] = useState(1);
  const [cur, setCur] = useState(0);
  useEffect(() => { if (!sel.length && files.length) setSel(defaultSel(files, defaultFiles)); }, [files]); // eslint-disable-line

  const params = useMemo(() => {
    if (!submitted) return null;
    const p = new URLSearchParams({ q: submitted.q, mode: submitted.mode, case: submitted.cs ? "1" : "0", page: String(page), pageSize: "10" });
    if (source.serviceId) p.set("serviceId", String(source.serviceId)); else p.set("processId", String(source.processId));
    if (submitted.files.length) p.set("files", submitted.files.join("\n"));
    if (!submitted.apiOnly) p.set("apiOnly", "0");
    const w = win ?? (submitted.range ? { from: submitted.at - SPAN[submitted.range], to: submitted.at } : null);
    if (w) { p.set("from", String(Math.floor(w.from))); p.set("to", String(Math.ceil(w.to))); }
    return p.toString();
  }, [submitted, page, source.serviceId, source.processId, win]);
  const res = useQuery<SearchRes>({ queryKey: ["log-search", params], queryFn: () => api(`/api/log-search?${params}`), enabled: !!params, placeholderData: keepPreviousData, retry: false, staleTime: 30000 });
  const re = useMemo(() => submitted ? highlighter(submitted.q, submitted.mode, submitted.cs) : null, [submitted]);
  const blocks = res.data?.blocks ?? [];
  const boxRef = useRef<HTMLDivElement>(null);
  useEffect(() => { setCur(0); }, [res.data]);
  useEffect(() => { boxRef.current?.querySelector(`[data-block="${cur}"]`)?.scrollIntoView({ block: "nearest", behavior: "smooth" }); }, [cur, res.data]);

  const run = () => { if (text.trim()) { setPage(1); setSubmitted({ q: text.trim(), mode, cs, range, files: sel, apiOnly, at: Date.now() }); } };
  const clear = () => { setText(""); setSubmitted(null); setPage(1); };
  const total = res.data?.total ?? 0;
  const globalIdx = (page - 1) * 10 + cur;
  const next = () => { if (cur < blocks.length - 1) setCur(cur + 1); else if (page * 10 < total) setPage(page + 1); };
  const prev = () => { if (cur > 0) setCur(cur - 1); else if (page > 1) { setPage(page - 1); } };
  const regexError = mode === "regex" && text && !highlighter(text, "regex", cs) ? "Invalid regular expression" : null;

  return (
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[220px]">
          <Search size={13} className="absolute left-2.5 top-2.5 text-muted" />
          <input className={clsx("input pl-7 py-1.5 font-mono text-xs", regexError && "border-crit")} placeholder={mode === "regex" ? "Regular expression, e.g. ECONN(REFUSED|RESET)" : "Search logs, e.g. ECONNREFUSED"}
            value={text} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") run(); if (e.key === "Escape") clear(); }} />
        </div>
        <select className="input py-1.5 w-auto text-xs" value={mode} onChange={(e) => setMode(e.target.value as Mode)} title="Phrase: the exact text · Whole word: not part of a longer word · Regex: a regular expression">
          <option value="phrase">Exact phrase</option><option value="word">Whole word</option><option value="regex">Regex</option>
        </select>
        <label className="inline-flex items-center gap-1.5 text-xs text-muted whitespace-nowrap">Match case <Toggle checked={cs} onChange={setCs} /></label>
        {!win && <select className="input py-1.5 w-auto text-xs" value={range} onChange={(e) => setRange(e.target.value)}>{RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}</select>}
        {files.length > 1 && <FileSelect files={files} value={sel} onChange={setSel} />}
        {apiScoped && <span className="text-[11px] text-muted whitespace-nowrap" title="Access logs: only this API's requests are searched. Every other line of the file is in the server's web traffic view.">only this API's requests</span>}
        <button className="btn-primary py-1.5" disabled={!text.trim() || !!regexError} onClick={run}>{res.isFetching ? <Loader2 size={13} className="animate-spin" /> : <Search size={13} />}Search</button>
        {submitted && <button className="btn py-1.5" onClick={clear} title="Clear search"><X size={13} /></button>}
      </div>
      {regexError && <div className="text-xs text-crit mt-1">{regexError}</div>}

      {submitted && (
        <div className="mt-3">
          <div className="flex flex-wrap items-center gap-2 text-xs mb-2">
            {res.isError ? <span className="text-crit">{(res.error as any)?.message}</span> : res.isLoading ? <span className="text-muted">Searching on the server…</span> : <>
              <span className="font-medium">{num(total)} match{total === 1 ? "" : "es"}</span>
              <span className="text-muted">for <code className="bg-panel2 rounded px-1">{submitted.q}</code>{submitted.range && !win ? ` · ${RANGES.find((r) => r.id === submitted.range)?.label.toLowerCase()}` : win ? " · selected time range" : ""} · newest first · 5 lines before, 10 after</span>
              {res.data?.truncated && <span className="text-serious" title="Very common terms: only the latest 5,000 matching lines of each file are searched">latest 5,000 matching lines per file</span>}
              {total > 0 && <span className="ml-auto inline-flex items-center gap-1">
                <span className="text-muted">match {num(globalIdx + 1)} of {num(total)}</span>
                <button className="btn px-1.5 py-0.5" disabled={globalIdx <= 0} onClick={prev} title="Previous match"><ChevronUp size={13} /></button>
                <button className="btn px-1.5 py-0.5" disabled={globalIdx >= total - 1} onClick={next} title="Next match"><ChevronDown size={13} /></button>
              </span>}
            </>}
          </div>
          {res.data?.errors?.map((e) => <div key={e} className="text-xs text-serious mb-1">{e}</div>)}
          <div ref={boxRef} className={clsx("space-y-2 overflow-y-auto", compact ? "max-h-[50vh]" : "max-h-[65vh]")}>
            {blocks.map((b, i) => (
              <div key={`${b.file}:${b.line}`} data-block={i} onClick={() => setCur(i)}
                className={clsx("rounded-lg border bg-black/85 text-[#d4d4d4] overflow-hidden", i === cur ? "border-accent ring-1 ring-accent" : "border-line")}>
                <div className="px-3 py-1 text-[11px] flex items-center gap-2 bg-white/5 text-[#aaa]">
                  <LogTypeBadge type={b.type} /><span className="font-mono truncate">{b.label}</span><span>line {num(b.line)}</span>
                  {b.time && <span>{dateTime(b.time)}</span>}
                  {!!b.skipped && <span title="Lines of other endpoints / sites in the same file are left out">{b.skipped} other line{b.skipped > 1 ? "s" : ""} skipped</span>}
                </div>
                <pre className="text-[11px] leading-relaxed font-mono px-0 py-1 whitespace-pre-wrap break-all">
                  {b.lines.map((l) => (
                    <Fragment key={l.n}>
                      <div className={clsx("flex", l.match && "bg-[#fbb315]/15")}>
                        <span className={clsx("select-none w-16 shrink-0 text-right pr-3", l.match ? "text-[#fbb315] font-bold" : "text-[#666]")}>{l.match ? "▶" : ""}{l.n}</span>
                        <span className={clsx("flex-1 pr-3", !l.match && "opacity-75")}><Highlight text={l.text} re={re} /></span>
                      </div>
                    </Fragment>
                  ))}
                </pre>
              </div>
            ))}
            {!res.isLoading && !blocks.length && !res.isError && <div className="text-xs text-muted py-4 text-center">No matching lines{res.data?.truncated ? " for this API in the latest 5,000 matching lines" : ""}.</div>}
          </div>
          {total > 10 && <Pager className="border-0 px-0" page={res.data?.page ?? page} total={total} onPage={setPage} noun="matches" />}
        </div>
      )}
    </div>
  );
}
