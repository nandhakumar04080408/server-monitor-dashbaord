// The AI chat pane on the right (like the chat side bar of VS Code). What it asks about follows the page: a server,
// a process, an API, Azure cost, alerts, or everything. On a server or process page an admin's question runs
// read-only checks on that server first (memory, CPU now, disk, what can be cleared, attacks…) and the local model answers
// from what they found. What the user corrects is remembered (shown, and removable). Each page keeps its own conversation
// in this browser.
import { useEffect, useRef, useState } from "react";
import { useLocation, matchPath } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { Sparkles, X, Send, Trash2, ChevronRight, Server, Cloud, BellRing, Activity, Cpu, LayoutDashboard, AlertTriangle, BookMarked } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { onAsk, takeAsk } from "../lib/ask";
import { Markdown } from "./Markdown";
import { CleanupList, type Cleanup } from "./CleanupList";

type Kind = "server" | "process" | "service" | "azure" | "alerts" | "global";
interface Scope { kind: Kind; id?: number }
interface Check { title: string; text: string; ok: boolean }
interface Clear { server: string; groups: Cleanup[] }
interface Memory { id: number; text: string }
interface Msg { q: string; clear?: Clear[]; memory?: Memory | null; a?: string | null; checks?: Check[]; model?: string | null; tokens?: number | null; ms?: number; note?: string; error?: string; at: number }
interface ScopeInfo { title: string; suggestions: string[]; live: boolean; memories: (Memory & { by: string })[] }

const ICONS: Record<Kind, typeof Server> = { server: Server, process: Cpu, service: Activity, azure: Cloud, alerts: BellRing, global: LayoutDashboard };
const MAX_KEEP = 20;

export function scopeOf(path: string): Scope {
  const m = (p: string) => matchPath({ path: p, end: false }, path)?.params;
  let x = m("/servers/:id/processes/:pid");
  if (x) return { kind: "process", id: Number(x.pid) };
  if ((x = m("/servers/:id")) && Number(x.id)) return { kind: "server", id: Number(x.id) };
  if ((x = m("/api-viz/:id")) && Number(x.id)) return { kind: "service", id: Number(x.id) };
  if (m("/cloud-cost")) return { kind: "azure" };
  if (m("/alerts")) return { kind: "alerts" };
  return { kind: "global" };
}

const keyOf = (s: Scope) => `sm_chat:${s.kind}:${s.id ?? ""}`;
const load = (s: Scope): Msg[] => { try { return JSON.parse(localStorage.getItem(keyOf(s)) ?? "[]"); } catch { return []; } };
const store = (s: Scope, list: Msg[]) => { try { localStorage.setItem(keyOf(s), JSON.stringify(list.slice(-MAX_KEEP))); } catch { /* storage full */ } };

export function AiChatPane({ onClose }: { onClose: () => void }) {
  const { pathname } = useLocation();
  const scope = scopeOf(pathname);
  const key = keyOf(scope);
  const { data: info } = useQuery<ScopeInfo>({ queryKey: ["ai-chat-scope", key], queryFn: () => api(`/api/ai/chat/scope?kind=${scope.kind}${scope.id ? `&id=${scope.id}` : ""}`), staleTime: 300_000 });
  const [msgs, setMsgs] = useState<Msg[]>(() => load(scope));
  const [text, setText] = useState("");
  const [known, setKnown] = useState(false);
  const [tick, setTick] = useState(0);
  const qc = useQueryClient();
  const [busy, setBusy] = useState<string | null>(null);   // the scope key a question is running for
  const [width, setWidth] = useState(() => Math.min(720, Math.max(320, Number(localStorage.getItem("sm_chat_w")) || 400)));
  const end = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const scopeRef = useRef(scope);
  scopeRef.current = scope;

  useEffect(() => { setMsgs(load(scope)); setText(""); setKnown(false); }, [key]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { end.current?.scrollIntoView({ block: "end" }); }, [msgs, busy]);

  const send = async (question: string) => {
    const qText = question.trim();
    if (!qText || busy) return;
    const s = scope, k = key;
    const history = load(s).filter((m) => m.a).slice(-4).map((m) => ({ q: m.q, a: m.a!.slice(0, 4000) }));
    const pending: Msg = { q: qText, at: Date.now() };
    const withQ = [...load(s), pending];
    setMsgs(withQ); setText(""); setBusy(k);
    let done: Msg;
    try {
      const r = await api<{ answer: string | null; checks: Check[]; model: string | null; tokensOut: number | null; ms: number; note?: string; clear: Clear[]; memory: Memory | null }>(
        "/api/ai/chat", { body: { scope: s, question: qText, history }, confirm: false });
      done = { ...pending, a: r.answer, checks: r.checks, model: r.model, tokens: r.tokensOut, ms: r.ms, note: r.note, clear: r.clear, memory: r.memory };
      if (r.memory) qc.invalidateQueries({ queryKey: ["ai-chat-scope"] });
      for (const x of ["ai-top", "ai-insights"]) qc.invalidateQueries({ queryKey: [x] });   // a correction may have closed a finding
    } catch (e: any) {
      done = { ...pending, error: e?.message ?? String(e) };
    }
    const list = [...load(s), done];
    store(s, list);
    setMsgs((cur) => (keyOf(scopeRef.current) === k ? list : cur));   // the user may have moved to another page meanwhile
    setBusy(null);
    input.current?.focus();
  };
  // a question from an "Ask" button elsewhere: once this pane is on the page it is about
  useEffect(() => onAsk(() => setTick((n) => n + 1)), []);
  useEffect(() => { if (busy) return; const w = takeAsk(pathname); if (w) void send(w); }, [pathname, tick, busy]);   // eslint-disable-line react-hooks/exhaustive-deps
  const forget = async (id: number) => { await api(`/api/ai/memory/${id}`, { method: "DELETE", confirm: false }); qc.invalidateQueries({ queryKey: ["ai-chat-scope"] }); };
  const clear = () => { localStorage.removeItem(key); setMsgs([]); };
  const startDrag = (e: React.PointerEvent) => {
    const x0 = e.clientX, w0 = width;
    const move = (ev: PointerEvent) => setWidth(Math.min(720, Math.max(320, w0 + (x0 - ev.clientX))));
    const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); setWidth((w) => { localStorage.setItem("sm_chat_w", String(w)); return w; }); };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
  };

  const Icon = ICONS[scope.kind];
  const running = busy === key;
  return (
    <aside className="relative shrink-0 border-l border-line bg-panel flex flex-col h-full max-w-[100vw] [overflow-wrap:anywhere]" style={{ width }}>
      <div onPointerDown={startDrag} className="absolute left-0 inset-y-0 w-1.5 -ml-0.5 cursor-col-resize hover:bg-accent/30 hidden xl:block" title="Drag to resize" />
      <div className="px-4 py-3 border-b border-line flex items-center gap-2">
        <Sparkles size={16} className="text-accent" />
        <div className="font-semibold">Ask AI</div>
        <div className="ml-auto flex gap-1">
          {msgs.length > 0 && <button className="text-muted hover:text-ink p-1" onClick={clear} title="Clear this conversation"><Trash2 size={15} /></button>}
          <button className="text-muted hover:text-ink p-1" onClick={onClose} title="Close"><X size={16} /></button>
        </div>
      </div>
      <div className="px-4 py-2 border-b border-line">
        <div className="inline-flex items-center gap-1.5 rounded-full bg-panel2 px-2.5 py-1 text-xs max-w-full">
          <Icon size={13} className="shrink-0 text-muted" /><span className="truncate">{info?.title ?? "…"}</span>
        </div>
        {!!info?.memories?.length && <button className={clsx("ml-2 inline-flex items-center gap-1 text-xs", known ? "text-accent" : "text-muted hover:text-ink")} onClick={() => setKnown(!known)} title="What it remembers about this">
          <BookMarked size={13} />{info.memories.length}</button>}
        {known && <ul className="mt-2 space-y-1 text-xs max-h-52 overflow-y-auto">{info?.memories.map((m) => (
          <li key={m.id} className="flex gap-2 rounded border border-line px-2 py-1"><span className="flex-1">{m.text}</span>
            {isAdmin() && <button className="text-muted hover:text-crit" title="Forget this" onClick={() => forget(m.id)}><X size={12} /></button>}</li>))}</ul>}
      </div>

      <div className="flex-1 overflow-y-auto px-4 py-3 space-y-4">
        {msgs.length === 0 && info && (
          <div className="space-y-1.5">
            {info.suggestions.map((s) => (
              <button key={s} disabled={!!busy} onClick={() => send(s)} className="block w-full text-left text-sm rounded-lg border border-line px-3 py-2 hover:bg-panel2 disabled:opacity-50">{s}</button>
            ))}
          </div>
        )}
        {msgs.map((m, i) => <Turn key={m.at + ":" + i} m={m} pending={running && i === msgs.length - 1 && m.a === undefined && !m.error} live={!!info?.live} onForget={forget} />)}
        <div ref={end} />
      </div>

      <form className="p-3 border-t border-line" onSubmit={(e) => { e.preventDefault(); send(text); }}>
        <div className="flex items-end gap-2 rounded-lg border border-line bg-panel2 px-2 py-1.5 focus-within:border-accent">
          <textarea ref={input} value={text} onChange={(e) => setText(e.target.value)} rows={Math.min(5, Math.max(1, text.split("\n").length))} maxLength={600}
            onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(text); } }}
            placeholder={info ? `${info.suggestions[0] ?? "Ask a question"}` : "Ask a question"}
            className="flex-1 resize-none bg-transparent outline-none text-sm py-1" />
          <button type="submit" disabled={!text.trim() || !!busy} className="text-accent disabled:text-muted p-1" title="Send (Enter)"><Send size={16} /></button>
        </div>
      </form>
    </aside>
  );
}

function Turn({ m, pending, live, onForget }: { m: Msg; pending: boolean; live: boolean; onForget: (id: number) => Promise<void> }) {
  const [forgot, setForgot] = useState(false);
  return (
    <div className="space-y-2">
      <div className="ml-8 rounded-lg bg-accent/10 px-3 py-2 text-sm whitespace-pre-wrap break-words">{m.q}</div>
      {pending && <div className="text-sm text-muted flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-accent animate-pulse" />{live ? "Looking at it now…" : "Thinking…"}</div>}
      {m.error && <div className="text-sm text-crit flex gap-1.5"><AlertTriangle size={15} className="shrink-0 mt-0.5" />{m.error}</div>}
      {m.checks && m.checks.length > 0 && m.checks.map((c, i) => (
        <details key={i} className="group rounded-lg border border-line text-xs">
          <summary className={clsx("cursor-pointer select-none px-3 py-1.5 flex items-center gap-1.5 list-none", c.ok ? "text-muted" : "text-serious")}>
            <ChevronRight size={13} className="shrink-0 transition-transform group-open:rotate-90" />{c.title}{c.ok ? "" : " — failed"}
          </summary>
          <pre className="px-3 pb-2 whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed max-h-80 overflow-y-auto">{c.text}</pre>
        </details>
      ))}
      {m.a && <div className="text-sm break-words"><Markdown text={m.a} /></div>}
      {m.clear?.map((c) => <div key={c.server} className="space-y-1">{m.clear!.length > 1 && <div className="text-xs font-medium">{c.server}</div>}<CleanupList groups={c.groups} /></div>)}
      {m.memory && <div className={clsx("text-xs text-muted flex items-start gap-1.5", forgot && "line-through")}><BookMarked size={13} className="shrink-0 mt-0.5" /><span className="flex-1">Remembered: {m.memory.text}</span>
        {!forgot && <button className="text-accent hover:underline" onClick={() => void onForget(m.memory!.id).then(() => setForgot(true), () => setForgot(true))}>Undo</button>}</div>}
      {m.note && <div className="text-xs text-muted">{m.note}</div>}
      {m.a !== undefined && !m.error && <div className="text-[11px] text-muted">{[m.model, m.ms != null ? `${(m.ms / 1000).toFixed(1)} s` : null].filter(Boolean).join(" · ")}</div>}
    </div>
  );
}
