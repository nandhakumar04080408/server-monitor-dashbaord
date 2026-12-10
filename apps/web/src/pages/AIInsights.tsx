// AI insights, two tabs:
//   Insights — what a system administrator would check on each server every night (security, performance, capacity, cost):
//              findings worked out from the dashboard's numbers and a daily read-only scan, with the local model's advice
//   Reports  — daily / weekly / monthly reports and questions on demand (Azure cost, servers, APIs, alerts)
// The local model only.
import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { Sparkles, Settings2, Download, Trash2, Loader2, Eye, Send, CheckCircle2, XCircle, Clock, Bot } from "lucide-react";
import { api, download, isAdmin } from "../lib/api";
import { ago } from "../lib/format";
import { Modal, Spinner, Empty, Field, Toggle, Segmented, NumberInput } from "../components/ui";
import { Markdown } from "../components/Markdown";
import { InsightsTab } from "./AIInsightsServers";

type Provider = "local" | "claude";
type Kind = "daily" | "weekly" | "monthly" | "adhoc" | "question";
interface Status {
  local: { configured: boolean; host: string; api: "ollama" | "openai" | "generate"; model: string; tokenSet: boolean };
  claude: { configured: boolean; keyFrom: "env" | "page" | null; model: string; models: { id: string; label: string }[] };
  settings: { provider: Provider; localModel: string; claudeModel: string; reports: { daily: boolean; weekly: boolean; monthly: boolean }; reportProvider: Provider; reportHour: number };
  queue: { queued: number; running: number };
  next: Record<"daily" | "weekly" | "monthly", { from: string; to: string }>;
}
interface Report {
  id: number; kind: Kind; scope: "cost" | "all"; period_from: string; period_to: string; question: string | null; provider: Provider; model: string;
  status: "queued" | "running" | "done" | "failed"; error: string | null; tokens_in: number | null; tokens_out: number | null; duration_ms: number | null;
  created_by: string; created_at: number; finished_at: number | null; preview?: string | null; content?: string | null; snapshot?: string | null;
}

const DAY = 86400000;
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
const KIND_LABEL: Record<Kind, string> = { daily: "Daily report", weekly: "Weekly report", monthly: "Monthly report", adhoc: "Analysis", question: "Question" };
const dayLabel = (d: string) => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const periodText = (a: string, b: string) => (a === b ? dayLabel(a) : `${dayLabel(a)} – ${dayLabel(b)}`);

type PeriodId = "yesterday" | "7d" | "30d" | "mtd" | "last_month" | "custom";
const PERIODS: { id: PeriodId; label: string }[] = [
  { id: "yesterday", label: "Yesterday" }, { id: "7d", label: "Last 7 days" }, { id: "30d", label: "Last 30 days" },
  { id: "mtd", label: "This month" }, { id: "last_month", label: "Last month" }, { id: "custom", label: "Custom…" },
];
function periodOf(p: PeriodId, custom: { from: string; to: string }) {
  const n = new Date(), today = Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate());
  switch (p) {
    case "yesterday": return { from: iso(today - DAY), to: iso(today - DAY) };
    case "7d": return { from: iso(today - 7 * DAY), to: iso(today - DAY) };
    case "30d": return { from: iso(today - 30 * DAY), to: iso(today - DAY) };
    case "mtd": return { from: iso(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), 1)), to: iso(today) };
    case "last_month": return { from: iso(Date.UTC(n.getUTCFullYear(), n.getUTCMonth() - 1, 1)), to: iso(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), 0)) };
    default: return custom;
  }
}

export default function AIInsightsPage() {
  const qc = useQueryClient();
  const admin = isAdmin();
  const [tab, setTab] = useState<"insights" | "reports">("insights");
  const status = useQuery<Status>({ queryKey: ["ai-status"], queryFn: () => api("/api/ai/status"), refetchInterval: 30000 });
  const [settingsOpen, setSettingsOpen] = useState(false);

  if (status.isLoading) return <Spinner />;
  if (status.error) return <div className="card p-4 text-sm text-crit">{String((status.error as any).message)}</div>;
  const st = status.data!;

  return (
    <div className="space-y-4 min-w-0 [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-2xl font-semibold flex items-center gap-2"><Sparkles size={22} />AI insights</h1>
        <Segmented value={tab} onChange={setTab} options={[{ id: "insights", label: "Servers" }, { id: "reports", label: "Reports & questions" }]} />
        <div className="ml-auto flex items-center gap-2">
          <ModelChip icon={Bot} label="Local model" ok={st.local.configured} detail={st.local.configured ? `${st.settings.localModel} · ${st.local.host}` : "AI_LOCAL_URL not set"} />
          {admin && <button className="btn" onClick={() => setSettingsOpen(true)}><Settings2 size={14} />Settings</button>}
        </div>
      </div>
      {!st.local.configured && <SetupHelp />}
      {tab === "insights" ? <InsightsTab admin={admin} /> : <ReportsTab st={st} admin={admin} onQueued={() => qc.invalidateQueries({ queryKey: ["ai-reports"] })} />}
      {settingsOpen && <SettingsModal st={st} onClose={() => setSettingsOpen(false)} onSaved={() => { qc.invalidateQueries({ queryKey: ["ai-status"] }); qc.invalidateQueries({ queryKey: ["ai-insights"] }); }} />}
    </div>
  );
}

function ReportsTab({ st, admin, onQueued }: { st: Status; admin: boolean; onQueued: () => void }) {
  const qc = useQueryClient();
  const [filter, setFilter] = useState<"all" | "scheduled" | "mine">("all");
  const kinds = filter === "scheduled" ? "daily,weekly,monthly" : filter === "mine" ? "adhoc,question" : "";
  const reports = useQuery<{ rows: Report[]; total: number }>({
    queryKey: ["ai-reports", kinds], queryFn: () => api(`/api/ai/reports?limit=100${kinds ? `&kind=${kinds}` : ""}`),
    refetchInterval: (q) => (q.state.data?.rows.some((r) => r.status === "queued" || r.status === "running") ? 3000 : 30000),
  });
  const [sel, setSel] = useState<number | null>(null);
  useEffect(() => { if (sel == null && reports.data?.rows.length) setSel(reports.data.rows[0].id); }, [reports.data, sel]);
  return (
    <>
      {st.local.configured && <AskCard st={st} onQueued={(id) => { setSel(id); setFilter("all"); onQueued(); }} />}
      <div className="grid gap-4 lg:grid-cols-[340px_minmax(0,1fr)] items-start">
        <div className="card min-w-0">
          <div className="px-3 py-2.5 border-b border-line flex items-center gap-2">
            <Segmented value={filter} onChange={setFilter} options={[{ id: "all", label: "All" }, { id: "scheduled", label: "Reports" }, { id: "mine", label: "Analyses" }]} />
            <span className="ml-auto text-xs text-muted">{reports.data?.total ?? 0}</span>
          </div>
          {reports.isLoading ? <Spinner /> : !reports.data?.rows.length ? (
            <Empty icon={Sparkles} title="Nothing yet">
              <span className="text-xs text-muted">{Object.values(st.settings.reports).some(Boolean)
                ? `Scheduled reports are written after ${String(st.settings.reportHour).padStart(2, "0")}:00 UTC.` : "Scheduled reports are off."}</span>
            </Empty>
          ) : (
            <div className="divide-y divide-line max-h-[70vh] overflow-y-auto">
              {reports.data.rows.map((r) => (
                <button key={r.id} type="button" onClick={() => setSel(r.id)}
                  className={clsx("w-full text-left px-3 py-2.5 hover:bg-panel2/60", sel === r.id && "bg-accent/10")}>
                  <div className="flex items-center gap-2 text-sm">
                    <StatusIcon s={r.status} />
                    <span className="font-medium truncate">{r.kind === "question" ? r.question : KIND_LABEL[r.kind]}</span>
                  </div>
                  <div className="text-[11px] text-muted mt-0.5 truncate">
                    {r.kind === "question" ? "Question · " : ""}{periodText(r.period_from, r.period_to)} · {r.scope === "cost" ? "Azure cost" : "everything"} · {ago(r.created_at)}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
        {sel != null ? <ReportView id={sel} admin={admin} onDeleted={() => { setSel(null); qc.invalidateQueries({ queryKey: ["ai-reports"] }); }} />
          : <div className="card p-6 text-sm text-muted">Choose a report.</div>}
      </div>
    </>
  );
}

function ModelChip({ icon: Icon, label, ok, detail }: { icon: any; label: string; ok: boolean; detail: string }) {
  return <span className="hidden md:inline-flex items-center gap-1.5 rounded-full border border-line px-2.5 py-1 text-xs" title={detail}>
    <Icon size={13} />{label}{ok ? <CheckCircle2 size={12} className="text-good" /> : <XCircle size={12} className="text-muted" />}
    <span className="text-muted max-w-[180px] truncate">{detail}</span></span>;
}
function StatusIcon({ s }: { s: Report["status"] }) {
  if (s === "done") return <CheckCircle2 size={14} className="text-good shrink-0" aria-label="done" />;
  if (s === "failed") return <XCircle size={14} className="text-crit shrink-0" aria-label="failed" />;
  if (s === "running") return <Loader2 size={14} className="animate-spin text-accent shrink-0" aria-label="being written" />;
  return <Clock size={14} className="text-muted shrink-0" aria-label="waiting" />;
}

function SetupHelp() {
  return (
    <div className="card p-5 text-sm space-y-2 max-w-3xl">
      <div className="font-semibold flex items-center gap-2"><Bot size={16} />Connect the local model</div>
      <p>Add to the dashboard's <code>.env</code> and restart it:</p>
      <pre className="rounded-lg bg-panel2 p-3 text-xs overflow-x-auto">{`AI_LOCAL_URL=https://llm.example.com      # the proxy's address (Ollama: without /api)
AI_LOCAL_API=ollama                       # or: openai, generate
AI_LOCAL_MODEL=qwen3-vl:8b
AI_LOCAL_TOKEN=                           # only if the proxy asks for a bearer token`}</pre>
      <p className="text-xs text-muted">Findings on the Servers tab are worked out without the model; it only adds advice.</p>
    </div>
  );
}

function AskCard({ st, onQueued }: { st: Status; onQueued: (id: number) => void }) {
  const [scope, setScope] = useState<"cost" | "all">("cost");
  const [period, setPeriod] = useState<PeriodId>("7d");
  const [custom, setCustom] = useState(() => periodOf("30d", { from: "", to: "" }));
  const [question, setQuestion] = useState("");
  const [preview, setPreview] = useState(false);
  const p = periodOf(period, custom);
  const bad = !p.from || !p.to || p.from > p.to;
  const m = useMutation({
    mutationFn: () => api<{ id: number }>("/api/ai/reports", { confirm: false, body: { kind: question.trim() ? "question" : "adhoc", scope, from: p.from, to: p.to,
      question: question.trim() || null, provider: "local" } }),
    onSuccess: (r) => { setQuestion(""); onQueued(r.id); },
  });
  return (
    <div className="card p-4 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold mr-1">Analyze</span>
        <Segmented value={scope} onChange={setScope} options={[{ id: "cost", label: "Azure cost" }, { id: "all", label: "Everything" }]} />
        <select className="input py-1.5 w-auto" value={period} onChange={(e) => setPeriod(e.target.value as PeriodId)}>{PERIODS.map((x) => <option key={x.id} value={x.id}>{x.label}</option>)}</select>
        {period === "custom" && <>
          <input type="date" className="input py-1.5 w-auto" value={custom.from} max={custom.to || undefined} onChange={(e) => setCustom({ ...custom, from: e.target.value })} />
          <span className="text-xs text-muted">to</span>
          <input type="date" className="input py-1.5 w-auto" value={custom.to} min={custom.from || undefined} max={iso(Date.now())} onChange={(e) => setCustom({ ...custom, to: e.target.value })} />
        </>}
        {period !== "custom" && !bad && <span className="text-xs text-muted">{periodText(p.from, p.to)}</span>}
        <span className="text-xs text-muted ml-auto">{st.settings.localModel}</span>
      </div>
      <div className="flex gap-2 items-start">
        <textarea className="input min-h-[42px] flex-1" rows={question ? 3 : 1} maxLength={2000} value={question} onChange={(e) => setQuestion(e.target.value)}
          placeholder="Optional: ask a question, e.g. Why did the cost go up this week? Which VMs can be made smaller?" />
        <button className="btn-primary whitespace-nowrap" disabled={bad || m.isPending} onClick={() => m.mutate()}>
          {m.isPending ? <Loader2 size={14} className="animate-spin" /> : question.trim() ? <Send size={14} /> : <Sparkles size={14} />}{question.trim() ? "Ask" : "Write analysis"}</button>
      </div>
      <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted">
        <button className="inline-flex items-center gap-1 text-accent hover:underline" onClick={() => setPreview(true)} disabled={bad}><Eye size={12} />See the data the model gets</button>
        <span>{question.trim() ? "The local model answers from the dashboard's own numbers; nothing leaves your network except to your proxy."
          : "The analysis is worked out by the dashboard (decisions with options, prices, steps); the local model writes only its short summary."}</span>
      </div>
      {m.error && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{String((m.error as any).message)}</div>}
      {preview && <PreviewModal scope={scope} from={p.from} to={p.to} kind={question.trim() ? "question" : "report"} onClose={() => setPreview(false)} />}
    </div>
  );
}

function PreviewModal({ scope, from, to, kind, onClose }: { scope: string; from: string; to: string; kind: "report" | "question"; onClose: () => void }) {
  const q = useQuery<{ text: string }>({ queryKey: ["ai-preview", scope, from, to, kind], queryFn: () => api(`/api/ai/preview?scope=${scope}&from=${from}&to=${to}&kind=${kind}`) });
  return <Modal wide="xl" title={`Data for ${periodText(from, to)}`} onClose={onClose}>
    {q.isLoading ? <Spinner /> : q.error ? <div className="text-sm text-crit">{String((q.error as any).message)}</div>
      : <pre className="text-xs whitespace-pre-wrap font-mono max-h-[70vh] overflow-y-auto">{q.data!.text}</pre>}
  </Modal>;
}

function ReportView({ id, admin, onDeleted }: { id: number; admin: boolean; onDeleted: () => void }) {
  const r = useQuery<Report>({ queryKey: ["ai-report", id], queryFn: () => api(`/api/ai/reports/${id}`),
    refetchInterval: (q) => (q.state.data && (q.state.data.status === "queued" || q.state.data.status === "running") ? 3000 : false) });
  const [showData, setShowData] = useState(false);
  const del = useMutation({ mutationFn: () => api(`/api/ai/reports/${id}`, { method: "DELETE", confirm: "Delete this report?" }), onSuccess: onDeleted });
  useEffect(() => setShowData(false), [id]);
  if (r.isLoading) return <div className="card"><Spinner /></div>;
  if (r.error || !r.data) return <div className="card p-4 text-sm text-crit">{String((r.error as any)?.message ?? "Not found")}</div>;
  const d = r.data;
  const stats = [d.model, d.duration_ms != null ? `${(d.duration_ms / 1000).toFixed(d.duration_ms < 10000 ? 1 : 0)} s` : "",
    d.tokens_in != null ? `${d.tokens_in.toLocaleString()} tokens in, ${(d.tokens_out ?? 0).toLocaleString()} out` : "", d.created_by === "schedule" ? "scheduled" : `asked by ${d.created_by}`].filter(Boolean).join(" · ");
  return (
    <div className="card min-w-0">
      <div className="px-4 py-3 border-b border-line flex flex-wrap items-start gap-2">
        <div className="min-w-0">
          <div className="font-semibold">{d.kind === "question" ? d.question : KIND_LABEL[d.kind]}</div>
          <div className="text-xs text-muted">{periodText(d.period_from, d.period_to)} (UTC) · {d.scope === "cost" ? "Azure cost" : "Azure cost, servers, APIs and alerts"}</div>
          <div className="text-[11px] text-muted mt-0.5">{stats}</div>
        </div>
        <div className="ml-auto flex gap-1.5">
          {d.snapshot && <button className={clsx("btn text-xs", showData && "bg-accent/10")} onClick={() => setShowData(!showData)}><Eye size={13} />Data sent</button>}
          {d.status === "done" && <button className="btn text-xs" onClick={() => download(`/api/ai/reports/${id}/download`)}><Download size={13} />.md</button>}
          {admin && d.status !== "running" && <button className="btn-danger px-2" title="Delete" onClick={() => del.mutate()}><Trash2 size={13} /></button>}
        </div>
      </div>
      <div className="p-4">
        {showData && d.snapshot && <pre className="mb-4 rounded-lg bg-panel2 p-3 text-xs whitespace-pre-wrap font-mono max-h-[50vh] overflow-y-auto">{d.snapshot}</pre>}
        {d.status === "queued" && <div className="flex items-center gap-2 text-sm text-muted"><Clock size={14} />Waiting — reports are written one at a time.</div>}
        {d.status === "running" && <div className="flex items-center gap-2 text-sm text-muted"><Loader2 size={14} className="animate-spin" />Being written by the local model… this page updates by itself.</div>}
        {d.status === "failed" && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{d.error ?? "Failed"}</div>}
        {d.status === "done" && d.content && <Markdown text={d.content} />}
      </div>
    </div>
  );
}

function SettingsModal({ st, onClose, onSaved }: { st: Status; onClose: () => void; onSaved: () => void }) {
  const [s, setS] = useState(st.settings);
  const ins = useQuery<{ usage: { used: number; limit: number } }>({ queryKey: ["ai-insights"], queryFn: () => api("/api/ai/insights") });
  const [limit, setLimit] = useState<number | null>(null);
  useEffect(() => { if (ins.data && limit == null) setLimit(ins.data.usage.limit); }, [ins.data, limit]);
  const models = useQuery<{ local: string[]; localError: string | null }>({ queryKey: ["ai-models"], queryFn: () => api("/api/ai/models"), enabled: st.local.configured, retry: false });
  const [test, setTest] = useState<{ ok: boolean; text: string } | "busy" | undefined>();
  const save = useMutation({
    mutationFn: async () => {
      await api("/api/ai/settings", { method: "PUT", confirm: false, body: { localModel: s.localModel, reports: s.reports, reportHour: s.reportHour, provider: "local", reportProvider: "local" } });
      if (limit != null) await api("/api/ai/insights/settings", { method: "PUT", confirm: false, body: { monthlyTokens: limit } });
    },
    onSuccess: onSaved,
  });
  const runTest = async () => {
    setTest("busy");
    const r = await api<{ ok: boolean; error?: string; ms: number; model?: string }>("/api/ai/test", { confirm: false, body: { provider: "local", model: s.localModel } })
      .catch((e) => ({ ok: false, error: String(e.message), ms: 0, model: "" }));
    setTest({ ok: r.ok, text: r.ok ? `Answered in ${(r.ms / 1000).toFixed(1)} s (${r.model})` : r.error ?? "Failed" });
  };
  const localList = useMemo(() => [...new Set([s.localModel, ...(models.data?.local ?? [])])].filter(Boolean), [models.data, s.localModel]);

  return (
    <Modal wide title="AI settings" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Close</button>
      <button className="btn-primary" disabled={save.isPending} onClick={() => save.mutate()}>Save</button></>}>
      {save.error && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2 mb-3">{String((save.error as any).message)}</div>}
      {save.isSuccess && !save.isPending && <div className="rounded-lg bg-good/10 text-sm px-3 py-2 mb-3">Saved.</div>}
      <div className="space-y-5">
        <div className="rounded-lg border border-line p-3 space-y-2">
          <div className="font-semibold text-sm flex items-center gap-2"><Bot size={14} />Local model
            <span className="text-xs font-normal text-muted">{st.local.configured ? `${st.local.api === "openai" ? "OpenAI-compatible" : st.local.api === "generate" ? "single endpoint (generate)" : "Ollama"} at ${st.local.host}${st.local.tokenSet ? " · token set" : ""}` : "not set up: AI_LOCAL_URL in .env"}</span></div>
          {st.local.configured && <>
            <Field label="Model" hint={models.data?.localError ?? "Models the server has; the address and token stay in .env."}>
              <select className="input" value={s.localModel} onChange={(e) => setS({ ...s, localModel: e.target.value })}>{localList.map((m) => <option key={m} value={m}>{m}</option>)}</select>
            </Field>
            <div className="flex items-center gap-2"><button className="btn text-xs" onClick={runTest}>Test</button>
              {test === "busy" ? <span className="text-xs text-muted inline-flex items-center gap-1"><Loader2 size={12} className="animate-spin" />Testing…</span>
                : test ? <span className={clsx("text-xs", test.ok ? "text-good" : "text-crit")}>{test.text}</span> : null}</div>
          </>}
          <Field label="Tokens per month (server insights)" hint={ins.data ? `${ins.data.usage.used.toLocaleString()} used this month. Above the limit, findings still update; only the advice waits for next month.` : undefined}>
            <NumberInput min={0} placeholder="5000000" value={limit} onChange={setLimit} />
          </Field>
        </div>

        <div className="rounded-lg border border-line p-3 space-y-3">
          <div className="font-semibold text-sm">Schedule</div>
          {(["daily", "weekly", "monthly"] as const).map((k) => (
            <div key={k} className="flex items-center justify-between gap-3">
              <div><div className="text-sm">{KIND_LABEL[k]}</div><div className="text-[11px] text-muted">{k === "daily" ? "Yesterday" : k === "weekly" ? "Last Monday – Sunday" : "Last calendar month"} · latest: {periodText(st.next[k].from, st.next[k].to)}</div></div>
              <Toggle checked={s.reports[k]} onChange={(v) => setS({ ...s, reports: { ...s.reports, [k]: v } })} />
            </div>))}
          <Field label="After (hour, UTC)" hint="The server insights and the reports run once a day after this hour">
            <NumberInput min={0} max={23} placeholder="3" value={s.reportHour} onChange={(v) => setS({ ...s, reportHour: v ?? 3 })} />
          </Field>
        </div>
      </div>
    </Modal>
  );
}
