// AI insights → Servers: per server, what to fix in four areas (security, performance, capacity, cost). Each finding comes
// from the dashboard's own numbers and the daily read-only scan (no model); the local model adds short advice per area.
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { Play, Loader2, Settings2, ChevronDown, ChevronRight, Eye, Check, EyeOff, RotateCcw, ShieldCheck, Gauge, HardDrive, Wallet, Cloud } from "lucide-react";
import { api } from "../lib/api";
import { ago } from "../lib/format";
import { Modal, Spinner, Empty, Field, Toggle } from "../components/ui";

type Role = "security" | "performance" | "capacity" | "cost";
type Severity = "critical" | "warning" | "info";
type Level = "low" | "medium" | "high";
interface Option { option: string; monthly?: number | null; change?: number | null; effort: Level; risk: Level; note?: string; pick?: boolean }
interface HourRow { h: number; cpu: number; ram: number; users: number | null; req: number | null }
/** worked out by the dashboard: why (the numbers), options with their monthly price, the steps in a safe order, the check after */
interface Detail { why?: string[]; options?: Option[]; steps?: string[]; verify?: string; hours?: HourRow[] }
interface Finding { id: number; server_id: number; role: Role; key: string; severity: Severity; title: string; evidence: string; action: string; saving: number | null; detail: Detail | null; status: "open" | "done" | "ignored"; first_seen: number; last_seen: number }
interface Note { text: string; model: string | null; created_at: number }
interface ServerView {
  id: number; name: string; group: string | null; findings: Finding[]; counts: { critical: number; warning: number }; saving: number;
  notes: Partial<Record<Role, Note>>; scan: { ts: number; ok: boolean; error: string | null } | null; config: { scan: boolean; azureVm: string | null };
}
interface View {
  state: { running: boolean; server: string; done: number; total: number; lastError: string | null; limitHit: boolean };
  lastRun: number | null; currency: string; usage: { month: string; used: number; limit: number };
  overall: { note: Note | null; critical: number; warning: number; saving: number };
  cloud: Finding[]; servers: ServerView[];
}

const ROLES: { id: Role; label: string; icon: any }[] = [
  { id: "security", label: "Security", icon: ShieldCheck }, { id: "performance", label: "Performance", icon: Gauge },
  { id: "capacity", label: "Capacity", icon: HardDrive }, { id: "cost", label: "Cost", icon: Wallet },
];
const SEV: Record<Severity, string> = { critical: "bg-crit/15 text-crit", warning: "bg-warn/15 text-warn", info: "bg-panel2 text-muted" };
const money = (v: number, cur: string) => `${v >= 100 ? Math.round(v).toLocaleString() : v.toFixed(1)} ${cur}`.trim();
/** the model cites facts as [F3]: kept for checking ("Data sent"), not shown in the advice */
const adviceLines = (t: string) => t.split("\n").map((l) => l.replace(/^-\s*/, "").replace(/\s*\[[A-Z]\d+(?:,\s*[A-Z]\d+)*\]\s*/g, " ").trim()).filter(Boolean);

export function InsightsTab({ admin }: { admin: boolean }) {
  const qc = useQueryClient();
  const v = useQuery<View>({ queryKey: ["ai-insights"], queryFn: () => api("/api/ai/insights"),
    refetchInterval: (q) => (q.state.data?.state.running ? 4000 : 60000) });
  const runAll = useMutation({ mutationFn: () => api("/api/ai/insights/run", { confirm: "Check all servers now?", body: {} }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ai-insights"] }) });
  const [open, setOpen] = useState<number | null>(null);
  const [cfg, setCfg] = useState<ServerView | null>(null);
  const [data, setData] = useState<{ serverId: number; role: string; title: string } | null>(null);
  const [list, setList] = useState<"critical" | "warning" | "saving" | null>(null);

  if (v.isLoading) return <Spinner />;
  if (v.error) return <div className="card p-4 text-sm text-crit">{String((v.error as any).message)}</div>;
  const d = v.data!, st = d.state;
  const never = !d.lastRun && !d.servers.some((s) => s.scan || s.findings.length);

  return (
    <div className="space-y-4">
      {/* summary */}
      <div className="card p-4 flex flex-wrap items-center gap-x-6 gap-y-2">
        <Stat label="Critical" value={d.overall.critical} tone={d.overall.critical ? "text-crit" : ""} onClick={d.overall.critical ? () => setList("critical") : undefined} />
        <Stat label="Warnings" value={d.overall.warning} tone={d.overall.warning ? "text-warn" : ""} onClick={d.overall.warning ? () => setList("warning") : undefined} />
        <Stat label="Possible saving / month" value={d.overall.saving ? money(d.overall.saving, d.currency) : "–"} tone={d.overall.saving ? "text-good" : ""} onClick={d.overall.saving ? () => setList("saving") : undefined} />
        <div className="text-xs text-muted">
          {st.running ? <span className="inline-flex items-center gap-1.5 text-accent"><Loader2 size={13} className="animate-spin" />Checking {st.server || "…"} ({st.done + 1} of {st.total})</span>
            : d.lastRun ? `Last checked ${ago(d.lastRun)}` : "Not checked yet"}
        </div>
        {admin && <button className="btn-primary ml-auto" disabled={st.running || runAll.isPending} onClick={() => runAll.mutate()}>
          {st.running ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}Check all now</button>}
      </div>
      {st.limitHit && <div className="rounded-lg bg-warn/10 text-sm px-3 py-2">Monthly token limit reached.</div>}
      {st.lastError && !st.running && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{st.lastError}</div>}
      {runAll.error && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{String((runAll.error as any).message)}</div>}

      {never ? (
        <div className="card"><Empty icon={ShieldCheck} title="No insights yet"></Empty></div>
      ) : <>
        {d.overall.note && d.overall.note.text !== "- No action needed." && (
          <div className="card p-4">
            <div className="flex items-baseline gap-2 mb-2"><div className="font-semibold">Do first</div>
              <span className="text-xs text-muted">across all servers · {d.overall.note.model} · {ago(d.overall.note.created_at)}</span>
              <button className="ml-auto text-xs text-accent hover:underline inline-flex items-center gap-1" onClick={() => setData({ serverId: 0, role: "overall", title: "Do first" })}><Eye size={12} />Data sent</button></div>
            <ol className="list-decimal pl-5 space-y-1 text-sm">{adviceLines(d.overall.note.text).map((l, i) => <li key={i}>{l}</li>)}</ol>
          </div>)}

        {d.cloud.some((f) => f.status === "open") && (
          <div className="card">
            <div className="px-4 py-2.5 border-b border-line font-semibold flex items-center gap-2"><Cloud size={15} />Azure resources still billed without their VM</div>
            <div className="divide-y divide-line">{d.cloud.filter((f) => f.status === "open").map((f) => <FindingRow key={f.id} f={f} currency={d.currency} />)}</div>
          </div>)}

        <div className="card divide-y divide-line">
          {d.servers.map((s) => (
            <ServerRow key={s.id} s={s} open={open === s.id} onToggle={() => setOpen(open === s.id ? null : s.id)} admin={admin} running={st.running}
              currency={d.currency} onSettings={() => setCfg(s)} onData={(role, title) => setData({ serverId: s.id, role, title })} />))}
        </div>
      </>}

      {cfg && <ServerSettings s={cfg} onClose={() => setCfg(null)} />}
      {data && <DataModal {...data} onClose={() => setData(null)} />}
      {list && <FindingsList d={d} kind={list} onClose={() => setList(null)} />}
    </div>
  );
}

function Stat({ label, value, tone, onClick }: { label: string; value: string | number; tone?: string; onClick?: () => void }) {
  const body = <><div className={clsx("text-xl font-semibold tabular-nums", tone)}>{value}</div><div className="text-[11px] text-muted">{label}</div></>;
  return onClick ? <button className="text-left rounded-lg -mx-2 -my-1 px-2 py-1 hover:bg-panel2" onClick={onClick}>{body}</button> : <div>{body}</div>;
}

/** The open findings behind a summary number: the savings (largest first), or the critical / warning ones — each with
 *  its options, steps and check. */
function FindingsList({ d, kind, onClose }: { d: View; kind: "critical" | "warning" | "saving"; onClose: () => void }) {
  const all = [...d.cloud.map((f) => ({ f, where: "Azure" })), ...d.servers.flatMap((s) => s.findings.map((f) => ({ f, where: s.name })))].filter((x) => x.f.status === "open");
  const rows = kind === "saving" ? all.filter((x) => (x.f.saving ?? 0) > 0).sort((a, b) => (b.f.saving ?? 0) - (a.f.saving ?? 0))
    : all.filter((x) => x.f.severity === kind);
  const title = kind === "saving" ? `Possible saving — ${money(d.overall.saving, d.currency)} / month` : kind === "critical" ? "Critical" : "Warnings";
  return (
    <Modal wide title={title} onClose={onClose}>
      <div className="divide-y divide-line -mx-1 max-h-[75vh] overflow-y-auto">
        {rows.map(({ f, where }) => (
          <div key={f.id}><div className="px-3 pt-2 text-[11px] uppercase tracking-wide text-muted">{where}</div><FindingRow f={f} currency={d.currency} expanded={kind === "saving"} /></div>))}
        {!rows.length && <div className="text-sm text-muted p-3">None open.</div>}
      </div>
    </Modal>
  );
}

function ServerRow({ s, open, onToggle, admin, running, currency, onSettings, onData }: {
  s: ServerView; open: boolean; onToggle: () => void; admin: boolean; running: boolean; currency: string; onSettings: () => void; onData: (role: Role, title: string) => void;
}) {
  const qc = useQueryClient();
  const [role, setRole] = useState<Role>(() => ROLES.find((r) => s.findings.some((f) => f.role === r.id && f.status === "open" && f.severity !== "info"))?.id ?? "security");
  const [showClosed, setShowClosed] = useState(false);
  const run = useMutation({ mutationFn: () => api("/api/ai/insights/run", { confirm: `Scan ${s.name} and update its insights now?`, body: { serverId: s.id } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ai-insights"] }) });
  const openF = s.findings.filter((f) => f.status === "open");
  const list = s.findings.filter((f) => f.role === role && (showClosed ? f.status !== "open" : f.status === "open"));
  const closed = s.findings.filter((f) => f.role === role && f.status !== "open").length;
  const note = s.notes[role];

  return (
    <div>
      <button type="button" className="w-full px-4 py-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-left hover:bg-panel2/50" onClick={onToggle}>
        {open ? <ChevronDown size={15} className="text-muted" /> : <ChevronRight size={15} className="text-muted" />}
        <span className="font-medium">{s.name}</span>
        {s.group && <span className="text-xs text-muted">{s.group}</span>}
        <span className="ml-auto flex items-center gap-2 text-xs">
          {s.counts.critical > 0 && <span className={clsx("rounded-full px-2 py-0.5", SEV.critical)}>{s.counts.critical} critical</span>}
          {s.counts.warning > 0 && <span className={clsx("rounded-full px-2 py-0.5", SEV.warning)}>{s.counts.warning} warning</span>}
          {!s.counts.critical && !s.counts.warning && openF.length === 0 && s.scan && <span className="text-good">No issues</span>}
          {s.saving > 0 && <span className="text-good">save {money(s.saving, currency)}/mo</span>}
          <span className="text-muted w-[150px] text-right truncate" title={s.scan?.error ?? undefined}>
            {!s.config.scan ? "scan off" : !s.scan ? "not scanned yet" : s.scan.ok ? `scanned ${ago(s.scan.ts)}` : <span className="text-crit" title={s.scan.error ?? undefined}>scan failed {ago(s.scan.ts)}</span>}</span>
        </span>
      </button>
      {open && (
        <div className="px-4 pb-4 space-y-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {ROLES.map((r) => {
              const n = openF.filter((f) => f.role === r.id && f.severity !== "info").length, Icon = r.icon;
              return <button key={r.id} type="button" onClick={() => { setRole(r.id); setShowClosed(false); }}
                className={clsx("inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm border", role === r.id ? "border-accent bg-accent/10" : "border-line hover:bg-panel2")}>
                <Icon size={14} />{r.label}{n > 0 && <span className="rounded-full bg-panel2 px-1.5 text-[11px]">{n}</span>}</button>;
            })}
            {admin && <span className="ml-auto flex gap-1.5">
              <button className="btn text-xs" disabled={running || run.isPending} onClick={() => run.mutate()}>{run.isPending ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}Check now</button>
              <button className="btn text-xs" onClick={onSettings}><Settings2 size={13} />Settings</button></span>}
          </div>
          {s.scan && !s.scan.ok && <div className="rounded-lg bg-crit/10 text-crit text-xs px-3 py-2">Last scan failed: {s.scan.error}</div>}

          {note && (
            <div className="rounded-lg bg-accent/5 border border-accent/20 px-3 py-2">
              <div className="flex items-baseline gap-2 text-xs text-muted mb-1"><span className="font-medium text-ink">Advice</span>
                {note.model ? `${note.model} · ${ago(note.created_at)}` : ""}
                <button className="ml-auto text-accent hover:underline inline-flex items-center gap-1" onClick={() => onData(role, `${s.name} — ${ROLES.find((r) => r.id === role)!.label}`)}><Eye size={12} />Data sent</button></div>
              <ul className="list-disc pl-5 text-sm space-y-0.5">{adviceLines(note.text).map((l, i) => <li key={i}>{l}</li>)}</ul>
            </div>)}

          {list.length ? <div className="rounded-lg border border-line divide-y divide-line">{list.map((f) => <FindingRow key={f.id} f={f} currency={currency} />)}</div>
            : <div className="text-sm text-muted px-1">{showClosed ? "Nothing marked done or ignored." : "Nothing to fix here."}</div>}
          {closed > 0 && <button className="text-xs text-accent hover:underline" onClick={() => setShowClosed(!showClosed)}>{showClosed ? "Show open" : `Done & ignored (${closed})`}</button>}
        </div>)}
    </div>
  );
}

function FindingRow({ f, currency, expanded }: { f: Finding; currency: string; expanded?: boolean }) {
  const qc = useQueryClient();
  const set = useMutation({ mutationFn: (status: Finding["status"]) => api(`/api/ai/findings/${f.id}`, { method: "PUT", confirm: false, body: { status } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ai-insights"] }) });
  const [open, setOpen] = useState(!!expanded);
  const d = f.detail, has = !!d && !!(d.why?.length || d.options?.length || d.steps?.length || d.verify || d.hours?.length);
  return (
    <div className={clsx("px-3 py-2.5 flex gap-3", f.status !== "open" && "opacity-60")}>
      <span className={clsx("mt-0.5 h-fit rounded-full px-2 py-0.5 text-[11px] font-medium capitalize", SEV[f.severity])}>{f.severity}</span>
      <div className="min-w-0 flex-1 text-sm">
        <div className="font-medium">{f.title}{f.saving ? <span className="ml-2 text-good font-normal">≈ {money(f.saving, currency)}/month</span> : null}</div>
        <div className="text-xs text-muted mt-0.5 break-words">{f.evidence}</div>
        <Action text={f.action} />
        {has && <button className="mt-1.5 inline-flex items-center gap-1 text-xs text-accent hover:underline" onClick={() => setOpen(!open)}>
          {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}{d!.options?.length ? "Options, steps and check" : "Steps and check"}</button>}
        {has && open && <DetailView d={d!} currency={currency} />}
      </div>
      <div className="flex gap-1 shrink-0 h-fit">
        {f.status === "open" ? <>
          <button className="btn text-xs px-2" title="Done — checked again on the next run" disabled={set.isPending} onClick={() => set.mutate("done")}><Check size={13} />Done</button>
          <button className="btn text-xs px-2" title="Ignore — not shown again while it stays the same" disabled={set.isPending} onClick={() => set.mutate("ignored")}><EyeOff size={13} /></button>
        </> : <button className="btn text-xs px-2" title="Open again" disabled={set.isPending} onClick={() => set.mutate("open")}><RotateCcw size={13} /></button>}
      </div>
    </div>
  );
}

function ServerSettings({ s, onClose }: { s: ServerView; onClose: () => void }) {
  const qc = useQueryClient();
  const c = useQuery<{ scan: boolean; azureVm: string | null; matched: string | null; vms: { id: string; name: string; rg: string }[] }>({
    queryKey: ["ai-insights-config", s.id], queryFn: () => api(`/api/ai/insights/config/${s.id}`) });
  const [scan, setScan] = useState<boolean | null>(null);
  const [vm, setVm] = useState<string | null | undefined>(undefined);
  const save = useMutation({
    mutationFn: () => api(`/api/ai/insights/config/${s.id}`, { method: "PUT", confirm: false, body: { scan: scan ?? c.data!.scan, azureVm: (vm === undefined ? c.data!.azureVm : vm) || null } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["ai-insights"] }); onClose(); },
  });
  const cur = vm === undefined ? c.data?.azureVm ?? "" : vm ?? "";
  return (
    <Modal title={`Insights — ${s.name}`} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn-primary" disabled={!c.data || save.isPending} onClick={() => save.mutate()}>Save</button></>}>
      {c.isLoading ? <Spinner /> : c.error ? <div className="text-sm text-crit">{String((c.error as any).message)}</div> : (
        <div className="space-y-4">
          {save.error && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{String((save.error as any).message)}</div>}
          <div className="flex items-start justify-between gap-3">
            <div className="text-sm">Daily scan</div>
            <Toggle checked={scan ?? c.data!.scan} onChange={setScan} />
          </div>
          <Field label="Azure VM" hint={c.data!.vms.length ? (c.data!.matched && !cur ? `Matched by name: ${c.data!.matched.split("/").pop()}` : "Its cost is used for the cost findings.") : "No Azure cost data on this dashboard."}>
            <select className="input" value={cur} onChange={(e) => setVm(e.target.value || null)} disabled={!c.data!.vms.length}>
              <option value="">{c.data!.matched ? "Automatic (by name)" : "Not linked"}</option>
              {c.data!.vms.map((x) => <option key={x.id} value={x.id}>{x.name} · {x.rg}</option>)}
            </select>
          </Field>
        </div>)}
    </Modal>
  );
}

function DataModal({ serverId, role, title, onClose }: { serverId: number; role: string; title: string; onClose: () => void }) {
  const q = useQuery<{ text: string }>({ queryKey: ["ai-insights-data", serverId, role], queryFn: () => api(`/api/ai/insights/data/${serverId}/${role}`) });
  return <Modal wide title={`Data sent — ${title}`} onClose={onClose}>
    {q.isLoading ? <Spinner /> : q.error ? <div className="text-sm text-crit">{String((q.error as any).message)}</div>
      : <pre className="text-xs whitespace-pre-wrap font-mono max-h-[70vh] overflow-y-auto">{q.data!.text}</pre>}
  </Modal>;
}

/** A finding's action: one line of text, or a first line and a config / commands block to copy (e.g. a logrotate entry). */
const LEVEL: Record<Level, string> = { low: "text-good", medium: "text-warn", high: "text-crit" };
const amount = (v: number | null | undefined) => (v == null ? "—" : Math.round(v).toLocaleString());
const change = (v: number | null | undefined) => (v == null ? "—" : v === 0 ? "0" : `${v > 0 ? "+" : "−"}${Math.round(Math.abs(v)).toLocaleString()}`);

function DetailView({ d, currency }: { d: Detail; currency: string }) {
  const priced = d.options?.some((o) => o.monthly != null || o.change != null);
  return (
    <div className="mt-2 space-y-3 rounded-lg border border-line bg-panel2/40 px-3 py-2.5 text-xs">
      {!!d.why?.length && <ul className="list-disc pl-4 space-y-0.5 text-muted">{d.why.map((w, i) => <li key={i}>{w}</li>)}</ul>}
      {!!d.options?.length && (
        <div className="overflow-x-auto">
          <table className="w-full [overflow-wrap:normal]">
            <thead><tr className="text-left text-muted border-b border-line">
              <th className="py-1 pr-3 font-medium">Option</th>
              {priced && <><th className="py-1 px-2 font-medium text-right whitespace-nowrap">{currency || "Cost"} / month</th><th className="py-1 px-2 font-medium text-right">Change</th></>}
              <th className="py-1 px-2 font-medium">Effort</th><th className="py-1 px-2 font-medium">Risk</th>
            </tr></thead>
            <tbody>{d.options.map((o, i) => (
              <tr key={i} className={clsx("border-b border-line/60 last:border-0 align-top", o.pick && "bg-good/5")}>
                <td className="py-1.5 pr-3">
                  <span className={clsx(o.pick && "font-medium")}>{o.pick && <Check size={12} className="inline mr-1 text-good" />}{o.option}</span>
                  {o.pick && <span className="ml-1.5 text-[10px] uppercase tracking-wide text-good">recommended</span>}
                  {o.note && <div className="text-muted">{o.note}</div>}
                </td>
                {priced && <><td className="py-1.5 px-2 text-right tabular-nums whitespace-nowrap">{amount(o.monthly)}</td>
                  <td className={clsx("py-1.5 px-2 text-right tabular-nums whitespace-nowrap", (o.change ?? 0) < 0 && "text-good", (o.change ?? 0) > 0 && "text-crit")}>{change(o.change)}</td></>}
                <td className={clsx("py-1.5 px-2 capitalize", LEVEL[o.effort])}>{o.effort}</td>
                <td className={clsx("py-1.5 px-2 capitalize", LEVEL[o.risk])}>{o.risk}</td>
              </tr>))}</tbody>
          </table>
        </div>)}
      {!!d.hours?.length && <Hours rows={d.hours} />}
      {!!d.steps?.length && <div><div className="font-medium mb-0.5">Steps</div><ol className="list-decimal pl-4 space-y-0.5">{d.steps.map((s, i) => <li key={i}>{s}</li>)}</ol></div>}
      {d.verify && <div><span className="font-medium">Check: </span><span className="text-muted">{d.verify}</span></div>}
    </div>
  );
}

/** hour by hour (UTC): what CPU and memory stay under 95% of the time, users and requests */
function Hours({ rows }: { rows: HourRow[] }) {
  const tone = (v: number, hi: number) => (v >= hi ? "text-crit font-medium" : v >= hi - 20 ? "text-warn" : "");
  const users = rows.some((r) => r.users != null), req = rows.some((r) => r.req != null);
  return (
    <div className="overflow-x-auto">
      <div className="font-medium mb-0.5">By hour of day (UTC) — CPU and memory under which it stays 95% of the time</div>
      <table className="tabular-nums [overflow-wrap:normal]">
        <tbody>
          <tr className="text-muted"><td className="pr-2">Hour</td>{rows.map((r) => <td key={r.h} className="px-1 text-right">{String(r.h).padStart(2, "0")}</td>)}</tr>
          <tr><td className="pr-2 text-muted">CPU %</td>{rows.map((r) => <td key={r.h} className={clsx("px-1 text-right", tone(r.cpu, 80))}>{r.cpu}</td>)}</tr>
          <tr><td className="pr-2 text-muted">RAM %</td>{rows.map((r) => <td key={r.h} className={clsx("px-1 text-right", tone(r.ram, 90))}>{r.ram}</td>)}</tr>
          {users && <tr><td className="pr-2 text-muted">Users</td>{rows.map((r) => <td key={r.h} className="px-1 text-right">{r.users ?? "—"}</td>)}</tr>}
          {req && <tr><td className="pr-2 text-muted">Req/day</td>{rows.map((r) => <td key={r.h} className="px-1 text-right">{r.req ?? "—"}</td>)}</tr>}
        </tbody>
      </table>
    </div>
  );
}

function Action({ text }: { text: string }) {
  const [head, ...rest] = text.split("\n");
  return (
    <div className="mt-1">
      {head}
      {rest.length > 0 && <pre className="mt-1.5 rounded-md bg-panel2 border border-line px-3 py-2 font-mono text-xs whitespace-pre-wrap break-words">{rest.join("\n")}</pre>}
    </div>
  );
}
