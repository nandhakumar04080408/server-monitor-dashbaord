// AI insights → Servers: per server, what to fix in four areas (security, performance, capacity, cost). Each finding comes
// from the dashboard's own numbers and the daily read-only scan (no model); the local model only picks what to do first.
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { Play, Loader2, Settings2, ChevronDown, ChevronRight, Check, EyeOff, RotateCcw, ShieldCheck, Gauge, HardDrive, Wallet, Cloud, CheckCircle2, XCircle, HelpCircle, MinusCircle } from "lucide-react";
import { api } from "../lib/api";
import { ago } from "../lib/format";
import { Modal, Spinner, Empty, Field, Toggle, Segmented } from "../components/ui";
import { ItemTable, sizeOf, type Item } from "../components/ItemTable";
import { Action, DetailView, SEV, money, type Detail } from "../components/FindingDetail";

type Role = "security" | "performance" | "capacity" | "cost";
type Severity = "critical" | "warning" | "info";
interface Finding { id: number; server_id: number; role: Role; key: string; severity: Severity; title: string; evidence: string; action: string; saving: number | null; detail: Detail | null; status: "open" | "done" | "ignored"; learned?: string | null; first_seen: number; last_seen: number }
interface Note { text: string; created_at: number }
interface ServerView {
  id: number; name: string; group: string | null; findings: Finding[]; counts: { critical: number; warning: number }; saving: number;
  scan: { ts: number; ok: boolean; error: string | null } | null; config: { scan: boolean; azureVm: string | null };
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
/** the model cites findings as [F3]: not shown */
const adviceLines = (t: string) => t.split("\n").map((l) => l.replace(/^-\s*/, "").replace(/\s*\[[A-Z]\d+(?:,\s*[A-Z]\d+)*\]\s*/g, " ").trim()).filter(Boolean);

export function InsightsTab({ admin }: { admin: boolean }) {
  const qc = useQueryClient();
  const v = useQuery<View>({ queryKey: ["ai-insights"], queryFn: () => api("/api/ai/insights"),
    refetchInterval: (q) => (q.state.data?.state.running ? 4000 : 60000) });
  const runAll = useMutation({ mutationFn: () => api("/api/ai/insights/run", { confirm: "Check all servers now?", body: {} }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ai-insights"] }) });
  const [sp] = useSearchParams();   // ?server=: opened from a list elsewhere
  const [open, setOpen] = useState<number | null>(Number(sp.get("server")) || null);
  const [cfg, setCfg] = useState<ServerView | null>(null);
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
        {d.overall.note && (
          <div className="card p-4">
            <div className="flex items-baseline gap-2 mb-2"><div className="font-semibold">Do first</div>
              <span className="text-xs text-muted">{ago(d.overall.note.created_at)}</span></div>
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
              currency={d.currency} onSettings={() => setCfg(s)} />))}
        </div>
      </>}

      {cfg && <ServerSettings s={cfg} onClose={() => setCfg(null)} />}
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

function ServerRow({ s, open, onToggle, admin, running, currency, onSettings }: {
  s: ServerView; open: boolean; onToggle: () => void; admin: boolean; running: boolean; currency: string; onSettings: () => void;
}) {
  const qc = useQueryClient();
  const [role, setRole] = useState<Role>(() => ROLES.find((r) => s.findings.some((f) => f.role === r.id && f.status === "open" && f.severity !== "info"))?.id ?? "security");
  const [showClosed, setShowClosed] = useState(false);
  const run = useMutation({ mutationFn: () => api("/api/ai/insights/run", { confirm: `Scan ${s.name} and update its insights now?`, body: { serverId: s.id } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ai-insights"] }) });
  const openF = s.findings.filter((f) => f.status === "open");
  const list = s.findings.filter((f) => f.role === role && (showClosed ? f.status !== "open" : f.status === "open"));
  const closed = s.findings.filter((f) => f.role === role && f.status !== "open").length;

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

          {list.length ? <div className="rounded-lg border border-line divide-y divide-line">{list.map((f) => <FindingRow key={f.id} f={f} currency={currency} />)}</div>
            : <div className="text-sm text-muted px-1">{showClosed ? "Nothing marked done or ignored." : "Nothing to fix here."}</div>}
          {role === "capacity" && s.scan && <Storage serverId={s.id} scannedAt={s.scan.ts} />}
          {role === "security" && s.scan && <Hardening serverId={s.id} scannedAt={s.scan.ts} />}
          {closed > 0 && <button className="text-xs text-accent hover:underline" onClick={() => setShowClosed(!showClosed)}>{showClosed ? "Show open" : `Done & ignored (${closed})`}</button>}
        </div>)}
    </div>
  );
}

function FindingRow({ f, currency, expanded }: { f: Finding; currency: string; expanded?: boolean }) {
  const qc = useQueryClient();
  const set = useMutation({ mutationFn: (status: Finding["status"]) => api(`/api/ai/findings/${f.id}`, { method: "PUT", confirm: false, body: { status } }),
    onSuccess: () => { for (const k of ["ai-insights", "ai-top", "ai-hardening"]) qc.invalidateQueries({ queryKey: [k] }); } });
  const [open, setOpen] = useState(!!expanded);
  const [all, setAll] = useState(false);
  const d = f.detail, has = !!d && !!(d.why?.length || d.options?.length || d.steps?.length || d.verify || d.hours?.length);
  return (
    <div className={clsx("px-3 py-2.5 flex gap-3", f.status !== "open" && "opacity-60")}>
      <span className={clsx("mt-0.5 h-fit rounded-full px-2 py-0.5 text-[11px] font-medium capitalize", SEV[f.severity])}>{f.severity}</span>
      <div className="min-w-0 flex-1 text-sm">
        <div className="font-medium">{f.title}{f.saving ? <span className="ml-2 text-good font-normal">≈ {money(f.saving, currency)}/month</span> : null}</div>
        <div className="text-xs text-muted mt-0.5 break-words">{f.evidence}</div>
        {f.status === "ignored" && f.learned && f.learned !== "kept" && <div className="text-xs text-muted mt-0.5">Ignored like on {f.learned}</div>}
        <Action text={f.action} />
        {!!d?.items && (d.items.length > 3 || f.key === "unused-procs") && <button className="mt-1.5 mr-4 inline-flex items-center gap-1 text-xs text-accent hover:underline" onClick={() => setAll(!all)}>
          {all ? <ChevronDown size={13} /> : <ChevronRight size={13} />}{all ? "Hide list" : `Show all ${d.items.length}`}</button>}
        {has && <button className="mt-1.5 inline-flex items-center gap-1 text-xs text-accent hover:underline" onClick={() => setOpen(!open)}>
          {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}{d!.options?.length ? "Options, steps and check" : "Steps and check"}</button>}
        {all && d?.items && <div className="mt-2 rounded-lg border border-line"><ItemTable items={d.items} /></div>}
        {has && open && <DetailView d={d!} currency={currency} />}
      </div>
      <div className="flex gap-1 shrink-0 h-fit">
        {f.status === "open" ? <>
          <button className="btn text-xs px-2" title="Done — checked again on the next run" disabled={set.isPending} onClick={() => set.mutate("done")}><Check size={13} />Done</button>
          <button className="btn text-xs px-2" title={f.key.includes(":") ? "Ignore: not shown again on any page" : "Ignore: kept as it is on every server, also new ones, and never suggested again"} disabled={set.isPending} onClick={() => set.mutate("ignored")}><EyeOff size={13} /></button>
        </> : <button className="btn text-xs px-2" title="Open again" disabled={set.isPending} onClick={() => set.mutate("open")}><RotateCcw size={13} /></button>}
      </div>
    </div>
  );
}

interface HCheck { key: string; label: string; state: "ok" | "fix" | "unknown" | "na"; value: string; severity: Severity; action: string | null; steps: string[];
  finding: { id: number; status: "open" | "done" | "ignored" | "resolved"; learned: string | null } | null }
const H_ICON = { ok: [CheckCircle2, "text-good"], fix: [XCircle, "text-warn"], unknown: [HelpCircle, "text-muted"], na: [MinusCircle, "text-muted"] } as const;

/** The server's hardening checklist: each measure, in place or not, with its value and how to put it in place. */
function Hardening({ serverId, scannedAt }: { serverId: number; scannedAt: number }) {
  const [open, setOpen] = useState(false), [fix, setFix] = useState<string | null>(null);
  const { data } = useQuery<{ checks: HCheck[] }>({ queryKey: ["ai-hardening", serverId, scannedAt], queryFn: () => api(`/api/ai/hardening/${serverId}`) });
  const checks = data?.checks ?? [];
  if (!checks.length) return null;
  const ignored = (c: HCheck) => c.state === "fix" && c.finding?.status === "ignored";
  const done = checks.filter((c) => c.state === "ok").length, todo = checks.filter((c) => c.state === "fix" && !ignored(c)).length;
  const known = checks.filter((c) => c.state === "ok" || c.state === "fix").length;
  return (
    <div className="rounded-lg border border-line">
      <button type="button" className="w-full px-3 py-2 flex items-center gap-2 text-sm text-left hover:bg-panel2/50" onClick={() => setOpen(!open)}>
        {open ? <ChevronDown size={14} className="text-muted" /> : <ChevronRight size={14} className="text-muted" />}
        <span className="font-medium">Hardening checklist</span>
        <span className={clsx("text-xs", todo ? "text-warn" : "text-good")}>{done} of {known} in place{todo ? ` · ${todo} to do` : ""}</span>
      </button>
      {open && <div className="border-t border-line divide-y divide-line">{checks.map((c) => {
        const [Icon, tone] = ignored(c) ? [MinusCircle, "text-muted"] as const : H_ICON[c.state];
        return (
          <div key={c.key} className="px-3 py-2 text-sm flex gap-2.5">
            <Icon size={15} className={clsx("shrink-0 mt-0.5", c.state === "fix" && !ignored(c) && c.severity === "critical" ? "text-crit" : tone)} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-baseline gap-x-2"><span>{c.label}</span>
                {ignored(c) && <span className="text-xs text-muted">ignored{c.finding?.learned && c.finding.learned !== "kept" ? ` like on ${c.finding.learned}` : ""}</span>}</div>
              <div className="text-xs text-muted break-words">{c.value}</div>
              {c.state === "fix" && !ignored(c) && c.action && <div className="text-xs mt-0.5">{c.action}</div>}
              {c.state === "fix" && !ignored(c) && c.steps.length > 0 && <button className="mt-1 inline-flex items-center gap-1 text-xs text-accent hover:underline" onClick={() => setFix(fix === c.key ? null : c.key)}>
                {fix === c.key ? <ChevronDown size={12} /> : <ChevronRight size={12} />}How</button>}
              {fix === c.key && <ol className="mt-1 list-decimal pl-5 text-xs space-y-0.5">{c.steps.map((x, i) => <li key={i} className="break-words whitespace-pre-wrap">{x}</li>)}</ol>}
            </div>
          </div>);
      })}</div>}
    </div>
  );
}

interface StorageView { ts: number; disks: { mount: string; usedKb: number; sizeKb: number }[]; files: Item[]; folders: Item[]; grown: { since: number; items: Item[] } | null }

/** The disks of a server: the largest files and folders, and what grew over the last week. */
function Storage({ serverId, scannedAt }: { serverId: number; scannedAt: number }) {
  const [tab, setTab] = useState("files");
  const { data } = useQuery<{ storage: StorageView | null }>({ queryKey: ["ai-insights-storage", serverId, scannedAt], queryFn: () => api(`/api/ai/insights/storage/${serverId}`) });
  const v = data?.storage;
  if (!v) return null;
  const items = tab === "files" ? v.files : tab === "folders" ? v.folders : v.grown?.items ?? [];
  return (
    <div className="rounded-lg border border-line p-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 mb-2">
        <span className="text-sm font-medium">Disk</span>
        <Segmented value={tab} onChange={setTab} options={[{ id: "files", label: `Largest files (${v.files.length})` }, { id: "folders", label: "Largest folders" },
          ...(v.grown ? [{ id: "grown", label: `Grew since ${new Date(v.grown.since).toLocaleDateString(undefined, { day: "2-digit", month: "short" })} (${v.grown.items.length})` }] : [])]} />
        <span className="ml-auto text-xs text-muted tabular-nums">{v.disks.map((d) => `${d.mount} ${sizeOf(d.usedKb)} of ${sizeOf(d.sizeKb)}`).join(" · ")}</span>
      </div>
      {items.length ? <ItemTable key={tab} items={items} noun={tab === "folders" ? "folders" : tab === "files" ? "files" : "items"} /> : <div className="text-xs text-muted">None.</div>}
    </div>
  );
}

type Hosting = "auto" | "azure" | "onprem" | "cloud";

function ServerSettings({ s, onClose }: { s: ServerView; onClose: () => void }) {
  const qc = useQueryClient();
  const c = useQuery<{ scan: boolean; azureVm: string | null; hosting: Hosting; matched: string | null; vms: { id: string; name: string; rg: string }[] }>({
    queryKey: ["ai-insights-config", s.id], queryFn: () => api(`/api/ai/insights/config/${s.id}`) });
  const [scan, setScan] = useState<boolean | null>(null);
  const [vm, setVm] = useState<string | null | undefined>(undefined);
  const [hosting, setHosting] = useState<Hosting | null>(null);
  const save = useMutation({
    mutationFn: () => api(`/api/ai/insights/config/${s.id}`, { method: "PUT", confirm: false, body: { scan: scan ?? c.data!.scan, azureVm: (vm === undefined ? c.data!.azureVm : vm) || null, hosting: hosting ?? c.data!.hosting } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["ai-insights"] }); onClose(); },
  });
  const cur = vm === undefined ? c.data?.azureVm ?? "" : vm ?? "";
  const host = hosting ?? c.data?.hosting ?? "auto";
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
          <Field label="Hosting">
            <select className="input" value={host} onChange={(e) => setHosting(e.target.value as Hosting)}>
              <option value="auto">Automatic{c.data!.matched && !cur ? " (Azure VM)" : ""}</option>
              <option value="azure">Azure VM</option>
              <option value="onprem">On-premises</option>
              <option value="cloud">Other cloud</option>
            </select>
          </Field>
          {(host === "auto" || host === "azure") && c.data!.vms.length > 0 && (
            <Field label="Azure VM" hint={c.data!.matched && !cur ? `Matched by name: ${c.data!.matched.split("/").pop()}` : undefined}>
              <select className="input" value={cur} onChange={(e) => setVm(e.target.value || null)}>
                <option value="">{c.data!.matched ? "Automatic (by name)" : "Not linked"}</option>
                {c.data!.vms.map((x) => <option key={x.id} value={x.id}>{x.name} · {x.rg}</option>)}
              </select>
            </Field>
          )}
        </div>)}
    </Modal>
  );
}
