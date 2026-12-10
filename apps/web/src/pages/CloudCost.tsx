import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { Cloud, RefreshCw, Plus, X, Settings2, Save, Trash2, Star, Download, ArrowUpRight, ArrowDownRight, AlertTriangle, CheckCircle2, Filter, Loader2, ChevronLeft } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { ago } from "../lib/format";
import { Spinner, Empty, Modal, Field, Toggle, Segmented, NumberInput } from "../components/ui";
import { Pager, usePaged } from "../components/Pager";
import { CostChart, type CostSeries } from "../components/CostChart";
import { ResourceDetail } from "../components/ResourceDetail";
import { typeLabel, resourceTypeOf, resourceName, rgOfId, isResourceId } from "../lib/azure";

// ---------------- view settings ----------------
type RangeId = "mtd" | "last_month" | "7d" | "30d" | "6m" | "12m" | "custom";
type CostFilter = { dim: string; values: string[] };
type Widgets = { kpis: boolean; trend: boolean; cumulative: boolean; breakdown: boolean; table: boolean };
export interface ViewConfig {
  subscription: string; range: RangeId; from?: string; to?: string; granularity: "Daily" | "Monthly"; groupBy: string; filters: CostFilter[];
  costType: "ActualCost" | "AmortizedCost"; chart: "bar" | "area" | "line"; top: number; budget: number | null; widgets: Widgets;
  /** by resource: each VM counted together with its disks, network card and public IP */
  combine: boolean;
}
const DEFAULT: ViewConfig = {
  subscription: "all", range: "30d", granularity: "Daily", groupBy: "ServiceName", filters: [], costType: "ActualCost", chart: "bar", top: 7, budget: null, combine: false,
  widgets: { kpis: true, trend: true, cumulative: true, breakdown: true, table: true },
};
const normalize = (c: any): ViewConfig => {
  const v: ViewConfig = { ...DEFAULT, ...(c ?? {}), widgets: { ...DEFAULT.widgets, ...(c?.widgets ?? {}) }, filters: Array.isArray(c?.filters) ? c.filters : [] };
  // options no longer offered: actual cost only, 7 items + Other, no 90-day preset
  // service / resource group / resource (views saved with other breakdowns fall back to service)
  const dims = ["ServiceName", "ResourceGroupName", "ResourceId"];
  return { ...v, combine: !!v.combine, costType: "ActualCost", top: DEFAULT.top, range: RANGES.some((r) => r.id === v.range) ? v.range : "30d",
    groupBy: dims.includes(v.groupBy) ? v.groupBy : "ServiceName", filters: v.filters.filter((f) => dims.includes(f.dim)) };
};
/** Daily is offered for periods up to this many days; longer ones are shown per month (the server enforces the same) */
const MAX_DAILY = 62;
const daysOf = (p: { from: string; to: string }) => Math.round((ms(p.to) - ms(p.from)) / DAY) + 1;
const RANGES: { id: RangeId; label: string }[] = [
  { id: "mtd", label: "This month" }, { id: "last_month", label: "Last month" }, { id: "7d", label: "Last 7 days" }, { id: "30d", label: "Last 30 days" },
  { id: "6m", label: "Last 6 months" }, { id: "12m", label: "Last 12 months" }, { id: "custom", label: "Custom…" },
];
const WIDGETS: { id: keyof Widgets; label: string; hint: string }[] = [
  { id: "kpis", label: "Month summary", hint: "This month so far, forecast, last month, budget" },
  { id: "trend", label: "Cost over time", hint: "Daily or monthly cost, split by the breakdown" },
  { id: "cumulative", label: "This month vs last month", hint: "Running total, forecast and budget" },
  { id: "breakdown", label: "Top items", hint: "The most expensive items of the period" },
  { id: "table", label: "Full table", hint: "Every item with its change, searchable, CSV export" },
];

const DAY = 86400000;
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
const ms = (d: string) => Date.parse(`${d}T00:00:00Z`);
function periodOf(c: ViewConfig): { from: string; to: string } {
  const n = new Date(); const y = n.getUTCFullYear(), m = n.getUTCMonth(), today = Date.UTC(y, m, n.getUTCDate());
  switch (c.range) {
    case "mtd": return { from: iso(Date.UTC(y, m, 1)), to: iso(today) };
    case "last_month": return { from: iso(Date.UTC(y, m - 1, 1)), to: iso(Date.UTC(y, m, 0)) };
    case "7d": return { from: iso(today - 6 * DAY), to: iso(today) };
    case "6m": return { from: iso(Date.UTC(y, m - 5, 1)), to: iso(today) };
    case "12m": return { from: iso(Date.UTC(y, m - 11, 1)), to: iso(today) };
    case "custom": if (c.from && c.to) return { from: c.from, to: c.to }; // falls through to 30 days until both are chosen
    default: return { from: iso(today - 29 * DAY), to: iso(today) };
  }
}
/** every date (or month start) of a period, so days without cost still show */
function axisDates(from: string, to: string, g: ViewConfig["granularity"]): string[] {
  const out: string[] = [];
  if (g === "Monthly") { const a = new Date(ms(from)); for (let t = Date.UTC(a.getUTCFullYear(), a.getUTCMonth(), 1); t <= ms(to); ) { out.push(iso(t)); const d = new Date(t); t = Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1); } }
  else for (let t = ms(from); t <= ms(to); t += DAY) out.push(iso(t));
  return out;
}

// ---------------- formatting ----------------
function moneyFmt(currency: string) {
  let full: Intl.NumberFormat, short: Intl.NumberFormat;
  try {
    full = new Intl.NumberFormat(undefined, currency ? { style: "currency", currency, maximumFractionDigits: 2 } : { maximumFractionDigits: 2 });
    short = new Intl.NumberFormat(undefined, currency ? { style: "currency", currency, notation: "compact", maximumFractionDigits: 1 } : { notation: "compact", maximumFractionDigits: 1 });
  } catch { full = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 }); short = new Intl.NumberFormat(undefined, { notation: "compact" }); }
  return { money: (v: number) => full.format(v), short: (v: number) => short.format(v) };
}
const change = (now: number, before: number | null | undefined) => (before == null || before === 0 ? null : ((now - before) / before) * 100);
/** an Azure resource id → its own name ("staging-server"), with what it is and its resource group underneath */
function itemLabel(key: string, groupBy: string, twins?: Set<string>): { name: string; sub?: string } {
  if (groupBy === "ResourceId") {
    if (!isResourceId(key)) return { name: resourceName(key) };
    const n = resourceName(key);
    // two resources of the same name (e.g. a VM in two resource groups): name each with its group
    return { name: twins?.has(n.toLowerCase()) ? `${n} (${rgOfId(key)})` : n, sub: [typeLabel(resourceTypeOf(key)), rgOfId(key)].filter(Boolean).join(" · ") };
  }
  return { name: key };
}
/** resource names that occur more than once among these keys */
function twinNames(keys: string[], groupBy: string): Set<string> {
  if (groupBy !== "ResourceId") return new Set();
  const seen = new Set<string>(), twins = new Set<string>();
  for (const k of keys) { if (!isResourceId(k)) continue; const n = resourceName(k).toLowerCase(); if (seen.has(n)) twins.add(n); seen.add(n); }
  return twins;
}
/** what a click on an item does: a service / resource group → its resources; a resource → its own page */
const pickTitle = (groupBy: string, key: string) => (groupBy === "none" ? key : groupBy === "ResourceId"
  ? (isResourceId(key) ? `${resourceName(key)}: daily cost, parts and what it is charged for` : resourceName(key)) : `Show the resources of ${key}`);
/** a VM counted with its parts: "+ disk staging-server_OsDisk…, staging-server-ip" */
const partsNote = (parts?: string[]) => (parts?.length ? `with ${parts.length} part${parts.length === 1 ? "" : "s"}: ${parts.join(", ")}` : "");
const dimLabel = (dims: Record<string, string>, d: string) => (d.startsWith("tag:") ? `Tag ${d.slice(4)}` : dims[d] ?? d);

/** Colour follows the item, not its rank: an item keeps its slot across filters and reloads; "Other" is grey. */
function useStableColors(keys: string[]): (key: string) => string {
  return useMemo(() => {
    let map: Record<string, number> = {};
    try { map = JSON.parse(localStorage.getItem("cost.colors") ?? "{}"); } catch { /* fresh */ }
    const used = new Set<number>(), out: Record<string, number> = {};
    for (const k of keys) if (k !== "Other" && map[k] && !used.has(map[k])) { out[k] = map[k]; used.add(map[k]); }
    for (const k of keys) if (k !== "Other" && !out[k]) { const s = [1, 2, 3, 4, 5, 6, 7, 8].find((x) => !used.has(x)) ?? 1; out[k] = s; used.add(s); map[k] = s; }
    const names = Object.keys(map); if (names.length > 400) for (const n of names.slice(0, names.length - 400)) delete map[n];
    localStorage.setItem("cost.colors", JSON.stringify(map));
    const css = getComputedStyle(document.documentElement);
    return (k: string) => css.getPropertyValue(k === "Other" ? "--series-other" : `--series-${out[k] ?? 1}`).trim();
  }, [keys.join("\n")]); // eslint-disable-line
}

// ---------------- API shapes ----------------
interface SyncState { running: boolean; done: number; total: number; current: string; lastSync: number; error: string | null; version: number; historyFrom: string | null }
interface Status { configured: boolean; missing: string[]; subscriptions: { id: string; name: string }[]; dimensions: Record<string, string>; cacheMin?: number; sync?: SyncState; budget?: { amount: number | null; warnForecast: boolean } }
interface Summary { currency: string; fetchedAt: number; monthStart: string; monthEnd: string; today: string; mtd: number; lastMonth: number; lastMonthSoFar: number;
  forecast: { total: number; method: "azure" | "run-rate" } | null; thisMonth: { date: string; cost: number }[]; previousMonth: { date: string; cost: number }[] }
interface QueryResult { currency: string; fetchedAt: number | null; historyFrom: string | null; from: string; to: string; prevFrom: string; prevTo: string; total: number; prevTotal: number | null;
  series: string[]; rows: { key: string; cost: number; prev: number | null; type?: string; parts?: string[] }[]; rowCount: number; points: { date: string; key: string; cost: number }[] }
interface SavedView { id: number; name: string; shared: boolean; mine: boolean; owner: string | null; is_default: boolean; config: any }

export default function CloudCostPage() {
  const qc = useQueryClient();
  // the page reads the dashboard's own copy of the costs; while Azure is being read in the background, watch its progress
  const status = useQuery<Status>({ queryKey: ["azure-status"], queryFn: () => api("/api/cloud/azure/status"),
    refetchInterval: (qq) => (qq.state.data?.sync?.running ? 2500 : 60000) });
  const views = useQuery<SavedView[]>({ queryKey: ["cost-views"], queryFn: () => api("/api/cloud/views") });
  const [cfg, setCfg] = useState<ViewConfig | null>(null);
  const [viewId, setViewId] = useState<number | null>(null);
  // open with the user's default view, else what they looked at last, else the built-in default
  useEffect(() => {
    if (cfg || !views.data) return;
    const def = views.data.find((v) => v.is_default);
    if (def) { setViewId(def.id); setCfg(normalize(def.config)); return; }
    try { setCfg(normalize(JSON.parse(localStorage.getItem("cost.last") ?? "null"))); } catch { setCfg(DEFAULT); }
  }, [views.data, cfg]);
  useEffect(() => { if (cfg) localStorage.setItem("cost.last", JSON.stringify(cfg)); }, [cfg]);

  if (status.isLoading || !cfg) return <Spinner />;
  if (status.error) return <div className="card p-4 text-sm text-crit">{String((status.error as any).message)}</div>;
  if (!status.data?.configured) return <NotConfigured missing={status.data?.missing ?? []} />;
  return <CostDashboard st={status.data} cfg={cfg} setCfg={setCfg} views={views.data ?? []} viewId={viewId} setViewId={setViewId} qc={qc} />;
}

function NotConfigured({ missing }: { missing: string[] }) {
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Cloud cost</h1>
      <div className="card p-6 max-w-2xl space-y-3 text-sm">
        <div className="flex items-center gap-2 font-semibold text-base"><Cloud size={18} />Connect Azure</div>
        <p>The page reads your Azure costs with an app registration (service principal). Add these to the dashboard's <code>.env</code> and restart it:</p>
        <ul className="font-mono text-xs space-y-1">{["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_SUBSCRIPTION_ID"].map((n) => (
          <li key={n} className="flex items-center gap-2">{missing.includes(n) ? <X size={13} className="text-crit" /> : <CheckCircle2 size={13} className="text-good" />}{n}{missing.includes(n) ? " — missing" : ""}</li>))}</ul>
        <p className="text-muted">The app registration needs the <b>Cost Management Reader</b> role on each subscription (Subscription → Access control (IAM) → Add role assignment). Several subscriptions: separate their ids with commas.</p>
      </div>
    </div>
  );
}

function CostDashboard({ st, cfg, setCfg, views, viewId, setViewId, qc }: {
  st: Status; cfg: ViewConfig; setCfg: (c: ViewConfig) => void; views: SavedView[]; viewId: number | null; setViewId: (id: number | null) => void; qc: ReturnType<typeof useQueryClient>;
}) {
  const set = (p: Partial<ViewConfig>) => setCfg({ ...cfg, ...p });
  const { from, to } = periodOf(cfg);
  const longPeriod = daysOf({ from, to }) > MAX_DAILY;
  const gran = longPeriod ? "Monthly" : cfg.granularity;   // what is actually shown
  const filtersKey = JSON.stringify(cfg.filters);
  const sync = st.sync;
  // the budget covers the whole Azure bill: compared only when the page shows everything (no subscription / filter narrowing)
  const budget = st.budget?.amount && cfg.subscription === "all" && !cfg.filters.length ? st.budget.amount : null;
  const version = sync?.version ?? 0;   // new numbers stored → read again (local, instant)
  const combine = cfg.groupBy === "ResourceId" && cfg.combine;

  const summary = useQuery<Summary>({
    queryKey: ["azure-summary", cfg.subscription, filtersKey, version],
    queryFn: () => api(`/api/cloud/azure/summary?subscription=${encodeURIComponent(cfg.subscription)}&filters=${encodeURIComponent(filtersKey)}`),
    placeholderData: (p) => p,
    enabled: cfg.widgets.kpis || cfg.widgets.cumulative, staleTime: 5 * 60000, retry: false,
  });
  const data = useQuery<QueryResult>({
    queryKey: ["azure-query", cfg.subscription, from, to, gran, cfg.groupBy, filtersKey, cfg.top, combine, version],
    queryFn: () => api("/api/cloud/azure/query", { confirm: false, body: { subscription: cfg.subscription, from, to, granularity: gran, groupBy: cfg.groupBy,
      filters: cfg.filters, top: cfg.top, compare: true, combine } }),
    enabled: cfg.widgets.trend || cfg.widgets.breakdown || cfg.widgets.table, staleTime: 5 * 60000, retry: false, placeholderData: (p) => p,
  });
  const refreshing = !!sync?.running;
  const refresh = async () => {
    await api("/api/cloud/azure/sync", { method: "POST", confirm: false }).catch(() => undefined);
    setTimeout(() => qc.invalidateQueries({ queryKey: ["azure-status"] }), 400);
  };

  const currency = data.data?.currency || summary.data?.currency || "";
  const { money, short } = useMemo(() => moneyFmt(currency), [currency]);
  const color = useStableColors(data.data?.series ?? []);
  /** Drill down: a click on a service or resource group shows its resources (each by its Azure name: "staging-server",
   *  its disk, its IP …); a click on a resource opens it (daily cost, parts, charges). Back returns one level. */
  const [trail, setTrail] = useState<Pick<ViewConfig, "groupBy" | "filters" | "combine">[]>([]);
  const [detail, setDetail] = useState<string | null>(null);
  const drill = useCallback((key: string) => {
    if (key === "Other" || cfg.groupBy === "none") return;
    if (cfg.groupBy === "ResourceId") { if (isResourceId(key)) setDetail(key); return; }
    setTrail((t) => [...t, { groupBy: cfg.groupBy, filters: cfg.filters, combine: cfg.combine }]);
    // "Virtual Machines" → each VM with its own disks / network card / IP (they are billed under other services)
    setCfg({ ...cfg, groupBy: "ResourceId", combine: cfg.groupBy === "ServiceName" && /virtual machines/i.test(key),
      filters: [...cfg.filters.filter((f) => f.dim !== cfg.groupBy), { dim: cfg.groupBy, values: [key] }] });
  }, [cfg, setCfg]);
  // One level up: the drill trail, or — opened from a saved view / after a reload — the service or resource group filter
  // of a resource list (Virtual Machines → all services). Other filters and the period stay.
  const upFilter = cfg.groupBy === "ResourceId" ? [...cfg.filters].reverse().find((f) => f.dim === "ServiceName" || f.dim === "ResourceGroupName") : undefined;
  const up = trail.length ? { dim: trail[trail.length - 1].groupBy, from: cfg.filters.find((f) => f.dim === trail[trail.length - 1].groupBy) } : upFilter ? { dim: upFilter.dim, from: upFilter } : null;
  const back = () => {
    window.clearTimeout(clickTimer.current);
    const p = trail[trail.length - 1];
    if (p) { setTrail(trail.slice(0, -1)); setCfg({ ...cfg, ...p }); }
    else if (upFilter) setCfg({ ...cfg, groupBy: upFilter.dim, combine: false, filters: cfg.filters.filter((f) => f !== upFilter) });
  };
  /** "‹ All services › Virtual Machines" — in the chart's own header, so stepping back needs no trip up the page */
  const crumb = up ? (
    <div className="ml-auto flex items-center gap-1 text-xs shrink-0 min-w-0">
      <button className="btn text-xs px-2 py-1" onClick={back} title="One level up — keeps the period and the other filters">
        <ChevronLeft size={13} />All {dimLabel(st.dimensions, up.dim).toLowerCase()}s</button>
      {up.from && <><span className="text-muted">›</span><span className="truncate max-w-[180px] font-medium" title={up.from.values.join(", ")}>{up.from.values.map((v) => itemLabel(v, up.dim).name).join(", ")}</span></>}
    </div>
  ) : null;
  // Double-click on the chart clears the filter of the drill-down (back to all); a single click still drills / opens,
  // a moment later so a double-click is not taken as two clicks.
  const clickTimer = useRef<number>();
  const pick = (key: string) => { window.clearTimeout(clickTimer.current); clickTimer.current = window.setTimeout(() => drill(key), 250); };
  const clearDrill = () => {
    window.clearTimeout(clickTimer.current);
    if (trail.length) { const first = trail[0]; setTrail([]); setCfg({ ...cfg, ...first }); }
    else if (cfg.filters.length) setCfg({ ...cfg, filters: [] });
  };

  const [customize, setCustomize] = useState(false);
  const [budgetOpen, setBudgetOpen] = useState(false);
  const [filterOpen, setFilterOpen] = useState(false);
  const [saveOpen, setSaveOpen] = useState<"new" | "edit" | null>(null);
  const current = views.find((v) => v.id === viewId) ?? null;
  const dirty = current ? JSON.stringify(normalize(current.config)) !== JSON.stringify(cfg) : false;
  const err = (summary.error || data.error) as any;
  const fetchedAt = sync?.lastSync || Infinity;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-2xl font-semibold flex items-center gap-2"><Cloud size={22} />Cloud cost</h1>
        <span className="text-xs text-muted">Azure{Number.isFinite(fetchedAt) ? ` · updated from Azure ${ago(fetchedAt)}` : ""}</span>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <select className="input py-1.5 w-56" value={viewId ?? ""} onChange={(e) => {
            const v = views.find((x) => x.id === Number(e.target.value));
            setViewId(v?.id ?? null); setCfg(v ? normalize(v.config) : DEFAULT); setTrail([]);
          }}>
            <option value="">Standard view</option>
            {views.some((v) => v.mine) && <optgroup label="My views">{views.filter((v) => v.mine).map((v) => <option key={v.id} value={v.id}>{v.is_default ? "★ " : ""}{v.name}{v.shared ? " (shared)" : ""}</option>)}</optgroup>}
            {views.some((v) => !v.mine) && <optgroup label="Shared with everyone">{views.filter((v) => !v.mine).map((v) => <option key={v.id} value={v.id}>{v.is_default ? "★ " : ""}{v.name} — {v.owner}</option>)}</optgroup>}
          </select>
          <ViewActions current={current} dirty={dirty} cfg={cfg} qc={qc} onSaveAs={() => setSaveOpen("new")} onRename={() => setSaveOpen("edit")}
            onDeleted={() => { setViewId(null); setCfg(DEFAULT); }} />
          <button className="btn" onClick={() => setCustomize(true)}><Settings2 size={14} />Customize</button>
          <button className="btn" disabled={refreshing} onClick={refresh} title="Read this month from Azure again now (it is also read in the background every hour)">
            <RefreshCw size={14} className={clsx(refreshing && "animate-spin")} />Refresh</button>
        </div>
      </div>

      {/* filters in one row */}
      <div className="card px-3 py-2.5 flex flex-wrap items-center gap-2">
        {st.subscriptions.length > 1 && (
          <select className="input py-1.5 w-auto" value={cfg.subscription} onChange={(e) => set({ subscription: e.target.value })}>
            <option value="all">All subscriptions</option>
            {st.subscriptions.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        )}
        <select className="input py-1.5 w-auto" value={cfg.range} onChange={(e) => {
          const r = e.target.value as RangeId;
          set({ range: r, ...(r === "6m" || r === "12m" ? { granularity: "Monthly" as const } : r !== "custom" ? { granularity: "Daily" as const } : {}), ...(r === "custom" ? { from, to } : {}) });
        }}>{RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}</select>
        {cfg.range === "custom" && <CustomDates from={from} to={to} onApply={(f, t) => set({ from: f, to: t })} />}
        {longPeriod
          ? <span className="text-xs text-muted px-2" title={`Daily is shown for periods up to ${MAX_DAILY} days`}>Monthly</span>
          : <Segmented value={cfg.granularity} onChange={(g) => set({ granularity: g })} options={[{ id: "Daily", label: "Daily" }, { id: "Monthly", label: "Monthly" }]} />}
        <span className="text-xs text-muted ml-1">by</span>
        <GroupByPicker dims={st.dimensions} value={cfg.groupBy} onChange={(g) => set({ groupBy: g })} />
        <button className="btn text-xs" onClick={() => setFilterOpen(true)}><Filter size={13} />Add filter</button>
        {cfg.filters.map((f) => (
          <span key={f.dim} className="inline-flex items-center gap-1 rounded-full bg-accent/10 text-xs pl-2.5 pr-1 py-1 max-w-[360px]">
            <span className="text-muted">{dimLabel(st.dimensions, f.dim)}:</span>
            <span className="truncate" title={f.values.join(", ")}>{f.values.map((v) => itemLabel(v, f.dim).name).join(", ")}</span>
            <button className="hover:text-crit" title="Remove filter" onClick={() => set({ filters: cfg.filters.filter((x) => x.dim !== f.dim) })}><X size={12} /></button>
          </span>
        ))}
        {cfg.filters.length > 1 && <button className="text-xs text-accent hover:underline" onClick={() => set({ filters: [] })}>Clear filters</button>}
      </div>

      {(up || cfg.groupBy === "ResourceId") && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 text-sm">
          {up && !cfg.widgets.trend && <button className="btn text-xs" onClick={back}><ChevronLeft size={13} />Back to all {dimLabel(st.dimensions, up.dim).toLowerCase()}s</button>}
          {cfg.groupBy === "ResourceId" && <span className="text-xs text-muted">Each resource by its Azure name. Click one for its daily cost, its parts and what it is charged for.</span>}
          {cfg.groupBy === "ResourceId" && (
            <span className="ml-auto inline-flex items-center gap-2 text-xs" title="A VM's OS / data disks, network card and public IP are billed separately (under Storage, Virtual Network …). On: each VM shows its full cost.">
              <Toggle checked={cfg.combine} onChange={(v) => set({ combine: v })} />Count each VM with its disks, network card and IP</span>)}
        </div>
      )}

      {sync?.running && (
        <div className="rounded-lg bg-accent/10 text-sm px-3 py-2 flex items-center gap-2"><Loader2 size={14} className="animate-spin" />
          Reading costs from Azure in the background{sync.total > 1 ? ` — ${sync.done} of ${sync.total} months` : ""}. The page fills in as each month arrives.</div>
      )}
      {sync?.error && !sync.running && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{sync.error}{Number.isFinite(fetchedAt) ? ` — showing the costs read ${ago(fetchedAt)}.` : ""}</div>}
      {err && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{String(err.message ?? err)}</div>}

      {cfg.widgets.kpis && <Kpis s={summary.data} loading={summary.isLoading} money={money} budget={budget} period={data.data} onBudget={isAdmin() ? () => setBudgetOpen(true) : undefined} />}

      <div className={clsx("grid gap-4", cfg.widgets.trend && cfg.widgets.cumulative && "xl:grid-cols-[3fr_2fr]")}>
        {cfg.widgets.trend && (
          <div className="card p-4 min-w-0">
            <div className="flex items-baseline gap-2 mb-1">
              <div className="font-semibold whitespace-nowrap">Cost over time</div>
              <div className="text-xs text-muted">{gran === "Daily" ? "per day" : "per month"} · by {dimLabel(st.dimensions, cfg.groupBy).toLowerCase()}{cfg.groupBy === "none" ? "" : ` · click a ${cfg.chart === "bar" ? "bar" : "point"} ${cfg.groupBy === "ResourceId" ? "to open that resource" : "to see its resources"}`}{trail.length || cfg.filters.length ? " · double-click to clear the filter" : ""}</div>
              {data.isFetching && <Loader2 size={13} className="animate-spin text-muted" />}
              {crumb}
            </div>
            {data.isLoading ? <Spinner /> : !data.data?.rows.length ? <Empty title={sync?.running ? "Still reading this period from Azure…" : "No cost in this period"} /> : (
              <div onDoubleClick={clearDrill} title={trail.length || cfg.filters.length ? "Double-click to clear the filter" : undefined}>
                <TrendChart d={data.data} cfg={{ ...cfg, granularity: gran }} color={color} short={short} money={money} onPick={(_, s) => pick(s)} />
              </div>
            )}
          </div>
        )}
        {cfg.widgets.cumulative && (
          <div className="card p-4 min-w-0">
            <div className="font-semibold">This month vs last month</div>
            <div className="text-xs text-muted mb-1">Running total{budget ? " against the monthly budget" : ""}</div>
            {summary.isLoading ? <Spinner /> : summary.data ? <Cumulative s={summary.data} budget={budget} short={short} money={money} /> : null}
          </div>
        )}
      </div>

      {cfg.widgets.breakdown && data.data && data.data.rows.length > 0 && (
        <div onDoubleClick={clearDrill}><Breakdown d={data.data} groupBy={cfg.groupBy} dims={st.dimensions} money={money} color={color} onPick={pick} /></div>
      )}
      {cfg.widgets.table && data.data && data.data.rows.length > 0 && <CostTable d={data.data} groupBy={cfg.groupBy} dims={st.dimensions} money={money} onPick={drill} />}

      <p className="text-[11px] text-muted">Azure updates cost data a few times a day, so the latest day is usually incomplete. The dashboard keeps its own copy, read again from Azure every {st.cacheMin ?? 60} minutes; Refresh reads this month now. Dates are UTC.</p>

      {budgetOpen && <BudgetModal value={st.budget ?? { amount: null, warnForecast: true }} onClose={() => setBudgetOpen(false)} onSaved={() => { setBudgetOpen(false); qc.invalidateQueries({ queryKey: ["azure-status"] }); }} />}
      {customize && <CustomizeModal cfg={cfg} onClose={() => setCustomize(false)} onApply={(c) => { setCfg(c); setCustomize(false); }} />}
      {filterOpen && <FilterModal st={st} cfg={cfg} from={from} to={to} onClose={() => setFilterOpen(false)} onApply={(f) => { set({ filters: [...cfg.filters.filter((x) => x.dim !== f.dim), ...(f.values.length ? [f] : [])] }); setFilterOpen(false); }} />}
      {detail && <ResourceDetail id={detail} from={from} to={to} money={money} onClose={() => setDetail(null)} onOpen={setDetail} />}
      {saveOpen && <SaveViewModal mode={saveOpen} current={current} cfg={cfg} onClose={() => setSaveOpen(null)} onSaved={(id) => { setViewId(id); setSaveOpen(null); qc.invalidateQueries({ queryKey: ["cost-views"] }); }} />}
    </div>
  );
}

// ---------------- widgets ----------------
function Tile({ label, value, sub, children, action }: { label: string; value: string; sub?: React.ReactNode; children?: React.ReactNode; action?: React.ReactNode }) {
  return <div className="card p-4 min-w-0"><div className="text-xs text-muted flex items-center justify-between gap-2">{label}{action}</div><div className="text-2xl font-semibold tabular-nums mt-1 truncate">{value}</div>{sub && <div className="text-xs text-muted mt-1">{sub}</div>}{children}</div>;
}
function Delta({ pct, suffix }: { pct: number | null; suffix: string }) {
  if (pct == null) return <span>{suffix}</span>;
  if (Math.abs(pct) < 0.05) return <span className="text-muted">no change{suffix ? ` ${suffix}` : ""}</span>;
  const up = pct > 0;
  // more cost is the bad direction; the arrow and the words carry it, not the colour alone
  return <span><span className={clsx("inline-flex items-center gap-0.5 whitespace-nowrap", up ? "text-crit" : "text-good")}>{up ? <ArrowUpRight size={13} /> : <ArrowDownRight size={13} />}{Math.abs(pct).toFixed(1)}% {up ? "more" : "less"}</span>{suffix && <span className="text-muted"> {suffix}</span>}</span>;
}
function Kpis({ s, loading, money, budget, period, onBudget }: { s?: Summary; loading: boolean; money: (v: number) => string; budget: number | null; period?: QueryResult; onBudget?: () => void }) {
  if (loading || !s) return <div className="grid sm:grid-cols-2 xl:grid-cols-5 gap-3">{[0, 1, 2, 3, 4].map((i) => <div key={i} className="card p-4 h-[92px] animate-pulse" />)}</div>;
  const month = new Date(`${s.monthStart}T00:00:00Z`).toLocaleDateString(undefined, { month: "long", timeZone: "UTC" });
  const fc = s.forecast?.total ?? null;
  const over = budget && fc != null ? fc - budget : null;   // > 0: the month is heading past the budget
  const left = budget ? budget - s.mtd : null;               // what can still be spent this month
  return (
    <div className="grid sm:grid-cols-2 xl:grid-cols-5 gap-3">
      <Tile label={`${month} so far`} value={money(s.mtd)} sub={<>
        <Delta pct={change(s.mtd, s.lastMonthSoFar)} suffix="than the same days last month" />
        {left != null && (left >= 0
          ? <span className="flex items-start gap-1 text-good mt-1"><CheckCircle2 size={13} className="mt-px shrink-0" />{money(left)} available to spend</span>
          : <span className="flex items-start gap-1 text-crit mt-1"><AlertTriangle size={13} className="mt-px shrink-0" />{money(-left)} spent over budget</span>)}
      </>} />
      <Tile label={`Forecast for ${month}`} value={fc == null ? "—" : money(fc)} sub={<>
        <span>{s.forecast?.method === "azure" ? "Azure's forecast" : "Estimate from the daily average so far"}</span>
        {over != null && (over > 0
          ? <span className="flex items-start gap-1 text-crit mt-1"><AlertTriangle size={13} className="mt-px shrink-0" />{money(over)} more than your budget</span>
          : <span className="flex items-start gap-1 text-good mt-1"><CheckCircle2 size={13} className="mt-px shrink-0" />{money(-over)} below your budget</span>)}
      </>} />
      <Tile label="Last month" value={money(s.lastMonth)} sub={fc != null ? <Delta pct={change(fc, s.lastMonth)} suffix="forecast vs last month" /> : undefined} />
      <Tile label="Selected period" value={period ? money(period.total) : "—"} sub={period ? <Delta pct={change(period.total, period.prevTotal)} suffix="than the period before" /> : undefined} />
      {budget ? (
        <Tile label="Monthly budget" value={money(budget)} action={onBudget && <button className="text-xs text-accent hover:underline" onClick={onBudget}>Change</button>}>
          <div className="mt-2 h-1.5 rounded-full bg-panel2 overflow-hidden" title={`${Math.round((s.mtd / budget) * 100)}% used so far`}>
            <div className={clsx("h-full rounded-full", s.mtd > budget ? "bg-crit" : "bg-accent")} style={{ width: `${Math.min(100, (s.mtd / budget) * 100)}%` }} />
          </div>
          <div className="text-[11px] text-muted mt-1">{Math.round((s.mtd / budget) * 100)}% used so far</div>
        </Tile>
      ) : (
        <div className="card p-4 flex flex-col justify-center items-start gap-2"><div className="text-xs text-muted">Monthly budget</div>
          {onBudget ? <button className="btn text-xs" onClick={onBudget}><Plus size={13} />Set a budget</button> : <span className="text-xs text-muted">Not set (an admin sets it)</span>}</div>
      )}
    </div>
  );
}

const dayLabel = (d: string, long?: boolean) => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, long ? { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" } : { day: "numeric", month: "short", timeZone: "UTC" });
const monthLabel = (d: string) => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, { month: "short", year: "numeric", timeZone: "UTC" });

function TrendChart({ d, cfg, color, short, money, onPick }: { d: QueryResult; cfg: ViewConfig; color: (k: string) => string; short: (v: number) => string; money: (v: number) => string; onPick: (date: string, s: string) => void }) {
  const dates = useMemo(() => axisDates(d.from, d.to, cfg.granularity), [d.from, d.to, cfg.granularity]);
  const series: CostSeries[] = useMemo(() => {
    const by = new Map<string, number>();
    for (const p of d.points) by.set(`${cfg.granularity === "Monthly" ? p.date.slice(0, 7) + "-01" : p.date}|${p.key}`, p.cost);
    const twins = twinNames(d.series, cfg.groupBy);
    return d.series.map((k) => ({
      name: cfg.groupBy === "none" ? "Cost" : itemLabel(k, cfg.groupBy, twins).name, color: color(k), type: cfg.chart, stack: cfg.chart !== "line",
      data: dates.map((dt) => by.get(`${dt}|${k}`) ?? (cfg.chart === "line" ? 0 : null)),
    }));
  }, [d, dates, cfg.chart, cfg.groupBy, cfg.granularity, color]);
  // the chart shows short names; a pick maps back to the full key (a resource id)
  const keyOf = (name: string) => { const twins = twinNames(d.series, cfg.groupBy); return d.series.find((k) => itemLabel(k, cfg.groupBy, twins).name === name) ?? name; };
  const label = useCallback((x: string, long?: boolean) => (cfg.granularity === "Monthly" ? monthLabel(x) : dayLabel(x, long)), [cfg.granularity]);
  return <CostChart dates={dates} series={series} fmt={(v) => (v >= 1000 ? short(v) : money(v))} dateLabel={label} height={300}
    onPick={cfg.groupBy === "none" ? undefined : (dt, s) => onPick(dt, keyOf(s))} />;
}

function Cumulative({ s, budget, short, money }: { s: Summary; budget: number | null; short: (v: number) => string; money: (v: number) => string }) {
  const dates = useMemo(() => axisDates(s.monthStart, s.monthEnd, "Daily"), [s.monthStart, s.monthEnd]);
  const series: CostSeries[] = useMemo(() => {
    const css = getComputedStyle(document.documentElement);
    const run = (list: { cost: number }[]) => { let a = 0; return list.map((x) => (a += x.cost)); };
    const now = run(s.thisMonth), before = run(s.previousMonth);
    const todayIdx = s.thisMonth.length - 1;
    const out: CostSeries[] = [
      { name: "This month", color: css.getPropertyValue("--series-1").trim(), type: "line", data: dates.map((_, i) => (i <= todayIdx ? now[i] ?? null : null)) },
      { name: "Last month", color: css.getPropertyValue("--series-other").trim(), type: "line", data: dates.map((_, i) => before[i] ?? null) },
    ];
    if (s.forecast && todayIdx < dates.length - 1) {
      const start = now[todayIdx] ?? 0, steps = dates.length - 1 - todayIdx;
      out.push({ name: "Forecast", color: css.getPropertyValue("--series-1").trim(), type: "line", dashed: true,
        data: dates.map((_, i) => (i < todayIdx ? null : start + ((s.forecast!.total - start) * (i - todayIdx)) / steps)) });
    }
    return out;
  }, [s, dates]);
  return <CostChart dates={dates} series={series} fmt={(v) => (v >= 1000 ? short(v) : money(v))} dateLabel={dayLabel} height={300}
    budget={budget ? { value: budget, label: `Budget ${short(budget)}` } : null} />;
}

function Breakdown({ d, groupBy, dims, money, color, onPick }: { d: QueryResult; groupBy: string; dims: Record<string, string>; money: (v: number) => string; color: (k: string) => string; onPick: (k: string) => void }) {
  const top = d.rows.slice(0, 10);
  const twins = twinNames(d.rows.map((r) => r.key), groupBy);
  const max = Math.max(...top.map((r) => r.cost), 1e-9);
  return (
    <div className="card p-4">
      <div className="flex items-baseline gap-2 mb-3"><div className="font-semibold">Top {dimLabel(dims, groupBy).toLowerCase()}{groupBy === "none" ? "" : "s"}</div>
        <div className="text-xs text-muted">{dayLabel(d.from)} – {dayLabel(d.to)} · change vs {dayLabel(d.prevFrom)} – {dayLabel(d.prevTo)}{d.rowCount > top.length ? ` · ${d.rowCount - top.length} more in the table` : ""}</div></div>
      <div className="space-y-1.5">
        {top.map((r) => {
          const l = itemLabel(r.key, groupBy, twins); const c = change(r.cost, r.prev);
          return (
            <button key={r.key} type="button" onClick={() => groupBy !== "none" && onPick(r.key)} title={pickTitle(groupBy, r.key)}
              className="w-full grid grid-cols-[minmax(120px,280px)_1fr_auto_auto] items-center gap-3 text-left rounded-md px-1.5 py-1 hover:bg-panel2/70">
              <span className="min-w-0"><span className="block truncate text-sm">{l.name}</span>{l.sub && <span className="block truncate text-[11px] text-muted">{l.sub}</span>}
                {r.parts?.length ? <span className="block truncate text-[11px] text-muted" title={partsNote(r.parts)}>{partsNote(r.parts)}</span> : null}</span>
              <span className="h-2.5 rounded-r bg-panel2 overflow-hidden"><span className="block h-full rounded-r" style={{ width: `${Math.max(0.5, (r.cost / max) * 100)}%`, background: d.series.includes(r.key) ? color(r.key) : "var(--series-other)" }} /></span>
              <span className="text-sm tabular-nums text-right w-28">{money(r.cost)}<span className="block text-[11px] text-muted">{d.total ? ((r.cost / d.total) * 100).toFixed(1) : 0}%</span></span>
              <span className="text-xs w-20 text-right">{c == null ? <span className="text-muted">{r.prev === 0 && r.cost > 0 ? "new" : "—"}</span> : <Delta pct={c} suffix="" />}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

type SortKey = "key" | "cost" | "prev" | "change";
function CostTable({ d, groupBy, dims, money, onPick }: { d: QueryResult; groupBy: string; dims: Record<string, string>; money: (v: number) => string; onPick: (k: string) => void }) {
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<{ k: SortKey; desc: boolean }>({ k: "cost", desc: true });
  const rows = useMemo(() => {
    const f = d.rows.filter((r) => !q || r.key.toLowerCase().includes(q.toLowerCase()));
    const v = (r: typeof d.rows[number]) => (sort.k === "key" ? r.key.toLowerCase() : sort.k === "cost" ? r.cost : sort.k === "prev" ? r.prev ?? -1 : change(r.cost, r.prev) ?? -Infinity);
    return [...f].sort((a, b) => { const x = v(a), y = v(b); return (x < y ? -1 : x > y ? 1 : 0) * (sort.desc ? -1 : 1); });
  }, [d.rows, q, sort]);
  const pg = usePaged(rows, `${q}|${sort.k}|${sort.desc}`);
  const twins = useMemo(() => twinNames(d.rows.map((r) => r.key), groupBy), [d.rows, groupBy]);
  const th = (k: SortKey, label: string, right = false) => (
    <th className={clsx("th cursor-pointer select-none", right && "text-right")} onClick={() => setSort((s) => ({ k, desc: s.k === k ? !s.desc : k !== "key" }))}>
      {label}{sort.k === k ? (sort.desc ? " ↓" : " ↑") : ""}</th>);
  const csv = () => {
    const esc = (s: string) => `"${s.replace(/"/g, '""')}"`;
    const res = groupBy === "ResourceId";
    const body = [[...(res ? ["Name", "Type", "Resource group"] : []), dimLabel(dims, groupBy), `Cost ${d.from} to ${d.to}`, `Cost ${d.prevFrom} to ${d.prevTo}`, "Change %", ...(res ? ["Counted with"] : [])].map(esc).join(","),
      ...rows.map((r) => [...(res ? [esc(resourceName(r.key)), esc(isResourceId(r.key) ? typeLabel(resourceTypeOf(r.key)) : ""), esc(rgOfId(r.key))] : []),
        esc(r.key), r.cost.toFixed(2), r.prev == null ? "" : r.prev.toFixed(2), change(r.cost, r.prev)?.toFixed(1) ?? "", ...(res ? [esc((r.parts ?? []).join("; "))] : [])].join(","))].join("\n");
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([body], { type: "text/csv" })); a.download = `azure-cost-${groupBy}-${d.from}-${d.to}.csv`; a.click(); URL.revokeObjectURL(a.href);
  };
  return (
    <div className="card">
      <div className="px-4 py-3 border-b border-line flex flex-wrap items-center gap-2">
        <span className="font-semibold">All {dimLabel(dims, groupBy).toLowerCase()}{groupBy === "none" ? "" : "s"}</span>
        <span className="text-xs text-muted">{d.rowCount} item{d.rowCount === 1 ? "" : "s"}{d.rowCount > d.rows.length ? ` (the ${d.rows.length} most expensive shown)` : ""}</span>
        <div className="ml-auto flex gap-2"><input className="input py-1.5 w-56" placeholder="Search…" value={q} onChange={(e) => setQ(e.target.value)} />
          <button className="btn text-xs" onClick={csv}><Download size={13} />CSV</button></div>
      </div>
      <div className="overflow-x-auto"><table className="w-full"><thead><tr>{th("key", dimLabel(dims, groupBy))}{th("cost", "Cost", true)}{th("prev", "Period before", true)}{th("change", "Change", true)}<th className="th text-right">Share</th></tr></thead>
        <tbody>{pg.rows.map((r) => { const l = itemLabel(r.key, groupBy, twins); const c = change(r.cost, r.prev); return (
          <tr key={r.key} className="hover:bg-panel2/60">
            <td className="td max-w-[520px]"><button type="button" className="text-left hover:text-accent min-w-0 max-w-full" title={pickTitle(groupBy, r.key)} onClick={() => groupBy !== "none" && onPick(r.key)}>
              <span className="block truncate">{l.name}</span>{l.sub && <span className="block truncate text-[11px] text-muted">{l.sub}</span>}
              {r.parts?.length ? <span className="block truncate text-[11px] text-muted" title={partsNote(r.parts)}>{partsNote(r.parts)}</span> : null}</button></td>
            <td className="td text-right tabular-nums">{money(r.cost)}</td>
            <td className="td text-right tabular-nums text-muted">{r.prev == null ? "—" : money(r.prev)}</td>
            <td className="td text-right text-xs">{c == null ? <span className="text-muted">{r.prev === 0 && r.cost > 0 ? "new" : "—"}</span> : <Delta pct={c} suffix="" />}</td>
            <td className="td text-right tabular-nums text-muted">{d.total ? ((r.cost / d.total) * 100).toFixed(1) : "0"}%</td>
          </tr>); })}</tbody></table></div>
      <Pager page={pg.page} total={pg.total} onPage={pg.setPage} noun="items" />
    </div>
  );
}

// ---------------- pickers & dialogs ----------------
/** Break down by service, resource group or resource (each VM, disk, IP … by its Azure name). */
function GroupByPicker({ dims, value, onChange }: { dims: Record<string, string>; value: string; onChange: (g: string) => void }) {
  return <Segmented value={value} onChange={onChange} options={Object.entries(dims).map(([id, label]) => ({ id, label }))} />;
}

function FilterModal({ st, cfg, from, to, onClose, onApply }: { st: Status; cfg: ViewConfig; from: string; to: string; onClose: () => void; onApply: (f: CostFilter) => void }) {
  const [dim, setDim] = useState(cfg.groupBy in st.dimensions ? cfg.groupBy : "ServiceName");
  const realDim = dim;
  const [picked, setPicked] = useState<Set<string>>(new Set());
  useEffect(() => setPicked(new Set(cfg.filters.find((f) => f.dim === realDim)?.values ?? [])), [realDim]); // eslint-disable-line
  const [q, setQ] = useState("");
  const vals = useQuery<{ currency: string; values: { value: string; cost: number }[] }>({
    queryKey: ["azure-values", cfg.subscription, realDim, from, to, cfg.costType],
    queryFn: () => api(`/api/cloud/azure/values?subscription=${encodeURIComponent(cfg.subscription)}&dim=${encodeURIComponent(realDim)}&from=${from}&to=${to}&costType=${cfg.costType}`),
    enabled: !!realDim, staleTime: 10 * 60000, retry: false,
  });
  const { money } = moneyFmt(vals.data?.currency ?? "");
  const list = (vals.data?.values ?? []).filter((v) => !q || v.value.toLowerCase().includes(q.toLowerCase()));
  return (
    <Modal title="Filter costs" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn-primary" disabled={!picked.size && !cfg.filters.some((f) => f.dim === realDim)} onClick={() => onApply({ dim: realDim, values: [...picked] })}>
        {picked.size ? `Show only these ${picked.size}` : cfg.filters.some((f) => f.dim === realDim) ? "Remove this filter" : "Choose at least one"}</button></>}>
      <div className="space-y-3">
        <Field label="Filter by">
          <Segmented value={dim} onChange={setDim} options={Object.entries(st.dimensions).map(([id, label]) => ({ id, label }))} />
        </Field>
        {realDim && <>
          <input className="input" placeholder="Search values…" value={q} onChange={(e) => setQ(e.target.value)} />
          <div className="max-h-80 overflow-y-auto rounded-lg border border-line divide-y divide-line">
            {vals.isLoading ? <div className="p-3"><Spinner /></div> : vals.error ? <div className="p-3 text-sm text-crit">{String((vals.error as any).message)}</div>
              : !list.length ? <div className="p-3 text-sm text-muted">No values in this period.</div>
              : list.slice(0, 300).map((v) => { const l = itemLabel(v.value, realDim); return (
                <label key={v.value} className="flex items-center gap-2 px-3 py-1.5 text-sm cursor-pointer hover:bg-panel2/60">
                  <input type="checkbox" checked={picked.has(v.value)} onChange={() => setPicked((p) => { const n = new Set(p); n.has(v.value) ? n.delete(v.value) : n.add(v.value); return n; })} />
                  <span className="min-w-0 flex-1"><span className="block truncate">{l.name}</span>{l.sub && <span className="block truncate text-[11px] text-muted">{l.sub}</span>}</span>
                  <span className="tabular-nums text-xs text-muted">{money(v.cost)}</span>
                </label>); })}
          </div>
          <div className="text-[11px] text-muted">Values with cost in {dayLabel(from)} – {dayLabel(to)}, most expensive first.</div>
        </>}
      </div>
    </Modal>
  );
}

function BudgetModal({ value, onClose, onSaved }: { value: { amount: number | null; warnForecast: boolean }; onClose: () => void; onSaved: () => void }) {
  const [b, setB] = useState<number | null>(value.amount);
  const [warn, setWarn] = useState(value.warnForecast);
  const m = useMutation({ mutationFn: (amount: number | null) => api("/api/cloud/budget", { method: "PUT", confirm: false, body: { amount, warnForecast: warn } }), onSuccess: onSaved });
  return (
    <Modal title="Monthly Azure budget" onClose={onClose} footer={<>
      {value.amount != null && <button className="btn-danger mr-auto" disabled={m.isPending} onClick={() => m.mutate(null)}>Remove budget</button>}
      <button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={!b || m.isPending} onClick={() => m.mutate(b)}>Save</button></>}>
      {m.error && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2 mb-3">{String((m.error as any).message)}</div>}
      <div className="space-y-4">
        <Field label="Budget per month" hint="For the whole Azure bill (all subscriptions). Everyone sees it on this page.">
          <NumberInput decimals min={0} placeholder="e.g. 5000" value={b} onChange={setB} />
        </Field>
        <div className="text-xs rounded-lg bg-panel2 px-3 py-2 space-y-1">
          <div><b>Alert when this month's cost goes over the budget</b> — critical, with a push notification. Checked every time costs are read from Azure (hourly).</div>
        </div>
        <div className="flex items-center justify-between gap-3">
          <div><div className="text-sm">Also warn early</div><div className="text-[11px] text-muted">A warning as soon as the month's forecast goes over the budget, checked hourly from the first days of the month. It can come weeks before the money is actually spent.</div></div>
          <Toggle checked={warn} onChange={setWarn} />
        </div>
      </div>
    </Modal>
  );
}

/** Custom period: both dates are chosen first, then applied once (no query per click in the calendar). */
function CustomDates({ from, to, onApply }: { from: string; to: string; onApply: (from: string, to: string) => void }) {
  const [f, setF] = useState(from), [t, setT] = useState(to);
  useEffect(() => { setF(from); setT(to); }, [from, to]);
  const days = f && t ? daysOf({ from: f, to: t }) : 0;
  const bad = !f || !t || f > t || days > 366;
  return <>
    <input type="date" className="input py-1.5 w-auto" value={f} max={t || undefined} onChange={(e) => setF(e.target.value)} />
    <span className="text-muted text-xs">to</span>
    <input type="date" className="input py-1.5 w-auto" value={t} min={f || undefined} max={iso(Date.now())} onChange={(e) => setT(e.target.value)} />
    {(f !== from || t !== to) && <button className="btn-primary text-xs" disabled={bad} title={days > 366 ? "Choose at most one year" : undefined} onClick={() => onApply(f, t)}>Apply</button>}
  </>;
}

function CustomizeModal({ cfg, onClose, onApply }: { cfg: ViewConfig; onClose: () => void; onApply: (c: ViewConfig) => void }) {
  const [c, setC] = useState(cfg);
  return (
    <Modal title="Customize this page" onClose={onClose} footer={<><button className="btn mr-auto" onClick={() => setC(DEFAULT)}>Reset to standard</button>
      <button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" onClick={() => onApply(c)}>Apply</button></>}>
      <div className="space-y-4">
        <div>
          <span className="label">Show</span>
          <div className="rounded-lg border border-line divide-y divide-line">
            {WIDGETS.map((w) => (
              <div key={w.id} className="flex items-center justify-between gap-3 px-3 py-2">
                <div><div className="text-sm">{w.label}</div><div className="text-[11px] text-muted">{w.hint}</div></div>
                <Toggle checked={c.widgets[w.id]} onChange={(v) => setC({ ...c, widgets: { ...c.widgets, [w.id]: v } })} />
              </div>
            ))}
          </div>
        </div>
        <Field label="Cost over time drawn as">
          <Segmented value={c.chart} onChange={(v) => setC({ ...c, chart: v })} options={[{ id: "bar", label: "Stacked bars" }, { id: "area", label: "Stacked area" }, { id: "line", label: "Lines" }]} />
        </Field>
        <p className="text-[11px] text-muted">Changes apply to what you see now. Save them as a view (Save / Save as) to keep them and open the page with them.</p>
      </div>
    </Modal>
  );
}

function ViewActions({ current, dirty, cfg, qc, onSaveAs, onRename, onDeleted }: { current: SavedView | null; dirty: boolean; cfg: ViewConfig; qc: ReturnType<typeof useQueryClient>;
  onSaveAs: () => void; onRename: () => void; onDeleted: () => void }) {
  const done = () => qc.invalidateQueries({ queryKey: ["cost-views"] });
  const save = useMutation({ mutationFn: () => api(`/api/cloud/views/${current!.id}`, { method: "PUT", confirm: false, body: { name: current!.name, shared: current!.shared, config: cfg } }), onSuccess: done });
  const del = useMutation({ mutationFn: () => api(`/api/cloud/views/${current!.id}`, { method: "DELETE", confirm: `Delete the view "${current!.name}"?` }), onSuccess: () => { done(); onDeleted(); } });
  const star = useMutation({ mutationFn: () => api("/api/cloud/views-default", { method: "PUT", confirm: false, body: { view_id: current?.is_default ? null : current?.id ?? null } }), onSuccess: done });
  return (
    <div className="flex items-center gap-1">
      {current?.mine && dirty && <button className="btn-primary" disabled={save.isPending} onClick={() => save.mutate()} title="Save the changes to this view"><Save size={14} />Save</button>}
      <button className="btn" onClick={onSaveAs} title="Save what you see as a new view"><Plus size={14} />Save as</button>
      {current && <button className={clsx("btn px-2", current.is_default && "text-serious")} onClick={() => star.mutate()} title={current.is_default ? "Stop opening the page with this view" : "Open the page with this view"}><Star size={14} fill={current.is_default ? "currentColor" : "none"} /></button>}
      {current?.mine && <button className="btn px-2" onClick={onRename} title="Rename / share"><Settings2 size={14} /></button>}
      {current?.mine && <button className="btn-danger px-2" onClick={() => del.mutate()} title="Delete this view"><Trash2 size={14} /></button>}
    </div>
  );
}

function SaveViewModal({ mode, current, cfg, onClose, onSaved }: { mode: "new" | "edit"; current: SavedView | null; cfg: ViewConfig; onClose: () => void; onSaved: (id: number) => void }) {
  const edit = mode === "edit" && current;
  const [name, setName] = useState(edit ? current!.name : "");
  const [shared, setShared] = useState(edit ? current!.shared : false);
  const m = useMutation({
    mutationFn: async () => edit
      ? (await api(`/api/cloud/views/${current!.id}`, { method: "PUT", confirm: false, body: { name, shared, config: normalize(current!.config) } }), current!.id)
      : (await api<{ id: number }>("/api/cloud/views", { confirm: false, body: { name, shared, config: cfg } })).id,
    onSuccess: onSaved,
  });
  return (
    <Modal title={edit ? "Rename / share view" : "Save as a new view"} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn-primary" disabled={!name.trim() || m.isPending} onClick={() => m.mutate()}>Save</button></>}>
      {m.error && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2 mb-3">{String((m.error as any).message)}</div>}
      <div className="space-y-3">
        <Field label="Name"><input className="input" autoFocus placeholder="e.g. Production by resource group" value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <div className="flex items-center justify-between"><div><div className="text-sm">Share with everyone</div><div className="text-[11px] text-muted">Other users can open it; only you can change it</div></div>
          <Toggle checked={shared} onChange={setShared} /></div>
      </div>
    </Modal>
  );
}
