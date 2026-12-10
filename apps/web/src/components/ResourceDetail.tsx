// One Azure resource (a VM, disk, IP, storage account …): its daily cost as bars, what it is charged for, its parts
// (a VM's disks, network card, IP) and — for a VM that is also a monitored server — how busy it is.
import { Fragment, useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { ExternalLink, Cpu, AlertTriangle, ArrowUpRight, ArrowDownRight } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import { typeLabel, resourceTypeOf, portalUrl } from "../lib/azure";
import { Modal, Spinner } from "./ui";
import { CostChart, type CostSeries } from "./CostChart";

interface ResourceData {
  id: string; name: string; type: string; typeLabel: string; rg: string; currency: string; from: string; to: string; prevFrom: string; prevTo: string;
  total: number; prevTotal: number; mtd: number; lastMonth: number; firstDay: string | null; lastDay: string | null;
  services: string[]; points: { date: string; key: string; cost: number }[];
  related: { id: string; name: string; typeLabel: string; service: string; cost: number }[];
  server: { id: number; name: string; cpu_avg: number | null; cpu_max: number | null; ram_avg: number | null; disk_max: number | null } | null;
  meters: { meter: string; category: string; cost: number; quantity: number | null }[]; metersError: string | null;
  info: { fields: [string, string][]; error: string | null } | null;
}

const DAY = 86400000;
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
const ms = (d: string) => Date.parse(`${d}T00:00:00Z`);
const dayLabel = (d: string, long?: boolean) => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, long ? { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" } : { day: "numeric", month: "short", timeZone: "UTC" });
const monthLabel = (d: string) => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, { month: "short", year: "numeric", timeZone: "UTC" });

export function ResourceDetail({ id, from, to, money, onClose, onOpen }: {
  id: string; from: string; to: string; money: (v: number) => string; onClose: () => void; onOpen: (id: string) => void;
}) {
  const r = useQuery<ResourceData>({ queryKey: ["azure-resource", id, from, to], queryFn: () => api(`/api/cloud/azure/resource?id=${encodeURIComponent(id)}&from=${from}&to=${to}`), retry: false });
  const d = r.data;
  const monthly = Math.round((ms(to) - ms(from)) / DAY) + 1 > 62;
  const dates = useMemo(() => {
    const out: string[] = [];
    if (monthly) { const a = new Date(ms(from)); for (let t = Date.UTC(a.getUTCFullYear(), a.getUTCMonth(), 1); t <= ms(to); ) { out.push(iso(t)); const x = new Date(t); t = Date.UTC(x.getUTCFullYear(), x.getUTCMonth() + 1, 1); } }
    else for (let t = ms(from); t <= ms(to); t += DAY) out.push(iso(t));
    return out;
  }, [from, to, monthly]);
  const series: CostSeries[] = useMemo(() => {
    if (!d) return [];
    const css = getComputedStyle(document.documentElement);
    const by = new Map<string, number>();
    for (const p of d.points) { const k = `${monthly ? `${p.date.slice(0, 7)}-01` : p.date}|${p.key}`; by.set(k, (by.get(k) ?? 0) + p.cost); }
    // one series per Azure service it is billed under (usually one), colours in fixed order
    return d.services.map((s, i) => ({ name: s, color: css.getPropertyValue(`--series-${(i % 8) + 1}`).trim(), type: "bar" as const, stack: true,
      data: dates.map((dt) => by.get(`${dt}|${s}`) ?? null) }));
  }, [d, dates, monthly]);

  const days = Math.round((ms(to) - ms(from)) / DAY) + 1;
  const parts = d?.related ?? [];
  const partsTotal = parts.reduce((s, p) => s + p.cost, 0);
  const pct = d && d.prevTotal > 0 ? ((d.total - d.prevTotal) / d.prevTotal) * 100 : null;
  const idle = d?.server && d.server.cpu_avg != null && d.server.cpu_avg < 10 && (d.server.cpu_max ?? 100) < 40;

  return (
    <Modal wide="xl" onClose={onClose} title={<span className="flex items-baseline gap-2 min-w-0">
      <span className="truncate">{d?.name ?? id.split("/").pop()}</span>
      <span className="text-xs font-normal text-muted whitespace-nowrap">{d ? `${d.typeLabel} · ${d.rg}` : typeLabel(resourceTypeOf(id))}</span></span>}>
      {r.isLoading ? <Spinner /> : r.error ? <div className="text-sm text-crit">{String((r.error as any).message)}</div> : d && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Kpi label={`${dayLabel(d.from)} – ${dayLabel(d.to)}`} value={money(d.total)}
              sub={pct == null ? (d.prevTotal === 0 && d.total > 0 ? "new: no cost the period before" : "") : <span className={clsx("inline-flex items-center gap-0.5", pct > 0 ? "text-crit" : "text-good")}>
                {pct > 0 ? <ArrowUpRight size={12} /> : <ArrowDownRight size={12} />}{Math.abs(pct).toFixed(1)}% {pct > 0 ? "more" : "less"} than the {days} days before</span>} />
            <Kpi label="Average per day" value={money(d.total / days)} sub={`over ${days} day${days === 1 ? "" : "s"}`} />
            <Kpi label="This month so far" value={money(d.mtd)} sub={`last month ${money(d.lastMonth)}`} />
            {parts.length > 0
              ? <Kpi label="With its parts" value={money(d.total + partsTotal)} sub={`${parts.length} part${parts.length === 1 ? "" : "s"}: ${money(partsTotal)}`} />
              : <Kpi label="Billed since" value={d.firstDay ? dayLabel(d.firstDay, true) : "—"} sub={d.lastDay ? `last billed ${dayLabel(d.lastDay)}` : ""} />}
          </div>

          <div className="card p-3">
            <div className="flex items-baseline gap-2 mb-1"><div className="font-semibold text-sm">Cost {monthly ? "per month" : "per day"}</div>
              <div className="text-xs text-muted">{d.services.join(", ") || "no cost in this period"}</div></div>
            {d.points.length ? <CostChart dates={dates} series={series} fmt={money} dateLabel={(x, long) => (monthly ? monthLabel(x) : dayLabel(x, long))} height={240} />
              : <div className="text-sm text-muted py-8 text-center">No cost in this period.</div>}
          </div>

          <div className="grid lg:grid-cols-2 gap-4">
            {parts.length > 0 && (
              <div className="card">
                <div className="px-3 py-2 border-b border-line text-sm font-semibold">Parts of {d.name} <span className="text-xs font-normal text-muted">(named after it, billed separately)</span></div>
                <table className="w-full text-sm"><tbody>
                  <tr><td className="td">{d.name} <span className="text-[11px] text-muted">{d.typeLabel}</span></td><td className="td text-right tabular-nums">{money(d.total)}</td></tr>
                  {parts.map((p) => (
                    <tr key={p.id} className="hover:bg-panel2/60 cursor-pointer" onClick={() => onOpen(p.id)} title="Open this resource">
                      <td className="td"><span className="text-accent">{p.name}</span> <span className="text-[11px] text-muted">{p.typeLabel}</span></td>
                      <td className="td text-right tabular-nums">{money(p.cost)}</td></tr>))}
                  <tr className="font-semibold"><td className="td">Total</td><td className="td text-right tabular-nums">{money(d.total + partsTotal)}</td></tr>
                </tbody></table>
              </div>
            )}

            {d.server && (
              <div className="card p-3 text-sm space-y-1.5">
                <div className="font-semibold flex items-center gap-1.5"><Cpu size={14} />Monitored as <Link className="text-accent hover:underline" to={`/servers/${d.server.id}`}>{d.server.name}</Link>
                  <span className="text-xs font-normal text-muted">last 7 days</span></div>
                <div className="grid grid-cols-4 gap-2 text-center">
                  {([["CPU avg", d.server.cpu_avg], ["CPU max", d.server.cpu_max], ["RAM avg", d.server.ram_avg], ["Disk", d.server.disk_max]] as const).map(([l, v]) => (
                    <div key={l} className="rounded-md bg-panel2 py-1.5"><div className="text-[11px] text-muted">{l}</div><div className="font-semibold tabular-nums">{v == null ? "—" : `${v}%`}</div></div>))}
                </div>
                {idle && <div className="flex items-start gap-1.5 text-xs"><AlertTriangle size={13} className="mt-px shrink-0 text-warn" />CPU stays low: this VM may be larger than it needs to be (a smaller size, or stopping it when not used, would cost less).</div>}
              </div>
            )}

            {d.info && (
              <div className="card p-3 text-sm">
                <div className="font-semibold mb-1.5">Properties</div>
                {d.info.error ? <div className="text-xs text-muted">{d.info.error}</div> : (
                  <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1">{d.info.fields.map(([k, v]) => <Fragment key={k}><dt className="text-muted">{k}</dt><dd className="break-words">{v}</dd></Fragment>)}</dl>)}
              </div>
            )}

            <div className={clsx("card", parts.length === 0 && !d.server && !d.info && "lg:col-span-2")}>
              <div className="px-3 py-2 border-b border-line text-sm font-semibold">What it is charged for <span className="text-xs font-normal text-muted">(meters, read from Azure)</span></div>
              {d.metersError ? <div className="px-3 py-2 text-xs text-muted">{d.metersError}</div> : !d.meters.length ? <div className="px-3 py-2 text-xs text-muted">No charges in this period.</div> : (
                <table className="w-full text-sm"><thead><tr><th className="th">Meter</th><th className="th text-right">Quantity</th><th className="th text-right">Cost</th></tr></thead><tbody>
                  {d.meters.slice(0, 15).map((m) => (
                    <tr key={`${m.category}|${m.meter}`}><td className="td">{m.meter}<span className="block text-[11px] text-muted">{m.category}</span></td>
                      <td className="td text-right tabular-nums text-muted">{m.quantity == null ? "—" : m.quantity.toLocaleString(undefined, { maximumFractionDigits: 2 })}</td>
                      <td className="td text-right tabular-nums">{money(m.cost)}</td></tr>))}
                </tbody></table>)}
            </div>
          </div>

          <div className="flex items-center gap-3 text-xs text-muted">
            <a className="inline-flex items-center gap-1 text-accent hover:underline" href={portalUrl(d.id)} target="_blank" rel="noreferrer"><ExternalLink size={12} />Open in the Azure portal</a>
            <span className="truncate font-mono" title={d.id}>{d.id}</span>
          </div>
        </div>
      )}
    </Modal>
  );
}

function Kpi({ label, value, sub }: { label: string; value: string; sub?: React.ReactNode }) {
  return <div className="card p-3 min-w-0"><div className="text-[11px] text-muted truncate">{label}</div><div className="text-xl font-semibold tabular-nums truncate">{value}</div>{sub && <div className="text-[11px] text-muted mt-0.5">{sub}</div>}</div>;
}
