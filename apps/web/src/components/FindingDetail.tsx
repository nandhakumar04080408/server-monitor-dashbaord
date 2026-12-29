// The worked-out part of a finding: why, options with effort, risk and monthly price, steps in a safe order, the check
// afterwards. Shown on AI insights and in the "Needs you now" list of every page.
import clsx from "clsx";
import { Check } from "lucide-react";
import type { Item } from "./ItemTable";

type Level = "low" | "medium" | "high";
interface Option { option: string; monthly?: number | null; change?: number | null; effort: Level; risk: Level; note?: string; pick?: boolean }
interface HourRow { h: number; cpu: number; ram: number; users: number | null; req: number | null }
/** worked out by the dashboard: why (the numbers), options with their monthly price, the steps in a safe order, the check after */
export interface Detail { why?: string[]; options?: Option[]; steps?: string[]; verify?: string; hours?: HourRow[]; items?: Item[] }

export const SEV: Record<"critical" | "warning" | "info", string> = { critical: "bg-crit/15 text-crit", warning: "bg-warn/15 text-warn", info: "bg-panel2 text-muted" };
export const money = (v: number, cur: string) => `${v >= 100 ? Math.round(v).toLocaleString() : v.toFixed(1)} ${cur}`.trim();

/** A finding's action: one line of text, or a first line and a config / commands block to copy (e.g. a logrotate entry). */
const LEVEL: Record<Level, string> = { low: "text-good", medium: "text-warn", high: "text-crit" };
const amount = (v: number | null | undefined) => (v == null ? "—" : Math.round(v).toLocaleString());
const change = (v: number | null | undefined) => (v == null ? "—" : v === 0 ? "0" : `${v > 0 ? "+" : "−"}${Math.round(Math.abs(v)).toLocaleString()}`);

export function DetailView({ d, currency }: { d: Detail; currency: string }) {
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
      {!!d.steps?.length && <div><div className="font-medium mb-0.5">Steps</div><ol className="list-decimal pl-4 space-y-0.5">{d.steps.map((s, i) => { const n = s.indexOf("\n"); return <li key={i}>{n < 0 ? s : <>{s.slice(0, n)}<pre className="mt-1 mb-1 rounded bg-panel2 px-2 py-1 font-mono text-[11px] whitespace-pre-wrap break-all select-all">{s.slice(n + 1)}</pre></>}</li>; })}</ol></div>}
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

export function Action({ text }: { text: string }) {
  const [head, ...rest] = text.split("\n");
  return (
    <div className="mt-1">
      {head}
      {rest.length > 0 && <pre className="mt-1.5 rounded-md bg-panel2 border border-line px-3 py-2 font-mono text-xs whitespace-pre-wrap break-words">{rest.join("\n")}</pre>}
    </div>
  );
}
