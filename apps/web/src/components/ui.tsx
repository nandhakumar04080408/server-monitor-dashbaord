import { type ReactNode, useEffect, useState } from "react";
import clsx from "clsx";
import { X, CheckCircle2, AlertTriangle, XOctagon, WifiOff, HelpCircle, Loader2, Info } from "lucide-react";
import type { Status } from "../lib/types";
import { usePendingConfirm } from "../lib/confirm";

export const STATUS_META: Record<Status, { label: string; plain: string; color: string; Icon: any }> = {
  healthy: { label: "Healthy", plain: "Everything looks fine", color: "#0aac23", Icon: CheckCircle2 },
  warning: { label: "Needs inspection", plain: "Not an outage — take a look when you can", color: "#fbb315", Icon: AlertTriangle },
  critical: { label: "Critical", plain: "Something important is down: a monitored process stopped / crashed, or an API keeps failing", color: "#dc3c3d", Icon: XOctagon },
  offline: { label: "Offline", plain: "Cannot reach this server", color: "#9c9c9c", Icon: WifiOff },
  unknown: { label: "Connecting", plain: "Waiting for first data", color: "#9c9c9c", Icon: HelpCircle },
};

export function StatusBadge({ status, size = "sm" }: { status: Status; size?: "sm" | "lg" }) {
  const m = STATUS_META[status] ?? STATUS_META.unknown;
  return (
    <span className={clsx("inline-flex items-center gap-1.5 rounded-full font-medium", size === "lg" ? "px-3 py-1 text-sm" : "px-2 py-0.5 text-xs")}
      style={{ color: m.color, background: `${m.color}1f` }} title={m.plain}>
      <m.Icon size={size === "lg" ? 16 : 13} /> {m.label}
    </span>
  );
}

const PROC_META: Record<string, { label: string; color: string }> = {
  running: { label: "Running", color: "#0aac23" }, idle: { label: "Idle", color: "#9c9c9c" },
  stopped: { label: "Stopped", color: "#f18a59" }, failed: { label: "Failed", color: "#dc3c3d" },
  missing: { label: "Gone", color: "#dc3c3d" }, unknown: { label: "Unknown", color: "#9c9c9c" },
};
export function ProcStatus({ status, detail }: { status: string; detail?: string }) {
  const m = PROC_META[status] ?? PROC_META.unknown;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium" title={detail}>
      <span className="h-2 w-2 rounded-full" style={{ background: m.color }} />
      <span>{m.label}</span>
      {detail && <span className="text-muted font-normal truncate max-w-[220px]">· {detail}</span>}
    </span>
  );
}

export const SEV_COLOR: Record<string, string> = { info: "#338ced", warning: "#fbb315", critical: "#dc3c3d" };
export function Severity({ s }: { s: string }) {
  const Icon = s === "critical" ? XOctagon : s === "warning" ? AlertTriangle : Info;
  return <span className="inline-flex items-center gap-1 text-xs font-semibold uppercase tracking-wide" style={{ color: SEV_COLOR[s] }}><Icon size={13} />{s}</span>;
}

/** Usage bar with plain-language colour bands (status colours + numeric label, never colour alone). */
export function Meter({ label, value, sub, warn = 85, crit = 95, compact }: { label: string; value: number | null | undefined; sub?: string; warn?: number; crit?: number; compact?: boolean }) {
  const v = value ?? 0;
  const color = v >= crit ? "#dc3c3d" : v >= warn ? "#fbb315" : "rgb(var(--accent))";
  return (
    <div>
      {label && (
        <div className={compact ? "flex flex-col text-xs mb-1" : "flex justify-between text-xs mb-1 gap-2"}>
          <span className="text-muted truncate">{label}</span>
          <span className={compact ? "font-semibold tabular-nums text-sm" : "font-semibold tabular-nums"}>{value == null ? "—" : `${Math.round(v)}%`}</span>
        </div>
      )}
      <div className="h-1.5 rounded-full bg-panel2 overflow-hidden">
        <div className="h-full rounded-full transition-all duration-700" style={{ width: `${Math.min(100, v)}%`, background: color }} />
      </div>
      {sub && <div className="text-[11px] text-muted mt-1">{sub}</div>}
    </div>
  );
}

export function Toggle({ checked, onChange, disabled, title }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; title?: string }) {
  return (
    <button type="button" title={title} disabled={disabled} onClick={() => onChange(!checked)}
      className={clsx("relative h-5 w-9 rounded-full transition shrink-0 disabled:opacity-40", checked ? "bg-accent" : "bg-line")}>
      <span className={clsx("absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all shadow", checked ? "left-[18px]" : "left-0.5")} />
    </button>
  );
}

export function Modal({ title, onClose, children, wide, footer }: { title: ReactNode; onClose: () => void; children: ReactNode; wide?: boolean | "xl"; footer?: ReactNode }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 p-4 overflow-y-auto" onMouseDown={onClose}>
      <div className={clsx("card w-full my-8 shadow-2xl", wide === "xl" ? "max-w-6xl" : wide ? "max-w-3xl" : "max-w-lg")} onMouseDown={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-3 border-b border-line">
          <h3 className="font-semibold">{title}</h3>
          <button onClick={onClose} className="text-muted hover:text-ink"><X size={18} /></button>
        </div>
        <div className="p-5">{children}</div>
        {footer && <div className="px-5 py-3 border-t border-line flex justify-end gap-2">{footer}</div>}
      </div>
    </div>
  );
}

/** Confirm / Cancel pop-up for every change (mounted once in App). Enter = confirm, Esc = cancel. */
export function ConfirmHost() {
  const p = usePendingConfirm();
  useEffect(() => {
    if (!p) return;
    const h = (e: KeyboardEvent) => { if (e.key === "Escape") p.resolve(false); if (e.key === "Enter") { e.preventDefault(); p.resolve(true); } };
    window.addEventListener("keydown", h, true);
    return () => window.removeEventListener("keydown", h, true);
  }, [p]);
  if (!p) return null;
  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center bg-black/50 p-4" onMouseDown={() => p.resolve(false)}>
      <div className="card w-full max-w-sm shadow-2xl p-5" onMouseDown={(e) => e.stopPropagation()}>
        <div className="font-medium">{p.message}</div>
        <div className="flex justify-end gap-2 mt-5">
          <button className="btn" onClick={() => p.resolve(false)}>Cancel</button>
          <button className={p.danger ? "btn-danger" : "btn-primary"} autoFocus onClick={() => p.resolve(true)}>Confirm</button>
        </div>
      </div>
    </div>
  );
}

export function Hint({ children }: { children: ReactNode }) {
  return <p className="text-xs text-muted mt-1 leading-relaxed">{children}</p>;
}
export function Spinner({ label }: { label?: string }) {
  return <div className="flex items-center gap-2 text-muted text-sm p-6 justify-center"><Loader2 className="animate-spin" size={16} />{label ?? "Loading…"}</div>;
}
export function Empty({ icon: Icon, title, children }: { icon?: any; title: string; children?: ReactNode }) {
  return (
    <div className="text-center py-10 px-4">
      {Icon && <Icon className="mx-auto text-muted mb-3" size={28} />}
      <div className="font-medium">{title}</div>
      {children && <div className="text-sm text-muted mt-1 max-w-md mx-auto">{children}</div>}
    </div>
  );
}
export function Tabs<T extends string>({ value, onChange, tabs }: { value: T; onChange: (v: T) => void; tabs: { id: T; label: ReactNode }[] }) {
  return (
    <div className="flex gap-1 border-b border-line overflow-x-auto">
      {tabs.map((t) => (
        <button key={t.id} onClick={() => onChange(t.id)}
          className={clsx("px-3 py-2 text-sm font-medium border-b-2 -mb-px whitespace-nowrap", value === t.id ? "border-accent text-ink" : "border-transparent text-muted hover:text-ink")}>
          {t.label}
        </button>
      ))}
    </div>
  );
}
export function Segmented<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: { id: T; label: string }[] }) {
  return (
    <div className="inline-flex rounded-lg border border-line bg-panel2 p-0.5">
      {options.map((o) => (
        <button key={o.id} onClick={() => onChange(o.id)}
          className={clsx("px-2.5 py-1 text-xs font-medium rounded-md", value === o.id ? "bg-panel text-ink shadow-sm" : "text-muted hover:text-ink")}>{o.label}</button>
      ))}
    </div>
  );
}
export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: ReactNode }) {
  return <label className="block"><span className="label">{label}</span>{children}{hint && <Hint>{hint}</Hint>}</label>;
}

/** A number typed as text: no spinner arrows, and it can be cleared with backspace while typing. Empty = null: the caller then
 *  uses its default, shown as the placeholder ("e.g. 22") — nothing is forced into the field. A value outside min–max is
 *  brought into range when the field is left. */
export function NumberInput({ value, onChange, min, max, decimals = false, placeholder, className = "input" }: {
  value: number | null | undefined; onChange: (v: number | null) => void; min?: number; max?: number; decimals?: boolean; placeholder?: string; className?: string;
}) {
  const [text, setText] = useState(value == null ? "" : String(value));
  // follow a value set from outside (another control changed it), but never rewrite what is being typed ("5." stays "5.")
  useEffect(() => setText((t) => ((t === "" || t === ".") ? value == null : Number(t) === value) ? t : value == null ? "" : String(value)), [value]);
  const allowed = decimals ? /^\d*\.?\d*$/ : /^\d*$/;
  return (
    <input type="text" inputMode={decimals ? "decimal" : "numeric"} autoComplete="off" className={className} placeholder={placeholder} value={text}
      onChange={(e) => { const t = e.target.value.trim(); if (!allowed.test(t)) return; setText(t); onChange(t === "" || t === "." ? null : Number(t)); }}
      onBlur={() => {
        if (value == null) { setText(""); return; }
        const c = Math.min(max ?? Infinity, Math.max(min ?? -Infinity, value));
        if (c !== value) onChange(c);
        setText(String(c));
      }} />
  );
}
