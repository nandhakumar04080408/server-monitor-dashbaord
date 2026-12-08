import { useState } from "react";
import { Download, Loader2 } from "lucide-react";
import { download } from "../lib/api";
import { Modal, Segmented } from "./ui";

const H = 3600_000;
const PRESETS = [
  { id: "1h", label: "Last 1 hour", ms: H },
  { id: "6h", label: "Last 6 hours", ms: 6 * H },
  { id: "24h", label: "Last 24 hours", ms: 24 * H },
  { id: "3d", label: "Last 3 days", ms: 72 * H },
  { id: "7d", label: "Last 7 days", ms: 168 * H },
];
/** epoch ms ↔ the value of an <input type="datetime-local"> (the browser's own zone) */
const toLocal = (t: number) => new Date(t - new Date(t).getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
const windowLabel = (from: number, to: number) =>
  `${new Date(from).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" })} – ${new Date(to).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}`;
const fromLocal = (v: string) => (v ? new Date(v).getTime() : NaN);

/**
 * Asks which period (and which requests) to download, then saves the text file the API makes.
 * `path` is the API route without a query; it gets from / to (epoch ms), status and tz.
 */
export function DownloadDialog({ title, path, shown, statuses, status: initialStatus, what, onClose }: {
  title: string; path: string; shown?: { from: number; to: number };
  statuses?: { id: string; label: string }[]; status?: string; what: string; onClose: () => void;
}) {
  const [win, setWin] = useState(shown ? "shown" : "1h");
  const [status, setStatus] = useState(initialStatus ?? statuses?.[0]?.id ?? "");
  const now = Date.now();
  const [cf, setCf] = useState(toLocal(shown?.from ?? now - H));
  const [ct, setCt] = useState(toLocal(shown?.to ?? now));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const preset = PRESETS.find((p) => p.id === win);
  const range = win === "shown" && shown ? shown : preset ? { from: now - preset.ms, to: now } : { from: fromLocal(cf), to: fromLocal(ct) };
  const valid = Number.isFinite(range.from) && Number.isFinite(range.to) && range.from < range.to;

  const go = async () => {
    setBusy(true); setErr("");
    const qs = new URLSearchParams({ from: String(Math.floor(range.from)), to: String(Math.ceil(range.to)), tz: String(-new Date().getTimezoneOffset()) });
    if (status) qs.set("status", status);
    try { await download(`${path}?${qs}`); onClose(); }
    catch (e: any) { setErr(String(e?.message ?? e)); }
    finally { setBusy(false); }
  };

  const opt = (id: string, label: string, sub?: string) => (
    <label key={id} className="flex items-center gap-2 rounded-lg border border-line px-3 py-2 cursor-pointer hover:border-accent/60 has-[:checked]:border-accent has-[:checked]:bg-accent/10">
      <input type="radio" name="dl-window" checked={win === id} onChange={() => setWin(id)} />
      <span className="text-sm">{label}</span>
      {sub && <span className="ml-auto text-xs text-muted">{sub}</span>}
    </label>
  );

  return (
    <Modal title={title} onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn-primary" disabled={!valid || busy} onClick={go}>
        {busy ? <Loader2 size={14} className="animate-spin" /> : <Download size={14} />} Download .txt
      </button>
    </>}>
      <div className="space-y-4 text-sm">
        <div>
          <div className="text-xs font-medium mb-1.5">Time window</div>
          <div className="grid gap-1.5">
            {shown && opt("shown", "The window on screen", windowLabel(shown.from, shown.to))}
            {PRESETS.map((p) => opt(p.id, p.label))}
            {opt("custom", "Custom period")}
          </div>
          {win === "custom" && (
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
              <input type="datetime-local" className="input py-1 w-auto" max={toLocal(now)} value={cf} onChange={(e) => setCf(e.target.value)} />
              <span className="text-muted">to</span>
              <input type="datetime-local" className="input py-1 w-auto" max={toLocal(now)} value={ct} onChange={(e) => setCt(e.target.value)} />
              {!valid && <span className="text-crit w-full">The start must be before the end.</span>}
            </div>
          )}
        </div>
        {statuses && (
          <div>
            <div className="text-xs font-medium mb-1.5">Requests</div>
            <Segmented value={status} onChange={setStatus} options={statuses} />
          </div>
        )}
        <p className="text-xs text-muted">{what} Request data older than the retention period is no longer stored.</p>
        {err && <div className="text-xs text-crit">{err}</div>}
      </div>
    </Modal>
  );
}
