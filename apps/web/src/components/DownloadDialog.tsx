import { useState } from "react";
import { Download, Loader2 } from "lucide-react";
import { download } from "../lib/api";

/**
 * Saves the text file the API makes for what is on screen: the period and the requests the page already shows, nothing
 * asked again. `query`: from / to or range, and status; the viewer's time zone is added.
 */
export function DownloadButton({ path, query, title }: { path: string; query: Record<string, string | number | undefined>; title: string }) {
  const [busy, setBusy] = useState(false), [err, setErr] = useState("");
  const go = async () => {
    setBusy(true); setErr("");
    const qs = new URLSearchParams({ tz: String(-new Date().getTimezoneOffset()) });
    for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== "") qs.set(k, String(v));
    try { await download(`${path}?${qs}`); }
    catch (e: any) { setErr(String(e?.message ?? e)); }
    finally { setBusy(false); }
  };
  return (
    <span className="inline-flex items-center gap-2">
      {err && <span className="text-xs text-crit">{err}</span>}
      <button className="btn text-xs px-2 py-1" disabled={busy} onClick={go} title={title}>
        {busy ? <Loader2 size={12} className="animate-spin" /> : <Download size={12} />} Download .txt</button>
    </span>
  );
}
