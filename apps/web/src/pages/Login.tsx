import { useState } from "react";
import { Activity, Loader2 } from "lucide-react";
import { api, tokenStore } from "../lib/api";

export default function Login({ onLogin }: { onLogin: () => void }) {
  const [u, setU] = useState(""), [p, setP] = useState(""), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr("");
    try { const r = await api<{ token: string }>("/api/auth/login", { body: { username: u, password: p } }); tokenStore.set(r.token); onLogin(); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <div className="min-h-full flex items-center justify-center p-4">
      <form onSubmit={submit} className="card w-full max-w-sm p-6 space-y-4">
        <div className="flex items-center gap-2.5">
          <div className="h-9 w-9 rounded-lg bg-accent flex items-center justify-center"><Activity size={20} className="text-white" /></div>
          <div><div className="font-semibold">Server Monitor</div><div className="text-xs text-muted">Sign in to continue</div></div>
        </div>
        {err && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{err}</div>}
        <input className="input" placeholder="Username" value={u} onChange={(e) => setU(e.target.value)} autoFocus />
        <input className="input" type="password" placeholder="Password" value={p} onChange={(e) => setP(e.target.value)} />
        <button className="btn-primary w-full justify-center py-2" disabled={busy}>{busy && <Loader2 size={14} className="animate-spin" />}Sign in</button>
      </form>
    </div>
  );
}
