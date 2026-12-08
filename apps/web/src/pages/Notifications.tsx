import { useState } from "react";
import { isCancelled } from "../lib/confirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2, Send, CheckCircle2, AlertTriangle, Upload, Mail, Settings2, ChevronRight, ChevronDown, Search, Filter } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { Modal, Field, Toggle, Empty, Hint } from "../components/ui";
import { ago } from "../lib/format";

export default function NotificationsPage() {
  const qc = useQueryClient();
  const { data: cfg } = useQuery<any>({ queryKey: ["fcm-cfg"], queryFn: () => api("/api/settings/fcm") });
  const { data: subs = [] } = useQuery<any[]>({ queryKey: ["fcm-subs"], queryFn: () => api("/api/fcm/subscribers") });
  const [add, setAdd] = useState(false);
  const [sa, setSa] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const patch = useMutation({ mutationFn: ({ id, ...b }: any) => api(`/api/fcm/subscribers/${id}`, { method: "PATCH", body: b }), onSuccess: () => qc.invalidateQueries({ queryKey: ["fcm-subs"] }) });
  const rm = useMutation({ mutationFn: (id: number) => api(`/api/fcm/subscribers/${id}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["fcm-subs"] }) });
  const test = useMutation({
    mutationFn: (id?: number) => api("/api/fcm/test", { body: { id } }),
    onSuccess: (r: any) => { setResult(!r.configured ? "Firebase is not configured yet." : r.error ? `Error: ${r.error}` : `Sent to ${r.sent} device(s), ${r.failed} failed.`); qc.invalidateQueries({ queryKey: ["fcm-subs"] }); },
  });
  return (
    <div className="space-y-4">
      <div><h1 className="text-2xl font-semibold">Notifications</h1><p className="text-sm text-muted">Alerts are pushed to phones through Firebase Cloud Messaging (FCM) and sent by email to the people below.</p></div>
      <h2 className="text-lg font-semibold pt-1">Push to phones</h2>
      <div className="card p-4 flex flex-wrap items-center gap-3">
        {cfg?.configured ? <CheckCircle2 className="text-good" /> : <AlertTriangle className="text-warn" />}
        <div><div className="font-medium">{cfg?.configured ? `Firebase project: ${cfg.project_id}` : "Firebase is not configured"}</div>
          <div className="text-xs text-muted">{cfg?.configured ? cfg.client_email : "Upload the service-account JSON from Firebase console → Project settings → Service accounts."}</div></div>
        {isAdmin() && <div className="ml-auto flex gap-2"><button className="btn" onClick={() => setSa(true)}><Upload size={14} />{cfg?.configured ? "Replace" : "Upload"} service account</button>
          <button className="btn" onClick={() => test.mutate(undefined)} disabled={!cfg?.configured}><Send size={14} />Send test to all</button></div>}
      </div>
      {result && <div className="text-sm rounded-lg bg-panel2 px-3 py-2">{result}</div>}
      <div className="card">
        <div className="px-4 py-3 border-b border-line flex items-center"><div className="font-semibold">Subscribers (devices)</div>
          {isAdmin() && <button className="btn-primary ml-auto" onClick={() => setAdd(true)}><Plus size={14} />Add device</button>}</div>
        {!subs.length ? <Empty title="No devices yet">Add the FCM registration token from your monitoring app for every person who should get alerts.</Empty> : (
          <table className="w-full"><thead><tr>{["Name", "Token", "Platform", "Receives", "Last delivered", "Enabled", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{subs.map((s) => (
              <tr key={s.id}><td className="td font-medium">{s.name}</td><td className="td font-mono text-xs">{s.token_preview}</td><td className="td">{s.platform}</td>
                <td className="td"><select className="input py-1" value={s.min_severity} disabled={!isAdmin()} onChange={(e) => patch.mutate({ id: s.id, min_severity: e.target.value })}>
                  <option value="info">Everything</option><option value="warning">Warnings + critical</option><option value="critical">Critical only</option></select></td>
                <td className="td text-xs">{s.last_error ? <span className="text-crit" title={s.last_error}>failed</span> : ago(s.last_success)}</td>
                <td className="td"><Toggle checked={s.enabled} disabled={!isAdmin()} onChange={(v) => patch.mutate({ id: s.id, enabled: v })} /></td>
                <td className="td text-right whitespace-nowrap">{isAdmin() && <><button className="btn text-xs mr-1" onClick={() => test.mutate(s.id)}><Send size={12} /></button><button className="btn-danger text-xs" onClick={() => rm.mutate(s.id)}><Trash2 size={12} /></button></>}</td></tr>
            ))}</tbody></table>
        )}
      </div>
      {isAdmin() && <EmailAlerts />}
      {add && <AddDevice onClose={() => setAdd(false)} />}
      {sa && <ServiceAccount onClose={() => setSa(false)} />}
    </div>
  );
}

function AddDevice({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ name: "", token: "", platform: "android", min_severity: "warning" });
  const [err, setErr] = useState("");
  const m = useMutation({ mutationFn: () => api("/api/fcm/subscribers", { body: f }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["fcm-subs"] }); onClose(); }, onError: (e: any) => setErr(isCancelled(e) ? "" : e.message) });
  return (
    <Modal title="Add device" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={!f.name || f.token.length < 20} onClick={() => m.mutate()}>Add</button></>}>
      {err && <div className="text-crit text-sm mb-2">{err}</div>}
      <div className="space-y-3">
        <Field label="Who / which phone"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="e.g. Anand – on-call phone" /></Field>
        <Field label="FCM registration token"><textarea className="input font-mono text-xs h-24" value={f.token} onChange={(e) => setF({ ...f, token: e.target.value })} /></Field>
        <div className="grid grid-cols-2 gap-2">
          <Field label="Platform"><select className="input" value={f.platform} onChange={(e) => setF({ ...f, platform: e.target.value })}><option>android</option><option>ios</option><option>web</option></select></Field>
          <Field label="Receives"><select className="input" value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: e.target.value })}><option value="info">Everything</option><option value="warning">Warnings + critical</option><option value="critical">Critical only</option></select></Field>
        </div>
      </div>
    </Modal>
  );
}

function ServiceAccount({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [json, setJson] = useState("");
  const [err, setErr] = useState("");
  const m = useMutation({ mutationFn: () => api("/api/settings/fcm", { method: "PUT", body: { service_account_json: json } }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["fcm-cfg"] }); onClose(); }, onError: (e: any) => setErr(isCancelled(e) ? "" : e.message) });
  return (
    <Modal title="Firebase service account" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={json.length < 50} onClick={() => m.mutate()}>Save</button></>}>
      {err && <div className="text-crit text-sm mb-2">{err}</div>}
      <label className="btn cursor-pointer mb-2"><Upload size={14} />Choose service-account.json<input type="file" accept=".json" className="hidden" onChange={(e) => e.target.files?.[0]?.text().then(setJson)} /></label>
      <textarea className="input font-mono text-xs h-48" value={json} onChange={(e) => setJson(e.target.value)} placeholder='{"type":"service_account","project_id":"…"}' />
      <Hint>Stored encrypted. Your existing omn_analytics service-account.json works here.</Hint>
    </Modal>
  );
}

const RECEIVES = <><option value="info">Everything</option><option value="warning">Warnings + critical</option><option value="critical">Critical only</option></>;

/** Email alerts: the mail server (SMTP) and the people who get every alert by email — the same alerts, cooldown and severity choice as push. */
function EmailAlerts() {
  const qc = useQueryClient();
  const { data: cfg } = useQuery<any>({ queryKey: ["email-cfg"], queryFn: () => api("/api/settings/email") });
  const { data: list = [] } = useQuery<any[]>({ queryKey: ["email-recipients"], queryFn: () => api("/api/email/recipients") });
  const [smtp, setSmtp] = useState(false);
  const [add, setAdd] = useState(false);
  const [scopeOf, setScopeOf] = useState<any | null>(null);
  const [result, setResult] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["email-recipients"] });
  const patch = useMutation({ mutationFn: ({ id, ...b }: any) => api(`/api/email/recipients/${id}`, { method: "PATCH", body: b, confirm: false }), onSuccess: refresh });
  const rm = useMutation({ mutationFn: (r: any) => api(`/api/email/recipients/${r.id}`, { method: "DELETE", confirm: `Stop sending alerts to ${r.email}?` }), onSuccess: refresh });
  const test = useMutation({
    mutationFn: (id?: number) => api("/api/email/test", { body: { id }, confirm: false }),
    onMutate: () => setResult("Sending…"),
    onSuccess: (r: any) => { setResult(!r.configured ? "Set up the mail server first." : r.error ? `Not sent: ${r.error}` : !r.sent && !r.failed ? "No enabled recipient gets critical alerts." : `Sent to ${r.sent} address(es)${r.failed ? `, ${r.failed} failed` : ""}.`); refresh(); },
    onError: (e: any) => setResult(isCancelled(e) ? null : `Not sent: ${e.message}`),
  });
  return (
    <>
      <h2 className="text-lg font-semibold pt-3">Email</h2>
      <div className="card p-4 flex flex-wrap items-center gap-3">
        {cfg?.configured ? <CheckCircle2 className="text-good" /> : <AlertTriangle className="text-warn" />}
        <div><div className="font-medium">{cfg?.configured ? `Mail server: ${cfg.host}:${cfg.port}` : "No mail server set up"}</div>
          <div className="text-xs text-muted">{cfg?.configured ? `Sent from ${cfg.from || cfg.user}` : "Any SMTP server works — e.g. Gmail with an app password (smtp.gmail.com, port 465)."}</div></div>
        <div className="ml-auto flex gap-2"><button className="btn" onClick={() => setSmtp(true)}><Settings2 size={14} />{cfg?.configured ? "Change" : "Set up"} mail server</button>
          <button className="btn" onClick={() => test.mutate(undefined)} disabled={!cfg?.configured || !list.length}><Send size={14} />Send test to all</button></div>
      </div>
      {result && <div className="text-sm rounded-lg bg-panel2 px-3 py-2">{result}</div>}
      <div className="card">
        <div className="px-4 py-3 border-b border-line flex items-center"><div className="font-semibold">Recipients</div>
          <button className="btn-primary ml-auto" onClick={() => setAdd(true)}><Plus size={14} />Add email</button></div>
        {!list.length ? <Empty title="No email recipients yet">Add the address of everyone who should get alerts by email.</Empty> : (
          <div className="overflow-x-auto"><table className="w-full"><thead><tr>{["Name", "Email", "Receives", "Gets", "Last delivered", "Enabled", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{list.map((r) => (
              <tr key={r.id}><td className="td font-medium">{r.name}</td><td className="td text-sm"><span className="inline-flex items-center gap-1.5 whitespace-nowrap"><Mail size={13} className="text-muted shrink-0" />{r.email}</span></td>
                <td className="td"><select className="input py-1 min-w-[170px]" value={r.min_severity} onChange={(e) => patch.mutate({ id: r.id, min_severity: e.target.value })}>{RECEIVES}</select></td>
                <td className="td text-xs whitespace-nowrap"><button className="text-accent hover:underline inline-flex items-center gap-1 text-left" onClick={() => setScopeOf(r)} title="Choose which servers, processes and APIs this person gets alerts for"><Filter size={11} />{scopeLabel(r)}</button></td>
                <td className="td text-xs">{r.last_error ? <span className="text-crit" title={r.last_error}>failed</span> : r.last_success ? ago(r.last_success) : "—"}</td>
                <td className="td"><Toggle checked={!!r.enabled} onChange={(v) => patch.mutate({ id: r.id, enabled: v })} /></td>
                <td className="td text-right whitespace-nowrap"><button className="btn text-xs mr-1" title="Send a test email" disabled={!cfg?.configured} onClick={() => test.mutate(r.id)}><Send size={12} /></button><button className="btn-danger text-xs" title="Remove" onClick={() => rm.mutate(r)}><Trash2 size={12} /></button></td></tr>
            ))}</tbody></table></div>
        )}
      </div>
      {smtp && <SmtpModal cfg={cfg} onClose={() => setSmtp(false)} />}
      {add && <AddEmail onClose={() => setAdd(false)} />}
      {scopeOf && <ScopeModal r={scopeOf} onClose={() => setScopeOf(null)} />}
    </>
  );
}

function AddEmail({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState<{ name: string; email: string; min_severity: string; scoped: boolean; scope: Scope }>({ name: "", email: "", min_severity: "warning", scoped: false, scope: {} });
  const [err, setErr] = useState("");
  const ok = f.name.trim() && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(f.email.trim());
  const m = useMutation({ mutationFn: () => api("/api/email/recipients", { body: f, confirm: false }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["email-recipients"] }); onClose(); }, onError: (e: any) => setErr(isCancelled(e) ? "" : e.message) });
  return (
    <Modal wide title="Add email recipient" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={!ok || m.isPending} onClick={() => m.mutate()}>Add</button></>}>
      {err && <div className="text-crit text-sm mb-2">{err}</div>}
      <div className="space-y-3">
        <Field label="Who"><input className="input" value={f.name} autoFocus onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="e.g. On-call team" /></Field>
        <Field label="Email address"><input className="input" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} placeholder="oncall@example.com" /></Field>
        <Field label="Receives"><select className="input" value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: e.target.value })}>{RECEIVES}</select></Field>
        <ScopeEditor scoped={f.scoped} scope={f.scope} onChange={(scoped, scope) => setF({ ...f, scoped, scope })} />
      </div>
    </Modal>
  );
}

function SmtpModal({ cfg, onClose }: { cfg: any; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ host: cfg?.host ?? "", port: cfg?.port ?? 465, user: cfg?.user ?? "", password: "", from: cfg?.from ?? "", dashboard_url: cfg?.dashboard_url ?? "" });
  const [err, setErr] = useState("");
  const m = useMutation({ mutationFn: () => api("/api/settings/email", { method: "PUT", body: { ...f, port: Number(f.port), password: f.password || undefined }, confirm: false }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["email-cfg"] }); onClose(); }, onError: (e: any) => setErr(isCancelled(e) ? "" : e.message) });
  return (
    <Modal title="Mail server (SMTP)" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={!f.host.trim() || !Number(f.port) || m.isPending} onClick={() => m.mutate()}>Save</button></>}>
      {err && <div className="text-crit text-sm mb-2">{err}</div>}
      <div className="space-y-3">
        <div className="grid grid-cols-3 gap-2">
          <div className="col-span-2"><Field label="Server"><input className="input" value={f.host} autoFocus onChange={(e) => setF({ ...f, host: e.target.value })} placeholder="smtp.example.com" /></Field></div>
          <Field label="Port"><input className="input" inputMode="numeric" value={f.port} onChange={(e) => setF({ ...f, port: e.target.value.replace(/\D/g, "") as any })} placeholder="465" /></Field>
        </div>
        <div className="grid grid-cols-2 gap-2">
          <Field label="Username"><input className="input" value={f.user} autoComplete="off" onChange={(e) => setF({ ...f, user: e.target.value })} placeholder="alerts@example.com" /></Field>
          <Field label="Password"><input className="input" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} placeholder={cfg?.has_password ? "unchanged" : "app password"} /></Field>
        </div>
        <Field label="Send as (From)"><input className="input" value={f.from} onChange={(e) => setF({ ...f, from: e.target.value })} placeholder='Server Monitor <alerts@example.com>' /></Field>
        <Field label="Dashboard link (optional)"><input className="input" value={f.dashboard_url} onChange={(e) => setF({ ...f, dashboard_url: e.target.value })} placeholder="https://monitor.example.com" /></Field>
        <Hint>Mail is always sent encrypted: port 465 uses TLS from the start, any other port (e.g. 587) must switch to TLS before signing in, or nothing is sent. The password is stored encrypted and never shown again; leave it empty to keep the current one. For Gmail use an app password (Google account → Security → App passwords). The dashboard link adds an “Open the dashboard” link to each email.</Hint>
      </div>
    </Modal>
  );
}

type Scope = { servers?: number[]; processes?: number[]; services?: number[]; cost?: boolean };
const scopeLabel = (r: { scoped: boolean; scope: Scope }) => {
  if (!r.scoped) return "All alerts";
  const s = r.scope ?? {}, n = (k: number | undefined, one: string, many: string) => (k ? `${k} ${k === 1 ? one : many}` : "");
  const parts = [n(s.servers?.length, "server", "servers"), n(s.processes?.length, "process", "processes"), n(s.services?.length, "API", "APIs"), s.cost ? "Cloud cost" : ""].filter(Boolean);
  return parts.length ? `Only: ${parts.join(", ")}` : "Only: nothing chosen yet";
};

/** edit which alerts one recipient gets */
function ScopeModal({ r, onClose }: { r: any; onClose: () => void }) {
  const qc = useQueryClient();
  const [scoped, setScoped] = useState<boolean>(!!r.scoped);
  const [scope, setScope] = useState<Scope>(r.scope ?? {});
  const [err, setErr] = useState("");
  const m = useMutation({ mutationFn: () => api(`/api/email/recipients/${r.id}`, { method: "PATCH", body: { scoped, scope }, confirm: false }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["email-recipients"] }); onClose(); }, onError: (e: any) => setErr(isCancelled(e) ? "" : e.message) });
  return (
    <Modal wide title={`Alerts for ${r.name}`} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={m.isPending} onClick={() => m.mutate()}>Save</button></>}>
      {err && <div className="text-crit text-sm mb-2">{err}</div>}
      <div className="text-xs text-muted mb-3">{r.email} · receives {r.min_severity === "info" ? "everything" : r.min_severity === "warning" ? "warnings + critical" : "critical only"}</div>
      <ScopeEditor scoped={scoped} scope={scope} onChange={(a, b) => { setScoped(a); setScope(b); }} />
    </Modal>
  );
}

/** "Only for selected servers, processes and APIs": off = every alert (of the chosen severity) */
function ScopeEditor({ scoped, scope, onChange }: { scoped: boolean; scope: Scope; onChange: (scoped: boolean, scope: Scope) => void }) {
  const { data: servers = [] } = useQuery<any[]>({ queryKey: ["servers"], queryFn: () => api("/api/servers"), enabled: scoped });
  const { data: apis = [] } = useQuery<any[]>({ queryKey: ["omn-services"], queryFn: () => api("/api/omn-services"), enabled: scoped });
  const [find, setFind] = useState("");
  const [open, setOpen] = useState<Set<number>>(new Set());
  const has = (k: keyof Scope, id: number) => !!(scope[k] as number[] | undefined)?.includes(id);
  const flip = (k: "servers" | "processes" | "services", id: number) => {
    const cur = scope[k] ?? [];
    onChange(true, { ...scope, [k]: cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id] });
  };
  const q = find.trim().toLowerCase();
  const match = (...t: (string | null | undefined)[]) => !q || t.some((x) => x?.toLowerCase().includes(q));
  return (
    <div className="rounded-lg border border-line p-3 space-y-3">
      <label className="flex items-start gap-2 text-sm cursor-pointer">
        <Toggle checked={scoped} onChange={(v) => onChange(v, scope)} />
        <span><span className="font-medium">Only for selected servers, processes and APIs</span>
          <span className="block text-[11px] text-muted">Off: every alert of the chosen severity. On: only alerts about what is ticked below — a server includes everything on it; a process includes the APIs it serves.</span></span>
      </label>
      {scoped && <>
        <div className="relative"><Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" /><input className="input pl-8" value={find} onChange={(e) => setFind(e.target.value)} placeholder="Find a server, process or API…" /></div>
        <div className="grid md:grid-cols-2 gap-3 max-h-[46vh] overflow-auto">
          <div>
            <div className="text-xs font-semibold text-muted mb-1">Servers and their processes</div>
            {servers.filter((sv) => match(sv.name, sv.host) || open.has(sv.id)).map((sv) => (
              <div key={sv.id}>
                <div className="flex items-center gap-1.5 py-0.5 text-sm">
                  <button type="button" className="text-muted hover:text-ink" onClick={() => setOpen((o) => { const n = new Set(o); n.has(sv.id) ? n.delete(sv.id) : n.add(sv.id); return n; })} title="Choose single processes">
                    {open.has(sv.id) ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</button>
                  <label className="flex items-center gap-1.5 cursor-pointer min-w-0"><input type="checkbox" className="accent-accent" checked={has("servers", sv.id)} onChange={() => flip("servers", sv.id)} />
                    <span className="truncate">{sv.name}</span><span className="text-[11px] text-muted truncate">{sv.host}</span></label>
                </div>
                {open.has(sv.id) && <ServerProcs serverId={sv.id} whole={has("servers", sv.id)} has={(id) => has("processes", id)} flip={(id) => flip("processes", id)} />}
              </div>
            ))}
            <label className="flex items-center gap-1.5 py-0.5 text-sm cursor-pointer mt-2 pl-5"><input type="checkbox" className="accent-accent" checked={!!scope.cost} onChange={() => onChange(true, { ...scope, cost: !scope.cost })} />Cloud cost (Azure budget)</label>
          </div>
          <div>
            <div className="text-xs font-semibold text-muted mb-1">APIs</div>
            {!apis.length && <div className="text-xs text-muted">No APIs yet.</div>}
            {apis.filter((a) => match(a.name, a.server_name, a.product_name, a.process_name)).map((a) => (
              <label key={a.id} className="flex items-center gap-1.5 py-0.5 text-sm cursor-pointer min-w-0"><input type="checkbox" className="accent-accent" checked={has("services", a.id)} onChange={() => flip("services", a.id)} />
                <span className="truncate">{a.name}</span><span className="text-[11px] text-muted truncate">{[a.product_name, a.server_name].filter(Boolean).join(" · ")}</span></label>
            ))}
          </div>
        </div>
        <div className="text-xs text-muted">{scopeLabel({ scoped, scope })}</div>
      </>}
    </div>
  );
}

function ServerProcs({ serverId, whole, has, flip }: { serverId: number; whole: boolean; has: (id: number) => boolean; flip: (id: number) => void }) {
  const { data: procs = [], isLoading } = useQuery<any[]>({ queryKey: ["processes", serverId, "email-scope"], queryFn: () => api(`/api/servers/${serverId}/processes`) });
  const list = procs.filter((p) => (p.kind === "pm2" || p.kind === "tmux") && !p.hidden);
  return (
    <div className="pl-10 pb-1">
      {isLoading ? <div className="text-[11px] text-muted">Loading…</div> : !list.length ? <div className="text-[11px] text-muted">No PM2 apps or tmux panes.</div>
        : list.map((p) => (
          <label key={p.id} className={"flex items-center gap-1.5 py-0.5 text-xs cursor-pointer" + (whole ? " opacity-60" : "")} title={whole ? "Included: the whole server is ticked" : undefined}>
            <input type="checkbox" className="accent-accent" checked={whole || has(p.id)} disabled={whole} onChange={() => flip(p.id)} />
            <span className="truncate">{p.display_name}</span><span className="text-[10px] text-muted uppercase">{p.kind}</span></label>
        ))}
    </div>
  );
}
