import { useState } from "react";
import { isCancelled } from "../lib/confirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2, Send, CheckCircle2, AlertTriangle, Upload, Mail, Settings2 } from "lucide-react";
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
          <table className="w-full"><thead><tr>{["Name", "Email", "Receives", "Last delivered", "Enabled", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{list.map((r) => (
              <tr key={r.id}><td className="td font-medium">{r.name}</td><td className="td text-sm"><span className="inline-flex items-center gap-1.5"><Mail size={13} className="text-muted" />{r.email}</span></td>
                <td className="td"><select className="input py-1" value={r.min_severity} onChange={(e) => patch.mutate({ id: r.id, min_severity: e.target.value })}>{RECEIVES}</select></td>
                <td className="td text-xs">{r.last_error ? <span className="text-crit" title={r.last_error}>failed</span> : r.last_success ? ago(r.last_success) : "—"}</td>
                <td className="td"><Toggle checked={!!r.enabled} onChange={(v) => patch.mutate({ id: r.id, enabled: v })} /></td>
                <td className="td text-right whitespace-nowrap"><button className="btn text-xs mr-1" title="Send a test email" disabled={!cfg?.configured} onClick={() => test.mutate(r.id)}><Send size={12} /></button><button className="btn-danger text-xs" title="Remove" onClick={() => rm.mutate(r)}><Trash2 size={12} /></button></td></tr>
            ))}</tbody></table>
        )}
      </div>
      {smtp && <SmtpModal cfg={cfg} onClose={() => setSmtp(false)} />}
      {add && <AddEmail onClose={() => setAdd(false)} />}
    </>
  );
}

function AddEmail({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ name: "", email: "", min_severity: "warning" });
  const [err, setErr] = useState("");
  const ok = f.name.trim() && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(f.email.trim());
  const m = useMutation({ mutationFn: () => api("/api/email/recipients", { body: f, confirm: false }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["email-recipients"] }); onClose(); }, onError: (e: any) => setErr(isCancelled(e) ? "" : e.message) });
  return (
    <Modal title="Add email recipient" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={!ok || m.isPending} onClick={() => m.mutate()}>Add</button></>}>
      {err && <div className="text-crit text-sm mb-2">{err}</div>}
      <div className="space-y-3">
        <Field label="Who"><input className="input" value={f.name} autoFocus onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="e.g. On-call team" /></Field>
        <Field label="Email address"><input className="input" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} placeholder="oncall@example.com" /></Field>
        <Field label="Receives"><select className="input" value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: e.target.value })}>{RECEIVES}</select></Field>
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
