import { useState } from "react";
import { isCancelled } from "../lib/confirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2, Send, CheckCircle2, AlertTriangle, Upload } from "lucide-react";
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
      <div><h1 className="text-2xl font-semibold">Push notifications</h1><p className="text-sm text-muted">Alerts are pushed to phones through Firebase Cloud Messaging (FCM).</p></div>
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
