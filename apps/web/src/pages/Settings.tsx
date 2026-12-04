import { useState } from "react";
import { isCancelled } from "../lib/confirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2, Plus, Crown } from "lucide-react";
import { api, isAdmin, currentUser } from "../lib/api";
import { Field } from "../components/ui";

export default function SettingsPage() {
  const qc = useQueryClient();
  const [pw, setPw] = useState({ current: "", next: "" });
  const [msg, setMsg] = useState("");
  const change = useMutation({ mutationFn: () => api("/api/auth/password", { body: pw }), onSuccess: () => { setMsg("Password changed."); setPw({ current: "", next: "" }); }, onError: (e: any) => setMsg(isCancelled(e) ? "" : e.message) });
  const { data: users = [] } = useQuery<any[]>({ queryKey: ["users"], queryFn: () => api("/api/users"), enabled: isAdmin() });
  const [nu, setNu] = useState({ username: "", password: "", role: "viewer" });
  const addUser = useMutation({ mutationFn: () => api("/api/users", { body: nu }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["users"] }); setNu({ username: "", password: "", role: "viewer" }); }, onError: (e: any) => setMsg(isCancelled(e) ? "" : e.message) });
  const rmUser = useMutation({ mutationFn: (id: number) => api(`/api/users/${id}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }), onError: (e: any) => setMsg(isCancelled(e) ? "" : e.message) });
  const me = currentUser()?.username;
  return (
    <div className="space-y-4 max-w-3xl">
      <h1 className="text-2xl font-semibold">Settings</h1>
      {msg && <div className="text-sm rounded-lg bg-panel2 px-3 py-2">{msg}</div>}
      <div className="card p-4 space-y-3">
        <div className="font-semibold">Change my password ({currentUser()?.username})</div>
        <div className="grid md:grid-cols-3 gap-2 items-end">
          <Field label="Current password"><input type="password" className="input" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} /></Field>
          <Field label="New password (min 8)"><input type="password" className="input" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} /></Field>
          <button className="btn-primary justify-center" disabled={pw.next.length < 8} onClick={() => change.mutate()}>Change password</button>
        </div>
      </div>
      {isAdmin() && (
        <div className="card">
          <div className="px-4 py-3 border-b border-line font-semibold">Users</div>
          <table className="w-full"><thead><tr><th className="th">Username</th><th className="th">Role</th><th className="th"></th></tr></thead>
            <tbody>{users.map((u) => {
              // the primary admin and the last admin can never be deleted (the server refuses too)
              const locked = u.is_primary ? "The primary admin cannot be deleted" : u.last_admin ? "The last admin cannot be deleted" : u.username === me ? "You cannot delete yourself" : null;
              return (
                <tr key={u.id}>
                  <td className="td"><span className="inline-flex items-center gap-1.5">{u.username}{u.is_primary && <span className="text-[10px] rounded bg-accent/15 text-accent px-1.5 inline-flex items-center gap-0.5"><Crown size={10} />Primary</span>}{u.username === me && <span className="text-[10px] text-muted">(you)</span>}</span></td>
                  <td className="td">{u.role === "admin" ? "Admin — can change everything" : "Viewer — read only"}</td>
                  <td className="td text-right">{locked ? <span className="text-[11px] text-muted" title={locked}>{locked}</span> : <button className="btn-danger text-xs" onClick={() => rmUser.mutate(u.id)} title="Delete user"><Trash2 size={12} /></button>}</td>
                </tr>
              );
            })}</tbody></table>
          <div className="p-4 grid md:grid-cols-4 gap-2 items-end border-t border-line">
            <Field label="Username"><input className="input" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} /></Field>
            <Field label="Password"><input type="password" className="input" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} /></Field>
            <Field label="Role"><select className="input" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })}><option value="viewer">Viewer</option><option value="admin">Admin</option></select></Field>
            <button className="btn-primary justify-center" disabled={!nu.username || nu.password.length < 8} onClick={() => addUser.mutate()}><Plus size={14} />Add user</button>
          </div>
        </div>
      )}
    </div>
  );
}
