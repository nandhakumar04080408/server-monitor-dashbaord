import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Plus, Pencil, Trash2, FolderPlus, KeyRound, Lock, Monitor } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { useLive } from "../lib/live";
import type { Group, Server } from "../lib/types";
import { privilegeLabel } from "../lib/types";
import { StatusBadge, Spinner, Modal, Empty, Field } from "../components/ui";
import { Pager, usePaged } from "../components/Pager";
import { ServerForm, GroupForm } from "../components/forms";
import { ago, pct } from "../lib/format";

export default function ServersPage() {
  const qc = useQueryClient();
  const live = useLive();
  const { data: groups = [] } = useQuery<Group[]>({ queryKey: ["groups"], queryFn: () => api("/api/groups") });
  const { data: servers, isLoading } = useQuery<Server[]>({ queryKey: ["servers"], queryFn: () => api("/api/servers") });
  const [editS, setEditS] = useState<Server | null | "new">(null);
  const [editG, setEditG] = useState<Group | null | "new">(null);
  const [delS, setDelS] = useState<Server | null>(null);
  const [delG, setDelG] = useState<Group | null>(null);
  const [moveTo, setMoveTo] = useState<number | "">("");
  const [q, setQ] = useState("");
  const rmS = useMutation({ mutationFn: (id: number) => api(`/api/servers/${id}`, { method: "DELETE", confirm: false }), onSuccess: () => { qc.invalidateQueries(); setDelS(null); } });
  const rmG = useMutation({
    mutationFn: ({ id, all }: { id: number; all: boolean }) => api(`/api/groups/${id}?${all ? "deleteServers=true" : `moveTo=${moveTo}`}`, { method: "DELETE", confirm: false }),
    onSuccess: () => { qc.invalidateQueries(); setDelG(null); },
  });
  const filtered = (servers ?? []).filter((s) => !q || `${s.name} ${s.host}`.toLowerCase().includes(q.toLowerCase()));
  const gp = usePaged(groups);
  const sp = usePaged(filtered, q);
  if (isLoading) return <Spinner />;
  const AuthIcon = { key: KeyRound, password: Lock, local: Monitor };

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2">
        <h1 className="text-2xl font-semibold">Servers & groups</h1>
        {isAdmin() && <div className="ml-auto flex gap-2"><button className="btn" onClick={() => setEditG("new")}><FolderPlus size={15} />New group</button><button className="btn-primary" disabled={!groups.length} title={!groups.length ? "Create a group first" : undefined} onClick={() => setEditS("new")}><Plus size={15} />Add server</button></div>}
      </div>

      <div className="card">
        <div className="px-4 py-3 border-b border-line font-semibold">Groups</div>
        {!groups.length ? <Empty title="No groups yet">Create a group first — servers are added inside a group.</Empty> : (
          <table className="w-full"><thead><tr><th className="th">Group</th><th className="th">Description</th><th className="th">Servers</th><th className="th"></th></tr></thead>
            <tbody>{gp.rows.map((g) => (
              <tr key={g.id}><td className="td"><span className="inline-flex items-center gap-2 font-medium"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: g.color }} />{g.name}</span></td>
                <td className="td text-muted">{g.description}</td><td className="td">{g.server_count}</td>
                <td className="td text-right">{isAdmin() && <><button className="btn text-xs mr-1" onClick={() => setEditG(g)}><Pencil size={12} /></button><button className="btn-danger text-xs" onClick={() => setDelG(g)}><Trash2 size={12} /></button></>}</td></tr>
            ))}</tbody></table>
        )}
        <Pager page={gp.page} total={gp.total} onPage={gp.setPage} noun="groups" />
      </div>

      <div className="card">
        <div className="px-4 py-3 border-b border-line flex items-center gap-2"><span className="font-semibold">Servers</span>
          <input className="input py-1.5 w-56 ml-auto" placeholder="Find by name or host…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        {!filtered.length ? <Empty title={servers?.length ? "Nothing matches" : "No servers yet"} /> : (
          <div className="overflow-x-auto"><table className="w-full"><thead><tr>
            {["Name", "Group", "Address", "Login", "Watching", "Status", "CPU", "RAM", "Disk", "Last data", ""].map((h) => <th key={h} className="th">{h}</th>)}
          </tr></thead><tbody>
            {sp.rows.map((s) => { const l = live[s.id] ?? s.live; const I = AuthIcon[s.auth_type]; return (
              <tr key={s.id} className="hover:bg-panel2/60">
                <td className="td"><Link className="font-medium hover:text-accent" to={`/servers/${s.id}`}>{s.name}</Link>{!s.enabled && <span className="ml-2 text-[10px] text-muted">(paused)</span>}</td>
                <td className="td text-muted">{groups.find((g) => g.id === s.group_id)?.name ?? "—"}</td>
                <td className="td font-mono text-xs">{s.host}:{s.port}</td>
                <td className="td text-xs"><span className="inline-flex items-center gap-1"><I size={12} />{s.username}</span><div className="text-muted">{privilegeLabel(s.sudo_mode)}</div></td>
                <td className="td text-xs text-muted">{[s.monitor_pm2 && "PM2", s.monitor_tmux && "tmux", s.monitor_systemd && "systemd"].filter(Boolean).join(", ") || "resources only"}</td>
                <td className="td"><StatusBadge status={l?.status ?? s.status} /></td>
                <td className="td tabular-nums">{pct(l?.online ? l.cpu : null)}</td><td className="td tabular-nums">{pct(l?.online ? l.ram : null)}</td><td className="td tabular-nums">{pct(l?.online ? l.disk : null)}</td>
                <td className="td text-xs text-muted">{l?.online ? "live" : ago(s.last_seen)}</td>
                <td className="td text-right whitespace-nowrap">{isAdmin() && <><button className="btn text-xs mr-1" onClick={() => setEditS(s)}><Pencil size={12} /></button><button className="btn-danger text-xs" onClick={() => setDelS(s)}><Trash2 size={12} /></button></>}</td>
              </tr>); })}
          </tbody></table></div>
        )}
        <Pager page={sp.page} total={sp.total} onPage={sp.setPage} noun="servers" />
      </div>

      {editS && <ServerForm server={editS === "new" ? null : editS} onClose={() => setEditS(null)} />}
      {editG && <GroupForm group={editG === "new" ? null : editG} onClose={() => setEditG(null)} />}
      {delS && <Modal title={`Delete ${delS.name}?`} onClose={() => setDelS(null)} footer={<><button className="btn" onClick={() => setDelS(null)}>Cancel</button><button className="btn-danger" onClick={() => rmS.mutate(delS.id)}>Delete server</button></>}>
        <p className="text-sm">Its history and alerts are removed. Nothing changes on the server.</p></Modal>}
      {delG && <Modal title={`Delete group ${delG.name}?`} onClose={() => { setDelG(null); setMoveTo(""); }} footer={<>
        <button className="btn" onClick={() => { setDelG(null); setMoveTo(""); }}>Cancel</button>
        {(delG.server_count ?? 0) > 0 ? <>
          <button className="btn" disabled={!moveTo} onClick={() => rmG.mutate({ id: delG.id, all: false })}>Move servers and delete group</button>
          <button className="btn-danger" onClick={() => rmG.mutate({ id: delG.id, all: true })}>Delete group and its {delG.server_count} servers</button>
        </> : <button className="btn-danger" onClick={() => rmG.mutate({ id: delG.id, all: true })}>Delete group</button>}</>}>
        {rmG.error && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2 mb-3">{String((rmG.error as any).message)}</div>}
        {(delG.server_count ?? 0) > 0 ? <>
          <p className="text-sm mb-3">This group has {delG.server_count} server{(delG.server_count ?? 0) > 1 ? "s" : ""}. Every server must belong to a group: move them to another group, or delete them with it.</p>
          <Field label="Move its servers to">
            <select className="input" value={moveTo} onChange={(e) => setMoveTo(e.target.value ? Number(e.target.value) : "")}>
              <option value="">— Choose a group —</option>
              {groups.filter((g) => g.id !== delG.id).map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select>
          </Field>
          {groups.length < 2 && <p className="text-xs text-muted mt-2">There is no other group — create one first to keep these servers.</p>}
        </> : <p className="text-sm">The group is empty.</p>}
      </Modal>}
    </div>
  );
}
