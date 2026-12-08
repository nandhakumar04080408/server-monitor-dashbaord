import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import clsx from "clsx";
import { Plus, Pencil, Trash2, FolderPlus, KeyRound, Lock, Monitor, ChevronRight, ChevronUp, ChevronDown, GripVertical } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { useLive } from "../lib/live";
import type { Group, Server } from "../lib/types";
import { privilegeLabel } from "../lib/types";
import { StatusBadge, Spinner, Modal, Empty, Field } from "../components/ui";
import { ServerForm, GroupForm } from "../components/forms";
import { ago, pct } from "../lib/format";

const OPEN_KEY = "servers.openGroups";
const AuthIcon = { key: KeyRound, password: Lock, local: Monitor };
const byOrder = (a: Server, b: Server) => (a.sort_order ?? 0) - (b.sort_order ?? 0) || a.name.localeCompare(b.name);
/** the list with the item at `from` moved to `to` */
const moved = <T,>(list: T[], from: number, to: number) => { const out = [...list]; const [x] = out.splice(from, 1); out.splice(to, 0, x); return out; };

export default function ServersPage() {
  const qc = useQueryClient();
  const live = useLive();
  const admin = isAdmin();
  const { data: groups = [] } = useQuery<Group[]>({ queryKey: ["groups"], queryFn: () => api("/api/groups") });
  const { data: servers, isLoading } = useQuery<Server[]>({ queryKey: ["servers"], queryFn: () => api("/api/servers") });
  const [editS, setEditS] = useState<Server | null | "new">(null);
  const [newIn, setNewIn] = useState<number | null>(null);
  const [editG, setEditG] = useState<Group | null | "new">(null);
  const [delS, setDelS] = useState<Server | null>(null);
  const [delG, setDelG] = useState<Group | null>(null);
  const [moveTo, setMoveTo] = useState<number | "">("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Set<number>>(() => { try { return new Set(JSON.parse(localStorage.getItem(OPEN_KEY) ?? "[]")); } catch { return new Set(); } });
  const [drag, setDrag] = useState<{ group: number; id: number } | null>(null);
  const saveOpen = (s: Set<number>) => { setOpen(s); localStorage.setItem(OPEN_KEY, JSON.stringify([...s])); };
  const toggle = (id: number) => { const s = new Set(open); s.has(id) ? s.delete(id) : s.add(id); saveOpen(s); };

  // one click: the server leaves the list at once; its stored data is removed in the background
  const rmS = useMutation({ mutationFn: (id: number) => api(`/api/servers/${id}`, { method: "DELETE", confirm: false }),
    onMutate: (id) => { setDelS(null); qc.setQueriesData({ queryKey: ["servers"] }, (old: any) => Array.isArray(old) ? old.filter((x: any) => x.id !== id) : old); },
    onSettled: () => qc.invalidateQueries() });
  const rmG = useMutation({
    mutationFn: ({ id, all }: { id: number; all: boolean }) => api(`/api/groups/${id}?${all ? "deleteServers=true" : `moveTo=${moveTo}`}`, { method: "DELETE", confirm: false }),
    onSuccess: () => { qc.invalidateQueries(); setDelG(null); },
  });

  // a new order shows at once; the server keeps it (and the lists are fetched again if saving fails)
  const orderServers = (groupId: number, ids: number[]) => {
    qc.setQueryData<Server[]>(["servers"], (old) => old?.map((s) => (s.group_id === groupId && ids.includes(s.id) ? { ...s, sort_order: ids.indexOf(s.id) } : s)));
    api(`/api/groups/${groupId}/order`, { method: "PUT", body: { ids }, confirm: false }).catch(() => qc.invalidateQueries({ queryKey: ["servers"] }));
  };
  const orderGroups = (ids: number[]) => {
    qc.setQueryData<Group[]>(["groups"], (old) => old && [...old].sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id)).map((g) => ({ ...g, sort_order: ids.indexOf(g.id) })));
    api("/api/groups/order", { method: "PUT", body: { ids }, confirm: false }).catch(() => qc.invalidateQueries({ queryKey: ["groups"] }));
  };

  const needle = q.trim().toLowerCase();
  const sections = useMemo(() => groups.map((g) => {
    const all = (servers ?? []).filter((s) => s.group_id === g.id).sort(byOrder);
    const groupHit = !!needle && g.name.toLowerCase().includes(needle);
    const shown = !needle || groupHit ? all : all.filter((s) => `${s.name} ${s.host}`.toLowerCase().includes(needle));
    return { g, all, shown, visible: !needle || groupHit || shown.length > 0 };
  }), [groups, servers, needle]);
  if (isLoading) return <Spinner />;
  const visible = sections.filter((x) => x.visible);
  const allOpen = visible.length > 0 && visible.every((x) => open.has(x.g.id));

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2">
        <h1 className="text-2xl font-semibold">Servers & groups</h1>
        {admin && <div className="ml-auto flex gap-2"><button className="btn" onClick={() => setEditG("new")}><FolderPlus size={15} />New group</button><button className="btn-primary" disabled={!groups.length} title={!groups.length ? "Create a group first" : undefined} onClick={() => { setNewIn(null); setEditS("new"); }}><Plus size={15} />Add server</button></div>}
      </div>

      <div className="card">
        <div className="px-4 py-3 border-b border-line flex items-center gap-2">
          <span className="font-semibold">Groups</span>
          <span className="text-xs text-muted">{groups.length} group{groups.length === 1 ? "" : "s"} · {servers?.length ?? 0} server{servers?.length === 1 ? "" : "s"}{admin ? " · drag a server or use the arrows to arrange" : ""}</span>
          <div className="ml-auto flex items-center gap-2">
            {visible.length > 0 && <button className="btn text-xs" onClick={() => saveOpen(allOpen ? new Set() : new Set(visible.map((x) => x.g.id)))}>{allOpen ? "Collapse all" : "Expand all"}</button>}
            <input className="input py-1.5 w-56" placeholder="Find a server by name or host…" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
        </div>
        {!groups.length ? <Empty title="No groups yet">Create a group first — servers are added inside a group.</Empty>
          : !visible.length ? <Empty title="Nothing matches" /> : (
          <div className="divide-y divide-line">
            {visible.map(({ g, all, shown }) => {
              const isOpen = open.has(g.id) || !!needle;
              const online = all.filter((s) => (live[s.id] ?? s.live)?.online).length;
              const gIds = groups.map((x) => x.id);
              const gIdx = gIds.indexOf(g.id);
              return (
                <div key={g.id}>
                  <div className="flex items-center gap-2 px-4 py-2.5 hover:bg-panel2/60 cursor-pointer select-none" onClick={() => toggle(g.id)}>
                    <ChevronRight size={16} className={clsx("text-muted transition-transform shrink-0", isOpen && "rotate-90")} />
                    <span className="h-2.5 w-2.5 rounded-sm shrink-0" style={{ background: g.color }} />
                    <span className="font-medium">{g.name}</span>
                    <span className="text-xs text-muted truncate">{g.description}</span>
                    <span className="ml-auto text-xs text-muted whitespace-nowrap tabular-nums">
                      {all.length} server{all.length === 1 ? "" : "s"}{all.length > 0 && <> · <span className={online === all.length ? "text-good" : "text-serious"}>{online} online</span></>}
                    </span>
                    {admin && <div className="flex items-center gap-1 ml-2" onClick={(e) => e.stopPropagation()}>
                      <button className="btn text-xs px-1.5" title="Move group up" disabled={gIdx <= 0 || !!needle} onClick={() => orderGroups(moved(gIds, gIdx, gIdx - 1))}><ChevronUp size={12} /></button>
                      <button className="btn text-xs px-1.5" title="Move group down" disabled={gIdx >= gIds.length - 1 || !!needle} onClick={() => orderGroups(moved(gIds, gIdx, gIdx + 1))}><ChevronDown size={12} /></button>
                      <button className="btn text-xs" title={`Add a server to ${g.name}`} onClick={() => { setNewIn(g.id); setEditS("new"); }}><Plus size={12} /></button>
                      <button className="btn text-xs" title="Edit group" onClick={() => setEditG(g)}><Pencil size={12} /></button>
                      <button className="btn-danger text-xs" title="Delete group" onClick={() => setDelG(g)}><Trash2 size={12} /></button>
                    </div>}
                  </div>
                  {isOpen && (
                    <div className="bg-panel2/30 border-t border-line">
                      {!shown.length ? <div className="px-11 py-3 text-sm text-muted">No servers in this group yet.{admin && <> <button className="text-accent hover:underline" onClick={() => { setNewIn(g.id); setEditS("new"); }}>Add one</button></>}</div> : (
                        <div className="overflow-x-auto"><table className="w-full"><thead><tr>
                          {[admin && !needle ? "Order" : "", "Name", "Address", "Login", "Watching", "Status", "CPU", "RAM", "Disk", "Last data", ""].map((h, i) => <th key={i} className={clsx("th", i === 0 && "w-20 pl-6")}>{h}</th>)}
                        </tr></thead><tbody>
                          {shown.map((s, i) => {
                            const l = live[s.id] ?? s.live; const I = AuthIcon[s.auth_type];
                            const ids = all.map((x) => x.id);
                            const canOrder = admin && !needle;
                            return (
                              <tr key={s.id} className={clsx("hover:bg-panel2/60", drag?.id === s.id && "opacity-40")}
                                draggable={canOrder} onDragStart={() => setDrag({ group: g.id, id: s.id })} onDragEnd={() => setDrag(null)}
                                onDragOver={(e) => { if (drag?.group === g.id) e.preventDefault(); }}
                                onDrop={(e) => { e.preventDefault(); if (drag?.group === g.id && drag.id !== s.id) orderServers(g.id, moved(ids, ids.indexOf(drag.id), i)); setDrag(null); }}>
                                <td className="td pl-6 whitespace-nowrap">{canOrder && <span className="inline-flex items-center gap-0.5 text-muted">
                                  <GripVertical size={14} className="cursor-grab" />
                                  <button className="hover:text-ink disabled:opacity-30" title="Move up" disabled={i === 0} onClick={() => orderServers(g.id, moved(ids, i, i - 1))}><ChevronUp size={14} /></button>
                                  <button className="hover:text-ink disabled:opacity-30" title="Move down" disabled={i === ids.length - 1} onClick={() => orderServers(g.id, moved(ids, i, i + 1))}><ChevronDown size={14} /></button>
                                </span>}</td>
                                <td className="td whitespace-nowrap"><Link className="font-medium hover:text-accent" to={`/servers/${s.id}`}>{s.name}</Link>{!s.enabled && <span className="ml-2 text-[10px] text-muted">(paused)</span>}</td>
                                <td className="td font-mono text-xs">{s.host}:{s.port}</td>
                                <td className="td text-xs"><span className="inline-flex items-center gap-1"><I size={12} />{s.username}</span><div className="text-muted">{privilegeLabel(s.sudo_mode)}</div></td>
                                <td className="td text-xs text-muted">{[s.monitor_pm2 && "PM2", s.monitor_tmux && "tmux", s.monitor_systemd && "systemd"].filter(Boolean).join(", ") || "resources only"}</td>
                                <td className="td"><StatusBadge status={l?.status ?? s.status} /></td>
                                <td className="td tabular-nums">{pct(l?.online ? l.cpu : null)}</td><td className="td tabular-nums">{pct(l?.online ? l.ram : null)}</td><td className="td tabular-nums">{pct(l?.online ? l.disk : null)}</td>
                                <td className="td text-xs text-muted">{l?.online ? "live" : ago(s.last_seen)}</td>
                                <td className="td text-right whitespace-nowrap">{admin && <><button className="btn text-xs mr-1" onClick={() => setEditS(s)}><Pencil size={12} /></button><button className="btn-danger text-xs" onClick={() => setDelS(s)}><Trash2 size={12} /></button></>}</td>
                              </tr>);
                          })}
                        </tbody></table></div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {editS && <ServerForm server={editS === "new" ? null : editS} defaultGroupId={editS === "new" ? newIn : undefined} onClose={() => setEditS(null)} />}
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
