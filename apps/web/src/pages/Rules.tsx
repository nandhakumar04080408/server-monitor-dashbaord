import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Plus, Pencil, Trash2, Smartphone, Lock, BellRing, Search } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import type { Rule } from "../lib/types";
import { Spinner, Severity, Toggle, Segmented, Empty } from "../components/ui";
import { RuleForm, METRICS, CAT_LABEL } from "../components/forms";
import { Pager, usePaged } from "../components/Pager";

const OPS: Record<string, string> = { ">": ">", ">=": "≥", "<": "<", "<=": "≤", "==": "=" };

export default function RulesPage() {
  const qc = useQueryClient();
  const { data = [], isLoading } = useQuery<Rule[]>({ queryKey: ["rules"], queryFn: () => api("/api/rules") });
  const [edit, setEdit] = useState<Rule | null | "new">(null);
  const [kind, setKind] = useState<"all" | "custom" | "system">("all");
  const [cat, setCat] = useState("all");
  const [q, setQ] = useState("");
  const save = useMutation({
    mutationFn: (r: Rule) => api(`/api/rules/${r.id}`, { method: "PUT", body: { ...r, description: r.description ?? "", endpoint: r.endpoint ?? "" } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["rules"] }),
  });
  const rm = useMutation({ mutationFn: (id: number) => api(`/api/rules/${id}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["rules"] }) });
  const list = data.filter((r) => (kind === "all" || (kind === "system") === !!r.is_system) && (cat === "all" || METRICS[r.metric]?.cat === cat)
    && (!q || `${r.name} ${r.description ?? ""} ${r.scope_name ?? ""}`.toLowerCase().includes(q.toLowerCase())));
  const pg = usePaged(list, `${kind}${cat}${q}`);
  if (isLoading) return <Spinner />;
  const scope = (r: Rule) => r.scope_type === "global" ? "Everything" : `${({ group: "Group", server: "Server", process: "Process", service: "API" } as any)[r.scope_type] ?? r.scope_type}: ${r.scope_name ?? r.scope_id}`;
  const when = (r: Rule) => { const m = METRICS[r.metric]; return m?.hasThreshold ? `${OPS[r.operator] ?? r.operator} ${r.threshold}${m.unit}${r.duration_sec ? ` for ${r.duration_sec}s` : ""}` : r.metric === "server_offline" ? `for ${r.duration_sec}s` : "immediately"; };
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <div><h1 className="text-2xl font-semibold">Alert rules</h1><p className="text-sm text-muted">Built-in rules cover the basics; add your own for any server, group, process, API or endpoint. A more specific rule overrides the general one of the same metric.</p></div>
        {isAdmin() && <button className="btn-primary ml-auto" onClick={() => setEdit("new")}><Plus size={15} />New rule</button>}
      </div>
      <div className="card">
        <div className="px-4 py-3 border-b border-line flex flex-wrap items-center gap-2">
          <Segmented value={kind} onChange={setKind} options={[{ id: "all", label: `All (${data.length})` }, { id: "custom", label: `Custom (${data.filter((r) => !r.is_system).length})` }, { id: "system", label: "Built-in" }]} />
          <select className="input py-1.5 w-auto" value={cat} onChange={(e) => setCat(e.target.value)}>
            <option value="all">Every category</option>{Object.entries(CAT_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
          <div className="relative ml-auto"><Search size={13} className="absolute left-2.5 top-2.5 text-muted" /><input className="input pl-7 py-1.5 w-56" placeholder="Find a rule…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        </div>
        {!list.length ? <Empty title="No rules match" /> : (
          <div className="overflow-x-auto"><table className="w-full"><thead><tr>{["Rule", "Category", "Watches", "Triggers when", "Applies to", "Severity", "Active", "Push", "On", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{pg.rows.map((r) => (
              <tr key={r.id} className="hover:bg-panel2/60">
                <td className="td">
                  <div className="font-medium flex items-center gap-1.5">{r.name}{r.is_system && <span className="text-[10px] rounded bg-panel2 text-muted px-1.5 inline-flex items-center gap-0.5 whitespace-nowrap" title="Built-in rule: can be tuned or switched off, not deleted"><Lock size={9} />built-in</span>}</div>
                  {r.description && <div className="text-[11px] text-muted line-clamp-1">{r.description}</div>}
                </td>
                <td className="td text-xs text-muted">{CAT_LABEL[METRICS[r.metric]?.cat ?? "server"]}</td>
                <td className="td text-muted text-sm">{METRICS[r.metric]?.label ?? r.metric}</td><td className="td text-sm">{when(r)}</td>
                <td className="td text-muted text-sm">{scope(r)}{r.endpoint && <div className="font-mono text-[11px]">{r.endpoint}</div>}</td>
                <td className="td"><Severity s={r.severity} /></td>
                <td className="td">{r.active_alerts ? <Link to="/alerts" className="inline-flex items-center gap-1 rounded-full bg-crit text-white text-[10px] px-1.5 py-0.5"><BellRing size={10} />{r.active_alerts}</Link> : <span className="text-muted text-xs">—</span>}</td>
                <td className="td">{r.notify_push ? <Smartphone size={14} className="text-accent" /> : <span className="text-muted">—</span>}</td>
                <td className="td"><Toggle checked={r.enabled} disabled={!isAdmin()} onChange={(v) => save.mutate({ ...r, enabled: v })} /></td>
                <td className="td text-right whitespace-nowrap">{isAdmin() && <>
                  <button className="btn text-xs mr-1" onClick={() => setEdit(r)} title="Edit"><Pencil size={12} /></button>
                  {!r.is_system && <button className="btn-danger text-xs" onClick={() => rm.mutate(r.id)} title="Delete"><Trash2 size={12} /></button>}
                </>}</td>
              </tr>
            ))}</tbody></table></div>
        )}
        <Pager page={pg.page} total={pg.total} onPage={pg.setPage} noun="rules" />
      </div>
      {save.error && <div className="text-sm text-crit">{String((save.error as any).message)}</div>}
      {rm.error && <div className="text-sm text-crit">{String((rm.error as any).message)}</div>}
      {edit && <RuleForm rule={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
    </div>
  );
}
