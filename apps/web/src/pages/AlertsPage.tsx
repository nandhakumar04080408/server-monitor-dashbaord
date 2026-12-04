import { useEffect, useState } from "react";
import { useQuery, useMutation, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { BellRing, CheckCheck, X } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import type { Alert, Paged } from "../lib/types";
import { Segmented, Spinner, Empty } from "../components/ui";
import { AlertRow, AlertDetail, CATEGORIES } from "../components/alerts";
import { Pager } from "../components/Pager";

type St = "active" | "open" | "acknowledged" | "resolved" | "dismissed" | "all";

/** Alert history: the same alerts table as the top bar, side pane and Overview — only the filter differs. */
export default function AlertsPage() {
  const [sp, setSp] = useSearchParams();
  const [status, setStatus] = useState<St>(sp.get("status") === "open" ? "active" : (sp.get("status") as St) ?? "active");
  const [cat, setCat] = useState("all");
  const [sev, setSev] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  const processId = sp.get("processId"), serverId = sp.get("serverId"), serviceId = sp.get("serviceId");
  useEffect(() => setPage(1), [status, cat, sev, processId, serverId, serviceId]);
  const qs = new URLSearchParams({ status, page: String(page), pageSize: "10" });
  if (cat !== "all") qs.set("category", cat);
  if (sev) qs.set("severity", sev);
  if (processId) qs.set("processId", processId);
  if (serverId) qs.set("serverId", serverId);
  if (serviceId) qs.set("serviceId", serviceId);
  const qc = useQueryClient();
  const { data, isLoading } = useQuery<Paged<Alert>>({ queryKey: ["alerts", "page", qs.toString()], queryFn: () => api(`/api/alerts?${qs}`), refetchInterval: 30000, placeholderData: keepPreviousData });
  const { data: counts } = useQuery<{ byCategory: { category: string; n: number }[]; byStatus: { status: string; n: number }[] }>({
    queryKey: ["alerts", "counts", status], queryFn: () => api(`/api/alerts/counts?status=${status}`), refetchInterval: 30000,
  });
  const ack = useMutation({ mutationFn: (id: number) => api(`/api/alerts/${id}/ack`, { body: {} }), onSuccess: () => qc.invalidateQueries({ queryKey: ["alerts"] }) });
  const ackAll = useMutation({ mutationFn: () => api(`/api/alerts/ack-all`, { body: {} }), onSuccess: () => qc.invalidateQueries({ queryKey: ["alerts"] }) });
  const byStatus = Object.fromEntries((counts?.byStatus ?? []).map((x) => [x.status, x.n]));
  const byCat = Object.fromEntries((counts?.byCategory ?? []).map((x) => [x.category, x.n]));
  const n = (k: string) => byStatus[k] ?? 0;
  const scoped = processId || serverId || serviceId;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-2">
        <div><h1 className="text-2xl font-semibold">Alerts</h1><p className="text-sm text-muted">Every stop, crash, restart, limit crossing and API problem — with the logs captured at that moment. Active = not acknowledged yet; acknowledging moves an alert to the Acknowledged tab (it comes back if the problem happens again).</p></div>
        {isAdmin() && n("open") > 0 && <button className="btn ml-auto" onClick={() => ackAll.mutate()}><CheckCheck size={14} />Acknowledge all new ({n("open")})</button>}
      </div>
      <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
        {Object.entries(CATEGORIES).map(([k, c]) => (
          <button key={k} onClick={() => setCat(cat === k ? "all" : k)} className={`card p-3 text-left hover:border-accent/60 ${cat === k ? "border-accent" : ""}`}>
            <div className="flex items-center gap-1.5 text-xs text-muted"><c.Icon size={13} />{c.label}</div>
            <div className="text-xl font-semibold mt-1">{byCat[k] ?? 0}</div><div className="text-[11px] text-muted">{c.plain}</div>
          </button>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Segmented value={status} onChange={(v) => { setStatus(v); setSp((p) => { p.set("status", v); return p; }, { replace: true }); }} options={[
          { id: "active", label: `Active (${n("open")})` },
          { id: "acknowledged", label: `Acknowledged (${n("acknowledged")})` }, { id: "resolved", label: `Resolved (${n("resolved")})` },
          { id: "dismissed", label: `Dismissed (${n("dismissed")})` }, { id: "all", label: "All" },
        ]} />
        <select className="input py-1.5 w-auto" value={sev} onChange={(e) => setSev(e.target.value)}>
          <option value="">Any severity</option><option value="critical">Critical</option><option value="warning">Warning</option><option value="info">Info</option>
        </select>
        {scoped && <button className="btn text-xs" onClick={() => setSp(new URLSearchParams({ status }), { replace: true })}><X size={12} />Only one {processId ? "process" : serverId ? "server" : "API"} — show all</button>}
      </div>
      <div className="card overflow-hidden">
        {isLoading ? <Spinner /> : !data?.rows.length ? <Empty icon={BellRing} title="Nothing here" /> : <div className="grid lg:grid-cols-2">{data.rows.map((a) => <AlertRow key={a.id} a={a} onOpen={() => setOpen(a.id)} onAck={isAdmin() ? () => ack.mutate(a.id) : undefined} />)}</div>}
        <Pager page={data?.page ?? 1} total={data?.total ?? 0} onPage={setPage} noun="alerts" />
      </div>
      {open && <AlertDetail id={open} onClose={() => setOpen(null)} />}
    </div>
  );
}
