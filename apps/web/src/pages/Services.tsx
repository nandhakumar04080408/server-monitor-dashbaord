import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Plus, Pencil, Trash2, Activity, FolderPlus, LineChart, Columns2, Boxes, TerminalSquare, AlertTriangle, Gauge } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import type { OmnService, Product } from "../lib/types";
import { Spinner, Empty, Modal, StatusBadge, ProcStatus } from "../components/ui";
import { ServiceForm, ProductForm } from "../components/forms";
import { SERVICE_ICONS, omnStatus, useOmnSummary } from "./Overview";
import { num } from "../lib/format";
import { Pager, usePaged } from "../components/Pager";
import { LogTypeBadge } from "../components/LogSearch";

/** API Visualization: products (like server groups) holding the APIs to watch. */
export default function ApiVizPage() {
  const qc = useQueryClient();
  const { data: apis, isLoading } = useQuery<OmnService[]>({ queryKey: ["omn-services"], queryFn: () => api("/api/omn-services") });
  const { data: products = [] } = useQuery<Product[]>({ queryKey: ["products"], queryFn: () => api("/api/products") });
  const { data: summary = [] } = useOmnSummary();
  const [edit, setEdit] = useState<{ svc: OmnService | null; productId?: number | null } | null>(null);
  const [editP, setEditP] = useState<Product | null | "new">(null);
  const [del, setDel] = useState<OmnService | null>(null);
  const [delP, setDelP] = useState<Product | null>(null);
  // one click: the API leaves the list at once; the server removes its stored data in the background
  const rm = useMutation({ mutationFn: (id: number) => api(`/api/omn-services/${id}`, { method: "DELETE", confirm: false }),
    onMutate: (id) => { setDel(null); qc.setQueriesData({ queryKey: ["omn-services"] }, (old: any) => Array.isArray(old) ? old.filter((x: any) => x.id !== id) : old); },
    onSettled: () => qc.invalidateQueries() });
  const rmP = useMutation({ mutationFn: (id: number) => api(`/api/products/${id}`, { method: "DELETE", confirm: false }), onSuccess: () => { qc.invalidateQueries(); setDelP(null); } });
  if (isLoading) return <Spinner />;

  const sections: { product: Product | null; list: OmnService[] }[] = [
    ...products.map((p) => ({ product: p, list: (apis ?? []).filter((a) => a.product_id === p.id) })),
    { product: null, list: (apis ?? []).filter((a) => !a.product_id || !products.some((p) => p.id === a.product_id)) },
  ].filter((s) => s.product || s.list.length);

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2">
        <h1 className="text-2xl font-semibold">API Visualization</h1>
        <Link to="/api-viz/rate-limits" className="btn ml-auto"><Gauge size={15} />Rate limits</Link>
        {isAdmin() && <div className="flex gap-2">
          <button className="btn" onClick={() => setEditP("new")}><FolderPlus size={15} />New product</button>
          <button className="btn-primary" onClick={() => setEdit({ svc: null })}><Plus size={15} />Add API</button>
        </div>}
      </div>

      {!sections.length && <div className="card"><Empty icon={Activity} title="No products or APIs yet">Create a product, then add its APIs.</Empty></div>}

      {sections.map(({ product, list }) => (
        <div key={product?.id ?? "none"} className="card">
          <div className="px-4 py-3 border-b border-line flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-sm" style={{ background: product?.color ?? "#9c9c9c" }} />
            <span className="font-semibold">{product?.name ?? "No product"}</span>
            {product?.description && <span className="text-xs text-muted">{product.description}</span>}
            <span className="text-xs text-muted">· {list.length} API{list.length === 1 ? "" : "s"}</span>
            {isAdmin() && product && <div className="ml-auto flex gap-1">
              <button className="btn text-xs" onClick={() => setEdit({ svc: null, productId: product.id })}><Plus size={12} />Add API</button>
              <button className="btn text-xs" onClick={() => setEditP(product)}><Pencil size={12} /></button>
              <button className="btn-danger text-xs" onClick={() => setDelP(product)}><Trash2 size={12} /></button>
            </div>}
          </div>
          <ApiTable list={list} summary={summary} onEdit={(svc) => setEdit({ svc })} onDelete={setDel} />
        </div>
      ))}

      {edit && <ServiceForm service={edit.svc} defaultProductId={edit.productId} onClose={() => setEdit(null)} />}
      {editP && <ProductForm product={editP === "new" ? null : editP} onClose={() => setEditP(null)} />}
      {del && <Modal title={`Delete ${del.name}?`} onClose={() => setDel(null)} footer={<><button className="btn" onClick={() => setDel(null)}>Cancel</button><button className="btn-danger" onClick={() => rm.mutate(del.id)}>Delete</button></>}><p className="text-sm">Its statistics and failed-call history are removed too.</p></Modal>}
      {delP && <Modal title={`Delete product ${delP.name}?`} onClose={() => setDelP(null)} footer={<><button className="btn" onClick={() => setDelP(null)}>Cancel</button><button className="btn-danger" onClick={() => rmP.mutate(delP.id)}>Delete product</button></>}><p className="text-sm">Its APIs are kept, under "No product".</p></Modal>}
    </div>
  );
}

function ApiTable({ list, summary, onEdit, onDelete }: { list: OmnService[]; summary: any[]; onEdit: (s: OmnService) => void; onDelete: (s: OmnService) => void }) {
  const pg = usePaged(list);
  if (!list.length) return <div className="text-sm text-muted px-4 py-4">No APIs in this product.</div>;
  return <>
    <div className="overflow-x-auto"><table className="w-full">
      <thead><tr>{["API", "Server", "Logs / endpoints", "Runs on", "Status", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
      <tbody>{pg.rows.map((s) => {
        const I = SERVICE_ICONS[s.icon] ?? Activity;
        const sum = summary.find((x) => x.id === s.id);
        const PI = s.process_kind === "tmux" ? TerminalSquare : Boxes;
        const catchAll = ["^/", "^/.*", ".*"].includes(s.path_regex) && !s.vhost;
        return (
          <tr key={s.id} className="hover:bg-panel2/60">
            <td className="td"><Link to={`/api-viz/${s.id}`} className="inline-flex items-center gap-2 font-medium hover:text-accent"><I size={15} />{s.name}</Link></td>
            <td className="td">{s.server_id ? <Link className="hover:text-accent" to={`/servers/${s.server_id}`}>{s.server_name}</Link> : "—"}</td>
            <td className="td text-xs max-w-[320px]">
              {(s.log_files ?? []).map((f) => <div key={f.path} className="flex items-center gap-1 truncate" title={f.path}><LogTypeBadge type={f.type} /><span className="font-mono truncate">{f.path}</span></div>)}
              <div className="text-muted mt-0.5"><code>{s.path_regex}</code>{s.vhost && <> · host <code>{s.vhost}</code></>}</div>
              {catchAll && !!s.shares_log && <div className="text-serious inline-flex items-center gap-1 mt-0.5" title="Several APIs read this access log: set an endpoint prefix so each counts only its own requests"><AlertTriangle size={11} />shares its log — counts every request</div>}
            </td>
            <td className="td text-xs">{s.process_name ? <span className="inline-flex items-center gap-1.5"><PI size={13} />{s.process_name}{s.process_server_id && s.process_server_id !== s.server_id && <span className="text-muted">on {s.process_server_name}</span>}{s.process_space === "sudo" && <span className="text-[10px] rounded bg-serious/15 text-serious px-1">sudo</span>}<ProcStatus status={s.process_status ?? "unknown"} /></span> : <span className="text-muted">not mapped</span>}</td>
            <td className="td">{sum ? <StatusBadge status={omnStatus(sum)} /> : null}</td>
            <td className="td text-right whitespace-nowrap">
              <Link className="btn text-xs mr-1" to={`/api-viz/${s.id}`}><LineChart size={12} />Visualize</Link>
              <Link className="btn text-xs mr-1" to={`/api-viz/${s.id}/compare`}><Columns2 size={12} />Compare logs</Link>
              {isAdmin() && <><button className="btn text-xs mr-1" onClick={() => onEdit(s)}><Pencil size={12} /></button><button className="btn-danger text-xs" onClick={() => onDelete(s)}><Trash2 size={12} /></button></>}
            </td>
          </tr>
        );
      })}</tbody>
    </table></div>
    <Pager page={pg.page} total={pg.total} onPage={pg.setPage} noun="APIs" />
  </>;
}
