import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import clsx from "clsx";
import { BellRing, Check, CheckCheck, X, Square, XOctagon, RotateCcw, Gauge, Globe, WifiOff, FileText, Ban, ExternalLink, Cloud } from "lucide-react";
import { api } from "../lib/api";
import type { Alert, Paged } from "../lib/types";
import { Pager } from "./Pager";
import { ago, dateTime } from "../lib/format";
import { Modal, Severity, SEV_COLOR, Empty, Segmented } from "./ui";

export const CATEGORIES: Record<string, { label: string; Icon: any; plain: string }> = {
  stopped: { label: "Stopped", Icon: Square, plain: "A process stopped or disappeared" },
  failed: { label: "Failed", Icon: XOctagon, plain: "A process crashed / errored" },
  restarted: { label: "Restarted", Icon: RotateCcw, plain: "A process restarted by itself" },
  metric: { label: "CPU / RAM / Disk", Icon: Gauge, plain: "Resource usage crossed your limit" },
  requests: { label: "Failed requests", Icon: Globe, plain: "API errors or slow responses" },
  offline: { label: "Offline", Icon: WifiOff, plain: "Server not reachable" },
  cost: { label: "Cloud cost", Icon: Cloud, plain: "Azure cost over the monthly budget" },
};

/** The one source of "active alerts" (not acknowledged yet — acknowledging clears them) — top bar, side pane, Overview, server cards all read this. */
export function useActiveAlerts() {
  return useQuery<Alert[]>({ queryKey: ["alerts", "active"], queryFn: () => api("/api/alerts?status=active&limit=500"), refetchInterval: 30000 });
}
export const STATUS_LABEL: Record<string, string> = { open: "Active", acknowledged: "Acknowledged", resolved: "Resolved", dismissed: "Dismissed" };

/** Server-side paged alert list with its actions (Overview "Active alerts" modal, server tab, …). */
export function AlertList({ query, empty = "No alerts" }: { query: string; empty?: string }) {
  const [page, setPage] = useState(1);
  const qc = useQueryClient();
  const { data } = useQuery<Paged<Alert>>({ queryKey: ["alerts", "list", query, page], queryFn: () => api(`/api/alerts?${query}&page=${page}&pageSize=10`), refetchInterval: 30000 });
  const [open, setOpen] = useState<number | null>(null);
  const ack = useMutation({ mutationFn: (id: number) => api(`/api/alerts/${id}/ack`, { body: {} }), onSuccess: () => qc.invalidateQueries({ queryKey: ["alerts"] }) });
  return (
    <div>
      {!data?.rows.length ? <Empty icon={CheckCheck} title={empty} /> : data.rows.map((a) => <AlertRow key={a.id} a={a} onOpen={() => setOpen(a.id)} onAck={() => ack.mutate(a.id)} />)}
      <Pager page={data?.page ?? 1} total={data?.total ?? 0} onPage={setPage} noun="alerts" />
      {open && <AlertDetail id={open} onClose={() => setOpen(null)} />}
    </div>
  );
}

/** Right-hand pane: always-visible live alert feed grouped by category. */
export function AlertsPane({ onClose }: { onClose: () => void }) {
  const [tab, setTab] = useState<"active" | "history">("active");
  const { data: activeAlerts = [] } = useActiveAlerts();
  const { data: historyAlerts = [] } = useQuery<Alert[]>({
    queryKey: ["alerts", "pane-history"],
    queryFn: () => api("/api/alerts?status=all&limit=100"),
    enabled: tab === "history",
    refetchInterval: 30000,
  });
  const alerts = tab === "active" ? activeAlerts : historyAlerts;
  const qc = useQueryClient();
  const [cat, setCat] = useState<string>("all");
  const [open, setOpen] = useState<Alert | null>(null);
  const ack = useMutation({ mutationFn: (id: number) => api(`/api/alerts/${id}/ack`, { body: {} }), onSuccess: () => qc.invalidateQueries({ queryKey: ["alerts"] }) });
  const ackAll = useMutation({ mutationFn: () => api(`/api/alerts/ack-all`, { body: {} }), onSuccess: () => qc.invalidateQueries({ queryKey: ["alerts"] }) });
  const counts = Object.fromEntries(Object.keys(CATEGORIES).map((c) => [c, alerts.filter((a) => a.category === c).length]));
  const list = alerts.filter((a) => cat === "all" || a.category === cat);
  const activeCount = activeAlerts.length;
  const openCount = activeCount;

  return (
    <aside className="w-[360px] shrink-0 border-l border-line bg-panel flex flex-col h-full">
      <div className="px-4 py-3 border-b border-line flex items-center gap-2">
        <BellRing size={16} className={activeCount ? "text-crit" : "text-muted"} />
        <div className="font-semibold">Alerts</div>
        <div className="ml-auto flex gap-1">
          {tab === "active" && openCount > 0 && <button className="btn text-xs px-2 py-1" onClick={() => ackAll.mutate()} title="Mark all as seen"><CheckCheck size={13} /> Ack all</button>}
          <button className="text-muted hover:text-ink p-1" onClick={onClose}><X size={16} /></button>
        </div>
      </div>
      <div className="px-3 py-2 border-b border-line flex items-center justify-between gap-2">
        <Segmented
          value={tab}
          onChange={(v) => setTab(v as "active" | "history")}
          options={[
            { id: "active", label: `Active${activeCount ? ` (${activeCount})` : ""}` },
            { id: "history", label: "History" },
          ]}
        />
        <span className="text-[11px] text-muted">{tab === "active" ? (activeCount ? `${activeCount} open` : "all quiet") : `${alerts.length} recent`}</span>
      </div>
      <div className="px-3 py-2 flex flex-wrap gap-1 border-b border-line">
        <Chip active={cat === "all"} onClick={() => setCat("all")} label="All" count={alerts.length} />
        {Object.entries(CATEGORIES).map(([k, c]) => <Chip key={k} active={cat === k} onClick={() => setCat(k)} label={c.label} count={counts[k]} Icon={c.Icon} />)}
      </div>
      <div className="flex-1 overflow-y-auto">
        {!list.length && (
          <Empty icon={CheckCheck} title={tab === "active" ? "No active alerts" : "No alert history yet"}>
            {tab === "active"
              ? "When something stops, fails, restarts or crosses a limit it shows up here instantly. Resolved & acknowledged alerts stay in History."
              : "Past alerts (including resolved and acknowledged ones) will be listed here."}
          </Empty>
        )}
        {list.map((a) => <AlertRow key={a.id} a={a} onOpen={() => setOpen(a)} onAck={a.status === "open" ? () => ack.mutate(a.id) : undefined} />)}
      </div>
      <Link to="/alerts" className="px-4 py-2 text-xs text-accent border-t border-line hover:underline">Full alert history →</Link>
      {open && <AlertDetail id={open.id} onClose={() => setOpen(null)} />}
    </aside>
  );
}

function Chip({ active, onClick, label, count, Icon }: { active: boolean; onClick: () => void; label: string; count?: number; Icon?: any }) {
  return (
    <button onClick={onClick} className={clsx("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] border", active ? "border-accent bg-accent/10 text-ink" : "border-line text-muted hover:text-ink")}>
      {Icon && <Icon size={11} />}{label}{count ? <span className="ml-0.5 rounded-full bg-crit text-white px-1.5 text-[10px] leading-4">{count}</span> : null}
    </button>
  );
}

/** Where an alert leads: the process behind it (on the server it runs on), else the server (an API's web server), cost → Cloud cost.
 *  `serverOnly`: also for an alert about a server alone (CPU, offline…) — the pop-up; the pane opens those alerts' details instead. */
export function alertTarget(a: Alert, serverOnly = true): string | null {
  if (a.process_id && (a.process_server_id ?? a.server_id)) return `/servers/${a.process_server_id ?? a.server_id}/processes/${a.process_id}?alertId=${a.id}${a.category === "requests" ? "&filter=failed" : ""}`;
  if (a.category === "cost") return "/cloud-cost";
  if (a.server_id && (a.service_id || serverOnly)) return `/servers/${a.server_id}?alertId=${a.id}`;
  return null;
}

export function AlertRow({ a, onOpen, onAck }: { a: Alert; onOpen: () => void; onAck?: () => void }) {
  const C = CATEGORIES[a.category] ?? CATEGORIES.metric;
  const nav = useNavigate();
  const handleClick = () => { const to = alertTarget(a, false); if (to) nav(to); else onOpen(); };
  return (
    <div onClick={handleClick} className={clsx("px-4 py-3 border-b border-line/60 cursor-pointer hover:bg-panel2 border-l-[3px]", a.status !== "open" && "opacity-70")}
      style={{ borderLeftColor: a.status === "resolved" || a.status === "dismissed" ? "transparent" : SEV_COLOR[a.severity] }}>
      <div className="flex items-center gap-2 mb-0.5">
        <C.Icon size={13} className="text-muted" />
        <Severity s={a.severity} />
        {a.occurrences > 1 && <span className="text-[10px] rounded bg-panel2 px-1.5 text-muted">×{a.occurrences}</span>}
        <span className="ml-auto text-[11px] text-muted" title={dateTime(a.updated_at)}>{ago(a.updated_at)}</span>
      </div>
      <div className="text-sm font-medium leading-snug">{a.title}</div>
      <div className="text-xs text-muted line-clamp-2 mt-0.5">{a.message}</div>
      <div className="text-[11px] text-muted mt-0.5 truncate">{[a.server_name, a.process_name ?? a.service_name].filter(Boolean).join(" · ")}{a.rule_name ? ` · rule: ${a.rule_name}` : ""}</div>
      <div className="flex items-center gap-2 mt-1.5 text-[11px]">
        {a.status === "open" && onAck && <button className="text-accent hover:underline inline-flex items-center gap-1" onClick={(e) => { e.stopPropagation(); onAck(); }}><Check size={11} />Acknowledge</button>}
        {a.status === "acknowledged" && <span className="text-muted">Seen by {a.acked_by}</span>}
        {a.status === "resolved" && <span className="text-good">Resolved {ago(a.resolved_at)}</span>}
        {a.status === "dismissed" && <span className="text-muted">Dismissed {ago(a.resolved_at)}{a.acked_by ? ` by ${a.acked_by}` : ""}</span>}
        <span className="ml-auto text-muted">{dateTime(a.created_at)}</span>
        {a.snapshot?.logs && <span className="text-muted inline-flex items-center gap-1"><FileText size={11} />logs captured</span>}
      </div>
    </div>
  );
}

export function AlertDetail({ id, onClose }: { id: number; onClose: () => void }) {
  const qc = useQueryClient();
  const { data: a } = useQuery<Alert>({ queryKey: ["alerts", "one", id], queryFn: () => api(`/api/alerts/${id}`) });
  const act = useMutation({ mutationFn: (what: string) => api(`/api/alerts/${id}/${what}`, { body: {} }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["alerts"] }); } });
  if (!a) return null;
  const snap = a.snapshot ?? {};
  const lk = snap.lastKnown ?? {};
  return (
    <Modal wide title={<span className="flex items-center gap-2"><Severity s={a.severity} /> {a.title}</span>} onClose={onClose}
      footer={<>
        {a.status === "open" && <button className="btn" onClick={() => act.mutate("ack")}><Check size={14} />Acknowledge</button>}
        {(a.status === "open" || a.status === "acknowledged") && <>
          <button className="btn" onClick={() => act.mutate("dismiss")} title="Not a real problem: remove from the active list, keep in history"><Ban size={14} />Dismiss</button>
          <button className="btn-primary" onClick={() => act.mutate("resolve")}><CheckCheck size={14} />Mark resolved</button>
        </>}
      </>}>
      <p className="text-sm leading-relaxed">{a.message}</p>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-4 text-sm">
        <Info k="Server" v={a.server_id ? <Link className="text-accent" to={`/servers/${a.server_id}`} onClick={onClose}>{a.server_name}</Link> : "—"} />
        <Info k={a.service_id ? "API" : a.process_kind === "systemd" ? "Service" : "Process"} v={a.service_id ? <Link className="text-accent inline-flex items-center gap-1" to={alertTarget(a) ?? `/api-viz/${a.service_id}`} onClick={onClose} title={a.process_name ? `Open ${a.process_name}, the process that serves this API` : "Open the server this API is logged on"}>{a.service_name}<ExternalLink size={11} /></Link>
          : a.process_id && a.server_id ? <Link className="text-accent inline-flex items-center gap-1" to={`/servers/${a.process_server_id ?? a.server_id}/processes/${a.process_id}?alertId=${a.id}`} onClick={onClose}>{a.process_name}{a.process_kind ? ` (${a.process_kind})` : ""}<ExternalLink size={11} /></Link> : "—"} />
        <Info k="Triggered" v={dateTime(a.created_at)} />
        <Info k="Status" v={`${STATUS_LABEL[a.status] ?? a.status}${a.occurrences > 1 ? ` · happened ${a.occurrences}×` : ""}`} />
        <Info k="Category" v={CATEGORIES[a.category]?.label ?? a.category} />
        <Info k="Last update" v={dateTime(a.updated_at)} />
        {a.resolved_at && <Info k={a.status === "dismissed" ? "Dismissed" : "Resolved"} v={dateTime(a.resolved_at)} />}
        {a.acked_by && <Info k="By" v={a.acked_by} />}
      </div>
      {a.rule_name && <div className="mt-3 text-xs rounded-lg bg-panel2 px-3 py-2"><span className="text-muted">Rule:</span> <b>{a.rule_name}</b>{a.rule_description ? <span className="text-muted"> — {a.rule_description}</span> : null}</div>}
      {a.snapshot && (
        <div className="mt-5">
          <div className="text-sm font-semibold mb-1">What was captured at that moment</div>
          <div className="text-xs text-muted mb-2">Captured {dateTime(snap.capturedAt)} — the last state and log lines right before the event.</div>
          {snap.kind === "pm2" && (
            <div className="grid grid-cols-2 md:grid-cols-5 gap-2 text-xs mb-3">
              <Info k="Last status" v={lk.status} /><Info k="Restarts" v={lk.restarts} /><Info k="Exit code" v={lk.exit_code ?? "—"} />
              <Info k="CPU" v={`${lk.cpu ?? 0}%`} /><Info k="Memory" v={`${((lk.memory ?? 0) / 1048576).toFixed(0)} MB`} />
            </div>
          )}
          {snap.processes?.length > 0 && (
            <div className="text-xs mb-3"><span className="text-muted">Processes in the pane: </span>{snap.processes.map((p: any) => `${p.comm} (pid ${p.pid}, ${p.cpu}% CPU)`).join(", ")}</div>
          )}
          <pre ref={(el) => { if (el) el.scrollTop = el.scrollHeight; }} className="bg-black/80 text-[#d4d4d4] rounded-lg p-3 text-[11px] leading-relaxed font-mono max-h-[420px] overflow-auto whitespace-pre-wrap">{snap.logs || snap.error || "(no logs)"}</pre>
        </div>
      )}
    </Modal>
  );
}
const Info = ({ k, v }: { k: string; v: any }) => <div><div className="text-[11px] text-muted">{k}</div><div className="font-medium truncate">{v ?? "—"}</div></div>;

export { LogViewer } from "./logs";
