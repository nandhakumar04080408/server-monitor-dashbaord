import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, XCircle, Upload, Loader2, KeyRound, Lock, Monitor, User, ShieldCheck, Info, AlertTriangle, ChevronDown, Check, X, Plus } from "lucide-react";
import clsx from "clsx";
import { api } from "../lib/api";
import type { Group, Server, OmnService, Rule, Product, Proc, LogFile } from "../lib/types";
import { LogTypeBadge } from "./LogSearch";
import { Modal, Field, Toggle, NumberInput, Segmented } from "./ui";
import { isCancelled } from "../lib/confirm";

function useErr() {
  const [err, setE] = useState<string | null>(null);
  // a cancelled confirmation is not an error
  const setErr = (e: unknown) => setE(e == null || isCancelled(e) ? null : typeof e === "string" ? e : String((e as any)?.message ?? e));
  return { err, setErr, box: err ? <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2 mb-3">{err}</div> : null };
}

// ============================ GROUP ============================
export function GroupForm({ group, onClose }: { group?: Group | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ name: group?.name ?? "", description: group?.description ?? "", color: group?.color ?? "#257de0" });
  const { setErr, box } = useErr();
  const m = useMutation({
    mutationFn: () => api(group ? `/api/groups/${group.id}` : "/api/groups", { method: group ? "PUT" : "POST", body: f }),
    onSuccess: () => { qc.invalidateQueries(); onClose(); },
    onError: (e: any) => setErr(e),
  });
  return (
    <Modal title={group ? "Edit group" : "New server group"} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={!f.name || m.isPending} onClick={() => m.mutate()}>Save</button></>}>
      {box}
      <div className="space-y-3">
        <Field label="Group name"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} autoFocus /></Field>
        <Field label="Description"><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        <Field label="Colour"><input type="color" className="input h-10 p-1 w-24" value={f.color} onChange={(e) => setF({ ...f, color: e.target.value })} /></Field>
      </div>
    </Modal>
  );
}

// ============================ SERVER ============================
type TestStep = { step: string; ok: boolean; detail: string; level?: "ok" | "info" | "warn" | "error" };
const STEP_ICON = { ok: [CheckCircle2, "text-good"], info: [Info, "text-accent"], warn: [AlertTriangle, "text-serious"], error: [XCircle, "text-crit"] } as const;

export function ServerForm({ server, defaultGroupId, onClose }: { server?: Server | null; defaultGroupId?: number | null; onClose: () => void }) {
  const qc = useQueryClient();
  const { data: groups = [] } = useQuery<Group[]>({ queryKey: ["groups"], queryFn: () => api("/api/groups") });
  const [f, setF] = useState({
    group_id: server?.group_id ?? defaultGroupId ?? (null as number | null),
    name: server?.name ?? "", host: server?.host ?? "", port: server?.port ?? (null as number | null), username: server?.username ?? "",
    auth_type: (server?.auth_type ?? "key") as Server["auth_type"], secret: "", passphrase: "",
    sudo_mode: (server && server.sudo_mode === "none" ? "none" : "sudo") as "none" | "sudo", sudo_password: "",
    interval_sec: server?.interval_sec ?? (null as number | null), monitor_pm2: server?.monitor_pm2 ?? true, monitor_tmux: server?.monitor_tmux ?? true,
    monitor_systemd: server?.monitor_systemd ?? true, enabled: server?.enabled ?? true, notes: server?.notes ?? "",
    show_network: server?.show_network ?? false, systemd_show_all: server?.systemd_show_all ?? true,
  });
  const set = (p: Partial<typeof f>) => setF((x) => ({ ...x, ...p }));
  const { setErr, box } = useErr();
  const [test, setTest] = useState<{ ok: boolean; steps: TestStep[] } | null>(null);

  const payload = () => {
    // an empty number field means its default (the example shown in it)
    const b: any = { ...f, port: f.port ?? 22, interval_sec: f.interval_sec ?? 5 };
    if (!b.secret) delete b.secret;
    if (!b.passphrase) delete b.passphrase;
    if (!b.sudo_password) delete b.sudo_password;
    return b;
  };
  const save = useMutation({
    mutationFn: () => api(server ? `/api/servers/${server.id}` : "/api/servers", { method: server ? "PUT" : "POST", body: payload(),
      confirm: server ? `Save changes to ${f.name}?` : `Add ${f.name} and start monitoring?` }),
    onSuccess: () => { qc.invalidateQueries(); onClose(); },
    onError: (e: any) => setErr(e),
  });
  const runTest = useMutation({
    mutationFn: () => api("/api/servers/test", { body: { ...payload(), id: server?.id }, confirm: `Test the connection to ${f.host}?` }),
    onSuccess: (r: any) => setTest(r),
    onError: (e: any) => setErr(e),
  });

  const readPem = (file: File) => file.text().then((t) => set({ secret: t }));
  const needsSecret = !server && f.auth_type !== "local" && !f.secret;
  const row = (k: keyof typeof f, label: string, disabled = false) => (
    <div className="flex items-center justify-between gap-3">
      <span className="text-sm">{label}</span>
      <Toggle checked={!!f[k]} disabled={disabled} onChange={(v) => set({ [k]: v } as any)} />
    </div>
  );

  return (
    <Modal wide title={server ? `Edit ${server.name}` : "Add a server"} onClose={onClose}
      footer={<>
        <button className="btn mr-auto" disabled={runTest.isPending || !f.host || !f.username} onClick={() => runTest.mutate()}>
          {runTest.isPending ? <Loader2 size={14} className="animate-spin" /> : <Monitor size={14} />} Test connection
        </button>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn-primary" disabled={!f.name || !f.host || !f.group_id || needsSecret || save.isPending} title={!f.group_id ? "Choose a group first" : undefined} onClick={() => save.mutate()}>{server ? "Save changes" : "Add server"}</button>
      </>}>
      {box}
      <div className="grid md:grid-cols-2 gap-4">
        <div className="space-y-3">
          <Field label="Display name"><input className="input" placeholder="e.g. Web server 1" value={f.name} onChange={(e) => set({ name: e.target.value })} autoFocus /></Field>
          <Field label="Group" hint={!groups.length ? "Create a group first (Overview → New group)" : "Every server belongs to a group"}>
            <select className={clsx("input", !f.group_id && "border-crit/60")} value={f.group_id ?? ""} onChange={(e) => set({ group_id: e.target.value ? Number(e.target.value) : null })}>
              <option value="" disabled>— Choose a group —</option>
              {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select>
          </Field>
          <div className="grid grid-cols-3 gap-2">
            <div className="col-span-2"><Field label="Hostname or IP"><input className="input font-mono" placeholder="server.example.com" value={f.host} onChange={(e) => set({ host: e.target.value })} /></Field></div>
            <Field label="SSH port"><NumberInput min={1} max={65535} placeholder="22" value={f.port} onChange={(v) => set({ port: v })} /></Field>
          </div>
          <Field label="Username"><input className="input font-mono" placeholder="e.g. ubuntu" value={f.username} onChange={(e) => set({ username: e.target.value })} /></Field>

          <div>
            <span className="label">Login with</span>
            <div className="grid grid-cols-3 gap-2">
              {([["key", "PEM key", KeyRound], ["password", "Password", Lock], ["local", "This machine", Monitor]] as const).map(([id, label, Icon]) => (
                <button key={id} type="button" onClick={() => set({ auth_type: id })}
                  className={clsx("rounded-lg border px-2 py-2 text-xs font-medium flex flex-col items-center gap-1", f.auth_type === id ? "border-accent bg-accent/10 text-ink" : "border-line text-muted")}>
                  <Icon size={16} />{label}
                </button>
              ))}
            </div>
          </div>
          {f.auth_type === "key" && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="label mb-0">Private key (.pem)</span>
                <label className="btn text-xs cursor-pointer"><Upload size={12} /> Upload<input type="file" className="hidden" accept=".pem,.key,*" onChange={(e) => e.target.files?.[0] && readPem(e.target.files[0])} /></label>
              </div>
              <textarea className="input font-mono text-xs h-24" placeholder={server?.has_secret ? "•••• stored — leave empty to keep" : "-----BEGIN OPENSSH PRIVATE KEY-----"} value={f.secret} onChange={(e) => set({ secret: e.target.value })} />
              <input className="input" type="password" placeholder="Key passphrase (if any)" value={f.passphrase} onChange={(e) => set({ passphrase: e.target.value })} />
            </div>
          )}
          {f.auth_type === "password" && (
            <Field label="Password"><input className="input" type="password" placeholder={server?.has_secret ? "•••• stored — leave empty to keep" : ""} value={f.secret} onChange={(e) => set({ secret: e.target.value })} /></Field>
          )}
        </div>

        <div className="space-y-3">
          <div>
            <span className="label">Privilege</span>
            <div className="grid grid-cols-2 gap-2">
              {([["none", "Normal user", User], ["sudo", "Sudo user", ShieldCheck]] as const).map(([id, label, Icon]) => (
                <button key={id} type="button" onClick={() => set({ sudo_mode: id })}
                  className={clsx("rounded-lg border px-2 py-2 text-xs font-medium flex items-center justify-center gap-1.5", f.sudo_mode === id ? "border-accent bg-accent/10 text-ink" : "border-line text-muted")}>
                  <Icon size={15} />{label}
                </button>
              ))}
            </div>
          </div>
          {f.sudo_mode === "sudo" && (
            <input className="input" type="password" value={f.sudo_password} onChange={(e) => set({ sudo_password: e.target.value })}
              placeholder={server?.has_sudo_password ? "•••• sudo password stored" : "sudo password (optional)"} />
          )}

          <div className="rounded-lg border border-line p-3 space-y-2.5">
            <div className="text-sm font-medium">Watch</div>
            {row("monitor_pm2", "PM2 apps")}
            {row("monitor_tmux", "tmux sessions")}
            {row("monitor_systemd", "systemd services")}
          </div>
          <div className="rounded-lg border border-line p-3 space-y-2.5">
            <div className="text-sm font-medium">Show on dashboard</div>
            {row("show_network", "Network in / out")}
            {row("systemd_show_all", "Every systemd service", !f.monitor_systemd)}
          </div>
          <div className="grid grid-cols-2 gap-3 items-end">
            <Field label="Refresh every (seconds)" hint="2 – 300; empty = 5">
              <NumberInput min={2} max={300} placeholder="5" value={f.interval_sec} onChange={(v) => set({ interval_sec: v })} />
            </Field>
            <div className="flex items-center justify-between pb-2"><span className="text-sm">Monitoring on</span><Toggle checked={f.enabled} onChange={(v) => set({ enabled: v })} /></div>
          </div>
          <Field label="Notes"><textarea className="input h-14" value={f.notes} onChange={(e) => set({ notes: e.target.value })} /></Field>
        </div>
      </div>

      {test && (
        <div className={clsx("mt-4 rounded-lg border p-3 space-y-1.5", test.ok ? "border-good/40 bg-good/5" : "border-crit/40 bg-crit/5")}>
          {test.steps.map((s) => {
            const [Icon, cls] = STEP_ICON[s.level ?? (s.ok ? "ok" : "error")];
            return (
              <div key={s.step} className="flex items-start gap-2 text-sm">
                <Icon size={16} className={clsx(cls, "mt-0.5 shrink-0")} />
                <div><span className="font-medium">{s.step}:</span> <span className={s.level === "error" ? "text-crit" : s.level === "warn" ? "text-serious" : "text-muted"}>{s.detail}</span></div>
              </div>
            );
          })}
        </div>
      )}
    </Modal>
  );
}

// ============================ PRODUCT ============================
export function ProductForm({ product, onClose }: { product?: Product | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ name: product?.name ?? "", description: product?.description ?? "", color: product?.color ?? "#257de0", sort_order: product?.sort_order ?? (null as number | null) });
  const { setErr, box } = useErr();
  const m = useMutation({
    mutationFn: () => api(product ? `/api/products/${product.id}` : "/api/products", { method: product ? "PUT" : "POST", body: { ...f, sort_order: f.sort_order ?? 0 },
      confirm: product ? `Save changes to ${f.name}?` : `Add product ${f.name}?` }),
    onSuccess: () => { qc.invalidateQueries(); onClose(); },
    onError: (e: any) => setErr(e),
  });
  return (
    <Modal title={product ? "Edit product" : "New product"} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn-primary" disabled={!f.name || m.isPending} onClick={() => m.mutate()}>Save</button></>}>
      {box}
      <div className="space-y-3">
        <Field label="Product name"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="e.g. Mobile app, Website" autoFocus /></Field>
        <Field label="Description"><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Colour"><input type="color" className="input h-10 p-1" value={f.color} onChange={(e) => setF({ ...f, color: e.target.value })} /></Field>
          <Field label="Order" hint="Lower comes first; empty = 0"><NumberInput placeholder="0" value={f.sort_order} onChange={(v) => setF({ ...f, sort_order: v })} /></Field>
        </div>
      </div>
    </Modal>
  );
}

// ============================ API SERVICE ============================
const fileAge = (ms: number) => { const s = Math.max(0, (Date.now() - ms) / 1000); return s < 60 ? "now" : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`; };
const fileSize = (b: number) => (b > 1 << 30 ? `${(b / (1 << 30)).toFixed(1)} GB` : b > 1 << 20 ? `${(b / (1 << 20)).toFixed(1)} MB` : `${Math.ceil(b / 1024)} KB`);

/** A reverse-proxy route to the chosen process, with the log files of its site */
interface ProxyPick { id: string; port: number; path: string; path_regex: string; match: boolean; whole: boolean; vhost: string; target: string; api_vhost: string; logs: LogFile[]; configured: { id: number; name: string } | null }

export function ServiceForm({ service, defaultProductId, onClose }: { service?: OmnService | null; defaultProductId?: number | null; onClose: () => void }) {
  const qc = useQueryClient();
  const { data: servers = [] } = useQuery<Server[]>({ queryKey: ["servers"], queryFn: () => api("/api/servers") });
  const { data: products = [] } = useQuery<Product[]>({ queryKey: ["products"], queryFn: () => api("/api/products") });
  const [f, setF] = useState({
    name: service?.name ?? "", kind: service?.kind ?? "custom", icon: service?.icon ?? "activity",
    product_id: service?.product_id ?? defaultProductId ?? null as number | null,
    server_id: service?.server_id ?? (null as number | null), process_id: service?.process_id ?? (null as number | null),
    log_files: (service?.log_files?.length ? service.log_files : service?.log_path ? [{ path: service.log_path, type: "access" as const }] : []) as LogFile[],
    vhost: service?.vhost ?? "",
    path_regex: service?.path_regex ?? "", exclude_regex: service?.exclude_regex ?? "", empty_200_bytes: service?.empty_200_bytes ?? (null as number | null),
    latency_unit: service?.latency_unit ?? "us", enabled: service?.enabled ?? true, sort_order: service?.sort_order ?? 0,
    refresh_sec: service?.refresh_sec ?? (null as number | null),
  });
  const set = (p: Partial<typeof f>) => setF((x) => ({ ...x, ...p }));
  // the server the PM2 app / tmux pane runs on: null = the same server as the access logs (Apache and the app together)
  const [procServer, setProcServer] = useState<number | null>(
    service?.process_server_id && service.process_server_id !== service.server_id ? service.process_server_id : null);
  const procServerId = procServer ?? f.server_id;
  const [manualPath, setManualPath] = useState("");
  const [more, setMore] = useState(false);
  const { setErr, box } = useErr();
  // Apache's log folder, read only when the list is opened: a chosen PM2 app / tmux pane's routes bring their own logs
  const [wantFiles, setWantFiles] = useState(false);
  const files = useQuery<{ path: string; size: number; mtime: number; type: LogFile["type"] }[]>({
    queryKey: ["log-files", f.server_id], queryFn: () => api(`/api/servers/${f.server_id}/log-files`), enabled: !!f.server_id && wantFiles, staleTime: 30000, retry: false,
  });
  const { data: procs = [] } = useQuery<Proc[]>({
    queryKey: ["processes", procServerId, "map"], queryFn: () => api(`/api/servers/${procServerId}/processes`), enabled: !!procServerId,
  });
  const mappable = procs.filter((p) => (p.kind === "pm2" || p.kind === "tmux") && !p.hidden);
  const proxies = useQuery<{ ports: number[]; remote?: boolean; hosts?: string[]; proxies: ProxyPick[] }>({
    queryKey: ["proxy-mappings", f.server_id, f.process_id],
    queryFn: () => api(`/api/servers/${f.server_id}/proxy-mappings?processId=${f.process_id}`),
    enabled: !!f.server_id && !!f.process_id, retry: false, staleTime: 60_000,
  });
  const routes = proxies.data?.proxies ?? [];
  /** already visualized by another API: it would count the same requests twice */
  const takenBy = (p: ProxyPick) => (p.configured && p.configured.id !== service?.id ? p.configured : null);
  const [selectedProxies, setSelectedProxies] = useState<string[]>([]);
  const [separate, setSeparate] = useState(false);   // several routes ticked: one API with all of them, or one API each
  const picked = routes.filter((p) => selectedProxies.includes(p.id));
  /** what the ticked routes last filled in: only that is replaced when the ticks change, never what was typed or chosen by hand */
  const filled = useRef<{ path: string; vhost: string; name: string; logs: string[] }>({ path: "", vhost: "", name: "", logs: [] });
  const pickRoutes = (ids: string[]) => {
    setSelectedProxies(ids);
    const on = routes.filter((p) => ids.includes(p.id)), was = filled.current;
    const uniq = (xs: string[]) => [...new Set(xs.filter(Boolean))];
    const paths = on.some((p) => p.whole) ? ["^/"] : uniq(on.map((p) => p.path_regex));
    // one plain prefix reads as it is written in the proxy ("/api/v1/"), several as one filter ("^/a/|^/b/")
    const path = paths.length === 1 && on.find((p) => p.path_regex === paths[0])?.path.length! > 1 && !on.find((p) => p.path_regex === paths[0])!.match
      ? on.find((p) => p.path_regex === paths[0])!.path : paths.join("|");
    const next = { path, vhost: uniq(on.map((p) => p.api_vhost)).join(","), name: on.length ? `${on[0].vhost || procs.find((p) => p.id === f.process_id)?.display_name || ""}${on.length === 1 && !on[0].whole ? ` ${on[0].path}` : ""}`.trim().slice(0, 80) : "", logs: uniq(on.flatMap((p) => p.logs.map((l) => l.path))) };
    const logs = on.flatMap((p) => p.logs);
    filled.current = next;
    setF((x) => {
      const kept = x.log_files.filter((l) => !was.logs.includes(l.path) && !next.logs.includes(l.path));
      return { ...x, path_regex: !x.path_regex || x.path_regex === was.path ? next.path || (service ? x.path_regex : "") : x.path_regex,
        vhost: !x.vhost || x.vhost === was.vhost ? next.vhost : x.vhost, name: !x.name || x.name === was.name ? next.name : x.name,
        log_files: on.length ? [...logs.filter((l, i) => logs.findIndex((y) => y.path === l.path) === i), ...kept] : kept };
    });
  };
  // routes found: the one this API already covers is ticked; a new API with a single free route is filled in at once
  useEffect(() => {
    if (!proxies.data) return;
    if (service) {
      const on = routes.filter((p) => service.path_regex.split("|").includes(p.path_regex) && (!service.vhost || service.vhost.split(",").includes(p.api_vhost)));
      filled.current = { path: service.path_regex, vhost: service.vhost ?? "", name: "", logs: on.flatMap((p) => p.logs.map((l) => l.path)) };
      setSelectedProxies(on.map((p) => p.id));
      return;
    }
    const free = routes.filter((p) => !takenBy(p));
    if (free.length === 1 && !selectedProxies.length) pickRoutes([free[0].id]);
  }, [proxies.data]);   // eslint-disable-line react-hooks/exhaustive-deps
  const clearRoutes = () => { if (!service && filled.current.logs.length) pickRoutes([]); else setSelectedProxies([]); };
  // a whole site and a path of another site cannot share one filter
  const mustSplit = !service && picked.some((p) => p.whole) && picked.some((p) => !p.whole && !picked.some((w) => w.whole && w.vhost === p.vhost));
  // which requests belong to the API changes → the server deletes what was collected and collects again from the chosen log files
  const accessOf = (l: LogFile[]) => l.filter((x) => x.type === "access").map((x) => x.path).sort().join("\n");
  const anchored = (v: string) => (/^\/[\w\-./:~%]*$/.test(v.trim()) ? `^${v.trim()}` : v.trim());
  const oldAcc = (service?.log_files ?? []).filter((x) => x.type === "access").map((x) => x.path);
  const newAcc = f.log_files.filter((x) => x.type === "access").map((x) => x.path);
  // an access log added or removed, or which requests belong to the API changed: its data is collected again from the logs' whole history
  const sourceChanged = !!service && (service.server_id !== f.server_id || oldAcc.length !== newAcc.length || oldAcc.some((x) => !newAcc.includes(x))
    || service.path_regex !== anchored(f.path_regex) || (service.exclude_regex ?? "") !== f.exclude_regex || (service.vhost ?? "") !== f.vhost.trim().toLowerCase()
    || service.latency_unit !== f.latency_unit || service.empty_200_bytes !== (f.empty_200_bytes ?? 0));
  const save = useMutation({
    mutationFn: () => api(service ? `/api/omn-services/${service.id}` : "/api/omn-services", { method: service ? "PUT" : "POST", body: { ...f, whole_site: picked.some((p) => p.whole), refresh_sec: f.refresh_sec ?? 15, empty_200_bytes: f.empty_200_bytes ?? 0 },
      confirm: !service ? `Add API ${f.name}? Its requests of the last days are read from the whole history of the chosen log files now (every rotated file), new ones as they arrive.`
        : sourceChanged ? `You changed the log files or the endpoints of ${f.name}. Its data is collected again: deleted from the dashboard, then read from the whole history of its log files (every rotated file of the retention period). The log files themselves are not touched. Continue?`
        : `Save changes to ${f.name}?` }),
    onSuccess: () => { qc.invalidateQueries(); onClose(); },
    onError: (e: any) => setErr(e),
  });
  const createProxyApis = useMutation({
    mutationFn: async () => {
      const selected = picked.filter((p) => !p.configured);
      const outcomes = await Promise.allSettled(selected.map((p) => api("/api/omn-services", {
        method: "POST",
        confirm: false,
        body: {
          name: (p.whole ? p.vhost || p.path : `${p.vhost} ${p.path}`).trim().slice(0, 80), whole_site: p.whole,
          kind: "custom", icon: "activity", product_id: f.product_id, server_id: f.server_id, process_id: f.process_id,
          // its own site's logs, and the ones added by hand
          log_files: [...p.logs, ...f.log_files.filter((x) => !filled.current.logs.includes(x.path))], path_regex: p.path_regex, exclude_regex: f.exclude_regex,
          vhost: p.api_vhost, empty_200_bytes: f.empty_200_bytes ?? 0, latency_unit: f.latency_unit, enabled: true, sort_order: 0, refresh_sec: f.refresh_sec ?? 15,
        },
      })));
      return {
        created: outcomes.filter((x) => x.status === "fulfilled").length,
        failures: outcomes.flatMap((x, i) => x.status === "rejected" ? [{ id: selected[i].id, message: String(x.reason?.message ?? x.reason) }] : []),
      };
    },
    onSuccess: ({ created, failures }) => {
      qc.invalidateQueries();
      void proxies.refetch();
      setSelectedProxies(failures.map((x) => x.id));
      if (failures.length) setErr(`Created ${created} API visualization${created === 1 ? "" : "s"}. Failed: ${failures.map((f) => f.message).join("; ")}`);
      else onClose();
    },
    onError: (e: any) => setErr(e),
  });
  const hasAccess = f.log_files.some((x) => x.type === "access");
  const each = !service && picked.length > 1 && (separate || mustSplit);
  const toggleFile = (path: string, type: LogFile["type"]) =>
    set({ log_files: f.log_files.some((x) => x.path === path) ? f.log_files.filter((x) => x.path !== path) : [...f.log_files, { path, type }] });

  return (
    <Modal wide title={service ? `Edit ${service.name}` : "Add an API"} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Cancel</button>{each ? <button className="btn-primary" disabled={createProxyApis.isPending || picked.some((p) => !p.logs.some((l) => l.type === "access"))} onClick={() => createProxyApis.mutate()}>
          {createProxyApis.isPending && <Loader2 size={13} className="animate-spin" />}Add {picked.length} APIs</button>
        : <button className="btn-primary" disabled={!f.name || !f.server_id || !hasAccess || !f.path_regex.trim() || save.isPending} title={!hasAccess ? "Select at least one access log" : !f.path_regex.trim() ? "Enter the API's endpoint prefix" : undefined} onClick={() => save.mutate()}>Save</button>}</>}>
      {box}
      <div className="grid md:grid-cols-2 gap-4">
        <div className="space-y-3">
          <Field label="Product">
            <select className="input" value={f.product_id ?? ""} onChange={(e) => set({ product_id: e.target.value ? Number(e.target.value) : null })}>
              <option value="">— No product —</option>
              {products.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </Field>
          <Field label="API name"><input className="input" value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder="e.g. Search API" autoFocus /></Field>
          <Field label="Hosted server">
            <select className="input" value={f.server_id ?? ""} onChange={(e) => set({ server_id: e.target.value ? Number(e.target.value) : null, process_id: procServer == null ? null : f.process_id, log_files: service && Number(e.target.value) === service.server_id ? service.log_files ?? [] : [] })}>
              <option value="">— choose —</option>
              {servers.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.host})</option>)}
            </select>
          </Field>
          <Field label="Process runs on server">
            <select className="input" value={procServer ?? ""} disabled={!f.server_id} onChange={(e) => { setProcServer(e.target.value && Number(e.target.value) !== f.server_id ? Number(e.target.value) : null); clearRoutes(); set({ process_id: null }); }}>
              <option value="">Same as the hosted server</option>
              {servers.filter((s) => s.id !== f.server_id).map((s) => <option key={s.id} value={s.id}>{s.name} ({s.host})</option>)}
            </select>
          </Field>
          <Field label="Runs on (PM2 / tmux)">
            <select className="input" value={f.process_id ?? ""} disabled={!procServerId} onChange={(e) => { clearRoutes(); set({ process_id: e.target.value ? Number(e.target.value) : null }); }}>
              <option value="">— not mapped —</option>
              {(["pm2", "tmux"] as const).map((k) => {
                const list = mappable.filter((p) => p.kind === k);
                return list.length ? <optgroup key={k} label={k === "pm2" ? "PM2 apps" : "tmux panes"}>
                  {list.map((p) => <option key={p.id} value={p.id}>{p.display_name}{p.space === "sudo" ? " (sudo)" : ""} — {p.status}</option>)}
                </optgroup> : null;
              })}
            </select>
          </Field>
          {!!f.process_id && <div className="rounded-lg border border-line p-3 space-y-2">
            <div className="flex items-center gap-2"><span className="text-sm font-medium">Reverse proxy routes</span>
              {!!proxies.data?.ports.length && <span className="text-xs text-muted">port {proxies.data.ports.join(", ")}</span>}</div>
            {proxies.isLoading ? <div className="text-xs text-muted inline-flex items-center gap-1.5"><Loader2 size={12} className="animate-spin" />Reading the Apache configuration…</div>
              : proxies.error ? <div className="text-xs text-crit">{String((proxies.error as Error).message)}</div>
                : !routes.length ? <div className="text-xs text-muted">No route points to this process. Enter the endpoint prefix by hand.</div>
                  : <div className="space-y-1.5">
                    {routes.map((p) => { const taken = takenBy(p), access = p.logs.find((l) => l.type === "access")?.path; return (
                      <label key={p.id} className={clsx("flex items-start gap-2 text-xs rounded-md border px-2 py-1.5", selectedProxies.includes(p.id) ? "border-accent/60 bg-accent/5" : "border-line", taken ? "opacity-60" : "cursor-pointer")}>
                        <input type="checkbox" className="mt-0.5 accent-accent" disabled={!!taken} checked={!!taken || selectedProxies.includes(p.id)}
                          onChange={(e) => pickRoutes(e.target.checked ? [...selectedProxies, p.id] : selectedProxies.filter((id) => id !== p.id))} />
                        <span className="min-w-0 flex-1">
                          <span className="font-medium break-all">{p.vhost}{p.whole ? " (whole site)" : <> <span className="font-mono">{p.path}</span></>}</span>
                          <span className="text-muted"> → :{p.port}</span>
                          <span className="block text-muted font-mono text-[11px] truncate" title={access}>{access ?? "no access log found"}</span>
                          {taken && <span className="block text-good">Already visualized as {taken.name}</span>}
                        </span>
                      </label>); })}
                    {!service && picked.length > 1 && !mustSplit && <Segmented value={separate ? "each" : "one"} onChange={(v) => setSeparate(v === "each")}
                      options={[{ id: "one", label: "One API for all" }, { id: "each", label: "One API each" }]} />}
                  </div>}
          </div>}
        </div>
        <div className="space-y-3">
          <div>
            <span className="label">Log files</span>
            {!f.server_id ? <div className="input text-muted">Choose a server first</div> : <>
              <LogFilePicker onOpen={() => setWantFiles(true)} files={files.data ?? []} loading={files.isFetching && !files.data} error={files.isError ? String((files.error as any)?.message ?? "") : null} selected={f.log_files} onToggle={toggleFile} />
              <div className="mt-2 space-y-1">
                {f.log_files.map((x) => (
                  <div key={x.path} className="flex items-center gap-2 text-xs rounded-md border border-line px-2 py-1">
                    <select className="bg-transparent text-[11px] font-medium uppercase" value={x.type} title="access: counted as requests · error / app: for search only · bodies: Apache's ModSecurity audit log, read for request bodies (POST / PUT payloads)"
                      onChange={(e) => set({ log_files: f.log_files.map((y) => (y.path === x.path ? { ...y, type: e.target.value as LogFile["type"] } : y)) })}>
                      <option value="access">access</option><option value="error">error</option><option value="app">app</option><option value="body">bodies</option>
                    </select>
                    <span className="font-mono truncate flex-1" title={x.path}>{x.path}</span>
                    <button type="button" className="text-muted hover:text-crit" onClick={() => toggleFile(x.path, x.type)} title="Remove"><X size={13} /></button>
                  </div>
                ))}
                {!hasAccess && <div className="text-[11px] text-serious">Select at least one <b>access</b> log — requests are counted only from access logs.</div>}
              </div>
              <div className="flex gap-1 mt-2">
                <input className="input font-mono text-xs py-1.5" value={manualPath} onChange={(e) => setManualPath(e.target.value)} placeholder="or type a path: /var/log/apache2/access.log" />
                <button type="button" className="btn text-xs" disabled={!manualPath.startsWith("/")} onClick={() => { if (!f.log_files.some((x) => x.path === manualPath)) toggleFile(manualPath, /modsec|audit/i.test(manualPath) ? "body" : /error/i.test(manualPath) ? "error" : "access"); setManualPath(""); }}><Plus size={12} />Add</button>
              </div>
            </>}
          </div>
          <Field label="Virtual host (optional)">
            <input className="input font-mono text-xs" value={f.vhost} onChange={(e) => set({ vhost: e.target.value })} placeholder="api.example.com" />
          </Field>
          <Field label="API endpoint prefix">
            <input className={clsx("input font-mono text-xs", !f.path_regex.trim() && "border-crit/60")} value={f.path_regex} onChange={(e) => set({ path_regex: e.target.value })} placeholder="/api/v1/" /></Field>
          <Field label="Refresh data every (seconds)">
            <NumberInput min={5} max={3600} className="input w-32" placeholder="15" value={f.refresh_sec} onChange={(v) => set({ refresh_sec: v })} />
          </Field>
          {sourceChanged && <div className="text-[11px] rounded-md bg-serious/10 text-serious px-2 py-1.5">Saving collects this API's data again from the whole history of its log files (every rotated file of the retention period).</div>}
          <button type="button" className="text-xs text-accent hover:underline" onClick={() => setMore(!more)}>{more ? "Hide advanced" : "Advanced"}</button>
          {more && (
            <div className="space-y-3">
              <Field label="Ignore URLs (regex)"><input className="input font-mono text-xs" value={f.exclude_regex} onChange={(e) => set({ exclude_regex: e.target.value })} placeholder="/health|/status" /></Field>
              <div className="grid grid-cols-2 gap-2">
                <Field label="Response time unit">
                  <select className="input" value={f.latency_unit} onChange={(e) => set({ latency_unit: e.target.value })}>
                    <option value="us">µs (Apache %D)</option><option value="ms">{"ms (Apache %{ms}T)"}</option><option value="s">seconds (Apache %T)</option>
                  </select>
                </Field>
                <Field label="Empty 200 below (bytes)" hint="Empty = 0 (off)"><NumberInput placeholder="0" value={f.empty_200_bytes} onChange={(v) => set({ empty_200_bytes: v })} /></Field>
              </div>
              <div className="flex items-center justify-between"><span className="text-sm">Enabled</span><Toggle checked={f.enabled} onChange={(v) => set({ enabled: v })} /></div>
            </div>
          )}
        </div>
      </div>
    </Modal>
  );
}

/** Dropdown of the server's live log files with checkboxes; closes after each pick, on outside click and on Esc. */
function LogFilePicker({ files, loading, error, selected, onToggle, onOpen }: { onOpen: () => void; files: { path: string; size: number; mtime: number; type: LogFile["type"] }[]; loading: boolean; error: string | null; selected: LogFile[]; onToggle: (path: string, type: LogFile["type"]) => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", close); document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", esc); };
  }, [open]);
  const isSel = (p: string) => selected.some((x) => x.path === p);
  return (
    <div className="relative" ref={ref}>
      <button type="button" className="input text-left flex items-center gap-2 text-xs" onClick={() => { if (!open) onOpen(); setOpen(!open); }}>
        {loading ? <><Loader2 size={13} className="animate-spin" />Reading the Apache logs…</> : <span className="text-muted">{selected.length ? `${selected.length} selected — add or remove…` : "Choose log files…"}</span>}
        <ChevronDown size={13} className="ml-auto text-muted" />
      </button>
      {open && (
        <div className="absolute z-40 mt-1 w-full card shadow-xl max-h-72 overflow-y-auto py-1">
          {error && <div className="text-xs text-crit px-3 py-2">{error} — type the path below instead.</div>}
          {!error && !loading && !files.length && <div className="text-xs text-muted px-3 py-2">No Apache log written this week — type the path below.</div>}
          {files.map((x) => (
            <button key={x.path} type="button" onClick={() => { onToggle(x.path, x.type); setOpen(false); }} className="w-full text-left px-3 py-1.5 text-xs hover:bg-panel2 flex items-center gap-2">
              <span className={clsx("h-4 w-4 rounded border flex items-center justify-center shrink-0", isSel(x.path) ? "bg-accent border-accent text-white" : "border-line")}>{isSel(x.path) && <Check size={11} />}</span>
              <LogTypeBadge type={x.type} />
              <span className="font-mono truncate flex-1" title={x.path}>{x.path}</span>
              <span className="text-muted whitespace-nowrap">{fileSize(x.size)} · {fileAge(x.mtime)}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

// ============================ ALERT RULE ============================
export type MetricCat = "server" | "process" | "api" | "security";
export const METRICS: Record<string, { label: string; unit: string; plain: string; hasThreshold: boolean; cat: MetricCat; scopes: string[] }> = {
  cpu: { label: "CPU usage", unit: "%", plain: "How busy the processor is", hasThreshold: true, cat: "server", scopes: ["global", "group", "server"] },
  ram: { label: "Memory (RAM) usage", unit: "%", plain: "How full the memory is", hasThreshold: true, cat: "server", scopes: ["global", "group", "server"] },
  disk: { label: "Disk usage", unit: "%", plain: "How full the disks are", hasThreshold: true, cat: "server", scopes: ["global", "group", "server"] },
  load1: { label: "Load average (1 min)", unit: "", plain: "Processes waiting for the CPU", hasThreshold: true, cat: "server", scopes: ["global", "group", "server"] },
  server_offline: { label: "Server not reachable", unit: "", plain: "Dashboard cannot connect", hasThreshold: false, cat: "server", scopes: ["global", "group", "server"] },
  process_stopped: { label: "Process stopped", unit: "", plain: "A monitored PM2 app / tmux / service stopped", hasThreshold: false, cat: "process", scopes: ["global", "group", "server", "process"] },
  process_failed: { label: "Process failed / crashed", unit: "", plain: "A monitored process crashed or errored", hasThreshold: false, cat: "process", scopes: ["global", "group", "server", "process"] },
  process_restarted: { label: "Process restarted", unit: "", plain: "A monitored process restarted", hasThreshold: false, cat: "process", scopes: ["global", "group", "server", "process"] },
  process_cpu: { label: "Process CPU usage", unit: "%", plain: "CPU used by one PM2 app, tmux pane or systemd service, as a share of the whole server (100% = all cores busy, like the server CPU)", hasThreshold: true, cat: "process", scopes: ["global", "group", "server", "process"] },
  process_mem: { label: "Process memory", unit: " MB", plain: "Memory used by one PM2 app, tmux pane or systemd service", hasThreshold: true, cat: "process", scopes: ["global", "group", "server", "process"] },
  failed_requests: { label: "Failed API requests per minute", unit: "/min", plain: "4xx, 5xx and empty responses", hasThreshold: true, cat: "api", scopes: ["global", "server", "service"] },
  err_5xx: { label: "Server errors (5xx) per minute", unit: "/min", plain: "Only 5xx responses", hasThreshold: true, cat: "api", scopes: ["global", "server", "service"] },
  error_rate: { label: "API error rate", unit: "%", plain: "Share of requests that failed", hasThreshold: true, cat: "api", scopes: ["global", "server", "service"] },
  latency_avg: { label: "Average response time", unit: " ms", plain: "Mean time per request", hasThreshold: true, cat: "api", scopes: ["global", "server", "service"] },
  latency_p95: { label: "Slow API (95th percentile)", unit: " ms", plain: "Time 95% of requests finish within", hasThreshold: true, cat: "api", scopes: ["global", "server", "service"] },
  requests_low: { label: "Too few requests per minute", unit: "/min", plain: "Traffic dropped (API may be down)", hasThreshold: true, cat: "api", scopes: ["global", "server", "service"] },
  threat: { label: "Security threat", unit: "", plain: "Someone attacks SSH, a database, a login or an API, or copies data", hasThreshold: false, cat: "security", scopes: ["global", "group", "server"] },
  attack_ok: { label: "Attack answered OK", unit: "", plain: "A request for a secret file, admin page or file outside the site got a 2xx answer", hasThreshold: false, cat: "security", scopes: ["global", "group", "server"] },
  attack_min: { label: "Attack requests per minute", unit: "/min", plain: "On one server: secret files, admin pages, ../ file reads, injection, unknown scripts", hasThreshold: true, cat: "security", scopes: ["global", "group", "server"] },
};
export const CAT_LABEL: Record<MetricCat, string> = { server: "Server", process: "Process / service", api: "API requests", security: "Attacks" };
const SCOPE_LABEL: Record<string, string> = { global: "Everything", group: "A server group", server: "One server", process: "One process (PM2 app / tmux pane / systemd service)", service: "One API" };
/** Example threshold shown in the empty field of a new rule. */
const EXAMPLE: Record<string, number> = { cpu: 90, ram: 90, disk: 90, load1: 8, process_cpu: 80, process_mem: 1024, failed_requests: 20, err_5xx: 5,
  error_rate: 10, latency_avg: 1000, latency_p95: 2000, requests_low: 1, attack_min: 20 };
/** First metric offered when the target changes to a kind the current metric does not fit. */
const DEFAULT_METRIC: Record<string, string> = { process: "process_cpu", service: "failed_requests", global: "cpu", group: "cpu", server: "cpu" };

export function RuleForm({ rule, preset, onClose }: { rule?: Rule | null; preset?: Partial<Rule>; onClose: () => void }) {
  const qc = useQueryClient();
  const { data: groups = [] } = useQuery<Group[]>({ queryKey: ["groups"], queryFn: () => api("/api/groups") });
  const { data: servers = [] } = useQuery<Server[]>({ queryKey: ["servers"], queryFn: () => api("/api/servers") });
  const { data: services = [] } = useQuery<OmnService[]>({ queryKey: ["omn-services"], queryFn: () => api("/api/omn-services") });
  // a new rule is always created switched on; it can be switched off afterwards (rule list or Edit)
  const init = { name: "", description: "", endpoint: "", scope_type: "global", scope_id: null as number | null, metric: "cpu", operator: ">=", threshold: null as number | null, duration_sec: null as number | null, severity: "warning", notify_push: true, cooldown_sec: null as number | null, ...preset, ...rule, enabled: rule ? rule.enabled : true };
  const [f, setF] = useState({ ...init, description: init.description ?? "", endpoint: init.endpoint ?? "" });
  const [procServer, setProcServer] = useState<number | null>(rule?.scope_server_id ?? (preset as any)?.scope_server_id ?? null);
  const set = (p: Partial<typeof f>) => setF((x) => ({ ...x, ...p }));
  const meta = METRICS[f.metric] ?? METRICS.cpu;
  const system = !!rule?.is_system;
  const { setErr, box } = useErr();
  const { data: procs = [] } = useQuery<Proc[]>({ queryKey: ["processes", procServer, "rule"], queryFn: () => api(`/api/servers/${procServer}/processes`), enabled: f.scope_type === "process" && !!procServer });
  const { data: eps } = useQuery<{ rows: { endpoint: string; total: number }[] }>({
    queryKey: ["svc-endpoints-rule", f.scope_id], queryFn: () => api(`/api/omn-services/${f.scope_id}/endpoints?range=7d&page=1&pageSize=100`), enabled: f.scope_type === "service" && !!f.scope_id,
  });
  const autoName = `${meta.label}${meta.hasThreshold && f.threshold != null ? ` ${f.operator} ${f.threshold}${meta.unit}` : ""}${f.endpoint ? ` · ${f.endpoint}` : ""}`;
  // client-side validation (the server checks the same and more)
  const problem = (() => {
    if (f.scope_type !== "global" && !f.scope_id) return "Choose what this rule applies to";
    if (!meta.scopes.includes(f.scope_type)) return `${meta.label} cannot apply to ${SCOPE_LABEL[f.scope_type].toLowerCase()}`;
    if (meta.hasThreshold && (f.threshold == null || !Number.isFinite(f.threshold))) return "Enter a threshold";
    if (meta.hasThreshold && meta.unit === "%" && f.threshold! > 100) return "A percentage must be between 0 and 100";
    if (f.metric === "requests_low" && !["<", "<=", "=="].includes(f.operator)) return "'Too few requests' needs < or <=";
    if (f.endpoint && f.metric === "latency_p95") return "Per-endpoint rules use the average response time";
    return null;
  })();
  const save = useMutation({
    mutationFn: () => api(rule ? `/api/rules/${rule.id}` : "/api/rules", { method: rule ? "PUT" : "POST",
      body: { ...f, name: f.name || autoName, threshold: meta.hasThreshold ? f.threshold : 1, endpoint: f.scope_type === "service" ? f.endpoint : "",
        duration_sec: f.duration_sec ?? 60, cooldown_sec: f.cooldown_sec ?? 300 } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["rules"] }); onClose(); },
    onError: (e: any) => setErr(e),
  });
  const pickMetric = (m: string) => {
    const nm = METRICS[m];
    set({ metric: m, operator: m === "requests_low" ? "<" : f.operator === "<" || f.operator === "<=" ? ">=" : f.operator,
      scope_type: nm.scopes.includes(f.scope_type) ? f.scope_type : "global", scope_id: nm.scopes.includes(f.scope_type) ? f.scope_id : null, endpoint: nm.cat === "api" ? f.endpoint : "" });
  };
  // the target decides which metrics make sense: a single process → its CPU / memory / stop / crash / restart
  const pickTarget = (sc: string) => {
    const keep = METRICS[f.metric]?.scopes.includes(sc);
    const m = keep ? f.metric : DEFAULT_METRIC[sc] ?? "cpu";
    set({ scope_type: sc, scope_id: null, endpoint: "", metric: m, operator: m === "requests_low" ? "<" : keep ? f.operator : ">=", threshold: keep ? f.threshold : null });
  };
  const scopeOptions = f.scope_type === "group" ? groups.map((g) => [g.id, g.name]) : f.scope_type === "server" ? servers.map((s) => [s.id, s.name])
    : f.scope_type === "service" ? services.map((s) => [s.id, `${s.name}${s.server_name ? ` (${s.server_name})` : ""}`]) : [];
  const monitoredProcs = procs.filter((p) => !p.hidden);
  return (
    <Modal wide title={rule ? (system ? "Edit built-in rule" : "Edit alert rule") : "New alert rule"} onClose={onClose}
      footer={<>
        {problem && <span className="text-xs text-serious mr-auto">{problem}</span>}
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn-primary" disabled={save.isPending || !!problem} onClick={() => save.mutate()}>Save rule</button>
      </>}>
      {box}
      {system && <div className="text-xs rounded-lg bg-panel2 px-3 py-2 mb-3">Built-in rule: you can change its threshold, timing, severity and notifications or switch it off. Its metric and scope stay fixed and it cannot be deleted.</div>}
      <div className="grid md:grid-cols-2 gap-4">
        <div className="space-y-3">
          <Field label="Rule name"><input className="input" placeholder={autoName} value={f.name} onChange={(e) => set({ name: e.target.value })} /></Field>
          <Field label="Description (optional)"><textarea className="input h-16" placeholder="Why this alert matters / what to do" value={f.description} onChange={(e) => set({ description: e.target.value })} /></Field>
          <Field label="Category and metric" hint={meta.plain}>
            <select className="input" value={f.metric} disabled={system} onChange={(e) => pickMetric(e.target.value)}>
              {(Object.keys(CAT_LABEL) as MetricCat[]).map((c) => {
                const list = Object.entries(METRICS).filter(([k, m]) => k !== "latency_p95" && m.cat === c && (m.scopes.includes(f.scope_type) || k === f.metric));
                return list.length ? <optgroup key={c} label={CAT_LABEL[c]}>
                  {f.metric === "latency_p95" && <option value="latency_p95" disabled>95th percentile (existing rule; no longer offered)</option>}
                  {list.map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
                </optgroup> : null;
              })}
            </select>
          </Field>
          {meta.hasThreshold ? (
            <div className="grid grid-cols-3 gap-2">
              <Field label="Condition">
                <select className="input" value={f.operator} onChange={(e) => set({ operator: e.target.value })}>
                  {[[">", ">"], [">=", "≥"], ["<", "<"], ["<=", "≤"], ["==", "="]].map(([o, l]) => <option key={o} value={o}>{l}</option>)}
                </select>
              </Field>
              <Field label={`Threshold${meta.unit.trim() ? ` (${meta.unit.trim()})` : ""}`}><NumberInput decimals min={0} placeholder={`e.g. ${EXAMPLE[f.metric] ?? 10}`} value={f.threshold} onChange={(v) => set({ threshold: v })} /></Field>
              <Field label="For at least (sec)"><NumberInput placeholder="60" value={f.duration_sec} onChange={(v) => set({ duration_sec: v })} /></Field>
            </div>
          ) : f.metric === "server_offline" ? <Field label="Unreachable for at least (sec)" hint="Empty = 60"><NumberInput placeholder="60" value={f.duration_sec} onChange={(v) => set({ duration_sec: v })} /></Field>
            : <div className="text-xs text-muted">Fires as soon as it happens.</div>}
        </div>
        <div className="space-y-3">
          <Field label="Target">
            <select className="input" value={f.scope_type} disabled={system} onChange={(e) => pickTarget(e.target.value)}>
              {Object.keys(SCOPE_LABEL).map((sc) => <option key={sc} value={sc}>{SCOPE_LABEL[sc]}</option>)}
            </select>
          </Field>
          {f.scope_type === "process" ? <>
            <Field label="Server">
              <select className="input" value={procServer ?? ""} disabled={system} onChange={(e) => { setProcServer(Number(e.target.value) || null); set({ scope_id: null }); }}>
                <option value="">— choose —</option>{servers.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </select>
            </Field>
            <Field label="Process / service">
              <select className="input" value={f.scope_id ?? ""} disabled={!procServer || system} onChange={(e) => set({ scope_id: Number(e.target.value) || null })}>
                <option value="">— choose —</option>
                {(["pm2", "tmux", "systemd"] as const).map((k) => {
                  const list = monitoredProcs.filter((p) => p.kind === k);
                  return list.length ? <optgroup key={k} label={k === "pm2" ? "PM2 apps" : k === "tmux" ? "tmux panes" : "systemd services"}>
                    {list.map((p) => <option key={p.id} value={p.id}>{p.display_name}{p.space === "sudo" ? " (root)" : ""}{p.monitored ? "" : " — not monitored"}</option>)}
                  </optgroup> : null;
                })}
              </select>
            </Field>
          </> : f.scope_type !== "global" && (
            <Field label="Which one">
              <select className="input" value={f.scope_id ?? ""} disabled={system} onChange={(e) => set({ scope_id: Number(e.target.value) || null, endpoint: "" })}>
                <option value="">— choose —</option>
                {scopeOptions.map(([id, n]) => <option key={id} value={id}>{n}</option>)}
              </select>
            </Field>
          )}
          {f.scope_type === "service" && f.scope_id && (
            <Field label="Endpoint (optional)" hint="Leave empty for the whole API">
              <input className="input font-mono text-xs" list="rule-endpoints" value={f.endpoint} onChange={(e) => set({ endpoint: e.target.value })} placeholder="/api/v1/search" />
              <datalist id="rule-endpoints">{(eps?.rows ?? []).map((e) => <option key={e.endpoint} value={e.endpoint}>{e.total} requests in 7 days</option>)}</datalist>
            </Field>
          )}
          <div className="grid grid-cols-2 gap-2">
            <Field label="Severity">
              <select className="input" value={f.severity} onChange={(e) => set({ severity: e.target.value })}>
                <option value="info">Info</option><option value="warning">Warning</option><option value="critical">Critical</option>
              </select>
            </Field>
            <Field label="Notify again at most every (sec)"><NumberInput placeholder="300" value={f.cooldown_sec} onChange={(v) => set({ cooldown_sec: v })} /></Field>
          </div>
          <div className="flex items-center justify-between"><span className="text-sm">Push notification (FCM)</span><Toggle checked={f.notify_push} onChange={(v) => set({ notify_push: v })} /></div>
          {rule && <div className="flex items-center justify-between"><span className="text-sm">Rule enabled</span><Toggle checked={f.enabled} onChange={(v) => set({ enabled: v })} /></div>}
        </div>
      </div>
    </Modal>
  );
}
