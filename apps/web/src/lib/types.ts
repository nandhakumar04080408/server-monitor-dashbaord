/** All timestamps from the API are epoch milliseconds. */
export type Status = "healthy" | "warning" | "critical" | "offline" | "unknown";

export interface Live {
  serverId: number; status: Status; online: boolean; ts: number; error: string | null;
  cpu: number; ram: number; disk: number; load1: number; cores: number;
  ramUsedGb: number; ramTotalGb: number; diskUsedGb: number; diskTotalGb: number;
  netRxBps: number; netTxBps: number; uptimeS: number; os: string; probeUser: string; sudo: boolean;
  disks: { mount: string; usedGb: number; totalGb: number; pct: number }[];
  counts: Record<string, { total: number; running: number; problem: number; monitored: number }>;
  reasons?: { resource: "cpu" | "ram" | "disk"; value: number; level: "warning" | "critical"; threshold: number }[];
  problems?: { id: number; kind: string; name: string; status: string; detail: string; cmd?: string; cwd?: string; user?: string }[];
  pm2?: { space: string; state: "running" | "down" | "error"; apps: number; detail: string }[];
}
export interface Paged<T> { rows: T[]; total: number; page: number; pageSize: number }
export interface Group { id: number; name: string; description: string; color: string; sort_order: number; server_count?: number }
export interface Server {
  id: number; group_id: number | null; name: string; host: string; port: number; username: string;
  auth_type: "key" | "password" | "local"; sudo_mode: "none" | "sudo" | "nopasswd" | "password"; interval_sec: number;
  monitor_pm2: boolean; monitor_tmux: boolean; monitor_systemd: boolean; enabled: boolean; notes: string;
  show_network: boolean; systemd_show_all: boolean; sort_order?: number;
  status: Status; last_error: string | null; last_seen: number | null; info: any; has_secret?: boolean; has_sudo_password?: boolean; live: Live | null;
  apis?: { id: number; name: string; process_id: number | null; product_name: string | null }[];
}
/** The two login privileges shown everywhere: normal user or sudo user. */
export const privilegeLabel = (m: Server["sudo_mode"]) => (m === "none" ? "Normal user" : "Sudo user");
export interface Proc {
  id: number; server_id: number; kind: "pm2" | "tmux" | "systemd"; key: string; display_name: string; space: string;
  monitored: boolean; hidden: boolean; paused?: boolean; status: string; raw_status: string; restarts: number; cpu: number; mem_mb: number; state: any;
  first_seen: number; last_seen: number; has_capture: boolean; apis?: { id: number; name: string }[]; active_alerts?: number;
}
export interface Alert {
  id: number; rule_id: number | null; category: string; severity: "info" | "warning" | "critical"; server_id: number | null;
  process_id: number | null; service_id: number | null; title: string; message: string; value: number | null;
  status: "open" | "acknowledged" | "resolved" | "dismissed"; snapshot: any; rule_name?: string | null; rule_description?: string | null; process_kind?: string | null; created_at: number; updated_at: number; resolved_at: number | null;
  acked_by: string | null; occurrences: number; server_name?: string; process_name?: string; process_server_id?: number | null; service_name?: string;
}
export interface Rule {
  id: number; name: string; scope_type: string; scope_id: number | null; scope_name?: string; metric: string; operator: string;
  threshold: number; duration_sec: number; severity: string; notify_push: boolean; cooldown_sec: number; enabled: boolean;
  description?: string; endpoint?: string; is_system?: boolean; active_alerts?: number; scope_server_id?: number | null;
}
export interface OmnService {
  id: number; name: string; kind: string; icon: string; server_id: number | null; server_name?: string; log_path: string;
  path_regex: string; exclude_regex: string; empty_200_bytes: number; latency_unit: string; enabled: boolean; sort_order: number;
  product_id: number | null; product_name?: string | null; process_id: number | null;
  process_name?: string | null; process_kind?: string | null; process_space?: string | null; process_status?: string | null;
  /** the server the PM2 app / tmux pane runs on: can differ from server_id (the web server with the access logs) */
  process_server_id?: number | null; process_server_name?: string | null;
  log_files: LogFile[]; vhost: string; shares_log?: number; created_at?: number; refresh_sec?: number;
}
/** body: Apache ModSecurity audit log, read for request bodies (POST / PUT payloads) */
export interface LogFile { path: string; type: "access" | "error" | "app" | "body" }
export interface Product { id: number; name: string; description: string; color: string; sort_order: number; api_count?: number }
