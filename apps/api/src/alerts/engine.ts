import { q, one } from "../db/index.js";
import { hub } from "../realtime.js";
import { sendPush } from "../notify/fcm.js";
import { sendEmail } from "../notify/email.js";

export interface Rule {
  id: number; name: string; scope_type: string; scope_id: number | null; metric: string; operator: string;
  threshold: number; duration_sec: number; severity: string; notify_push: boolean; cooldown_sec: number; enabled: boolean;
  endpoint?: string; description?: string; is_system?: boolean;
}
/** Alerts in these states count as "active" everywhere (top bar, overview, server cards, alert pane). */
/** Not finished yet (open or acknowledged): de-duplication, resolve and dismiss work on these. */
export const ACTIVE = "('open','acknowledged')";
/** What every "active alerts" count and list shows: only alerts nobody has acknowledged yet.
 *  Acknowledging takes an alert out of them; a new occurrence re-opens it (see raise). */
export const SHOWN = "('open')";
export interface ServerRef { id: number; name: string; group_id: number | null }
export interface ProcRef { id: number; kind: string; display_name: string; space: string; monitored: boolean }

const SCOPE_RANK: Record<string, number> = { process: 4, service: 4, server: 3, group: 2, global: 1 };
const METRIC_LABEL: Record<string, string> = { cpu: "CPU", ram: "Memory (RAM)", disk: "Disk space", load1: "Load average (1 min)" };
const KIND_LABEL: Record<string, string> = { pm2: "PM2 app", tmux: "tmux session", systemd: "system service" };

let rules: Rule[] = [];
const pendingSince = new Map<string, number>();   // condition first seen true (for duration rules)
const lastPushed = new Map<string, number>();     // fingerprint -> ms (cooldown)

export async function loadRules() {
  rules = await q<Rule>("SELECT * FROM alert_rules WHERE enabled");
}

const cmp = (op: string, v: number, t: number) =>
  op === ">" ? v > t : op === "<" ? v < t : op === "<=" ? v <= t : op === "==" ? v === t : v >= t;

/** Most specific scope wins for a metric (a server rule overrides the global one). */
export function rulesFor(metric: string, ctx: { serverId?: number; groupId?: number | null; processId?: number; serviceId?: number }): Rule[] {
  // endpoint rules are evaluated separately (evaluateEndpoints) — they never override the whole-API rule
  const matching = rules.filter((r) => r.metric === metric && !r.endpoint && (
    r.scope_type === "global" ||
    (r.scope_type === "group" && ctx.groupId != null && r.scope_id === ctx.groupId) ||
    (r.scope_type === "server" && r.scope_id === ctx.serverId) ||
    (r.scope_type === "process" && r.scope_id === ctx.processId) ||
    (r.scope_type === "service" && r.scope_id === ctx.serviceId)
  ));
  if (!matching.length) return [];
  const best = Math.max(...matching.map((r) => SCOPE_RANK[r.scope_type] ?? 0));
  return matching.filter((r) => (SCOPE_RANK[r.scope_type] ?? 0) === best);
}

interface RaiseInput {
  rule: Rule | null; fingerprint: string; category: string; severity: string;
  serverId?: number | null; processId?: number | null; serviceId?: number | null;
  title: string; message: string; value?: number | null; snapshot?: unknown; notify?: boolean; cooldownSec?: number;
  /** true for discrete events (a restart, a crash) — repeats bump the counter and may re-notify.
   *  false for ongoing conditions (CPU high, offline) — they stay one alert until resolved. */
  event?: boolean;
}

/** Create or bump an alert. Returns alert id. */
export async function raise(a: RaiseInput): Promise<number> {
  const existing = await one<{ id: number; occurrences: number }>(
    `SELECT id, occurrences FROM alerts WHERE fingerprint=$1 AND status IN ${ACTIVE} ORDER BY id DESC LIMIT 1`, [a.fingerprint]);
  let id: number;
  let isNew = false;
  if (existing && !a.event) {
    // ongoing condition: refresh the numbers quietly, no new notification
    await q("UPDATE alerts SET message=$2, value=$3, severity=$4 WHERE id=$1", [existing.id, a.message, a.value ?? null, a.severity]);
    return existing.id;
  }
  if (existing) {
    id = existing.id;
    // a new occurrence of an event re-opens an acknowledged alert (someone saw the first one, not this one)
    await q(`UPDATE alerts SET occurrences = occurrences + 1, updated_at = unixepoch(), message=$2, value=$3, severity=$4, status='open', acked_by=NULL,
             snapshot = COALESCE($5, snapshot) WHERE id=$1`,
      [id, a.message, a.value ?? null, a.severity, a.snapshot ? JSON.stringify(a.snapshot) : null]);
  } else {
    isNew = true;
    const row = await one<{ id: number }>(
      `INSERT INTO alerts(rule_id, fingerprint, category, severity, server_id, process_id, service_id, title, message, value, snapshot)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
      [a.rule?.id ?? null, a.fingerprint, a.category, a.severity, a.serverId ?? null, a.processId ?? null, a.serviceId ?? null,
       a.title, a.message, a.value ?? null, a.snapshot ? JSON.stringify(a.snapshot) : null]);
    id = row!.id;
  }
  // with the process behind it (an API's mapped process) and the server that process runs on: the pop-up links there
  const alert = await one(`SELECT a.*, COALESCE(a.process_id, o.process_id) AS process_id, p.server_id AS process_server_id
    FROM alerts a LEFT JOIN omn_services o ON o.id = a.service_id LEFT JOIN processes p ON p.id = COALESCE(a.process_id, o.process_id) WHERE a.id=$1`, [id]);
  hub.broadcast(isNew ? "alert:new" : "alert:update", alert);

  const notify = a.notify ?? a.rule?.notify_push ?? true;
  const cooldown = (a.cooldownSec ?? a.rule?.cooldown_sec ?? 300) * 1000;
  const last = lastPushed.get(a.fingerprint) ?? 0;
  if (notify && Date.now() - last >= cooldown) {
    lastPushed.set(a.fingerprint, Date.now());
    sendPush({ title: a.title, body: a.message, severity: a.severity, data: { alert_id: String(id), category: a.category } }, id)
      .catch(() => { /* errors are recorded per subscriber */ });
    // the same alert by email, to the recipients on the Notifications page (same cooldown and severity choice as push)
    sendEmail({ title: a.title, body: a.message, severity: a.severity, category: a.category, alertId: id })
      .catch(() => { /* errors are recorded per recipient */ });
  }
  return id;
}

export async function resolveByFingerprint(fp: string, note?: string) {
  const rows = await q(
    `UPDATE alerts SET status='resolved', resolved_at=unixepoch(), updated_at=unixepoch(),
       message = CASE WHEN $2 IS NULL THEN message ELSE message || ' — ' || $2 END
     WHERE fingerprint=$1 AND status IN ${ACTIVE} RETURNING *`, [fp, note ?? null]);
  for (const r of rows) hub.broadcast("alert:update", r);
  pendingSince.delete(fp);
}

export async function resolveByPrefix(prefix: string, note?: string) {
  const rows = await q(
    `UPDATE alerts SET status='resolved', resolved_at=unixepoch(), updated_at=unixepoch(),
       message = CASE WHEN $2 IS NULL THEN message ELSE message || ' — ' || $2 END
     WHERE fingerprint LIKE $1 AND status IN ${ACTIVE} RETURNING *`, [prefix + "%", note ?? null]);
  for (const r of rows) hub.broadcast("alert:update", r);
}

/** Threshold rule with optional "must hold for N seconds". */
async function thresholdCheck(rule: Rule, fp: string, value: number, build: () => Omit<RaiseInput, "rule" | "fingerprint" | "severity">) {
  const now = Date.now();
  if (cmp(rule.operator, value, rule.threshold)) {
    if (!pendingSince.has(fp)) pendingSince.set(fp, now);
    if (now - pendingSince.get(fp)! >= rule.duration_sec * 1000) {
      await raise({ rule, fingerprint: fp, severity: rule.severity, ...build() });
    }
  } else {
    pendingSince.delete(fp);
    // hysteresis: resolve only when clearly back to normal
    const margin = ["latency_p95", "latency_avg", "process_mem"].includes(rule.metric) ? rule.threshold * 0.1 : rule.metric === "load1" ? 0.2 : ["failed_requests", "err_5xx", "requests_low"].includes(rule.metric) ? 0 : 2;
    const clear = rule.operator.startsWith(">") ? value < rule.threshold - margin : rule.operator.startsWith("<") ? value > rule.threshold + margin : !cmp(rule.operator, value, rule.threshold);
    if (clear) await resolveByFingerprint(fp, "back to normal");
  }
}

export async function evaluateServerMetrics(s: ServerRef, m: { cpu: number; ram: number; disk: number; load1: number; detail: Record<string, string> }) {
  for (const metric of ["cpu", "ram", "disk", "load1"] as const) {
    for (const rule of rulesFor(metric, { serverId: s.id, groupId: s.group_id })) {
      const v = m[metric];
      const u = metric === "load1" ? "" : "%";
      await thresholdCheck(rule, `rule:${rule.id}:server:${s.id}:${metric}`, v, () => ({
        category: "metric", serverId: s.id, value: v,
        title: `${s.name}: ${METRIC_LABEL[metric]} at ${metric === "load1" ? v.toFixed(2) : v.toFixed(0)}${u}`,
        message: `${METRIC_LABEL[metric]} on ${s.name} is ${metric === "load1" ? v.toFixed(2) : v.toFixed(1)}${u} ${m.detail[metric] ?? ""} — rule "${rule.name}": ${rule.operator} ${rule.threshold}${u}` +
          (rule.duration_sec ? ` for ${Math.round(rule.duration_sec / 60) || 1} min` : "") + ".",
      }));
    }
  }
}

/** Per-process CPU / memory thresholds (monitored processes only). */
export async function evaluateProcessMetrics(s: ServerRef, p: ProcRef, m: { cpu: number; mem_mb: number }) {
  if (!p.monitored) return;
  const ctx = { serverId: s.id, groupId: s.group_id, processId: p.id };
  for (const [metric, v, u] of [["process_cpu", m.cpu, "%"], ["process_mem", m.mem_mb, " MB"]] as const) {
    for (const rule of rulesFor(metric, ctx)) {
      await thresholdCheck(rule, `rule:${rule.id}:proc:${p.id}:${metric}`, v, () => ({
        category: "metric", serverId: s.id, processId: p.id, value: v,
        title: `${s.name}: ${p.display_name} ${metric === "process_cpu" ? "CPU" : "memory"} at ${Math.round(v)}${u}`,
        message: `${KIND_LABEL[p.kind] ?? p.kind} "${p.display_name}" on ${s.name} uses ${Math.round(v * 10) / 10}${u} — rule "${rule.name}": ${rule.operator} ${rule.threshold}${u}.`,
      }));
    }
  }
}

export async function serverOffline(s: ServerRef, offlineSinceMs: number | null, reason: string) {
  for (const rule of rulesFor("server_offline", { serverId: s.id, groupId: s.group_id })) {
    const fp = `rule:${rule.id}:server:${s.id}:offline`;
    if (offlineSinceMs === null) { await resolveByFingerprint(fp, "server is reachable again"); continue; }
    if (Date.now() - offlineSinceMs >= rule.duration_sec * 1000) {
      await raise({
        rule, fingerprint: fp, category: "offline", severity: rule.severity, serverId: s.id,
        title: `${s.name} is not reachable`,
        message: `The dashboard cannot connect to ${s.name}. The server may be down, the network may be broken, or the login details changed. Reason: ${reason}`,
      });
    }
  }
}

export type ProcEvent = "process_stopped" | "process_failed" | "process_restarted";
const EVENT_CATEGORY: Record<ProcEvent, string> = { process_stopped: "stopped", process_failed: "failed", process_restarted: "restarted" };

export async function processEvent(
  s: ServerRef, p: ProcRef, event: ProcEvent, detail: string, snapshot: () => Promise<unknown>,
) {
  if (!p.monitored) return;
  const rs = rulesFor(event, { serverId: s.id, groupId: s.group_id, processId: p.id });
  if (!rs.length) return;
  const snap0 = await snapshot().catch((e) => ({ error: String(e) }));
  // the exact command and folder it last ran with (recorded while it was running)
  let launch: { cmd?: string; cwd?: string; user?: string } | null = null;
  try { const l = one<{ lj: string | null }>("SELECT launch AS lj FROM processes WHERE id=$1", [p.id])?.lj; launch = l ? JSON.parse(l) : null; } catch { launch = null; }
  const launchText = launch?.cmd ? ` It was last started with \`${launch.cmd}\`${launch.cwd ? ` in ${launch.cwd}` : ""}${launch.user ? ` as ${launch.user}` : ""}.` : launch?.cwd ? ` It ran in ${launch.cwd}.` : "";
  const snap = launch ? { ...(snap0 as object), launch } : snap0;
  for (const rule of rs) {
    const what = KIND_LABEL[p.kind] ?? p.kind;
    const verb = event === "process_stopped" ? "stopped" : event === "process_failed" ? "crashed / failed" : "restarted";
    await raise({
      rule, fingerprint: `proc:${p.id}:${event}`, category: EVENT_CATEGORY[event], severity: rule.severity, event: true,
      serverId: s.id, processId: p.id,
      title: `${s.name}: ${p.display_name} ${verb}`,
      message: `The ${what} "${p.display_name}"${p.space === "sudo" ? " (sudo)" : ""} on ${s.name} ${verb}. ${detail}${launchText}`,
      snapshot: snap,
    });
  }
}

export async function processRecovered(p: ProcRef, s: ServerRef) {
  await resolveByFingerprint(`proc:${p.id}:process_stopped`, "running again");
  await resolveByFingerprint(`proc:${p.id}:process_failed`, "running again");
  void s;
}

export async function evaluateService(
  svc: { id: number; name: string; server_id: number | null },
  st: { total: number; failed: number; errRate: number; p95: number | null; avg: number | null; err5xx: number; bucket: string },
) {
  const ctx = { serviceId: svc.id, serverId: svc.server_id ?? undefined };
  for (const rule of rulesFor("err_5xx", ctx)) {
    await thresholdCheck(rule, `rule:${rule.id}:svc:${svc.id}:5xx`, st.err5xx, () => ({
      category: "requests", serviceId: svc.id, serverId: svc.server_id, value: st.err5xx,
      title: `${svc.name}: ${st.err5xx} server errors (5xx) in a minute`,
      message: `${st.err5xx} of ${st.total} ${svc.name} requests returned 5xx in the minute starting ${st.bucket}. Rule "${rule.name}": ${rule.operator} ${rule.threshold} per minute.`,
    }));
  }
  for (const rule of rulesFor("requests_low", ctx)) {
    await thresholdCheck(rule, `rule:${rule.id}:svc:${svc.id}:rpm`, st.total, () => ({
      category: "requests", serviceId: svc.id, serverId: svc.server_id, value: st.total,
      title: `${svc.name}: ${st.total} requests in a minute`,
      message: `${svc.name} handled ${st.total} requests in the minute starting ${st.bucket}. Rule "${rule.name}": ${rule.operator} ${rule.threshold} per minute.`,
    }));
  }
  if (st.avg != null) for (const rule of rulesFor("latency_avg", ctx)) {
    await thresholdCheck(rule, `rule:${rule.id}:svc:${svc.id}:avg`, st.avg, () => ({
      category: "requests", serviceId: svc.id, serverId: svc.server_id, value: st.avg,
      title: `${svc.name}: average response ${Math.round(st.avg!)} ms`,
      message: `${svc.name} answered in ${Math.round(st.avg!)} ms on average in the minute starting ${st.bucket}. Rule "${rule.name}": ${rule.operator} ${rule.threshold} ms.`,
    }));
  }
  for (const rule of rulesFor("failed_requests", ctx)) {
    await thresholdCheck(rule, `rule:${rule.id}:svc:${svc.id}:failed`, st.failed, () => ({
      category: "requests", serviceId: svc.id, serverId: svc.server_id, value: st.failed,
      title: `${svc.name}: ${st.failed} failed requests in a minute`,
      message: `${st.failed} of ${st.total} ${svc.name} requests failed in the minute starting ${st.bucket}. Limit: ${rule.threshold} per minute.`,
    }));
  }
  if (st.total >= 10) for (const rule of rulesFor("error_rate", ctx)) {
    await thresholdCheck(rule, `rule:${rule.id}:svc:${svc.id}:rate`, st.errRate, () => ({
      category: "requests", serviceId: svc.id, serverId: svc.server_id, value: st.errRate,
      title: `${svc.name}: ${st.errRate.toFixed(1)}% of requests failing`,
      message: `Users of ${svc.name} are seeing errors: ${st.errRate.toFixed(1)}% of requests failed (limit ${rule.threshold}%).`,
    }));
  }
  if (st.p95 != null) for (const rule of rulesFor("latency_p95", ctx)) {
    await thresholdCheck(rule, `rule:${rule.id}:svc:${svc.id}:p95`, st.p95, () => ({
      category: "requests", serviceId: svc.id, serverId: svc.server_id, value: st.p95,
      title: `${svc.name} is slow (${Math.round(st.p95!)} ms)`,
      message: `${svc.name} responses are slow: 95% of requests finish within ${Math.round(st.p95!)} ms, above your limit of ${rule.threshold} ms.`,
    }));
  }
}

/** Rules aimed at ONE endpoint of an API (scope = service + endpoint), evaluated per closed minute. */
export async function evaluateEndpoints(
  svc: { id: number; name: string; server_id: number | null },
  eps: { endpoint: string; total: number; failed: number; err5xx: number; avg: number | null }[], bucket: string,
) {
  const own = rules.filter((r) => r.scope_type === "service" && r.scope_id === svc.id && r.endpoint);
  for (const rule of own) {
    const e = eps.find((x) => x.endpoint === rule.endpoint) ?? { endpoint: rule.endpoint!, total: 0, failed: 0, err5xx: 0, avg: null };
    const v = rule.metric === "failed_requests" ? e.failed : rule.metric === "err_5xx" ? e.err5xx : rule.metric === "requests_low" ? e.total
      : rule.metric === "error_rate" ? (e.total >= 10 ? (e.failed / e.total) * 100 : null)
      : rule.metric === "latency_avg" || rule.metric === "latency_p95" ? e.avg : null;
    if (v == null) continue;
    await thresholdCheck(rule, `rule:${rule.id}:svc:${svc.id}:ep:${rule.endpoint}`, v, () => ({
      category: "requests", serviceId: svc.id, serverId: svc.server_id, value: v,
      title: `${svc.name} ${rule.endpoint}: ${rule.name}`,
      message: `Endpoint ${rule.endpoint} of ${svc.name}, minute starting ${bucket}: ${Math.round(v * 10) / 10} (${e.total} requests, ${e.failed} failed). Rule "${rule.name}": ${rule.operator} ${rule.threshold}.`,
    }));
  }
}

/** Housekeeping: "restarted" alerts are events — auto-resolve when no new restart for 15 minutes. */
export async function housekeeping() {
  const rows = await q(
    `UPDATE alerts SET status='resolved', resolved_at=unixepoch(), updated_at=unixepoch()
     WHERE category='restarted' AND status IN ${ACTIVE} AND updated_at < unixepoch() - 900 RETURNING *`);
  for (const r of rows) hub.broadcast("alert:update", r);
}
