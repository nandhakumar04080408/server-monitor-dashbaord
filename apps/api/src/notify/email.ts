// Alerts by email: the same alerts that are pushed to phones, sent through the mail server set on the Notifications page
// (any SMTP server; e.g. Gmail with an app password). The password is stored encrypted, never sent back to the browser.
import nodemailer, { type Transporter } from "nodemailer";
import { q, one } from "../db/index.js";
import { encrypt, decrypt } from "../crypto.js";

export interface SmtpSettings { host: string; port: number; user: string; from: string; dashboard_url: string }
interface Stored extends SmtpSettings { pass_enc: string | null }
/** always encrypted: TLS from the start on 465, STARTTLS required on any other port (never plain text) */
const implicitTls = (port: number) => port === 465;

const SEV_RANK: Record<string, number> = { info: 0, warning: 1, critical: 2 };
const SEV_LABEL: Record<string, string> = { info: "Info", warning: "Warning", critical: "Critical" };
const SEV_COLOR: Record<string, string> = { info: "#257de0", warning: "#d28e05", critical: "#dc3c3d" };

function stored(): Stored | null {
  const row = one<{ json: any }>("SELECT json FROM settings WHERE key='smtp'");
  const j = !row ? null : typeof row.json === "string" ? JSON.parse(row.json) : row.json;
  return j?.host ? j as Stored : null;
}

/** what the page shows: everything but the password */
export function smtpPublic() {
  const s = stored();
  return { configured: !!s, host: s?.host ?? "", port: s?.port ?? 465, user: s?.user ?? "",
    from: s?.from ?? "", dashboard_url: s?.dashboard_url ?? "", has_password: !!s?.pass_enc };
}

/** save the mail server; an empty password keeps the one stored */
export function saveSmtp(b: SmtpSettings & { password?: string }) {
  const cur = stored();
  const pass_enc = b.password ? encrypt(b.password) : cur?.pass_enc ?? null;
  const v: Stored = { host: b.host.trim(), port: b.port, user: b.user.trim(), from: b.from.trim(), dashboard_url: b.dashboard_url.trim().replace(/\/+$/, ""), pass_enc };
  q("INSERT INTO settings(key, json) VALUES ('smtp', $1) ON CONFLICT(key) DO UPDATE SET json=excluded.json", [JSON.stringify(v)]);
  transport = null;
}

let transport: { key: string; t: Transporter } | null = null;
function transporter(s: Stored): Transporter {
  const key = JSON.stringify([s.host, s.port, s.user, s.pass_enc]);
  if (transport?.key !== key) {
    transport = { key, t: nodemailer.createTransport({
      host: s.host, port: s.port, secure: implicitTls(s.port), requireTLS: !implicitTls(s.port),   // encrypted either way, or not sent at all
      auth: s.user ? { user: s.user, pass: decrypt(s.pass_enc) ?? "" } : undefined,
      connectionTimeout: 15000, greetingTimeout: 15000, socketTimeout: 30000,
    }) };
  }
  return transport.t;
}

/** what a recipient with "only for selected…" on gets: alerts of these servers / processes / APIs, and Cloud cost if ticked */
export interface Scope { servers?: number[]; processes?: number[]; services?: number[]; cost?: boolean }
export const parseScope = (v: unknown): Scope => { try { const s = typeof v === "string" ? JSON.parse(v) : v; return s && typeof s === "object" ? s as Scope : {}; } catch { return {}; } };

/** the alert's server, API, the process behind it (an API's mapped process) and that process's server */
function alertPlaces(alertId: number) {
  return one<{ category: string; server_id: number | null; service_id: number | null; process_id: number | null; process_server_id: number | null }>(
    `SELECT a.category, a.server_id, a.service_id, COALESCE(a.process_id, o.process_id) AS process_id, p.server_id AS process_server_id
     FROM alerts a LEFT JOIN omn_services o ON o.id = a.service_id LEFT JOIN processes p ON p.id = COALESCE(a.process_id, o.process_id) WHERE a.id = $1`, [alertId]);
}
function inScope(scope: Scope, at: NonNullable<ReturnType<typeof alertPlaces>>): boolean {
  const has = (list: number[] | undefined, id: number | null) => id != null && !!list?.includes(id);
  return (at.category === "cost" && !!scope.cost) || has(scope.servers, at.server_id) || has(scope.servers, at.process_server_id)
    || has(scope.processes, at.process_id) || has(scope.services, at.service_id);
}

const esc = (v: string) => v.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));

export async function sendEmail(
  msg: { title: string; body: string; severity: string; category?: string; alertId?: number | null },
  onlyIds?: number[],
): Promise<{ sent: number; failed: number; configured: boolean; error?: string }> {
  const s = stored();
  if (!s) return { sent: 0, failed: 0, configured: false };
  const rows = q<{ id: number; email: string; min_severity: string; scoped: number; scope: string }>(
    "SELECT id, email, min_severity, scoped, scope FROM email_recipients WHERE enabled" + (onlyIds ? " AND id IN (SELECT value FROM json_each($1))" : ""),
    onlyIds ? [JSON.stringify(onlyIds)] : []);
  // a real alert reaches a scoped recipient only when it is about one of their servers / processes / APIs (a test reaches everyone)
  const at = msg.alertId ? alertPlaces(msg.alertId) : null;
  const targets = rows.filter((r) => (SEV_RANK[msg.severity] ?? 1) >= (SEV_RANK[r.min_severity] ?? 1) && (!r.scoped || !at || inScope(parseScope(r.scope), at)));
  if (!targets.length) return { sent: 0, failed: 0, configured: true };

  const sev = SEV_LABEL[msg.severity] ?? msg.severity, color = SEV_COLOR[msg.severity] ?? "#6b6b6b";
  const link = s.dashboard_url ? (msg.category === "cost" ? `${s.dashboard_url}/cloud-cost` : `${s.dashboard_url}/alerts`) : "";
  const when = new Date().toUTCString();
  const subject = `[${sev}] ${msg.title}`;
  const text = `${sev}: ${msg.title}\n\n${msg.body}\n\n${when}${link ? `\nOpen the dashboard: ${link}` : ""}\n`;
  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px">
  <div style="border-left:4px solid ${color};padding:8px 12px;background:#f6f7f9">
    <div style="font-size:12px;color:${color};font-weight:600;text-transform:uppercase">${esc(sev)}</div>
    <div style="font-size:16px;font-weight:600;margin-top:2px">${esc(msg.title)}</div>
  </div>
  <p style="font-size:14px;line-height:1.5;white-space:pre-wrap">${esc(msg.body)}</p>
  <p style="font-size:12px;color:#6b6b6b">${esc(when)}${link ? ` · <a href="${esc(link)}">Open the dashboard</a>` : ""}</p>
</div>`;

  const t = transporter(s);
  let sent = 0, failed = 0, lastErr = "";
  // one message per person: recipients never see each other's address
  for (const r of targets) {
    try {
      await t.sendMail({ from: s.from || s.user, to: r.email, subject, text, html });
      sent++;
      q("UPDATE email_recipients SET last_success=unixepoch(), last_error=NULL WHERE id=$1", [r.id]);
      q("INSERT INTO notifications(alert_id, channel, target, ok) VALUES ($1,'email',$2,true)", [msg.alertId ?? null, String(r.id)]);
    } catch (e: any) {
      failed++; lastErr = String(e?.message ?? e).slice(0, 300);
      q("UPDATE email_recipients SET last_error=$2 WHERE id=$1", [r.id, lastErr]);
      q("INSERT INTO notifications(alert_id, channel, target, ok, error) VALUES ($1,'email',$2,false,$3)", [msg.alertId ?? null, String(r.id), lastErr]);
    }
  }
  return { sent, failed, configured: true, ...(failed && !sent ? { error: lastErr } : {}) };
}
