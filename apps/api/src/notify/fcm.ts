import { createSign } from "node:crypto";
import { q, one } from "../db/index.js";
import { decrypt } from "../crypto.js";

/** Firebase Cloud Messaging HTTP v1 — service account JWT signed with node:crypto (no SDK needed). */
interface ServiceAccount { project_id: string; client_email: string; private_key: string; token_uri?: string }

let cached: { token: string; exp: number; email: string } | null = null;
const SEV_RANK: Record<string, number> = { info: 0, warning: 1, critical: 2 };
const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");

export async function getServiceAccount(): Promise<ServiceAccount | null> {
  const row = one<{ json: { enc: string } }>("SELECT json FROM settings WHERE key='fcm_service_account'");
  if (!row?.json?.enc) return null;
  try { return JSON.parse(decrypt(row.json.enc)!); } catch { return null; }
}

async function accessToken(sa: ServiceAccount): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  if (cached && cached.email === sa.client_email && cached.exp - 120 > now) return cached.token;
  const aud = sa.token_uri ?? "https://oauth2.googleapis.com/token";
  const unsigned = `${b64u(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${b64u(JSON.stringify({
    iss: sa.client_email, scope: "https://www.googleapis.com/auth/firebase.messaging", aud, iat: now, exp: now + 3600,
  }))}`;
  const sig = createSign("RSA-SHA256").update(unsigned).sign(sa.private_key);
  const res = await fetch(aud, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${unsigned}.${b64u(sig)}` }),
  });
  const j: any = await res.json();
  if (!res.ok) throw new Error(`OAuth failed: ${j.error_description ?? j.error ?? res.status}`);
  cached = { token: j.access_token, exp: now + (j.expires_in ?? 3600), email: sa.client_email };
  return cached.token;
}

export async function sendPush(
  msg: { title: string; body: string; severity: string; data?: Record<string, string> },
  alertId: number | null,
  onlyTokenIds?: number[],
): Promise<{ sent: number; failed: number; configured: boolean }> {
  const sa = await getServiceAccount();
  if (!sa) return { sent: 0, failed: 0, configured: false };
  const subs = await q<{ id: number; token: string; min_severity: string }>(
    "SELECT id, token, min_severity FROM fcm_subscribers WHERE enabled" + (onlyTokenIds ? " AND id IN (SELECT value FROM json_each($1))" : ""),
    onlyTokenIds ? [onlyTokenIds] : [],
  );
  const targets = subs.filter((s) => (SEV_RANK[msg.severity] ?? 1) >= (SEV_RANK[s.min_severity] ?? 1));
  if (!targets.length) return { sent: 0, failed: 0, configured: true };
  const token = await accessToken(sa);
  let sent = 0, failed = 0;
  await Promise.all(targets.map(async (s) => {
    try {
      const res = await fetch(`https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ message: {
          token: s.token,
          notification: { title: msg.title, body: msg.body },
          data: { severity: msg.severity, ...(msg.data ?? {}) },
          android: { priority: "HIGH", notification: { channel_id: "server_alerts" } },
          apns: { headers: { "apns-priority": "10" }, payload: { aps: { sound: "default" } } },
        } }),
      });
      if (!res.ok) throw new Error((await res.text()).slice(0, 300));
      sent++;
      await q("UPDATE fcm_subscribers SET last_success=unixepoch(), last_error=NULL WHERE id=$1", [s.id]);
      await q("INSERT INTO notifications(alert_id, channel, target, ok) VALUES ($1,'fcm',$2,true)", [alertId, String(s.id)]);
    } catch (e: any) {
      failed++;
      await q("UPDATE fcm_subscribers SET last_error=$2 WHERE id=$1", [s.id, String(e.message ?? e)]);
      await q("INSERT INTO notifications(alert_id, channel, target, ok, error) VALUES ($1,'fcm',$2,false,$3)", [alertId, String(s.id), String(e.message ?? e)]);
    }
  }));
  return { sent, failed, configured: true };
}
