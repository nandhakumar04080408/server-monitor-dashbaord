// Azure cost data, read with a service principal (client credentials) from the Cost Management Query and Forecast APIs.
// Needs AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET and AZURE_SUBSCRIPTION_ID (several: comma-separated) in .env,
// and the app registration needs the "Cost Management Reader" (or Reader) role on each subscription.
// Azure refreshes cost data a few times a day and throttles the API hard, so answers are cached (AZURE_COST_CACHE_MIN).
import { envNum } from "../config.js";

const env = (n: string) => (process.env[n] ?? "").trim();
export const azureConfig = {
  tenantId: env("AZURE_TENANT_ID"),
  clientId: env("AZURE_CLIENT_ID"),
  clientSecret: env("AZURE_CLIENT_SECRET"),
  subscriptions: env("AZURE_SUBSCRIPTION_ID").split(/[\s,;]+/).filter(Boolean),
  // other Azure clouds (Government, China) use other hosts
  loginHost: (env("AZURE_LOGIN_HOST") || "https://login.microsoftonline.com").replace(/\/$/, ""),
  managementHost: (env("AZURE_MANAGEMENT_HOST") || "https://management.azure.com").replace(/\/$/, ""),
  cacheMs: Math.max(1, envNum("AZURE_COST_CACHE_MIN", 60)) * 60000,
};
const API = "2023-11-01";

export function azureMissing(): string[] {
  const c = azureConfig;
  return [["AZURE_TENANT_ID", c.tenantId], ["AZURE_CLIENT_ID", c.clientId], ["AZURE_CLIENT_SECRET", c.clientSecret],
    ["AZURE_SUBSCRIPTION_ID", c.subscriptions.length ? "x" : ""]].filter(([, v]) => !v).map(([n]) => n);
}

export class AzureError extends Error { constructor(message: string, public status = 502) { super(message); } }

// ---------------- sign-in ----------------
let token: { value: string; until: number } | null = null;
async function accessToken(): Promise<string> {
  if (token && token.until > Date.now()) return token.value;
  const c = azureConfig;
  const res = await fetch(`${c.loginHost}/${encodeURIComponent(c.tenantId)}/oauth2/v2.0/token`, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "client_credentials", client_id: c.clientId, client_secret: c.clientSecret, scope: `${c.managementHost}/.default` }),
    signal: AbortSignal.timeout(20000),
  }).catch((e) => { throw new AzureError(`Cannot reach Azure sign-in: ${e.message}`); });
  const j: any = await res.json().catch(() => ({}));
  if (!res.ok || !j.access_token) {
    // the first line of Azure's description says what is wrong (bad secret, expired secret, unknown app) — never the secret itself
    const why = String(j.error_description ?? j.error ?? `HTTP ${res.status}`).split(/\r?\n/)[0].replace(/^AADSTS\d+:\s*/, "");
    throw new AzureError(`Azure sign-in failed: ${why}`, 502);
  }
  token = { value: j.access_token, until: Date.now() + (Number(j.expires_in) || 3600) * 1000 - 120000 };
  return token.value;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
// Azure limits cost queries per tenant (longer periods cost more of the limit): they are sent one at a time, never in a burst
let chain: Promise<unknown> = Promise.resolve();
function call(url: string, body?: unknown): Promise<any> {
  const p = chain.then(() => send(url, body), () => send(url, body));
  chain = p.catch(() => undefined);
  return p;
}
async function send(url: string, body?: unknown, attempt = 0): Promise<any> {
  const res = await fetch(url, {
    method: body === undefined ? "GET" : "POST",
    headers: { authorization: `Bearer ${await accessToken()}`, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(60000),
  }).catch((e) => { throw new AzureError(`Cannot reach Azure: ${e.message}`); });
  if (res.status === 429 && attempt < 3) {
    // throttled: wait as long as Azure asks (at most 60 s), then try again
    const h = res.headers;
    const wait = Number(h.get("x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after") ?? h.get("x-ms-ratelimit-microsoft.costmanagement-entity-retry-after")
      ?? h.get("x-ms-ratelimit-microsoft.costmanagement-tenant-retry-after") ?? h.get("retry-after") ?? 10);
    await sleep(Math.min(60, Math.max(2, wait || 15)) * 1000);
    return send(url, body, attempt + 1);
  }
  if (res.status === 401 && attempt < 1) { token = null; return send(url, body, attempt + 1); }
  const j: any = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = j?.error?.message ?? j?.message ?? `HTTP ${res.status}`;
    if (res.status === 403) throw new AzureError(`Azure refused access: ${msg} — give the app registration the "Cost Management Reader" role on the subscription.`, 403);
    if (res.status === 429) throw new AzureError("Azure is throttling cost queries right now — try again in a minute.", 429);
    throw new AzureError(`Azure: ${msg}`, res.status >= 500 ? 502 : 400);
  }
  return j;
}

// ---------------- subscriptions ----------------
let subsMemo: { at: number; list: { id: string; name: string }[] } | null = null;
export async function subscriptions(): Promise<{ id: string; name: string }[]> {
  if (subsMemo && Date.now() - subsMemo.at < 6 * 3600000) return subsMemo.list;
  const list = await Promise.all(azureConfig.subscriptions.map(async (id) => {
    try { const j = await call(`${azureConfig.managementHost}/subscriptions/${encodeURIComponent(id)}?api-version=2022-12-01`); return { id, name: String(j.displayName ?? id) }; }
    catch { return { id, name: `Subscription …${id.slice(-4)}` }; }   // no Reader role: the cost API may still work
  }));
  subsMemo = { at: Date.now(), list };
  return list;
}

/** What the page breaks costs down / filters by. Resource: each VM, disk, IP … (its full resource id). */
export const DIMENSIONS: Record<string, string> = { ServiceName: "Service", ResourceGroupName: "Resource group", ResourceId: "Resource" };

/** "/subscriptions/…/resourcegroups/rg-web/providers/…" → "rg-web" ("(none)" when it has none) */
export const rgOf = (id: string) => /\/resourcegroups\/([^/]+)/i.exec(id)?.[1]?.toLowerCase() ?? "(none)";

/** GET an Azure Resource Manager path (e.g. a VM's properties); needs the Reader role on it. */
export function armGet(path: string, apiVersion: string): Promise<any> {
  return call(`${azureConfig.managementHost}${path}${path.includes("?") ? "&" : "?"}api-version=${apiVersion}`);
}

/** "20261103" / "2026-11-01T00:00:00" → "2026-11-03" / "2026-11-01" */
export const dayOf = (v: unknown) => { const s = String(v ?? ""); return /^\d{8}$/.test(s) ? `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}` : s.slice(0, 10) || null; };

/** POST a Cost Management request for one subscription (query / forecast), following nextLink pages. */
export async function costApi(sub: string, kind: "query" | "forecast", body: unknown): Promise<{ columns: string[]; rows: any[][] }> {
  let url: string | null = `${azureConfig.managementHost}/subscriptions/${encodeURIComponent(sub)}/providers/Microsoft.CostManagement/${kind}?api-version=${API}`;
  let columns: string[] = []; const rows: any[][] = [];
  for (let page = 0; url && page < 200; page++) {
    const j: any = await call(url, body);
    if (!columns.length) columns = (j?.properties?.columns ?? []).map((c: any) => String(c.name));
    for (const r of j?.properties?.rows ?? []) rows.push(r);
    url = j?.properties?.nextLink || null;
  }
  return { columns, rows };
}
