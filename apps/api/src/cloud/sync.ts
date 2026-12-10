// Background copy of the Azure costs into SQLite: the daily cost per service and resource group of every configured
// subscription. The Cloud cost page reads only this copy, so it answers at once; Azure is asked in the background.
//  - first run: the current month first (the page is usable right away), then each older month back to AZURE_COST_HISTORY_MONTHS
//  - then every few minutes: a month is fetched again only when due — the current month every AZURE_COST_CACHE_MIN minutes,
//    a closed month until a few days after it ended (Azure still adjusts it), older months never again
//  - Refresh on the page fetches the current month now (at most once a minute)
import { one, run, tx } from "../db/index.js";
import { envNum } from "../config.js";
import { azureConfig, azureMissing, costApi, dayOf, rgOf, AzureError } from "./azure.js";
import { checkBudget } from "./budget.js";

const DAY = 86400000;
const HISTORY_MONTHS = Math.min(36, Math.max(1, envNum("AZURE_COST_HISTORY_MONTHS", 13)));
/** a closed month is fetched again until this long after its end (late usage and corrections) */
const SETTLE_MS = 5 * DAY;

const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
const monthKey = (t: number) => iso(t).slice(0, 7);
/** [first day, last day] of a YYYY-MM month (UTC ms) */
const bounds = (m: string) => { const [y, mo] = m.split("-").map(Number); return [Date.UTC(y, mo - 1, 1), Date.UTC(y, mo, 0)]; };

export const syncState = {
  running: false, done: 0, total: 0, current: "" as string,
  lastSync: 0, error: null as string | null,
  /** goes up whenever new numbers are stored: the page fetches again when it changes */
  version: 0,
};

/** the months to keep, newest first */
function monthsWanted(now = Date.now()): string[] {
  const d = new Date(now); const out: string[] = [];
  for (let i = 0; i <= HISTORY_MONTHS; i++) out.push(monthKey(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - i, 1)));
  return out;
}
function due(sub: string, m: string, now: number, forceCurrent: boolean): boolean {
  const row = one<{ fetched_at: number; res_at: number | null }>("SELECT fetched_at, res_at FROM azure_cost_months WHERE sub=$1 AND month=$2", [sub, m]);
  if (!row || row.res_at == null) return true;   // never read, or read before costs were copied per resource
  const [, end] = bounds(m);
  const current = m === monthKey(now);
  if (current && forceCurrent) return now - row.fetched_at > 60000;
  if (row.fetched_at > end + DAY + SETTLE_MS) return false;               // settled: final
  return now - row.fetched_at > azureConfig.cacheMs;
}

async function fetchMonth(sub: string, m: string, now: number) {
  const [start, end] = bounds(m);
  const to = Math.min(end, Date.UTC(new Date(now).getUTCFullYear(), new Date(now).getUTCMonth(), new Date(now).getUTCDate()));
  const r = await costApi(sub, "query", {
    type: "ActualCost", timeframe: "Custom", timePeriod: { from: `${iso(start)}T00:00:00Z`, to: `${iso(to)}T23:59:59Z` },
    dataset: { granularity: "Daily", aggregation: { totalCost: { name: "Cost", function: "Sum" } },
      grouping: [{ type: "Dimension", name: "ServiceName" }, { type: "Dimension", name: "ResourceGroupName" }] },
  });
  const ci = (n: string[]) => r.columns.findIndex((c) => n.includes(c));
  const iCost = ci(["Cost", "PreTaxCost", "CostUSD"]), iDate = ci(["UsageDate"]), iSvc = ci(["ServiceName"]), iRg = ci(["ResourceGroupName"]), iCur = ci(["Currency", "BillingCurrency"]);
  let currency = "";
  const rows = r.rows.map((x) => {
    if (iCur >= 0 && x[iCur]) currency ||= String(x[iCur]);
    return { day: dayOf(x[iDate]) ?? iso(start), service: String(x[iSvc] ?? "").trim() || "(none)", rg: String(x[iRg] ?? "").trim().toLowerCase() || "(none)", cost: Number(x[iCost]) || 0 };
  });
  // the same month per resource (each VM, disk, IP …): Azure allows two groupings per query, so a second query
  const rr = await costApi(sub, "query", {
    type: "ActualCost", timeframe: "Custom", timePeriod: { from: `${iso(start)}T00:00:00Z`, to: `${iso(to)}T23:59:59Z` },
    dataset: { granularity: "Daily", aggregation: { totalCost: { name: "Cost", function: "Sum" } },
      grouping: [{ type: "Dimension", name: "ResourceId" }, { type: "Dimension", name: "ServiceName" }] },
  });
  const cj = (n: string[]) => rr.columns.findIndex((c) => n.includes(c));
  const jCost = cj(["Cost", "PreTaxCost", "CostUSD"]), jDate = cj(["UsageDate"]), jRes = cj(["ResourceId"]), jSvc = cj(["ServiceName"]);
  const resRows = rr.rows.map((x) => {
    const resource = String(x[jRes] ?? "").trim().toLowerCase() || "(none)";
    return { day: dayOf(x[jDate]) ?? iso(start), service: String(x[jSvc] ?? "").trim() || "(none)", resource, rg: rgOf(resource), cost: Number(x[jCost]) || 0 };
  });
  tx(() => {
    run("DELETE FROM azure_cost_res_daily WHERE sub=$1 AND day >= $2 AND day <= $3", [sub, iso(start), iso(end)]);
    for (const x of resRows) run(`INSERT INTO azure_cost_res_daily(sub, day, service, rg, resource, cost) VALUES ($1,$2,$3,$4,$5,$6)
      ON CONFLICT(sub, day, service, resource) DO UPDATE SET cost = cost + excluded.cost`, [sub, x.day, x.service, x.rg, x.resource, x.cost]);
    run("DELETE FROM azure_cost_daily WHERE sub=$1 AND day >= $2 AND day <= $3", [sub, iso(start), iso(end)]);
    for (const x of rows) run(`INSERT INTO azure_cost_daily(sub, day, service, rg, cost) VALUES ($1,$2,$3,$4,$5)
      ON CONFLICT(sub, day, service, rg) DO UPDATE SET cost = cost + excluded.cost`, [sub, x.day, x.service, x.rg, x.cost]);
    run(`INSERT INTO azure_cost_months(sub, month, fetched_at, currency, res_at) VALUES ($1,$2,$3,$4,$3)
      ON CONFLICT(sub, month) DO UPDATE SET fetched_at=excluded.fetched_at, res_at=excluded.res_at, currency=CASE WHEN excluded.currency<>'' THEN excluded.currency ELSE currency END`,
      [sub, m, Date.now(), currency]);
  });
}

async function fetchForecast(sub: string, now: number) {
  const d = new Date(now);
  const tomorrow = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1), end = Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0);
  let total: number | null = 0;
  if (tomorrow > end) total = 0;
  else {
    try {
      const r = await costApi(sub, "forecast", {
        type: "ActualCost", timeframe: "Custom", timePeriod: { from: `${iso(tomorrow)}T00:00:00Z`, to: `${iso(end)}T23:59:59Z` },
        dataset: { granularity: "Daily", aggregation: { totalCost: { name: "Cost", function: "Sum" } } }, includeActualCost: false, includeFreshPartialCost: false,
      });
      const iCost = r.columns.findIndex((c) => ["Cost", "PreTaxCost", "CostUSD"].includes(c));
      total = r.rows.length ? r.rows.reduce((s, x) => s + (Number(x[iCost]) || 0), 0) : null;
    } catch (e) { if (e instanceof AzureError && e.status === 403) throw e; total = null; }   // no forecast (too little history): run rate
  }
  run(`INSERT INTO azure_cost_forecast(sub, month, total, fetched_at) VALUES ($1,$2,$3,$4)
    ON CONFLICT(sub) DO UPDATE SET month=excluded.month, total=excluded.total, fetched_at=excluded.fetched_at`, [sub, monthKey(now), total, Date.now()]);
}

let lastForce = 0;
/** One sync round: fetches what is due, newest month first. Safe to call often; only one round runs at a time. */
export async function syncAzure(forceCurrent = false) {
  if (syncState.running || azureMissing().length) return;
  if (forceCurrent) { if (Date.now() - lastForce < 60000) return; lastForce = Date.now(); }
  const now = Date.now();
  const subs = azureConfig.subscriptions;
  const wanted = monthsWanted(now);
  // forget subscriptions that are no longer configured and months past the history kept
  if (subs.length) {
    run(`DELETE FROM azure_cost_daily WHERE sub NOT IN (${subs.map((_, i) => `$${i + 1}`).join(",")}) OR day < $${subs.length + 1}`, [...subs, `${wanted[wanted.length - 1]}-01`]);
    run(`DELETE FROM azure_cost_res_daily WHERE sub NOT IN (${subs.map((_, i) => `$${i + 1}`).join(",")}) OR day < $${subs.length + 1}`, [...subs, `${wanted[wanted.length - 1]}-01`]);
    run(`DELETE FROM azure_cost_months WHERE sub NOT IN (${subs.map((_, i) => `$${i + 1}`).join(",")}) OR month < $${subs.length + 1}`, [...subs, wanted[wanted.length - 1]]);
  }
  const jobs: { sub: string; m: string }[] = [];
  for (const m of wanted) for (const sub of subs) if (due(sub, m, now, forceCurrent)) jobs.push({ sub, m });
  const forecastDue = subs.filter((s) => {
    const f = one<{ month: string; fetched_at: number }>("SELECT month, fetched_at FROM azure_cost_forecast WHERE sub=$1", [s]);
    return !f || f.month !== monthKey(now) || now - f.fetched_at > azureConfig.cacheMs || (forceCurrent && now - f.fetched_at > 60000);
  });
  if (!jobs.length && !forecastDue.length) return;
  Object.assign(syncState, { running: true, done: 0, total: jobs.length, error: null });
  try {
    for (const j of jobs) {
      syncState.current = j.m;
      await fetchMonth(j.sub, j.m, now);
      syncState.done++; syncState.version++;
      // the current month is in: the forecast next, so the month summary is complete early
      if (j.m === monthKey(now) && forecastDue.includes(j.sub)) { await fetchForecast(j.sub, now); forecastDue.splice(forecastDue.indexOf(j.sub), 1); syncState.version++; }
    }
    for (const s of forecastDue) { await fetchForecast(s, now); syncState.version++; }
    syncState.lastSync = Date.now();
    await checkBudget();
  } catch (e: any) {
    syncState.error = e instanceof AzureError ? e.message : `Reading Azure costs failed: ${e?.message ?? e}`;
  } finally {
    syncState.running = false; syncState.current = "";
  }
}

/** Start the background sync (no-op until the four AZURE_ settings are in .env). */
export function startAzureSync(log: (m: string) => void) {
  if (azureMissing().length) return;
  const last = one<{ t: number }>("SELECT max(fetched_at) AS t FROM azure_cost_months")?.t;
  if (last) syncState.lastSync = last;
  const tick = () => syncAzure().then(() => checkBudget()).catch((e) => log(`Azure cost sync: ${e?.message ?? e}`));
  setTimeout(tick, 3000);
  setInterval(tick, 5 * 60000).unref();
}

/** the oldest copied day, when the whole wanted history is not in yet */
export function historyFrom(): string | null {
  return one<{ m: string }>("SELECT min(month) AS m FROM azure_cost_months")?.m ?? null;
}
