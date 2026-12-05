// Monthly Azure budget: one for the whole dashboard (all configured subscriptions), kept in settings.
// Checked after every cost sync and when the budget changes:
//   - this month's cost so far is over the budget        → critical alert "Azure budget exceeded" (+ push)
//   - the forecast for the month is over (warnForecast)  → warning alert "Azure cost heading over budget" (+ push)
// Each stays one alert while it holds and resolves by itself when it no longer does (budget raised, a new month).
import { q, one, run } from "../db/index.js";
import { raise, resolveByFingerprint, ACTIVE } from "../alerts/engine.js";
import { azureConfig, azureMissing } from "./azure.js";

export interface Budget { amount: number | null; warnForecast: boolean }
const DAY = 86400000;
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);

export function getBudget(): Budget {
  const row = one<{ json: unknown }>("SELECT json FROM settings WHERE key='azure_budget'");
  // the db layer already parses JSON columns; a plain string is parsed here
  try { const b: any = !row ? {} : typeof row.json === "string" ? JSON.parse(row.json) : row.json; return { amount: Number(b.amount) > 0 ? Number(b.amount) : null, warnForecast: b.warnForecast !== false }; }
  catch { return { amount: null, warnForecast: true }; }
}
export function setBudget(b: Budget) {
  run("INSERT INTO settings(key, json) VALUES ('azure_budget', $1) ON CONFLICT(key) DO UPDATE SET json=excluded.json", [JSON.stringify(b)]);
}

/** This month so far and the forecast for the month, all subscriptions together (the same numbers as the page's month summary). */
export function monthTotals(now = new Date()) {
  const y = now.getUTCFullYear(), m = now.getUTCMonth();
  const monthStart = Date.UTC(y, m, 1), monthEnd = Date.UTC(y, m + 1, 0), today = Date.UTC(y, m, now.getUTCDate());
  const mtd = one<{ c: number }>("SELECT coalesce(sum(cost), 0) AS c FROM azure_cost_daily WHERE day >= $1 AND day <= $2", [iso(monthStart), iso(today)])!.c;
  const month = iso(monthStart).slice(0, 7);
  const fcs = azureConfig.subscriptions.map((s) => one<{ total: number | null; month: string }>("SELECT total, month FROM azure_cost_forecast WHERE sub=$1", [s]));
  const azureFc = fcs.length && fcs.every((x) => x && x.month === month && x.total != null) ? fcs.reduce((s, x) => s + (x!.total ?? 0), 0) : null;
  const days = Math.round((monthEnd - monthStart) / DAY) + 1;
  const forecast = today >= monthEnd ? mtd : azureFc != null ? mtd + azureFc : (mtd / now.getUTCDate()) * days;
  const currency = one<{ c: string }>("SELECT currency AS c FROM azure_cost_months WHERE currency<>'' ORDER BY month DESC LIMIT 1")?.c ?? "";
  return { month, mtd, forecast, currency, hasData: !!one("SELECT 1 FROM azure_cost_months WHERE month=$1", [month]) };
}

const fmt = (v: number, cur: string) => { try { return new Intl.NumberFormat("en-IN", cur ? { style: "currency", currency: cur, maximumFractionDigits: 0 } : { maximumFractionDigits: 0 }).format(v); } catch { return v.toFixed(0); } };

export async function checkBudget() {
  if (azureMissing().length) return;
  const b = getBudget();
  const t = monthTotals();
  const exceeded = `cost:budget:exceeded:${t.month}`, heading = `cost:budget:forecast:${t.month}`;
  // alerts of earlier months, or of a budget that was removed, are over
  for (const p of ["cost:budget:exceeded:", "cost:budget:forecast:"]) await resolveByPrefixExcept(p, `${p}${t.month}`);
  if (!b.amount || !t.hasData) { await resolveByFingerprint(exceeded, "budget removed"); await resolveByFingerprint(heading, "budget removed"); return; }
  const budget = b.amount, money = (v: number) => fmt(v, t.currency);
  if (t.mtd > budget) {
    await resolveByFingerprint(heading, "the budget is now exceeded");
    await raise({ rule: null, fingerprint: exceeded, category: "cost", severity: "critical", value: t.mtd,
      title: "Azure budget exceeded",
      message: `Azure cost this month is ${money(t.mtd)} — ${money(t.mtd - budget)} over the monthly budget of ${money(budget)}. Forecast for the month: ${money(t.forecast)}.` });
    return;
  }
  await resolveByFingerprint(exceeded, `back within budget (${money(t.mtd)} of ${money(budget)})`);
  if (b.warnForecast && t.forecast > budget) {
    await raise({ rule: null, fingerprint: heading, category: "cost", severity: "warning", value: t.forecast,
      title: "Azure cost heading over budget",
      message: `The forecast for this month is ${money(t.forecast)} — ${money(t.forecast - budget)} more than the budget of ${money(budget)}. Spent so far: ${money(t.mtd)}, ${money(budget - t.mtd)} left.` });
  } else await resolveByFingerprint(heading, "forecast within budget");
}

/** resolve the alerts whose fingerprint starts with `prefix`, except `keep` (last month's budget alerts) */
async function resolveByPrefixExcept(prefix: string, keep: string) {
  const fps = q<{ fingerprint: string }>(`SELECT DISTINCT fingerprint FROM alerts WHERE fingerprint LIKE $1 AND fingerprint <> $2 AND status IN ${ACTIVE}`, [prefix + "%", keep]);
  for (const r of fps) await resolveByFingerprint(r.fingerprint, "a new month started");
}
