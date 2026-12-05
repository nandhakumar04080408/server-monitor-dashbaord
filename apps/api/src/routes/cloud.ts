// Cloud cost (Azure): status, month summary, cost breakdowns, filter values and each user's saved views.
// Every number comes from the local copy kept by the background sync (cloud/sync.ts): answers are immediate.
import type { FastifyInstance, FastifyReply } from "fastify";
import { z } from "zod";
import { q, one, run } from "../db/index.js";
import { azureConfig, azureMissing, subscriptions, AzureError, DIMENSIONS } from "../cloud/azure.js";
import { syncState, syncAzure, historyFrom } from "../cloud/sync.js";
import { getBudget, setBudget, checkBudget } from "../cloud/budget.js";

const DAY = 86400000;
/** longer periods are shown per month: a bar per day gets unreadable */
export const MAX_DAILY = 62;
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
const ms = (d: string) => Date.parse(`${d}T00:00:00Z`);
const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Use a date like 2026-01-31");
const groupBy = z.string().max(200).refine((g) => g === "none" || g in DIMENSIONS, "Break down by service or resource group");
const filters = z.array(z.object({ dim: groupBy, values: z.array(z.string().max(1000)).max(100) })).max(10).default([]);
const COL: Record<string, string> = { ServiceName: "service", ResourceGroupName: "rg" };

const queryBody = z.object({
  subscription: z.string().min(1).max(100).default("all"),
  from: date, to: date,
  granularity: z.enum(["Daily", "Monthly", "None"]).default("Daily"),
  groupBy: groupBy.default("ServiceName"),
  filters,
  top: z.number().int().min(1).max(20).default(7),     // series drawn in the chart; the rest add up to "Other"
  compare: z.boolean().default(true),                   // also the period of the same length just before
}).passthrough()
  .refine((b) => b.from <= b.to, "The start is after the end")
  .refine((b) => (ms(b.to) - ms(b.from)) / DAY <= 366, "Choose at most one year")
  .refine((b) => b.granularity !== "Daily" || (ms(b.to) - ms(b.from)) / DAY < MAX_DAILY, `Daily is for periods up to ${MAX_DAILY} days — choose Monthly`);

const notConfigured = (reply: FastifyReply) => {
  const missing = azureMissing();
  return missing.length ? reply.code(409).send({ error: `Azure is not set up: add ${missing.join(", ")} to .env and restart.`, missing }) : null;
};
/** WHERE for a subscription ("all" or one id), a period and the filters: [sql, params] */
function where(sub: string, from: string, to: string, fs: { dim: string; values: string[] }[]): [string, unknown[]] {
  const p: unknown[] = [from, to]; let sql = "day >= $1 AND day <= $2";
  if (sub !== "all") { p.push(sub); sql += ` AND sub = $${p.length}`; }
  for (const f of fs) {
    if (!f.values.length || !COL[f.dim]) continue;
    sql += ` AND ${COL[f.dim]} IN (${f.values.map((v) => { p.push(f.dim === "ResourceGroupName" ? v.toLowerCase() : v); return `$${p.length}`; }).join(",")})`;
  }
  return [sql, p];
}
const currencyOf = (sub: string) => one<{ c: string }>(`SELECT currency AS c FROM azure_cost_months WHERE currency<>'' ${sub === "all" ? "" : "AND sub=$1"} ORDER BY month DESC LIMIT 1`, sub === "all" ? [] : [sub])?.c ?? "";
const fetchedAt = () => syncState.lastSync || null;

const viewBody = z.object({
  name: z.string().trim().min(1).max(80),
  shared: z.boolean().default(false),
  config: z.record(z.unknown()).refine((c) => JSON.stringify(c).length < 20000, "View settings are too large"),
});

export async function cloudRoutes(app: FastifyInstance) {
  app.get("/api/cloud/azure/status", async () => {
    const missing = azureMissing();
    if (missing.length) return { configured: false, missing, subscriptions: [], dimensions: DIMENSIONS };
    const subs = await subscriptions().catch(() => azureConfig.subscriptions.map((id) => ({ id, name: `Subscription …${id.slice(-4)}` })));
    return { configured: true, missing: [], subscriptions: subs, dimensions: DIMENSIONS, cacheMin: azureConfig.cacheMs / 60000,
      sync: { ...syncState, historyFrom: historyFrom() }, budget: getBudget() };
  });

  /** The monthly budget (all subscriptions together): an admin sets it, everyone sees it; going over it raises an alert. */
  app.put("/api/cloud/budget", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({ amount: z.number().positive().max(1e12).nullable(), warnForecast: z.boolean().default(true) }).parse(req.body);
    setBudget(b);
    await checkBudget();
    return getBudget();
  });

  /** Fetch the current month from Azure now (the page's Refresh; at most once a minute). Returns at once; the page watches status. */
  app.post("/api/cloud/azure/sync", async (_req, reply) => {
    if (notConfigured(reply)) return;
    void syncAzure(true);
    return { ok: true };
  });

  /** This month so far, last month, the forecast for this month and the daily costs of both months. */
  app.get<{ Querystring: { subscription?: string; filters?: string } }>("/api/cloud/azure/summary", async (req, reply) => {
    if (notConfigured(reply)) return;
    const f = filters.parse(req.query.filters ? JSON.parse(req.query.filters) : []);
    const sub = req.query.subscription || "all";
    const now = new Date();
    const y = now.getUTCFullYear(), m = now.getUTCMonth();
    const monthStart = Date.UTC(y, m, 1), lastStart = Date.UTC(y, m - 1, 1), monthEnd = Date.UTC(y, m + 1, 0);
    const today = Date.UTC(y, m, now.getUTCDate());
    const [w, p] = where(sub, iso(lastStart), iso(today), f);
    const daily = new Map(q<{ day: string; c: number }>(`SELECT day, sum(cost) AS c FROM azure_cost_daily WHERE ${w} GROUP BY day`, p).map((r) => [r.day, r.c]));
    const sum = (a: number, b: number) => [...daily].reduce((s, [d, c]) => (ms(d) >= a && ms(d) <= b ? s + c : s), 0);
    const dayN = now.getUTCDate();
    const mtd = sum(monthStart, today);
    const lastMonth = sum(lastStart, monthStart - DAY);
    const lastMonthSoFar = sum(lastStart, Math.min(lastStart + (dayN - 1) * DAY, monthStart - DAY));
    // Azure's forecast is for the whole subscription: with a filter, or when it has none, the daily average so far is used
    const subs = sub === "all" ? azureConfig.subscriptions : [sub];
    const fcs = subs.map((s) => one<{ total: number | null; month: string }>("SELECT total, month FROM azure_cost_forecast WHERE sub=$1", [s]));
    const azureFc = !f.length && fcs.every((x) => x && x.month === iso(monthStart).slice(0, 7) && x.total != null) ? fcs.reduce((s, x) => s + (x!.total ?? 0), 0) : null;
    const days = Math.round((monthEnd - monthStart) / DAY) + 1;
    const forecast = today >= monthEnd ? { total: mtd, method: "azure" as const }
      : azureFc != null ? { total: mtd + azureFc, method: "azure" as const } : { total: (mtd / dayN) * days, method: "run-rate" as const };
    const series = (a: number, b: number) => { const out: { date: string; cost: number }[] = []; for (let t = a; t <= b; t += DAY) out.push({ date: iso(t), cost: daily.get(iso(t)) ?? 0 }); return out; };
    return {
      currency: currencyOf(sub), fetchedAt: fetchedAt(), monthStart: iso(monthStart), monthEnd: iso(monthEnd), today: iso(today),
      mtd, lastMonth, lastMonthSoFar, forecast,
      thisMonth: series(monthStart, today), previousMonth: series(lastStart, monthStart - DAY),
    };
  });

  /** Cost of a period broken down by service or resource group: totals per item (with the period before), and a time series of the top ones. */
  app.post("/api/cloud/azure/query", async (req, reply) => {
    if (notConfigured(reply)) return;
    const b = queryBody.parse(req.body);
    const len = Math.round((ms(b.to) - ms(b.from)) / DAY) + 1;
    const prevTo = iso(ms(b.from) - DAY), prevFrom = iso(ms(b.from) - len * DAY);
    const key = b.groupBy === "none" ? "'Total'" : COL[b.groupBy];
    const bucket = b.granularity === "Monthly" ? "substr(day, 1, 7) || '-01'" : "day";
    const [w, p] = where(b.subscription, b.from, b.to, b.filters);
    const timed = q<{ d: string; k: string; c: number }>(`SELECT ${bucket} AS d, ${key} AS k, sum(cost) AS c FROM azure_cost_daily WHERE ${w} GROUP BY 1, 2`, p);
    const byKey = new Map<string, number>();
    for (const r of timed) byKey.set(r.k, (byKey.get(r.k) ?? 0) + r.c);
    let prevBy: Map<string, number> | null = null;
    if (b.compare) {
      const [pw, pp] = where(b.subscription, prevFrom, prevTo, b.filters);
      prevBy = new Map(q<{ k: string; c: number }>(`SELECT ${key} AS k, sum(cost) AS c FROM azure_cost_daily WHERE ${pw} GROUP BY 1`, pp).map((r) => [r.k, r.c]));
    }
    const keys = [...byKey].sort((x, y) => y[1] - x[1]);
    const top = new Set(keys.slice(0, b.top).map(([k]) => k));
    const points = new Map<string, number>();
    if (b.granularity !== "None") for (const r of timed) { const k = `${r.d}|${top.has(r.k) ? r.k : "Other"}`; points.set(k, (points.get(k) ?? 0) + r.c); }
    const hf = historyFrom();
    return {
      currency: currencyOf(b.subscription), fetchedAt: fetchedAt(), from: b.from, to: b.to, prevFrom, prevTo,
      // the copy may not reach back that far yet (first sync still running) — the page says so
      historyFrom: hf ? `${hf}-01` : null,
      total: keys.reduce((s, [, c]) => s + c, 0), prevTotal: prevBy ? [...prevBy.values()].reduce((s, c) => s + c, 0) : null,
      series: [...top, ...(keys.length > b.top ? ["Other"] : [])],
      rows: keys.slice(0, 500).map(([k, cost]) => ({ key: k, cost, prev: prevBy ? prevBy.get(k) ?? 0 : null })),
      rowCount: keys.length,
      points: [...points].map(([k, cost]) => { const i = k.indexOf("|"); return { date: k.slice(0, i), key: k.slice(i + 1), cost }; }).sort((x, y) => x.date.localeCompare(y.date)),
    };
  });

  /** Values of service / resource group in a period, most expensive first — for the filter pickers. */
  app.get<{ Querystring: { subscription?: string; dim?: string; from?: string; to?: string } }>("/api/cloud/azure/values", async (req, reply) => {
    if (notConfigured(reply)) return;
    const dim = groupBy.parse(req.query.dim);
    const now = Date.now();
    const from = date.parse(req.query.from ?? iso(now - 90 * DAY)), to = date.parse(req.query.to ?? iso(now));
    const [w, p] = where(req.query.subscription || "all", from, to, []);
    const col = COL[dim] ?? "service";
    return { currency: currencyOf(req.query.subscription || "all"),
      values: q<{ value: string; cost: number }>(`SELECT ${col} AS value, sum(cost) AS cost FROM azure_cost_daily WHERE ${w} GROUP BY 1 ORDER BY 2 DESC LIMIT 1000`, p) };
  });

  // ---------------- saved views ----------------
  const uid = (req: any) => Number(req.user?.sub);
  const shape = (v: any, me: number, def: number | null) => ({ id: v.id, name: v.name, shared: !!v.shared, mine: v.user_id === me, owner: v.owner,
    is_default: v.id === def, config: JSON.parse(v.config), updated_at: v.updated_at });

  app.get("/api/cloud/views", async (req) => {
    const me = uid(req);
    const def = one<{ view_id: number }>("SELECT view_id FROM cost_view_defaults WHERE user_id=$1", [me])?.view_id ?? null;
    return q(`SELECT v.*, u.username AS owner FROM cost_views v LEFT JOIN users u ON u.id=v.user_id
              WHERE v.user_id=$1 OR v.shared=1 ORDER BY v.user_id<>$1, lower(v.name)`, [me]).map((v) => shape(v, me, def));
  });
  app.post("/api/cloud/views", async (req) => {
    const b = viewBody.parse(req.body);
    const r = one<{ id: number }>("INSERT INTO cost_views(user_id, name, config, shared) VALUES ($1,$2,$3,$4) RETURNING id", [uid(req), b.name, JSON.stringify(b.config), b.shared ? 1 : 0]);
    return { id: r!.id };
  });
  app.put<{ Params: { id: string } }>("/api/cloud/views/:id", async (req, reply) => {
    const b = viewBody.parse(req.body);
    const n = run("UPDATE cost_views SET name=$3, config=$4, shared=$5, updated_at=unixepoch() WHERE id=$1 AND user_id=$2",
      [Number(req.params.id), uid(req), b.name, JSON.stringify(b.config), b.shared ? 1 : 0]).changes;
    return n ? { ok: true } : reply.code(404).send({ error: "Only the owner can change this view" });
  });
  app.delete<{ Params: { id: string } }>("/api/cloud/views/:id", async (req, reply) => {
    const id = Number(req.params.id);
    if (!one("SELECT id FROM cost_views WHERE id=$1 AND user_id=$2", [id, uid(req)])) return reply.code(404).send({ error: "Only the owner can delete this view" });
    run("DELETE FROM cost_view_defaults WHERE view_id=$1", [id]);
    run("DELETE FROM cost_views WHERE id=$1", [id]);
    return { ok: true };
  });
  /** The view this user's page opens with (null: the built-in default). */
  app.put<{ Body: { view_id: number | null } }>("/api/cloud/views-default", async (req, reply) => {
    const id = req.body?.view_id == null ? null : Number(req.body.view_id);
    if (id == null) { run("DELETE FROM cost_view_defaults WHERE user_id=$1", [uid(req)]); return { ok: true }; }
    if (!one("SELECT id FROM cost_views WHERE id=$1 AND (user_id=$2 OR shared=1)", [id, uid(req)])) return reply.code(404).send({ error: "View not found" });
    run("INSERT INTO cost_view_defaults(user_id, view_id) VALUES ($1,$2) ON CONFLICT(user_id) DO UPDATE SET view_id=excluded.view_id", [uid(req), id]);
    return { ok: true };
  });
}
