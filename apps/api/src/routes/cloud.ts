// Cloud cost (Azure): status, month summary, cost breakdowns, filter values and each user's saved views.
// Every number comes from the local copy kept by the background sync (cloud/sync.ts): answers are immediate.
import type { FastifyInstance, FastifyReply } from "fastify";
import { z } from "zod";
import { q, one, run } from "../db/index.js";
import { azureConfig, azureMissing, subscriptions, AzureError, DIMENSIONS, costApi, armGet, rgOf } from "../cloud/azure.js";
import { syncState, syncAzure, historyFrom } from "../cloud/sync.js";
import { getBudget, setBudget, checkBudget } from "../cloud/budget.js";
import { resourceTypeOf, typeLabel } from "../ai/snapshot.js";
import { partOwner } from "../cloud/prices.js";

const DAY = 86400000;
/** longer periods are shown per month: a bar per day gets unreadable */
export const MAX_DAILY = 62;
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
const ms = (d: string) => Date.parse(`${d}T00:00:00Z`);
const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Use a date like 2026-01-31");
const groupBy = z.string().max(200).refine((g) => g === "none" || g in DIMENSIONS, "Break down by service, resource group or resource");
const filters = z.array(z.object({ dim: groupBy, values: z.array(z.string().max(1000)).max(100) })).max(10).default([]);
const COL: Record<string, string> = { ServiceName: "service", ResourceGroupName: "rg", ResourceId: "resource" };
/** per-resource numbers live in their own copy: used when the page breaks down or filters by resource */
const tableFor = (g: string, fs: { dim: string; values: string[] }[]) =>
  g === "ResourceId" || fs.some((f) => f.dim === "ResourceId" && f.values.length) ? "azure_cost_res_daily" : "azure_cost_daily";

const queryBody = z.object({
  subscription: z.string().min(1).max(100).default("all"),
  from: date, to: date,
  granularity: z.enum(["Daily", "Monthly", "None"]).default("Daily"),
  groupBy: groupBy.default("ServiceName"),
  filters,
  top: z.number().int().min(1).max(20).default(7),     // series drawn in the chart; the rest add up to "Other"
  compare: z.boolean().default(true),                   // also the period of the same length just before
  combine: z.boolean().default(false),                  // by resource: each VM together with its disks, network card, IP …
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
    sql += ` AND ${COL[f.dim]} IN (${f.values.map((v) => { p.push(f.dim === "ResourceGroupName" || f.dim === "ResourceId" ? v.toLowerCase() : v); return `$${p.length}`; }).join(",")})`;
  }
  return [sql, p];
}
const currencyOf = (sub: string) => one<{ c: string }>(`SELECT currency AS c FROM azure_cost_months WHERE currency<>'' ${sub === "all" ? "" : "AND sub=$1"} ORDER BY month DESC LIMIT 1`, sub === "all" ? [] : [sub])?.c ?? "";
const fetchedAt = () => syncState.lastSync || null;

/** For resource ids: the VM each disk / network card / public IP / NSG … belongs to. What Azure says first (a disk's
 *  managedBy, a network card's VM, a public IP's card — read nightly, see partOwner), in any resource group; a part Azure
 *  shows used by something else than a VM belongs to no VM. Otherwise by name: a resource in the same resource group
 *  whose name starts with the VM's name ("web-01_OsDisk_1_…", "web-01-ip", "web-01123"); the longest VM name wins. */
/** Every VM ever billed, with the last day it had compute cost. A VM stopped or deleted months ago still owns the disks
 *  and IP it left behind, so they are matched to it (and shown as its leftovers) rather than as loose resources.
 *  Re-read when a sync copied new per-resource costs. */
let vmMemo: { v: string; list: Map<string, string> } | null = null;
export function knownVms(): Map<string, string> {
  const v = String(one<{ v: number | null }>("SELECT max(res_at) AS v FROM azure_cost_months")?.v ?? "") + "|" + String(one<{ n: number }>("SELECT count(*) AS n FROM azure_cost_months")?.n ?? 0);
  if (vmMemo?.v !== v) vmMemo = { v, list: new Map(q<{ k: string; last: string }>(`SELECT resource AS k, max(day) AS last FROM azure_cost_res_daily
      WHERE resource LIKE '%/providers/microsoft.compute/virtualmachines/%' AND cost > 0 GROUP BY resource`).filter((r) => r.k.split("/").length === 9).map((r) => [r.k, r.last])) };
  return vmMemo.list;
}

export function vmParents(ids: string[]): Map<string, string> {
  const uniq = [...new Set(ids)];
  const vms = [...new Set([...uniq, ...knownVms().keys()])].filter((k) => k.includes("/providers/microsoft.compute/virtualmachines/") && k.split("/").length === 9);
  const byRg = new Map<string, { id: string; name: string }[]>();
  for (const v of vms) { const g = v.slice(0, v.indexOf("/providers/")); (byRg.get(g) ?? byRg.set(g, []).get(g)!).push({ id: v, name: v.split("/").pop()! }); }
  const out = new Map<string, string>();
  for (const k of uniq) {
    if (vms.includes(k) || !k.startsWith("/subscriptions/")) continue;
    const own = partOwner(k);
    if (own.state === "used") {
      if (own.owner && /\/providers\/microsoft\.compute\/virtualmachines\/[^/]+$/.test(own.owner)) out.set(k, own.owner);
      continue;
    }
    const i = k.indexOf("/providers/");
    const cand = byRg.get(i > 0 ? k.slice(0, i) : "") ?? [];
    const n = k.split("/").pop()!;
    const vm = cand.filter((v) => v.name.length >= 3 && n.startsWith(v.name) && n !== v.name).sort((a, b) => b.name.length - a.name.length)[0];
    if (vm) out.set(k, vm.id);
  }
  return out;
}

// ---------------- one resource: meters & properties (read from Azure, kept 1 h) ----------------
const memo = new Map<string, { at: number; v: any }>();
async function cached<T>(key: string, ttl: number, f: () => Promise<T>): Promise<T> {
  const m = memo.get(key);
  if (m && Date.now() - m.at < ttl) return m.v;
  const v = await f();
  memo.set(key, { at: Date.now(), v });
  if (memo.size > 500) memo.delete(memo.keys().next().value!);
  return v;
}
/** What a resource is charged for in a period (e.g. "D2s v3" compute hours, "P10 LRS" disk, outbound data), most first. */
async function resourceMeters(sub: string, id: string, from: string, to: string) {
  try {
    const meters = await cached(`m|${id}|${from}|${to}`, 3600000, async () => {
      const body = (qty: boolean) => ({
        type: "ActualCost", timeframe: "Custom", timePeriod: { from: `${from}T00:00:00Z`, to: `${to}T23:59:59Z` },
        dataset: { granularity: "None",
          aggregation: { totalCost: { name: "Cost", function: "Sum" }, ...(qty ? { qty: { name: "UsageQuantity", function: "Sum" } } : {}) },
          grouping: [{ type: "Dimension", name: "Meter" }, { type: "Dimension", name: "MeterCategory" }],
          filter: { dimensions: { name: "ResourceId", operator: "In", values: [id] } } },
      });
      // the usage quantity is not offered for every subscription type: without it, cost only
      const r = await costApi(sub, "query", body(true)).catch((e) => (e instanceof AzureError && e.status === 400 ? costApi(sub, "query", body(false)) : Promise.reject(e)));
      const ci = (n: string[]) => r.columns.findIndex((c) => n.includes(c));
      const iCost = ci(["Cost", "PreTaxCost", "CostUSD"]), iQty = ci(["UsageQuantity", "qty"]), iMeter = ci(["Meter"]), iCat = ci(["MeterCategory"]);
      return r.rows.map((x) => ({ meter: String(x[iMeter] ?? "") || "(other)", category: String(x[iCat] ?? ""), cost: Number(x[iCost]) || 0, quantity: iQty >= 0 ? Number(x[iQty]) : null }))
        .filter((x) => x.cost !== 0 || (x.quantity ?? 0) > 0).sort((a, b) => b.cost - a.cost);
    });
    return { meters, metersError: null as string | null };
  } catch (e: any) {
    return { meters: [], metersError: e instanceof AzureError ? e.message : `Reading the charges from Azure failed: ${e?.message ?? e}` };
  }
}
/** VM: size, OS, image, power state, location; disk: size, tier, attached or not. Needs the Reader role (else null + why). */
async function resourceInfo(id: string, type: string): Promise<{ fields: [string, string][]; error: string | null } | null> {
  if (type !== "microsoft.compute/virtualmachines" && type !== "microsoft.compute/disks") return null;
  try {
    return await cached(`i|${id}`, 30 * 60000, async () => {
      const fields: [string, string][] = [];
      if (type === "microsoft.compute/virtualmachines") {
        const j = await armGet(`${id}?$expand=instanceView`, "2024-07-01");
        const p = j.properties ?? {};
        const power = (p.instanceView?.statuses ?? []).find((s: any) => String(s.code).startsWith("PowerState/"))?.displayStatus;
        const img = p.storageProfile?.imageReference;
        fields.push(["Size", p.hardwareProfile?.vmSize ?? "—"], ["State", power ?? "—"], ["Location", j.location ?? "—"],
          ["OS", [p.storageProfile?.osDisk?.osType, p.instanceView?.osName, p.instanceView?.osVersion].filter(Boolean).join(" · ") || "—"]);
        if (img?.offer) fields.push(["Image", [img.publisher, img.offer, img.sku].filter(Boolean).join(" / ")]);
        if (p.priority && p.priority !== "Regular") fields.push(["Priority", p.priority]);
        const tags = Object.entries(j.tags ?? {}).map(([k, v]) => `${k}=${v}`).join(", ");
        if (tags) fields.push(["Tags", tags]);
      } else {
        const j = await armGet(id, "2023-10-02");
        const p = j.properties ?? {};
        fields.push(["Size", p.diskSizeGB != null ? `${p.diskSizeGB} GB` : "—"], ["Tier", j.sku?.name ?? "—"], ["State", p.diskState ?? "—"],
          ["Attached to", j.managedBy ? String(j.managedBy).split("/").pop()! : "nothing (unattached: still billed)"], ["Location", j.location ?? "—"]);
      }
      return { fields, error: null };
    });
  } catch (e: any) {
    return { fields: [], error: e instanceof AzureError && e.status === 403
      ? "Properties need the Reader role on the subscription (costs need only Cost Management Reader)." : String(e?.message ?? e) };
  }
}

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
    const daily = new Map(q<{ day: string; c: number }>(`SELECT day, sum(cost) AS c FROM ${tableFor("", f)} WHERE ${w} GROUP BY day`, p).map((r) => [r.day, r.c]));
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
    const T = tableFor(b.groupBy, b.filters);
    const combine = b.combine && b.groupBy === "ResourceId";
    // combined: a VM's disks and IPs are billed under other services (Storage, Virtual Network …), so they are read without
    // the service filter and kept when the VM they belong to passes it ("Virtual Machines" → each VM with all its parts)
    const fs = combine ? b.filters.filter((f) => f.dim !== "ServiceName") : b.filters;
    const [cw, cp] = combine ? where(b.subscription, b.from, b.to, fs) : [w, p];
    let timed = q<{ d: string; k: string; c: number }>(`SELECT ${bucket} AS d, ${key} AS k, sum(cost) AS c FROM ${T} WHERE ${cw} GROUP BY 1, 2`, cp);
    let prevRows: { k: string; c: number }[] | null = null;
    if (b.compare) {
      const [pw, pp] = where(b.subscription, prevFrom, prevTo, fs);
      prevRows = q<{ k: string; c: number }>(`SELECT ${key} AS k, sum(cost) AS c FROM ${T} WHERE ${pw} GROUP BY 1`, pp);
    }
    const parts = new Map<string, Set<string>>();   // VM → the resources added to it
    if (combine) {
      const parent = vmParents([...timed.map((r) => r.k), ...(prevRows ?? []).map((r) => r.k)]);
      const allowed = b.filters.some((f) => f.dim === "ServiceName" && f.values.length)
        ? new Set(q<{ k: string }>(`SELECT DISTINCT resource AS k FROM ${T} WHERE ${w}`, p).map((r) => r.k)) : null;
      const up = (k: string) => parent.get(k) ?? k;
      // "Virtual Machines" also shows a stopped / deleted VM whose disks or IP are still billed (its leftovers)
      const vmFilter = b.filters.some((f) => f.dim === "ServiceName" && f.values.some((v) => /virtual machines/i.test(v)));
      const keep = (k: string) => !allowed || allowed.has(up(k)) || (vmFilter && parent.has(k));
      for (const [child, vm] of parent) (parts.get(vm) ?? parts.set(vm, new Set()).get(vm)!).add(child);
      timed = timed.filter((r) => keep(r.k)).map((r) => ({ ...r, k: up(r.k) }));
      if (prevRows) prevRows = prevRows.filter((r) => keep(r.k)).map((r) => ({ ...r, k: up(r.k) }));
    }
    const byKey = new Map<string, number>();
    for (const r of timed) byKey.set(r.k, (byKey.get(r.k) ?? 0) + r.c);
    let prevBy: Map<string, number> | null = null;
    if (prevRows) { prevBy = new Map(); for (const r of prevRows) prevBy.set(r.k, (prevBy.get(r.k) ?? 0) + r.c); }
    const keys = [...byKey].sort((x, y) => y[1] - x[1]);
    const top = new Set(keys.slice(0, b.top).map(([k]) => k));
    const points = new Map<string, number>();
    if (b.granularity !== "None") for (const r of timed) { const k = `${r.d}|${top.has(r.k) ? r.k : "Other"}`; points.set(k, (points.get(k) ?? 0) + r.c); }
    const partsOf = (k: string) => [...(parts.get(k) ?? [])].map((id) => id.split("/").pop()!);
    const hf = historyFrom();
    return {
      currency: currencyOf(b.subscription), fetchedAt: fetchedAt(), from: b.from, to: b.to, prevFrom, prevTo,
      // the copy may not reach back that far yet (first sync still running) — the page says so
      historyFrom: hf ? `${hf}-01` : null,
      total: keys.reduce((s, [, c]) => s + c, 0), prevTotal: prevBy ? [...prevBy.values()].reduce((s, c) => s + c, 0) : null,
      series: [...top, ...(keys.length > b.top ? ["Other"] : [])],
      rows: keys.slice(0, 500).map(([k, cost]) => ({ key: k, cost, prev: prevBy ? prevBy.get(k) ?? 0 : null,
        ...(b.groupBy === "ResourceId" ? { type: k.startsWith("/subscriptions/") ? typeLabel(resourceTypeOf(k)) : "Other charges" } : {}),
        ...(combine && parts.has(k) ? { parts: partsOf(k) } : {}) })),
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
      values: q<{ value: string; cost: number }>(`SELECT ${col} AS value, sum(cost) AS cost FROM ${tableFor(dim, [])} WHERE ${w} GROUP BY 1 ORDER BY 2 DESC LIMIT 1000`, p) };
  });

  /** One resource (a VM, disk, IP …): its daily cost in a period and the period before, what it is charged for (meters, read
   *  from Azure), its properties (VMs and disks), resources that look like parts of it, and the monitored server it is. */
  app.get<{ Querystring: { id?: string; from?: string; to?: string } }>("/api/cloud/azure/resource", async (req, reply) => {
    if (notConfigured(reply)) return;
    const id = String(req.query.id ?? "").trim().toLowerCase();
    if (!id.startsWith("/subscriptions/")) return reply.code(400).send({ error: "Choose a resource" });
    const from = date.parse(req.query.from), to = date.parse(req.query.to);
    if (from > to || (ms(to) - ms(from)) / DAY > 366) return reply.code(400).send({ error: "Choose a period of at most one year" });
    const len = Math.round((ms(to) - ms(from)) / DAY) + 1;
    const prevTo = iso(ms(from) - DAY), prevFrom = iso(ms(from) - len * DAY);
    const sub = /^\/subscriptions\/([^/]+)/.exec(id)![1];
    const parts = id.split("/");
    const name = parts[parts.length - 1];
    const type = resourceTypeOf(id);
    const rg = rgOf(id);

    const days = q<{ day: string; service: string; c: number }>("SELECT day, service, sum(cost) AS c FROM azure_cost_res_daily WHERE resource=$1 AND day >= $2 AND day <= $3 GROUP BY day, service ORDER BY day", [id, from, to]);
    const prevTotal = one<{ c: number }>("SELECT COALESCE(sum(cost), 0) AS c FROM azure_cost_res_daily WHERE resource=$1 AND day >= $2 AND day <= $3", [id, prevFrom, prevTo])!.c;
    const seen = one<{ first: string | null; last: string | null }>("SELECT min(day) AS first, max(day) AS last FROM azure_cost_res_daily WHERE resource=$1", [id])!;
    const now = new Date(), y = now.getUTCFullYear(), mo = now.getUTCMonth();
    const month = (a: number, b: number) => one<{ c: number }>("SELECT COALESCE(sum(cost), 0) AS c FROM azure_cost_res_daily WHERE resource=$1 AND day >= $2 AND day <= $3", [id, iso(a), iso(b)])!.c;
    const mtd = month(Date.UTC(y, mo, 1), Date.UTC(y, mo, now.getUTCDate())), lastMonth = month(Date.UTC(y, mo - 1, 1), Date.UTC(y, mo, 0));

    // resources named after it in the same resource group: a VM's OS / data disks, network card, public IP, NSG …
    const related = name.length >= 3 ? q<{ resource: string; c: number; service: string }>(`SELECT resource, sum(cost) AS c, max(service) AS service FROM azure_cost_res_daily
        WHERE sub=$1 AND rg=$2 AND resource<>$3 AND day >= $4 AND day <= $5 GROUP BY resource ORDER BY c DESC`, [sub, rg, id, from, to])
      .filter((r) => { const n = r.resource.split("/").pop()!; return n.startsWith(name) && n !== name; }).slice(0, 20) : [];

    // the monitored server this VM is (same name, or a host name starting with it), with its CPU / RAM over the last 7 days
    let server: any = null;
    if (type === "microsoft.compute/virtualmachines") {
      const s = one<{ id: number; name: string; host: string }>(`SELECT id, name, host FROM servers WHERE NOT deleting
          AND (lower(name) = $1 OR lower(host) = $1 OR lower(host) LIKE $1 || '.%') LIMIT 1`, [name]);
      if (s) {
        const since = Math.floor(Date.now() / 1000) - 7 * 86400;
        const m = one<any>(`SELECT round(sum(cpu_sum) * 0.1 / sum(n), 1) AS cpu_avg, round(max(cpu_max) / 10.0, 1) AS cpu_max,
            round(sum(ram_sum) * 0.1 / sum(n), 1) AS ram_avg, round(max(disk_sum * 1.0 / n) / 10.0, 1) AS disk_max
          FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2`, [s.id, since]);
        server = { id: s.id, name: s.name, ...m };
      }
    }

    const [meters, info] = await Promise.all([resourceMeters(sub, id, from, to), resourceInfo(id, type)]);
    return {
      id, name, type, typeLabel: typeLabel(type), rg, subscription: sub, currency: currencyOf(sub), from, to, prevFrom, prevTo,
      total: days.reduce((s, r) => s + r.c, 0), prevTotal, mtd, lastMonth, firstDay: seen.first, lastDay: seen.last,
      services: [...new Set(days.map((d) => d.service))],
      points: days.map((d) => ({ date: d.day, key: d.service, cost: d.c })),
      related: related.map((r) => ({ id: r.resource, name: r.resource.split("/").pop(), typeLabel: typeLabel(resourceTypeOf(r.resource)), service: r.service, cost: r.c })),
      server, ...meters, info,
    };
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
