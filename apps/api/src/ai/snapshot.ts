// The data an AI analysis is given: built from the dashboard's own copy of the numbers (no call to Azure or the servers),
// written as compact text the model reads well, and stored with the report exactly as sent ("Data sent" on the page).
// Mainly Azure cost — per resource by its Azure name ("staging-server", its disks, IP …) — and, for scope "all", the
// servers, processes, APIs and alerts. Host names, IP addresses, subscription ids and credentials are never included.
import { q, one } from "../db/index.js";
import { monthTotals, getBudget } from "../cloud/budget.js";
import { azureMissing } from "../cloud/azure.js";
import { vmParents, knownVms } from "../routes/cloud.js";
import { azureCtx, vmOf, buildCloud } from "./insights.js";
import { alertBursts, oversizedByHistory } from "./decide.js";
import { sizingHistory, resizedAt, SIZING_MIN_DAYS } from "./history.js";
import { manager } from "../monitor/manager.js";
import { windowSummary, endpointTable } from "../omn/analytics.js";

const DAY = 86400000;
const ms = (d: string) => Date.parse(`${d}T00:00:00Z`);
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
const r2 = (v: number) => Math.round(v * 100) / 100;
const pct = (a: number, b: number) => (b > 0 ? `${a >= b ? "+" : ""}${Math.round(((a - b) / b) * 100)}%` : a > 0 ? "new" : "–");
/** the text given to a model is capped (a local 8B model with a 32k context needs room to answer) */
export const MAX_SNAPSHOT_CHARS = 60000;

/** "microsoft.compute/virtualmachines" from a resource id ("" for charges without one);
 *  a child resource: ".../providers/microsoft.sql/servers/s1/databases/db1" → "microsoft.sql/servers/databases" */
export function resourceTypeOf(id: string): string {
  const p = id.toLowerCase().split("/"), i = p.indexOf("providers");
  return i > 0 && p.length > i + 3 ? [p[i + 1], ...p.slice(i + 2).filter((_, j) => j % 2 === 0)].join("/") : "";
}
const TYPES: Record<string, string> = {
  "microsoft.compute/virtualmachines": "Virtual machine", "microsoft.compute/disks": "Disk", "microsoft.compute/snapshots": "Disk snapshot",
  "microsoft.compute/images": "VM image", "microsoft.compute/virtualmachinescalesets": "VM scale set", "microsoft.compute/availabilitysets": "Availability set",
  "microsoft.network/publicipaddresses": "Public IP", "microsoft.network/networkinterfaces": "Network card", "microsoft.network/networksecuritygroups": "Network security group",
  "microsoft.network/virtualnetworks": "Virtual network", "microsoft.network/loadbalancers": "Load balancer", "microsoft.network/applicationgateways": "Application gateway",
  "microsoft.network/bastionhosts": "Bastion", "microsoft.network/natgateways": "NAT gateway", "microsoft.network/privateendpoints": "Private endpoint",
  "microsoft.network/dnszones": "DNS zone", "microsoft.network/privatednszones": "Private DNS zone", "microsoft.network/virtualnetworkgateways": "VPN gateway",
  "microsoft.network/frontdoors": "Front Door", "microsoft.cdn/profiles": "CDN / Front Door", "microsoft.network/azurefirewalls": "Firewall",
  "microsoft.storage/storageaccounts": "Storage account", "microsoft.web/sites": "App Service", "microsoft.web/serverfarms": "App Service plan",
  "microsoft.web/staticsites": "Static web app", "microsoft.sql/servers": "SQL server", "microsoft.sql/servers/databases": "SQL database",
  "microsoft.sql/managedinstances": "SQL managed instance", "microsoft.dbforpostgresql/flexibleservers": "PostgreSQL server", "microsoft.dbformysql/flexibleservers": "MySQL server",
  "microsoft.documentdb/databaseaccounts": "Cosmos DB", "microsoft.cache/redis": "Redis cache", "microsoft.containerservice/managedclusters": "Kubernetes (AKS)",
  "microsoft.containerregistry/registries": "Container registry", "microsoft.app/containerapps": "Container app", "microsoft.app/managedenvironments": "Container apps environment",
  "microsoft.keyvault/vaults": "Key vault", "microsoft.operationalinsights/workspaces": "Log Analytics workspace", "microsoft.insights/components": "Application Insights",
  "microsoft.recoveryservices/vaults": "Backup vault", "microsoft.automation/automationaccounts": "Automation account", "microsoft.cognitiveservices/accounts": "AI services",
  "microsoft.servicebus/namespaces": "Service Bus", "microsoft.eventhub/namespaces": "Event Hubs", "microsoft.logic/workflows": "Logic app",
  "microsoft.datafactory/factories": "Data factory", "microsoft.search/searchservices": "Search service", "microsoft.apimanagement/service": "API Management",
};
/** "Virtual machine", "Disk", "Public IP" … (the last part of the type when it is not a known one) */
export const typeLabel = (type: string) => TYPES[type] ?? (type ? type.split("/").pop()! : "Other charges");
const nameOf = (id: string) => (id.startsWith("/subscriptions/") ? id.split("/").pop()! : id);

export interface SnapshotOpts { scope: "cost" | "all"; from: string; to: string; question?: string | null }

/** The text a model is given for a period [from, to] (UTC days, inclusive). */
export function buildSnapshot(o: SnapshotOpts): string {
  const out: string[] = [];
  const len = Math.round((ms(o.to) - ms(o.from)) / DAY) + 1;
  const prevTo = iso(ms(o.from) - DAY), prevFrom = iso(ms(o.from) - len * DAY);
  out.push(`PERIOD: ${o.from} to ${o.to} (${len} day${len === 1 ? "" : "s"}, UTC). Compared with the previous ${len} day${len === 1 ? "" : "s"}: ${prevFrom} to ${prevTo}.`);
  out.push(`Generated: ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC`);
  out.push("", ...costSection(o.from, o.to, prevFrom, prevTo, len));
  if (o.scope === "all") out.push("", ...serverSection(o.from, o.to), "", ...apiSection(o.from, o.to), "", ...alertSection(o.from, o.to));
  let text = out.join("\n");
  if (text.length > MAX_SNAPSHOT_CHARS) text = `${text.slice(0, MAX_SNAPSHOT_CHARS)}\n… (data cut to fit the model)`;
  return text;
}

// ---------------- Azure cost ----------------
function costSection(from: string, to: string, prevFrom: string, prevTo: string, len: number): string[] {
  const L: string[] = ["## AZURE COST"];
  if (azureMissing().length) return [...L, "Azure cost is not set up on this dashboard."];
  const hasRes = !!one("SELECT 1 FROM azure_cost_res_daily WHERE day >= $1 AND day <= $2 LIMIT 1", [from, to]);
  const total = (a: string, b: string) => one<{ c: number }>("SELECT COALESCE(sum(cost), 0) AS c FROM azure_cost_daily WHERE day >= $1 AND day <= $2", [a, b])!.c;
  const cur = total(from, to), prev = total(prevFrom, prevTo);
  const currency = one<{ c: string }>("SELECT currency AS c FROM azure_cost_months WHERE currency<>'' ORDER BY month DESC LIMIT 1")?.c || "";
  if (!cur && !prev) return [...L, "No Azure cost copied for this period yet (the background sync may still be reading it)."];
  L.push(`Currency: ${currency || "unknown"}. All amounts are actual cost (Azure Cost Management, may lag ~1 day).`);
  L.push(`Total this period: ${r2(cur)} | previous period: ${r2(prev)} | change: ${pct(cur, prev)} | average per day: ${r2(cur / len)}`);

  const mt = monthTotals(), b = getBudget();
  L.push(`This month (${mt.month}) so far: ${r2(mt.mtd)} | forecast for the month: ${r2(mt.forecast)}${b.amount ? ` | monthly budget: ${r2(b.amount)} (${Math.round((mt.forecast / b.amount) * 100)}% of budget forecast)` : " | no budget set"}`);
  const lastMonth = (() => { const n = new Date(); const a = Date.UTC(n.getUTCFullYear(), n.getUTCMonth() - 1, 1), z = Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), 0); return total(iso(a), iso(z)); })();
  if (lastMonth) L.push(`Last full month: ${r2(lastMonth)}`);

  // daily totals (a long period is given per week so the text stays small)
  const daily = q<{ day: string; c: number }>("SELECT day, sum(cost) AS c FROM azure_cost_daily WHERE day >= $1 AND day <= $2 GROUP BY day ORDER BY day", [from, to]);
  if (daily.length) {
    const avg = cur / Math.max(1, daily.length);
    if (len <= 45) {
      L.push("", "Daily total (day: cost; * = 30%+ above the period's average):");
      L.push(daily.map((d) => `${d.day.slice(5)}: ${r2(d.c)}${d.c > avg * 1.3 ? "*" : ""}`).join(" | "));
    } else {
      const wk = new Map<string, number>();
      for (const d of daily) { const t = ms(d.day), w = iso(t - ((new Date(t).getUTCDay() + 6) % 7) * DAY); wk.set(w, (wk.get(w) ?? 0) + d.c); }
      L.push("", "Weekly total (week starting: cost):", [...wk].map(([w, c]) => `${w}: ${r2(c)}`).join(" | "));
    }
  }

  // by service and by resource group, with the previous period
  const grouped = (col: string, n: number) => {
    const now = q<{ k: string; c: number }>(`SELECT ${col} AS k, sum(cost) AS c FROM azure_cost_daily WHERE day >= $1 AND day <= $2 GROUP BY 1 ORDER BY 2 DESC`, [from, to]);
    const before = new Map(q<{ k: string; c: number }>(`SELECT ${col} AS k, sum(cost) AS c FROM azure_cost_daily WHERE day >= $1 AND day <= $2 GROUP BY 1`, [prevFrom, prevTo]).map((r) => [r.k, r.c]));
    const rows = now.slice(0, n).map((r) => `- ${r.k}: ${r2(r.c)} (${cur ? Math.round((r.c / cur) * 100) : 0}% of total; previous ${r2(before.get(r.k) ?? 0)}, ${pct(r.c, before.get(r.k) ?? 0)})`);
    const gone = [...before].filter(([k, c]) => c > 0 && !now.some((r) => r.k === k)).slice(0, 5).map(([k, c]) => `- ${k}: 0 (previous ${r2(c)}) — no cost any more`);
    return [...rows, ...gone];
  };
  const conclusionsAt = L.length;
  L.push("", "By service:", ...grouped("service", 15));
  L.push("", "By resource group:", ...grouped("rg", 10));

  if (!hasRes) { L.push("", "(Cost per resource is not copied for this period yet.)"); return L; }

  // per resource, each VM together with its disks / network card / IP (matched by name in the same resource group)
  const resNow = q<{ k: string; c: number; rg: string; svc: string; maxd: number; days: number }>(`SELECT resource AS k, sum(dc) AS c, max(rg) AS rg,
      max(svc) AS svc, max(dc) AS maxd, count(*) AS days
    FROM (SELECT resource, day, max(rg) AS rg, max(service) AS svc, sum(cost) AS dc FROM azure_cost_res_daily WHERE day >= $1 AND day <= $2 GROUP BY resource, day)
    GROUP BY resource ORDER BY c DESC`, [from, to]);
  const resPrev = new Map(q<{ k: string; c: number }>("SELECT resource AS k, sum(cost) AS c FROM azure_cost_res_daily WHERE day >= $1 AND day <= $2 GROUP BY 1", [prevFrom, prevTo]).map((r) => [r.k, r.c]));
  const parent = vmParents([...resNow.map((r) => r.k), ...resPrev.keys()]);
  const vmCost = new Map<string, { c: number; prev: number; parts: { name: string; type: string; c: number }[] }>();
  for (const r of resNow) {
    const vm = parent.get(r.k) ?? (resourceTypeOf(r.k) === "microsoft.compute/virtualmachines" ? r.k : null);
    if (!vm) continue;
    const e = vmCost.get(vm) ?? vmCost.set(vm, { c: 0, prev: 0, parts: [] }).get(vm)!;
    e.c += r.c;
    if (r.k !== vm) e.parts.push({ name: nameOf(r.k), type: typeLabel(resourceTypeOf(r.k)), c: r.c });
  }
  for (const [k, c] of resPrev) { const vm = parent.get(k) ?? (vmCost.has(k) ? k : null); if (vm && vmCost.has(vm)) vmCost.get(vm)!.prev += c; }

  // every VM ever billed: a VM stopped before this period still owns the disks / IP it left behind
  const known = knownVms();
  const rgOfVm = (id: string) => /\/resourcegroups\/([^/]+)/.exec(id)?.[1] ?? "?";
  const recentFrom = new Date(Date.parse(to) - 3 * 86400000).toISOString().slice(0, 10);
  const sizing: { k: "big" | "full" | "ok" | "few" | "none"; t: string }[] = [];
  if (vmCost.size) {
    L.push("", "Virtual machines — each with its own disks, network card, public IP … (name: total; parts):");
    const util = vmUtilization(from, to);
    const recentEnd = new Date(Date.parse(to) - 3 * 86400000).toISOString().slice(0, 10);
    for (const [vm] of [...vmCost].sort((a, b) => b[1].c - a[1].c)) {
      const u = util.get(vm), own = resNow.find((r) => r.k === vm)?.c ?? 0, last = knownVms().get(vm);
      if (own <= 0 || (last != null && last < recentEnd)) continue;   // stopped / deleted: under the leftovers, not sized
      const n = `${nameOf(vm)} (rg ${rgOfVm(vm)})`;
      if (!u) { sizing.push({ k: "none", t: `- ${n}: CANNOT BE JUDGED — not monitored by this dashboard` }); continue; }
      if (u.verdict.startsWith("too few")) { sizing.push({ k: "few", t: `- ${n}: CANNOT BE JUDGED YET — monitored as "${u.server}" — ${u.verdict}` }); continue; }
      sizing.push({ k: u.verdict.startsWith("LARGER") ? "big" : u.verdict.startsWith("AT ITS") ? "full" : "ok",
        t: `- ${n}: ${u.verdict} — monitored as "${u.server}", ${u.size}: CPU under ${u.cpu_p95}% and RAM under ${u.ram_p95}% for 95% of the time, CPU max ${u.cpu_max}% (${u.span})` });
    }
    for (const [vm, e] of [...vmCost].sort((a, b) => b[1].c - a[1].c).slice(0, 25)) {
      const n = nameOf(vm), u = util.get(vm);
      const vmOwn = resNow.find((r) => r.k === vm)?.c ?? 0;
      const lastCompute = known.get(vm);
      const gone = vmOwn <= 0 || (lastCompute != null && lastCompute < recentFrom);
      L.push(`- ${n} (rg ${rgOfVm(vm)}): ${r2(e.c)} (previous ${r2(e.prev)}, ${pct(e.c, e.prev)}); compute ${r2(vmOwn)}`
        + (gone ? ` — STOPPED OR DELETED: compute last billed ${lastCompute ?? "never in this copy"}, but its parts below are still billed` : "")
        + (e.parts.length ? `; ${e.parts.sort((a, b) => b.c - a.c).slice(0, 6).map((p) => `${p.type} ${p.name} ${r2(p.c)}`).join(", ")}` : "")
        + (u ? ` | monitored as server "${u.server}" (${u.size}): CPU avg ${u.cpu_avg}%, under ${u.cpu_p95}% for 95% of the time, max ${u.cpu_max}%; RAM avg ${u.ram_avg}%, under ${u.ram_p95}% for 95% of the time; disk ${u.disk_max}% full (${u.span}) → ${u.verdict}`
          : " | not monitored by this dashboard: its size cannot be judged (no CPU / RAM data)"));
    }
  }

  // the same VM name in more than one resource group: two different VMs (often an old one replaced by a new one)
  const byName = new Map<string, string[]>();
  for (const vm of new Set([...vmCost.keys()].filter((k) => known.has(k) || resourceTypeOf(k) === "microsoft.compute/virtualmachines"))) (byName.get(nameOf(vm)) ?? byName.set(nameOf(vm), []).get(nameOf(vm))!).push(vm);
  const twins = [...byName].filter(([, l]) => l.length > 1);
  if (twins.length) L.push("", "The same VM name in more than one resource group (different VMs — name them with their resource group):",
    ...twins.map(([n, l]) => `- ${n}: ${l.map((vm) => `rg ${rgOfVm(vm)} (compute last billed ${known.get(vm) ?? "?"})`).join("; ")}`));

  // a disk / IP / network card of a VM that is running is in use: never "unused"
  const inUse = (k: string) => {
    const vm = parent.get(k);
    if (!vm) return "";
    const last = known.get(vm);
    return last != null && last >= recentFrom ? ` — IN USE: part of the running VM ${nameOf(vm)} (rg ${rgOfVm(vm)})` : ` — LEFT OVER: its VM ${nameOf(vm)} (rg ${rgOfVm(vm)}) is stopped or deleted`;
  };
  L.push("", "Top resources by cost (name — type — resource group: cost, previous, change; peak day):");
  for (const r of resNow.slice(0, 30)) {
    const p = resPrev.get(r.k) ?? 0;
    L.push(`- ${nameOf(r.k)} — ${r.k.startsWith("/subscriptions/") ? typeLabel(resourceTypeOf(r.k)) : r.svc} — ${r.rg}: ${r2(r.c)}, previous ${r2(p)}, ${pct(r.c, p)}; peak ${r2(r.maxd)}/day over ${r.days} billed day(s)${inUse(r.k)}`);
  }

  const fresh = resNow.filter((r) => !resPrev.has(r.k) && r.c > 0).slice(0, 10);
  if (fresh.length) L.push("", "New this period (no cost in the previous period):", ...fresh.map((r) => `- ${nameOf(r.k)} (${typeLabel(resourceTypeOf(r.k))}, ${r.rg}): ${r2(r.c)}`));
  const stopped = [...resPrev].filter(([k, c]) => c > 0.5 && !resNow.some((r) => r.k === k)).sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (stopped.length) L.push("", "Cost stopped this period (billed before, nothing now):", ...stopped.map(([k, c]) => `- ${nameOf(k)} (${typeLabel(resourceTypeOf(k))}): previous ${r2(c)}`));

  // spikes: a resource's single day well above its own average for the period
  const spikes = resNow.filter((r) => r.days >= 3 && r.maxd > 2 * (r.c / r.days) && r.maxd - r.c / r.days > Math.max(1, cur / len * 0.05)).slice(0, 10);
  if (spikes.length) {
    L.push("", "Spikes (a day 2x+ the resource's own daily average):");
    for (const s of spikes) {
      const d = one<{ day: string }>("SELECT day FROM azure_cost_res_daily WHERE resource=$1 AND day >= $2 AND day <= $3 GROUP BY day ORDER BY sum(cost) DESC LIMIT 1", [s.k, from, to]);
      L.push(`- ${nameOf(s.k)} (${typeLabel(resourceTypeOf(s.k))}): ${r2(s.maxd)} on ${d?.day ?? "?"} vs average ${r2(s.c / s.days)}/day`);
    }
  }

  // disks / public IPs / snapshots not named after any VM: possibly left behind after a VM was deleted
  const loose = resNow.filter((r) => ["microsoft.compute/disks", "microsoft.network/publicipaddresses", "microsoft.compute/snapshots"].includes(resourceTypeOf(r.k)) && !parent.has(r.k));
  if (loose.length) L.push("", "Disks, public IPs and snapshots not named after any VM (may be unattached / left over — verify before deleting):",
    ...loose.slice(0, 15).map((r) => `- ${nameOf(r.k)} (${typeLabel(resourceTypeOf(r.k))}, ${r.rg}): ${r2(r.c)}`));

  // CONCLUSIONS, worked out here so a small model only has to explain them (it is unreliable at doing this itself)
  const left = (() => { try { return buildCloud(azureCtx()); } catch { return []; } })();
  const C: string[] = ["", "CONCLUSIONS (worked out by the dashboard from the numbers below — use these as they are, do not redo them):"];
  // what changed: the total, and the resources that moved it most (up and down) — "why did the cost go up?"
  const diff = [...new Set([...resNow.map((r) => r.k), ...resPrev.keys()])]
    .map((k) => ({ k, d: (resNow.find((r) => r.k === k)?.c ?? 0) - (resPrev.get(k) ?? 0), now: resNow.find((r) => r.k === k)?.c ?? 0, was: resPrev.get(k) ?? 0 }))
    .filter((x) => Math.abs(x.d) >= Math.max(1, Math.abs(cur - prev) * 0.03));
  const line = (x: typeof diff[number]) => `- ${nameOf(x.k)} (${x.k.startsWith("/subscriptions/") ? typeLabel(resourceTypeOf(x.k)) : "other charges"}, rg ${rgOfVm(x.k)}): ${r2(x.was)} → ${r2(x.now)} (${x.d > 0 ? "+" : ""}${r2(x.d)})${inUse(x.k)}`;
  const ups = diff.filter((x) => x.d > 0).sort((a, b) => b.d - a.d).slice(0, 5), downs = diff.filter((x) => x.d < 0).sort((a, b) => a.d - b.d).slice(0, 5);
  C.push(`Change: this period ${r2(cur)} vs the previous ${r2(prev)} — ${cur > prev ? `UP by ${r2(cur - prev)} (${pct(cur, prev)})` : cur < prev ? `DOWN by ${r2(prev - cur)} (${pct(cur, prev)})` : "unchanged"}.`);
  if (ups.length) C.push("Grew most:", ...ups.map(line));
  if (downs.length) C.push("Fell most:", ...downs.map(line));
  if (left.length) {
    C.push(`Savings available now — resources left over after their VM stopped or was deleted, about ${r2(left.reduce((t, f) => t + (f.saving ?? 0), 0))} a month in total:`,
      ...left.map((f) => `- ${f.title}. ${f.evidence}`));
  } else C.push("No resources left over after a VM stopped or was deleted.");
  if (sizing.length) {
    const big = sizing.filter((x) => x.k === "big").length, unk = sizing.filter((x) => x.k === "few" || x.k === "none").length;
    C.push(`VM size (judged by the monitored CPU / RAM only — a VM's cost says nothing about its size). In short: ${big ? `${big} VM(s) larger than their load needs` : "no VM is shown to be too big"}${unk ? `; ${unk} cannot be judged (not monitored, or too few days)` : ""}.`,
      ...sizing.map((x) => x.t));
  }
  L.splice(conclusionsAt, 0, ...C);
  return L;
}

/** CPU / RAM / disk of the monitored server behind each VM, matched like AI insights (the VM picked in the server's
 *  insights settings, else the server's name or OS host name), with a size verdict by the same rule as the nightly check. */
function vmUtilization(from: string, to: string) {
  type U = { server: string; size: string; cpu_avg: number; cpu_p95: number; cpu_max: number; ram_avg: number; ram_p95: number; disk_max: number; span: string; verdict: string };
  const out = new Map<string, U>();
  const a = Math.floor(ms(from) / 1000), z = Math.floor((ms(to) + DAY) / 1000);
  const az = azureCtx();
  for (const srv of q<{ id: number; name: string }>("SELECT id, name FROM servers WHERE NOT deleting")) {
    const vm = vmOf(srv.id, az);
    if (!vm) continue;
    const rows = q<{ c: number; r: number; d: number; cm: number; ts: number }>(`SELECT cpu_sum * 0.1 / n AS c, ram_sum * 0.1 / n AS r, disk_sum * 0.1 / n AS d, cpu_max / 10.0 AS cm, ts
      FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND ts < $3 AND n > 0 AND cpu_sum IS NOT NULL`, [srv.id, a, z]);
    if (rows.length < 12) continue;
    const p95 = (v: number[]) => { const x = [...v].sort((m, n) => m - n); return x[Math.min(x.length - 1, Math.floor(x.length * 0.95))]; };
    const avg = (v: number[]) => v.reduce((t, x) => t + x, 0) / v.length;
    const r1 = (v: number) => Math.round(v * 10) / 10;
    const c = rows.map((x) => x.c), r = rows.map((x) => x.r);
    const days = (Number(rows[rows.length - 1].ts) - Number(rows[0].ts)) / 1000 / 86400;   // ts: epoch ms from q()
    const u = { cpu_avg: r1(avg(c)), cpu_p95: r1(p95(c)), cpu_max: r1(Math.max(...rows.map((x) => x.cm ?? x.c))), ram_avg: r1(avg(r)), ram_p95: r1(p95(r)), disk_max: r1(Math.max(...rows.map((x) => x.d ?? 0))) };
    const live = manager.get(srv.id)?.live;
    const size = live?.cores ? `${live.cores} vCPU, ${live.ramTotalGb} GB RAM` : "size unknown";
    // the size verdict is the nightly sizing rule's: months of history since the VM's last resize, never one week
    const H = sizingHistory(srv.id, resizedAt(vm) ?? 0);
    const verdict = !H || H.days < SIZING_MIN_DAYS ? `too few days of history to judge its size (${H?.days ?? 0} of ${SIZING_MIN_DAYS})`
      : oversizedByHistory(H) ? `LARGER THAN ITS LOAD NEEDS over ${H.days} days: the busiest 5 minutes under ${Math.round(H.busyP95)}% in 95% of hours (highest ${Math.round(H.busyMax)}%), memory at most ${Math.round(H.ramMax)}% — see the right-size finding for the size and price`
      : H.busyP95 > 80 || H.ramMax > 90 ? "AT ITS LIMIT: busy most of the time — do not make it smaller"
      : `sized about right for its load over ${H.days} days`;
    out.set(vm, { server: srv.name, size, ...u, span: `${Math.max(1, Math.round(days))} day(s) of samples`, verdict });
  }
  return out;
}

// ---------------- servers / processes ----------------
function serverSection(from: string, to: string): string[] {
  const L = ["## SERVERS (monitored over SSH; CPU/RAM/disk from 5-minute samples, kept 7 days)"];
  const a = Math.floor(ms(from) / 1000), z = Math.floor((ms(to) + DAY) / 1000);
  const servers = q<{ id: number; name: string; status: string; enabled: number }>("SELECT id, name, status, enabled FROM servers WHERE NOT deleting ORDER BY sort_order, name");
  if (!servers.length) return [...L, "No servers."];
  for (const s of servers) {
    const m = one<any>(`SELECT round(sum(cpu_sum) * 0.1 / sum(n), 1) AS cpu_avg, round(max(cpu_max) / 10.0, 1) AS cpu_max, round(sum(ram_sum) * 0.1 / sum(n), 1) AS ram_avg,
        round(max(ram_sum * 1.0 / n) / 10.0, 1) AS ram_max, round(max(disk_sum * 1.0 / n) / 10.0, 1) AS disk_max, round(sum(load_sum) * 0.01 / sum(n), 2) AS load_avg
      FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND ts < $3`, [s.id, a, z]);
    const procs = q<{ status: string; n: number; restarts: number }>("SELECT status, count(*) AS n, sum(restarts) AS restarts FROM processes WHERE server_id=$1 AND NOT hidden AND (monitored OR kind='pm2') GROUP BY status", [s.id]);
    const down = q<{ display_name: string; kind: string; status: string }>(`SELECT display_name, kind, status FROM processes WHERE server_id=$1 AND NOT hidden AND (monitored OR kind='pm2')
      AND status NOT IN ('online', 'running', 'active', 'healthy') ORDER BY display_name LIMIT 8`, [s.id]);
    const restarts = q<{ display_name: string; restarts: number }>("SELECT display_name, restarts FROM processes WHERE server_id=$1 AND restarts > 0 AND NOT hidden ORDER BY restarts DESC LIMIT 5", [s.id]);
    L.push(`- ${s.name}: ${s.enabled ? s.status : "disabled"}`
      + (m?.cpu_avg != null ? ` | CPU avg ${m.cpu_avg}% max ${m.cpu_max}% | RAM avg ${m.ram_avg}% max ${m.ram_max}% | disk ${m.disk_max}% full | load avg ${m.load_avg}` : " | no samples in this period")
      + (procs.length ? ` | processes: ${procs.map((p) => `${p.n} ${p.status}`).join(", ")}` : ""));
    if (down.length) L.push(`    not running: ${down.map((p) => `${p.display_name} (${p.kind}, ${p.status})`).join(", ")}`);
    if (restarts.length) L.push(`    restart counters: ${restarts.map((p) => `${p.display_name} ${p.restarts}`).join(", ")}`);
  }
  return L;
}

// ---------------- APIs ----------------
function apiSection(from: string, to: string): string[] {
  const L = ["## APIs (from the web server access logs)"];
  const a = Math.floor(ms(from) / 1000), z = Math.floor((ms(to) + DAY) / 1000);
  const len = z - a;
  const svcs = q<{ id: number; name: string; server: string | null }>(`SELECT o.id, o.name, s.name AS server FROM omn_services o LEFT JOIN servers s ON s.id = o.server_id
    WHERE o.enabled AND NOT o.deleting ORDER BY o.sort_order, o.name`);
  if (!svcs.length) return [...L, "No APIs monitored."];
  for (const s of svcs.slice(0, 30)) {
    const w = windowSummary([s.id], a, z);
    if (!w.total) { L.push(`- ${s.name}${s.server ? ` (on ${s.server})` : ""}: no requests`); continue; }
    const p = windowSummary([s.id], a - len, a);
    L.push(`- ${s.name}${s.server ? ` (on ${s.server})` : ""}: ${w.total} requests (previous ${p.total}), failed ${w.failed} = ${w.error_rate?.toFixed(2)}%`
      + ` (4xx ${w.err_4xx}, 5xx ${w.err_5xx}, empty 200 ${w.empty_200}; previous ${p.error_rate?.toFixed(2) ?? "–"}%)`
      + (w.avg_ms != null ? ` | avg ${w.avg_ms} ms${w.p95_ms != null ? `, p95 ${w.p95_ms} ms` : ""}, max ${w.max_ms} ms` : ""));
    const worst = endpointTable([s.id], a, z, { sort: "failed", limit: 5 }).rows.filter((e: any) => e.failed > 0);
    if (worst.length) L.push(`    most failing: ${worst.map((e: any) => `${e.endpoint} ${e.failed}/${e.total} failed (5xx ${e.err_5xx})${e.avg_ms != null ? `, avg ${e.avg_ms} ms` : ""}`).join("; ")}`);
    const slow = endpointTable([s.id], a, z, { sort: "slow", limit: 3 }).rows.filter((e: any) => e.avg_ms != null && e.total >= 20);
    if (slow.length) L.push(`    slowest: ${slow.map((e: any) => `${e.endpoint} avg ${e.avg_ms} ms (${e.total} req)`).join("; ")}`);
  }
  return L;
}

// ---------------- alerts ----------------
function alertSection(from: string, to: string): string[] {
  const L = ["## ALERTS raised or active in the period"];
  const a = Math.floor(ms(from) / 1000), z = Math.floor((ms(to) + DAY) / 1000);
  const w = "created_at < $2 AND (resolved_at IS NULL OR resolved_at >= $1)";
  const sev = q<{ severity: string; n: number }>(`SELECT severity, count(*) AS n FROM alerts WHERE ${w} GROUP BY 1 ORDER BY 2 DESC`, [a, z]);
  if (!sev.length) return [...L, "None."];
  L.push(`By severity: ${sev.map((s) => `${s.severity} ${s.n}`).join(", ")}`);
  const bursts = alertBursts(a, z);
  if (bursts.length) L.push(`Unreachable at the same time (within 3 minutes): ${bursts.slice(-5).map((b) => `${new Date(b.at).toISOString().slice(0, 16).replace("T", " ")} UTC ${b.servers.join(", ")}`).join("; ")}`
    + " — several servers at once means the dashboard lost its own connection (its host, network or VPN), not the servers");
  const top = q<{ title: string; category: string; severity: string; n: number; occ: number; open: number; server: string | null }>(`SELECT a.title, a.category, a.severity,
      count(*) AS n, sum(a.occurrences) AS occ, sum(a.status <> 'resolved') AS open, max(s.name) AS server
    FROM alerts a LEFT JOIN servers s ON s.id = a.server_id WHERE ${w.replace(/created_at|resolved_at/g, (m) => `a.${m}`)}
    GROUP BY a.title, a.category, a.severity, a.server_id ORDER BY n DESC, occ DESC LIMIT 20`, [a, z]);
  L.push(...top.map((t) => `- [${t.severity}/${t.category}] ${t.title}${t.server ? ` — ${t.server}` : ""}: ${t.n} time(s), ${t.occ} occurrence(s)${t.open ? `, ${t.open} still open` : ""}`));
  return L;
}
