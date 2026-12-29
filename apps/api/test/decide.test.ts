// Decisions: VM sizes and list prices (parsed from a stubbed price list, no network), right-sizing with priced options,
// tight at peak hours (optimise before upscaling), API failures pinned to a client and a value in the URL, what is new
// since the previous scan, servers unreachable at the same time, and the decision report with its checked summary.
// Run: npx tsx --test test/decide.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-decide-")), "test.db");
const { migrate, run, q } = await import("../src/db/index.js");
const P = await import("../src/cloud/prices.js");
const D = await import("../src/ai/decide.js");
const R = await import("../src/ai/decisionReport.js");
const { buildServer, azureCtx, saveFindings } = await import("../src/ai/insights.js");
const { parseScan } = await import("../src/ai/scan.js");
const { rollupHours } = await import("../src/ai/history.js");
migrate(() => undefined);
after(() => setTimeout(() => process.exit(0), 50));

const now = Math.floor(Date.now() / 1000);
const H = 730;
const SUB = "/subscriptions/00000000-0000-0000-0000-000000000000";
const vmId = (rg: string, name: string) => `${SUB}/resourcegroups/${rg}/providers/microsoft.compute/virtualmachines/${name}`;
const day = (n: number) => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
/** a week of 5-minute samples: cpu(ts) and ram(ts) in % */
function metrics(serverId: number, cpu: (ts: number) => number, ram: (ts: number) => number) {
  const start = now - 7 * 86400;
  for (let ts = start - (start % 300); ts < now; ts += 300)
    run("INSERT INTO server_metrics_5m(server_id, ts, n, cpu_sum, cpu_max, ram_sum, disk_sum, load_sum, rx_sum, tx_sum) VALUES ($1,$2,1,$3,$4,$5,300,10,0,0)",
      [serverId, ts, Math.round(cpu(ts) * 10), Math.round(Math.min(100, cpu(ts) + 5) * 10), Math.round(ram(ts) * 10)]);
}

test("VM sizes: vCPUs, memory and the alternatives", () => {
  const e = P.parseSize("Standard_E8bs_v5")!;
  assert.deepEqual([e.vcpu, e.ramGb, e.flags.includes("b"), e.burst], [8, 64, true, false]);
  const d = P.parseSize("Standard_D4s_v3")!;
  assert.deepEqual([d.vcpu, d.ramGb], [4, 16]);
  assert.equal(P.parseSize("Standard_B2ms")!.burst, true);
  const c = P.candidates(d).map((x) => `${x.kind}:${x.size}`);
  for (const k of ["smaller:Standard_D2s_v3", "amd:Standard_D4as_v5", "newer:Standard_D4s_v5", "larger:Standard_D8s_v3"]) assert.ok(c.includes(k), `${k} in ${c}`);
});

test("list prices: Virtual Machines rows only, newest first, Linux, spot, reservations per hour", async () => {
  const item = (o: any) => ({ productName: "Virtual Machines DSv3 Series", skuName: "D4s v3", type: "Consumption", unitOfMeasure: "1 Hour", effectiveStartDate: "2024-01-01T00:00:00Z", ...o });
  const items = [
    item({ productName: "Cloud Services DSv3 Series", unitPrice: 1 }),                     // another product: ignored
    item({ unitPrice: 19.5 }), item({ unitPrice: 15, effectiveStartDate: "2020-01-01T00:00:00Z" }),   // the newest wins
    item({ productName: "Virtual Machines DSv3 Series Windows", unitPrice: 30 }),
    item({ skuName: "D4s v3 Spot", unitPrice: 4 }), item({ skuName: "D4s v3 Low Priority", unitPrice: 3 }),
    item({ type: "Reservation", reservationTerm: "1 Year", unitPrice: 12 * H * 11 }), item({ type: "Reservation", reservationTerm: "3 Years", unitPrice: 36 * H * 7 }),
  ];
  const real = globalThis.fetch;
  globalThis.fetch = (async () => new Response(JSON.stringify({ Items: items, NextPageLink: null }), { headers: { "content-type": "application/json" } })) as any;
  try {
    const p = await P._price.fetchVmPrice("centralindia", "Standard_D4s_v3", "INR", "linux");
    assert.deepEqual(p, { payg: 19.5, r1: 11, r3: 7, spot: 4 });
  } finally { globalThis.fetch = real; }
  assert.equal(P.diskTierAs("Premium_LRS", null, 128, "E"), "E10 LRS");
});

// ---- a server on a D4s_v3 that uses little: right-size with priced options ----
const RG = "rg-app", VM = vmId(RG, "web-1");
run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', 'example.com', 'monitor', 'key')");
metrics(1, () => 8, () => 20);
for (let i = 1; i <= 30; i++) run("INSERT INTO azure_cost_res_daily(sub, day, service, rg, resource, cost) VALUES ($1,$2,'Virtual Machines',$3,$4,470)", [SUB, day(i), RG, VM]);
run("INSERT INTO azure_res_info(resource, json, error, at) VALUES ($1,$2,NULL,$3)",
  [VM, JSON.stringify({ kind: "vm", size: "Standard_D4s_v3", location: "centralindia", os: "linux", power: "VM running", disks: [] }), Date.now()]);
const price = (size: string, month: number, r1: number | null = null) =>
  P._price.store(P._price.priceKey("vm", "centralindia", size, "INR", "linux"), { payg: month / H, r1: r1 == null ? null : r1 / H, r3: null, spot: null });
price("Standard_D4s_v3", 14243); price("Standard_D2s_v3", 7121); price("Standard_D4as_v5", 7528, 4645); price("Standard_D2as_v5", 3771, 2323);
price("Standard_D4s_v5", 13700); price("Standard_D8s_v3", 28486); price("Standard_D8as_v5", 15057);
price("Standard_B4ms", 12140); price("Standard_B2ms", 6077); price("Standard_E2s_v5", 8817); price("Standard_F4s_v2", 11530);
run("INSERT INTO azure_cost_months(sub, month, fetched_at, currency, res_at) VALUES ($1,$2,$3,'INR',$3)", [SUB, day(0).slice(0, 7), now]);

/** `days` of hourly history: every hour's busiest 5 minutes `busy`%, memory at most `ram`% */
function history(serverId: number, days: number, busy: (hr: number) => number, ram = 22) {
  run("DELETE FROM server_metrics_1h WHERE server_id=$1", [serverId]);
  const start = now - (now % 3600) - days * 86400;
  for (let hr = start; hr < now; hr += 3600)
    run("INSERT INTO server_metrics_1h(server_id, ts, n, cpu_avg, cpu_busy, cpu_max, ram_avg, ram_max, disk_max) VALUES ($1,$2,12,8,$3,$4,20,$5,30)", [serverId, hr, busy(hr), busy(hr) + 8, ram]);
}

test("VM size: never on a week of data", () => {
  rollupHours(0);   // the week of 5-minute samples, folded into hours
  const keys = buildServer(1, azureCtx(), null).findings.map((x) => x.key);
  assert.ok(!keys.includes("rightsize") && !keys.includes("vm-reserve"), `no size change on 7 days: ${keys}`);
});

test("VM size: on months of history, once, the same target while it fits, not soon after a resize", () => {
  history(1, 60, () => 12);
  let b = buildServer(1, azureCtx(), null);
  let f = b.findings.find((x) => x.key === "rightsize")!;
  assert.ok(f, `rightsize in ${b.findings.map((x) => x.key)}`);
  assert.equal(f.detail!.target, "Standard_D2as_v5");
  assert.ok(f.detail!.why!.some((w) => /each month's peak/.test(w)) && f.detail!.why!.some((w) => /over 6[01] days/.test(w)), f.detail!.why!.join(" | "));
  // a peak once a month (a report job at 60%) does not fit 2 vCPUs any more: the 4-vCPU AMD size instead
  history(1, 60, (hr) => (Math.floor(hr / 86400) % 30 === 0 && Math.floor(hr / 3600) % 24 === 1 ? 60 : 12));
  f = buildServer(1, azureCtx(), null).findings.find((x) => x.key === "rightsize")!;
  assert.ok(!f || !/D2as_v5|D2s_v3|B2ms/.test(f.title), `a monthly 60% peak needs more than 2 vCPU: ${f?.title}`);
  // resized 5 days ago: nothing about its size until it has settled
  history(1, 60, () => 12);
  run("INSERT INTO azure_vm_sizes(resource, size, since) VALUES ($1,'Standard_D8s_v3',$2), ($1,'Standard_D4s_v3',$3)", [VM, now - 90 * 86400, now - 5 * 86400]);
  const keys = buildServer(1, azureCtx(), null).findings.map((x) => x.key);
  assert.ok(!keys.includes("rightsize") && !keys.includes("vm-cheaper") && !keys.includes("vm-reserve"), `just resized: ${keys}`);
  run("DELETE FROM azure_vm_sizes");
});

test("right-size: the cheapest size that still fits, priced, with steps and a check", () => {
  history(1, 60, () => 12);
  const b = buildServer(1, azureCtx(), null);
  const f = b.findings.find((x) => x.key === "rightsize")!;
  assert.ok(f, `rightsize in ${b.findings.map((x) => x.key)}`);
  assert.match(f.title, /D2as_v5/);
  assert.equal(Math.round(f.saving!), 14243 - 3771);
  const pick = f.detail!.options!.find((o) => o.pick)!;
  assert.match(pick.option, /D2as_v5/);
  assert.equal(Math.round(pick.change!), 3771 - 14243);
  assert.ok(f.detail!.steps!.some((s) => /Resize/.test(s)) && f.detail!.verify);
  assert.ok(!b.findings.some((x) => x.key === "vm-reserve"), "no reservation before the size is settled");
  // stored with its detail, read back as an object
  saveFindings(1, b.findings);
  const row = q<{ detail: unknown }>("SELECT detail FROM ai_findings WHERE server_id=1 AND key='rightsize'")[0];
  assert.ok(typeof row.detail === "string" && JSON.parse(row.detail as string).options.length >= 2);
});

// ---- a server tight at 10–12 UTC, one process takes it ----
run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (2, 'api-1', 'example.com', 'monitor', 'key')");
const peak = (ts: number) => { const h = Math.floor(ts / 3600) % 24; return h >= 10 && h < 12; };
metrics(2, (ts) => (peak(ts) ? 92 : 20), () => 40);
run("INSERT INTO processes(id, server_id, kind, key, display_name, monitored) VALUES (20, 2, 'pm2', 'worker', 'worker', 1), (21, 2, 'pm2', 'api', 'api', 1)");
{
  const start = now - 7 * 86400;
  for (let ts = start - (start % 300); ts < now; ts += 300) {
    run("INSERT INTO process_metrics_5m(process_id, ts, n, cpu_sum, mem_sum, restarts) VALUES (20,$1,1,$2,300,0)", [ts, peak(ts) ? 600 : 20]);
    run("INSERT INTO process_metrics_5m(process_id, ts, n, cpu_sum, mem_sum, restarts) VALUES (21,$1,1,100,500,0)", [ts]);
  }
}

test("tight at peak hours: the hours, the process behind it, optimise first", () => {
  const b = buildServer(2, azureCtx(), null);
  const f = b.findings.find((x) => x.key === "peak-tight")!;
  assert.ok(f, `peak-tight in ${b.findings.map((x) => x.key)}`);
  assert.match(f.title, /10:00–12:00 UTC/);
  assert.ok(f.detail!.why!.some((w) => /worker 60%/.test(w)), f.detail!.why!.join(" | "));
  assert.match(f.detail!.options!.find((o) => o.pick)!.option, /^Optimise worker/);
  assert.ok(f.detail!.hours!.length >= 20);
  assert.ok(!b.findings.some((x) => x.key === "cpu-high"), "the hour-by-hour finding replaces the generic one");
});

// ---- API failures: one client, one value in the URL ----
run("INSERT INTO omn_services(id, name, server_id, log_path, path_regex) VALUES (5, 'maps', 2, '/var/log/x', '^/api/v1/')");
run("INSERT INTO api_endpoints(id, service_id, endpoint) VALUES (50, 5, '/api/v1/search'), (51, 5, '/api/v1/items/:id')");
{
  let seq = 0;
  for (let i = 0; i < 40; i++) run("INSERT INTO api_requests(service_id, ts, seq, status, ep_id, path, client_ip) VALUES (5,$1,$2,500,50,$3,'192.0.2.10')",
    [now - 3600 - i * 60, seq++, `/api/v1/search?unit=U7&token=secret${i}`]);
  for (let i = 0; i < 6; i++) run("INSERT INTO api_requests(service_id, ts, seq, status, ep_id, path, client_ip) VALUES (5,$1,$2,404,51,'/api/v1/items/1234',$3)",
    [now - 7200 - i * 60, seq++, `198.51.100.${i}`]);
  for (let i = 0; i < 60; i++) run("INSERT INTO api_requests(service_id, ts, seq, status, ep_id, path, client_ip) VALUES (5,$1,$2,200,50,$3,'198.51.100.9')",
    [now - 5000 - i * 30, seq++, `/api/v1/search?unit=U${i % 5}`]);
}

test("API failures pinned to a client and a value in the URL; secrets never shown", () => {
  const p = D.pinpoint(5, now - 7 * 86400)!;
  const text = p.why.join(" | ");
  assert.match(text, /46 failed requests/);
  assert.match(text, /192\.0\.2\.10/);
  assert.match(text, /unit=U7 — 100% of its 40 requests fail/);
  assert.ok(!/secret/.test(text) && !/token=/.test(text), text);
  assert.ok(p.options.some((o) => o.pick));
});

test("security: what is new since the previous scan", () => {
  const base = ["@@INFO", "cores\t2", "root\tyes", "@@PORTS", "tcp\t0.0.0.0:22\tusers:((\"sshd\",pid=1,fd=3))", "@@USERS", "group\tsudo\tadmin"];
  run("INSERT INTO ai_scans(server_id, ts, ok, data) VALUES (2, $1, 1, $2)", [now - 86400, JSON.stringify(parseScan([...base, "@@AUTH", "total\t100", "@@END"].join("\n")))]);
  const cur = parseScan(["@@INFO", "cores\t2", "root\tyes", "@@PORTS", "tcp\t0.0.0.0:22\tusers:((\"sshd\",pid=1,fd=3))", "tcp\t0.0.0.0:8080\tusers:((\"node\",pid=9,fd=3))",
    "@@USERS", "group\tsudo\tadmin,newbie", "@@AUTH", "ip\t203.0.113.7\t900", "total\t900", "@@END"].join("\n"));
  run("INSERT INTO ai_scans(server_id, ts, ok, data) VALUES (2, $1, 1, $2)", [now, JSON.stringify(cur)]);
  const out: any[] = [];
  D.securityChanges(2, cur, (f) => out.push(f));
  const keys = out.map((f) => f.key);
  assert.deepEqual(keys.sort(), ["auth-jump", "new-admin", "new-port:8080"]);
  assert.match(out.find((f) => f.key === "new-admin").title, /newbie/);
});

test("servers unreachable within 3 minutes are grouped (the dashboard's own connection)", () => {
  run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (3, 'db-1', 'example.com', 'monitor', 'key')");
  const t = now - 7200;
  for (const [sid, dt] of [[1, 0], [2, 40], [3, 150]]) run(`INSERT INTO alerts(fingerprint, category, severity, server_id, title, message, created_at) VALUES ($1,'offline','critical',$2,'x is not reachable','m',$3)`, [`o${sid}`, sid, t + dt]);
  run(`INSERT INTO alerts(fingerprint, category, severity, server_id, title, message, created_at) VALUES ('o9','offline','critical',1,'web-1 is not reachable','m',$1)`, [t - 5000]);
  const b = D.alertBursts(now - 86400, now);
  assert.equal(b.length, 1);
  assert.deepEqual(b[0].servers.sort(), ["api-1", "db-1", "web-1"]);
  assert.equal(b[0].at, t * 1000);
});

test("the decision report: options table, steps, check; the summary keeps only numbers it was given", () => {
  saveFindings(2, buildServer(2, azureCtx(), null).findings);
  const r = R.decisionReport({ scope: "all", from: day(7), to: day(0) });
  assert.match(r.markdown, /## Decisions/);
  assert.match(r.markdown, /\| Option \| INR \/ month \| Change \| Effort \| Risk \| Note \|/);
  assert.match(r.markdown, /\*\*✔ .*D2as_v5/);
  assert.match(r.markdown, /\*\*Steps\.\*\*\n1\. /);
  assert.match(r.markdown, /## Servers by hour[\s\S]*api-1[\s\S]*tight at 10:00, 11:00/);
  assert.match(r.markdown, /unreachable at the same time/);
  assert.match(r.markdown, /\{\{SUMMARY\}\}/);
  const kept = R.cleanSummary("Here you go:\n- Resize web-1 to D2as_v5 to save 10,472 INR a month\n- Buy 99,999 INR of reservations\n- ok", r.facts);
  assert.deepEqual(kept, ["- Resize web-1 to D2as_v5 to save 10,472 INR a month"]);
  const md = R.withSummary(r, kept);   // one bullet is too few: the dashboard's own summary is used
  assert.ok(!md.includes("{{SUMMARY}}") && md.includes("## Summary\n\n- "));
  // cost scope: only cost decisions
  const c = R.decisionReport({ scope: "cost", from: day(7), to: day(0) });
  const heads = c.markdown.split("\n").filter((l) => l.startsWith("### "));
  assert.ok(heads.length >= 1 && heads.every((h) => !/Tight at/.test(h)) && !c.markdown.includes("## Servers by hour"), heads.join(" | "));
});

test("the price list's 429 (too many requests): waits and tries again, then stops asking for this run", async () => {
  const real = globalThis.fetch, sleep = P._pace.sleep;
  const waits: number[] = [];
  P._pace.sleep = async (ms: number) => { waits.push(ms); };
  const item = { type: "Consumption", meterName: "E20 LRS Disk", unitOfMeasure: "1/Month", unitPrice: 2.4 };
  let calls = 0, refuse = 2;
  globalThis.fetch = (async () => {
    calls++;
    if (refuse-- > 0) return new Response("", { status: 429, headers: { "retry-after": "3" } });
    return new Response(JSON.stringify({ Items: [item], NextPageLink: null }), { headers: { "content-type": "application/json" } });
  }) as any;
  try {
    assert.deepEqual(await P._price.fetchDiskPrice("centralindia", "E20 LRS", "USD"), { month: 2.4 });
    assert.equal(calls, 3, "two refusals, then the answer");
    assert.ok(waits.filter((w) => w === 3000).length === 2, `Retry-After honoured: ${waits}`);
    refuse = 99; calls = 0;
    await assert.rejects(P._price.fetchDiskPrice("centralindia", "E20 LRS", "USD"), P.PriceListBusy);
    assert.equal(calls, 4, "three retries at most");
  } finally { globalThis.fetch = real; P._pace.sleep = sleep; }
});
