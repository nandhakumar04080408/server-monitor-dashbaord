// AI chat pane and log rotation: the new scan sections are parsed, never-rotated logs become a finding with a ready
// logrotate entry, a question picks only the read-only checks it needs, and the model answers from the page's data.
// Run: npx tsx --test test/chat.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// a fake local model (single-endpoint "generate" API) that keeps the last prompt
let lastPrompt = "";
const llm = createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", () => {
    lastPrompt = String(JSON.parse(body).prompt ?? "");
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ model: "test-model", response: "- web-1 is fine.", prompt_eval_count: 300, eval_count: 20 }));
  });
});
await new Promise<void>((r) => llm.listen(0, "127.0.0.1", () => r()));
process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-chat-")), "test.db");
process.env.AI_LOCAL_URL = `http://127.0.0.1:${(llm.address() as any).port}/generate`;
process.env.AI_LOCAL_API = "generate";
const { migrate, run, one } = await import("../src/db/index.js");
const { parseScan } = await import("../src/ai/scan.js");
const { buildServer, azureCtx } = await import("../src/ai/insights.js");
const { ask, scopeInfo, describeScan, _test } = await import("../src/ai/chat.js");
migrate(() => undefined);
after(() => { llm.close(); setTimeout(() => process.exit(0), 50); });

const now = Math.floor(Date.now() / 1000);
const SCAN = [
  "@@INFO", "cores\t2", "mem_kb\t8000000", "mem_avail_kb\t900000", "load1\t0.4", "root\tyes",
  "@@MEM", "3200000\t6\tnode", "1500000\t1\tjava",
  "@@CPUNOW", "summary\t%Cpu(s): 12.0 us,  2.0 sy,  0.0 ni, 85.0 id,  1.0 wa", "101\tapp\t48.0\t20.1\tnode",
  "@@NET", "state\tESTAB\t120", "state\tTIME-WAIT\t30", "peer\t198.51.100.4\t40",
  "@@ROTATE",
  `6291456\t${now}\tnone\t/srv/app/logs/server.log`, `2097152\t${now}\tnone\t/srv/app/logs/error.log`, `1048576\t${now}\tnone\t/srv/app/logs/worker.err`,
  `512000\t${now}\tnone\t/home/app/.pm2/logs/api-out.log`, `2097152\t${now}\tlogrotate\t/var/log/nginx/access.log`,
  "@@BUSY", "du\t3.1\t2",
  "@@END",
].join("\n");

test("the new scan sections are parsed", () => {
  const s = parseScan(SCAN);
  assert.deepEqual(s.mem[0], { kb: 3200000, count: 6, name: "node" });
  assert.equal(s.cpuNow?.summary, "12.0 us,  2.0 sy,  0.0 ni, 85.0 id,  1.0 wa");
  assert.deepEqual(s.cpuNow?.procs[0], { pid: 101, user: "app", cpu: 48, mem: 20.1, name: "node" });
  assert.deepEqual(s.net, { states: { ESTAB: 120, "TIME-WAIT": 30 }, peers: [["198.51.100.4", 40]] });
  assert.equal(s.rotate.length, 5);
  assert.deepEqual(s.busy, ["du"]);
});

run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', 'example.com', 'monitor', 'key')");

test("never-rotated logs: one finding with the files and a ready logrotate entry; PM2 logs and huge rotated logs apart", () => {
  const b = buildServer(1, azureCtx(), parseScan(SCAN));
  const f = Object.fromEntries(b.findings.map((x) => [x.key, x]));
  assert.ok(f["rotate-none"], `findings: ${Object.keys(f)}`);
  assert.equal(f["rotate-none"].severity, "warning", "9 GB never rotated");
  assert.match(f["rotate-none"].evidence, /\/srv\/app\/logs\/server\.log 6 GB/);
  // one pattern per folder and extension, a single file by name
  assert.match(f["rotate-none"].action, /^Add \/etc\/logrotate\.d\/app-logs with:\n\/srv\/app\/logs\/\*\.log \/srv\/app\/logs\/worker\.err \{\n  daily\n/);
  assert.match(f["rotate-none"].action, /copytruncate\n\}\nCheck it first: logrotate -d/);
  assert.ok(!f["rotate-none"].evidence.includes(".pm2"), "PM2 logs have their own finding");
  assert.match(f["rotate-pm2"].action, /pm2 install pm2-logrotate/);
  assert.match(f["rotate-big"].evidence, /access\.log 2 GB \(logrotate\)/);
});

test("logs nothing writes any more are to delete, not rotate; certificates name their enabled sites", () => {
  const old = now - 90 * 86400;
  const s = parseScan([
    "@@CERT", `/etc/ssl/a.pem\t${now + 10 * 86400}\tCN = www.example.com\tsite-a.conf,site-b.conf`,
    "@@ROTATE", `3145728\t${now}\tnone\t/srv/app/logs/server.log`, `2097152\t${old}\tnone\t/srv/app/logs/app-2026-01.log`,
    `1048576\t${old}\tnone\t/home/app/.pm2/logs/gone-out.log`,
    "@@BIG", `2097152\t${old}\t/srv/app/logs/app-2026-01.log`,
    "@@END",
  ].join("\n"));
  assert.equal(s.certs[0].sites, "site-a.conf,site-b.conf");
  const b = buildServer(1, azureCtx(), s);
  const f = Object.fromEntries(b.findings.map((x) => [x.key, x]));
  assert.match(f["logs-stale"].title, /^2 old log file\(s\) to delete \(3 GB\): not written for 90\+ days/);
  assert.match(f["logs-stale"].evidence, /app-2026-01\.log 2 GB, last written/);
  assert.ok(f["logs-stale"].detail?.steps?.some((x) => /lsof/.test(x)));
  assert.match(f["rotate-none"].title, /^1 log file\(s\) need rotation/);
  assert.ok(!f["rotate-none"].evidence.includes("app-2026-01"), "an old file is not sent to rotation");
  assert.ok(!f["rotate-pm2"], "the stopped PM2 app's old log is to delete");
  assert.ok(!f["big-files"], "the old log is not listed twice");
  assert.match(f["cert:/etc/ssl/a.pem"].evidence, /site\(s\): site-a\.conf,site-b\.conf/);
});

test("a question runs only the checks it needs", () => {
  const pick = (q: string) => _test.CHECKS.filter((c) => c.words.test(q)).map((c) => c.name);
  assert.deepEqual(pick("Why is RAM high?"), ["memory"]);
  assert.deepEqual(pick("What uses CPU right now?"), ["cpu"]);
  assert.deepEqual(pick("Which log files need rotation?"), ["log rotation"]);
  assert.deepEqual(pick("is the disk full"), ["disk"]);
  assert.ok(pick("any ssh brute force attack?").includes("security"));
  assert.ok(_test.FULL.test("Find issues on this server"));
  assert.ok(!_test.FULL.test("Why is RAM high?"));
});

test("the pane's title and suggestions follow the page", () => {
  assert.equal(scopeInfo({ kind: "server", id: 1 }).title, "Server web-1");
  assert.equal(scopeInfo({ kind: "azure" }).title, "Azure cost");
  assert.equal(scopeInfo({ kind: "global" }).title, "All servers");
});

test("the readable check text names programs, files and skipped sections", () => {
  const t = describeScan(parseScan(SCAN));
  assert.match(t, /Memory by program \(all its processes\):\n  - node: 3\.1 GB in 6 processes/);
  assert.match(t, /CPU right now .*\n  - pid 101 node \(user app\): 48% = 24% of the whole server/);
  assert.match(t, /Log files over 100 MB:\n  - \/srv\/app\/logs\/server\.log: 6 GB, rotated by nothing \(never rotated\)/);
  assert.match(t, /Skipped because the server is busy right now: du/);
});

test("ask: the model answers from the page's data; no live checks for a non-admin; tokens counted", async () => {
  const before = one<{ n: number }>("SELECT COALESCE(sum(tokens_in + tokens_out), 0) AS n FROM ai_usage")!.n;
  const a = await ask({ kind: "server", id: 1 }, "Why is RAM high?", [{ q: "hi", a: "hello" }], false);
  assert.equal(a.answer, "- web-1 is fine.");
  assert.equal(a.checks.length, 0, "no SSH for a non-admin");
  assert.match(a.note ?? "", /admins/);
  assert.match(lastPrompt, /SCOPE: Server web-1/);
  assert.match(lastPrompt, /EARLIER IN THIS CHAT:\nQ: hi\nA: hello/);
  assert.match(lastPrompt, /QUESTION: Why is RAM high\?/);
  assert.equal(one<{ n: number }>("SELECT sum(tokens_in + tokens_out) AS n FROM ai_usage")!.n - before, 320);
  const g = await ask({ kind: "global" }, "Which server needs attention first?", [], true);
  assert.equal(g.scope, "All servers");
  assert.match(lastPrompt, /Servers \(1\): web-1/);
});

test("every page's stored data builds (API, process, Azure, alerts)", async () => {
  run("INSERT INTO omn_services(id, name, server_id, log_path, path_regex) VALUES (1, 'orders', 1, '/var/log/app/access.log', '^/api/v1/')");
  run("INSERT INTO api_stats(service_id, bucket, total, ok, err_4xx, err_5xx) VALUES (1, $1, 100, 90, 4, 6)", [now - (now % 60) - 600]);
  run("INSERT INTO processes(id, server_id, kind, key, display_name, monitored) VALUES (1, 1, 'pm2', 'api', 'api', 1)");
  run("INSERT INTO process_metrics_5m(process_id, ts, n, cpu_sum, mem_sum, restarts) VALUES (1, $1, 1, 50, 300, 2), (1, $2, 1, 70, 420, 5)", [now - 7200 - (now % 300), now - 300 - (now % 300)]);
  run("INSERT INTO alerts(fingerprint, category, severity, server_id, title, message) VALUES ('x', 'metric', 'critical', 1, 'CPU high', 'm')");
  await ask({ kind: "service", id: 1 }, "Why are requests failing?", [], false);
  assert.match(lastPrompt, /Last 24 h: 100 requests, failed 10%.*5xx 6/);
  assert.match(lastPrompt, /Busiest hours over 7 days \(UTC\): \d\d:00 100 requests \(6 5xx\)/);
  const p = await ask({ kind: "process", id: 1 }, "Is its memory growing?", [], false);
  assert.equal(p.scope, "api on web-1");
  assert.match(lastPrompt, /memory 300–420 MB/);
  await ask({ kind: "alerts" }, "What needs attention now?", [], false);
  assert.match(lastPrompt, /Open alerts \(1\): critical web-1 CPU high/);
  await ask({ kind: "azure" }, "Why did the cost go up?", [], false);
  assert.match(lastPrompt, /SCOPE: Azure cost/);
});

test("a replaced VM: its disk still billed is found with the day its compute stopped and the VM that has its name", async () => {
  const { buildCloud } = await import("../src/ai/insights.js");
  const { buildSnapshot } = await import("../src/ai/snapshot.js");
  const day = (n: number) => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
  const base = "/subscriptions/s1/resourcegroups";
  const oldVm = `${base}/old_group/providers/microsoft.compute/virtualmachines/app-dev`, disk = `${base}/old_group/providers/microsoft.compute/disks/app-dev_datadisk_0`;
  const newVm = `${base}/main/providers/microsoft.compute/virtualmachines/app-dev`;
  const add = (d: string, svc: string, rg: string, res: string, c: number) => {
    run("INSERT INTO azure_cost_res_daily(sub, day, service, rg, resource, cost) VALUES ('s1',$1,$2,$3,$4,$5)", [d, svc, rg, res, c]);
    run("INSERT INTO azure_cost_daily(sub, day, service, rg, cost) VALUES ('s1',$1,$2,$3,$4) ON CONFLICT(sub, day, service, rg) DO UPDATE SET cost=cost+excluded.cost", [d, svc, rg, c]);
  };
  for (let n = 1; n <= 60; n++) {
    add(day(n), "Storage", "old_group", disk, 10);
    if (n >= 50) add(day(n), "Virtual Machines", "old_group", oldVm, 100);
    if (n <= 45) add(day(n), "Virtual Machines", "main", newVm, 120);
  }
  run("INSERT INTO azure_cost_months(sub, month, fetched_at, currency, res_at) VALUES ('s1', $1, $2, 'USD', $2)", [day(1).slice(0, 7), Date.now()]);
  const f = buildCloud(azureCtx()).find((x) => x.key === `orphan:${oldVm}`);
  assert.ok(f, "the old VM's leftovers are found although the VM has no cost in the last 30 days");
  assert.equal(Math.round(f!.saving!), 300);
  assert.match(f!.title, /VM app-dev \(resource group old_group\) is stopped or deleted/);
  assert.match(f!.evidence, new RegExp(`last billed on ${day(50)}; since then its leftovers cost 490 USD`));
  assert.match(f!.evidence, /same name in resource group main/);
  const snap = buildSnapshot({ scope: "cost", from: day(30), to: day(1) });
  assert.match(snap, /app-dev \(rg old_group\).*STOPPED OR DELETED: compute last billed/);
  assert.match(snap, /The same VM name in more than one resource group.*\n- app-dev: rg main .*; rg old_group/);
  assert.match(snap, /CONCLUSIONS .*\nChange: this period .* vs the previous .* — (UP|DOWN) by/);
  assert.match(snap, /Savings available now .*about 300 a month in total:\n- VM app-dev \(resource group old_group\)/);
  assert.match(snap, /app-dev_datadisk_0 — Disk — old_group: .* — LEFT OVER: its VM app-dev \(rg old_group\) is stopped or deleted/);
});

test("a disk named after an old VM but attached (per Azure) to a running VM in another resource group is not a leftover", async () => {
  const { buildCloud } = await import("../src/ai/insights.js");
  const { vmParents } = await import("../src/routes/cloud.js");
  const day = (n: number) => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
  const base = "/subscriptions/s1/resourcegroups";
  const oldVm = `${base}/grp-a/providers/microsoft.compute/virtualmachines/svc`;          // billed long ago, same group as the disk
  const runVm = `${base}/grp-b/providers/microsoft.compute/virtualmachines/svc-dev`;      // running, another group
  const disk = `${base}/grp-a/providers/microsoft.compute/disks/svc-dev_osdisk_1`, ip = `${base}/grp-a/providers/microsoft.network/publicipaddresses/svc-ip`;
  const nic = `${base}/grp-b/providers/microsoft.network/networkinterfaces/svc-dev-nic`;
  for (let n = 1; n <= 60; n++) {
    run("INSERT INTO azure_cost_res_daily(sub, day, service, rg, resource, cost) VALUES ('s1',$1,'Storage','grp-a',$2,5)", [day(n), disk]);
    run("INSERT INTO azure_cost_res_daily(sub, day, service, rg, resource, cost) VALUES ('s1',$1,'Virtual Network','grp-a',$2,1)", [day(n), ip]);
    run("INSERT INTO azure_cost_res_daily(sub, day, service, rg, resource, cost) VALUES ('s1',$1,'Virtual Machines','grp-b',$2,50)", [day(n), runVm]);
    if (n >= 55) run("INSERT INTO azure_cost_res_daily(sub, day, service, rg, resource, cost) VALUES ('s1',$1,'Virtual Machines','grp-a',$2,40)", [day(n), oldVm]);
  }
  run("UPDATE azure_cost_months SET res_at=$1", [Date.now() + 1]);   // the VM list is read again
  const info = (id: string, json: unknown, error: string | null = null) => run(
    "INSERT INTO azure_res_info(resource, json, error, at) VALUES ($1,$2,$3,$4) ON CONFLICT(resource) DO UPDATE SET json=excluded.json, error=excluded.error, at=excluded.at",
    [id, JSON.stringify(json), error, Date.now()]);
  // by name alone both look like leftovers of the old VM "svc"
  assert.equal(vmParents([disk, ip]).get(disk), oldVm);
  assert.ok(buildCloud(azureCtx()).find((x) => x.key === `orphan:${oldVm}`)?.evidence.match(/matched by name only/), "not confirmed by Azure: said so");
  // Azure: the disk is the running VM's OS disk; the IP is free
  info(disk, { kind: "disk", sku: "Premium_LRS", tier: "P10", sizeGb: 128, state: "Attached", managedBy: runVm, location: "x" });
  info(ip, { kind: "ip", usedBy: null, location: "x" });
  info(oldVm, {}, "deleted");
  assert.equal(vmParents([disk, ip]).get(disk), runVm, "the disk belongs to the VM that uses it, across resource groups");
  const f = buildCloud(azureCtx()).find((x) => x.key === `orphan:${oldVm}`)!;
  assert.ok(!f.evidence.includes("svc-dev_osdisk_1"), "the running VM's disk is never a leftover");
  assert.match(f.title, /VM svc \(resource group grp-a\) is deleted, but its public IP still cost/);
  assert.match(f.evidence, /svc-ip .*\(Azure: attached to nothing\)/);
  // an IP on a network card of the running VM is in use
  info(ip, { kind: "ip", usedBy: `${nic}/ipconfigurations/ipconfig1`, location: "x" });
  info(nic, { kind: "nic", vm: runVm, location: "x" });
  assert.ok(!buildCloud(azureCtx()).some((x) => x.key === `orphan:${oldVm}`), "nothing left over");
});

test("a cost question on the AI insights page gets only the Azure data, even under Everything", async () => {
  const { questionScope } = await import("../src/ai/reports.js");
  assert.equal(questionScope("all", "Why did the Azure cost go up?"), "cost");
  assert.equal(questionScope("all", "What can we save on VMs this month?"), "cost");
  assert.equal(questionScope("all", "Why is the API slow on staging?"), "all");
  assert.equal(questionScope("all", "Does the cost follow the API requests?"), "all", "both: keep everything");
  assert.equal(questionScope("cost", "Which server restarts most?"), "cost", "an explicit choice is kept");
});
