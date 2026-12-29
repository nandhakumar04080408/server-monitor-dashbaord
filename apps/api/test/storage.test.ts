// Disk growth between scans, every unused file and folder listed, processes that did nothing for a week.
// Run: npx tsx --test test/storage.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-storage-")), "test.db");
const { migrate, run } = await import("../src/db/index.js");
const { parseScan } = await import("../src/ai/scan.js");
const { grownBetween, diskJumps, storageView, unusedProcesses, withDiskLists } = await import("../src/ai/storage.js");
const { buildServer, azureCtx, saveFindings, insightsView } = await import("../src/ai/insights.js");
migrate(() => undefined);
after(() => setTimeout(() => process.exit(0), 50));

const now = Math.floor(Date.now() / 1000), DAY = 86400, GB = 1048576, day = (n: number) => now - n * DAY;
run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', 'example.com', 'monitor', 'key')");
const scan = (usedGb: number, du: [string, number][], big: [string, number, number, number?, number?][], extra: string[] = []) => parseScan(["@@INFO", "cores\t4", "scan_v\t2", "@@DF", `/\text4\t${100 * GB}\t${usedGb * GB}\t5`,
  "@@DU", ...du.map(([p, g]) => `${Math.round(g * GB)}\t${p}`), "@@BIG", ...big.map(([p, g, m, a, use]) => `${Math.round(g * GB)}\t${m}\t${a ?? m}\t${use ?? 0}\t${p}`), ...extra, "@@END"].join("\n"));
const save = (data: unknown, ts: number) => run("INSERT INTO ai_scans(server_id, ts, ok, data, ms) VALUES (1, $1, 1, $2, 1)", [ts, JSON.stringify(data)]);

const before = scan(40, [["/var/log", 2], ["/home", 30], ["/home/app", 29], ["/home/app/uploads", 10]], [["/var/log/app.log", 1, day(2)]]);
const after1 = scan(62, [["/var/log", 13], ["/home", 41], ["/home/app", 40], ["/home/app/uploads", 21], ["/opt/new", 1]], [["/var/log/app.log", 12, now]]);

test("what grew is named where it happened, not its parent folders", () => {
  const g = grownBetween(before, after1);
  assert.deepEqual(g.map((x) => [x.path, x.kind, Math.round((x.kb - (x.was ?? 0)) / GB)]), [["/var/log/app.log", "file", 11], ["/home/app/uploads", "folder", 11], ["/opt/new", "folder", 1]]);
  const old = { ...before, info: {} };   // an older scan listed one folder level: a deeper folder is not called new
  assert.ok(!grownBetween(old, after1).some((x) => x.path === "/opt/new"));
});

test("a list cut short by the time limit makes nothing look new", () => {
  assert.ok(!grownBetween({ ...before, big: [], cut: ["big"] }, after1).some((x) => x.kind === "file"));
  assert.ok(!grownBetween({ ...before, big: [], info: {} }, after1).some((x) => x.kind === "file"), "an older scan without files");
  const s = parseScan("@@INFO\nscan_v\t2\n@@DU\n20000\t/srv\n@@CUT\ndu\n");
  assert.deepEqual(s.cut, ["du", "big", "oldlogs", "rotate"]); assert.equal(s.du.length, 1);
});

test("a disk that jumped: how much, since when, the hour and the reason", () => {
  save(before, day(1) - 3600); save(after1, now - 60);
  const jumpAt = Math.floor((now - 10 * 3600) / 3600) * 3600;
  for (let t = day(1) - 3600; t < now; t += 300)
    run("INSERT OR IGNORE INTO server_metrics_5m(server_id, ts, n, cpu_sum, cpu_max, ram_sum, disk_sum, load_sum, rx_sum, tx_sum) VALUES (1,$1,1,100,100,300,$2,10,0,0)", [t - (t % 300), t < jumpAt ? 400 : 620]);
  const [j] = diskJumps(1);
  assert.equal(Math.round(j.byKb / GB), 22); assert.equal(j.hour, jumpAt); assert.equal(j.items[0].path, "/var/log/app.log");
  const f = buildServer(1, azureCtx(), after1).findings.find((x) => x.key === "disk-jump:/")!;
  assert.equal(f.severity, "warning"); assert.match(f.title, /^Disk \/ grew 22 GB since /); assert.match(f.evidence, /^\/var\/log\/app\.log \+11 GB, \/home\/app\/uploads \+11 GB/);
  assert.equal(f.detail!.items!.length, 3);
});

test("unused files: many in one folder are one line, each says why; database, package and cache files and files still read never are", () => {
  const files = Array.from({ length: 17 }, (_, i): [string, number, number] => [`/srv/dumps/d${i}.sql`, 3, day(60 + i)]);
  const s = scan(50, [["/srv", 60]], [...files, ["/var/lib/mysql/shop/orders.ibd", 9, day(90)], ["/srv/model.bin", 5, day(90), now],
    ["/home/u/.cache/pip/http-v2/3/a.body", 1, day(90)], ["/var/cache/apt/archives/x.deb", 1, day(90)], ["/usr/lib/x/big.so", 1, day(90)], ["/home/u/app/node_modules/x/big.node", 1, day(90)],
    ["/srv/old/release.tar", 2, day(70)],
    ["/srv/app/tiles.bin", 50, day(90), day(90), 1], ["/srv/app/names.bin", 50, day(90), day(90), 2]],
    ["@@IDLE", `${6 * GB}\t${day(200)}\t/opt/old-app`, "@@OPEN", `${2 * GB}\tjava\t/var/log/gone.log`]);
  const b = buildServer(1, azureCtx(), s), by = (k: string) => b.findings.find((x) => x.key === k)!;
  const items = by("big-files").detail!.items!;
  assert.match(by("big-files").title, /^18 large file\(s\)/);
  assert.deepEqual(items.map((i) => i.name), ["/srv/dumps/ (17 files)", "/srv/old/release.tar"], "no cache, package, library or module file");
  assert.match(items[0].note!, /^17 files, none opened since \d{4}-\d\d-\d\d$/);
  assert.match(items[1].note!, /^archive or backup copy, not opened since \d{4}-\d\d-\d\d$/);
  assert.ok(by("big-files").detail!.steps!.length, "the steps stay");
  const bak = buildServer(1, azureCtx(), scan(50, [], [["/srv/app/tiles.bin.bak", 10, day(90), day(90), 2]])).findings.find((x) => x.key === "big-files")!;
  assert.equal(bak.detail!.items!.length, 1, "a copy in a folder in use is listed");
  const v1 = buildServer(1, azureCtx(), { ...s, info: {} }).findings.find((x) => x.key === "big-files")!;
  assert.match(v1.title, /not changed for 30/); assert.equal(v1.severity, "info", "an older scan does not know what is in use");
  assert.equal(by("unused-dirs").detail!.items![0].name, "/opt/old-app");
  assert.match(by("open-deleted").evidence, /java: \/var\/log\/gone\.log/);
  saveFindings(1, b.findings);
  assert.equal(insightsView().servers[0].findings.find((x: any) => x.key === "big-files").detail.items.length, 2, "kept whole");
});

test("a scan taken while the server was busy keeps the last complete lists", () => {
  const busy = { ...scan(50, [], []), busy: ["du", "big", "rotate", "oldlogs"] };
  assert.equal(withDiskLists(1, busy)!.big[0].path, "/var/log/app.log");
  save(busy, now);
  const v = storageView(1)!;
  assert.equal(v.files[0].name, "/var/log/app.log"); assert.equal(v.grown!.items.length, 3);
  assert.ok(!v.folders.some((f) => f.name === "/home"), "its subfolder is the one to look at");
});

test("processes that did nothing for a week", () => {
  const add = (id: number, kind: string, name: string, status: string, cpu: number, mem: number, from = 8) => {
    run("INSERT INTO processes(id, server_id, kind, key, display_name, space, status, monitored) VALUES ($1,1,$2,$3,$3,'user',$4,1)", [id, kind, name, status]);
    for (let t = day(from); t < now; t += 300) run("INSERT OR IGNORE INTO process_metrics_5m(process_id, ts, n, cpu_sum, mem_sum, restarts) VALUES ($1,$2,1,$3,$4,0)", [id, t - (t % 300), cpu, mem]);
  };
  add(1, "pm2", "old-api", "running", 0, 210); add(2, "pm2", "busy-api", "running", 90, 300); add(3, "pm2", "quiet-api", "running", 1, 100);
  add(4, "pm2", "parked", "stopped", 0, 0); add(5, "systemd", "cron", "running", 0, 5); add(6, "pm2", "just-added", "running", 0, 50, 2);
  run("INSERT INTO omn_services(id, name, log_path, path_regex, process_id) VALUES (1, 'quiet', '/x', '^/q', 3)");
  run("INSERT INTO api_stats(service_id, bucket, total, ok) VALUES (1, $1, 2, 2)", [day(1)]);
  assert.deepEqual(unusedProcesses(1).map((i) => [i.name, i.note]), [["old-api", "pm2, no CPU use"], ["parked", "PM2, stopped"]]);
});
