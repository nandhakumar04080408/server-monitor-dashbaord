// AI insights: the scan is parsed, rules turn facts into findings (no model), Done / Ignore stick, the model's note keeps
// only lines citing a given fact, and unchanged facts are never sent twice (tokens).
// Run: npx tsx --test test/insights.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// a fake local model (single-endpoint "generate" API): counts calls, answers with one cited and one invented line
let calls = 0;
const llm = createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", () => {
    calls++;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ model: "test-model", response: "Sure, here is my advice:\n- [F1] Move the batch job out of the busy hours — frees CPU at peak\n- Upgrade everything — made up, no fact", prompt_eval_count: 400, eval_count: 40 }));
  });
});
await new Promise<void>((r) => llm.listen(0, "127.0.0.1", () => r()));
process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-insights-")), "test.db");
process.env.AI_LOCAL_URL = `http://127.0.0.1:${(llm.address() as any).port}/generate`;
process.env.AI_LOCAL_API = "generate";
const { migrate, run, q, one } = await import("../src/db/index.js");
const { parseScan } = await import("../src/ai/scan.js");
const { buildServer, saveFindings, cleanNote, runInsights, azureCtx } = await import("../src/ai/insights.js");
migrate(() => undefined);
after(() => { llm.close(); setTimeout(() => process.exit(0), 50); });

const SCAN = [
  "@@INFO", "cores\t4", "mem_kb\t16384000", "swap_kb\t0", "root\tyes",
  "@@PORTS", "tcp\t0.0.0.0:22\tusers:((\"sshd\",pid=1,fd=3))", "tcp\t0.0.0.0:3306\tusers:((\"mysqld\",pid=2,fd=20))", "tcp\t127.0.0.1:6379\tusers:((\"redis-server\",pid=3,fd=6))",
  "@@FW", "ufw\tinactive",
  "@@SSHD", "permitrootlogin\tyes", "passwordauthentication\tno", "port\t22",
  "@@AUTH", "ip\t203.0.113.7\t900", "total\t1200",
  "@@UPD", "apt\t40\t3",
  "@@CERT", `/etc/ssl/site.pem\t${Math.floor(Date.now() / 1000) + 5 * 86400}\tCN = www.example.com`,
  "@@TOPCPU", "10\twww-data\t35.5\t204800\t86400\tphp-fpm",
  "@@TOPMEM", "2\tmysql\t5.0\t4194304\t864000\tmysqld",
  "@@DF", "/\text4\t104857600\t96468992\t12",
  "@@OLDLOGS", "120\t3145728",
  "@@END",
].join("\n");

test("the scan output is parsed", () => {
  const s = parseScan(SCAN);
  assert.equal(s.ports.length, 3);
  assert.deepEqual(s.ports.map((p) => [p.port, p.local, p.proc]), [[22, false, "sshd"], [3306, false, "mysqld"], [6379, true, "redis-server"]]);
  assert.equal(s.auth?.total, 1200);
  assert.deepEqual(s.upd, { mgr: "apt", total: 40, security: 3 });
  assert.equal(s.topMem[0].rssMb, 4096);
  assert.equal(parseScan("@@SKIP\nbusy\t9.1\t4\n").skipped, "the server was busy (load 9.1 on 4 cores)");
});

run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', 'example.com', 'monitor', 'key')");
// a week of 5-minute load: CPU 90-99%, memory 50%
const now = Math.floor(Date.now() / 1000), start = now - 7 * 86400;
for (let ts = start - (start % 300); ts < now; ts += 300)
  run("INSERT INTO server_metrics_5m(server_id, ts, n, cpu_sum, cpu_max, ram_sum, disk_sum, load_sum, rx_sum, tx_sum) VALUES (1,$1,1,$2,$3,500,600,100,0,0)", [ts, 900 + (ts % 100), 1000]);

test("rules: findings with their evidence, no model needed", () => {
  const b = buildServer(1, azureCtx(), parseScan(SCAN));
  const keys = b.findings.map((f) => f.key).sort();
  for (const k of ["peak-tight", "port:3306", "firewall", "ssh-root", "ssh-bruteforce", "updates", "cert:/etc/ssl/site.pem", "disk:/", "old-logs"]) assert.ok(keys.includes(k), `missing ${k}: ${keys}`);
  assert.ok(!keys.includes("port:6379"), "a port on 127.0.0.1 is not exposed");
  assert.ok(!keys.includes("ssh-password"), "password login is off");
  assert.ok(!keys.includes("oversized"), "a busy server is not oversized");
  assert.equal(b.findings.find((f) => f.key === "port:3306")!.severity, "critical");
  for (const f of b.findings) for (const id of f.facts) assert.ok(b.facts[f.role].some((x) => x.id === id) || Object.values(b.facts).flat().some((x) => x.id === id), `${f.key} cites ${id}`);
});

test("an on-premises server never gets Azure steps; an Azure VM does", () => {
  const text = (b: any) => JSON.stringify(b.findings) + JSON.stringify(b.facts);
  run("INSERT INTO ai_server_config(server_id, scan, azure_vm, hosting) VALUES (1, 1, NULL, 'onprem') ON CONFLICT(server_id) DO UPDATE SET hosting='onprem'");
  const onprem = buildServer(1, azureCtx(), parseScan(SCAN));
  assert.ok(!/azure|\bnsg\b|network security group/i.test(text(onprem)), "no Azure wording for an on-premises server");
  assert.match(JSON.stringify(onprem.findings.find((f) => f.key === "ssh-bruteforce")!.detail), /On the network firewall in front of the server: allow port 22 only/);
  assert.match(JSON.stringify(onprem.findings.find((f) => f.key === "updates")!.detail), /snapshot of the VM on its hypervisor/);
  assert.ok(onprem.facts.security.some((f) => f.text === "Hosting: on-premises"));
  run("UPDATE ai_server_config SET hosting='azure' WHERE server_id=1");
  const az = buildServer(1, azureCtx(), parseScan(SCAN));
  assert.match(JSON.stringify(az.findings.find((f) => f.key === "ssh-bruteforce")!.detail), /Azure portal → the VM's network security group/);
  run("DELETE FROM ai_server_config WHERE server_id=1");
});

test("Done / Ignore stick; a fixed problem is resolved; a done one still true opens again", () => {
  const f = (key: string) => ({ role: "security" as const, key, severity: "warning" as const, title: key, evidence: "e", action: "a", facts: [] });
  saveFindings(1, [f("a"), f("b"), f("c")], ["security"]);
  const id = (k: string) => one<{ id: number }>("SELECT id FROM ai_findings WHERE server_id=1 AND key=$1", [k])!.id;
  run("UPDATE ai_findings SET status='ignored' WHERE id=$1", [id("a")]);
  run("UPDATE ai_findings SET status='done' WHERE id=$1", [id("b")]);
  saveFindings(1, [f("a"), f("b")], ["security"]);
  const st = Object.fromEntries(q<{ key: string; status: string }>("SELECT key, status FROM ai_findings WHERE server_id=1 AND key IN ('a','b','c')").map((r) => [r.key, r.status]));
  assert.deepEqual(st, { a: "ignored", b: "open", c: "resolved" });
});

test("an ignored finding never comes back by itself, also after a run that did not find it", () => {
  const f = (key: string) => ({ role: "security" as const, key, severity: "warning" as const, title: key, evidence: "e", action: "a", facts: [] });
  saveFindings(2, [f("x")], ["security"]);
  run("UPDATE ai_findings SET status='ignored' WHERE server_id=2 AND key='x'");
  saveFindings(2, [], ["security"]);          // a run where it is not true
  saveFindings(2, [f("x")], ["security"]);    // true again on the next one
  assert.equal(one<{ status: string }>("SELECT status FROM ai_findings WHERE server_id=2 AND key='x'")!.status, "ignored");
});

test("ignoring how a server is set up is learned: every server, also new ones; kept where opened again; one thing stays local", async () => {
  const { setFindingStatus } = await import("../src/ai/choices.js");
  run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (7, 'db-7', 'db.example.com', 'monitor', 'key'), (8, 'app-8', 'app.example.com', 'monitor', 'key'), (9, 'new-9', 'new.example.com', 'monitor', 'key')");
  const f = (key: string) => ({ role: "security" as const, key, severity: "critical" as const, title: key === "ssh-password" ? "SSH accepts passwords" : key, evidence: "e", action: "a", facts: [] });
  for (const id of [7, 8]) saveFindings(id, [f("ssh-password"), f("api-4xx:5")], ["security"]);
  const st = (sid: number, key = "ssh-password") => one<{ status: string; learned: string | null }>("SELECT status, learned FROM ai_findings WHERE server_id=$1 AND key=$2", [sid, key])!;
  const id = (sid: number, key = "ssh-password") => one<{ id: number }>("SELECT id FROM ai_findings WHERE server_id=$1 AND key=$2", [sid, key])!.id;
  assert.equal(setFindingStatus(id(7), "ignored", "ops").others, 1);
  assert.deepEqual(st(8), { status: "ignored", learned: "db-7" });
  saveFindings(9, [f("ssh-password")], ["security"]);
  assert.deepEqual(st(9), { status: "ignored", learned: "db-7" }, "a server added later follows the choice");
  setFindingStatus(id(7, "api-4xx:5"), "ignored", "ops");
  assert.equal(st(8, "api-4xx:5").status, "open", "one API's failures are ignored only where they are");
  // the model is told, and the advice for brute force no longer asks for keys only
  const { choicesText } = await import("../src/ai/choices.js");
  assert.match(choicesText()[0], /^SSH accepts passwords — kept as it is on purpose \(ignored on db-7 by ops\)/);
  setFindingStatus(id(8), "open", "ops");
  saveFindings(8, [f("ssh-password")], ["security"]);
  assert.deepEqual(st(8), { status: "open", learned: "kept" }, "opened again on one server: kept there");
  setFindingStatus(id(7), "open", "ops");
  assert.deepEqual(st(9), { status: "open", learned: null }, "the choice taken back: the others open again");
  assert.equal(choicesText().length, 0);
  run("DELETE FROM ai_findings WHERE server_id IN (7,8,9)");
});

test("Do first drops the lines of findings no longer open; a removed server's findings are nowhere", async () => {
  const { doFirst } = await import("../src/ai/insights.js");
  const n = { text: "- [F1] web-1: do a — x\n- [F2] web-1: do b — y\n- [F3, F4] both — z", created_at: 1 };
  assert.equal(doFirst(n, new Set([10, 40]), { F1: 10, F2: 20, F3: 30, F4: 40 })!.text, "- [F1] web-1: do a — x\n- [F3, F4] both — z");
  assert.equal(doFirst(n, new Set(), { F1: 10, F2: 20, F3: 30, F4: 40 }), null);
  assert.equal(doFirst(n, new Set(), {})!.text, n.text, "written before the ids were kept: as it is");
  saveFindings(99, [{ role: "security", key: "firewall", severity: "warning", title: "No host firewall active", evidence: "e", action: "a", facts: [] }], ["security"]);
  const { insightsView } = await import("../src/ai/insights.js");
  assert.ok(!insightsView().cloud.some((x: any) => x.server_id === 99) && insightsView().overall.warning === insightsView().servers.reduce((a: number, s: any) => a + s.counts.warning, 0) + insightsView().cloud.filter((x: any) => x.status === "open" && x.severity === "warning").length);
  run("DELETE FROM ai_findings WHERE server_id=99");
});

test("a note keeps only lines that cite a given fact", () => {
  const ids = new Set(["F1", "F2"]);
  assert.equal(cleanNote("Intro\n- [F1] do x — y\n- [F9] invented — z\n- no citation\n* [F2] do w — v", ids), "- [F1] do x — y\n- [F2] do w — v");
  assert.equal(cleanNote("- No action needed.", ids), "- No action needed.");
  assert.equal(cleanNote("1. [F1, F2] restrict both ports — safer\n2) (F2) enable ufw after allowing ssh — blocks the rest\n- [F1, F7] mixed — dropped", ids),
    "- [F1, F2] restrict both ports — safer\n- [F2] enable ufw after allowing ssh — blocks the rest");
});

test("a full run asks the model once what to do first, with the rules' own fixes, and not again while the findings are the same", async () => {
  run("DELETE FROM ai_findings");
  await runInsights({ serverId: 1 });
  assert.equal(calls, 0, "one server: rules only, no model");
  await runInsights();
  assert.equal(calls, 1);
  const n = one<{ text: string; facts: string }>("SELECT text, facts FROM ai_notes WHERE server_id=0 AND role='overall'")!;
  assert.match(n.text, /^- \[F1\] web-1: Move the batch job/); assert.ok(!/made up/.test(n.text), "uncited line dropped");
  assert.match(n.facts, /Fix: /, "the model gets the fix of each finding");
  await runInsights();
  assert.equal(calls, 1, "unchanged findings: no new call");
  run("UPDATE ai_notes SET facts_hash='x'");
  run("INSERT INTO settings(key, json) VALUES ('ai_insights', '{\"monthlyTokens\": 10}') ON CONFLICT(key) DO UPDATE SET json=excluded.json");
  await runInsights();
  assert.equal(calls, 1, "over the monthly limit: no calls");
});
