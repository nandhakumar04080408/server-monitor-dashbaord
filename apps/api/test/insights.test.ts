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
    res.end(JSON.stringify({ model: "test-model", response: "Sure, here is my advice:\n- [P1] Move the batch job out of the busy hours — frees CPU at peak\n- Upgrade everything — made up, no fact", prompt_eval_count: 400, eval_count: 40 }));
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

test("a note keeps only lines that cite a given fact", () => {
  const ids = new Set(["F1", "F2"]);
  assert.equal(cleanNote("Intro\n- [F1] do x — y\n- [F9] invented — z\n- no citation\n* [F2] do w — v", ids), "- [F1] do x — y\n- [F2] do w — v");
  assert.equal(cleanNote("- No action needed.", ids), "- No action needed.");
  assert.equal(cleanNote("1. [F1, F2] restrict both ports — safer\n2) (F2) enable ufw after allowing ssh — blocks the rest\n- [F1, F7] mixed — dropped", ids),
    "- [F1, F2] restrict both ports — safer\n- [F2] enable ufw after allowing ssh — blocks the rest");
});

test("a run asks the model once per role with something to act on, and not again while the facts are the same", async () => {
  run("DELETE FROM ai_findings");
  await runInsights({ serverId: 1 });
  const first = calls;
  assert.ok(first >= 1 && first <= 5, `calls ${first}`);
  const perf = one<{ text: string; model: string }>("SELECT text, model FROM ai_notes WHERE server_id=1 AND role='performance'")!;
  assert.equal(perf.model, "test-model");
  assert.ok(!/made up/.test(perf.text), "uncited line dropped");
  assert.match(perf.text, /^- \[P1\] Move the batch job/, "one call for all areas: each line goes to its own area");
  assert.equal(one<{ text: string }>("SELECT text FROM ai_notes WHERE server_id=1 AND role='security'")!.text, "- No action needed.", "no scan, nothing to act on: no call");
  assert.ok(one<{ n: number }>("SELECT tokens_in + tokens_out AS n FROM ai_usage")!.n >= 440);
  await runInsights({ serverId: 1 });
  assert.equal(calls, first, "unchanged facts: no new calls");
  // the monthly limit stops new calls
  run("UPDATE ai_notes SET facts_hash='x'");
  run("INSERT INTO settings(key, json) VALUES ('ai_insights', '{\"monthlyTokens\": 10}') ON CONFLICT(key) DO UPDATE SET json=excluded.json");
  await runInsights({ serverId: 1 });
  assert.equal(calls, first, "over the monthly limit: no calls");
});
