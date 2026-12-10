// AI insights and per-resource Azure cost: type labels, VM ↔ disk / IP / NIC grouping, report periods, the data given
// to a model (built from a seeded throwaway database) and the local-model client (against a stand-in HTTP server).
import assert from "node:assert/strict";
import test, { after } from "node:test";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// a throwaway database and a fake model server — set before the app modules read their environment
const dir = mkdtempSync(join(tmpdir(), "sm-ai-"));
const seen: { auth?: string; bodies: any[] } = { bodies: [] };
let refuseThink = true;
const fake = http.createServer((req, res) => {
  let b = "";
  req.on("data", (c) => (b += c));
  req.on("end", () => {
    res.setHeader("content-type", "application/json");
    if (req.url === "/api/tags") return res.end(JSON.stringify({ models: [{ name: "small:1b" }, { name: "qwen3-vl:8b" }] }));
    const j = JSON.parse(b || "{}");
    seen.auth = req.headers.authorization; seen.bodies.push(j);
    // a single-endpoint proxy taking Ollama's generate body, strict about unknown fields
    if (req.url === "/agent-api") {
      if (j.options || j.think !== undefined) { res.statusCode = 422; return res.end(JSON.stringify({ detail: "unknown field: options" })); }
      return res.end(JSON.stringify({ model: j.model, response: "<think>x</think>Generate answer", done: true, prompt_eval_count: 7, eval_count: 2 }));
    }
    if (refuseThink && j.think !== undefined) { res.statusCode = 400; return res.end(JSON.stringify({ error: `"${j.model}" does not support thinking` })); }
    res.end(JSON.stringify({ model: j.model, message: { content: "<think>hidden reasoning</think>\n## Summary\n- fine" }, prompt_eval_count: 10, eval_count: 3 }));
  });
});
await new Promise<void>((r) => fake.listen(0, "127.0.0.1", () => r()));
const SUB = "00000000-0000-0000-0000-00000000abcd";
Object.assign(process.env, {
  DB_PATH: join(dir, "t.db"), AI_LOCAL_URL: `http://127.0.0.1:${(fake.address() as any).port}`, AI_LOCAL_API: "ollama", AI_LOCAL_MODEL: "qwen3-vl:8b",
  AI_LOCAL_TOKEN: "proxy-token", ANTHROPIC_API_KEY: "", AZURE_TENANT_ID: "t", AZURE_CLIENT_ID: "c", AZURE_CLIENT_SECRET: "s", AZURE_SUBSCRIPTION_ID: SUB,
});

const { migrate, run, db } = await import("../src/db/index.js");
migrate(() => {});
const { resourceTypeOf, typeLabel, buildSnapshot } = await import("../src/ai/snapshot.js");
const { vmParents } = await import("../src/routes/cloud.js");
const { periodOf } = await import("../src/ai/reports.js");
const { generate, stripThinking, localModels, aiEnv } = await import("../src/ai/providers.js");
after(() => { fake.close(); db.close(); rmSync(dir, { recursive: true, force: true }); });

const rid = (type: string, name: string, rg = "rg-app") => `/subscriptions/${SUB}/resourcegroups/${rg}/providers/${type}/${name}`;
const VM = rid("microsoft.compute/virtualmachines", "staging-server");
const OSDISK = rid("microsoft.compute/disks", "staging-server_osdisk_1_ab12");
const IP = rid("microsoft.network/publicipaddresses", "staging-server-ip");
const NIC = rid("microsoft.network/networkinterfaces", "staging-server123");
const LOOSE = rid("microsoft.compute/disks", "old-db_datadisk_0");
const OTHER_RG_DISK = rid("microsoft.compute/disks", "staging-server_data", "rg-other");

test("resource type and label from an Azure resource id", () => {
  assert.equal(resourceTypeOf(VM), "microsoft.compute/virtualmachines");
  assert.equal(typeLabel(resourceTypeOf(VM)), "Virtual machine");
  assert.equal(typeLabel(resourceTypeOf(IP)), "Public IP");
  assert.equal(typeLabel(resourceTypeOf(NIC)), "Network card");
  const db1 = `/subscriptions/${SUB}/resourcegroups/rg/providers/microsoft.sql/servers/sql1/databases/orders`;
  assert.equal(resourceTypeOf(db1), "microsoft.sql/servers/databases");
  assert.equal(typeLabel(resourceTypeOf(db1)), "SQL database");
  assert.equal(resourceTypeOf("(none)"), "");
  assert.equal(typeLabel("microsoft.foo/widgets"), "widgets");
});

test("a VM's disks, IP and network card are grouped under it (same resource group, named after it)", () => {
  const p = vmParents([VM, OSDISK, IP, NIC, LOOSE, OTHER_RG_DISK, "(none)"]);
  assert.equal(p.get(OSDISK), VM);
  assert.equal(p.get(IP), VM);
  assert.equal(p.get(NIC), VM);
  assert.equal(p.has(LOOSE), false);          // not named after any VM
  assert.equal(p.has(OTHER_RG_DISK), false);  // another resource group
  assert.equal(p.has(VM), false);
});

test("scheduled report periods", () => {
  const tue = new Date("2026-12-08T10:00:00Z"), mon = new Date("2026-12-07T10:00:00Z"), jan = new Date("2027-01-01T05:00:00Z");
  assert.deepEqual(periodOf("daily", tue), { from: "2026-12-07", to: "2026-12-07" });
  assert.deepEqual(periodOf("weekly", tue), { from: "2026-11-30", to: "2026-12-06" });
  assert.deepEqual(periodOf("weekly", mon), { from: "2026-11-30", to: "2026-12-06" });
  assert.deepEqual(periodOf("monthly", tue), { from: "2026-11-01", to: "2026-11-30" });
  assert.deepEqual(periodOf("monthly", jan), { from: "2026-12-01", to: "2026-12-31" });
});

test("the data given to a model: cost per resource by name, VM totals with parts, spikes, loose disks — no host or subscription id", () => {
  const rows: [string, string, number][] = [[VM, "Virtual Machines", 10], [OSDISK, "Storage", 1], [IP, "Virtual Network", 0.2], [LOOSE, "Storage", 3]];
  for (let d = 1; d <= 14; d++) {
    const day = `2026-11-${String(d).padStart(2, "0")}`;
    for (const [id, svc, c] of rows) {
      const cost = id === VM && day === "2026-11-12" ? 50 : c;
      run("INSERT INTO azure_cost_res_daily(sub, day, service, rg, resource, cost) VALUES ($1,$2,$3,'rg-app',$4,$5)", [SUB, day, svc, id, cost]);
      run(`INSERT INTO azure_cost_daily(sub, day, service, rg, cost) VALUES ($1,$2,$3,'rg-app',$4)
        ON CONFLICT(sub, day, service, rg) DO UPDATE SET cost = cost + excluded.cost`, [SUB, day, svc, cost]);
    }
  }
  run("INSERT INTO azure_cost_months(sub, month, fetched_at, currency, res_at) VALUES ($1, '2026-11', 1, 'USD', 1)", [SUB]);
  run("INSERT INTO servers(name, host, username) VALUES ('staging-server', 'staging.example.com', 'deploy')");

  const t = buildSnapshot({ scope: "all", from: "2026-11-08", to: "2026-11-14" });
  assert.match(t, /PERIOD: 2026-11-08 to 2026-11-14 \(7 days/);
  assert.match(t, /Currency: USD/);
  assert.match(t, /- staging-server \(rg rg-app\): 118\.4 \(previous 78\.4/);       // 7×10 + 40 spike + 7×1 disk + 7×0.2 IP
  assert.match(t, /Disk staging-server_osdisk_1_ab12 7/);
  assert.match(t, /Public IP staging-server-ip 1\.4/);
  assert.match(t, /staging-server — Virtual machine — rg-app: 110/);
  assert.match(t, /Spikes[\s\S]*staging-server \(Virtual machine\): 50 on 2026-11-12/);
  assert.match(t, /not named after any VM[\s\S]*old-db_datadisk_0 \(Disk, rg-app\): 21/);
  assert.match(t, /## SERVERS[\s\S]*- staging-server:/);
  assert.match(t, /## APIs/);
  assert.match(t, /## ALERTS/);
  assert.doesNotMatch(t, /example\.com/);
  assert.doesNotMatch(t, new RegExp(SUB));
  // cost only: no server / API / alert sections
  assert.doesNotMatch(buildSnapshot({ scope: "cost", from: "2026-11-08", to: "2026-11-14" }), /## SERVERS/);
});

test("local model: bearer token sent, <think> removed, asked again without `think` when the model refuses it", async () => {
  const a = await generate("local", "system", "hello");
  assert.equal(seen.auth, "Bearer proxy-token");
  assert.equal(a.text, "## Summary\n- fine");
  assert.equal(a.tokensIn, 10);
  assert.equal(seen.bodies.at(-2).think, false);           // first try: no reasoning pass
  assert.equal(seen.bodies.at(-1).think, undefined);       // retried without the switch
  assert.equal(seen.bodies.at(-1).options.num_ctx, 32768);
  refuseThink = false;
  assert.deepEqual(await localModels(), ["qwen3-vl:8b", "small:1b"]);
  assert.equal(stripThinking("<think>a</think>b"), "b");
  assert.equal(stripThinking("dangling</think> answer"), "answer");
});

test("single-endpoint proxy (AI_LOCAL_API=generate): URL used as it is, Ollama generate body, extras dropped when refused", async () => {
  const saved = { ...aiEnv };
  Object.assign(aiEnv, { localApi: "generate", localUrl: `${saved.localUrl}/agent-api` });
  try {
    const a = await generate("local", "SYSTEM RULES", "the data");
    assert.equal(a.text, "Generate answer");
    assert.equal(a.tokensIn, 7);
    const last = seen.bodies.at(-1);
    assert.deepEqual(Object.keys(last).sort(), ["model", "prompt", "stream"]);   // exactly the sample's fields on the retry
    assert.equal(last.stream, false);
    assert.match(last.prompt, /^SYSTEM RULES\n\nthe data$/);
    assert.equal(seen.bodies.at(-2).options.num_ctx, 32768);                      // first try asked for a large context
    assert.equal(seen.auth, "Bearer proxy-token");
    assert.deepEqual(await localModels(), ["qwen3-vl:8b"]);
  } finally { Object.assign(aiEnv, saved); }
});

test("Claude without a key is refused with a clear message", async () => {
  await assert.rejects(generate("claude", "s", "p"), /Claude is not set up/);
});
