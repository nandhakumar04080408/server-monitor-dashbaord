// A process stopped or removed on purpose: alerted once, paused when a person has seen it, monitored again once it runs.
// Run: npx tsx --test test/pause.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-pause-")), "test.db");
const { migrate, run, one, q } = await import("../src/db/index.js");
const { manager } = await import("../src/monitor/manager.js");
const { ServerAgent } = await import("../src/monitor/agent.js");
const { pauseUntilRuns, pauseForAlerts } = await import("../src/monitor/pause.js");
const alerts = await import("../src/alerts/engine.js");
migrate(() => undefined);
await alerts.loadRules();
after(() => { setTimeout(() => process.exit(0), 50); });

run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', '198.51.100.10', 'monitor', 'key')");
const row = one<any>("SELECT * FROM servers WHERE id=1");
const agent = new ServerAgent({ ...row, monitor_pm2: true });
const A = agent as any;
A.snapshot = async () => ({});
A.exec = async () => ({ code: 0, stdout: "", stderr: "" });
manager.agents.set(1, agent);

const app = (name: string, status: string) => ({ name, pm_id: 0, pid: status === "online" ? 4242 : 0, status, restarts: 0, unstable_restarts: 0, uptime: 0, created_at: 0, exec_mode: "fork_mode", instances: 1, cpu: 0, memory: 0 });
const frame = (apps: ReturnType<typeof app>[]) => ({ ts: Math.floor(Date.now() / 1000), host: "web-1", sys: { cores: "2" }, disks: [], net: [], pm2: [{ space: "user", procs: apps }], pm2Errors: [], tmux: null, captures: {}, services: null, svcDetail: {} });
const proc = (name: string) => { const r = one<any>("SELECT id, monitored, hidden, paused, status FROM processes WHERE display_name=$1", [name]); return { ...r, monitored: Number(r.monitored), hidden: Number(r.hidden), paused: Number(r.paused) }; };
const open = (id: number) => q<any>("SELECT id, category, process_id FROM alerts WHERE process_id=$1 AND status='open'", [id]);

test("stopped on purpose: alerted, paused once seen, monitored again when it runs, alerted again when it stops", async () => {
  await A.syncProcesses(frame([app("otp-api", "online")]));
  const id = proc("otp-api").id;
  await A.syncProcesses(frame([app("otp-api", "stopped")]));
  const [a] = open(id);
  assert.equal(a?.category, "stopped", "the stop is alerted");

  // acknowledged: not monitored while it stays down, out of the problems
  run("UPDATE alerts SET status='acknowledged' WHERE id=$1", [a.id]);
  await pauseForAlerts([a]);
  assert.deepEqual([proc("otp-api").monitored, proc("otp-api").paused, proc("otp-api").hidden], [0, 1, 0]);
  await A.syncProcesses(frame([app("otp-api", "stopped")]));
  assert.equal(A.procs.get("pm2|user:otp-api").monitored, false);

  // started again: monitored again by itself
  await A.syncProcesses(frame([app("otp-api", "online")]));
  assert.deepEqual([proc("otp-api").monitored, proc("otp-api").paused], [1, 0]);
  // and its next stop is alerted again
  await A.syncProcesses(frame([app("otp-api", "stopped")]));
  assert.equal(open(id).length, 1);
});

test("removed on purpose: leaves the list once seen, and is back and monitored when it is started again", async () => {
  await A.syncProcesses(frame([app("otp-api", "online"), app("tiles", "online")]));
  const id = proc("tiles").id;
  await A.syncProcesses(frame([app("otp-api", "online")]));   // pm2 delete tiles
  assert.equal(proc("tiles").status, "missing");
  const [a] = open(id);
  assert.ok(a, "its removal is alerted");
  await pauseForAlerts([a]);
  assert.deepEqual([proc("tiles").monitored, proc("tiles").paused, proc("tiles").hidden], [0, 1, 1], "out of the list");
  await A.syncProcesses(frame([app("otp-api", "online"), app("tiles", "online")]));
  assert.deepEqual([proc("tiles").monitored, proc("tiles").paused, proc("tiles").hidden], [1, 0, 0]);
});

test("a running process is never paused; switching Monitor off on a running one stays off", async () => {
  const id = proc("otp-api").id;
  await A.syncProcesses(frame([app("otp-api", "online"), app("tiles", "online")]));
  assert.equal(await pauseUntilRuns(id), false);
  assert.deepEqual([proc("otp-api").monitored, proc("otp-api").paused], [1, 0]);
});

test("Ignore on a gone process: it leaves the problems at once, and a restart of the API keeps its folder and command", async () => {
  await A.syncProcesses(frame([app("otp-api", "online"), app("tiles", "online"), app("geo", "online")]));
  const id = proc("geo").id;
  run(`UPDATE processes SET launch='{"cmd":"node geo.js","cwd":"/srv/geo"}' WHERE id=$1`, [id]);
  await A.syncProcesses(frame([app("otp-api", "online"), app("tiles", "online")]));   // pm2 delete geo
  A.live = { ...A.live, online: true, reasons: [], status: "critical", problems: [{ id, kind: "pm2", name: "geo", status: "missing", detail: "" }] };
  A.setPaused(id, true, true);
  assert.deepEqual(A.live.problems, [], "gone from Needs you now without waiting for the next frame");
  assert.equal(A.live.status, "healthy");

  const B = new ServerAgent({ ...row, monitor_pm2: true }) as any;
  B.run = async () => undefined;
  await B.start(); await B.stop();
  assert.equal(B.liveProc(id).launch, '{"cmd":"node geo.js","cwd":"/srv/geo"}', "read back as text, so the page can show it");
});

test("Monitor switched off while it is down: its open alerts close, and it comes back by itself", async () => {
  await A.syncProcesses(frame([app("otp-api", "online"), app("tiles", "errored")]));
  const id = proc("tiles").id;
  assert.ok(open(id).length, "the crash is alerted");
  run("UPDATE processes SET monitored=0 WHERE id=$1", [id]);
  A.setMonitored(id, false);
  assert.equal(await pauseUntilRuns(id, true), true);
  assert.equal(open(id).length, 0);
  await A.syncProcesses(frame([app("otp-api", "online"), app("tiles", "online")]));
  assert.deepEqual([proc("tiles").monitored, proc("tiles").paused], [1, 0]);
});
