// What failing calls ask for (the item in the address), who keeps asking, how long they took; and the start command kept for a tmux pane.
// Run: npx tsx --test test/items.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-items-")), "test.db");
const { slotsOf, failingItems, repeatsOf, tookOf, itemSentences } = await import("../src/omn/items.js");
const { mergeLaunch } = await import("../src/monitor/agent.js");

test("the varying parts of an address, ids next to each other as one value; secrets never", () => {
  assert.deepEqual(slotsOf("/offline/bundle/AB12.zip"), [["bundle", "AB12.zip"]]);
  assert.deepEqual(slotsOf("/tiles/14/7044/10672.png"), [["tiles", "14/7044/10672.png"]]);
  assert.deepEqual(slotsOf("/search/v1/geocode?q=dubai%20mall&lang=en&token=abc"), [["?q", "dubai mall"], ["?lang", "en"]]);
  assert.deepEqual(slotsOf("/route/v1/driving/55.2,25.1;55.3,25.2"), [["driving", "55.2,25.1;55.3,25.2"]]);
});

test("one map unit that fails while others work is named, with how often it also works", () => {
  const fails = [...Array(40).fill("/offline/bundle/AB12.zip"), ...Array(5).fill("/offline/bundle/CD34.zip")];
  const oks = [...Array(30).fill("/offline/bundle/CD34.zip"), ...Array(20).fill("/offline/bundle/EF56.zip")];
  const [s] = failingItems(fails, oks);
  assert.equal(s.slot, "bundle");
  assert.deepEqual(s.top.map((x) => [x.value, x.n, x.ok]), [["AB12.zip", 40, 0], ["CD34.zip", 5, 30]]);
  const t = itemSentences({ slots: [s], repeats: [], took: null })[0];
  assert.match(t, /89% of the failing calls have the same bundle asked for; most: AB12\.zip \(40×; not seen answered well\)/);
});

test("a value every call has, also the working ones, says nothing", () => {
  const s = failingItems(["/search?q=a&lang=en", "/search?q=b&lang=en", "/search?q=c&lang=en"], ["/search?q=d&lang=en"]);
  assert.deepEqual(s.map((x) => x.slot), ["?q"]);
});

test("a client asking the same address again and again", () => {
  const calls = [...Array.from({ length: 6 }, (_, i) => ({ ip: "203.0.113.5", path: "/offline/bundle/AB12.zip", ts: 1000 + i * 60 })), { ip: "198.51.100.7", path: "/offline/bundle/AB12.zip", ts: 1000 }];
  const r = repeatsOf(calls);
  assert.deepEqual(r.map((x) => [x.ip, x.n, x.to - x.from]), [["203.0.113.5", 6, 300]]);
  assert.equal(repeatsOf(Array(5).fill({ ip: "192.0.2.1", path: "/a?x=1&token=hunter2", ts: 1 }))[0].path, "/a?x=1&token=…");
  assert.match(itemSentences({ slots: [], repeats: r, took: null })[0], /^203\.0\.113\.5 asked for \/offline\/bundle\/AB12\.zip 6 times within 5 min, and it failed every time$/);
});

test("calls all cut at the same length: a time limit", () => {
  const t = tookOf([30010, 30002, 29990, 30005, 1200], [180, 220, 200]);
  assert.deepEqual(t, { n: 5, avgMs: 24241, maxMs: 30010, atLimit: 4, okAvgMs: 200 });
  assert.match(itemSentences({ slots: [], repeats: [], took: t })[0], /4 of 5 ended at about 30 s, the same length each, as a time limit cuts them\. Calls answered well there take 200 ms/);
  assert.equal(tookOf([300, 400, 500])!.atLimit, 0);
  assert.equal(tookOf([300]), null);
});

test("a tmux pane back at its shell keeps the program last seen in it; its folder alone is kept when nothing ran", () => {
  const ran = JSON.stringify({ cmd: "node server.js", cwd: "/srv/app", user: "deploy" }), shell = JSON.stringify({ cmd: "", cwd: "/srv/app", user: "deploy" });
  assert.equal(mergeLaunch(shell, ran), ran);
  assert.equal(mergeLaunch(shell, null), shell);
  assert.equal(mergeLaunch(null, ran), ran);
  const other = JSON.stringify({ cmd: "node v2.js", cwd: "/srv/app", user: "deploy" });
  assert.equal(mergeLaunch(other, ran), other);
});

test("why one process's API calls failed in a period: the client and the value they share, the time limit, the restart and stop then", async () => {
  const { migrate, run } = await import("../src/db/index.js");
  migrate(() => undefined);
  const { whyFailing } = await import("../src/ai/failwhy.js");
  const now = Math.floor(Date.now() / 1000);
  run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', 'example.com', 'monitor', 'key')");
  run("INSERT INTO processes(id, server_id, kind, key, display_name, status) VALUES (1, 1, 'tmux', 'k', 'gtfs › python3 (0.0)', 'running')");
  run("INSERT INTO omn_services(id, name, server_id, log_path, path_regex, process_id) VALUES (1, 'GTFS', 1, '/l', '^/gtfsroutes', 1)");
  run("INSERT INTO api_endpoints(id, service_id, endpoint) VALUES (1, 1, '/gtfsroutes')");
  for (let i = 0; i < 12; i++) run("INSERT INTO api_requests(service_id, ts, seq, status, method, path, ep_id, client_ip, duration_ms) VALUES (1, $1, $2, $3, 1, '/gtfsroutes?region=poland', 1, '203.0.113.9', 30000)", [now - 600 + i, i, i < 9 ? 400 : 504]);
  for (let i = 0; i < 5; i++) run("INSERT INTO api_requests(service_id, ts, seq, status, method, path, ep_id, client_ip, duration_ms) VALUES (1, $1, $2, 200, 1, '/gtfsroutes?region=france', 1, '198.51.100.4', 300)", [now - 500 + i, 100 + i]);
  run("INSERT INTO process_metrics(process_id, ts, restarts) VALUES (1, $1, 3), (1, $2, 5)", [now - 900, now - 300]);
  run("INSERT INTO alerts(server_id, fingerprint, category, severity, title, message, created_at) VALUES (1, 'proc:1:process_stopped', 'stopped', 'critical', 'gtfs › python3 (0.0) stopped', 'm', $1)", [now - 610]);
  const t = whyFailing(1, now - 3600, now + 60).map((w) => w.text).join("\n");
  assert.match(t, /100% of the failures come from one client, 203\.0\.113\.9/);
  assert.match(t, /% of the failures are for region=poland/);
  assert.match(t, /12 of 12 ended at about 30 s, the same length each, as a time limit cuts them/);
  assert.match(t, /restarted 2 times in this period/);
  assert.match(t, /gtfs › python3 \(0\.0\) stopped/);
});
