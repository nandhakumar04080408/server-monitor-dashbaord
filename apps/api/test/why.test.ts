// Why calls failed when they failed: the time of the failures, what happened on the servers then, and the model's reasoning
// over it (a stand-in model here). Run: npx tsx --test test/why.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

// the stand-in model: answers what `reply` returns for the prompt
let reply: (prompt: string) => unknown = () => ({ sure: "unknown" });
const prompts: string[] = [];
let busy = 0;   // so many calls are refused first
const model = createServer((req, res) => { let b = ""; req.on("data", (d) => (b += d)).on("end", () => { const p = JSON.parse(b).prompt; prompts.push(p); res.setHeader("content-type", "application/json"); if (busy-- > 0) { res.statusCode = 429; res.end('{"detail":"Request was throttled. Expected available in 1 second."}'); return; } res.end(JSON.stringify({ response: JSON.stringify(reply(p)) })); }); });
await new Promise<void>((r) => model.listen(0, "127.0.0.1", r));
process.env.AI_LOCAL_URL = `http://127.0.0.1:${(model.address() as any).port}`;
process.env.AI_LOCAL_API = "generate";
process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-why-")), "test.db");
const { migrate, run } = await import("../src/db/index.js");
const { manager } = await import("../src/monitor/manager.js");
const F = await import("../src/omn/failures.js");
const C = await import("../src/ai/causes.js");
const E = await import("../src/ai/events.js");
const W = await import("../src/ai/why.js");
const { topView } = await import("../src/ai/top.js");
migrate(() => undefined);
after(() => { model.close(); setTimeout(() => process.exit(0), 50); });

const now = Math.floor(Date.now() / 1000), LOG = "/var/log/apache2/maps-access.log";
const start = now - 5 * 3600, end = start + 29 * 60;   // an outage of half an hour, five hours ago
run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', '198.51.100.10', 'monitor', 'key'), (2, 'db-1', '198.51.100.20', 'monitor', 'key')");
run("INSERT INTO log_sources(id, server_id, path, domains) VALUES (1, 1, $1, '[\"maps.example.com\"]')", [LOG]);
run(`INSERT INTO processes(id, server_id, kind, key, display_name, monitored, status, state) VALUES
  (1, 1, 'pm2', 'maps-api', 'maps-api', 1, 'running', '{"out_log":"/home/app/.pm2/logs/maps-api-out.log","err_log":"/home/app/.pm2/logs/maps-api-error.log"}'), (2, 1, 'pm2', 'mailer', 'mailer', 1, 'running', '{}'), (3, 2, 'systemd', 'mongod.service', 'mongod', 1, 'running', '{}')`);
run("INSERT INTO omn_services(id, name, kind, server_id, process_id, log_path, path_regex, enabled) VALUES (1, 'Maps', 'custom', 1, 1, $1, '^/api', 1)", [LOG]);

let seq = 0;
const fail = (at: number, n: number, status = 502, path = "/api/v1/places/7?x=1") => { for (let i = 0; i < n; i++) run("INSERT INTO access_failures(log_id, ts, seq, status, method, path, client_ip) VALUES (1,$1,$2,$3,1,$4,'192.0.2.7')", [at, ++seq, status, path]); };
const count = (at: number, n: number, status: number) => run("INSERT INTO path_stats(log_id, hour, vhost, path, status, n, example) VALUES (1,$1,'','/api/v1/places/:id',$2,$3,'/api/v1/places/7') ON CONFLICT DO UPDATE SET n=n+excluded.n", [Math.floor(at / 3600) * 3600, status, n]);

const iso = (s: number) => new Date(s * 1000).toISOString().slice(0, 19), zone = "+0530", ist = (s: number) => iso(s + 330 * 60);
const EVENTS: Record<number, string> = {
  1: [`@@NOW ${now} ${zone} 9000000`, "@@UNITS", "@@JOURNAL", `${start + 300}.1 web-1 systemd[1]: Started Daily apt download activities.`, "@@KERNEL", "@@SUDO", "@@PKG", "@@DOCKER",
    "@@PM2", `${ist(start + 5)}: PM2 log: App [maps-api:0] exited with code [1] via signal [SIGINT]`, `${ist(end + 2)}: PM2 log: App [maps-api:0] starting in -fork mode-`, `${ist(start - 7200)}: PM2 log: App [mailer:1] exited with code [1] via signal [SIGINT]`, "@@LISTEN", "80 apache2", "5000 node", "@@DISK"].join("\n"),
  2: [`@@NOW ${now} ${zone} 9000000`, "@@UNITS", "Id=mongod.service\nActiveState=active\nResult=success\nExecMainStatus=0\n" + `ActiveEnterTimestampMonotonic=${(9000000 - (now - end)) * 1e6}\nInactiveEnterTimestampMonotonic=${(9000000 - (now - start) - 4) * 1e6}`, "",
    "@@JOURNAL", `${start - 4}.2 db-1 systemd[1]: mongod.service: Main process exited, code=killed, status=9/KILL`, `${start - 4}.3 db-1 systemd[1]: mongod.service: Failed with result 'oom-kill'.`, `${end - 1}.0 db-1 systemd[1]: Stopped MongoDB Database Server.`, `${end}.0 db-1 systemd[1]: Started MongoDB Database Server.`,
    "@@KERNEL", `${start - 4}.1 db-1 kernel: Out of memory: Killed process 812 (mongod) total-vm:9000000kB`, "@@SUDO", `${end - 1}.0 db-1 sudo[99]:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/systemctl start mongod`, "@@PKG", "@@DOCKER", "@@LISTEN", "27017 mongod", "@@DISK"].join("\n"),
};
const APPLOG = ["@@FILE", ...Array.from({ length: 30 }, (_, i) => `${ist(start + i * 2)}: MongoNetworkError: connect ECONNREFUSED 198.51.100.20:27017 mongodb://app:hunter2@198.51.100.20:27017/maps attempt ${i}`), "@@TAIL 1"].join("\n");
const ran: [number, string][] = [];
for (const id of [1, 2]) manager.agents.set(id, { row: { id }, live: { online: true, ts: Date.now(), error: null, reasons: [], problems: [], disks: [] }, stop: async () => undefined,
  exec: async (c: string) => { ran.push([id, c]); return { code: 0, stderr: "", stdout: c.includes("@@NOW") ? EVENTS[id] : c.includes("@@FILE") || c.includes("@@UNIT") ? (c.includes("maps-api") ? APPLOG : "") : "" }; } } as any);

test("when it failed: one stretch, strays left out, and only new failures read the next time", () => {
  const g = { log_id: 1, vhost: "", prefix: "/api/v1/places/:id", status: 502, times: null as any };
  fail(start - 6 * 3600, 2);
  for (let t = start; t <= end; t += 60) fail(t, 4, t % 120 ? 502 : 503);
  fail(start, 50, 404);
  fail(end + 2 * 3600, 1);
  count(start - 6 * 3600, 500, 0);
  const t = F.failTimes(g, now)!;
  assert.deepEqual([t.from, t.to, t.n, t.count, t.known], [start, end, 120, 1, true]);
  assert.deepEqual(F.failTimes({ ...g, times: t }, now), t);
  // ongoing: the stretch grows; a new one later counts as a second
  const old = { ...t, to: end - 600, n: 80 };
  assert.deepEqual([F.failTimes({ ...g, times: old }, now)!.to, F.failTimes({ ...g, times: old }, now)!.n], [end, 120]);
  assert.equal(F.failTimes({ ...g, prefix: "/api/v1/place_", times: null }, now), null);
});

test("an outage that is over stays for the day", async () => {
  count(start, 60, 502); count(start, 60, 503); count(start, 900, 0); count(now, 400, 0);
  await C.causesTick();
  const g = C.groupView()[0];
  assert.deepEqual([g.status, g.n, g.over, g.times], ["502 / 503 / 504", 120, true, { from: start * 1000, to: end * 1000, count: 1 }]);
  assert.ok(!topView().items.some((i) => i.type === "failure"), "nothing to decide now");
});

test("the model follows the chain to the database on another server, and the facts are the proof", async () => {
  prompts.length = 0;
  reply = (p) => {
    const n = (r: RegExp) => Number(p.split("\n").find((l) => r.test(l))?.match(/^\[(\d+)\]/)?.[1]);
    if (!/log of mongod on db-1 wrote|mongod wrote nothing/.test(p) && /YOU MAY LOOK AT/.test(p)) return { thinking: "the app lost its database", look: ["log of mongod on db-1"] };
    return { thinking: "x", sure: "proven", cause: "The MongoDB on db-1 was killed because the server ran out of memory, so maps-api lost its database and could not answer.", proof: [n(/the kernel killed mongod/), n(/ECONNREFUSED/), n(/PM2: App maps-api:0 exited|PM2: App \[maps-api:0\] exited/)], check: "Give MongoDB a memory limit (cacheSizeGB) that fits the server." };
  };
  await W.whyTick((m) => assert.fail(m));
  const p = prompts[0];
  assert.match(p, /on db-1: The server ran out of memory: the kernel killed mongod/);
  assert.match(p, /\(4 s BEFORE the first failure\)/);
  assert.match(p, /ECONNREFUSED 198\.51\.100\.20:27017 .*\(30 times\)/);
  assert.match(p, /on db-1: ubuntu ran: systemctl start mongod/);
  assert.match(p, /198\.51\.100\.20 is this server; something listens on port 27017 \(MongoDB\) now/);
  assert.match(p, /Before that the same address answered well \(500 times\)/);
  assert.ok(!/hunter2|Daily apt|mailer:1/.test(p), "no passwords, no daily jobs, nothing from two hours before");
  assert.equal(prompts.length, 2, "one more look, then the answer");
  assert.ok(ran.some(([id, c]) => id === 2 && c.includes("mongod.service")));
  const g = C.groupView()[0];
  assert.match(g.cause!.text, /MongoDB on db-1 was killed/);
  assert.deepEqual([g.cause!.likely, g.cause!.steps.map((s) => [s.at! / 1000 - start, s.server ?? "web-1"])], [false, [[-4, "db-1"], [0, "web-1"], [5, "web-1"]]]);
  assert.match(C.failureText({ serviceId: 1 })[0], /over now.*CAUSE: The MongoDB.*SHOWN BY: .*killed mongod/);
  // once per outage
  await W.whyTick();
  assert.equal(prompts.length, 2);
});

test("an answer without proof, or that names what the facts do not hold, is not shown", () => {
  const facts: any[] = [{ at: 1000, kind: "call", text: "The first call fails (502)" }, { at: 990, kind: "event", text: "maps-api stopped running" }, { at: null, kind: "state", text: "Nothing listens on port 5000 now" }];
  const say = (o: object) => W.checkAnswer({ sure: "proven", cause: "maps-api stopped, so nothing answered the calls.", proof: [2], check: "Its log.", ...o }, facts, 1000);
  assert.equal(say({})!.sure, "proven");
  assert.equal(say({ proof: [1] }), null);
  assert.equal(say({ proof: [9] }), null);
  assert.equal(say({ cause: "Redis crashed, so maps-api stopped." }), null);
  assert.equal(say({ cause: "maps-api lost port 27017 and stopped." }), null);
  assert.equal(say({ proof: [3] })!.sure, "likely", "how it is now proves nothing about then");
  assert.equal(say({ check: "Run kill -9 on it" })!.check, "");
  assert.deepEqual(say({ sure: "unknown" })!.steps, []);
});

test("what a part of the calls is refused for: the callers and what they send, beside calls that work", () => {
  run("INSERT INTO log_sources(id, server_id, path, domains) VALUES (3, 1, '/l3', '[]')");
  run("INSERT INTO omn_services(id, name, kind, server_id, log_path, path_regex, enabled) VALUES (3, 'Near', 'custom', 1, '/l3', '^/near', 1)");
  run("INSERT INTO api_endpoints(id, service_id, endpoint) VALUES (3, 3, '/near')");
  run("INSERT INTO api_requests(service_id, ts, seq, status, method, path, ep_id) VALUES (3, $1, 1, 200, 1, '/near?lat=1.5', 3)", [now - 60]);
  for (let i = 0; i < 40; i++) run("INSERT INTO access_failures(log_id, ts, seq, status, method, path, client_ip) VALUES (3,$1,$2,400,1,'/near?lat=undefined&token=hunter2',$3)", [now - 100, i, i < 30 ? "192.0.2.5" : "192.0.2.6"]);
  const t = W.callerFacts({ log_id: 3, vhost: "", prefix: "/near", status: 400, whole: 0, n: 40, total: 100 } as any, 3, now).map((f) => f.text).join("\n");
  assert.match(t, /2 different clients; the busiest, 192\.0\.2\.5, makes 75%/);
  assert.match(t, /A call that fails: \/near\?lat=undefined/);
  assert.match(t, /works: \/near\?lat=1\.5/);
  assert.match(t, /60 other calls/);
  assert.ok(!t.includes("hunter2"));
});

test("claims about the past need a fact; the error's own number does not", () => {
  const hay = "maps.example.com/tiles 404 200\nthe folder /srv/tiles exists, but nothing named photos is in it now";
  assert.equal(W.strange("The folder photos was deleted.", hay), "deleted");
  assert.equal(W.strange("The folder photos was renamed.", hay), "renamed");
  assert.equal(W.strange("Those ids are not in the database.", hay), "database");
  assert.equal(W.strange("It was renamed to photos_old.", `${hay}\nadmin ran: mv photos photos_bak`), "photos_old");
  assert.equal(W.strange("photos is not in /srv/tiles, so lat/lng tiles answer 404 and the rest 200.", hay), null);
});

test("a program that only restarted at the same time is not blamed; one the app was trying to reach may be", () => {
  const facts: any[] = [{ at: 1, kind: "event", text: "PM2: App [mailer:1] exited with code [0]" }, { at: 1, kind: "log", text: "mailer log: error" }, { at: 2, kind: "event", text: "mongod.service stopped" }];
  const all = ["maps-api", "mailer", "mongod", "apache2"], say = (t: string, f = facts) => W.unrelated(t, all, "maps-api", f);
  assert.equal(say("The mailer app restarted, which broke maps-api."), "mailer");
  assert.equal(say("mongod stopped, so maps-api failed."), "mongod");
  assert.equal(say("mongod stopped, so maps-api failed.", [...facts, { at: null, kind: "state", text: "Nothing listens on port 27017 (MongoDB) now" }]), null);
  assert.equal(say("maps-api lost the mailer.", [...facts, { at: 1, kind: "log", text: "maps-api log: mailer did not answer" }]), null);
  assert.equal(say("apache2 was restarted, so maps-api was not reached."), null);
});

test("a folder under a name no rule knows: the model says it was on purpose, and the person is asked", async () => {
  run("INSERT INTO log_sources(id, server_id, path, domains) VALUES (4, 1, '/l4', '[\"tiles.example.com\"]')");
  for (let i = 0; i < 60; i++) run("INSERT INTO access_failures(log_id, ts, seq, status, method, path, client_ip) VALUES (4,$1,$2,404,1,$3,'192.0.2.7')", [now - 3000 + i * 40, i, `/tiles/Photos/${i}.png`]);
  run("INSERT INTO fail_groups(id, log_id, prefix, status, whole, n, total, example, first_s, last_s, checked_s, cause) VALUES (400, 4, '/tiles/Photos', 404, 1, 60, 60, '/tiles/Photos/1.png', $1, $1, $1, $2)",
    [now, JSON.stringify({ kind: "gone", text: "RULE TEXT", check: "", path: "/srv/tiles/Photos", facts: ["The folder /srv/tiles exists, but nothing named Photos is in it now", "There is a folder /srv/tiles/zz_dontserve_Photos, last changed 2026-12-01 10:00 UTC"] })]);
  const row = () => F.failGroups("g.id=400")[0];
  run("UPDATE fail_groups SET times=$1 WHERE id=400", [JSON.stringify(F.failTimes(row(), now))]);
  assert.equal(W.wantsWhy(row(), now), true);
  prompts.length = 0;
  const answer = (o: object) => (p: string) => ({ sure: "proven", cause: "The folder Photos is there as zz_dontserve_Photos.", on_purpose: true, proof: [Number(p.split("\n").find((l) => l.includes("zz_dontserve"))!.match(/^\[(\d+)\]/)![1])], check: "Name it Photos again to serve it.", ...o });
  reply = answer({});
  await W.whyTick((m) => assert.fail(m));
  assert.ok(prompts.length === 1 && !prompts[0].includes("RULE TEXT"), "the model gets what was seen, not what a rule made of it");
  const view = () => C.groupView().find((g) => g.id === 400)!;
  assert.deepEqual([view().cause!.kind, view().cause!.likely], ["disabled", false]);
  assert.match(topView().items.find((i) => i.failure === 400)!.action, /Ignore these calls\?/);
  assert.equal(W.wantsWhy(row(), now), false, "once");
  // not on purpose, though its name alone would say so
  run("UPDATE fail_groups SET cause=json_set(cause, '$.kind', 'disabled'), why=json_set(why, '$.purpose', json('false')) WHERE id=400");
  assert.equal(view().cause!.kind, "gone");
});

test("the model's gateway is busy: asked again after the time it names", async () => {
  const g = F.failGroups("g.id=400")[0], seen = prompts.length;
  busy = 1;
  assert.equal((await W.investigate(g, now))!.sure, "proven");
  assert.equal(prompts.length, seen + 2);
});

test("secrets never leave a log line", () => {
  for (const s of ["mongodb://app:hunter2@10.0.0.5/x", "DB_PASSWORD=hunter2 failed", "Authorization: Bearer hunter2", '{"token":"hunter2"}', "api_key: hunter2"]) assert.ok(!E.scrub(s).includes("hunter2"), E.scrub(s));
  assert.match(E.scrub("password authentication failed for user app"), /password authentication failed/);
});

test("times in log lines: with a zone, local, and UTC", () => {
  const at = Date.UTC(2026, 11, 21, 8, 30, 0) / 1000;
  for (const l of ["2026-12-21T08:30:00Z x", "2026-12-21 14:00:00 x", "2026-12-21 14:00:00 +05:30 x", "2026-12-21T08:30:00 x", '{"$date":"2026-12-21T14:00:00.123+05:30"}']) assert.equal(E.lineTime(l, 330, at - 60, at + 60), at, l);
});

test("the read-only commands are valid shell", { skip: process.platform === "win32" && !process.env.SM_BASH ? "set SM_BASH to a bash" : false }, () => {
  const sh = (c: string) => execFileSync(process.env.SM_BASH ?? "bash", ["-n"], { input: c, encoding: "utf8" });
  sh(E.eventsCommand(1, 2, ["/home/it's/.pm2/pm2.log"]));
  sh(E.logCommand({ kind: "pm2", key: "x", state: { err_log: "/a'b.log" } }, now, 330)!);
  sh(E.logCommand({ kind: "systemd", key: "postgresql@14-main.service", state: {} }, now, 330)!);
});
