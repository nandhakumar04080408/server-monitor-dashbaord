// Security watch: reading sshd and database logs (with hostile user names), who is an attacker and who is not, what is
// blocked and what never is, the alerts, web clients (map tiles never count), and what the dashboard learns about an app.
// Run: npx tsx --test test/security.test.ts
import { test, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// a local model that gives the verdict a test wants
let verdict: any = { verdict: "unsure", why: "" }, asked = 0, lastAsk = "";
const llm = createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", () => { asked++; lastAsk = String(JSON.parse(body).prompt ?? ""); res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ model: "t", response: JSON.stringify(verdict), prompt_eval_count: 10, eval_count: 5 })); });
});
await new Promise<void>((r) => llm.listen(0, "127.0.0.1", () => r()));
process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-sec-")), "test.db");
process.env.AI_LOCAL_URL = `http://127.0.0.1:${(llm.address() as any).port}/generate`;
process.env.AI_LOCAL_API = "generate";
const { migrate, run, q, one } = await import("../src/db/index.js");
const { loadRules } = await import("../src/alerts/engine.js");
const { manager } = await import("../src/monitor/manager.js");
const G = await import("../src/sec/guard.js");
const S = await import("../src/sec/store.js");
const B = await import("../src/sec/block.js");
const A = await import("../src/sec/act.js");
const W = await import("../src/sec/web.js");
const { parseAccessLine, AuthRetries } = await import("../src/omn/tailer.js");
migrate(() => undefined);
await loadRules();
after(() => { llm.close(); setTimeout(() => process.exit(0), 50); });

const now = Math.floor(Date.now() / 1000);
run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', '198.51.100.10', 'monitor', 'key'), (2, 'db-1', '198.51.100.11', 'monitor', 'key')");
run("INSERT INTO log_sources(id, server_id, path, domains) VALUES (1, 1, '/var/log/apache2/maps-access.log', '[\"maps.example.com\"]')");
const cmds: string[] = [];
let reply: { code: number; stdout: string; stderr: string } = { code: 0, stdout: "nft\n", stderr: "" };
const fake = (id: number) => ({ row: { id, port: 22 }, live: { online: true, ts: Date.now(), error: null, reasons: [], problems: [], disks: [] }, stop: async () => undefined,
  exec: async (c: string) => { cmds.push(c); return reply; }, transport: { isLocal: false, exec: async () => ({ code: 0, stdout: "192.0.2.77\n", stderr: "" }) } });
manager.agents.set(1, fake(1) as any); manager.agents.set(2, fake(2) as any);
const alerts = () => q<any>("SELECT fingerprint, title, severity, status FROM alerts WHERE status IN ('open','acknowledged') ORDER BY id");
const sshd = (at: number, pid: number, text: string) => `${at}.000000 host sshd[${pid}]: ${text}`;
beforeEach(() => { cmds.length = 0; asked = 0; reply = { code: 0, stdout: "nft\n", stderr: "" }; });

test("an sshd line gives the real address, whatever user name the attacker chose", () => {
  assert.deepEqual(G.sshTry(sshd(now, 7, "Failed password for invalid user admin from 203.0.113.5 port 4022 ssh2")), { at: now, ip: "203.0.113.5", user: "admin", n: 1, ok: false, pid: "7", kind: "failed" });
  // a user name written like a log line, to get someone else blocked
  assert.equal(G.sshTry(sshd(now, 7, "Failed password for invalid user root from 192.0.2.1 port 22 ssh2 from 203.0.113.5 port 4022 ssh2"))!.ip, "203.0.113.5");
  assert.equal(G.sshTry(sshd(now, 7, "Invalid user a from 192.0.2.1 from 203.0.113.5 port 4022"))!.ip, "203.0.113.5");
  assert.equal(G.sshTry(sshd(now, 7, "message repeated 5 times: [ Failed password for root from 203.0.113.5 port 4022 ssh2]"))!.n, 5);
  assert.equal(G.sshTry(sshd(now, 7, "Accepted publickey for deploy from 203.0.113.8 port 4022 ssh2: ED25519 x"))!.ok, true);
  assert.equal(G.sshTry(`${now}.0 host other[7]: Failed password for root from 203.0.113.5 port 1 ssh2`), null);
  assert.equal(G.sshTry(sshd(now, 7, "Failed password for root from 999.1.1.1 port 1 ssh2")), null);
});

test("one connection counts once, though sshd logs it three times", () => {
  const w = new G.SshWatch();
  w.feed([sshd(now, 1, "Invalid user x from 203.0.113.5 port 1"), sshd(now, 1, "Failed password for invalid user x from 203.0.113.5 port 1 ssh2"), sshd(now, 1, "Connection closed by invalid user x 203.0.113.5 port 1 [preauth]")]);
  assert.equal(w.list(now).get("203.0.113.5")!.day, 1);
  assert.equal(G.sshAttack(w.list(now).get("203.0.113.5")!), false, "a person who mistyped");
});

test("database logs: refused logins with their address", () => {
  const f = G.dbFails([
    "2026-01-01T00:00:00Z 9 [Note] Access denied for user 'root'@'203.0.113.9' (using password: YES)",
    "2026-01-01 00:00:00 UTC [55] LOG:  connection received: host=203.0.113.8 port=5",
    '2026-01-01 00:00:00 UTC [55] FATAL:  password authentication failed for user "postgres"',
    '2026-01-01 00:00:00 UTC [56] FATAL:  no pg_hba.conf entry for host "203.0.113.7", user "app", database "x", no encryption',
    "2026-01-01T00:00:00Z 9 [Note] Access denied for user 'x'@'localhost' (using password: YES)"]);
  assert.deepEqual(f.map((x) => `${x.name} ${x.ip} ${x.user}`), ["MySQL 203.0.113.9 root", "PostgreSQL 203.0.113.8 postgres", "PostgreSQL 203.0.113.7 app"]);
  assert.deepEqual(G.parseListen('LISTEN 0 151 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=1,fd=2))'), { port: 3306, addr: "0.0.0.0", proc: "mysqld", local: false });
  assert.equal(G.parseListen("LISTEN 0 1 127.0.0.53%lo:53 0.0.0.0:*")!.local, true);
});

const LISTEN = ["@@LISTEN", 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))', 'LISTEN 0 151 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=2,fd=3))'];
const flood = (ip: string, n: number, from: number, p0 = 1000) => Array.from({ length: n }, (_, i) => sshd(from + i, p0 + i, `Failed password for invalid user u${i % 9} from ${ip} port ${4000 + i} ssh2`));

test("automatic blocking is off by default: an SSH attack is offered and told once, not blocked", async () => {
  await G.digest(1, ["@@SSH", ...flood("203.0.113.5", 25, now - 300), ...flood("203.0.113.60", 3, now - 300, 5000), ...LISTEN, "@@PEERS"].join("\n"), 22, now);
  const t = S.threats("server_id=1");
  assert.deepEqual(t.map((x) => [x.ip, x.kind, x.state, x.level, x.target]), [["203.0.113.5", "ssh", "suggested", "high", "SSH port 22"]], "three tries are no attack");
  assert.equal(cmds.length, 0); assert.equal(asked, 0, "certain by the rules: the model is not asked");
  assert.deepEqual(alerts().map((a) => a.title), ["web-1: 203.0.113.5 is trying to log in over SSH (25 times)"]);
  const g = G.guardState(1)!;
  assert.deepEqual(g.sshPorts, [22]); assert.equal(g.ssh.tries, 28); assert.deepEqual(g.db.map((d) => [d.name, d.local]), [["MySQL", false]]);
});

test("switched on: blocked on the attacked port only, for an hour; the alert says so; unblocking works", async () => {
  S.saveGuardSettings({ auto: true });
  await G.digest(1, ["@@SSH", ...flood("203.0.113.5", 10, now - 200, 9000), ...LISTEN].join("\n"), 22, now);
  assert.equal(cmds.length, 1);
  assert.match(cmds[0], /203\.0\.113\.5 \. 22 timeout 3600s/);
  assert.ok(!/\. (80|443|3306)/.test(cmds[0]));
  assert.match(alerts()[0].title, /^web-1: blocked 203\.0\.113\.5, trying to log in over SSH/);
  await G.digest(1, ["@@SSH", ...flood("203.0.113.5", 5, now - 100, 9500), ...LISTEN].join("\n"), 22, now);
  assert.equal(cmds.length, 1, "not blocked twice");
  const b = B.activeBlock(1, "203.0.113.5")!;
  await B.unblock(b.id, "sam");
  assert.match(cmds[1], /delete element inet attack_guard b4/);
  assert.ok(!B.activeBlock(1, "203.0.113.5"));
  assert.equal(B.blockSeconds(1, "203.0.113.5"), 86400, "the next one lasts a day");
});

test("never blocked: people who log in, the dashboard, the servers, Cloudflare, private networks, the list", async () => {
  S.saveGuardSettings({ auto: true, allow: ["203.0.113.64/26"] });
  S.remember(0, "203.0.113.20", "sam");
  for (const [ip, why] of [["203.0.113.20", /sam uses this dashboard/], ["203.0.113.70", /never-block list/], ["198.51.100.11", /monitored servers/], ["10.0.0.4", /private/], ["104.16.0.1", /Cloudflare/], ["192.0.2.77", /dashboard itself/]] as const)
    assert.match((await B.cannotBlock(1, ip, [22])) ?? "", why, ip);
  await G.digest(2, ["@@SSH", sshd(now - 400, 1, "Accepted publickey for deploy from 203.0.113.21 port 1 ssh2"), ...flood("203.0.113.21", 40, now - 350, 12000), ...LISTEN].join("\n"), 22, now);
  assert.equal(S.threats("ip='203.0.113.21'")[0].state, "ok", "someone who logs in from there and has a wrong key somewhere");
  assert.equal(cmds.length, 0);
  S.saveGuardSettings({ allow: [] });
});

test("a login after guessing: critical at once, the address is not trusted, and it is not blocked blindly", async () => {
  await G.digest(2, ["@@SSH", ...flood("203.0.113.30", 12, now - 300), sshd(now - 100, 77, "Accepted password for backup from 203.0.113.30 port 9 ssh2")].join("\n"), 22, now);
  const a = alerts().find((x) => x.fingerprint === "threat:now:2:ssh:203.0.113.30")!;
  assert.equal(a.severity, "critical"); assert.match(a.title, /203\.0\.113\.30 logged in over SSH as backup after 12 wrong tries/);
  assert.equal(S.protectedIp("203.0.113.30"), null);
  assert.equal(cmds.length, 0);
});

test("an outside address on a database port: critical, with a decision; 'this is ours' ends it for good", async () => {
  const out = ["@@SSH", ...LISTEN, "@@PEERS", "   3 3306 203.0.113.40", "   9 3306 10.0.0.9", "  40 443 203.0.113.41"].join("\n");
  await G.digest(2, out, 22, now);
  const t = S.threats("kind='db'")[0];
  assert.deepEqual([t.ip, t.state, t.target], ["203.0.113.40", "suggested", "MySQL port 3306"]);
  assert.ok(alerts().some((a) => a.fingerprint === "threat:now:2:db:203.0.113.40" && a.severity === "critical"));
  await A.decide(t.id, "legitimate", "sam");
  assert.ok(!alerts().some((a) => a.fingerprint.includes(":db")));
  await G.digest(2, out, 22, now + 4000);
  assert.equal(S.threat(t.id)!.state, "ok"); assert.ok(!alerts().some((a) => a.fingerprint.includes(":db")));
});

test("no sudo on the server: offered with the reason, and not asked again every two minutes", async () => {
  reply = { code: 1, stdout: "", stderr: "sudo: a password is required" };
  const t = { serverId: 1, kind: "ssh" as const, ip: "203.0.113.50", target: "SSH port 22", ports: [22], level: "high" as const, facts: ["50 tries"], hits: 50 };
  const r = await A.handle(t);
  assert.deepEqual([r.state, r.note], ["suggested", "blocking needs sudo on this server"]);
  await A.handle({ ...t, hits: 60 });
  assert.equal(cmds.length, 1);
  run("DELETE FROM sec_blocks WHERE error IS NOT NULL");
});

test("only plain addresses and ports ever reach a command", () => {
  for (const bad of ["1.2.3.4; rm -rf /", "$(id)", "1.2.3", "::1 }", "a::b::c", ""]) assert.throws(() => B.blockCommand(bad, [22], 60), /not an IP/);
  assert.throws(() => B.blockCommand("203.0.113.5", [0, 70000], 60), /no port/);
  assert.match(B.blockCommand("2001:db8::5", [443], 60), /b6 '\{ 2001:db8::5 \. 443 timeout 60s \}'/);
});

// ---------------- web clients ----------------
const M = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], p2 = (n: number) => String(n).padStart(2, "0");
const hourStart = Math.floor(now / 3600) * 3600, T = Math.max(hourStart, now - 60);
const req = (ip: string, path: string, status = 200, method = "GET", ua = "Mozilla/5.0", at = T) => { const d = new Date(at * 1000);
  return parseAccessLine(`${ip} - - [${p2(d.getUTCDate())}/${M[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000] "${method} ${path} HTTP/1.1" ${status} 420 "-" "${ua}" 3000`)!; };

test("a map user with thousands of tiles and calls is nobody to look at; a scraper and a password guesser are", () => {
  const acc = new W.WebAcc();
  for (let i = 0; i < 6000; i++) acc.add(1, req("203.0.113.100", `/tiles/14/${11000 + (i % 90)}/${7500 + i}.pbf`), null);
  for (let i = 0; i < 1500; i++) acc.add(1, req("203.0.113.100", `/wms?SERVICE=WMS&REQUEST=GetMap&BBOX=${i}`), null);
  for (let c = 0; c < 12; c++) for (let i = 0; i < 60; i++) acc.add(1, req(`203.0.113.${110 + c}`, `/api/v1/places?page=${i % 40}`), null);
  for (let i = 0; i < 2000; i++) acc.add(1, req("203.0.113.200", `/api/v1/parcels/${i}`, 200, "GET", "python-requests/2.31"), null);
  for (let i = 0; i < 60; i++) acc.add(1, req("203.0.113.201", "/api/v1/login", 401, "POST"), null);
  for (let i = 0; i < 60; i++) acc.add(1, req("203.0.113.202", "/api/v1/auth/refresh-token", 401, "POST"), null);
  for (let i = 0; i < 500; i++) acc.add(1, req("10.1.1.1", `/api/v1/login`, 401, "POST"), null);
  const s = acc.suspects(now);
  assert.deepEqual(s.map((x) => [x.ip, x.threat.kind, x.threat.level]).sort(), [["203.0.113.200", "scrape", "medium"], ["203.0.113.201", "login", "high"]]);
  acc.write(() => true);
  assert.equal(one<any>("SELECT uniq FROM ip_behaviour WHERE ip='203.0.113.200'").uniq, 2000);
  const t = W.webThreats(s).find((x) => x.kind === "scrape")!;
  assert.equal(t.target, "maps.example.com"); assert.deepEqual(t.ports, [80, 443]);
});

test("an uncertain web client: the model decides whether it is shown; it never blocks by itself", async () => {
  S.saveGuardSettings({ auto: true });
  const t = { serverId: 1, kind: "scrape" as const, ip: "203.0.113.200", target: "maps.example.com", ports: [80, 443], level: "medium" as const, facts: ["2000 different data URLs in an hour"], hits: 2000 };
  verdict = { verdict: "legitimate", why: "It opens each parcel of one map view" };
  assert.equal((await A.handle(t)).state, "ok");
  assert.ok(!alerts().some((a) => a.fingerprint === "threat:1:scrape"), "a legitimate user raises nothing");
  assert.match(lastAsk, /2000 different data URLs/);
  await A.handle(t); assert.equal(asked, 1, "asked once");
  verdict = { verdict: "malicious", why: "Every record in order, by a script" };
  const r = await A.handle({ ...t, hits: 6500 });
  assert.equal(asked, 2, "asked again when it tripled");
  assert.equal(r.state, "suggested"); assert.equal(cmds.length, 0, "a person decides");
  assert.ok(alerts().some((a) => a.fingerprint === "threat:1:scrape"));
  await B.blockThreat(r.id, "sam");
  assert.match(cmds[0], /203\.0\.113\.200 \. 80 .*\n.*203\.0\.113\.200 \. 443 /);
  // behind Cloudflare the server never sees the address: no useless block
  const c = await A.handle({ ...t, kind: "probe", ip: "203.0.113.201", level: "high" }, { direct: false });
  assert.equal(c.state, "cloudflare"); assert.equal(cmds.length, 1);
});

test("an office address with real visitors is not blocked automatically on the web ports", async () => {
  run("INSERT INTO client_stats(log_id, hour, ip, service_id, total, ok, first_ts, last_ts) VALUES (1, $1, '203.0.113.210', 0, 900, 900, $1, $1)", [hourStart]);
  const r = await A.handle({ serverId: 1, kind: "probe", ip: "203.0.113.210", target: "maps.example.com", ports: [80, 443], level: "high", facts: ["12 attack requests"], hits: 12 }, { direct: true });
  assert.equal(r.state, "suggested"); assert.match(r.note ?? "", /900 normal requests/); assert.equal(cmds.length, 0);
});

test("quiet for six hours: the alert ends by itself", async () => {
  run("UPDATE sec_threats SET last_s=$1 WHERE kind='scrape'", [now - 7 * 3600]);
  await A.settle(now);
  assert.ok(!alerts().some((a) => a.fingerprint === "threat:1:scrape"));
  assert.ok(alerts().some((a) => a.fingerprint === "threat:now:2:ssh:203.0.113.30"), "a login after guessing stays until someone looked");
});

// ---------------- what is normal for an app ----------------
test("a 401 answered by success within the app's own time is a token renewal, not a failure", () => {
  const run1 = (windowS: number, gapS: number) => {
    const out: any[] = [], gaps: (number | null)[] = [];
    const r = new AuthRetries<number>((a) => out.push(a), () => windowS * 1000, (_a, _c, g) => gaps.push(g));
    const ip = "203.0.113.120", p = "/api/v1/places";
    assert.ok(r.hold(req(ip, p, 401), 1, 0));
    r.settle(gapS * 1000 - windowS * 1000 - 1);
    assert.equal(r.hold(req(ip, p, 200, "GET", "Mozilla/5.0", T + gapS), 1, gapS * 1000), false);
    r.settle(Infinity);
    return { counted: out.length, retried: out[0]?.retried, gaps };
  };
  assert.deepEqual(run1(10, 5), { counted: 1, retried: 200, gaps: [null, 5000] });
  assert.deepEqual(run1(10, 25), { counted: 1, retried: undefined, gaps: [null, 25000] }, "too late for this app's window: failed, but the gap is measured");
  assert.equal(run1(30, 25).retried, 200, "an app that needs 30 s, once accepted");
});

test("learned behaviour is offered, and only counts as normal once someone accepts it", async () => {
  const { candidates, learn, patterns, decidePattern, behaviourText } = await import("../src/ai/behaviour.js");
  run("INSERT INTO omn_services(id, name, server_id, log_path, path_regex) VALUES (1, 'maps', 1, '/var/log/apache2/maps-access.log', '^/api/v1/')");
  const day = Math.floor(now / 86400) * 86400;
  run("INSERT INTO retry_gaps(service_id, day, n401, s10, s30, s60, s300) VALUES (1, $1, 100, 50, 35, 0, 5)", [day]);
  const c = candidates(now);
  assert.deepEqual(c.map((x) => [x.kind, x.window_s, !!x.known]), [["refresh", 30, false]]);
  verdict = { verdict: "feature", why: "The app refreshes its token" };
  await learn(now);
  const p = patterns(1)[0];
  assert.deepEqual([p.state, p.why], ["suggested", "The app refreshes its token"]);
  assert.match(behaviourText(1)[0], /not confirmed/);
  const { topView } = await import("../src/ai/top.js");
  assert.ok(topView({ serverId: 1, limit: 30 }).items.some((i) => i.type === "pattern" && i.link === "/api-viz/1"));
  assert.ok(decidePattern(p.id, "accepted", "sam"));
  assert.match(behaviourText(1)[0], /accepted as normal/);
  await learn(now); assert.equal(patterns(1)[0].state, "accepted", "a decision is kept");
});

test("the top list: an intruder first, then what is open; blocked ones last", async () => {
  const { topView } = await import("../src/ai/top.js");
  const v = topView({ limit: 30 });
  assert.equal(v.items[0].server?.name, "db-1"); assert.equal(v.items[0].severity, "critical"); assert.match(v.items[0].title, /logged in over SSH as backup/);
  assert.ok(v.items.every((i) => i.action.length > 5), "every row says what to do");
  assert.deepEqual([...v.items].map((i) => i.rank), [...v.items].map((i) => i.rank).sort((a, b) => b - a));
});
