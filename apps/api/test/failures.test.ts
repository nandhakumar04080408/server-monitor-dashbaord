// Failing calls grouped by place, the cause found on the server (renamed, missing, stopped …), and ignoring a group until it
// works again. Run: npx tsx --test test/failures.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-fail-")), "test.db");
const { migrate, run, q, one } = await import("../src/db/index.js");
const { manager } = await import("../src/monitor/manager.js");
const F = await import("../src/omn/failures.js");
const C = await import("../src/ai/causes.js");
const { topView } = await import("../src/ai/top.js");
const { tailers, parseAccessLine } = await import("../src/omn/tailer.js");
migrate(() => undefined);
after(() => { setTimeout(() => process.exit(0), 50); });

run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', '198.51.100.10', 'monitor', 'key')");
const LOG = "/var/log/apache2/maps-access.log";
run("INSERT INTO log_sources(id, server_id, path, domains) VALUES (1, 1, $1, '[\"maps.example.com\"]')", [LOG]);
run("INSERT INTO omn_services(id, name, kind, server_id, log_path, path_regex, enabled) VALUES (1, 'Maps', 'custom', 1, $1, '^/', 1)", [LOG]);
const svc = one<any>("SELECT * FROM omn_services WHERE id=1");
const now = Math.floor(Date.now() / 1000), hour = Math.floor(now / 3600) * 3600;
const T = tailers as any, services = [{ svc, match: () => true }];
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], two = (n: number) => String(n).padStart(2, "0");
const line = (path: string, status: number, ip = "192.0.2.10", at = Date.now(), method = "GET") => {
  const d = new Date(at);
  return parseAccessLine(`${ip} - - [${two(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())} +0000] "${method} ${path} HTTP/1.1" ${status} 512 "-" "Mozilla/5.0" 1200`)!;
};
const feed = (n: number, path: (i: number) => string, status: number) => { for (let i = 0; i < n; i++) T.record(services, 1, line(path(i), status, `192.0.2.${i % 20}`)); };
const off = (i: number) => `/statictiles/PhotoTiles/14/${7000 + i}/${10600 + i}.png`;

// a server: its Apache config, and a disk where one folder was renamed
const CONF = [
  "/etc/apache2/sites-enabled/maps.conf:1:<VirtualHost *:80>", "/etc/apache2/sites-enabled/maps.conf:2:ServerName maps.example.com", `/etc/apache2/sites-enabled/maps.conf:3:CustomLog ${LOG} combined`, "/etc/apache2/sites-enabled/maps.conf:4:</VirtualHost>",
  "/etc/apache2/sites-enabled/maps.conf:5:<VirtualHost *:443>", "/etc/apache2/sites-enabled/maps.conf:6:  ServerName maps.example.com", `/etc/apache2/sites-enabled/maps.conf:7:  CustomLog "\${APACHE_LOG_DIR}/maps-access.log" combined`,
  "/etc/apache2/sites-enabled/maps.conf:8:  ProxyPass /api/internal !", "/etc/apache2/sites-enabled/maps.conf:9:  ProxyPass /api http://127.0.0.1:5000/api", "/etc/apache2/sites-enabled/maps.conf:10:  Alias /statictiles/ /srv/tiles/",
  "/etc/apache2/sites-enabled/maps.conf:11:  DocumentRoot /var/www/maps", "/etc/apache2/sites-enabled/maps.conf:12:</VirtualHost>"];
let disk = "", back = "";
const cmds: string[] = [];
manager.agents.set(1, { row: { id: 1 }, live: { online: true, ts: Date.now(), error: null, reasons: [], problems: [], disks: [] }, stop: async () => undefined,
  exec: async (c: string) => { cmds.push(c); return { code: 0, stderr: "", stdout: c.includes("VirtualHost") ? CONF.join("\n") : c.includes("@@HAVE") || c.includes("@@LISTEN") ? disk : back }; } } as any);

test("a folder where everything fails is one group; its working neighbours are not in it", () => {
  const rows = [{ vhost: "", path: "/statictiles/PhotoTiles/:id/:id/:id", status: 404, n: 900, example: "/statictiles/PhotoTiles/14/7044/10672.png" }, { vhost: "", path: "/statictiles/StreetTiles/:id/:id/:id", status: 0, n: 800 }, { vhost: "", path: "/", status: 0, n: 50 }];
  assert.deepEqual(F.groupFailures(rows), [{ vhost: "", prefix: "/statictiles/PhotoTiles", status: 404, whole: true, n: 900, total: 900, example: "/statictiles/PhotoTiles/14/7044/10672.png" }]);
  // alone under its parent: still the folder itself, not "/statictiles"
  assert.equal(F.groupFailures(rows.slice(0, 1))[0].prefix, "/statictiles/PhotoTiles");
});

test("a stopped app is one group whatever gateway status it gives; scattered failures are grouped by status and area", () => {
  const g = F.groupFailures([{ vhost: "", path: "/api/v1/a", status: 503, n: 30 }, { vhost: "", path: "/api/v1/b", status: 502, n: 40 }, { vhost: "", path: "/shop/x", status: 0, n: 500 }, { vhost: "", path: "/shop/x", status: 400, n: 60 }, { vhost: "", path: "/shop/y", status: 400, n: 40 }, { vhost: "", path: "/shop/y", status: 0, n: 400 }, { vhost: "", path: "/shop/y", status: 404, n: 3 }]);
  assert.deepEqual(g.map((x) => [x.prefix, x.status, x.whole, x.n, x.total]), [["/shop", 400, false, 100, 1003], ["/api/v1", 502, true, 70, 70]]);
});

test("names: switched off, nearly the same, or something else", () => {
  for (const f of ["PhotoTiles_disabled", "PhotoTiles.bak", "PhotoTiles-old", "PhotoTiles (off)", "_PhotoTiles", "old_PhotoTiles", "PhotoTiles_20260812", "PhotoTilesDisabled", "PhotoTile_disabled"]) assert.equal(C.sameThing("PhotoTiles", f), "off", f);
  for (const f of ["phototiles", "PhotoTile", "PhotosTiles"]) assert.equal(C.sameThing("PhotoTiles", f), "like", f);
  for (const f of ["PhotoTiles", "StreetTiles", "PhotoTiles_v2_new"]) assert.equal(C.sameThing("PhotoTiles", f), null, f);
});

test("where the web server sends an address", () => {
  const s = C.parseSites(CONF);
  assert.deepEqual(C.resolveUrl(s, "maps.example.com", LOG, "/statictiles/PhotoTiles/14/1/2.png?x=1"), { file: "/srv/tiles/PhotoTiles/14/1/2.png" });
  assert.deepEqual(C.resolveUrl(s, "", LOG, "/api/v1/x"), { proxy: "http://127.0.0.1:5000/api" });
  assert.deepEqual(C.resolveUrl(s, "", LOG, "/api/internal/x"), { file: "/var/www/maps/api/internal/x" });
  assert.deepEqual(C.resolveUrl(s, "", LOG, "/apiary/x"), { file: "/var/www/maps/apiary/x" });
  assert.equal(C.resolveUrl(s, "", LOG, "/a/%2e%2e/%2e%2e/etc/passwd"), null);
});

test("an app behind <Location> or RewriteRule [P], and an http site sharing the log, are not taken for a folder", () => {
  const f = "/etc/apache2/sites-enabled/app.conf", d = "/etc/apache2/sites-enabled/000-default.conf";
  const s = C.parseSites([
    `${d}:1:<VirtualHost *:80>`, `${d}:2:  DocumentRoot /var/www/html`, `${d}:3:  CustomLog \${APACHE_LOG_DIR}/access.log combined`, `${d}:4:</VirtualHost>`,
    `${f}:1:<VirtualHost *:443>`, `${f}:2:  DocumentRoot /var/www/html`, `${f}:3:  CustomLog \${APACHE_LOG_DIR}/access.log combined`,
    `${f}:4:  <Location /otp-route>`, `${f}:5:    ProxyPass http://127.0.0.1:4100/otp-route retry=0`, `${f}:6:  </Location>`,
    `${f}:7:  RewriteRule ^/routing/(.*)$ http://127.0.0.1:4200/routing/$1 [P,L]`, `${f}:8:  RewriteRule ^/old/(.*)$ /new/$1 [R=301,L]`,
    `${f}:9:  <LocationMatch "^/geo/v[0-9]+/">`, `${f}:10:    ProxyPass http://127.0.0.1:4300/`, `${f}:11:  </LocationMatch>`, `${f}:12:</VirtualHost>`]);
  const log = "/var/log/apache2/access.log";
  assert.deepEqual(C.resolveUrl(s, "", log, "/otp-route/api"), { proxy: "http://127.0.0.1:4100/otp-route" });
  assert.deepEqual(C.resolveUrl(s, "", log, "/routing/v1/reroute"), { proxy: "http://127.0.0.1:4200/routing/$1" });
  assert.deepEqual(C.resolveUrl(s, "", log, "/geo/v2/x"), { proxy: "http://127.0.0.1:4300/" });
  assert.deepEqual(C.resolveUrl(s, "", log, "/old/x"), { file: "/var/www/html/old/x" }, "a redirect is not a proxy");
});

test("what the calls show outranks a disk path read from the config", () => {
  const m = (o: Record<string, number>) => new Map(Object.entries(o));
  assert.deepEqual(C.appSigns(404, null, m({ GET: 40 })), [], "plain GETs of a missing file: the disk may well be right");
  assert.match(C.appSigns(404, null, m({ POST: 30, GET: 2 })).join(), /94% of these calls are POST requests/);
  assert.match(C.appSigns(502, null, m({ GET: 5 })).join(), /only gives when the app behind it does not answer/);
  assert.match(C.appSigns(404, { name: "OTP", process: "otp-api" }, m({})).join(), /runs as otp-api/);
  const r = C.noRoute({ status: 404, prefix: "/otp-route/api" }, "/var/www/html/otp-route/api", { port: null, name: "otp-api", status: "running", remote: null });
  assert.equal(r.kind, "route");
  assert.match(r.text, /no enabled Apache site sends \/otp-route\/api to one/);
  assert.doesNotMatch(r.text + r.check, /\/var\/www/, "the folder is not what to look at");
  assert.equal(C.noRoute({ status: 502, prefix: "/routing/v1" }, "/var/www/html/routing/v1", { port: null, name: null, status: null, remote: null }).kind, "down");
});

test("the renamed folder is found, and a person is asked", async () => {
  feed(60, off, 404);
  feed(60, (i) => `/statictiles/StreetTiles/14/${7000 + i}/${10600 + i}.png`, 200);
  feed(30, () => "/.env", 404);   // an attacker's calls are no group: they are on the Web attacks page
  await tailers.flushNow();
  disk = "@@HAVE /srv/tiles\n@@MISS PhotoTiles\n@@STAT drwxr-xr-x root\n@@SIB d 1786500000.12 /srv/tiles/PhotoTiles_disabled\n@@SIB d 1786500000.12 /srv/tiles/PhotoTilesIndex\n";
  await C.causesTick();
  const g = C.groupView();
  assert.equal(g.length, 1);
  assert.deepEqual([g[0].site, g[0].address, g[0].status, g[0].n, g[0].whole, g[0].service?.name, g[0].cause?.kind], ["maps.example.com", "/statictiles/PhotoTiles", "404", 60, true, "Maps", "disabled"]);
  assert.match(g[0].cause!.text, /PhotoTiles is now called PhotoTiles_disabled \(changed \d+ Aug 2026\)/);
  const top = topView().items.find((i) => i.type === "failure")!;
  assert.match(top.action, /Ignore these calls\?/);
  assert.match(C.failureText({ serviceId: 1 })[0], /60 of 60 calls in 24 h answered 404.*CAUSE/);
});

test("ignored: its calls count nowhere, other errors of the same place still do", async () => {
  const id = C.groupView()[0].id, before = one<any>("SELECT sum(total) AS tot, sum(err_4xx) AS e FROM api_stats");
  await C.decideGroup(id, true, "admin");
  feed(100, off, 404);
  feed(3, off, 500);
  await tailers.flushNow();
  const s = one<any>("SELECT sum(total) AS tot, sum(err_4xx) AS e4, sum(err_5xx) AS e5 FROM api_stats");
  assert.deepEqual([s.tot - before.tot, s.e4 - before.e, s.e5], [3, 0, 3]);
  F.refreshGroups();
  const g = C.groupView().find((x) => x.id === id)!;
  assert.deepEqual([g.state, g.ignored, g.by], ["ignored", 100, "admin"]);
  assert.ok(!topView().items.some((i) => i.type === "failure"));
  // a log read back again leaves them out too, without counting them again
  assert.equal(T.leftOut(1, line(off(1), 404)), true);
  assert.equal(T.leftOut(1, line(off(1), 200)), false);
  await tailers.flushNow();
  assert.equal(C.groupView().find((x) => x.id === id)!.ignored, 100);
});

test("a browser's OPTIONS call is no sign that it works; five good answers are: it is counted again", async () => {
  const id = C.groupView().find((x) => x.state === "ignored")!.id, state = () => C.groupView().find((x) => x.id === id)!.state;
  for (let i = 0; i < 10; i++) T.record(services, 1, line(off(i), 204, "192.0.2.9", Date.now(), "OPTIONS"));
  feed(4, off, 200); feed(1, off, 404);
  await tailers.flushNow();
  assert.equal(state(), "ignored");
  feed(5, off, 200);
  await tailers.flushNow();
  assert.equal(state(), "back");
  const e = one<any>("SELECT sum(err_4xx) AS e FROM api_stats").e;
  feed(25, off, 404);
  await tailers.flushNow();
  assert.equal(one<any>("SELECT sum(err_4xx) AS e FROM api_stats").e - e, 25);
});

test("the folder is back on the disk: counted again, before anyone calls it", async () => {
  const id = C.groupView()[0].id;
  await C.decideGroup(id, true, "admin");
  back = "";
  await C.checkBack();
  assert.equal(C.groupView().find((x) => x.id === id)!.state, "ignored");
  assert.ok(cmds[cmds.length - 1].includes("[ -e '/srv/tiles/PhotoTiles' ]"));
  back = `@@${id}\n`;
  await C.checkBack();
  const g = C.groupView().find((x) => x.id === id)!;
  assert.deepEqual([g.state, g.note], ["back", "/srv/tiles/PhotoTiles is back"]);
  // switched off again later: asked again
  F.refreshGroups(now + 4 * 3600 - (now % 3600));   // nothing failed in the last hours: nothing to ask
  assert.equal(C.groupView().find((x) => x.id === id)!.state, "back");
  run("INSERT INTO path_stats(log_id, hour, vhost, path, status, n, example) VALUES (1, $1, '', '/statictiles/PhotoTiles/:id/:id/:id', 404, 50, $2)", [hour + 4 * 3600, off(1)]);
  F.refreshGroups(hour + 4 * 3600 + 60);
  assert.equal(C.groupView().find((x) => x.id === id)!.state, "open");
});

test("a fault is told from a switched-off folder", () => {
  const g = { prefix: "/statictiles/PhotoTiles", status: 404, whole: true, example: "/statictiles/PhotoTiles/14/7044/10672.png" };
  const at = (o: string, x = g, app: any = null) => C.decide(x, C.readSeen(o), app);
  assert.equal(at("@@HAVE /srv/tiles\n@@MISS PhotoTiles\n").kind, "gone");
  assert.equal(at("@@HAVE /srv/tiles/PhotoTiles/14\n@@MISS 7044\n").kind, "files");
  assert.match(at("@@HAVE /srv/tiles/PhotoTiles\n@@MISS 14\n@@EMPTY\n").text, /is empty/);
  // a folder the dashboard may not look into: nothing is claimed about it
  assert.match(at("@@HAVE /srv/tiles\n@@MISS PhotoTiles\n@@DENY\n").text, /may not look into/);
  const app = { port: 5000, name: "maps-backend", status: "stopped", remote: null }, api = { prefix: "/api", status: 502, whole: true, example: "/api/v1/x" };
  assert.equal(at("@@NONE\n", api, app).text, "Nothing runs on port 5000: maps-backend is stopped.");
  assert.equal(at("@@LISTEN\n", api, app).kind, "slow");
  // an app that serves the folder itself
  assert.equal(at("@@LISTEN\n@@SIB d 1786500000.1 /home/app/tiles/PhotoTiles_disabled\n", g, app).kind, "disabled");
  assert.equal(at("@@LISTEN\n@@SIB d 1786500000.1 /home/app/tiles/PhotoTiles\n@@SIB d 1786500000.1 /home/app/tiles/PhotoTiles_old\n", g, app).kind, "app");
});

test("the read-only commands run in a real shell, whatever the address holds", { skip: process.platform === "win32" && !process.env.SM_BASH ? "set SM_BASH to a bash that has GNU find" : false }, () => {
  const dir = mkdtempSync(join(tmpdir(), "sm-disk-"));
  mkdirSync(join(dir, "PhotoTiles_disabled")); mkdirSync(join(dir, "it's"));
  writeFileSync(join(dir, "it's", "a.txt"), "x");
  const root = process.platform === "win32" ? dir.replace(/\\/g, "/").replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`) : dir;
  const sh = (c: string) => C.readSeen(execFileSync(process.env.SM_BASH ?? "bash", ["-c", c], { encoding: "utf8" }));
  const a = sh(C.pathCommand(`${root}/PhotoTiles/14/7044/1.png`));
  assert.deepEqual([a.have, a.miss, a.near.map((x) => x.path)], [root, "PhotoTiles", [`${root}/PhotoTiles_disabled`]]);
  assert.equal(sh(C.pathCommand(`${root}/it's/a.txt`)).miss, "");
  assert.equal(sh(C.pathCommand(`${root}/$(touch ${root}/pwned)/x`)).miss.startsWith("$(touch"), true);
  assert.equal(sh(C.pathCommand(`${root}/pwned`)).miss, "pwned");
  assert.equal(q("SELECT 1 AS x").length, 1);
});
