// Rate-limit numbers: per domain and minute, real visitors apart from scanners, crawlers, internal / own / Cloudflare
// addresses; each visitor's busiest minute and 10 seconds; the limit is what 99 % of visitors stay under (×1.5), the
// visitors above it are named; a log without the virtual host is named by the Apache sites writing to it.
// Run: npx tsx --test test/rate.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-rate-")), "test.db");
const { migrate, run, one } = await import("../src/db/index.js");
const { parseAccessLine } = await import("../src/omn/tailer.js");
const { RateAcc, writeRates, domainRates, isCloudflare, isInternal, niceLimit } = await import("../src/omn/rate.js");
migrate(() => undefined);
after(() => setTimeout(() => process.exit(0), 50));

run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', 'example.com', 'monitor', 'key')");
run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (2, 'app-1', '203.0.113.10', 'monitor', 'key')");
run("INSERT INTO log_sources(id, server_id, path) VALUES (1, 1, '/var/log/apache2/other_vhosts_access.log')");
const M = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n: number) => String(n).padStart(2, "0");
const stamp = (ms: number) => { const d = new Date(ms); return `${p2(d.getUTCDate())}/${M[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000`; };
const line = (host: string, ip: string, ms: number, status = 200, ua = "Mozilla/5.0 (Android 14)", path = "/tiles/1/2/3.png") =>
  parseAccessLine(`${host}:443 ${ip} - - [${stamp(ms)}] "GET ${path} HTTP/1.1" ${status} 512 "-" "${ua}" 1200`)!;

test("addresses and user agents", () => {
  assert.ok(isCloudflare("172.70.1.2") && isCloudflare("2606:4700::1") && !isCloudflare("198.51.100.4"));
  assert.ok(isInternal("10.1.2.3") && isInternal("192.168.0.3") && isInternal("127.0.0.1") && !isInternal("203.0.113.9"));
  assert.equal(parseAccessLine(`198.51.100.1 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Googlebot/2.1" 1200`)!.ua, "Googlebot/2.1");
  assert.equal(parseAccessLine(`198.51.100.1 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5`)!.ua, null, "common format: no agent");
  assert.equal(niceLimit(37, 20), 60);
  assert.equal(niceLimit(4, 5), 6);
});

test("per domain and minute: real visitors, their busiest minute and 10 seconds; scans, crawlers and internal apart", () => {
  const t0 = Math.floor(Date.now() / 3600000) * 3600000 - 2 * 3600000;   // a whole hour two hours ago
  const acc = new RateAcc();
  for (let m = 0; m < 30; m++) {
    const base = t0 + m * 60000;
    // 20 ordinary visitors: 6 requests a minute each
    for (let u = 0; u < 20; u++) for (let k = 0; k < 6; k++) acc.add(1, line("maps.example.com", `198.51.100.${u + 1}`, base + k * 9000));
    // one heavy real user (a map loading tiles): 90 requests in the minute, 40 of them in the first 10 s
    if (m === 7) for (let k = 0; k < 90; k++) acc.add(1, line("maps.example.com", "203.0.113.50", base + (k < 40 ? k * 200 : 10000 + k * 500)));
    // a scanner: 4xx on many paths; a crawler; the server's own health check
    for (let k = 0; k < 50; k++) acc.add(1, line("maps.example.com", "192.0.2.66", base + k * 1000, 404, "Mozilla/5.0", `/wp-admin/${k}.php`));
    for (let k = 0; k < 12; k++) acc.add(1, line("maps.example.com", "192.0.2.77", base + k * 5000, 200, "Googlebot/2.1"));
    for (let k = 0; k < 30; k++) acc.add(1, line("maps.example.com", "10.0.0.5", base + k * 2000, 200, "curl/8.0"));
    // another monitored server calling the API; requests through a Cloudflare edge (the visitor's address hidden)
    for (let k = 0; k < 20; k++) acc.add(1, line("maps.example.com", "203.0.113.10", base + k * 3000, 200, "node-fetch"));
    for (let k = 0; k < 40; k++) acc.add(1, line("maps.example.com", "172.70.1.2", base + k * 1500));
    // another domain in the same log
    for (let k = 0; k < 3; k++) acc.add(1, line("api.example.com", "198.51.100.200", base + k * 1000));
  }
  // the scanner as the hourly client counts see it (written by the tailer before the minutes are taken)
  run("INSERT INTO client_stats(service_id, log_id, hour, ip, total, ok, err_4xx, err_5xx, paths, first_ts, last_ts) VALUES (0,1,$1,'192.0.2.66',1500,0,1500,0,50,$1,$1)", [t0 / 1000]);
  const rows = acc.take();
  assert.equal(acc.size, 0);
  writeRates(rows, true);
  const r = one<any>("SELECT * FROM rate_stats WHERE vhost='maps.example.com' AND bucket=$1", [t0 / 1000 + 7 * 60]);
  assert.equal(r.ips, 21, "20 visitors + the heavy one; the scanner, crawler, health check, other server and Cloudflare edge are not visitors");
  assert.equal(r.bots, 2);
  assert.equal(r.internal, 30 + 20);
  assert.equal(r.cf, 40);
  assert.equal(r.top_min, 90);
  assert.equal(r.top_ip, "203.0.113.50");
  assert.equal(r.top_10s, 40);
  assert.equal(r.total, 20 * 6 + 90 + 50 + 12 + 30 + 20 + 40);
  run("INSERT INTO client_stats(service_id, log_id, hour, ip, total, ok, err_4xx, err_5xx, paths, first_ts, last_ts) VALUES (0,1,$1,'203.0.113.50',90,90,0,0,4,$1,$1)", [t0 / 1000]);

  const [maps, apiDom] = domainRates(t0 / 1000 - 60, t0 / 1000 + 3600);
  assert.equal(maps.title, "maps.example.com");
  assert.equal(apiDom.title, "api.example.com");
  assert.equal(maps.minutes, 30);
  assert.equal(maps.users.typical, 20);
  assert.equal(maps.users.peak, 21);
  assert.equal(maps.visitors, 21);
  assert.deepEqual([maps.perMin.typical, maps.perMin.max, maps.perMin.maxIp], [6, 90, "203.0.113.50"]);
  assert.deepEqual([maps.per10s.typical, maps.per10s.max], [2, 40]);
  assert.equal(maps.suggest.perMin, 20, "99 % of visitors make at most 6 a minute: 1.5 × that, at least 20 — the one heavy IP does not set it");
  assert.equal(maps.suggest.per10s, 5);
  assert.equal(maps.aboveCount, 1);
  assert.deepEqual(maps.above.map((v) => [v.ip, v.maxMin, v.max10s, v.requests, v.minutes, v.urls]), [["203.0.113.50", 90, 40, 90, 1, 4]]);
  assert.equal(maps.limitsMin.find((l) => l.limit === 75)!.ips, 1, "a limit of 75 would catch the heavy IP");
  assert.equal(maps.limitsMin.find((l) => l.limit === 100)!.ips, 0);
  assert.equal(maps.limitsMin.find((l) => l.limit === 30)!.scanners, 1, "and the scanner");
  for (const l of [...maps.limitsMin, ...maps.limits10s]) assert.ok(l.scanners <= maps.scans.ips, "the table counts the same scanners as the box");
  assert.ok(maps.share.bots > 0.1 && maps.share.internal > 0.1 && maps.share.cloudflare > 0.1);
});

test("a minute already taken is never replaced by a late line", () => {
  const acc = new RateAcc();
  const t = Math.floor(Date.now() / 60000) * 60000 - 10 * 60000;
  acc.add(1, line("late.example.com", "198.51.100.9", t));
  writeRates(acc.take(t / 1000 + 120), true);
  acc.add(1, line("late.example.com", "198.51.100.9", t + 1000));
  assert.equal(acc.size, 0, "dropped");
});

test("a log without the virtual host: named by the Apache sites writing to it, the logs of one site counted together", () => {
  run(`INSERT INTO log_sources(id, server_id, path, domains) VALUES (2, 1, '/var/log/apache2/shop-access.log', '["shop.example.com","www.shop.example.com"]'),
         (3, 1, '/var/log/apache2/shop-ssl-access.log', '["shop.example.com","www.shop.example.com"]'), (4, 1, '/var/log/apache2/access.log', '[""]')`);
  const t0 = Math.floor(Date.now() / 3600000) * 3600000 - 5 * 3600000;
  const plain = (ip: string, ms: number) => parseAccessLine(`${ip} - - [${stamp(ms)}] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"`)!;
  const acc = new RateAcc();
  for (let k = 0; k < 4; k++) acc.add(2, plain("198.51.100.30", t0 + k * 1000));
  for (let k = 0; k < 10; k++) acc.add(3, plain("198.51.100.30", t0 + 20000 + k * 1000));
  acc.add(4, plain("198.51.100.31", t0));
  writeRates(acc.take(), true);
  const list = domainRates(t0 / 1000, t0 / 1000 + 3600);
  const shop = list.find((d) => d.title === "shop.example.com")!;
  assert.deepEqual(shop.names, ["shop.example.com", "www.shop.example.com"]);
  assert.equal(shop.logs.length, 2);
  assert.equal(shop.requests.peak, 14, "both logs in one minute");
  assert.equal(shop.perMin.max, 10, "per log file: an IP's minute is not added across files");
  assert.equal(list.find((d) => d.logs.includes("/var/log/apache2/access.log"))!.title, "Default site");
});

test("slow scanners answered 503 are scanners, not visitors: a block rule for what they probed; a rate limit would not stop them", () => {
  run("INSERT INTO log_sources(id, server_id, path, domains) VALUES (5, 1, '/var/log/apache2/maps-access.log', '[\"maps.example.org\"]')");
  const t0 = Math.floor(Date.now() / 3600000) * 3600000 - 8 * 3600000;
  const at = (ip: string, ms: number, path: string, status: number, ua: string) =>
    parseAccessLine(`${ip} - - [${stamp(ms)}] "GET ${path} HTTP/1.1" ${status} 326 "-" "${ua}" 3053053`)!;
  const acc = new RateAcc();
  for (let m = 0; m < 20; m++) {
    const base = t0 + m * 60000;
    // 30 app users polling an endpoint every 15 s
    for (let u = 0; u < 30; u++) for (let k = 0; k < 4; k++) acc.add(5, at(`198.51.100.${u + 1}`, base + k * 15000 + u, `/tools/api/v1/uv?lat=11.0${u}&lon=77.0${k}`, 200, "okhttp/4.12.0"));
  }
  // one user downloading a region for offline use: 600 tiles in a minute
  for (let k = 0; k < 600; k++) acc.add(5, at("203.0.113.60", t0 + 5 * 60000 + k * 100, `/services/zone-a/offline/maps/main/tiles/14/${11000 + k}/7595.pbf`, 200, "MapsApp/2"));
  // scanners: one every 4 s through the .env variants (answered 503 by the proxy), one probing PHP and .git
  ["/.env", "/.env.local", "/.env.production", "/.env.bak", "/.env.test"].forEach((x, i) => acc.add(5, at("192.0.2.10", t0 + 3 * 60000 + i * 4000, x, 503, "Mozilla/5.0 (Macintosh)")));
  acc.add(5, at("192.0.2.11", t0 + 9 * 60000, "/index.php", 503, "Mozilla/5.0"));
  acc.add(5, at("192.0.2.11", t0 + 9 * 60000 + 3000, "/.git/config", 503, "Mozilla/5.0"));
  acc.add(5, at("192.0.2.11", t0 + 9 * 60000 + 6000, "/.well-known/security.txt", 404, "Mozilla/5.0"));
  writeRates(acc.take(), true);

  const d = domainRates(t0 / 1000, t0 / 1000 + 3600).find((x) => x.title === "maps.example.org")!;
  assert.equal(d.visitors, 31, "the app users and the downloader; the scanners are not visitors");
  assert.equal(d.scans.ips, 2);
  assert.equal(d.scans.requests, 8);
  assert.equal(d.scans.maxMin, 5);
  assert.equal(d.scans.caught, 0, "slower than any real user: a rate limit catches none of them");
  assert.deepEqual(d.scans.paths.map((p) => p.path).sort(), ["/.env", "/.env.bak", "/.env.local", "/.env.production", "/.env.test", "/.git/config", "/index.php"]);
  assert.match(d.scans.rule, /contains "\/\." and not starts_with\(http.request.uri.path, "\/.well-known\/"\)/);
  assert.match(d.scans.rule, /extension in \{"php"\}/);
  assert.equal(d.above[0].ip, "203.0.113.60");
  assert.equal(d.above[0].url, "/services/zone-a/offline/", "the heavy IP's URLs tell what it is: an offline download");
  assert.equal(d.perMin.max, 600);
  assert.equal(d.suggest.perMin, 20, "what 99 % of the users need (4 a minute), not the downloader");
});

test("a script extension the site serves is never a probe", () => {
  const acc = new RateAcc();
  const t = Math.floor(Date.now() / 3600000) * 3600000 - 10 * 3600000;
  acc.add(5, parseAccessLine(`198.51.100.70 - - [${stamp(t)}] "GET /shop/index.php HTTP/1.1" 200 900 "-" "Mozilla/5.0"`)!);
  acc.add(5, parseAccessLine(`198.51.100.71 - - [${stamp(t + 1000)}] "GET /shop/missing.php HTTP/1.1" 404 90 "-" "Mozilla/5.0"`)!);
  writeRates(acc.take(), true);
  const d = domainRates(t / 1000, t / 1000 + 3600).find((x) => x.title === "maps.example.org")!;
  assert.equal(d.scans.ips, 0);
  assert.equal(d.visitors, 2);
  assert.equal(d.scans.rule, "");
});
