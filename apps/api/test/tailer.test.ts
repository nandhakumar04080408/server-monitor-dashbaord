// Minute counts are written in parts that add up: a minute flushed several times, a late line of a slow request after its
// minute was closed, and a second part (another access log / the read-back history) never replace what is already counted —
// and the request rows and client IPs always stay in step with the counts.
// Run: npx tsx --test test/tailer.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-tailer-")), "test.db");
const { migrate, one, run } = await import("../src/db/index.js");
const { tailers, parseAccessLine } = await import("../src/omn/tailer.js");
migrate(() => undefined);
after(() => setTimeout(() => process.exit(0), 50));

const SID = 7, LOG = 1;
run("INSERT INTO omn_services(id, name, log_path, path_regex) VALUES ($1, 'search', '/var/log/x.log', '^/search')", [SID]);
const svc = { id: SID, name: "search", kind: "custom", server_id: 0, log_path: "/var/log/x.log", log_files: [], path_regex: "^/search", exclude_regex: "", vhost: "",
  empty_200_bytes: 0, latency_unit: "us", enabled: true };
const T = tailers as any;
const M = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n: number) => String(n).padStart(2, "0");
const stamp = (ms: number) => { const d = new Date(ms); return `${p2(d.getUTCDate())}/${M[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000`; };
/** one access-log line (Apache combined + %D in µs) counted into a sink — the live one by default */
const line = (ms: number, status: number, us: number, sink?: any) => {
  const a = parseAccessLine(`10.0.0.9 - - [${stamp(ms)}] "GET /search/offline/all HTTP/1.1" ${status} 512 "-" "test" ${us}`)!;
  T.count(sink ?? { buckets: T.buckets, reqs: T.reqs, clients: T.clients }, svc, a, LOG);
};
const row = (minute: number) => one<any>("SELECT total, ok, err_4xx, err_5xx, avg_ms, max_ms, lat_n, lat_sum, p95_ms FROM api_stats WHERE service_id=$1 AND bucket=$2", [SID, minute]);
const reqs = (minute: number) => one<{ n: number }>("SELECT count(*) AS n FROM api_requests WHERE service_id=$1 AND ts >= $2 AND ts < $3", [SID, minute, minute + 60])!.n;
const clients = (minute: number) => one<{ n: number }>("SELECT coalesce(sum(total), 0) AS n FROM client_stats WHERE service_id=$1 AND hour=$2", [SID, Math.floor(minute / 3600) * 3600])!.n;
/** requests counted in the hour of a minute (client IPs are kept per hour) */
const hourTotal = (minute: number) => one<{ n: number }>("SELECT coalesce(sum(total), 0) AS n FROM api_stats WHERE service_id=$1 AND bucket >= $2 AND bucket < $2 + 3600", [SID, Math.floor(minute / 3600) * 3600])!.n;
const codes = (minute: number, status: number) => one<{ n: number }>("SELECT n FROM api_status_counts WHERE service_id=$1 AND bucket=$2 AND status=$3", [SID, minute, status])?.n ?? 0;

const nowMin = Math.floor(Date.now() / 60000) * 60;
const past = nowMin - 300;   // a closed minute, 5 minutes ago

test("a closed minute: a late line adds to it instead of replacing its count", async () => {
  line(past * 1000 + 5000, 200, 5000);
  line(past * 1000 + 6000, 200, 7000);
  await T.flush();
  assert.deepEqual({ ...row(past) }, { total: 2, ok: 2, err_4xx: 0, err_5xx: 0, avg_ms: 6, max_ms: 7, lat_n: 2, lat_sum: 12, p95_ms: 7 });
  assert.equal(T.buckets.has(`${SID}|${past}`), false, "a closed minute leaves memory once written");

  // a slow request of that minute, logged when it ended — after the minute was closed and written
  line(past * 1000 + 50000, 500, 9000);
  assert.equal(T.buckets.get(`${SID}|${past}`).quiet, true, "a late line never raises an alert on its own");
  await T.flush();
  const r = row(past);
  assert.equal(r.total, 3); assert.equal(r.ok, 2); assert.equal(r.err_5xx, 1);
  assert.equal(r.lat_n, 3); assert.equal(r.lat_sum, 21); assert.equal(r.avg_ms, 7); assert.equal(r.max_ms, 9);
  assert.ok(r.p95_ms != null, "95th percentile from the merged histogram");
  assert.equal(codes(past, 200), 2); assert.equal(codes(past, 500), 1);
  assert.equal(reqs(past), 3, "every request row has its count");
  assert.equal(clients(past), hourTotal(past), "client IPs add up to the counts of their hour");
});

test("the open minute flushed several times is written once, not added up again", async () => {
  line(Date.now(), 200, 4000);
  await T.flush();
  line(Date.now(), 404, 6000);
  await T.flush();
  const r = row(nowMin) ?? row(nowMin + 60);   // the minute may just have turned
  assert.equal(r.total, 2); assert.equal(r.err_4xx, 1); assert.equal(r.lat_sum, 10);
});

test("a second part of a minute (another access log, the read-back history) adds to it", async () => {
  const sink = { buckets: new Map(), reqs: [] as any[], clients: new Map() };
  line(past * 1000 + 10000, 404, 3000, sink);
  line(past * 1000 + 11000, 404, 3000, sink);
  // what readBackInto's commit does with a minute that is no longer in memory
  for (const [k, b] of sink.buckets) { (b as any).quiet = true; T.buckets.set(k, b); }
  for (const r of sink.reqs) T.reqs.push(r);
  for (const [k, c] of sink.clients) T.clients.set(k, { ...(c as any), ft: 0, fok: 0, f4: 0, f5: 0 });
  await T.flush();
  const r = row(past);
  assert.equal(r.total, 5); assert.equal(r.err_4xx, 2); assert.equal(r.lat_n, 5); assert.equal(r.lat_sum, 27);
  assert.equal(codes(past, 404), 2);
  assert.equal(reqs(past), 5); assert.equal(clients(past), hourTotal(past));
});

test("start-up check: request rows or client IPs without counts are found", () => {
  assert.equal(T.incomplete(SID), null, "consistent data passes");
  run("DELETE FROM api_stats WHERE service_id=$1 AND bucket=$2", [SID, past]);
  assert.match(T.incomplete(SID), /requests kept for minutes that have no counts/);
});

test("start-up check: client IPs that do not add up to their hour's counts are found", () => {
  run("DELETE FROM api_requests WHERE service_id=$1", [SID]);
  run("DELETE FROM client_stats WHERE service_id=$1", [SID]);
  run("DELETE FROM api_stats WHERE service_id=$1", [SID]);
  line(past * 1000 + 1000, 200, 1000);
  return T.flush().then(() => {
    assert.equal(T.incomplete(SID), null);
    run("UPDATE client_stats SET total = total * 2 WHERE service_id=$1", [SID]);
    assert.match(T.incomplete(SID), /client IPs that do not add up/);
  });
});

test("hist_add / hist_p95 SQL functions", () => {
  assert.equal(one<any>("SELECT hist_add(NULL, NULL) AS h")!.h, null);
  const h = JSON.parse(one<any>("SELECT hist_add('[1,2]', '[0,1,3]') AS h")!.h);
  assert.deepEqual(h.slice(0, 3), [1, 3, 3]);
  assert.ok(one<any>("SELECT hist_p95('[0,0,0,10]', 9) AS p")!.p <= 10);
});

test("a 401 whose client got a good answer from the same endpoint within 10 s is a success, never listed", async () => {
  const { authFailures } = await import("../src/omn/analytics.js");
  const R = 9;
  run("INSERT INTO omn_services(id, name, log_path, path_regex) VALUES ($1, 'orders', '/var/log/y.log', '^/orders')", [R]);
  const list = [{ svc: { ...svc, id: R, path_regex: "^/orders" }, match: (p: string) => p.startsWith("/orders") }];
  const at = (Math.floor(Date.now() / 60000) * 60 - 240) * 1000;
  const send = (sec: number, ip: string, status: number, url = "/orders/list", method = "GET", ua = "app") =>
    T.onLine(list, LOG, `${ip} - - [${stamp(at + sec * 1000)}] "${method} ${url} HTTP/1.1" ${status} 100 "-" "${ua}" 1000`);
  send(1, "192.0.2.1", 401); send(1, "192.0.2.1", 401, "/orders/7"); send(2, "192.0.2.1", 200); send(2, "192.0.2.1", 200, "/orders/8");   // token renewed, both called again
  send(3, "192.0.2.2", 401); send(4, "192.0.2.2", 200, "/orders/list", "OPTIONS");        // only the browser's preflight
  send(3, "192.0.2.3", 401); send(5, "192.0.2.3", 401); send(20, "192.0.2.3", 200);        // refused twice; fine only 15 s later
  send(10, "192.0.2.8", 401); send(18, "192.0.2.8", 200);                                   // token renewed 8 s later
  send(6, "192.0.2.4", 401, "/orders/list", "GET", "a"); send(7, "192.0.2.4", 200, "/orders/list", "GET", "b");   // another user behind the same address
  send(8, "192.0.2.7", 401, "/orders/api?op=save&t=1"); send(9, "192.0.2.7", 200, "/orders/api?op=list&t=2");     // another operation
  send(50, "192.0.2.5", 401, "/orders/pay", "POST"); send(51, "192.0.2.6", 401, "/orders/pay", "POST");
  await T.flush();   // the waiting 401s of a closed minute are counted with it
  const m = at / 1000, s = one<any>("SELECT total, ok, err_4xx FROM api_stats WHERE service_id=$1 AND bucket=$2", [R, m]);
  assert.deepEqual({ ...s }, { total: 17, ok: 10, err_4xx: 7 });
  assert.equal(one<any>("SELECT n FROM api_status_counts WHERE service_id=$1 AND status=401", [R]).n, 7);
  assert.equal(one<any>("SELECT count(*) AS n FROM api_requests WHERE service_id=$1 AND status=401 AND retried", [R]).n, 0, "a retried 401 is not listed");
  assert.equal(one<any>("SELECT count(*) AS n FROM api_requests WHERE service_id=$1 AND status=401", [R]).n, 7, "every failed 401 is"); 
  assert.equal(one<any>("SELECT sum(err_4xx) AS n FROM client_stats WHERE service_id=$1", [R]).n, 7);
  assert.equal(T.incomplete(R), null, "the start-up check accepts it");
  const who = authFailures([R], m, m + 60).rows;
  const of = (e: string) => who.find((x) => x.endpoint === e)!;
  assert.equal(of("/orders/list").who, "some"); assert.equal(of("/orders/list").clients, 3); assert.equal(of("/orders/list").callers, 5);
  assert.equal(of("/orders/pay").who, "all");
  assert.deepEqual(of("/orders/list").ips.map((x) => x.ip).sort(), ["192.0.2.2", "192.0.2.3", "192.0.2.4"]);
  const byIp = authFailures([R], m, m + 60).ips;
  assert.deepEqual(byIp[0], { ip: "192.0.2.3", n: 2, endpoints: 1, last: (m + 5) * 1000 }, "most 401s first");
  assert.ok(!byIp.some((x) => x.ip === "192.0.2.1" || x.ip === "192.0.2.8"), "retried ones are not among them");
  assert.equal(T.retries.queue.length, 0); assert.equal(T.retries.byKey.size, 0);
});

test("a 401 of the running minute waits for its retry before it is counted", async () => {
  const list = [{ svc: { ...svc, id: 9, path_regex: "^/orders" }, match: (p: string) => p.startsWith("/orders") }];
  const before = one<any>("SELECT coalesce(sum(err_4xx),0) AS n FROM api_stats WHERE service_id=9").n;
  T.onLine(list, LOG, `192.0.2.9 - - [${stamp(Date.now())}] "GET /orders/list HTTP/1.1" 401 100 "-" "app" 1000`);
  await T.flush();
  assert.equal(T.retries.queue.length, 1);
  T.onLine(list, LOG, `192.0.2.9 - - [${stamp(Date.now() + 1000)}] "GET /orders/list HTTP/1.1" 200 100 "-" "app" 1000`);
  await T.flush();
  assert.equal(one<any>("SELECT coalesce(sum(err_4xx),0) AS n FROM api_stats WHERE service_id=9").n, before);
});

test("a long URL is kept whole, its secrets masked", async () => {
  const url = `/search/api?op=trace&data={%22otp%22:%2212%22,"name":"n","password":"p w"}${"x".repeat(3000)}end&token=abc`.replace(" ", "+");
  const a = parseAccessLine(`10.0.0.9 - - [${stamp(past * 1000)}] "GET ${url} HTTP/1.1" 500 1 "-" "t" 1`)!;
  T.count({ buckets: T.buckets, reqs: T.reqs, clients: T.clients }, svc, a, LOG);
  await T.flush();
  assert.ok(one<any>("SELECT path FROM api_requests WHERE service_id=$1 ORDER BY length(path) DESC LIMIT 1", [SID]).path.endsWith("xend&token=***"));
  assert.ok(one<any>("SELECT path FROM api_requests WHERE service_id=$1 ORDER BY length(path) DESC LIMIT 1", [SID]).path.includes('data={%22otp%22:%22***%22,"name":"n","password":"***"}xxx'));
});
