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
run("INSERT INTO omn_services(id, name, log_path, path_regex) VALUES ($1, 'getapi', '/var/log/x.log', '^/getapi')", [SID]);
const svc = { id: SID, name: "getapi", kind: "custom", server_id: 0, log_path: "/var/log/x.log", log_files: [], path_regex: "^/getapi", exclude_regex: "", vhost: "",
  empty_200_bytes: 0, latency_unit: "us", enabled: true };
const T = tailers as any;
const M = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n: number) => String(n).padStart(2, "0");
const stamp = (ms: number) => { const d = new Date(ms); return `${p2(d.getUTCDate())}/${M[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000`; };
/** one access-log line (Apache combined + %D in µs) counted into a sink — the live one by default */
const line = (ms: number, status: number, us: number, sink?: any) => {
  const a = parseAccessLine(`10.0.0.9 - - [${stamp(ms)}] "GET /getapi/offline/all HTTP/1.1" ${status} 512 "-" "test" ${us}`)!;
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
