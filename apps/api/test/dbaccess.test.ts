// Who may reach a database on the network, from the server's own config; and request downloads keeping the newest rows.
// Run: npx tsx --test test/dbaccess.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-dbaccess-")), "test.db");
const { migrate } = await import("../src/db/index.js");
const { readRules, judgeDbAccess, dbAccess, allowedFrom, limited } = await import("../src/sec/dbaccess.js");
const { parseScan } = await import("../src/ai/scan.js");
const { newestFirst } = await import("../src/routes/textReport.js");
const { parseListen, dbName } = await import("../src/sec/guard.js");
migrate(() => undefined);
after(() => { setTimeout(() => process.exit(0), 50); });

const L = (src: string, ...lines: string[]) => lines.map((line) => ({ src, line }));

test("a firewall that lets in listed addresses only: shared on purpose", () => {
  const r = readRules("PostgreSQL", "0.0.0.0", { ufw: "active" }, L("ufw", "5432/tcp                   ALLOW       203.0.113.7", "5432                       ALLOW       198.51.100.0/24"));
  assert.equal(r.reach, "listed");
  assert.deepEqual(r.allowed, ["203.0.113.7", "198.51.100.0/24"]);
  const i = readRules("MySQL", "*", {}, L("iptables", "-A INPUT -s 203.0.113.7/32 -p tcp -m tcp --dport 3306 -j ACCEPT", "-A INPUT -p tcp -m tcp --dport 3306 -j DROP"));
  assert.deepEqual([i.reach, i.allowed], ["listed", ["203.0.113.7"]]);
  const n = readRules("MySQL", "*", {}, L("nft", "ip saddr { 203.0.113.7, 203.0.113.8 } tcp dport 3306 accept", "tcp dport 3306 drop"));
  assert.deepEqual([n.reach, n.allowed], ["listed", ["203.0.113.7", "203.0.113.8"]]);
});

test("open to anyone, closed, private, and pg_hba.conf limiting an open firewall", () => {
  assert.equal(readRules("MySQL", "0.0.0.0", { ufw: "active" }, L("ufw", "3306/tcp ALLOW Anywhere")).reach, "anyone");
  assert.equal(readRules("MySQL", "0.0.0.0", { ufw: "active" }, L("my.cnf", "bind-address = 0.0.0.0")).reach, "closed", "ufw on, no rule for the port");
  assert.equal(readRules("MySQL", "10.0.0.4", {}, []).reach, "private");
  const pg = readRules("PostgreSQL", "*", { ufw: "inactive" }, L("pg_hba.conf", "host all all 127.0.0.1/32 scram-sha-256", "host app app 203.0.113.9/32 scram-sha-256"));
  assert.deepEqual([pg.reach, pg.allowed], ["listed", ["127.0.0.1", "203.0.113.9"]]);
  assert.equal(readRules("PostgreSQL", "*", {}, L("pg_hba.conf", "host all all 0.0.0.0/0 md5")).reach, "anyone");
  assert.equal(readRules("Redis", "0.0.0.0", {}, []).reach, "unknown", "nothing could be read: unknown, still shown as open");
});

test("after a scan: kept per port, the allowed address is no alarm, the others are", async () => {
  const out = ["@@PORTS", "tcp\t0.0.0.0:5432\tusers:((\"postgres\",pid=1,fd=5))", "tcp\t127.0.0.1:6379\tusers:((\"redis-server\",pid=2,fd=6))",
    "@@FW", "ufw\tactive", "@@DBCONF", "5432\tufw\t5432/tcp ALLOW 203.0.113.7", "PostgreSQL\tpg_hba.conf\thost all all 203.0.113.7/32 md5", "@@END"].join("\n");
  const scan = parseScan(out);
  assert.equal(scan.dbconf?.length, 2);
  await judgeDbAccess(7, scan);
  const a = dbAccess(7).get(5432);
  assert.equal(a?.reach, "listed");
  assert.ok(limited(a));
  assert.ok(allowedFrom(a, "203.0.113.7"));
  assert.ok(!allowedFrom(a, "198.51.100.20"));
  assert.equal(dbAccess(7).has(6379), false, "a database on localhost is not judged");
});

test("a long period keeps its newest requests, not its oldest", () => {
  const rows = Array.from({ length: 10 }, (_, i) => ({ ts: 1000 - i, path: "x".repeat(10) }));   // newest first, as the query gives them
  const all = newestFirst(rows, (r) => r.path.length);
  assert.equal(all.cut, false);
  assert.deepEqual(all.shown.map((r) => r.ts), [991, 992, 993, 994, 995, 996, 997, 998, 999, 1000], "in time order");
  const big = Array.from({ length: 5 }, (_, i) => ({ ts: 100 - i, path: "x".repeat(30 * 1024 * 1024) }));
  const cut = newestFirst(big, (r) => r.path.length);
  assert.equal(cut.cut, true);
  assert.deepEqual(cut.shown.map((r) => r.ts), [99, 100], "the newest that fit, the oldest left out");
});

test("port 9200 on localhost the Java way is local; another program on a database's port is not that database", () => {
  const j = parseListen('LISTEN 0 4096 [::ffff:127.0.0.1]:9200 [::]:* users:(("java",pid=812,fd=310))')!;
  assert.deepEqual([j.addr, j.local, dbName(j)], ["::ffff:127.0.0.1", true, "Elasticsearch"]);
  const open = parseListen('LISTEN 0 4096 *:9200 *:* users:(("java",pid=812,fd=310))')!;
  assert.equal(open.local, false);
  assert.equal(dbName(parseListen('LISTEN 0 511 0.0.0.0:9200 0.0.0.0:* users:(("node",pid=99,fd=21))')!), null, "a Node app on 9200 is not Elasticsearch");
  assert.equal(dbName(parseListen('LISTEN 0 4096 0.0.0.0:9200 0.0.0.0:* users:(("docker-proxy",pid=5,fd=4))')!), "Elasticsearch", "published by a container: may be");
  assert.equal(dbName(parseListen("LISTEN 0 4096 0.0.0.0:9200 0.0.0.0:*")!), "Elasticsearch", "program not known (no sudo): by the port");
  const scan = parseScan(["@@PORTS", "tcp\t[::ffff:127.0.0.1]:9200\tusers:((\"java\",pid=812,fd=310))", "@@END"].join("\n"));
  assert.equal(scan.ports[0].local, true);
});
