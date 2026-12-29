// A path group of the web server's traffic clicked: who called it (every call counted, per address and hour) and its failed
// calls, exactly that group (not a narrower one under it). Run: npx tsx --test test/groups.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-groups-")), "test.db");
const { migrate, run, q } = await import("../src/db/index.js");
const { tailers, parseAccessLine } = await import("../src/omn/tailer.js");
migrate(() => undefined);
after(() => { setTimeout(() => process.exit(0), 50); });

run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', '198.51.100.10', 'monitor', 'key')");
run("INSERT INTO log_sources(id, server_id, path) VALUES (1, 1, '/var/log/apache2/access.log')");
const T = tailers as any;
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], two = (n: number) => String(n).padStart(2, "0");
const hit = (path: string, status: number, ip: string) => {
  const d = new Date();
  T.record([], 1, parseAccessLine(`${ip} - - [${two(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())} +0000] "POST ${path} HTTP/1.1" ${status} 10 "-" "x" 900`)!);
};

test("every call of a path group is counted per address, its failures too", async () => {
  for (let i = 0; i < 30; i++) hit(`/neapi/v1/route?i=${i}`, i % 10 ? 200 : 404, i % 3 ? "192.0.2.7" : "192.0.2.8");
  for (let i = 0; i < 5; i++) hit("/otp-route/api/send", 404, "192.0.2.9");
  hit("/otp-route/x", 404, "192.0.2.10");
  await T.flushNow();
  await T.flushNow();   // a second write adds nothing twice
  const by = Object.fromEntries(q<any>("SELECT ip, sum(total) AS total, sum(failed) AS failed FROM access_group_ips WHERE grp='/neapi/v1/' GROUP BY ip").map((r) => [r.ip, [r.total, r.failed]]));
  assert.deepEqual(by, { "192.0.2.7": [20, 2], "192.0.2.8": [10, 1] });
  assert.equal(q<any>("SELECT ip FROM access_group_ips WHERE grp='/otp-route/api/'")[0].ip, "192.0.2.9");
});

test("the failed calls of /otp-route/ are not those of /otp-route/api/", () => {
  const rows = q<any>("SELECT client_ip FROM access_failures f WHERE substr(f.path, 1, length($1)) = $1 AND ep_group(f.path) = $1", ["/otp-route/"]);
  assert.deepEqual(rows.map((r) => r.client_ip), ["192.0.2.10"]);
});
