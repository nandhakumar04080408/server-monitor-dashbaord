import assert from "node:assert/strict";
import test from "node:test";
import { auditParser, redact, isSensitiveKey, type Payload } from "../src/omn/payloads.js";

const entry = (id: string, reqLine: string, body: string[], status = "401 Unauthorized", ctype = "application/json") => [
  `--${id}-A--`,
  "[08/Dec/2026:13:02:49.123456 +0530] Zabc123 10.0.0.7 51234 10.0.0.5 443",
  `--${id}-B--`,
  reqLine,
  "Host: app.example.com:443",
  `Content-Type: ${ctype}`,
  "Authorization: Bearer abc.def",
  "",
  `--${id}-C--`,
  ...body,
  `--${id}-F--`,
  `HTTP/1.1 ${status}`,
  "Content-Type: application/json",
  "",
  `--${id}-H--`,
  "Stopwatch: 1765179169123456 2000 (- - -)",
  `--${id}-Z--`,
];

const parseAll = (lines: string[]) => {
  const out: Payload[] = [];
  const feed = auditParser((p) => out.push(p));
  for (const l of lines) feed(l);
  return out;
};

test("reads a ModSecurity Native audit entry: time, request, host, answer, body", () => {
  const [p] = parseAll(entry("a1b2c3d4", "POST /api/v1/devices?token=xyz HTTP/1.1", ['{"deviceId":"d-1","password":"p@ss","nested":{"accessToken":"t","name":"n"}}']));
  assert.equal(p.ts, Date.UTC(2026, 11, 8, 7, 32, 49) / 1000);   // 13:02:49 +05:30
  assert.equal(p.method, "POST");
  assert.equal(p.path, "/api/v1/devices?token=***");                // query secrets masked like the access log
  assert.equal(p.vhost, "app.example.com");
  assert.equal(p.ip, "10.0.0.7");
  assert.equal(p.status, 401);
  assert.equal(p.contentType, "application/json");
  assert.deepEqual(JSON.parse(p.body), { deviceId: "d-1", password: "***", nested: { accessToken: "***", name: "n" } });
  assert.equal(p.truncated, false);
});

test("skips entries without a body and survives a cut entry", () => {
  const noBody = entry("e1", "GET /api/v1/devices HTTP/1.1", []);
  const cut = entry("e2", "POST /api/v1/x HTTP/1.1", ["a=1"]).slice(0, 10);   // no Z: dropped when the next entry starts
  const ok = entry("e3", "PUT /api/v1/orders/7 HTTP/1.1", ["qty=2&pin=1234&note=hi"], "500 Internal Server Error", "application/x-www-form-urlencoded");
  const got = parseAll([...noBody, ...cut, ...ok]);
  assert.equal(got.length, 1);
  assert.equal(got[0].method, "PUT");
  assert.equal(got[0].status, 500);
  assert.equal(got[0].body, "qty=2&pin=***&note=hi");
  assert.notEqual(parseAll(noBody.concat(ok))[0].uid, "");
});

test("masks sensitive fields in JSON, form and other bodies; keeps the rest", () => {
  assert.equal(redact('{"user":"a","newPassword":"x","items":[{"cardNumber":"4111","qty":1}]}', "application/json"),
    '{"user":"a","newPassword":"***","items":[{"cardNumber":"***","qty":1}]}');
  assert.equal(redact("username=a&password=b&refresh_token=c", null), "username=a&password=***&refresh_token=***");
  assert.equal(redact('{"password": "cut-off', "application/json"), '{"password": "cut-off');   // invalid JSON, no closing quote: kept as is
  assert.equal(redact('{"password": "x", "name": "y", "rest', "application/json"), '{"password": "***", "name": "y", "rest');
  assert.equal(isSensitiveKey("shipping"), false);
  assert.equal(isSensitiveKey("pincode"), false);
  assert.equal(isSensitiveKey("pin"), true);
  assert.equal(isSensitiveKey("api_key"), true);
});

test("the reply to an attack (part E) is read and masked: what leaked shows, its values never do", async () => {
  const { maskLeak } = await import("../src/omn/payloads.js");
  const lines = [
    "--r1-A--", "[08/Dec/2026:13:02:49 +0530] Zr1 192.0.2.40 51234 10.0.0.5 443",
    "--r1-B--", "GET /.env HTTP/1.1", "Host: app.example.com", "",
    "--r1-F--", "HTTP/1.1 200 OK", "Content-Type: text/plain", "",
    "--r1-E--", "APP_NAME=shop", "DB_PASSWORD=hunter2", "export AWS_SECRET_ACCESS_KEY=AKIAxyz", "DATABASE_URL=postgres://app:s3cret@db.example.com/app",
    "-----BEGIN RSA PRIVATE KEY-----", "MIIEabc", "-----END RSA PRIVATE KEY-----",
    "--r1-Z--",
  ];
  const [p] = parseAll(lines);
  assert.equal(p.path, "/.env");
  assert.equal(p.status, 200);
  assert.equal(p.body, "", "no request body");
  assert.equal(p.response!.contentType, "text/plain");
  const b = p.response!.body;
  for (const s of ["hunter2", "AKIAxyz", "s3cret", "MIIEabc", "shop"]) assert.ok(!b.includes(s), `${s} masked: ${b}`);
  for (const s of ["APP_NAME=***", "DB_PASSWORD=***", "AWS_SECRET_ACCESS_KEY=***", "PRIVATE KEY"]) assert.ok(b.includes(s), `${s} kept: ${b}`);
  // an HTML page keeps its shape
  assert.equal(maskLeak("<html>\n<title>Home</title>\n</html>", "text/html"), "<html>\n<title>Home</title>\n</html>");
  // an entry with neither a request body nor a reply is skipped
  assert.equal(parseAll(lines.filter((l, i) => i < 9 || l.startsWith("--r1-Z"))).length, 0);
});

test("a body is kept whole, however long and however many lines", () => {
  const lines = Array.from({ length: 6000 }, (_, i) => `  "point${i}": [${i}.123456, ${i}.654321],`);
  const [p] = parseAll(entry("big", "POST /api/v1/route HTTP/1.1", ["{", ...lines, '  "end": true', "}"], "400 Bad Request"));
  assert.equal(p.truncated, false);
  assert.ok(p.body.length > 200_000);
  assert.ok(p.body.includes('"point5999":[5999.123456,5999.654321]') && p.body.endsWith('"end":true}'), "up to its last line (stored compact)");
});
