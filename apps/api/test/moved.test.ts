// An app that moved (a tmux pane → PM2): the API on its proxied address follows the process that owns the port now.
// Run: npx tsx --test test/moved.test.ts
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-moved-")), "test.db");
const { migrate, run, one } = await import("../src/db/index.js");
const { syncServerProxies } = await import("../src/omn/auto-proxy.js");
const { tailers } = await import("../src/omn/tailer.js");
migrate(() => undefined);
(tailers as any).reload = async () => undefined;
after(() => { setTimeout(() => process.exit(0), 50); });

run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web-1', '198.51.100.10', 'monitor', 'key')");
run(`INSERT INTO processes(id, server_id, kind, key, display_name, status, state) VALUES
  (1, 1, 'tmux', 'backup:0.0', 'backup', 'running', '{"processes":[{"pid":700}]}'),
  (2, 1, 'pm2', 'user:search', 'search', 'stopped', '{"pid":0}'),
  (3, 1, 'pm2', 'user:other', 'other', 'running', '{"pid":900}')`);
const LOG = "/var/log/apache2/app-access.log";
// added by hand, on the tmux pane
run("INSERT INTO omn_services(id, name, kind, server_id, process_id, log_path, log_files, path_regex, vhost, enabled) VALUES (1, 'Search', 'custom', 1, 1, $1, $2, '^/search/', '', 1)",
  [LOG, JSON.stringify([{ path: LOG, type: "access" }])]);

let listener = 700;
const exec = async () => ({ code: 0, stderr: "", stdout: [
  "@@LISTEN", `LISTEN 0 511 127.0.0.1:4100 0.0.0.0:* users:(("node",pid=${listener},fd=20))`, `LISTEN 0 511 127.0.0.1:4200 0.0.0.0:* users:(("node",pid=900,fd=20))`,
  "@@PROCS", "700 1", "800 1", "900 1", "@@NAMES", "web-1",
  "@@APACHE", "/etc/apache2/sites-enabled/app.conf:1:<VirtualHost *:443>", "/etc/apache2/sites-enabled/app.conf:2:ServerName app.example.com",
  `/etc/apache2/sites-enabled/app.conf:3:CustomLog ${LOG} combined`, "/etc/apache2/sites-enabled/app.conf:4:ProxyPass /search/ http://127.0.0.1:4100/search/",
  "/etc/apache2/sites-enabled/app.conf:5:ProxyPass /other/ http://127.0.0.1:4200/other/", "/etc/apache2/sites-enabled/app.conf:6:</VirtualHost>",
  "@@DEFAULT_LOGS", LOG].join("\n") });
const owner = () => one<{ process_id: number }>("SELECT process_id FROM omn_services WHERE id=1")!.process_id;

test("the API stays on the tmux pane while it serves the port, and follows the app to PM2", async () => {
  await syncServerProxies(1, exec);
  assert.equal(owner(), 1);
  // stopped in tmux, started with PM2: port 4100 is PM2's now
  run("UPDATE processes SET status='idle', state='{\"processes\":[]}' WHERE id=1");
  run("UPDATE processes SET status='running', state='{\"pid\":800}' WHERE id=2");
  listener = 800;
  await syncServerProxies(1, exec);
  assert.equal(owner(), 2);
  // the other route's API is found by itself, on its own process
  assert.equal(one<{ process_id: number }>("SELECT process_id FROM omn_services WHERE path_regex='^/other/'")?.process_id, 3);
});
