#!/usr/bin/env node
// Imports the servers from the old omn_analytics config.json into Server Monitor (one-time helper).
// Usage: node scripts/import-omn-config.mjs <path/to/config.json> <dashboard-url> <admin-user> <admin-pass> [pem-dir]
// PEM files named in key_file are read from pem-dir (default: the folder of config.json).
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";

const [cfgPath, url = "http://127.0.0.1:8090", user = "admin", pass, pemDir] = process.argv.slice(2);
if (!cfgPath || !pass) { console.log("Usage: node import-omn-config.mjs config.json http://127.0.0.1:8090 admin <password> [pem-dir]"); process.exit(1); }
const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
const dir = pemDir ?? dirname(cfgPath);
const api = async (path, body, token) => {
  const r = await fetch(url + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json(); if (!r.ok) throw new Error(`${path}: ${j.error}`); return j;
};
const { token } = await api("/api/auth/login", { username: user, password: pass });
const groups = await api("/api/groups", null, token);
const group = groups.find((g) => g.name === "OMN") ?? await api("/api/groups", { name: "OMN", description: "Imported from omn_analytics", color: "#257de0" }, token);

const list = [{ name: "This machine", host: "127.0.0.1", is_local: true }];
const nav = cfg.remote_servers?.navserver;
if (nav?.enabled) list.push({ name: nav.name ?? "Remote server", host: nav.host, port: nav.port, user: nav.username, password: nav.password, key_file: nav.key_file });
list.push(...(cfg.server_monitoring?.servers ?? []));

for (const s of list) {
  if (!s.is_local && !s.user) { console.log(`✗ ${s.name}: no login user in config.json — add it in the dashboard`); continue; }
  const pemPath = s.key_file ? join(dir, s.key_file) : null;
  const pem = pemPath && existsSync(pemPath) ? readFileSync(pemPath, "utf8") : null;
  const pwd = s.password && !/YOUR_/.test(s.password) ? s.password : null;
  const body = {
    group_id: group.id, name: s.name, host: s.host, port: s.port ?? 22, username: s.user ?? "local",
    auth_type: s.is_local ? "local" : pem ? "key" : "password", secret: s.is_local ? undefined : pem ?? pwd ?? undefined,
    sudo_mode: pwd && !pem ? "password" : "nopasswd", interval_sec: 5, enabled: !!(s.is_local || pem || pwd),
  };
  try { await api("/api/servers", body, token); console.log(`✓ ${s.name} (${body.auth_type}${body.enabled ? "" : " — paused: add a key/password in the dashboard"})`); }
  catch (e) { console.log(`✗ ${s.name}: ${e.message}`); }
}
