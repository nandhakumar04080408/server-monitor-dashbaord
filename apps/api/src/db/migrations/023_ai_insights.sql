-- AI insights per server: a daily read-only scan of each server, findings worked out from the facts (by rules), and the
-- local model's notes on them, one note per role (security, performance, capacity, cost) and one overall.

-- Settings of the insights per server (kept apart from the server's connection settings).
CREATE TABLE IF NOT EXISTS ai_server_config (
  server_id       INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
  scan            INTEGER NOT NULL DEFAULT 1,      -- run the daily scan on this server
  azure_vm        TEXT,                            -- the Azure resource id of this server's VM (its cost)
  updated_at      INTEGER NOT NULL DEFAULT (unixepoch())
);

-- The latest daily scans of each server, as parsed (a few are kept to see what changed).
CREATE TABLE IF NOT EXISTS ai_scans (
  id         INTEGER PRIMARY KEY,
  server_id  INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  ts         INTEGER NOT NULL DEFAULT (unixepoch()),
  ok         INTEGER NOT NULL DEFAULT 1,
  error      TEXT,
  data       TEXT NOT NULL DEFAULT '{}',
  ms         INTEGER
);
CREATE INDEX IF NOT EXISTS ai_scans_server ON ai_scans(server_id, ts);

-- One finding per (server, rule key): it stays the same row while it is true, so Done / Ignore stick.
-- server_id 0: not about one server (Azure resources left without a VM, the overall plan).
CREATE TABLE IF NOT EXISTS ai_findings (
  id          INTEGER PRIMARY KEY,
  server_id   INTEGER NOT NULL,
  role        TEXT NOT NULL,                  -- security | performance | capacity | cost
  key         TEXT NOT NULL,                  -- rule + subject, e.g. port:3306
  severity    TEXT NOT NULL,                  -- critical | warning | info
  title       TEXT NOT NULL,
  evidence    TEXT NOT NULL,                  -- the numbers it is based on
  action      TEXT NOT NULL,
  saving      REAL,                           -- estimated monthly saving (Azure currency), cost findings
  note        TEXT,                           -- the local model's advice on it
  status      TEXT NOT NULL DEFAULT 'open',   -- open | done | ignored | resolved (no longer true)
  first_seen  INTEGER NOT NULL DEFAULT (unixepoch()),
  last_seen   INTEGER NOT NULL DEFAULT (unixepoch()),
  resolved_at INTEGER,
  UNIQUE (server_id, key)
);
CREATE INDEX IF NOT EXISTS ai_findings_status ON ai_findings(status, server_id);

-- The local model's note per server and role ('overall': server_id 0). facts_hash: the facts it was given — the model is
-- asked again only when they change (saves tokens).
CREATE TABLE IF NOT EXISTS ai_notes (
  server_id   INTEGER NOT NULL,
  role        TEXT NOT NULL,
  text        TEXT NOT NULL,
  facts       TEXT NOT NULL,                  -- exactly what the model was given ("Data sent")
  facts_hash  TEXT NOT NULL,
  model       TEXT,
  tokens_in   INTEGER, tokens_out INTEGER,
  created_at  INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY (server_id, role)
) WITHOUT ROWID;

-- Tokens used by the local model per month (YYYY-MM): the monthly limit is checked against it.
CREATE TABLE IF NOT EXISTS ai_usage (
  month      TEXT PRIMARY KEY,
  tokens_in  INTEGER NOT NULL DEFAULT 0,
  tokens_out INTEGER NOT NULL DEFAULT 0,
  calls      INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
