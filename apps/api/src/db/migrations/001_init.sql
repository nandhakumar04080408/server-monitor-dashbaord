-- OMN Server Monitor — SQLite schema
-- Conventions for a small, fast database:
--   * all times are INTEGER unix seconds (compact, index-friendly range scans)
--   * time-series tables are WITHOUT ROWID with PRIMARY KEY (entity, ts): rows are physically
--     clustered per server/process/service, so a chart query is one sequential index range read
--   * metric values are stored as small INTEGERs (percent ×10, load ×100, ms) — SQLite stores
--     integers in 1–4 bytes instead of 8-byte REALs, roughly halving the size of metric tables

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY,
  username      TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'admin',
  created_at    INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS server_groups (
  id          INTEGER PRIMARY KEY,
  name        TEXT UNIQUE NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  color       TEXT NOT NULL DEFAULT '#3b82f6',
  sort_order  INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS servers (
  id                INTEGER PRIMARY KEY,
  group_id          INTEGER REFERENCES server_groups(id) ON DELETE SET NULL,
  name              TEXT NOT NULL,
  host              TEXT NOT NULL,
  port              INTEGER NOT NULL DEFAULT 22,
  username          TEXT NOT NULL,
  auth_type         TEXT NOT NULL DEFAULT 'key',
  secret_enc        TEXT,
  passphrase_enc    TEXT,
  sudo_mode         TEXT NOT NULL DEFAULT 'nopasswd',
  sudo_password_enc TEXT,
  interval_sec      INTEGER NOT NULL DEFAULT 5,
  monitor_pm2       INTEGER NOT NULL DEFAULT 1,
  monitor_tmux      INTEGER NOT NULL DEFAULT 1,
  monitor_systemd   INTEGER NOT NULL DEFAULT 1,
  enabled           INTEGER NOT NULL DEFAULT 1,
  notes             TEXT NOT NULL DEFAULT '',
  status            TEXT NOT NULL DEFAULT 'unknown',
  last_error        TEXT,
  last_seen         INTEGER,
  info              TEXT NOT NULL DEFAULT '{}',
  created_at        INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_servers_group ON servers(group_id);

CREATE TABLE IF NOT EXISTS processes (
  id           INTEGER PRIMARY KEY,
  server_id    INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL,                -- pm2 | tmux | systemd
  key          TEXT NOT NULL,
  display_name TEXT NOT NULL,
  space        TEXT NOT NULL DEFAULT 'user',
  monitored    INTEGER NOT NULL DEFAULT 0,
  status       TEXT NOT NULL DEFAULT 'unknown',
  raw_status   TEXT,
  restarts     INTEGER NOT NULL DEFAULT 0,
  cpu          REAL NOT NULL DEFAULT 0,
  mem_mb       REAL NOT NULL DEFAULT 0,
  state        TEXT NOT NULL DEFAULT '{}',
  last_capture TEXT,
  first_seen   INTEGER NOT NULL DEFAULT (unixepoch()),
  last_seen    INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE (server_id, kind, key)              -- also serves lookups by (server_id, kind)
);

-- CPU / RAM / Disk every 10 s — raw, kept RAW_RETENTION_HOURS (default 48 h) for 1h / 6h charts
CREATE TABLE IF NOT EXISTS server_metrics (
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  ts        INTEGER NOT NULL,
  cpu       INTEGER,  -- % ×10
  ram       INTEGER,  -- % ×10
  disk      INTEGER,  -- % ×10
  load1     INTEGER,  -- ×100
  rx        INTEGER,  -- bytes/s
  tx        INTEGER,  -- bytes/s
  PRIMARY KEY (server_id, ts)
) WITHOUT ROWID;

-- 5-minute rollups, maintained on write (sum + count), kept 7 days → 24h / 3d / 7d charts read ≤ 2 016 rows
CREATE TABLE IF NOT EXISTS server_metrics_5m (
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  ts        INTEGER NOT NULL,
  n         INTEGER NOT NULL,
  cpu_sum   INTEGER, cpu_max INTEGER, ram_sum INTEGER, disk_sum INTEGER, load_sum INTEGER, rx_sum INTEGER, tx_sum INTEGER,
  PRIMARY KEY (server_id, ts)
) WITHOUT ROWID;

-- PM2 apps + monitored processes every 60 s (raw, 48 h) and 5-minute rollups (7 days)
CREATE TABLE IF NOT EXISTS process_metrics (
  process_id INTEGER NOT NULL REFERENCES processes(id) ON DELETE CASCADE,
  ts         INTEGER NOT NULL,
  cpu        INTEGER,  -- % ×10
  mem_mb     INTEGER,
  restarts   INTEGER,
  PRIMARY KEY (process_id, ts)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS process_metrics_5m (
  process_id INTEGER NOT NULL REFERENCES processes(id) ON DELETE CASCADE,
  ts         INTEGER NOT NULL,
  n          INTEGER NOT NULL,
  cpu_sum    INTEGER, mem_sum INTEGER, restarts INTEGER,
  PRIMARY KEY (process_id, ts)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS omn_services (
  id              INTEGER PRIMARY KEY,
  name            TEXT NOT NULL,
  kind            TEXT NOT NULL DEFAULT 'custom',
  icon            TEXT NOT NULL DEFAULT 'activity',
  server_id       INTEGER REFERENCES servers(id) ON DELETE CASCADE,
  log_path        TEXT NOT NULL,
  path_regex      TEXT NOT NULL,
  exclude_regex   TEXT NOT NULL DEFAULT '',
  empty_200_bytes INTEGER NOT NULL DEFAULT 0,
  latency_unit    TEXT NOT NULL DEFAULT 'us',
  enabled         INTEGER NOT NULL DEFAULT 1,
  sort_order      INTEGER NOT NULL DEFAULT 0,
  created_at      INTEGER NOT NULL DEFAULT (unixepoch())
);

-- 1-minute rollups per OMN service
CREATE TABLE IF NOT EXISTS api_stats (
  service_id INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  bucket     INTEGER NOT NULL,   -- minute start, unix seconds
  total      INTEGER NOT NULL DEFAULT 0,
  ok         INTEGER NOT NULL DEFAULT 0,
  err_4xx    INTEGER NOT NULL DEFAULT 0,
  err_5xx    INTEGER NOT NULL DEFAULT 0,
  empty_200  INTEGER NOT NULL DEFAULT 0,
  avg_ms     INTEGER, p95_ms INTEGER, max_ms INTEGER,
  PRIMARY KEY (service_id, bucket)
) WITHOUT ROWID;

-- Clustered by (service_id, ts): newest-first paging and per-service retention need no extra index
CREATE TABLE IF NOT EXISTS failed_requests (
  service_id  INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  ts          INTEGER NOT NULL,
  seq         INTEGER NOT NULL,
  status      INTEGER NOT NULL,
  method      TEXT, path TEXT, client_ip TEXT,
  duration_ms INTEGER, bytes INTEGER,   -- reason is derived from status (5xx / 4xx / 200 = empty response)
  PRIMARY KEY (service_id, ts, seq)
) WITHOUT ROWID;
-- No secondary index on purpose: filtered pages walk the clustered key newest-first and stop after 25 matches.

CREATE TABLE IF NOT EXISTS alert_rules (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL,
  scope_type   TEXT NOT NULL DEFAULT 'global',
  scope_id     INTEGER,
  metric       TEXT NOT NULL,
  operator     TEXT NOT NULL DEFAULT '>=',
  threshold    REAL NOT NULL DEFAULT 0,
  duration_sec INTEGER NOT NULL DEFAULT 0,
  severity     TEXT NOT NULL DEFAULT 'warning',
  notify_push  INTEGER NOT NULL DEFAULT 1,
  cooldown_sec INTEGER NOT NULL DEFAULT 300,
  enabled      INTEGER NOT NULL DEFAULT 1,
  created_at   INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS alerts (
  id          INTEGER PRIMARY KEY,
  rule_id     INTEGER REFERENCES alert_rules(id) ON DELETE SET NULL,
  fingerprint TEXT NOT NULL,
  category    TEXT NOT NULL,
  severity    TEXT NOT NULL,
  server_id   INTEGER REFERENCES servers(id) ON DELETE CASCADE,
  process_id  INTEGER REFERENCES processes(id) ON DELETE SET NULL,
  service_id  INTEGER REFERENCES omn_services(id) ON DELETE CASCADE,
  title       TEXT NOT NULL,
  message     TEXT NOT NULL,
  value       REAL,
  status      TEXT NOT NULL DEFAULT 'open',
  snapshot    TEXT,
  created_at  INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at  INTEGER NOT NULL DEFAULT (unixepoch()),
  resolved_at INTEGER,
  acked_by    TEXT,
  occurrences INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_alerts_active ON alerts(updated_at DESC) WHERE status <> 'resolved';  -- alerts pane
CREATE INDEX IF NOT EXISTS idx_alerts_fp ON alerts(fingerprint) WHERE status <> 'resolved';          -- dedupe
CREATE INDEX IF NOT EXISTS idx_alerts_updated ON alerts(updated_at DESC);                             -- history + retention
CREATE INDEX IF NOT EXISTS idx_alerts_server ON alerts(server_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_process ON alerts(process_id);
CREATE INDEX IF NOT EXISTS idx_alerts_service ON alerts(service_id);

CREATE TABLE IF NOT EXISTS fcm_subscribers (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL,
  token        TEXT UNIQUE NOT NULL,
  platform     TEXT NOT NULL DEFAULT 'android',
  min_severity TEXT NOT NULL DEFAULT 'warning',
  enabled      INTEGER NOT NULL DEFAULT 1,
  last_success INTEGER,
  last_error   TEXT,
  created_at   INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS notifications (
  id         INTEGER PRIMARY KEY,
  alert_id   INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
  channel    TEXT NOT NULL,
  target     TEXT,
  ok         INTEGER NOT NULL,
  error      TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications(created_at);
CREATE INDEX IF NOT EXISTS idx_notifications_alert ON notifications(alert_id);

CREATE TABLE IF NOT EXISTS settings (
  key  TEXT PRIMARY KEY,
  json TEXT NOT NULL
) WITHOUT ROWID;
