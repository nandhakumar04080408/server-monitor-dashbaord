-- 004: request-level API analytics, Apache traffic per log file, alert lifecycle, custom rules,
--      servers always inside a group, protected primary admin.

-- Log files known to the dashboard (one row per server + path); referenced by request rows and traffic stats.
CREATE TABLE IF NOT EXISTS log_sources (
  id        INTEGER PRIMARY KEY,
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  path      TEXT NOT NULL,
  UNIQUE (server_id, path)
);

-- Individual API requests (every failure up to FAILED_SAMPLE_PER_MIN, successes up to OK_SAMPLE_PER_MIN per API per minute).
-- Exact totals always come from api_stats / api_status_counts / api_endpoint_stats; this table is the drill-down.
CREATE TABLE IF NOT EXISTS api_requests (
  service_id  INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  ts          INTEGER NOT NULL,
  seq         INTEGER NOT NULL,
  status      INTEGER NOT NULL,
  method      TEXT, path TEXT, endpoint TEXT, client_ip TEXT, vhost TEXT,
  duration_ms INTEGER, bytes INTEGER,
  tzo         INTEGER,   -- UTC offset (minutes) written in the log line, to find the raw entry again
  log_id      INTEGER,   -- log_sources.id
  PRIMARY KEY (service_id, ts, seq)
) WITHOUT ROWID;

-- keep the failed requests collected so far
INSERT OR IGNORE INTO api_requests(service_id, ts, seq, status, method, path, endpoint, client_ip, duration_ms, bytes)
  SELECT service_id, ts, seq, status, method, path, normalize_ep(path), client_ip, duration_ms, bytes FROM failed_requests;

-- Exact count per HTTP status code per minute
CREATE TABLE IF NOT EXISTS api_status_counts (
  service_id INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  bucket     INTEGER NOT NULL,
  status     INTEGER NOT NULL,
  n          INTEGER NOT NULL,
  PRIMARY KEY (service_id, bucket, status)
) WITHOUT ROWID;

-- Exact per-endpoint traffic per minute (endpoint = normalised path)
CREATE TABLE IF NOT EXISTS api_endpoint_stats (
  service_id INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  bucket     INTEGER NOT NULL,
  endpoint   TEXT NOT NULL,
  total      INTEGER NOT NULL DEFAULT 0,
  ok         INTEGER NOT NULL DEFAULT 0,
  err_4xx    INTEGER NOT NULL DEFAULT 0,
  err_5xx    INTEGER NOT NULL DEFAULT 0,
  empty_200  INTEGER NOT NULL DEFAULT 0,
  lat_sum    INTEGER NOT NULL DEFAULT 0,
  lat_n      INTEGER NOT NULL DEFAULT 0,
  max_ms     INTEGER,
  PRIMARY KEY (service_id, bucket, endpoint)
) WITHOUT ROWID;

-- Whole access log traffic per minute (every request Apache/Nginx wrote, all virtual hosts) — server level, never mixed into an API
CREATE TABLE IF NOT EXISTS access_log_stats (
  log_id  INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  bucket  INTEGER NOT NULL,
  vhost   TEXT NOT NULL DEFAULT '',
  total   INTEGER NOT NULL DEFAULT 0,
  ok      INTEGER NOT NULL DEFAULT 0,
  err_4xx INTEGER NOT NULL DEFAULT 0,
  err_5xx INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (log_id, bucket, vhost)
) WITHOUT ROWID;

-- latency histogram per minute (bins in omn/endpoint.ts) → percentiles over any range from real durations
ALTER TABLE api_stats ADD COLUMN lat_n INTEGER NOT NULL DEFAULT 0;
ALTER TABLE api_stats ADD COLUMN hist TEXT;

-- An API can use several log files: [{"path": "...", "type": "access" | "error" | "app"}]; log_path stays the first access log.
ALTER TABLE omn_services ADD COLUMN log_files TEXT NOT NULL DEFAULT '[]';
-- Optional virtual-host filter (Apache vhost_combined / Nginx $host logs): only this host's requests count for the API
ALTER TABLE omn_services ADD COLUMN vhost TEXT NOT NULL DEFAULT '';
UPDATE omn_services SET log_files = json_array(json_object('path', log_path, 'type', 'access'));

-- Custom alert rules
ALTER TABLE alert_rules ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_rules ADD COLUMN is_system INTEGER NOT NULL DEFAULT 0;
ALTER TABLE alert_rules ADD COLUMN endpoint TEXT NOT NULL DEFAULT '';
UPDATE alert_rules SET is_system = 1 WHERE scope_type = 'global' AND name IN (
  'CPU is very busy', 'Memory almost full', 'Disk almost full', 'Server not reachable', 'Monitored process stopped',
  'Monitored process failed / crashed', 'Monitored process restarted', 'Many failed API requests', 'High API error rate', 'Slow API responses');

-- Alert lifecycle: open (active) → acknowledged (active, seen) → resolved | dismissed (history only)
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, updated_at DESC);

-- Servers are always inside a group: existing ungrouped servers move to a group of their own (nothing is deleted)
INSERT INTO server_groups(name, description)
  SELECT 'Ungrouped servers', 'Servers added before groups were required. Move them with Edit.'
  WHERE EXISTS (SELECT 1 FROM servers WHERE group_id IS NULL)
    AND NOT EXISTS (SELECT 1 FROM server_groups WHERE name = 'Ungrouped servers');
UPDATE servers SET group_id = (SELECT id FROM server_groups WHERE name = 'Ungrouped servers') WHERE group_id IS NULL;

-- The primary admin can never be deleted
ALTER TABLE users ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 0;
UPDATE users SET is_primary = 1 WHERE id = (SELECT min(id) FROM users WHERE role = 'admin');
