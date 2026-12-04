-- 006: requests per client IP, per hour (exact) — find scanners and heavy clients.
--   service_id > 0: one API's requests (only its endpoints) · service_id = 0: the whole access log (every site / URL)
--   paths = distinct endpoints the IP asked for in that hour (many different paths + mostly 4xx = a scan)
CREATE TABLE IF NOT EXISTS client_stats (
  service_id INTEGER NOT NULL,
  log_id     INTEGER NOT NULL,
  hour       INTEGER NOT NULL,
  ip         TEXT NOT NULL,
  total      INTEGER NOT NULL DEFAULT 0,
  ok         INTEGER NOT NULL DEFAULT 0,
  err_4xx    INTEGER NOT NULL DEFAULT 0,
  err_5xx    INTEGER NOT NULL DEFAULT 0,
  paths      INTEGER NOT NULL DEFAULT 0,
  first_ts   INTEGER NOT NULL,
  last_ts    INTEGER NOT NULL,
  PRIMARY KEY (service_id, log_id, hour, ip)
) WITHOUT ROWID;
-- one IP across time (IP detail)
CREATE INDEX IF NOT EXISTS idx_client_stats_ip ON client_stats(ip, hour);
-- request rows of one client of an API (IP detail)
CREATE INDEX IF NOT EXISTS idx_api_requests_ip ON api_requests(service_id, client_ip, ts);
