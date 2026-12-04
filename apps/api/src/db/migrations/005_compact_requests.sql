-- 005: compact request storage + server-level failed requests.
--
-- SQLite stores every INTEGER in the smallest size that holds the value (0 and 1 take no bytes, up to 127 one byte,
-- up to 32767 two bytes, …), so counters are already as small as they can be. What costs space is repeated TEXT:
--   * endpoint names, repeated on every request row and every per-minute endpoint row → stored once in api_endpoints, rows keep a small id
--   * the HTTP method → a 1-byte code (1 GET, 2 POST, 3 PUT, 4 DELETE, 5 PATCH, 6 HEAD, 7 OPTIONS, 0 other)
--   * the request path → NULL when it equals its endpoint (most requests), read back as COALESCE(path, endpoint)

CREATE TABLE IF NOT EXISTS api_endpoints (
  id         INTEGER PRIMARY KEY,
  service_id INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  endpoint   TEXT NOT NULL,
  UNIQUE (service_id, endpoint)
);
INSERT OR IGNORE INTO api_endpoints(service_id, endpoint) SELECT DISTINCT service_id, endpoint FROM api_endpoint_stats;
INSERT OR IGNORE INTO api_endpoints(service_id, endpoint) SELECT DISTINCT service_id, endpoint FROM api_requests WHERE endpoint IS NOT NULL;

-- per-minute endpoint traffic, keyed by endpoint id
CREATE TABLE api_endpoint_stats_new (
  service_id INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  bucket     INTEGER NOT NULL,
  ep_id      INTEGER NOT NULL,
  total      INTEGER NOT NULL DEFAULT 0,
  ok         INTEGER NOT NULL DEFAULT 0,
  err_4xx    INTEGER NOT NULL DEFAULT 0,
  err_5xx    INTEGER NOT NULL DEFAULT 0,
  empty_200  INTEGER NOT NULL DEFAULT 0,
  lat_sum    INTEGER NOT NULL DEFAULT 0,
  lat_n      INTEGER NOT NULL DEFAULT 0,
  max_ms     INTEGER,
  PRIMARY KEY (service_id, bucket, ep_id)
) WITHOUT ROWID;
INSERT INTO api_endpoint_stats_new
  SELECT s.service_id, s.bucket, e.id, s.total, s.ok, s.err_4xx, s.err_5xx, s.empty_200, s.lat_sum, s.lat_n, s.max_ms
  FROM api_endpoint_stats s JOIN api_endpoints e ON e.service_id = s.service_id AND e.endpoint = s.endpoint;
DROP TABLE api_endpoint_stats;
ALTER TABLE api_endpoint_stats_new RENAME TO api_endpoint_stats;
-- one endpoint over time (endpoint chart, endpoint alert rules)
CREATE INDEX IF NOT EXISTS idx_api_endpoint_stats_ep ON api_endpoint_stats(service_id, ep_id, bucket);

-- request rows, compact
CREATE TABLE api_requests_new (
  service_id  INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  ts          INTEGER NOT NULL,
  seq         INTEGER NOT NULL,
  status      INTEGER NOT NULL,
  method      INTEGER NOT NULL DEFAULT 0,
  ep_id       INTEGER,
  path        TEXT,              -- NULL = same as the endpoint
  client_ip   TEXT,
  vhost       TEXT,
  duration_ms INTEGER,
  bytes       INTEGER,
  tzo         INTEGER,
  log_id      INTEGER,
  PRIMARY KEY (service_id, ts, seq)
) WITHOUT ROWID;
INSERT INTO api_requests_new
  SELECT r.service_id, r.ts, r.seq, r.status,
    CASE upper(r.method) WHEN 'GET' THEN 1 WHEN 'POST' THEN 2 WHEN 'PUT' THEN 3 WHEN 'DELETE' THEN 4 WHEN 'PATCH' THEN 5 WHEN 'HEAD' THEN 6 WHEN 'OPTIONS' THEN 7 ELSE 0 END,
    e.id, CASE WHEN r.path = r.endpoint THEN NULL ELSE r.path END, r.client_ip, NULLIF(r.vhost, ''), r.duration_ms, r.bytes, r.tzo, r.log_id
  FROM api_requests r LEFT JOIN api_endpoints e ON e.service_id = r.service_id AND e.endpoint = r.endpoint;
DROP TABLE api_requests;
ALTER TABLE api_requests_new RENAME TO api_requests;
-- requests of one endpoint (endpoint drill-down, period comparison)
CREATE INDEX IF NOT EXISTS idx_api_requests_ep ON api_requests(service_id, ep_id, ts);

-- Every failed request of a whole access log (all sites / virtual hosts), up to FAILED_SAMPLE_PER_MIN per log per minute.
-- Requests that belong to no API live here (web server traffic view), never in an API.
CREATE TABLE IF NOT EXISTS access_failures (
  log_id    INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  ts        INTEGER NOT NULL,
  seq       INTEGER NOT NULL,
  status    INTEGER NOT NULL,
  method    INTEGER NOT NULL DEFAULT 0,
  path      TEXT NOT NULL,
  vhost     TEXT,
  client_ip TEXT,
  bytes     INTEGER,
  tzo       INTEGER,
  PRIMARY KEY (log_id, ts, seq)
) WITHOUT ROWID;
