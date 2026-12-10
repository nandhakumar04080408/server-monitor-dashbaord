-- Request bodies (POST / PUT / PATCH payloads) read from Apache's ModSecurity audit log (an API's "body" log file).
-- Kept apart from api_requests: the two logs are read separately and a body is matched to its request by
-- API, time (±2 s), method and URL when shown. uid: hash of the audit entry's header line, so reading it again adds nothing.
CREATE TABLE IF NOT EXISTS api_payloads (
  service_id   INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  uid          TEXT NOT NULL,
  ts           INTEGER NOT NULL,          -- unix seconds
  method       TEXT NOT NULL,
  path         TEXT NOT NULL,             -- as api_requests keeps it (secrets in the query masked, ≤ 600 chars)
  client_ip    TEXT,
  status       INTEGER,
  content_type TEXT,
  body         TEXT NOT NULL,             -- sensitive fields masked, cut at 8 KB
  truncated    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (service_id, uid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_api_payloads_ts ON api_payloads(service_id, ts);
