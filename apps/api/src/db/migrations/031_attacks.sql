-- Attacks seen in the access logs (omn/attacks.ts): per log, hour, domain, IP, path and answer — the requests only
-- scanners and attackers make (secret files, admin consoles, exploit payloads, scripts the site does not serve).
-- bytes: the largest answer; ua: the last user agent. Kept RETENTION_DAYS like the other hourly tables.
CREATE TABLE IF NOT EXISTS attack_hits (
  log_id INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  hour   INTEGER NOT NULL,              -- unix s
  vhost  TEXT    NOT NULL DEFAULT '',
  ip     TEXT    NOT NULL,
  path   TEXT    NOT NULL,              -- secrets masked
  status INTEGER NOT NULL,
  kind   TEXT    NOT NULL,              -- secrets / admin / traversal / injection / script
  method TEXT    NOT NULL DEFAULT 'GET',
  hits   INTEGER NOT NULL,
  bytes  INTEGER NOT NULL DEFAULT 0,
  last_s INTEGER NOT NULL,              -- unix s of the last one
  ua     TEXT,
  normal INTEGER NOT NULL DEFAULT 0,  -- the answer is the page's normal one (the attack was in an ignored parameter)
  PRIMARY KEY (log_id, hour, vhost, ip, path, status)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_attack_hits_hour ON attack_hits(hour);

-- alerts: an attack answered OK (something may have been served), and many attack requests on a server within a minute
INSERT INTO alert_rules(name, scope_type, metric, operator, threshold, duration_sec, severity, is_system, cooldown_sec)
  VALUES ('Attack answered OK', 'global', 'attack_ok', '>=', 1, 0, 'critical', 1, 300),
         ('Attack flood', 'global', 'attack_min', '>=', 20, 0, 'warning', 1, 900);

-- counted again from the log history at start-up: paths such as /api/.id-123 are no longer taken for scans
DELETE FROM rate_stats;
DELETE FROM rate_ips;
DELETE FROM rate_probes;
