-- Who called each path group of a web server's log, per hour (the Web server traffic table, a path group clicked):
-- every request counted, not a sample. At most 300 addresses per group and hour (the rest as '(other)').
CREATE TABLE IF NOT EXISTS access_group_ips (
  log_id  INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  hour    INTEGER NOT NULL,              -- unix s
  grp     TEXT    NOT NULL,              -- endpointGroup() of the path, as access_group_stats
  ip      TEXT    NOT NULL,
  total   INTEGER NOT NULL DEFAULT 0,
  failed  INTEGER NOT NULL DEFAULT 0,    -- 4xx (not a retried 401) and 5xx
  last_ts INTEGER NOT NULL,              -- unix s of its last request in the hour
  PRIMARY KEY (log_id, hour, grp, ip)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_group_ips_grp ON access_group_ips(log_id, grp, hour);
