-- Failing calls grouped by cause (src/omn/failures.ts, src/ai/causes.ts), for every site a watched access log holds.

-- Calls per log, hour, site and endpoint: status 0 = answered well, else the failing status. Requests of attackers are not in it.
CREATE TABLE path_stats (
  log_id  INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  hour    INTEGER NOT NULL,                 -- unix s
  vhost   TEXT    NOT NULL DEFAULT '',
  path    TEXT    NOT NULL,                 -- the endpoint, ids as ":id"
  status  INTEGER NOT NULL,
  n       INTEGER NOT NULL DEFAULT 0,
  example TEXT,                             -- a real address that failed, without its query
  PRIMARY KEY (log_id, hour, vhost, path, status)
) WITHOUT ROWID;
CREATE INDEX idx_path_stats_hour ON path_stats(hour);

-- One row per place that fails. state: open | ignored | kept (a person said: keep counting) | back (was ignored, works again)
CREATE TABLE fail_groups (
  id         INTEGER PRIMARY KEY,
  log_id     INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  vhost      TEXT    NOT NULL DEFAULT '',
  prefix     TEXT    NOT NULL,
  status     INTEGER NOT NULL,              -- 502 stands for 502, 503 and 504
  whole      INTEGER NOT NULL DEFAULT 1,    -- 1: every call under it fails, 0: part of them
  n          INTEGER NOT NULL DEFAULT 0,    -- failed in the last 24 h
  total      INTEGER NOT NULL DEFAULT 0,    -- all calls to it in the last 24 h
  example    TEXT    NOT NULL DEFAULT '',
  cause      TEXT,                          -- JSON, what the server showed
  checked_s  INTEGER,
  state      TEXT    NOT NULL DEFAULT 'open',
  decided_by TEXT,
  decided_s  INTEGER,
  ignored    INTEGER NOT NULL DEFAULT 0,    -- calls left out since it is ignored
  note       TEXT,
  first_s    INTEGER NOT NULL,
  last_s     INTEGER NOT NULL,
  UNIQUE (log_id, vhost, prefix, status)
);
