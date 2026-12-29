-- Security watch (src/sec): who attacks SSH, databases, logins and APIs, what was done about it, and what the dashboard
-- learned about each app's normal behaviour.

-- One row per server, kind, target and IP. kind: ssh | db | login | api | scrape | probe
CREATE TABLE sec_threats (
  id         INTEGER PRIMARY KEY,
  server_id  INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind       TEXT    NOT NULL,
  ip         TEXT    NOT NULL,
  target     TEXT    NOT NULL DEFAULT '',     -- "SSH port 22", "MySQL port 3306", a site …
  ports      TEXT    NOT NULL DEFAULT '',     -- comma list: the only ports a block covers
  level      TEXT    NOT NULL,                -- high: certain by the rules · medium: needs a judgement
  hits       INTEGER NOT NULL DEFAULT 0,      -- attempts / requests it is judged on
  facts      TEXT    NOT NULL DEFAULT '[]',   -- the evidence, one sentence each (JSON list)
  verdict    TEXT,                            -- malicious | legitimate | unsure
  verdict_by TEXT,                            -- rule | model | a user name
  verdict_why TEXT,
  judged_hits INTEGER NOT NULL DEFAULT 0,     -- hits when the model judged it (asked again when they tripled)
  state      TEXT    NOT NULL DEFAULT 'watch',-- watch | suggested | blocked | cloudflare | ok
  note       TEXT,                            -- why it is not blocked
  first_s    INTEGER NOT NULL,                -- unix s
  last_s     INTEGER NOT NULL,
  UNIQUE (server_id, kind, target, ip)
);
CREATE INDEX idx_sec_threats_last ON sec_threats(last_s);
CREATE INDEX idx_sec_threats_ip ON sec_threats(ip);

-- Blocks set on the servers (they end by themselves on the server)
CREATE TABLE sec_blocks (
  id        INTEGER PRIMARY KEY,
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  ip        TEXT    NOT NULL,
  ports     TEXT    NOT NULL,
  kind      TEXT    NOT NULL,
  reason    TEXT    NOT NULL,
  by_user   TEXT    NOT NULL,                 -- 'auto' or a user name
  from_s    INTEGER NOT NULL,
  until_s   INTEGER NOT NULL,
  removed_s INTEGER,                          -- unblocked by hand
  removed_by TEXT,
  error     TEXT                              -- it could not be set
);
CREATE INDEX idx_sec_blocks ON sec_blocks(server_id, ip, from_s);

-- Addresses that must never be blocked because someone logged in from them: SSH logins (server_id) and dashboard logins (0)
CREATE TABLE sec_known (
  server_id INTEGER NOT NULL,
  ip        TEXT    NOT NULL,
  who       TEXT    NOT NULL DEFAULT '',
  last_s    INTEGER NOT NULL,
  PRIMARY KEY (server_id, ip)
) WITHOUT ROWID;

-- What the busier clients of a log did in an hour (only those with enough requests, login tries or attack requests)
CREATE TABLE ip_behaviour (
  log_id     INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  hour       INTEGER NOT NULL,                -- unix s
  ip         TEXT    NOT NULL,
  tile       INTEGER NOT NULL,                -- map tiles and static files
  calls      INTEGER NOT NULL,                -- everything else
  bad        INTEGER NOT NULL,                -- calls answered 4xx / 5xx
  uniq       INTEGER NOT NULL,                -- different URLs among the calls
  login      INTEGER NOT NULL,
  login_bad  INTEGER NOT NULL,
  attack     INTEGER NOT NULL,
  script     INTEGER NOT NULL DEFAULT 0,      -- requests with a script's / crawler's user agent
  ua         TEXT,
  endpoint   TEXT    NOT NULL DEFAULT '',     -- the endpoint it called most
  PRIMARY KEY (log_id, hour, ip)
) WITHOUT ROWID;
CREATE INDEX idx_ip_behaviour_hour ON ip_behaviour(hour);

-- How long after a 401 the same client succeeded on the same call (an app renewing its token), per API and day
CREATE TABLE retry_gaps (
  service_id INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  day        INTEGER NOT NULL,                -- unix s of the day
  n401       INTEGER NOT NULL DEFAULT 0,
  s10        INTEGER NOT NULL DEFAULT 0,      -- success within 10 s
  s30        INTEGER NOT NULL DEFAULT 0,      -- 10 to 30 s
  s60        INTEGER NOT NULL DEFAULT 0,
  s300       INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (service_id, day)
) WITHOUT ROWID;

-- Normal behaviour learned per API. kind: refresh (401, then success) | expected (an answer that is part of the app)
CREATE TABLE app_patterns (
  id         INTEGER PRIMARY KEY,
  service_id INTEGER NOT NULL REFERENCES omn_services(id) ON DELETE CASCADE,
  kind       TEXT    NOT NULL,
  endpoint   TEXT    NOT NULL DEFAULT '',
  status     INTEGER NOT NULL,
  window_s   INTEGER NOT NULL DEFAULT 0,      -- refresh: the success comes within this time
  title      TEXT    NOT NULL,
  evidence   TEXT    NOT NULL,
  why        TEXT,                            -- the model's reading
  state      TEXT    NOT NULL DEFAULT 'suggested',   -- suggested | accepted | rejected | fault
  decided_by TEXT,
  first_s    INTEGER NOT NULL,
  last_s     INTEGER NOT NULL,
  UNIQUE (service_id, kind, endpoint, status)
);

-- What users told the AI (corrections, facts about a server). Given to the model with every question about that subject.
CREATE TABLE ai_memory (
  id         INTEGER PRIMARY KEY,
  scope_kind TEXT    NOT NULL,
  scope_id   INTEGER NOT NULL DEFAULT 0,
  text       TEXT    NOT NULL,
  by_user    TEXT    NOT NULL DEFAULT '',
  at_s       INTEGER NOT NULL DEFAULT (unixepoch())
);

INSERT INTO alert_rules(name, scope_type, metric, operator, threshold, duration_sec, severity, is_system, cooldown_sec)
  VALUES ('Security threat', 'global', 'threat', '>=', 1, 0, 'warning', 1, 3600);
