-- Cloud cost per resource (each VM, disk, IP …): the daily cost of every Azure resource, copied by the background sync
-- next to the per-service / resource-group copy. resource: the full Azure resource id, lower case ('(none)' for charges
-- that belong to no resource, e.g. support plans). rg: taken from the id.
CREATE TABLE IF NOT EXISTS azure_cost_res_daily (
  sub      TEXT NOT NULL,
  day      TEXT NOT NULL,              -- YYYY-MM-DD (UTC)
  service  TEXT NOT NULL,
  rg       TEXT NOT NULL,
  resource TEXT NOT NULL,
  cost     REAL NOT NULL,
  PRIMARY KEY (sub, day, service, resource)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS azure_cost_res_daily_day ON azure_cost_res_daily(day);
CREATE INDEX IF NOT EXISTS azure_cost_res_daily_res ON azure_cost_res_daily(resource, day);
-- when a month's per-resource costs were last read (NULL: not yet — read on the next sync round)
ALTER TABLE azure_cost_months ADD COLUMN res_at INTEGER;

-- AI analysis: daily / weekly / monthly reports written on a schedule, and on-demand analyses and questions.
-- snapshot: exactly the data the model was given (shown on the page as "Data sent").
CREATE TABLE IF NOT EXISTS ai_reports (
  id           INTEGER PRIMARY KEY,
  kind         TEXT NOT NULL,          -- daily | weekly | monthly | adhoc | question
  scope        TEXT NOT NULL,          -- cost | all
  period_from  TEXT NOT NULL,          -- YYYY-MM-DD (UTC, inclusive)
  period_to    TEXT NOT NULL,
  question     TEXT,
  provider     TEXT NOT NULL,          -- local | claude
  model        TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'queued',   -- queued | running | done | failed
  content      TEXT,
  snapshot     TEXT,
  error        TEXT,
  tokens_in    INTEGER,
  tokens_out   INTEGER,
  duration_ms  INTEGER,
  created_by   TEXT,
  created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
  finished_at  INTEGER
);
CREATE INDEX IF NOT EXISTS ai_reports_created ON ai_reports(created_at DESC);
CREATE INDEX IF NOT EXISTS ai_reports_kind ON ai_reports(kind, period_from);
