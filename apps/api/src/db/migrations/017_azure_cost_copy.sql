-- Cloud cost: a local copy of the Azure daily cost per service and resource group, kept fresh by a background sync,
-- so the page reads its numbers from here at once instead of waiting for Azure on every view.
CREATE TABLE IF NOT EXISTS azure_cost_daily (
  sub      TEXT NOT NULL,
  day      TEXT NOT NULL,              -- YYYY-MM-DD (UTC)
  service  TEXT NOT NULL,
  rg       TEXT NOT NULL,
  cost     REAL NOT NULL,
  PRIMARY KEY (sub, day, service, rg)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS azure_cost_daily_day ON azure_cost_daily(day);
-- which months are copied, when, and in which currency
CREATE TABLE IF NOT EXISTS azure_cost_months (
  sub         TEXT NOT NULL,
  month       TEXT NOT NULL,           -- YYYY-MM
  fetched_at  INTEGER NOT NULL,        -- epoch ms
  currency    TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (sub, month)
) WITHOUT ROWID;
-- Azure's forecast for the rest of the current month
CREATE TABLE IF NOT EXISTS azure_cost_forecast (
  sub         TEXT PRIMARY KEY,
  month       TEXT NOT NULL,
  total       REAL,
  fetched_at  INTEGER NOT NULL
);
