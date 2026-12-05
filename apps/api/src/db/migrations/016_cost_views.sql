-- Cloud cost page: views a user saved (what is shown, broken down by what, which widgets, a monthly budget).
-- A shared view is visible to every user; only its owner changes it. Each user picks the view the page opens with.
CREATE TABLE IF NOT EXISTS cost_views (
  id          INTEGER PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  config      TEXT NOT NULL,
  shared      INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at  INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS cost_views_user ON cost_views(user_id);
CREATE TABLE IF NOT EXISTS cost_view_defaults (
  user_id  INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  view_id  INTEGER NOT NULL REFERENCES cost_views(id) ON DELETE CASCADE
);
