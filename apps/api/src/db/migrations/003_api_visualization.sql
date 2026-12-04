-- API Visualization: products group API services (like groups for servers),
-- and every API can be mapped to the PM2 app / tmux pane that serves it.
CREATE TABLE IF NOT EXISTS products (
  id          INTEGER PRIMARY KEY,
  name        TEXT UNIQUE NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  color       TEXT NOT NULL DEFAULT '#3b82f6',
  sort_order  INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL DEFAULT (unixepoch())
);
ALTER TABLE omn_services ADD COLUMN product_id INTEGER REFERENCES products(id) ON DELETE SET NULL;
ALTER TABLE omn_services ADD COLUMN process_id INTEGER REFERENCES processes(id) ON DELETE SET NULL;

-- Network in / out is off by default
UPDATE servers SET show_network = 0;
