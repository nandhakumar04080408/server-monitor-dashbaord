-- The replies to attack requests answered 2xx, from the ModSecurity audit log of servers set up to keep them
-- (docs/request-bodies.md, "Replies to attacks"): masked, at most 8 KB each. Shown on the Attacks page.
CREATE TABLE attack_responses (
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  uid TEXT NOT NULL,
  ts INTEGER NOT NULL,
  ip TEXT,
  path TEXT NOT NULL,
  status INTEGER,
  content_type TEXT,
  body TEXT NOT NULL,
  truncated INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (server_id, uid)
) WITHOUT ROWID;
CREATE INDEX idx_attack_responses_path ON attack_responses(server_id, path, ts);
CREATE INDEX idx_attack_responses_ts ON attack_responses(ts);
