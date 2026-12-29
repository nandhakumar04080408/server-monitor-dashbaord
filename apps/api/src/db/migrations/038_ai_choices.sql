-- What the admins chose about a kind of finding (ai/choices.ts): ignored on one server, ignored on all of them, also on
-- servers added later. A finding ignored that way says so in `learned`; one opened again on its server is kept there.
CREATE TABLE IF NOT EXISTS ai_choices (
  kind       TEXT PRIMARY KEY,      -- the finding key, e.g. ssh-password
  server_id  INTEGER NOT NULL,      -- where it was ignored first
  title      TEXT NOT NULL,
  by         TEXT,
  at         INTEGER NOT NULL DEFAULT (unixepoch())
);
ALTER TABLE ai_findings ADD COLUMN learned TEXT;   -- "zeus" = ignored like there; "kept" = opened again here on purpose
-- what was ignored before this existed counts as a choice too, and holds on the other servers at once
INSERT OR IGNORE INTO ai_choices(kind, server_id, title, by)
  SELECT key, min(server_id), min(title), 'earlier' FROM ai_findings WHERE status='ignored' AND instr(key, ':')=0 GROUP BY key;
UPDATE ai_findings SET status='ignored',
  learned=(SELECT s.name FROM ai_choices c JOIN servers s ON s.id=c.server_id WHERE c.kind=ai_findings.key)
  WHERE status='open' AND key IN (SELECT kind FROM ai_choices)
    AND EXISTS (SELECT 1 FROM ai_choices c JOIN servers s ON s.id=c.server_id WHERE c.kind=ai_findings.key);
