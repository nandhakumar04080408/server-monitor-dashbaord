-- People who get alerts by email (like fcm_subscribers for push). The mail server is set in settings key 'smtp'.
CREATE TABLE IF NOT EXISTS email_recipients (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL,
  email        TEXT UNIQUE NOT NULL COLLATE NOCASE,
  min_severity TEXT NOT NULL DEFAULT 'warning',
  enabled      INTEGER NOT NULL DEFAULT 1,
  last_success INTEGER,
  last_error   TEXT,
  created_at   INTEGER NOT NULL DEFAULT (unixepoch())
);
