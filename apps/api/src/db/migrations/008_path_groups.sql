-- 008: whole-log traffic per minute by path group — the first part of the URL (/neapi/v2/, /getapi/, /services/, /),
--      found automatically from what is requested, so the web-traffic chart shows where the requests go.
CREATE TABLE IF NOT EXISTS access_group_stats (
  log_id  INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  bucket  INTEGER NOT NULL,
  grp     TEXT NOT NULL,
  total   INTEGER NOT NULL DEFAULT 0,
  ok      INTEGER NOT NULL DEFAULT 0,
  err_4xx INTEGER NOT NULL DEFAULT 0,
  err_5xx INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (log_id, bucket, grp)
) WITHOUT ROWID;
