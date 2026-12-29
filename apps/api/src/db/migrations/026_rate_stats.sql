-- Rate-limit numbers: per access log, per domain (virtual host) and per minute, the traffic of real visitors apart from
-- scanners / scripts — how many IPs, and how many requests one IP made (per minute and in its busiest 10 seconds).
-- over_* columns: comma lists, for each limit in omn/rate.ts (MIN_EDGES / S10_EDGES), how many IP-minutes
-- (IP-10-second windows) went over it. Kept RETENTION_DAYS like the other minute tables.
CREATE TABLE IF NOT EXISTS rate_stats (
  log_id       INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  bucket       INTEGER NOT NULL,              -- the minute (unix s)
  vhost        TEXT    NOT NULL DEFAULT '',
  total        INTEGER NOT NULL,              -- every request
  legit        INTEGER NOT NULL,              -- requests of real visitors
  ips          INTEGER NOT NULL,              -- real visitor IPs (= IP-minutes)
  w10          INTEGER NOT NULL,              -- their 10-second windows with a request
  bots         INTEGER NOT NULL,              -- scanner / script IPs
  bot_req      INTEGER NOT NULL,
  internal     INTEGER NOT NULL DEFAULT 0,    -- requests from private / loopback addresses (never through Cloudflare)
  cf           INTEGER NOT NULL DEFAULT 0,    -- requests from Cloudflare's own addresses
  top_min      INTEGER NOT NULL,              -- busiest real IP: requests in the minute
  top_10s      INTEGER NOT NULL,              -- busiest real IP: requests in one 10-second window
  top_ip       TEXT,
  bot_top_min  INTEGER NOT NULL,
  bot_top_10s  INTEGER NOT NULL,
  over_min     TEXT    NOT NULL,
  over_10s     TEXT    NOT NULL,
  bot_over_min TEXT    NOT NULL,
  bot_over_10s TEXT    NOT NULL,
  PRIMARY KEY (log_id, bucket, vhost)
) WITHOUT ROWID;
