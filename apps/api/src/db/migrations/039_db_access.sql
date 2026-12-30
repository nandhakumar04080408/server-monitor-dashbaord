-- Who may reach each database that listens on the network, worked out from the server's own configs (firewall rules for
-- the port, bind address, pg_hba.conf, ...) by sec/dbaccess.ts: a database shared on purpose with listed addresses is not
-- shown as open to the internet, and a connection from one of them is not an alarm.
CREATE TABLE IF NOT EXISTS db_access (
  server_id INTEGER NOT NULL,
  port      INTEGER NOT NULL,
  name      TEXT NOT NULL,
  -- anyone | listed (only the addresses in allowed) | private (a private network only) | closed (the firewall blocks it) | unknown
  reach     TEXT NOT NULL,
  allowed   TEXT NOT NULL DEFAULT '[]',
  why       TEXT NOT NULL DEFAULT '',
  -- config (read by the rules) | model (the local model read the same lines)
  by_whom   TEXT NOT NULL DEFAULT 'config',
  -- the lines it was judged from: judged again only when they change
  hash      TEXT NOT NULL DEFAULT '',
  at        INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY (server_id, port)
);
