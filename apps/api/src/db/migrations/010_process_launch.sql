-- 010: how each process was started — the exact command and folder — and every change of it.
--   PM2: interpreter + node args + script + args, cwd · tmux: the program in the pane + its folder · systemd: ExecStart argv + WorkingDirectory
ALTER TABLE processes ADD COLUMN launch TEXT;   -- JSON {"cmd": "...", "cwd": "...", "user": "..."}
CREATE TABLE IF NOT EXISTS process_launches (
  process_id INTEGER NOT NULL REFERENCES processes(id) ON DELETE CASCADE,
  ts         INTEGER NOT NULL,
  launch     TEXT NOT NULL,
  PRIMARY KEY (process_id, ts)
) WITHOUT ROWID;
