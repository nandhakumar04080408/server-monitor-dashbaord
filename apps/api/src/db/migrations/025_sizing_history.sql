-- Hourly server history, kept 400 days (the 5-minute rollups are kept only RETENTION_DAYS): VM sizing is judged on
-- months of peaks, not one week. Percent values: hour average, busiest 5 minutes of the hour, highest single sample.
CREATE TABLE IF NOT EXISTS server_metrics_1h (
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  ts        INTEGER NOT NULL,            -- start of the hour (unix s)
  n         INTEGER NOT NULL,            -- 5-minute buckets in the hour
  cpu_avg   REAL, cpu_busy REAL, cpu_max REAL,
  ram_avg   REAL, ram_max REAL,
  disk_max  REAL,
  PRIMARY KEY (server_id, ts)
) WITHOUT ROWID;
INSERT OR REPLACE INTO server_metrics_1h(server_id, ts, n, cpu_avg, cpu_busy, cpu_max, ram_avg, ram_max, disk_max)
  SELECT server_id, ts - ts % 3600, count(*), avg(cpu_sum * 1.0 / n) / 10, max(cpu_sum * 1.0 / n) / 10, max(cpu_max) / 10.0,
         avg(ram_sum * 1.0 / n) / 10, max(ram_sum * 1.0 / n) / 10, max(disk_sum * 1.0 / n) / 10
  FROM server_metrics_5m WHERE n > 0 AND cpu_sum IS NOT NULL GROUP BY server_id, ts - ts % 3600;

-- Each size an Azure VM had, from when it was first seen: utilisation before a resize does not apply to the new size,
-- and a VM resized recently is left to settle.
CREATE TABLE IF NOT EXISTS azure_vm_sizes (
  resource TEXT NOT NULL,
  size     TEXT NOT NULL,
  since    INTEGER NOT NULL,              -- unix s
  PRIMARY KEY (resource, since)
) WITHOUT ROWID;
