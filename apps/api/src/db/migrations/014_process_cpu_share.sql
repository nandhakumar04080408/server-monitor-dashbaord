-- Process CPU is now shown like the server's CPU: % of the WHOLE machine (all cores = 100), no longer 100 per core
-- (where a process using 1.2 cores showed 120%). The history already stored is converted with each server's core count.
CREATE TEMP TABLE proc_cores AS
  SELECT p.id AS pid, CAST(json_extract(s.info, '$.cores') AS INTEGER) AS cores
  FROM processes p JOIN servers s ON s.id = p.server_id
  WHERE json_valid(s.info) AND CAST(json_extract(s.info, '$.cores') AS INTEGER) > 1;
UPDATE processes SET cpu = round(cpu / (SELECT cores FROM proc_cores WHERE pid = processes.id), 1)
  WHERE id IN (SELECT pid FROM proc_cores);
UPDATE process_metrics SET cpu = CAST(round(cpu * 1.0 / (SELECT cores FROM proc_cores WHERE pid = process_metrics.process_id)) AS INTEGER)
  WHERE cpu IS NOT NULL AND process_id IN (SELECT pid FROM proc_cores);
UPDATE process_metrics_5m SET cpu_sum = CAST(round(cpu_sum * 1.0 / (SELECT cores FROM proc_cores WHERE pid = process_metrics_5m.process_id)) AS INTEGER)
  WHERE cpu_sum IS NOT NULL AND process_id IN (SELECT pid FROM proc_cores);
DROP TABLE proc_cores;
