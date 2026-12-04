/**
 * Load test: fills a fresh SQLite file with 7 days of fleet data at production write rates,
 * then measures DB size and the latency of every query the dashboard runs.
 *   npm run loadtest -w apps/api            (uses a temp file, never your real DB)
 */
import { existsSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const dbPath = process.env.DB_PATH ?? join(tmpdir(), "omn-loadtest.db");
process.env.DB_PATH = dbPath;
for (const f of [dbPath, dbPath + "-wal", dbPath + "-shm"]) if (existsSync(f)) rmSync(f);
const { db, migrate, q, run, tx, nowS, retention } = await import("../src/db/index.js");

const [SERVERS, PM2, SERVICES] = [20, 15, 8].map((d, i) => Number(process.argv[2 + i] ?? d));
const DAYS = 7, NOW = nowS(), START = NOW - DAYS * 86400;
migrate(() => {});

const t0 = Date.now();
const procIds: number[] = [];
tx(() => {
  for (let s = 1; s <= SERVERS; s++) {
    run("INSERT INTO servers(name, host, username) VALUES ($1,$2,'vmadmin')", [`srv-${s}`, `10.0.0.${s}`]);
    for (let p = 0; p < PM2 + 5; p++) {
      const r = q<{ id: number }>("INSERT INTO processes(server_id, kind, key, display_name, monitored, status) VALUES ($1,$2,$3,$4,1,'running') RETURNING id",
        [s, p < PM2 ? "pm2" : "systemd", `k${p}`, `proc-${p}`]);
      procIds.push(r[0].id);
    }
  }
  for (let i = 1; i <= SERVICES; i++) run("INSERT INTO omn_services(name, server_id, log_path, path_regex) VALUES ($1,1,'/x','^/')", [`svc-${i}`]);
});

const RAW_S = 48 * 3600;
const SM = `INSERT INTO server_metrics_5m(server_id, ts, n, cpu_sum, cpu_max, ram_sum, disk_sum, load_sum, rx_sum, tx_sum) VALUES ($1,$2,1,$3,$3,$4,$5,$6,$7,$8)
  ON CONFLICT(server_id, ts) DO UPDATE SET n=n+1, cpu_sum=cpu_sum+excluded.cpu_sum, cpu_max=max(cpu_max,excluded.cpu_max), ram_sum=ram_sum+excluded.ram_sum,
  disk_sum=disk_sum+excluded.disk_sum, load_sum=load_sum+excluded.load_sum, rx_sum=rx_sum+excluded.rx_sum, tx_sum=tx_sum+excluded.tx_sum`;
const PM = `INSERT INTO process_metrics_5m(process_id, ts, n, cpu_sum, mem_sum, restarts) VALUES ($1,$2,1,$3,$4,$5)
  ON CONFLICT(process_id, ts) DO UPDATE SET n=n+1, cpu_sum=cpu_sum+excluded.cpu_sum, mem_sum=mem_sum+excluded.mem_sum, restarts=max(restarts,excluded.restarts)`;
// server metrics every 10 s, process samples every 60 s, api_stats per minute, ~30 failed requests / min / service
let rows = 0;
const DAY = 86400;
for (let d = 0; d < DAYS; d++) {
  tx(() => {
    const from = START + d * DAY, to = from + DAY;
    for (let s = 1; s <= SERVERS; s++)
      for (let ts = from; ts < to; ts += 10) {
        const v = [(Math.random() * 900) | 0, 400 + ((Math.random() * 300) | 0), 550, (Math.random() * 300) | 0, (Math.random() * 1e6) | 0, (Math.random() * 1e6) | 0];
        if (ts >= NOW - RAW_S) { run("INSERT OR REPLACE INTO server_metrics(server_id, ts, cpu, ram, disk, load1, rx, tx) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)", [s, ts, ...v]); rows++; }
        run(SM, [s, ts - (ts % 300), ...v]); rows++;
      }
    for (const pid of procIds)
      for (let ts = from; ts < to; ts += 60) {
        const v = [(Math.random() * 500) | 0, 50 + ((Math.random() * 400) | 0), 0];
        if (ts >= NOW - RAW_S) { run("INSERT OR REPLACE INTO process_metrics(process_id, ts, cpu, mem_mb, restarts) VALUES ($1,$2,$3,$4,$5)", [pid, ts, ...v]); rows++; }
        run(PM, [pid, ts - (ts % 300), ...v]); rows++;
      }
    for (let sv = 1; sv <= SERVICES; sv++)
      for (let ts = from; ts < to; ts += 60) {
        run("INSERT INTO api_stats(service_id, bucket, total, ok, err_4xx, err_5xx, empty_200, avg_ms, p95_ms, max_ms) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
          [sv, ts, 3000, 2950, 30, 15, 5, 80, 300, 2000]); rows++;
        for (let k = 0; k < 30; k++) {
          run("INSERT INTO failed_requests(service_id, ts, seq, status, method, path, client_ip, duration_ms, bytes) VALUES ($1,$2,$3,$4,'GET',$5,'10.1.2.3',$6,$7)",
            [sv, ts + k, k, k % 3 ? 404 : 502, `/neapi/v2/search?q=item${k}&region=india`, 40 + k, 120]); rows++;
        }
      }
  });
}
const ins = (Date.now() - t0) / 1000;
for (let i = 0; i < 400; i++) run("INSERT INTO alerts(fingerprint, category, severity, server_id, title, message, status, updated_at) VALUES ($1,'metric','warning',1,'t','m',$2,$3)",
  [`fp${i}`, i % 10 ? "resolved" : "open", NOW - i * 1500]);
db.pragma("wal_checkpoint(TRUNCATE)");
db.pragma("optimize");

const time = (label: string, fn: () => unknown, n = 20) => {
  fn();
  const t = process.hrtime.bigint();
  let out: any;
  for (let i = 0; i < n; i++) out = fn();
  const ms = Number(process.hrtime.bigint() - t) / 1e6 / n;
  console.log(`${label.padEnd(48)} ${ms.toFixed(2).padStart(8)} ms   (${Array.isArray(out) ? out.length + " rows" : JSON.stringify(out)})`);
};
const sz = () => (statSync(dbPath).size / 1048576).toFixed(1);
console.log(`\nInserted ${rows.toLocaleString()} rows (${SERVERS} servers, ${procIds.length} processes, ${SERVICES} services, ${DAYS} days) in ${ins.toFixed(1)} s → ${(rows / ins).toFixed(0)} rows/s`);
console.log(`DB file: ${sz()} MB\n`);
for (const t of ["server_metrics", "server_metrics_5m", "process_metrics", "process_metrics_5m", "api_stats", "failed_requests"]) console.log(`  ${t.padEnd(18)} ${(q<{ n: number }>(`SELECT count(*) n FROM ${t}`)[0].n).toLocaleString()} rows`);
console.log("\nQuery latency (avg of 20 runs):");
time("server chart 1h  (raw 10 s)", () => q("SELECT (ts/10)*10 t, round(avg(cpu)/10.0,1) cpu, round(avg(ram)/10.0,1) ram, round(avg(disk)/10.0,1) disk, round(avg(rx)) rx FROM server_metrics WHERE server_id=$1 AND ts>$2 GROUP BY 1 ORDER BY 1", [7, NOW - 3600]));
time("server chart 6h  (raw 10 s)", () => q("SELECT (ts/60)*60 t, round(avg(cpu)/10.0,1) cpu, round(avg(ram)/10.0,1) ram, round(avg(disk)/10.0,1) disk, round(avg(rx)) rx FROM server_metrics WHERE server_id=$1 AND ts>$2 GROUP BY 1 ORDER BY 1", [7, NOW - 21600]));
for (const [r, sec, bin] of [["24h", 86400, 300], ["7d", 604800, 1800]] as const)
  time(`server chart ${r} (5-min rollup)`, () => q(`SELECT (ts/${bin})*${bin} t, round(sum(cpu_sum)*0.1/sum(n),1) cpu, round(sum(ram_sum)*0.1/sum(n),1) ram, round(sum(disk_sum)*0.1/sum(n),1) disk, round(sum(rx_sum)*1.0/sum(n)) rx FROM server_metrics_5m WHERE server_id=$1 AND ts>$2 GROUP BY 1 ORDER BY 1`, [7, NOW - sec]));
time("process chart 6h (raw 60 s)", () => q("SELECT (ts/60)*60 t, round(avg(cpu)/10.0,1) cpu, round(avg(mem_mb),1) mem FROM process_metrics WHERE process_id=$1 AND ts>$2 GROUP BY 1 ORDER BY 1", [50, NOW - 21600]));
time("process chart 7d (5-min rollup)", () => q("SELECT (ts/1800)*1800 t, round(sum(cpu_sum)*0.1/sum(n),1) cpu, round(sum(mem_sum)*1.0/sum(n),1) mem FROM process_metrics_5m WHERE process_id=$1 AND ts>$2 GROUP BY 1 ORDER BY 1", [50, NOW - 604800]));
time("OMN service chart 7d", () => q("SELECT (bucket/1800)*1800 t, sum(total), sum(err_4xx), sum(err_5xx), max(p95_ms) FROM api_stats WHERE service_id=$1 AND bucket>$2 GROUP BY 1 ORDER BY 1", [3, NOW - 604800]));
time("OMN side panel (all services, 15 min)", () => q("SELECT o.id, sum(a.total) FILTER (WHERE a.bucket>$1) FROM omn_services o LEFT JOIN api_stats a ON a.service_id=o.id AND a.bucket>$2 GROUP BY o.id", [NOW - 900, NOW - 1800]));
time("failed requests page 1", () => q("SELECT * FROM failed_requests WHERE service_id=$1 ORDER BY ts DESC LIMIT 25", [2]));
time("failed requests page 200 (offset 5000)", () => q("SELECT * FROM failed_requests WHERE service_id=$1 ORDER BY ts DESC LIMIT 25 OFFSET 5000", [2]));
time("failed requests filtered 5xx", () => q("SELECT * FROM failed_requests WHERE service_id=$1 AND status >= 500 ORDER BY ts DESC LIMIT 25", [2]));
time("failed requests filtered 5xx, count", () => q("SELECT count(*) n FROM failed_requests WHERE service_id=$1 AND status >= 500", [2])[0], 5);
time("failed requests count (1 service, 7d)", () => q("SELECT count(*) n FROM failed_requests WHERE service_id=$1", [2])[0], 5);
time("active alerts pane", () => q("SELECT * FROM alerts WHERE status <> 'resolved' ORDER BY updated_at DESC LIMIT 300"));
time("process list for a server", () => q("SELECT * FROM processes WHERE server_id=$1 AND kind=$2", [3, "pm2"]));
time("write: one 10 s metrics frame (all servers)", () => tx(() => { for (let s = 1; s <= SERVERS; s++) run("INSERT OR REPLACE INTO server_metrics(server_id, ts, cpu, ram, disk, load1, rx, tx) VALUES ($1,$2,1,1,1,1,1,1)", [s, NOW + s]); }));

// retention: shift "now" forward one day so a full day expires
const t1 = Date.now();
const realNow = Date.now;
Date.now = () => realNow() + 86400_000;
const del = retention(7);
Date.now = realNow;
console.log(`\nRetention (expire 1 of 8 days): ${((Date.now() - t1) / 1000).toFixed(1)} s`, del);
console.log(`DB file after retention: ${sz()} MB (freed pages are reused by new data)`);
try { console.table(q("SELECT name, round(sum(pgsize)/1048576.0,1) AS mb FROM dbstat GROUP BY name HAVING mb > 0.1 ORDER BY mb DESC")); } catch { /* dbstat not compiled */ }
