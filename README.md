# OMN Server Monitor

A real-time **server-monitoring and decision-making dashboard** for the OMN fleet. It replaces the static
`fleet_monitor.py` page in `omn_analytics`. Servers, groups, OMN services, alert rules and push subscribers are
**all configured from the UI**. Nothing is hard-coded, and changes take effect immediately with no restart.

Built for long-term use and kept light: **one Node.js process and one SQLite file. There is no database
server and no Docker.** The app uses persistent SSH connections and pushes updates to the browser over a
WebSocket. Data is kept for **7 days**, and charts load in milliseconds even with a full week of fleet data
(see §4).

---

## 1. What it does

| Area | Features |
|---|---|
| **Groups & servers** | Create groups (Production, Staging, Web…). Add a server with hostname/IP, port and username, plus a **password** or a **PEM key** (paste it or upload the file; passphrase supported). There is also a **This machine** mode that needs no SSH. **Test connection** checks login, sudo and the installed tools before you save. Edit, pause or delete servers at any time; their monitoring starts or stops instantly. |
| **Resources** | CPU (all cores), RAM (MemAvailable), real physical disks (loop/snap/tmpfs excluded), load, network in/out and uptime. Shown as line charts over 1h (moving live), 6h, 24h, 3d and 7d, with your alert limits drawn as dashed lines. |
| **PM2** | PM2 apps of the **login user and of root (sudo)**, across every NVM/system node path. The probe never starts a PM2 daemon. Shows status, restarts, CPU, memory, uptime, exit code and cluster mode, plus a **performance chart** per app and **live `pm2 logs`** (out + error). |
| **tmux** | **Every tmux socket** (root sees all users' sessions): session → window → pane, the foreground command and **every process on the pane's TTY** (CPU, memory, how long it has run). Detects background jobs, so an "idle shell" is truly idle. A **live screen view** shows the pane. |
| **systemd** | Every service unit. Common stack units (apache2, nginx, mysql, postgres, redis, docker, ssh, cron, pm2-*, omn*, martin, valhalla…) are monitored automatically, and you can switch any other unit on. Shows the restart counter (`NRestarts`) and a live `journalctl -f`. |
| **Monitor flags** | Per server: watch PM2, tmux and systemd on or off. **Per individual process:** a *Monitor* toggle that decides whether it raises alerts. Bulk on/off is available. |
| **Evidence before a stop** | When a monitored process **stops, fails or restarts**, the dashboard captures what happened just before: the last 120 error + 80 output log lines (PM2), `journalctl` (systemd) or the last captured screen + processes (tmux, captured every ~30 s). It also records the last known CPU, memory, restarts and exit code. All of this is attached to the alert. |
| **OMN services** | Search, Offline, Route, Tile and any custom service. Each one is defined by *server + access-log path + URL regex* and **tails the log live over SSH**. Map it to a PM2 app or tmux pane to compare API request counts with that process's CPU, memory and logs; timestamped tmux screen captures near recent requests are shown when available. API setup can discover Apache `ProxyPass` routes for ports owned by the selected process and create visualizations for checked routes. Charts: a **line chart** of response time (average and 95th percentile), a traffic line chart, and a **stacked bar chart** of failed counts (4xx / 5xx / empty-200). There is also a searchable failed-request log; tokens are masked before storage. |
| **Alerts** | **Alert history** in the side bar (with the active count), filtered by **Stopped · Failed · Restarted · CPU/RAM/Disk · Failed requests · Offline**. Shows toasts, a browser-tab badge, Acknowledge / Resolve, and the captured logs. Alerts resolve themselves when the problem clears. |
| **Ask AI pane** | A chat on the right side that follows the page: a server (with live read-only checks for admins), a process, an API, Azure cost, alerts or everything. Answers come from the local model, using only the dashboard's data — see [docs/ai-insights.md](docs/ai-insights.md). |
| **AI insights & decision reports** | Every night, per server: security (and what is new since yesterday), performance hour by hour (tight at peak → optimise the process first or upscale), API failures pinned to a client, endpoint, URL value or hour, capacity, and cost — right-sizing, cheaper same size, reservations, night stop and disk tier, priced from the VM's real size and the public Azure price list. Each is a decision: options with their monthly price, effort and risk, the recommended one, steps in a safe order and a check. Daily / weekly / monthly reports collect them; the local model writes only the summary. |
| **Alert rules** | Rules can apply to everyone, a group, one server, one OMN service or one process. **The most specific rule wins**, so CPU can alert at 70 % on one busy server while the rest alert at 90 %. You can set a "must last N seconds" duration, a severity, and an anti-spam push cooldown. On every CPU/RAM/Disk tile, the **Set alert** button creates a server-specific rule in one click. |
| **Push (FCM)** | Upload the Firebase service account JSON (your existing `service-account.json` works). Add subscriber devices (FCM tokens), choose the minimum severity each device receives, and send a test push to one device or all. |
| **Users** | Admin can change everything. Viewer has read-only access. All API calls need a login token (JWT). |
| **Plain language** | Every status is shown as a word plus an icon, never colour alone (Healthy / Getting busy / Needs attention / Offline). The overview headline reads like *"2 of 9 servers need attention now – NAV: 1 pm2 down"*. Alert messages explain what happened and why it matters. |

## 2. Tech stack (and why)

| Layer | Choice | Why |
|---|---|---|
| API | **Node.js 22 + TypeScript + Fastify** | One language across the whole stack. Fast and typed. `zod` validates every input. |
| SSH | **ssh2** (pure JS) | Persistent multiplexed connections with keep-alive. Password, PEM and passphrase support with no `sshpass` or temp askpass files. |
| Realtime | **WebSocket** (`@fastify/websocket`) | Live server state, alerts and log streaming are pushed to the browser. |
| Database | **SQLite** (`better-sqlite3`, WAL mode) | Embedded, with no server to install, patch or back up separately. One file, about 40 MB for 20 servers over 7 days. Queries are synchronous and take microseconds, and readers never block the writer. |
| Web | **React 18 + Vite + TanStack Query + Tailwind + ECharts** | Componentised and maintainable. ECharts handles large time series. |
| Probe | **`probe/omn-probe.sh`** (bash) | Runs on each server and needs only bash + coreutils. It is the rewrite of your `tmux-monitor.sh`. |
| Secrets | **AES-256-GCM** | SSH passwords, PEM keys, sudo passwords and the FCM key are encrypted at rest and never returned to the browser. |

## 3. Architecture

```
 Browser (React) ──HTTPS/WS──►  Fastify API ──────────────► SQLite file (data/server-monitor.db)
                                   │  MonitorManager  (one ServerAgent per server, added/removed live)
                                   │     └─ ssh2 connection ─► server: bash ~/.omn-monitor/omn-probe.sh --interval 5 …
                                   │                              streams a frame every N s (sys, PM2, tmux, systemd)
                                   │  TailerManager   (one `tail -F` per server+log file → per-service 1-min rollups)
                                   │  AlertEngine     (rules → alerts → WebSocket + FCM)
                                   └─ WebSocket hub   (server:live, alert:new/update, process:change, logs:lines)
```

* **How a server is monitored:** on connect, the agent copies the probe (about 12 KB) to `~/.omn-monitor/` and runs
  it in streaming mode, with sudo when configured. Each frame updates the live state, which is broadcast to the
  browsers. All writes for one frame go into **one transaction**. A process row is rewritten only when its state
  changes, plus a once-a-minute refresh; current CPU and memory are served from memory.
* **sudo modes:** `nopasswd` (`sudo -n`), `password` (fed to `sudo -S` over the SSH channel, never on the command
  line) or `none`. If sudo is refused, the agent falls back to user-only monitoring and says so on the server page.
* **Reconnection:** the agent retries with exponential back-off (5 s up to 60 s). A watchdog restarts a probe that
  goes silent. The *Server not reachable* alert only fires after the rule's duration has passed.
* **Retention** runs hourly with deletes by primary-key range, followed by an incremental vacuum and a WAL truncate:
  * 10 s server samples and 60 s process samples are kept for `RAW_RETENTION_HOURS` (48 h).
  * 5-minute rollups, per-minute OMN API stats, failed requests, resolved alerts and notification logs are kept for
    `RETENTION_DAYS` (7 d).

### The probe on its own (the old `tmux-monitor.sh` replacement)
```bash
./probe/omn-probe.sh --pretty            # readable snapshot: CPU/RAM/Disk, PM2 (user+sudo), tmux panes, failed units
./probe/omn-probe.sh --pretty --watch 5  # refresh every 5 s
sudo ./probe/omn-probe.sh --pretty --user <login-user>   # include root PM2 / root tmux too
```

## 4. Storage design (lightweight, 7 days, high volume)

| Technique | Effect |
|---|---|
| **WAL + `synchronous=NORMAL`**, 32 MB cache, 256 MB mmap | Readers never block the writer, and there is no fsync per commit. |
| **`WITHOUT ROWID` tables clustered on `(server/process/service, ts)`** | A chart query is a single contiguous index range read, and retention deletes are range deletes. |
| **Integer-packed values** (percent ×10, load ×100, ms) | SQLite stores small integers in 1–2 bytes instead of 8-byte floats. |
| **5-minute rollups maintained on write** (sum + count) | 24h, 3d and 7d charts read at most about 2,000 rows, never raw samples. |
| **Two resolutions:** raw 10 s for 48 h, 5-minute rollups for 7 days | Full detail for the last two days, complete trends for the week. |
| **One transaction per frame / per 15 s log flush** | About 380,000 rows/s write capacity; a full fleet frame takes 0.1 ms. |
| **Change-only process writes** | Hundreds of systemd units don't generate hundreds of writes every 5 s. |
| **Failed requests:** every failure is counted, full details stored for the first `FAILED_SAMPLE_PER_MIN` (100) per service per minute | An error storm can't fill the disk. |
| **No secondary index on failed requests** | The clustered key serves paging and filters, which saves about 30% of that table's size. |
| Hourly `PRAGMA optimize`, incremental vacuum, WAL truncate | The file stays compact and query plans stay fresh. |

**Measured** with `npm run loadtest -w apps/api` (uses a temporary DB file): 7 days for 20 servers, 400 processes, 8 OMN
services and 2.4 million stored failed requests (heavy error traffic):

| Query | Time |
|---|---|
| Server chart 1h / 6h (raw) | 0.9 / 1.3 ms |
| Server chart 24h / 7d (rollup) | 0.6 / 1.1 ms |
| Process chart 7d | 0.8 ms |
| OMN service chart 7d | 2.6 ms |
| OMN side panel, alert list, process list | < 0.1 ms |
| Failed-request page (any page or filter) | < 0.2 ms |
| Write one metrics frame for all 20 servers | 0.09 ms |
| Hourly retention (expiring a full day) | 0.7 s |

**DB size:** monitoring data is about 40 MB for the whole fleet over 7 days. Failed requests are the only
variable: about 65 bytes each, so 2.4 million (30 errors/min on every service, all week) add about 160 MB. Normal
error rates add a few MB. The size stays flat after day 7 because freed pages are reused.

## 5. Run it

Requirements: **Node.js 22 LTS** and npm. SQLite is embedded, so there is no database to install.

### A. Quick local test (Windows PowerShell, Linux or macOS)
```bash
cd server-monitor
npm install
npm run build
npm start                     # → open http://localhost:8090   (login: admin / admin123)
```
* Without a `.env` file it starts with development secrets and prints a warning, which is fine for testing. To set
  your own values: `copy .env.example .env` (Windows) or `cp .env.example .env`.
* Add a real server with **Add server → hostname/IP + username + PEM/password → Test connection**. SSH works from
  Windows too.
* **"This machine"** mode is Linux-only. On a Windows laptop, add servers over SSH.
* Stop with `Ctrl+C`. Data is in `data/server-monitor.db`; delete that file to start fresh.

Live-reload for UI work: `npm run dev:api` in one terminal and `npm run dev:web` in another, then open
http://localhost:5173.

### B. On the server with PM2 (recommended)
```bash
cd /path/to/server-monitor
cp .env.example .env && nano .env     # ENCRYPTION_KEY, JWT_SECRET, ADMIN_PASSWORD → openssl rand -hex 32
npm install && npm run build          # for a sub-path behind Apache: BASE_PATH=/server-monitor npm run build
pm2 start ecosystem.config.cjs        # or: npm run pm2:start
pm2 save                              # remember it (pm2 startup → start on boot)

pm2 logs server-monitor               # logs (also in ./logs/)
pm2 restart server-monitor            # after git pull + npm run build
pm2 stop server-monitor
```
PM2 runs exactly **one** instance in fork mode. Don't use cluster mode, because SQLite and the SSH sessions must
not be duplicated. In production mode, startup refuses to begin if `ENCRYPTION_KEY` or `JWT_SECRET` is empty.

### C. On the server with tmux
```bash
cd /path/to/server-monitor
npm install && npm run build
tmux new -d -s server-monitor 'cd apps/api && NODE_ENV=production node dist/index.js 2>&1 | tee -a ../../logs/server-monitor.log'
tmux attach -t server-monitor          # view (detach: Ctrl+B then D)
tmux kill-session -t server-monitor    # stop
```
tmux does not restart the app if it crashes; PM2 does. Prefer PM2 for long-term running.

### Behind Apache (same as /omn-analytics)
See `deploy/apache-server-monitor.conf` (WebSocket proxy included). Set `BASE_PATH=/server-monitor` in the
repository `.env`, then run `npm run build`. The web build reads that value and emits sub-path asset URLs; the API
serves both its UI and API routes beneath `/server-monitor`. Preserve that prefix in the Apache proxy mapping.
Memory use is about 80–120 MB.

**Backup:** `sqlite3 data/server-monitor.db ".backup /backup/server-monitor-$(date +%F).db"` is safe while the
app is running. Back up `.env` as well: without `ENCRYPTION_KEY`, the stored passwords and keys can't be decrypted.

### Import the servers from the old omn_analytics config
```bash
node scripts/import-omn-config.mjs ../config.json http://127.0.0.1:8090 admin '<admin password>' ..
```
This creates an "OMN" group with this machine plus every server listed in config.json,
using the PEM files next to config.json. Servers without a key or password are added as *paused*, so you can add
credentials in the UI.

### Development
```bash
npm install
npm run dev:api     # http://localhost:8090 (creates data/server-monitor.db)
npm run dev:web     # http://localhost:5173 (proxies /api and WebSocket)
node apps/api/test/ssh-test-server.mjs 2222   # optional fake SSH server (user tester / pw secret)
```

## 6. Server requirements
* SSH access for the configured user. For sudo PM2, root tmux and protected logs, the user also needs sudo
  (passwordless is recommended, e.g. `<user> ALL=(ALL) NOPASSWD: ALL` or a restricted command list).
* bash, coreutils, `ps`, `df`. tmux, PM2 and systemd are each optional.
* For OMN services: an access log with response time as the last field. Apache: `%D` (microseconds), as already
  configured for omn-analytics. Nginx: `$request_time`.

## 7. REST API (all need `Authorization: Bearer <token>`)
`POST /api/auth/login` · `GET/POST/PUT/DELETE /api/groups` · `GET/POST/PUT/DELETE /api/servers` ·
`POST /api/servers/test` · `POST /api/servers/:id/reconnect` · `GET /api/servers/:id/metrics?range=1h|6h|24h|3d|7d` ·
`GET /api/servers/:id/processes?kind=pm2` · `PATCH /api/processes/:id {monitored}` ·
`POST /api/servers/:id/processes/bulk-monitor` · `GET /api/processes/:id/metrics` · `GET /api/processes/:id/snapshot` ·
`GET/POST/PUT/DELETE /api/omn-services` · `GET /api/omn-services/summary` · `GET /api/omn-services/:id/stats|failed` ·
`GET /api/alerts?status=active|open|resolved|all&category=` · `POST /api/alerts/:id/ack|resolve` · `POST /api/alerts/ack-all` ·
`GET/POST/PUT/DELETE /api/rules` · `GET/POST/PATCH/DELETE /api/fcm/subscribers` · `POST /api/fcm/test` ·
`GET/PUT /api/settings/fcm` · `GET /api/overview` · WebSocket `GET /api/ws?token=`

## 8. Roadmap (already designed in)
1. **Cloud usage (Azure cost):** port `azure_cost.py` into a `cloud` module with a `cloud_costs` table and a page
   showing daily spend per service and resource group. Budget alerts reuse the rule engine (new metric
   `cloud_daily_cost`).
2. **Firebase integration:** Crashlytics/Analytics in the same panel style as the OMN services. FCM is already done.
3. Mobile error reports and feedback (from `mysql_reports.py`) as another alert category.
4. Optional process actions (restart a PM2 app or service from the dashboard, admin only, with confirmation and an
   audit log).
5. If retention ever needs to grow to months, add an hourly rollup tier using the same pattern as the 5-minute tables.

## 9. UI responsiveness
* **Live updates are coalesced:** bursts of WebSocket messages become at most one render every 250 ms. Each server
  card subscribes only to its own server, so one update repaints one card.
* **Rows and charts are memoised:** process rows re-render only when their own data changes. Charts merge new data
  into the existing canvas, with animation off and LTTB down-sampling.
* **Every chart has a constant cost:** the backend bins every range to roughly 150–360 points.
* **The 1h chart moves in real time** from live samples between fetches. Longer ranges refresh every 1–2 minutes.
* **Small first load:** pages are code-split and ECharts is tree-shaken and loaded only on chart pages. The first
  load is about 90 KB gzipped (it was 450 KB).
