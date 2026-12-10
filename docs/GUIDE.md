# Server Monitor — complete guide

This guide explains what the dashboard does, what each screen shows, how it collects its data and on what basis
the AI part makes its suggestions. Part 1 is for everyone; Part 2 is the technical detail.

---

# Part 1 — What it is and how to use it

## 1. In one paragraph

The dashboard watches every server, every application process and every API from one page. It connects to each
server over SSH (the same way an administrator logs in), reads its numbers every few seconds, raises an alert when
something stops, fails or gets too busy, and keeps a history so problems can be traced back. Once a day it also
checks every server the way a system administrator would — security, performance, capacity and cost — and turns
what it finds into **decisions**: the problem, the options with their monthly price, the recommended one, the steps
and how the result is checked. Daily, weekly and monthly reports collect these decisions. A local AI model writes
only the short summary on top; every number and recommendation comes from the dashboard's own calculations.

## 2. What happens automatically, and when

All times are **UTC** (India = UTC + 5:30). The hour is set on **AI insights → Settings → Daily run after (hour, UTC)**;
the default is **03:00 UTC = 08:30 IST**.

| What | When | Notes |
|---|---|---|
| Live server numbers (CPU, memory, disk, network, processes) | every **5 seconds** per server | shown live; alerts are checked on every update |
| API traffic from the access logs | continuously (log lines are read as they are written) | counted per minute |
| Azure cost copy | current month **every hour**; older months only until they are final | the Cloud cost page reads this copy |
| Azure budget check | after every cost copy | alert when over budget or heading over it |
| Hourly history for VM sizing | every 10 minutes (adds the finished hours) | kept **400 days** |
| **Nightly server check** (AI insights → Servers) | once a day, starting between **03:00 and 03:10 UTC** | Azure VM sizes and prices are read first, then each server is scanned and checked |
| **Daily report** (yesterday) | every day, after the nightly check has finished | if the check is late, the report waits at most 3 hours, then is written with what is there |
| **Weekly report** (last Monday–Sunday) | every **Monday**, same time | |
| **Monthly report** (last calendar month) | on the **1st** of each month, same time | |
| A report that failed | tried again up to 3 times, 30 minutes apart | |
| A server scan that failed (server was offline) | tried again once the server is reachable, at most once an hour | |
| Cleanup of old data | every hour | see §16 |

So with the default setting the daily report normally appears around **08:40–09:00 IST**. Each report type can be
switched off in AI insights → Settings.

## 3. The screens

The menu on the left has nine pages. **Ask AI** in the header opens a chat beside any page.

### Overview
The first page. The headline says in words how the fleet is, for example *"2 of 9 servers need attention now"*.
Four tiles — **Healthy servers**, **Needs inspection** (CPU / memory / disk above the warning level), **Critical**
(offline or over the limit) and **Active alerts** — each open the list behind them. Below, every group with its
servers: a card per server with live CPU, memory and disk meters and its status in words and icon (never colour
alone). Click a card to open the server.

### Servers & groups
Add, edit, pause or delete servers and groups. A server needs its address, port, user and either a password or a PEM
key (or **This machine** for the computer the dashboard runs on). **Test connection** checks the login, sudo and the
tools on the server before saving. Changes take effect at once, with no restart.

### Server page
- **Header:** status, uptime, live CPU / memory / disk / load / network, each with a **Set alert** button that creates
  a rule for that server in one click.
- **Charts:** CPU, memory, disk, network over 1 hour (moving live), 6 h, 24 h, 3 days or 7 days, with the alert limits
  drawn as dashed lines. Spikes are listed; clicking one shows what ran at that moment.
- **Processes:** every PM2 app, tmux session and systemd service, with status, restarts, CPU, memory and how long it
  has run. Each row expands to its own charts, its exact start command and folder, **live logs** and **log search**.
  **Monitor** decides whether a process raises alerts; **Hide** removes it from the dashboard.
- **APIs on this server** and their failures; **Download** saves the failed requests and alerts of a period as text.

### Process page
One process in detail: CPU and memory over time, restarts, its last starts and, when it stopped or crashed, the
evidence captured just before (last log lines, last screen, last numbers).

### API Visualization
Every API (a service on a server, defined by its access log and a URL pattern). Per API: requests, response time
(average and 95th percentile), failures split into 4xx / 5xx / empty answers, the busiest hours, the clients calling it
(and those that look like scanners), the endpoints, and a searchable list of failed requests. **Compare** puts two
periods side by side. When the server's web server forwards an address to an application port, the dashboard finds
the process that owns the port and links the API to it, so request counts can be compared with that process's CPU,
memory and logs. Request bodies can be shown too (see [request-bodies.md](request-bodies.md)).

### Cloud cost
The Azure bill, copied in the background: this month so far, the forecast, last month, the budget, and the cost over
time by service, resource group or resource (every VM, disk, IP…). Click to drill down; a resource opens its own detail
(cost per day, what it is billed for, its properties and, for a monitored VM, its CPU / memory). **Count each VM with
its disks, network card and IP** shows a VM's full cost. Views (filters, grouping, chart type) can be saved and shared.

### AI insights
Two tabs:
- **Servers:** the nightly check of every server. At the top, **Do first** (the few most important actions across all
  servers, each starting with the server name), then tiles — **Critical**, **Warnings**, **Possible saving / month** —
  which open the list behind them. Below, each server with its findings in four areas (security, performance,
  capacity, cost). Each finding shows its evidence and action; **Options, steps and check** opens the full decision.
  **Check now** (one server) and **Check all now** run the check on demand. **Done** closes a finding until the next
  check finds it still true; **Ignore** hides it while it stays the same; a fixed problem closes by itself.
- **Reports & questions:** the scheduled reports, plus **Write analysis** for any period and a box to ask a question
  about a period. **Data sent** shows exactly what the model received. Reports download as Markdown.

### Alert history
Every alert, newest first, filtered by Stopped / Failed / Restarted / CPU-RAM-Disk / Failed requests / Offline.
Each alert explains what happened, why it matters and carries the captured evidence. **Acknowledge** takes it off the
active count; **Resolve** closes it; most alerts resolve by themselves when the problem clears.

### Alert rules
When an alert is raised. A rule can apply to everything, a group, a server, an API or a single process — **the most
specific rule wins** (CPU can alert at 70 % on one server and at 90 % elsewhere). Each has a limit, how long it must
last, a severity and a cooldown between pushes. The rules the dashboard starts with:

| Rule | Limit | Must last | Severity |
|---|---|---|---|
| CPU is very busy | ≥ 90 % | 2 min | warning |
| Memory almost full | ≥ 90 % | 2 min | warning |
| Disk almost full | ≥ 90 % | at once | critical |
| Server not reachable | — | 1 min | critical |
| Monitored process stopped / failed | — | at once | critical |
| Monitored process restarted | — | at once | warning |
| Many failed API requests | ≥ 20 a minute | at once | warning |
| High API error rate | ≥ 5 % | 2 min | critical |
| Slow API responses | 95th percentile ≥ 2 s | 3 min | warning |

### Notifications
Where alerts are sent: **phone push** (Firebase; each device chooses the lowest severity it wants) and **email**
(any mail server). Test buttons send a sample.

### Settings
Your password; users and their role (**Admin** changes everything, **Viewer** only reads).

---

# Part 2 — How it works

## 4. Architecture

```
 Browser (React) ──HTTPS / WebSocket──► Dashboard (one Node.js process) ──► SQLite file
                                          │
                                          ├─ one SSH connection per server ──► probe script on the server
                                          ├─ log readers (tail -F over the same SSH connections)
                                          ├─ alert engine ──► WebSocket (screen) · push · email
                                          ├─ Azure cost copy (Cost Management API) and price list (prices.azure.com)
                                          └─ AI: nightly checks, reports, chat ──► local model (through a proxy)
```

One process, one database file. No database server, no Docker, nothing installed on the monitored servers.

## 5. How SSH monitoring works

1. **Connect.** The dashboard opens one SSH connection per server (library `ssh2`), with the stored password or PEM
   key (a passphrase is supported). It sends a keep-alive every 10 seconds and gives up a connection attempt after 15
   seconds. Credentials are decrypted only in memory at that moment.
2. **Copy the probe.** It copies a small bash script (`probe/omn-probe.sh`, about 12 KB) to `~/.omn-monitor/` on the
   server and starts it in streaming mode. The script needs only bash and the standard tools (`ps`, `df`); PM2, tmux
   and systemd are each optional.
3. **Stream frames.** Every 5 seconds (per server, configurable) the probe writes one *frame*: CPU of all cores,
   memory (MemAvailable), real disks (loop / snap / tmpfs excluded), load, network, uptime; PM2 apps of the login user
   and of root (all node installations, without ever starting a PM2 daemon); every tmux socket with sessions, panes and
   every process on each pane; systemd units with their restart counter. The dashboard turns each frame into the live
   state, pushes it to the open browsers and stores it in one database transaction.
4. **sudo.** Per server: none, passwordless (`sudo -n`) or with a password (fed to `sudo -S` over the SSH channel,
   never on a command line). sudo lets it see root's PM2 apps and tmux sessions and protected logs. If sudo is refused
   it falls back to what the user can see and says so on the server page.
5. **Logs.** The same connection runs `tail -F` on each configured access log (API traffic, counted per minute),
   `pm2 logs` / `journalctl -f` / the tmux screen for the live log view, and `grep` + `sed` for log search — the log
   files never leave the server; only the matching lines are read.
6. **Evidence.** When a monitored process stops, fails or restarts, the last 120 error and 80 output lines (PM2), the
   journal (systemd) or the last captured screen (tmux, captured every ~30 s) are attached to the alert.
7. **Reconnect.** A lost connection is retried after 5 seconds, then longer, up to every 60 seconds. A watchdog
   restarts a probe that goes silent. *Server not reachable* fires only after the rule's duration.

**Load on the servers.** The probe is one light shell loop. The daily scan (§9) runs at the lowest CPU and disk
priority, at most 5 minutes, and skips its heavy parts when the server is busy. Nothing is installed and no setting on
a server is changed.

## 6. Alerts

On every frame the alert engine compares each value with the matching rules (most specific first). A rule with a
duration fires only when the condition has lasted that long; it resolves when the value has dropped back by a small
margin (so it does not flap). One problem stays one alert while it lasts — a new occurrence re-opens it — and pushes
respect the cooldown. Alerts go to the screen (WebSocket, toast, tab badge), to phones (Firebase Cloud Messaging) and
by email (SMTP, always encrypted). When several servers become unreachable within a few minutes of each other, the
dashboard groups them: that usually means its own network connection, not the servers.

## 7. APIs (access logs)

An API is defined by *server + access-log path + URL pattern*. Each log line is parsed (time, client IP, method, URL,
status, response time — the last field, e.g. Apache `%D`) and counted per minute: requests, 4xx, 5xx, empty answers,
average and 95th-percentile time, per endpoint and per client. Every failure is counted; full details are kept for the
first 100 failures per API per minute, so an error storm cannot fill the disk. Tokens and passwords in URLs and bodies
are masked before anything is stored.

## 8. Cloud cost

The Azure Cost Management API is read in the background (it is slow and throttled): first the current month, then
older months back to 13. The current month is refreshed every hour; a closed month is read again for 5 days (Azure
still corrects it), then never again. The page reads only the local copy, so it answers at once. Needs the **Cost
Management Reader** role; VM properties (size, disks) also need **Reader**.

## 9. The AI insights — on what basis it suggests things

### The principle
**The dashboard decides; the model only words it.** Every finding comes from fixed rules applied to the dashboard's
own measurements and a daily read-only scan. The model is never asked what to do, never sees credentials, and never
chooses or writes a command. It writes only short advice lines and report summaries from the facts it is given, and a
line that cites no fact, or a number that is not in the facts, is dropped.

### Inputs
- the stored measurements: 5-minute history (7 days), hourly history for sizing (400 days);
- the API traffic and failures;
- the Azure bill, the VM's real size and disks (Azure Resource Manager), and the public Azure list prices;
- the **daily scan** (`probe/omn-scan.sh`): read-only, `nice 19` / `ionice idle`, at most 5 minutes, heavy parts
  skipped when load is above 80 % of the cores. It reads listening ports (`ss`), firewall status, the SSH settings
  (`sshd -T`), 24 h of SSH log, pending updates (`apt-get -s`, nothing downloaded), certificate dates, the top
  processes, disk use, the largest folders and files, and log files over 100 MB against the logrotate configuration.
  A scan waits up to a minute for the server's connection; if the server is offline it is skipped and retried later.

### The four areas

| Area | What it checks | Example of a decision |
|---|---|---|
| Security | ports open to the network and the process behind each; firewall; SSH root / password login; failed SSH logins; pending security updates; reboot needed; certificates of the enabled sites (Apache / nginx `sites-enabled`); extra admin accounts; **what is new since the last scan** | "A database port is open to all networks" — options: close it at the firewall / bind to localhost; steps in a safe order (allow SSH first) |
| Performance | CPU and memory hour by hour, the process using them in the busy hours, memory that grows day by day, restarts, failed units, API errors and slowness — and **where API failures concentrate** (one client IP, one endpoint, one value in the URL, one hour) | "Tight at peak 11:00–13:00 UTC" — options: optimise the busiest process first, or upscale (with the price) |
| Capacity | headroom and growth, users a day and at the peak hour, disks (use, days until full), large folders; big logs still written but never rotated (**rotate**) and big logs nothing has written for 30 days (**delete**) | "Disk full in ~20 days" — with a ready logrotate entry to check |
| Cost | the VM's full cost; right-size; same size cheaper (AMD / newer generation); 1- or 3-year reservation; stopping a non-production VM in its quiet hours; Premium → Standard SSD disks; disks and IPs left behind by deleted VMs | "Resize D8s → D4s, saves ₹X a month" — options table with price, effort, risk |

Each decision has: **why** (the numbers), **options** (price a month, effort, risk, ✔ recommended), **steps** in a
safe order (snapshot first, a quiet hour taken from the server's own traffic) and **how it is checked** the next night.

### What period the findings cover
The page is rebuilt every night (and on **Check now**); each finding is replaced by the new check, and one that is no
longer true closes by itself.

| Finding | Based on |
|---|---|
| CPU / memory by hour, busiest processes, restarts, API errors and slowness, users | the **last 7 days** |
| Security, disks, large files, logs, certificates | the **latest daily scan** (failed SSH logins: its last 24 hours) |
| New since last scan | the latest scan against the one before |
| Disk days-until-full, request growth | the trend of the last 7 / 30 days |
| VM resize, reservations | the hourly history **since the last resize, up to 180 days** (at least 30) |
| Cost | the Azure bill of the last 30 days and this month |

### VM resize — the rule
A resize is suggested only when all of these hold, so the advice stays stable:

- at least **30 days** of hourly history since the VM's last resize (and nothing within 30 days after a resize);
- the smaller size covers the **busiest hour of every month** and memory's **highest point**, with room to spare
  (CPU at most 75 % in the top 1 % of hours, 95 % at the single busiest; memory at most 85 %);
- plus **6 months of growth**: the trend of daily average CPU over the history, projected forward (capped at 30 % a
  month; no margin when load is flat or falling);
- it can still attach all current data disks, and a burstable (B-series) size only if the load is low and rarely spikes;
- it saves at least **15 %**;
- once chosen, the **same target** stays while it still fits.

Each option shows the CPU and memory peaks expected on that size and what it would lose (e.g. a local temp disk).
Other cost advice needs less history: a cheaper same-sized VM 14 days, a reservation 30 days of being billed daily.

### The model's part
- **Nightly check:** one call per server with that server's facts, labelled S (security), P (performance),
  C (capacity), K (cost); then one call for **Do first** across all servers. A server whose facts did not change is not
  asked again. Each line must name the server and cite a fact.
- **Reports:** the dashboard builds the full report (decisions, cost, servers by hour, APIs, alerts, watch list); the
  model writes the 3–5 line summary. If the model is unavailable, the dashboard writes the summary itself.
- **Ask AI chat:** the dashboard first gathers the facts for the page (and, for admins on a server page, read-only live
  checks picked from the question's words — memory, CPU, disk, logs, network, security), then the model answers from
  those facts only. 20 questions per user per 10 minutes.
- **Token limit:** a monthly limit (default 5 million). Above it, findings still update; only the advice waits.
- **Model:** a local model (for example qwen3-vl:8b) reached through the company's own proxy. Nothing is sent to an
  external AI service.

## 10. Reports in detail

| Report | Covers | Written |
|---|---|---|
| Daily | yesterday | every day |
| Weekly | last Monday–Sunday | Mondays |
| Monthly | last calendar month | on the 1st |
| On demand | any period, one server or everything | when **Write analysis** is clicked |

Sections: **Summary** (model), **Decisions** (top 8, most important first), **Cost** (vs the period before, what moved
it, forecast, budget, savings still open), **Servers by hour** (busiest / quietest hours and a verdict), **APIs**
(failures and where they concentrate), **Alerts** (counts, servers unreachable together, the most repeated),
**Watch list**. Scheduled reports are kept 2 years, on-demand ones 180 days.

## 11. Data kept

| Data | Kept |
|---|---|
| 10-second server samples, 60-second process samples | 48 hours |
| 5-minute history, API statistics, failed requests, resolved alerts | 7 days |
| Hourly history (for VM sizing) | 400 days |
| Azure cost copy | 13 months |
| AI reports | 2 years (scheduled), 180 days (on demand) |

Everything is one SQLite file (about 40 MB for 20 servers over 7 days, plus failed requests). Old data is removed
every hour in small batches, so the dashboard never pauses.

## 12. Security

- Login with username and password (bcrypt hashes); a session token is valid 7 days. Two roles: Admin and Viewer.
- SSH passwords, PEM keys, sudo passwords, the Firebase key and the mail password are **encrypted at rest**
  (AES-256-GCM) and never sent to the browser. Without the `ENCRYPTION_KEY` in `.env` they cannot be read.
- Everything the dashboard runs on a server is read-only: the probe, the daily scan, log reads and searches. It never
  restarts, changes or installs anything.
- Secrets in logs, URLs and request bodies (passwords, tokens, OTPs, card numbers…) are masked before storage.
- AI: local model only; the model gets facts, never credentials; it cannot run commands.
- External calls: Azure (cost and properties, read-only roles) and the public price list (only size names, region
  and currency).
- Known limit: the servers' SSH host keys are not pinned; the dashboard should reach the servers over a trusted
  network.

## 13. Running it

```bash
npm install
npm run build
pm2 start ecosystem.config.cjs     # first time;  pm2 restart server-monitor  after an update
```

Settings live in `.env` (`ENCRYPTION_KEY`, `JWT_SECRET`, `ADMIN_PASSWORD`, `RETENTION_DAYS`, the local model's
`AI_LOCAL_URL` / `AI_LOCAL_MODEL`, Azure credentials). Run exactly one instance (fork mode, not cluster). Back up the
database with `sqlite3 data/server-monitor.db ".backup <file>"` while running, and back up `.env` with it. Database
changes are applied by themselves at start. See the [README](../README.md) for the full setup and
[ai-insights.md](ai-insights.md) for the AI settings.
