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
| Security watch: SSH logins, database ports and logins | every **2 minutes** per server | one read-only command at the lowest priority; a server that does not answer is asked less often |
| Security watch: logins, API misuse, scraping, probing | every **30 seconds** | from the access-log lines already read; nothing extra runs on the servers |
| Failing calls: grouping, and the cause on the server | every **2 minutes** | a short read-only look per new group, repeated every few hours (a stopped app every 5 minutes, a renamed folder every 30) |
| Failing calls: what happened when they began | once per outage, 3 minutes after it began | one or a few read-only looks at the logs of that moment, and one to four short questions to the local model (at most 30 an hour) |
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
| Cleanup of old data | every hour | see §11 |

So with the default setting the daily report normally appears around **08:40–09:00 IST**. Each report type can be
switched off in AI insights → Settings.

## 3. The screens

The menu on the left has eleven pages. **Ask AI** in the header opens a chat beside any page.

### Overview
The first page. The headline says in words how the fleet is, for example *"2 of 9 servers need attention now"*.
**Needs you now** is the first thing on the page: the few things that matter most on all servers, most urgent first —
someone who got in over SSH, an unknown address on a database, login guessing, a full disk, a stopped process, money to
save. Each line says what it is, the evidence and what to do, with the buttons to do it: **Block**, **Ours** (it is one
of your own: never shown again), **What can be cleared** (the file paths), **Ask** (opens the chat on that subject),
**Open**. On this page it is one line per server: how bad (critical / warnings / money to save), what comes first and
how many more; a click opens that server's list, and **Insights** goes to its page on AI insights. A process that is
down shows its server, name, folder and start command (recorded while it runs: for a tmux pane the program running in it,
kept after it ends, and its folder even when only a shell ran); **Ignore** (removed or stopped on purpose) stops alerting on it
until it runs again. The same list, for that server or API only, is at the top of each server page and API page.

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
  Live logs, here and on the process and Compare logs pages, open paused: press **Play** to watch, **Pause** to stop.
  **Monitor** decides whether a process raises alerts; **Hide** removes it from the dashboard.
  **Stopped or removed on purpose:** the stop (or `pm2 delete`, a killed tmux session) is alerted once. Acknowledge
  or dismiss that alert, or switch **Monitor** off while the process is down, and it raises nothing more while it stays
  down; a removed one also leaves the list. As soon as it runs again it is monitored again by itself, and its next
  crash, stop or restart is alerted as before. Switching Monitor off on a running process keeps it off.
- **APIs on this server** and their failures; **Download .txt** saves at once what is on screen: the failed requests of
  the period picked on the page (and, on a process, the status tab), with a short summary (per API and answer, the
  clients and paths failing most) and the alerts of the period. A very long period is cut at about 64 MB or 200,000
  requests: the newest are kept and the file says from when, so a longer period never misses its last days.
- **Web server traffic (all sites):** every access log of the server, by path group (`/neapi/v1/`, `/otp-route/` …).
  Click a path group to see every address that called it in the period (calls, failed, last call; all calls counted,
  not a sample) and its failed calls; **Its failed calls** narrows them to one address.

### Process page
One process in detail: CPU and memory over time, restarts, its last starts and, when it stopped or crashed, the
evidence captured just before (last log lines, last screen, last numbers).

### API Visualization
Every API (a service on a server, defined by its access log and a URL pattern). Per API: requests, response time
(average and 95th percentile), failures split into 4xx / 5xx / empty answers, the busiest hours, the clients calling it
(and those that look like scanners), the endpoints, and a searchable list of failed requests. **Compare** puts two
periods side by side. When the server's web server forwards an address to an application port, the dashboard finds
the process that owns the port and links the API to it (again whenever a PM2 app or tmux pane starts, stops or moves, for
example from a tmux pane to PM2: the API follows the port; nothing extra runs while nothing changes), so request counts can be compared with that process's CPU,
memory and logs. Request bodies can be shown too (see [request-bodies.md](request-bodies.md)).

**Adding an API:** choose the server and click the PM2 or tmux process it runs in. The dashboard reads which ports the
process listens on and which addresses the web server (Apache) forwards to them, and lists them as checkboxes, each
with its access log: the site's `CustomLog` (or the one set outside every site, such as `other_vhosts_access.log`), so
with several Apache logs the right one is taken without searching the disk. Routes written as `ProxyPass` inside
`<Location>` blocks and `RewriteRule … [P]` count too. Tick one or more: the name, the URL pattern and the log files (the web server's and the process's
own) are filled in, and can still be changed. With several ticked, **One API for all** counts them together and
**One API each** creates one per address. The web server and the process may be on different servers.

**Failed APIs, per process** (server page → click **Failed APIs**): under each process with failed calls in the chosen
period, what they have in common and what happened then, from the dashboard's own records (nothing runs on the server):
the reason found for its failing places, one client or value most failures share (`region=poland`), calls cut at a time
limit, restarts and stops of the process, and CPU / memory / disk at their limit. **Ask AI why** hands the same facts to
the chat, which reasons over them.

**Why calls fail** (same place): the failing calls of the last 24 hours, grouped
by place instead of listed one by one, for every site in the access logs the dashboard reads, static folders included.
When everything under one folder fails while its neighbours work, that is one group (`/statictiles/PhotoTiles/…`); a
stopped app is one group; scattered failures are grouped by status and area. For each group the dashboard looks on the
server (read-only: the Apache config, then the folder or the port). Proxy rules are read from `ProxyPass`,
`<Location>` blocks and `RewriteRule … [P]`, for every site writing to that log, before any DocumentRoot. When the calls
themselves show an app answers them (a 502 / 504, mostly POST / PUT calls, or an API linked to a PM2 app or tmux pane),
the disk is not looked at; if no proxy rule is found for them, that is the finding: "these are calls for an app, but no
enabled Apache site sends this address to one". These looks only collect facts; the local model reasons
over them and says why the calls fail and what to check. It gets, as they are:

| Facts | Example of what it works out |
|---|---|
| where the address leads, what is missing there, and the names and dates of what lies next to it | the folder was renamed to `zz_dontserve_PhotoTiles`: switched off on purpose, ignore these calls? |
| who calls, which method, which addresses fail and which work | the calling app sends `lat=undefined` |
| which item in the address fails (a map unit, tile, search text, route) and whether it also works | only the map unit `AB12.zip` fails, others download: its bundle is missing |
| one client asking the same address again and again | an app stuck retrying one call |
| how long the failing calls took, beside the working ones | all cut at 60 s: a time limit, the app hung |
| the app's own error lines from that minute | one client's token has run out |
| the rights and owner of the file | the web server may not read it |
| what happened when it began (below) | the database was killed for lack of memory |

Under each group the page also lists, without the model: **Fails for** (the item values that fail most, and whether they
were seen working), **Keeps retrying** (a client asking the same address 5 times or more) and **Took** (how long the
failing calls took, and how many were cut at a time limit). Secret values in addresses (token, key, password …) are hidden.

Until the model has answered, when it is not available, or when it cannot tell, a plain description of what was found is shown instead. Each
place is reasoned about once, and again when a new outage begins or something else is found there. Outages go first; other
failures get 30 a day and stop at 60% of the monthly token limit, so the assistant always has some left.

**What happened when it began.** For failures with a beginning, the dashboard takes the second of the first failed call
and collects what happened around it: services and PM2 apps that stopped, crashed or came back, processes the kernel
killed for memory, containers, updates, a full disk, the load, commands run with `sudo` (stop, restart, delete …), and the
error lines the app wrote then. When those lines name a database on another server in the dashboard, that server is looked
at too. The local model reads these facts, may ask for the log of up to four more programs, and says what started it: for
example *"mongod on db-1 was killed because the server ran out of memory; maps-api lost its database and exited"*. Under it
are the facts that show it, with their times.

- **Most likely:** means the facts fit, but nothing recorded at that moment proves it.
- An answer without proof is thrown away, and so is one that names a program, folder or number the facts do not hold, says
  something was deleted or renamed when nothing shows it, or blames a program this app is not shown to use. If nothing
  explains it, only what is there now is shown.
- An outage that is over stays in the list for 24 hours, with its times, so what failed at night can be read in the
  morning. Each outage is worked out once, from about three minutes after it began.
- Seen only if the server still has it: the system journal (it needs the dashboard's login to have sudo or journal
  access), and app logs with a date on each line (`pm2 restart <app> --time` adds one).

**Ignore** leaves the calls of that group out of the requests, failures and alerts from then on (what was counted before
stays); other errors in the same place still count. It ends **by itself** when the folder is back (looked at every few
minutes) or the calls are answered again, and the row then says so. If it is switched off again later, you are asked
again. Groups that look switched off, and those that need someone, are also in **Needs you now**.

**Learned behaviour** (in **Needs you now**): what the dashboard noticed is normal for this app, for example *"the app
renews its token after a 401, within 30 s"*, or an endpoint that answers 404 to many users every day. The numbers decide
what is offered, the local model says whether it reads as a feature or a fault, and nothing changes until you click
**Accept**. After that those answers are no longer counted as failed calls. 403 and 429 are never offered.

**Rate limits** (button on the API Visualization page) gives, per domain, the numbers to set a per-IP rate limit
(for example a Cloudflare rate-limiting rule), over 24 hours, 3 days or 7 days.

A **domain** is the virtual host of each log line when the log format carries it (Apache `vhost_combined` / `%v`).
Otherwise it is the sites Apache writes to that log file: the ServerName and ServerAlias of every enabled
`<VirtualHost>` whose CustomLog is that file (read from the config when the server connects). Logs of the same
domain (for example the :80 and :443 logs) are counted together. A log that several sites share without `%v` is
shown once with all their names; switch it to `vhost_combined` to see each site apart. The default site (no
ServerName) is "Default site".

- **The two numbers** to set, per IP for 1 minute and for 10 seconds: what 99 % of the domain's real visitors stayed
  under in their busiest minute (10 seconds), × 1.5, rounded up (at least 20 a minute / 5 per 10 s). Next to them:
  how many real IPs the limit would block and how many scanners it would stop.
- **Real IPs over the limit**: each with its busiest minute and the URL it mostly asked for (an offline map download
  shows as its tiles path) — allow them, or let the limit stop them.
- **The verdict** (one line under the numbers): whether the limit stops the scanners, none / some / all of them. When
  it stops few, it says to stop them with the attack rule (**AI insights → Security**) and keep this limit only against
  floods: scanners are slow, a per-IP limit does not stop them. It also says when real IPs would be blocked.
- **Other limits** (folded): real users per minute, and for every other candidate limit the real IPs it would block
  and the scanners it would stop (the same scanners as the box; search-engine crawlers are counted as neither).

Real visitors exclude scanners — an IP that asked in the hour for a path only scanners ask for (dot-files such as
`/.env` or `/.git/config`, `wp-login.php`, phpMyAdmin …, or a script extension the site never serves, whatever the
answer: a proxy may answer them 503; the same patterns as the Web attacks page) or whose hour is mostly 4xx — crawlers and scripts by user
agent (bot, crawler, curl, wget, python …), private / internal addresses and the monitored servers' own addresses.
Requests from Cloudflare's own addresses are not counted per IP: such a log hides the visitors' addresses (one edge
address carries many visitors) and the page says how much of the traffic that is — restore the real address on the
web server first (Apache `mod_remoteip` with `RemoteIPHeader CF-Connecting-IP`, nginx
`real_ip_header CF-Connecting-IP`). Only access logs configured for an API are read; the numbers start from the
read-back history of each log and grow to 7 days.

### Security
Who is attacking what, what was done about it, and what needs your decision. The server list at the top has a checkbox
per server: tick one or several (none = all servers); the automatic-blocking switch then applies to the ticked ones. It watches six things:

| Watched | Counts as an attack when | Certain? |
|---|---|---|
| **SSH** | 10 failed logins in 10 minutes, 30 in a day, or 8 with five or more user names | yes |
| **SSH, got in** | a login that worked after 10 or more wrong tries | yes; critical alert, never blocked by itself |
| **Databases** | an internet address is connected to a database port | critical alert; may be your own app, so you decide |
| **Databases** | 10 refused logins in 10 minutes or 30 in a day (MySQL, PostgreSQL, MongoDB logs) | yes |
| **Login and OTP calls** | 20 refused, or 100 tries, in an hour | certain from 50 refused with none accepted and nothing else done |
| **API misuse** | 200 refused or failed calls in an hour, at least half of its calls | judged |
| **Scraping** | 1,000 different data URLs in an hour and five times what 95 % of that site's clients ask for; map tiles are not counted | judged |
| **Probing** | 10 requests in an hour for secret files, admin pages or code injection | certain when the address hardly does anything else |

**Judged** means the local model first reads the facts (how the client behaves, what is normal for that site, whether the
address also uses it normally) and says malicious, legitimate or unsure, with a reason. Only malicious ones are shown as
attacks. The model's word alone never blocks anyone.

- **Block attackers automatically** — one switch for all servers, and one per server that overrides it. It is **off**
  until you switch it on. When on, certain attacks are blocked as they happen and the alert says so, for example
  *"maps-1: blocked 203.0.113.5, trying to log in over SSH (412 times)"*. When off, the same attacks are listed with
  a **Block** button.
- **What a block is:** that address, only on the ports it attacks, for 1 hour; 1 day the second time and 7 days after
  that (within 30 days). It ends by itself on the server, even when the dashboard is down, and a reboot clears it. It
  sits in a table of its own (nftables `omn_guard`, or the iptables chain `OMN_GUARD`): your own firewall rules are not
  touched and no program is restarted. It needs sudo and nftables or iptables on the server.
- **Never blocked:** private addresses, Cloudflare, the monitored servers, the address the dashboard connects from,
  addresses someone logged in from over SSH or to this dashboard in the last 30 days, and your **Never block** list
  (put your offices there). On the web ports, also any address with 50 or more normal requests in 7 days.
- **Sites behind Cloudflare:** the attacker's address never reaches the server, so a block there would do nothing. Such
  a row says it must be blocked in Cloudflare.
- **Tabs:** Need a decision, Blocked (with **Unblock**), Block ended (certain attackers whose block ran out or was
  lifted and that are quiet now; **Block** blocks one again, and one that comes back is handled as a new attack),
  Judged normal (with the reason; you can overrule it),
  **SSH and databases** (per server: the SSH port, failed logins, who tries most, which databases can be reached and who
  is connected, and **Check now**: reads SSH and the databases again at once, then runs the server's full check — AI
  insights and its hardening checklist — in the background) and Block history. Lists that span several servers have a checkbox per server (with its count) to see
  only those.
- **Which database:** a port is taken for a database by the program listening on it (mysqld, postgres, java for
  Elasticsearch …); by the port number alone only when the program cannot be read (no sudo) or runs in a container. A
  port on localhost counts as local also when Java lists it as `::ffff:127.0.0.1`.
- **Databases shared on purpose:** a database listening on the network is not counted as open when the server's own
  configuration says who may connect: the firewall's rules for its port (ufw, iptables, nft, firewalld), the address it
  is bound to, pg_hba.conf, Redis protected mode. The daily scan reads those lines (read-only; password values are never
  read out), the rules and the local model read them, and the result shows as "shared with 203.0.113.7", "private
  network only" or "closed to other machines", with the reason. A connection from an address it is shared with raises
  nothing; one from any other address is still an alarm. AI insights do not ask to close such a port. A server with a
  database on the network is checked within a day of the update, without waiting for the nightly scan.

One alert rule, **Security threat**: one alert per server and kind of attack, kept up to date while it goes on and closed
after six quiet hours. A login after guessing stays open until someone has looked at it.

### Web attacks
Requests only scanners and attackers make, read from the same access logs: **secret files** (`/.env`, `/.git/`,
`/.aws/credentials`, backups and dumps), **admin / login pages** (wp-login, phpMyAdmin, phpinfo, `/actuator` …),
**path tricks** (`../`, `/etc/passwd`, encoded variants), **code injection** in the URL, and **script probes** (`.php`
on a site that serves none). Over 24 h / 3 days / 7 days, for all servers or one. Every row shows its server, as a tag.
- **Tiles**: each one opens what it counts: Answered 200 the lists below, Attack requests the paths, Attacker IPs the
  IPs, Sites attacked the sites. **Answered 200** counts only attack paths answered 2xx that may have served what was
  asked for; a 2xx that was the site's default page is not counted (its line says how many there were), and in the IP
  and path lists such a 200 is not red.
- **Answered 200: may have served what was asked for** (red): 2xx answers with no evidence that nothing was served.
  Click one for the reply the attacker got — kept when the server's ModSecurity audit log is set to keep replies to
  attacks ([request bodies](request-bodies.md), section 3), its secret values masked. Without that, Apache logs only
  the status and size.
- **Got the site's default page** (folded): the size shows nothing was served — about the same size (within 2%) as
  the page's usual answer (the attack sat in a parameter the page ignores, e.g. `/?file=../.env`), as the site's home
  page (a rewrite or redirect sent it there), or as the answer to other attack paths (the page a site shows for any
  unknown URL). Each row says which.
- **IPs**: each attacker IP, its requests, what it looked for, the answers it got, where (server, site), its user
  agent and what the Security page decided about it; click for every path. Addresses judged normal are folded away.
- **Paths**: each path asked for, by how many IPs, the answers and the servers.
- **Sites**: per server and site, the attack requests, IPs, paths and answers OK; click one to see only that server.

Two alert rules (Alert rules → Attacks): **Attack answered OK** (critical, at once; any attack answered 2xx unless
its size shows the normal page) and
**Attack flood** — 20 or more attack requests on one server within a minute (warning; at most one notification per
15 minutes). The AI insights nightly check adds a Security finding with the attacks of 7 days and how to stop them on
that server: blocking by the dashboard where traffic arrives directly, or a Cloudflare rate rule that counts attack
requests only (its number is worked out from that server's own visitors) where it arrives through Cloudflare.

### Cloud cost
The Azure bill, copied in the background: this month so far, the forecast, last month, the budget, and the cost over
time by service, resource group or resource (every VM, disk, IP…). Click to drill down; a resource opens its own detail
(cost per day, what it is billed for, its properties and, for a monitored VM, its CPU / memory). **Count each VM with
its disks, network card and IP** shows a VM's full cost. Views (filters, grouping, chart type) can be saved and shared.

**Failed requests and 401.** A 401 that the same client (IP and browser) gets answered successfully on the same endpoint
within 10 seconds is a token refresh: it counts as a success and is not listed anywhere. Only a 401 with no success after it
is a failed call. The **401 Unauthorized** box on the failed calls has two views:
- **Endpoints:** per endpoint, the 401s and whether one IP, some callers or everyone gets them. Click a row for the IPs and
  their counts.
- **IPs:** the client IPs with the most 401s, how many endpoints, the last one.

Click an IP to read its requests from the access log: first its calls to that endpoint, **show all paths** for everything it
asked for (any site on the server), each with its status, size and time. Click any request for the full URL, its parameters
and, when [request bodies](request-bodies.md) are set up for the API, the POST body. Live alerts and the error counts change
only in that a 401 waits up to 20 seconds for its retry before it is counted.

### AI insights
Two tabs:
- **Servers:** the nightly check of every server. At the top, **Do first** (the few most important actions across all
  servers, each starting with the server name), then tiles — **Critical**, **Warnings**, **Possible saving / month** —
  which open the list behind them. Below, each server with its findings in four areas (security, performance,
  capacity, cost). Each finding shows its evidence and action; **Options, steps and check** opens the full decision.
  **Check now** (one server) and **Check all now** run the check on demand. Each server's settings (gear) hold its **Hosting** — Automatic (an Azure VM when one is linked or matched by name), Azure VM, On-premises or Other cloud — and every firewall, snapshot, disk and resize step follows it: an on-premises server is told to use its network firewall and hypervisor, never Azure. **Done** closes a finding until the next
  check finds it still true; **Ignore** hides it for good on every page (home page, server pages, chat, reports), also after later checks; it can be
  opened again under **Done & ignored**. A fixed problem closes by itself.
  **Ignore is learned.** A finding about how a server is set up (SSH accepts passwords, root login, no host firewall,
  updates, caches …) ignored on one server is a choice for all of them: it is ignored on every server, also on servers
  added later ("Ignored like on zeus"), the advice of other findings stops asking for it (no "keys only" once passwords
  are kept), and the model is told never to suggest it, in **Do first** and in chat. Opened again on one server, it is
  kept there; opened again where it was first ignored, the choice is taken back everywhere. A finding about one thing
  (an API, a port, a disk) is ignored only where it is. **Do first** drops a line as soon as its finding is ignored or
  done, without waiting for the next check, and a removed server leaves no findings behind.
  **Unused large files** leave out what belongs to installed software, package managers and caches (`/usr`, `.cache`,
  `node_modules`, apt / pip caches: these are under Caches with their own clean command). Many files in one folder are one
  line (`/srv/dumps/ (17 files)`), and each line says why: an archive or backup copy, and since when nothing opened it.
  **Hardening checklist** (Security area of each server): the measures that keep a server safe whatever attack comes
  next, each with its value, read by the daily scan (settings only, never a file's content):
  | Check | In place when |
  |---|---|
  | Firewall refuses what is not allowed | the default for incoming traffic is deny / drop |
  | SSH: few tries per connection | MaxAuthTries ≤ 3 and LoginGraceTime ≤ 60 s |
  | SSH: only named accounts may log in | AllowUsers or AllowGroups is set |
  | SSH: no root login | PermitRootLogin is not yes |
  | ModSecurity with the OWASP rules, blocking | the module is loaded, SecRuleEngine On, the Core Rule Set loaded |
  | Hidden files never served (.env, .git) | a rule refuses every hidden file (the stock rule covers .ht* only) |
  | Nothing served outside the site folders (path tricks) | `<Directory />` has Require all denied: a `../` that leaves a site's folder reaches nothing |
  | Apache hides its version, no TRACE | ServerTokens Prod, ServerSignature Off, TraceEnable Off |
  | No folder listings | no Options Indexes |
  | No secret files in the folders a site serves | no .env, keys, .sql dumps, .git config in the DocumentRoots |
  | Apps do not run as root | no running PM2 app or tmux pane of root |
  | Security updates install by themselves | unattended-upgrades (dnf-automatic) is on |
  | Backups scheduled | a scheduled job runs a dump / rsync / borg / restic … (skip it if backups run elsewhere) |

  Each one not in place is a finding with its exact steps (**How** in the checklist). The web checks show "not
  applicable" without Apache; a check the scan could not read (no sudo) shows as unknown instead of guessed. Ignore
  works as above: e.g. AllowUsers ignored once is ignored on every server. Nothing here asks for SSH keys.
- **Reports & questions:** the scheduled reports, plus **Write analysis** for any period and a box to ask a question
  about a period. **Data sent** shows exactly what the model received. Reports download as Markdown.

### Alert history
Every alert, newest first, filtered by Stopped / Failed / Restarted / CPU-RAM-Disk / Failed requests / Offline.
Each alert explains what happened, why it matters and carries the captured evidence. **Acknowledge** takes it off the
active count (for a stopped or removed process it also stops monitoring it until it runs again, see Server page); **Resolve** closes it; most alerts resolve by themselves when the problem clears.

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
   `pm2 logs` / `journalctl -f` / the tmux screen for the live log view (only while it is playing; paused, nothing
   runs on the server), and `grep` + `sed` for log search — the log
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
| Security | ports open to the network and the process behind each; firewall; SSH root / password login; failed SSH logins; pending security updates; reboot needed; certificates of the enabled sites (Apache / nginx `sites-enabled`); extra admin accounts; **what is new since the last scan**; **attacks in the access logs** (7 days) and how to stop them | "A database port is open to all networks" — options: close it at the firewall / bind to localhost; steps in a safe order (allow SSH first) |
| Performance | CPU and memory hour by hour, the process using them in the busy hours, memory that grows day by day, restarts, failed units, API errors and slowness — and **where API failures concentrate** (one client IP, one endpoint, one value in the URL, one hour) | "Tight at peak 11:00–13:00 UTC" — options: optimise the busiest process first, or upscale (with the price) |
| Capacity | headroom and growth, users a day and at the peak hour, disks (use, days until full), largest files and folders, **what grew** when a disk jumps, files unused for 30 days, folders unused for 90 days, processes with no work for 7 days, deleted files still held open; big logs still written but never rotated (**rotate**) and big logs nothing has written for 30 days (**delete**) | "Disk full in ~20 days" — with a ready logrotate entry to check |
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
| What grew on the disk | the scans before and after the jump (kept: one a day for 14 days) |
| Unused processes / files / folders | 7 / 30 / 90 days without use |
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
- **Nightly check:** one call for **Do first**, over the most important open findings of all servers and their own fixes.
  It is not asked again while they stay the same, and each line must cite a finding. Findings and fixes themselves come
  from rules, not from the model.
- **Reports:** the dashboard builds the full report (decisions, cost, servers by hour, APIs, alerts, watch list); the
  model writes the 3–5 line summary. If the model is unavailable, the dashboard writes the summary itself.
- **Ask AI chat:** the model first picks which read-only checks the question needs, from a fixed list; the dashboard runs
  them now (admins only, on at most 2 servers) and the model answers from the results. Corrections are remembered.
  20 questions per user per 10 minutes. See [ai-insights.md](ai-insights.md).
- **Security:** one short question per uncertain client, at most 30 an hour. It can call a client malicious or
  legitimate; it cannot block.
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
| 5-minute history, API statistics, failed requests, resolved alerts, rate-limit numbers per minute and per visitor IP | 7 days |
| Hourly history (for VM sizing) | 400 days |
| Azure cost copy | 13 months |
| AI reports | 2 years (scheduled), 180 days (on demand) |

Everything is one SQLite file (about 40 MB for 20 servers over 7 days, plus failed requests). Old data is removed
every hour in small batches, so the dashboard never pauses.

## 12. Security

- Login with username and password (bcrypt hashes); a session token is valid 7 days. Two roles: Admin and Viewer.
- SSH passwords, PEM keys, sudo passwords, the Firebase key and the mail password are **encrypted at rest**
  (AES-256-GCM) and never sent to the browser. Without the `ENCRYPTION_KEY` in `.env` they cannot be read.
- What the dashboard runs on a server is read-only: the probe, the daily scan, the security watch, log reads and
  searches. The one exception is **blocking an address** (Security page), which only you can start or switch on; it adds
  a timed entry to a firewall table of its own. The dashboard never restarts, deletes or installs anything.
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
