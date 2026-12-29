# AI insights and per-resource Azure cost

## Azure cost per resource

The **Cloud cost** page can break costs down by **Resource**: every VM, disk, public IP, network card, storage account and so on, each under its own Azure name ("staging-server", "staging-server_OsDisk_1_…", "staging-server-ip").

- **Drill down.** Click a service (for example "Virtual Machines") or a resource group to see its resources. Click a resource to open its detail. **Back** returns to the previous breakdown.
- **Resource detail.** The detail view shows:
  - the cost per day as bars, against the period before;
  - this month so far and last month;
  - the parts named after it (a VM's disks, IP and network card) and the total with them;
  - what Azure charges it for (meters such as compute hours, disk tier, data out);
  - its properties (VM size, state and OS; disk size, tier and whether it is attached);
  - for a VM that the dashboard also monitors over SSH, its CPU, RAM and disk use over the last 7 days.
- **Count each VM with its disks, network card and IP.** A VM's disks and IP are billed under other services (Storage, Virtual Network). With this switched on, each VM shows its full cost. It is switched on by itself when you drill into "Virtual Machines".

The costs per resource are copied by the background sync. After an upgrade, the sync reads each month again once to fill them in. The page fills in as each month arrives.

**Azure permissions.** Costs need only **Cost Management Reader**. The *Properties* box (VM size, disk state) also needs the **Reader** role on the subscription. Without it, the box says so and everything else works.

## AI insights → Servers

What a system administrator would check on every server, once a night after the hour set in Settings (UTC), or on demand
with **Check all now** / **Check now** (admins). Four areas per server:

| Area | Looks at |
|---|---|
| Security | ports open to the network and the process on each (a database port open to all networks is critical), host firewall, SSH root / password login, failed SSH logins in 24 h, pending security updates, reboot needed, certificate expiry (only the sites that are switched on: Apache / nginx `sites-enabled`, or `conf.d` on RHEL-type systems), extra root accounts — and **what is new since the previous scan**: a port newly open to the network, a new admin (sudo / wheel / uid 0), failed logins jumping 3× — and **attacks in the web-server logs** over 7 days (secret files, admin pages, `../` file reads, injection, unknown scripts; see the Web attacks page): how many, from how many IPs, the busiest IP, anything answered OK. The fix follows how the server's traffic arrives: blocking by the dashboard when it comes directly, or a Cloudflare rate rule when it comes through Cloudflare. That rule counts attack requests only, its number is worked out from this server's own visitors, and it leaves out any kind of request that real visitors also send — and **SSH on port 22**, with the steps to move it to a free port without locking anyone out |
| Performance | CPU and memory **hour by hour**: the hours where the server is tight (CPU at 80% or memory at 90% for 5% of the time), the process using it then and any memory that grows day by day — with the options *optimise that process first* or *upscale* (the larger size and its price); restarts, stopped processes, failed systemd units; each API's errors and slowness, whether it fails when the server is loaded, and **where its failures concentrate**: one client IP, one endpoint, one value in the URL (an id in the path or a query parameter such as a map unit; parameters that look like secrets are never shown), or one hour |
| Capacity | is the server larger than its load needs; growth headroom (requests growing for 30 days: when the busiest hour reaches 80% CPU); users a day and in the peak hour; disks (use, inodes, days until full), **largest files and folders** (files over 100 MB, with their last use), **what grew** when a disk's use jumps (which file or folder, by how much, around which hour), **unused items to remove** — files not used for 30 days, folders not used for 90 days, processes with no CPU use and no requests for 7 days — and deleted files a process still holds open; database and container files are never suggested; old logs, swap; **log files over 100 MB that nothing rotates** (with a ready `/etc/logrotate.d` entry to check with `logrotate -d`), **log files over 100 MB that nothing has written for 30 days: to delete, not rotate** (with an `lsof` check first), PM2 logs without pm2-logrotate, rotated logs still over 1 GB |
| Cost | the server's Azure VM cost (with its disks, network card and IP) and, from the VM's real size and the Azure list prices: **right-size** to the cheapest size that still fits the load — judged only on 30+ days of hourly history since the VM's last resize (kept 400 days): every month's busiest 5 minutes, memory's highest point, 6 months of growth and the data disks; never again within 30 days of a resize, and the same target while it still fits (smaller, AMD, newer generation, burstable B-series, memory or compute optimised — each priced), **the same size cheaper** (AMD / newer), **reserved 1 or 3 years** for a VM billed every day, **stopping a non-production VM** at its quiet 8 hours (also weekends, or spot), **Premium → Standard SSD** for lightly used disks; and, per VM that stopped or was deleted (even months ago), the disks / IP it left behind that are still billed (checked with Azure first, asked afresh on every run: one already deleted, or no longer on the latest days of the bill, is never listed; a disk, network card or IP attached to a running VM — in any resource group — is never a leftover; one Azure cannot confirm is marked *matched by name only*) — with the day its compute stopped, what they cost since, and a VM of the same name elsewhere (replaced) |

How it works:
- **Findings** come from rules over the dashboard's own numbers and a daily scan — no model. Each has its evidence, an
  action and, for cost, the monthly saving. Most also have **Options, steps and check**: why (the numbers), the options in a
  table (price a month, change, effort, risk, the recommended one marked), numbered steps in a safe order (allow SSH before
  a firewall, test `sshd -t`, snapshot before updates or deletes, a quiet hour named from the server's own traffic) and
  how the dashboard checks it afterwards. **Done** keeps it closed until the next check finds it still true;
  **Ignore** hides it while it stays the same; a fixed problem closes by itself.
- **The daily scan** (`probe/omn-scan.sh`) is read-only and installs nothing: it runs at the lowest CPU and disk priority
  (nice 19, ionice idle), for at most 5 minutes. When the server's load is above 80% of its cores the heavy parts (folder
  sizes, file searches, logs, package cache) are skipped and the page says so. Commands:
  `ss`, firewall status, `sshd -T`, the SSH log of the last 24 h, the package cache (`apt list`, nothing downloaded),
  certificate dates, `ps`, `top` (one 1-second sample), `ss` connection counts, `df`, `du` two levels deep on the usual folders,
  `find` for files over 100 MB and for folders unused for 90 days (at most 60 s), matched against the logrotate configuration. It uses the
  server's sudo setting; without sudo some security checks are missing (the page says so). It can be turned off per server.
- **Do first**: the local model is asked once, with up to 15 open findings of all servers and their own fixes (about
  1,000 tokens). Each line must cite a finding; others are dropped. It is not asked again while the findings stay the
  same. With a Qwen
  model the prompt asks for a direct answer (no reasoning pass), which keeps it to a few seconds.
- **Token limit**: Settings → *Tokens per month* (default 5,000,000). Above it findings still update; advice waits.
- **Azure VM**: a server is matched to the VM with its name or host name; otherwise pick it in the server's **Settings**.
- **VM sizes and prices**: each night, before the checks, the dashboard reads the size, region and disks of the VMs linked
  to servers (Azure Resource Manager, the **Reader** role) and their list prices from the public Azure price list
  (`prices.azure.com`: only the size names, region and currency are sent). Properties are kept 20 hours, prices 7 days.
  Prices are list prices without discounts; the finding shows your bill next to them. Without the Reader role the cost
  findings fall back to an estimate from the bill. Sizes are judged only on 30 days or more of history.

## Ask AI (the pane on the right)

**Ask AI** in the header opens a chat on the right side of every page (drag its left edge to resize). It asks about
the page you are on, and each page keeps its own conversation in the browser:

| Page | What the answer uses |
|---|---|
| A server | its live numbers, 24 h CPU / memory and busiest hour, monitored processes (memory 24 h ago → now, restarts), open findings and alerts — and, for admins, **live read-only checks** chosen from the question |
| A process | its CPU, memory and restarts over 24 h and 7 days, last starts, and (admins) its recent error / warning log lines, secrets masked |
| An API | requests, failures by status code, failing and slowest endpoints, busiest hours, its server's load |
| Cloud cost | the Azure cost of the last 30 days by service, resource group and resource, this month's forecast — with **conclusions worked out by the dashboard first**: the change vs the previous 30 days and the resources that moved it, the leftovers of stopped / deleted VMs (savings now), and each VM's size verdict from its monitored CPU / RAM (or that it cannot be judged). Disks and IPs of running VMs are marked in use. |
| Alert history | open alerts, the most repeated alerts of 7 days, servers that went unreachable at the same time (grouped: the dashboard's own connection, not the servers) |
| Any other page | every server's status, the top open findings, APIs by error rate, Azure month to date |

The model reads the question and picks the checks it needs from this fixed list — it never writes a command. Without a
model the question's words decide:

| Question about | Runs |
|---|---|
| memory, RAM, swap, leak | memory by program, largest processes |
| CPU, load, slow | a 1-second `top` sample, CPU per process |
| disk, space, large files | `df`, largest folders, files over 100 MB, deleted files still open |
| "what can be cleared" | the list of unused files and folders with **path, size and last use**, largest first: old logs, caches, files nobody used for 30 days, folders nobody used for 90 days, deleted files still held open, processes unused for a week. Each kind says how to clear it safely. Database and container files are left out; the dashboard deletes nothing |
| attacks, blocked addresses | the Security page's list and the database and SSH state, as of the last 2 minutes |
| log rotation, big logs | log files over 100 MB and what rotates them, old rotated logs |
| network, connections, ports | connection counts by state and remote address, listening ports |
| security, SSH, firewall, updates, certificates | the security part of the scan |
| "find issues", "full scan", "health check" | the whole scan, which also refreshes the server's findings |

**Corrections are remembered.** Tell it *"203.0.113.40 is our office"* or *"this server is only for tests"* and it keeps
that for this server and uses it in later answers; the answer shows **Remembered** with **Undo**, and the list is in the
chat. Tell it *"I deleted that disk"* and it looks again (Azure, or a new check of the server) instead of repeating the
old finding. Only admins can do either.

Each answer shows the checks it ran (expand **Live check …** to see exactly what was found), the model and the time.
One server runs one scan at a time, each user can ask 20 questions in 10 minutes, and the answers count toward the
monthly token limit (a question is about 1,000 tokens). Viewers get answers from the stored numbers only.

## AI insights → Reports & questions

The **AI insights** page writes reports and answers questions using the dashboard's own numbers.

A report (scheduled or **Write analysis**) is a **decision report**, worked out by the dashboard:
- **Decisions**: the open findings that need one (critical, warnings, savings), most important first. Each has the problem,
  why, an options table (price a month, change, effort, risk, ✔ recommended), the steps and how it is checked.
- **Cost**: the period against the one before, the resources that moved it, this month's forecast and budget, savings still open.
- **Servers by hour** (Everything): busiest and quietest hours and the verdict (tight at peak, about right, larger than needed).
- **APIs** (Everything): failures by API and where they concentrate (client, endpoint, value in the URL, hour).
- **Alerts** (Everything): counts, servers unreachable at the same time, the most repeated.
- **Watch list**: the other open findings.

The local model writes only the **Summary** (3–5 lines) from the report's facts. A line with a number that is not in the
facts is dropped. Without the model, or with fewer than 2 lines kept, the dashboard writes the summary itself. A report costs
about 1,500 tokens.

- **Scheduled reports.** These are written by the local model unless you change it in Settings:
  - daily: yesterday;
  - weekly: last Monday to Sunday;
  - monthly: the last calendar month.

  They are written after the hour set in Settings (UTC), once that night's server checks have run (at most 3 hours later). A failed report is tried again up to 3 times, 30 minutes apart.
- **On demand.** Choose a period and **Write analysis**, or type a question and **Ask**. **See the data the model gets** shows exactly what will be sent (for an analysis, the facts of its summary). Each report keeps it under **Data sent**.
- **A question** is answered like the Ask AI pane: only what it asks, with the same safety rules, not as a full report. A question about cost (Azure, bill, VMs, savings, budget …) gets only the Azure data, even with **Everything** chosen, so server disks or alerts do not end up in a cost answer.
- Reports and questions count toward the monthly token limit (Settings), like the rest of AI insights.
- Reports can be downloaded as Markdown (`.md`).

### Local model (for example qwen3-vl:8b on Ollama behind a reverse proxy)

In `.env`, then restart the dashboard (`pm2 restart server-monitor`):

```
AI_LOCAL_URL=https://llm.example.com    # the proxy's address; Ollama: without /api
AI_LOCAL_API=ollama                     # or openai for an OpenAI-compatible server (/v1/chat/completions)
AI_LOCAL_MODEL=qwen3-vl:8b
AI_LOCAL_TOKEN=                         # only if the proxy requires a bearer token
```

**A proxy with a single endpoint.** Some proxies take Ollama's *generate* body on one URL (`{"model": "...", "prompt": "...", "stream": false}`, answer in `"response"`). For these, use `AI_LOCAL_API=generate` and set `AI_LOCAL_URL` to that full URL (for example `https://proxy.example.com/agent-api`). It is used exactly as written. The model list then shows only `AI_LOCAL_MODEL`.

Otherwise, the proxy must forward `POST /api/chat` and `GET /api/tags` (Ollama), or `POST /v1/chat/completions` and `GET /v1/models` (OpenAI-compatible). It must allow long requests: an 8B model can take a few minutes for a monthly report. Set the proxy's read timeout to at least 900 s (`AI_LOCAL_TIMEOUT_S`). For Apache, use `ProxyTimeout 900`. For nginx, use `proxy_read_timeout 900s`.

The dashboard asks for a 32k context (`AI_LOCAL_CTX`) and turns off the model's thinking pass for a direct answer. Any `<think>` text is removed.

### Claude

Turned off for now: the page, the reports and the server insights use the local model only.
