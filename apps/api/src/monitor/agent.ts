import { readFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { q, one, run, tx, nowS } from "../db/index.js";
import { decrypt } from "../crypto.js";
import { Transport, RemoteStream, shQuote } from "../ssh/transport.js";
import { parseFrame, tmuxPaneState, pm2State, svcState, type Frame } from "./frame.js";
import { hub } from "../realtime.js";
import * as alerts from "../alerts/engine.js";
import { syncServerProxies } from "../omn/auto-proxy.js";

const here = dirname(fileURLToPath(import.meta.url));
const PROBE_PATH = [join(here, "../probe/omn-probe.sh"), resolve(here, "../../../../probe/omn-probe.sh"), resolve(process.cwd(), "../../probe/omn-probe.sh")]
  .find((p) => existsSync(p))!;
const PROBE_SRC = readFileSync(PROBE_PATH, "utf8").replace(/\r\n/g, "\n");

// systemd units that are monitored by default the first time they are seen
const DEFAULT_SYSTEMD = /^(apache2|httpd|nginx|mysql|mysqld|mariadb|postgresql.*|redis.*|mongod|docker|ssh|sshd|cron|pm2-.*|omn.*|martin.*|valhalla.*|otp.*|tileserver.*|php.*-fpm)\.service$/;

export interface ServerRow {
  id: number; group_id: number | null; name: string; host: string; port: number; username: string;
  auth_type: "key" | "password" | "local"; secret_enc: string | null; passphrase_enc: string | null;
  sudo_mode: "none" | "nopasswd" | "password"; sudo_password_enc: string | null; interval_sec: number;
  monitor_pm2: boolean; monitor_tmux: boolean; monitor_systemd: boolean; enabled: boolean;
  show_network: boolean; systemd_show_all: boolean;
}

interface ProcMem {
  id: number; kind: string; key: string; display_name: string; space: string; monitored: boolean; hidden: boolean;
  /** stopped or removed on purpose: not monitored while down, monitored again once it runs (pause.ts) */
  paused?: boolean;
  status: string; raw_status?: string; restarts: number; cpu?: number; mem_mb?: number; state: any; last_capture: string | null;
  sig?: string; writtenAt?: number;
  /** how it was started: JSON {cmd, cwd, user} — the last one seen while it ran (kept when it stops / vanishes) */
  launch?: string | null;
}

const SHELLS = /^(-?(ba|z|da|k|fi)?sh|tmux|login|sudo|su)$/;
const listOf = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : typeof v === "string" && v ? [v] : []);
/** The exact command + folder a process runs with (null when it is not running / not known). */
function launchOf(o: { kind: string; space: string; state: any }, loginUser: string): string | null {
  const st = o.state ?? {};
  let cmd = "", cwd = "", user = "";
  if (o.kind === "pm2") {
    if (!st.script) return null;
    const interp = st.interpreter && st.interpreter !== "none" ? String(st.interpreter) : "";
    cmd = [interp, ...listOf(st.node_args), st.script, ...listOf(st.args)].filter(Boolean).join(" ");
    cwd = st.cwd ?? "";
    user = o.space === "sudo" ? "root" : loginUser;
  } else if (o.kind === "tmux") {
    // the program running in the pane (not the shell around it), oldest first
    const procs = [...(st.processes ?? [])].filter((p: any) => !SHELLS.test(String(p.comm ?? ""))).sort((a: any, b: any) => (b.etimes ?? 0) - (a.etimes ?? 0));
    cmd = procs[0]?.args || (st.command && !SHELLS.test(st.command) ? st.command : "");
    cwd = st.path ?? "";
    // only a shell runs in it: its folder is still worth knowing (the program last seen in it is kept, see mergeLaunch)
    if (!cmd && !cwd) return null;
    user = st.owner ?? "";
  } else if (o.kind === "systemd") {
    if (!st.execStart) return null;
    cmd = st.execStart; cwd = st.workDir ?? ""; user = "";
  } else return null;
  return JSON.stringify({ cmd: String(cmd).slice(0, 2000), cwd: String(cwd).slice(0, 500), user });
}
/** The launch to keep: a pane where only a shell runs (no command) keeps the program last seen in it. */
export function mergeLaunch(fresh: string | null, known: string | null): string | null {
  if (!fresh) return known;
  if (!known) return fresh;
  try { if (!JSON.parse(fresh).cmd && JSON.parse(known).cmd) return known; } catch { /* */ }
  return fresh;
}
interface PaneCapture { ts: number; screen: string }

// Only rows whose meaningful state changed are written; others are refreshed once a minute.
const UPSERT_PROC = `INSERT INTO processes(server_id, kind, key, display_name, space, monitored, status, raw_status, restarts, cpu, mem_mb, state, last_seen)
  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,unixepoch())
  ON CONFLICT(server_id, kind, key) DO UPDATE SET display_name=excluded.display_name, space=excluded.space, status=excluded.status,
    raw_status=excluded.raw_status, restarts=excluded.restarts, cpu=excluded.cpu, mem_mb=excluded.mem_mb, state=excluded.state, last_seen=unixepoch()
  RETURNING id, monitored`;
const PROC_REFRESH_S = 60;

// 5-minute rollups maintained incrementally (sum + count) so long-range charts never scan raw samples
const SM_ROLLUP = `INSERT INTO server_metrics_5m(server_id, ts, n, cpu_sum, cpu_max, ram_sum, disk_sum, load_sum, rx_sum, tx_sum)
  VALUES ($1,$2,1,$3,$3,$4,$5,$6,$7,$8)
  ON CONFLICT(server_id, ts) DO UPDATE SET n = n + 1, cpu_sum = cpu_sum + excluded.cpu_sum, cpu_max = max(cpu_max, excluded.cpu_max),
    ram_sum = ram_sum + excluded.ram_sum, disk_sum = disk_sum + excluded.disk_sum, load_sum = load_sum + excluded.load_sum,
    rx_sum = rx_sum + excluded.rx_sum, tx_sum = tx_sum + excluded.tx_sum`;
const PM_ROLLUP = `INSERT INTO process_metrics_5m(process_id, ts, n, cpu_sum, mem_sum, restarts) VALUES ($1,$2,1,$3,$4,$5)
  ON CONFLICT(process_id, ts) DO UPDATE SET n = n + 1, cpu_sum = cpu_sum + excluded.cpu_sum, mem_sum = mem_sum + excluded.mem_sum,
    restarts = max(restarts, excluded.restarts)`;

export interface LiveState {
  serverId: number; status: string; online: boolean; ts: number; error: string | null;
  cpu: number; ram: number; disk: number; load1: number; cores: number;
  ramUsedGb: number; ramTotalGb: number; diskUsedGb: number; diskTotalGb: number;
  netRxBps: number; netTxBps: number; uptimeS: number; os: string; probeUser: string; sudo: boolean;
  disks: { mount: string; usedGb: number; totalGb: number; pct: number }[];
  counts: Record<string, { total: number; running: number; problem: number; monitored: number }>;
  /** Why the server is "getting busy" / "needs attention": each resource over its level, with the level used. */
  reasons: { resource: "cpu" | "ram" | "disk"; value: number; level: "warning" | "critical"; threshold: number }[];
  /** Monitored processes that are stopped / failed / gone right now. */
  /** monitored processes that are down; `cmd` / `cwd` / `user`: how it was last started (to start it again, or to see it was removed on purpose) */
  problems: { id: number; kind: string; name: string; status: string; detail: string; cmd?: string; cwd?: string; user?: string }[];
  /** PM2 per space: running (N apps) / no daemon / not readable. */
  pm2: { space: string; state: "running" | "down" | "error"; apps: number; detail: string }[];
}

/** Server health levels (percent) used for the status colour: warning = getting busy, critical = needs attention. */
export const LEVELS = { warning: 85, critical: 95 };

const r1 = (n: number) => Math.round(n * 10) / 10;
const SUDO_MSG = "sudo not permitted — sudo PM2 / root tmux are not visible. Check the sudo settings of this server.";

export class ServerAgent {
  transport: Transport;
  private stream: RemoteStream | null = null;
  private lines: string[] = [];
  private procs = new Map<string, ProcMem>();
  private paneCaptures = new Map<number, PaneCapture[]>();
  private stopped = false;
  private backoff = 5000;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private watchdog: NodeJS.Timeout | null = null;
  /** which PM2 apps / tmux panes run (their ids): the proxy routes are matched to ports again only when this changes */
  private runningSig = "";
  private proxyTimers: NodeJS.Timeout[] = [];
  private lastFrameAt = 0;
  private lastStderr = "";
  private sudoFallback = false;
  private pm2Warn: string | null = null;
  /** Root PM2 daemon state from the last frame: apps it answered with, or null when unknown (no sudo / not read). */
  private rootPm2: { alive: boolean; apps: number; pids: string } | null = null;
  /** Same for the login user's PM2 daemon. */
  private userPm2: { alive: boolean; apps: number } | null = null;
  /** Running PM2 daemons by user from the last frame (every user, read from ps); null = unknown (older probe). */
  private pm2Daemons: Map<string, number> | null = null;
  /** CPU seconds of tmux processes at the previous frame (`tty|pid`), to take their current CPU from the growth. */
  private ttyCpuPrev = new Map<string, { s: number; ts: number }>();
  private pm2State: LiveState["pm2"] = [];
  private gotFrame = false;
  private argsSig = "";
  private lastNet: { ts: number; rx: number; tx: number } | null = null;
  private lastMetricStore = 0;
  private lastProcMetricStore = 0;
  private offlineSince: number | null = null;
  private busy = false;
  live: LiveState;

  private credError: string | null = null;

  constructor(public row: ServerRow) {
    let auth;
    try { auth = this.authFromRow(row); }
    catch (e: any) { this.credError = e.message; auth = { ...this.authFromRow({ ...row, secret_enc: null, passphrase_enc: null, sudo_password_enc: null }) }; }
    this.transport = new Transport(auth);
    this.live = this.emptyLive();
  }

  private emptyLive(): LiveState {
    return { serverId: this.row.id, status: "unknown", online: false, ts: 0, error: null, cpu: 0, ram: 0, disk: 0, load1: 0, cores: 0,
      ramUsedGb: 0, ramTotalGb: 0, diskUsedGb: 0, diskTotalGb: 0, netRxBps: 0, netTxBps: 0, uptimeS: 0, os: "", probeUser: "", sudo: false,
      disks: [], counts: {}, reasons: [], problems: [], pm2: [] };
  }

  private authFromRow(r: ServerRow) {
    return {
      host: r.host, port: r.port, username: r.username, authType: r.auth_type,
      secret: decrypt(r.secret_enc), passphrase: decrypt(r.passphrase_enc),
      sudoMode: r.sudo_mode, sudoPassword: decrypt(r.sudo_password_enc),
    };
  }

  get ref(): alerts.ServerRef { return { id: this.row.id, name: this.row.name, group_id: this.row.group_id }; }

  async start() {
    this.stopped = false;
    // launch is read as text (AS lj): the row mapper would turn a "launch" column into an object
    const rows = q<ProcMem & { lj: string | null }>("SELECT id, kind, key, display_name, space, monitored, hidden, paused, status, raw_status, restarts, cpu, mem_mb, state, last_capture, launch AS lj FROM processes WHERE server_id=$1", [this.row.id]);
    this.procs = new Map(rows.map(({ lj, ...p }) => [`${p.kind}|${p.key}`, { ...p, launch: lj }]));
    this.watchdog = setInterval(() => this.checkWatchdog(), 5000);
    void this.run();
  }

  async stop() {
    this.stopped = true;
    for (const t of this.proxyTimers) clearTimeout(t);
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    if (this.watchdog) clearInterval(this.watchdog);
    this.stream?.kill();
    this.stream = null;
    this.transport.close();
  }

  /** Re-launch the probe (e.g. after monitored-process list changed). */
  restartProbe() {
    this.stream?.kill();
  }

  private buildArgs(): string[] {
    const r = this.row;
    const a = ["--interval", String(Math.max(2, r.interval_sec)), "--user", r.username];
    if (!r.monitor_pm2) a.push("--no-pm2");
    if (!r.monitor_tmux) a.push("--no-tmux");
    if (!r.monitor_systemd) a.push("--no-systemd");
    const units = [...this.procs.values()].filter((p) => p.kind === "systemd" && p.monitored).map((p) => p.key);
    if (units.length) a.push("--units", units.join(","));
    const caps = [...this.procs.values()].filter((p) => p.kind === "tmux" && p.monitored && p.status !== "missing" && p.state?.socket)
      .map((p) => `${p.state.socket}|${p.state.session}:${p.state.window}.${p.state.pane}`);
    if (caps.length) a.push("--capture", caps.join(","), "--capture-every", String(Math.max(1, Math.round(30 / Math.max(2, r.interval_sec)))));
    return a;
  }

  private async run() {
    if (this.stopped) return;
    if (this.credError) return this.onDisconnect(this.credError);
    const args = this.buildArgs();
    this.argsSig = JSON.stringify(args);
    const useSudo = this.row.sudo_mode !== "none" && !this.sudoFallback;
    this.gotFrame = false;
    this.lastStderr = "";
    try {
      // Copy the probe to ~/.omn-monitor/omn-probe.sh (refreshed on every connect, ~12 KB), then stream it
      const up = await this.transport.exec(
        `mkdir -p "$HOME/.omn-monitor" && cat > "$HOME/.omn-monitor/omn-probe.sh" && chmod 700 "$HOME/.omn-monitor/omn-probe.sh" && echo "$HOME/.omn-monitor/omn-probe.sh"`,
        { stdin: PROBE_SRC, timeoutMs: 20000 });
      const probePath = up.stdout.trim().split("\n").pop();
      if (up.code !== 0 || !probePath) throw new Error(`could not copy probe: ${up.stderr.trim() || "no permission to write in home directory"}`);
      const cmd = `exec bash ${shQuote(probePath)} ${args.map(shQuote).join(" ")}`;
      const stream = await this.transport.stream(cmd, { sudo: useSudo });
      // stopped (server changed / deleted) while it started: it must not run on unseen
      if (this.stopped) { stream.kill(); return; }
      this.stream?.kill();   // never two probes on one server
      this.stream = stream;
    } catch (e: any) {
      return this.onDisconnect(e?.message ?? String(e));
    }
    this.lastFrameAt = Date.now();
    this.stream.on("line", (line: string) => {
      if (line.startsWith("@@FRAME")) this.lines = [line];
      else if (line === "@@END") {
        const f = parseFrame(this.lines);
        this.lines = [];
        if (f) void this.onFrame(f).catch((e) => console.error(`[${this.row.name}] frame error`, e));
      } else if (this.lines.length) this.lines.push(line);
    });
    this.stream.on("stderr", (s: string) => { this.lastStderr = (this.lastStderr + s).slice(-500); });
    this.stream.on("close", () => {
      this.stream = null;
      if (this.stopped) return;
      const err = this.lastStderr.trim();
      if (!this.gotFrame && useSudo && /password is required|sudo:|incorrect password|not in the sudoers/i.test(err)) {
        // sudo not available → keep monitoring without sudo (sudo PM2 / root tmux will not be visible)
        this.sudoFallback = true;
        this.live.error = SUDO_MSG;
        return void this.run();
      }
      if (this.gotFrame && !err) return void this.run();     // planned restart (args changed)
      this.onDisconnect(err || "probe exited");
    });
  }

  private onDisconnect(reason: string) {
    if (this.stopped) return;
    this.transport.close();
    if (this.offlineSince === null) this.offlineSince = Date.now();
    this.live = { ...this.live, online: false, status: "offline", error: reason };
    try { run("UPDATE servers SET status='offline', last_error=$2 WHERE id=$1", [this.row.id, reason]); } catch { /* */ }
    hub.broadcast("server:live", this.live);
    void alerts.serverOffline(this.ref, this.offlineSince, reason);
    this.reconnectTimer = setTimeout(() => void this.run(), this.backoff);
    this.backoff = Math.min(this.backoff * 2, 60000);
  }

  private checkWatchdog() {
    if (this.stopped) return;
    if (this.offlineSince !== null) { void alerts.serverOffline(this.ref, this.offlineSince, this.live.error ?? "unreachable"); return; }
    const limit = Math.max(30000, this.row.interval_sec * 4000);
    if (this.stream && Date.now() - this.lastFrameAt > limit) {
      this.lastStderr = "no data received from probe (timeout)";
      this.stream.kill();
    }
  }

  // ---------------------------------------------------------------------------
  private async onFrame(f: Frame) {
    if (this.busy) return;            // drop a frame rather than pile up if DB is slow
    this.busy = true;
    try {
      const firstFrame = !this.gotFrame;
      this.gotFrame = true;
      this.lastFrameAt = Date.now();
      this.backoff = 5000;
      if (this.offlineSince !== null) { this.offlineSince = null; await alerts.serverOffline(this.ref, null, ""); }

      const s = f.sys;
      const memT = Number(s.mem_total_kb) || 0, memA = Number(s.mem_avail_kb) || 0;
      const dT = f.disks.reduce((a, d) => a + d.total, 0), dU = f.disks.reduce((a, d) => a + d.used, 0);
      const rxB = f.net.reduce((a, n) => a + n.rx, 0), txB = f.net.reduce((a, n) => a + n.tx, 0);
      let rxBps = 0, txBps = 0;
      if (this.lastNet && f.ts > this.lastNet.ts) {
        rxBps = Math.max(0, (rxB - this.lastNet.rx) / (f.ts - this.lastNet.ts));
        txBps = Math.max(0, (txB - this.lastNet.tx) / (f.ts - this.lastNet.ts));
      }
      this.lastNet = { ts: f.ts, rx: rxB, tx: txB };
      const cpu = Number(s.cpu) || 0;
      const ram = memT ? ((memT - memA) / memT) * 100 : 0;
      const disk = dT ? (dU / dT) * 100 : 0;
      const GB = 1024 ** 3;

      await this.syncProcesses(f);
      // which process serves each proxied address: read on connect, then only after an app started, stopped or moved
      // (e.g. from a tmux pane to PM2) — the list above is read anyway, so noticing it costs nothing
      const sig = this.runningProcs();
      if (firstFrame) { this.runningSig = sig; this.syncProxies(); }
      else if (sig !== this.runningSig) { this.runningSig = sig; this.syncProxiesSoon(); }

      const counts: LiveState["counts"] = {};
      for (const p of this.procs.values()) {
        if (p.status === "missing" || p.hidden) continue;
        if (p.kind === "systemd" && !this.row.systemd_show_all && !p.monitored) continue;
        const c = (counts[p.kind] ??= { total: 0, running: 0, problem: 0, monitored: 0 });
        c.total++;
        if (p.status === "running") c.running++;
        if (p.monitored) c.monitored++;
        if (p.monitored && (p.status === "failed" || p.status === "stopped")) c.problem++;
      }
      const problemList: LiveState["problems"] = [];
      for (const p of this.procs.values()) {
        if (!p.monitored || p.hidden || !["failed", "stopped", "missing"].includes(p.status)) continue;
        if (p.kind === "systemd" && !this.row.systemd_show_all && !p.monitored) continue;
        let l: { cmd?: string; cwd?: string; user?: string } = {};
        try { l = typeof p.launch === "string" ? JSON.parse(p.launch) : (p.launch ?? {}); } catch { /* none */ }
        problemList.push({ id: p.id, kind: p.kind, name: p.display_name, status: p.status, detail: p.raw_status ?? "", cmd: l.cmd, cwd: l.cwd, user: l.user });
      }
      const reasons: LiveState["reasons"] = [];
      for (const [resource, v] of [["cpu", cpu], ["ram", ram], ["disk", disk]] as const) {
        if (v >= LEVELS.critical) reasons.push({ resource, value: r1(v), level: "critical", threshold: LEVELS.critical });
        else if (v >= LEVELS.warning) reasons.push({ resource, value: r1(v), level: "warning", threshold: LEVELS.warning });
      }
      // critical (red) only when a monitored PM2 app / tmux pane / systemd service stopped or crashed;
      // high CPU / RAM / disk is "needs inspection" (yellow) — important, not an outage
      const status = problemList.length > 0 ? "critical" : reasons.length ? "warning" : "healthy";

      this.live = {
        serverId: this.row.id, status, online: true, ts: f.ts * 1000,
        error: [this.sudoFallback ? SUDO_MSG : null, this.pm2Warn].filter(Boolean).join(" ") || null,
        cpu: r1(cpu), ram: r1(ram), disk: r1(disk), load1: Number(s.load1) || 0, cores: Number(s.cores) || 0,
        ramUsedGb: r1((memT - memA) / 1048576), ramTotalGb: r1(memT / 1048576),
        diskUsedGb: r1(dU / GB), diskTotalGb: r1(dT / GB), netRxBps: Math.round(rxBps), netTxBps: Math.round(txBps),
        uptimeS: Number(s.uptime_s) || 0, os: s.os ?? "", probeUser: s.probe_user ?? "", sudo: s.is_root === "true",
        disks: f.disks.map((d) => ({ mount: d.mount, usedGb: r1(d.used / GB), totalGb: r1(d.total / GB), pct: d.total ? r1((d.used / d.total) * 100) : 0 })),
        counts, reasons, problems: problemList, pm2: this.pm2State,
      };
      hub.broadcast("server:live", this.live);

      run("UPDATE servers SET status=$2, last_seen=unixepoch(), last_error=$3, info=$4 WHERE id=$1", [
        this.row.id, status, this.live.error,
        JSON.stringify({ hostname: f.host, os: this.live.os, kernel: s.kernel, cores: this.live.cores, probeUser: this.live.probeUser, sudo: this.live.sudo, uptimeS: this.live.uptimeS }),
      ]);

      const now = Date.now();
      if (now - this.lastMetricStore >= 10000) {
        this.lastMetricStore = now;
        // compact integers: percent ×10, load ×100, bytes/s
        const v = [Math.round(cpu * 10), Math.round(ram * 10), Math.round(disk * 10), Math.round(this.live.load1 * 100), Math.round(rxBps), Math.round(txBps)];
        tx(() => {
          run(`INSERT OR REPLACE INTO server_metrics(server_id, ts, cpu, ram, disk, load1, rx, tx) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [this.row.id, f.ts, ...v]);
          run(SM_ROLLUP, [this.row.id, f.ts - (f.ts % 300), ...v]);
        });
      }

      await alerts.evaluateServerMetrics(this.ref, {
        cpu, ram, disk, load1: this.live.load1,
        detail: {
          cpu: `(${this.live.cores} cores, load ${this.live.load1})`,
          ram: `(${this.live.ramUsedGb} of ${this.live.ramTotalGb} GB used)`,
          disk: `(${this.live.diskUsedGb} of ${this.live.diskTotalGb} GB used)`,
        },
      });

      // re-launch probe when the monitored systemd / tmux set changed
      if (JSON.stringify(this.buildArgs()) !== this.argsSig) this.restartProbe();
    } finally {
      this.busy = false;
    }
  }

  private async syncProcesses(f: Frame) {
    type Obs = { kind: string; key: string; display_name: string; space: string; monitored: boolean; status: string;
      raw_status: string; restarts: number; cpu: number; mem_mb: number; state: any };
    const obs: Obs[] = [];
    // Scopes whose full list arrived this frame: only these can mark a process as vanished.
    // PM2 is tracked per space ("pm2:user" / "pm2:sudo"): a space that could not be read (error, no sudo)
    // keeps its last known state instead of reporting every app as stopped.
    const scopesSeen = new Set<string>();
    const scopeOf = (kind: string, space: string) => (kind === "pm2" ? `pm2:${space}` : kind);
    // Process CPU is shown like the server's CPU: % of the WHOLE machine (all cores = 100). PM2, ps and systemd count
    // 100 per core (a process using 1.2 cores = 120%), so divide by the number of cores.
    const cores = Math.max(1, Number(f.sys.cores) || this.live.cores || 1);
    const share = (perCore: number) => r1(Math.max(0, perCore) / cores);
    if (f.pm2Daemons) this.pm2Daemons = new Map(f.pm2Daemons.map((d) => [d.user, d.pid]));

    if (this.row.monitor_pm2) {
      this.pm2Warn = f.pm2Errors.length ? `Could not read PM2 (${f.pm2Errors.map((e) => `${e.space}: ${e.error}`).join("; ")}) — showing last known state.` : null;
      for (const sec of f.pm2) scopesSeen.add(`pm2:${sec.space}`);
      const root = f.pm2.find((x) => x.space === "sudo");
      this.rootPm2 = root ? { alive: !root.down, apps: root.procs.length, pids: root.procs.map((p) => p.pid).join(",") } : null;
      const usr = f.pm2.find((x) => x.space === "user");
      this.userPm2 = usr ? { alive: !usr.down, apps: usr.procs.length } : null;
      this.pm2State = [
        ...f.pm2.map((x) => ({ space: x.space, state: (x.down ? "down" : "running") as "down" | "running", apps: x.procs.length,
          detail: x.down ? "PM2 installed, no daemon running" : x.procs.length ? `PM2 running · ${x.procs.length} app${x.procs.length > 1 ? "s" : ""}` : "PM2 running · no apps" })),
        ...f.pm2Errors.map((e) => ({ space: e.space, state: "error" as const, apps: 0, detail: e.error })),
      ];
      for (const sec of f.pm2) for (const p of sec.procs) {
        obs.push({
          kind: "pm2", key: `${sec.space}:${p.name}`, display_name: p.name, space: sec.space, monitored: true,
          status: pm2State(p.status), raw_status: p.status, restarts: p.restarts ?? 0,
          cpu: share(p.cpu ?? 0), mem_mb: r1((p.memory ?? 0) / 1048576), state: p,
        });
      }
    }
    if (this.row.monitor_tmux && f.tmux) {
      scopesSeen.add("tmux");
      // current CPU of each pane process from the growth of its CPU seconds (ps %cpu is the average over its whole life)
      const seen = new Set<string>();
      for (const p of f.tmux) for (const x of p.processes) {
        const k = `${p.tty}|${x.pid}`;
        seen.add(k);
        if (x.cpuS == null) { x.cpu = share(x.cpu); continue; }
        const prev = this.ttyCpuPrev.get(k);
        // first sight: ps's lifetime average until the next frame gives a real rate
        x.cpu = prev && f.ts > prev.ts && x.cpuS >= prev.s ? share(((x.cpuS - prev.s) / (f.ts - prev.ts)) * 100) : share(x.cpu);
        this.ttyCpuPrev.set(k, { s: x.cpuS, ts: f.ts });
      }
      for (const k of [...this.ttyCpuPrev.keys()]) if (!seen.has(k)) this.ttyCpuPrev.delete(k);
      for (const p of f.tmux) {
        const st = tmuxPaneState(p);
        const sock = p.socket.endsWith("/default") ? "" : `[${p.socket.split("/").pop()}]`;
        obs.push({
          kind: "tmux", key: `${p.owner}:${p.socket}:${p.session}:${p.window}.${p.pane}`,
          display_name: `${p.session}${sock} › ${p.windowName} (${p.window}.${p.pane})`,
          space: p.owner === "root" ? "sudo" : "user", monitored: true, status: st.status, raw_status: st.label, restarts: 0,
          cpu: r1(p.processes.reduce((a, x) => a + x.cpu, 0)), mem_mb: r1(p.processes.reduce((a, x) => a + x.rssKb, 0) / 1024),
          state: p,
        });
      }
    }
    if (this.row.monitor_systemd && f.services) {
      scopesSeen.add("systemd");
      for (const u of f.services) {
        if (u.load === "not-found") continue;
        const d = f.svcDetail[u.unit];
        let status = svcState(u.active, u.sub), raw = `${u.active} (${u.sub})`;
        // pm2-<user>.service only starts PM2 at boot. When PM2 was (re)started by hand, `pm2 update`d or resurrected,
        // systemd loses track (PIDFile mismatch) and shows the unit as failed/inactive although the PM2 daemon and its
        // apps run fine. The probe reads the daemon itself, so trust that: the unit is "running" when its daemon answers.
        // Which user's daemon: the unit name says it (pm2 startup creates pm2-<user>.service); every running daemon is
        // listed with its user from ps, so this works for any user, whoever the dashboard logs in as and without sudo.
        const pm2Unit = u.unit.match(/^pm2-(.+)\.service$/);
        if (pm2Unit && status !== "running") {
          const pid = this.pm2Daemons?.get(pm2Unit[1]);
          const daemon = pid != null ? { alive: true, detail: `pid ${pid}` }
            : this.pm2Daemons ? null   // daemons were listed and this user has none: PM2 really is down
            : (() => { const d = pm2Unit[1] === "root" ? this.rootPm2 : pm2Unit[1] === this.row.username ? this.userPm2 : null; return d?.alive ? { alive: true, detail: `${d.apps} apps` } : null; })();
          if (daemon) { status = "running"; raw = `PM2 of ${pm2Unit[1]} running (${daemon.detail}) — started outside systemd, unit ${u.active} (${u.sub})`; }
        }
        obs.push({
          kind: "systemd", key: u.unit, display_name: u.unit.replace(/\.service$/, ""), space: "system",
          monitored: DEFAULT_SYSTEMD.test(u.unit), status, raw_status: raw,
          // restarts -1 = not read this frame (unit not monitored yet) → keeps the last known value
          restarts: d ? d.restarts : -1, cpu: share(this.unitCpu(u.unit, d?.cpuNs ?? null, f.ts)), mem_mb: d?.memoryBytes ? r1(d.memoryBytes / 1048576) : 0,
          state: { ...u, ...(d ?? {}) },
        });
      }
    }

    // ---- one transaction per frame: upsert changed processes, captures, vanished ones, samples ----
    const now = nowS();
    const transitions: [ProcMem, ProcMem][] = [];
    const firstSeenFailed: ProcMem[] = [];
    const vanished: ProcMem[] = [];
    const seenKeys = new Set<string>();
    const sampleDue = Date.now() - this.lastProcMetricStore >= 60000;

    tx(() => {
      for (const o of obs) {
        const k = `${o.kind}|${o.key}`;
        seenKeys.add(k);
        const prev = this.procs.get(k);
        if (o.restarts < 0) { o.restarts = prev?.restarts ?? 0; if (prev?.state) o.state = { ...prev.state, ...o.state }; }
        const sig = `${o.status}|${o.raw_status}|${o.restarts}|${o.display_name}|${o.space}`;
        let id = prev?.id, monitored = prev?.monitored ?? o.monitored, writtenAt = prev?.writtenAt ?? 0;
        if (!prev || prev.sig !== sig || now - writtenAt >= PROC_REFRESH_S) {
          const r = q<{ id: number; monitored: boolean }>(UPSERT_PROC, [this.row.id, o.kind, o.key, o.display_name, o.space, o.monitored,
            o.status, o.raw_status, o.restarts, o.cpu, o.mem_mb, o.state])[0];
          id = r.id; monitored = r.monitored; writtenAt = now;
        }
        // the exact start command / folder: recorded when first seen and on every change (kept when it stops — no command then)
        // in memory once seen; processes preloaded at start-up carry no launch yet → read the stored one (no duplicate history entry)
        const known = prev && prev.launch !== undefined ? prev.launch : (one<{ lj: string | null }>("SELECT launch AS lj FROM processes WHERE id=$1", [id])?.lj ?? null);
        const launch = mergeLaunch(launchOf(o, this.row.username), known);
        if (launch && launch !== known) {
          run("UPDATE processes SET launch=$2 WHERE id=$1", [id, launch]);
          run("INSERT OR REPLACE INTO process_launches(process_id, ts, launch) VALUES ($1,$2,$3)", [id, now, launch]);
        }
        const cur: ProcMem = {
          id: id!, kind: o.kind, key: o.key, display_name: o.display_name, space: o.space, monitored, hidden: prev?.hidden ?? false, paused: prev?.paused ?? false,
          status: o.status, raw_status: o.raw_status, restarts: o.restarts, cpu: o.cpu, mem_mb: o.mem_mb, state: o.state,
          last_capture: prev?.last_capture ?? null, sig, writtenAt, launch: launch ?? known,
        };
        if (o.kind === "tmux") {
          const capKey = `${o.state.socket}|${o.state.session}:${o.state.window}.${o.state.pane}`;
          const cap = f.captures[capKey];
          if (cap !== undefined) {
            const history = this.paneCaptures.get(cur.id) ?? [];
            if (history[history.length - 1]?.ts !== f.ts) {
              history.push({ ts: f.ts, screen: cap.slice(-6000) });
              while (history.length > 31 || (history[0]?.ts ?? f.ts) < f.ts - 900) history.shift();
              this.paneCaptures.set(cur.id, history);
            }
            if (cap !== cur.last_capture) {
              cur.last_capture = cap;
              run("UPDATE processes SET last_capture=$2 WHERE id=$1", [cur.id, cap]);
            }
          }
        }
        // stopped or removed on purpose, and running again: monitored again from now on (back in the list if it was removed)
        if (cur.paused && cur.status === "running") {
          run("UPDATE processes SET monitored=1, hidden=0, paused=0 WHERE id=$1", [cur.id]);
          Object.assign(cur, { monitored: true, hidden: false, paused: false });
          console.log(`[${this.row.name}] ${cur.kind} ${cur.display_name} runs again: monitored again`);
        }
        this.procs.set(k, cur);
        if (prev) transitions.push([prev, cur]);
        else if (cur.monitored && cur.status === "failed") firstSeenFailed.push(cur);
      }

      // Processes that vanished (PM2 app deleted, tmux session killed, unit removed)
      for (const [k, p] of this.procs) {
        if (!scopesSeen.has(scopeOf(p.kind, p.space)) || seenKeys.has(k) || p.status === "missing") continue;
        vanished.push({ ...p });
        p.status = "missing"; p.sig = undefined;
        run("UPDATE processes SET status='missing', raw_status='not found', last_seen=unixepoch() WHERE id=$1", [p.id]);
      }

      if (sampleDue) {
        for (const p of this.procs.values()) {
          if (p.status === "missing" || !(p.kind === "pm2" || p.monitored)) continue;
          const v = [Math.round((p.cpu ?? 0) * 10), Math.round(p.mem_mb ?? 0), p.restarts];
          run("INSERT OR REPLACE INTO process_metrics(process_id, ts, cpu, mem_mb, restarts) VALUES ($1,$2,$3,$4,$5)", [p.id, now, ...v]);
          run(PM_ROLLUP, [p.id, now - (now % 300), ...v]);
        }
      }
    });
    if (sampleDue) this.lastProcMetricStore = Date.now();

    // ---- alerts (may read logs over SSH) run after the transaction ----
    for (const [prev, cur] of transitions) await this.detectTransition(prev, cur);
    for (const p of this.procs.values()) {
      if (p.monitored && !p.hidden && p.status === "running")
        await alerts.evaluateProcessMetrics(this.ref, { id: p.id, kind: p.kind, display_name: p.display_name, space: p.space, monitored: true }, { cpu: p.cpu ?? 0, mem_mb: p.mem_mb ?? 0 });
    }
    for (const cur of firstSeenFailed) {
      await alerts.processEvent(this.ref, { id: cur.id, kind: cur.kind, display_name: cur.display_name, space: cur.space, monitored: true },
        "process_failed", "It was already in a failed state when the monitor first saw it.", () => this.snapshot(cur));
    }
    for (const prev of vanished) {
      const what = prev.kind === "tmux" ? "The tmux session/pane was closed or killed." : prev.kind === "pm2" ? "It was removed from PM2 (pm2 delete) or PM2 itself stopped." : "The service unit no longer exists.";
      await alerts.processEvent(this.ref, prev, "process_stopped", what, () => this.snapshot(prev));
    }
  }

  /** CPU % of a systemd unit per core (100 = one full core; the caller divides by the cores) from the growth of its CPUUsageNSec. */
  private cpuPrev = new Map<string, { ns: number; ts: number; pct: number }>();
  private unitCpu(unit: string, ns: number | null, ts: number): number {
    if (ns == null) return 0;
    const prev = this.cpuPrev.get(unit);
    let pct = prev?.pct ?? 0;
    if (prev && ts > prev.ts && ns >= prev.ns) pct = Math.round(((ns - prev.ns) / ((ts - prev.ts) * 1e9)) * 1000) / 10;
    this.cpuPrev.set(unit, { ns, ts, pct });
    return pct;
  }

  /** Current in-memory values (fresher than the DB row, which is only rewritten on change). */
  liveProc(id: number) {
    for (const p of this.procs.values()) if (p.id === id) return p;
    return null;
  }

  /** The closest pane screens before and after a request, retained in memory for up to 15 minutes. */
  tmuxScreensAt(processId: number, tsMs: number): PaneCapture[] {
    const target = Math.floor(tsMs / 1000), history = this.paneCaptures.get(processId) ?? [];
    const before = [...history].reverse().find((x) => x.ts <= target && target - x.ts <= 90);
    const after = history.find((x) => x.ts >= target && x.ts - target <= 90);
    return [before, after].filter((x, i, a): x is PaneCapture => !!x && a.indexOf(x) === i);
  }

  private async detectTransition(prev: ProcMem, cur: ProcMem) {
    const ref: alerts.ProcRef = { id: cur.id, kind: cur.kind, display_name: cur.display_name, space: cur.space, monitored: cur.monitored };
    const changed = prev.status !== cur.status;
    if (changed) hub.broadcast("process:change", { serverId: this.row.id, id: cur.id, kind: cur.kind, name: cur.display_name, from: prev.status, to: cur.status });

    if (changed && cur.status === "failed") {
      const code = cur.state?.exit_code ?? cur.state?.exitStatus ?? cur.state?.deadStatus;
      await alerts.processEvent(this.ref, ref, "process_failed",
        `It is now "${cur.kind === "tmux" ? cur.state?.deadStatus ?? "dead" : cur.state?.status ?? cur.state?.active}"${code !== undefined && code !== "" ? `, exit code ${code}` : ""}.${this.pm2UnitNote(cur)}`,
        () => this.snapshot(prev));
    } else if (changed && cur.status === "stopped") {
      await alerts.processEvent(this.ref, ref, "process_stopped",
        cur.kind === "tmux" ? "The program running in this pane finished." : `It is now "${cur.state?.status ?? cur.state?.active ?? "stopped"}".${this.pm2UnitNote(cur)}`,
        () => this.snapshot(prev));
    } else if (changed && prev.status !== "running" && cur.status === "running") {
      await alerts.processRecovered(ref, this.ref);
    } else if (changed && cur.kind === "tmux" && prev.status === "running" && cur.status === "idle") {
      await alerts.processEvent(this.ref, ref, "process_stopped",
        `The program that was running (${prev.state?.command ?? "?"}) has finished — the pane is now an idle shell.`, () => this.snapshot(prev));
    }
    if (cur.restarts > prev.restarts && prev.status !== "missing") {
      // A counter going up is not proof on its own (e.g. the first time a unit's counter is read it jumps from
      // "unknown" to its value since boot). Only alert when the process really started again.
      const ev = restartEvidence(prev, cur);
      if (ev) {
        const code = cur.state?.exit_code ?? cur.state?.exitStatus;
        await alerts.processEvent(this.ref, ref, "process_restarted",
          `Restarted (count ${prev.restarts} → ${cur.restarts}; ${ev})${code !== undefined && code !== "" ? `, last exit code ${code}` : ""}.${this.pm2UnitNote(cur)}`,
          () => this.snapshot(prev));
      }
    }
  }

  /** For systemd pm2-* units: say whether the PM2 daemon itself kept running (unit out of sync vs real PM2 crash). */
  private pm2UnitNote(p: ProcMem): string {
    const m = p.kind === "systemd" ? p.key.match(/^pm2-(.+)\.service$/) : null;
    if (!m) return "";
    const user = m[1];
    const pid = this.pm2Daemons?.get(user);
    if (pid != null) return ` The PM2 daemon of ${user} is running (pid ${pid}) — only the systemd unit changed state: PM2 was started outside systemd (by hand, pm2 update / resurrect), so the unit lost track of it. PM2 itself did not crash.`;
    if (this.pm2Daemons) return ` No PM2 daemon of ${user} is running.`;
    if (user === "root" && !this.rootPm2) return " Root PM2 daemon state unknown (no sudo).";
    const d = user === "root" ? this.rootPm2 : user === this.row.username ? this.userPm2 : null;
    return d == null ? "" : d.alive ? ` The PM2 daemon of ${user} is running (${d.apps} apps) — only the systemd unit is out of sync, PM2 itself did not crash.` : ` The PM2 daemon of ${user} is NOT running.`;
  }

  /** Evidence captured at the moment of the event: last log lines + last known resource usage. */
  async snapshot(p: ProcMem): Promise<Record<string, unknown>> {
    const base: Record<string, unknown> = { capturedAt: new Date().toISOString(), kind: p.kind, lastKnown: p.state };
    const sudo = this.row.sudo_mode !== "none" && !this.sudoFallback;
    try {
      if (p.kind === "pm2" && (p.state?.err_log || p.state?.out_log)) {
        const r = await this.transport.exec(
          `echo '=== ERROR LOG (last 120 lines) ==='; tail -n 120 ${shQuote(p.state.err_log ?? "/dev/null")} 2>&1; echo; echo '=== OUTPUT LOG (last 80 lines) ==='; tail -n 80 ${shQuote(p.state.out_log ?? "/dev/null")} 2>&1`,
          { sudo: sudo && p.space === "sudo", timeoutMs: 15000 });
        base.logs = r.stdout.slice(-60000);
      } else if (p.kind === "systemd") {
        const r = await this.transport.exec(`journalctl -u ${shQuote(p.key)} -n 150 --no-pager -o short-iso 2>&1`, { sudo, timeoutMs: 15000 });
        base.logs = r.stdout.slice(-60000);
      } else if (p.kind === "tmux") {
        base.logs = p.last_capture ? `=== Last captured screen of the pane ===\n${p.last_capture}` : "(no screen capture yet — captures are taken every ~30s for monitored panes)";
        base.processes = p.state?.processes;
      }
    } catch (e: any) {
      base.logs = `Could not read logs: ${e.message ?? e}`;
    }
    return base;
  }

  /** Command used for live log streaming of a process. */
  logCommand(p: { kind: string; key: string; space: string; state: any }): { cmd: string; sudo: boolean } | null {
    const sudo = this.row.sudo_mode !== "none" && !this.sudoFallback;
    if (p.kind === "pm2") {
      const files = [p.state?.out_log, p.state?.err_log].filter(Boolean).map((x: string) => shQuote(x)).join(" ");
      if (!files) return null;
      return { cmd: `tail -n 200 -F ${files} 2>&1`, sudo: sudo && p.space === "sudo" };
    }
    if (p.kind === "systemd") return { cmd: `journalctl -u ${shQuote(p.key)} -n 200 -f --no-pager -o short-iso 2>&1`, sudo };
    if (p.kind === "tmux" && p.state?.socket) {
      const t = `${p.state.session}:${p.state.window}.${p.state.pane}`;
      return { cmd: `while :; do echo '@@CLEAR'; tmux -S ${shQuote(p.state.socket)} capture-pane -p -J -t ${shQuote(t)} -S -200 2>&1; sleep 2; done`, sudo: sudo && p.space === "sudo" };
    }
    return null;
  }

  /** Run a one-off command on this server, with sudo when this server allows it. */
  exec(cmd: string, timeoutMs = 20000) {
    return this.transport.exec(cmd, { sudo: this.row.sudo_mode !== "none" && !this.sudoFallback, timeoutMs });
  }

  setMonitored(processId: number, monitored: boolean) {
    for (const p of this.procs.values()) if (p.id === processId) p.monitored = monitored;
    this.unlist(processId);
  }

  /** A process that is no longer monitored, or hidden, leaves the problems now, not at the next frame. */
  private unlist(processId: number) {
    const p = this.liveProc(processId);
    if (!p || (p.monitored && !p.hidden) || !this.live.problems.some((x) => x.id === processId)) return;
    const problems = this.live.problems.filter((x) => x.id !== processId);
    const status = !this.live.online ? this.live.status : problems.length ? "critical" : this.live.reasons.length ? "warning" : "healthy";
    this.live = { ...this.live, problems, status };
  }

  private runningProcs(): string {
    return [...this.procs.values()].filter((p) => (p.kind === "pm2" || p.kind === "tmux") && p.status === "running").map((p) => p.id).sort((a, b) => a - b).join(",");
  }
  private syncProxies() {
    if (this.stopped) return;
    void syncServerProxies(this.row.id, (cmd, ms) => this.exec(cmd, ms)).catch((e) => console.error(`[${this.row.name}] auto-proxy sync error`, e));
  }
  /** After a change: once the new app has had time to open its port (30 s), and once more for a slow one (3 min). */
  private syncProxiesSoon() {
    for (const t of this.proxyTimers) clearTimeout(t);
    this.proxyTimers = [30_000, 180_000].map((ms) => { const t = setTimeout(() => this.syncProxies(), ms); t.unref?.(); return t; });
  }

  /** Paused (pause.ts): not monitored while down; `hidden`: a removed one also leaves the list. */
  setPaused(processId: number, paused: boolean, hidden = false) {
    for (const p of this.procs.values()) if (p.id === processId) { p.paused = paused; if (paused) { p.monitored = false; p.hidden = p.hidden || hidden; } }
    this.unlist(processId);
  }

  /** Hidden processes are left out of the dashboard counts (and are never monitored while hidden). */
  setHidden(processId: number, hidden: boolean) {
    for (const p of this.procs.values()) if (p.id === processId) { p.hidden = hidden; if (hidden) p.monitored = false; }
    this.unlist(processId);
  }
}

/** Proof that a process really started again; null when only the counter moved. */
function restartEvidence(prev: ProcMem, cur: ProcMem): string | null {
  const a = prev.state ?? {}, b = cur.state ?? {};
  if (cur.kind === "pm2") {
    if (a.pid && b.pid && a.pid !== b.pid) return `PID ${a.pid} → ${b.pid}`;
    if (a.uptime && b.uptime && a.uptime !== b.uptime) return "start time changed";
    return null;
  }
  if (cur.kind === "systemd") {
    if (a.activeSince && b.activeSince && a.activeSince !== b.activeSince) return "unit start time changed";
    if (a.mainPid && b.mainPid && a.mainPid !== b.mainPid) return `main PID ${a.mainPid} → ${b.mainPid}`;
    return null;
  }
  return null;
}
