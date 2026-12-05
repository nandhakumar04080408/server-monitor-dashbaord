/** Parser for frames emitted by probe/omn-probe.sh */

export interface Pm2Proc {
  name: string; pm_id: number; pid: number; status: string; restarts: number; unstable_restarts: number;
  uptime: number; created_at: number; exec_mode: string; instances: number; cpu: number; memory: number;
  out_log?: string; err_log?: string; exit_code?: number; script?: string; cwd?: string; version?: string;
  node_version?: string; autorestart?: boolean; watch?: boolean;
  args?: string[] | string; interpreter?: string; node_args?: string[] | string;
}
/** cpu: % of the whole server (all cores = 100), set by the agent; cpuS: CPU seconds used so far (null = old ps: cpu is the lifetime average) */
export interface TtyProc { pid: number; ppid: number; stat: string; cpu: number; mem: number; rssKb: number; etimes: number; comm: string; args: string; cpuS: number | null }
export interface TmuxPane {
  owner: string; socket: string; session: string; window: string; windowName: string; pane: string;
  pid: number; dead: boolean; deadStatus: string; command: string; tty: string; attached: boolean; path: string;
  processes: TtyProc[];
}
export interface SvcUnit { unit: string; load: string; active: string; sub: string; description: string }
export interface SvcDetail { unit: string; restarts: number; mainPid: number; exitStatus: number; memoryBytes: number | null; activeSince: number; cpuNs: number | null; execStart?: string; workDir?: string }
export interface Disk { mount: string; fs: string; total: number; used: number; avail: number }

export interface Frame {
  ts: number; host: string;
  sys: Record<string, string>;
  disks: Disk[];
  net: { iface: string; rx: number; tx: number }[];
  /** One entry per PM2 space the probe could answer for ("down" = no daemon running → apps really gone). */
  pm2: { space: "user" | "sudo"; procs: Pm2Proc[]; down?: boolean }[];
  /** PM2 spaces that could not be read this frame — their apps keep their last known state. */
  pm2Errors: { space: "user" | "sudo"; error: string }[];
  tmux: TmuxPane[] | null;          // null = tmux section absent
  captures: Record<string, string>;
  services: SvcUnit[] | null;
  svcDetail: Record<string, SvcDetail>;
  /** running PM2 daemons by user (null = section absent: older probe) */
  pm2Daemons: { user: string; pid: number }[] | null;
}

const num = (s: string | undefined) => { const n = Number(s); return Number.isFinite(n) ? n : 0; };

export function parseFrame(lines: string[]): Frame | null {
  const head = lines[0]?.match(/^@@FRAME (\d+) (.*)$/);
  if (!head) return null;
  const f: Frame = { ts: num(head[1]), host: head[2], sys: {}, disks: [], net: [], pm2: [], pm2Errors: [], tmux: null, captures: {}, services: null, svcDetail: {}, pm2Daemons: null };
  const ttyps: Record<string, TtyProc[]> = {};
  let sec = "", arg = "";
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("@@")) {
      const sp = line.indexOf(" ");
      sec = sp > 0 ? line.slice(0, sp) : line;
      arg = sp > 0 ? line.slice(sp + 1) : "";
      if (sec === "@@TMUX") f.tmux = [];
      if (sec === "@@SVC") f.services = [];
      if (sec === "@@TTYPS") ttyps[arg] = [];
      if (sec === "@@PM2D") f.pm2Daemons = [];
      continue;
    }
    if (line === "") continue;
    const c = line.split("\t");
    switch (sec) {
      case "@@SYS": f.sys[c[0]] = c[1] ?? ""; break;
      case "@@DISK": f.disks.push({ mount: c[0], fs: c[1], total: num(c[2]), used: num(c[3]), avail: num(c[4]) }); break;
      case "@@NET": f.net.push({ iface: c[0], rx: num(c[1]), tx: num(c[2]) }); break;
      case "@@PM2": {
        const space = arg === "sudo" ? "sudo" : "user";
        try {
          const v = JSON.parse(line);
          if (Array.isArray(v)) f.pm2.push({ space, procs: v });
          else if (v?.down) f.pm2.push({ space, procs: [], down: true });
          else f.pm2Errors.push({ space, error: String(v?.error ?? "unknown PM2 error") });
        } catch { f.pm2Errors.push({ space, error: "invalid PM2 output" }); }
        break;
      }
      case "@@TMUX":
        if (c.length >= 13) f.tmux!.push({
          owner: c[0], socket: c[1], session: c[2], window: c[3], windowName: c[4], pane: c[5], pid: num(c[6]),
          dead: c[7] === "1", deadStatus: c[8], command: c[9], tty: c[10], attached: c[11] !== "0", path: c[12], processes: [],
        });
        break;
      case "@@TTYPS":
        ttyps[arg]?.push({ pid: num(c[0]), ppid: num(c[1]), stat: c[2], cpu: num(c[3]), mem: num(c[4]), rssKb: num(c[5]), etimes: num(c[6]), comm: c[7], args: c[8] ?? "",
          cpuS: c[9] != null && /^\d+$/.test(c[9]) ? Number(c[9]) : null });
        break;
      case "@@CAPTURE":
        try { f.captures[arg] = Buffer.from(line, "base64").toString("utf8"); } catch { /* */ }
        break;
      case "@@PM2D":
        if (c[0] && c[1]) f.pm2Daemons!.push({ user: c[0], pid: num(c[1]) });
        break;
      case "@@SVC":
        if (c[0]) f.services!.push({ unit: c[0], load: c[1], active: c[2], sub: c[3], description: c[4] ?? "" });
        break;
      case "@@SVCDETAIL":
        if (c[0]) f.svcDetail[c[0]] = {
          unit: c[0], restarts: num(c[1]), mainPid: num(c[2]), exitStatus: num(c[3]),
          memoryBytes: /^\d+$/.test(c[4] ?? "") ? Number(c[4]) : null, activeSince: num(c[5]),
          // total CPU time of the unit's processes (systemd CPU accounting); "[not set]" when accounting is off
          cpuNs: /^\d+$/.test(c[6] ?? "") ? Number(c[6]) : null,
          execStart: (c[7] ?? "").trim() || undefined, workDir: (c[8] ?? "").trim() || undefined,
        };
        break;
    }
  }
  if (f.tmux) for (const p of f.tmux) p.processes = ttyps[p.tty] ?? [];
  return f;
}

const SHELLS = new Set(["bash", "sh", "zsh", "dash", "fish", "-bash", "-sh", "-zsh"]);

/** Plain-language tmux pane state — an improvement over the old SHELL_IDLE heuristic: also detects background jobs. */
export function tmuxPaneState(p: TmuxPane): { status: "running" | "idle" | "failed" | "stopped"; label: string } {
  if (p.dead) return { status: "failed", label: `Exited${p.deadStatus ? ` (code ${p.deadStatus})` : ""}` };
  const nonShell = p.processes.filter((x) => !SHELLS.has(x.comm) && x.pid !== p.pid);
  if (!SHELLS.has(p.command)) return { status: "running", label: `Running ${p.command}` };
  if (nonShell.length) return { status: "running", label: `Background job: ${nonShell.map((x) => x.comm).join(", ")}` };
  return { status: "idle", label: "Idle shell (nothing running)" };
}

export function pm2State(s: string): "running" | "stopped" | "failed" | "idle" {
  if (s === "online" || s === "launching") return "running";
  if (s === "errored") return "failed";
  if (s === "stopping" || s === "stopped") return "stopped";
  return "stopped";
}

export function svcState(active: string, sub: string): "running" | "stopped" | "failed" | "idle" {
  if (active === "failed") return "failed";
  if (active === "active" && (sub === "running" || sub === "listening")) return "running";
  if (active === "active") return "idle";   // exited oneshot etc.
  if (active === "activating" || active === "reloading") return "running";
  return "stopped";
}
