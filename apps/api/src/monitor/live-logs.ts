import type { RemoteStream } from "../ssh/transport.js";

/** One viewer of a live log (a dashboard tab). */
export interface LiveSub { line: (l: string) => void; end: () => void; error: (msg: string) => void }

interface Shared {
  serverId: number; stream: RemoteStream | null; subs: Set<LiveSub>;
  /** the latest lines: a viewer joining later sees what the others saw */
  buf: string[]; cap: number;
  idle?: NodeJS.Timeout;
}

/** Different live logs open at once on one server (each is one command on the server, shared by all its viewers). */
const MAX_PER_SERVER = 6;
/** A log nobody views any more keeps running this long (a page reload or a tab switch reuses it). */
const GRACE_MS = 10_000;

/**
 * Live log views (PM2 / systemd / tmux logs, an API's error or app log): ONE command on the server per log, however many
 * dashboard tabs show it. It stops GRACE_MS after its last viewer leaves — on the server too (see Transport.stream).
 */
class LiveLogs {
  private shared = new Map<string, Shared>();

  /**
   * View a log. `key` names the command (same key = same output, shared); `cap`: lines kept for viewers who join later;
   * `open` starts the command (called only when no viewer has it open). Returns the unsubscribe.
   */
  subscribe(serverId: number, key: string, cap: number, open: () => Promise<RemoteStream | null>, sub: LiveSub): () => void {
    const k = `${serverId}|${key}`;
    let sh = this.shared.get(k);
    if (!sh) {
      const open_ = [...this.shared.values()].filter((x) => x.serverId === serverId).length;
      if (open_ >= MAX_PER_SERVER) {
        sub.error(`${MAX_PER_SERVER} different logs of this server are open already — close one to open another`);
        return () => undefined;
      }
      sh = { serverId, stream: null, subs: new Set(), buf: [], cap };
      this.shared.set(k, sh);
      void this.start(k, sh, open);
    }
    if (sh.idle) { clearTimeout(sh.idle); sh.idle = undefined; }
    sh.subs.add(sub);
    for (const l of sh.buf) sub.line(l);
    const s = sh;
    return () => this.leave(k, s, sub);
  }

  private async start(k: string, sh: Shared, open: () => Promise<RemoteStream | null>) {
    try {
      const stream = await open();
      if (!stream) throw new Error("Logs are not available (server not found)");
      if (this.shared.get(k) !== sh) { stream.kill(); return; }   // every viewer left while it was starting
      sh.stream = stream;
      stream.on("line", (l: string) => {
        if (l === "@@CLEAR") sh.buf = [];   // tmux: a new screen replaces the old one
        sh.buf.push(l);
        if (sh.buf.length > sh.cap * 1.25) sh.buf = sh.buf.slice(-sh.cap);
        for (const s of sh.subs) s.line(l);
      });
      stream.on("close", () => {
        if (this.shared.get(k) === sh) this.shared.delete(k);
        if (sh.idle) clearTimeout(sh.idle);
        for (const s of sh.subs) s.end();
        sh.subs.clear();
      });
    } catch (e: any) {
      if (this.shared.get(k) === sh) this.shared.delete(k);
      for (const s of sh.subs) s.error(String(e?.message ?? e));
      sh.subs.clear();
    }
  }

  private leave(k: string, sh: Shared, sub: LiveSub) {
    sh.subs.delete(sub);
    if (sh.subs.size || sh.idle) return;
    sh.idle = setTimeout(() => {
      sh.idle = undefined;
      if (sh.subs.size) return;
      if (this.shared.get(k) === sh) this.shared.delete(k);
      sh.stream?.kill();   // still starting: start() kills it when it arrives
    }, GRACE_MS);
    sh.idle.unref?.();
  }

  status() { return [...this.shared.entries()].map(([k, s]) => ({ key: k.slice(0, 200), viewers: s.subs.size, running: !!s.stream })); }
}

export const liveLogs = new LiveLogs();
