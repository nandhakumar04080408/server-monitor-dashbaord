import { q, one } from "../db/index.js";
import { ServerAgent, type ServerRow } from "./agent.js";
import { createHash } from "node:crypto";
import { Transport, type ServerAuth, type RemoteStream } from "../ssh/transport.js";
import { decrypt } from "../crypto.js";

/** Log streams share SSH connections: at most this many channels on one (sshd allows 10 by default — the rest stay free) … */
const LOG_CHANNELS_PER_CONNECTION = 8;
/** … and at most this many such connections per server. */
const LOG_CONNECTIONS_PER_SERVER = 4;
/** A shared connection with nothing open on it for this long is closed. */
const LOG_IDLE_MS = 60_000;

const authOf = (r: ServerRow): ServerAuth => ({
  host: r.host, port: r.port, username: r.username, authType: r.auth_type,
  secret: decrypt(r.secret_enc), passphrase: decrypt(r.passphrase_enc),
  sudoMode: r.sudo_mode, sudoPassword: decrypt(r.sudo_password_enc),
});
const authSig = (a: ServerAuth) => createHash("sha256").update(JSON.stringify(a)).digest("hex");

/** Owns one ServerAgent per enabled server; servers can be added / changed / removed at runtime. */
class MonitorManager {
  agents = new Map<number, ServerAgent>();
  /** the shared connections of each server's log streams (tails, log history, live log views) */
  private logPools = new Map<number, { sig: string; list: Transport[] }>();
  private sweeper: NodeJS.Timeout | null = null;

  async startAll() {
    const rows = await q<ServerRow>("SELECT * FROM servers WHERE enabled AND NOT deleting ORDER BY id");
    for (const r of rows) await this.startOne(r);
  }

  private async startOne(r: ServerRow) {
    const a = new ServerAgent(r);
    this.agents.set(r.id, a);
    await a.start();
  }

  /** Call after insert / update of a server row. */
  async reload(serverId: number) {
    await this.remove(serverId);
    const r = await one<ServerRow>("SELECT * FROM servers WHERE id=$1", [serverId]);
    // address or credentials changed: the log streams on the old connections end (on the server too) and start again on new ones
    const pool = this.logPools.get(serverId);
    let sig: string | null = null;
    try { sig = r ? authSig(authOf(r)) : null; } catch { /* undecryptable */ }
    if (pool && pool.sig !== sig) this.closeLogPool(serverId);
    if (r && r.enabled) await this.startOne(r);
  }

  async remove(serverId: number) {
    const a = this.agents.get(serverId);
    if (a) { await a.stop(); this.agents.delete(serverId); }
  }

  get(serverId: number) { return this.agents.get(serverId); }

  /** Transport for other features (log tailing). Uses its own connection so probe restarts never interrupt it. */
  async transportFor(serverId: number): Promise<Transport | null> {
    const r = await one<ServerRow>("SELECT * FROM servers WHERE id=$1", [serverId]);
    if (!r) return null;
    try { return new Transport(authOf(r)); }
    catch { return null; }   // undecryptable credentials — the agent already reports this on the server page
  }

  /**
   * Start a long-running log command (tail -F, a log history read, a live log view) on a server, over a connection shared
   * with the server's other log streams — never one connection per stream. `spec` builds the command for that connection
   * (sudo setting). Resolves null when the server is gone or its credentials cannot be read.
   */
  async logStream(serverId: number, spec: (t: Transport) => { cmd: string; sudo: boolean }): Promise<RemoteStream | null> {
    const t = this.logTransport(serverId);
    if (!t) return null;
    const s = spec(t);
    return t.stream(s.cmd, { sudo: s.sudo });   // counts its channel at once: the next caller sees it taken
  }

  /** The least busy shared connection with a channel free, or a new one; throws when the server's limit is reached. */
  private logTransport(serverId: number): Transport | null {
    const r = one<ServerRow>("SELECT * FROM servers WHERE id=$1 AND NOT deleting", [serverId]);
    if (!r) return null;
    let auth: ServerAuth;
    try { auth = authOf(r); } catch { return null; }
    const sig = authSig(auth);
    let pool = this.logPools.get(serverId);
    if (pool && pool.sig !== sig) { this.closeLogPool(serverId); pool = undefined; }
    if (!pool) { pool = { sig, list: [] }; this.logPools.set(serverId, pool); }
    const free = pool.list.filter((t) => t.channels < LOG_CHANNELS_PER_CONNECTION).sort((a, b) => a.channels - b.channels)[0];
    if (free) return free;
    if (pool.list.length >= LOG_CONNECTIONS_PER_SERVER)
      throw new Error(`too many log streams open on this server (${LOG_CHANNELS_PER_CONNECTION * LOG_CONNECTIONS_PER_SERVER}) — close some log views`);
    const t = new Transport(auth);
    pool.list.push(t);
    this.sweeper ??= setInterval(() => this.sweepLogPools(), 30_000);
    this.sweeper.unref?.();
    return t;
  }

  /** Close shared log connections nothing has used for LOG_IDLE_MS. */
  private sweepLogPools() {
    const now = Date.now();
    for (const [id, pool] of this.logPools) {
      pool.list = pool.list.filter((t) => {
        if (t.channels > 0 || now - t.idleSince < LOG_IDLE_MS) return true;
        t.close();
        return false;
      });
      if (!pool.list.length) this.logPools.delete(id);
    }
  }

  /** Close a server's shared log connections: everything streamed on them ends, on the server too. */
  closeLogPool(serverId: number) {
    for (const t of this.logPools.get(serverId)?.list ?? []) t.close();
    this.logPools.delete(serverId);
  }

  /** Open shared log connections and channels per server (diagnostics). */
  logPoolStatus() {
    return [...this.logPools.entries()].map(([serverId, p]) => ({ serverId, connections: p.list.length, channels: p.list.reduce((n, t) => n + t.channels, 0) }));
  }

  async stopAll() {
    for (const id of [...this.agents.keys()]) await this.remove(id);
    for (const id of [...this.logPools.keys()]) this.closeLogPool(id);
  }
}

export const manager = new MonitorManager();
