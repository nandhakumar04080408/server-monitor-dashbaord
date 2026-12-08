import { q, one } from "../db/index.js";
import { ServerAgent, type ServerRow } from "./agent.js";
import { Transport } from "../ssh/transport.js";
import { decrypt } from "../crypto.js";

/** Owns one ServerAgent per enabled server; servers can be added / changed / removed at runtime. */
class MonitorManager {
  agents = new Map<number, ServerAgent>();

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
    try {
      return new Transport({
        host: r.host, port: r.port, username: r.username, authType: r.auth_type,
        secret: decrypt(r.secret_enc), passphrase: decrypt(r.passphrase_enc),
        sudoMode: r.sudo_mode, sudoPassword: decrypt(r.sudo_password_enc),
      });
    } catch { return null; }   // undecryptable credentials — the agent already reports this on the server page
  }

  async stopAll() { for (const id of [...this.agents.keys()]) await this.remove(id); }
}

export const manager = new MonitorManager();
