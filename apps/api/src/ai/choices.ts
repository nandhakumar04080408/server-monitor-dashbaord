// What the admins chose, learned from what they ignore. A finding about how a server is set up (one key per server, e.g.
// "SSH accepts passwords", "No host firewall") that is ignored on one server is a choice of the house: it is ignored on
// every server, now and on servers added later, and the model is told never to suggest it. Opened again on one server:
// kept there. Opened again where it was first ignored: the choice is gone, and the others open again too.
// Findings about one thing (an API, a port, a disk: keys with ":") are ignored only where they are.
import { q, one, run, tx } from "../db/index.js";

export const learnable = (key: string) => !key.includes(":");
const nameOf = (serverId: number) => one<{ name: string }>("SELECT name FROM servers WHERE id=$1", [serverId])?.name ?? "another server";

/** The choices, newest first. */
export const choices = () => q<{ kind: string; server_id: number; title: string; by: string | null; at: number }>("SELECT kind, server_id, title, by, at FROM ai_choices ORDER BY at DESC");

/** Apply the choices to the open findings (after a run): ignored like on the server they were chosen on, unless kept here. */
export function applyChoices(serverId?: number): number {
  let n = 0;
  for (const c of choices())
    n += run(`UPDATE ai_findings SET status='ignored', learned=$2 WHERE key=$1 AND status='open' AND learned IS NULL${serverId != null ? " AND server_id=$3" : ""}`,
      serverId != null ? [c.kind, nameOf(c.server_id), serverId] : [c.kind, nameOf(c.server_id)]).changes;
  return n;
}

/** A person sets a finding's status. Returns how many other servers' findings followed. */
export function setFindingStatus(id: number, status: "open" | "done" | "ignored", by: string): { ok: boolean; others: number } {
  const f = one<{ id: number; server_id: number; key: string; title: string; learned: string | null }>("SELECT id, server_id, key, title, learned FROM ai_findings WHERE id=$1 AND status <> 'resolved'", [id]);
  if (!f) return { ok: false, others: 0 };
  let others = 0;
  tx(() => {
    if (status === "ignored") {
      run("UPDATE ai_findings SET status='ignored', learned=NULL WHERE id=$1", [id]);
      if (learnable(f.key)) {
        run(`INSERT INTO ai_choices(kind, server_id, title, by) VALUES ($1,$2,$3,$4) ON CONFLICT(kind) DO NOTHING`, [f.key, f.server_id, f.title.slice(0, 200), by]);
        others = applyChoices();
      }
    } else if (status === "open") {
      const c = one<{ server_id: number }>("SELECT server_id FROM ai_choices WHERE kind=$1", [f.key]);
      if (c && c.server_id === f.server_id) {
        // the choice itself is taken back: the servers that only followed it open again
        run("DELETE FROM ai_choices WHERE kind=$1", [f.key]);
        others = run("UPDATE ai_findings SET status='open', learned=NULL WHERE key=$1 AND status='ignored' AND learned IS NOT NULL AND learned <> 'kept'", [f.key]).changes;
        run("UPDATE ai_findings SET status='open', learned=NULL WHERE id=$1", [id]);
      } else run("UPDATE ai_findings SET status='open', learned=$2 WHERE id=$1", [id, c ? "kept" : null]);
    } else run("UPDATE ai_findings SET status='done' WHERE id=$1", [id]);
  });
  return { ok: true, others };
}

/** For the model: what the admins chose to leave as it is. Never suggest these, also not inside another fix. */
export function choicesText(): string[] {
  return choices().map((c) => `${c.title} — kept as it is on purpose (ignored on ${nameOf(c.server_id)}${c.by && c.by !== "earlier" ? ` by ${c.by}` : ""}); do not suggest changing it`);
}
/** Whether the admins chose to leave this kind of finding as it is. */
export const chosen = (kind: string) => !!one("SELECT 1 AS x FROM ai_choices WHERE kind=$1", [kind]);
