// A process someone stopped or removed on purpose. Its alert is still raised when it goes down; once a person has seen it
// (acknowledged or dismissed the alert, or switched Monitor off while it is down) it leaves the problems and raises nothing
// more while it stays down. A removed one also leaves the process list. When it runs again, it is monitored again by itself:
// a crash, stop or restart after that is alerted as before (agent.ts resumes it).
import { one, q } from "../db/index.js";
import { manager } from "./manager.js";
import { resolveByFingerprint } from "../alerts/engine.js";

/** Pause a process that is down until it runs again. Nothing happens to one that runs. `alerts`: also close its open
 *  stopped / failed alerts (Monitor switched off; an acknowledged alert is closed by the person already). */
export async function pauseUntilRuns(processId: number, alerts = false): Promise<boolean> {
  const live = liveStatus(processId);
  if (live === "running") return false;
  const p = one<{ id: number; server_id: number; hidden: number }>(
    `UPDATE processes SET monitored=0, paused=1, hidden = CASE WHEN COALESCE($2, status)='missing' THEN 1 ELSE hidden END
     WHERE id=$1 AND COALESCE($2, status) <> 'running' RETURNING id, server_id, hidden`, [processId, live]);
  if (!p) return false;
  manager.get(p.server_id)?.setPaused(p.id, true, !!p.hidden);
  if (alerts) for (const e of ["process_stopped", "process_failed"]) await resolveByFingerprint(`proc:${p.id}:${e}`, "not monitored while it is down");
  return true;
}

/** After a person acknowledged or dismissed alerts: the processes they were about, that are down, are paused. */
export async function pauseForAlerts(rows: { process_id?: number | null; category?: string | null }[]) {
  for (const r of rows) if (r.process_id && (r.category === "stopped" || r.category === "failed")) await pauseUntilRuns(r.process_id).catch(() => false);
}

/** The status the agent sees now (fresher than the stored row). */
function liveStatus(processId: number): string | null {
  const sid = q<{ server_id: number }>("SELECT server_id FROM processes WHERE id=$1", [processId])[0]?.server_id;
  return (sid != null && manager.get(sid)?.liveProc(processId)?.status) || null;
}
