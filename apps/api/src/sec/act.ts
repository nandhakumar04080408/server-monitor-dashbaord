// What happens with a threat once it is seen: certain ones (the rules decide) are blocked when automatic blocking is on and
// nothing speaks against it, else offered with a Block button; uncertain ones are read by the local model first, and only
// the malicious ones are shown as attacks. One alert per server and kind, kept up to date while it goes on.
import { one, q, run, nowS } from "../db/index.js";
import { raise, rulesFor, resolveByFingerprint } from "../alerts/engine.js";
import { blockIp, activeBlock } from "./block.js";
import { judgeClient } from "./judge.js";
import { autoBlocks, protectedIp, setState, setVerdict, threat, threats, upsertThreat, KIND_TEXT, type Threat, type ThreatIn, type ThreatKind } from "./store.js";

export interface ActOpts {
  /** does the server see this address itself? false: it arrives through Cloudflare, a block on the server would not touch it */
  direct?: boolean;
  /** never blocked automatically, with the reason (it may be a real person who got in, or an app of yours) */
  noAuto?: string;
  /** its own critical alert, at once */
  critical?: boolean;
}
const QUIET_S = 6 * 3600;
const OPEN = "state IN ('suggested','blocked','cloudflare')";
const byUser = (t: Threat) => t.verdict_by != null && t.verdict_by !== "rule" && t.verdict_by !== "model";

/** Take one observation through to a decision. Returns the threat as it stands afterwards. */
export async function handle(t: ThreatIn, o: ActOpts = {}): Promise<Threat> {
  let row = upsertThreat(t);
  const done = (state: Threat["state"], note: string | null = null) => { if (row.state !== state || row.note !== note) setState(row.id, state, note); return threat(row.id)!; };
  if (row.verdict === "legitimate" && byUser(row)) return done("ok");
  if (activeBlock(t.serverId, t.ip)) return done("blocked");
  const known = protectedIp(row.ip);
  if (known) return done("ok", `Not an attacker: ${known}`);

  if (row.level === "medium" && !byUser(row)) {
    // asked once, and again when it has tripled since
    if (!row.verdict || (row.verdict_by === "model" && row.hits >= row.judged_hits * 3)) {
      const j = await judgeClient({ ip: row.ip, kind: KIND_TEXT[row.kind], target: row.target, facts: row.facts }).catch(() => null);
      if (j) { setVerdict(row.id, j.verdict, "model", j.why); row = threat(row.id)!; }
    }
    if (row.verdict === "legitimate") return done("ok");
    if (row.verdict !== "malicious") return done("watch");
    // the model's word alone never blocks anyone
    const r = done(o.direct === false ? "cloudflare" : "suggested");
    await refreshAlert(t.serverId, t.kind);
    return r;
  }

  // certain by the rules, or by a person's word
  if (!byUser(row) && row.verdict_by !== "rule") { setVerdict(row.id, "malicious", "rule", row.facts[0] ?? null); row = threat(row.id)!; }
  let out: Threat;
  if (o.direct === false) out = done("cloudflare");
  else if (o.noAuto) out = done("suggested", o.noAuto);
  else if (autoBlocks(t.serverId)) {
    // the server refused a block a moment ago (no sudo, no firewall tool): not asked again every two minutes
    const failed = one<{ error: string }>("SELECT error FROM sec_blocks WHERE server_id=$1 AND error IS NOT NULL AND from_s > $2 ORDER BY id DESC LIMIT 1", [t.serverId, nowS() - 3600]);
    if (failed) out = done("suggested", failed.error);
    else try {
      await blockIp({ serverId: t.serverId, ip: t.ip, ports: t.ports, kind: t.kind, reason: t.facts[0] ?? KIND_TEXT[t.kind], by: "auto" });
      out = done("blocked");
    } catch (e: any) { out = done("suggested", String(e?.message ?? e)); }
  } else out = done("suggested");
  await refreshAlert(t.serverId, t.kind, o.critical ? out : undefined);
  return out;
}

const VERB: Record<ThreatKind, string> = {
  ssh: "trying to log in over SSH", db: "trying the database", login: "guessing logins", api: "misusing the API", scrape: "copying data", probe: "searching for weak spots",
};
/** Write the alert of a server and kind from what is in the list now. `urgent`: one threat that gets its own critical alert. */
export async function refreshAlert(serverId: number, kind: ThreatKind, urgent?: Threat) {
  const s = one<{ name: string; group_id: number | null }>("SELECT name, group_id FROM servers WHERE id=$1 AND NOT deleting", [serverId]);
  const rule = s && rulesFor("threat", { serverId, groupId: s.group_id })[0];
  if (!s || !rule) return;
  const snap = (l: Threat[]) => ({ threat: true, kind, ips: l.slice(0, 20).map((t) => ({ ip: t.ip, hits: t.hits, state: t.state, target: t.target })) });
  if (urgent) {
    await raise({ rule, fingerprint: `threat:now:${serverId}:${kind}:${urgent.ip}`, category: "security", severity: "critical", serverId, value: urgent.hits,
      title: `${s.name}: ${urgent.facts[0] ?? KIND_TEXT[kind]}`.slice(0, 200), message: `${urgent.target}. ${urgent.facts.slice(1).join(". ")}.`, snapshot: snap([urgent]) });
    return;
  }
  const list = threats(`server_id=$1 AND kind=$2 AND last_s > $3 AND ${OPEN} ORDER BY hits DESC`, [serverId, kind, nowS() - QUIET_S]);
  if (!list.length) return;
  const blocked = list.filter((t) => t.state === "blocked"), top = list[0], open = list.length - blocked.length;
  const title = list.length === 1
    ? blocked.length ? `${s.name}: blocked ${top.ip}, ${VERB[kind]} (${top.hits} times)` : `${s.name}: ${top.ip} is ${VERB[kind]} (${top.hits} times)`
    : `${s.name}: ${list.length} addresses ${VERB[kind]}${blocked.length ? `, ${blocked.length} blocked` : ""}`;
  const note = list.find((t) => t.state !== "blocked" && t.note)?.note;
  const message = [`${top.target}: ${top.facts[0] ?? ""}`,
    list.length > 1 ? `Most active: ${list.slice(0, 4).map((t) => `${t.ip} ×${t.hits}`).join(", ")}` : "",
    open ? `${open === list.length ? "Not" : `${open} not`} blocked${note ? ` (${note})` : ""}` : `Blocked on port ${top.ports.replace(/,/g, ", ")} for a limited time`].filter(Boolean).join(". ") + ".";
  const id = await raise({ rule, fingerprint: `threat:${serverId}:${kind}`, category: "security", severity: rule.severity, serverId, value: list.length, title, message, snapshot: snap(list) });
  run("UPDATE alerts SET title=$2, snapshot=$3 WHERE id=$1 AND title<>$2", [id, title, JSON.stringify(snap(list))]);
}

const stillOn = (serverId: number, kind: string, since: number) =>
  !!one(`SELECT 1 AS x FROM sec_threats WHERE server_id=$1 AND kind=$2 AND last_s > $3 AND ${OPEN} LIMIT 1`, [serverId, kind, since]);

/** Alerts whose attackers have been quiet for six hours end; a threat whose block ran out goes back to "watch". */
export async function settle(now = nowS()) {
  for (const t of q<{ id: number; server_id: number; ip: string }>("SELECT id, server_id, ip FROM sec_threats WHERE state='blocked'"))
    if (!activeBlock(t.server_id, t.ip)) setState(t.id, "watch", "The block ended");
  for (const a of q<{ fingerprint: string }>("SELECT fingerprint FROM alerts WHERE fingerprint LIKE 'threat:%' AND status IN ('open','acknowledged')")) {
    const p = a.fingerprint.split(":");
    if (p[1] !== "now") { if (!stillOn(Number(p[1]), p[2], now - QUIET_S)) await resolveByFingerprint(a.fingerprint, "quiet for six hours"); }
    // a database connection that is gone for a day. (A login after guessing stays until someone has looked at it.)
    else if (p[3] === "db" && !one("SELECT 1 AS x FROM sec_threats WHERE server_id=$1 AND kind='db' AND ip=$2 AND last_s > $3", [Number(p[2]), p.slice(4).join(":"), now - 86400]))
      await resolveByFingerprint(a.fingerprint, "no longer connected");
  }
}

/** A person's word: "this is ours" ends the threat (and its alert when nothing else is left), "attack" makes it one. */
export async function decide(id: number, verdict: "legitimate" | "malicious", by: string): Promise<Threat> {
  const t = threat(id);
  if (!t) throw new Error("Not found");
  setVerdict(id, verdict, by, null);
  if (verdict === "legitimate") {
    setState(id, "ok");
    await resolveByFingerprint(`threat:now:${t.server_id}:${t.kind}:${t.ip}`, `${by}: this is ours`);
    if (!stillOn(t.server_id, t.kind, nowS() - QUIET_S)) await resolveByFingerprint(`threat:${t.server_id}:${t.kind}`, `${by}: this is ours`);
    else await refreshAlert(t.server_id, t.kind);
  } else if (t.state === "ok" || t.state === "watch") setState(id, "suggested");
  return threat(id)!;
}
