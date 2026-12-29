// Security watch: the threats seen, the settings, and the addresses that must never be blocked.
import { q, one, run, nowS, retentionHooks } from "../db/index.js";
import { isCloudflare, isInternal, ownAddress } from "../omn/rate.js";

export type ThreatKind = "ssh" | "db" | "login" | "api" | "scrape" | "probe";
export type Verdict = "malicious" | "legitimate" | "unsure";
export type ThreatState = "watch" | "suggested" | "blocked" | "cloudflare" | "ok";
export interface Threat {
  id: number; server_id: number; kind: ThreatKind; ip: string; target: string; ports: string; level: "high" | "medium"; hits: number; facts: string[];
  verdict: Verdict | null; verdict_by: string | null; verdict_why: string | null; judged_hits: number; state: ThreatState; note: string | null; first_s: number; last_s: number;
}
export const KIND_TEXT: Record<ThreatKind, string> = {
  ssh: "SSH login attack", db: "Database access", login: "Login misuse", api: "API misuse", scrape: "Scraping", probe: "Attack requests",
};

// ---------------- settings ----------------
export interface GuardSettings {
  /** block certain attackers without asking */
  auto: boolean;
  /** servers that differ from `auto` */
  servers: Record<string, boolean>;
  /** addresses and networks (a.b.c.d or a.b.c.0/24) never blocked */
  allow: string[];
}
export function guardSettings(): GuardSettings {
  const r = one<{ json: unknown }>("SELECT json FROM settings WHERE key='guard'");
  let s: any = {};
  try { s = !r ? {} : typeof r.json === "string" ? JSON.parse(r.json) : r.json; } catch { s = {}; }
  return { auto: false, servers: {}, allow: [], ...s };
}
export function saveGuardSettings(p: Partial<GuardSettings>) {
  run("INSERT INTO settings(key, json) VALUES ('guard', $1) ON CONFLICT(key) DO UPDATE SET json=excluded.json", [JSON.stringify({ ...guardSettings(), ...p })]);
}
export const autoBlocks = (serverId: number, s = guardSettings()) => s.servers[String(serverId)] ?? s.auto;

// ---------------- addresses ----------------
const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
/** One plain IPv4 or IPv6 address, nothing else: it goes into a command on a server. */
export const isIp = (ip: string) => V4.test(ip) || (/^[0-9a-f:]{3,39}$/i.test(ip) && ip.includes(":") && (ip.match(/::/g)?.length ?? 0) <= 1 && ip.split(":").length <= 8);
const num = (ip: string) => ip.split(".").reduce((a, x) => a * 256 + Number(x), 0);
export const isAllowEntry = (s: string) => { const [b, n] = s.split("/"); return n === undefined ? isIp(b) : V4.test(b) && /^\d{1,2}$/.test(n) && +n >= 8 && +n <= 32; };
/** Is the address in a list of addresses and IPv4 networks? */
export function inList(ip: string, list: string[]): boolean {
  return list.some((e) => {
    const [b, n] = e.split("/");
    if (n === undefined) return b.toLowerCase() === ip.toLowerCase();
    if (!V4.test(ip) || !V4.test(b)) return false;
    const size = 2 ** (32 - Number(n));
    return Math.floor(num(ip) / size) === Math.floor(num(b) / size);
  });
}

const KNOWN_DAYS = 30;
/** Someone logged in from this address (SSH on a server, or the dashboard = server 0). */
export function remember(serverId: number, ip: string, who: string) {
  if (!isIp(ip)) return;
  run(`INSERT INTO sec_known(server_id, ip, who, last_s) VALUES ($1,$2,$3,$4) ON CONFLICT(server_id, ip) DO UPDATE SET who=excluded.who, last_s=excluded.last_s`,
    [serverId, ip, who.slice(0, 80), nowS()]);
}

/** Why this address must not be blocked, or null. Judged on every server's logins: an admin's office is the same everywhere. */
export function protectedIp(ip: string): string | null {
  if (!isIp(ip)) return "not an IP address";
  if (isInternal(ip)) return "a private address";
  if (isCloudflare(ip)) return "a Cloudflare address: many visitors share it";
  if (ownAddress(ip)) return "one of the monitored servers";
  if (inList(ip, guardSettings().allow)) return "on the never-block list";
  const k = one<{ who: string; server_id: number }>("SELECT who, server_id FROM sec_known WHERE ip=$1 AND last_s > $2 ORDER BY last_s DESC LIMIT 1", [ip, nowS() - KNOWN_DAYS * 86400]);
  if (k) return k.server_id ? `${k.who || "someone"} logs in over SSH from it` : `${k.who || "someone"} uses this dashboard from it`;
  return null;
}

/** Requests this address got good answers to on a server's web sites in 7 days, apart from attack requests: a shared address
 *  (an office, a mobile network) carries real visitors too. */
export function normalRequests(serverId: number, ip: string, days = 7): number {
  const from = Math.floor(nowS() / 3600) * 3600 - days * 86400;
  const ok = one<{ n: number | null }>(`SELECT sum(c.ok) AS n FROM client_stats c JOIN log_sources l ON l.id=c.log_id
    WHERE c.ip=$1 AND c.hour >= $2 AND c.service_id=0 AND l.server_id=$3`, [ip, from, serverId])?.n ?? 0;
  const attackOk = one<{ n: number | null }>(`SELECT sum(a.hits) AS n FROM attack_hits a JOIN log_sources l ON l.id=a.log_id
    WHERE a.ip=$1 AND a.hour >= $2 AND a.status < 400 AND l.server_id=$3`, [ip, from, serverId])?.n ?? 0;
  return Math.max(0, ok - attackOk);
}

// ---------------- threats ----------------
export interface ThreatIn {
  serverId: number; kind: ThreatKind; ip: string; target: string; ports: number[]; level: "high" | "medium"; facts: string[];
  /** attempts: added to the row's (`add`), or the number itself */
  hits: number; add?: boolean;
}
const row = (r: any): Threat => ({ ...r, facts: (() => { try { const a = JSON.parse(String(r.facts ?? "[]")); return Array.isArray(a) ? a.map(String) : []; } catch { return []; } })() });
export const threat = (id: number): Threat | null => { const r = one("SELECT * FROM sec_threats WHERE id=$1", [id]); return r ? row(r) : null; };
export const threats = (where: string, args: unknown[] = []): Threat[] => q(`SELECT * FROM sec_threats WHERE ${where}`, args).map(row);

/** Add or update a threat. A row quiet for a day starts over (its old verdict by a rule or the model too; a user's stays). */
export function upsertThreat(t: ThreatIn): Threat {
  const now = nowS();
  const old = one<any>("SELECT id, last_s, verdict_by FROM sec_threats WHERE server_id=$1 AND kind=$2 AND target=$3 AND ip=$4", [t.serverId, t.kind, t.target, t.ip]);
  const facts = JSON.stringify(t.facts.slice(0, 12).map((f) => f.slice(0, 300)));
  if (!old) {
    run(`INSERT INTO sec_threats(server_id, kind, ip, target, ports, level, hits, facts, first_s, last_s) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)`,
      [t.serverId, t.kind, t.ip, t.target, t.ports.join(","), t.level, t.hits, facts, now]);
  } else {
    const stale = now - old.last_s > 86400, keep = !["rule", "model", null].includes(old.verdict_by);
    if (stale) run(`UPDATE sec_threats SET hits=0, first_s=$2, judged_hits=0${keep ? "" : ", verdict=NULL, verdict_by=NULL, verdict_why=NULL, state='watch', note=NULL"} WHERE id=$1`, [old.id, now]);
    run(`UPDATE sec_threats SET hits=${t.add ? "hits+$2" : "max(hits, $2)"}, level=CASE WHEN level='high' AND $6=0 THEN 'high' ELSE $3 END, facts=$4, ports=$5, last_s=$7 WHERE id=$1`,
      [old.id, t.hits, t.level, facts, t.ports.join(","), stale ? 1 : 0, now]);
  }
  return row(one("SELECT * FROM sec_threats WHERE server_id=$1 AND kind=$2 AND target=$3 AND ip=$4", [t.serverId, t.kind, t.target, t.ip]));
}
export function setVerdict(id: number, v: Verdict, by: string, why: string | null) {
  run("UPDATE sec_threats SET verdict=$2, verdict_by=$3, verdict_why=$4, judged_hits=hits WHERE id=$1", [id, v, by, why?.slice(0, 400) ?? null]);
}
export function setState(id: number, state: ThreatState, note: string | null = null) {
  run("UPDATE sec_threats SET state=$2, note=$3 WHERE id=$1", [id, state, note?.slice(0, 300) ?? null]);
}

retentionHooks.push(() => {
  const now = nowS();
  // a user's "this is ours" is kept: the dashboard must not forget it
  run("DELETE FROM sec_threats WHERE last_s < $1 AND NOT (verdict='legitimate' AND verdict_by NOT IN ('rule','model'))", [now - 30 * 86400]);
  run("DELETE FROM sec_blocks WHERE until_s < $1", [now - 90 * 86400]);
  run("DELETE FROM sec_known WHERE last_s < $1", [now - KNOWN_DAYS * 86400]);
  run("DELETE FROM ip_behaviour WHERE hour < $1", [now - 8 * 86400]);
  run("DELETE FROM retry_gaps WHERE day < $1", [now - 30 * 86400]);
});
