// Who may reach a database that listens on the network. A database that listens on every address is not exposed when
// the server's own configuration says who may connect: the firewall's rules for its port, the address it is bound to,
// pg_hba.conf, Redis protected mode. Those lines come from the daily scan (read-only, section DBCONF); the rules here read
// them, and the local model reads the same lines so that a setup the rules do not know is still understood. The model's
// answer is used only when it holds together: every address it names is in the lines, and it never calls a port closed
// that an active firewall opens to anyone.
import { createHash } from "node:crypto";
import { one, q, run, tx, nowS } from "../db/index.js";
import { isInternal } from "../omn/rate.js";
import { askJson, outside } from "./judge.js";
import { isAllowEntry, inList } from "./store.js";
import { dbName } from "./guard.js";
import type { ScanData } from "../ai/scan.js";

export type Reach = "anyone" | "listed" | "private" | "closed" | "unknown";
export interface DbAccess { port: number; name: string; reach: Reach; allowed: string[]; why: string; by: "config" | "model"; at: number }
const REACH: Reach[] = ["anyone", "listed", "private", "closed", "unknown"];
/** how open: a smaller number is more closed */
const OPEN: Record<Reach, number> = { closed: 0, private: 1, listed: 2, unknown: 3, anyone: 4 };

const anyAddr = (a: string) => /^(\*|0\.0\.0\.0|::|\[::\]|)$/.test(a.trim());
const anyNet = (a: string) => /^(any(where)?|all|0\.0\.0\.0\/0|::\/0|0\/0)$/i.test(a.replace(/\(v6\)/i, "").trim());
/** an address or network a rule names (IPv4 with optional /n, or a plain IPv6) */
const entry = (a: string) => { const x = a.replace(/[{},"]/g, "").trim(); return isAllowEntry(x) ? x.replace(/\/32$/, "") : null; };

export interface Rules { reach: Reach; allowed: string[]; why: string; anyoneByFirewall: boolean }

/** What the lines say, by the rules. `addr`: the address it listens on; `fw`: the scan's firewall summary. */
export function readRules(name: string, addr: string, fw: Record<string, string>, lines: { src: string; line: string }[]): Rules {
  if (!anyAddr(addr) && isInternal(addr)) return { reach: "private", allowed: [], why: `listens on ${addr}, a private address only`, anyoneByFirewall: false };
  const ufwOn = /^active/i.test(fw.ufw ?? "");
  const allow = new Set<string>(); let allowAny = false, dropAll = false, ruled = false;
  for (const { src, line } of lines) {
    if (src === "ufw") {
      const m = line.match(/^\S+(?:\s+\(v6\))?\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+IN)?\s+(.+?)\s*(?:#.*)?$/i);
      if (!m) continue;
      ruled = true;
      const from = m[2].replace(/\s+on\s+\S+$/i, "");
      if (/ALLOW|LIMIT/i.test(m[1])) { if (anyNet(from)) allowAny = true; else { const e = entry(from); if (e) allow.add(e); } }
      else if (anyNet(from)) dropAll = true;
    } else if (src === "iptables" || src === "nft" || src === "firewalld") {
      const accept = /(-j ACCEPT|\baccept\b)/i.test(line), drop = /(-j (DROP|REJECT)|\b(drop|reject)\b)/i.test(line);
      if (!accept && !drop) continue;
      ruled = true;
      const s = line.match(/-s (\S+)/)?.[1] ?? line.match(/saddr (\{[^}]*\}|\S+)/)?.[1] ?? line.match(/source address="([^"]+)"/)?.[1] ?? null;
      const srcs = s ? s.split(/[\s,]+/).map(entry).filter((x): x is string => !!x) : [];
      if (accept) { if (!s || anyNet(s)) allowAny = true; else srcs.forEach((x) => allow.add(x)); }
      else if (!s || anyNet(s)) dropAll = true;
    }
  }
  // the firewall's word for the port
  let fwReach: Reach = "unknown", fwWhy = "";
  if (allowAny) { fwReach = "anyone"; fwWhy = "the firewall lets anyone in on this port"; }
  else if (allow.size && (dropAll || ufwOn || ruled)) { fwReach = "listed"; fwWhy = `the firewall lets only ${[...allow].join(", ")} in on this port`; }
  else if (dropAll || (ufwOn && !ruled)) { fwReach = "closed"; fwWhy = ufwOn && !ruled ? "ufw is active and has no rule letting anyone in on this port" : "the firewall drops this port"; }

  // the database's own word
  let dbReach: Reach = "unknown", dbWhy = "";
  const dbAllow = new Set<string>();
  if (name === "PostgreSQL") {
    const hosts = lines.filter((l) => l.src === "pg_hba.conf").map((l) => l.line.split(/\s+/)).filter((f) => /^host/.test(f[0]) && f.length >= 4);
    if (hosts.length) {
      let any = false, priv = true;
      for (const f of hosts) {
        if (/^(samehost|samenet)$/i.test(f[3])) continue;
        if (anyNet(f[3])) { any = true; continue; }
        const e = entry(f[3]); if (e) { dbAllow.add(e); if (!isInternal(e.split("/")[0])) priv = false; }
      }
      if (any) { dbReach = "anyone"; dbWhy = "pg_hba.conf accepts any address (with its password)"; }
      else if (dbAllow.size) { dbReach = priv ? "private" : "listed"; dbWhy = `pg_hba.conf accepts only ${[...dbAllow].join(", ")}`; }
      else { dbReach = "private"; dbWhy = "pg_hba.conf accepts this server and its own network only"; }
    }
  } else if (name === "Redis") {
    const conf = lines.filter((l) => l.src === "redis.conf").map((l) => l.line);
    const prot = conf.find((l) => /^protected-mode/i.test(l)), pass = conf.some((l) => /^requirepass/i.test(l)), bind = conf.some((l) => /^bind\s/i.test(l));
    if (conf.length && !/\bno\b/i.test(prot ?? "yes") && !pass && !bind) { dbReach = "closed"; dbWhy = "Redis protected mode refuses every other address (no password, no bind set)"; }
  }

  // together: the stricter one counts (a database that refuses an address is not reached through an open firewall)
  const pick = OPEN[fwReach] <= OPEN[dbReach] ? { reach: fwReach, why: fwWhy, allowed: [...allow] } : { reach: dbReach, why: dbWhy, allowed: [...dbAllow] };
  if (pick.reach === "unknown") return { reach: lines.length ? "anyone" : "unknown", allowed: [], why: lines.length ? "nothing limits who may connect" : "the firewall and database settings could not be read", anyoneByFirewall: allowAny };
  return { ...pick, anyoneByFirewall: allowAny };
}

const SYSTEM = `You read a Linux server's configuration for a monitoring dashboard and say who can reach ONE database port from other machines.
Use only the lines given. Firewall rules (ufw, iptables, nft, firewalld) decide who gets to the port; the database's own settings
(pg_hba.conf, bind address, Redis protected-mode) decide whom it accepts. The stricter of the two counts.
Answer JSON only: {"reach":"anyone|listed|private|closed","allowed":["addresses or networks copied exactly from the lines"],"why":"one short sentence"}
- "listed": only the addresses in "allowed" (copied from the lines) can connect; the admin shares it on purpose.
- "private": only this server's own private network. "closed": nobody from outside. "anyone": any address on the internet.`;

/** The model's reading of the same lines; null when it is unavailable or does not hold together. */
async function askModel(name: string, port: number, addr: string, fw: Record<string, string>, lines: { src: string; line: string }[], rules: Rules): Promise<Omit<Rules, "anyoneByFirewall"> | null> {
  const text = lines.map((l) => `[${l.src}] ${outside(l.line, 300)}`).join("\n");
  const a = await askJson(SYSTEM, `${name} on port ${port}, listening on ${addr || "every address"}.
Firewall: ${Object.entries(fw).map(([k, v]) => `${k} ${outside(v, 40) || "?"}`).join(", ") || "none found"}.
Lines:
${text}`, 200, { use: "dbaccess" }).catch(() => null);
  if (!a || !REACH.includes(a.reach) || a.reach === "unknown") return null;
  const allowed = (Array.isArray(a.allowed) ? a.allowed : []).map((x: unknown) => entry(String(x))).filter((x: string | null): x is string => !!x).slice(0, 30);
  // every address it names is in the lines; "listed" names at least one
  if (allowed.some((x: string) => !text.includes(x.replace(/\/\d+$/, "")))) return null;
  if (a.reach === "listed" && !allowed.length) return null;
  // an active firewall that opens the port to anyone is a fact, not an opinion
  if (rules.anyoneByFirewall && OPEN[a.reach as Reach] < OPEN.anyone && rules.reach === "anyone") return null;
  return { reach: a.reach, allowed, why: outside(String(a.why ?? ""), 200) || rules.why };
}

/** After a scan: judge each database listening on the network (again only when its lines changed), and keep it. */
export async function judgeDbAccess(serverId: number, scan: ScanData) {
  const dbs = [...new Map(scan.ports.filter((p) => !p.local && p.proto.startsWith("tcp")).map((p) => [p.port, p])).values()]
    .map((p) => ({ ...p, name: dbName({ port: p.port, proc: p.proc }) })).filter((p): p is typeof p & { name: string } => !!p.name);
  const keep: number[] = [];
  for (const d of dbs) {
    keep.push(d.port);
    const lines = (scan.dbconf ?? []).filter((l) => l.key === String(d.port) || l.key === d.name).map(({ src, line }) => ({ src, line }));
    const hash = createHash("sha1").update(JSON.stringify([d.addr, scan.fw, lines])).digest("hex");
    const was = one<{ hash: string }>("SELECT hash FROM db_access WHERE server_id=$1 AND port=$2", [serverId, d.port]);
    if (was?.hash === hash) { run("UPDATE db_access SET at=$3 WHERE server_id=$1 AND port=$2", [serverId, d.port, nowS()]); continue; }
    const rules = readRules(d.name, d.addr, scan.fw, lines);
    const m = lines.length ? await askModel(d.name, d.port, d.addr, scan.fw, lines, rules) : null;
    const v = m ?? rules;
    run(`INSERT INTO db_access(server_id, port, name, reach, allowed, why, by_whom, hash, at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
      ON CONFLICT(server_id, port) DO UPDATE SET name=excluded.name, reach=excluded.reach, allowed=excluded.allowed, why=excluded.why, by_whom=excluded.by_whom, hash=excluded.hash, at=excluded.at`,
      [serverId, d.port, d.name, v.reach, JSON.stringify(v.allowed), v.why, m ? "model" : "config", hash, nowS()]);
  }
  // a database that no longer listens on the network
  tx(() => { for (const r of q<{ port: number }>("SELECT port FROM db_access WHERE server_id=$1", [serverId])) if (!keep.includes(r.port)) run("DELETE FROM db_access WHERE server_id=$1 AND port=$2", [serverId, r.port]); });
}

/** What is known of a server's databases, by port. */
export function dbAccess(serverId: number): Map<number, DbAccess> {
  return new Map(q<{ port: number; name: string; reach: Reach; allowed: string; why: string; by_whom: "config" | "model"; at: number }>(
    "SELECT port, name, reach, allowed, why, by_whom, at AS at FROM db_access WHERE server_id=$1", [serverId])
    .map((r) => { let allowed: string[] = []; try { allowed = JSON.parse(r.allowed); } catch { /* none */ } return [r.port, { port: r.port, name: r.name, reach: r.reach, allowed, why: r.why, by: r.by_whom, at: r.at }]; }));
}

/** Shared on purpose: only listed addresses, a private network, or nobody from outside. */
export const limited = (a: DbAccess | undefined) => !!a && (a.reach === "listed" || a.reach === "private" || a.reach === "closed");
/** A connection from this address to that port is what the configuration allows. */
export const allowedFrom = (a: DbAccess | undefined, ip: string) => !!a && a.reach === "listed" && inList(ip, a.allowed);
/** In words, for the pages and the model. */
export function accessText(a: DbAccess | undefined): string | null {
  if (!a || a.reach === "unknown") return null;
  return a.reach === "listed" ? `shared on purpose with ${a.allowed.slice(0, 6).join(", ")}${a.allowed.length > 6 ? ` and ${a.allowed.length - 6} more` : ""} (${a.why})`
    : a.reach === "private" ? `private network only (${a.why})` : a.reach === "closed" ? `closed to other machines (${a.why})` : `open to anyone (${a.why})`;
}

/** A server with a database on the network that was never judged (or a day ago): read just the parts needed, once a day. */
const tried = new Map<number, number>();
export async function refreshDbAccess(serverId: number, dbPorts: number[], force = false) {
  if (!force && (!dbPorts.length || (tried.get(serverId) ?? 0) > Date.now() - 86400_000)) return;
  const known = dbAccess(serverId);
  if (!force && dbPorts.every((p) => (known.get(p)?.at ?? 0) > nowS() - 86400)) return;
  tried.set(serverId, Date.now());
  const { runScanScript, parseScan } = await import("../ai/scan.js");
  const data = parseScan(await runScanScript(serverId, ["info", "ports", "fw", "dbconf"], 120));
  await judgeDbAccess(serverId, data);
}
