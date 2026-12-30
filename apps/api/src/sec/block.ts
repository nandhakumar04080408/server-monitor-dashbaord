// Blocking an address on a server: only the ports it attacks, only for a limited time, in a table of the dashboard's own.
//   - nftables: table "inet attack_guard" with address + port sets whose entries expire in the kernel. The server's own
//     firewall rules (ufw, firewalld, iptables, Docker) are not read, changed or reloaded; no program is restarted.
//   - without nft: an iptables chain ATTACK_GUARD whose rules carry their own end time (-m time --datestop).
// A reboot clears both. Nothing is installed. (Blocks made before the rename sit in omn_guard / OMN_GUARD: unblock lifts those too.)
import { q, one, run, nowS } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { inList, isIp, protectedIp, normalRequests, threat, setState, type ThreatKind } from "./store.js";

export interface Block { id: number; server_id: number; ip: string; ports: string; kind: ThreatKind; reason: string; by_user: string; from_s: number; until_s: number; removed_s: number | null; removed_by: string | null; error: string | null }
const HOUR = 3600;
/** 1 hour, then 1 day, then 7 days for an address that comes back within 30 days */
export function blockSeconds(serverId: number, ip: string): number {
  const n = one<{ n: number }>("SELECT count(*) AS n FROM sec_blocks WHERE server_id=$1 AND ip=$2 AND error IS NULL AND from_s > $3", [serverId, ip, nowS() - 30 * 86400])?.n ?? 0;
  return [HOUR, 24 * HOUR][n] ?? 7 * 24 * HOUR;
}
const portList = (ports: number[]) => [...new Set(ports)].filter((p) => Number.isInteger(p) && p > 0 && p < 65536).slice(0, 10);

/** The command that blocks `ip` on `ports` for `seconds`. Prints "nft" or "iptables" when it worked. */
export function blockCommand(ip: string, ports: number[], seconds: number, now = nowS()): string {
  if (!isIp(ip)) throw new Error("not an IP address");
  const P = portList(ports), v6 = ip.includes(":"), set = v6 ? "b6" : "b4";
  if (!P.length) throw new Error("no port to block");
  const s = Math.max(60, Math.min(30 * 86400, Math.round(seconds)));
  const stop = new Date((now + s) * 1000).toISOString().slice(0, 19);
  const table = ["table inet attack_guard {", "  set b4 { type ipv4_addr . inet_service; flags timeout; }", "  set b6 { type ipv6_addr . inet_service; flags timeout; }",
    "  chain pre { type filter hook prerouting priority -300; policy accept; ip saddr . tcp dport @b4 drop; ip6 saddr . tcp dport @b6 drop; }", "}"].join("\\n");
  const nft = P.map((p) => `nft delete element inet attack_guard ${set} '{ ${ip} . ${p} }' 2>/dev/null; nft add element inet attack_guard ${set} '{ ${ip} . ${p} timeout ${s}s }' || exit 1`).join("\n  ");
  const ipt = v6 ? "ip6tables" : "iptables";
  return [`if command -v nft >/dev/null 2>&1; then`,
    `  nft list table inet attack_guard >/dev/null 2>&1 || printf '${table}\\n' | nft -f - || exit 1`,
    `  ${nft}`, `  echo nft`,
    `elif command -v ${ipt} >/dev/null 2>&1; then`,
    `  ${ipt} -n -L ATTACK_GUARD >/dev/null 2>&1 || ${ipt} -N ATTACK_GUARD || exit 1`,
    `  ${ipt} -C INPUT -j ATTACK_GUARD 2>/dev/null || ${ipt} -I INPUT 1 -j ATTACK_GUARD || exit 1`,
    `  ${ipt} -A ATTACK_GUARD -s ${ip} -p tcp -m multiport --dports ${P.join(",")} -m time --datestop ${stop} -j DROP || exit 1`, `  echo iptables`,
    `else echo 'no nft or iptables on this server' >&2; exit 1; fi`].join("\n");
}
/** The command that ends the blocks of `ip` on `ports`. */
export function unblockCommand(ip: string, ports: number[]): string {
  if (!isIp(ip)) throw new Error("not an IP address");
  const v6 = ip.includes(":"), set = v6 ? "b6" : "b4", ipt = v6 ? "ip6tables" : "iptables";
  return [...["attack_guard", "omn_guard"].flatMap((t) => portList(ports).map((p) => `nft delete element inet ${t} ${set} '{ ${ip} . ${p} }' 2>/dev/null`)),
    ...["ATTACK_GUARD", "OMN_GUARD"].map((c) => `${ipt} -S ${c} 2>/dev/null | grep -F -- '-s ${ip}/' | sed 's/^-A/-D/' | while read -r r; do ${ipt} $r; done`), "true"].join("\n");
}

/** The address the dashboard itself reaches a server from (as the server sees it): read once an hour per server. */
const ownFrom = new Map<number, { at: number; ips: string[] }>();
async function dashboardAddress(serverId: number): Promise<string[] | null> {
  const c = ownFrom.get(serverId);
  if (c && Date.now() - c.at < 3600_000) return c.ips;
  const agent = manager.get(serverId);
  if (!agent) return null;
  if (agent.transport.isLocal) return ["127.0.0.1"];
  const r = await agent.transport.exec('echo "${SSH_CONNECTION%% *}"', { timeoutMs: 15000 });   // without sudo: it clears the environment
  const ip = r.stdout.trim().replace(/^::ffff:/, "");
  if (!isIp(ip)) return null;
  ownFrom.set(serverId, { at: Date.now(), ips: [ip] });
  return [ip];
}

/** Why an address cannot be blocked on this server, or null. `byHand`: a person decided, so shared use is their call. */
export async function cannotBlock(serverId: number, ip: string, ports: number[], byHand = false): Promise<string | null> {
  const p = protectedIp(ip);
  if (p) return p;
  if (!manager.get(serverId)?.live.online) return "the server is offline";
  const own = await dashboardAddress(serverId).catch(() => null);
  if (!own) return "the dashboard could not read which address it connects from";
  if (inList(ip, own)) return "the dashboard itself connects from it";
  // on the web ports a shared address carries real visitors too (SSH and database blocks do not touch their requests)
  if (!byHand && ports.some((x) => x === 80 || x === 443)) {
    const n = normalRequests(serverId, ip);
    if (n >= 50) return `${n} normal requests came from it too in 7 days: real visitors may share this address`;
  }
  return null;
}

export const activeBlock = (serverId: number, ip: string) => one<Block>(
  "SELECT * FROM sec_blocks WHERE server_id=$1 AND ip=$2 AND error IS NULL AND removed_s IS NULL AND until_s > $3 ORDER BY until_s DESC LIMIT 1", [serverId, ip, nowS()]);

/** Block now. Returns the block, or throws with the reason in plain words. */
export async function blockIp(b: { serverId: number; ip: string; ports: number[]; kind: ThreatKind; reason: string; by: string; seconds?: number }): Promise<Block> {
  const why = await cannotBlock(b.serverId, b.ip, b.ports, b.by !== "auto");
  if (why) throw new Error(`Not blocked: ${why}`);
  const seconds = b.seconds ?? blockSeconds(b.serverId, b.ip), now = nowS();
  let error: string | null = null;
  try {
    const r = await manager.get(b.serverId)!.exec(blockCommand(b.ip, b.ports, seconds, now), 20000);
    if (r.code !== 0) error = /permission|not permitted|password is required|must be root/i.test(r.stderr) ? "blocking needs sudo on this server" : (r.stderr.trim().split("\n").pop() || "the server refused it").slice(0, 200);
  } catch (e: any) { error = String(e?.message ?? e).slice(0, 200); }
  run(`INSERT INTO sec_blocks(server_id, ip, ports, kind, reason, by_user, from_s, until_s, error) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [b.serverId, b.ip, portList(b.ports).join(","), b.kind, b.reason.slice(0, 400), b.by, now, now + seconds, error]);
  if (error) throw new Error(error);
  return activeBlock(b.serverId, b.ip)!;
}

export async function unblock(id: number, by: string) {
  const b = one<Block>("SELECT * FROM sec_blocks WHERE id=$1", [id]);
  if (!b) throw new Error("Block not found");
  if (b.removed_s || b.until_s <= nowS()) return;
  const agent = manager.get(b.server_id);
  if (!agent?.live.online) throw new Error("The server is offline: the block ends by itself");
  const r = await agent.exec(unblockCommand(b.ip, b.ports.split(",").map(Number)), 20000);
  if (r.code !== 0) throw new Error(r.stderr.trim().slice(0, 200) || "The server refused it");
  run("UPDATE sec_blocks SET removed_s=$3, removed_by=$4 WHERE server_id=$1 AND ip=$2 AND removed_s IS NULL AND until_s > $3", [b.server_id, b.ip, nowS(), by]);
  for (const t of q<{ id: number }>("SELECT id FROM sec_threats WHERE server_id=$1 AND ip=$2 AND state='blocked'", [b.server_id, b.ip])) setState(t.id, "watch", `Unblocked by ${by}`);
}

/** Block the address of a threat (a person's click). */
export async function blockThreat(id: number, by: string): Promise<Block> {
  const t = threat(id);
  if (!t) throw new Error("Not found");
  const b = await blockIp({ serverId: t.server_id, ip: t.ip, ports: t.ports.split(",").map(Number), kind: t.kind, reason: t.facts[0] ?? t.target, by });
  setState(t.id, "blocked");
  return b;
}
