// AI insights → Security, for what is attacked: web requests, SSH, databases. Each suggestion is worked out from this
// server's own numbers: how busy its real visitors are, which requests they never send, and where the traffic comes from.
import { q, one } from "../db/index.js";
import { attackExpression, attackView, scriptExt, KIND_LABEL, type AttackKind } from "../omn/attacks.js";
import { isCloudflare, isInternal, niceLimit } from "../omn/rate.js";
import { where, type Detail, type Hosting, type Option } from "../ai/decide.js";
import type { Finding } from "../ai/insights.js";
import type { ScanData } from "../ai/scan.js";
import { guardState } from "./guard.js";
import { autoBlocks } from "./store.js";
import { accessText } from "./dbaccess.js";

type Fact = (text: string) => string;
type Find = (f: Omit<Finding, "facts"> & { facts?: string[] }) => void;
const DAY = 86400;
const at = (s: number[], p: number) => (s.length ? s[Math.min(s.length - 1, Math.floor((s.length - 1) * p))] : 0);

/** How this server's web traffic arrives: "direct", "cloudflare", "both" or null (not seen yet). */
export function arrival(serverId: number): "direct" | "cloudflare" | "both" | null {
  const w = guardState(serverId)?.web;
  if (!w || w.cloudflare + w.direct < 20) return null;
  const cf = w.cloudflare / (w.cloudflare + w.direct);
  return cf >= 0.8 ? "cloudflare" : cf <= 0.2 ? "direct" : "both";
}

/** The attack requests of 7 days on a server's logs, apart from what its real visitors do. */
export function webAttackFinding(serverId: number, fact: Fact, find: Find, via = arrival(serverId), auto = autoBlocks(serverId)) {
  const from = Math.floor(Date.now() / 3600000) * 3600 - 7 * DAY;
  const rows = q<{ ip: string; path: string; status: number; kind: AttackKind; hits: number; hour: number }>(
    "SELECT a.ip, a.path, a.status, a.kind, a.hits, a.hour FROM attack_hits a JOIN log_sources l ON l.id=a.log_id WHERE l.server_id=$1 AND a.hour >= $2", [serverId, from]);
  if (!rows.length) return;
  // every client's good answers, so an attacker is told apart from an office with one infected laptop
  const okBy = new Map(q<{ ip: string; ok: number }>(`SELECT c.ip, sum(c.ok) AS ok FROM client_stats c JOIN log_sources l ON l.id=c.log_id
    WHERE l.server_id=$1 AND c.service_id=0 AND c.hour >= $2 AND c.ip IN (SELECT a.ip FROM attack_hits a JOIN log_sources x ON x.id=a.log_id WHERE x.server_id=$1 AND a.hour >= $2) GROUP BY c.ip`, [serverId, from]).map((r) => [r.ip, r.ok]));
  type A = { hits: number; ok: number; kinds: Set<AttackKind>; hours: Map<number, number> };
  const ips = new Map<string, A>(), kinds = new Map<AttackKind, number>(), exts = new Set<string>();
  for (const r of rows) {
    const a = ips.get(r.ip) ?? ips.set(r.ip, { hits: 0, ok: 0, kinds: new Set(), hours: new Map() }).get(r.ip)!;
    a.hits += r.hits; a.kinds.add(r.kind); a.hours.set(r.hour, (a.hours.get(r.hour) ?? 0) + r.hits);
    if (r.status < 400) a.ok += r.hits;
    kinds.set(r.kind, (kinds.get(r.kind) ?? 0) + r.hits);
    if (r.kind === "script") { const e = scriptExt(r.path); if (e) exts.add(e); }
  }
  const mixed = [...ips].filter(([ip, a]) => isCloudflare(ip) || isInternal(ip) || (okBy.get(ip) ?? 0) - a.ok >= 50), shared = new Set(mixed.map(([ip]) => ip));
  const only = [...ips].filter(([ip]) => !shared.has(ip));
  const busiest = only.map(([ip, a]) => ({ ip, n: Math.max(...a.hours.values()) })).sort((a, b) => b.n - a.n)[0];
  const total = rows.reduce((a, r) => a + r.hits, 0);
  const exposed = attackView(from, Math.floor(Date.now() / 1000) + 3600, serverId).ok.filter((o) => !o.defaultPage);
  const kindText = [...kinds].sort((a, b) => b[1] - a[1]).map(([k, n]) => `${KIND_LABEL[k]} ${n}`).join(", ");
  const id = fact(`Attack requests in 7 days: ${total} from ${only.length} IPs that do nothing else${mixed.length ? ` and ${mixed.length} that also use the sites normally` : ""} (${kindText})${exposed.length ? `; answered OK: ${exposed.length}` : ""}`);
  if (!exposed.length && total < 50 && (busiest?.n ?? 0) < 20) return;

  // the real visitors: how fast the sites load for them
  const vis = q<{ m: number }>("SELECT max(r.max_10s) AS m FROM rate_ips r JOIN log_sources l ON l.id=r.log_id WHERE l.server_id=$1 AND r.hour >= $2 GROUP BY r.ip HAVING max(r.bot)=0 ORDER BY m", [serverId, from]).map((r) => r.m);
  const visitors = vis.length ? `${vis.length} real visitors: 99% stay under ${Math.max(1, at(vis, 0.99))} requests in 10 s, the busiest reached ${vis[vis.length - 1]} (map tiles). None of that is limited here` : "";
  // a kind of request that real visitors' addresses sent too is left out of the rule
  const keep = new Set([...kinds.keys()].filter((k) => !mixed.some(([, a]) => a.kinds.has(k) && k !== "secrets" && k !== "traversal")));
  const dropped = [...kinds.keys()].filter((k) => !keep.has(k));
  const expr = attackExpression(keep, keep.has("script") ? [...exts].sort() : []);
  const most = Math.max(0, ...mixed.map(([, a]) => Math.max(...a.hours.values())));   // the most such requests a shared address sent in an hour
  const limit = niceLimit(most, 10);
  const stopped = only.filter(([, a]) => Math.max(...a.hours.values()) > limit).length;

  const rule: Option = { option: `Cloudflare rate rule on these requests only: ${limit} a minute per IP, block 10 minutes`, effort: "low", risk: "low", pick: via === "cloudflare",
    note: `would have stopped ${stopped} of ${only.length} attackers; tiles and API calls are not counted by it` };
  const block: Option = { option: auto ? "Automatic blocking is on: the dashboard blocks them on this server" : "Let the dashboard block them on this server (Security page)", effort: "low", risk: "low", pick: via !== "cloudflare",
    note: "only an IP that sends attack requests and nothing else; 1 hour, longer when it comes back" };
  const options = via === "cloudflare" ? [rule] : via === "direct" ? [block] : [block, ...(expr ? [rule] : [])];
  const ruleSteps = expr ? [
    `Cloudflare → the domain → Security → WAF → Rate limiting rules → Create rule. Expression:\n${expr}`,
    `Same IP, ${limit} requests in 1 minute (the Free plan counts 10 seconds only: use ${Math.max(5, Math.ceil(limit / 2))}). Action: block for 10 minutes (or the shortest offered). Deploy.`,
    "Security → Events, after a day: only attack requests should be listed."] : [];
  const steps = [
    ...(exposed.length ? [`First close what was answered: ${exposed.slice(0, 5).map((o) => `${o.site}${o.path.slice(0, 100)}`).join(", ")}. The reply is on the Web attacks page; change any password or key it showed.`] : []),
    ...(via !== "cloudflare" && !auto ? ["Security page → Need a decision: check the addresses, then Block; or switch on automatic blocking for this server."] : []),
    ...(via === "direct" ? [] : ruleSteps)];
  find({ role: "security", key: "web-attacks", severity: exposed.length ? "critical" : (busiest?.n ?? 0) >= 100 ? "warning" : "info",
    title: exposed.length ? `${exposed.length} attack request(s) answered OK` : `${only.length} IPs search this server for weak spots (${total} requests in 7 days)`,
    evidence: [exposed.length ? exposed.slice(0, 3).map((o) => `${o.site}${o.path.slice(0, 80)}`).join(", ") : "", busiest ? `busiest ${busiest.ip}: ${busiest.n} in one hour` : "", kindText].filter(Boolean).join(" · "),
    action: exposed.length ? "Close the files that were served, then stop the IPs that only attack." : via === "cloudflare" ? "Limit these requests in Cloudflare; normal use stays unlimited." : auto ? "Nothing to do: they are blocked as they come." : "Block the IPs that only attack; normal use stays unlimited.",
    facts: [id],
    detail: { why: [...(visitors ? [visitors] : []),
      `${only.length} of ${ips.size} IPs sent nothing but attack requests`,
      ...(mixed.length ? [`${mixed.length} IP(s) also use the sites normally (an office or mobile network): not blocked${dropped.length ? `, and ${dropped.map((k) => KIND_LABEL[k].toLowerCase()).join(", ")} left out of the rule because they sent those` : ""}`] : []),
      via === "cloudflare" ? "Traffic arrives through Cloudflare: a block on the server would not reach these IPs" : via === "direct" ? "Traffic arrives directly at this server" : via === "both" ? "Some sites are behind Cloudflare, others are reached directly" : ""].filter(Boolean),
      options, steps, verify: "The Web attacks page shows fewer requests per IP; visitors on the Rate limits page stay the same." } });
}

/** SSH on its standard port, with the order of steps that cannot lock anyone out. */
export function sshPortFinding(serverId: number, scan: ScanData | null, hosting: Hosting, fact: Fact, find: Find) {
  const g = guardState(serverId), s = one<{ port: number; username: string; host: string }>("SELECT port, username, host FROM servers WHERE id=$1", [serverId]);
  const ports = g?.sshPorts.length ? g.sshPorts : scan?.sshd.port ? [Number(scan.sshd.port)] : [];
  if (g) fact(`SSH on port ${ports.join(", ")}: ${g.ssh.tries} failed logins from ${g.ssh.ips} outside IPs in 24 h${g.ssh.top.length ? `; most from ${g.ssh.top.slice(0, 3).map((t) => `${t.ip} (${t.tries})`).join(", ")}` : ""}`);
  const open = scan?.ports.some((p) => p.port === 22 && !p.local) ?? true;
  if (!ports.includes(22) || !open) return;
  const tries = g?.ssh.tries ?? scan?.auth?.total ?? 0, ips = g?.ssh.ips ?? 0;
  if (!g && !tries) return;
  const used = new Set([...(scan?.ports.map((p) => p.port) ?? []), ...(g?.db.map((d) => d.port) ?? [])]);
  const port = [22022, 22122, 22222, 24022].find((p) => !used.has(p)) ?? 22822, W = where(hosting);
  const id = fact(`SSH listens on the standard port 22`);
  find({ role: "security", key: "ssh-port", severity: tries >= 300 ? "warning" : "info", title: tries ? `SSH on port 22: ${tries} failed logins in 24 h` : "SSH uses the standard port 22",
    evidence: ips ? `${ips} outside IPs tried${g?.ssh.top[0] ? `, most ${g.ssh.top[0].ip} (${g.ssh.top[0].tries}) as ${g.ssh.top[0].users.slice(0, 3).join(", ")}` : ""}` : "Bots try port 22 on every address",
    action: `Move SSH to another port (for example ${port}): bots try 22 only.`, facts: [id],
    detail: { why: ["Nearly all guessing goes to port 22; on another port it stops", "It does not replace keys-only login: do both"],
      steps: [`Open the new port first. ${W.allowOnly(port, "your office / VPN addresses")} On the server, if ufw is on: sudo ufw allow ${port}/tcp.`,
        `Keep 22 and add the new one: printf 'Port 22\\nPort ${port}\\n' | sudo tee /etc/ssh/sshd_config.d/10-port.conf (RHEL with SELinux: sudo semanage port -a -t ssh_port_t -p tcp ${port}).`,
        "Check and load it: sudo sshd -t && sudo systemctl reload ssh. Ubuntu 24.04 and newer: sudo systemctl daemon-reload && sudo systemctl restart ssh.socket. Open sessions stay.",
        `From another window: ssh -p ${port} ${s?.username ?? "user"}@<this server>. Go on only when it logs in.`,
        `Dashboard → Servers → this server → Edit → Port ${port}, and the same in deploy scripts and backups.`,
        "After a day without problems: remove the line 'Port 22' from that file, reload as above, and close 22 in the firewall."],
      verify: "The failed logins of this server drop to almost none." } as Detail });
}

/** Which databases can be reached, and who is connected from outside. */
export function dbFacts(serverId: number, fact: Fact) {
  for (const d of guardState(serverId)?.db ?? [])
    fact(`Database ${d.name} on port ${d.port}: ${d.local ? "this server only" : `listens on ${d.addr === "*" || d.addr === "::" || d.addr === "0.0.0.0" ? "every address" : d.addr}${d.access && d.access.reach !== "unknown" ? `, ${accessText({ ...d.access, port: d.port, name: d.name, at: 0 })}` : ""}`}${d.outside.length ? `; connected from an address it is not shared with: ${[...new Set(d.outside)].slice(0, 5).join(", ")}` : ""}`);
}
