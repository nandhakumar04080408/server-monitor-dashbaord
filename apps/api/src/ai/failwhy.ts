// Why a process's APIs failed in a chosen period (server page → Failed APIs, one line list per process): what the failing
// calls have in common (a client, an endpoint, an item in the address, an hour), whether the process stopped, crashed or
// restarted then, whether calls were cut at a time limit, whether the server ran out of CPU or memory, and the reason the
// model worked out for that API's failing places. From the dashboard's own records only: nothing is read on the server.
import { q, one } from "../db/index.js";
import { pinpoint } from "./decide.js";
import { groupView } from "./causes.js";
import { tookOf, itemSentences } from "../omn/items.js";

export interface WhyLine { text: string; at?: number | null }

/** `from` / `to`: unix s. */
export function whyFailing(processId: number, from: number, to: number): WhyLine[] {
  const svcs = q<{ id: number; name: string }>("SELECT id, name FROM omn_services WHERE process_id=$1 AND NOT deleting", [processId]);
  const p = one<{ name: string; status: string; server_id: number }>("SELECT display_name AS name, status, server_id FROM processes WHERE id=$1", [processId]);
  if (!p) return [];
  const out: WhyLine[] = [], say = (text: string, at: number | null = null) => out.push({ text, at: at && at * 1000 });

  // the reason worked out for its failing places (causes.ts / why.ts), when there is one
  for (const s of svcs) for (const g of groupView({ serviceId: s.id }).filter((x) => x.cause && x.state !== "ignored" && x.state !== "back").slice(0, 2))
    say(`${g.address} (${g.status}): ${g.cause!.likely ? "most likely " : ""}${g.cause!.text}`);

  // what the failing calls have in common
  let e5 = 0;
  for (const s of svcs) {
    const pp = pinpoint(s.id, from, 3, to);
    if (!pp) continue;
    e5 += Number(/5xx (\d+)/.exec(pp.why[0])?.[1] ?? 0);
    for (const w of pp.why.slice(1)) say(svcs.length > 1 ? `${s.name}: ${w}` : w);
    const ms = q<{ ms: number }>("SELECT duration_ms AS ms FROM api_requests WHERE service_id=$1 AND ts >= $2 AND ts < $3 AND status >= 400 AND NOT retried AND duration_ms IS NOT NULL LIMIT 3000", [s.id, from, to]).map((r) => r.ms);
    const ok = q<{ ms: number }>("SELECT duration_ms AS ms FROM api_requests WHERE service_id=$1 AND ts >= $2 AND ts < $3 AND status < 400 AND duration_ms IS NOT NULL LIMIT 3000", [s.id, from, to]).map((r) => r.ms);
    const took = tookOf(ms, ok);
    if (took && (took.atLimit >= Math.max(3, took.n / 2) || took.avgMs >= 5000)) for (const t of itemSentences({ slots: [], repeats: [], took })) say(t);
  }

  // the process itself in that period: restarts, stops and crashes the dashboard saw
  const r = one<{ a: number | null; b: number | null }>("SELECT min(restarts) AS a, max(restarts) AS b FROM process_metrics WHERE process_id=$1 AND ts BETWEEN $2 AND $3", [processId, from, to]);
  if (r?.a != null && r.b != null && r.b > r.a) say(`${p.name} restarted ${r.b - r.a} time${r.b - r.a > 1 ? "s" : ""} in this period`);
  for (const a of q<{ title: string; at: number }>("SELECT title, created_at AS at FROM alerts WHERE fingerprint LIKE $1 AND created_at BETWEEN $2 AND $3 ORDER BY created_at LIMIT 5", [`proc:${processId}:%`, from, to]))
    say(a.title, a.at);
  if (e5 && p.status !== "running") say(`${p.name} is ${p.status} now`);

  // the server: out of CPU or memory, or a full disk, then
  const m = one<{ cpu: number | null; ram: number | null; disk: number | null }>("SELECT max(cpu_max)/10.0 AS cpu, max(ram_sum*1.0/n)/10 AS ram, max(disk_sum*1.0/n)/10 AS disk FROM server_metrics_5m WHERE server_id=$1 AND ts BETWEEN $2 AND $3 AND n > 0", [p.server_id, from, to]);
  const high = [m?.cpu != null && m.cpu >= 90 ? `CPU ${Math.round(m.cpu)}%` : "", m?.ram != null && m.ram >= 90 ? `memory ${Math.round(m.ram)}%` : "", m?.disk != null && m.disk >= 95 ? `disk ${Math.round(m.disk)}%` : ""].filter(Boolean);
  if (high.length) say(`The server reached ${high.join(", ")} in this period`);
  return out.slice(0, 8);
}
