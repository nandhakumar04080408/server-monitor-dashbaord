// What is normal for each app, learned from its own requests and offered to a person to accept:
//   refresh   a 401 followed by success on the same call: the app renews its token. Up to 10 s is always taken as that; an
//             app that needs longer gets its own time (up to 60 s)
//   expected  an answer that is part of the app: the same 4xx on one endpoint, from many users, day after day
// The numbers decide what is offered; the local model says whether it reads as a feature or a fault. Accepted ones are no
// longer counted as failed calls (omn/tailer.ts). Nothing is hidden before someone accepts it.
import { q, one, run, nowS } from "../db/index.js";
import { tailers } from "../omn/tailer.js";
import { judgePattern, outside } from "../sec/judge.js";

const DAY = 86400, DAYS = 7;
export interface Pattern {
  id: number; service_id: number; service: string; server_id: number | null; kind: "refresh" | "expected"; endpoint: string; status: number; window_s: number;
  title: string; evidence: string; why: string | null; state: "suggested" | "accepted" | "rejected" | "fault"; decided_by: string | null; last_s: number;
}
export interface Candidate { service_id: number; kind: "refresh" | "expected"; endpoint: string; status: number; window_s: number; title: string; evidence: string; facts: string[]; /** certain: already handled that way */ known?: boolean }
const pct = (a: number, b: number) => `${Math.round((a / Math.max(1, b)) * 100)}%`;

/** What stands out as a steady pattern in the last 7 days. */
export function candidates(now = nowS()): Candidate[] {
  const out: Candidate[] = [], since = now - DAYS * DAY;
  for (const g of q<{ service_id: number; n: number; s10: number; s30: number; s60: number; s300: number; days: number }>(`SELECT service_id, sum(n401) AS n, sum(s10) AS s10, sum(s30) AS s30, sum(s60) AS s60, sum(s300) AS s300, count(*) AS days
      FROM retry_gaps WHERE day >= $1 GROUP BY service_id HAVING n >= 50`, [Math.floor(since / DAY) * DAY])) {
    const in60 = g.s10 + g.s30 + g.s60, later = g.s30 + g.s60;
    const evidence = `${g.n} answers 401 in ${g.days} day(s): the same client succeeded on the same call within 10 s for ${pct(g.s10, g.n)}, 10 to 30 s for ${pct(g.s30, g.n)}, 30 to 60 s for ${pct(g.s60, g.n)}, later for ${pct(g.s300, g.n)}`;
    const base = { service_id: g.service_id, kind: "refresh" as const, endpoint: "", status: 401, evidence };
    if (later >= 20 && later / g.n >= 0.15 && in60 / g.n >= 0.5) {
      const window_s = g.s60 / g.n >= 0.05 ? 60 : 30;
      out.push({ ...base, window_s, title: `The app renews its token after a 401, within ${window_s} s`, facts: [evidence, "The endpoint and client are the same before and after"] });
    } else if (g.s10 / g.n >= 0.5) out.push({ ...base, window_s: 10, title: "The app renews its token after a 401, within 10 s", facts: [], known: true });
  }
  // 401 has its own rule, 403 / 429 are refusals on purpose: never called normal
  for (const r of q<{ service_id: number; ep_id: number; endpoint: string; status: number; n: number; ips: number; days: number }>(`SELECT r.service_id, r.ep_id, e.endpoint, r.status, count(*) AS n, count(DISTINCT r.client_ip) AS ips, count(DISTINCT r.ts / ${DAY}) AS days
      FROM api_requests r JOIN api_endpoints e ON e.id = r.ep_id WHERE r.ts >= $1 AND r.status BETWEEN 400 AND 499 AND r.status NOT IN (401, 403, 429)
      GROUP BY r.service_id, r.ep_id, r.status HAVING n >= 100 AND ips >= 10 AND days >= 4`, [since])) {
    const tot = one<{ t: number; e: number }>("SELECT sum(total) AS t, sum(err_4xx) AS e FROM api_endpoint_stats WHERE service_id=$1 AND ep_id=$2 AND bucket >= $3", [r.service_id, r.ep_id, since]);
    if (!tot?.t || tot.e / tot.t < 0.02) continue;
    // one client that fails all day is a broken client, not how the app works
    const top = one<{ n: number }>("SELECT count(*) AS n FROM api_requests WHERE service_id=$1 AND ep_id=$2 AND status=$3 AND ts >= $4 GROUP BY client_ip ORDER BY n DESC LIMIT 1", [r.service_id, r.ep_id, r.status, since])?.n ?? 0;
    if (top / r.n > 0.4) continue;
    const perDay = q<{ d: number; n: number; t: number }>(`SELECT bucket / ${DAY} AS d, sum(err_4xx) AS n, sum(total) AS t FROM api_endpoint_stats WHERE service_id=$1 AND ep_id=$2 AND bucket >= $3 GROUP BY 1`, [r.service_id, r.ep_id, since])
      .filter((x) => x.t >= 20).map((x) => x.n / x.t);
    if (perDay.length < 4) continue;
    const lo = Math.min(...perDay), hi = Math.max(...perDay);
    const steady = hi <= Math.max(lo * 4, lo + 0.1);   // a jump on one day is an incident
    if (!steady) continue;
    const evidence = `${r.status} for ${pct(tot.e, tot.t)} of ${tot.t} calls in 7 days, from ${r.ips} clients on ${r.days} days; between ${pct(lo, 1)} and ${pct(hi, 1)} each day`;
    out.push({ service_id: r.service_id, kind: "expected", endpoint: r.endpoint, status: r.status, window_s: 0, title: `${r.endpoint} answers ${r.status} as part of the app`, evidence,
      facts: [`Endpoint: ${outside(r.endpoint)}`, evidence, "No single client causes more than 40% of them"] });
  }
  return out;
}

/** Look for patterns and store new ones; the model is asked once about each. */
export async function learn(now = nowS()) {
  for (const c of candidates(now)) {
    const old = one<{ id: number; state: string; window_s: number }>("SELECT id, state, window_s FROM app_patterns WHERE service_id=$1 AND kind=$2 AND endpoint=$3 AND status=$4", [c.service_id, c.kind, c.endpoint, c.status]);
    if (old) {
      // decided by a person: kept. The app now needs longer than what was accepted: offered again
      const longer = c.kind === "refresh" && !c.known && c.window_s > old.window_s && old.state === "accepted";
      if (longer) run("UPDATE app_patterns SET window_s=$2, title=$3, evidence=$4, state='suggested', decided_by=NULL, last_s=$5 WHERE id=$1", [old.id, c.window_s, c.title, c.evidence, now]);
      else run("UPDATE app_patterns SET evidence=$2, last_s=$3 WHERE id=$1", [old.id, c.evidence, now]);
      continue;
    }
    const j = c.known ? null : await judgePattern(c.facts).catch(() => null);
    run(`INSERT INTO app_patterns(service_id, kind, endpoint, status, window_s, title, evidence, why, state, decided_by, first_s, last_s) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)`,
      [c.service_id, c.kind, c.endpoint, c.status, c.window_s, c.title, c.evidence, j?.why ?? null, c.known ? "accepted" : j?.verdict === "fault" ? "fault" : "suggested", c.known ? "rule" : null, now]);
  }
  run("DELETE FROM app_patterns WHERE state IN ('suggested','fault') AND last_s < $1", [now - 14 * DAY]);
  tailers.loadPatterns();
}

export const patterns = (serviceId?: number): Pattern[] => q(`SELECT p.*, o.name AS service, o.server_id FROM app_patterns p JOIN omn_services o ON o.id=p.service_id
  WHERE NOT o.deleting${serviceId ? " AND p.service_id=$1" : ""} ORDER BY CASE p.state WHEN 'suggested' THEN 0 WHEN 'fault' THEN 1 WHEN 'accepted' THEN 2 ELSE 3 END, p.last_s DESC`, serviceId ? [serviceId] : []);

/** A person's decision. Accepted: not counted as failed from now on. */
export function decidePattern(id: number, state: "accepted" | "rejected", by: string) {
  const n = run("UPDATE app_patterns SET state=$2, decided_by=$3 WHERE id=$1", [id, state, by]).changes;
  if (n) tailers.loadPatterns();
  return n > 0;
}

/** Normal answers of an API, for the AI. */
export const behaviourText = (serviceId: number) => patterns(serviceId).filter((p) => p.state === "accepted" || p.state === "suggested")
  .map((p) => `${p.title} (${p.state === "accepted" ? "accepted as normal, not counted as failed" : "looks normal, not confirmed"}): ${p.evidence}`);

let timer: NodeJS.Timeout | null = null;
export function startBehaviour(log: (m: string) => void) {
  if (timer) return;
  const go = () => void learn().catch((e) => log(`app behaviour: ${e?.message ?? e}`));
  setTimeout(go, 10 * 60_000).unref();
  timer = setInterval(go, 6 * 3600_000);
  timer.unref();
}
