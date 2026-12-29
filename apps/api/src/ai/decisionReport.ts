// The decision report (daily / weekly / monthly / any period): what the team should decide, worked out by the dashboard.
//
//   ## Summary          3–5 bullets written by the local model from the conclusions only (numbers it did not get are dropped;
//                       when the model is not there, the dashboard writes them)
//   ## Decisions        the open findings that need a decision: problem, why (the numbers), options with ₹/month, effort and
//                       risk, the recommended one, steps in a safe order, how it is checked afterwards
//   ## Cost             the period against the previous one, what moved it, the month's forecast, savings open now
//   ## Servers by hour  busiest and quietest hours, and the verdict: tight at peak / about right / larger than needed
//   ## APIs             failures pinned to a client, an endpoint, a value in the URL, an hour
//   ## Alerts           counts, servers unreachable at the same time (the dashboard's own connection), the most repeated
//   ## Watch list       the rest of the open findings
import { q, one } from "../db/index.js";
import { monthTotals, getBudget } from "../cloud/budget.js";
import { azureMissing } from "../cloud/azure.js";
import { alertBursts, pinpoint, fmtMoney, type Detail, type Option } from "./decide.js";
import { parseDetail } from "./insights.js";

const DAY_MS = 86400000;
const ms = (d: string) => Date.parse(`${d}T00:00:00Z`);
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
const r0 = (v: number) => Math.round(v);
const r1 = (v: number) => Math.round(v * 10) / 10;
const hh = (h: number) => `${String(((h % 24) + 24) % 24).padStart(2, "0")}:00`;
const cell = (s: unknown) => String(s ?? "").replace(/\|/g, "/").replace(/\n+/g, " ").trim();
const pctOf = (a: number, b: number) => (b > 0 ? `${a >= b ? "+" : ""}${r0(((a - b) / b) * 100)}%` : a > 0 ? "new" : "–");
const nameOf = (id: string) => (id.startsWith("/subscriptions/") ? id.split("/").pop()! : id);
const SEV: Record<string, number> = { critical: 0, warning: 1, info: 2 };

export interface DecisionReport { markdown: string; facts: string; fallback: string[] }
export interface ReportOpts { scope: "cost" | "all"; from: string; to: string }

interface Row { id: number; server: string | null; role: string; key: string; severity: string; title: string; evidence: string; action: string; saving: number | null; detail: Detail | null }

/** The report without its summary: `{{SUMMARY}}` marks where it goes. `facts` is what the model may summarise. */
export function decisionReport(o: ReportOpts): DecisionReport {
  const a = Math.floor(ms(o.from) / 1000), z = Math.floor((ms(o.to) + DAY_MS) / 1000);
  const len = Math.round((ms(o.to) - ms(o.from)) / DAY_MS) + 1;
  const currency = one<{ c: string }>("SELECT currency AS c FROM azure_cost_months WHERE currency<>'' ORDER BY month DESC LIMIT 1")?.c ?? "";
  const money = (v: number | null | undefined) => fmtMoney(v, currency);
  const facts: string[] = [], fallback: string[] = [];
  const out: string[] = [`# ${len === 1 ? `Daily report — ${o.from}` : `Report — ${o.from} to ${o.to}`}`, "",
    `*Worked out by the dashboard from its own data${o.scope === "cost" ? " (Azure cost only)" : ""}; prices are Azure list prices. Times are UTC.*`, "", "## Summary", "", "{{SUMMARY}}", ""];

  // ---- decisions: the open findings that need one ----
  const all = q<any>(`SELECT f.id, s.name AS server, f.role, f.key, f.severity, f.title, f.evidence, f.action, f.saving, f.detail FROM ai_findings f
    LEFT JOIN servers s ON s.id=f.server_id WHERE f.status='open' AND (f.server_id = 0 OR (s.id IS NOT NULL AND NOT s.deleting)) ${o.scope === "cost" ? "AND f.role='cost'" : ""}`).map((r) => ({ ...r, detail: parseDetail(r.detail) })) as Row[];
  const weight = (f: Row) => (f.severity === "critical" ? 1e12 : 0) + (f.saving ?? 0) * 10 + (f.severity === "warning" ? 1e6 : 0) + (f.detail?.options?.length ? 1e3 : 0);
  const needs = (f: Row) => f.severity !== "info" || (f.saving ?? 0) >= 500 || !!f.detail?.options?.length;
  const decisions = all.filter(needs).sort((x, y) => weight(y) - weight(x)).slice(0, 8);
  const watch = all.filter((f) => !decisions.includes(f)).sort((x, y) => (SEV[x.severity] - SEV[y.severity]) || ((y.saving ?? 0) - (x.saving ?? 0)));
  const savingOpen = all.filter((f) => f.role === "cost").reduce((t, f) => t + (f.saving ?? 0), 0);

  out.push("## Decisions", "");
  if (!decisions.length) out.push("Nothing needs a decision: no open finding is critical, a warning or a saving.", "");
  decisions.forEach((f, i) => {
    const d = f.detail ?? {};
    const where = f.server ?? (f.role === "cost" ? "Azure" : "all servers");
    out.push(`### ${i + 1}. ${f.title}`, "", `*${where} · ${f.role} · ${f.severity}${f.saving ? ` · saves about ${money(f.saving)} a month` : ""}*`, "");
    out.push(`**Problem.** ${f.evidence}`, "");
    const why = (d.why ?? []).filter((w) => !f.evidence.includes(w));
    if (why.length) out.push(...why.map((w) => `- ${w}`), "");
    if (d.options?.length) out.push(...optionsTable(d.options, currency), "");
    const pick = d.options?.find((x) => x.pick);
    const [first, ...rest] = f.action.split("\n");
    out.push(`**Recommended.** ${pick ? pick.option + (pick.note ? ` (${pick.note})` : "") : first}`, "");
    if (d.steps?.length) out.push("**Steps.**", ...d.steps.map((s, k) => `${k + 1}. ${s}`), "");
    else if (rest.length) out.push("**Steps.**", "```", ...rest, "```", "");
    if (d.verify) out.push(`**Verify.** ${d.verify}`, "");
    facts.push(`Decision ${i + 1} (${f.severity}, ${where}): ${f.title}${f.saving ? `; saves about ${money(f.saving)} a month` : ""}; recommended: ${pick?.option ?? first}`);
    if (i < 3) fallback.push(`${f.title} (${where})${pick ? ` — recommended: ${pick.option}` : ""}.`);
  });

  // ---- cost ----
  const cost = costPart(o.from, o.to, len, money, savingOpen);
  out.push(...cost.lines);
  facts.push(...cost.facts);
  if (cost.facts[0]) fallback.unshift(cost.facts[0]);
  if (savingOpen > 0) fallback.push(`Savings found and still open: about ${money(savingOpen)} a month.`);

  if (o.scope === "all") {
    const sv = serversPart(a, z, decisions);
    out.push(...sv.lines); facts.push(...sv.facts);
    const ap = apisPart(a, z);
    out.push(...ap.lines); facts.push(...ap.facts);
    const al = alertsPart(a, z);
    out.push(...al.lines); facts.push(...al.facts);
    if (al.facts.length && /same time/.test(al.facts[0])) fallback.push(al.facts[0]);
  }

  out.push("## Watch list", "");
  if (watch.length) out.push(...watch.slice(0, 10).map((f) => `- ${f.server ?? (f.role === "cost" ? "Azure" : "all")}: ${f.title}${f.saving ? ` (about ${money(f.saving)} a month)` : ""}`), "");
  else out.push("Nothing else open.", "");
  if (watch.length > 10) out.push(`…and ${watch.length - 10} more on the AI insights page.`, "");
  out.push("*Mark each decision Done or Ignore on the AI insights page: the dashboard checks it again every night.*");
  return { markdown: out.join("\n"), facts: facts.join("\n"), fallback: fallback.slice(0, 5) };
}

function optionsTable(opts: Option[], currency: string): string[] {
  const cur = currency || "cost";
  const priced = opts.some((x) => x.monthly != null || x.change != null);
  const head = priced ? `| Option | ${cur} / month | Change | Effort | Risk | Note |` : "| Option | Effort | Risk | Note |";
  const sep = priced ? "|---|---:|---:|---|---|---|" : "|---|---|---|---|";
  const num = (v: number | null | undefined) => (v == null ? "—" : r0(v).toLocaleString("en-IN"));
  const chg = (v: number | null | undefined) => (v == null ? "—" : v === 0 ? "0" : `${v > 0 ? "+" : "−"}${r0(Math.abs(v)).toLocaleString("en-IN")}`);
  return [head, sep, ...opts.map((x) => {
    const name = x.pick ? `**✔ ${cell(x.option)}**` : cell(x.option);
    return priced ? `| ${name} | ${num(x.monthly)} | ${chg(x.change)} | ${x.effort} | ${x.risk} | ${cell(x.note)} |` : `| ${name} | ${x.effort} | ${x.risk} | ${cell(x.note)} |`;
  })];
}

function costPart(from: string, to: string, len: number, money: (v: number) => string, savingOpen: number) {
  const lines = ["## Cost", ""], facts: string[] = [];
  if (azureMissing().length) return { lines: [...lines, "Azure cost is not set up on this dashboard.", ""], facts };
  const prevTo = iso(ms(from) - DAY_MS), prevFrom = iso(ms(from) - len * DAY_MS);
  const total = (x: string, y: string) => one<{ c: number }>("SELECT COALESCE(sum(cost), 0) AS c FROM azure_cost_daily WHERE day >= $1 AND day <= $2", [x, y])!.c;
  const cur = total(from, to), prev = total(prevFrom, prevTo);
  if (!cur && !prev) return { lines: [...lines, "No Azure cost copied for this period yet.", ""], facts };
  const change = `Azure cost ${money(cur)} for the period vs ${money(prev)} the ${len === 1 ? "day" : `${len} days`} before (${pctOf(cur, prev)})`;
  lines.push(`- ${change}.`);
  facts.push(`${change}.`);
  const mt = monthTotals(), b = getBudget();
  if (mt.mtd) {
    const t = `This month so far ${money(mt.mtd)}, forecast ${money(mt.forecast)}${b.amount ? ` — ${r0((mt.forecast / b.amount) * 100)}% of the ${money(b.amount)} budget` : ""}`;
    lines.push(`- ${t}.`); facts.push(`${t}.`);
  }
  const now = new Map(q<{ k: string; c: number }>("SELECT resource AS k, sum(cost) AS c FROM azure_cost_res_daily WHERE day >= $1 AND day <= $2 GROUP BY 1", [from, to]).map((r) => [r.k, r.c]));
  const before = new Map(q<{ k: string; c: number }>("SELECT resource AS k, sum(cost) AS c FROM azure_cost_res_daily WHERE day >= $1 AND day <= $2 GROUP BY 1", [prevFrom, prevTo]).map((r) => [r.k, r.c]));
  const diff = [...new Set([...now.keys(), ...before.keys()])].map((k) => ({ k, was: before.get(k) ?? 0, is: now.get(k) ?? 0 })).map((x) => ({ ...x, d: x.is - x.was }))
    .filter((x) => Math.abs(x.d) >= Math.max(1, Math.abs(cur - prev) * 0.05));
  const ups = diff.filter((x) => x.d > 0).sort((p, n) => n.d - p.d).slice(0, 3), downs = diff.filter((x) => x.d < 0).sort((p, n) => p.d - n.d).slice(0, 3);
  if (ups.length || downs.length) {
    lines.push("", "| Moved the cost | Before | Now | Change |", "|---|---:|---:|---:|",
      ...[...ups, ...downs].map((x) => `| ${cell(nameOf(x.k))} | ${money(x.was)} | ${money(x.is)} | ${x.d > 0 ? "+" : "−"}${money(Math.abs(x.d))} |`));
    if (ups[0]) facts.push(`Grew most: ${ups.map((x) => `${nameOf(x.k)} +${money(x.d)}`).join(", ")}.`);
  }
  if (savingOpen > 0) { lines.push("", `Savings found and still open: about **${money(savingOpen)} a month** (see the decisions above and the watch list).`); facts.push(`Savings found and still open: about ${money(savingOpen)} a month.`); }
  lines.push("");
  return { lines, facts };
}

function serversPart(a: number, z: number, decisions: Row[]) {
  const lines = ["## Servers by hour", ""], facts: string[] = [];
  const servers = q<{ id: number; name: string }>("SELECT id, name FROM servers WHERE enabled AND NOT deleting ORDER BY sort_order, name");
  const rows: string[] = [];
  for (const s of servers) {
    const m = q<{ hod: number; cpu: number; ram: number; cmax: number }>(`SELECT (ts/3600)%24 AS hod, cpu_sum*1.0/n/10 AS cpu, ram_sum*1.0/n/10 AS ram, cpu_max/10.0 AS cmax
      FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND ts < $3 AND n > 0`, [s.id, a, z]);
    if (m.length < 12) { rows.push(`| ${cell(s.name)} | — | — | — | no samples in the period |`); continue; }
    const by = new Map<number, { c: number[]; r: number[] }>();
    for (const x of m) { const e = by.get(x.hod) ?? by.set(x.hod, { c: [], r: [] }).get(x.hod)!; e.c.push(x.cpu); e.r.push(x.ram); }
    const p95 = (v: number[]) => { const x = [...v].sort((p, n) => p - n); return x[Math.min(x.length - 1, Math.floor(x.length * 0.95))]; };
    const hours = [...by].map(([h, e]) => ({ h, c: p95(e.c), r: p95(e.r) }));
    const busy = [...hours].sort((p, n) => (n.c + n.r / 2) - (p.c + p.r / 2)).slice(0, 2).sort((p, n) => p.h - n.h);
    const quiet = [...hours].sort((p, n) => (p.c + p.r / 2) - (n.c + n.r / 2))[0];
    const cpuP95 = p95(m.map((x) => x.cpu)), ramP95 = p95(m.map((x) => x.ram)), cmax = Math.max(...m.map((x) => x.cmax ?? x.cpu));
    const tight = hours.filter((x) => x.c >= 80 || x.r >= 90);
    const n = decisions.findIndex((d) => d.server === s.name && /^(peak-tight|rightsize|vm-cheaper|vm-reserve|night-stop|headroom)$/.test(d.key));
    const verdict = tight.length ? `**tight at ${[...tight].sort((a, b) => a.h - b.h).slice(0, 4).map((x) => hh(x.h)).join(", ")}** (CPU or memory at its limit)`
      : cpuP95 < 25 && ramP95 < 50 && cmax < 90 ? "larger than its load needs"
      : "about right";
    rows.push(`| ${cell(s.name)} | ${busy.map((x) => `${hh(x.h)} (CPU ${r0(x.c)}%, RAM ${r0(x.r)}%)`).join(", ")} | ${hh(quiet.h)} (CPU ${r0(quiet.c)}%) | CPU ${r0(cpuP95)}%, RAM ${r0(ramP95)}% | ${verdict}${n >= 0 ? ` — decision ${n + 1}` : ""} |`);
    facts.push(`Server ${s.name}: ${verdict.replace(/\*/g, "")}; busiest ${busy.map((x) => hh(x.h)).join(", ")} UTC (CPU up to ${r0(Math.max(...busy.map((x) => x.c)))}%).`);
  }
  if (!rows.length) return { lines: [...lines, "No servers.", ""], facts };
  lines.push("CPU and memory below are what each stays under 95% of the time.", "", "| Server | Busiest hours | Quietest hour | Over the period | Verdict |", "|---|---|---|---|---|", ...rows, "");
  return { lines, facts };
}

function apisPart(a: number, z: number) {
  const lines = ["## APIs", ""], facts: string[] = [];
  const svcs = q<{ id: number; name: string; tot: number; e4: number; e5: number }>(`SELECT o.id, o.name, sum(s.total) AS tot, sum(s.err_4xx) AS e4, sum(s.err_5xx) AS e5
    FROM api_stats s JOIN omn_services o ON o.id=s.service_id WHERE s.bucket >= $1 AND s.bucket < $2 AND o.enabled AND NOT o.deleting GROUP BY o.id HAVING tot > 0
    ORDER BY (e5 * 3 + e4) DESC LIMIT 8`, [a, z]);
  const failing = svcs.filter((s) => s.e5 + s.e4 >= 10);
  if (!svcs.length) return { lines: [...lines, "No API traffic in the period.", ""], facts };
  if (!failing.length) return { lines: [...lines, "No API failed noticeably in the period.", ""], facts };
  lines.push("| API | Requests | 5xx | 4xx | Where the failures concentrate |", "|---|---:|---:|---:|---|");
  for (const s of failing) {
    const pin = pinpoint(s.id, a, 10, z);
    const where = pin?.why.slice(1).join("; ") || "spread out (no single client, endpoint, value or hour)";
    lines.push(`| ${cell(s.name)} | ${s.tot} | ${r1((s.e5 / s.tot) * 100)}% | ${r1((s.e4 / s.tot) * 100)}% | ${cell(where)} |`);
    if (s.e5 / s.tot >= 0.01 || s.e4 / s.tot >= 0.05) facts.push(`API ${s.name}: 5xx ${r1((s.e5 / s.tot) * 100)}%, 4xx ${r1((s.e4 / s.tot) * 100)}% of ${s.tot} requests; ${where}.`);
  }
  lines.push("");
  return { lines, facts };
}

function alertsPart(a: number, z: number) {
  const lines = ["## Alerts", ""], facts: string[] = [];
  const w = "a.created_at < $2 AND (a.resolved_at IS NULL OR a.resolved_at >= $1)";
  const sev = q<{ severity: string; n: number }>(`SELECT a.severity, count(*) AS n FROM alerts a WHERE ${w} GROUP BY 1 ORDER BY 2 DESC`, [a, z]);
  if (!sev.length) return { lines: [...lines, "No alerts in the period.", ""], facts };
  lines.push(`- ${sev.map((s) => `${s.n} ${s.severity}`).join(", ")}.`);
  const bursts = alertBursts(a, z);
  if (bursts.length) {
    const t = `Several servers were unreachable at the same time ${bursts.length === 1 ? "once" : `${bursts.length} times`} (${bursts.slice(-3).map((b) => `${new Date(b.at).toISOString().slice(0, 16).replace("T", " ")}: ${b.servers.join(", ")}`).join("; ")}): the dashboard lost its own connection (its host, network or VPN), not the servers`;
    lines.push(`- ${t}. Check the dashboard machine's network at those times; nothing to fix on the servers.`);
    facts.push(`${t}.`);
  }
  const top = q<{ title: string; server: string | null; n: number; occ: number }>(`SELECT a.title, max(s.name) AS server, count(*) AS n, sum(a.occurrences) AS occ
    FROM alerts a LEFT JOIN servers s ON s.id=a.server_id WHERE ${w} AND a.category <> 'offline' GROUP BY a.title, a.server_id ORDER BY occ DESC, n DESC LIMIT 5`, [a, z]).filter((t) => (t.occ ?? t.n) >= 2);
  if (top.length) {
    lines.push("", "| Most repeated | Server | Times |", "|---|---|---:|", ...top.map((t) => `| ${cell(t.title)} | ${cell(t.server ?? "—")} | ${t.occ ?? t.n} |`));
    facts.push(`Most repeated alert: ${top[0].title}${top[0].server ? ` on ${top[0].server}` : ""} (${top[0].occ ?? top[0].n} times).`);
  }
  lines.push("");
  return { lines, facts };
}

// ---------------- the summary ----------------
export const SUMMARY_SYSTEM = `You write the summary at the top of an operations report for a team lead.
Use only the facts given: copy names and numbers exactly, add no advice, causes or numbers of your own.
Reply with 3 to 5 lines, each starting with "- ", most important first: the decisions that save the most or fix the worst problem, then what changed.`;

/** Keep the model's bullets only where every number in them is in the facts (an invented number drops the line). */
export function cleanSummary(text: string, facts: string): string[] {
  const norm = (s: string) => s.replace(/(\d),(?=\d)/g, "$1");
  const known = norm(facts);
  const out: string[] = [];
  for (const raw of text.split("\n")) {
    const l = raw.trim();
    if (!/^[-*•]\s+/.test(l)) continue;
    const body = l.replace(/^[-*•]\s+/, "").trim();
    if (body.length < 12) continue;
    const nums = (norm(body).match(/\d+(?:\.\d+)?/g) ?? []).filter((n) => !/^(1|2|3|4|5|24|30|7)$/.test(n));
    if (nums.some((n) => !known.includes(n))) continue;
    out.push(`- ${body}`);
  }
  return out.slice(0, 5);
}

export function withSummary(r: DecisionReport, bullets: string[] | null): string {
  const lines = bullets && bullets.length >= 2 ? bullets : r.fallback.map((x) => `- ${x}`);
  return r.markdown.replace("{{SUMMARY}}", lines.length ? lines.join("\n") : "- Nothing needs attention in this period.");
}
