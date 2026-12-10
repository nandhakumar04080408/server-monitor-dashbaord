// AI reports: written one at a time from a queue.
//   - scheduled: a daily report (yesterday), a weekly one (last Monday–Sunday) and a monthly one (last calendar month),
//     each once, after the hour set on the page (UTC) and after that night's checks ran; a failed one is tried again
//     (3 times, 30 minutes apart)
//   - on demand: an analysis of any period, or a question about it, asked on the AI insights page
// A report is the decision report (decisionReport.ts): worked out by the dashboard, the model writes only its summary.
// A question is answered by the model from the period's data, with the chat pane's rules.
import { q, one, run, retentionHooks } from "../db/index.js";
import { buildSnapshot } from "./snapshot.js";
import { generate, aiSettings, providerReady, AiError, type Provider } from "./providers.js";
import { CHAT_SYSTEM } from "./chat.js";
import { tokensUsed, insightsSettings, recordUsage } from "./insights.js";
import { decisionReport, withSummary, cleanSummary, SUMMARY_SYSTEM } from "./decisionReport.js";

export type Kind = "daily" | "weekly" | "monthly" | "adhoc" | "question";
export type Scope = "cost" | "all";

/** A question about cost gets only the Azure data, even under "Everything": servers' disks, APIs and alerts in the data
 *  only lead the model off the subject. */
const COST_WORDS = /\b(azure|costs?|bill(ed|ing)?|spend|spent|savings?|budget|invoice|price|pricing|forecast|subscription|resource group|cheaper|expensive|vms?|virtual machines?|reserved|leftover)\b/i;
const OPS_WORDS = /\b(cpu|ram|memory|load|api|apis|endpoint|requests?|latency|slow|errors?|5xx|4xx|alerts?|process(es)?|pm2|restart|crash|down|uptime|logs?)\b/i;
export function questionScope(scope: Scope, question: string): Scope {
  return scope === "all" && COST_WORDS.test(question) && !OPS_WORDS.test(question) ? "cost" : scope;
}
const DAY = 86400000;
const iso = (t: number) => new Date(t).toISOString().slice(0, 10);

export interface NewReport { kind: Kind; scope: Scope; from: string; to: string; question?: string | null; provider: Provider; model?: string | null; createdBy: string }

export function enqueue(r: NewReport): number {
  const s = aiSettings();
  const model = r.model || (r.provider === "claude" ? s.claudeModel : s.localModel);
  const id = Number(run(`INSERT INTO ai_reports(kind, scope, period_from, period_to, question, provider, model, status, created_by)
    VALUES ($1,$2,$3,$4,$5,$6,$7,'queued',$8)`, [r.kind, r.scope, r.from, r.to, r.question ?? null, r.provider, model, r.createdBy]).lastInsertRowid);
  void pump();
  return id;
}

let working = false;
/** Writes the queued reports, oldest first, one at a time. */
async function pump() {
  if (working) return;
  working = true;
  try {
    for (;;) {
      const r = one<any>("SELECT id, kind, scope, period_from, period_to, question, provider, model FROM ai_reports WHERE status='queued' ORDER BY id LIMIT 1");
      if (!r) break;
      const t0 = Date.now();
      run("UPDATE ai_reports SET status='running' WHERE id=$1", [r.id]);
      try {
        // reports and questions count toward the same monthly token limit as the rest of AI insights
        const question = r.kind === "question" && r.question;
        if (!question) {
          // a report: the dashboard's decisions; the model only words the summary (skipped, not failed, without it)
          const rep = decisionReport({ scope: r.scope, from: r.period_from, to: r.period_to });
          run("UPDATE ai_reports SET snapshot=$2 WHERE id=$1", [r.id, `FACTS GIVEN FOR THE SUMMARY:\n${rep.facts}`]);
          let bullets: string[] | null = null, ans: Awaited<ReturnType<typeof generate>> | null = null;
          if (rep.facts.trim() && providerReady(r.provider) && tokensUsed() < insightsSettings().monthlyTokens) {
            try {
              ans = await generate(r.provider, SUMMARY_SYSTEM, `FACTS:\n${rep.facts}`, r.model, { ctx: 4096, maxTokens: 300, direct: true });
              recordUsage(ans.tokensIn ?? 0, ans.tokensOut ?? 0);
              bullets = cleanSummary(ans.text, rep.facts);
            } catch { bullets = null; }
          }
          run(`UPDATE ai_reports SET status='done', content=$2, model=$3, tokens_in=$4, tokens_out=$5, duration_ms=$6, finished_at=unixepoch(), error=NULL WHERE id=$1`,
            [r.id, withSummary(rep, bullets), ans?.model ?? null, ans?.tokensIn ?? 0, ans?.tokensOut ?? 0, Date.now() - t0]);
          continue;
        }
        // questions count toward the same monthly token limit as the rest of AI insights
        if (tokensUsed() >= insightsSettings().monthlyTokens) throw new AiError("The monthly token limit is reached (AI insights → Settings)", 429);
        const scope: Scope = questionScope(r.scope, r.question);
        const snapshot = buildSnapshot({ scope, from: r.period_from, to: r.period_to, question: r.question });
        run("UPDATE ai_reports SET snapshot=$2 WHERE id=$1", [r.id, snapshot]);
        // a question: answered like the chat pane — only its subject, the same safety rules, a direct answer
        const ans = await generate(r.provider, CHAT_SYSTEM, `SCOPE: ${scope === "cost" ? "Azure cost" : "Azure cost, servers, APIs and alerts"}, ${r.period_from === r.period_to ? r.period_from : `${r.period_from} to ${r.period_to}`}\n\nDATA:\n${snapshot}\n\nQUESTION: ${r.question}`,
          r.model, { ctx: 12288, maxTokens: 700, direct: true });
        recordUsage(ans.tokensIn ?? 0, ans.tokensOut ?? 0);
        run(`UPDATE ai_reports SET status='done', content=$2, model=$3, tokens_in=$4, tokens_out=$5, duration_ms=$6, finished_at=unixepoch(), error=NULL WHERE id=$1`,
          [r.id, ans.text, ans.model, ans.tokensIn, ans.tokensOut, Date.now() - t0]);
      } catch (e: any) {
        run("UPDATE ai_reports SET status='failed', error=$2, duration_ms=$3, finished_at=unixepoch() WHERE id=$1",
          [r.id, e instanceof AiError ? e.message : String(e?.message ?? e).slice(0, 500), Date.now() - t0]);
      }
    }
  } finally { working = false; }
}

/** The period a scheduled report covers, as of `now`. */
export function periodOf(kind: "daily" | "weekly" | "monthly", now = new Date()): { from: string; to: string } {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  if (kind === "daily") return { from: iso(today - DAY), to: iso(today - DAY) };
  if (kind === "weekly") { const monday = today - ((now.getUTCDay() + 6) % 7) * DAY; return { from: iso(monday - 7 * DAY), to: iso(monday - DAY) }; }
  return { from: iso(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)), to: iso(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 0)) };
}

/** Queues the scheduled reports that are due (each period once; a failed one again after 30 min, 3 tries at most). */
export function scheduleDue(now = new Date()) {
  const s = aiSettings();
  if (now.getUTCHours() < s.reportHour) return;
  // the decisions come from the nightly checks: wait for today's run (at most 3 hours, then write with what is there)
  const last = insightsSettings().lastRun;
  if ((!last || iso(last) !== iso(now.getTime())) && now.getUTCHours() < s.reportHour + 3) return;
  for (const kind of ["daily", "weekly", "monthly"] as const) {
    if (!s.reports[kind]) continue;
    const p = periodOf(kind, now);
    const rows = q<{ status: string; finished_at: number | null }>("SELECT status, finished_at FROM ai_reports WHERE kind=$1 AND period_from=$2 AND period_to=$3", [kind, p.from, p.to]);
    if (rows.some((r) => r.status !== "failed")) continue;
    if (rows.length >= 3) continue;
    const lastFail = Math.max(0, ...rows.map((r) => r.finished_at ?? 0));   // unix s (finished_at is not converted to ms)
    if (lastFail && now.getTime() - lastFail * 1000 < 30 * 60_000) continue;
    enqueue({ kind, scope: "all", from: p.from, to: p.to, provider: "local", createdBy: "schedule" });
  }
}

export function startAiReports(log: (m: string) => void) {
  // a report that was being written when the dashboard stopped is not finished: marked failed (a scheduled one is tried again)
  const n = run("UPDATE ai_reports SET status='failed', error='Interrupted: the dashboard restarted while it was being written', finished_at=unixepoch() WHERE status='running'").changes;
  if (n) log(`AI: ${n} report(s) interrupted by the restart`);
  void pump();
  const tick = () => { try { scheduleDue(); } catch (e: any) { log(`AI schedule: ${e?.message ?? e}`); } };
  setTimeout(tick, 60_000);
  setInterval(tick, 10 * 60_000);
}

// on-demand analyses are kept 180 days, scheduled reports 2 years
retentionHooks.push(() => {
  run("DELETE FROM ai_reports WHERE kind IN ('adhoc','question') AND created_at < unixepoch() - 180 * 86400");
  run("DELETE FROM ai_reports WHERE created_at < unixepoch() - 730 * 86400");
});
