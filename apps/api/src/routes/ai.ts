// AI insights: reports and questions about Azure cost, servers, APIs and alerts, by the local model or Claude.
// Everyone signed in reads reports and asks the local model; Claude (paid, and the data leaves the network) and the
// settings are for admins.
import { setFindingStatus } from "../ai/choices.js";
import { latestScan } from "../ai/scan.js";
import { checksOf, rootAppsOf } from "../ai/hardening.js";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { q, one, run } from "../db/index.js";
import { aiSettings, saveAiSettings, providerStatus, providerReady, generate, localModels, CLAUDE_MODELS, AiError } from "../ai/providers.js";
import { enqueue, periodOf } from "../ai/reports.js";
import { buildSnapshot } from "../ai/snapshot.js";
import { decisionReport } from "../ai/decisionReport.js";
import { storageView } from "../ai/storage.js";
import { ask, scopeInfo } from "../ai/chat.js";
import { forget, memories } from "../ai/memory.js";
import { insightsView, runInsights, state as insightsState, saveInsightsSettings, azureCtx, vmOf } from "../ai/insights.js";

const DAY = 86400000;
const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Use a date like 2026-01-31");
const provider = z.enum(["local", "claude"]);
const model = z.string().trim().max(120).regex(/^[\w.:\-/@]*$/, "Not a model name").optional().nullable();
const isAdmin = (req: any) => req.user?.role === "admin";
const scopeKind = z.enum(["server", "process", "service", "azure", "alerts", "global"]);
/** chat questions per user: at most 20 in 10 minutes (each one may run read-only checks on a server and the model) */
const asked = new Map<string, number[]>();
function allowAsk(user: string): boolean {
  const now = Date.now(), recent = (asked.get(user) ?? []).filter((t) => now - t < 600_000);
  if (recent.length >= 20) { asked.set(user, recent); return false; }
  recent.push(now); asked.set(user, recent);
  return true;
}
/** finished_at is unix s in the table: the page gets epoch ms like every other time */
const shape = (r: any) => (r ? { ...r, finished_at: r.finished_at ? r.finished_at * 1000 : null } : r);

export async function aiRoutes(app: FastifyInstance) {
  app.get("/api/ai/status", async () => {
    const s = aiSettings();
    const queue = one<{ queued: number; running: number }>("SELECT sum(status='queued') AS queued, sum(status='running') AS running FROM ai_reports");
    return {
      ...providerStatus(),
      settings: { provider: s.provider, localModel: s.localModel, claudeModel: s.claudeModel, reports: s.reports, reportProvider: s.reportProvider, reportHour: s.reportHour },
      queue: { queued: queue?.queued ?? 0, running: queue?.running ?? 0 },
      next: { daily: periodOf("daily"), weekly: periodOf("weekly"), monthly: periodOf("monthly") },
    };
  });

  app.put("/api/ai/settings", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({
      provider: provider.optional(), reportProvider: provider.optional(),
      localModel: z.string().trim().min(1).max(120).optional(), claudeModel: z.string().trim().min(1).max(120).optional(),
      reports: z.object({ daily: z.boolean(), weekly: z.boolean(), monthly: z.boolean() }).partial().optional(),
      reportHour: z.number().int().min(0).max(23).optional(),
      claudeKey: z.string().trim().max(400).nullable().optional(),   // "" or absent: keep; null: remove
    }).parse(req.body);
    if (b.claudeKey && !/^sk-ant-[\w-]{20,}$/.test(b.claudeKey)) throw new AiError("That does not look like an Anthropic API key (sk-ant-…)", 400);
    saveAiSettings(b);
    return { ok: true };
  });

  /** A short call to check the model answers (admin: it may cost a little). */
  app.post("/api/ai/test", { preHandler: app.adminOnly }, async (req, reply) => {
    const b = z.object({ provider, model }).parse(req.body);
    const t0 = Date.now();
    try {
      const a = await generate(b.provider, "You are a connectivity check.", "Reply with exactly: OK", b.model ?? undefined);
      return { ok: true, model: a.model, reply: a.text.slice(0, 200), ms: Date.now() - t0 };
    } catch (e: any) {
      return reply.code(200).send({ ok: false, error: e instanceof AiError ? e.message : String(e?.message ?? e), ms: Date.now() - t0 });
    }
  });

  app.get("/api/ai/models", async () => {
    let local: string[] = [], localError: string | null = null;
    try { local = await localModels(); } catch (e: any) { localError = e?.message ?? String(e); }
    return { local, localError, claude: CLAUDE_MODELS };
  });

  app.get<{ Querystring: { kind?: string; limit?: string; offset?: string } }>("/api/ai/reports", async (req) => {
    const kinds = String(req.query.kind ?? "").split(",").filter((k) => ["daily", "weekly", "monthly", "adhoc", "question"].includes(k));
    const w = kinds.length ? `WHERE kind IN (${kinds.map((_, i) => `$${i + 1}`).join(",")})` : "";
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50)), offset = Math.max(0, Number(req.query.offset) || 0);
    const rows = q(`SELECT id, kind, scope, period_from, period_to, question, provider, model, status, error, tokens_in, tokens_out, duration_ms,
        created_by, created_at, finished_at, substr(content, 1, 300) AS preview
      FROM ai_reports ${w} ORDER BY id DESC LIMIT ${limit} OFFSET ${offset}`, kinds);
    const total = one<{ n: number }>(`SELECT count(*) AS n FROM ai_reports ${w}`, kinds)?.n ?? 0;
    return { rows: rows.map(shape), total };
  });

  app.get<{ Params: { id: string } }>("/api/ai/reports/:id", async (req, reply) => {
    const r = one("SELECT * FROM ai_reports WHERE id=$1", [Number(req.params.id)]);
    return r ? shape(r) : reply.code(404).send({ error: "Report not found" });
  });

  /** The report as a markdown file. */
  app.get<{ Params: { id: string } }>("/api/ai/reports/:id/download", async (req, reply) => {
    const r = one<any>("SELECT * FROM ai_reports WHERE id=$1", [Number(req.params.id)]);
    if (!r || r.status !== "done") return reply.code(404).send({ error: "Report not found or not finished" });
    const title = r.kind === "question" ? `Question: ${r.question}` : r.kind === "adhoc" ? "Analysis" : `${r.kind[0].toUpperCase()}${r.kind.slice(1)} report`;
    const md = `# ${title}\n\nPeriod: ${r.period_from}${r.period_to !== r.period_from ? ` to ${r.period_to}` : ""} (UTC) · Model: ${r.model} (${r.provider})`
      + ` · Written: ${new Date((r.finished_at ?? 0) * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC\n\n${r.content}\n`;
    return reply.header("content-type", "text/markdown; charset=utf-8")
      .header("content-disposition", `attachment; filename="ai-${r.kind}-${r.period_from}${r.period_to !== r.period_from ? `_${r.period_to}` : ""}-${r.id}.md"`).send(md);
  });

  /** What the model would be given for a period (to look at before asking): for a report, the facts of its summary
   *  (the rest of a report is worked out by the dashboard); for a question, the period's data. */
  app.get<{ Querystring: { scope?: string; from?: string; to?: string; kind?: string } }>("/api/ai/preview", async (req) => {
    const scope = req.query.scope === "cost" ? "cost" : "all";
    const from = date.parse(req.query.from), to = date.parse(req.query.to);
    if (req.query.kind === "report") return { text: `FACTS GIVEN FOR THE SUMMARY:\n${decisionReport({ scope, from, to }).facts}` };
    return { text: buildSnapshot({ scope, from, to }) };
  });

  app.post("/api/ai/reports", async (req, reply) => {
    const b = z.object({
      kind: z.enum(["adhoc", "question", "daily", "weekly", "monthly"]).default("adhoc"),
      scope: z.enum(["cost", "all"]).default("cost"),
      from: date, to: date, question: z.string().trim().max(2000).optional().nullable(),
      provider: provider.optional(), model,
    }).parse(req.body);
    if (b.from > b.to) return reply.code(400).send({ error: "The period ends before it starts" });
    if ((Date.parse(b.to) - Date.parse(b.from)) / DAY > 366) return reply.code(400).send({ error: "Choose a period of at most one year" });
    if (b.kind === "question" && !b.question) return reply.code(400).send({ error: "Write the question" });
    // the local model only for now (Claude is turned off on this dashboard)
    if (b.provider === "claude") return reply.code(400).send({ error: "Claude is turned off: the local model is used" });
    const p = "local" as const;
    if (!providerReady(p)) return reply.code(409).send({ error: "The AI model is not connected." });
    if (["daily", "weekly", "monthly"].includes(b.kind) && !isAdmin(req)) return reply.code(403).send({ error: "Only an admin can rewrite a scheduled report" });
    const active = one<{ n: number }>("SELECT count(*) AS n FROM ai_reports WHERE status IN ('queued','running')")!.n;
    if (active >= 10) return reply.code(429).send({ error: "10 analyses are already waiting — try again when they are done" });
    const id = enqueue({ kind: b.kind, scope: b.scope, from: b.from, to: b.to, question: b.kind === "question" ? b.question : null,
      provider: p, model: b.model, createdBy: (req.user as any)?.username ?? "?" });
    return { id };
  });

  app.delete<{ Params: { id: string } }>("/api/ai/reports/:id", { preHandler: app.adminOnly }, async (req, reply) => {
    const r = one<{ status: string }>("SELECT status FROM ai_reports WHERE id=$1", [Number(req.params.id)]);
    if (!r) return reply.code(404).send({ error: "Report not found" });
    if (r.status === "running") return reply.code(409).send({ error: "It is being written — delete it when it is done" });
    run("DELETE FROM ai_reports WHERE id=$1", [Number(req.params.id)]);
    return { ok: true };
  });

  // ---------------- insights: findings per server (rules) + the local model's notes ----------------
  app.get("/api/ai/insights", async () => insightsView());
  /** A server's hardening checklist from its newest scan; each check that is not met carries its finding (status, id). */
  app.get<{ Params: { id: string } }>("/api/ai/hardening/:id", async (req) => {
    const id = Number(req.params.id), sc = latestScan(id);
    const checks = checksOf(sc?.data ?? null, rootAppsOf(id));
    const fs = q<{ id: number; key: string; status: string; learned: string | null }>("SELECT id, key, status, learned FROM ai_findings WHERE server_id=$1 AND (key IN (SELECT value FROM json_each($2)) OR key LIKE 'webroot-secret:%')",
      [id, JSON.stringify(checks.map((c) => c.key))]);
    return { at: sc?.ts ?? null, checks: checks.map((c) => {
      const f = c.key === "webroot-secret" ? fs.find((x) => x.key.startsWith("webroot-secret:") && x.status !== "resolved") : fs.find((x) => x.key === c.key && x.status !== "resolved");
      return { key: c.key, label: c.label, state: c.state, value: c.value, severity: c.severity, action: c.action ?? null, steps: c.detail?.steps ?? [],
        finding: f ? { id: f.id, status: f.status, learned: f.learned } : null };
    }) };
  });

  /** Run now: one server (scan + findings + notes) or all of them. */
  app.post("/api/ai/insights/run", { preHandler: app.adminOnly }, async (req, reply) => {
    const b = z.object({ serverId: z.number().int().positive().optional(), force: z.boolean().default(true) }).parse(req.body ?? {});
    if (insightsState.running) return reply.code(409).send({ error: "A run is already in progress" });
    if (b.serverId && !one("SELECT 1 AS x FROM servers WHERE id=$1 AND NOT deleting", [b.serverId])) return reply.code(404).send({ error: "Server not found" });
    void runInsights({ serverId: b.serverId, force: b.force }).catch((e) => app.log.error(e));
    return { ok: true };
  });

  app.put<{ Params: { id: string } }>("/api/ai/findings/:id", async (req, reply) => {
    const b = z.object({ status: z.enum(["open", "done", "ignored"]) }).parse(req.body);
    const r = setFindingStatus(Number(req.params.id), b.status, String((req as any).user?.username ?? "admin"));
    return r.ok ? r : reply.code(404).send({ error: "Finding not found" });
  });

  /** The largest files and folders of a server and what grew over the week (Capacity); null before the first scan. */
  app.get<{ Params: { serverId: string } }>("/api/ai/insights/storage/:serverId", async (req) => ({ storage: storageView(Number(req.params.serverId)) }));

  /** A server's insight settings: daily scan on / off, its Azure VM (for its cost). */
  app.get<{ Params: { serverId: string } }>("/api/ai/insights/config/:serverId", { preHandler: app.adminOnly }, async (req) => {
    const id = Number(req.params.serverId);
    const c = one<{ scan: number; azure_vm: string | null; hosting: string }>("SELECT scan, azure_vm, hosting FROM ai_server_config WHERE server_id=$1", [id]);
    const az = azureCtx();
    return { scan: c ? !!c.scan : true, azureVm: c?.azure_vm ?? null, hosting: c?.hosting ?? "auto", matched: c?.azure_vm ? null : vmOf(id, az),
      vms: az.vms.map((v) => ({ id: v, name: v.split("/").pop(), rg: v.split("/")[4] ?? "" })).sort((a, b) => a.name!.localeCompare(b.name!)) };
  });

  app.put<{ Params: { serverId: string } }>("/api/ai/insights/config/:serverId", { preHandler: app.adminOnly }, async (req, reply) => {
    const id = Number(req.params.serverId);
    if (!one("SELECT 1 AS x FROM servers WHERE id=$1", [id])) return reply.code(404).send({ error: "Server not found" });
    const b = z.object({ scan: z.boolean(), azureVm: z.string().trim().max(400).regex(/^(\/subscriptions\/[^\s]+)?$/i, "Pick a VM from the list").nullable(),
      hosting: z.enum(["auto", "azure", "onprem", "cloud"]).default("auto") }).parse(req.body);
    const vm = b.hosting === "onprem" || b.hosting === "cloud" ? null : b.azureVm ? b.azureVm.toLowerCase() : null;
    run(`INSERT INTO ai_server_config(server_id, scan, azure_vm, hosting) VALUES ($1,$2,$3,$4)
      ON CONFLICT(server_id) DO UPDATE SET scan=excluded.scan, azure_vm=excluded.azure_vm, hosting=excluded.hosting, updated_at=unixepoch()`, [id, b.scan ? 1 : 0, vm, b.hosting]);
    return { ok: true };
  });

  app.put("/api/ai/insights/settings", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({ monthlyTokens: z.number().int().min(0).max(1_000_000_000) }).parse(req.body);
    saveInsightsSettings({ monthlyTokens: b.monthlyTokens });
    return { ok: true };
  });

  // ---- the AI chat pane: questions about the page the user is on ----
  app.get<{ Querystring: { kind?: string; id?: string } }>("/api/ai/chat/scope", async (req) => {
    const kind = scopeKind.catch("global").parse(req.query.kind);
    const id = Number(req.query.id) || undefined;
    return { ...scopeInfo({ kind, id }), live: isAdmin(req) && kind !== "azure", memories: memories({ kind, id }).map((m) => ({ id: m.id, text: m.text, by: m.by_user, at: m.at_s * 1000 })) };
  });

  app.post("/api/ai/chat", async (req, reply) => {
    const b = z.object({
      scope: z.object({ kind: scopeKind, id: z.number().int().positive().optional() }),
      question: z.string().trim().min(2, "Ask a question").max(600),
      history: z.array(z.object({ q: z.string().max(2000), a: z.string().max(4000) })).max(6).default([]),
    }).parse(req.body);
    const user = String((req as any).user?.username ?? (req as any).user?.id ?? req.ip);
    if (!allowAsk(user)) return reply.code(429).send({ error: "Too many questions — wait a few minutes" });
    return ask(b.scope, b.question, b.history, isAdmin(req), user);
  });
  app.delete<{ Params: { id: string } }>("/api/ai/memory/:id", { preHandler: app.adminOnly }, async (req, reply) =>
    forget(Number(req.params.id)) ? { ok: true } : reply.code(404).send({ error: "Not found" }));
}
