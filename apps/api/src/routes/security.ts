// Security page: who attacks what, what was blocked, the automatic-blocking switch, and the never-block list. Everyone
// signed in can look; only admins block, unblock and change settings. Also the behaviour the dashboard learned per API.
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { q, nowS } from "../db/index.js";
import { blockThreat, unblock, type Block } from "../sec/block.js";
import { decide } from "../sec/act.js";
import { guardState, watchServer } from "../sec/guard.js";
import { refreshDbAccess } from "../sec/dbaccess.js";
import { runInsights, state as insightsState } from "../ai/insights.js";
import { scanning } from "../ai/scan.js";
import { arrival } from "../sec/findings.js";
import { guardSettings, saveGuardSettings, isAllowEntry, threats, KIND_TEXT } from "../sec/store.js";
import { decidePattern, patterns } from "../ai/behaviour.js";
import { decideGroup, groupView } from "../ai/causes.js";
import { topView } from "../ai/top.js";

const who = (req: any) => String(req.user?.username ?? "admin");
const ms = (s: number | null) => (s == null ? null : s * 1000);

export async function securityRoutes(app: FastifyInstance) {
  app.get<{ Querystring: { server?: string } }>("/api/security", async (req) => {
    const sid = Number(req.query.server) || 0, week = nowS() - 7 * 86400;
    const servers = q<{ id: number; name: string }>("SELECT id, name FROM servers WHERE enabled AND NOT deleting ORDER BY name");
    const name = new Map(servers.map((s) => [s.id, s.name]));
    const list = threats(`last_s > $1${sid ? " AND server_id=$2" : ""} ORDER BY last_s DESC LIMIT 1000`, sid ? [week, sid] : [week]).filter((t) => name.has(t.server_id));
    const blocks = q<Block>(`SELECT * FROM sec_blocks WHERE from_s > $1${sid ? " AND server_id=$2" : ""} ORDER BY id DESC LIMIT 300`, sid ? [nowS() - 30 * 86400, sid] : [nowS() - 30 * 86400]).filter((b) => name.has(b.server_id));
    const s = guardSettings(), now = nowS();
    return {
      settings: { auto: s.auto, servers: s.servers, allow: s.allow },
      threats: list.map((t) => ({ ...t, server: name.get(t.server_id), kindText: KIND_TEXT[t.kind], first: ms(t.first_s), last: ms(t.last_s) })),
      blocks: blocks.map((b) => ({ ...b, server: name.get(b.server_id), from: ms(b.from_s), until: ms(b.until_s), removed: ms(b.removed_s), active: !b.error && !b.removed_s && b.until_s > now })),
      servers: servers.filter((x) => !sid || x.id === sid).map((x) => { const g = guardState(x.id); return { ...x, at: ms(g?.at ?? null), error: g?.error ?? null, sshPorts: g?.sshPorts ?? [], ssh: g?.ssh ?? null, db: g?.db ?? [], via: arrival(x.id) }; }),
    };
  });

  const idOf = (req: any) => Number(req.params.id);
  /** Check one server now: SSH tries, databases and who they are shared with (read-only), then its full check in the
   *  background (scan, findings, hardening checklist), as AI insights → Check now. */
  app.post<{ Params: { id: string } }>("/api/security/servers/:id/check", { preHandler: app.adminOnly }, async (req, reply) => {
    const id = Number(req.params.id);
    if (scanning(id)) return reply.code(409).send({ error: "A check is already running on this server" });
    try {
      await watchServer(id);
      await refreshDbAccess(id, [], true);
      await watchServer(id);   // read again, now with who each database is shared with
    } catch (e: any) { return reply.code(409).send({ error: String(e?.message ?? e).slice(0, 300) }); }
    const full = !insightsState.running;
    if (full) void runInsights({ serverId: id, force: true }).catch((e) => app.log.error(e));
    return { ok: true, full };
  });
  app.post("/api/security/threats/:id/block", { preHandler: app.adminOnly }, async (req, reply) => {
    try { await blockThreat(idOf(req), who(req)); return { ok: true }; } catch (e: any) { return reply.code(409).send({ error: String(e?.message ?? e) }); }
  });
  app.post("/api/security/threats/:id/verdict", { preHandler: app.adminOnly }, async (req, reply) => {
    const b = z.object({ verdict: z.enum(["legitimate", "malicious"]) }).parse(req.body);
    try {
      const t = await decide(idOf(req), b.verdict, who(req));
      // "this is ours" also ends a block that is still running
      if (b.verdict === "legitimate") for (const x of q<{ id: number }>("SELECT id FROM sec_blocks WHERE server_id=$1 AND ip=$2 AND removed_s IS NULL AND error IS NULL AND until_s > $3", [t.server_id, t.ip, nowS()])) {
        await unblock(x.id, who(req));
        await decide(idOf(req), "legitimate", who(req));
      }
      return { ok: true };
    } catch (e: any) { return reply.code(409).send({ error: String(e?.message ?? e) }); }
  });
  app.post("/api/security/blocks/:id/unblock", { preHandler: app.adminOnly }, async (req, reply) => {
    try { await unblock(idOf(req), who(req)); return { ok: true }; } catch (e: any) { return reply.code(409).send({ error: String(e?.message ?? e) }); }
  });
  app.put("/api/security/settings", { preHandler: app.adminOnly }, async (req) => {
    const b = z.object({
      auto: z.boolean().optional(), servers: z.record(z.string().regex(/^\d+$/), z.boolean()).optional(),
      allow: z.array(z.string().trim().refine(isAllowEntry, "An address like 203.0.113.4 or a network like 203.0.113.0/24")).max(200).optional(),
    }).parse(req.body);
    saveGuardSettings(b);
    return { ok: true };
  });

  // ---- what each app normally does ----
  app.get<{ Querystring: { service?: string } }>("/api/ai/behaviour", async (req) => patterns(Number(req.query.service) || undefined));
  app.put("/api/ai/behaviour/:id", { preHandler: app.adminOnly }, async (req, reply) => {
    const b = z.object({ state: z.enum(["accepted", "rejected"]) }).parse(req.body);
    return decidePattern(idOf(req), b.state, who(req)) ? { ok: true } : reply.code(404).send({ error: "Not found" });
  });

  // ---- failing calls, grouped by cause ----
  app.get<{ Querystring: { server?: string; service?: string } }>("/api/failures", async (req) => groupView({ serverId: Number(req.query.server) || undefined, serviceId: Number(req.query.service) || undefined }));
  app.put("/api/failures/:id", { preHandler: app.adminOnly }, async (req, reply) => {
    const b = z.object({ ignore: z.boolean() }).parse(req.body);
    return (await decideGroup(idOf(req), b.ignore, who(req))) ? { ok: true } : reply.code(404).send({ error: "Not found" });
  });

  // ---- what needs a decision now ----
  app.get<{ Querystring: { server?: string; service?: string; limit?: string } }>("/api/ai/top", async (req) =>
    topView({ serverId: Number(req.query.server) || undefined, serviceId: Number(req.query.service) || undefined, limit: Math.min(200, Math.max(1, Number(req.query.limit) || 8)) }));
}
