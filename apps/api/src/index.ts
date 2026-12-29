import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import cors from "@fastify/cors";
import jwt from "@fastify/jwt";
import websocket from "@fastify/websocket";
import fastifyStatic from "@fastify/static";
import { existsSync } from "node:fs";
import { ZodError } from "zod";
import { config } from "./config.js";
import { migrate, one, db, retention, dbStats } from "./db/index.js";
import { resumePurges } from "./db/purge.js";
import { manager } from "./monitor/manager.js";
import { tailers, tailSpec, recentLines, maskSecrets, logFilesOf, apiMatcher, parseAccessLine } from "./omn/tailer.js";
import { liveLogs } from "./monitor/live-logs.js";
import { loadRules, housekeeping } from "./alerts/engine.js";
import { hub } from "./realtime.js";
import { serverRoutes } from "./routes/servers.js";
import { miscRoutes } from "./routes/misc.js";
import { logRoutes } from "./routes/logs.js";
import { trafficRoutes } from "./routes/traffic.js";
import { cloudRoutes } from "./routes/cloud.js";
import { startAzureSync } from "./cloud/sync.js";
import { aiRoutes } from "./routes/ai.js";
import { startAiReports } from "./ai/reports.js";
import { startInsights } from "./ai/insights.js";
import { startGuard } from "./sec/guard.js";
import { startBehaviour } from "./ai/behaviour.js";
import { startCauses } from "./ai/causes.js";
import { securityRoutes } from "./routes/security.js";

declare module "fastify" {
  interface FastifyInstance { adminOnly: (req: FastifyRequest, reply: FastifyReply) => Promise<void> }
}

const app = Fastify({ logger: { level: config.logLevel }, bodyLimit: 2 * 1024 * 1024 });

// A monitoring dashboard must never die because one server misbehaves (a dropped SSH socket, a DB hiccup
// inside a background task). Without these, Node exits and PM2 restarts the dashboard — which then shows up
// as a "PM2 restarted" event. Log and keep running instead.
process.on("unhandledRejection", (e) => app.log.error({ err: e }, "unhandled promise rejection (ignored)"));
process.on("uncaughtException", (e) => app.log.error({ err: e }, "uncaught exception (ignored)"));

await app.register(cors, { origin: true, credentials: true });
await app.register(jwt, { secret: config.jwtSecret });
await app.register(websocket);

app.decorate("adminOnly", async (req: FastifyRequest, reply: FastifyReply) => {
  if ((req.user as any)?.role !== "admin") reply.code(403).send({ error: "Admin role required" });
});

// Every /api route requires a JWT except the ones flagged public
app.addHook("onRequest", async (req, reply) => {
  const url = req.url.replace(config.basePath, "");
  if (!url.startsWith("/api/") || url.startsWith("/api/ws") || url === "/api/health") return;
  if ((req.routeOptions.config as any)?.public) return;
  try { await req.jwtVerify(); } catch { reply.code(401).send({ error: "Please sign in" }); }
});

app.setErrorHandler((err: any, _req, reply) => {
  if (err instanceof ZodError) return reply.code(400).send({ error: err.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ") });
  if (String(err.code ?? "").startsWith("SQLITE_CONSTRAINT_UNIQUE")) return reply.code(409).send({ error: "That name / token already exists" });
  app.log.error(err);
  reply.code((err as any).statusCode ?? 500).send({ error: err.message });
});

app.get(`${config.basePath}/api/health`, async () => {
  // counts only (this route is public): what the dashboard holds open on the servers' side
  const pools = manager.logPoolStatus();
  const logs = { connections: pools.reduce((n, p) => n + p.connections, 0), channels: pools.reduce((n, p) => n + p.channels, 0),
    tails: tailers.status().filter((t) => t.connected).length, liveViews: liveLogs.status().length };
  return { ok: true, agents: manager.agents.size, ws: hub.count(), db: dbStats(), logs };
});

await app.register(serverRoutes, { prefix: config.basePath });
await app.register(miscRoutes, { prefix: config.basePath });
await app.register(logRoutes, { prefix: config.basePath });
await app.register(trafficRoutes, { prefix: config.basePath });
await app.register(cloudRoutes, { prefix: config.basePath });
await app.register(aiRoutes, { prefix: config.basePath });
await app.register(securityRoutes, { prefix: config.basePath });

// ---------------- WebSocket: live updates + log streaming ----------------
app.get<{ Querystring: { token?: string } }>(`${config.basePath}/api/ws`, { websocket: true }, async (socket, req) => {
  let user: any;
  try { user = app.jwt.verify(req.query.token ?? ""); } catch { socket.close(4401, "unauthorized"); return; }
  const client = hub.add(socket as any, user.username);
  for (const a of manager.agents.values()) hub.send(client, "server:live", a.live);

  socket.on("message", async (raw: Buffer) => {
    let msg: any;
    try { msg = JSON.parse(raw.toString()); } catch { return; }
    if (msg.type === "logs:subscribe") {
      const subId = String(msg.subId ?? msg.processId ?? msg.serviceId);
      client.subs.get(subId)?.();
      // registered at once: an unsubscribe, a second subscribe or the tab closing while this one starts stops it too
      let stopped = false, timer: NodeJS.Timeout | null = null;
      const cleanups: (() => void)[] = [];
      let batch: string[] = [];
      const flush = () => { if (batch.length) { hub.send(client, "logs:lines", { subId, lines: batch }); batch = []; } };
      const stop = () => {
        if (stopped) return;
        stopped = true;
        if (timer) clearInterval(timer);
        for (const c of cleanups) { try { c(); } catch { /* */ } }
        if (client.subs.get(subId) === stop) client.subs.delete(subId);
      };
      client.subs.set(subId, stop);
      const fail = (error: string) => { if (!stopped) { stop(); hub.send(client, "logs:error", { subId, error }); } };
      const end = () => { if (!stopped) { flush(); stop(); hub.send(client, "logs:end", { subId }); } };

      let agent: ReturnType<typeof manager.get> | undefined, serverId = 0;
      let file: { path: string; lines: number; access: boolean } | null = null, cmd: { cmd: string; sudo: boolean } | null | undefined;
      let keep: (l: string) => boolean = () => true;
      let mask = (l: string) => l;
      if (msg.serviceId) {
        // API access log (Apache / Nginx): only this API's requests, secrets masked
        const svc: any = await one("SELECT * FROM omn_services WHERE id=$1", [Number(msg.serviceId)]);
        agent = svc?.server_id ? manager.get(svc.server_id) : undefined;
        if (agent && svc) {
          serverId = svc.server_id;
          // one of the API's own log files only (default: its first access log)
          // never the raw ModSecurity audit log ("body"): it holds unmasked headers and bodies — only its masked copies are shown
          const files = logFilesOf(svc).filter((x) => x.type !== "body");
          const f = files.find((x) => x.path === msg.file) ?? files.find((x) => x.type === "access") ?? files[0];
          // an access log holds every site's requests: read far enough back that this API's recent ones are there at once (filtered below)
          if (f) file = { path: f.path, lines: f.type === "access" ? 20000 : Math.min(2000, Number(msg.lines) || 400), access: f.type === "access" };
          // access log: only this API's requests (virtual host + URL filter), never the rest of the file
          if (f?.type === "access") {
            const match = apiMatcher(svc);
            keep = (l) => { const a = parseAccessLine(l); return !!a && match(a.path, a.vhost); };
          }
          mask = maskSecrets;
        }
      } else {
        const p: any = await one("SELECT * FROM processes WHERE id=$1", [Number(msg.processId)]);
        agent = p ? manager.get(p.server_id) : undefined;
        serverId = p?.server_id ?? 0;
        cmd = p ? agent?.logCommand(p) : null;
      }
      if (stopped) return;
      if (!agent || (!file && !cmd)) return fail("Logs are not available (server not connected or nothing to read)");
      const push = (l: string) => { if (!stopped && batch.length < 2000 && keep(l)) batch.push(mask(l)); };
      timer = setInterval(flush, 300);

      // An access log the collector already tails: its lines are shown from there (no second tail on the server),
      // after the file's last lines read once.
      if (file?.access) {
        let held: string[] | null = [];   // live lines that come while the last lines are read
        const unwatch = tailers.watch(serverId, file.path, { line: (l) => { if (held) { if (held.length < 5000) held.push(l); } else push(l); }, end });
        if (unwatch) {
          cleanups.push(unwatch);
          try {
            const hist = await recentLines(serverId, file.path, file.lines);
            if (stopped) { hist?.kill(); return; }
            if (hist) {
              cleanups.push(() => hist.kill());
              hist.on("line", push);
              await new Promise<void>((r) => hist.on("close", () => r()));
            }
          } catch { /* the history only: live lines still come */ }
          for (const l of held ?? []) push(l);
          held = null;
          return;
        }
      }
      // any other log: one command on the server per log, shared by every tab showing it
      const f = file, c = cmd;
      const key = f ? `file|${f.lines}|${f.path}` : `cmd|${c!.sudo ? 1 : 0}|${c!.cmd}`;
      cleanups.push(liveLogs.subscribe(serverId, key, f?.lines ?? 2000,
        () => manager.logStream(serverId, (t) => f ? tailSpec(t, f.path, f.lines) : c!),
        { line: push, end, error: fail }));
    } else if (msg.type === "logs:unsubscribe") {
      client.subs.get(String(msg.subId))?.();
    }
  });
});

// ---------------- static web UI ----------------
if (existsSync(config.webDist)) {
  await app.register(fastifyStatic, { root: config.webDist, prefix: config.basePath + "/" || "/" });
  app.setNotFoundHandler((req, reply) => {
    if (req.url.includes("/api/")) return reply.code(404).send({ error: "Not found" });
    return reply.sendFile("index.html");
  });
}

// ---------------- boot ----------------
migrate((m) => app.log.info(m));
resumePurges((m) => app.log.warn(m));
await loadRules();
await app.listen({ port: config.port, host: config.host });
await manager.startAll();
startAzureSync((m) => app.log.warn(m));
startAiReports((m) => app.log.warn(m));
startInsights((m) => app.log.warn(m));
await tailers.startAll();
startGuard((m) => app.log.warn(m));
startBehaviour((m) => app.log.warn(m));
startCauses((m) => app.log.warn(m));

setInterval(() => void housekeeping().catch(() => {}), 60_000);
// 7-day retention: hourly, chunked deletes + incremental vacuum + WAL truncate
const runRetention = () => {
  try {
    const d = retention(config.retentionDays);
    app.log.info({ deleted: d, db: dbStats() }, "retention done");
  } catch (e) { app.log.error(e); }
};
setTimeout(runRetention, 60_000);
setInterval(runRetention, 3600_000);

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, async () => {
    await manager.stopAll();
    await app.close();
    db.close();
    process.exit(0);
  });
}
