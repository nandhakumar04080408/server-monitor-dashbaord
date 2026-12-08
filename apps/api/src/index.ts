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
import { tailers, tailSpec, maskSecrets, logFilesOf, apiMatcher, parseAccessLine } from "./omn/tailer.js";
import { loadRules, housekeeping } from "./alerts/engine.js";
import { hub } from "./realtime.js";
import { serverRoutes } from "./routes/servers.js";
import { miscRoutes } from "./routes/misc.js";
import { logRoutes } from "./routes/logs.js";
import { trafficRoutes } from "./routes/traffic.js";
import { cloudRoutes } from "./routes/cloud.js";
import { startAzureSync } from "./cloud/sync.js";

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
  return { ok: true, agents: manager.agents.size, ws: hub.count(), db: dbStats() };
});

await app.register(serverRoutes, { prefix: config.basePath });
await app.register(miscRoutes, { prefix: config.basePath });
await app.register(logRoutes, { prefix: config.basePath });
await app.register(trafficRoutes, { prefix: config.basePath });
await app.register(cloudRoutes, { prefix: config.basePath });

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
      let agent: ReturnType<typeof manager.get> | undefined, spec: { cmd: string; sudo: boolean } | null | undefined;
      let keep: (l: string) => boolean = () => true;
      let mask = (l: string) => l;
      if (msg.serviceId) {
        // API access log (Apache / Nginx): only this API's requests, secrets masked
        const svc: any = await one("SELECT * FROM omn_services WHERE id=$1", [Number(msg.serviceId)]);
        agent = svc?.server_id ? manager.get(svc.server_id) : undefined;
        if (agent && svc) {
          // one of the API's own log files only (default: its first access log)
          const files = logFilesOf(svc);
          const f = files.find((x) => x.path === msg.file) ?? files.find((x) => x.type === "access") ?? files[0];
          // an access log holds every site's requests: read far enough back that this API's recent ones are there at once (filtered below)
          spec = f ? tailSpec(agent.transport, f.path, f.type === "access" ? 20000 : Math.min(2000, Number(msg.lines) || 400)) : null;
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
        spec = p ? agent?.logCommand(p) : null;
      }
      if (!agent || !spec) { hub.send(client, "logs:error", { subId, error: "Logs are not available (server not connected or nothing to read)" }); return; }
      try {
        const stream = await agent.transport.stream(spec.cmd, { sudo: spec.sudo });
        let batch: string[] = [];
        const timer = setInterval(() => { if (batch.length) { hub.send(client, "logs:lines", { subId, lines: batch }); batch = []; } }, 300);
        stream.on("line", (l: string) => { if (batch.length < 2000 && keep(l)) batch.push(mask(l)); });
        stream.on("close", () => { clearInterval(timer); hub.send(client, "logs:end", { subId }); });
        client.subs.set(subId, () => { clearInterval(timer); stream.kill(); client.subs.delete(subId); });
      } catch (e: any) {
        hub.send(client, "logs:error", { subId, error: String(e.message ?? e) });
      }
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
await tailers.startAll();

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
