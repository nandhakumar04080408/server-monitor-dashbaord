import type { FastifyInstance } from "fastify";
import { one } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import { shQuote } from "../ssh/transport.js";
import { logFilesOf, apiMatcher } from "../omn/tailer.js";
import { searchFiles, searchStream, validateQuery, accessLineFilter, type Mode, type SearchFile, type SearchReq } from "../logs/search.js";

interface SearchQ {
  processId?: string; serviceId?: string; files?: string; q?: string; mode?: string; case?: string;
  from?: string; to?: string; page?: string; pageSize?: string; apiOnly?: string;
}

/** grep-like log search, run on the monitored server (nothing is downloaded but the matches and their context). */
export async function logRoutes(app: FastifyInstance) {
  /** Which files a source can search (for the file picker). */
  app.get<{ Querystring: { processId?: string; serviceId?: string } }>("/api/log-sources", async (req, reply) => {
    if (req.query.serviceId) {
      const s = one<any>("SELECT * FROM omn_services WHERE id=$1", [Number(req.query.serviceId)]);
      if (!s) return reply.code(404).send({ error: "API not found" });
      return logFilesOf(s).filter((f) => f.type !== "body").map((f) => ({ path: f.path, type: f.type }));   // raw audit log: not searchable (unmasked)
    }
    const p = one<any>("SELECT * FROM processes WHERE id=$1", [Number(req.query.processId)]);
    if (!p) return reply.code(404).send({ error: "Process not found" });
    const st = typeof p.state === "string" ? JSON.parse(p.state || "{}") : (p.state ?? {});
    if (p.kind === "pm2") return [st.out_log && { path: st.out_log, type: "app" }, st.err_log && { path: st.err_log, type: "error" }].filter(Boolean);
    return [{ path: p.kind === "systemd" ? `journal: ${p.key}` : "tmux screen", type: "app" }];
  });

  app.get<{ Querystring: SearchQ }>("/api/log-search", async (req, reply) => {
    const Q = req.query;
    const mode = (["phrase", "word", "regex"].includes(Q.mode ?? "") ? Q.mode : "phrase") as Mode;
    const text = (Q.q ?? "").trim();
    const invalid = validateQuery(text, mode);
    if (invalid) return reply.code(400).send({ error: invalid });
    const r: SearchReq = {
      q: text, mode, caseSensitive: Q.case === "1",
      from: Number(Q.from) || null, to: Number(Q.to) || null,
      page: Number(Q.page) || 1, pageSize: Math.min(50, Number(Q.pageSize) || 10),
    };
    const wanted = (Q.files ?? "").split("\n").map((x) => x.trim()).filter(Boolean);

    if (Q.serviceId) {
      const s = one<any>("SELECT * FROM omn_services WHERE id=$1", [Number(Q.serviceId)]);
      if (!s) return reply.code(404).send({ error: "API not found" });
      const agent = manager.get(s.server_id);
      if (!agent) return reply.code(409).send({ error: "Server is not connected" });
      const all = logFilesOf(s).filter((f) => f.type !== "body");
      // only files configured for this API can be searched (no arbitrary paths)
      const chosen = (wanted.length ? all.filter((f) => wanted.includes(f.path)) : all.filter((f) => f.type === "access"));
      if (!chosen.length) return reply.code(400).send({ error: "Choose at least one of this API's log files" });
      // an API only ever sees its own requests in its access logs (other sites / URLs: the server's web traffic view)
      const apiOnly = true;
      const filter = apiOnly ? accessLineFilter(apiMatcher(s)) : undefined;
      const files: SearchFile[] = chosen.map((f) => ({ path: f.path, type: f.type, label: f.path.split("/").pop()!, filter: f.type === "access" ? filter : undefined }));
      return searchFiles((c, t) => agent.exec(c, t), files, r);
    }

    const p = one<any>("SELECT * FROM processes WHERE id=$1", [Number(Q.processId)]);
    if (!p) return reply.code(404).send({ error: "Choose a process or an API to search" });
    const agent = manager.get(p.server_id);
    if (!agent) return reply.code(409).send({ error: "Server is not connected" });
    const st = typeof p.state === "string" ? JSON.parse(p.state || "{}") : (p.state ?? {});
    const exec = (c: string, t: number) => agent.exec(c, t);
    if (p.kind === "pm2") {
      const all = [st.out_log && { path: st.out_log as string, type: "app" }, st.err_log && { path: st.err_log as string, type: "error" }].filter(Boolean) as { path: string; type: string }[];
      const chosen = wanted.length ? all.filter((f) => wanted.includes(f.path)) : all;
      if (!chosen.length) return reply.code(400).send({ error: "This PM2 app has no log files" });
      return searchFiles(exec, chosen.map((f) => ({ ...f, label: f.type === "error" ? "error log" : "output log" })), r);
    }
    if (p.kind === "systemd") {
      const since = r.from ? `--since @${Math.floor(r.from / 1000)}` : "--since -7d";
      const until = r.to ? `--until @${Math.ceil(r.to / 1000)}` : "";
      return searchStream(exec, `journalctl -u ${shQuote(p.key)} ${since} ${until} --no-pager -o short-iso -n 200000`, `journal ${p.key}`, "app", r);
    }
    if (p.kind === "tmux" && st.socket) {
      const t = `${st.session}:${st.window}.${st.pane}`;
      return searchStream(exec, `tmux -S ${shQuote(st.socket)} capture-pane -p -J -t ${shQuote(t)} -S -20000`, "tmux screen", "app", r);
    }
    return reply.code(400).send({ error: "Nothing to search for this process" });
  });
}
