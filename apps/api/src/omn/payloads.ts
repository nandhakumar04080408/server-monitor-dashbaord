import { createHash } from "node:crypto";
import { q, run, tx } from "../db/index.js";
import { manager } from "../monitor/manager.js";
import type { RemoteStream } from "../ssh/transport.js";
import { methodSql } from "./endpoint.js";
import { apiMatcher, logFilesOf, maskSecrets, tailSpec, type Svc } from "./tailer.js";

/**
 * Request bodies from Apache's ModSecurity audit log (Serial, Native format, parts A B C/I F Z), set on an API as a
 * "body" log file. Apache writes nothing of a request body to its access log; ModSecurity can, for the requests its
 * audit log is set to keep (e.g. only 4xx / 5xx answers). Each body is matched to its API like an access-log line
 * (virtual host + URL filter), its sensitive fields masked, and kept for the retention period.
 */

// A request body is kept whole, however large: how much of it the audit log holds is set on the server
// (SecRequestBodyNoFilesLimit, docs/request-bodies.md). This ceiling only shields the dashboard's memory from a misconfigured one.
const MAX_BODY = 64 * 1024 * 1024;   // characters
const MAX_PER_MIN = 200;             // bodies kept per API per minute
const READ_BACK_LINES = 5000;        // lines of the audit log read again when its tail (re)starts: recent bodies survive a restart
const MONTHS: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const BOUNDARY = /^--([0-9A-Za-z]+)-([A-Z])--$/;
const A_LINE = /^\[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.\d+)? ([+-])(\d{2})(\d{2})\] \S+ (\S+)/;

export interface Payload { uid: string; ts: number; method: string; path: string; vhost: string; ip: string | null; status: number | null; contentType: string | null; body: string; truncated: boolean }

// ---------------- parsing ----------------

/** Reads audit-log lines one at a time; calls `done` with each complete entry that carries a request body. */
export function auditParser(done: (p: Payload) => void) {
  let cur: { head: string; parts: Map<string, string[]>; part: string; size: number; cut: boolean } | null = null;
  return (line: string) => {
    const m = BOUNDARY.exec(line.trimEnd());
    if (m) {
      const part = m[2];
      if (part === "A") cur = { head: "", parts: new Map(), part, size: 0, cut: false };
      else if (cur) {
        cur.part = part;
        if (part === "Z") { const p = toPayload(cur.parts, cur.cut); cur = null; if (p) done(p); }
      }
      return;
    }
    if (!cur) return;
    const list = cur.parts.get(cur.part) ?? cur.parts.set(cur.part, []).get(cur.part)!;
    // by size, not by lines: a pretty-printed JSON body has thousands of them
    if ((cur.size += line.length + 1) <= MAX_BODY + 65536) list.push(line); else cur.cut = true;
  };
}

function toPayload(parts: Map<string, string[]>, cut = false): Payload | null {
  const a = (parts.get("A") ?? []).find((l) => l.trim());
  const b = parts.get("B") ?? [];
  const raw = (parts.get("C") ?? parts.get("I") ?? []).join("\n").trim();
  if (!a || !b.length || !raw) return null;
  const t = A_LINE.exec(a);
  const req = /^(\S+) (\S+)/.exec(b[0] ?? "");
  if (!t || !req) return null;
  const tzo = (+t[8] * 60 + +t[9]) * (t[7] === "+" ? 1 : -1);
  const ts = Math.floor((Date.UTC(+t[3], MONTHS[t[2]] ?? 0, +t[1], +t[4], +t[5], +t[6]) - tzo * 60000) / 1000);
  const header = (name: string) => {
    for (const l of b.slice(1)) { if (!l.trim()) break; const i = l.indexOf(":"); if (i > 0 && l.slice(0, i).trim().toLowerCase() === name) return l.slice(i + 1).trim(); }
    return null;
  };
  const status = Number(/^HTTP\/\S+ (\d{3})/.exec((parts.get("F") ?? [])[0] ?? "")?.[1]) || null;
  const contentType = header("content-type")?.slice(0, 120) ?? null;
  const red = redact(raw, contentType);
  return {
    uid: createHash("sha1").update(a).digest("hex").slice(0, 20), ts, method: req[1].slice(0, 16), path: maskSecrets(req[2]).slice(0, 600),
    vhost: (header("host") ?? "").replace(/:\d+$/, "").toLowerCase(), ip: t[10] ?? null, status, contentType,
    body: red.slice(0, MAX_BODY), truncated: cut || red.length > MAX_BODY,
  };
}

// ---------------- masking ----------------

/** Field names whose values never leave the server unmasked (passwords, tokens, keys, card data …). */
export function isSensitiveKey(key: string): boolean {
  const k = key.toLowerCase().replace(/[^a-z0-9]/g, "");
  return /(password|passwd|passphrase|secret|token|otp|apikey|accesskey|privatekey|authorization|credential|cvv|cvc|cardnumber|ssn|sessionid|cookie)$/.test(k)
    || /^(pin|pass|pwd|auth|key|signature|card)$/.test(k);
}

/** The body with the values of sensitive fields replaced by "***" (JSON, form-encoded, else best effort on key=value / "key": "value"). */
export function redact(body: string, contentType: string | null): string {
  const s = body.trim();
  if (/^[[{]/.test(s)) {
    try {
      const walk = (v: unknown): unknown => Array.isArray(v) ? v.map(walk)
        : v && typeof v === "object" ? Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, isSensitiveKey(k) && x != null && typeof x !== "object" ? "***" : walk(x)]))
        : v;
      return JSON.stringify(walk(JSON.parse(s)));
    } catch { /* not valid JSON (e.g. cut by ModSecurity's body limit): fall through */ }
  }
  if (/x-www-form-urlencoded/i.test(contentType ?? "") || /^[\w.%[\]-]+=[^\s]*(&[\w.%[\]-]+=[^\s]*)*$/.test(s)) {
    return s.split("&").map((kv) => {
      const i = kv.indexOf("=");
      if (i < 0) return kv;
      let k = kv.slice(0, i);
      try { k = decodeURIComponent(k.replace(/\+/g, " ")); } catch { /* keep as is */ }
      return isSensitiveKey(k.replace(/\[.*$/, "")) ? `${kv.slice(0, i)}=***` : kv;
    }).join("&");
  }
  return s
    .replace(/("([^"\\]{1,64})"\s*:\s*)"(?:[^"\\]|\\.)*"/g, (m, pre, k) => (isSensitiveKey(k) ? `${pre}"***"` : m))
    .replace(/(^|[\s&;,])([\w.-]{1,64})=([^\s&;,]*)/g, (m, sep, k) => (isSensitiveKey(k) ? `${sep}${k}=***` : m));
}

// ---------------- matching (SQL) ----------------

/** SQL: the body of request row `r` (api_requests, endpoint row `e`) as JSON {ct, tr, body}, or NULL — same API, ±2 s,
 *  same method and URL; the one with the same answer and client first. */
// (SQLite's ORDER BY in a subquery cannot see the outer row: the best match is the min() of "<8-digit score><json>")
export const payloadSql = (r = "r", e = "e") => `(SELECT substr(min(printf('%08d', (p.status IS NOT ${r}.status) * 100000 + abs(p.ts - ${r}.ts) * 10 + (p.client_ip IS NOT ${r}.client_ip))
      || json_object('ct', p.content_type, 'tr', p.truncated, 'body', p.body)), 9) FROM api_payloads p
    WHERE p.service_id = ${r}.service_id AND p.ts BETWEEN ${r}.ts - 2 AND ${r}.ts + 2 AND p.method = ${methodSql(`${r}.method`)} AND p.path = COALESCE(${r}.path, ${e}.endpoint))`;

export interface PayloadOut { content_type: string | null; truncated: boolean; body: string }
export function parsePayload(v: unknown): PayloadOut | null {
  if (typeof v !== "string") return null;
  try { const j = JSON.parse(v); return { content_type: j.ct ?? null, truncated: !!j.tr, body: String(j.body ?? "") }; } catch { return null; }
}

/** APIs (of these) that have a "body" log file set, i.e. whose request bodies are collected. */
export function bodyCaptureIds(ids: number[]): Set<number> {
  if (!ids.length) return new Set();
  return new Set(q<{ id: number; log_files: string; log_path: string }>(`SELECT id, log_files, log_path FROM omn_services WHERE id IN (${ids.map(Number).join(",")})`)
    .filter((s) => logFilesOf(s).some((f) => f.type === "body")).map((s) => s.id));
}

// ---------------- tailing ----------------

interface Tail {
  stream: RemoteStream | null; services: { id: number; match: (path: string, vhost: string) => boolean }[]; retry?: NodeJS.Timeout; stopped: boolean;
  starting?: boolean; fails: number;
}
/** Wait before restarting a tail that ended / failed `fails` times in a row: 15 s … at most 5 min, ±20 %. */
const retryDelay = (fails: number) => Math.min(300_000, 15_000 * 2 ** Math.max(0, fails - 1)) * (0.8 + Math.random() * 0.4);

class PayloadTails {
  private tails = new Map<string, Tail>();       // `${serverId}|${path}`
  private pending: (Payload & { sid: number })[] = [];
  private perMin = new Map<string, number>();    // `${sid}|${minute}` → bodies kept
  private timer: NodeJS.Timeout | null = null;

  /** Start / stop / re-point one tail per (server, body log) for the APIs given (the enabled ones). */
  sync(svcs: Svc[]) {
    const groups = new Map<string, Tail["services"]>();
    for (const s of svcs) for (const f of logFilesOf(s)) {
      if (f.type !== "body" || s.server_id == null) continue;
      const k = `${s.server_id}|${f.path}`;
      (groups.get(k) ?? groups.set(k, []).get(k)!).push({ id: s.id, match: apiMatcher(s) });
    }
    for (const [k, t] of [...this.tails]) if (!groups.has(k)) { this.stop(t); this.tails.delete(k); }
    for (const [k, list] of groups) {
      const t = this.tails.get(k);
      if (t) t.services = list; else void this.start(k, list);   // one tail per (server, file): a running one is kept
    }
    this.timer ??= setInterval(() => this.flush(), 5000);
  }

  private stop(t: Tail) { t.stopped = true; if (t.retry) clearTimeout(t.retry); t.retry = undefined; t.stream?.kill(); t.stream = null; }

  private async start(key: string, services: Tail["services"]) {
    const serverId = Number(key.split("|")[0]), path = key.slice(key.indexOf("|") + 1);
    let t = this.tails.get(key);
    if (!t) { t = { stream: null, services, stopped: false, fails: 0 }; this.tails.set(key, t); }
    t.services = services;
    if (t.stream || t.starting) return;
    const e = t;
    e.retry = undefined;
    e.starting = true;
    const gone = () => e.stopped || this.tails.get(key) !== e;
    const again = () => {
      if (gone() || e.retry) return;
      e.fails++;
      e.retry = setTimeout(() => { e.retry = undefined; if (!gone()) void this.start(key, e.services); }, retryDelay(e.fails));
    };
    try {
      const stream = await manager.logStream(serverId, (tr) => tailSpec(tr, path, READ_BACK_LINES));
      if (!stream) return again();
      if (gone()) { stream.kill(); return; }
      e.stream = stream;
      const startedAt = Date.now();
      stream.on("line", auditParser((p) => this.take(e, p)));
      stream.on("close", () => {
        if (e.stream === stream) e.stream = null;
        if (Date.now() - startedAt > 120_000) e.fails = 0;
        again();
      });
    } catch {
      again();
    } finally {
      e.starting = false;
    }
  }

  private take(t: Tail, p: Payload) {
    for (const s of t.services) {
      if (!s.match(p.path, p.vhost)) continue;
      const k = `${s.id}|${Math.floor(p.ts / 60)}`;
      const n = this.perMin.get(k) ?? 0;
      if (n >= MAX_PER_MIN) continue;
      this.perMin.set(k, n + 1);
      this.pending.push({ ...p, sid: s.id });
    }
  }

  flush() {
    if (this.perMin.size > 5000) this.perMin.clear();
    if (!this.pending.length) return;
    const rows = this.pending; this.pending = [];
    try {
      tx(() => {
        for (const p of rows) run(`INSERT OR IGNORE INTO api_payloads(service_id, uid, ts, method, path, client_ip, status, content_type, body, truncated)
          SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10 WHERE EXISTS (SELECT 1 FROM omn_services WHERE id=$1 AND NOT deleting)`,
          [p.sid, p.uid, p.ts, p.method, p.path, p.ip, p.status, p.contentType, p.body, p.truncated ? 1 : 0]);
      });
    } catch (e) { console.error("payload flush", e); }
  }
}

export const payloadTails = new PayloadTails();
