import type { FastifyReply } from "fastify";

/** Most downloads list at most this many requests: a longer period is cut, and the file says so. */
export const TEXT_ROW_LIMIT = 200_000;
/** A request list stops at about this size (bodies included), so a file still opens in an editor. */
export const TEXT_BYTE_LIMIT = 64 * 1024 * 1024;

/** Rows read newest first (ORDER BY ts DESC LIMIT TEXT_ROW_LIMIT + 1): the newest that fit the limits, in time order.
 *  A longer period never loses its last days: what is cut is the oldest part. */
export function newestFirst<T extends { ts: number }>(desc: T[], size: (r: T) => number): { shown: T[]; cut: boolean } {
  const out: T[] = [];
  let bytes = 0;
  for (const r of desc) {
    const n = size(r) + 120;
    if (out.length >= TEXT_ROW_LIMIT || (out.length && bytes + n > TEXT_BYTE_LIMIT)) return { shown: out.reverse(), cut: true };
    bytes += n; out.push(r);
  }
  return { shown: out.reverse(), cut: false };
}
/** The header line for a list cut by newestFirst. */
export const cutLine = (z: ReturnType<typeof zoneOf>, shown: { ts: number }[]) =>
  `Listed: the newest ${shown.length} requests, from ${shown.length ? z.at(shown[0].ts) : "-"}. Older ones of the period are counted above but not listed (the file would be too large): pick a shorter period on the page for them.`;

const HTTP_TEXT: Record<number, string> = {
  200: "OK", 201: "Created", 204: "No Content", 206: "Partial Content", 301: "Moved Permanently", 302: "Found", 304: "Not Modified",
  400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout", 409: "Conflict",
  413: "Payload Too Large", 415: "Unsupported Media Type", 422: "Unprocessable Content", 429: "Too Many Requests",
  500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout",
};
export const statusText = (s: number) => (HTTP_TEXT[s] ? `${s} ${HTTP_TEXT[s]}` : String(s));

/** Times in the viewer's zone: `tz` = minutes east of UTC (the browser's -getTimezoneOffset()). */
export function zoneOf(tzRaw: unknown) {
  const tz = Math.max(-840, Math.min(840, Math.round(Number(tzRaw) || 0)));
  const p2 = (n: number) => String(n).padStart(2, "0");
  const d = (msec: number) => new Date(msec + tz * 60_000);
  return {
    zone: `UTC${tz >= 0 ? "+" : "-"}${p2(Math.floor(Math.abs(tz) / 60))}:${p2(Math.abs(tz) % 60)}`,
    /** epoch ms → "YYYY-MM-DD HH:mm:ss" */
    at: (msec: number) => { const x = d(msec); return `${x.getUTCFullYear()}-${p2(x.getUTCMonth() + 1)}-${p2(x.getUTCDate())} ${p2(x.getUTCHours())}:${p2(x.getUTCMinutes())}:${p2(x.getUTCSeconds())}`; },
    /** epoch ms → "YYYYMMDD-HHmm", for file names */
    stamp: (msec: number) => { const x = d(msec); return `${x.getUTCFullYear()}${p2(x.getUTCMonth() + 1)}${p2(x.getUTCDate())}-${p2(x.getUTCHours())}${p2(x.getUTCMinutes())}`; },
  };
}

type Cell = string | number | null | undefined;
/** A header block, then fixed-width columns; the last column (the request URL) is never cut.
 *  `notes[i]`: lines printed under row i, indented (e.g. the request body). */
export function textTable(head: (string | null | false)[], cols: string[], rows: Cell[][], empty: string, notes?: (string[] | null)[]): string {
  const cell = (v: Cell) => (v == null || v === "" ? "-" : String(v));
  const w = cols.map((c) => c.length);
  for (const r of rows) for (let i = 0; i < cols.length - 1; i++) w[i] = Math.min(48, Math.max(w[i], cell(r[i]).length));
  const line = (r: Cell[]) => r.map((v, i) => (i === cols.length - 1 ? cell(v) : cell(v).slice(0, w[i]).padEnd(w[i]))).join("  ").trimEnd();
  return [
    ...head.filter((h): h is string => typeof h === "string"), "",
    line(cols), line(cols.map((c, i) => "-".repeat(i === cols.length - 1 ? Math.max(c.length, 7) : w[i]))),
    ...(rows.length ? rows.flatMap((r, i) => [line(r), ...(notes?.[i] ?? []).map((n) => `      ${n}`)]) : [empty]), "",
  ].join("\n");
}

export type AlertRow = { title: string; message: string; severity: string; status: string; created_at: number; updated_at: number; resolved_at: number | null; occurrences: number; api: string | null };
/** SQL: alerts open at any time in [from, to] (epoch s), newest first; `where` narrows them (alias a, o = its API). */
export const alertsSql = (where: string) => `SELECT a.title, a.message, a.severity, a.status, a.created_at, a.updated_at, a.resolved_at, a.occurrences, o.name AS api
  FROM alerts a LEFT JOIN omn_services o ON o.id = a.service_id
  WHERE (${where}) AND a.created_at <= $2 AND COALESCE(a.resolved_at, a.updated_at) >= $1
  ORDER BY a.created_at DESC LIMIT 500`;

/** The alerts raised in the period, as they appeared in the dashboard (alert pane / alert history). */
export function alertLines(z: ReturnType<typeof zoneOf>, alerts: AlertRow[]): string[] {
  if (!alerts.length) return ["Alerts in this period: none"];
  const out = [`Alerts in this period (${alerts.length}${alerts.length >= 500 ? ", newest 500" : ""}):`];
  for (const a of alerts) {
    const end = a.resolved_at ? `resolved ${z.at(a.resolved_at)}` : a.status === "acknowledged" ? "acknowledged, not resolved yet" : a.status === "dismissed" ? "dismissed" : "still open";
    out.push(
      `  [${a.severity.toUpperCase()}] ${a.title}${a.api && !a.title.includes(a.api) ? ` (${a.api})` : ""}`,
      `      raised ${z.at(a.created_at)} · last seen ${z.at(a.updated_at)} · ${end}${a.occurrences > 1 ? ` · repeated ${a.occurrences}×` : ""}`,
      ...a.message.split("\n").filter((l) => l.trim()).map((l) => `      ${l.trim()}`),
    );
  }
  return out;
}

/** The lines printed under a request for its body (see omn/payloads.ts). */
export function bodyNote(p: { content_type: string | null; truncated: boolean; body: string } | null): string[] | null {
  if (!p) return null;
  return [`body${p.content_type ? ` (${p.content_type})` : ""}: ${p.body.replace(/\s*\n\s*/g, " ")}${p.truncated ? "  [cut at 8 KB]" : ""}`];
}
export const bodyHeader = (capture: boolean) => capture
  ? "Request bodies: from the ModSecurity audit log (only the requests it keeps), passwords / tokens / keys masked as ***."
  : "Request bodies: not collected — no \"body\" log (ModSecurity audit log) is set on these APIs.";

export function sendText(reply: FastifyReply, name: string, body: string) {
  const file = name.replace(/[^\w.-]+/g, "-");
  reply.header("content-type", "text/plain; charset=utf-8").header("content-disposition", `attachment; filename="${file}"`);
  return body;
}
