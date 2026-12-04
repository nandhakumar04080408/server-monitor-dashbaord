import { q, one } from "../db/index.js";
import { emptyHist, mergeHist, histPercentile, MIN_P95_SAMPLES } from "./endpoint.js";

export interface WindowSummary {
  total: number; ok: number; err_4xx: number; err_5xx: number; empty_200: number; failed: number;
  success_rate: number | null; error_rate: number | null;
  avg_ms: number | null; p95_ms: number | null; p95_samples: number; p95_note: string | null; max_ms: number | null;
  timed: number;   // requests whose log line carried a duration
}

const inList = (ids: number[]) => `(${ids.map((n) => Number(n) | 0).join(",") || "NULL"})`;

/** Exact totals for one or more APIs over [from, to) (unix s, minute buckets). Percentiles from the merged latency histogram. */
export function windowSummary(serviceIds: number[], from: number, to: number): WindowSummary {
  const ids = inList(serviceIds);
  const r = one<any>(`SELECT COALESCE(sum(total),0) AS total, COALESCE(sum(ok),0) AS ok, COALESCE(sum(err_4xx),0) AS err_4xx,
      COALESCE(sum(err_5xx),0) AS err_5xx, COALESCE(sum(empty_200),0) AS empty_200,
      sum(avg_ms * lat_n) FILTER (WHERE avg_ms IS NOT NULL AND lat_n > 0) AS lat_sum, COALESCE(sum(lat_n),0) AS lat_n,
      sum(avg_ms * total) FILTER (WHERE avg_ms IS NOT NULL AND lat_n = 0) AS old_lat_sum, sum(total) FILTER (WHERE avg_ms IS NOT NULL AND lat_n = 0) AS old_lat_n,
      max(max_ms) AS max_ms
    FROM api_stats WHERE service_id IN ${ids} AND bucket >= $1 AND bucket < $2`, [from, to]);
  const hist = emptyHist();
  for (const h of q<{ hist: string }>(`SELECT hist FROM api_stats WHERE service_id IN ${ids} AND bucket >= $1 AND bucket < $2 AND hist IS NOT NULL`, [from, to])) mergeHist(hist, h.hist);
  const latSum = (r?.lat_sum ?? 0) + (r?.old_lat_sum ?? 0), latN = (r?.lat_n ?? 0) + (r?.old_lat_n ?? 0);
  const p = histPercentile(hist, 0.95, r?.max_ms ?? null);
  const failed = (r?.err_4xx ?? 0) + (r?.err_5xx ?? 0) + (r?.empty_200 ?? 0);
  const total = r?.total ?? 0;
  return {
    total, ok: r?.ok ?? 0, err_4xx: r?.err_4xx ?? 0, err_5xx: r?.err_5xx ?? 0, empty_200: r?.empty_200 ?? 0, failed,
    success_rate: total ? ((total - failed) / total) * 100 : null, error_rate: total ? (failed / total) * 100 : null,
    avg_ms: latN ? Math.round((latSum / latN) * 10) / 10 : null,
    p95_ms: p.value, p95_samples: p.samples, max_ms: r?.max_ms ?? null, timed: latN,
    p95_note: p.value != null ? null : !total ? "No requests in this period"
      : !latN ? "The access log has no response time (%D / $request_time) — percentiles need it"
      : `Only ${p.samples} timed request${p.samples === 1 ? "" : "s"} — at least ${MIN_P95_SAMPLES} are needed for a meaningful 95th percentile`,
  };
}

/** Exact count per HTTP status code. */
export function statusCodes(serviceIds: number[], from: number, to: number) {
  return q<{ status: number; n: number }>(`SELECT status, sum(n) AS n FROM api_status_counts WHERE service_id IN ${inList(serviceIds)} AND bucket >= $1 AND bucket < $2
    GROUP BY status ORDER BY n DESC`, [from, to]);
}

/** Endpoints by traffic (exact, from per-minute endpoint stats). */
export function endpointTable(serviceIds: number[], from: number, to: number, opts: { limit?: number; offset?: number; q?: string; sort?: string } = {}) {
  const sort = opts.sort === "failed" ? "failed DESC, total DESC" : opts.sort === "slow" ? "avg_ms DESC NULLS LAST" : "total DESC";
  const qf = opts.q ? "AND e.endpoint LIKE $3" : "";
  const args: unknown[] = [from, to, ...(opts.q ? [`%${opts.q}%`] : [])];
  // aggregate per endpoint id first, then attach the name (endpoint names are stored once, in api_endpoints)
  const rows = q<any>(`SELECT e.endpoint, sum(s.total) AS total, sum(s.ok) AS ok, sum(s.err_4xx) AS err_4xx, sum(s.err_5xx) AS err_5xx, sum(s.empty_200) AS empty_200,
      sum(s.err_4xx + s.err_5xx + s.empty_200) AS failed, round(sum(s.lat_sum) * 1.0 / NULLIF(sum(s.lat_n), 0), 1) AS avg_ms, max(s.max_ms) AS max_ms,
      max(s.bucket) * 1000 AS last_ms
    FROM api_endpoint_stats s JOIN api_endpoints e ON e.id = s.ep_id
    WHERE s.service_id IN ${inList(serviceIds)} AND s.bucket >= $1 AND s.bucket < $2 ${qf}
    GROUP BY s.ep_id ORDER BY ${sort} LIMIT ${Math.min(500, opts.limit ?? 10)} OFFSET ${Math.max(0, opts.offset ?? 0)}`, args);
  const total = one<{ n: number }>(`SELECT count(DISTINCT s.ep_id) AS n FROM api_endpoint_stats s JOIN api_endpoints e ON e.id = s.ep_id
    WHERE s.service_id IN ${inList(serviceIds)} AND s.bucket >= $1 AND s.bucket < $2 ${qf}`, args)?.n ?? 0;
  return { rows, total };
}

/** Status class filter for request rows. */
export function statusCond(status: string | undefined, emptyBytes = 0): string {
  switch (status) {
    case "ok": return emptyBytes > 0 ? `AND status < 400 AND NOT (status = 200 AND bytes < ${emptyBytes | 0})` : "AND status < 400";
    case "failed": return emptyBytes > 0 ? `AND (status >= 400 OR (status = 200 AND bytes < ${emptyBytes | 0}))` : "AND status >= 400";
    case "2xx": return "AND status BETWEEN 200 AND 299";
    case "3xx": return "AND status BETWEEN 300 AND 399";
    case "4xx": return "AND status BETWEEN 400 AND 499";
    case "5xx": return "AND status >= 500";
    case "empty_200": return `AND status = 200 AND bytes < ${Math.max(1, emptyBytes | 0)}`;
    default: return /^\d{3}$/.test(status ?? "") ? `AND status = ${Number(status)}` : "";
  }
}

/** Glob for an endpoint pattern from /endpoints (":n" / ":id" match any one segment). */
export const endpointGlob = (e: string) => e.replace(/[[\]*?]/g, "").replace(/:(n|id)(?=\/|$)/g, "*");

/** api_endpoints id of an endpoint name of one API (null = never seen). */
export function endpointId(serviceId: number, endpoint: string): number | null {
  return one<{ id: number }>("SELECT id FROM api_endpoints WHERE service_id=$1 AND endpoint=$2", [serviceId, endpoint])?.id ?? null;
}
