/** /v1/users/123/orders?x=1 → /v1/users/:id/orders — groups requests per endpoint (ids and numbers collapsed).
 *  A segment that holds a digit and looks like an id (4+ characters, or with _ / -) is an id too:
 *  /gtfsroutes/api/routes/f11_66_1089_1785576/schedule → /gtfsroutes/api/routes/:id/schedule. Versions ("v2") stay. */
const ID_SEG = /^(?!v\d+(\.\d+)?$)(?=[^/]*\d)[\w.~%@:+-]{4,}$|^(?!v\d+$)(?=[^/]*\d)[\w.~%@:+]*[_-][\w.~%@:+-]*$/i;
export function normalizeEndpoint(path: string): string {
  const p = (String(path ?? "").split("?")[0] || "/")
    .replace(/\/[0-9a-f]{8}-[0-9a-f-]{27,}(?=\/|$)/gi, "/:id")
    .replace(/\/[0-9a-f]{16,}(?=\/|$)/gi, "/:id")
    .replace(/\/-?\d+(\.\d+)?(?=\/|$)/g, "/:id");   // numbers are ids too: /routes/0001 and /routes/f11_66 → one endpoint
  // ":n" = the number placeholder of older versions: one placeholder only, so old and new names merge
  return p.split("/").map((seg) => (seg === ":n" || (seg && !seg.startsWith(":") && ID_SEG.test(seg)) ? ":id" : seg)).join("/").slice(0, 200);
}

/** Path group of a request: its first path segment, plus a version / "api" segment right after it.
 *  "/neapi/v2/search?x" → "/neapi/v2/" · "/getapi/offline/all" → "/getapi/" · "/" → "/" · "/favicon.ico" → "/favicon.ico" */
export function endpointGroup(path: string): string {
  const segs = (String(path ?? "").split("?")[0] || "/").split("/").filter(Boolean);
  if (!segs.length) return "/";
  const first = segs[0].slice(0, 60);
  if (segs.length === 1) return `/${first}`;   // a file or page at the top level
  const second = segs[1];
  return /^(v\d+(\.\d+)?|api|rest|graphql)$/i.test(second) ? `/${first}/${second}/` : `/${first}/`;
}

// ---- Latency histogram (per minute, merged for any range) → percentiles from real request durations ----
/** Upper bounds (ms) of the histogram bins; the last bin is open-ended. */
export const HIST_BOUNDS = [1, 2, 5, 10, 20, 50, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 3000, 5000, 7500, 10000, 15000, 30000, 60000];
export const MIN_P95_SAMPLES = 20;

export function histIndex(ms: number): number {
  for (let i = 0; i < HIST_BOUNDS.length; i++) if (ms <= HIST_BOUNDS[i]) return i;
  return HIST_BOUNDS.length;
}
export function emptyHist(): number[] { return new Array(HIST_BOUNDS.length + 1).fill(0); }

export function mergeHist(into: number[], h: unknown) {
  let arr: unknown = h;
  if (typeof h === "string") { try { arr = JSON.parse(h); } catch { return; } }
  if (!Array.isArray(arr)) return;
  for (let i = 0; i < into.length && i < arr.length; i++) into[i] += Number(arr[i]) || 0;
}

/** Percentile from a histogram (linear inside the bin). null when there are too few timed requests. */
export function histPercentile(h: number[], p: number, maxMs: number | null, minSamples = MIN_P95_SAMPLES): { value: number | null; samples: number } {
  const n = h.reduce((a, b) => a + b, 0);
  if (n < minSamples || n === 0) return { value: null, samples: n };
  const target = n * p;
  let cum = 0;
  for (let i = 0; i < h.length; i++) {
    if (!h[i]) continue;
    if (cum + h[i] >= target) {
      const lo = i === 0 ? 0 : HIST_BOUNDS[i - 1];
      const hi = i < HIST_BOUNDS.length ? HIST_BOUNDS[i] : Math.max(lo, maxMs ?? lo);
      const v = lo + ((target - cum) / h[i]) * (hi - lo);
      return { value: Math.round(maxMs != null ? Math.min(v, maxMs) : v), samples: n };
    }
    cum += h[i];
  }
  return { value: maxMs, samples: n };
}

/** HTTP method stored as a 1-byte code (see migration 005). */
export const METHODS = ["OTHER", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] as const;
export const methodCode = (m: string) => Math.max(0, METHODS.indexOf(String(m).toUpperCase() as any));
/** SQL expression turning a method code column back into its name. */
export const methodSql = (col: string) => `CASE ${col} ${METHODS.map((m, i) => `WHEN ${i} THEN '${m}'`).join(" ")} END`;
