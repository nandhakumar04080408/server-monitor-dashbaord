import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";

// Minimal .env loader (no extra dependency)
for (const p of [resolve(process.cwd(), ".env"), resolve(process.cwd(), "../../.env")]) {
  if (!existsSync(p)) continue;
  for (const line of readFileSync(p, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
}

function req(name: string, fallback?: string): string {
  const v = process.env[name] || fallback;
  if (!v) throw new Error(`Missing required env var ${name}`);
  return v;
}
/** Secrets: mandatory in production (PM2 sets NODE_ENV=production); a dev value is used for quick local tests. */
function secret(name: string, devValue: string): string {
  const v = process.env[name];
  if (v) return v;
  if (process.env.NODE_ENV === "production") throw new Error(`${name} is empty — set it in .env (openssl rand -hex 32)`);
  console.warn(`[config] ${name} not set — using an insecure development value (fine for local testing only)`);
  return devValue;
}

/** A number from the environment: the leading number of the value ("100 # comment" → 100), else the default.
 *  .env loaders differ on inline comments — a value like "100 # full details" must never turn into NaN. */
export function envNum(name: string, def: number): number {
  const m = String(process.env[name] ?? "").trim().match(/^-?\d+(\.\d+)?/);
  const n = m ? Number(m[0]) : NaN;
  return Number.isFinite(n) ? n : def;
}

export const config = {
  port: envNum("PORT", 8090),
  host: process.env.HOST ?? "0.0.0.0",
  basePath: (process.env.BASE_PATH ?? "").replace(/\/$/, ""),
  // single SQLite file (WAL mode). Keep it on a local disk, not a network share.
  dbPath: resolve(process.cwd(), process.env.DB_PATH || "../../data/server-monitor.db"),
  // 32+ char secret used to encrypt SSH passwords / PEM keys at rest. NEVER change after first run.
  encryptionKey: secret("ENCRYPTION_KEY", "dev-only-change-me-dev-only-change-me"),
  jwtSecret: secret("JWT_SECRET", "dev-only-jwt-secret-change-me"),
  adminUser: process.env.ADMIN_USER ?? "admin",
  adminPassword: process.env.ADMIN_PASSWORD ?? "admin123",
  retentionDays: envNum("RETENTION_DAYS", 7),            // rollups, OMN stats, failed requests, alerts
  rawRetentionHours: envNum("RAW_RETENTION_HOURS", 48),  // 10 s server / 60 s process samples
  // request rows kept per API per minute (all requests are always counted)
  failedSamplePerMin: Math.max(0, envNum("FAILED_SAMPLE_PER_MIN", 100)),
  okSamplePerMin: Math.max(0, envNum("OK_SAMPLE_PER_MIN", 60)),
  // lines of the whole access log read back for the web-server view when a log is first watched; an API always reads its whole
  // log history (every rotation within RETENTION_DAYS) — 0 turns all reading back off
  backfillLines: Math.max(0, envNum("BACKFILL_LINES", 50000)),
  webDist: process.env.WEB_DIST ?? resolve(process.cwd(), "../web/dist"),
  logLevel: process.env.LOG_LEVEL ?? "info",
};
