// Cross-platform build step (works on Windows cmd/PowerShell and Linux): copies SQL migrations + probe into apps/api/dist
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "apps/api/dist");
mkdirSync(join(dist, "db/migrations"), { recursive: true });
mkdirSync(join(dist, "probe"), { recursive: true });
cpSync(join(root, "apps/api/src/db/migrations"), join(dist, "db/migrations"), { recursive: true });
// Always write omn-probe.sh with LF line endings so it runs cleanly on Linux targets when built on Windows.
for (const f of ["omn-probe.sh", "omn-scan.sh"]) {
  const src = readFileSync(join(root, "probe", f), "utf8").replace(/\r\n/g, "\n");
  writeFileSync(join(dist, "probe", f), src, "utf8");
}
console.log("assets copied → apps/api/dist");
