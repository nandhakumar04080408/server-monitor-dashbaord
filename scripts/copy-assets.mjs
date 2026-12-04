// Cross-platform build step (works on Windows cmd/PowerShell and Linux): copies SQL migrations + probe into apps/api/dist
import { cpSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "apps/api/dist");
mkdirSync(join(dist, "db/migrations"), { recursive: true });
mkdirSync(join(dist, "probe"), { recursive: true });
cpSync(join(root, "apps/api/src/db/migrations"), join(dist, "db/migrations"), { recursive: true });
cpSync(join(root, "probe/omn-probe.sh"), join(dist, "probe/omn-probe.sh"));
console.log("assets copied → apps/api/dist");
