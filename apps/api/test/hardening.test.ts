// The hardening checklist: read from the scan, a finding with its fix for each measure not in place, unknown when unread.
// Run: npx tsx --test test/hardening.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-harden-")), "test.db");
const { parseScan } = await import("../src/ai/scan.js");
const { checksOf, hardeningFindings } = await import("../src/ai/hardening.js");

const scan = (lines: string[]) => parseScan(["@@INFO", "root\tyes", "@@FW", "ufw\tactive", ...lines, "@@END"].join("\n"));
const byKey = (l: { key: string }[]) => Object.fromEntries(l.map((c: any) => [c.key, c]));

test("a server with the measures missing: each one to fix, with its value", () => {
  const s = scan(["@@SSHD", "permitrootlogin\tno", "maxauthtries\t6", "logingracetime\t120",
    "@@HARDEN", "apache\tyes", "apache_servertokens\tOS", "apache_serversignature\tOn", "apache_traceenable\tdefault", "apache_indexes\t/etc/apache2/apache2.conf ",
    "apache_dotfiles\tno", "modsec\tyes", "modsec_engine\tDetectionOnly", "modsec_crs\tyes", "webroot_secret\t/var/www/html/app/.env",
    "fw_default\tufw allow", "autoupd\tno", "backup_jobs\t0"]);
  assert.deepEqual(s.secrets, ["/var/www/html/app/.env"]);
  const c = byKey(checksOf(s, ["api-server"]));
  for (const k of ["harden-fw-default", "harden-ssh-limits", "harden-ssh-allowusers", "harden-modsec", "harden-dotfiles", "harden-apache-info", "harden-indexes", "webroot-secret", "harden-root-apps", "harden-autoupd", "harden-backups"])
    assert.equal(c[k]?.state, "fix", k);
  assert.equal(c["ssh-root"].state, "ok");
  assert.equal(c["harden-modsec"].value, "SecRuleEngine DetectionOnly, Core Rule Set loaded");
  assert.equal(c["webroot-secret"].severity, "critical", "a secret file and no rule against hidden files");

  const found: any[] = [];
  hardeningFindings(Object.values(c) as any, () => "F1", (f) => found.push(f));
  assert.ok(found.some((f) => f.key === "webroot-secret:/var/www/html/app/.env"), "one finding per secret file, kept on this server only");
  assert.ok(found.every((f) => f.key !== "ssh-root"));
  assert.ok(found.find((f) => f.key === "harden-dotfiles")?.detail?.steps?.length);
  assert.ok(!found.some((f) => /PasswordAuthentication|keys only/i.test(`${f.action} ${(f.detail?.steps ?? []).join(" ")}`)), "passwords are kept on purpose: never asked for keys");
});

test("a hardened server: all in place; a server read without sudo: unknown, not guessed", () => {
  const s = scan(["@@SSHD", "permitrootlogin\tprohibit-password", "maxauthtries\t3", "logingracetime\t30", "allowusers\tdeploy admin",
    "@@HARDEN", "apache\tyes", "apache_servertokens\tProd", "apache_serversignature\tOff", "apache_traceenable\tOff", "apache_indexes\t",
    "apache_dotfiles\tyes", "modsec\tyes", "modsec_engine\tOn", "modsec_crs\tyes", "fw_default\tufw deny", "autoupd\tyes", "backup_jobs\t2"]);
  const l = checksOf(s, []);
  assert.deepEqual(l.filter((c) => c.state !== "ok").map((c) => c.key), []);
  assert.equal(byKey(l)["harden-ssh-allowusers"].value, "AllowUsers deploy admin");

  const bare = parseScan(["@@INFO", "root\tno", "@@HARDEN", "apache\tno", "autoupd\tno", "@@END"].join("\n"));
  const b = byKey(checksOf(bare, []));
  assert.equal(b["harden-fw-default"].state, "unknown");
  assert.equal(b["harden-ssh-limits"].state, "unknown");
  assert.equal(b["harden-modsec"].state, "na", "no Apache: the web checks do not apply");
});
