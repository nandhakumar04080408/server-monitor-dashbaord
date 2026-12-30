// The hardening checklist of a server: the measures that keep a server safe whatever attack comes next, each checked
// read-only from the daily scan (section HARDEN, SSHD, FW) and the dashboard's own process list. Every check that is not
// met becomes an AI insights finding with its exact fix; its key has no ":" (a setting of how the server is set up), so
// Ignore on one server is kept on every server (ai/choices.ts). Checks with no data say so instead of guessing.
import { q } from "../db/index.js";
import type { ScanData } from "./scan.js";
import type { Detail } from "./decide.js";
import type { Finding, Severity } from "./insights.js";

export type CheckState = "ok" | "fix" | "unknown" | "na";
export interface Check { key: string; label: string; state: CheckState; value: string; severity: Severity; title?: string; action?: string; detail?: Detail; items?: string[] }

const keep = "Keep your current SSH session open until a new one logs in.";
const apacheReload = "sudo apachectl configtest (it must say Syntax OK), then sudo systemctl reload apache2 (httpd on RHEL).";

/** The checks, from the newest scan. `rootApps`: PM2 apps / tmux panes running as root (from the dashboard's process list). */
export function checksOf(scan: ScanData | null, rootApps: string[]): Check[] {
  if (!scan) return [];
  const h = scan.harden ?? {}, s = scan.sshd, root = scan.info.root === "yes", read = !!scan.harden;
  const out: Check[] = [];
  const add = (c: Check) => out.push(c);
  const unknown = (key: string, label: string, why: string, severity: Severity = "info") => add({ key, label, state: "unknown", value: why, severity });

  // ---- reachability ----
  const fwd = h.fw_default ?? "";
  const fwOn = /^active/i.test(scan.fw.ufw ?? "") || /running/i.test(scan.fw.firewalld ?? "") || Number(scan.fw.nft_rules) > 0 || Number(scan.fw.iptables_rules) > 0;
  if (!fwd) unknown("harden-fw-default", "Firewall refuses what is not allowed", !read ? "not checked yet" : root ? "no firewall policy found" : "needs sudo to read");
  else {
    const deny = /deny|drop|reject/i.test(fwd);
    add({ key: "harden-fw-default", label: "Firewall refuses what is not allowed", state: deny ? "ok" : "fix", value: fwd, severity: "warning",
      title: "The firewall lets in everything not refused", action: "Allow SSH, 80 and 443 (and the ports that must stay open), then refuse the rest by default.",
      detail: { why: [`Default for incoming traffic: ${fwd}${fwOn ? "" : " (no rules active)"}`, "A port a program opens by mistake is then reachable from the internet"],
        steps: ["sudo ufw allow OpenSSH (or your SSH port), sudo ufw allow 80/tcp, sudo ufw allow 443/tcp, and each port that must stay reachable (from specific addresses where you can: sudo ufw allow from 203.0.113.7 to any port 5432).", keep,
          "sudo ufw default deny incoming, then sudo ufw enable.", "Open a new SSH session to test; check the sites."], verify: "The next scan shows the default as deny." } });
  }

  // ---- SSH (passwords may be kept on purpose: nothing here asks for keys) ----
  if (!Object.keys(s).length) unknown("harden-ssh-limits", "SSH: few tries per connection", root ? "SSH settings not read" : "needs sudo to read");
  else {
    const tries = Number(s.maxauthtries ?? 6), grace = parseInt(s.logingracetime ?? "120") || 120;
    add({ key: "harden-ssh-limits", label: "SSH: few tries per connection", state: tries <= 3 && grace <= 60 ? "ok" : "fix", value: `MaxAuthTries ${tries}, LoginGraceTime ${grace}s`, severity: "info",
      title: "SSH allows many tries per connection", action: "MaxAuthTries 3 and LoginGraceTime 30 in sshd_config: a guesser gets 3 tries a connection and 30 seconds.",
      detail: { steps: ["printf 'MaxAuthTries 3\\nLoginGraceTime 30\\n' | sudo tee /etc/ssh/sshd_config.d/20-limits.conf", "sudo sshd -t (no output = valid), then sudo systemctl reload ssh.", keep],
        verify: "The next scan shows MaxAuthTries 3." } });
    const allow = (s.allowusers ?? s.allowgroups ?? "").trim();
    add({ key: "harden-ssh-allowusers", label: "SSH: only named accounts may log in", state: allow ? "ok" : "fix", value: allow ? `${s.allowusers ? "AllowUsers" : "AllowGroups"} ${allow}` : "any account", severity: "info",
      title: "Any account may log in over SSH", action: "AllowUsers with the accounts people log in with: guesses at admin, oracle, test … are refused at once.",
      detail: { why: ["Bots try common account names; with AllowUsers every other name fails before a password is checked"],
        steps: ["List who logs in: last -n 50 | awk '{print $1}' | sort -u.", "printf 'AllowUsers <the accounts, space-separated>\\n' | sudo tee /etc/ssh/sshd_config.d/30-allow.conf",
          "sudo sshd -t, then sudo systemctl reload ssh.", keep, "Log in again with each of those accounts from a new window."], verify: "The next scan shows AllowUsers." } });
    const rl = s.permitrootlogin ?? "";
    add({ key: "ssh-root", label: "SSH: no root login", state: rl === "yes" ? "fix" : "ok", value: `PermitRootLogin ${rl || "?"}`, severity: "warning" });
  }

  // ---- web server ----
  if (!read) unknown("harden-modsec", "ModSecurity with the OWASP rules, blocking", "not checked yet");
  else if (h.apache !== "yes") add({ key: "harden-modsec", label: "Web server hardening", state: "na", value: "no Apache on this server", severity: "info" });
  else {
    const engine = h.modsec_engine || "", crs = h.modsec_crs === "yes", on = h.modsec === "yes" && /^on$/i.test(engine);
    add({ key: "harden-modsec", label: "ModSecurity with the OWASP rules, blocking", state: on && crs ? "ok" : "fix",
      value: h.modsec !== "yes" ? "not installed" : `SecRuleEngine ${engine || "not set"}, Core Rule Set ${crs ? "loaded" : "not loaded"}`, severity: "warning",
      title: h.modsec !== "yes" ? "No web application firewall (ModSecurity)" : !on ? `ModSecurity only watches (SecRuleEngine ${engine || "not set"})` : "ModSecurity runs without the OWASP Core Rule Set",
      action: "ModSecurity with the OWASP Core Rule Set in blocking mode refuses SQL injection, path tricks and code injection by kind, including new variants.",
      detail: { why: ["It judges each request by families of attack, so a new kind of injection is refused without a new rule from you"],
        steps: [...(h.modsec !== "yes" ? ["sudo apt install libapache2-mod-security2 modsecurity-crs (RHEL: mod_security mod_security_crs)."] : []),
          ...(!crs ? ["Load the rule set: in /etc/apache2/mods-enabled/security2.conf, IncludeOptional /usr/share/modsecurity-crs/*.load (Debian/Ubuntu package)."] : []),
          "First a few days in SecRuleEngine DetectionOnly: read /var/log/apache2/modsec_audit.log for refusals of your own pages and add exclusions for them.",
          "Then SecRuleEngine On in /etc/modsecurity/modsecurity.conf.", apacheReload],
        verify: "The next scan shows SecRuleEngine On with the Core Rule Set; the Web attacks page shows 403 answers to attacks." } });
    add({ key: "harden-dotfiles", label: "Hidden files never served (.env, .git)", state: h.apache_dotfiles === "yes" ? "ok" : "fix", value: h.apache_dotfiles === "yes" ? "a rule refuses them" : "no rule (only .ht* files are refused)", severity: "warning",
      title: "Apache would serve hidden files (.env, .git) if they were there", action: "One rule refuses every hidden file except /.well-known (certificates): the whole secret-files family of attacks ends.",
      detail: { steps: ["printf 'RedirectMatch 404 \"/\\\\.(?!well-known)\"\\n' | sudo tee /etc/apache2/conf-available/hide-dotfiles.conf, then sudo a2enconf hide-dotfiles.", apacheReload,
        "curl -s -o /dev/null -w '%{http_code}' https://<a site>/.env must answer 404."], verify: "The next scan finds the rule." } });
    if (h.apache_rootdeny) add({ key: "harden-rootdeny", label: "Nothing served outside the site folders (path tricks)", state: h.apache_rootdeny === "yes" ? "ok" : "fix",
      value: h.apache_rootdeny === "yes" ? "<Directory /> refuses everything" : "<Directory /> does not refuse", severity: "warning",
      title: "Apache does not refuse the disk outside the site folders", action: "<Directory /> with Require all denied: a ../ trick that gets past a site's folder still reaches nothing (/etc/passwd, keys).",
      detail: { why: ["Path tricks (../, %2e%2e/) try to leave the site's folder; with the whole disk refused there is nothing to reach",
        "Apps that read a file named in the URL must still check the name themselves: Apache cannot see what an app opens"],
        steps: ["In /etc/apache2/apache2.conf (httpd.conf on RHEL): <Directory />\\n  Options FollowSymLinks\\n  AllowOverride None\\n  Require all denied\\n</Directory>, and Require all granted only in each site's own <Directory>.",
          apacheReload, "curl -s -o /dev/null -w '%{http_code}' 'https://<a site>/..%2f..%2f..%2fetc/passwd' must not answer 200."],
        verify: "The next scan finds the rule; Web attacks shows no 200 for path tricks." } });
    const info = { servertokens: h.apache_servertokens, serversignature: h.apache_serversignature, traceenable: h.apache_traceenable };
    const good = /^prod/i.test(info.servertokens ?? "") && /^off/i.test(info.serversignature ?? "") && /^off/i.test(info.traceenable ?? "");
    add({ key: "harden-apache-info", label: "Apache hides its version, no TRACE", state: good ? "ok" : "fix", value: `ServerTokens ${info.servertokens}, ServerSignature ${info.serversignature}, TraceEnable ${info.traceenable}`, severity: "info",
      title: "Apache tells its version and allows TRACE", action: "ServerTokens Prod, ServerSignature Off, TraceEnable Off: scanners learn less about the server.",
      detail: { steps: ["In /etc/apache2/conf-available/security.conf set ServerTokens Prod, ServerSignature Off, TraceEnable Off (sudo a2enconf security if it is off).", apacheReload],
        verify: "curl -sI https://<a site> shows Server: Apache with no version." } });
    const idx = (h.apache_indexes ?? "").trim();
    add({ key: "harden-indexes", label: "No folder listings", state: idx ? "fix" : "ok", value: idx ? `Options Indexes in ${idx}` : "off", severity: "info",
      title: "Apache lists the files of folders without an index page", action: "Options -Indexes where the listing is on: nobody browses the files of a folder.",
      detail: { steps: [`In ${idx || "those files"}: change Options … Indexes … to Options … -Indexes (keep the other options).`, apacheReload], verify: "The next scan finds no Options Indexes." } });
  }
  if (read) {
    const sec = scan.secrets ?? [];
    add({ key: "webroot-secret", label: "No secret files in the folders a site serves", state: sec.length ? "fix" : "ok", value: sec.length ? sec.slice(0, 5).join(", ") + (sec.length > 5 ? ` and ${sec.length - 5} more` : "") : "none found",
      severity: sec.length ? (h.apache_dotfiles === "yes" ? "warning" : "critical") : "info", items: sec });
  }

  // ---- apps ----
  add({ key: "harden-root-apps", label: "Apps do not run as root", state: rootApps.length ? "fix" : "ok", value: rootApps.length ? rootApps.slice(0, 6).join(", ") + (rootApps.length > 6 ? ` and ${rootApps.length - 6} more` : "") : "none as root", severity: "warning",
    title: `${rootApps.length} app(s) run as root`, action: "Run them under a normal user: a hole in the app then cannot change the whole server.",
    detail: { why: ["An app running as root gives an attacker who finds a bug in it the whole server"],
      steps: ["Pick a user for the app (e.g. the deploy user) and give it its folder: sudo chown -R <user> <the app's folder>.",
        "Start it as that user: pm2 start … as that user (then pm2 save and pm2 startup for that user), or a tmux session of that user.",
        "In a quiet hour: stop the root copy (sudo pm2 delete <name> / the root tmux session), check the site, then sudo pm2 save."], verify: "The server page shows the app under the user's PM2." } });

  // ---- system ----
  if (read && h.autoupd) add({ key: "harden-autoupd", label: "Security updates install by themselves", state: h.autoupd === "yes" ? "ok" : "fix", value: h.autoupd === "yes" ? "on" : "off", severity: "info",
    title: "Security updates are not installed automatically", action: "unattended-upgrades installs security fixes every day; other updates stay manual.",
    detail: { steps: ["sudo apt install unattended-upgrades, then sudo dpkg-reconfigure -plow unattended-upgrades (answer Yes). RHEL: sudo dnf install dnf-automatic, then sudo systemctl enable --now dnf-automatic-install.timer."],
      verify: "The next scan shows automatic updates on." } });
  if (read && h.backup_jobs != null) add({ key: "harden-backups", label: "Backups scheduled", state: Number(h.backup_jobs) > 0 ? "ok" : "fix", value: Number(h.backup_jobs) > 0 ? `${h.backup_jobs} scheduled job(s) mention a backup` : "no backup job found on this server", severity: "info",
    title: "No backup job found on this server", action: "Back up the databases and configs every day to another place, and test a restore once (skip this if backups run elsewhere).",
    detail: { steps: ["A daily cron job: the database dump (mysqldump / pg_dump / mongodump) and /etc, /var/www and the apps' .env files, to storage that is not this server.", "Restore one backup on a test machine once."],
      verify: "The next scan finds the job." } });
  return out;
}

/** PM2 apps and tmux panes running as root on a server. */
export const rootAppsOf = (serverId: number) => q<{ n: string }>(
  "SELECT display_name AS n FROM processes WHERE server_id=$1 AND kind IN ('pm2','tmux') AND space='sudo' AND status='running' AND NOT hidden ORDER BY display_name", [serverId]).map((r) => r.n);

/** The findings for the checks that are not met (ssh-root has its own finding in insights.ts). */
export function hardeningFindings(checks: Check[], fact: (text: string) => string, find: (f: Omit<Finding, "facts"> & { facts?: string[] }) => void) {
  const done = checks.filter((c) => c.state === "ok").length, known = checks.filter((c) => c.state === "ok" || c.state === "fix").length;
  if (!known) return;
  const id = fact(`Hardening checklist: ${done} of ${known} met${checks.some((c) => c.state === "fix") ? `; not met: ${checks.filter((c) => c.state === "fix").map((c) => `${c.label} (${c.value})`).join("; ")}` : ""}`);
  for (const c of checks) {
    if (c.state !== "fix" || c.key === "ssh-root") continue;
    if (c.key === "webroot-secret") {
      for (const p of (c.items ?? []).slice(0, 5))
        find({ role: "security", key: `webroot-secret:${p}`, severity: c.severity, title: `Secret file in a folder a site serves: ${p.split("/").pop()}`, evidence: p,
          action: "Move it out of the web folder (or delete it if it is a leftover), then change the passwords or keys it holds if the Web attacks page shows it was asked for.",
          facts: [id], detail: { steps: [`Find what uses it: grep -rl "${p.split("/").pop()}" <the app's folder>.`, "Move it outside the folder Apache serves and point the app at the new place.",
            `curl -s -o /dev/null -w '%{http_code}' https://<the site>/${p.split("/").slice(-1)[0]} must answer 404.`], verify: "The next scan no longer finds it." } });
      continue;
    }
    find({ role: "security", key: c.key, severity: c.severity, title: c.title ?? c.label, evidence: c.value, action: c.action ?? "", facts: [id], detail: c.detail ?? null });
  }
}
