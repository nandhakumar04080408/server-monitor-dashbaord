# Request bodies (POST / PUT / PATCH payloads)

Apache writes no request body to its access log, whatever `LogFormat` you use. To show payloads, Apache's
**ModSecurity** module writes them to its *audit log*. The dashboard reads that file over SSH, like the access logs.

What the dashboard does with it:

- masks sensitive fields (`password`, `token`, `otp`, `pin`, `api_key`, `authorization`, card numbers…) as `***`;
- keeps each body whole, however large it is (as much as ModSecurity logs, see `SecRequestBodyNoFilesLimit` below);
- keeps at most 200 bodies per API per minute, for the usual retention period (`RETENTION_DAYS`).

The bodies appear on each request in the request lists and in the `.txt` downloads. The raw audit log is never shown
in the dashboard's live log view or log search, because it holds unmasked headers and bodies.

## 1. On the web server (where Apache runs)

The steps below are for Debian / Ubuntu. For RHEL / Rocky, see the note at the end.

```bash
# the module only (--no-install-recommends: without the OWASP rule set, which is not needed here)
sudo apt install --no-install-recommends libapache2-mod-security2
sudo a2enmod security2

# start from the shipped config
sudo cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
```

In `/etc/modsecurity/modsecurity.conf`, set the lines below. Change each existing line and add any that are missing:

```apache
# never block or change a request: only observe
SecRuleEngine DetectionOnly

# read request bodies; never reject a large one, pass it on after the first part
SecRequestBodyAccess On
SecRequestBodyLimitAction ProcessPartial
# log JSON and form bodies whole up to 12.5 MB (the shipped value, 128 KB, cuts larger ones);
# uploaded files are never logged (part I below lists only their names), so they are not affected
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 13107200

# response bodies are not needed
SecResponseBodyAccess Off

# keep failed requests only (4xx / 5xx answers)
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^[45]"

# A header, B request headers, I request body, F response headers, H trailer, Z end
SecAuditLogParts ABIFHZ
SecAuditLogType Serial
SecAuditLog /var/log/apache2/modsec_audit.log
```

If the file has a `SecAuditLogFormat` line, it must be `Native`, which is the default. The dashboard reads the Native format.

**Optional, recommended:** keep only API calls, and never keep login calls, whose bodies carry passwords. Add these
lines at the end of the same file, and change the paths to yours:

```apache
SecRule REQUEST_URI "!@beginsWith /api/" "id:1000001,phase:1,pass,nolog,ctl:auditEngine=Off"
SecRule REQUEST_URI "@beginsWith /api/v1/login" "id:1000002,phase:1,pass,nolog,ctl:auditEngine=Off"
```

Check the config and reload Apache:

```bash
sudo apachectl configtest && sudo systemctl reload apache2
```

Let the dashboard's SSH user read the log, like the access logs. Logrotate creates the next files as `root:adm 640`.

```bash
sudo touch /var/log/apache2/modsec_audit.log
sudo chgrp adm /var/log/apache2/modsec_audit.log && sudo chmod 640 /var/log/apache2/modsec_audit.log
```

The dashboard user needs to be in the `adm` group, or have password-less `sudo`, as for the access logs.

### Check

Send a request that fails, then look at the log:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Content-Type: application/json' -d '{"check":1}' https://app.example.com/api/v1/anything-missing
sudo tail -n 30 /var/log/apache2/modsec_audit.log
```

You should see an entry with sections like `--1a2b3c4d-A--`, `-B--`, `-I--` (holding `{"check":1}`), `-F--` and `-Z--`.

## 2. In the dashboard

Nothing to set. The dashboard looks for the audit log at its usual place (`/var/log/apache2/modsec_audit.log`, or
`/var/log/httpd/modsec_audit.log` on RHEL / Rocky) on every server it monitors, when it starts and every 10 minutes.
Where it is found, it is read for the whole server: each body goes to the API whose virtual host and URL filter match
the request, as access-log lines do, and replies to attacks (section 3) go to the Web attacks page.

Only if your audit log is somewhere else: open an API on that server (**API Visualization → edit**), add the file under
**Log files** with the type **bodies**, and save.

## 3. Replies to attacks (optional)

Apache's access log has only the status and the size of an answer. To see **what an attack request got back** when it
was answered 2xx (for example, whether `/.env` really served your secrets), let ModSecurity keep those replies too.
Only requests that look like attacks have their reply read; no other response is ever buffered, so normal traffic
costs nothing extra.

Put them in a file of their own, `/etc/modsecurity/zz-server-monitor.conf` (Apache reads every `.conf` there; to undo,
delete the file and reload). They use the same patterns as the dashboard's Web attacks page, so every attack it lists that
was answered 2xx has its reply kept:

```apache
# --- server-monitor: keep the reply when an attack request gets a 2xx ---
# The same patterns as the dashboard's Web attacks page. The URL is decoded twice (attackers encode once or twice).
# Only these requests have their reply read; no other response is ever buffered.
SecResponseBodyMimeType text/plain text/html text/xml application/json application/xml application/octet-stream
SecResponseBodyLimit 65536
SecResponseBodyLimitAction ProcessPartial

# path tricks: ../, /etc/passwd, win.ini …
SecRule REQUEST_URI "@rx (?:\.\.[/\x5c]|[/\x5c]\.\.(?:[/\x5c?]|$)|/etc/(?:passwd|shadow|hosts)|/proc/self/|win\.ini|boot\.ini|c:[/\x5c]windows)" \
    "id:1000010,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:urlDecodeUni,t:lowercase,ctl:responseBodyAccess=On,setvar:tx.sm_attack=1"
SecRule REQUEST_URI "@rx %(?:c0%af|c1%9c|e0%80%af)" \
    "id:1000012,phase:1,pass,nolog,t:none,t:lowercase,ctl:responseBodyAccess=On,setvar:tx.sm_attack=1"
# code injection in the URL
SecRule REQUEST_URI "@rx (?:<script|javascript:|on(?:error|load)\s*=|union(?:\s|/\*.*?\*/)+(?:all\s+)?select|information_schema|sleep\(\s*\d|benchmark\(|waitfor\s+delay|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1\b|\$\{jndi:|\$\{(?:\$|::|lower:|env:)|base64_decode|\beval\(|\bsystem\(|passthru|shell_exec|cmd\.exe|/bin/(?:ba)?sh|powershell|\b(?:wget|curl)\s+https?:|;\s*(?:wget|curl|cat|id|uname|whoami)\b|\|\s*(?:sh|bash)\b|allow_url_include|auto_prepend_file|php://(?:input|filter)|data://text|expect://|system\.environment|response\.write|__proto__|constructor\[|xp_cmdshell|\{\{\s*\d+\s*\*\s*\d+\s*\}\})" \
    "id:1000013,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:urlDecodeUni,t:lowercase,ctl:responseBodyAccess=On,setvar:tx.sm_attack=1"
# secret files: .env, .git, keys, backups, dumps …
SecRule REQUEST_FILENAME "@rx (?:/\.(?:env|git|github|svn|hg|bzr|aws|ssh|htaccess|htpasswd|ds_store|dockerenv|docker|kube|npmrc|pypirc|netrc|vscode|idea|bash_history|ftpconfig|circleci|terraform|azure|s3cfg|boto|travis\.yml|gitlab-ci\.yml)(?:[/.~_-]|$)|\.env(?:\.[\w-]+)*~?$|/(?:jenkinsfile|kubesec\.ya?ml|parameters\.ya?ml|master\.key|laravel\.log|debug\.log|error_log)$|/namespaces/[^/]+/(?:secrets|configmaps)|/kube-system/secrets|/(?:wp-config\.(?:php\.)?(?:bak|old|orig|save|swp|txt|tmp)|web\.config|appsettings(?:\.[\w-]+)?\.json|docker-compose\.ya?ml|credentials(?:\.json)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|sftp-config\.json)$|\.(?:sql|sqlite3?|db|mdb|bak|old|orig|swp|backup|dump|pem|p12|pfx|kdbx)$|/(?:backup|backups|www|site|website|db|database|dump|html|public_html|wwwroot|web|old|archive|htdocs|sql|data)\.(?:zip|tar|tgz|tar\.gz|rar|7z|gz|bz2)$)" \
    "id:1000014,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:urlDecodeUni,t:lowercase,ctl:responseBodyAccess=On,setvar:tx.sm_attack=1"
# admin / login pages scanners look for
SecRule REQUEST_FILENAME "@rx (?:/wp-(?:admin|login)|/xmlrpc\.php|phpmyadmin|/pma/|/myadmin/|/adminer(?:\.php)?$|phpunit|/cgi-bin/|/server-(?:status|info)$|/actuator(?:/|$)|/boaform|/hnap1|phpinfo|/_profiler|/telescope(?:/|$)|/solr/admin|/manager/html|/jmx-console|/druid/index|/owa/auth|/ecp/|/autodiscover/autodiscover\.xml|/remote/login|/geoserver/web|/setup\.cgi|/eval-stdin|/goform/|/\+cscoe\+|/global-protect|/dana-na/)" \
    "id:1000015,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:urlDecodeUni,t:lowercase,ctl:responseBodyAccess=On,setvar:tx.sm_attack=1"

# answered 2xx: keep the whole exchange, reply included
SecRule TX:sm_attack "@eq 1" "id:1000011,phase:3,pass,nolog,chain"
    SecRule RESPONSE_STATUS "@rx ^2" "ctl:auditEngine=On,ctl:auditLogParts=+E"
```

Check and reload as above. Then ask a page for something that looks like an attack and that it answers 200, and look
for an entry with an `-E--` part holding the page:

```bash
curl -s -o /dev/null -w '%{http_code}\n' 'https://site.example.com/?file=../check'
sudo tail -n 60 /var/log/apache2/modsec_audit.log
```

Replies then show on the **Attacks** page: click an attack answered 200. Each reply is masked before it is stored: every value of
`KEY=value` / `key: value` lines, private keys, passwords in URLs and the usual sensitive fields become `***`, so you
see *which* secrets were exposed, never the secrets. At most 8 KB and 30 replies per server per minute are kept.

## Notes

- **What is captured:** only what the audit log keeps. With the settings above, that is failed requests. To keep every
  request's body, use `SecAuditEngine On`, but that log grows fast.
- **Matching a body to its request:** by API, time (±2 s), method and URL. Bodies are shown from the time this is set up;
  earlier requests have none.
- **The raw file on the web server holds unmasked data.** Keep it `root:adm 640` and leave logrotate in place
  (`/etc/logrotate.d/apache2` already covers `/var/log/apache2/*.log`).
- **RHEL / Rocky:** run `sudo dnf install mod_security`. The config is `/etc/httpd/conf.d/mod_security.conf`, the log
  is `/var/log/httpd/modsec_audit.log`, and you reload with `sudo systemctl reload httpd`.
