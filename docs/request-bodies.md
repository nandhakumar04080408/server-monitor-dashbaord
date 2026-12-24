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

Open each API whose bodies you want (**API Visualization → edit**). Under **Log files**, add
`/var/log/apache2/modsec_audit.log` and set its type to **bodies**. The type is chosen for you when the name holds
`modsec` or `audit`. Then save.

APIs on the same server share one reader of the file. Each body goes to the API whose virtual host and URL filter match
the request, as access-log lines do.

## Notes

- **What is captured:** only what the audit log keeps. With the settings above, that is failed requests. To keep every
  request's body, use `SecAuditEngine On`, but that log grows fast.
- **Matching a body to its request:** by API, time (±2 s), method and URL. Bodies are shown from the time this is set up;
  earlier requests have none.
- **The raw file on the web server holds unmasked data.** Keep it `root:adm 640` and leave logrotate in place
  (`/etc/logrotate.d/apache2` already covers `/var/log/apache2/*.log`).
- **RHEL / Rocky:** run `sudo dnf install mod_security`. The config is `/etc/httpd/conf.d/mod_security.conf`, the log
  is `/var/log/httpd/modsec_audit.log`, and you reload with `sudo systemctl reload httpd`.
