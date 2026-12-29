import assert from "node:assert/strict";
import test from "node:test";
import { parseApacheProxyRoutes, apacheLogDomains } from "../src/omn/proxy.js";

test("matches ProxyPass and ProxyPassMatch directives only for selected listener ports", () => {
  const lines = [
    "/etc/apache2/sites-enabled/api.conf:1:<VirtualHost *:443>",
    "/etc/apache2/sites-enabled/api.conf:2:ServerName api.example.test",
    "/etc/apache2/sites-enabled/api.conf:3:ProxyPass /search/ http://127.0.0.1:3100/search/",
    "/etc/apache2/sites-enabled/api.conf:4:ProxyPassMatch ^/v2/items/([0-9]+)$ http://localhost:3100/items/$1",
    "/etc/apache2/sites-enabled/api.conf:5:ProxyPass /other/ http://127.0.0.1:3200/",
    "/etc/apache2/sites-enabled/api.conf:6:</VirtualHost>",
  ];

  assert.deepEqual(parseApacheProxyRoutes(lines, new Set([3100])).map(({ port, path, path_regex, vhost }) => ({ port, path, path_regex, vhost })), [
    { port: 3100, path: "/search/", path_regex: "^/search/", vhost: "api.example.test" },
    { port: 3100, path: "/v2/items/", path_regex: "^/v2/items/([0-9]+)$", vhost: "api.example.test" },
  ]);
});

test("ignores reverse directives, excluded routes, catch-all routes, and non-HTTP targets", () => {
  const lines = [
    "/etc/apache2/sites-enabled/api.conf:1:ProxyPass / http://127.0.0.1:3100/",
    "/etc/apache2/sites-enabled/api.conf:2:ProxyPass ! http://127.0.0.1:3100/",
    "/etc/apache2/sites-enabled/api.conf:3:ProxyPassReverse /api/ http://127.0.0.1:3100/",
    "/etc/apache2/sites-enabled/api.conf:4:ProxyPass /balancer/ balancer://backend/",
  ];
  assert.deepEqual(parseApacheProxyRoutes(lines, new Set([3100])), []);
});

test("the sites writing to each access log", () => {
  const lines = [
    "/etc/apache2/conf-enabled/other-vhosts-access-log.conf:1:CustomLog ${APACHE_LOG_DIR}/other_vhosts_access.log vhost_combined",
    "/etc/apache2/sites-enabled/000-default.conf:1:<VirtualHost *:80>",
    "/etc/apache2/sites-enabled/000-default.conf:9:\tCustomLog ${APACHE_LOG_DIR}/access.log combined",
    "/etc/apache2/sites-enabled/000-default.conf:10:</VirtualHost>",
    "/etc/apache2/sites-enabled/shop.conf:1:<VirtualHost *:443>",
    "/etc/apache2/sites-enabled/shop.conf:2:  ServerAlias www.shop.example.com shop.example.org",
    "/etc/apache2/sites-enabled/shop.conf:3:  ServerName shop.example.com",
    "/etc/apache2/sites-enabled/shop.conf:4:  CustomLog \"/var/log/apache2/shop-access.log\" combined",
    "/etc/apache2/sites-enabled/shop.conf:5:</VirtualHost>",
    "/etc/apache2/sites-enabled/shop.conf:6:<VirtualHost *:80>",
    "/etc/apache2/sites-enabled/shop.conf:7:  ServerName shop.example.com",
    "/etc/apache2/sites-enabled/shop.conf:8:  CustomLog ${APACHE_LOG_DIR}/shop-access.log combined",
    "/etc/apache2/sites-enabled/shop.conf:9:</VirtualHost>",
    "/etc/apache2/sites-enabled/blog.conf:1:<VirtualHost *:443>",
    "/etc/apache2/sites-enabled/blog.conf:2:  ServerName blog.example.com",
    "/etc/apache2/sites-enabled/blog.conf:3:</VirtualHost>",
  ];
  const d = apacheLogDomains(lines);
  assert.deepEqual(d.get("/var/log/apache2/shop-access.log"), ["shop.example.com", "www.shop.example.com", "shop.example.org"]);
  assert.deepEqual(d.get("/var/log/apache2/access.log"), [""], "the default site: no ServerName");
  assert.deepEqual(d.get("/var/log/apache2/other_vhosts_access.log"), ["blog.example.com"], "a site without its own CustomLog");
});

test("a whole site proxied to the app: only when asked for, with the site's own log files", () => {
  const lines = [
    "/etc/apache2/sites-enabled/app.conf:1:<VirtualHost *:443>",
    "/etc/apache2/sites-enabled/app.conf:2:ProxyPass / http://127.0.0.1:3100/",
    "/etc/apache2/sites-enabled/app.conf:3:ServerName app.example.com",
    "/etc/apache2/sites-enabled/app.conf:4:CustomLog ${APACHE_LOG_DIR}/app-access.log combined",
    "/etc/apache2/sites-enabled/app.conf:5:ErrorLog ${APACHE_LOG_DIR}/app-error.log",
    "/etc/apache2/sites-enabled/app.conf:6:</VirtualHost>",
  ];
  assert.equal(parseApacheProxyRoutes(lines, new Set([3100])).length, 0);
  const [r] = parseApacheProxyRoutes(lines, new Set([3100]), undefined, true);
  assert.deepEqual([r.vhost, r.path, r.path_regex, r.access_log, r.error_log],
    ["app.example.com", "/", "^/", "/var/log/apache2/app-access.log", "/var/log/apache2/app-error.log"]);
});

test("routes inside <Location> blocks and RewriteRule [P] are routes too", () => {
  const f = "/etc/apache2/sites-enabled/app.conf";
  const lines = [`${f}:1:<VirtualHost *:443>`, `${f}:2:ServerName app.example.com`, `${f}:3:CustomLog /var/log/apache2/app-access.log combined`,
    `${f}:4:<Location /otp-route/>`, `${f}:5:  ProxyPass http://127.0.0.1:4100/otp-route/`, `${f}:6:</Location>`,
    `${f}:7:<Location /static/>`, `${f}:8:  ProxyPass !`, `${f}:9:</Location>`,
    `${f}:10:RewriteRule ^/routing/(.*)$ http://127.0.0.1:4100/routing/$1 [P]`, `${f}:11:RewriteRule ^/x$ /y [L]`, `${f}:12:</VirtualHost>`];
  assert.deepEqual(parseApacheProxyRoutes(lines, new Set([4100])).map((r) => [r.vhost, r.path, r.path_regex, r.access_log, r.line]), [
    ["app.example.com", "/otp-route/", "^/otp-route/", "/var/log/apache2/app-access.log", 5],
    ["app.example.com", "/routing/", "^/routing/(.*)$", "/var/log/apache2/app-access.log", 10],
  ]);
});

test("a site without its own CustomLog writes to the one set outside every <VirtualHost>", () => {
  const f = "/etc/apache2/sites-enabled/app.conf";
  const lines = ["/etc/apache2/conf-enabled/other-vhosts-access-log.conf:1:CustomLog ${APACHE_LOG_DIR}/other_vhosts_access.log vhost_combined",
    `${f}:1:<VirtualHost *:443>`, `${f}:2:ServerName app.example.com`, `${f}:3:ProxyPass /api/ http://127.0.0.1:4100/api/`, `${f}:4:</VirtualHost>`];
  assert.equal(parseApacheProxyRoutes(lines, new Set([4100]))[0].access_log, "/var/log/apache2/other_vhosts_access.log");
});
