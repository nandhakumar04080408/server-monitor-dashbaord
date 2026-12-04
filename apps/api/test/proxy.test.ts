import assert from "node:assert/strict";
import test from "node:test";
import { parseApacheProxyRoutes } from "../src/omn/proxy.js";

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
