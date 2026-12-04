-- 012: endpoint names stored with the older number placeholder ":n" (/routes/:n/schedule) next to ":id" (/routes/:id/schedule).
-- Same regrouping as 011 with normalize_ep now mapping ":n" to ":id": the two names become one endpoint, their counts added up.
CREATE TEMP TABLE ep_map AS SELECT id, service_id, endpoint AS old_name, normalize_ep(endpoint) AS name FROM api_endpoints;
CREATE TEMP TABLE ep_keep AS SELECT service_id, name, min(id) AS kid FROM ep_map GROUP BY service_id, name;
CREATE TEMP TABLE ep_remap AS SELECT m.id AS old, k.kid AS new, m.old_name, m.name FROM ep_map m JOIN ep_keep k ON k.service_id = m.service_id AND k.name = m.name;

-- request rows that stored no path (path = its endpoint name) keep their real path before the name changes
UPDATE api_requests SET path = (SELECT r.old_name FROM ep_remap r WHERE r.old = api_requests.ep_id)
  WHERE path IS NULL AND ep_id IN (SELECT old FROM ep_remap WHERE old_name <> name);
UPDATE api_requests SET ep_id = (SELECT r.new FROM ep_remap r WHERE r.old = api_requests.ep_id)
  WHERE ep_id IN (SELECT old FROM ep_remap WHERE old <> new);

-- per-minute endpoint traffic: add up the rows that merge
CREATE TEMP TABLE ep_stats AS
  SELECT s.service_id, s.bucket, r.new AS ep_id, sum(s.total) AS total, sum(s.ok) AS ok, sum(s.err_4xx) AS err_4xx, sum(s.err_5xx) AS err_5xx,
    sum(s.empty_200) AS empty_200, sum(s.lat_sum) AS lat_sum, sum(s.lat_n) AS lat_n, max(s.max_ms) AS max_ms
  FROM api_endpoint_stats s JOIN ep_remap r ON r.old = s.ep_id GROUP BY s.service_id, s.bucket, r.new;
DELETE FROM api_endpoint_stats;
INSERT INTO api_endpoint_stats(service_id, bucket, ep_id, total, ok, err_4xx, err_5xx, empty_200, lat_sum, lat_n, max_ms)
  SELECT service_id, bucket, ep_id, total, ok, err_4xx, err_5xx, empty_200, lat_sum, lat_n, max_ms FROM ep_stats;

DELETE FROM api_endpoints WHERE id NOT IN (SELECT kid FROM ep_keep);
UPDATE api_endpoints SET endpoint = (SELECT m.name FROM ep_map m WHERE m.id = api_endpoints.id);
DROP TABLE ep_map; DROP TABLE ep_keep; DROP TABLE ep_remap; DROP TABLE ep_stats;
