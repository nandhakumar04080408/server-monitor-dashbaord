-- Servers can be arranged in a chosen order inside their group (Servers & groups page). Start from the alphabetical order.
ALTER TABLE servers ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0;
UPDATE servers SET sort_order = (SELECT count(*) FROM servers s2 WHERE s2.group_id IS servers.group_id
  AND (s2.name < servers.name OR (s2.name = servers.name AND s2.id < servers.id)));
