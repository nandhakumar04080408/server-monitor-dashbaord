-- Dashboard display flags (they only change what the dashboard shows, never what runs on the server)
--   servers.show_network      0 = hide the network in/out chart and live rate for this server
--   servers.systemd_show_all  0 = list only the systemd services you monitor (not every unit on the box)
--   processes.hidden          1 = this process/service is hidden from the dashboard (and not alerted on);
--                                 it stays in the "Hidden" list so it can be brought back any time
ALTER TABLE servers ADD COLUMN show_network INTEGER NOT NULL DEFAULT 1;
ALTER TABLE servers ADD COLUMN systemd_show_all INTEGER NOT NULL DEFAULT 1;
ALTER TABLE processes ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;
