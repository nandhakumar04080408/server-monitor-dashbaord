-- A deleted server / API disappears at once (deleting = 1) and its stored data is removed in small batches
-- in the background (db/purge.ts), so a delete never blocks the dashboard.
ALTER TABLE servers ADD COLUMN deleting INTEGER NOT NULL DEFAULT 0;
ALTER TABLE omn_services ADD COLUMN deleting INTEGER NOT NULL DEFAULT 0;
