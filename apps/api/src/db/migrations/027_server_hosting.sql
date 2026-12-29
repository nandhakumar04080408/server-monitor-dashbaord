-- Where a server runs, for the AI insights' advice (firewall, snapshot, resize steps):
-- auto (an Azure VM when one is linked or matched by name), azure, onprem, cloud (another provider).
ALTER TABLE ai_server_config ADD COLUMN hosting TEXT NOT NULL DEFAULT 'auto';
