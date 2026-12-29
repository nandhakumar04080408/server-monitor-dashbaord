-- A 401 whose client got a good answer from the same endpoint within a few seconds (its token was being renewed) is
-- counted as a success: the row keeps the 401 Apache answered, marked, and is never listed as a failed call.
ALTER TABLE api_requests ADD COLUMN retried INTEGER NOT NULL DEFAULT 0;

-- The model's advice per server is gone (what to do comes from the findings); only "Do first" (server 0) is kept.
DELETE FROM ai_notes WHERE server_id <> 0;
