-- When a place failed, whether that is over, and why, reasoned from what happened on the servers then (src/ai/why.ts).
ALTER TABLE fail_groups ADD COLUMN times TEXT;                       -- JSON {from, to, n, count, known}: its last stretch of failures
ALTER TABLE fail_groups ADD COLUMN ended INTEGER NOT NULL DEFAULT 0; -- 1: nothing failed there in the last hour or two
ALTER TABLE fail_groups ADD COLUMN why TEXT;                         -- JSON {sure, text, check, steps, from, to, kind, at}
