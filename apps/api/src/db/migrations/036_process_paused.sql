-- A PM2 app / tmux pane / service someone stopped or removed on purpose (its alert acknowledged, or Monitor switched off while
-- it was down): no alerts for it while it is down, monitored again by itself once it runs (src/monitor/pause.ts).
ALTER TABLE processes ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
