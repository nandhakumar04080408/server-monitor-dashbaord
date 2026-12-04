// PM2 process file — run from the project root:
//   npm run build
//   pm2 start ecosystem.config.cjs        (pm2 save  → survives reboot after `pm2 startup`)
//   pm2 logs server-monitor | pm2 restart server-monitor | pm2 stop server-monitor
const path = require("path");

module.exports = {
  apps: [
    {
      name: "server-monitor",
      cwd: path.join(__dirname, "apps/api"),   // .env is read from the project root, DB goes to ./data
      script: "dist/index.js",
      exec_mode: "fork",                       // ONE instance only: SQLite + SSH sessions must not be duplicated
      instances: 1,
      autorestart: true,
      max_restarts: 50,
      restart_delay: 3000,
      max_memory_restart: "600M",
      kill_timeout: 8000,                      // lets it close SSH sessions and the DB cleanly
      env: { NODE_ENV: "production" },
      out_file: path.join(__dirname, "logs/server-monitor.out.log"),
      error_file: path.join(__dirname, "logs/server-monitor.err.log"),
      merge_logs: true,
      time: true,
    },
  ],
};
