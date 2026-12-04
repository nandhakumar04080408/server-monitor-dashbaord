import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  base: process.env.BASE_PATH ? process.env.BASE_PATH.replace(/\/?$/, "/") : "/",
  server: {
    port: 5173,
    proxy: { "/api": { target: "http://localhost:8090", ws: true } },
  },
  build: { chunkSizeWarningLimit: 1500 },
});
