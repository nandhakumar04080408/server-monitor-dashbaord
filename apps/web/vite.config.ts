import { fileURLToPath } from "node:url";
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

const envDir = fileURLToPath(new URL("../../", import.meta.url));

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, envDir, "");
  const basePath = process.env.BASE_PATH ?? env.BASE_PATH ?? "";

  return {
    plugins: [react()],
    base: basePath ? basePath.replace(/\/?$/, "/") : "/",
    server: {
      port: 5173,
      proxy: { "/api": { target: "http://localhost:8090", ws: true } },
    },
    build: { chunkSizeWarningLimit: 1500 },
  };
});
