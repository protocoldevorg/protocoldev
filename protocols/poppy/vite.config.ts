import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

const workerProxyTarget = process.env.VITE_PAP_WORKER_PROXY_TARGET ?? "http://localhost:8787";
export default defineConfig(() => {
  return {
    root: __dirname,
    publicDir: path.resolve(__dirname, "public/pap"),
    plugins: [react(), tailwindcss()],
    resolve: {
      alias: {
        "@shared": path.resolve(__dirname, "src/shared"),
        "@worker": path.resolve(__dirname, "src/worker"),
      },
    },
    build: {
      outDir: path.resolve(__dirname, "dist/client"),
      emptyOutDir: true,
    },
    server: {
      proxy: Object.fromEntries(
        ["/.well-known", "/api", "/oauth", "/poppy", "/agent", "/mcp", "/openapi.json"]
          .map((route) => [route, workerProxyTarget]),
      ),
    },
  };
});
