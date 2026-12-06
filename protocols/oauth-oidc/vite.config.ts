import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

const root = path.resolve(__dirname, "hosted");
export default defineConfig({
  root,
  plugins: [react()],
  resolve: {
    alias: { "@shared": path.resolve(__dirname, "src/shared") },
  },
  build: {
    outDir: path.resolve(__dirname, "dist/site"),
    emptyOutDir: true,
    rollupOptions: {
      input: [path.join(root, "index.html"), path.join(root, "oauth-callback.html")],
    },
  },
});
