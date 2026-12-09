import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: [
      {
        // `xml-crypto` expects the Node.js `util` module for its deprecation
        // helpers. The browser build uses a small shim instead.
        find: /^util$/u,
        replacement: fileURLToPath(new URL("./src/shims/util.ts", import.meta.url))
      }
    ]
  },
  build: {
    target: "es2022",
    sourcemap: true
  },
  worker: {
    format: "es"
  }
});
