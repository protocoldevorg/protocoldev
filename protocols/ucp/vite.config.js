import { readFile } from "node:fs/promises";
import { defineConfig } from "vite";
import { supportedVersion } from "./src/schemas.js";

export default defineConfig({
  plugins: [{
    name: "ucp-schema-license",
    async generateBundle() {
      this.emitFile({
        type: "asset",
        fileName: "licenses/ucp.txt",
        source: await readFile(new URL(`./vendor/${supportedVersion}/LICENSE`, import.meta.url), "utf8"),
      });
    },
  }],
  server: { host: "127.0.0.1", port: 4173, strictPort: true },
  build: { outDir: "dist", emptyOutDir: true },
});
