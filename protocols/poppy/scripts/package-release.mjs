import { execFileSync } from "node:child_process";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const workspace = new URL("../", import.meta.url);
const release = new URL("dist/release/", workspace);
await rm(release, { recursive: true, force: true });
await mkdir(new URL("dist/", release), { recursive: true });
await mkdir(new URL("worker/", release), { recursive: true });
await cp(new URL("dist/client/", workspace), new URL("dist/client/", release), { recursive: true });
const wrangler = createRequire(import.meta.url).resolve("wrangler");
execFileSync(process.execPath, [wrangler, "deploy", "--config", "wrangler.toml", "--dry-run", "--outdir", "dist/release/worker"], {
  cwd: fileURLToPath(workspace),
  env: { ...process.env, WRANGLER_SEND_METRICS: "false", WRANGLER_LOG_PATH: "/tmp/protocoldev-wrangler.log" },
  stdio: "inherit",
});
const config = (await readFile(new URL("wrangler.toml", workspace), "utf8"))
  .replace('main = "src/worker/public-pap.ts"', 'main = "./worker/public-pap.js"')
  .replace('directory = "./dist/client"', 'directory = "./dist/client"');
await writeFile(new URL("wrangler.toml", release), config);
const localTestConfig = config.replace(/\n\[\[routes\]\]\npattern = "[^"]+"\ncustom_domain = true\n/u, "\n");
await writeFile(new URL("wrangler.test.toml", release), localTestConfig);
