import { execFileSync } from "node:child_process";
import { copyFile, cp, mkdir, readdir, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const workspace = new URL("../", import.meta.url);
const built = new URL("dist/", workspace);
const release = new URL("release/", built);
const assets = new URL("dist/", release);
await rm(release, { recursive: true, force: true });
const entries = await readdir(built);
await mkdir(assets, { recursive: true });
await copyFile(new URL("wrangler.toml", workspace), new URL("wrangler.toml", release));
for (const entry of entries) {
  await cp(new URL(entry, built), new URL(entry, assets), { recursive: true });
}
const wrangler = createRequire(import.meta.url).resolve("wrangler");
execFileSync(process.execPath, [wrangler, "deploy", "--config", "wrangler.toml", "--dry-run"], {
  cwd: fileURLToPath(release),
  env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
  stdio: "inherit",
});
