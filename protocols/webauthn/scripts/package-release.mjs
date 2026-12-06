import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFile, cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const workspace = new URL("../", import.meta.url);
const release = new URL("dist/release/", workspace);
const worker = new URL("worker/", release);
const bundle = new URL("dist/worker-bundle/", workspace);
const config = await readFile(new URL("wrangler.toml", workspace), "utf8");
const sourceEntry = /^main = "src\/worker\/index\.js"$/mu;
assert.match(config, sourceEntry, "The WebAuthn release config must point to the expected Worker entry point.");

await rm(release, { recursive: true, force: true });
await rm(bundle, { recursive: true, force: true });
await mkdir(worker, { recursive: true });

const wrangler = createRequire(import.meta.url).resolve("wrangler");
const cwd = fileURLToPath(workspace);
const env = { ...process.env, WRANGLER_SEND_METRICS: "false" };
execFileSync(process.execPath, [wrangler, "deploy", "--config", "wrangler.toml", "--dry-run", "--outdir", fileURLToPath(bundle)], { cwd, env, stdio: "inherit" });

await copyFile(new URL("index.js", bundle), new URL("index.js", worker));
await writeFile(new URL("wrangler.toml", release), config.replace(sourceEntry, 'main = "worker/index.js"'));
await cp(new URL("public/", workspace), new URL("public/", release), { recursive: true });

execFileSync(process.execPath, [wrangler, "deploy", "--config", "wrangler.toml", "--no-bundle", "--dry-run"], {
  cwd: fileURLToPath(release), env, stdio: "inherit",
});
