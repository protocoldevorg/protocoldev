import { createHash } from "node:crypto";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";

const site = new URL("../", import.meta.url);
const output = new URL("dist/", site);
const versioned = ["styles.css", "protocols.js", "discussions.js", "discussion-sign-in.js", "assets/brand/silk.js"];
const publicFiles = ["styles.css", "protocols.js", "protocols.json", "discussions.js", "discussion-sign-in.js", "_headers", "_routes.json", "assets/"];
const pages = ["index.html", "discussions/index.html", "discussions/signed-in/index.html"];

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
for (const file of publicFiles) {
  await cp(new URL(file, site), new URL(file, output), { recursive: true });
}

const urls = new Map();
for (const asset of versioned) {
  const contents = await readFile(new URL(asset, output));
  const version = createHash("sha256").update(contents).digest("hex").slice(0, 12);
  urls.set(asset, `"/${asset}?v=${version}"`);
}
for (const page of pages) {
  let html = await readFile(new URL(page, site), "utf8");
  for (const [asset, url] of urls) html = html.replace(`"/${asset}"`, url);
  const target = new URL(page, output);
  await mkdir(new URL(".", target), { recursive: true });
  await writeFile(target, html);
}
