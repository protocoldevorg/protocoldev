import { createHash } from "node:crypto";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";

const site = new URL("../", import.meta.url);
const output = new URL("dist/", site);
const publicFiles = ["styles.css", "protocols.js", "protocols.json", "_headers", "assets/"];

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
for (const file of publicFiles) {
  await cp(new URL(file, site), new URL(file, output), { recursive: true });
}

let html = await readFile(new URL("index.html", site), "utf8");
for (const asset of ["styles.css", "protocols.js", "assets/brand/silk.js"]) {
  const contents = await readFile(new URL(asset, output));
  const version = createHash("sha256").update(contents).digest("hex").slice(0, 12);
  html = html.replace(`"/${asset}"`, `"/${asset}?v=${version}"`);
}
await writeFile(new URL("index.html", output), html);
