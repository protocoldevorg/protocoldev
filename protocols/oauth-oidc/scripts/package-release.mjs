import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";

const workspace = new URL("../", import.meta.url);
const release = new URL("dist/release/", workspace);
await rm(release, { recursive: true, force: true });
await mkdir(new URL("dist/", release), { recursive: true });
const wrangler = await readFile(new URL("wrangler.toml", workspace), "utf8");
const packagedConfig = wrangler.replace('directory = "./dist/site"', 'directory = "./dist"');
if (packagedConfig === wrangler) throw new Error("Could not rewrite the Worker asset directory for the release package.");
await writeFile(new URL("wrangler.toml", release), packagedConfig);
await cp(new URL("src/", workspace), new URL("src/", release), { recursive: true });
await cp(new URL("dist/site/", workspace), new URL("dist/", release), { recursive: true });
