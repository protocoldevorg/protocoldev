import { copyFile, mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
const workspaceDirectory = resolve(scriptDirectory, "..");
const repositoryDirectory = resolve(workspaceDirectory, "../..");
const brandDirectory = resolve(repositoryDirectory, "packages/brand");
const publicDirectory = resolve(workspaceDirectory, "public");
const publicFontDirectory = resolve(publicDirectory, "fonts");

await mkdir(publicFontDirectory, { recursive: true });
await copyFile(resolve(brandDirectory, "tokens.css"), resolve(publicDirectory, "brand-tokens.css"));

for (const font of ["ibm-plex-sans-latin.woff2", "ibm-plex-sans-latin-ext.woff2"]) {
  await copyFile(resolve(brandDirectory, "fonts", font), resolve(publicFontDirectory, font));
}
