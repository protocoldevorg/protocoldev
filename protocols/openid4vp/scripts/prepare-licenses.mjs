import { existsSync, readFileSync, readdirSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const workspaceManifest = fileURLToPath(new URL("../package.json", import.meta.url));
const seen = new Map();
const licenseName = /^(licen[cs]e|notice|copying)(?:[._-].*)?$/iu;

function locatePackage(name, from) {
  let directory = dirname(createRequire(from).resolve(name));
  while (directory !== dirname(directory)) {
    const manifest = join(directory, "package.json");
    if (existsSync(manifest)) {
      const metadata = JSON.parse(readFileSync(manifest, "utf8"));
      if (metadata.name === name) return { directory, manifest, metadata };
    }
    directory = dirname(directory);
  }
  throw new Error(`Cannot locate the installed manifest for ${name}.`);
}

function collect(name, from) {
  const { directory, manifest, metadata } = locatePackage(name, from);
  const id = `${name}@${metadata.version}`;
  if (seen.has(id)) return;
  const notices = readdirSync(directory, { withFileTypes: true })
    .filter((file) => file.isFile() && licenseName.test(file.name))
    .map((file) => file.name)
    .sort();
  if (!notices.length) throw new Error(`${id} does not include a license file in its installed package.`);
  const text = notices.map((filename) => `${filename}\n${readFileSync(join(directory, filename), "utf8").trim()}`);
  seen.set(id, `${id} (${metadata.license ?? "see included license"})\n\n${text.join("\n\n")}`);
  for (const dependency of Object.keys(metadata.dependencies ?? {})) collect(dependency, manifest);
}

const workspace = JSON.parse(readFileSync(workspaceManifest, "utf8"));
for (const name of Object.keys(workspace.dependencies ?? {})) collect(name, workspaceManifest);
const notices = [...seen.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([, text]) => text);
const destination = new URL("../public/licenses/", import.meta.url);
await mkdir(destination, { recursive: true });
await writeFile(new URL("openid4vp-dependencies.txt", destination), notices.join("\n\n========================================\n\n") + "\n");
