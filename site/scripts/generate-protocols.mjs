import { readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(scriptDirectory, "../..");
const protocolsDirectory = resolve(repositoryRoot, "protocols");
const outputPath = resolve(repositoryRoot, "site/protocols.json");

function firstParagraph(markdown) {
  const lines = markdown.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, "").split(/\r?\n/);
  const paragraph = [];
  let pastTitle = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      if (paragraph.length) break;
      continue;
    }
    if (!pastTitle && trimmed.startsWith("#")) {
      pastTitle = true;
      continue;
    }
    if (trimmed.startsWith("#") || trimmed.startsWith(String.fromCharCode(96).repeat(3)) || trimmed.startsWith("- ")) {
      if (paragraph.length) break;
      continue;
    }
    paragraph.push(trimmed);
  }
  return paragraph.join(" ").replace(/\s+/g, " ").trim();
}

function humanize(value) {
  return value
    .replace(/^@protocoldev\//, "")
    .replace(/[-_]+/g, " ")
    .split(" ")
    .map(word => /^[a-z0-9]{2,4}$/i.test(word)
      ? word.toUpperCase()
      : word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

function parseLiveUrl(value) {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

const entries = await readdir(protocolsDirectory, { withFileTypes: true });
const protocols = [];

/**
 * Every Toolbox tool is listed on its own in the site catalog so it can be
 * found from the site-wide search and opened from the landing page.
 */
async function readToolboxTools() {
  try {
    const raw = await readFile(resolve(protocolsDirectory, "toolbox/tools.json"), "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed.tools) ? parsed.tools : [];
  } catch {
    return [];
  }
}

for (const entry of entries) {
  if (!entry.isDirectory()) continue;
  const workspaceDirectory = resolve(protocolsDirectory, entry.name);
  let packageData;
  try {
    packageData = JSON.parse(await readFile(resolve(workspaceDirectory, "package.json"), "utf8"));
  } catch {
    continue;
  }

  const metadata = packageData.protocoldev || {};
  if (metadata.status !== "Live") continue;
  const url = parseLiveUrl(metadata.url);
  if (!url) continue;

  let readme = "";
  try {
    readme = await readFile(resolve(workspaceDirectory, "README.md"), "utf8");
  } catch {
    // Package metadata is enough when a workspace has no README yet.
  }

  const readmeTitle = readme.match(/^#\s+(.+)$/m);
  const title = metadata.title || (readmeTitle && readmeTitle[1].trim()) || packageData.displayName || humanize(packageData.name || entry.name);
  const summary = metadata.summary || packageData.description || firstParagraph(readme) || ("Developer workspace for the " + title + " protocol.");

  protocols.push({
    id: entry.name,
    title,
    protocol: metadata.protocol || title,
    standard: metadata.standard || metadata.protocol || title,
    summary,
    area: metadata.area || "Other",
    status: metadata.status,
    url,
    order: Number.isFinite(metadata.order) ? metadata.order : 100
  });
}

protocols.sort((a, b) => a.order - b.order || a.title.localeCompare(b.title));

const toolboxTools = await readToolboxTools();
const toolEntries = toolboxTools.map((tool) => ({
  id: `toolbox-${tool.id}`,
  title: tool.label,
  protocol: tool.shortLabel || tool.label,
  standard: "Protocol Toolbox",
  summary: tool.description,
  area: "Developer tools",
  status: "Live",
  url: `https://protocoldev.org/tools/${tool.id}/`,
  order: 10
}));

const catalog = {
  generated_from: "protocols/*/package.json",
  protocols: [...protocols, ...toolEntries].map(({ order, ...protocol }) => protocol)
};
await writeFile(outputPath, JSON.stringify(catalog, null, 2) + "\n");
process.stdout.write(`Wrote ${protocols.length} standard(s) and ${toolEntries.length} tool(s) to site/protocols.json\n`);
