import { createHash } from "node:crypto";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";

const site = new URL("../", import.meta.url);
const output = new URL("dist/", site);
const versioned = ["styles.css", "protocols.js", "discussions.js", "discussion-sign-in.js", "search.js", "assets/brand/silk.js", "brand/shell.js"];
const publicFiles = ["styles.css", "protocols.js", "protocols.json", "discussions.js", "discussion-sign-in.js", "search.js", "_headers", "_routes.json", "assets/"];
const pages = ["index.html", "discussions/index.html", "discussions/signed-in/index.html", "search/index.html"];

const header = await readFile(new URL("shared/header.html", site), "utf8");
const footer = await readFile(new URL("shared/footer.html", site), "utf8");

function injectShell(html) {
  // Drop any stale marker comments so the shared shell is the single source.
  html = html.replace(/<!--\s*Shared (?:header|footer) - injected at build time\s*-->\s*\n?/gu, "");
  // Replace inline header with shared header
  const headerRegex = /<header class="pd-global-header[^"]*">[\s\S]*?<\/header>/;
  if (headerRegex.test(html)) {
    html = html.replace(headerRegex, header.trim());
  } else if (!html.includes('pd-global-header')) {
    // Inject after <body> if no header exists
    html = html.replace(/<body[^>]*>/, `$&\n${header.trim()}`);
  }
  // Replace inline footer with shared footer
  const footerRegex = /<footer class="site-footer[^"]*">[\s\S]*?<\/footer>/;
  if (footerRegex.test(html)) {
    html = html.replace(footerRegex, footer.trim());
  } else if (!html.includes('site-footer')) {
    // Inject before </body> if no footer exists
    html = html.replace(/<\/body>/, `${footer.trim()}\n</body>`);
  }
  return html;
}

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
for (const file of publicFiles) {
  await cp(new URL(file, site), new URL(file, output), { recursive: true });
}
// The shared header references /brand/shell.js so every page (site and
// protocol workbench subdomains) can load the same script from its own origin.
await mkdir(new URL("brand/", output), { recursive: true });
await cp(new URL("assets/brand/shell.js", output), new URL("brand/shell.js", output));

const urls = new Map();
for (const asset of versioned) {
  const contents = await readFile(new URL(asset, output));
  const version = createHash("sha256").update(contents).digest("hex").slice(0, 12);
  urls.set(asset, `"/${asset}?v=${version}"`);
}
for (const page of pages) {
  let html = await readFile(new URL(page, site), "utf8");
  html = injectShell(html);
  for (const [asset, url] of urls) html = html.replace(`"/${asset}"`, url);
  const target = new URL(page, output);
  await mkdir(new URL(".", target), { recursive: true });
  await writeFile(target, html);
}
