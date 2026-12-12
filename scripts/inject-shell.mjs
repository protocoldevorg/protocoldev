#!/usr/bin/env node
// Inject shared header/footer into an HTML file
// Usage: node scripts/inject-shell.mjs <input.html> <output.html> [mount]
//
// `mount` is the path the workbench is served from on protocoldev.org, for
// example `/tools` or `/a2a`. When it is given, root absolute asset and
// brand URLs are rewritten to the mount so the page keeps working when it is
// hosted under a path instead of on its own subdomain.

import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..");

async function main() {
  const [inputPath, outputPath, mount] = process.argv.slice(2);
  if (!inputPath || !outputPath) {
    console.error("Usage: node scripts/inject-shell.mjs <input.html> <output.html> [mount]");
    process.exit(1);
  }
  const mountPrefix = mount ? `/${mount.replace(/^\/+|\/+$/gu, "")}` : "";
  if (mountPrefix === "/") {
    console.error("The mount path must not be empty.");
    process.exit(1);
  }

  const headerPath = resolve(repoRoot, "site/shared/header.html");
  const footerPath = resolve(repoRoot, "site/shared/footer.html");

  const [html, header, footer] = await Promise.all([
    readFile(inputPath, "utf8"),
    readFile(headerPath, "utf8"),
    readFile(footerPath, "utf8"),
  ]);

  function withMount(html) {
    if (!mountPrefix) return html;
    // Rewrite root absolute asset and brand URLs so they resolve under the
    // mount path. The shared shell links point at protocoldev.org and stay
    // absolute on purpose.
    return html.replace(/(\s(?:src|href))="(\/(?:assets|brand|favicon)[^"]*)"/gu, `$1="${mountPrefix}$2"`);
  }

  function injectShell(html) {
    // Drop any stale marker comments so the shared shell is the single source.
    html = html.replace(/<!--\s*Shared (?:header|footer) - injected at build time\s*-->\s*\n?/gu, "");
    // Replace inline header with shared header
    // Matches any pd-global-header variant (with or without extra modifier classes).
    const headerRegex = /<header class="pd-global-header[^"]*">[\s\S]*?<\/header>/;
    if (headerRegex.test(html)) {
      html = html.replace(headerRegex, withMount(header.trim()));
    } else if (!html.includes("pd-global-header")) {
      // Inject after <body> if no header exists
      html = html.replace(/<body[^>]*>/, `$&${withMount(header.trim())}`);
    }

    // Replace inline footer with shared footer
    const footerRegex = /<footer class="site-footer[^"]*">[\s\S]*?<\/footer>/;
    if (footerRegex.test(html)) {
      html = html.replace(footerRegex, withMount(footer.trim()));
    } else if (!html.includes("site-footer")) {
      // Inject before </body> if no footer exists
      html = html.replace(/<\/body>/, `${withMount(footer.trim())}\n</body>`);
    }
    return withMount(html);
  }

  const result = injectShell(html);
  await writeFile(outputPath, result);
  console.log(`Injected shell into ${outputPath}${mountPrefix ? ` (mounted at ${mountPrefix})` : ""}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});