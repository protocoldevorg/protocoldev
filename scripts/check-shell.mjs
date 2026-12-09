#!/usr/bin/env node
// Verify every published page ships the same shared shell:
// a global header (with the single site-wide search box) and the shared footer.
// Run after `npm run build` so the built artifacts exist.
// Usage: node scripts/check-shell.mjs

import { readFile, access } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..");

// Built site pages (site/scripts/build.mjs injects the shared shell).
const sitePages = [
  "site/dist/index.html",
  "site/dist/discussions/index.html",
  "site/dist/discussions/signed-in/index.html",
  "site/dist/search/index.html",
];

// Built protocol workbench pages (each package postbuild injects the shared shell).
const workbenchPages = [
  "protocols/a2a/dist/index.html",
  "protocols/ap2/dist/index.html",
  "protocols/oauth-oidc/dist/site/index.html",
  "protocols/oauth-oidc/dist/site/oauth-callback.html",
  "protocols/openid4vci/dist/index.html",
  "protocols/openid4vp/dist/index.html",
  "protocols/poppy/dist/client/index.html",
  "protocols/toolbox/dist/index.html",
  "protocols/ucp/dist/index.html",
  "protocols/webauthn/public/index.html",
];

function problems(html) {
  const issues = [];
  if (!html.includes("pd-global-header")) issues.push("missing shared header");
  if (!html.includes("pd-global-search")) issues.push("missing global search");
  if (!html.includes('action="https://protocoldev.org/search/"')) issues.push("search does not target the site-wide search page");
  if (!html.includes("site-footer")) issues.push("missing shared footer");
  if (html.includes("hero-search-form")) issues.push("duplicate hero search form");
  if (html.includes('id="protocol-search"')) issues.push("duplicate protocol search input");
  if (html.includes('id="discussion-search"')) issues.push("duplicate discussion search form");
  if (html.includes("pd-workbench-label")) issues.push("per-workbench label badge present");
  return issues;
}

async function exists(path) {
  try {
    await access(resolve(repoRoot, path));
    return true;
  } catch {
    return false;
  }
}

const failures = [];

for (const path of [...sitePages, ...workbenchPages]) {
  if (!(await exists(path))) {
    failures.push(`${path}: built file not found (run \`npm run build\` first)`);
    continue;
  }
  const html = await readFile(resolve(repoRoot, path), "utf8");
  for (const issue of problems(html)) failures.push(`${path}: ${issue}`);
}

if (failures.length) {
  console.error("Shared shell check failed:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}

console.log(`Shared shell check passed (${sitePages.length} site pages, ${workbenchPages.length} workbench pages).`);
