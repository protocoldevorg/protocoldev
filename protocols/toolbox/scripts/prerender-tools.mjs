#!/usr/bin/env node
// Pre-render one HTML page per Toolbox tool.
//
// The app is a client-side router, but every tool still gets a real page
// (`/tools/<id>/`) with its own title, description, and canonical link so the
// tools can be shared, bookmarked, and indexed.
//
// Usage: node scripts/prerender-tools.mjs

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("../", import.meta.url)));
const dist = resolve(root, "dist");
const mount = "/tools";
const canonicalOrigin = "https://protocoldev.org";

const AMP = String.fromCharCode(38);
const QUOTE = String.fromCharCode(34);
const LESS = String.fromCharCode(60);
const GREATER = String.fromCharCode(62);

function escapeAttribute(value) {
  return value
    .split(AMP).join(`${AMP}amp;`)
    .split(QUOTE).join(`${AMP}quot;`)
    .split(LESS).join(`${AMP}lt;`)
    .split(GREATER).join(`${AMP}gt;`);
}

const { tools } = await import(new URL("../src/tools.ts", import.meta.url).href);
const shell = await readFile(resolve(dist, "index.html"), "utf8");

function page({ title, description, canonical }) {
  let html = shell;
  html = html.replace(/<title>[\s\S]*?<\/title>/u, `<title>${escapeAttribute(title)}</title>`);
  html = html.replace(
    /<meta name="description" content="[^"]*"\s*\/?>/u,
    `<meta name="description" content="${escapeAttribute(description)}" />`
  );
  if (/<link rel="canonical"/u.test(html)) {
    html = html.replace(/<link rel="canonical" href="[^"]*"\s*\/?>/u, `<link rel="canonical" href="${canonical}" />`);
  } else {
    html = html.replace("</head>", `  <link rel="canonical" href="${canonical}" />\n</head>`);
  }
  return html;
}

const pages = [
  {
    path: `${mount}/index.html`,
    title: "Protocol Toolbox · ProtocolDev",
    description: "Private, browser-based protocol inspection tools from ProtocolDev. Every tool has its own page and runs entirely in your browser.",
    canonical: `${canonicalOrigin}${mount}/`
  },
  ...tools.map((tool) => ({
    path: `${mount}/${tool.id}/index.html`,
    title: `${tool.label} · Protocol Toolbox · ProtocolDev`,
    description: tool.description,
    canonical: `${canonicalOrigin}${mount}/${tool.id}/`
  }))
];

for (const entry of pages) {
  const target = resolve(dist, `.${entry.path}`);
  await mkdir(resolve(target, ".."), { recursive: true });
  await writeFile(target, page(entry));
}

console.log(`Pre-rendered ${pages.length} Toolbox pages under ${mount}/ (${tools.length} tools).`);
