import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import test from "node:test";

const siteRoot = new URL("../", import.meta.url);
const repoRoot = new URL("../../", import.meta.url);

async function read(relativePath) {
  return readFile(new URL(relativePath, siteRoot), "utf8");
}

test("every site page ships the shared header with the single site-wide search", async () => {
  const pages = [
    "index.html",
    "discussions/index.html",
    "discussions/signed-in/index.html",
    "search/index.html",
  ];
  for (const page of pages) {
    const html = await read(page);
    assert.match(html, /class="pd-global-search"/u, `${page} is missing the global search`);
    assert.match(html, /action="https:\/\/protocoldev\.org\/search\/"/u, `${page} search points elsewhere`);
    assert.match(html, /class="site-footer"/u, `${page} is missing the shared footer`);
  }
});

test("the landing page has no duplicate search entry points", async () => {
  const html = await read("index.html");
  assert.doesNotMatch(html, /hero-search-form/u);
  assert.doesNotMatch(html, /id="protocol-search"/u);
  assert.equal((html.match(/class="pd-global-search"/gu) ?? []).length, 1);
});

test("the discussions page has no duplicate search form or inline compose prompt", async () => {
  const html = await read("discussions/index.html");
  assert.doesNotMatch(html, /id="discussion-search"/u);
  assert.doesNotMatch(html, /id="compose-prompt"/u);
  assert.match(html, /id="new-topic"/u);
  // The inline composer stays collapsed until the "Start a topic" button opens it.
  assert.match(html, /id="discussion-compose"[^>]*hidden/u);
});

test("the search results page renders no embedded search form beyond the header one", async () => {
  const html = await read("search/index.html");
  const forms = html.match(/<form/gu) ?? [];
  assert.equal(forms.length, 1, "the search results page must not add a second form");
  assert.match(html, /class="pd-global-search"/u);
  assert.doesNotMatch(html, /id="search-form"/u);
});

test("the shared header loads the shell script instead of an inline script", async () => {
  const header = await read("shared/header.html");
  assert.match(header, /<script src="\/brand\/shell\.js"/u);
  assert.doesNotMatch(header, /<script>/u);
});

test("the shell script focuses the global search box on Cmd/Ctrl+K and /", async () => {
  const shell = await readFile(new URL("packages/brand/shell.js", repoRoot), "utf8");
  assert.match(shell, /metaKey \|\| event\.ctrlKey/u);
  assert.match(shell, /pd-global-search-input/u);
  assert.match(shell, /event\.key !== "\/"/u);
});

test("the client renders per-emoji reaction counts for topics and comments", async () => {
  const client = await read("discussions.js");
  assert.match(client, /function reactionBar\(post, react, requireSignIn\)/u);
  assert.match(client, /post\.reactions\?\.counts \?\? \{\}/u);
  assert.match(client, /function feedReactionChips\(topic\)/u);
  // The reader must render a reaction bar for every comment and for the topic itself.
  assert.match(client, /end\.append\(reactionBar\(comment, react, requireSignIn\)\)/u);
  assert.match(client, /opEnd\.append\(reactionBar\(topic, react, requireSignIn\)\)/u);
});

test("the discussion reader no longer throws on a missing load sentinel", async () => {
  const client = await read("discussions.js");
  const reader = client.slice(client.indexOf("async function initReader"));
  assert.match(reader, /const sentinel = \$?\("discussion-replies-sentinel"\)/u);
  assert.doesNotMatch(reader, /discussion-load-replies/u);
});
