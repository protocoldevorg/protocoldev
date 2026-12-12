import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const repositoryRoot = new URL("../../", import.meta.url);

async function readJson(path) {
  return JSON.parse(await readFile(new URL(path, repositoryRoot), "utf8"));
}

test("the site catalog lists every Toolbox tool on its own", async () => {
  const catalog = await readJson("site/protocols.json");
  const toolbox = await readJson("protocols/toolbox/tools.json");

  assert.ok(toolbox.tools.length >= 39, "the toolbox keeps at least 39 tools");

  const entries = catalog.protocols.filter((entry) => entry.id.startsWith("toolbox-"));
  assert.equal(entries.length, toolbox.tools.length, "every tool has its own catalog entry");

  for (const tool of toolbox.tools) {
    const entry = entries.find((candidate) => candidate.id === `toolbox-${tool.id}`);
    assert.ok(entry, `the catalog lists ${tool.id}`);
    assert.equal(entry.title, tool.label);
    assert.equal(entry.status, "Live");
    assert.equal(entry.url, `https://protocoldev.org/tools/${tool.id}/`);
    assert.ok(entry.summary && entry.summary.length > 10, `${tool.id} has a summary`);
  }
});

test("the catalog never exposes internal planning identifiers", async () => {
  const raw = await readFile(new URL("site/protocols.json", repositoryRoot), "utf8");
  assert.doesNotMatch(raw, /OP-\d+/u, "internal opportunity ids stay out of the public catalog");
});

test("the toolbox metadata never exposes internal planning identifiers", async () => {
  const raw = await readFile(new URL("protocols/toolbox/tools.json", repositoryRoot), "utf8");
  assert.doesNotMatch(raw, /OP-\d+/u, "internal opportunity ids stay out of the public tool metadata");
});
