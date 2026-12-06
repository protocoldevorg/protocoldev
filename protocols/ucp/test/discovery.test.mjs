import assert from "node:assert/strict";
import test from "node:test";
import { fetchProfile, profileUrl } from "../src/discovery.js";
import { maxDocumentBytes, parseDocument } from "../src/protocol.js";

const target = "https://merchant.example.com/.well-known/ucp";
const jsonHeaders = { "content-type": "application/json" };

test("merchant discovery canonicalizes a public HTTPS site to the well-known path", () => {
  assert.equal(profileUrl("https://merchant.example.com").href, target);
  assert.equal(profileUrl(target).href, target);
  for (const value of [
    "http://merchant.example.com", "https://localhost", "https://127.0.0.1", "https://[::1]",
    "https://shop.local", "https://router.home.arpa", "https://merchant.example.com:8443",
    "https://user@merchant.example.com", `${target}?x=1`, `${target}#fragment`, `${target}/child`,
  ]) assert.throws(() => profileUrl(value));
});

test("discovery makes a single credential-free GET and treats the result as JSON data", async () => {
  const profile = { ucp: { version: "2026-08-25" } };
  const result = await fetchProfile(target, async (url, options) => {
    assert.equal(url.href, target);
    assert.equal(options.method, "GET");
    assert.equal(options.mode, "cors");
    assert.equal(options.credentials, "omit");
    assert.equal(options.redirect, "error");
    assert.equal(options.referrerPolicy, "no-referrer");
    return new Response(JSON.stringify(profile), { headers: jsonHeaders });
  });
  assert.deepEqual(result, { url: target, profile });
});

test("discovery rejects a rejected request, non-JSON response, and oversized stream", async () => {
  await assert.rejects(fetchProfile(target, async () => { throw new TypeError("Network error"); }), /CORS/);
  await assert.rejects(fetchProfile(target, async () => new Response("<html>not a profile</html>")), /JSON content type/);
  const body = new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array(maxDocumentBytes + 1)); controller.close(); } });
  await assert.rejects(fetchProfile(target, async () => new Response(body, { headers: jsonHeaders })), /256 KiB/);
});

test("pasted JSON and live profiles share the nesting bound", async () => {
  const raw = '['.repeat(65) + '0' + ']'.repeat(65);
  assert.match(parseDocument(raw, "profile").errors[0].message, /levels of nesting/);
  await assert.rejects(fetchProfile(target, async () => new Response(raw, { headers: jsonHeaders })), /levels of nesting/);
});
