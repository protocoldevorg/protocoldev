import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import test from "node:test";
import { onRequest } from "../functions/api/discussions/[[path]].js";

const origin = "https://protocoldev.org";
const prefix = origin + "/api/discussions/";
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const env = {
  DISCUSSIONS_CLIENT_ID: "fixture-client",
  DISCUSSIONS_CLIENT_SECRET: "fixture-secret",
  DISCUSSIONS_APP_KEY: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
  DISCUSSIONS_SESSION_KEY: randomBytes(32).toString("hex"),
};

const call = (path, options, bindings = env) => onRequest({
  request: new Request(prefix + path, options), env: bindings, waitUntil() {},
});
const cookiePair = (header) => header.split(";")[0];

test("a public read uses a read-only installation token scoped to ProtocolDev", async (t) => {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push(url);
    assert.equal(options.redirect, "manual");
    if (url.endsWith("/installation")) {
      assert.match(options.headers.Authorization, /^Bearer ey/u);
      return Response.json({ id: 17 });
    }
    if (url.endsWith("/access_tokens")) {
      assert.deepEqual(JSON.parse(options.body), {
        repository_ids: [1486096795], permissions: { discussions: "read" },
      });
      return Response.json({ token: "read-fixture", expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    assert.equal(options.headers.Authorization, "Bearer read-fixture");
    const { variables } = JSON.parse(options.body);
    assert.equal(variables.query, "repo:protocoldevorg/protocoldev sort:updated-desc repo somewhere else WebAuthn");
    return Response.json({ data: { search: { pageInfo: { hasNextPage: false }, nodes: [
      { number: 11, repository: { nameWithOwner: "protocoldevorg/protocoldev" } },
      { number: 99, repository: { nameWithOwner: "other/repo" } },
    ] } } });
  });
  const response = await call("list?q=repo%3Asomewhere%2Felse%20WebAuthn", undefined, {
    ...env, DISCUSSIONS_CLIENT_ID: "fixture-reader",
  });
  assert.equal(response.status, 200);
  assert.deepEqual((await response.json()).nodes.map((topic) => topic.number), [11]);
  assert.equal(calls.length, 3);
});

test("OAuth state and PKCE protect login and a same-origin draft publishes as the signed-in user", async (t) => {
  const calls = [];
  const login = await call("login");
  assert.equal(login.status, 303);
  const destination = new URL(login.headers.get("Location"));
  assert.equal(destination.origin, "https://github.com");
  assert.equal(destination.searchParams.get("redirect_uri"), prefix + "callback");
  assert.equal(destination.searchParams.get("code_challenge_method"), "S256");
  const oauth = login.headers.getSetCookie()[0];
  assert.match(oauth, /HttpOnly; Secure; SameSite=Lax$/u);
  const state = destination.searchParams.get("state");
  t.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push(url);
    assert.equal(options.redirect, "manual");
    if (url.endsWith("/installation")) return Response.json({ id: 17 });
    if (url.endsWith("/access_tokens")) {
      return Response.json({ token: "read-fixture", expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    if (url.endsWith("/access_token")) {
      const body = Object.fromEntries(options.body);
      assert.equal(body.repository_id, "1486096795");
      assert.equal(body.code, "fixture-code");
      const sha = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body.code_verifier)));
      assert.equal(destination.searchParams.get("code_challenge"), sha.toString("base64url"));
      return Response.json({ access_token: "ghu_testfixture", expires_in: 3600 });
    }
    if (url.endsWith("/user")) {
      assert.equal(options.headers.Authorization, "Bearer ghu_testfixture");
      return Response.json({ login: "example-person" });
    }
    const { query, variables } = JSON.parse(options.body);
    if (query.includes("discussionCategories")) {
      assert.equal(options.headers.Authorization, "Bearer read-fixture");
      return Response.json({ data: { repository: { id: "repo-node", discussionCategories: { nodes: [
        { id: "question-node", slug: "q-a" },
      ] } } } });
    }
    assert.equal(options.headers.Authorization, "Bearer ghu_testfixture");
    assert.deepEqual(variables.input, {
      repositoryId: "repo-node", categoryId: "question-node", title: "Protocol question", body: "A repro.",
    });
    return Response.json({ data: { createDiscussion: { discussion: { number: 42 } } } });
  });

  const failed = await call("callback?code=fixture-code&state=unrelated", { headers: { Cookie: cookiePair(oauth) } });
  assert.match(failed.headers.get("Location"), /status=failed$/u);
  assert.equal(calls.length, 0);
  const signedIn = await call("callback?code=fixture-code&state=" + state, { headers: { Cookie: cookiePair(oauth) } });
  assert.equal(signedIn.headers.get("Location"), "/discussions/signed-in/");
  const session = signedIn.headers.getSetCookie()[1];
  assert.match(session, /HttpOnly; Secure; SameSite=Lax$/u);
  assert.doesNotMatch(session, /ghu_testfixture/u);
  const headers = { Cookie: cookiePair(session), "Content-Type": "application/json", Origin: origin };
  const draft = JSON.stringify({ title: " Protocol question ", body: " A repro. ", category: "q-a" });

  assert.equal((await call("publish", { method: "POST", headers: { ...headers, Origin: "https://example.org" }, body: draft })).status, 403);
  assert.equal((await call("publish", { method: "POST", headers: { ...headers, Cookie: "" }, body: draft })).status, 401);
  assert.equal((await call("publish", { method: "POST", headers, body: JSON.stringify({ title: "x", body: "x", category: "announcements" }) })).status, 400);
  assert.equal((await call("publish", { method: "POST", headers, body: JSON.stringify({ body: "x".repeat(32768) }) })).status, 413);
  const published = await call("publish", { method: "POST", headers, body: draft });
  assert.equal(published.status, 201);
  assert.deepEqual(await published.json(), { number: 42 });
  const authState = await (await call("session", { headers })).json();
  assert.equal(authState.login, "example-person");
  assert.equal(authState.token, undefined);
  const signOut = await call("sign-out", { method: "POST", headers });
  assert.match(signOut.headers.getSetCookie()[0], /Max-Age=0/u);
});

test("a signed-in same-origin reply adds a comment to the matching discussion", async (t) => {
  const login = await call("login");
  assert.equal(login.status, 303);
  const destination = new URL(login.headers.get("Location"));
  const oauth = login.headers.getSetCookie()[0];
  const state = destination.searchParams.get("state");
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (url.endsWith("/installation")) return Response.json({ id: 17 });
    if (url.endsWith("/access_tokens")) {
      return Response.json({ token: "read-fixture", expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    if (url.endsWith("/access_token")) {
      return Response.json({ access_token: "ghu_testfixture", expires_in: 3600 });
    }
    if (url.endsWith("/user")) {
      return Response.json({ login: "example-person" });
    }
    const { query, variables } = JSON.parse(options.body);
    if (query.includes("discussion(number: $number)") && query.includes("id")) {
      assert.equal(options.headers.Authorization, "Bearer read-fixture");
      assert.equal(variables.number, 42);
      return Response.json({ data: { repository: { discussion: { id: "discussion-node" } } } });
    }
    assert.equal(options.headers.Authorization, "Bearer ghu_testfixture");
    assert.deepEqual(variables.input, { discussionId: "discussion-node", body: "A repro reply." });
    return Response.json({ data: { addDiscussionComment: { comment: { databaseId: 777 } } } });
  });

  const signedIn = await call("callback?code=fixture-code&state=" + state, { headers: { Cookie: cookiePair(oauth) } });
  assert.equal(signedIn.headers.get("Location"), "/discussions/signed-in/");
  const session = signedIn.headers.getSetCookie()[1];
  const headers = { Cookie: cookiePair(session), "Content-Type": "application/json", Origin: origin };

  assert.equal((await call("reply", { method: "POST", headers: { ...headers, Origin: "https://example.org" }, body: JSON.stringify({ number: 42, body: "x" }) })).status, 403);
  assert.equal((await call("reply", { method: "POST", headers: { ...headers, Cookie: "" }, body: JSON.stringify({ number: 42, body: "x" }) })).status, 401);
  assert.equal((await call("reply", { method: "POST", headers, body: JSON.stringify({ number: 0, body: "x" }) })).status, 400);
  assert.equal((await call("reply", { method: "POST", headers, body: JSON.stringify({ number: "NaN", body: "x" }) })).status, 400);
  assert.equal((await call("reply", { method: "POST", headers, body: JSON.stringify({ number: 42, body: "" }) })).status, 400);
  const added = await call("reply", { method: "POST", headers, body: JSON.stringify({ number: 42, body: " A repro reply. " }) });
  assert.equal(added.status, 201);
  assert.deepEqual(await added.json(), { databaseId: 777 });
});

test("a signed-in same-origin reaction toggles HEART on a post", async (t) => {
  const login = await call("login");
  const destination = new URL(login.headers.get("Location"));
  const oauth = login.headers.getSetCookie()[0];
  const state = destination.searchParams.get("state");
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (url.endsWith("/installation")) return Response.json({ id: 17 });
    if (url.endsWith("/access_tokens")) {
      return Response.json({ token: "read-fixture", expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    if (url.endsWith("/access_token")) {
      return Response.json({ access_token: "ghu_testfixture", expires_in: 3600 });
    }
    if (url.endsWith("/user")) {
      return Response.json({ login: "example-person" });
    }
    const { query, variables } = JSON.parse(options.body);
    assert.equal(options.headers.Authorization, "Bearer ghu_testfixture");
    if (query.includes("addReaction") && !variables.input.remove) {
      assert.deepEqual(variables.input, { subjectId: "comment-node", content: "HEART" });
      return Response.json({ data: { addReaction: { reaction: { content: "HEART" } } } });
    }
    assert.deepEqual(variables.input, { subjectId: "comment-node", content: "HEART" });
    return Response.json({ data: { removeReaction: { reaction: { content: "HEART" } } } });
  });

  const signedIn = await call("callback?code=fixture-code&state=" + state, { headers: { Cookie: cookiePair(oauth) } });
  const session = signedIn.headers.getSetCookie()[1];
  const headers = { Cookie: cookiePair(session), "Content-Type": "application/json", Origin: origin };

  assert.equal((await call("react", { method: "POST", headers: { ...headers, Origin: "https://example.org" }, body: JSON.stringify({ subjectId: "comment-node" }) })).status, 403);
  assert.equal((await call("react", { method: "POST", headers: { ...headers, Cookie: "" }, body: JSON.stringify({ subjectId: "comment-node" }) })).status, 401);
  assert.equal((await call("react", { method: "POST", headers, body: JSON.stringify({ subjectId: "short" }) })).status, 400);
  assert.equal((await call("react", { method: "POST", headers, body: JSON.stringify({ subjectId: "comment-node", content: "GOLDSTAR" }) })).status, 400);
  const added = await call("react", { method: "POST", headers, body: JSON.stringify({ subjectId: "comment-node", number: 42 }) });
  assert.equal(added.status, 200);
  assert.deepEqual(await added.json(), { content: "HEART" });
  const removed = await call("react", { method: "POST", headers, body: JSON.stringify({ subjectId: "comment-node", remove: true }) });
  assert.equal(removed.status, 200);
  assert.deepEqual(await removed.json(), { content: "HEART" });
});

test("per-emoji reaction counts are read from GitHub's sibling reaction fields", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (url.endsWith("/installation")) return Response.json({ id: 17 });
    if (url.endsWith("/access_tokens")) {
      return Response.json({ token: "read-fixture", expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    const { query } = JSON.parse(options.body);
    assert.match(query, /plusOne: reactions\(content: THUMBS_UP/u);
    return Response.json({ data: { repository: { discussion: {
      number: 11, title: "Thread", bodyHTML: "<p>hi</p>",
      reactions: { totalCount: 1 },
      plusOne: { totalCount: 1 }, minusOne: { totalCount: 0 }, laugh: { totalCount: 0 },
      hooray: { totalCount: 0 }, confused: { totalCount: 0 }, heart: { totalCount: 0 },
      rocket: { totalCount: 0 }, eyes: { totalCount: 0 },
      comments: { totalCount: 1, pageInfo: { hasNextPage: false }, nodes: [{
        id: "comment-node", bodyHTML: "<p>yo</p>", createdAt: new Date().toISOString(),
        author: { login: "example-person", avatarUrl: "https://example.org/a.png" },
        reactions: { totalCount: 2 },
        plusOne: { totalCount: 1 }, minusOne: { totalCount: 0 }, laugh: { totalCount: 0 },
        hooray: { totalCount: 0 }, confused: { totalCount: 0 }, heart: { totalCount: 1 },
        rocket: { totalCount: 0 }, eyes: { totalCount: 0 },
        isAnswer: false, isMinimized: false,
        replies: { totalCount: 0, nodes: [] },
      }] },
    } } } });
  });
  const response = await call("topic?number=11");
  assert.equal(response.status, 200);
  const topic = await response.json();
  assert.equal(topic.reactions.counts.THUMBS_UP, 1);
  const comment = topic.comments.nodes[0];
  assert.equal(comment.reactions.counts.THUMBS_UP, 1);
  assert.equal(comment.reactions.counts.HEART, 1);
  assert.equal(comment.reactions.counts.ROCKET, 0);
  assert.equal(comment.reactions.totalCount, 2);
});

test("the discussion feed carries reaction counts for each topic", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (url.endsWith("/installation")) return Response.json({ id: 17 });
    if (url.endsWith("/access_tokens")) {
      return Response.json({ token: "read-fixture", expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    return Response.json({ data: { repository: { discussions: {
      pageInfo: { hasNextPage: false, endCursor: "cursor" },
      nodes: [{
        number: 11, title: "Thread", createdAt: new Date().toISOString(),
        author: { login: "example-person", avatarUrl: "https://example.org/a.png" },
        category: { name: "General", slug: "general" }, comments: { totalCount: 2 },
        reactions: { totalCount: 3 },
        plusOne: { totalCount: 3 }, minusOne: { totalCount: 0 }, laugh: { totalCount: 0 },
        hooray: { totalCount: 0 }, confused: { totalCount: 0 }, heart: { totalCount: 0 },
        rocket: { totalCount: 0 }, eyes: { totalCount: 0 },
      }],
    } } } });
  });
  const response = await call("list");
  assert.equal(response.status, 200);
  const { nodes } = await response.json();
  assert.equal(nodes[0].reactions.counts.THUMBS_UP, 3);
  assert.equal(nodes[0].reactions.totalCount, 3);
});
