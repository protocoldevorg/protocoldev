import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import worker, { CeremonySession } from "../src/worker/index.js";

function bindings(publicOrigin) {
  const sessions = new Map();
  return {
    PUBLIC_ORIGIN: publicOrigin,
    CEREMONY_LIMIT: { limit: async () => ({ success: true }) },
    CEREMONY_SESSIONS: {
      newUniqueId() {
        const id = randomBytes(32).toString("hex");
        const data = new Map();
        const storage = {
          get: (key) => structuredClone(data.get(key)),
          put: (key, value) => data.set(key, structuredClone(value)),
          setAlarm() {},
          deleteAlarm() {},
          deleteAll: () => data.clear(),
        };
        const session = new CeremonySession({ storage, blockConcurrencyWhile: (operation) => operation() });
        sessions.set(id, { fetch: (url, options) => session.fetch(new Request(url, options)) });
        return id;
      },
      idFromString(id) {
        if (!sessions.has(id)) throw new Error("Unknown session ID");
        return id;
      },
      get: (id) => sessions.get(id),
    },
  };
}

function apiClient(env) {
  return (path, body, cookie) => {
    const headers = new Headers();
    if (cookie) headers.set("Cookie", cookie);
    if (body) {
      headers.set("Origin", env.PUBLIC_ORIGIN);
      headers.set("Content-Type", "application/json");
    }
    return worker.fetch(new Request(`${env.PUBLIC_ORIGIN}/api/${path}`, {
      method: body ? "POST" : "GET",
      headers,
      body: body ? JSON.stringify(body) : undefined,
    }), env);
  };
}

async function post(origin, body, requestOrigin = origin, publicOrigin = origin) {
  return worker.fetch(new Request(`${origin}/api/registration/options`, {
    method: "POST",
    headers: {
      Origin: requestOrigin,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  }), bindings(publicOrigin));
}

test("WebAuthn Worker accepts an exact-host RP ID", async () => {
  const response = await post("http://localhost:8788", { rpId: "localhost", username: "qa@example.test" });
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.publicKey.rp.id, "localhost");
});

test("WebAuthn Worker rejects parent-domain RP IDs", async () => {
  const response = await post("https://login.example.test", { rpId: "example.test", username: "qa@example.test" });
  assert.equal(response.status, 400);
  await assert.deepEqual(await response.json(), {
    error: {
      code: "rp_id_out_of_scope",
      message: "RP ID “example.test” must exactly match this origin host “login.example.test” in this workbench.",
      action: "Use the page's exact hostname as the RP ID; parent-domain scope is disabled here.",
    },
  });
});

test("WebAuthn Worker rejects a cross-origin control request", async () => {
  const response = await post("https://login.example.test", { rpId: "login.example.test", username: "qa@example.test" }, "https://attacker.example");
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error.code, "origin_mismatch");
});

test("WebAuthn Worker requires HTTPS outside localhost", async () => {
  const response = await post("http://login.example.test", { rpId: "login.example.test", username: "qa@example.test" });
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error.code, "insecure_origin");
});

test("WebAuthn Worker accepts the configured production origin", async () => {
  const origin = "https://webauthn.protocoldev.org";
  const response = await post(origin, { rpId: "webauthn.protocoldev.org", username: "qa@example.test" });
  assert.equal(response.status, 200);
  assert.equal((await response.json()).publicKey.rp.id, "webauthn.protocoldev.org");
});

test("WebAuthn Worker rejects a host outside its exact origin allowlist", async () => {
  const response = await post(
    "https://attacker.example",
    { rpId: "attacker.example", username: "qa@example.test" },
    "https://attacker.example",
    "https://webauthn.protocoldev.org",
  );
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error.code, "origin_not_allowed");
});

test("WebAuthn Worker fails closed when no public origin is configured", async () => {
  const origin = "https://webauthn.protocoldev.org";
  const response = await worker.fetch(new Request(`${origin}/api/session`), {});
  assert.equal(response.status, 503);
  assert.equal((await response.json()).error.code, "origin_not_configured");
});

test("retired demo endpoint returns not found", async () => {
  const origin = "https://webauthn.protocoldev.org";
  const response = await apiClient(bindings(origin))("demo", {});
  assert.equal(response.status, 404);
});

test("WebAuthn prepares, consumes and resets challenges within one browser session", async () => {
  const call = apiClient(bindings("https://webauthn.protocoldev.org"));
  const inputs = { rpId: "webauthn.protocoldev.org", username: "qa@example.test" };
  const first = await call("registration/options", inputs);
  const second = await call("registration/options", inputs);
  const firstSetCookie = first.headers.get("set-cookie");
  assert.match(firstSetCookie, /^__Host-protocoldev-passkey=[0-9a-f]{64}; Path=\/; Max-Age=1800; HttpOnly; SameSite=Strict; Secure$/u);
  const firstCookie = firstSetCookie.split(";")[0];
  const secondCookie = second.headers.get("set-cookie").split(";")[0];
  assert.notEqual(firstCookie, secondCookie);

  const { challengeId } = await first.json();
  const outside = await call("registration/verify", { challengeId }, secondCookie);
  assert.equal((await outside.json()).error.code, "challenge_expired");
  const firstUse = await call("registration/verify", { challengeId }, firstCookie);
  assert.equal((await firstUse.json()).error.code, "invalid_request");
  const secondUse = await call("registration/verify", { challengeId }, firstCookie);
  assert.equal((await secondUse.json()).error.code, "challenge_reused");

  const reset = await call("reset", {}, secondCookie);
  assert.equal(reset.status, 200);
  assert.match(reset.headers.get("set-cookie"), /Max-Age=0/u);
  const expired = await call("authentication/options", inputs, secondCookie);
  assert.equal((await expired.json()).error.code, "session_expired");
  const stillActive = await call("authentication/options", inputs, firstCookie);
  assert.equal((await stillActive.json()).error.code, "credential_unknown");
});

test("WebAuthn rejects a write when its per-client allowance is exhausted", async () => {
  const env = bindings("https://webauthn.protocoldev.org");
  env.CEREMONY_LIMIT.limit = async () => ({ success: false });
  const response = await apiClient(env)("registration/options", { rpId: "webauthn.protocoldev.org", username: "qa@example.test" });
  assert.equal(response.status, 429);
  assert.equal(response.headers.get("set-cookie"), null);
});
