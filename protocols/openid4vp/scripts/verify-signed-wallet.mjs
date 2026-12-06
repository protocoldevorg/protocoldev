import assert from "node:assert/strict";
import { buildInvocation, inspectInput } from "../src/protocol.js";

const origin = new URL(process.env.OPENID4VP_TEST_WALLET_ORIGIN ?? "http://localhost:4198");
assert.ok(["127.0.0.1", "[::1]", "localhost"].includes(origin.hostname), "Use an isolated wallet holding test credentials on loopback.");
assert.equal(origin.href, origin.origin + "/", "Supply a wallet origin without a path.");

async function post(path, body, headers) {
  const response = await fetch(new URL(path, origin), {
    method: "POST",
    redirect: "error",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(12_000),
  });
  const raw = await response.text();
  return { status: response.status, body: raw ? JSON.parse(raw) : {} };
}

for (const signing of ["signed", "multisigned"]) {
  const issued = await post("/verifier/api/requests", { type: "pid", format: "mdoc", delivery: "dc_api", signing });
  assert.equal(issued.status, 201);
  const [original] = issued.body.dc_api.digital.requests;
  const options = buildInvocation(inspectInput(JSON.stringify(original.data)), new Set(), undefined, origin.origin);
  assert.deepEqual(options.digital.requests[0], original, "Workbench must preserve the exact signed Request Object.");
  const result = await post("/api/dc-api", options, {
    "X-Eudi-Caller-Origin": origin.origin,
    "X-Eudi-Owner": crypto.randomUUID(),
  });
  assert.equal(result.status, 200);
  assert.equal(result.body.protocol, original.protocol);
  assert.equal(typeof result.body.data?.response, "string");
  const path = "/verifier/api/requests/" + encodeURIComponent(issued.body.transaction_id);
  assert.equal((await post(path + "/dc-api", result.body)).status, 204);
  const verification = await fetch(new URL(path, origin), { redirect: "error", signal: AbortSignal.timeout(8_000) });
  assert.equal(verification.status, 200);
  assert.equal((await verification.json()).status, "verified");
  console.log(`${original.protocol}: independent wallet presented an encrypted mdoc and the originating verifier accepted it.`);
}
