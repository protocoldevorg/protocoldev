import { freshNonce, inspectRequest } from "./protocol.js";
import { applyEncryption, generateRecipient } from "./verification.js";

const ENDPOINT = "/api/presentations";
const RANDOM = /^[A-Za-z0-9_-]{32}$/u;

export function buildWalletLink(base, request) {
  const url = new URL(base);
  if (!["https:", "openid4vp:"].includes(url.protocol) || url.username || url.password || url.hash) {
    throw new Error("Enter an openid4vp:// wallet link or an HTTPS wallet URL without credentials or a fragment.");
  }
  for (const [name, value] of Object.entries(request)) {
    if (url.searchParams.has(name)) throw new Error(`The wallet URL already contains the request parameter ${name}.`);
    url.searchParams.set(name, typeof value === "string" ? value : JSON.stringify(value));
  }
  return url.href;
}

function createRequestForSession(draft, responseUri, state, recipient, enc) {
  const request = applyEncryption({ ...draft, response_mode: "direct_post.jwt" }, recipient, enc);
  request.response_uri = responseUri;
  request.client_id = `redirect_uri:${responseUri}`;
  request.state = state;
  delete request.redirect_uri;
  delete request.expected_origins;
  // This browser owns the only recipient key for this hosted exchange.
  request.client_metadata.jwks = { keys: [recipient.jwk] };
  if (!request.dcql_query) throw new Error("Add one or more DCQL credential queries before creating the wallet link.");
  const errors = inspectRequest({ request });
  if (errors.length) throw new Error(errors.join("\n"));
  return request;
}

export async function startPresentation(draft, walletBase, enc, origin = location.origin) {
  const recipient = await generateRecipient();
  const state = freshNonce();
  // Validate the edited draft and wallet destination before allocating server storage.
  const request = createRequestForSession(draft, origin + ENDPOINT + "/wallet", state, recipient, enc);
  buildWalletLink(walletBase, request);
  const result = await fetch(ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "omit",
    signal: AbortSignal.timeout(10_000),
    body: JSON.stringify({ enc, kid: recipient.jwk.kid, state }),
  });
  if (result.status === 429) throw new Error("Too many presentation sessions. Try again in a minute.");
  if (result.status !== 201) throw new Error("The cross-device receiver is unavailable. Open the workbench from its HTTPS Worker origin.");
  const { id, accessKey, expiresAt } = await result.json();
  if (!RANDOM.test(id) || !RANDOM.test(accessKey) || !Number.isSafeInteger(expiresAt)) {
    throw new Error("The receiver returned an invalid session.");
  }
  const path = ENDPOINT + "/" + id;
  request.response_uri = origin + path + "/wallet";
  request.client_id = `redirect_uri:${request.response_uri}`;
  return { request, recipient, link: buildWalletLink(walletBase, request), path, accessKey, expiresAt };
}

export async function sessionResponse(session, { signal, method = "GET" } = {}) {
  const result = await fetch(session.path, {
    method, credentials: "omit", cache: "no-store",
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(10_000)]) : AbortSignal.timeout(10_000),
    headers: { Authorization: "Bearer " + session.accessKey },
  });
  if (result.status === 404) return { expired: true };
  if (result.status === 429) return { limited: true };
  if (!result.ok) throw new Error("The presentation receiver could not be reached.");
  return result.json();
}
