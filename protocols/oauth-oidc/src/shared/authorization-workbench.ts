import { createPkcePair, randomUrlSafeId } from "./poppy-crypto";
import { publicHttpsUrl, readResponseJson } from "./issuer-inspector";

const responseFields = ["code", "state", "iss", "error", "error_description", "error_uri"];
const authorizationLifetime = 10 * 60_000;

export type AuthorizationTransaction = {
  url: URL;
  issuer: string;
  expectsIssuer: boolean;
  clientId: string;
  redirect: URL;
  tokenEndpoint: URL;
  state: string;
  nonce?: string;
  verifier: string;
  expires: number;
};

export async function issuerCallback(site: string, issuer: string): Promise<string> {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(issuer));
  const name = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
  const url = new URL("/oauth-callback.html", site);
  url.searchParams.set("provider", name);
  return url.href;
}

export async function prepareAuthorization({
  metadata, issuer, clientId, scope, redirect, site,
}: {
  metadata: Record<string, unknown>;
  issuer: string;
  clientId: string;
  scope: string;
  redirect: string;
  site: string;
}): Promise<AuthorizationTransaction> {
  if (metadata.issuer !== issuer) throw new Error("Use metadata validated for the exact issuer.");
  if (!Array.isArray(metadata.response_types_supported) || !metadata.response_types_supported.includes("code")) {
    throw new Error("The provider must advertise the authorization code response type.");
  }
  if (!Array.isArray(metadata.code_challenge_methods_supported) || !metadata.code_challenge_methods_supported.includes("S256")) {
    throw new Error("The provider must advertise S256 PKCE.");
  }
  if (!Array.isArray(metadata.token_endpoint_auth_methods_supported) || !metadata.token_endpoint_auth_methods_supported.includes("none")) {
    throw new Error("The provider must advertise public clients at its token endpoint.");
  }
  if (!clientId || clientId.length > 2048 || /[\u0000-\u001f\u007f]/u.test(clientId)) {
    throw new Error("Enter a registered public client ID.");
  }
  if (typeof metadata.authorization_endpoint !== "string" || typeof metadata.token_endpoint !== "string") {
    throw new Error("The provider must publish authorization and token endpoints.");
  }
  const url = publicHttpsUrl(metadata.authorization_endpoint);
  const tokenEndpoint = publicHttpsUrl(metadata.token_endpoint);
  const expectsIssuer = metadata.authorization_response_iss_parameter_supported === true;
  const callback = await issuerCallback(site, issuer);
  const redirectUrl = redirect === callback ? new URL(callback) : publicHttpsUrl(redirect);
  if (responseFields.some((key) => redirectUrl.searchParams.has(key))) {
    throw new Error("The registered redirect URI must omit OAuth response parameters.");
  }
  if (!expectsIssuer && redirect !== callback) {
    throw new Error("This provider needs the workbench’s issuer-specific redirect URI.");
  }

  const state = randomUrlSafeId(32);
  const nonce = scope.split(/\s+/u).includes("openid") ? randomUrlSafeId(32) : undefined;
  const { codeVerifier, codeChallenge } = await createPkcePair();
  for (const key of ["scope", "nonce", "response_mode", "request", "request_uri"]) url.searchParams.delete(key);
  const params = {
    client_id: clientId,
    redirect_uri: redirectUrl.href,
    response_type: "code",
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    state,
    ...(scope ? { scope } : {}),
    ...(nonce ? { nonce } : {}),
  };
  for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);

  return { url, issuer, expectsIssuer, clientId, redirect: redirectUrl, tokenEndpoint, state, nonce, verifier: codeVerifier, expires: Date.now() + authorizationLifetime };
}

export function authorizationCode(transaction: AuthorizationTransaction, callback: string): string {
  if (Date.now() >= transaction.expires) throw new Error("The authorization request expired. Start again.");
  if (callback.length > 12_000) throw new Error("The callback URL is too long.");
  const url = new URL(callback);
  if (url.origin !== transaction.redirect.origin || url.pathname !== transaction.redirect.pathname ||
      url.username || url.password || url.href.includes("#")) {
    throw new Error("The response must use the registered redirect URI and query mode.");
  }
  for (const field of responseFields) {
    if (url.searchParams.getAll(field).length > 1) throw new Error("The response repeats an OAuth parameter.");
  }
  for (const key of new Set(transaction.redirect.searchParams.keys())) {
    const expected = transaction.redirect.searchParams.getAll(key);
    const actual = url.searchParams.getAll(key);
    if (actual.length !== expected.length || actual.some((value, index) => value !== expected[index])) {
      throw new Error("The registered redirect parameters changed.");
    }
  }
  if (url.searchParams.get("state") !== transaction.state) throw new Error("The callback state does not match this request.");
  const issuer = url.searchParams.get("iss");
  if ((issuer !== null && issuer !== transaction.issuer) || (transaction.expectsIssuer && issuer === null)) {
    throw new Error("The authorization response issuer does not match.");
  }
  if (url.searchParams.has("error")) throw new Error("The provider returned an authorization error. Check the provider page and client registration.");
  const code = url.searchParams.get("code");
  if (!code || code.length > 8192) throw new Error("The callback does not include a usable authorization code.");
  return code;
}

export async function exchangeAuthorizationCode(transaction: AuthorizationTransaction, code: string) {
  const response = await fetch(transaction.tokenEndpoint, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: transaction.clientId,
      redirect_uri: transaction.redirect.href,
      code_verifier: transaction.verifier,
      code,
    }),
    headers: { Accept: "application/json" },
    mode: "cors", redirect: "error", credentials: "omit", cache: "no-store",
    referrerPolicy: "no-referrer", signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`Token endpoint returned HTTP ${response.status}.`);
  }
  const parsed = await readResponseJson(response);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("The token endpoint returned an invalid response.");
  }
  return { status: response.status, token: parsed as Record<string, unknown> };
}
