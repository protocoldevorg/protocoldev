import { decodeBase64Url, encodeBase64Url, getViewer, repositoryId } from "./github-discussions.js";

export const productionOrigin = "https://protocoldev.org";
const callback = productionOrigin + "/api/discussions/callback";
const oauthCookie = "__Host-pd-discussion-oauth";
const sessionCookie = "__Host-pd-discussion-session";
const oauthSeconds = 600;
const sessionSeconds = 3600;
const text = new TextEncoder();

function cookie(name, value, maxAge) {
  return `${name}=${value}; Max-Age=${maxAge}; Path=/; HttpOnly; Secure; SameSite=Lax`;
}
function cookieValue(request, name) {
  return request.headers.get("Cookie")?.split(";")
    .map((value) => value.trim())
    .find((value) => value.startsWith(name + "="))?.slice(name.length + 1);
}
async function aesKey(env) {
  const bytes = Uint8Array.from(env.DISCUSSIONS_SESSION_KEY.match(/../gu), (pair) => parseInt(pair, 16));
  return crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function seal(env, name, data, seconds) {
  const key = await aesKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const payload = text.encode(JSON.stringify({ ...data, expires: Date.now() + seconds * 1000 }));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: text.encode(name) }, key, payload);
  return encodeBase64Url(iv) + "." + encodeBase64Url(new Uint8Array(cipher));
}
async function unseal(env, request, name) {
  const value = cookieValue(request, name);
  if (!value || value.length > 3000 || !/^[\w-]+\.[\w-]+$/u.test(value)) return null;
  try {
    const [iv, data] = value.split(".").map(decodeBase64Url);
    if (iv.length !== 12) return null;
    const key = await aesKey(env);
    const decoded = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: text.encode(name) }, key, data);
    const payload = JSON.parse(new TextDecoder().decode(decoded));
    return payload.expires > Date.now() ? payload : null;
  } catch {
    return null;
  }
}

export function postingEnabled(env, url) {
  return url.origin === productionOrigin && Boolean(env.DISCUSSIONS_CLIENT_ID && env.DISCUSSIONS_APP_KEY &&
    env.DISCUSSIONS_CLIENT_SECRET && /^[0-9a-f]{64}$/iu.test(env.DISCUSSIONS_SESSION_KEY ?? ""));
}
export const getDiscussionSession = (request, env) => unseal(env, request, sessionCookie);
export const clearDiscussionSession = () => cookie(sessionCookie, "", 0);

function redirect(location, cookies) {
  const headers = new Headers({ Location: location, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
  for (const value of cookies) headers.append("Set-Cookie", value);
  return new Response(null, { status: 303, headers });
}
export async function startSignIn(env) {
  const state = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const verifier = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest("SHA-256", text.encode(verifier));
  const url = new URL("https://github.com/login/oauth/authorize");
  url.search = new URLSearchParams({
    client_id: env.DISCUSSIONS_CLIENT_ID, redirect_uri: callback, state,
    code_challenge_method: "S256", code_challenge: encodeBase64Url(new Uint8Array(digest)),
  });
  const encrypted = await seal(env, oauthCookie, { state, verifier }, oauthSeconds);
  return redirect(url.href, [cookie(oauthCookie, encrypted, oauthSeconds)]);
}

export async function finishSignIn(request, env, url) {
  const clear = cookie(oauthCookie, "", 0);
  const failed = () => redirect("/discussions/signed-in/?status=failed", [clear]);
  const state = await unseal(env, request, oauthCookie);
  const code = url.searchParams.get("code");
  if (!state || !code || state.state !== url.searchParams.get("state")) return failed();
  try {
    const response = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json" },
      body: new URLSearchParams({
        client_id: env.DISCUSSIONS_CLIENT_ID,
        client_secret: env.DISCUSSIONS_CLIENT_SECRET,
        code, code_verifier: state.verifier, redirect_uri: callback, repository_id: String(repositoryId),
      }),
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
    });
    const token = await response.json();
    if (!response.ok || !/^ghu_[\w]+$/u.test(token.access_token ?? "")) return failed();
    const viewer = await getViewer(token.access_token);
    const duration = Math.min(sessionSeconds, Number(token.expires_in) || sessionSeconds);
    const encrypted = await seal(env, sessionCookie, { token: token.access_token, login: viewer.login, avatarUrl: viewer.avatarUrl }, duration);
    return redirect("/discussions/signed-in/", [clear, cookie(sessionCookie, encrypted, duration)]);
  } catch {
    return failed();
  }
}
