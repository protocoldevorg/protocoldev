import { DurableObject } from "cloudflare:workers";
import { freshNonce } from "./protocol.js";

const BASE = "/api/presentations";
const SESSION_PATH = /^\/api\/presentations\/([A-Za-z0-9_-]{32})(\/wallet)?$/u;
const RANDOM = /^[A-Za-z0-9_-]{32}$/u;
const JWE_PART = /^[A-Za-z0-9_-]+$/u;
const ENCRYPTION = new Set(["A128GCM", "A256GCM"]);
const WALLET_ERRORS = new Set([
  "invalid_request", "invalid_client", "unauthorized_client", "access_denied", "unsupported_response_type",
  "unsupported_response_mode", "wallet_unavailable", "invalid_scope", "server_error", "temporarily_unavailable",
  "vp_formats_not_supported", "invalid_request_uri", "invalid_request_object", "invalid_transaction_data",
]);
const LIFETIME = 5 * 60_000;
const MAX_RESPONSE_BYTES = 500_000;
const HEADERS = {
  "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
};

const reply = (body, status = 200) => Response.json(body, { status, headers: HEADERS });
const notFound = () => reply({ error: "Presentation session unavailable." }, 404);
const getType = (request) => request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();

async function boundedText(request, maxBytes) {
  if (!request.body || Number(request.headers.get("Content-Length")) > maxBytes) return null;
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      size += value.byteLength;
      if (size > maxBytes) return null;
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    return null;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

async function readWalletResponse(request) {
  if (getType(request) !== "application/x-www-form-urlencoded") return null;
  const raw = await boundedText(request, MAX_RESPONSE_BYTES);
  if (!raw) return null;
  const fields = new Map();
  for (const [name, value] of new URLSearchParams(raw)) {
    if (fields.has(name)) return null;
    fields.set(name, value);
  }
  if (fields.size === 1 && fields.has("response")) return { response: fields.get("response") };
  if (raw.length <= 2048 && WALLET_ERRORS.has(fields.get("error")) && RANDOM.test(fields.get("state") ?? "") &&
      [...fields.keys()].every((name) => ["error", "state", "error_description", "error_uri"].includes(name))) {
    // Exclude descriptions and links, which may contain personal data or unsuitable URLs.
    return { error: fields.get("error"), state: fields.get("state") };
  }
  return null;
}

function matchesEncryption(ciphertext, { kid, enc }) {
  const segments = ciphertext.split(".");
  if (segments.length !== 5 || segments[1] !== "" || segments[2].length !== 16 ||
      segments[4].length !== 22 || segments[0].length > 2048 ||
      ![0, 2, 3, 4].every((index) => JWE_PART.test(segments[index]))) return false;
  try {
    const header = JSON.parse(atob(segments[0].replaceAll("-", "+").replaceAll("_", "/")));
    return header?.alg === "ECDH-ES" && header.enc === enc && header.kid === kid &&
      !Object.hasOwn(header, "crit") && !Object.hasOwn(header, "zip");
  } catch {
    return false;
  }
}

async function digest(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

function matchesDigest(actual, expected) {
  return crypto.subtle.timingSafeEqual(actual, expected);
}

export class PresentationSession extends DurableObject {
  async create({ kid, enc, state }) {
    const accessKey = freshNonce();
    const expiresAt = Date.now() + LIFETIME;
    const accessDigest = await digest(accessKey);
    await this.ctx.storage.setAlarm(expiresAt);
    await this.ctx.storage.put("session", { accessDigest, kid, enc, state, expiresAt });
    return { accessKey, expiresAt };
  }

  async receive(response) {
    return this.ctx.storage.transaction(async (txn) => {
      const session = await txn.get("session");
      if (!session || session.expiresAt <= Date.now()) return 404;
      if (response.response !== undefined ? !matchesEncryption(response.response, session) : response.state !== session.state) return 400;
      if (session.response) return JSON.stringify(session.response) === JSON.stringify(response) ? 200 : 409;
      await txn.put("session", { ...session, response });
      return 200;
    });
  }

  async read(accessKey, remove) {
    const accessDigest = await digest(accessKey);
    return this.ctx.storage.transaction(async (txn) => {
      const session = await txn.get("session");
      if (!session || session.expiresAt <= Date.now() || !matchesDigest(accessDigest, session.accessDigest)) return null;
      if (remove) await txn.delete("session");
      return { response: remove ? null : session.response ?? null };
    });
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}

async function begin(request, env, origin) {
  if (request.headers.get("Origin") !== origin || getType(request) !== "application/json") {
    return reply({ error: "Open the workbench to start a presentation session." }, 403);
  }
  const raw = await boundedText(request, 256);
  let options;
  try { options = JSON.parse(raw); } catch { /* Reject invalid setup below. */ }
  if (!options || Object.keys(options).length !== 3 || typeof options.kid !== "string" || typeof options.state !== "string" ||
      !RANDOM.test(options.kid) || !RANDOM.test(options.state) || !ENCRYPTION.has(options.enc)) {
    return reply({ error: "Expected an ephemeral key ID, supported encryption algorithm, and session state." }, 400);
  }
  const id = freshNonce();
  const session = env.PRESENTATIONS.getByName(id);
  const access = await session.create(options);
  return reply({ id, ...access }, 201);
}

export default {
  async fetch(request, env) {
    const { origin, pathname, search } = new URL(request.url);
    if (pathname !== BASE && !pathname.startsWith(BASE + "/")) return env.ASSETS.fetch(request);
    if (search || origin !== env.PUBLIC_ORIGIN || !origin.startsWith("https://")) return notFound();
    const ip = request.headers.get("CF-Connecting-IP") ?? "local";
    if (pathname === BASE) {
      if (request.method !== "POST") return notFound();
      if (!(await env.CREATE_LIMIT.limit({ key: ip })).success) return reply({ error: "Too many sessions. Try again in a minute." }, 429);
      return begin(request, env, origin);
    }
    const match = SESSION_PATH.exec(pathname);
    if (!match) return notFound();
    const [, id, wallet] = match;
    const accessKey = /^Bearer ([A-Za-z0-9_-]{32})$/u.exec(request.headers.get("Authorization") ?? "")?.[1];
    const remove = request.method === "DELETE" && request.headers.get("Origin") === origin;
    if (wallet ? request.method !== "POST" : !accessKey || (request.method !== "GET" && !remove)) return notFound();
    if (!(await env.EXCHANGE_LIMIT.limit({ key: ip })).success) return reply({ error: "Too many requests. Try again in a minute." }, 429);
    const session = env.PRESENTATIONS.getByName(id);
    if (wallet) {
      const response = await readWalletResponse(request);
      const status = response ? await session.receive(response) : 400;
      if (status === 200) return reply({});
      if (status === 404) return notFound();
      if (status === 409) return reply({ error: "A response was already received." }, status);
      return reply({ error: "Expected a single encrypted OpenID4VP response for this session." }, status);
    }
    const result = await session.read(accessKey, remove);
    return result ? reply(result) : notFound();
  },
};
