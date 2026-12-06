import { maxDocumentBytes, readJson } from "./protocol.js";

export const blueprintProfile = "https://blueprint.bryanjohnson.com/.well-known/ucp";
const discoveryPath = "/.well-known/ucp";
const privateSuffix = /(?:^|\.)(?:localhost|local|internal|invalid|test|example|onion|home\.arpa)$/u;
const domain = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;

export function profileUrl(input) {
  let url;
  try {
    url = new URL(input.trim());
  } catch {
    throw new Error("Enter a public HTTPS business site or its /.well-known/ucp URL.");
  }
  if (url.protocol !== "https:" || url.port || url.username || url.password || url.href !== url.origin + url.pathname ||
      !domain.test(url.hostname) || privateSuffix.test(url.hostname) || url.hostname.length > 253) {
    throw new Error("Use a public HTTPS domain without credentials, a custom port, query, or fragment.");
  }
  if (url.pathname === "/") url.pathname = discoveryPath;
  if (url.pathname !== discoveryPath) throw new Error("Use the business site or its exact /.well-known/ucp path.");
  return url;
}

async function readProfile(response) {
  if (Number(response.headers.get("content-length")) > maxDocumentBytes) {
    await response.body?.cancel();
    throw new Error("The profile exceeds 256 KiB.");
  }
  if (!/^application\/(?:json|[\w!#$&^.+-]+\+json)(?:\s*;|\s*$)/iu.test(response.headers.get("content-type") ?? "")) {
    await response.body?.cancel();
    throw new Error("The profile endpoint must return a JSON content type.");
  }
  if (!response.body) throw new Error("The profile response is empty.");
  const reader = response.body.getReader();
  const bytes = new Uint8Array(maxDocumentBytes);
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (length + value.byteLength > bytes.length) {
        await reader.cancel();
        throw new Error("The profile exceeds 256 KiB.");
      }
      bytes.set(value, length);
      length += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  let raw;
  try {
    raw = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, length));
  } catch {
    throw new Error("The profile is not valid UTF-8.");
  }
  return readJson(raw);
}

export async function fetchProfile(input, fetcher = fetch) {
  const url = profileUrl(input);
  try {
    const response = await fetcher(url, {
      method: "GET",
      mode: "cors",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      cache: "no-store",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(6000),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`The business returned HTTP ${response.status}.`);
    }
    return { url: url.href, profile: await readProfile(response) };
  } catch (error) {
    if (error.name === "TimeoutError" || error.name === "AbortError") throw new Error("The merchant profile request timed out.");
    if (error.name === "TypeError") throw new Error("The browser could not read the profile. Check HTTPS and CORS, or paste the profile JSON below.");
    throw error;
  }
}
