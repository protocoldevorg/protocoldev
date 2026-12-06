import * as validators from "./generated/validators.mjs";
import { schemaOptions, supportedVersion } from "./schemas.js";

export { schemaOptions, supportedVersion };
export const maxDocumentBytes = 256 * 1024;
const maxDepth = 64;

export function readJson(raw) {
  if (raw.length > maxDocumentBytes || new TextEncoder().encode(raw).byteLength > maxDocumentBytes) {
    throw new Error("The document exceeds 256 KiB.");
  }
  let value;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error("The document is not valid JSON.");
  }
  const pending = [[value, 0]];
  while (pending.length) {
    const [node, depth] = pending.pop();
    if (!node || typeof node !== "object") continue;
    if (depth >= maxDepth) throw new Error("The document exceeds 64 levels of nesting.");
    for (const child of Object.values(node)) {
      if (child && typeof child === "object") pending.push([child, depth + 1]);
    }
  }
  return value;
}

export function validateDocument(schemaKey, value) {
  const validate = Object.hasOwn(validators, schemaKey) ? validators[schemaKey] : null;
  if (!validate) return { valid: false, errors: [{ path: "", message: "Choose a supported schema." }], errorCount: 1 };
  const valid = validate(value);
  const errors = validate.errors ?? [];
  return {
    valid,
    errorCount: errors.length,
    errors: errors.slice(0, 50).map((error) => ({
      path: error.instancePath || "/",
      message: error.message ?? "Does not satisfy the selected schema.",
      keyword: error.keyword,
    })),
  };
}

export function parseDocument(raw, schemaKey) {
  try {
    const value = readJson(raw);
    return { ...validateDocument(schemaKey, value), value, parsed: true };
  } catch (error) {
    return { valid: false, parsed: false, value: null, errorCount: 1, errors: [{ path: "JSON", message: error.message }] };
  }
}

export function validateProfile(profile) {
  const structure = validateDocument("profile", profile);
  const profileVersion = profile?.ucp?.version;
  return { ...structure, profileVersion, supported: structure.valid && profileVersion === supportedVersion };
}

export function compareSharedCapabilities(businessProfile, platformProfile) {
  const business = businessProfile?.ucp?.capabilities ?? {};
  const platform = platformProfile?.ucp?.capabilities ?? {};
  const matches = new Map();
  for (const [name, entries] of Object.entries(business)) {
    if (!Object.hasOwn(platform, name)) continue;
    const platformByVersion = new Map(platform[name].map((entry) => [entry.version, entry]));
    for (const entry of entries) {
      const match = platformByVersion.get(entry.version);
      if (!match) continue;
      const parents = [entry.extends, match.extends].flat().filter(Boolean);
      matches.set(`${name} ${entry.version}`, { name, version: entry.version, parents });
    }
  }
  let changed;
  do {
    changed = false;
    const names = new Set([...matches.values()].map(({ name }) => name));
    for (const [key, match] of matches) {
      if (match.parents.some((parent) => !names.has(parent))) {
        matches.delete(key);
        changed = true;
      }
    }
  } while (changed);
  return [...matches.values()].sort((left, right) => left.name.localeCompare(right.name) || right.version.localeCompare(left.version));
}
