import { parseSetCookie, type Cookie } from "set-cookie-parser";
import { InspectionError, finding, type Finding, type InspectionResult } from "./common";

function headerValue(raw: string, name: string): string {
  const pattern = new RegExp(`^\\s*${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*:\\s*(.*)$`, "im");
  return raw.match(pattern)?.[1]?.trim() ?? "";
}

function parseCacheControl(value: string): Record<string, string | true> {
  const directives: Record<string, string | true> = {};
  for (const part of value.split(",")) {
    const entry = part.trim();
    if (!entry) continue;
    const separator = entry.indexOf("=");
    if (separator < 0) directives[entry.toLowerCase()] = true;
    else directives[entry.slice(0, separator).trim().toLowerCase()] = entry.slice(separator + 1).trim().replace(/^"|"$/g, "");
  }
  return directives;
}

function numericDirective(value: string | true | undefined): number | undefined {
  if (typeof value !== "string") return undefined;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export function inspectCacheAndCookies(cacheControl: string, setCookie: string, age = 0, vary = ""): InspectionResult {
  const findings: Finding[] = [];
  const directives = parseCacheControl(cacheControl);
  const lifetime = numericDirective(directives["s-maxage"]) ?? numericDirective(directives["max-age"]);
  const effectiveAge = Math.max(0, Number.isFinite(age) ? age : 0);
  const staleWhileRevalidate = numericDirective(directives["stale-while-revalidate"]);
  const staleIfError = numericDirective(directives["stale-if-error"]);
  const noStore = "no-store" in directives;
  const noCache = "no-cache" in directives;
  const mustRevalidate = "must-revalidate" in directives;
  const proxyRevalidate = "proxy-revalidate" in directives;
  const freshness = noStore ? "not-storable" : noCache ? "stale-revalidate" : lifetime === undefined ? "heuristic" : effectiveAge < lifetime ? "fresh" : "stale";
  const varyValue = vary.trim();

  if ("no-store" in directives && "no-cache" in directives) findings.push(finding("info", "Response cannot be stored", "no-store takes precedence over no-cache."));
  if (lifetime === undefined && freshness !== "not-storable") findings.push(finding("info", "No explicit freshness lifetime", "Without max-age or s-maxage, caches may apply heuristic freshness."));
  if (effectiveAge > 0 && lifetime !== undefined && effectiveAge >= lifetime) findings.push(finding("warning", "Response is stale", `Age ${effectiveAge}s is not below the ${lifetime}s freshness lifetime.`));
  if (staleWhileRevalidate !== undefined && mustRevalidate) findings.push(finding("warning", "stale-while-revalidate conflicts with must-revalidate", "must-revalidate prohibits serving stale content while revalidating."));
  if (staleWhileRevalidate !== undefined && proxyRevalidate) findings.push(finding("warning", "stale-while-revalidate conflicts with proxy-revalidate", "Shared caches are required to revalidate stale responses."));
  if (varyValue === "*") findings.push(finding("warning", "Vary: * prevents reusable caching", "The response varies on every request dimension."));
  if (varyValue) findings.push(finding("info", "Vary dimensions", `The cache key must include: ${varyValue}.`));

  let cookies: Cookie[] = [];
  const cookieHeaders = setCookie.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
  for (const [index, header] of cookieHeaders.entries()) {
    try {
      cookies.push(...parseSetCookie(header, { decodeValues: false }));
    } catch (cause) {
      findings.push(finding("error", "Set-Cookie could not be parsed", cause instanceof Error ? cause.message : String(cause), `Set-Cookie[${index}]`));
    }
  }
  const cookieFindings: Array<{ name: string; findings: Finding[] }> = [];
  for (const cookie of cookies) {
    const cookieFindingsForName: Finding[] = [];
    const lowerName = cookie.name.toLowerCase();
    if (!cookie.secure) cookieFindingsForName.push(finding("warning", "Cookie is not Secure", "The cookie can be sent over plaintext HTTP."));
    if (!cookie.httpOnly) cookieFindingsForName.push(finding("info", "Cookie is not HttpOnly", "Client-side JavaScript can read this cookie."));
    if (!cookie.sameSite) cookieFindingsForName.push(finding("warning", "Cookie has no SameSite attribute", "Modern browsers default to Lax, but an explicit value is safer."));
    if (cookie.sameSite && !["strict", "lax", "none"].includes(cookie.sameSite.toLowerCase())) cookieFindingsForName.push(finding("error", "Invalid SameSite value", `SameSite=${cookie.sameSite} is not recognized.`));
    if (cookie.sameSite?.toLowerCase() === "none" && !cookie.secure) cookieFindingsForName.push(finding("error", "SameSite=None requires Secure", "Browsers reject cross-site cookies without the Secure attribute."));
    if (lowerName.startsWith("__host-")) {
      if (!cookie.secure) cookieFindingsForName.push(finding("error", "__Host- cookie requires Secure", "The __Host- prefix has strict requirements."));
      if (cookie.path !== "/") cookieFindingsForName.push(finding("error", "__Host- cookie requires Path=/", "The __Host- prefix has strict requirements."));
      if (cookie.domain) cookieFindingsForName.push(finding("error", "__Host- cookie cannot have Domain", "The __Host- prefix has strict requirements."));
    }
    if (lowerName.startsWith("__secure-") && !cookie.secure) cookieFindingsForName.push(finding("error", "__Secure- cookie requires Secure", "The __Secure- prefix has strict requirements."));
    if (cookie.domain && !cookie.domain.startsWith(".")) cookieFindingsForName.push(finding("info", "Cookie Domain is host-scoped", "Modern browsers ignore a Domain attribute that is not a public suffix match."));
    if (cookie.maxAge !== undefined && cookie.maxAge < 0) cookieFindingsForName.push(finding("info", "Cookie is deleted immediately", "A negative Max-Age removes the cookie."));
    cookieFindings.push({ name: cookie.name, findings: cookieFindingsForName });
    findings.push(...cookieFindingsForName.map((item) => ({ ...item, path: `Set-Cookie:${cookie.name}` })));
  }

  if (!setCookie.trim()) findings.push(finding("info", "No Set-Cookie header supplied", "Cookie checks were skipped."));

  return {
    summary: {
      cacheControl: directives,
      freshness,
      freshnessLifetimeSeconds: lifetime,
      effectiveAgeSeconds: effectiveAge,
      staleWhileRevalidateSeconds: staleWhileRevalidate,
      staleIfErrorSeconds: staleIfError,
      vary: varyValue || undefined,
      cookieCount: cookies.length,
      errorCount: findings.filter((item) => item.severity === "error").length,
      warningCount: findings.filter((item) => item.severity === "warning").length
    },
    findings,
    data: { cache: { directives, freshness, lifetime, effectiveAge }, cookies, cookieFindings }
  };
}
