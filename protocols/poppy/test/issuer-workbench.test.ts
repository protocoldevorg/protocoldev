import { describe, expect, it, vi } from "vitest";
import { authorizationCode, issuerCallback, prepareAuthorization } from "@shared/authorization-workbench";
import { discoveryUrl, documentLimit, getPublicJson, inspectJwks, inspectMetadata } from "@shared/issuer-inspector";

const issuer = "https://issuer.example.com/tenant";
const site = "https://poppy.protocoldev.org";
const metadata = {
  issuer,
  authorization_endpoint: "https://issuer.example.com/tenant/authorize",
  token_endpoint: "https://issuer.example.com/tenant/token",
  jwks_uri: "https://keys.example.com/jwks",
  response_types_supported: ["code"],
  subject_types_supported: ["public"],
  id_token_signing_alg_values_supported: ["RS256"],
  token_endpoint_auth_methods_supported: ["none"],
  code_challenge_methods_supported: ["S256"],
};
const publicKey = { kty: "RSA", kid: "one", n: "AQAB", e: "AQAB" };

describe("public issuer workbench", () => {
  it("uses the different well-known path rules for a nested issuer", () => {
    expect(discoveryUrl(issuer, "openid").href).toBe(`${issuer}/.well-known/openid-configuration`);
    expect(discoveryUrl(issuer, "oauth").href).toBe("https://issuer.example.com/.well-known/oauth-authorization-server/tenant");
  });

  it("withholds the advertised key URL on issuer mismatch or invalid metadata", () => {
    expect(inspectMetadata("openid", issuer, metadata).jwksUrl?.href).toBe(metadata.jwks_uri);
    expect(inspectMetadata("openid", issuer + "/", metadata)).toMatchObject({ valid: false, jwksUrl: undefined });
    expect(inspectMetadata("oauth", issuer, { ...metadata, response_types_supported: null }).valid).toBe(false);
    expect(inspectMetadata("oauth", issuer, { ...metadata, jwks_uri: "https://keys.example.com@issuer.example.com/keys" }).jwksUrl).toBeUndefined();
  });

  it("limits fetches to one public GET with CORS, no credentials, no referrer, and no redirects", async () => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify(metadata), { headers: { "content-type": "application/json" } }));
    const url = discoveryUrl(issuer, "openid");
    await expect(getPublicJson(url, fetcher)).resolves.toEqual({ status: 200, document: metadata });
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(fetcher).toHaveBeenCalledWith(url, expect.objectContaining({
      method: "GET", mode: "cors", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
    }));
    expect(() => discoveryUrl("https://127.0.0.1/", "openid")).toThrow();
  });

  it("rejects oversized response streams and non-public or ambiguous keys", async () => {
    const body = new ReadableStream({
      start(controller) { controller.enqueue(new Uint8Array(documentLimit + 1)); controller.close(); },
    });
    await expect(getPublicJson(discoveryUrl(issuer, "openid"), async () => new Response(body, {
      headers: { "content-type": "application/json" },
    }))).rejects.toThrow(/256 KiB/);
    expect(inspectJwks({ keys: [publicKey] })).toEqual({ keys: [publicKey] });
    expect(() => inspectJwks({ keys: [{ ...publicKey, d: "private" }] })).toThrow(/private/);
    expect(() => inspectJwks({ keys: [publicKey, publicKey] })).toThrow(/unique/);
    expect(() => inspectJwks({ keys: [{ kty: "RSA" }] })).toThrow(/well-formed/);
  });

  it("binds PKCE, nonce, state, and a distinct redirect URI to the selected issuer", async () => {
    const redirect = await issuerCallback(site, issuer);
    expect(redirect).not.toBe(await issuerCallback(site, issuer + "/other"));
    const tx = await prepareAuthorization({ metadata, issuer, clientId: "registered", scope: "openid", redirect, site });
    expect(tx.url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(tx.url.searchParams.get("redirect_uri")).toBe(redirect);
    expect(tx.url.searchParams.get("nonce")).toBe(tx.nonce);
    expect(tx.url.searchParams.get("code_verifier")).toBeNull();
    const callback = `${redirect}&code=valid-code&state=${tx.state}&session_state=from-provider`;
    expect(authorizationCode(tx, callback)).toBe("valid-code");
    expect(() => authorizationCode(tx, callback.replace(tx.state, "incorrect"))).toThrow(/state/);
    expect(() => authorizationCode(tx, callback + "&code=duplicate")).toThrow(/repeats/);
    expect(() => authorizationCode(tx, callback.replace("provider=", "wrong="))).toThrow(/registered/);
    expect(() => authorizationCode(tx, callback + "&iss=https://different.example.com")).toThrow(/issuer/);
    await expect(prepareAuthorization({ metadata, issuer, clientId: "registered", scope: "openid", redirect: "https://other.example.com/callback", site })).rejects.toThrow(/issuer-specific/);
    await expect(prepareAuthorization({ metadata: { ...metadata, code_challenge_methods_supported: ["plain"] }, issuer, clientId: "registered", scope: "openid", redirect, site })).rejects.toThrow(/S256/);
  });
});
