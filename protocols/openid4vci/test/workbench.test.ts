import { describe, expect, it } from "vitest";
import {
  WorkbenchError,
  checkAuthorizationResponse,
  createPkcePair,
  inspectImportedMetadata,
  inspectCredentialResponseJson,
  inspectJwt,
  inspectOffer,
  metadataUrlFor,
  parseCredentialOfferDeepLink,
  readBoundedResponseText,
  generateAuthorizationRequest,
  validateCredentialRequest,
} from "../src/protocol/inspector";
import type { JsonObject } from "../src/protocol/types";

const issuer = "https://credential-issuer.example.com";
const finalMetadata: JsonObject = {
  credential_issuer: issuer,
  authorization_servers: [issuer],
  credential_endpoint: `${issuer}/credential`,
  credential_configurations_supported: {
    UniversityDegree_JWT: { format: "jwt_vc_json", scope: "degree" },
    "org.iso.18013.5.1.mDL": { format: "mso_mdoc" },
  },
};

describe("OpenID4VCI 1.0 Final examples and offer rules", () => {
  it("parses the official §4.1.1 pre-authorized offer with optional empty tx_code", () => {
    const offer = {
      credential_issuer: issuer,
      credential_configuration_ids: ["UniversityDegree_LDP_VC"],
      grants: { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "adhjhdjajkdkhjhdj", tx_code: {} } },
    };
    const result = inspectOffer(JSON.stringify(offer));
    expect(result.fatal).toEqual([]);
    expect(result.grants).toEqual(["urn:ietf:params:oauth:grant-type:pre-authorized_code"]);
  });

  it("allows grants to be omitted and preserves multiple grant choices", () => {
    const base = { credential_issuer: issuer, credential_configuration_ids: ["UniversityDegree_JWT"] };
    expect(inspectOffer(JSON.stringify(base), finalMetadata).fatal).toEqual([]);
    const withGrants = { ...base, grants: { authorization_code: {}, "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "one-time" } } };
    const result = inspectOffer(JSON.stringify(withGrants), finalMetadata);
    expect(result.fatal).toEqual([]);
    expect(result.grants).toHaveLength(2);
    expect(result.findings.join(" ")).toContain("Multiple grants");
    expect(result.findings.join(" ")).toContain("no tx_code/PIN requirement");
  });

  it("flags issuer mismatch and unsupported configuration without hiding the raw offer", () => {
    const result = inspectOffer(JSON.stringify({ credential_issuer: "https://evil.example", credential_configuration_ids: ["missing"] }), finalMetadata);
    expect(result.fatal.join(" ")).toContain("does not exactly match");
    expect(result.findings.join(" ")).toContain("not found");
    expect(result.offer.credential_issuer).toBe("https://evil.example");
  });

  it("uses well-known path insertion for issuer identifiers containing a path", () => {
    expect(metadataUrlFor("https://issuer.example/tenant/one", "openid-credential-issuer"))
      .toBe("https://issuer.example/.well-known/openid-credential-issuer/tenant/one");
    expect(() => metadataUrlFor("http://issuer.example", "openid-credential-issuer")).toThrow(WorkbenchError);
  });

  it("parses credential offer deep links without fetching embedded data", async () => {
    const offer = { credential_issuer: issuer, credential_configuration_ids: ["UniversityDegree_JWT"] };
    const embedded = encodeURIComponent(JSON.stringify(offer));
    expect(parseCredentialOfferDeepLink(`openid-credential-offer://?credential_offer=${embedded}`).offer).toEqual(offer);
    expect(parseCredentialOfferDeepLink("openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example%2Foffer%2F1").offerUri)
      .toBe("https://issuer.example/offer/1");
    expect(() => parseCredentialOfferDeepLink("openid-credential-offer://?credential_offer_uri=http%3A%2F%2F127.0.0.1%2Foffer"))
      .toThrow("must use HTTPS");
    await expect(readBoundedResponseText(new Response("x".repeat(1_000_001)), "Offer", 1_000_000)).rejects.toThrow("1 MB inspection limit");
  });

  it("accepts legacy draft 11 offer entries and optional grants", () => {
    const offer = { credential_issuer: issuer, credentials: ["UniversityDegree_JWT", { format: "mso_mdoc", doctype: "org.iso.18013.5.1.mDL" }] };
    const result = inspectOffer(JSON.stringify(offer), { ...finalMetadata, credentials_supported: [{ id: "UniversityDegree_JWT", format: "jwt_vc_json" }] }, "openid4vci-draft-11");
    expect(result.fatal).toEqual([]);
    expect(result.configurationIds).toEqual(["UniversityDegree_JWT"]);
  });
});

describe("wallet request safety helpers", () => {
  it("generates fresh PKCE verifier/challenge pairs", async () => {
    const first = await createPkcePair();
    const second = await createPkcePair();
    expect(first.verifier).not.toBe(second.verifier);
    expect(first.challenge).not.toBe(first.verifier);
    expect(first.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(first.verifier));
    const expected = btoa(String.fromCharCode(...new Uint8Array(digest))).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    expect(first.challenge).toBe(expected);
  });

  it("encodes Final authorization_details JSON as the OAuth request parameter", () => {
    const url = new URL(generateAuthorizationRequest({
      authorizationEndpoint: "https://as.example/authorize",
      parameters: { response_type: "code", client_id: "wallet", state: "fresh", code_challenge_method: "S256", authorization_details: [{ type: "openid_credential", credential_configuration_id: "UniversityDegreeCredential" }] },
    }));
    expect(JSON.parse(url.searchParams.get("authorization_details") ?? "[]")).toEqual([{ type: "openid_credential", credential_configuration_id: "UniversityDegreeCredential" }]);
    expect(url.searchParams.get("state")).toBe("fresh");
  });

  it("requires exact authorization state correlation and a code", () => {
    expect(() => checkAuthorizationResponse("same", "same", "code")).not.toThrow();
    expect(() => checkAuthorizationResponse("expected", "wrong", "code")).toThrow("State mismatch");
    expect(() => checkAuthorizationResponse("expected", "expected", "")).toThrow("Paste the authorization code");
  });

  it("decodes JWT structure without claiming to verify its signature", () => {
    const encode = (value: unknown) => btoa(JSON.stringify(value)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    const jwt = `${encode({ alg: "ES256", typ: "JWT" })}.${encode({ iss: issuer, sub: "wallet" })}.signature`;
    const result = inspectJwt(jwt);
    expect(result.header.alg).toBe("ES256");
    expect(result.payload.iss).toBe(issuer);
    expect(result.signatureVerified).toBe(false);
    expect(() => inspectJwt("not-a-jwt")).toThrow("three non-empty segments");
  });
});

describe("OpenID4VCI 1.0 §7 Credential Request", () => {
  it("accepts the official configuration-id plus proof-array shape", () => {
    const request = { credential_configuration_id: "org.iso.18013.5.1.mDL", proofs: { jwt: ["eyJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJpc3N1ZXIifQ.signature"] } };
    const metadata: JsonObject = { proof_types_supported: { jwt: { proof_signing_alg_values_supported: ["ES256"] } } };
    expect(validateCredentialRequest(request, "openid4vci-1.0", metadata)).toEqual([]);
  });

  it("requires proofs when issuer metadata advertises supported proof types", () => {
    const metadata: JsonObject = { proof_types_supported: { jwt: {} } };
    expect(validateCredentialRequest({ credential_configuration_id: "config" }, "openid4vci-1.0", metadata).join(" "))
      .toContain("proofs is required");
  });
});

describe("OpenID4VCI 1.0 §8.3 deferred response shape", () => {
  it("accepts a 202 response with transaction_id and positive interval", () => {
    const result = inspectCredentialResponseJson(JSON.stringify({ transaction_id: "opaque-transaction", interval: 5 }), 202);
    expect(result.findings).toEqual([]);
  });

  it("flags mutually exclusive immediate and deferred fields and invalid notification placement", () => {
    const result = inspectCredentialResponseJson(JSON.stringify({ credentials: [{ credential: "value" }], transaction_id: "also-present", interval: 0, notification_id: "notify" }), 200);
    expect(result.findings).toHaveLength(2);
    expect(result.findings.join(" ")).toContain("must not be used when credentials is present");
    expect(result.findings.join(" ")).toContain("positive interval");
  });

  it("requires transaction_id on a deferred HTTP response", () => {
    expect(inspectCredentialResponseJson("{}", 202).findings.join(" ")).toContain("should include transaction_id");
  });
});

describe("metadata import identity", () => {
  it("rejects a metadata issuer that differs from the entered identifier", () => {
    expect(() => inspectImportedMetadata(issuer, JSON.stringify({ credential_issuer: "https://other.example" }), "", "openid4vci-1.0"))
      .toThrow("does not exactly match");
  });
});
