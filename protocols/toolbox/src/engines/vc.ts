/**
 * Credential issuer and wallet simulator for OpenID4VCI and OpenID4VP.
 *
 * The engine plays both sides of a verifiable credential flow in the browser:
 * it builds the metadata of an issuer, a credential offer, and the response of
 * a token endpoint that issues a credential, and it builds the requests of a
 * wallet and of a verifier. Every check follows the specification, so a
 * developer can see what a conforming issuer and a conforming wallet send.
 *
 * References:
 * - OpenID for Verifiable Credential Issuance 1.0 (final)
 * - OpenID for Verifiable Presentations 1.0 (final)
 * - RFC 9449 (DPoP)
 * - RFC 7638 (the JWK thumbprint)
 * - IETF SD-JWT VC and the SD-JWT specification
 */

import * as jose from "jose";
import * as oauth from "oauth4webapi";
import {
  InspectionError,
  asRecord,
  base64UrlEncode,
  finding,
  type Finding,
  type InspectionResult
} from "./common";

const MAX_INPUT = 512 * 1024;
const MAX_JSON = 256 * 1024;

/** The grant type of the pre-authorized code flow. */
export const PRE_AUTHORIZED_CODE_GRANT = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

/** The grant type of the authorization code flow. */
export const AUTHORIZATION_CODE_GRANT = "authorization_code";

/** The formats that the simulator can issue. */
const CREDENTIAL_FORMATS = new Set(["jwt_vc_json", "vc+sd-jwt", "dc+sd-jwt", "jwt_vc_json-ld"]);

/** The algorithms that a holder proof or a credential may use. */
const PROOF_ALGORITHMS = new Set(["ES256", "ES384", "RS256", "PS256", "EdDSA", "Ed25519"]);

export interface VcInput {
  /** The mode of the simulator. */
  mode: "issuer" | "wallet" | "presentation";
  /** The identifier of the issuer. */
  issuer: string;
  /** The identifier of the authorization server. */
  authorizationServer: string;
  /** The credential configuration as JSON. */
  configuration: string;
  /** The credential offer as JSON or as a deep link. */
  offer: string;
  /** The token request as a form body or as JSON. */
  tokenRequest: string;
  /** The DPoP proof of the token request. */
  dpop: string;
  /** The nonce that the issuer expects in the proof. */
  nonce: string;
  /** An issued credential as a JWT or as an SD-JWT. */
  credential: string;
  /** The configuration of the verifier as JSON. */
  verifier: string;
  /** The claims that the wallet discloses in a selective disclosure. */
  disclosure: string;
  /**
   * The moment of the simulation in seconds since the epoch. Without the
   * value the current time is used. A developer that inspects an old trace
   * sets the value to the moment of the trace.
   */
  clock?: string;
}

/** A credential configuration of the issuer metadata. */
export interface CredentialConfiguration {
  format: string;
  scope?: string;
  cryptographic_binding_methods_supported?: string[];
  credential_signing_alg_values_supported?: string[];
  credential_definition?: {
    type?: string[];
    credential_subject?: Record<string, unknown>;
  };
  display?: Array<Record<string, unknown>>;
  proof_types?: Record<string, { proof_signing_alg_values_supported?: string[] }>;
}

function parseJson(text: string, label: string): unknown {
  const value = text.trim();
  if (!value) throw new InspectionError(`Paste the ${label} as JSON.`);
  if (value.length > MAX_JSON) throw new InspectionError(`The ${label} is larger than the 256 KiB safety limit.`);
  try {
    return JSON.parse(value);
  } catch (cause) {
    throw new InspectionError(
      `The ${label} is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }
}

function parseJsonObject(text: string, label: string): Record<string, unknown> {
  const parsed = parseJson(text, label);
  const record = asRecord(parsed);
  if (!record) throw new InspectionError(`The ${label} must be a JSON object.`);
  return record;
}

/** Checks that a value is an absolute HTTPS URL without a query or a fragment. */
function httpsUrl(value: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    throw new InspectionError(`The ${label} must be an absolute URL.`);
  }
  if (url.protocol !== "https:") throw new InspectionError(`The ${label} must use HTTPS.`);
  if (url.username || url.password) throw new InspectionError(`The ${label} must not hold credentials.`);
  return url;
}

/** The credential configuration of the simulator. */
function readConfiguration(text: string): CredentialConfiguration {
  const record = parseJsonObject(text, "credential configuration");
  const format = typeof record.format === "string" ? record.format : "jwt_vc_json";
  const configuration: CredentialConfiguration = { format };
  if (typeof record.scope === "string") configuration.scope = record.scope;
  if (Array.isArray(record.cryptographic_binding_methods_supported)) {
    configuration.cryptographic_binding_methods_supported = record.cryptographic_binding_methods_supported.map(String);
  }
  if (Array.isArray(record.credential_signing_alg_values_supported)) {
    configuration.credential_signing_alg_values_supported = record.credential_signing_alg_values_supported.map(String);
  }
  const definition = asRecord(record.credential_definition);
  if (definition) {
    configuration.credential_definition = {
      ...(Array.isArray(definition.type) ? { type: definition.type.map(String) } : {}),
      ...(asRecord(definition.credential_subject) ? { credential_subject: asRecord(definition.credential_subject) ?? undefined } : {})
    };
  }
  if (Array.isArray(record.display)) configuration.display = record.display.map((entry) => asRecord(entry) ?? {});
  const proofTypes = asRecord(record.proof_types);
  if (proofTypes) {
    configuration.proof_types = {};
    for (const [name, value] of Object.entries(proofTypes)) {
      const entry = asRecord(value) ?? {};
      configuration.proof_types[name] = {
        ...(Array.isArray(entry.proof_signing_alg_values_supported)
          ? { proof_signing_alg_values_supported: entry.proof_signing_alg_values_supported.map(String) }
          : {})
      };
    }
  }
  return configuration;
}

/** Builds the metadata of a credential issuer. */
export function buildIssuerMetadata(
  issuer: string,
  authorizationServers: string[],
  configurations: Record<string, CredentialConfiguration>
): Record<string, unknown> {
  // The identifier is not checked here, so that an invalid identifier is
  // reported as a finding instead of stopping the inspection.
  let base = issuer.trim();
  try {
    const identifier = new URL(base);
    base = identifier.origin + identifier.pathname.replace(/\/$/u, "");
  } catch {
    base = issuer.trim();
  }
  const metadata: Record<string, unknown> = {
    credential_issuer: base,
    credential_endpoint: `${base}/credential`,
    credential_configurations: configurations
  };
  if (authorizationServers.length) metadata.authorization_servers = authorizationServers;
  return metadata;
}

/** Builds the metadata of an authorization server. */
export function buildAuthorizationServerMetadata(
  issuer: string,
  authorizationServer: string
): Record<string, unknown> {
  let base = authorizationServer.trim();
  try {
    const identifier = new URL(base);
    base = identifier.origin + identifier.pathname.replace(/\/$/u, "");
  } catch {
    base = authorizationServer.trim();
  }
  return {
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    jwks_uri: `${base}/jwks`,
    response_types_supported: ["code"],
    grant_types_supported: [AUTHORIZATION_CODE_GRANT, PRE_AUTHORIZED_CODE_GRANT],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "private_key_jwt"],
    dpop_signing_alg_values_supported: ["ES256", "RS256", "PS256", "EdDSA"]
  };
}

/** Checks the metadata of a credential issuer. */
export function inspectIssuerMetadata(
  metadata: Record<string, unknown>,
  expectedIssuer?: string
): Finding[] {
  const findings: Finding[] = [];
  const issuer = metadata.credential_issuer;
  if (typeof issuer !== "string" || !issuer.trim()) {
    findings.push(
      finding("error", "The metadata holds no issuer identifier", "The field credential_issuer is required by the specification.", "metadata.credential_issuer")
    );
  } else {
    try {
      const url = httpsUrl(issuer, "the issuer identifier");
      if (url.search || url.hash) {
        findings.push(
          finding("error", "The issuer identifier holds a query or a fragment", "The issuer identifier must be an HTTPS URL without a query or a fragment.", "metadata.credential_issuer")
        );
      }
      if (expectedIssuer && issuer !== expectedIssuer) {
        findings.push(
          finding("error", "The issuer identifier does not match", `The metadata names ${issuer} and the discovery used ${expectedIssuer}.`, "metadata.credential_issuer")
        );
      } else {
        findings.push(finding("ok", "The issuer identifier matches", `The metadata names ${issuer}.`, "metadata.credential_issuer"));
      }
    } catch (cause) {
      findings.push(
        finding("error", "The issuer identifier is not valid", cause instanceof Error ? cause.message : "The identifier is not an HTTPS URL.", "metadata.credential_issuer")
      );
    }
  }
  const endpoint = metadata.credential_endpoint;
  if (typeof endpoint !== "string" || !endpoint.trim()) {
    findings.push(
      finding("error", "The metadata holds no credential endpoint", "The field credential_endpoint is required by the specification.", "metadata.credential_endpoint")
    );
  } else {
    try {
      httpsUrl(endpoint, "the credential endpoint");
      findings.push(finding("ok", "The credential endpoint is an HTTPS URL", `The credentials are issued at ${endpoint}.`, "metadata.credential_endpoint"));
    } catch (cause) {
      findings.push(
        finding("error", "The credential endpoint is not valid", cause instanceof Error ? cause.message : "The endpoint is not an HTTPS URL.", "metadata.credential_endpoint")
      );
    }
  }
  const configurations = asRecord(metadata.credential_configurations);
  if (!configurations || !Object.keys(configurations).length) {
    findings.push(
      finding("error", "The metadata holds no credential configuration", "The field credential_configurations is required since the version 1.0 of the specification.", "metadata.credential_configurations")
    );
    return findings;
  }
  for (const [id, value] of Object.entries(configurations)) {
    const configuration = asRecord(value);
    if (!configuration) {
      findings.push(finding("error", `The configuration ${id} is not an object`, "Every credential configuration must be a JSON object.", `metadata.credential_configurations.${id}`));
      continue;
    }
    const format = configuration.format;
    if (typeof format !== "string" || !format.trim()) {
      findings.push(finding("error", `The configuration ${id} holds no format`, "The field format is required in every credential configuration.", `metadata.credential_configurations.${id}.format`));
    } else if (!CREDENTIAL_FORMATS.has(format)) {
      findings.push(
        finding("info", `The configuration ${id} uses the format ${format}`, "The specification defines the formats jwt_vc_json, jwt_vc_json-ld, and vc+sd-jwt.", `metadata.credential_configurations.${id}.format`)
      );
    }
    if (format === "jwt_vc_json" || format === "jwt_vc_json-ld") {
      const definition = asRecord(configuration.credential_definition);
      const types = definition && Array.isArray(definition.type) ? definition.type : [];
      if (!types.length) {
        findings.push(
          finding("error", `The configuration ${id} holds no credential definition`, "A configuration of the format jwt_vc_json requires a credential definition with the types of the credential.", `metadata.credential_configurations.${id}.credential_definition`)
        );
      }
    }
    const proofTypes = asRecord(configuration.proof_types);
    if (!proofTypes || !Object.keys(proofTypes).length) {
      findings.push(
        finding("warning", `The configuration ${id} declares no proof type`, "Without a proof type the wallet cannot bind the credential to its key.", `metadata.credential_configurations.${id}.proof_types`)
      );
    } else {
      for (const [name, value] of Object.entries(proofTypes)) {
        const entry = asRecord(value) ?? {};
        const algorithms = Array.isArray(entry.proof_signing_alg_values_supported) ? entry.proof_signing_alg_values_supported.map(String) : [];
        if (!algorithms.length) {
          findings.push(
            finding("warning", `The proof type ${name} of ${id} holds no algorithm`, "The field proof_signing_alg_values_supported names the algorithms that the wallet may use.", `metadata.credential_configurations.${id}.proof_types.${name}`)
          );
        }
      }
    }
  }
  return findings;
}

/** The parameters of a credential offer. */
export interface CredentialOfferOptions {
  issuer: string;
  configurationIds: string[];
  /** The transaction code of the pre-authorized code flow. */
  txCode?: { length?: number; inputMode?: "numeric" | "text"; description?: string };
  /** The state that binds the offer to the session of the issuer. */
  issuerState?: string;
  /** The authorization server that issues the credential. */
  authorizationServer?: string;
  /** The reference of an offer that the issuer hosts. */
  offerUri?: string;
}

/** Builds a credential offer and its deep link. */
export function buildCredentialOffer(options: CredentialOfferOptions): {
  offer: Record<string, unknown>;
  deepLink: string;
} {
  // The issuer is not checked here, so that an invalid identifier is
  // reported as a finding instead of stopping the inspection.
  let base = options.issuer.trim();
  try {
    const issuer = new URL(base);
    base = issuer.origin + issuer.pathname.replace(/\/$/u, "");
  } catch {
    base = options.issuer.trim();
  }
  const offer: Record<string, unknown> = {
    credential_issuer: base,
    credential_configuration_ids: options.configurationIds
  };
  const grant: Record<string, unknown> = {};
  if (options.issuerState) grant.issuer_state = options.issuerState;
  if (options.authorizationServer) grant.authorization_server = options.authorizationServer;
  if (options.txCode) {
    grant.tx_code = {
      ...(options.txCode.length !== undefined ? { length: options.txCode.length } : {}),
      ...(options.txCode.inputMode ? { input_mode: options.txCode.inputMode } : {}),
      ...(options.txCode.description ? { description: options.txCode.description } : {})
    };
  }
  offer.grants = { "pre-authorized_code": grant };
  const deepLink = options.offerUri
    ? `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(options.offerUri)}`
    : `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`;
  return { offer, deepLink };
}

/** Reads a credential offer from a JSON document or from a deep link. */
export function parseCredentialOffer(text: string): { offer: Record<string, unknown>; deepLink?: string } {
  const value = text.trim();
  if (!value) throw new InspectionError("Paste the credential offer as JSON or as a deep link.");
  if (value.startsWith("openid-credential-offer:")) {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new InspectionError("The deep link of the credential offer is not a valid URL.");
    }
    if (url.protocol !== "openid-credential-offer:") {
      throw new InspectionError("The deep link must use the scheme openid-credential-offer.");
    }
    const embedded = url.searchParams.get("credential_offer");
    if (embedded) {
      const offer = asRecord(JSON.parse(embedded));
      if (!offer) throw new InspectionError("The embedded credential offer must be a JSON object.");
      return { offer, deepLink: value };
    }
    const reference = url.searchParams.get("credential_offer_uri");
    if (reference) {
      httpsUrl(reference, "the credential offer reference");
      return { offer: { credential_offer_uri: reference }, deepLink: value };
    }
    throw new InspectionError("The deep link holds neither a credential offer nor a credential offer reference.");
  }
  const offer = asRecord(parseJson(value, "credential offer"));
  if (!offer) throw new InspectionError("The credential offer must be a JSON object.");
  return { offer };
}

/** Checks a credential offer against the metadata of the issuer. */
export function inspectCredentialOffer(
  offer: Record<string, unknown>,
  metadata?: Record<string, unknown>
): Finding[] {
  const findings: Finding[] = [];
  if (typeof offer.credential_offer_uri === "string" && !offer.credential_issuer) {
    findings.push(
      finding("info", "The offer is a reference", `The wallet retrieves the offer from ${offer.credential_offer_uri}. The issuer holds the details of the offer.`, "offer.credential_offer_uri")
    );
    return findings;
  }
  const issuer = offer.credential_issuer;
  if (typeof issuer !== "string" || !issuer.trim()) {
    findings.push(
      finding("error", "The offer holds no issuer", "The field credential_issuer is required in a credential offer.", "offer.credential_issuer")
    );
  } else {
    try {
      httpsUrl(issuer, "the issuer of the offer");
      findings.push(finding("ok", "The issuer of the offer is an HTTPS URL", `The credential comes from ${issuer}.`, "offer.credential_issuer"));
    } catch (cause) {
      findings.push(
        finding("error", "The issuer of the offer is not valid", cause instanceof Error ? cause.message : "The issuer is not an HTTPS URL.", "offer.credential_issuer")
      );
    }
  }
  const ids = offer.credential_configuration_ids;
  if (!Array.isArray(ids) || !ids.length) {
    findings.push(
      finding("error", "The offer holds no credential configuration", "The field credential_configuration_ids is required since the version 1.0 of the specification.", "offer.credential_configuration_ids")
    );
  } else {
    findings.push(
      finding("ok", "The offer names the credential configurations", `The offer holds ${ids.length} configuration identifier(s): ${ids.map(String).join(", ")}.`, "offer.credential_configuration_ids")
    );
    const configurations = metadata ? asRecord(metadata.credential_configurations) : undefined;
    if (configurations) {
      for (const id of ids.map(String)) {
        if (!(id in configurations)) {
          findings.push(
            finding("error", `The configuration ${id} is unknown to the issuer`, "The metadata of the issuer holds no configuration with this identifier.", "offer.credential_configuration_ids")
          );
        }
      }
    }
  }
  const grants = asRecord(offer.grants);
  if (!grants || !Object.keys(grants).length) {
    findings.push(
      finding("info", "The offer holds no grant", "Without a grant the wallet has to use the authorization code flow with the issuer.", "offer.grants")
    );
  } else {
    for (const [name, value] of Object.entries(grants)) {
      const grant = asRecord(value) ?? {};
      if (name === "pre-authorized_code") {
        const txCode = asRecord(grant.tx_code);
        if (txCode) {
          const length = txCode.length;
          if (length !== undefined && (typeof length !== "number" || !Number.isInteger(length) || length < 1 || length > 32)) {
            findings.push(
              finding("error", "The transaction code holds an invalid length", "The field length names the number of characters of the code.", "offer.grants.pre-authorized_code.tx_code.length")
            );
          }
          if (txCode.input_mode !== undefined && txCode.input_mode !== "numeric" && txCode.input_mode !== "text") {
            findings.push(
              finding("error", "The transaction code holds an invalid input mode", "The field input_mode holds numeric or text.", "offer.grants.pre-authorized_code.tx_code.input_mode")
            );
          }
        }
        findings.push(
          finding("ok", "The offer uses the pre-authorized code flow", "The wallet exchanges the code of the offer at the token endpoint of the issuer.", "offer.grants.pre-authorized_code")
        );
      } else if (name === "authorization_code") {
        findings.push(
          finding("ok", "The offer uses the authorization code flow", "The wallet starts an authorization request with the issuer.", "offer.grants.authorization_code")
        );
      } else {
        findings.push(
          finding("warning", `The offer holds the unknown grant ${name}`, "The specification defines the grants authorization_code and pre-authorized_code.", "offer.grants")
        );
      }
      if (typeof grant.issuer_state === "string") {
        findings.push(
          finding("info", "The grant binds the offer to a session", "The issuer state ties the offer to the session of the issuer, so an offer cannot be replayed.", `offer.grants.${name}.issuer_state`)
        );
      }
    }
  }
  return findings;
}

/** The result of the validation of a DPoP proof. */
export interface DpopValidation {
  valid: boolean;
  claims?: Record<string, unknown>;
  jkt?: string;
  findings: Finding[];
}

/**
 * Validates the DPoP proof of a token request as the specification of RFC
 * 9449 describes: the type of the header, the method and the URI of the
 * request, the freshness of the proof, the unique identifier, and the nonce.
 */
export async function validateDpopProof(
  proof: string,
  options: { method: string; url: string; nonce?: string; now?: number; seenJti?: Set<string> }
): Promise<DpopValidation> {
  const findings: Finding[] = [];
  const value = proof.trim();
  if (!value) {
    findings.push(finding("error", "The request holds no DPoP proof", "A request that uses DPoP carries the proof in the DPoP header.", "dpop"));
    return { valid: false, findings };
  }
  let header: jose.JWSHeaderParameters;
  let claims: Record<string, unknown>;
  try {
    header = jose.decodeProtectedHeader(value);
  } catch {
    findings.push(finding("error", "The DPoP proof is not a JWS", "The proof is a compact JWS with three parts.", "dpop"));
    return { valid: false, findings };
  }
  if (typeof header.typ !== "string" || header.typ.toLowerCase() !== "dpop+jwt") {
    findings.push(
      finding("error", "The DPoP proof holds the wrong type", `The protected header holds the type ${String(header.typ)} and must hold dpop+jwt.`, "dpop.header.typ")
    );
  } else {
    findings.push(finding("ok", "The DPoP proof holds the type dpop+jwt", "The protected header names the type of the proof.", "dpop.header.typ"));
  }
  if (header.alg === "none") {
    findings.push(finding("error", "The DPoP proof is not signed", "The algorithm none is not allowed in a DPoP proof.", "dpop.header.alg"));
    return { valid: false, findings };
  }
  const jwk = asRecord(header.jwk);
  if (!jwk) {
    findings.push(
      finding("error", "The DPoP proof holds no public key", "The protected header of a DPoP proof carries the public key of the sender as a JWK.", "dpop.header.jwk")
    );
    return { valid: false, findings };
  }
  try {
    const key = await jose.importJWK(jwk as jose.JWK, header.alg ?? "ES256");
    const verified = await jose.jwtVerify(value, key, { typ: "dpop+jwt" });
    claims = verified.payload as Record<string, unknown>;
    findings.push(finding("ok", "The signature of the DPoP proof is valid", "The proof verifies with the public key that it carries.", "dpop"));
  } catch (cause) {
    findings.push(
      finding("error", "The signature of the DPoP proof is not valid", cause instanceof Error ? cause.message : "The verification failed.", "dpop")
    );
    return { valid: false, findings };
  }

  const expectedMethod = options.method.toUpperCase();
  if (claims.htm !== expectedMethod) {
    findings.push(
      finding("error", "The method of the DPoP proof does not match", `The proof names the method ${String(claims.htm)} and the request uses ${expectedMethod}.`, "dpop.htm")
    );
  } else {
    findings.push(finding("ok", "The method of the DPoP proof matches", `The proof names the method ${expectedMethod}.`, "dpop.htm"));
  }

  let target: URL;
  try {
    target = new URL(options.url);
  } catch {
    target = new URL("https://invalid.example/");
  }
  const expectedUri = `${target.origin}${target.pathname}`;
  if (claims.htu !== expectedUri) {
    findings.push(
      finding("error", "The URI of the DPoP proof does not match", `The proof names ${String(claims.htu)} and the request went to ${expectedUri}.`, "dpop.htu")
    );
  } else {
    findings.push(finding("ok", "The URI of the DPoP proof matches", `The proof names ${expectedUri}.`, "dpop.htu"));
  }

  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (typeof claims.iat !== "number") {
    findings.push(finding("error", "The DPoP proof holds no issue time", "The claim iat names the moment of the creation of the proof.", "dpop.iat"));
  } else if (Math.abs(now - claims.iat) > 300) {
    findings.push(
      finding("error", "The DPoP proof is not fresh", `The proof was created ${now - claims.iat} seconds ago. A server accepts a proof of a few minutes only.`, "dpop.iat")
    );
  } else {
    findings.push(finding("ok", "The DPoP proof is fresh", `The proof was created ${now - claims.iat} seconds ago.`, "dpop.iat"));
  }

  if (typeof claims.jti !== "string" || !claims.jti) {
    findings.push(finding("error", "The DPoP proof holds no identifier", "The claim jti makes the proof unique, so a server can refuse a replay.", "dpop.jti"));
  } else if (options.seenJti?.has(claims.jti)) {
    findings.push(finding("error", "The DPoP proof was already used", "The identifier of the proof was seen before, so the request is a replay.", "dpop.jti"));
  } else {
    findings.push(finding("ok", "The DPoP proof holds a unique identifier", "The server can refuse a replay with the claim jti.", "dpop.jti"));
  }

  if (options.nonce) {
    if (claims.nonce !== options.nonce) {
      findings.push(
        finding("error", "The nonce of the DPoP proof does not match", `The proof names ${String(claims.nonce)} and the server issued ${options.nonce}.`, "dpop.nonce")
      );
    } else {
      findings.push(finding("ok", "The nonce of the DPoP proof matches", "The proof is bound to the challenge of the server.", "dpop.nonce"));
    }
  }

  let jkt: string | undefined;
  try {
    jkt = await jose.calculateJwkThumbprint(jwk as jose.JWK, "sha256");
  } catch {
    jkt = undefined;
  }
  return { valid: !findings.some((item) => item.severity === "error"), claims, jkt, findings };
}

/** The parts of an SD-JWT. */
export interface SdJwtParts {
  jwt: string;
  disclosures: string[];
  keyBinding?: string;
  payload: Record<string, unknown>;
  header: Record<string, unknown>;
}

/** Splits an SD-JWT into its parts. */
export function splitSdJwt(token: string): { jwt: string; disclosures: string[]; keyBinding?: string } {
  const parts = token.trim().split("~");
  const jwt = parts[0];
  const rest = parts.slice(1);
  let keyBinding: string | undefined;
  if (rest.length && rest[rest.length - 1].includes(".")) keyBinding = rest.pop();
  return { jwt, disclosures: rest, ...(keyBinding ? { keyBinding } : {}) };
}

/** The digest of a disclosure as the specification of SD-JWT defines it. */
export async function disclosureDigest(disclosure: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(disclosure));
  return base64UrlEncode(new Uint8Array(digest));
}

/** Creates the disclosure of a claim. */
export async function createDisclosure(salt: string, name: string, value: unknown): Promise<string> {
  const json = JSON.stringify([salt, name, value]);
  const bytes = new TextEncoder().encode(json);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/** The options of the creation of an SD-JWT. */
export interface SdJwtOptions {
  /** The claims that the wallet may disclose. */
  disclosable?: string[];
  /** The claims that every presentation holds. */
  alwaysDisclosable?: string[];
  /** The salt of the disclosures. */
  salt?: string;
}

/**
 * Creates an SD-JWT. The claims of the list `disclosable` are replaced by
 * their digest, so a wallet can disclose them one by one. The claims of the
 * list `alwaysDisclosable` use the form of the specification that keeps them
 * in every presentation.
 */
export async function createSdJwt(
  claims: Record<string, unknown>,
  key: CryptoKey,
  options: SdJwtOptions & { kid?: string; typ?: string } = {}
): Promise<{ token: string; disclosures: Map<string, string> }> {
  const salt = options.salt ?? base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const disclosable = new Set(options.disclosable ?? []);
  const always = new Set(options.alwaysDisclosable ?? []);
  const payload: Record<string, unknown> = { ...claims };
  const disclosures = new Map<string, string>();

  for (const name of disclosable) {
    if (!(name in payload)) continue;
    const value = payload[name];
    delete payload[name];
    const disclosure = await createDisclosure(salt, name, value);
    disclosures.set(name, disclosure);
    payload[name] = { _sd: [await disclosureDigest(disclosure)] };
  }
  for (const name of always) {
    if (!(name in payload)) continue;
    const value = payload[name];
    delete payload[name];
    const disclosure = await createDisclosure(salt, name, value);
    disclosures.set(name, disclosure);
    payload[name] = { "...": await disclosureDigest(disclosure), _sd: ["sha-256"] };
  }

  const header = { alg: "ES256", typ: options.typ ?? "dc+sd-jwt", ...(options.kid ? { kid: options.kid } : {}) };
  const jwt = await new jose.SignJWT(payload as jose.JWTPayload)
    .setProtectedHeader(header)
    .sign(key);
  const disclosureList = [...disclosures.values()];
  const token = disclosureList.length ? `${jwt}~${disclosureList.join("~")}` : jwt;
  return { token, disclosures };
}

/** The claims of an SD-JWT after the disclosure of the given claims. */
export async function selectSdJwtDisclosures(
  token: string,
  requested: string[]
): Promise<{ token: string; disclosed: string[]; missing: string[] }> {
  const parts = splitSdJwt(token);
  const payload = jose.decodeJwt(parts.jwt) as Record<string, unknown>;
  const wanted = new Set(requested);
  const selected: string[] = [];
  const missing: string[] = [];
  const disclosures: string[] = [];
  for (const disclosure of parts.disclosures) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(base64UrlToBytes(disclosure)));
    } catch {
      continue;
    }
    if (!Array.isArray(parsed) || parsed.length !== 3) continue;
    const name = String(parsed[1]);
    if (wanted.has(name)) {
      disclosures.push(disclosure);
      selected.push(name);
    }
  }
  for (const name of wanted) {
    if (!selected.includes(name) && !(name in payload)) missing.push(name);
  }
  return { token: `${parts.jwt}~${disclosures.join("~")}`, disclosed: selected, missing };
}

/** Decodes a base64url value into bytes. */
export function base64UrlToBytes(value: string): Uint8Array {
  const compact = value.replace(/\s+/g, "").replace(/=+$/g, "");
  const binary = atob(compact.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (compact.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

/** The result of the verification of an SD-JWT. */
export interface SdJwtVerification {
  valid: boolean;
  claims: Record<string, unknown>;
  disclosed: string[];
  findings: Finding[];
}

/** Tells whether the failure of a verification is the end of the lifetime of the token. */
function isExpired(cause: unknown): boolean {
  return cause instanceof jose.errors.JWTExpired;
}

/** Tells whether the failure of a verification is a token of the future. */
function isNotYetValid(cause: unknown): boolean {
  return (
    cause instanceof jose.errors.JWTClaimValidationFailed &&
    cause.claim === "nbf"
  );
}

/** Writes a moment of the epoch as a readable date. */
function formatMoment(value: unknown): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "an unknown moment";
  return new Date(value * 1000).toISOString().replace(".000Z", "Z");
}

/** Verifies an SD-JWT: the signature, the digests of the disclosures, and the binding of the key. */
export async function verifySdJwt(
  token: string,
  options: { key: CryptoKey; nonce?: string; audience?: string; now?: number }
): Promise<SdJwtVerification> {
  const findings: Finding[] = [];
  const parts = splitSdJwt(token);
  // The moment of the verification. A developer that reads an old trace sets
  // the moment of the trace, so that the lifetime of the credential is read
  // against the moment that the trace was made and not against the clock of
  // the machine.
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const currentDate = new Date(now * 1000);
  let payload: Record<string, unknown>;
  try {
    payload = jose.decodeJwt(parts.jwt) as Record<string, unknown>;
  } catch (cause) {
    findings.push(
      finding("error", "The credential is not a JWT", cause instanceof Error ? cause.message : "The payload could not be read.", "credential")
    );
    return { valid: false, claims: {}, disclosed: [], findings };
  }
  try {
    await jose.jwtVerify(parts.jwt, options.key, { currentDate });
    findings.push(finding("ok", "The signature of the credential is valid", "The issuer signed the payload of the credential.", "credential"));
  } catch (cause) {
    // A credential that outlived its moment is not a credential with a bad
    // signature. The two faults have different causes and different fixes.
    if (isExpired(cause)) {
      findings.push(
        finding(
          "error",
          "The credential has expired",
          `The credential expired at ${formatMoment(payload.exp)} and the moment of the verification is ${formatMoment(now)}.`,
          "credential.exp"
        )
      );
    } else if (isNotYetValid(cause)) {
      findings.push(
        finding(
          "error",
          "The credential is not valid yet",
          `The credential becomes valid at ${formatMoment(payload.nbf)} and the moment of the verification is ${formatMoment(now)}.`,
          "credential.nbf"
        )
      );
    } else {
      findings.push(
        finding("error", "The signature of the credential is not valid", cause instanceof Error ? cause.message : "The verification failed.", "credential")
      );
    }
  }

  // The digests of the disclosures must match the digests of the payload.
  const digests = new Set<string>();
  const collect = (value: unknown) => {
    if (!value || typeof value !== "object") return;
    if (Array.isArray(value)) {
      for (const item of value) collect(item);
      return;
    }
    const record = asRecord(value) ?? {};
    const sd = record._sd;
    if (Array.isArray(sd)) {
      for (const digest of sd) if (typeof digest === "string") digests.add(digest);
    }
    for (const item of Object.values(record)) collect(item);
  };
  collect(payload);

  const disclosed: string[] = [];
  const resolved: Record<string, unknown> = { ...payload };
  let digestMismatch = false;
  for (const disclosure of parts.disclosures) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(base64UrlToBytes(disclosure)));
    } catch {
      findings.push(finding("error", "A disclosure is not valid JSON", "Every disclosure holds the salt, the name, and the value of a claim.", "credential.disclosure"));
      digestMismatch = true;
      continue;
    }
    if (!Array.isArray(parsed) || (parsed.length !== 2 && parsed.length !== 3)) {
      findings.push(finding("error", "A disclosure is malformed", "Every disclosure holds two or three elements.", "credential.disclosure"));
      digestMismatch = true;
      continue;
    }
    const digest = await disclosureDigest(disclosure);
    if (!digests.has(digest)) {
      findings.push(
        finding("error", "A disclosure does not belong to the credential", "The digest of the disclosure is not part of the payload of the issuer.", "credential.disclosure")
      );
      digestMismatch = true;
      continue;
    }
    if (parsed.length === 3) {
      const name = String(parsed[1]);
      disclosed.push(name);
      resolved[name] = parsed[2];
    }
  }
  if (!digestMismatch) {
    findings.push(
      finding("ok", "The disclosures match the credential", `${disclosed.length} claim(s) of the presentation come from the issuer signed credential.`, "credential.disclosure")
    );
  }

  if (parts.keyBinding) {
    const expectedHash = await (async () => {
      const disclosurePart = parts.disclosures.length ? `${parts.disclosures.join("~")}~` : "";
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${parts.jwt}~${disclosurePart}`));
      return base64UrlEncode(new Uint8Array(digest));
    })();
    try {
      // The key binding token is signed with the key of the holder, which the
      // issuer stored in the confirmation claim of the credential.
      const confirmation = asRecord(payload.cnf);
      const holder = confirmation?.jwk ? asRecord(confirmation.jwk) : undefined;
      if (!holder) throw new Error("The credential holds no public key of the holder.");
      const holderKey = (await jose.importJWK(holder as jose.JWK, "ES256")) as CryptoKey;
      const keyBinding = await jose.jwtVerify(parts.keyBinding, holderKey, { typ: "kb+jwt", currentDate });
      const claims = keyBinding.payload as Record<string, unknown>;
      if (claims.sd_hash !== expectedHash) {
        findings.push(
          finding("error", "The hash of the presentation does not match", "The claim sd_hash of the key binding token does not cover the presented disclosures.", "credential.keyBinding.sd_hash")
        );
      } else {
        findings.push(finding("ok", "The hash of the presentation matches", "The key binding token covers the disclosures of the presentation.", "credential.keyBinding.sd_hash"));
      }
      if (options.nonce) {
        const same = claims.nonce === options.nonce;
        findings.push(
          finding(
            same ? "ok" : "error",
            same ? "The nonce of the presentation matches" : "The nonce of the presentation does not match",
            same
              ? "The key binding token holds the nonce of the request of the verifier, so the presentation cannot be replayed."
              : "The nonce of the key binding token differs from the nonce of the request of the verifier.",
            "credential.keyBinding.nonce"
          )
        );
      }
      if (options.audience) {
        const same = claims.aud === options.audience;
        findings.push(
          finding(
            same ? "ok" : "error",
            same ? "The audience of the presentation matches" : "The audience of the presentation does not match",
            same
              ? "The key binding token is bound to the verifier of the request."
              : "The key binding token is not bound to the verifier of the request.",
            "credential.keyBinding.aud"
          )
        );
      }
    } catch (cause) {
      if (isExpired(cause)) {
        findings.push(
          finding(
            "error",
            "The key binding token has expired",
            `The token of the binding of the key expired and the moment of the verification is ${formatMoment(now)}.`,
            "credential.keyBinding.exp"
          )
        );
      } else if (isNotYetValid(cause)) {
        findings.push(
          finding(
            "error",
            "The key binding token is not valid yet",
            `The token of the binding of the key becomes valid after the moment of the verification, which is ${formatMoment(now)}.`,
            "credential.keyBinding.nbf"
          )
        );
      } else {
        findings.push(
          finding("error", "The key binding token is not valid", cause instanceof Error ? cause.message : "The verification failed.", "credential.keyBinding")
        );
      }
    }
  }

  return {
    valid: !findings.some((item) => item.severity === "error"),
    claims: resolved,
    disclosed,
    findings
  };
}

/** The moment of the simulation, as the input holds it. */
function readClock(value: string | undefined): number | undefined {
  const text = (value ?? "").trim();
  if (!text) return undefined;
  const clock = Number(text);
  if (!Number.isFinite(clock) || clock <= 0) {
    throw new InspectionError("The moment of the simulation must be the number of seconds since the epoch.");
  }
  return Math.floor(clock);
}

/** The body of a token request, as the specification sends it. */
export function parseTokenRequest(text: string): Record<string, string> {
  const value = text.trim();
  if (!value) throw new InspectionError("Paste the token request as a form body or as JSON.");
  if (value.startsWith("{")) {
    const record = parseJsonObject(value, "token request");
    const result: Record<string, string> = {};
    for (const [key, item] of Object.entries(record)) {
      if (typeof item === "string") result[key] = item;
      else if (typeof item === "number" || typeof item === "boolean") result[key] = String(item);
    }
    return result;
  }
  const result: Record<string, string> = {};
  for (const [key, item] of new URLSearchParams(value).entries()) result[key] = item;
  return result;
}

/** Builds the credential that the issuer hands to the wallet. */
export async function issueCredential(options: {
  issuer: string;
  subject: string;
  configuration: CredentialConfiguration;
  types: string[];
  claims: Record<string, unknown>;
  holderJkt?: string;
  lifetimeSeconds?: number;
}): Promise<{ credential: string; publicJwk: jose.JWK; key: CryptoKey }> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as jose.JWK;
  publicJwk.kid = "issuer-key-1";
  publicJwk.alg = "ES256";
  publicJwk.use = "sig";
  const now = Math.floor(Date.now() / 1000);
  const lifetime = options.lifetimeSeconds ?? 86_400;
  const payload: Record<string, unknown> = {
    iss: options.issuer,
    sub: options.subject,
    nbf: now,
    exp: now + lifetime,
    iat: now,
    jti: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)))
  };
  if (options.holderJkt) payload.cnf = { jkt: options.holderJkt };
  if (options.configuration.format === "jwt_vc_json") {
    payload.vc = {
      "@context": ["https://www.w3.org/2018/credentials/v1"],
      type: options.types.length ? options.types : ["VerifiableCredential"],
      credentialSubject: options.claims
    };
  } else {
    payload.vct = options.types[0] ?? "VerifiableCredential";
    for (const [key, value] of Object.entries(options.claims)) payload[key] = value;
  }
  const credential = await new jose.SignJWT(payload as jose.JWTPayload)
    .setProtectedHeader({ alg: "ES256", typ: "vc+jwt", kid: "issuer-key-1" })
    .sign(keyPair.privateKey);
  return { credential, publicJwk, key: keyPair.privateKey as CryptoKey };
}

/** The result of the workbench. */
export async function inspectVc(input: VcInput): Promise<InspectionResult> {
  const findings: Finding[] = [];
  const summary: Record<string, unknown> = { mode: input.mode };

  if (input.mode === "issuer") {
    const issuer = input.issuer.trim();
    if (!issuer) throw new InspectionError("Enter the identifier of the issuer.");
    const configuration = readConfiguration(input.configuration);
    const configurations: Record<string, CredentialConfiguration> = {
      "example-credential": configuration
    };
    const authorizationServer = input.authorizationServer.trim() || issuer;
    const metadata = buildIssuerMetadata(issuer, [authorizationServer], configurations);
    const serverMetadata = buildAuthorizationServerMetadata(issuer, authorizationServer);
    findings.push(...inspectIssuerMetadata(metadata, issuer));

    const offer = buildCredentialOffer({
      issuer,
      configurationIds: Object.keys(configurations),
      issuerState: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))),
      txCode: { length: 6, inputMode: "numeric" }
    });
    findings.push(...inspectCredentialOffer(offer.offer, metadata));

    const tokenRequest = input.tokenRequest.trim() ? parseTokenRequest(input.tokenRequest) : undefined;
    let issued: Awaited<ReturnType<typeof issueCredential>> | undefined;
    if (tokenRequest) {
      const grant = tokenRequest.grant_type;
      if (grant !== PRE_AUTHORIZED_CODE_GRANT && grant !== AUTHORIZATION_CODE_GRANT) {
        findings.push(
          finding("error", "The token request holds an unknown grant", `The request uses the grant ${String(grant)}. The specification defines the pre-authorized code and the authorization code grant.`, "tokenRequest.grant_type")
        );
      } else {
        findings.push(
          finding("ok", "The grant of the token request is valid", `The request uses the grant ${grant}.`, "tokenRequest.grant_type")
        );
      }
      if (grant === PRE_AUTHORIZED_CODE_GRANT && !tokenRequest["pre-authorized_code"]) {
        findings.push(
          finding("error", "The token request holds no pre-authorized code", "The parameter pre-authorized_code carries the code of the offer.", "tokenRequest.pre-authorized_code")
        );
      }
      // The proof of the token request belongs to the token endpoint of the
      // authorization server, not to the credential endpoint of the issuer.
      const tokenEndpoint = String(serverMetadata.token_endpoint);
      const clock = readClock(input.clock);
      const validation = await validateDpopProof(input.dpop, {
        method: "POST",
        url: tokenEndpoint,
        ...(input.nonce.trim() ? { nonce: input.nonce.trim() } : {}),
        ...(clock !== undefined ? { now: clock } : {}),
        ...(seenJti.size ? { seenJti } : {})
      });
      findings.push(...validation.findings);
      if (validation.valid && typeof validation.claims?.jti === "string") seenJti.add(validation.claims.jti);
      const subject = tokenRequest.sub ?? "wallet-subject";
      issued = await issueCredential({
        issuer: String(metadata.credential_issuer),
        subject,
        configuration,
        types: configuration.credential_definition?.type ?? ["VerifiableCredential"],
        claims: configuration.credential_definition?.credential_subject ?? {},
        ...(validation.jkt ? { holderJkt: validation.jkt } : {})
      });
      findings.push(
        finding(
          "ok",
          "The issuer signed a credential",
          `The credential is a ${configuration.format} that the issuer signed with the key ${issued.publicJwk.kid}.`,
          "credential"
        )
      );
    }

    summary.issuer = metadata.credential_issuer;
    summary.credentialEndpoint = metadata.credential_endpoint;
    summary.authorizationServer = serverMetadata.issuer;
    summary.metadataUrl = `${String(metadata.credential_issuer)}/.well-known/openid-credential-issuer`;
    summary.offerDeepLink = offer.deepLink;
    summary.credential = issued?.credential;
    summary.issuerPublicJwk = issued?.publicJwk;
    summary.errors = findings.filter((item) => item.severity === "error").length;
    return {
      summary,
      findings,
      data: {
        credentialIssuerMetadata: metadata,
        authorizationServerMetadata: serverMetadata,
        credentialOffer: offer.offer,
        credentialOfferDeepLink: offer.deepLink,
        tokenRequest,
        issuerPublicJwk: issued?.publicJwk
      }
    };
  }

  if (input.mode === "wallet") {
    const parsed = parseCredentialOffer(input.offer);
    findings.push(...inspectCredentialOffer(parsed.offer));
    const issuer = typeof parsed.offer.credential_issuer === "string" ? parsed.offer.credential_issuer : input.issuer.trim();
    const clientId = "wallet-client";
    const redirectUri = "https://wallet.example/callback";
    const verifier = crypto.getRandomValues(new Uint8Array(32));
    const codeVerifier = base64UrlEncode(verifier);
    const codeChallenge = await oauth.calculatePKCECodeChallenge(codeVerifier);
    const keyPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )) as CryptoKeyPair;
    const handle = oauth.DPoP({ [oauth.clockSkew]: 0 }, keyPair);
    const jkt = await handle.calculateThumbprint();
    const grant = asRecord(asRecord(parsed.offer.grants)?.["pre-authorized_code"]) ?? asRecord(asRecord(parsed.offer.grants)?.authorization_code);
    const authorizationServer = typeof grant?.authorization_server === "string" ? grant.authorization_server : issuer;
    const tokenEndpoint = `${authorizationServer.replace(/\/$/u, "")}/token`;
    const headers = new Headers();
    // The reference library attaches the proof to the headers of a request.
    // The workbench writes the proof into the report instead of sending a
    // request, so the header is read back without a network call.
    const attach = handle as oauth.DPoPHandle & {
      addProof(url: URL, headers: Headers, htm: string, accessToken?: string): Promise<void>;
    };
    await attach.addProof(new URL(tokenEndpoint), headers, "POST");
    const dpopProof = headers.get("dpop") ?? "";
    const authorizationRequest = new URL(`${issuer.replace(/\/$/u, "")}/authorize`);
    authorizationRequest.searchParams.set("response_type", "code");
    authorizationRequest.searchParams.set("client_id", clientId);
    authorizationRequest.searchParams.set("redirect_uri", redirectUri);
    authorizationRequest.searchParams.set("scope", "example-credential");
    authorizationRequest.searchParams.set("code_challenge", codeChallenge);
    authorizationRequest.searchParams.set("code_challenge_method", "S256");
    authorizationRequest.searchParams.set("dpop_jkt", jkt);
    authorizationRequest.searchParams.set("state", base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))));
    authorizationRequest.searchParams.set("nonce", base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))));
    findings.push(
      finding("ok", "The wallet built the authorization request", "The request carries the code challenge of the PKCE and the thumbprint of the key of the wallet.", "authorizationRequest")
    );
    findings.push(
      finding("ok", "The wallet signed a DPoP proof", "The proof of the token request binds the request to the key of the wallet.", "dpop")
    );

    summary.issuer = issuer;
    summary.authorizationRequest = authorizationRequest.toString();
    summary.tokenEndpoint = tokenEndpoint;
    summary.dpopProof = dpopProof;
    summary.dpopJkt = jkt;
    summary.codeChallenge = codeChallenge;
    summary.errors = findings.filter((item) => item.severity === "error").length;
    return {
      summary,
      findings,
      data: {
        credentialOffer: parsed.offer,
        credentialRequest: {
          grant_type: AUTHORIZATION_CODE_GRANT,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_verifier: codeVerifier,
          code_challenge: codeChallenge,
          code_challenge_method: "S256",
          dpop_jkt: jkt
        },
        dpopProof
      }
    };
  }

  // The presentation mode.
  const presentationClock = readClock(input.clock);
  const verifierConfig = parseJsonObject(input.verifier, "configuration of the verifier");
  const clientId = typeof verifierConfig.client_id === "string" ? verifierConfig.client_id : "https://verifier.example";
  const responseUri = typeof verifierConfig.response_uri === "string" ? verifierConfig.response_uri : "https://verifier.example/response";
  const nonce = typeof verifierConfig.nonce === "string" ? verifierConfig.nonce : base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const credential = input.credential.trim();
  if (!credential) throw new InspectionError("Paste the credential that the wallet presents.");
  // The key set and the key of the wallet may be an object or a JSON string.
  const jwksValue = verifierConfig.jwks;
  const jwksText = typeof jwksValue === "string" ? jwksValue : jwksValue ? JSON.stringify(jwksValue) : "";
  const keySet = jwksText ? jose.createLocalJWKSet(JSON.parse(jwksText)) : undefined;

  let presentation = credential;
  let keyBinding: string | undefined;
  const requested = input.disclosure
    .split(/[\s,]+/u)
    .map((item) => item.trim())
    .filter(Boolean);
  const parts = splitSdJwt(credential);
  const isSdJwt = parts.disclosures.length > 0 || credential.includes("~");
  if (isSdJwt) {
    if (requested.length) {
      const selected = await selectSdJwtDisclosures(credential, requested);
      presentation = selected.token;
      findings.push(
        finding(
          selected.missing.length ? "warning" : "ok",
          selected.missing.length ? "Some claims are not disclosed by the credential" : "The wallet selected the requested claims",
          selected.missing.length
            ? `The claims ${selected.missing.join(", ")} are not part of the credential.`
            : `The presentation holds the claims ${selected.disclosed.join(", ")}.`,
          "presentation"
        )
      );
    }
    const holderJwk = asRecord(jose.decodeJwt(parts.jwt).cnf);
    const holder = holderJwk?.jwk ? asRecord(holderJwk.jwk) : undefined;
    // The key binding token is signed with the private key of the wallet. The
    // simulator needs it, so the configuration of the verifier may hold it.
    const holderValue = verifierConfig.holder_jwk;
    const holderPrivate = typeof holderValue === "string" ? holderValue : holderValue ? JSON.stringify(holderValue) : "";
    if (holder && holderPrivate) {
      // The hash of the presentation covers the disclosures that the wallet
      // presents, not every disclosure of the credential.
      const presented = splitSdJwt(presentation);
      const disclosurePart = presented.disclosures.length ? `${presented.disclosures.join("~")}~` : "";
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${presented.jwt}~${disclosurePart}`));
      keyBinding = await new jose.SignJWT({
        iat: presentationClock ?? Math.floor(Date.now() / 1000),
        nonce,
        sd_hash: base64UrlEncode(new Uint8Array(digest)),
        aud: clientId
      })
        .setProtectedHeader({ alg: "ES256", typ: "kb+jwt" })
        .sign((await jose.importJWK(JSON.parse(holderPrivate), "ES256")) as CryptoKey);
      presentation = `${presentation}~${keyBinding}`;
      findings.push(
        finding("ok", "The wallet bound the presentation to its key", "The key binding token holds the nonce of the request and the audience of the verifier.", "presentation.keyBinding")
      );
    } else if (holder) {
      findings.push(
        finding(
          "info",
          "The presentation is not bound to the device key",
          "The key binding token is signed with the private key of the wallet. Paste the key of the wallet into the configuration of the verifier to create it.",
          "presentation.keyBinding"
        )
      );
    }
  }

  let verified = false;
  if (keySet) {
    try {
      const jwks = JSON.parse(jwksText) as { keys?: jose.JWK[] };
      const first = jwks.keys?.[0];
      if (!first) throw new Error("The key set holds no key.");
      const result = isSdJwt
        ? await verifySdJwt(presentation, {
            key: (await jose.importJWK(first, "ES256")) as CryptoKey,
            nonce,
            audience: clientId,
            ...(presentationClock !== undefined ? { now: presentationClock } : {})
          })
        : undefined;
      if (result) {
        findings.push(...result.findings);
        verified = result.valid;
      } else {
        await jose.jwtVerify(presentation, keySet);
        findings.push(finding("ok", "The signature of the presentation is valid", "The verifier trusts the issuer key of the credential.", "presentation"));
        verified = true;
      }
    } catch (cause) {
      findings.push(
        finding("error", "The signature of the presentation is not valid", cause instanceof Error ? cause.message : "The verification failed.", "presentation")
      );
    }
  } else {
    findings.push(
      finding("info", "The signature of the presentation was not checked", "Paste the key set of the issuer into the configuration of the verifier.", "presentation")
    );
  }

  summary.verifier = clientId;
  summary.responseUri = responseUri;
  summary.nonce = nonce;
  summary.presentation = presentation;
  summary.presentationValid = verified;
  summary.selectiveDisclosure = isSdJwt;
  summary.disclosedClaims = requested;
  summary.errors = findings.filter((item) => item.severity === "error").length;
  return {
    summary,
    findings,
    data: {
      presentation,
      keyBinding,
      request: {
        response_type: "vp_token",
        response_mode: "direct_post",
        client_id: clientId,
        response_uri: responseUri,
        nonce
      }
    }
  };
}

/** The identifiers of the DPoP proofs that the engine already saw. */
const seenJti = new Set<string>();
