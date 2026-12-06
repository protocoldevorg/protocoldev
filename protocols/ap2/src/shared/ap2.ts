import { isRecord, parseCompactJwt, parseSdJwt, sha256Base64Url, UnsupportedCredentialFeatureError, verifyCompactJwt, type JsonRecord, type ParsedSdJwt } from "./sd-jwt";

export const AP2_VERSION = "v0.2.0";
export const MAX_PUBLIC_KEY_SET_CHARS = 64 * 1024;
export type ArtifactId = "checkoutJwt" | "checkoutMandate" | "paymentMandate" | "checkoutReceipt" | "paymentReceipt";
export type Ap2Artifacts = Record<ArtifactId, string>;
export interface PublicKeyEntry { issuer: string; kid: string; publicJwk: JsonRecord }
export interface Ap2PublicKeySet { keys: PublicKeyEntry[] }
export type CheckStatus = "pass" | "fail" | "unsupported";
export interface VerificationCheck { artifact: string; name: string; status: CheckStatus; detail: string }
export interface VerificationReport { status: CheckStatus; checks: VerificationCheck[] }

export function parsePublicKeySet(raw: string, defaultIssuer = ""): Ap2PublicKeySet {
  if (raw.length > MAX_PUBLIC_KEY_SET_CHARS) throw new Error(`Key JSON exceeds ${MAX_PUBLIC_KEY_SET_CHARS.toLocaleString()} characters.`);
  let value: unknown;
  try { value = JSON.parse(raw); } catch { throw new Error("Public keys must be valid JSON."); }
  if (!isRecord(value) || !Array.isArray(value.keys) || value.keys.length > 100) throw new Error('Expected {"keys":[{"issuer":"https://…","kid":"…","publicJwk":{…}}]}.');
  const keys: PublicKeyEntry[] = [];
  value.keys.forEach((entry, index) => {
    if (!isRecord(entry)) throw new Error(`Key ${index + 1} must be a JSON object.`);
    const jwk = isRecord(entry.publicJwk) ? entry.publicJwk : entry;
    const issuer = typeof entry.issuer === "string" ? entry.issuer : defaultIssuer;
    const kid = typeof entry.kid === "string" ? entry.kid : typeof jwk.kid === "string" ? jwk.kid : "";
    if (!issuer || !kid) throw new Error(`Key ${index + 1} needs a kid and issuer. Add an issuer URL above a standard JWKS, or include issuer/kid in each key object.`);
    if ("d" in jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") throw new Error(`Key ${index + 1} must be a public P-256 JWK without private material.`);
    if (keysIdentity(issuer, kid, keys)) throw new Error(`Issuer and kid are duplicated for key ${index + 1}.`);
    keys.push({ issuer, kid, publicJwk: jwk });
  });
  return { keys };
}

function keysIdentity(issuer: string, kid: string, keys: PublicKeyEntry[]) { return keys.some((key) => key.issuer === issuer && key.kid === kid); }

export async function verifyAp2Artifacts(artifacts: Ap2Artifacts, keySet: Ap2PublicKeySet): Promise<VerificationReport> {
  const checks: VerificationCheck[] = [];
  const add = (artifact: string, name: string, status: CheckStatus, detail: string) => checks.push({ artifact, name, status, detail });
  const parsed: Partial<Record<ArtifactId, { claims: JsonRecord; raw: string }>> = {};

  const verifyJwt = async (id: ArtifactId, label: string, format: "jwt" | "sd-jwt", vct?: string) => {
    const raw = artifacts[id];
    if (!raw.trim()) { add(label, "Input", "unsupported", "No artifact supplied."); return; }
    if (raw !== raw.trim()) { add(label, "Exact compact serialization", "fail", "Leading or trailing whitespace changes the signed artifact bytes. Paste the token without surrounding whitespace."); return; }
    let decoded = false;
    try {
      if (format === "sd-jwt" && !raw.includes("~")) throw new UnsupportedCredentialFeatureError("This field expects an SD-JWT presentation; compact JWT input is not an SD-JWT.");
      if (format === "jwt" && raw.split(".").length !== 3) throw new UnsupportedCredentialFeatureError("This field expects a compact JWS/JWT. ISO mDoc, CWT/COSE and other encodings are not supported.");
      const p = format === "jwt" ? parseCompactJwt(raw) : await parseSdJwt(raw);
      decoded = true;
      add(label, "Compact artifact syntax", "pass", format === "jwt" ? "Three compact JWS segments decoded as JSON." : "SD-JWT issuer JWS and disclosure segments decoded.");
      if (format === "sd-jwt") {
        const sd = p as ParsedSdJwt;
        const invalid = sd.disclosures.filter((d) => d.state === "invalid");
        const unsupported = sd.disclosures.filter((d) => d.state === "unsupported" || d.state === "nested-unsupported");
        add(label, "SD-JWT disclosures", invalid.length ? "fail" : unsupported.length ? "unsupported" : "pass", invalid.length ? invalid.map((d) => d.detail).join(" ") : unsupported.length ? "Nested or array disclosure is present but not applied by this version." : `${sd.disclosures.length} disclosures were digest-checked.`);
        if (sd.keyBindingJwt || sd.header.typ === "kb+sd-jwt" || sd.header.typ === "kb+jwt") add(label, "Key-binding JWT", "unsupported", "A KB-JWT is present or indicated by its media type; holder proof, audience, nonce, and sd_hash are not verified by this verifier.");
      }
      const issuerJwt = format === "jwt" ? raw : (p as ParsedSdJwt).issuerJwt;
      const header = p.header;
      const issuer = p.payload.iss;
      if (header.alg !== "ES256") {
        add(label, "Signature algorithm", "unsupported", `This verifier supports ES256 only; the artifact uses ${String(header.alg ?? "no alg")}.`);
        return;
      }
      const key = keySet.keys.find((k) => k.issuer === issuer && k.kid === header.kid);
      if (!key) {
        add(label, "Issuer key selection", "unsupported", `No supplied public key matches issuer “${String(issuer ?? "missing")}” and kid “${String(header.kid ?? "missing")}".`);
        return;
      }
      const result = await verifyCompactJwt(issuerJwt, key);
      const claims = format === "jwt" ? result.payload : (p as Awaited<ReturnType<typeof parseSdJwt>>).claims;
      parsed[id] = { claims, raw };
      add(label, "JWS signature, issuer and key id", "pass", `Valid ES256 signature for ${key.issuer} (kid ${key.kid}); this verifies against the supplied key only.`);
      if (format === "sd-jwt") {
        const sd = p as Awaited<ReturnType<typeof parseSdJwt>>;
        if (vct) {
          const issues = validateClosedMandateClaims(vct, claims);
          const unAppliedDisclosure = sd.disclosures.some((d) => d.state === "unsupported" || d.state === "nested-unsupported");
          add(label, "AP2 v0.2 schema fields", issues.length ? unAppliedDisclosure ? "unsupported" : "fail" : "pass", issues.length ? unAppliedDisclosure ? `Cannot validate all claims until unsupported disclosures are applied. ${issues.join(" ")}` : issues.join(" ") : `Required ${vct} fields and supported value shapes are present.`);
          const vctVisible = claims.vct === vct;
          const vctStatus = vctVisible ? "pass" : unAppliedDisclosure && claims.vct === undefined ? "unsupported" : "fail";
          add(label, "Exact vct", vctStatus, vctVisible ? `vct is ${vct}.` : vctStatus === "unsupported" ? `vct could be inside an unsupported disclosure; expected ${vct}.` : `Expected ${vct}; got ${String(claims.vct ?? "missing")}.`);
          if (vct === "mandate.payment.1" && claims.pisp !== undefined) add(label, "PISP nested schema", "unsupported", "The AP2 schema references a separate PISP type. This version confirms pisp is an object but does not validate its referenced schema fields.");
        }
      }
    } catch (error) {
      const status: CheckStatus = error instanceof UnsupportedCredentialFeatureError ? "unsupported" : "fail";
      add(label, decoded ? "JWS signature and key selection" : "Artifact parsing", status, error instanceof Error ? error.message : "Artifact verification failed.");
    }
  };

  await verifyJwt("checkoutJwt", "Merchant Checkout JWT", "jwt");
  await verifyJwt("checkoutMandate", "Checkout Mandate", "sd-jwt", "mandate.checkout.1");
  await verifyJwt("paymentMandate", "Payment Mandate", "sd-jwt", "mandate.payment.1");
  await verifyJwt("checkoutReceipt", "Checkout Receipt", "jwt");
  await verifyJwt("paymentReceipt", "Payment Receipt", "jwt");

  const checkout = parsed.checkoutJwt?.raw;
  const checkoutHash = checkout ? await sha256Base64Url(checkout) : undefined;
  const checkoutMandate = parsed.checkoutMandate?.claims;
  if (checkout && checkoutMandate) {
    const exact = checkoutMandate.checkout_jwt === checkout;
    const hash = checkoutMandate.checkout_hash === checkoutHash;
    add("Checkout Mandate", "Checkout JWT and hash binding", exact && hash ? "pass" : "fail", exact && hash ? "Disclosed checkout_jwt is byte-for-byte the supplied JWT and checkout_hash is its SHA-256 digest." : `checkout_jwt exact match: ${exact}; checkout_hash match: ${hash}.`);
  } else add("Checkout binding", "Checkout JWT and hash binding", "unsupported", "Provide a verified Checkout JWT and readable Checkout Mandate.");

  const paymentMandate = parsed.paymentMandate?.claims;
  if (paymentMandate) {
    const matches = typeof checkoutHash === "string" && paymentMandate.transaction_id === checkoutHash;
    add("Payment Mandate", "transaction_id binding", matches ? "pass" : checkoutHash ? "fail" : "unsupported", matches ? "transaction_id equals SHA-256 of the supplied signed Checkout JWT." : checkoutHash ? "transaction_id does not equal SHA-256 of the supplied signed Checkout JWT." : "Supply a Checkout JWT to check the transaction binding.");
  }

  for (const [receiptId, mandateId, label] of [["checkoutReceipt", "checkoutMandate", "Checkout Receipt"], ["paymentReceipt", "paymentMandate", "Payment Receipt"]] as const) {
    const receipt = parsed[receiptId]?.claims;
    const mandate = parsed[mandateId]?.raw;
    if (!receipt) continue;
    const issues = validateReceiptClaims(receipt, label.startsWith("Checkout"));
    add(label, "Receipt schema fields", issues.length ? "fail" : "pass", issues.length ? issues.join(" ") : "Required receipt fields and Success/Error conditional fields are valid.");
    if (mandate) {
      const reference = await sha256Base64Url(mandate);
      const ok = receipt.reference === reference;
      add(label, "Mandate reference binding", ok ? "pass" : "fail", ok ? "reference equals SHA-256 of the supplied compact mandate presentation." : "reference does not equal SHA-256 of the supplied compact mandate presentation.");
    } else add(label, "Mandate reference binding", "unsupported", "Provide the corresponding signed mandate to check the receipt reference.");
  }

  return { status: checks.some((c) => c.status === "fail") ? "fail" : checks.some((c) => c.status === "unsupported") ? "unsupported" : "pass", checks };
}

export function validateClosedMandateClaims(vct: string, claims: JsonRecord): string[] {
  const issues: string[] = [];
  if (claims.vct !== vct) issues.push(`vct must equal “${vct}”.`);
  if (vct === "mandate.checkout.1") {
    if (typeof claims.checkout_jwt !== "string") issues.push("checkout_jwt is required and must be a string.");
    if (typeof claims.checkout_hash !== "string") issues.push("checkout_hash is required and must be a string.");
    if (claims.iat !== undefined && !Number.isInteger(claims.iat)) issues.push("iat must be an integer when present.");
    if (claims.exp !== undefined && !Number.isInteger(claims.exp)) issues.push("exp must be an integer when present.");
    return issues;
  }
  if (vct !== "mandate.payment.1") return [...issues, `No schema is implemented for “${vct}”.`];
  if (typeof claims.transaction_id !== "string") issues.push("transaction_id is required and must be a string.");
  if (!isRecord(claims.payee) || typeof claims.payee.id !== "string" || typeof claims.payee.name !== "string") issues.push("payee must include string id and name fields.");
  else if (claims.payee.website !== undefined && typeof claims.payee.website !== "string") issues.push("payee.website must be a string when present.");
  if (!isRecord(claims.payment_amount) || !Number.isSafeInteger(claims.payment_amount.amount) || typeof claims.payment_amount.currency !== "string" || !/^[A-Z]{3}$/.test(claims.payment_amount.currency)) issues.push("payment_amount must include an integer minor-unit amount and a three-letter uppercase currency code.");
  if (!isRecord(claims.payment_instrument) || typeof claims.payment_instrument.id !== "string" || typeof claims.payment_instrument.type !== "string" || (claims.payment_instrument.description !== undefined && typeof claims.payment_instrument.description !== "string")) issues.push("payment_instrument must include string id and type fields, and an optional string description.");
  if (claims.pisp !== undefined && !isRecord(claims.pisp)) issues.push("pisp must be an object when present.");
  if (claims.execution_date !== undefined && (typeof claims.execution_date !== "string" || !Number.isFinite(Date.parse(claims.execution_date)))) issues.push("execution_date must be an ISO 8601 date-time string when present.");
  if (claims.risk_data !== undefined && !isRecord(claims.risk_data)) issues.push("risk_data must be an object when present.");
  if (claims.iat !== undefined && !Number.isInteger(claims.iat)) issues.push("iat must be an integer when present.");
  if (claims.exp !== undefined && !Number.isInteger(claims.exp)) issues.push("exp must be an integer when present.");
  return issues;
}

export function validateReceiptClaims(claims: JsonRecord, checkout: boolean): string[] {
  const issues: string[] = [];
  for (const field of ["iss", "reference"]) if (typeof claims[field] !== "string" || !claims[field]) issues.push(`${field} is required and must be a non-empty string.`);
  if (!Number.isInteger(claims.iat)) issues.push("iat is required and must be an integer.");
  if (claims.status !== "Success" && claims.status !== "Error") issues.push('status must be "Success" or "Error".');
  if (claims.status === "Success") {
    if (checkout && (typeof claims.order_id !== "string" || !claims.order_id)) issues.push("order_id is required for a successful checkout receipt.");
    if (!checkout && (!claims.payment_id || typeof claims.payment_id !== "string" || !claims.psp_confirmation_id || typeof claims.psp_confirmation_id !== "string" || !claims.network_confirmation_id || typeof claims.network_confirmation_id !== "string")) issues.push("payment_id, psp_confirmation_id and network_confirmation_id are required for a successful payment receipt.");
    if (claims.error !== undefined || claims.error_description !== undefined) issues.push("error fields must be absent when status is Success.");
  }
  if (claims.status === "Error") {
    if (typeof claims.error !== "string" || !claims.error || typeof claims.error_description !== "string" || !claims.error_description) issues.push("error and error_description are required for an error receipt.");
    if (checkout && claims.order_id !== undefined) issues.push("order_id must be absent when status is Error.");
    if (!checkout && (claims.psp_confirmation_id !== undefined || claims.network_confirmation_id !== undefined)) issues.push("confirmation ids must be absent when status is Error.");
  }
  if (!checkout && (typeof claims.payment_id !== "string" || !claims.payment_id)) issues.push("payment_id is always required for a payment receipt.");
  return issues;
}

export function buildMandateDraft(kind: "checkout" | "payment", fields: Record<string, string>): JsonRecord {
  const draft: JsonRecord = { vct: kind === "checkout" ? "mandate.checkout.1" : "mandate.payment.1" };
  const readJson = (name: string) => {
    const raw = fields[name]?.trim();
    if (!raw) return undefined;
    try { return JSON.parse(raw); } catch { throw new Error(`${name} must contain valid JSON.`); }
  };
  const readInteger = (name: string) => {
    const raw = fields[name]?.trim();
    if (!raw) return undefined;
    const value = Number(raw);
    if (!Number.isSafeInteger(value)) throw new Error(`${name} must be a safe integer Unix timestamp.`);
    return value;
  };
  if (kind === "checkout") {
    if (fields.checkout_jwt) draft.checkout_jwt = fields.checkout_jwt;
    if (fields.checkout_hash) draft.checkout_hash = fields.checkout_hash;
  } else {
    if (fields.transaction_id) draft.transaction_id = fields.transaction_id;
    for (const field of ["payee", "pisp", "payment_amount", "payment_instrument", "risk_data"]) {
      const value = readJson(field);
      if (value !== undefined) draft[field] = value;
    }
    if (fields.execution_date) draft.execution_date = fields.execution_date;
  }
  const iat = readInteger("iat");
  const exp = readInteger("exp");
  if (iat !== undefined) draft.iat = iat;
  if (exp !== undefined) draft.exp = exp;
  return draft;
}

export function buildReceiptDraft(kind: "checkout" | "payment", fields: Record<string, string>): JsonRecord {
  const draft: JsonRecord = {};
  for (const field of ["iss", "reference"]) if (fields[field]) draft[field] = fields[field];
  if (fields.status) draft.status = fields.status;
  if (fields.iat) {
    const iat = Number(fields.iat);
    if (!Number.isSafeInteger(iat)) throw new Error("iat must be a safe integer Unix timestamp.");
    draft.iat = iat;
  }
  if (kind === "checkout" && fields.status === "Success" && fields.order_id) draft.order_id = fields.order_id;
  if (kind === "payment" && fields.payment_id) draft.payment_id = fields.payment_id;
  if (fields.status === "Success" && kind === "payment") {
    if (fields.psp_confirmation_id) draft.psp_confirmation_id = fields.psp_confirmation_id;
    if (fields.network_confirmation_id) draft.network_confirmation_id = fields.network_confirmation_id;
  }
  if (fields.status === "Error") {
    if (fields.error) draft.error = fields.error;
    if (fields.error_description) draft.error_description = fields.error_description;
  }
  return draft;
}
