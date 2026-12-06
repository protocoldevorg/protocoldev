import { describe, expect, it } from "vitest";
import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { buildMandateDraft, buildReceiptDraft, parsePublicKeySet, validateClosedMandateClaims, validateReceiptClaims, verifyAp2Artifacts, type Ap2Artifacts } from "../src/shared/ap2";
import { encodeBase64Url, sha256Base64Url } from "../src/shared/sd-jwt";

const issuer = "https://merchant.example.test";
const surface = "https://trusted-surface.example.test";

interface TestSigner { issuer: string; kid: string; privateKey: CryptoKey; publicJwk: JWK }
async function testSigner(issuer: string, kid: string): Promise<TestSigner> {
  const pair = await generateKeyPair("ES256", { extractable: true });
  return { issuer, kid, privateKey: pair.privateKey as CryptoKey, publicJwk: { ...(await exportJWK(pair.publicKey)), kid, alg: "ES256", use: "sig" } };
}
async function testJwt(payload: Record<string, unknown>, signer: TestSigner, typ = "JWT"): Promise<string> {
  return new SignJWT(payload).setProtectedHeader({ alg: "ES256", typ, kid: signer.kid }).sign(signer.privateKey);
}
async function testSdJwt(clear: Record<string, unknown>, disclosures: Array<{ name: string; value: unknown }>, signer: TestSigner) {
  const encoded: string[] = [];
  const digests: string[] = [];
  for (const disclosure of disclosures) {
    const segment = encodeBase64Url(new TextEncoder().encode(JSON.stringify(["test-salt", disclosure.name, disclosure.value])));
    encoded.push(segment);
    digests.push(await sha256Base64Url(segment));
  }
  const jwt = await testJwt({ ...clear, _sd_alg: "sha-256", _sd: digests }, signer, "dc+sd-jwt");
  return `${jwt}~${encoded.join("~")}~`;
}

async function makePacket() {
  const merchant = await testSigner(issuer, "merchant-key");
  const trusted = await testSigner(surface, "surface-key");
  const checkoutJwt = await testJwt({ iss: issuer, iat: 1_800_000_000, checkout: { opaque_to_ap2: true } }, merchant);
  const checkoutHash = await sha256Base64Url(checkoutJwt);
  const checkoutMandate = await testSdJwt({ iss: surface, vct: "mandate.checkout.1", iat: 1_800_000_001 }, [
    { name: "checkout_jwt", value: checkoutJwt }, { name: "checkout_hash", value: checkoutHash },
  ], trusted);
  const paymentMandate = await testSdJwt({ iss: surface, vct: "mandate.payment.1", iat: 1_800_000_001 }, [
    { name: "transaction_id", value: checkoutHash },
    { name: "payee", value: { id: "merchant-1", name: "Merchant" } },
    { name: "payment_amount", value: { amount: 27999, currency: "USD" } },
    { name: "payment_instrument", value: { id: "credential-1", type: "card" } },
  ], trusted);
  const checkoutReference = await sha256Base64Url(checkoutMandate);
  const paymentReference = await sha256Base64Url(paymentMandate);
  const checkoutReceipt = await testJwt({ iss: issuer, iat: 1_800_000_002, status: "Success", reference: checkoutReference, order_id: "order-1" }, merchant);
  const paymentReceipt = await testJwt({ iss: issuer, iat: 1_800_000_003, status: "Success", reference: paymentReference, payment_id: "pay-1", psp_confirmation_id: "psp-1", network_confirmation_id: "network-1" }, merchant);
  const artifacts: Ap2Artifacts = { checkoutJwt, checkoutMandate, paymentMandate, checkoutReceipt, paymentReceipt };
  const keys = { keys: [merchant, trusted].map((s) => ({ issuer: s.issuer, kid: s.kid, publicJwk: s.publicJwk as Record<string, unknown> })) };
  return { artifacts, keys, merchant };
}

describe("AP2 v0.2 artifact validation", () => {
  it("checks supplied signatures, closed mandate schemas and both receipt references", async () => {
    const { artifacts, keys } = await makePacket();
    const report = await verifyAp2Artifacts(artifacts, keys);
    expect(report.status).toBe("pass");
    expect(report.checks.every((check) => check.status === "pass")).toBe(true);
  });

  it("fails exact Checkout JWT and transaction binding when checkout changes", async () => {
    const { artifacts, keys, merchant } = await makePacket();
    const replacementCheckout = await testJwt({ iss: issuer, iat: 1_800_000_000, checkout: { opaque_to_ap2: true, revised: true } }, merchant);
    const report = await verifyAp2Artifacts({ ...artifacts, checkoutJwt: replacementCheckout }, keys);
    expect(report.status).toBe("fail");
    expect(report.checks.some((check) => check.name === "Checkout JWT and hash binding" && check.status === "fail")).toBe(true);
  });

  it("rejects private and duplicate public keys", async () => {
    const { keys } = await makePacket();
    const encoded = JSON.stringify(keys);
    expect(parsePublicKeySet(encoded).keys).toHaveLength(2);
    expect(parsePublicKeySet(JSON.stringify({ keys: [keys.keys[0].publicJwk] }), issuer).keys).toHaveLength(1);
    expect(() => parsePublicKeySet(JSON.stringify({ keys: [{ ...keys.keys[0], publicJwk: { ...keys.keys[0].publicJwk, d: "private" } }] }))).toThrow(/private/i);
    expect(() => parsePublicKeySet(JSON.stringify({ keys: [keys.keys[0], keys.keys[0]] }))).toThrow(/duplicated/i);
  });

  it("reports missing issuer keys as unsupported instead of treating an unknown key as a bad signature", async () => {
    const { artifacts } = await makePacket();
    const report = await verifyAp2Artifacts(artifacts, { keys: [] });
    expect(report.status).toBe("unsupported");
    expect(report.checks.some((check) => check.name === "Issuer key selection" && check.status === "unsupported")).toBe(true);
  });

  it("enforces official closed mandate required fields and nested shapes", () => {
    expect(validateClosedMandateClaims("mandate.payment.1", { vct: "mandate.payment.1", transaction_id: "x", payee: { id: "m", name: "M" }, payment_amount: { amount: 1, currency: "USD" }, payment_instrument: { id: "i", type: "card" } })).toEqual([]);
    expect(validateClosedMandateClaims("mandate.payment.1", { vct: "mandate.payment.1", transaction_id: "x", payee: { id: "m" }, payment_amount: { amount: 1.2, currency: "USD" }, payment_instrument: { id: "i" } }).length).toBeGreaterThan(0);
  });

  it("accepts the published AP2 v0.2 closed Payment Mandate example claim shape", () => {
    // Field values and structure are taken from the official v0.2.0 Payment Mandate documentation.
    const publishedExample = {
      vct: "mandate.payment.1",
      transaction_id: "NivWhuqfzcvZNapvIEJ2-3tsdQLkiuIcye2g46WVgX8",
      payee: { id: "merchant_1", name: "Demo Merchant", website: "https://demo-merchant.example" },
      payment_amount: { amount: 19900, currency: "USD" },
      payment_instrument: { id: "stub", type: "card", description: "Card ••••4242" },
    };
    expect(validateClosedMandateClaims("mandate.payment.1", publishedExample)).toEqual([]);
  });

  it("checks success and error receipt conditionals from the official schemas", () => {
    expect(validateReceiptClaims({ iss: issuer, iat: 1, reference: "h", status: "Success", order_id: "o" }, true)).toEqual([]);
    expect(validateReceiptClaims({ iss: issuer, iat: 1, reference: "h", status: "Error", error: "declined", error_description: "Declined" }, true)).toEqual([]);
    expect(validateReceiptClaims({ iss: issuer, iat: 1, reference: "h", status: "Success" }, true)).toContain("order_id is required for a successful checkout receipt.");
  });

  it("builds editable AP2 claim JSON without signing or inventing transaction data", () => {
    expect(buildMandateDraft("checkout", { checkout_jwt: "jwt", checkout_hash: "hash" })).toEqual({ vct: "mandate.checkout.1", checkout_jwt: "jwt", checkout_hash: "hash" });
    expect(buildMandateDraft("payment", {})).toEqual({ vct: "mandate.payment.1" });
    expect(() => buildMandateDraft("payment", { payment_amount: "not-json" })).toThrow(/valid JSON/);
    expect(buildReceiptDraft("checkout", { iss: issuer, iat: "10", reference: "hash", status: "Success", order_id: "order" })).toEqual({ iss: issuer, reference: "hash", status: "Success", iat: 10, order_id: "order" });
    expect(buildReceiptDraft("payment", { status: "Error", error: "declined", error_description: "Declined", payment_id: "p" })).toEqual({ status: "Error", payment_id: "p", error: "declined", error_description: "Declined" });
  });
});
