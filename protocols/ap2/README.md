# AP2 Artifact Inspector

An in-browser inspector and validator for **real AP2 v0.2.0 artifacts**. The public interface has no prefilled sample, synthetic transaction, generated issuer key, simulated user approval, or payment flow.

**Live:** [ap2.protocoldev.org](https://ap2.protocoldev.org/). This is a scoped browser-only artifact inspector, not an AP2 conformance or certification tool. Review the limits below before relying on a check.

## What it does

- Accepts a merchant-signed Checkout JWT, closed Checkout Mandate SD-JWT, closed Payment Mandate SD-JWT, Checkout Receipt JWT, and Payment Receipt JWT from the user.
- Verifies ES256 signatures against user-supplied public P-256 JWKs selected by exact `iss` and `kid`. It accepts a standard single-issuer JWKS with the issuer URL supplied separately, or a multi-issuer annotated key set. It rejects private JWK material.
- Checks SD-JWT `sha-256` disclosure digests for supported top-level property disclosures, the exact closed mandate `vct` values, required AP2 v0.2 mandate claim shapes, and Checkout JWT bindings.
- Checks AP2 receipt required and conditional fields and verifies `reference` against the supplied compact mandate using SHA-256.
- Reports each check separately as pass, fail, or unsupported, and decodes the supplied JWS/SD-JWT for raw inspection.
- Provides guided field inputs for closed Checkout and Payment Mandate claim JSON and Checkout/Payment Receipt claims, plus editable raw JSON output. This content is unsigned only. A real Trusted Surface must collect user consent and sign a mandate; the merchant/processor must issue receipts.

The Checkout JWT payload is integration-defined by AP2. This tool verifies its signature and exact cryptographic binding; it does not assume a particular merchant checkout object shape or claim to validate UCP/merchant-specific checkout data.

## Explicit limits

This is a scoped verifier, **not an AP2 conformance or certification tool**. AP2 v0.2 is under active standardization. The following are not implemented and never receive a pass result:

- Open mandates, delegation chains, mandate constraints, and autonomous/agent authorization evaluation.
- Nested or array SD-JWT disclosure application. Such artifacts are detected and reported as unsupported.
- Key Binding JWT verification (holder proof-of-possession, `aud`, `nonce`, and `sd_hash`). A present KB-JWT is decoded but reported as unsupported.
- ISO mDoc, CWT/COSE, non-ES256 signatures, non-P-256 public keys, remote JWKS discovery, trust-list decisions, certificate/attestation validation, receipt status polling, merchant/processor APIs, or payment execution.
- Complete JSON Schema draft 2020-12 execution. The validator implements the required/conditional fields and nested object types used by the pinned AP2 v0.2 closed mandate and receipt schemas; it does not enforce unknown-property policy or all JSON Schema annotations.
- Currency registry validation; amount units are integer ISO 4217 minor units per AP2, but the code does not bundle a live currency registry.

A valid signature proves the signed bytes match a supplied key. It does not prove that key belongs to a trusted party or that consent was valid. Inputs remain in the browser tab; no request is sent to an issuer, merchant, processor, or ProtocolDev service.

## Upstream schema and example basis

The supported fields are checked against the AP2 v0.2.0 release schemas:

- [Checkout Mandate schema](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/code/sdk/schemas/ap2/checkout_mandate.json)
- [Payment Mandate schema](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/code/sdk/schemas/ap2/payment_mandate.json)
- [Checkout Receipt schema](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/code/sdk/schemas/ap2/checkout_receipt.json)
- [Payment Receipt schema](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/code/sdk/schemas/ap2/payment_receipt.json)
- [Merchant type](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/code/sdk/schemas/ap2/types/merchant.json), [Amount type](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/code/sdk/schemas/ap2/types/amount.json), [Payment Instrument type](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/code/sdk/schemas/ap2/types/payment_instrument.json)
- [Payment Mandate examples](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/docs/ap2/payment_mandate.md#examples) and [AP2 specification](https://github.com/google-agentic-commerce/AP2/blob/v0.2.0/docs/ap2/specification.md)

Tests cover schema-derived AP2 values and cryptographic bindings. Published SD-JWT examples illustrate nested delegation and holder binding; those advanced paths are deliberately unsupported here and must not be mistaken for verified flows. AP2 is licensed under Apache-2.0; no upstream software or signing keys are redistributed in this workspace.

## Local development

From the repository root:

```bash
npm test --workspace=@protocoldev/ap2
npm run build --workspace=@protocoldev/ap2
npm run dev --workspace=@protocoldev/ap2
npm run deploy --workspace=@protocoldev/ap2
```

The production build is served by the `protocoldev-ap2` Worker on the `ap2.protocoldev.org` custom domain. Use the deployment command below for later releases after CI passes.
