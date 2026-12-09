/**
 * SAML 2.0 message inspector.
 *
 * The engine decodes SAML messages from the HTTP-POST and HTTP-Redirect
 * bindings, summarises the protocol and assertion elements, verifies the
 * XML-DSig signatures with `xml-crypto`, and checks the conditions of
 * RFC 2.0 (clock skew, audience restriction and subject confirmation).
 */

import { DOMParser } from "@xmldom/xmldom";
import {
  C14nCanonicalization,
  C14nCanonicalizationWithComments
} from "xml-crypto/lib/c14n-canonicalization";
import {
  ExclusiveCanonicalization,
  ExclusiveCanonicalizationWithComments
} from "xml-crypto/lib/exclusive-canonicalization";
import { EnvelopedSignature } from "xml-crypto/lib/enveloped-signature";
import { inflateSync } from "fflate";
import { X509Certificate } from "@peculiar/x509";
import { base64 } from "@scure/base";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

const MAX_INPUT = 5 * 1024 * 1024;

const DSIG_NS = "http://www.w3.org/2000/09/xmldsig#";
const SAML_ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAML_PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";

export interface SamlInput {
  /** The SAML message: XML, Base64, a deflated Base64 blob or a query string. */
  message: string;
  /** Expected audience of the assertion, usually the entity ID of the SP. */
  expectedAudience?: string;
  /** Expected issuer, usually the entity ID of the identity provider. */
  expectedIssuer?: string;
  /** Expected recipient, usually the assertion consumer service URL. */
  expectedRecipient?: string;
  /** Expected InResponseTo value of the response. */
  expectedInResponseTo?: string;
  /** Certificate used for the verification, PEM or Base64 DER. */
  certificate?: string;
}

interface SamlSignatureInfo {
  /** Element the signature belongs to, for example `Response` or `Assertion`. */
  target: string;
  referenceUri?: string;
  canonicalizationAlgorithm?: string;
  signatureAlgorithm?: string;
  digestAlgorithm?: string;
  transforms: string[];
  certificate?: string;
  certificateSubject?: string;
  certificateIssuer?: string;
  certificateSerial?: string;
  certificateNotAfter?: string;
  certificateNotBefore?: string;
  valid?: boolean;
  errors: string[];
}

interface SamlAttribute {
  name: string;
  nameFormat?: string;
  friendlyName?: string;
  values: string[];
}

interface SamlAssertionInfo {
  id?: string;
  version?: string;
  issueInstant?: string;
  issuer?: string;
  nameId?: string;
  nameIdFormat?: string;
  nameIdNameQualifier?: string;
  nameIdSpNameQualifier?: string;
  subjectConfirmations: Array<{
    method?: string;
    nameId?: string;
    notOnOrAfter?: string;
    notBefore?: string;
    recipient?: string;
    inResponseTo?: string;
    address?: string;
  }>;
  conditions?: {
    notBefore?: string;
    notOnOrAfter?: string;
    audiences: string[];
    oneTimeUse?: boolean;
    proxyRestriction?: number;
  };
  authnStatements: Array<{
    authnInstant?: string;
    sessionIndex?: string;
    sessionNotOnOrAfter?: string;
    authnContext?: string;
  }>;
  attributes: SamlAttribute[];
  signed: boolean;
}

interface SamlStatusInfo {
  code: string;
  subCodes: string[];
  message?: string;
}

interface SamlMessageInfo {
  binding: string;
  type: string;
  id?: string;
  version?: string;
  issueInstant?: string;
  destination?: string;
  inResponseTo?: string;
  consent?: string;
  issuer?: string;
  status?: SamlStatusInfo;
  assertions: SamlAssertionInfo[];
  signatures: SamlSignatureInfo[];
  querySignature?: {
    algorithm?: string;
    valid?: boolean;
    error?: string;
  };
  relayState?: string;
}

/**
 * Minimal structural view of an XML node. The inspector works with the DOM
 * implementation of `@xmldom/xmldom`, while `xml-crypto` expects the DOM
 * types of the browser, so the nodes are passed through these interfaces.
 */
interface XmlNode {
  nodeType: number;
  nodeName: string;
  documentElement?: XmlNode;
  cloneNode?(deep?: boolean): XmlNode;
  localName?: string;
  textContent?: string | null;
  childNodes: ArrayLike<XmlNode>;
  parentNode?: XmlNode | null;
  getAttribute?(name: string): string | null;
  getElementsByTagNameNS?(namespaceUri: string, localName: string): ArrayLike<XmlNode>;
}

function localName(node: XmlNode): string {
  return node.localName ?? node.nodeName.replace(/^.*:/u, "");
}

function childElements(node: XmlNode): XmlNode[] {
  const result: XmlNode[] = [];
  for (let index = 0; index < node.childNodes.length; index += 1) {
    const child = node.childNodes[index];
    if (child.nodeType === 1) result.push(child);
  }
  return result;
}

function childrenNamed(node: XmlNode, name: string): XmlNode[] {
  return childElements(node).filter((child) => localName(child) === name);
}

function firstNamed(node: XmlNode, name: string): XmlNode | undefined {
  return childrenNamed(node, name)[0];
}

function textOf(node: XmlNode | undefined): string | undefined {
  if (!node) return undefined;
  const text = node.textContent ?? "";
  const trimmed = text.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function attributeOf(node: XmlNode | undefined, name: string): string | undefined {
  if (!node || !node.getAttribute) return undefined;
  const value = node.getAttribute(name);
  return value ? value : undefined;
}

function decodeBase64Text(value: string): string | undefined {
  try {
    const bytes = base64.decode(value.replace(/\s+/gu, ""));
    return new TextDecoder().decode(bytes);
  } catch {
    return undefined;
  }
}

function inflateText(value: string): string | undefined {
  try {
    const bytes = base64.decode(value.replace(/\s+/gu, ""));
    const inflated = inflateSync(bytes);
    return new TextDecoder().decode(inflated);
  } catch {
    return undefined;
  }
}

type QueryParameter = { name: string; value: string };
type QueryParts = QueryParameter[];

function parseQuery(query: string): QueryParts {
  const parameters: QueryParameter[] = [];
  for (const part of query.split("&")) {
    if (!part) continue;
    const equals = part.indexOf("=");
    const name = equals < 0 ? part : part.slice(0, equals);
    const value = equals < 0 ? "" : part.slice(equals + 1);
    parameters.push({ name: decodeURIComponent(name), value: decodeURIComponent(value.replace(/\+/gu, " ")) });
  }
  return parameters;
}

interface DecodedMessage {
  xml: string;
  binding: string;
  query?: QueryParts;
}

/** Detects the binding and decodes the message into its XML representation. */
function decodeMessage(input: string): DecodedMessage {
  const trimmed = input.trim();
  if (!trimmed) throw new InspectionError("Paste a SAML message, a Base64 blob, or a Redirect binding URL.");

  if (trimmed.startsWith("<")) {
    return { xml: trimmed, binding: "raw XML" };
  }

  const queryStart = trimmed.indexOf("?");
  const query = queryStart >= 0 ? trimmed.slice(queryStart + 1) : trimmed;
  if (/SAML(Request|Response)=/u.test(query)) {
    const parameters = parseQuery(query);
    const encoded = parameters.find((parameter) => parameter.name === "SAMLRequest" || parameter.name === "SAMLResponse");
    if (!encoded) throw new InspectionError("The query string does not contain a SAMLRequest or SAMLResponse parameter.");
    const decoded = decodeBase64Text(encoded.value);
    const inflated = decoded && !decoded.trimStart().startsWith("<") ? inflateText(encoded.value) : undefined;
    const xml = inflated ?? decoded;
    if (!xml) throw new InspectionError("The SAML parameter could not be decoded.");
    return { xml, binding: "HTTP-Redirect", query: parameters };
  }

  const decoded = decodeBase64Text(trimmed);
  if (decoded && decoded.trimStart().startsWith("<")) {
    return { xml: decoded, binding: "HTTP-POST" };
  }
  const inflated = inflateText(trimmed);
  if (inflated && inflated.trimStart().startsWith("<")) {
    return { xml: inflated, binding: "HTTP-Redirect" };
  }
  if (decoded) return { xml: decoded, binding: "Base64" };
  throw new InspectionError("The input is neither XML, a Base64 encoded SAML message, nor a deflated SAML message.");
}

function parseCertificate(value: string): X509Certificate | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  try {
    if (trimmed.includes("-----BEGIN")) return new X509Certificate(trimmed);
    const der = base64.decode(trimmed.replace(/\s+/gu, ""));
    return new X509Certificate(new Uint8Array(der));
  } catch {
    return undefined;
  }
}

function toPem(der: Uint8Array): string {
  const body = base64.encode(new Uint8Array(der)).replace(/(.{64})/gu, "$1\n");
  return `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;
}

function describeCertificate(certificate: X509Certificate): Partial<SamlSignatureInfo> {
  return {
    certificateSubject: certificate.subject,
    certificateIssuer: certificate.issuer,
    certificateSerial: certificate.serialNumber,
    certificateNotBefore: certificate.notBefore.toISOString(),
    certificateNotAfter: certificate.notAfter.toISOString()
  };
}

function collectSignatures(document: XmlNode): SamlSignatureInfo[] {
  const signatures: SamlSignatureInfo[] = [];
  const nodes = document.getElementsByTagNameNS?.(DSIG_NS, "Signature") ?? [];
  for (let index = 0; index < nodes.length; index += 1) {
    const node = nodes[index];
    if (!node) continue;
    const parent = node.parentNode;
    const info: SamlSignatureInfo = {
      target: parent ? localName(parent) : "unknown",
      transforms: [],
      errors: []
    };
    const signedInfo = firstNamed(node, "SignedInfo");
    const canonicalization = signedInfo ? firstNamed(signedInfo, "CanonicalizationMethod") : undefined;
    const signatureMethod = signedInfo ? firstNamed(signedInfo, "SignatureMethod") : undefined;
    const reference = signedInfo ? firstNamed(signedInfo, "Reference") : undefined;
    const digestMethod = reference ? firstNamed(reference, "DigestMethod") : undefined;
    const transforms = reference ? firstNamed(reference, "Transforms") : undefined;
    info.canonicalizationAlgorithm = attributeOf(canonicalization, "Algorithm");
    info.signatureAlgorithm = attributeOf(signatureMethod, "Algorithm");
    info.digestAlgorithm = attributeOf(digestMethod, "Algorithm");
    info.referenceUri = attributeOf(reference, "URI");
    if (transforms) {
      info.transforms = childrenNamed(transforms, "Transform")
        .map((transform) => attributeOf(transform, "Algorithm") ?? "unknown");
    }
    const keyInfo = firstNamed(node, "KeyInfo");
    const certificateNode = keyInfo ? firstNamed(keyInfo, "X509Data") : undefined;
    const certificateValue = certificateNode ? textOf(firstNamed(certificateNode, "X509Certificate")) : undefined;
    if (certificateValue) {
      info.certificate = certificateValue;
      const certificate = parseCertificate(certificateValue);
      if (certificate) Object.assign(info, describeCertificate(certificate));
    }
    signatures.push(info);
  }
  return signatures;
}

function parseAssertions(document: XmlNode): SamlAssertionInfo[] {
  const assertions: SamlAssertionInfo[] = [];
  const nodes = document.getElementsByTagNameNS?.(SAML_ASSERTION_NS, "Assertion") ?? [];
  for (let index = 0; index < nodes.length; index += 1) {
    const node = nodes[index];
    if (!node) continue;
    const assertion: SamlAssertionInfo = {
      subjectConfirmations: [],
      authnStatements: [],
      attributes: [],
      signed: false
    };
    assertion.id = attributeOf(node, "ID");
    assertion.version = attributeOf(node, "Version");
    assertion.issueInstant = attributeOf(node, "IssueInstant");
    assertion.issuer = textOf(firstNamed(node, "Issuer"));

    const subject = firstNamed(node, "Subject");
    if (subject) {
      const nameId = firstNamed(subject, "NameID");
      assertion.nameId = textOf(nameId);
      assertion.nameIdFormat = attributeOf(nameId, "Format");
      assertion.nameIdNameQualifier = attributeOf(nameId, "NameQualifier");
      assertion.nameIdSpNameQualifier = attributeOf(nameId, "SPNameQualifier");
      for (const confirmation of childrenNamed(subject, "SubjectConfirmation")) {
        const data = firstNamed(confirmation, "SubjectConfirmationData");
        const confirmationNameId = firstNamed(confirmation, "NameID");
        assertion.subjectConfirmations.push({
          ...(attributeOf(confirmation, "Method") ? { method: attributeOf(confirmation, "Method") } : {}),
          ...(textOf(confirmationNameId) ? { nameId: textOf(confirmationNameId) } : {}),
          ...(attributeOf(data, "NotOnOrAfter") ? { notOnOrAfter: attributeOf(data, "NotOnOrAfter") } : {}),
          ...(attributeOf(data, "NotBefore") ? { notBefore: attributeOf(data, "NotBefore") } : {}),
          ...(attributeOf(data, "Recipient") ? { recipient: attributeOf(data, "Recipient") } : {}),
          ...(attributeOf(data, "InResponseTo") ? { inResponseTo: attributeOf(data, "InResponseTo") } : {}),
          ...(attributeOf(data, "Address") ? { address: attributeOf(data, "Address") } : {})
        });
      }
    }

    const conditions = firstNamed(node, "Conditions");
    if (conditions) {
      const audiences: string[] = [];
      for (const restriction of childrenNamed(conditions, "AudienceRestriction")) {
        for (const audience of childrenNamed(restriction, "Audience")) {
          const value = textOf(audience);
          if (value) audiences.push(value);
        }
      }
      const proxyRestriction = firstNamed(conditions, "ProxyRestriction");
      assertion.conditions = {
        ...(attributeOf(conditions, "NotBefore") ? { notBefore: attributeOf(conditions, "NotBefore") } : {}),
        ...(attributeOf(conditions, "NotOnOrAfter") ? { notOnOrAfter: attributeOf(conditions, "NotOnOrAfter") } : {}),
        audiences,
        ...(firstNamed(conditions, "OneTimeUse") ? { oneTimeUse: true } : {}),
        ...(proxyRestriction && attributeOf(proxyRestriction, "Count")
          ? { proxyRestriction: Number(attributeOf(proxyRestriction, "Count")) }
          : {})
      };
    }

    for (const statement of childrenNamed(node, "AuthnStatement")) {
      const context = firstNamed(statement, "AuthnContext");
      assertion.authnStatements.push({
        ...(attributeOf(statement, "AuthnInstant") ? { authnInstant: attributeOf(statement, "AuthnInstant") } : {}),
        ...(attributeOf(statement, "SessionIndex") ? { sessionIndex: attributeOf(statement, "SessionIndex") } : {}),
        ...(attributeOf(statement, "SessionNotOnOrAfter")
          ? { sessionNotOnOrAfter: attributeOf(statement, "SessionNotOnOrAfter") }
          : {}),
        ...(context ? { authnContext: textOf(firstNamed(context, "AuthnContextClassRef")) } : {})
      });
    }

    for (const statement of childrenNamed(node, "AttributeStatement")) {
      for (const attribute of childrenNamed(statement, "Attribute")) {
        const values = childrenNamed(attribute, "AttributeValue")
          .map((value) => textOf(value))
          .filter((value): value is string => value !== undefined);
        assertion.attributes.push({
          name: attributeOf(attribute, "Name") ?? "unknown",
          ...(attributeOf(attribute, "NameFormat") ? { nameFormat: attributeOf(attribute, "NameFormat") } : {}),
          ...(attributeOf(attribute, "FriendlyName") ? { friendlyName: attributeOf(attribute, "FriendlyName") } : {}),
          values
        });
      }
    }

    assertion.signed = childElements(node).some((child) => localName(child) === "Signature");
    assertions.push(assertion);
  }
  return assertions;
}

function parseStatus(document: XmlNode): SamlStatusInfo | undefined {
  const status = document.getElementsByTagNameNS?.(SAML_PROTOCOL_NS, "Status") ?? [];
  const node = status[0];
  if (!node) return undefined;
  const code = firstNamed(node, "StatusCode");
  const subCodes: string[] = [];
  if (code) {
    for (const nested of childrenNamed(code, "StatusCode")) {
      const value = attributeOf(nested, "Value");
      if (value) subCodes.push(value);
    }
  }
  const message = firstNamed(node, "StatusMessage");
  return {
    code: attributeOf(code, "Value") ?? "unknown",
    subCodes,
    ...(textOf(message) ? { message: textOf(message) } : {})
  };
}

/**
 * Canonicalization algorithms of XML-DSig. The implementations come from
 * `xml-crypto`, the digests and the signatures are verified with WebCrypto so
 * the inspector also works in the browser.
 */
const CANONICALIZATION_ALGORITHMS: Record<string, new () => Canonicalizer> = {
  "http://www.w3.org/2001/10/xml-exc-c14n#": ExclusiveCanonicalization,
  "http://www.w3.org/2001/10/xml-exc-c14n#WithComments": ExclusiveCanonicalizationWithComments,
  "http://www.w3.org/TR/2001/REC-xml-c14n-20010315": C14nCanonicalization,
  "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments": C14nCanonicalizationWithComments
};

const DIGEST_ALGORITHMS: Record<string, string> = {
  "http://www.w3.org/2000/09/xmldsig#sha1": "SHA-1",
  "http://www.w3.org/2001/04/xmlenc#sha256": "SHA-256",
  "http://www.w3.org/2001/04/xmldsig-more#sha384": "SHA-384",
  "http://www.w3.org/2001/04/xmlenc#sha512": "SHA-512"
};

interface Canonicalizer {
  process(node: unknown, options: Record<string, unknown>): string;
}

/** Converts the raw ECDSA signature of XML-DSig into the DER form of WebCrypto. */
function ecdsaRawToDer(raw: Uint8Array): Uint8Array {
  const half = raw.length / 2;
  const encode = (value: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start += 1;
    let trimmed = value.slice(start);
    if (trimmed[0] & 0x80) trimmed = new Uint8Array([0, ...trimmed]);
    return trimmed;
  };
  const r = encode(raw.slice(0, half));
  const s = encode(raw.slice(half));
  const body = new Uint8Array(2 + r.length + s.length);
  body[0] = 0x30;
  body[1] = r.length + s.length + 2;
  body[2] = 0x02;
  body[3] = r.length;
  body.set(r, 4);
  body[4 + r.length] = 0x02;
  body[5 + r.length] = s.length;
  body.set(s, 6 + r.length);
  return body;
}

/** Finds the element that carries the given ID attribute. */
function findById(node: XmlNode, id: string): XmlNode | undefined {
  const elements: XmlNode[] = [];
  const collect = (current: XmlNode) => {
    if (current.nodeType === 1) elements.push(current);
    for (let index = 0; index < current.childNodes.length; index += 1) collect(current.childNodes[index]);
  };
  collect(node);
  for (const element of elements) {
    for (const attribute of ["ID", "Id", "id"]) {
      if (element.getAttribute?.(attribute) === id) return element;
    }
  }
  return undefined;
}

function canonicalize(node: XmlNode, algorithm: string): string | undefined {
  const Canonicalization = CANONICALIZATION_ALGORITHMS[algorithm];
  if (!Canonicalization) return undefined;
  const canonicalizer = new Canonicalization();
  return canonicalizer.process(node as unknown as Element, { ignoreComments: false });
}

async function digest(data: string, algorithm: string): Promise<string | undefined> {
  const hash = DIGEST_ALGORITHMS[algorithm];
  if (!hash) return undefined;
  const bytes = new TextEncoder().encode(data);
  const digestBuffer = await crypto.subtle.digest(hash, bytes as unknown as BufferSource);
  let binary = "";
  for (const byte of new Uint8Array(digestBuffer)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Verifies an XML-DSig signature with WebCrypto. */
async function verifyXmlSignature(
  document: XmlNode,
  signatureIndex: number,
  signatureNode: XmlNode,
  certificate?: string
): Promise<{ valid: boolean; errors: string[] }> {
  const errors: string[] = [];
  const signedInfo = firstNamed(signatureNode, "SignedInfo");
  if (!signedInfo) return { valid: false, errors: ["The signature has no SignedInfo element."] };
  const canonicalizationMethod = firstNamed(signedInfo, "CanonicalizationMethod");
  const canonicalizationAlgorithm = attributeOf(canonicalizationMethod, "Algorithm") ?? "http://www.w3.org/2001/10/xml-exc-c14n#";
  const signatureMethod = firstNamed(signedInfo, "SignatureMethod");
  const signatureAlgorithm = attributeOf(signatureMethod, "Algorithm") ?? "";
  const signatureValue = textOf(firstNamed(signatureNode, "SignatureValue"));
  if (!signatureValue) return { valid: false, errors: ["The signature has no SignatureValue element."] };

  // The digests of the references are checked against a copy of the document
  // in which the signature itself was removed.
  const copy = document.cloneNode?.(true) as XmlNode;
  const copiedSignatures = copy.getElementsByTagNameNS?.(DSIG_NS, "Signature") ?? [];
  const copiedSignature = copiedSignatures[signatureIndex];
  if (copiedSignature) {
    new EnvelopedSignature().process(copy as unknown as Node, { signatureNode: copiedSignature as unknown as Node });
  }

  for (const reference of childrenNamed(signedInfo, "Reference")) {
    const uri = attributeOf(reference, "URI") ?? "";
    const digestMethod = firstNamed(reference, "DigestMethod");
    const digestAlgorithm = attributeOf(digestMethod, "Algorithm") ?? "";
    const expectedDigest = textOf(firstNamed(reference, "DigestValue"));
    if (!expectedDigest) {
      errors.push("A reference of the signature has no digest value.");
      continue;
    }
    const transformsElement = firstNamed(reference, "Transforms");
    const transforms = transformsElement
      ? childrenNamed(transformsElement, "Transform").map((transform) => attributeOf(transform, "Algorithm") ?? "")
      : [];
    const unsupported = transforms.find(
      (transform) =>
        transform !== "http://www.w3.org/2000/09/xmldsig#enveloped-signature" &&
        !CANONICALIZATION_ALGORITHMS[transform]
    );
    if (unsupported) {
      errors.push(`The transform ${unsupported} is not supported.`);
      continue;
    }
    const target = uri.startsWith("#") ? findById(copy, uri.slice(1)) : copy.documentElement;
    if (!target) {
      errors.push(`The reference ${uri || "(empty)"} could not be resolved.`);
      continue;
    }
    const c14nTransform = transforms.find((transform) => CANONICALIZATION_ALGORITHMS[transform]);
    const canonical = canonicalize(target, c14nTransform ?? canonicalizationAlgorithm);
    if (canonical === undefined) {
      errors.push(`The canonicalization algorithm ${c14nTransform ?? canonicalizationAlgorithm} is not supported.`);
      continue;
    }
    const computed = await digest(canonical, digestAlgorithm);
    if (computed === undefined) {
      errors.push(`The digest algorithm ${digestAlgorithm} is not supported.`);
      continue;
    }
    if (computed !== expectedDigest.replace(/\s+/gu, "")) {
      errors.push(`The digest of the reference ${uri || "(empty)"} does not match the signed content.`);
    }
  }
  if (errors.length > 0) return { valid: false, errors };

  // The signature covers the canonicalized SignedInfo element.
  const canonicalSignedInfo = canonicalize(signedInfo, canonicalizationAlgorithm);
  if (canonicalSignedInfo === undefined) {
    return { valid: false, errors: [`The canonicalization algorithm ${canonicalizationAlgorithm} is not supported.`] };
  }

  // The certificate of the KeyInfo is used unless the caller supplied one.
  let publicCert = certificate;
  if (!publicCert) {
    const keyInfo = firstNamed(signatureNode, "KeyInfo");
    const x509Data = keyInfo ? firstNamed(keyInfo, "X509Data") : undefined;
    const certificateValue = x509Data ? textOf(firstNamed(x509Data, "X509Certificate")) : undefined;
    const parsed = certificateValue ? parseCertificate(certificateValue) : undefined;
    if (parsed) publicCert = toPem(new Uint8Array(parsed.rawData));
  }
  const parsedCertificate = publicCert ? parseCertificate(publicCert) : undefined;
  if (!parsedCertificate) {
    return { valid: false, errors: ["The signature has no usable certificate in its KeyInfo element."] };
  }

  const signatureBytes = base64.decode(signatureValue.replace(/\s+/gu, ""));
  const data = new TextEncoder().encode(canonicalSignedInfo);
  const algorithm = signatureAlgorithm.toLowerCase();
  // WebCrypto imports the public key of the certificate in its
  // SubjectPublicKeyInfo form.
  const publicKeyData = new Uint8Array(parsedCertificate.publicKey.rawData);
  try {
    if (algorithm.includes("rsa-sha256") || algorithm.includes("rsa-sha1") || algorithm.includes("rsa-sha384") || algorithm.includes("rsa-sha512")) {
      const hash = algorithm.includes("sha1") ? "SHA-1" : algorithm.includes("sha384") ? "SHA-384" : algorithm.includes("sha512") ? "SHA-512" : "SHA-256";
      const key = await crypto.subtle.importKey(
        "spki",
        publicKeyData as unknown as BufferSource,
        { name: "RSASSA-PKCS1-v1_5", hash },
        false,
        ["verify"]
      );
      const valid = await crypto.subtle.verify(
        { name: "RSASSA-PKCS1-v1_5" },
        key,
        signatureBytes as unknown as BufferSource,
        data as unknown as BufferSource
      );
      return valid ? { valid: true, errors: [] } : { valid: false, errors: ["The signature does not match the signed content."] };
    }
    if (algorithm.includes("ecdsa-sha")) {
      const hash = algorithm.includes("sha384") ? "SHA-384" : algorithm.includes("sha512") ? "SHA-512" : "SHA-256";
      const namedCurve = (parsedCertificate.publicKey.algorithm as { namedCurve?: string }).namedCurve ?? "P-256";
      const key = await crypto.subtle.importKey(
        "spki",
        publicKeyData as unknown as BufferSource,
        { name: "ECDSA", namedCurve, hash },
        false,
        ["verify"]
      );
      const valid = await crypto.subtle.verify(
        { name: "ECDSA", hash },
        key,
        ecdsaRawToDer(signatureBytes) as unknown as BufferSource,
        data as unknown as BufferSource
      );
      return valid ? { valid: true, errors: [] } : { valid: false, errors: ["The signature does not match the signed content."] };
    }
    return {
      valid: false,
      errors: [`The signature algorithm ${signatureAlgorithm || "(unknown)"} is not supported by the browser.`]
    };
  } catch (error) {
    return {
      valid: false,
      errors: [error instanceof Error ? error.message : "The signature could not be verified."]
    };
  }
}

/** Verifies the query string signature of the HTTP-Redirect binding. */
async function verifyQuerySignature(
  query: QueryParts,
  certificate?: string
): Promise<{ algorithm?: string; valid?: boolean; error?: string }> {
  const signature = query.find((parameter) => parameter.name === "Signature");
  if (!signature) return {};
  const algorithm = query.find((parameter) => parameter.name === "SigAlg")?.value;
  const order = ["SAMLRequest", "SAMLResponse", "RelayState", "SigAlg"];
  const signedText = order
    .map((name) => {
      const parameter = query.find((candidate) => candidate.name === name);
      return parameter ? `${name}=${encodeQueryValue(parameter.value)}` : undefined;
    })
    .filter((part): part is string => part !== undefined)
    .join("&");
  if (!certificate) return { ...(algorithm ? { algorithm } : {}) };
  const certificateValue = parseCertificate(certificate);
  if (!certificateValue) return { ...(algorithm ? { algorithm } : {}), error: "The certificate could not be parsed." };
  const algorithmName = (algorithm ?? "").split("#").pop()?.toLowerCase() ?? "";
  const hash = algorithmName.includes("sha512")
    ? "SHA-512"
    : algorithmName.includes("sha384")
      ? "SHA-384"
      : algorithmName.includes("sha256")
        ? "SHA-256"
        : algorithmName.includes("sha1")
          ? "SHA-1"
          : undefined;
  if (!hash) return { ...(algorithm ? { algorithm } : {}), error: `The signature algorithm ${algorithm} is not supported.` };
  try {
    const key = await crypto.subtle.importKey(
      "spki",
      new Uint8Array(certificateValue.rawData) as unknown as BufferSource,
      { name: "RSASSA-PKCS1-v1_5", hash },
      false,
      ["verify"]
    );
    const signatureBytes = base64.decode(signature.value.replace(/\s+/gu, ""));
    const valid = await crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      key,
      signatureBytes as unknown as BufferSource,
      new TextEncoder().encode(signedText) as unknown as BufferSource
    );
    return { ...(algorithm ? { algorithm } : {}), valid, ...(valid ? {} : { error: "The query signature does not match the request." }) };
  } catch (error) {
    return {
      ...(algorithm ? { algorithm } : {}),
      valid: false,
      error: error instanceof Error ? error.message : "The query signature could not be verified."
    };
  }
}

/** Re-encodes a query parameter value the way SAML implementations do. */
function encodeQueryValue(value: string): string {
  return encodeURIComponent(value).replace(/%20/gu, "%20").replace(/[!'()*]/gu, (character) =>
    `%${character.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

/** Seconds between two points in time, positive when `to` is later. */
function secondsBetween(from: string, to: Date): number | undefined {
  const start = Date.parse(from);
  if (Number.isNaN(start)) return undefined;
  return Math.round((to.getTime() - start) / 1000);
}

/** Seconds since the given moment, positive when the moment is in the past. */
function secondsSince(moment: string, now: Date): number | undefined {
  return secondsBetween(moment, now);
}

export async function inspectSaml(input: SamlInput): Promise<InspectionResult> {
  const raw = input.message ?? "";
  if (!raw.trim()) throw new InspectionError("Paste a SAML message, a Base64 blob, or a Redirect binding URL.");
  if (raw.length > MAX_INPUT) throw new InspectionError("Input is larger than the 5 MiB safety limit.");

  const decoded = decodeMessage(raw);
  const parser = new DOMParser({
    errorHandler: () => {
      /* parsing errors are reported through the findings */
    }
  });
  let document: XmlNode;
  try {
    document = parser.parseFromString(decoded.xml, "text/xml") as unknown as XmlNode;
  } catch (error) {
    throw new InspectionError(
      `The message could not be parsed as XML: ${error instanceof Error ? error.message : "unknown error"}`
    );
  }
  const root = document.documentElement;
  if (!root || localName(root) === "parsererror") {
    throw new InspectionError("The message is not valid XML.");
  }

  const signatures = collectSignatures(document);
  const assertions = parseAssertions(document);
  const status = parseStatus(document);

  const message: SamlMessageInfo = {
    binding: decoded.binding,
    type: localName(root),
    ...(attributeOf(root, "ID") ? { id: attributeOf(root, "ID") } : {}),
    ...(attributeOf(root, "Version") ? { version: attributeOf(root, "Version") } : {}),
    ...(attributeOf(root, "IssueInstant") ? { issueInstant: attributeOf(root, "IssueInstant") } : {}),
    ...(attributeOf(root, "Destination") ? { destination: attributeOf(root, "Destination") } : {}),
    ...(attributeOf(root, "InResponseTo") ? { inResponseTo: attributeOf(root, "InResponseTo") } : {}),
    ...(attributeOf(root, "Consent") ? { consent: attributeOf(root, "Consent") } : {}),
    ...(textOf(firstNamed(root, "Issuer")) ? { issuer: textOf(firstNamed(root, "Issuer")) } : {}),
    ...(status ? { status } : {}),
    assertions,
    signatures
  };

  // The issuer of a response is a direct child, an assertion carries its own.
  if (!message.issuer && assertions[0]?.issuer) message.issuer = assertions[0].issuer;

  const findings: Finding[] = [];
  const certificate = input.certificate?.trim();

  // Verify every XML-DSig signature of the document.
  const signatureNodes = document.getElementsByTagNameNS?.(DSIG_NS, "Signature") ?? [];
  for (let index = 0; index < signatureNodes.length; index += 1) {
    const node = signatureNodes[index];
    if (!node) continue;
    const info = signatures[index];
    if (!info) continue;
    const result = await verifyXmlSignature(document, index, node, certificate);
    info.valid = result.valid;
    info.errors = result.errors;
    if (result.valid) {
      findings.push(
        finding("info", `The signature of the ${info.target} is valid`, "The XML-DSig signature verifies with the certificate in the KeyInfo.", "signatures")
      );
    } else {
      findings.push(
        finding(
          "warning",
          `The signature of the ${info.target} is not valid`,
          result.errors.join("; ") || "The XML-DSig signature does not verify.",
          "signatures"
        )
      );
    }
  }

  if (decoded.query) {
    const relayState = decoded.query.find((parameter) => parameter.name === "RelayState")?.value;
    if (relayState) message.relayState = relayState;
    const querySignature = await verifyQuerySignature(decoded.query, certificate);
    if (Object.keys(querySignature).length > 0) message.querySignature = querySignature;
    if (querySignature.valid === true) {
      findings.push(
        finding("info", "The query signature is valid", "The HTTP-Redirect binding signature verifies with the supplied certificate.", "signatures")
      );
    }
    if (querySignature.valid === false) {
      findings.push(
        finding(
          "warning",
          "The query signature is not valid",
          querySignature.error ?? "The HTTP-Redirect binding signature does not verify.",
          "signatures"
        )
      );
    }
  }

  const now = new Date();
  for (const assertion of assertions) {
    const conditions = assertion.conditions;
    if (conditions?.notBefore) {
      const skew = secondsBetween(conditions.notBefore, now);
      if (skew !== undefined && skew < 0) {
        findings.push(
          finding(
            "warning",
            "The assertion is not valid yet",
            `The assertion becomes valid at ${conditions.notBefore}, which is ${Math.abs(skew)} seconds in the future.`,
            "assertions"
          )
        );
      }
    }
    if (conditions?.notBefore && conditions?.notOnOrAfter) {
      const window = secondsBetween(conditions.notBefore, new Date(conditions.notOnOrAfter));
      if (window !== undefined && window <= 300) {
        findings.push(
          finding(
            "info",
            "The assertion has a short validity window",
            `The assertion is only valid for ${window} seconds, which is shorter than the usual five minutes.`,
            "assertions"
          )
        );
      }
    }
    if (conditions?.notOnOrAfter) {
      const elapsed = secondsSince(conditions.notOnOrAfter, now);
      if (elapsed !== undefined && elapsed > 0) {
        findings.push(
          finding(
            "warning",
            "The assertion has expired",
            `The assertion expired at ${conditions.notOnOrAfter}, ${elapsed} seconds ago.`,
            "assertions"
          )
        );
      }
    }
    if (conditions && !conditions.notBefore && !conditions.notOnOrAfter) {
      findings.push(
        finding("warning", "The assertion has no time conditions", "The Conditions element does not limit the validity window.", "assertions")
      );
    }
    if (conditions && conditions.audiences.length === 0) {
      findings.push(
        finding("warning", "The assertion has no audience restriction", "The Conditions element does not name an audience.", "assertions")
      );
    }
    if (input.expectedAudience && conditions) {
      const match = conditions.audiences.some((audience) => audience === input.expectedAudience);
      if (!match) {
        findings.push(
          finding(
            "warning",
            "The audience does not match",
            `The assertion is restricted to ${conditions.audiences.join(", ") || "no audience"} but ${input.expectedAudience} was expected.`,
            "assertions"
          )
        );
      }
    }
    for (const confirmation of assertion.subjectConfirmations) {
      if (confirmation.notOnOrAfter) {
        const elapsed = secondsSince(confirmation.notOnOrAfter, now);
        if (elapsed !== undefined && elapsed > 0) {
          findings.push(
            finding(
              "warning",
              "The subject confirmation expired",
              `The subject confirmation expired at ${confirmation.notOnOrAfter}, ${elapsed} seconds ago.`,
              "assertions"
            )
          );
        }
      }
      if (input.expectedRecipient && confirmation.recipient && confirmation.recipient !== input.expectedRecipient) {
        findings.push(
          finding(
            "warning",
            "The recipient does not match",
            `The subject confirmation is addressed to ${confirmation.recipient} but ${input.expectedRecipient} was expected.`,
            "assertions"
          )
        );
      }
      if (input.expectedInResponseTo && confirmation.inResponseTo && confirmation.inResponseTo !== input.expectedInResponseTo) {
        findings.push(
          finding(
            "warning",
            "The InResponseTo value does not match",
            `The subject confirmation refers to ${confirmation.inResponseTo} but ${input.expectedInResponseTo} was expected.`,
            "assertions"
          )
        );
      }
    }
    if (!assertion.signed && assertions.length > 0) {
      findings.push(
        finding(
          "warning",
          "The assertion is not signed",
          "Only the response carries a signature, so the assertion could be replaced by an intermediary.",
          "assertions"
        )
      );
    }
  }

  if (input.expectedIssuer && message.issuer && message.issuer !== input.expectedIssuer) {
    findings.push(
      finding(
        "warning",
        "The issuer does not match",
        `The message was issued by ${message.issuer} but ${input.expectedIssuer} was expected.`,
        "message"
      )
    );
  }
  if (status && status.code !== "urn:oasis:names:tc:SAML:2.0:status:Success") {
    findings.push(
      finding(
        "warning",
        "The SAML status is not Success",
        [status.code, ...status.subCodes].join(" "),
        "message"
      )
    );
  }
  if (message.inResponseTo === "") {
    findings.push(
      finding("info", "The message is unsolicited", "The InResponseTo attribute is empty, so the message was not triggered by a request.", "message")
    );
  }

  return {
    summary: {
      binding: message.binding,
      type: message.type,
      issuer: message.issuer,
      status: status?.code,
      assertions: assertions.length,
      signatures: signatures.length,
      signaturesValid: signatures.filter((signature) => signature.valid === true).length,
      nameId: assertions[0]?.nameId,
      audience: assertions[0]?.conditions?.audiences[0]
    },
    findings,
    data: message
  };
}
