const fs = require("node:fs");
const samlify = require("samlify");
const { SignedXml } = require("xml-crypto");

// Generates the SAML fixtures of the ProtocolDev toolbox.
//
// Requirements (outside the repository):
//
//   npm install samlify xml-crypto
//   openssl req -x509 -newkey rsa:2048 -keyout idp-key.pem -out idp-cert.pem \
//     -days 3650 -nodes -subj "/CN=idp.example.com/O=ProtocolDev Test/C=US"
//
// The script writes the fixtures into the directory given by the first
// argument. The private key never leaves the machine that runs the script.

const OUT = process.argv[2] ?? ".";
const KEY = process.argv[3] ?? "idp-key.pem";
const CERT = process.argv[4] ?? "idp-cert.pem";

const idpCert = fs.readFileSync(CERT, "utf8");
const idpKey = fs.readFileSync(KEY, "utf8");
const certBase64 = idpCert
  .replace(/-----BEGIN CERTIFICATE-----/gu, "")
  .replace(/-----END CERTIFICATE-----/gu, "")
  .replace(/\s+/gu, "");

const idp = samlify.IdentityProvider({
  entityID: "https://idp.example.com/metadata",
  signingCert: idpCert,
  privateKey: idpKey,
  wantAuthnRequestsSigned: false,
  singleSignOnService: [{ Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", Location: "https://idp.example.com/sso" }],
  singleLogoutService: [{ Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", Location: "https://idp.example.com/slo" }]
});

const sp = samlify.ServiceProvider({
  entityID: "https://sp.example.com/metadata",
  assertionConsumerService: [{ Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", Location: "https://sp.example.com/acs" }],
  privateKey: idpKey,
  signingCert: idpCert
});

const DSIG_NS = "http://www.w3.org/2000/09/xmldsig#";
const C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

/** Sign one element of the document with an enveloped signature. */
function signElement(xml, xpath) {
  const signature = new SignedXml({
    privateKey: idpKey,
    signatureAlgorithm: RSA_SHA256,
    canonicalizationAlgorithm: C14N
  });
  signature.addReference({
    xpath,
    transforms: [ENVELOPED, C14N],
    digestAlgorithm: SHA256
  });
  signature.getKeyInfoContent = () =>
    `<X509Data xmlns="${DSIG_NS}"><X509Certificate>${certBase64}</X509Certificate></X509Data>`;
  // The SAML schema requires the signature right after the issuer element.
  signature.computeSignature(xml, {
    location: {
      reference: `${xpath}/*[local-name(.)='Issuer']`,
      action: "after"
    }
  });
  return signature.getSignedXml();
}

/** Remove every ds:Signature element from the document. */
function stripSignatures(xml) {
  return xml.replace(/<(?:\w+:)?Signature(?:\s[^>]*)?>[\s\S]*?<\/(?:\w+:)?Signature>/gu, "");
}

(async () => {
  // A SAML response produced by samlify, with the usual protocol fields.
  const loginResult = await idp.createLoginResponse(
    sp,
    {
      requestId: "ONELOGIN_1234567890",
      audience: "https://sp.example.com/metadata",
      recipient: "https://sp.example.com/acs",
      inResponseTo: "_abc123",
      sessionIndex: "session-42"
    },
    "post",
    "alice@example.com",
    {}
  );
  const base64Response = loginResult.context;
  const responseXml = Buffer.from(base64Response, "base64").toString("utf8");

  // Enrich the assertion with the subject, the authentication statement and
  // the attributes a real identity provider emits.
  const assertionXPath = "/*[local-name(.)='Response']/*[local-name(.)='Assertion']";
  const responseXPath = "/*[local-name(.)='Response']";
  const enriched = stripSignatures(responseXml)
    .replace(
      "<saml:NameID/>",
      '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" NameQualifier="https://idp.example.com/metadata">alice@example.com</saml:NameID>'
    )
    .replace(
      "</saml:Conditions>",
      '</saml:Conditions><saml:AuthnStatement AuthnInstant="2026-12-09T07:15:55.140Z" SessionIndex="session-42" SessionNotOnOrAfter="2026-12-09T07:20:55.140Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.1" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xsi:type="xs:string">alice</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:oid:0.9.2342.19200300.100.1.3" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xsi:type="xs:string">alice@example.com</saml:AttributeValue></saml:Attribute><saml:Attribute Name="urn:oid:2.5.4.42" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue xsi:type="xs:string">Alice Example</saml:AttributeValue></saml:Attribute><saml:Attribute Name="role" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic"><saml:AttributeValue xsi:type="xs:string">engineering</saml:AttributeValue><saml:AttributeValue xsi:type="xs:string">security</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>'
    )
    .replace('InResponseTo=""', 'InResponseTo="_abc123"');

  // Sign the assertion and then the response, like an identity provider that
  // signs both elements.
  const signed = signElement(signElement(enriched, assertionXPath), responseXPath);

  fs.writeFileSync(`${OUT}/response-post.xml`, signed);
  fs.writeFileSync(`${OUT}/response-post.b64`, Buffer.from(signed, "utf8").toString("base64"));
  console.log("response-post.xml:", signed.length, "bytes");

  // The same response without the enveloped signature on the assertion. The
  // response is signed again so that only the missing assertion signature is
  // left to report.
  const withoutAssertionSignature = enriched.replace(
    /<Signature xmlns="http:\/\/www\.w3\.org\/2000\/09\/xmldsig#"[\s\S]*?<\/Signature>/u,
    ""
  );
  const unsigned = signElement(withoutAssertionSignature, responseXPath);
  fs.writeFileSync(`${OUT}/response-unsigned.xml`, unsigned);
  console.log("response-unsigned.xml:", unsigned.length, "bytes");

  // The same response with a signed attribute value changed afterwards.
  const tampered = signed.replace(">engineering</saml:AttributeValue>", ">engineering-but-tampered</saml:AttributeValue>");
  fs.writeFileSync(`${OUT}/response-tampered.xml`, tampered);
  console.log("response-tampered.xml:", tampered.length, "bytes");

  // The same response with an assertion window that ended a year ago. The
  // timestamps are changed before signing so that the signatures stay valid.
  const shift = (value) => {
    const date = new Date(value);
    date.setUTCFullYear(date.getUTCFullYear() - 1);
    return date.toISOString();
  };
  const expiredSource = enriched
    .replace(/NotOnOrAfter="([^"]+)"/gu, (match, value) => `NotOnOrAfter="${shift(value)}"`)
    .replace(/NotBefore="([^"]+)"/gu, (match, value) => `NotBefore="${shift(value)}"`)
    .replace(/SessionNotOnOrAfter="([^"]+)"/gu, (match, value) => `SessionNotOnOrAfter="${shift(value)}"`)
    .replace(/AuthnInstant="([^"]+)"/gu, (match, value) => `AuthnInstant="${shift(value)}"`)
    .replace(/IssueInstant="([^"]+)"/gu, (match, value) => `IssueInstant="${shift(value)}"`);
  const expired = signElement(signElement(expiredSource, assertionXPath), responseXPath);
  fs.writeFileSync(`${OUT}/response-expired.xml`, expired);
  console.log("response-expired.xml:", expired.length, "bytes");

  // An AuthnRequest for the HTTP-Redirect binding.
  const request = await sp.createLoginRequest(idp, "redirect", {
    relayState: "https://sp.example.com/dashboard"
  });
  fs.writeFileSync(`${OUT}/request-redirect.txt`, request.context ?? request.url);
  console.log("request-redirect.txt:", String(request.context ?? request.url).length, "bytes");

  // A LogoutRequest.
  const logout = await sp.createLogoutRequest(idp, "redirect", {
    nameId: "alice@example.com",
    nameIdFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    reason: "urn:oasis:names:tc:SAML:2.0:logout:user"
  });
  fs.writeFileSync(`${OUT}/logout-redirect.txt`, logout.context ?? logout.url);
  console.log("logout-redirect.txt:", String(logout.context ?? logout.url).length, "bytes");
})().catch((error) => {
  console.error("FAILED", error);
  process.exit(1);
});
