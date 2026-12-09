import {
  AuthorityInfoAccessExtension,
  BasicConstraintsExtension,
  ExtendedKeyUsageExtension,
  KeyUsagesExtension,
  Pkcs10CertificateRequest,
  SubjectAlternativeNameExtension,
  X509Certificate
} from "@peculiar/x509";
import { InspectionError, bytesToHex, errorMessage, finding, type Finding, type InspectionResult } from "./common";

function pemBlocks(raw: string, label: string): string[] {
  const expression = new RegExp(`-----BEGIN ${label}-----[\\s\\S]*?-----END ${label}-----`, "g");
  return raw.match(expression) ?? [];
}

function extensionDetails(certificate: X509Certificate): Record<string, unknown>[] {
  return certificate.extensions.map((extension) => {
    const details: Record<string, unknown> = {
      oid: extension.type,
      critical: extension.critical,
      valueLength: extension.value.byteLength
    };
    try {
      if (extension instanceof SubjectAlternativeNameExtension) {
        details.names = extension.names.items.map((name) => ({ type: name.type, value: name.value }));
      } else if (extension instanceof BasicConstraintsExtension) {
        details.ca = extension.ca;
        details.pathLength = extension.pathLength;
      } else if (extension instanceof KeyUsagesExtension) {
        details.usages = extension.usages;
      } else if (extension instanceof ExtendedKeyUsageExtension) {
        details.usages = extension.usages.map((usage) => typeof usage === "string" ? usage : usage.toString());
      } else if (extension instanceof AuthorityInfoAccessExtension) {
        details.ocsp = extension.ocsp.map((name) => name.value);
        details.caIssuers = extension.caIssuers.map((name) => name.value);
        details.timeStamping = extension.timeStamping.map((name) => name.value);
      }
    } catch (cause) {
      details.decodeError = errorMessage(cause);
    }
    return details;
  });
}

async function inspectCertificate(raw: string): Promise<Record<string, unknown>> {
  const certificate = new X509Certificate(raw);
  const now = Date.now();
  const findings: Finding[] = [];
  if (certificate.notBefore.getTime() > now) findings.push(finding("warning", "Certificate is not yet valid", `notBefore is ${certificate.notBefore.toISOString()}.`));
  if (certificate.notAfter.getTime() < now) findings.push(finding("error", "Certificate is expired", `notAfter is ${certificate.notAfter.toISOString()}.`));
  else if (certificate.notAfter.getTime() - now < 30 * 24 * 60 * 60 * 1_000) findings.push(finding("warning", "Certificate expires soon", `notAfter is ${certificate.notAfter.toISOString()}.`));
  const selfSigned = await certificate.isSelfSigned().catch(() => false);
  if (selfSigned) findings.push(finding("warning", "Certificate is self-signed", "A self-signed leaf certificate is not normally trusted by browsers."));
  const san = certificate.getExtension(SubjectAlternativeNameExtension);
  if (!san) findings.push(finding("warning", "No subjectAltName extension", "Modern hostname validation requires a DNS subject alternative name."));

  const thumbprint = await certificate.getThumbprint("SHA-256").catch(() => undefined);
  const signatureAlgorithm = certificate.signatureAlgorithm as { name?: string; hash?: { name?: string } };
  const publicKeyAlgorithm = certificate.publicKey.algorithm as { name?: string; namedCurve?: string; hash?: { name?: string } };
  return {
    type: "certificate",
    subject: certificate.subject,
    issuer: certificate.issuer,
    serialNumber: certificate.serialNumber,
    notBefore: certificate.notBefore.toISOString(),
    notAfter: certificate.notAfter.toISOString(),
    selfSigned,
    signatureAlgorithm: {
      name: signatureAlgorithm.name,
      hash: signatureAlgorithm.hash?.name
    },
    publicKey: {
      algorithm: publicKeyAlgorithm.name,
      namedCurve: publicKeyAlgorithm.namedCurve,
      hash: publicKeyAlgorithm.hash?.name
    },
    sha256Fingerprint: thumbprint ? bytesToHex(new Uint8Array(thumbprint)).toUpperCase() : undefined,
    subjectAlternativeNames: san?.names.items.map((name) => `${name.type}:${name.value}`),
    extensions: extensionDetails(certificate),
    findings
  };
}

async function inspectCsr(raw: string): Promise<Record<string, unknown>> {
  const request = new Pkcs10CertificateRequest(raw);
  const findings: Finding[] = [];
  const signatureValid = await request.verify().catch((cause) => {
    findings.push(finding("error", "CSR signature could not be verified", errorMessage(cause)));
    return false;
  });
  if (!signatureValid && !findings.some((item) => item.title === "CSR signature could not be verified")) {
    findings.push(finding("error", "CSR signature is invalid", "The PKCS#10 request is not correctly self-signed."));
  }
  const attributes = request.attributes.map((attribute) => ({
    type: attribute.type,
    values: attribute.values.map((value) => bytesToHex(new Uint8Array(value)))
  }));
  const signatureAlgorithm = request.signatureAlgorithm as { name?: string; hash?: { name?: string } };
  const publicKeyAlgorithm = request.publicKey.algorithm as { name?: string; namedCurve?: string };
  return {
    type: "certificate-request",
    subject: request.subject,
    signatureAlgorithm: {
      name: signatureAlgorithm.name,
      hash: signatureAlgorithm.hash?.name
    },
    publicKey: {
      algorithm: publicKeyAlgorithm.name,
      namedCurve: publicKeyAlgorithm.namedCurve
    },
    signatureValid,
    attributes,
    extensions: request.extensions.map((extension) => ({ oid: extension.type, critical: extension.critical, valueLength: extension.value.byteLength })),
    findings
  };
}

export async function inspectX509(raw: string): Promise<InspectionResult> {
  const value = raw.trim();
  if (!value) throw new InspectionError("Paste a PEM or DER certificate, chain, or PKCS#10 certificate request.");
  const findings: Finding[] = [];
  try {
    if (/BEGIN CERTIFICATE REQUEST/.test(value)) {
      const request = await inspectCsr(value);
      findings.push(...(request.findings as Finding[]));
      return {
        summary: { objectType: "PKCS#10 certificate request", subject: request.subject, signatureValid: request.signatureValid },
        findings,
        data: request
      };
    }

    const blocks = pemBlocks(value, "CERTIFICATE");
    const rawItems = blocks.length ? blocks : [value];
    const certificates: Array<Record<string, unknown>> = [];
    for (const item of rawItems) {
      const inspected = await inspectCertificate(item);
      certificates.push(inspected);
      findings.push(...(inspected.findings as Finding[]));
    }

    const chainLinks = certificates.slice(0, -1).map((certificate, index) => {
      const issuer = certificates[index + 1];
      const expected = certificate.issuer;
      const actual = issuer?.subject;
      return { index, expected, actual, issuerMatched: expected === actual };
    });
    for (const link of chainLinks) {
      if (!link.issuerMatched) findings.push(finding("error", "Certificate chain issuer does not match", `Certificate ${link.index} was issued by a different subject than certificate ${link.index + 1}.`, `chain[${link.index}]`));
    }
    if (certificates.length > 1) findings.push(finding("info", "Chain structure inspected", "Issuer/subject links were compared. Trust-store validation and path constraints are not performed."));

    return {
      summary: {
        objectType: certificates.length > 1 ? "certificate chain" : "certificate",
        certificateCount: certificates.length,
        subjects: certificates.map((certificate) => certificate.subject)
      },
      findings,
      data: { certificates, chainLinks }
    };
  } catch (cause) {
    throw new InspectionError(`The certificate could not be parsed: ${errorMessage(cause)}`);
  }
}
