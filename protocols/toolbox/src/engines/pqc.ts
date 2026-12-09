import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem512, ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { base64url } from "@scure/base";
import { InspectionError, bytesToHex, finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

export type PqcAlgorithm = "ml-kem-512" | "ml-kem-768" | "ml-kem-1024" | "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87";
export type PqcOperation = "keygen" | "encapsulate" | "decapsulate" | "sign" | "verify";

const kemAlgorithms = {
  "ml-kem-512": ml_kem512,
  "ml-kem-768": ml_kem768,
  "ml-kem-1024": ml_kem1024
} as const;

const dsaAlgorithms = {
  "ml-dsa-44": ml_dsa44,
  "ml-dsa-65": ml_dsa65,
  "ml-dsa-87": ml_dsa87
} as const;

const algorithmInfo: Record<PqcAlgorithm, { family: "ML-KEM" | "ML-DSA"; security: string; sizes: Record<string, number> }> = {
  "ml-kem-512": { family: "ML-KEM", security: "NIST category 1", sizes: { publicKey: 800, secretKey: 1632, ciphertext: 768, sharedSecret: 32 } },
  "ml-kem-768": { family: "ML-KEM", security: "NIST category 3", sizes: { publicKey: 1184, secretKey: 2400, ciphertext: 1088, sharedSecret: 32 } },
  "ml-kem-1024": { family: "ML-KEM", security: "NIST category 5", sizes: { publicKey: 1568, secretKey: 3168, ciphertext: 1568, sharedSecret: 32 } },
  "ml-dsa-44": { family: "ML-DSA", security: "NIST category 2", sizes: { publicKey: 1312, secretKey: 2560, signature: 2420 } },
  "ml-dsa-65": { family: "ML-DSA", security: "NIST category 3", sizes: { publicKey: 1952, secretKey: 4032, signature: 3309 } },
  "ml-dsa-87": { family: "ML-DSA", security: "NIST category 5", sizes: { publicKey: 2592, secretKey: 4896, signature: 4627 } }
};

function encoded(bytes: Uint8Array): { hex: string; base64url: string } {
  return { hex: bytesToHex(bytes), base64url: base64url.encode(bytes) };
}

function required(value: string, label: string): string {
  if (!value.trim()) throw new InspectionError(`${label} is required for this operation.`);
  return value;
}

function parseKey(value: string, label: string): Uint8Array {
  return parseBinaryInput(required(value, label)).bytes;
}

function parseMessage(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

export function inspectPqc(
  algorithm: PqcAlgorithm,
  operation: PqcOperation,
  values: {
    publicKey?: string;
    secretKey?: string;
    ciphertext?: string;
    message?: string;
    signature?: string;
  }
): InspectionResult {
  const info = algorithmInfo[algorithm];
  if (!info) throw new InspectionError("Choose a supported post-quantum algorithm.");
  try {
    if (algorithm in kemAlgorithms) {
      const kem = kemAlgorithms[algorithm as keyof typeof kemAlgorithms];
      if (operation === "keygen") {
        const keys = kem.keygen();
        return {
          summary: {
            algorithm,
            family: info.family,
            security: info.security,
            publicKeyBytes: keys.publicKey.byteLength,
            secretKeyBytes: keys.secretKey.byteLength,
            publicKey: encoded(keys.publicKey),
            secretKey: encoded(keys.secretKey)
          },
          findings: [finding("ok", "ML-KEM key pair generated", `Generated a ${info.security} ML-KEM key pair locally with a cryptographically secure random seed.`)]
        };
      }
      if (operation === "encapsulate") {
        const publicKey = parseKey(values.publicKey ?? "", "Public key");
        if (publicKey.byteLength !== info.sizes.publicKey) throw new InspectionError(`This algorithm expects a ${info.sizes.publicKey}-byte public key.`);
        const result = kem.encapsulate(publicKey);
        return {
          summary: {
            algorithm,
            family: info.family,
            security: info.security,
            ciphertext: encoded(result.cipherText),
            sharedSecret: encoded(result.sharedSecret)
          },
          findings: [finding("ok", "ML-KEM encapsulation complete", `Generated a ${result.cipherText.byteLength}-byte ciphertext and a ${result.sharedSecret.byteLength}-byte shared secret.`)]
        };
      }
      if (operation === "decapsulate") {
        const secretKey = parseKey(values.secretKey ?? "", "Secret key");
        const ciphertext = parseKey(values.ciphertext ?? "", "Ciphertext");
        if (secretKey.byteLength !== info.sizes.secretKey) throw new InspectionError(`This algorithm expects a ${info.sizes.secretKey}-byte secret key.`);
        if (ciphertext.byteLength !== info.sizes.ciphertext) throw new InspectionError(`This algorithm expects a ${info.sizes.ciphertext}-byte ciphertext.`);
        const sharedSecret = kem.decapsulate(ciphertext, secretKey);
        return {
          summary: { algorithm, family: info.family, security: info.security, sharedSecret: encoded(sharedSecret) },
          findings: [finding("ok", "ML-KEM decapsulation complete", `Recovered a ${sharedSecret.byteLength}-byte shared secret.`)]
        };
      }
      throw new InspectionError("ML-KEM supports key generation, encapsulation, and decapsulation.");
    }

    const dsa = dsaAlgorithms[algorithm as keyof typeof dsaAlgorithms];
    if (operation === "keygen") {
      const keys = dsa.keygen();
      return {
        summary: {
          algorithm,
          family: info.family,
          security: info.security,
          publicKeyBytes: keys.publicKey.byteLength,
          secretKeyBytes: keys.secretKey.byteLength,
          publicKey: encoded(keys.publicKey),
          secretKey: encoded(keys.secretKey)
        },
        findings: [finding("ok", "ML-DSA key pair generated", `Generated a ${info.security} ML-DSA key pair locally with a cryptographically secure random seed.`)]
      };
    }
    if (operation === "sign") {
      const secretKey = parseKey(values.secretKey ?? "", "Secret key");
      if (secretKey.byteLength !== info.sizes.secretKey) throw new InspectionError(`This algorithm expects a ${info.sizes.secretKey}-byte secret key.`);
      const signature = dsa.sign(parseMessage(values.message ?? ""), secretKey);
      return {
        summary: { algorithm, family: info.family, security: info.security, signature: encoded(signature), messageBytes: new TextEncoder().encode(values.message ?? "").byteLength },
        findings: [finding("ok", "ML-DSA signature created", `Signed the message locally; the detached signature is ${signature.byteLength} bytes.`)]
      };
    }
    if (operation === "verify") {
      const publicKey = parseKey(values.publicKey ?? "", "Public key");
      const signature = parseKey(values.signature ?? "", "Signature");
      if (publicKey.byteLength !== info.sizes.publicKey) throw new InspectionError(`This algorithm expects a ${info.sizes.publicKey}-byte public key.`);
      if (signature.byteLength !== info.sizes.signature) throw new InspectionError(`This algorithm expects a ${info.sizes.signature}-byte signature.`);
      const valid = dsa.verify(signature, parseMessage(values.message ?? ""), publicKey);
      return {
        summary: { algorithm, family: info.family, security: info.security, valid, signatureBytes: signature.byteLength },
        findings: [valid ? finding("ok", "ML-DSA signature is valid", "The signature verifies against the message and public key.") : finding("error", "ML-DSA signature is invalid", "The signature does not verify against the message and public key.")]
      };
    }
    throw new InspectionError("ML-DSA supports key generation, signing, and verification.");
  } catch (cause) {
    if (cause instanceof InspectionError) throw cause;
    throw new InspectionError(`PQC operation failed: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
}
