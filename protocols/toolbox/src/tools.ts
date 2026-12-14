import type { InspectionResult } from "./engines/common";
import type { BinaryJsonFormat } from "./engines/binary-json";
import type { TokenExchangeInput } from "./engines/token-exchange";
import type { McpEndpointResult } from "./engines/mcp";
import type { KerberosInputMode } from "./engines/kerberos";
import type { SshInputMode } from "./engines/ssh";
import type { PqcAlgorithm, PqcOperation } from "./engines/pqc";

export type FieldKind = "text" | "textarea" | "select" | "number" | "file";

export interface ToolField {
  name: string;
  label: string;
  kind: FieldKind;
  defaultValue?: string;
  placeholder?: string;
  hint?: string;
  rows?: number;
  options?: Array<{ value: string; label: string }>;
  /**
   * The field is only shown when the field `field` holds one of the values.
   * The tools that have several modes use it to keep the input short.
   */
  visibleWhen?: { field: string; equals: string[] };
}

export interface ToolDefinition {
  id: string;
  label: string;
  shortLabel: string;
  description: string;
  spec: { label: string; url: string };
  fields: ToolField[];
  run: (values: Record<string, string>) => InspectionResult | Promise<InspectionResult>;
}

function resultFromEndpoint(endpoint: McpEndpointResult): InspectionResult {
  const findings = endpoint.tools.length
    ? []
    : [{ severity: "info" as const, title: "Server returned no tools", detail: "The endpoint responded successfully but advertised an empty tool list." }];
  return {
    summary: {
      endpoint: endpoint.endpoint,
      server: endpoint.server,
      capabilities: endpoint.capabilities,
      instructions: endpoint.instructions,
      toolCount: endpoint.tools.length,
      requestHeaderNames: endpoint.requestHeaders
    },
    findings,
    data: endpoint.tools
  };
}

export const tools: ToolDefinition[] = [
  {
    id: "mcp",
    label: "MCP schema & endpoint linter",
    shortLabel: "MCP",
    description: "Lint MCP tool definitions and their JSON Schemas, or connect to an explicit Streamable HTTP endpoint and inspect the advertised tools.",
    spec: { label: "MCP specification", url: "https://modelcontextprotocol.io/specification/2025-06-18" },
    fields: [
      { name: "endpoint", label: "Streamable HTTP endpoint (optional)", kind: "text", placeholder: "https://mcp.example/mcp", hint: "Leave blank to lint the pasted definitions. Remote requests are sent only when you select Inspect endpoint." },
      { name: "headers", label: "Request headers JSON (optional)", kind: "textarea", rows: 4, placeholder: "{\n  \"Authorization\": \"Bearer …\"\n}", hint: "Header values are used for this request only and are never stored." },
      { name: "definitions", label: "Tool definitions JSON", kind: "textarea", rows: 16, defaultValue: "{\n  \"tools\": [\n    {\n      \"name\": \"search_docs\",\n      \"description\": \"Search the documentation.\",\n      \"inputSchema\": {\n        \"type\": \"object\",\n        \"properties\": {\n          \"query\": { \"type\": \"string\", \"description\": \"Search terms\" }\n        },\n        \"required\": [\"query\"],\n        \"additionalProperties\": false\n      }\n    }\n  ]\n}" }
    ],
    async run(values) {
      const engine = await import("./engines/mcp");
      if (values.endpoint.trim()) return resultFromEndpoint(await engine.listMcpTools(values.endpoint, values.headers));
      return engine.lintMcpTools(values.definitions);
    }
  },
  {
    id: "mcp-wire",
    label: "MCP JSON-RPC & SSE frames",
    shortLabel: "MCP frames",
    description: "Inspect MCP JSON-RPC requests, responses, notifications, and Server-Sent Events frames.",
    spec: { label: "MCP transports", url: "https://modelcontextprotocol.io/specification/2025-06-18/basic/transports" },
    fields: [
      { name: "format", label: "Frame format", kind: "select", defaultValue: "jsonrpc", options: [{ value: "jsonrpc", label: "JSON-RPC 2.0" }, { value: "sse", label: "Server-Sent Events" }] },
      { name: "input", label: "Frames", kind: "textarea", rows: 18, defaultValue: "{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"method\": \"tools/call\",\n  \"params\": {\n    \"name\": \"search_docs\",\n    \"arguments\": { \"query\": \"token exchange\" }\n  }\n}" }
    ],
    async run(values) {
      const engine = await import("./engines/mcp");
      return values.format === "sse" ? engine.inspectMcpSse(values.input) : engine.inspectMcpJsonRpc(values.input);
    }
  },
  {
    id: "llm-stream",
    label: "LLM stream & tool-call analyzer",
    shortLabel: "LLM streams",
    description: "Parse OpenAI, Anthropic, SSE, and NDJSON streams; inspect malformed JSON, timing markers, usage, and accumulated tool calls.",
    spec: { label: "Server-sent events", url: "https://html.spec.whatwg.org/multipage/server-sent-events.html" },
    fields: [
      { name: "format", label: "Stream format", kind: "select", defaultValue: "auto", options: [{ value: "auto", label: "Detect automatically" }, { value: "sse", label: "Server-Sent Events" }, { value: "ndjson", label: "NDJSON" }] },
      { name: "input", label: "Raw stream", kind: "textarea", rows: 20, defaultValue: "data: {\"timestamp\":1735689600000,\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\ndata: {\"timestamp\":1735689600120,\"choices\":[{\"delta\":{\"content\":\" world\"}}]}\n\ndata: {\"timestamp\":1735689600200,\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":2}}\n\n" }
    ],
    async run(values) {
      const engine = await import("./engines/stream");
      return engine.analyzeLlmStream(values.input, values.format as "auto" | "sse" | "ndjson");
    }
  },
  {
    id: "protobuf",
    label: "Protobuf wire & schema inspector",
    shortLabel: "Protobuf",
    description: "Decode raw protobuf fields and varints, or apply an inline .proto schema to resolve field names and types.",
    spec: { label: "Protocol Buffers", url: "https://protobuf.dev/programming-guides/encoding/" },
    fields: [
      { name: "bytes", label: "Payload (hex or Base64)", kind: "textarea", rows: 7, defaultValue: "0a036162631803" },
      { name: "proto", label: ".proto schema (optional)", kind: "textarea", rows: 13, defaultValue: 'syntax = "proto3";\nmessage Example {\n  string name = 1;\n  uint32 count = 3;\n}' },
      { name: "messageType", label: "Message type", kind: "text", defaultValue: "Example", placeholder: "package.Message" }
    ],
    async run(values) {
      const engine = await import("./engines/protobuf");
      if (values.proto.trim()) return engine.inspectProtobufWithSchema(values.bytes, values.proto, values.messageType);
      return engine.inspectRawProtobuf(values.bytes);
    }
  },
  {
    id: "ctap2",
    label: "CTAP2 CBOR inspector",
    shortLabel: "CTAP2",
    description: "Decode CTAP2 commands, integer-keyed parameters, COSE keys, and status errors without uploading the payload.",
    spec: { label: "CTAP2", url: "https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html" },
    fields: [
      { name: "input", label: "CTAP2 bytes or CBOR map (hex or Base64)", kind: "textarea", rows: 12, placeholder: "01a501020304" }
    ],
    async run(values) {
      const engine = await import("./engines/cbor");
      return engine.inspectCtap2(values.input);
    }
  },
  {
    id: "x509",
    label: "X.509 & PKCS#10 inspector",
    shortLabel: "X.509",
    description: "Inspect certificates, certificate chains, and PKCS#10 requests, including SANs, validity, algorithms, fingerprints, and extensions.",
    spec: { label: "RFC 5280", url: "https://www.rfc-editor.org/rfc/rfc5280" },
    fields: [
      { name: "input", label: "PEM or DER certificate / CSR", kind: "textarea", rows: 18, placeholder: "-----BEGIN CERTIFICATE-----" }
    ],
    async run(values) {
      const engine = await import("./engines/x509");
      return engine.inspectX509(values.input);
    }
  },
  {
    id: "csp",
    label: "CSP & browser policy evaluator",
    shortLabel: "CSP",
    description: "Evaluate Content Security Policy, Permissions-Policy, and Trusted Types together using Google's CSP evaluator.",
    spec: { label: "CSP Level 3", url: "https://www.w3.org/TR/CSP3/" },
    fields: [
      { name: "csp", label: "Content-Security-Policy", kind: "textarea", rows: 9, defaultValue: "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'" },
      { name: "permissions", label: "Permissions-Policy (optional)", kind: "textarea", rows: 6, placeholder: "camera=(), microphone=(self)" },
      { name: "trustedTypes", label: "Trusted Types policy (optional)", kind: "textarea", rows: 5, placeholder: "require-trusted-types-for 'script'; trusted-types my-policy" }
    ],
    async run(values) {
      const engine = await import("./engines/csp");
      return engine.inspectWebPolicies(values.csp, values.permissions, values.trustedTypes);
    }
  },
  {
    id: "cron",
    label: "Cron & DST schedule simulator",
    shortLabel: "Cron",
    description: "Expand cron expressions in two IANA time zones and identify daylight-saving shifts or repeated wall-clock times.",
    spec: { label: "Cron syntax", url: "https://helpmanual.io/man8/cron/" },
    fields: [
      { name: "expression", label: "Cron expression", kind: "text", defaultValue: "0 2 * * *", hint: "Five fields are standard; six fields may include seconds." },
      { name: "primaryZone", label: "Primary time zone", kind: "text", defaultValue: "America/New_York" },
      { name: "comparisonZone", label: "Comparison time zone", kind: "text", defaultValue: "Europe/London" },
      { name: "from", label: "Start from (ISO)", kind: "text", defaultValue: "2026-03-01T00:00:00Z" },
      { name: "count", label: "Occurrences", kind: "number", defaultValue: "12" }
    ],
    async run(values) {
      const engine = await import("./engines/cron");
      return engine.inspectCronSchedule(values.expression, values.primaryZone, values.comparisonZone, values.from, Number(values.count));
    }
  },
  {
    id: "binary-json",
    label: "Binary JSON-family inspector",
    shortLabel: "Binary JSON",
    description: "Detect and decode MessagePack, BSON, and CBOR, with a normalized JSON view. Select a format when auto-detection is ambiguous.",
    spec: { label: "Binary JSON formats", url: "https://protobuf.dev/programming-guides/encoding/" },
    fields: [
      { name: "format", label: "Expected format", kind: "select", defaultValue: "auto", options: [{ value: "auto", label: "Detect automatically" }, { value: "cbor", label: "CBOR" }, { value: "msgpack", label: "MessagePack" }, { value: "bson", label: "BSON" }] },
      { name: "input", label: "Binary payload (hex or Base64)", kind: "textarea", rows: 12 }
    ],
    async run(values) {
      const engine = await import("./engines/binary-json");
      return engine.inspectBinaryJson(values.input, values.format as BinaryJsonFormat);
    }
  },
  {
    id: "token-exchange",
    label: "OAuth token exchange builder",
    shortLabel: "Token exchange",
    description: "Build an RFC 8693 token-exchange request and inspect the subject, actor, and nested act delegation chain.",
    spec: { label: "RFC 8693", url: "https://www.rfc-editor.org/rfc/rfc8693" },
    fields: [
      { name: "subjectToken", label: "Subject token", kind: "textarea", rows: 7, placeholder: "eyJ…" },
      { name: "subjectTokenType", label: "Subject token type", kind: "text", defaultValue: "urn:ietf:params:oauth:token-type:access_token" },
      { name: "actorToken", label: "Actor token (optional)", kind: "textarea", rows: 6, placeholder: "eyJ…" },
      { name: "actorTokenType", label: "Actor token type", kind: "text", defaultValue: "urn:ietf:params:oauth:token-type:access_token" },
      { name: "requestedTokenType", label: "Requested token type", kind: "text", defaultValue: "urn:ietf:params:oauth:token-type:access_token" },
      { name: "audience", label: "Audience (optional)", kind: "text" },
      { name: "scopes", label: "Scopes (optional)", kind: "text" },
      { name: "resource", label: "Resource (optional)", kind: "text", placeholder: "https://api.example" }
    ],
    async run(values) {
      const engine = await import("./engines/token-exchange");
      return engine.buildTokenExchangeRequest(values as unknown as TokenExchangeInput);
    }
  },
  {
    id: "dpop",
    label: "DPoP proof inspector",
    shortLabel: "DPoP",
    description: "Generate an ephemeral browser DPoP proof or verify a proof's signature, method, target, freshness, and access-token binding.",
    spec: { label: "RFC 9449", url: "https://www.rfc-editor.org/rfc/rfc9449" },
    fields: [
      { name: "mode", label: "Mode", kind: "select", defaultValue: "generate", options: [{ value: "generate", label: "Generate proof" }, { value: "verify", label: "Verify proof" }] },
      { name: "method", label: "HTTP method", kind: "text", defaultValue: "POST" },
      { name: "url", label: "Request URL", kind: "text", defaultValue: "https://api.example/resource" },
      { name: "accessToken", label: "Access token to bind (optional)", kind: "textarea", rows: 5, placeholder: "eyJ…" },
      { name: "proof", label: "DPoP proof to verify", kind: "textarea", rows: 9, placeholder: "eyJ…" }
    ],
    async run(values) {
      const engine = await import("./engines/token-exchange");
      if (values.mode === "verify") return engine.verifyDpopProof(values.proof, values.method, values.url, values.accessToken);
      return engine.generateDpopProof(values.method, values.url, values.accessToken);
    }
  },
  {
    id: "tls",
    label: "TLS ClientHello & fingerprint inspector",
    shortLabel: "TLS ClientHello",
    description: "Decode a TLS 1.2/1.3 ClientHello, enumerate cipher suites and extensions, and calculate JA3 and JA4 fingerprints without opening a network connection.",
    spec: { label: "TLS 1.3 (RFC 8446)", url: "https://www.rfc-editor.org/rfc/rfc8446" },
    fields: [
      { name: "input", label: "ClientHello bytes (hex or Base64)", kind: "textarea", rows: 12, defaultValue: "1603010077010000730303000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000061301130213030100004400000010000e00000b6578616d706c652e636f6d000a00080006001d00170018000b00020100000d00080006080404030807001000050003026832002b00050403040303", hint: "Accepts a complete TLS handshake record or a bare ClientHello handshake message." }
    ],
    async run(values) {
      const engine = await import("./engines/tls");
      return engine.inspectTlsClientHello(values.input);
    }
  },
  {
    id: "pqc",
    label: "Post-quantum key & signature simulator",
    shortLabel: "PQC",
    description: "Generate ML-KEM and ML-DSA keys, encapsulate or decapsulate shared secrets, and create or verify detached signatures locally in your browser.",
    spec: { label: "NIST PQC standards", url: "https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards" },
    fields: [
      { name: "algorithm", label: "Algorithm", kind: "select", defaultValue: "ml-kem-768", options: [
        { value: "ml-kem-512", label: "ML-KEM-512 (category 1)" },
        { value: "ml-kem-768", label: "ML-KEM-768 (category 3)" },
        { value: "ml-kem-1024", label: "ML-KEM-1024 (category 5)" },
        { value: "ml-dsa-44", label: "ML-DSA-44 (category 2)" },
        { value: "ml-dsa-65", label: "ML-DSA-65 (category 3)" },
        { value: "ml-dsa-87", label: "ML-DSA-87 (category 5)" }
      ] },
      { name: "operation", label: "Operation", kind: "select", defaultValue: "keygen", options: [
        { value: "keygen", label: "Generate key pair" },
        { value: "encapsulate", label: "Encapsulate shared secret (ML-KEM)" },
        { value: "decapsulate", label: "Decapsulate shared secret (ML-KEM)" },
        { value: "sign", label: "Sign message (ML-DSA)" },
        { value: "verify", label: "Verify signature (ML-DSA)" }
      ] },
      { name: "publicKey", label: "Public key (hex or Base64)", kind: "textarea", rows: 5, placeholder: "Paste a public key for encapsulate or verify" },
      { name: "secretKey", label: "Secret key (hex or Base64)", kind: "textarea", rows: 5, placeholder: "Paste a secret key for decapsulate or sign" },
      { name: "ciphertext", label: "Ciphertext (hex or Base64)", kind: "textarea", rows: 5, placeholder: "Paste a ciphertext for decapsulate" },
      { name: "message", label: "Message", kind: "textarea", rows: 4, defaultValue: "ProtocolDev post-quantum test message" },
      { name: "signature", label: "Signature (hex or Base64)", kind: "textarea", rows: 5, placeholder: "Paste a detached signature for verify" }
    ],
    async run(values) {
      const engine = await import("./engines/pqc");
      return engine.inspectPqc(values.algorithm as PqcAlgorithm, values.operation as PqcOperation, values);
    }
  },
  {
    id: "kerberos",
    label: "Kerberos ticket & PAC decoder",
    shortLabel: "Kerberos",
    description: "Decode Kerberos v5 messages and Windows PAC blobs: principals, ticket flags, encryption types, KDC errors, and PAC group SIDs.",
    spec: { label: "RFC 4120 (Kerberos V5)", url: "https://www.rfc-editor.org/rfc/rfc4120" },
    fields: [
      { name: "mode", label: "Input type", kind: "select", defaultValue: "auto", options: [
        { value: "auto", label: "Detect automatically" },
        { value: "message", label: "Kerberos message" },
        { value: "pac", label: "Windows PAC blob" }
      ], hint: "Kerberos messages cover AP-REQ, TGS-REQ, AS-REP, AP-REP and KRB-ERROR; PAC blobs are the Windows privilege attribute certificate." },
      { name: "input", label: "Kerberos message or PAC (hex or Base64)", kind: "textarea", rows: 12, placeholder: "6e8202e5308202e1a003020105…" }
    ],
    async run(values) {
      const engine = await import("./engines/kerberos");
      return engine.inspectKerberos(values.input, values.mode as KerberosInputMode);
    }
  },
  {
    id: "ntlm",
    label: "NTLM challenge-response inspector",
    shortLabel: "NTLM",
    description: "Decode NTLM Type 1/2/3 messages: negotiate flags, server challenge, target info AV pairs, NTLMv2 responses and the MIC.",
    spec: { label: "MS-NLMP (NTLM)", url: "https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp" },
    fields: [
      { name: "input", label: "NTLM token (hex, Base64 or an Authorization header)", kind: "textarea", rows: 12, placeholder: "Authorization: NTLM TlRMTVNTUAABAAAABoII…" }
    ],
    async run(values) {
      const engine = await import("./engines/ntlm");
      return engine.inspectNtlm(values.input);
    }
  },
  {
    id: "ssh",
    label: "SSH packet, key & certificate inspector",
    shortLabel: "SSH",
    description: "Decode OpenSSH public keys and certificates (principals, extensions, validity) and SSH binary packets including the KEXINIT algorithm negotiation.",
    spec: { label: "RFC 4253 (SSH Transport)", url: "https://www.rfc-editor.org/rfc/rfc4253" },
    fields: [
      { name: "mode", label: "Input type", kind: "select", defaultValue: "auto", options: [
        { value: "auto", label: "Detect automatically" },
        { value: "key", label: "OpenSSH key or certificate" },
        { value: "packet", label: "SSH binary packet" }
      ] },
      { name: "input", label: "OpenSSH key, certificate or packet bytes", kind: "textarea", rows: 12, placeholder: "ssh-ed25519-cert-v01@openssh.com AAAAB3NzaC1yc2EAAAADAQAB…" }
    ],
    async run(values) {
      const engine = await import("./engines/ssh");
      return engine.inspectSsh(values.input, values.mode as SshInputMode);
    }
  },
  {
    id: "saml",
    label: "SAML message & XML-DSig debugger",
    shortLabel: "SAML",
    description: "Decodes SAML messages from the HTTP-POST and HTTP-Redirect bindings, verifies the XML-DSig signatures of the response and the assertion, and checks the audience, issuer, recipient, and validity window.",
    spec: { label: "SAML 2.0", url: "https://www.rfc-editor.org/rfc/rfc7522" },
    fields: [
      { name: "message", label: "SAML message, Base64 blob, or Redirect binding URL", kind: "textarea", rows: 14, placeholder: "PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWw9InVybjpvYXNpcz…" },
      { name: "expectedAudience", label: "Expected audience (optional)", kind: "text", placeholder: "https://sp.example.com/metadata" },
      { name: "expectedIssuer", label: "Expected issuer (optional)", kind: "text", placeholder: "https://idp.example.com/metadata" },
      { name: "expectedRecipient", label: "Expected recipient (optional)", kind: "text", placeholder: "https://sp.example.com/acs" },
      { name: "expectedInResponseTo", label: "Expected InResponseTo (optional)", kind: "text" },
      { name: "certificate", label: "Verification certificate (optional)", kind: "textarea", rows: 5, placeholder: "-----BEGIN CERTIFICATE-----", hint: "Leave blank to use the certificate of the KeyInfo element." }
    ],
    async run(values) {
      const engine = await import("./engines/saml");
      return engine.inspectSaml({
        message: values.message,
        expectedAudience: values.expectedAudience,
        expectedIssuer: values.expectedIssuer,
        expectedRecipient: values.expectedRecipient,
        expectedInResponseTo: values.expectedInResponseTo,
        certificate: values.certificate
      });
    }
  },
  {
    id: "email-auth",
    label: "Email header auth chain & ARC verifier",
    shortLabel: "Email auth",
    description: "Verify DKIM body and header hashes, check the ARC chain and seals, and evaluate DMARC alignment for a raw message. Signatures are checked locally when the DKIM public key is supplied.",
    spec: { label: "RFC 6376 (DKIM)", url: "https://www.rfc-editor.org/rfc/rfc6376" },
    fields: [
      { name: "message", label: "Raw message (.eml) or header block", kind: "textarea", rows: 16, placeholder: "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; …\nFrom: alice@example.com\n\nHello" },
      { name: "publicKey", label: "DKIM public key record (optional)", kind: "textarea", rows: 4, placeholder: "v=DKIM1; k=rsa; p=MIGfMA0GCSq…", hint: "Paste the DNS record of the signing domain to verify the DKIM and ARC signatures without a DNS lookup." },
      { name: "spfRecord", label: "SPF record (optional)", kind: "text", placeholder: "v=spf1 ip4:203.0.113.0/24 -all" },
      { name: "dmarcRecord", label: "DMARC record (optional)", kind: "text", placeholder: "v=DMARC1; p=reject; rua=mailto:dmarc@example.com" }
    ],
    async run(values) {
      const engine = await import("./engines/email");
      return engine.inspectEmailAuthChain({
        message: values.message,
        publicKeyRecord: values.publicKey,
        spfRecord: values.spfRecord,
        dmarcRecord: values.dmarcRecord
      });
    }
  },
  {
    id: "otlp",
    label: "OTLP trace, metric & log payload viewer",
    shortLabel: "OTLP",
    description: "Decodes the OpenTelemetry payloads that the exporters send to a collector: the protobuf and the JSON encoding of the trace, metric, and log export requests with the span tree and the attributes.",
    spec: { label: "OpenTelemetry protocol", url: "https://opentelemetry.io/docs/specs/otlp/" },
    fields: [
      { name: "payload", label: "OTLP payload (hex, Base64, or JSON)", kind: "textarea", rows: 14, placeholder: "0a89060a82010a210a0c736572766963652e6e616d65…", hint: "Paste the body of an OTLP export request, for example the content of a request to /v1/traces." }
    ],
    async run(values) {
      const engine = await import("./engines/otlp");
      return engine.inspectOtlp({ payload: values.payload });
    }
  },
  {
    id: "qr-payload",
    label: "QR & barcode payload decoder",
    shortLabel: "QR payloads",
    description: "Decodes the structured content of QR codes and barcodes: Wi-Fi credentials, vCards, vCalendars, EMV merchant codes, EPC and SEPA payment codes, GS1 element strings, and the URI schemes of authenticator and wallet apps.",
    spec: { label: "GS1 General Specifications", url: "https://www.gs1.org/standards/barcodes/application-identifiers" },
    fields: [
      { name: "payload", label: "Decoded barcode content", kind: "textarea", rows: 12, placeholder: "WIFI:T:WPA;S:MyNetwork;P:secret;H:false;;", hint: "Paste the text that a scanner or a camera app returns for the code." }
    ],
    async run(values) {
      const engine = await import("./engines/qrcode");
      return engine.inspectQrPayload({ payload: values.payload });
    }
  },
  {
    id: "dns-wire",
    label: "DNS wire packet & DNSSEC chain inspector",
    shortLabel: "DNS",
    description: "Decodes a DNS message from the wire format with its header flags, the questions, the resource records, and the EDNS0 options, verifies the RRSIG signatures with the DNSKEY records, and rebuilds the chain of trust from the DS records.",
    spec: { label: "RFC 1035 (DNS)", url: "https://www.rfc-editor.org/rfc/rfc1035" },
    fields: [
      {
        name: "packet",
        label: "DNS message (hexadecimal or Base64)",
        kind: "textarea",
        rows: 12,
        placeholder: "123401000001000000000000037765626170617373657261636c65…",
        hint: "Paste a captured DNS message, for example the body of a DNS over HTTPS request."
      },
      {
        name: "chain",
        label: "DNSKEY and DS messages of the chain (optional)",
        kind: "textarea",
        rows: 10,
        placeholder: "…",
        hint: "Paste the DNSKEY and the DS responses of the parent zones, separated by blank lines, to rebuild the chain of trust."
      }
    ],
    async run(values) {
      const engine = await import("./engines/dns");
      return engine.inspectDnsMessage({ packet: values.packet, chain: values.chain });
    }
  },
  {
    id: "parquet",
    label: "Parquet footer, row-group & column inspector",
    shortLabel: "Parquet",
    description: "Reads the footer of a Parquet file and shows the schema, the row groups, the column chunks with their encodings and compression, and the column statistics. The file is read in the browser and never uploaded.",
    spec: { label: "Apache Parquet format", url: "https://parquet.apache.org/docs/file-format/" },
    fields: [
      {
        name: "file",
        label: "Parquet file",
        kind: "file",
        hint: "Select a .parquet file, or paste its footer as hexadecimal or Base64. The file stays in the browser."
      }
    ],
    async run(values) {
      const engine = await import("./engines/parquet");
      return engine.inspectParquetFile({ file: values.file });
    }
  },
  {
    id: "vc-simulator",
    label: "OpenID4VCI & OpenID4VP credential issuer and wallet simulator",
    shortLabel: "VC simulator",
    description: "Builds the metadata of a credential issuer, a credential offer, and the response of a token endpoint that issues a credential, then builds the requests of a wallet and of a verifier with a real DPoP proof and a selective disclosure.",
    spec: { label: "OpenID4VCI 1.0 and OpenID4VP 1.0", url: "https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "issuer",
        options: [
          { value: "issuer", label: "Issuer: metadata, offer, and token endpoint" },
          { value: "wallet", label: "Wallet: offer, credential request, and DPoP proof" },
          { value: "presentation", label: "Verifier: request, presentation, and selective disclosure" }
        ]
      },
      { name: "issuer", label: "Issuer identifier", kind: "text", defaultValue: "https://issuer.example.com", visibleWhen: { field: "mode", equals: ["issuer", "wallet"] } },
      { name: "authorizationServer", label: "Authorization server", kind: "text", placeholder: "The issuer itself", hint: "Leave the field empty to use the issuer as the authorization server.", visibleWhen: { field: "mode", equals: ["issuer"] } },
      {
        name: "configuration",
        label: "Credential configuration (JSON)",
        kind: "textarea",
        rows: 10,
        defaultValue:
          '{\n  "format": "jwt_vc_json",\n  "scope": "example-credential",\n  "cryptographic_binding_methods_supported": ["jwk"],\n  "credential_signing_alg_values_supported": ["ES256"],\n  "credential_definition": {\n    "type": ["VerifiableCredential", "UniversityDegree"],\n    "credential_subject": { "given_name": "Ada", "degree": "BSc Computer Science" }\n  },\n  "display": [{ "name": "University degree", "locale": "en-US" }],\n  "proof_types": { "jwt": { "proof_signing_alg_values_supported": ["ES256"] } }\n}',
        hint: "The credential configuration that the issuer publishes.",
        visibleWhen: { field: "mode", equals: ["issuer"] }
      },
      {
        name: "offer",
        label: "Credential offer (JSON or deep link)",
        kind: "textarea",
        rows: 10,
        placeholder: 'openid-credential-offer://?credential_offer=%7B...%7D',
        hint: "The offer that the wallet receives. The deep link and the JSON form are both accepted.",
        visibleWhen: { field: "mode", equals: ["wallet"] }
      },
      {
        name: "tokenRequest",
        label: "Token request (form body or JSON)",
        kind: "textarea",
        rows: 5,
        placeholder: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code&pre-authorized_code=…",
        hint: "The request that the wallet sends to the token endpoint. The simulator validates the grant and the DPoP proof.",
        visibleWhen: { field: "mode", equals: ["issuer"] }
      },
      {
        name: "dpop",
        label: "DPoP proof of the token request",
        kind: "textarea",
        rows: 6,
        placeholder: "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRwb3Arand0In0…",
        hint: "The proof of the token request. The wallet mode creates one that the issuer mode accepts.",
        visibleWhen: { field: "mode", equals: ["issuer"] }
      },
      { name: "nonce", label: "Expected nonce", kind: "text", placeholder: "The DPoP nonce of the server", hint: "The nonce that the issuer issued. The proof must hold this value.", visibleWhen: { field: "mode", equals: ["issuer"] } },
      { name: "clock", label: "Moment of the simulation (Unix seconds)", kind: "text", placeholder: "The current time", hint: "Leave the field empty to use the current time. Set the value to the moment of a recorded trace to check the freshness of its proof and the lifetime of the credential.", visibleWhen: { field: "mode", equals: ["issuer", "presentation"] } },
      {
        name: "credential",
        label: "Credential (JWT or SD-JWT)",
        kind: "textarea",
        rows: 10,
        placeholder: "eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK2p3dCJ9…",
        hint: "The credential that the wallet presents.",
        visibleWhen: { field: "mode", equals: ["presentation"] }
      },
      {
        name: "verifier",
        label: "Configuration of the verifier (JSON)",
        kind: "textarea",
        rows: 8,
        defaultValue:
          '{\n  "client_id": "https://verifier.example",\n  "response_uri": "https://verifier.example/response",\n  "jwks": { "keys": [] }\n}',
        hint: "The identifier, the response URI, and the key set of the issuer that the verifier trusts.",
        visibleWhen: { field: "mode", equals: ["presentation"] }
      },
      { name: "disclosure", label: "Claims to disclose", kind: "text", placeholder: "given_name degree", hint: "The claims of an SD-JWT that the wallet discloses. Leave the field empty to present the whole credential.", visibleWhen: { field: "mode", equals: ["presentation"] } }
    ],
    async run(values) {
      const engine = await import("./engines/vc");
      return engine.inspectVc({
        mode: values.mode as "issuer" | "wallet" | "presentation",
        issuer: values.issuer,
        authorizationServer: values.authorizationServer,
        configuration: values.configuration,
        offer: values.offer,
        tokenRequest: values.tokenRequest,
        dpop: values.dpop,
        nonce: values.nonce,
        credential: values.credential,
        verifier: values.verifier,
        disclosure: values.disclosure,
        clock: values.clock
      });
    }
  },
  {
    id: "passkey-session",
    label: "Passkey-to-session ceremony workbench",
    shortLabel: "Passkey",
    description: "Runs a real passkey ceremony in the browser, verifies the authenticator data and the assertion signature with WebCrypto, opens a session that is bound to the passkey and to a device key, and checks an OIDC ID token against the ceremony.",
    spec: { label: "Web Authentication Level 3", url: "https://www.w3.org/TR/webauthn-3/" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "register",
        options: [
          { value: "register", label: "Register a passkey in this browser" },
          { value: "authenticate", label: "Authenticate and open a session" },
          { value: "inspect", label: "Inspect a captured ceremony and an ID token" }
        ]
      },
      { name: "username", label: "User name", kind: "text", defaultValue: "developer", hint: "The user of the credential. The registration mode stores the credential in the memory of the tab." },
      { name: "rpId", label: "Relying party identifier", kind: "text", placeholder: "The hostname of this page", hint: "Leave the field empty to use the hostname of this page." },
      {
        name: "ceremony",
        label: "Captured ceremony (JSON)",
        kind: "textarea",
        rows: 10,
        placeholder: '{ "type": "webauthn.get", "rpId": "example.com", "response": { "clientDataJSON": "…", "authenticatorData": "…", "signature": "…", "userHandle": "…" } }',
        hint: "The captured ceremony of the inspection mode. The fields hold Base64url values."
      },
      {
        name: "idToken",
        label: "OIDC ID token (JWT)",
        kind: "textarea",
        rows: 6,
        placeholder: "eyJhbGciOi…",
        hint: "The ID token of the inspection mode."
      },
      {
        name: "jwks",
        label: "JWKS of the issuer (JSON)",
        kind: "textarea",
        rows: 5,
        placeholder: '{ "keys": [ { "kty": "RSA", "kid": "…", "n": "…", "e": "AQAB" } ] }',
        hint: "The JWKS verifies the signature of the ID token. The key set stays in the browser."
      },
      {
        name: "expected",
        label: "Expected values (JSON)",
        kind: "textarea",
        rows: 7,
        placeholder: '{ "challenge": "…", "origin": "https://example.com", "nonce": "…", "issuer": "https://issuer.example.com", "audience": "client-123", "acr": "urn:mace:incommon:iap:silver", "dpopJkt": "…" }',
        hint: "The values that the checks compare the ceremony and the token against. Every field is optional."
      }
    ],
    async run(values) {
      const engine = await import("./engines/webauthn");
      return engine.inspectWebAuthn({
        mode: values.mode as "register" | "authenticate" | "inspect",
        username: values.username,
        rpId: values.rpId,
        ceremony: values.ceremony,
        idToken: values.idToken,
        jwks: values.jwks,
        expected: values.expected
      });
    }
  },
  {
    id: "a2a",
    label: "A2A Agent Card validator & task lifecycle simulator",
    shortLabel: "A2A",
    description: "Validates an Agent Card against the v1.0 data model, verifies the JSON Web Signature of the card with the JCS canonicalization of the specification, and replays a trace of task states through the state machine of the protocol.",
    spec: { label: "A2A protocol specification v1.0", url: "https://a2a-protocol.org/latest/specification/" },
    fields: [
      {
        name: "mode",
        label: "Input type",
        kind: "select",
        defaultValue: "auto",
        options: [
          { value: "auto", label: "Detect automatically" },
          { value: "card", label: "Agent Card" },
          { value: "lifecycle", label: "Trace of task states" }
        ]
      },
      {
        name: "data",
        label: "Agent Card or trace (JSON)",
        kind: "textarea",
        rows: 14,
        defaultValue:
          '{\n  "name": "Example Agent",\n  "description": "An example agent that echoes messages.",\n  "supportedInterfaces": [\n    { "url": "https://example.com/a2a/v1", "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }\n  ],\n  "version": "1.0.0",\n  "capabilities": { "streaming": false },\n  "defaultInputModes": ["text/plain"],\n  "defaultOutputModes": ["text/plain"],\n  "skills": [\n    { "id": "echo", "name": "Echo", "description": "Echoes the input.", "tags": ["echo"] }\n  ]\n}',
        hint: "Paste an Agent Card, or a trace with the events of a task. The trace accepts a task, a status update, or a list of the states."
      },
      {
        name: "key",
        label: "Public key of the signature (JWK, optional)",
        kind: "textarea",
        rows: 6,
        placeholder: '{ "kty": "EC", "crv": "P-256", "x": "…", "y": "…", "kid": "key-1" }',
        hint: "Paste the public key of the agent as a JWK or a JWKS to verify the signature of the card. The key stays in the browser."
      }
    ],
    async run(values) {
      const engine = await import("./engines/a2a");
      return engine.inspectA2A({ mode: values.mode as "auto" | "card" | "lifecycle", data: values.data, key: values.key });
    }
  },
  {
    id: "ble",
    label: "BLE advertising payload, GATT & HCI snoop viewer",
    shortLabel: "BLE",
    description: "Decodes the advertising structures of a broadcaster with the assigned numbers of the Bluetooth SIG, reads the packets of the host controller interface and the logs in the format btsnoop, and rebuilds the services and the characteristics of a peripheral from a trace of the protocol of the attribute.",
    spec: { label: "Bluetooth Core Specification 5.4", url: "https://www.bluetooth.com/specifications/specs/core-specification-5-4/" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "advertising",
        options: [
          { value: "advertising", label: "Advertising: the structures of the payload of a broadcaster" },
          { value: "hci", label: "HCI: a packet of the controller or a log in the format btsnoop" },
          { value: "gatt", label: "GATT: a trace of the protocol of the attribute" }
        ]
      },
      {
        name: "payload",
        label: "Payload",
        kind: "textarea",
        rows: 8,
        defaultValue: "0201060aff0d0007065009040b00",
        placeholder: "0201060aff0d0007065009040b00",
        hint: "The payload as hexadecimal or as Base64. The HCI mode also accepts a log in the format btsnoop, and the GATT mode a list of the PDUs separated by spaces or a JSON array."
      },
      {
        name: "trace",
        label: "Trace of the protocol of the attribute",
        kind: "textarea",
        rows: 8,
        placeholder: "02b900 031700 100100ffff0028 110601000500001806000b000d180c000f000f18",
        hint: "The PDUs of the protocol of the attribute, one after the other. The order of the trace rebuilds the services and the characteristics of the peripheral.",
        visibleWhen: { field: "mode", equals: ["gatt"] }
      }
    ],
    async run(values) {
      const engine = await import("./engines/ble");
      const mode = values.mode as "advertising" | "hci" | "gatt";
      return engine.inspectBle({
        mode,
        payload: mode === "gatt" ? values.trace || values.payload : values.payload
      });
    }
  },
  {
    id: "emv",
    label: "EMV chip card BER-TLV & APDU decoder",
    shortLabel: "EMV",
    description: "Decodes an ISO 7816-4 command or response, explains the status word, and parses the BER-TLV data objects of the EMV application layer with their names and values. The cardholder number and the track data are masked in the findings.",
    spec: { label: "EMV payment card application layer", url: "https://www.emvco.com/knowledge-center/" },
    fields: [
      {
        name: "data",
        label: "APDU or data objects (hexadecimal)",
        kind: "textarea",
        rows: 8,
        defaultValue: "6f1c840f325041592e5359532e444446303100a5098801015004424f4f4b9000",
        placeholder: "6f1c840f325041592e5359532e444446303100a5098801015004424f4f4b9000",
        hint: "Paste a captured command or response as hexadecimal. The status word of a response is read from the last two bytes."
      }
    ],
    async run(values) {
      const engine = await import("./engines/emv");
      return engine.inspectEmv({ data: values.data });
    }
  },
  {
    id: "regex",
    label: "Regex step-through & ReDoS analyzer",
    shortLabel: "Regex",
    description: "Parses a regular expression, reports the structural risks of a catastrophic backtracking, and simulates the search of the engine with a step budget so that the behaviour on untrusted input becomes visible.",
    spec: { label: "ECMAScript regular expressions", url: "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions" },
    fields: [
      { name: "pattern", label: "Pattern", kind: "text", defaultValue: "^(a+)+$", placeholder: "^(a+)+$" },
      { name: "flags", label: "Flags", kind: "text", defaultValue: "", placeholder: "gimsu" },
      { name: "input", label: "Test string", kind: "textarea", rows: 6, defaultValue: "aaaaaaaaaaaaaaaaaaaaaaaa!" },
      { name: "budget", label: "Step budget of the simulation", kind: "number", defaultValue: "200000" }
    ],
    async run(values) {
      const engine = await import("./engines/regex");
      return engine.inspectRegex({
        pattern: values.pattern,
        flags: values.flags,
        input: values.input,
        budget: Number(values.budget)
      });
    }
  },
  {
    id: "webrtc",
    label: "WebRTC SDP diff & STUN packet inspector",
    shortLabel: "WebRTC",
    description: "Parses SDP session descriptions with codecs, ICE candidates, and DTLS details, compares an offer with an answer, and decodes STUN and TURN packets.",
    spec: { label: "RFC 8829 (WebRTC)", url: "https://www.rfc-editor.org/rfc/rfc8829" },
    fields: [
      {
        name: "mode",
        label: "Input type",
        kind: "select",
        defaultValue: "auto",
        options: [
          { value: "auto", label: "Detect automatically" },
          { value: "sdp", label: "SDP session description" },
          { value: "compare", label: "SDP offer and answer" },
          { value: "stun", label: "STUN/TURN packet (hex)" }
        ]
      },
      { name: "input", label: "SDP or hexadecimal STUN packet", kind: "textarea", rows: 16, placeholder: "v=0\no=- 4946989179 2 IN IP4 127.0.0.1\ns=-\nt=0 0\nm=audio 9 UDP/TLS/RTP/SAVPF 111 63" },
      { name: "answer", label: "Answer session description (for the comparison)", kind: "textarea", rows: 12, placeholder: "v=0\no=- 8727096349 2 IN IP4 127.0.0.1\n…", hint: "Paste the answer below the offer to compare the codecs, the payload types, the ICE credentials, and the DTLS roles." },
      { name: "password", label: "ICE or TURN password (optional)", kind: "text", hint: "Used to verify the MESSAGE-INTEGRITY of a STUN packet with HMAC-SHA1." }
    ],
    async run(values) {
      const engine = await import("./engines/webrtc");
      return engine.inspectWebRtc({
        input: values.input,
        answer: values.answer,
        password: values.password,
        mode: values.mode as "auto" | "sdp" | "compare" | "stun"
      });
    }
  },
  {
    id: "terraform",
    label: "Terraform plan summarizer & secret redactor",
    shortLabel: "Terraform",
    description: "Summarizes what a plan changes, with the counts of the command line of Terraform, names the attributes that Terraform marked as sensitive, points at the values that look like a secret and that travel in clear text, and builds a copy of the plan or of the state that may be shared.",
    spec: { label: "Terraform JSON output format", url: "https://developer.hashicorp.com/terraform/internals/json-format" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "plan",
        options: [
          { value: "plan", label: "Plan: what the plan changes, and the secrets that it holds" },
          { value: "state", label: "State: the resources of the state, and the secrets that it holds" },
          { value: "redact", label: "Redact: the copy of the document that may be shared" }
        ]
      },
      {
        name: "payload",
        label: "Payload",
        kind: "textarea",
        rows: 14,
        defaultValue: "{\n  \"format_version\": \"1.2\",\n  \"terraform_version\": \"1.9.8\",\n  \"variables\": {},\n  \"resource_changes\": []\n}",
        hint: "The output of terraform show -json, either of a plan or of a state."
      }
    ],
    async run(values) {
      const engine = await import("./engines/terraform");
      return engine.inspectTerraform({
        mode: values.mode as "plan" | "state" | "redact",
        payload: values.payload
      });
    }
  },
  {
    id: "ocpp",
    label: "OCPP 1.6J & 2.0.1 message inspector",
    shortLabel: "OCPP messages",
    description: "Decodes the frames of the Open Charge Point Protocol, in the versions 1.6J and 2.0.1, checks the payload of every message against the schema of the version, decodes the measures with their multiplier, explains the error of the protocol, and follows the order of the messages of a session. The frames stay in the browser.",
    spec: { label: "Open Charge Point Protocol", url: "https://openchargealliance.org/protocols/ocpp-16/" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "message",
        options: [
          { value: "message", label: "Message: read one frame of the protocol" },
          { value: "session", label: "Session: follow the order of the messages" }
        ]
      },
      {
        name: "version",
        label: "Version",
        kind: "select",
        defaultValue: "1.6",
        options: [
          { value: "1.6", label: "OCPP 1.6J" },
          { value: "2.0.1", label: "OCPP 2.0.1" }
        ]
      },
      {
        name: "payload",
        label: "Frames",
        kind: "textarea",
        rows: 8,
        defaultValue: "AFRbMiwidGVzdCIsIkJvb3ROb3RpZmljYXRpb24iLHsiY2hhcmdlUG9pbnRNb2RlbCI6InRlc3QiLCJjaGFyZ2VQb2ludFZlbmRvciI6InRlc3QifV0=",
        hint: "The frames of the protocol, one per line: as hexadecimal, as Base64, or as the JSON of a message. A frame of the wire holds two bytes of length, then the JSON of the message."
      }
    ],
    async run(values) {
      const engine = await import("./engines/ocpp");
      return engine.inspectOcpp({
        mode: values.mode === "session" ? "session" : "message",
        version: values.version === "2.0.1" ? "2.0.1" : "1.6",
        payload: values.payload
      });
    }
  },
  {
    id: "modbus",
    label: "Modbus frame builder, checksum & float order viewer",
    shortLabel: "Modbus",
    description: "Reads a frame of the serial line, of TCP, or of the serial line in ASCII, tells what the function code means, verifies the checksum, explains the exceptions, compares a request with its answer, builds a frame, and reads the registers of a float under the four orders of the bytes.",
    spec: { label: "MODBUS Application Protocol Specification V1.1b3", url: "https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "frame",
        options: [
          { value: "frame", label: "Frame: read a frame, or a request and its answer" },
          { value: "build", label: "Build: write a frame with its checksum" },
          { value: "float", label: "Float: read the registers under the orders of the bytes" }
        ]
      },
      {
        name: "payload",
        label: "Payload",
        kind: "textarea",
        rows: 8,
        defaultValue: "0103000800038409\n010306a12bffffb21ae94d",
        hint: "The frame as hexadecimal, one frame per line. The frame of the serial line in ASCII starts with the character \":\".",
        visibleWhen: { field: "mode", equals: ["frame"] }
      },
      {
        name: "registers",
        label: "Registers",
        kind: "textarea",
        rows: 4,
        defaultValue: "449a522b",
        hint: "The registers of the answer, as hexadecimal, in the order that they travel.",
        visibleWhen: { field: "mode", equals: ["float"] }
      },
      {
        name: "dataType",
        label: "Type of the value",
        kind: "select",
        defaultValue: "float32",
        options: [
          { value: "float32", label: "A floating point of 32 bits" },
          { value: "float64", label: "A floating point of 64 bits" },
          { value: "int32", label: "An integer of 32 bits" },
          { value: "uint32", label: "An unsigned integer of 32 bits" },
          { value: "int16", label: "An integer of 16 bits" },
          { value: "uint16", label: "An unsigned integer of 16 bits" }
        ],
        visibleWhen: { field: "mode", equals: ["float"] }
      },
      {
        name: "order",
        label: "Order of the bytes",
        kind: "select",
        defaultValue: "ABCD",
        options: [
          { value: "ABCD", label: "ABCD: the words and the bytes as they are" },
          { value: "CDAB", label: "CDAB: the words are swapped" },
          { value: "BADC", label: "BADC: the bytes of every word are swapped" },
          { value: "DCBA", label: "DCBA: every byte is reversed" }
        ],
        visibleWhen: { field: "mode", equals: ["float"] }
      },
      {
        name: "transport",
        label: "Transport",
        kind: "select",
        defaultValue: "rtu",
        options: [
          { value: "rtu", label: "The serial line: the unit, the function, the data, and the CRC-16" },
          { value: "tcp", label: "TCP: the header of six bytes, then the frame" },
          { value: "ascii", label: "The serial line in ASCII: the hexadecimal text and the LRC" }
        ],
        visibleWhen: { field: "mode", equals: ["build"] }
      },
      { name: "unit", label: "Number of the unit", kind: "text", defaultValue: "1", visibleWhen: { field: "mode", equals: ["build"] } },
      { name: "functionCode", label: "Number of the function", kind: "text", defaultValue: "3", hint: "From 1 to 24, and 43.", visibleWhen: { field: "mode", equals: ["build"] } },
      { name: "address", label: "Number of the register", kind: "text", defaultValue: "8", visibleWhen: { field: "mode", equals: ["build"] } },
      { name: "quantity", label: "Number of the registers", kind: "text", defaultValue: "3", visibleWhen: { field: "mode", equals: ["build"] } },
      {
        name: "values",
        label: "Values",
        kind: "textarea",
        rows: 3,
        defaultValue: "",
        hint: "The values that the function writes, as hexadecimal. The function 16 writes the registers, the function 5 writes the state of a coil.",
        visibleWhen: { field: "mode", equals: ["build"] }
      }
    ],
    async run(values) {
      const engine = await import("./engines/modbus");
      return engine.inspectModbus({
        mode: values.mode as "frame" | "build" | "float",
        payload: values.mode === "float" ? values.registers : values.payload,
        transport: (values.transport as "auto" | "rtu" | "tcp" | "ascii") ?? "auto",
        unit: Number(values.unit) || undefined,
        functionCode: Number(values.functionCode) || undefined,
        address: Number(values.address) || undefined,
        quantity: Number(values.quantity) || undefined,
        values: values.values,
        dataType: values.dataType,
        order: values.order
      });
    }
  },
  {
    id: "executable",
    label: "ELF, PE & Mach-O executable header inspector",
    shortLabel: "Executables",
    description: "Reads the headers of a program of Linux, of Windows, or of macOS: the architecture, the sections, the segments, the libraries that it links to, the imports and the exports, the entry point, the build identifier, the symbols, and the signature. The file is read in the browser and never uploaded.",
    spec: { label: "The ELF, PE, and Mach-O formats", url: "https://man7.org/linux/man-pages/man5/elf.5.html" },
    fields: [
      {
        name: "mode",
        label: "Format",
        kind: "select",
        defaultValue: "auto",
        options: [
          { value: "auto", label: "Recognise the format by the first bytes" },
          { value: "elf", label: "ELF: the programs and the libraries of Linux" },
          { value: "pe", label: "PE: the programs and the libraries of Windows" },
          { value: "macho", label: "Mach-O: the programs and the libraries of macOS" }
        ]
      },
      {
        name: "file",
        label: "Program or library",
        kind: "file",
        hint: "Select a program of Linux, of Windows, or of macOS, or paste it as hexadecimal or as Base64. The file stays in the browser."
      }
    ],
    async run(values) {
      const engine = await import("./engines/executable");
      return engine.inspectExecutable({
        mode: (values.mode as "auto" | "elf" | "pe" | "macho") ?? "auto",
        file: values.file
      });
    }
  },
  {
    id: "hl7",
    label: "HL7 v2 segment decoder & PHI redactor",
    shortLabel: "HL7 v2 & FHIR",
    description: "Names every segment, field, and component of a message of HL7 v2, reads the codes of the tables of the standard, checks the structure of the message, and builds a copy of the message or of the document of FHIR with the identifiers of the patients replaced.",
    spec: { label: "HL7 v2 standard", url: "https://hl7.org/fhir/uv/v2xform/index.html" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "v2",
        options: [
          { value: "v2", label: "HL7 v2: the segments, the fields, and the codes of a message" },
          { value: "fhir", label: "FHIR: the elements and the identifiers of a document" }
        ]
      },
      {
        name: "payload",
        label: "Payload",
        kind: "textarea",
        rows: 14,
        defaultValue: "MSH|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20240115103000||ADT^A01^ADT_A01|MSG00001|P|2.5.1\rEVN|A01|20240115103000\rPID|1||123456^^^MRN||DOE^JOHN^A||19700101|M\rPV1|1|I",
        hint: "The message of HL7 v2, with its segments separated by a line break, or the document of FHIR as JSON."
      }
    ],
    async run(values) {
      const engine = await import("./engines/hl7");
      return engine.inspectHl7({
        mode: values.mode as "v2" | "fhir",
        payload: values.payload
      });
    }
  },
  {
    id: "oci",
    label: "OCI manifest, config & layer inspector",
    shortLabel: "OCI images",
    description: "Reads the index of an image with its platforms and its attestations, the manifest with the configuration and the layers, the configuration with the ports, the environment, and the history of the build, and the archives of the layers with their files, their permissions, and the whiteout files.",
    spec: { label: "OCI Image Specification 1.1", url: "https://github.com/opencontainers/image-spec/blob/main/manifest.md" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "manifest",
        options: [
          { value: "index", label: "Index: the platforms of the image and the attestations" },
          { value: "manifest", label: "Manifest: the configuration and the layers of the image" },
          { value: "config", label: "Configuration: the ports, the environment, and the history" },
          { value: "layer", label: "Layer: the archive of a layer with its files" }
        ]
      },
      {
        name: "payload",
        label: "Payload",
        kind: "textarea",
        rows: 12,
        defaultValue: "{\n  \"schemaVersion\": 2,\n  \"mediaType\": \"application/vnd.oci.image.manifest.v1+json\",\n  \"config\": {\n    \"mediaType\": \"application/vnd.oci.image.config.v1+json\",\n    \"digest\": \"sha256:444018b91268b305464e953ed17c2a36d0ef10f23f4a621e1f12a922272a73cd\",\n    \"size\": 611\n  },\n  \"layers\": [\n    {\n      \"mediaType\": \"application/vnd.oci.image.layer.v1.tar+gzip\",\n      \"digest\": \"sha256:916b0eb93fdee80c2fba4dbe91e5d1bec47c7d8424a3a15ad7f7526b3032a30b\",\n      \"size\": 3870084\n    }\n  ]\n}",
        hint: "The document as JSON, or the archive of a layer as Base64 or as hexadecimal."
      },
      {
        name: "digest",
        label: "Digest of the registry (optional)",
        kind: "text",
        placeholder: "sha256:444018b91268b305464e953ed17c2a36d0ef10f23f4a621e1f12a922272a73cd",
        hint: "With the digest that the registry published, the engine computes the digest of the document and compares the two."
      },
      {
        name: "diffId",
        label: "Identifier of difference of the layer (optional)",
        kind: "text",
        placeholder: "sha256:f06a042ab2cdded37f93960b6115f8f9353d0fdb3648c09731744a180e847cd7",
        hint: "The identifier that the configuration of the image holds for the layer. The engine computes it over the archive and compares the two.",
        visibleWhen: { field: "mode", equals: ["layer"] }
      }
    ],
    async run(values) {
      const engine = await import("./engines/oci");
      return engine.inspectOci({
        mode: values.mode as "index" | "manifest" | "config" | "layer",
        payload: values.payload,
        digest: values.digest || undefined,
        diffId: values.diffId || undefined
      });
    }
  },
  {
    id: "sip",
    label: "SIP ladder diagram & response code debugger",
    shortLabel: "SIP",
    description: "Reads the messages of a session capture, explains every response code with the mistake that usually causes it, groups the messages into the transactions and the dialogs, draws the ladder of the call, and parses the session descriptions and the packets of RTP and of RTCP.",
    spec: { label: "RFC 3261, RFC 3264, RFC 3550", url: "https://www.rfc-editor.org/rfc/rfc3261" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "message",
        options: [
          { value: "message", label: "Messages: the headers, the checks, and the digest authentication" },
          { value: "ladder", label: "Ladder: the transactions, the dialogs, and the diagram of the call" },
          { value: "sdp", label: "SDP: the session description with the codecs and the candidates" },
          { value: "rtp", label: "RTP and RTCP: the packets of the media and the reports" }
        ]
      },
      {
        name: "payload",
        label: "Payload",
        kind: "textarea",
        rows: 12,
        defaultValue: "INVITE sip:bob@biloxi.com SIP/2.0\r\nVia: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKnashds8\r\nMax-Forwards: 70\r\nTo: Bob <sip:bob@biloxi.com>\r\nFrom: Alice <sip:alice@atlanta.com>;tag=1928301774\r\nCall-ID: a84b4c76e66710\r\nCSeq: 314159 INVITE\r\nContact: <sip:alice@pc33.atlanta.com>\r\nContent-Type: application/sdp\r\nContent-Length: 0\r\n\r\n",
        hint: "The messages of SIP, one after the other. The SDP mode reads a session description, and the RTP mode reads the packets as hexadecimal."
      },
      {
        name: "password",
        label: "Password of the account (optional)",
        kind: "text",
        placeholder: "the password of the account",
        hint: "With the password, the digest of the credentials of the client is verified against the password.",
        visibleWhen: { field: "mode", equals: ["message"] }
      }
    ],
    async run(values) {
      const engine = await import("./engines/sip");
      return engine.inspectSip({
        mode: values.mode as "message" | "ladder" | "sdp" | "rtp",
        payload: values.payload,
        password: values.password || undefined
      });
    }
  },
  {
    id: "c2pa",
    label: "C2PA manifest & JUMBF tree viewer",
    shortLabel: "C2PA",
    description: "Reads the manifest of C2PA of an image or of a video: the tree of the boxes of JUMBF, the active manifest, the ingredients, the assertions, the claim, the signature of COSE with the chain of the certificates, and the hash of the content that the manifest declares. The file is read in the browser and never uploaded.",
    spec: { label: "The specification of C2PA", url: "https://spec.c2pa.org/specifications/specifications/2.2/specs/C2PA_Specification.html" },
    fields: [
      {
        name: "file",
        label: "Image, video, or manifest",
        kind: "file",
        hint: "Select a JPEG, a PNG, an MP4, or a store of the manifests of C2PA, or paste it as hexadecimal or as Base64. The file stays in the browser."
      }
    ],
    async run(values) {
      const engine = await import("./engines/c2pa");
      return engine.inspectC2pa({ mode: "auto", file: values.file });
    }
  },
  {
    id: "isobmff",
    label: "ISOBMFF / MP4 / CMAF box tree & track inspector",
    shortLabel: "MP4 boxes",
    description: "Reads the tree of the boxes of a file of MP4, of CMAF, or of a segment of DASH: the brands of the file, the tracks with their codecs and their durations, the fragments with their sequence numbers, the header of the protection of the system, and the box that carries a manifest of C2PA. The file is read in the browser and never uploaded.",
    spec: { label: "The format of ISO base media", url: "https://www.iso.org/standard/83102.html" },
    fields: [
      {
        name: "file",
        label: "File or segment",
        kind: "file",
        hint: "Select a file of MP4, of CMAF, or a segment of DASH, or paste it as hexadecimal or as Base64. The file stays in the browser."
      }
    ],
    async run(values) {
      const engine = await import("./engines/isobmff");
      return engine.inspectIsoBmff({ mode: "auto", file: values.file });
    }
  },
  {
    id: "can",
    label: "CAN frame, DBC, J1939, OBD-II & UDS inspector",
    shortLabel: "CAN",
    description: "Decodes the frames of a CAN network with the database of the network (the DBC file): the order of the bits, the scaling, the offset, the multiplexed signals, the group and the addresses of J1939, and the transport of ISO 15765-2. It also reads the readings of OBD-II and the requests and the answers of UDS.",
    spec: { label: "ISO 11898, SAE J1939, SAE J1979, and ISO 14229", url: "https://www.iso.org/standard/72439.html" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "frame",
        options: [
          { value: "frame", label: "Frame: read the frames of a trace with the database of the network" },
          { value: "dbc", label: "Database: read the messages and the signals of a DBC file" },
          { value: "obd", label: "OBD-II: read the readings of the car" },
          { value: "uds", label: "UDS: read the requests and the answers of the diagnostics" }
        ]
      },
      {
        name: "frames",
        label: "Frames of the trace",
        kind: "textarea",
        rows: 6,
        defaultValue: "18F004FE#0CF00400F401FE00",
        hint: "The frames of the trace, one per line: the identifier of the frame, then \"#\", then the bytes. The form of candump works too.",
        visibleWhen: { field: "mode", equals: ["frame"] }
      },
      {
        name: "dbc",
        label: "Database of the network",
        kind: "file",
        hint: "Select a DBC file, or paste its text. The file stays in the browser.",
        visibleWhen: { field: "mode", equals: ["frame", "dbc"] }
      },
      {
        name: "obd",
        label: "Messages of OBD-II",
        kind: "textarea",
        rows: 5,
        defaultValue: "010C\n410C0CA8",
        hint: "The requests and the answers of OBD-II, as hexadecimal, one per line. An answer starts with the mode plus 0x40.",
        visibleWhen: { field: "mode", equals: ["obd"] }
      },
      {
        name: "uds",
        label: "Messages of UDS",
        kind: "textarea",
        rows: 5,
        defaultValue: "22F190\n62F1905756575A5A314A5A3357333836373532",
        hint: "The requests and the answers of UDS, as hexadecimal, one per line. A negative answer starts with 0x7F.",
        visibleWhen: { field: "mode", equals: ["uds"] }
      }
    ],
    async run(values) {
      const engine = await import("./engines/can");
      return engine.inspectCan({
        mode: values.mode as "frame" | "dbc" | "obd" | "uds",
        frames: values.frames,
        dbc: values.dbc,
        payload: values.mode === "obd" ? values.obd : values.mode === "uds" ? values.uds : undefined
      });
    }
  },
  {
    id: "lake",
    label: "Iceberg manifest & Delta log commit inspector",
    shortLabel: "Iceberg & Delta",
    description: "Reads the metadata of a table of Apache Iceberg, the list of the manifests of a snapshot, and the entries of a manifest with the bounds of the partitions; it reads the commits of the log of Delta Lake with the files that every commit added and removed. The files stay in the browser.",
    spec: { label: "Apache Iceberg and Delta Lake", url: "https://iceberg.apache.org/spec/" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "auto",
        options: [
          { value: "auto", label: "Automatic: tell the metadata of Iceberg and the log of Delta Lake apart" },
          { value: "iceberg-metadata", label: "Iceberg: read the metadata of the table" },
          { value: "iceberg-manifest", label: "Iceberg: read a manifest in Avro" },
          { value: "delta", label: "Delta Lake: read the commits of the log" }
        ]
      },
      {
        name: "payload",
        label: "Metadata, manifest, or commit",
        kind: "file",
        hint: "Select the metadata of the table, a manifest in Avro, or a commit of the log of Delta Lake; or paste the JSON, or the hexadecimal or the Base64 of the manifest. The file stays in the browser."
      }
    ],
    async run(values) {
      const engine = await import("./engines/lake");
      return engine.inspectLake({
        mode: values.mode as "auto" | "iceberg-metadata" | "iceberg-manifest" | "delta",
        payload: values.payload
      });
    }
  },
  {
    id: "tpm",
    label: "TPM 2.0 public area, attestation & PCR inspector",
    shortLabel: "TPM 2.0",
    description: "Reads the public area of a key of TPM 2.0 with its attributes and its parameters, the attestation of a quote with its clock and its digest of the registers, and the values of the platform configuration registers. The files stay in the browser.",
    spec: { label: "TPM 2.0 Library Specification", url: "https://trustedcomputinggroup.org/resource/tpm-library-specification/" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "public",
        options: [
          { value: "public", label: "Public area of a key (TPMT_PUBLIC)" },
          { value: "attest", label: "Attestation of a quote (TPMS_ATTEST)" },
          { value: "pcr", label: "Values of the registers (TPM2_PCR_Read)" }
        ]
      },
      {
        name: "payload",
        label: "Structure of TPM 2.0",
        kind: "file",
        hint: "Select the public area, the attestation, or the answer of TPM2_PCR_Read; or paste the hexadecimal or the Base64 of the structure. The file stays in the browser."
      }
    ],
    async run(values) {
      const engine = await import("./engines/tpm");
      return engine.inspectTpm({
        mode: values.mode as "public" | "attest" | "pcr",
        payload: values.payload
      });
    }
  },
  {
    id: "sqlite",
    label: "SQLite database, B-tree page & WAL frame viewer",
    shortLabel: "SQLite",
    description: "Read the header of a database of SQLite, walk the pages of its trees with their cells and their rows, follow the payloads that overflow, and check the frames of the log of the write-ahead with their salts and their checksums. The file stays in the browser.",
    spec: { label: "SQLite file format", url: "https://www.sqlite.org/fileformat.html" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "database",
        options: [
          { value: "database", label: "Database (SQLite 3)" },
          { value: "wal", label: "Log of the write-ahead (WAL)" }
        ]
      },
      {
        name: "payload",
        label: "File of SQLite",
        kind: "file",
        hint: "Select the database or the log of the write-ahead; or paste the hexadecimal or the Base64 of the file. The file stays in the browser."
      }
    ],
    async run(values) {
      const engine = await import("./engines/sqlite");
      return engine.inspectSqlite({
        mode: values.mode as "database" | "wal",
        payload: values.payload
      });
    }
  },
  {
    id: "webpush",
    label: "WebPush payload & VAPID debugger",
    shortLabel: "WebPush",
    description: "Read the claims of the token of VAPID and check its signature, inspect the headers of a push, read the structure of an encrypted body, and decrypt or encrypt the message of aes128gcm. The keys stay in the browser.",
    spec: { label: "RFC 8292 and RFC 8291", url: "https://www.rfc-editor.org/rfc/rfc8292" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "vapid",
        options: [
          { value: "vapid", label: "Token of VAPID and headers of the push" },
          { value: "payload", label: "Encrypted body of a push message" },
          { value: "encrypt", label: "Encrypt a message" }
        ]
      },
      {
        name: "token",
        label: "Token of VAPID",
        kind: "textarea",
        rows: 4,
        defaultValue: "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL3B1c2guZXhhbXBsZS5uZXQiLCJleHAiOjE0NTM1MjM3NjgsInN1YiI6Im1haWx0bzpwdXNoQGV4YW1wbGUuY29tIn0.i3CYb7t4xfxCDquptFOepC9GAu_HLGkMlMuCGSK2rpiUfnK9ojFwDXb1JrErtmysazNjjvW2L9OkSSHzvoD1oA",
        visibleWhen: { field: "mode", equals: ["vapid"] },
        hint: "The value of the parameter \"t\", or the whole Authorization header."
      },
      {
        name: "vapidKey",
        label: "Public key of VAPID",
        kind: "text",
        defaultValue: "BA1Hxzyi1RUM1b5wjxsn7nGxAszw2u61m164i3MrAIxHF6YK5h4SDYic-dRuU_RCPCfA5aq9ojSwk5Y2EmClBPs",
        visibleWhen: { field: "mode", equals: ["vapid"] },
        hint: "The value of the parameter \"k\", in Base64url."
      },
      {
        name: "now",
        label: "Moment of the simulation (Unix seconds)",
        kind: "number",
        defaultValue: "1453523708",
        visibleWhen: { field: "mode", equals: ["vapid"] },
        hint: "The moment that the expiration of the token is compared with."
      },
      {
        name: "headers",
        label: "Headers of the push",
        kind: "textarea",
        rows: 4,
        defaultValue: "TTL: 30\nUrgency: high\nTopic: inbox\nContent-Encoding: aes128gcm",
        visibleWhen: { field: "mode", equals: ["vapid", "payload"] },
        hint: "One header per line, as they travel in the request."
      },
      {
        name: "body",
        label: "Body of the push message",
        kind: "textarea",
        rows: 5,
        defaultValue: "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
        visibleWhen: { field: "mode", equals: ["payload"] },
        hint: "The body in Base64url or in hexadecimal."
      },
      {
        name: "receiverKey",
        label: "Private key of the receiver",
        kind: "text",
        defaultValue: "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94",
        visibleWhen: { field: "mode", equals: ["payload"] },
        hint: "The private key of the user agent, in Base64url."
      },
      {
        name: "receiverPublic",
        label: "Public key of the receiver",
        kind: "text",
        defaultValue: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        visibleWhen: { field: "mode", equals: ["payload", "encrypt"] },
        hint: "The public key of the user agent, in Base64url."
      },
      {
        name: "auth",
        label: "Authentication secret",
        kind: "text",
        defaultValue: "BTBZMqHH6r4Tts7J_aSIgg",
        visibleWhen: { field: "mode", equals: ["payload", "encrypt"] },
        hint: "The authentication secret of the subscription, in Base64url."
      },
      {
        name: "senderKey",
        label: "Private key of the sender",
        kind: "text",
        defaultValue: "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw",
        visibleWhen: { field: "mode", equals: ["encrypt"] },
        hint: "The private key of the application server, in Base64url."
      },
      {
        name: "senderPublic",
        label: "Public key of the sender",
        kind: "text",
        defaultValue: "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
        visibleWhen: { field: "mode", equals: ["encrypt"] },
        hint: "The public key of the application server, in Base64url."
      },
      {
        name: "plaintext",
        label: "Text of the message",
        kind: "textarea",
        rows: 3,
        defaultValue: "When I grow up, I want to be a watermelon",
        visibleWhen: { field: "mode", equals: ["encrypt"] }
      },
      {
        name: "salt",
        label: "Salt of the encryption",
        kind: "text",
        defaultValue: "DGv6ra1nlYgDCS1FRnbzlw",
        visibleWhen: { field: "mode", equals: ["encrypt"] },
        hint: "Sixteen bytes in Base64url. Leave the field empty for a random salt."
      }
    ],
    async run(values) {
      const engine = await import("./engines/webpush");
      return engine.inspectPush({
        mode: values.mode as "vapid" | "payload" | "encrypt",
        token: values.token,
        vapidKey: values.vapidKey,
        headers: values.headers,
        body: values.body,
        receiverKey: values.receiverKey,
        receiverPublic: values.receiverPublic,
        auth: values.auth,
        senderKey: values.senderKey,
        senderPublic: values.senderPublic,
        plaintext: values.plaintext,
        salt: values.salt,
        now: values.now ? Number(values.now) : undefined
      });
    }
  },
  {
    id: "icalendar",
    label: "iCalendar recurrence & DST debugger",
    shortLabel: "iCalendar",
    description: "Expand the rules of recurrence of RFC 5545, put every occurrence back in the time zone of the event, and report the meetings that fall in the hole of the summer time or in the hour that the clock repeats. The calendar stays in the browser.",
    spec: { label: "RFC 5545", url: "https://www.rfc-editor.org/rfc/rfc5545" },
    fields: [
      {
        name: "mode",
        label: "Mode",
        kind: "select",
        defaultValue: "calendar",
        options: [
          { value: "calendar", label: "Calendar (ICS)" },
          { value: "rule", label: "Rule of recurrence (RRULE)" }
        ]
      },
      {
        name: "payload",
        label: "Calendar or rule",
        kind: "textarea",
        rows: 12,
        defaultValue: "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//ProtocolDev//Toolbox//EN\r\nBEGIN:VEVENT\r\nUID:standup@example.org\r\nSUMMARY:Stand-up\r\nDTSTART;TZID=Europe/Berlin:20240324T090000\r\nRRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=4\r\nEND:VEVENT\r\nEND:VCALENDAR"
      },
      {
        name: "start",
        label: "Start of the recurrence",
        kind: "text",
        defaultValue: "20240324T090000",
        visibleWhen: { field: "mode", equals: ["rule"] },
        hint: "The value of DTSTART, in the form 20240324T090000."
      },
      {
        name: "zone",
        label: "Time zone",
        kind: "text",
        defaultValue: "Europe/Berlin",
        visibleWhen: { field: "mode", equals: ["rule"] },
        hint: "The name of the time zone in the database of the IANA, for example Europe/Berlin."
      },
      {
        name: "limit",
        label: "Number of the occurrences",
        kind: "number",
        defaultValue: "50",
        visibleWhen: { field: "mode", equals: ["rule"] }
      }
    ],
    async run(values) {
      const engine = await import("./engines/icalendar");
      return engine.inspectCalendar({
        mode: values.mode as "calendar" | "rule",
        payload: values.payload,
        start: values.start,
        zone: values.zone,
        limit: Number(values.limit)
      });
    }
  },
  {
    id: "cache-cookie",
    label: "HTTP cache & cookie checker",
    shortLabel: "Cache & cookies",
    description: "Simulate Cache-Control freshness and check Set-Cookie security, scope, SameSite, and host-prefix rules.",
    spec: { label: "RFC 9111", url: "https://www.rfc-editor.org/rfc/rfc9111" },
    fields: [
      { name: "cacheControl", label: "Cache-Control", kind: "text", defaultValue: "public, max-age=60, stale-while-revalidate=30" },
      { name: "age", label: "Age header (seconds)", kind: "number", defaultValue: "0" },
      { name: "vary", label: "Vary header (optional)", kind: "text" },
      { name: "setCookie", label: "Set-Cookie header(s), one per line", kind: "textarea", rows: 7, defaultValue: "session=abc; Path=/; HttpOnly; Secure; SameSite=Lax" }
    ],
    async run(values) {
      const engine = await import("./engines/cache-cookie");
      return engine.inspectCacheAndCookies(values.cacheControl, values.setCookie, Number(values.age), values.vary);
    }
  }
];

export const toolById = new Map(tools.map((tool) => [tool.id, tool]));
