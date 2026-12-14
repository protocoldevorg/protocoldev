# Protocol Toolbox

Protocol Toolbox is a browser-based collection of focused protocol inspection tools. It turns opaque wire data into structured, searchable JSON without uploading certificates, tokens, private keys, or captured traffic.

## Available tools

The workspace currently covers 43 opportunities from `Online_Protocol_Tool_Opportunities.xlsx` with 45 task-specific tools:

| Opportunity | Tool | What it does |
| --- | --- | --- |
| OP-01 | CTAP2 CBOR inspector | Decodes CTAP2 commands, integer-keyed parameters, COSE keys, and status errors. |
| OP-04 | OAuth token exchange builder; DPoP proof inspector | Builds RFC 8693 requests and generates or verifies RFC 9449 DPoP proofs. |
| OP-05 | Kerberos ticket & PAC decoder | Decodes Kerberos v5 messages and Windows PAC blobs, including principals, ticket flags, encryption types, KDC errors, and PAC group SIDs. |
| OP-06 | NTLM challenge-response inspector | Decodes NTLM Type 1/2/3 messages, negotiate flags, server challenge, target info AV pairs, NTLMv2 responses, and the MIC. |
| OP-08 | SSH packet, key & certificate inspector | Decodes OpenSSH keys and certificates (principals, extensions, validity, fingerprints) and SSH binary packets with their KEXINIT negotiation. |
| OP-12 | MCP schema & endpoint linter; MCP JSON-RPC & SSE frames | Validates MCP tool schemas and inspects MCP JSON-RPC or SSE traffic. |
| OP-15 | LLM stream & tool-call analyzer | Inspects OpenAI, Anthropic, SSE, and NDJSON streams, timings, usage, and tool calls. |
| OP-16 | TLS ClientHello & fingerprint inspector | Decodes TLS 1.2/1.3 ClientHello data and calculates JA3 and JA4 fingerprints. |
| OP-10 | SAML message & XML-DSig debugger | Decodes SAML messages from the HTTP-POST and HTTP-Redirect bindings, verifies the XML-DSig signatures of the response and the assertion, and checks the audience, issuer, recipient, and validity window. |
| OP-21 | WebRTC SDP diff & STUN packet inspector | Parses SDP offers and answers with their codecs, ICE candidates, and DTLS details, compares an offer with an answer, and decodes STUN and TURN packets. |
| OP-18 | DNS wire packet & DNSSEC chain inspector | Decodes DNS messages from the wire format with their header flags, resource records, and EDNS0 options, verifies the RRSIG signatures with the DNSKEY records, and rebuilds the chain of trust from the DS records. |
| OP-61 | Parquet footer, row-group & column inspector | Reads the footer of a Parquet file and shows the schema, the row groups, the column chunks with their encodings and compression, and the column statistics. |
| OP-57 | Regex step-through & ReDoS analyzer | Parses a regular expression, reports the nested quantifiers, the ambiguous alternatives, and the repetitions that match the empty string, and simulates the search of the engine with a step budget. |
| OP-35 | EMV chip card BER-TLV & APDU decoder | Decodes ISO 7816-4 commands and responses with their status word, parses the data objects of the EMV application layer with their names and values, and masks the cardholder number and the track data in the findings. |
| OP-13 | A2A agent card validator & task lifecycle simulator | Validates an Agent Card against the v1.0 data model, verifies the JSON Web Signature of the card with the JCS canonicalization of the specification, and replays a trace of task states through the state machine of the protocol. |
| OP-02 | Passkey-to-session ceremony workbench | Runs a real passkey ceremony in the browser, verifies the authenticator data and the assertion signature with WebCrypto, opens a session that is bound to the passkey and to a device key, and checks an OIDC ID token against the ceremony. |
| OP-03 | OpenID4VCI & OpenID4VP credential issuer and wallet simulator | Builds the metadata of an issuer, a credential offer, and the response of a token endpoint that issues a credential, then builds the requests of a wallet and of a verifier with a real DPoP proof and a selective disclosure. |
| OP-60 | Terraform plan summarizer & secret redactor | Summarizes what a plan changes with the counts of the command line of Terraform, names the attributes that Terraform marked as sensitive, points at the values that look like a secret and that travel in clear text, and builds a copy of the plan or of the state that may be shared. |
| OP-37 | Modbus frame builder, checksum & float order viewer | Reads a frame of the serial line, of TCP, or of the serial line in ASCII, tells what the function code means, verifies the checksum, explains the exceptions, compares a request with its answer, builds a frame, and reads the registers of a float under the four orders of the bytes. |
| OP-64 | HL7 v2 segment decoder & PHI redactor | Names every segment, field, and component of a message of HL7 v2 with the names and the codes of the standard, checks the structure of the message, and builds a copy of the message or of a document of FHIR with the identifiers of the patients replaced. |
| OP-59 | OCI manifest, config & layer inspector | Reads the index of an image with its platforms and its attestations, the manifest with the configuration and the layers, the configuration with the ports, the environment, and the history of the build, and the archives of the layers with their files, their permissions, and the whiteout files. |
| OP-09 | C2PA manifest & JUMBF tree viewer | Reads the manifest of C2PA of an image or of a video: the tree of the boxes of JUMBF, the active manifest, the ingredients, the assertions, the claim, the signature of COSE with the chain of the certificates, and the hash of the content that the manifest declares. |
| OP-46 | ISOBMFF / MP4 / CMAF box tree & track inspector | Reads the tree of the boxes of a file of MP4, of CMAF, or of a segment of DASH: the brands of the file, the tracks with their codecs and their durations, the fragments with their sequence numbers, the header of the protection of the system, and the box that carries a manifest of C2PA. |
| OP-39 | OCPP 1.6J & 2.0.1 message inspector | Decodes the frames of the Open Charge Point Protocol, checks the payload of every message against the schema of the version with the reference implementation, decodes the measures with their multiplier, explains the error of the protocol, and follows the order of the messages of a session. |
| OP-25 | CAN frame, DBC, J1939, OBD-II & UDS inspector | Decodes the frames of a CAN network with the database of the network: the order of the bits, the scaling, the offset, the multiplexed signals, the group and the addresses of J1939, and the transport of ISO 15765-2. It also reads the readings of OBD-II and the requests and the answers of UDS. |
| OP-62 | Iceberg manifest & Delta log commit inspector | Reads the metadata of a table of Apache Iceberg with the chain of the snapshots and the evolution of the schema, the list of the manifests of a snapshot, and the entries of a manifest with the bounds of the partitions. It reads the commits of the log of Delta Lake with the files that every commit added and removed. |
| OP-47 | ELF, PE & Mach-O executable header inspector | Reads the headers of a program of Linux, of Windows, or of macOS: the architecture, the sections, the segments, the libraries that it links to, the imports and the exports, the entry point, the build identifier, the symbols, and the signature. |
| OP-41 | SIP ladder diagram & response code debugger | Reads the messages of a session capture, explains every response code with the mistake that usually causes it, groups the messages into the transactions and the dialogs, draws the ladder of the call, verifies the digest authentication, and parses the session descriptions and the packets of RTP and of RTCP. |
| OP-28 | BLE advertising payload, GATT & HCI snoop viewer | Decodes the advertising structures of a broadcaster with the assigned numbers of the Bluetooth SIG, reads the packets of the host controller interface and the logs in the format `btsnoop`, and rebuilds the services and the characteristics of a peripheral from a trace of the protocol of the attribute. |
| OP-51 | OTLP trace, metric & log payload viewer | Decodes the protobuf and the JSON encoding of the OTLP export requests and shows the span tree with the duration, the status, and the attributes. |
| OP-73 | QR & barcode payload decoder | Decodes Wi-Fi credentials, vCards, vCalendars, EMV merchant codes, EPC and SEPA payment codes, GS1 element strings, and the URI schemes of authenticator and wallet apps. |
| OP-22 | Email header auth chain & ARC verifier | Verifies DKIM body and header hashes, checks the ARC chain and seals, and evaluates DMARC alignment. |
| OP-32 | Protobuf wire & schema inspector | Decodes raw Protobuf fields or applies an inline `.proto` schema. |
| OP-33 | Binary JSON-family inspector | Detects and decodes CBOR, MessagePack, and BSON. |
| OP-54 | X.509 & PKCS#10 inspector | Inspects certificates, chains, and certificate signing requests. |
| OP-56 | Cron & DST schedule simulator | Expands schedules in real IANA zones and compares daylight-saving behavior. |
| OP-68 | CSP & browser policy evaluator | Evaluates CSP, Permissions-Policy, and Trusted Types together. |
| OP-69 | HTTP cache & cookie checker | Simulates cache freshness and checks cookie scope and security attributes. |
| OP-07 | TPM 2.0 public area, attestation & PCR inspector | Reads the public area of a key of TPM 2.0 with its attributes and its parameters, the attestation of a quote with its clock and its digest of the registers, and the values of the platform configuration registers. |
| OP-63 | SQLite database, B-tree page & WAL frame viewer | Reads the header of a database of SQLite, walks the pages of its trees with their cells and their rows, follows the payloads that overflow, and checks the frames of the log of the write-ahead with their salts and their checksums. |
| OP-70 | WebPush payload & VAPID debugger | Reads the claims of the token of VAPID and checks its signature, inspects the headers of a push, reads the structure of an encrypted body, and decrypts or encrypts the message of aes128gcm. |
| OP-75 | iCalendar recurrence & DST debugger | Expands the rules of recurrence of RFC 5545, puts every occurrence back in the time zone of the event, and reports the meetings that fall in the hole of the summer time or in the hour that the clock repeats. |
| OP-71 | Post-quantum key & signature simulator | Generates ML-KEM/ML-DSA keys and performs encapsulation, decapsulation, signing, and verification. |

The complete 75-row opportunity matrix and current implementation status are stored in [`src/opportunities.json`](src/opportunities.json).

## Privacy and network boundary

All tools run in the browser and do not log or persist input. Generated private keys and signatures remain in page memory until the page is closed or reloaded.

The MCP endpoint inspector is the only network-capable flow. It sends a request only after the user enters an explicit HTTPS endpoint and selects **Inspect endpoint**. The endpoint must use HTTPS unless it points to a loopback address, and credentials embedded in the URL are rejected. Request headers are used for that request only.

## Development

```sh
npm install
npm run dev --workspace=@protocoldev/toolbox
```

Useful checks:

```sh
npm test --workspace=@protocoldev/toolbox
npm run build --workspace=@protocoldev/toolbox
npm run test:browser --workspace=@protocoldev/toolbox
```

The browser check starts the built app on a local HTTP origin and uses Chrome to exercise MCP linting, Protobuf schema decoding, DPoP generation, X.509 inspection, ML-KEM key generation, TLS JA3/JA4 calculation, Kerberos ticket decoding, NTLM decoding, SSH certificate decoding, DKIM and ARC verification, SAML signature verification, the WebRTC SDP comparison, the STUN packet inspector, the QR payload decoder, the OTLP payload viewer, the Bluetooth Low Energy inspector, the passkey ceremony workbench, the A2A agent card validator, the EMV chip card decoder, the SIP inspector with its messages, ladder diagram, session description, and RTP packets, and the OCI image inspector with its index, manifest, configuration, and layers, and the Terraform plan summarizer with the redaction of the secrets. It also fails on page errors, unexpected external requests, or horizontal overflow at a mobile viewport.

## Release status

This workspace is **In development**. It must not be marked `Ready for release` or `Live` until the release review in [`RELEASES.md`](../../RELEASES.md) passes and the public HTTPS deployment has been verified.
