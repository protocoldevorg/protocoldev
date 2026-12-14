# Third-party notices

Protocol Toolbox uses the following permissively licensed packages. The list covers direct runtime dependencies used by this workspace; transitive dependency licenses remain with their respective packages in `node_modules`.

| Package | License | Use in Protocol Toolbox |
| --- | --- | --- |
| `@modelcontextprotocol/sdk` | MIT | MCP client transport and protocol types. |
| `@msgpack/msgpack` | ISC | MessagePack decoding. |
| `@noble/hashes` | MIT | MD5 and SHA-256 fingerprints for TLS JA3/JA4, and the DKIM and ARC body and header hashes. |
| `@noble/post-quantum` | MIT | ML-KEM and ML-DSA key, encapsulation, and signature operations. |
| `@peculiar/x509` | MIT | X.509 and PKCS#10 parsing and signature verification. |
| `@scure/base` | MIT | Base64 and Base64url encoding and decoding. |
| `@xmldom/xmldom` | MIT | XML parsing for the SAML inspector. |
| `ajv` | MIT | JSON Schema validation for MCP tools. |
| `asn1js` | MIT | Generic BER/ASN.1 tree decoding for Kerberos v5 messages. |
| `bson` | Apache-2.0 | BSON decoding. |
| `cbor-x` | MIT | CBOR decoding. |
| `cron-parser` | MIT | Cron expression expansion. |
| `csp_evaluator` | Apache-2.0 | CSP, Permissions-Policy, and Trusted Types evaluation. |
| `eventsource-parser` | MIT | Server-Sent Events parsing. |
| `fflate` | MIT | Decompression of the deflated SAML messages of the HTTP-Redirect binding. |
| `jose` | MIT | JOSE/JWT parsing, DPoP proof operations, and the verification of the JSON Web Signature of the Agent Card. |
| `luxon` | MIT | IANA time-zone and daylight-saving calculations. |
| `protobufjs` | BSD-3-Clause | Inline `.proto` schema parsing and message decoding. |
| `read-tls-client-hello` | Apache-2.0 | IANA TLS lookup tables; the ClientHello/JA3/JA4 approach was adapted for browser use. |
| `reflect-metadata` | Apache-2.0 | Metadata support required by the MCP SDK dependency graph. |
| `set-cookie-parser` | MIT | `Set-Cookie` parsing and validation. |
| `xml-crypto` | MIT | Exclusive and inclusive XML canonicalization for the XML-DSig verification of the SAML inspector. |
| `protobufjs` | BSD-3-Clause | Decoding of the OpenTelemetry payloads with the protocol definitions of the OpenTelemetry project. |
| `dns-packet` | MIT | Building of the DNS queries of the test fixtures. The inspector itself decodes the wire format without a library. |
| `@eslint-community/regexpp` | MIT | Parsing of the regular expressions. |
| `regexp-ast-analysis` | MIT | Character set analysis of the regular expressions for the detection of the ambiguous alternatives. |
| `@tomkp/ber-tlv` | MIT | BER-TLV length decoding of the chip card data objects. |
| `@a2a-js/sdk` | Apache-2.0 | Canonicalization of the Agent Card, verification of its signature, and the enumeration of the task states. |
| `oauth4webapi` | MIT | The DPoP proofs and the code challenges of PKCE of the credential issuer and wallet simulator. |
| `ble-central-advertisements` | Apache-2.0 | The independent parser of the advertising data that checks the fixtures of the Bluetooth Low Energy inspector. |
| `sip.js` | MIT | The independent parser of the messages of SIP that checks the fixtures of the SIP inspector. |
| `sdp-transform` | MIT | The independent parser of the session descriptions that checks the fixtures of the SIP inspector. |
| `rtp-parser` | MIT | The independent parser of the packets of RTP, and the source of the test vectors of the SIP inspector. |
| `werift-rtp` | MIT | The media stack that builds the reports of RTCP and reads them again to check the fixtures of the SIP inspector. |
| `tar-stream` | MIT | The independent reader of the archives of the layers that checks the fixtures of the inspector of the images of OCI. |
| `elfy` | MIT | The independent reader of the files of ELF that checks the fixtures of the inspector of the executables. |
| `macho` | MIT | The independent reader of the files of Mach-O that checks the fixtures of the inspector of the executables. |
| `pe-library` | MIT | The independent reader of the headers of the files of PE that checks the fixtures of the inspector of the executables. |
| `@contentauth/c2pa-wasm` | MIT | The WebAssembly build of the reference implementation of C2PA, which reads the fixtures of the inspector of the manifests a second time. |
| `mp4box` | BSD-3-Clause | The independent parser of the format of ISO base media that checks the fixtures of the inspector of the files of MP4. |
| `typed-ocpp` | MIT | The reference implementation of the Open Charge Point Protocol, whose schemas of the versions 1.6J and 2.0.1 check the payload of every message that the inspector of the protocol reads. |

The Apache License 2.0 text is included at [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt). `src/engines/tls.ts` is a modified browser adaptation of the Apache-2.0 `read-tls-client-hello` approach and identifies the modification in its source header.

The Kerberos test fixtures under `test/fixtures/kerberos/` were generated with Impacket (Apache-2.0); the Apache License 2.0 text covering that tool is included at [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt).

The email authentication test fixtures under `test/fixtures/email/` were generated with dkimpy (Apache-2.0); the Apache License 2.0 text covering that tool is included at [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt). The generator script is stored next to the fixtures as `test/fixtures/email/gen_email.py`.

The SAML test fixtures under `test/fixtures/saml/` were generated with samlify (MIT) and xml-crypto (MIT). The generator script is stored next to the fixtures as `test/fixtures/saml/gen_saml.cjs`.

The STUN test fixtures under `test/fixtures/webrtc/` were encoded with the `stun` package (MIT), a STUN and TURN implementation. The generator script is stored next to the fixtures as `test/fixtures/webrtc/gen_stun.cjs`. The WebRTC session descriptions were captured from a Chromium session and contain no private data.

The QR code fixtures under `test/fixtures/qrcode/` were encoded into QR codes with the `qrcode` package (MIT) and decoded again with `zxing-wasm` (MIT), the WebAssembly port of the ZXing barcode library. The vCard and the GS1 element string were cross checked with the `vcf` and `gs1-parser` packages (MIT). The generator script is stored next to the fixtures as `test/fixtures/qrcode/gen_qr.cjs`.

The OpenTelemetry protocol definitions under `src/proto/opentelemetry/` are the proto files of the [opentelemetry-proto](https://github.com/open-telemetry/opentelemetry-proto) project (Apache-2.0); the Apache License 2.0 text covering the project is included at [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt). The OTLP trace fixture under `test/fixtures/otlp/` was written with the OpenTelemetry JavaScript packages (Apache-2.0), and the generator script is stored next to the fixture as `test/fixtures/otlp/gen_otlp.cjs`.

The DNS test fixtures under `test/fixtures/dns/` were captured from a live public resolver with the queries that the `dns-packet` package (MIT) builds. The generator script is stored next to the fixtures as `test/fixtures/dns/gen_dns.cjs`. The signatures of the fixtures were cross checked with dnspython (Apache-2.0); the Apache License 2.0 text covering that tool is included at [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt).

The Parquet test fixtures under `test/fixtures/parquet/` were written with pyarrow (Apache-2.0), the reference implementation of the Parquet format; the Apache License 2.0 text covering that project is included at [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt). The generator script is stored next to the fixtures as `test/fixtures/parquet/gen_parquet.py`.

The regular expression fixtures under `test/fixtures/regex/` hold the classic patterns of the OWASP regular expression denial of service page. The expectations were cross checked with safe-regex2 (MIT); the generator script is stored next to the fixtures as `test/fixtures/regex/gen_regex.cjs`.

The chip card fixtures under `test/fixtures/emv/` were built with the `emv` package (MIT), a chip card library for PC/SC readers. The tag dictionary of the inspector under `src/engines/emv-tags.ts` holds the tag numbers and their names of that package; the generator script is stored next to the fixtures as `test/fixtures/emv/gen_emv.cjs`, and the generator of the dictionary as `test/fixtures/emv/gen_emv_tags.mjs`. The values of the fixtures were cross checked with the parsers of the same package.

The Agent Card fixtures under `test/fixtures/a2a/` were signed with the `@a2a-js/sdk` package (Apache-2.0), the reference JavaScript SDK of the protocol, which applies the JCS canonicalization of the specification. The generator script is stored next to the fixtures as `test/fixtures/a2a/gen_a2a.cjs`.

The OpenID4VCI and OpenID4VP fixtures under `test/fixtures/vc/` hold a DPoP proof that the `oauth4webapi` package (MIT) signed and an SD-JWT that the simulator built. The presentation of the fixture was checked with the `SdJwtParser` of the `@openeudi/openid4vp` package (Apache-2.0); the Apache License 2.0 text covering that project is included at [`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt). The generator script is stored next to the fixtures as `test/fixtures/vc/gen_vc.mjs`.

The Bluetooth Low Energy inspector uses the assigned numbers of the Bluetooth
SIG, which the script `test/fixtures/ble/gen_assigned_numbers.mjs` takes from
the public documents of the Bluetooth SIG and from the database of the assigned
numbers of Nordic Semiconductor (BSD-3-Clause,
<https://github.com/nordicsemi/bluetooth-numbers-database>).

The fixture of the inspector under `test/fixtures/ble/` holds a capture in the
format `btsnoop` that comes from the project `btsnoop-decoder` (MIT,
<https://github.com/bertrandmartel/btsnoop-decoder>), and a trace of the
protocol of the attribute that the server of the attributes of BTstack
(BSD-3-Clause, <https://github.com/bluekitchen/btstack>) answered. The
generator of the fixture is stored next to the capture as
`test/fixtures/ble/gen_ble.mjs`, and the program that asks BTstack as
`test/fixtures/ble/gen_gatt.c`.

The fixtures of the inspector of the plans of Terraform under
`test/fixtures/terraform/` were written by the command line of Terraform
itself (MPL-2.0, <https://github.com/hashicorp/terraform>), which produced
the plan and the state of a real configuration with the providers `local`,
`tls`, and `random` of HashiCorp. The script that builds the configuration,
applies it, and reads the plan is stored next to the fixtures as
`test/fixtures/terraform/gen_terraform.mjs`. The Terraform binary is not
distributed with the repository; the script reads its path from the
environment variable `TF_BIN`.

The fixtures of the inspector of the images of OCI under `test/fixtures/oci/`
hold the index, the manifest, the configuration, and the small layers of the
image `docker.io/library/redis:latest`, as the registry of Docker Hub served
them. The digest of every document was computed with the library of hashes of
Node, and the archives of the layers were read again with the package
`tar-stream` (MIT, <https://github.com/isaacs/tar-stream>). The generator
script is stored next to the fixtures as `test/fixtures/oci/gen_oci.mjs`.

The fixtures of the SIP inspector under `test/fixtures/sip/` hold the examples
of the messages of RFC 3261, the examples of the session descriptions of RFC
3264, the test vectors of the packets of RTP of the project `rtp-parser` (MIT,
<https://github.com/fleg/rtp-parser>), and the reports of RTCP that the media
stack `werift-rtp` (MIT, <https://github.com/shinyoshiaki/werift-rtp>) built.
Every message was read a second time with the parser of the package `sip.js`
(MIT, <https://github.com/versatica/sip.js>) and every session description
with the parser of the package `sdp-transform` (MIT,
<https://github.com/chenyong2github/sdp-transform>). The digest of the
authentication was computed with the library of hashes of Node, so that the
engine of the inspector is checked against a second implementation of the
algorithm of RFC 2617. The generator script is stored next to the fixtures as
`test/fixtures/sip/gen_sip.mjs`.

The fixtures of the inspector of HL7 v2 and of FHIR under
`test/fixtures/hl7/` hold the examples of the messages of the repository
`panates/node-hl7v2` (BSD-3-Clause,
<https://github.com/panates/node-hl7v2>), which holds the parser `hl7v2` and
the dictionary `hl7v2-dictionary`, and the documents of the test data of the
repository `lantanagroup/FHIR.js` (ISC, <https://github.com/lantanagroup/FHIR.js>),
which holds the validator `fhir`. Every message was read a second time with
the parser of the package `hl7v2`, and the names of the fields and the coded
values of the tables of the inspector under `src/engines/hl7-tables.ts` come
from the dictionary `hl7v2-dictionary` of the same project. The generator
script is stored next to the fixtures as `test/fixtures/hl7/gen_hl7.mjs`.

The fixtures of the inspector of Modbus under `test/fixtures/modbus/` hold the
frames that the package `modbus-serial` (ISC,
<https://github.com/yaacov/node-modbus-serial>) wrote to its test port, which
answers as a unit does, and the frames of TCP that the package `jsmodbus`
(MIT, <https://github.com/Cloud-Automation/node-modbus>) built. The two
packages build the same frames of the serial line, and the test suite
compares the frame that the builder of the inspector writes with the frame
that they built. The values of floating point of the fixtures are read and
written with the library of buffers of Node, so that the engine of the
inspector is checked against an implementation of IEEE 754 that it does not
share any code with. The generator script is stored next to the fixtures as
`test/fixtures/modbus/gen_modbus.mjs`.

The fixtures of the inspector of the executables under
`test/fixtures/executable/` hold the files of ELF of the test data of the
project `pyelftools` (public domain,
<https://github.com/eliben/pyelftools>), and the files of PE of the test data
of the project `goblin` (MIT, <https://github.com/m4b/goblin>). The file of
Mach-O was built by the generator script with the compiler of the system, from
a source that the script itself writes. Every file was read a second time by
another implementation: the package `elfy` (MIT, <https://github.com/indutny/elfy>)
read the files of ELF, the package `pefile` (MIT, <https://github.com/erocarrera/pefile>)
read the files of PE, and the package `macho` (MIT, <https://github.com/indutny/macho>)
read the file of Mach-O. The generator script is stored next to the fixtures
as `test/fixtures/executable/gen_executable.mjs`.

The fixtures of the inspector of the manifests of C2PA under
`test/fixtures/c2pa/` hold the files of the test data of the project
`c2pa-rs` (Apache-2.0, <https://github.com/contentauth/c2pa-rs>), the
reference implementation of the standard, with a real signature: an image of
JPEG with an active manifest, an image with an ingredient, and the store of the
manifests by itself. Every file was read a second time by the WebAssembly
build of that implementation, the package `@contentauth/c2pa-wasm` (MIT), and
the hash of the content was computed once more with the library of hashes of
Node. The generator script is stored next to the fixtures as
`test/fixtures/c2pa/gen_c2pa.mjs`.

The fixtures of the inspector of the files of ISO base media under
`test/fixtures/isobmff/` hold the segments of the test data of the project
`c2pa-rs` (Apache-2.0, <https://github.com/contentauth/c2pa-rs>): an
initialisation segment of DASH that carries a manifest of C2PA, and a file
whose movie holds a thousand movies inside, which is the worst case that a
parser of boxes meets. Every file was read a second time by the package
`mp4box` (BSD-3-Clause, <https://github.com/goldberdy/mp4box>). The generator
script is stored next to the fixtures as `test/fixtures/isobmff/gen_isobmff.mjs`.

The fixtures of the inspector of the messages of the Open Charge Point Protocol
under `test/fixtures/ocpp/` hold the messages that the reference
implementation uses in its own suite of tests, which the script
`test/fixtures/ocpp/gen_ocpp.mjs` takes out of the files of that suite with
the parser of TypeScript. The suite is under the MIT license
(<https://github.com/jacoscaz/typed-ocpp>). The session of charging that
comes with the fixtures is built from the schemas of the protocol and is then
checked by the same reference implementation, so that every message of the
session is one that a charge point may send.

The inspector of CAN, of J1939, of OBD-II, and of UDS is written in
TypeScript and reaches no network. The table of the groups and of the signals
of J1939 that the inspector holds, in the file `src/engines/can-j1939.ts`,
comes from three sources under permissive licenses: the crate `sae-j1939-rs`
(MIT or Apache-2.0, <https://crates.io/crates/sae-j1939-rs>), which holds the
constants of the groups and the comments that name them; the crate
`voltage_j1939` (MIT or Apache-2.0,
<https://crates.io/crates/voltage_j1939>), which holds the scaling, the offset,
and the unit of the signals of the common groups; and the database of J1939
that the package `canmatrix` holds (BSD-2-Clause,
<https://github.com/ebroecker/canmatrix>), which holds the layout of the bits
of the signals and the names of the groups. When the sources do not agree on
the bits that a signal occupies, the inspector leaves the signal out instead
of guessing.

The fixtures of the inspector under `test/fixtures/can/` hold five databases
of networks: the example of the repository `CSS-Electronics/api-examples`
(MIT, <https://github.com/CSS-Electronics/api-examples>), which is a database
of J1939 with the group EEC1 and the group CCVS1, and four databases of the
test data of the repository `cantools` (MIT,
<https://github.com/cantools/cantools>), among them the messages whose bits
travel in the order of Motorola and the message whose signals are
multiplexed twice. Every database was read a second time by `cantools`, and
every signal that the inspector decodes is compared with the reading of
`cantools` in the test suite. The readings of OBD-II come from the simulator
`obd2-simulator` (MIT, <https://www.npmjs.com/package/obd2-simulator>), which
is a development dependency of the workspace, and the requests, the answers,
and the codes of the negative answers of UDS come from the package `udsoncan`
(MIT, <https://github.com/pylessard/python-udsoncan>). The generator script
is stored next to the fixtures as `test/fixtures/can/gen_can.mjs`.

### Apache Iceberg and Delta Lake

The inspector of the tables of the lakehouses reads the files of the metadata
of Apache Iceberg and the log of Delta Lake. The reader of the files of Avro,
which the manifests of Iceberg are written in, is written in the workspace
and follows the specification of Avro (the encoding of the values, the header
of the object container, and the blocks); the decompression of the blocks
uses the package `fflate` (MIT, <https://github.com/101arrowz/fflate>), which
is a dependency of the workspace. The package `json-bigint` (MIT,
<https://github.com/ibwand/json-bigint>) parses the metadata of the table, so
that the identifiers of the snapshots keep every digit, even the ones that do
not fit in a number of JavaScript.

The fixtures of the inspector under `test/fixtures/lake/` come from two real
implementations: the package `pyiceberg` (Apache-2.0,
<https://github.com/apache/iceberg-python>), which writes a table with its
metadata, its list of manifests, and its manifests in Avro, and the package
`deltalake` (Apache-2.0,
<https://github.com/delta-io/delta-rs>), which writes the commits of the log of
a table of Delta Lake. Every value that the fixtures carry was read a second
time by the library that wrote it, and the test suite compares the reading of
the inspector with that reading. The generator script is stored next to the
fixtures as `test/fixtures/lake/gen_lake.py`.

### TPM 2.0

The inspector of TPM 2.0 reads the structures of the *Trusted Platform Module
Library Specification* of the Trusted Computing Group: the public area of a
key (`TPMT_PUBLIC`), the attestation (`TPMS_ATTEST`), the selection of the
platform configuration registers (`TPML_PCR_SELECTION`), and the ticket of a
creation (`TPMT_TK_CREATION`). The reader is written in the workspace and
follows the order of the fields of the specification, revision 1.59.

The fixtures of the inspector under `test/fixtures/tpm/` come from the
simulator of the reference implementation that the Trusted Computing Group
publishes, `ms-tpm-20-ref` (BSD-2-Clause,
<https://github.com/microsoft/ms-tpm-20-ref>). The simulator answers the
commands of TPM 2.0 exactly as a real chip does, so every byte of the
fixtures is a byte that a chip sent. The generator script, and the client that
speaks the protocol of the simulator over its two TCP ports, are stored next
to the fixtures as `test/fixtures/tpm/gen_tpm.py` and
`test/fixtures/tpm/tpmclient.py`.

### iCalendar

The inspector of the calendars of iCalendar reads the objects of **RFC 5545**:
the lines of the calendar, the components, the properties and their parameters,
the values of the dates, the durations, and the rules of recurrence. The reader
of the calendar is written in the workspace.

The expansion of the rules of recurrence uses `rrule` (BSD-3-Clause,
<https://github.com/jkbrzt/rrule>), and the time zones and the changes of the
summer time come from `luxon` (MIT, <https://github.com/moment/luxon>) and from
the database of the time zones of the browser.

The fixtures of the inspector under `test/fixtures/icalendar/` hold the
examples of the rules of recurrence of the section 3.8.5.3 of RFC 5545, and
the expansion of every rule is computed by `python-dateutil` 2.9.0.post0
(Apache-2.0, <https://pypi.org/project/python-dateutil/>), whose implementation
of the recurrence rules was compared with the expansion of the engine over the
38 rules of the fixtures.

### Web Push and VAPID

The inspector of the push messages of the web reads the credentials of VAPID
(**RFC 8292**), the headers of the request of a push (**RFC 8030**), and the
body of the message encrypted with aes128gcm (**RFC 8188** and **RFC 8291**).
It derives the keys of the content encryption with the HKDF of
`@noble/hashes` (MIT, <https://github.com/paulmillr/noble-hashes>), computes
the shared secret and the AES-128-GCM with the cryptography of the browser
(WebCrypto), and checks the signature of the token with `jose` (MIT,
<https://github.com/panva/jose>).

The fixtures of the inspector under `test/fixtures/webpush/` hold the test
vectors of the two RFCs: the intermediate values of the encryption of RFC 8291
and the token of VAPID of RFC 8292. The engine reproduces the body of the
example of RFC 8291 byte for byte, and it reads the claims and checks the
signature of the token of RFC 8292.

### SQLite

The inspector of the files of SQLite reads the header of a database, the pages
of the trees of the B-trees, the cells, the records, the payloads that
overflow, and the frames of the log of the write-ahead with their salts and
their rolling checksum. The reader is written in the workspace and follows the
file format that SQLite publishes.

The fixtures of the inspector under `test/fixtures/sqlite/` are two real
files, written by SQLite 3.51.0 through the module `sqlite3` of the standard
library of Python, which is linked against the same library as the command
line `sqlite3` of the system: a database of a bookshop with two tables, two
indexes, a summary that overflows on the pages that follow, and four hundred
rows that make the root of the table an interior page; and the log of the
write-ahead of a second database, with three transactions. The expectations
are read back with the command line of SQLite, so every value of them is a
value that SQLite reports.
