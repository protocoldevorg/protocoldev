# QR and barcode payload fixtures

Every payload in this directory was produced and verified with real
implementations, not by hand.

## The payloads

`gen_qr.cjs` builds the payloads, encodes each of them into a real QR code
with the [`qrcode`](https://www.npmjs.com/package/qrcode) package (MIT), and
decodes the generated image again with
[`zxing-wasm`](https://www.npmjs.com/package/zxing-wasm) (MIT), the WebAssembly
port of the ZXing barcode library. The generator fails when a payload does not
survive the round trip, so the files are exactly the content that a scanner
returns for the images in `qr/`.

Two payloads are cross checked with a second implementation:

- `vcard.txt` is parsed with the [`vcf`](https://www.npmjs.com/package/vcf)
  package (MIT), which reports the same name and the same phone numbers.
- `gs1.txt` is decoded with the
  [`gs1-parser`](https://www.npmjs.com/package/gs1-parser) package (MIT),
  which reports the same GTIN and the same lot number.

The payment payloads follow the published specifications: the merchant QR code
uses the tag and length value format of the EMVCo merchant QR code, and the
EPC payload follows the EPC QR Code version 1.0 with its CRC-16-CCITT
checksum. The generator computes that checksum, and the inspector verifies it.

## Regenerating the fixtures

```sh
npm install qrcode@1.5.4 zxing-wasm@3.1.8 vcf@2.1.2 gs1-parser@1.1.0
node gen_qr.cjs
```

The script writes the payload files and the QR code images into `qr/`.

## Expected results

| Fixture | Expected result |
| --- | --- |
| `wifi.txt` | The Wi-Fi network `ProtocolDev Office` with the authentication type `WPA` and a warning that the password travels in clear text. |
| `vcard.txt` | The vCard of Erika Mustermann with the organization, two phone numbers, the email address, the address, and the birthday. |
| `vcalendar.txt` | A vCalendar with the event `Protocol Toolbox review`. |
| `emv-merchant.txt` | The EMV merchant QR code of `PROTOCOLDEV CAFE` in Berlin with the country `DE` and the merchant category `5812`. |
| `epc-sepa.txt` | The EPC payment code of `PROTOCOLDEV BERLIN` with the identifier `DE33100205000001194700`, the amount `12.34 EUR`, and a valid checksum. |
| `gs1.txt` | The GS1 element string with the GTIN-14 `09521234543213`, the lot `LOT4711`, the use by date `270630`, and the best before date `260630`. |
| `otpauth.txt` | The one time password URI of the issuer `ProtocolDev` with the secret `JBSWY3DPEHPK3PXP`. |
| `magnet.txt` | The magnet link with the info hash `9b7c1e6f2a3b4c5d6e7f8091a2b3c4d5e6f70819`. |
| `geo.txt` | The coordinates `52.520008,13.404954` of Berlin. |
| `url.txt` | The link to `https://example.com/protocols/dns` with the query `tab=records&server=1.1.1.1`. |
