# EMV fixtures

`fixtures.json` holds the messages of the chip card application layer and
`expectations.json` holds the values that the parsers of the `emv` package
(MIT licence) report for the same bytes.

| File | Meaning |
| --- | --- |
| `fixtures.json` | The messages with their hexadecimal bytes. |
| `expectations.json` | The values that the `emv` package parses. |
| `gen_emv.cjs` | The generator of both files. |
| `gen_emv_tags.mjs` | The generator of the tag dictionary of the inspector. |

The messages cover the flow of a contactless payment:

| Fixture | Message |
| --- | --- |
| `ppse-response` | The response of the selection of the payment system directory with the application template of the payment system. |
| `gpo-format-1` | The response of the get processing options in the format one with the application interchange profile and the file locator. |
| `gpo-format-2` | The response of the get processing options in the format two. |
| `pan-read` | The response of the read of the cardholder number. |
| `track-2-read` | The response of the read of the track equivalent data with the separator, the expiry date, and the service code. |
| `cvm-list` | The list of the cardholder verification methods of the application with the amounts X and Y. |
| `pdol` | The list of the data objects that the card requests from the terminal. |
| `generate-ac` | The response of the generate AC with the cryptogram, the cryptogram information data, and the issuer application data. |
| `select-command` | The command of the selection of the application of the payment system. |
| `gpo-command` | The command of the get processing options. |

The tag dictionary of the inspector holds the 105 tags of the `emv` package
with their names. The test suite compares the values that the inspector
computes with the values that the parsers of the package report, so a change
in the inspector cannot pass unnoticed.

## Regenerating the fixtures

```sh
npm install emv@3.0.0
node gen_emv.cjs
node gen_emv_tags.mjs ../../src/engines/emv-tags.ts
```

The `emv` package does not export the path of the module with the dictionary,
so the generator loads the file from the directory of the entry point of the
package.

## Expected results

| Message | Expected result |
| --- | --- |
| `ppse-response` | The status word 9000, the template 6F with the children 84 and A5. |
| `gpo-format-2` | The application interchange profile 3C00 and the file locator of the records 1 to 2 of the file 1. |
| `pan-read` | The cardholder number with the last four digits only in the findings. |
| `track-2-read` | The expiry date 2025-12 and the service code 101 of the track data. |
| `cvm-list` | The amounts X and Y and the three rules of the cardholder verification. |
| `pdol` | The eleven data objects that the card requests from the terminal. |
| `generate-ac` | The cryptogram A1B2C3D4E5F60718 and the type of the cryptogram. |
