# HL7 v2 and FHIR fixtures

The fixtures hold three messages of HL7 v2 and three documents of FHIR. Every
one of them comes from a real implementation, and every one of them is read a
second time by another implementation, so that the inspector of the toolbox
and the reference agree on every field.

## The messages of HL7 v2

| Message | What it holds |
| --- | --- |
| `adt-a01` | An admission of a patient: the header, the event, the identification of the patient, the next of kin, and the visit. The names hold the letters of the Turkish alphabet, and the address and the telephone numbers hold the format of Turkey. |
| `oru-r01` | A set of results of a laboratory: two orders, each with its observations, the units of the measures, the ranges of reference, and the note of the laboratory. |
| `batch` | A file of a batch, with the header of the file, the header of the batch, three messages (an admission, an update, and a discharge), and the trailers. |

The dictionary of the standard gives the name of every field, its type, the
table of the codes that it accepts, and whether the standard requires it. The
inspector uses the definitions of the versions 2.3, 2.5.1, and 2.7.1, and the
structures of the messages.

## The documents of FHIR

| Document | What it holds |
| --- | --- |
| `immunization` | A resource `Immunization` with the narrative, the vaccine, the patient, the encounter, the lot number, and the date of the expiry. |
| `bundle-transaction` | A bundle of a transaction with three patients, their names, their dates of birth, and their sexes. |
| `medication-statement` | A resource `MedicationStatement` with the medication, the patient, and the effective period. |

The narrative of a document repeats the whole story of the patient in a
rendering, so the inspector treats it as an identifier.

## Sources

| Part | Source | Independent reading |
| --- | --- | --- |
| The messages | The examples of the repository `panates/node-hl7v2` (BSD-3-Clause), the package that holds the parser `hl7v2` and the dictionary `hl7v2-dictionary`. | The parser `hl7v2` reads every field, every component, and the name that the dictionary gives it; the validator of the package checks every message against the structure of its type. |
| The documents | The test data of the repository `lantanagroup/FHIR.js` (ISC), the package that holds the validator `fhir`. | The validator `fhir` checks every resource against the definitions of the structure. |
| The names and the tables | The dictionary `hl7v2-dictionary` (BSD-3-Clause), which holds the definitions of the segments, of the data types, and of the tables of every version. | The engine reads the same definitions from the file `src/engines/hl7-tables.ts`, which the script writes from the dictionary. |

## Generation

```sh
node protocols/toolbox/test/fixtures/hl7/gen_hl7.mjs
```

The script needs the network, because it reads the messages and the documents
from their repositories. It writes `fixtures.json` and `expectations.json`
next to itself, and the file `src/engines/hl7-tables.ts` into the folder of
the engines.

The names of the fields and the coded values of the tables are generated, not
written by hand: the script reads them from the dictionary of the package
`hl7v2-dictionary`, which covers every version of the standard.
