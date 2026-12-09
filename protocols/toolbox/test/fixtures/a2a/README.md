# A2A fixtures

`fixtures.json` holds the Agent Cards and the traces of the task lifecycle of
the inspector. `expectations.json` holds the values that the reference
implementation of the protocol reports for the same data.

| File | Meaning |
| --- | --- |
| `fixtures.json` | The Agent Cards and the traces. |
| `expectations.json` | The canonical form of the card and the values of the task states. |
| `gen_a2a.cjs` | The generator of both files. |

The Agent Cards and the traces cover the following cases:

| Fixture | Message |
| --- | --- |
| `signed-card` | The sample Agent Card of section 8.5 of the specification, signed with the reference SDK. |
| `unsigned-card` | The same card without a signature. |
| `invalid-card` | A card that misses the required fields, repeats a skill identifier, and refers to a security scheme that it does not declare. |
| `multi-turn-trace` | The trace of a task that asks the client for more input and continues after the answer. |
| `illegal-trace` | The trace of a task that leaves a terminal state. |

The signature of the card is created with the `generateAgentCardSignature`
function of the `@a2a-js/sdk` package (Apache-2.0), which applies the JCS
canonicalization of section 8.4.1 of the specification. The test suite
verifies the signature with the inspector and compares the canonical form with
the value that the SDK reports.

The task states are the values of the enumeration `TaskState` of the SDK, so
the test suite compares the numeric values of the inspector with the numbers
that the reference implementation uses.

## Regenerating the fixtures

```sh
npm install @a2a-js/sdk@1.3.0 jose@6.3.1
node gen_a2a.cjs
```

The script writes the cards, the traces, and the expectations, and reports
whether the signature of the card verifies with the public key.

## Expected results

| Fixture | Expected result |
| --- | --- |
| `signed-card` | No error; the signature verifies against the public key of the fixture. |
| `unsigned-card` | No error; the card carries no signature. |
| `invalid-card` | Eight errors: the empty fields, the missing protocol version, the invalid URL, the missing tags, the repeated skill identifier, and the unknown security scheme. |
| `multi-turn-trace` | Five states; the task ends in the terminal state `TASK_STATE_COMPLETED`. |
| `illegal-trace` | One error for the transition out of the terminal state. |
