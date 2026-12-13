# CAN, J1939, OBD-II and UDS fixtures

The fixtures hold five databases of networks, five frames of a trace, eight
readings of OBD-II, and thirteen messages of UDS. Every one of them comes
from a real implementation, and every one of them is read a second time by
another implementation, so that the inspector of the toolbox and the reference
agree on every bit.

## The databases of the networks

| Database | What it holds |
| --- | --- |
| `CSS-Electronics-SAE-J1939-DEMO.dbc` | A database of J1939 with two groups: EEC1, which carries the speed of the engine, and CCVS1, which carries the speed of the vehicle. The file carries the SPN of J1939 of every signal and the comments of the standard. |
| `vehicle.dbc` | A database of a car of the road with 217 messages: the multiplexed groups of the body, the inertial platform, the GPS, and the temperatures of the infrared sensors. |
| `motohawk.dbc` | A database of one message whose three signals travel in the order of Motorola, with the start bits 7, 6, and 0. |
| `comments_hex_and_motorola_converted_from_sym.dbc` | A database whose signals travel in the order of Motorola and whose start bits are 7, 15, 23, 31, 39, 47, 55, and 63. |
| `issue_184_extended_mux_cascaded.dbc` | A message whose signals are multiplexed twice: the selector `MUX_A` chooses a group, and the signal `muxed_A_2_MUX_B` chooses the signals inside that group. It is the case that the issue 184 of the repository `cantools` describes. |
| `canmatrix-j1939.dbc` | The database of J1939 that the package `canmatrix` holds, with 357 messages, the SPN of every signal, and the long name of every signal. The inspector reads it to build its own table of J1939; it is not a fixture of a test. |

## The frames of the trace

| Frame | What it holds |
| --- | --- |
| `18F004FE#0CF00400F401FE00` | EEC1 of a J1939 network: the speed of the engine is 7808 rpm. The database of the example holds the priority 3 under the identifier `0x0CF004FE`, and the trace holds the priority 6: the inspector finds the message by its group and by its source, and says so. |
| `18FEF1FE#0000640000000000` | CCVS1 of the same network: the speed of the vehicle is 100 km/h. |
| `0CF004FE#0CF00400F401FE00` | The same group with the priority that the database holds. |
| `18ECFF24#1014010203040506` | The first frame of the transport of ISO 15765-2: it opens a message of 20 bytes. |
| `123#0102030405060708` | A frame whose identifier holds the eleven bits that CAN gives to the frames of a network that is not J1939. |

## The readings of OBD-II

The eight readings come from the simulator `obd2-simulator`: the load of the
engine, the temperature of the coolant, the speed of the engine, the speed of
the vehicle, the mass of the air that flows, the position of the throttle, the
level of the fuel in the tank, and the absolute load of the engine. The
simulator adds a jitter to every reading, and the value that it encodes is
caught while it encodes it, so that the test compares the reading of the
inspector with the value that the simulator held.

The formulas of the inspector are those of ISO 15031-6 and of SAE J1979, and
not those of the packages of npm: the package `obd` reads the load of the
engine and the speed of the engine the wrong way round.

## The messages of UDS

The eight requests and the five refusals come from the package `udsoncan`:
the change of the session of the diagnostics, the reset of the control module,
the reading of the trouble codes, the reading of the number of identification
of the vehicle, the control of a routine, the access to the security, the
presence of the tester, and the clearing of the trouble codes. The five
refusals are the general refusal, the service that the ECU does not
implement, the conditions that forbid the request, the identifier that is out
of range, and the answer that tells the client that the ECU is still working.

The table of the inspector holds every code that the package `udsoncan` holds,
and the test suite compares the two tables.

## Sources

| Part | Source | Independent reading |
| --- | --- | --- |
| The databases | The examples of the repository `CSS-Electronics/api-examples` (MIT) and the test data of the repository `cantools` (MIT). | The package `cantools` reads every database, decodes every frame of the fixtures, and the test suite compares every signal with the reading of the reference. |
| The table of J1939 | The crate `sae-j1939-rs` (MIT or Apache-2.0), the crate `voltage_j1939` (MIT or Apache-2.0), and the database of the package `canmatrix` (BSD-2-Clause). | The generator compares the layout of the signals of the two sources and leaves out the five signals on which they do not agree; the list of those five is in `expectations.json`. |
| The readings of OBD-II | The simulator `obd2-simulator` (MIT), which is a development dependency of the workspace. | The value that the simulator encodes is caught while it encodes it, and the reading of the inspector must agree with it. |
| The messages of UDS | The package `udsoncan` (MIT). | The package builds the requests and the refusals, and its table of the codes of the negative answers is compared with the table of the inspector. |

## Generation

```
node protocols/toolbox/test/fixtures/can/gen_can.mjs
```

The script downloads the databases that are not in the folder yet, unpacks the
two crates of Rust, writes the table of J1939 into the file
`src/engines/can-j1939.ts`, reads every database with `cantools`, builds the
messages of UDS with `udsoncan`, asks the simulator of OBD-II for its
readings, and writes the files `fixtures.json` and `expectations.json`.

The reading of the databases and of the messages of UDS needs the packages
`cantools` and `udsoncan` of Python, and the reading of OBD-II needs the
package `obd2-simulator` of npm, which is a development dependency of the
workspace.
