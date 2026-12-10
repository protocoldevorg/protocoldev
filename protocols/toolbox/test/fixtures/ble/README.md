# Bluetooth Low Energy fixtures

The folder holds the data that the inspector of the Bluetooth Low Energy
reads.

| File | Meaning |
| --- | --- |
| `btsnoop_hci.log` | A real capture in the format `btsnoop` of a controller of Bluetooth Low Energy, with the commands of the host, the events of the controller, and the reports of the advertising of several devices. |
| `fixtures.json` | The capture, the interpretation of every advertising payload of the capture, and the trace of the protocol of the attribute. |
| `gen_ble.mjs` | The generator of `fixtures.json`. |
| `gen_assigned_numbers.mjs` | The generator of the assigned numbers of the Bluetooth SIG. |
| `gen_gatt.c` | The program that asks the server of the attributes of BTstack for the answers of a client that discovers a peripheral. |

## The capture

The capture comes from the project `btsnoop-decoder`
(<https://github.com/bertrandmartel/btsnoop-decoder>), which publishes it
under the MIT license as the file of its test. The capture holds 69 records:
the commands that the host sends to the controller, the status of the
commands, and 59 reports of the advertising that hold 15 different payloads of
real devices, among them a beacon of Texas Instruments, a sensor of a flower
care, and a tracker of a pet.

The format `btsnoop` counts the microseconds since the first of January of the
year zero, the epoch of the ticks of .NET, and not since 1970. The inspector
subtracts the difference when it shows the moment of a record.

## The independent check of the advertising data

The generator runs the package `ble-central-advertisements`
(<https://www.npmjs.com/package/ble-central-advertisements>), which is
published under the Apache License 2.0, over every payload of the capture.
The package parses the structures of the advertising data on its own, and the
generator stores its reading next to the payload. The test of the suite then
compares the reading of the inspector with the reading of the package, so a
mistake in the parsing of the flags, the names, the power, the identifiers of
the companies, or the lists of the services shows up at once.

## The trace of the protocol of the attribute

The program `gen_gatt.c` fills a database of the services and the
characteristics, sends the requests of a client that discovers the peripheral,
and prints the answers of the server of the attributes of BTstack
(<https://github.com/bluekitchen/btstack>), which is published under the
BSD-3-Clause license. The trace holds:

| Request | Answer | Meaning |
| --- | --- | --- |
| `02b900` | `031700` | The exchange of the MTU: the client asks for 185 bytes, the server offers 23. |
| `100100ffff0028` | `110601000500001806000b000d180c000f000f18` | The services of the peripheral: the Generic Access, the Heart Rate, and the Battery service. |
| `080100ffff0328` | `09070200020300002a0400020500012a0700100800372a` | The first characteristics: the name of the device, its appearance, and the measurement of the heart rate. |
| `080900ffff0328` | `09070a00020b00382a0d00120e00192a` | The characteristics that the answer above did not hold, because the MTU limits the length of an answer. |
| `0a0b00` | `0b` | The read of the position of the sensor, which holds no value. |
| `0aff00` | `010aff0001` | The read of a handle that the peripheral does not hold: the server answers with the error of the attribute that was not found. |

## Regenerating the fixtures

```sh
node protocols/toolbox/test/fixtures/ble/gen_assigned_numbers.mjs
node protocols/toolbox/test/fixtures/ble/gen_ble.mjs
```

The program of BTstack needs a checkout of the project. The instructions of
the build stand at the head of `gen_gatt.c`.
