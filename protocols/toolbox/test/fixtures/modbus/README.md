# Modbus fixtures

The fixtures hold the frames of Modbus that two implementations built, the
answers of a unit that go wrong, and the registers of the values of floating
point with the four orders of the bytes.

## The frames

The frames of the serial line come from the package `modbus-serial` (ISC),
which writes them to its test port. The test port answers as a slave does:
the answers that hold the registers of the unit, the answer that carries an
exception, the answer whose checksum is wrong, the answer that holds fewer
bytes than it announced, and the answer that names another unit.

The frames of TCP come from the package `jsmodbus` (MIT), which builds the
header of six bytes and the frame of the serial line. **The two packages
build the same frames of the serial line**, byte for byte, and the test suite
compares the frame that the builder of the inspector writes with the frame
that they built.

The frame in ASCII comes from the tests of the package `modbus-serial`, which
publish the frame `:1103006B00037E\r\n` for the request that reads three
registers from the unit 17. The checksum of the line, the LRC, comes from the
package.

## The answers that go wrong

| Frame | What it shows |
| --- | --- |
| `exception` | The unit answers with the function `0x83` and the exception code 4, the failure of the unit. |
| `bad-checksum` | The checksum of the answer differs by one from the checksum of its bytes. The receiver drops the frame. |
| `short-answer` | The answer announces six bytes of data and holds two. The line lost bytes, or the unit cut the answer short. |
| `wrong-unit` | The answer names the unit 6, and the request named the unit 4. Another unit answered. |

## The values of floating point

The registers hold the value 1234.5678 written in the four orders of the
bytes. The order **ABCD** writes the words and the bytes as they are, the
order **CDAB** swaps the words, the order **BADC** swaps the bytes of every
word, and the order **DCBA** reverses every byte.

The registers of the 64 bits follow the same rule with the orders
`ABCDEFGH`, `GHEFCDAB`, `BADCFEHG`, and `HGFEDCBA`.

The fixture holds, for every order, the value that the reader gets, and the
values that the same registers hold under the other orders: the three other
readings are the mistakes that the order of the words produces in the field.

## Sources

| Part | Source | Independent reading |
| --- | --- | --- |
| The frames of the serial line | The package `modbus-serial` (ISC) with its test port, which answers as a unit does. | The checksum of every frame is computed by the package, and the frames of the serial line are built a second time by the package `jsmodbus` (MIT). |
| The frames of TCP | The package `jsmodbus` (MIT), which writes the header of the transaction, the protocol, the length, and the unit. | The header is compared with the frames of the serial line of the other package. |
| The frame in ASCII | The vector of the tests of the package `modbus-serial` (ISC). | The checksum of the line comes from the package. |
| The values of floating point | The library of buffers of Node, which reads the values of IEEE 754. | The same library writes the registers of every order, and the readings of the other orders are computed with it. |

## Generation

```sh
node protocols/toolbox/test/fixtures/modbus/gen_modbus.mjs
```

The script needs no network and no hardware: it drives the test port of the
package `modbus-serial`. It writes `fixtures.json` and `expectations.json`
next to itself.
