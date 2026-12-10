# Fixtures of the inspector of the messages of OCPP

The folder holds the messages that the inspector of the Open Charge Point
Protocol reads, and the readings of the reference implementation that the test
suite compares with.

## The messages

The files `*.suite.ts.txt` are the files of the suite of tests of the package
`typed-ocpp` (MIT, <https://github.com/jacoscaz/typed-ocpp>). The suite holds
real messages of the protocol, some of them valid and some of them broken on
purpose: a message of the arrival without the model of the charge point, a
message of the end of a transaction that carries the measures of the
temperature, a message of the state of the connector, a request of the
configuration whose value is longer than the standard allows.

The script `gen_ocpp.mjs` reads those files with the parser of TypeScript,
takes the messages out of them, and writes each message twice: as the JSON
that the protocol carries, and as the frame that travels on the wire (two
bytes of length, then the JSON).

## The session

The session of charging holds twelve messages: the notification of the
arrival, the heartbeat, the authorisation, the beginning of the transaction,
the measures, and the end of the transaction, each with its answer. The
payloads of the session are built from the schemas of the protocol and are
then checked by the reference implementation, so that every message of the
session is one that a charge point may send.

## The readings

Every message is checked by `typed-ocpp`, which holds the schemas of the
versions 1.6J and 2.0.1. The verdict of the reference implementation, and the
words that it uses when it refuses a message, are stored in `fixtures.json`
next to the messages. The test suite compares the inspector with them.

## The generator

```bash
cd protocols/toolbox/test/fixtures/ocpp
node gen_ocpp.mjs
```

The script needs the network to fetch the suite of tests and the package
`typed-ocpp`, which the repository installs as a dependency. It writes
`fixtures.json` and `expectations.json`.
