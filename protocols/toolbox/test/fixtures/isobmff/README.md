# Fixtures of the inspector of the files of ISO base media

The folder holds the files that the inspector of the files of ISO base media
reads, and the readings of the reference implementation that the test suite
compares with.

## The files

| File | Where it comes from | What it holds |
| --- | --- | --- |
| `dashinit.mp4` | the test data of `c2pa-rs` | an initialisation segment of DASH, with the brands `iso6` and `dash`, a track of video of H.264, and the box that carries a manifest of C2PA |
| `nested_moov_1000.mp4` | the test data of `c2pa-rs` | a file whose movie holds a thousand movies inside, the worst case that a parser of boxes meets |

## The licences

The test data of `c2pa-rs` is under the Apache License 2.0.

## The reference readings

Every file was read a second time by the package `mp4box` (BSD-3-Clause), a
parser of the format, which gives the brands of the file and the tracks with
their codecs and their scales of time. The readings are stored in
`fixtures.json`, next to the files, and the test suite compares the inspector
with them.

The second file breaks the reference implementation, which is the point of
that fixture: the inspector reads a thousand levels of boxes without a word.

## The generator

```bash
cd protocols/toolbox/test/fixtures/isobmff
node gen_isobmff.mjs
```

The script needs the network to fetch the test data and the package `mp4box`,
which the repository installs as a development dependency. It writes
`fixtures.json` and `expectations.json`.
