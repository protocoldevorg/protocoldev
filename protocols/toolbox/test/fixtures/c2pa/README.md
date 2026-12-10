# Fixtures of the inspector of the manifests of C2PA

The folder holds the files that the inspector of the manifests of C2PA reads,
and the readings of the reference implementation that the test suite compares
with.

## The files

| File | Where it comes from | What it holds |
| --- | --- | --- |
| `C.jpg` | the test data of `c2pa-rs` | an image of JPEG with an active manifest, four assertions, a thumbnail, and a signature of PS256 with two certificates |
| `CA.jpg` | the test data of `c2pa-rs` | an image of JPEG with a manifest, an ingredient, and a store of the manifests that is split over two segments of the application 11 |
| `manifest_data.c2pa` | the test data of `c2pa-rs` | the store of the manifests by itself, without any image around it |

Every file carries a **real signature** that was made with the test
certificates of the project, so the engine reads the claim, the signature, and
the chain of the certificates exactly as a verifier would.

## The licences

The test data of `c2pa-rs` is under the Apache License 2.0.

## The reference readings

Every image was read a second time by the WebAssembly build of the reference
implementation, the package `@contentauth/c2pa-wasm` (MIT), which is the
build of `c2pa-rs` that the WebAssembly version of the standard uses. The
readings are stored in `fixtures.json`, next to the files, and the test suite
compares the inspector with them.

The hash of the content is computed a second time by the generator script with
the library of hashes of Node, over the file without the segments that carry
the manifest, so that the engine is checked against an implementation of
SHA-256 that it does not share any code with.

## The generator

```bash
cd protocols/toolbox/test/fixtures/c2pa
node gen_c2pa.mjs
```

The script needs the network to fetch the test data and the package
`@contentauth/c2pa-wasm`, which the repository installs as a development
dependency. It writes `fixtures.json` and `expectations.json`.
