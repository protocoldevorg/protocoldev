# OCI fixtures

The fixtures hold the documents and the layers of a real image of Docker Hub,
so that the inspector of the images of OCI is checked against what a registry
really serves.

## Sources

| Part | Source | Independent reading |
| --- | --- | --- |
| `index` | The index of `docker.io/library/redis:latest`, with the images of the eight architectures and the eight attestations of the builder. | The library of hashes of Node computes the digest of the document. |
| `manifest` | The manifest of the image of the architecture `amd64`. | The library of hashes of Node. |
| `config` | The configuration of that image, with the port that it opens, the environment, the command, and the history of the build. | The library of hashes of Node. |
| `layers` | Five layers of the image, among them the layer of the volume, the layer that holds no file, and the layer of the script that starts the service. | `tar-stream` (MIT) reads the archives, and the library of hashes of Node computes the digest and the identifier of difference. |

The layers were chosen because they are small enough to travel with the
fixtures: the biggest of them holds 2179 bytes. Every layer is stored as it
came from the registry, compressed with gzip, so that the inspector has to
unpack it before it reads the archive.

The identifier of difference of a layer is the digest of the archive after it
was unpacked, and the configuration of the image holds one identifier for
every layer that changed the file system. The fixtures therefore let the
inspector check the two digests of a layer against the two documents that
name it.

## Generation

```sh
node protocols/toolbox/test/fixtures/oci/gen_oci.mjs
```

The script asks the registry of Docker Hub for an anonymous token, reads the
index, the manifest, the configuration, and the small layers, and writes
`fixtures.json` and `expectations.json` next to itself. The package
`tar-stream` is a development dependency of the workspace; it never reaches
the browser.
