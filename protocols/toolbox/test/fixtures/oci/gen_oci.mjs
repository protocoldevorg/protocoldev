#!/usr/bin/env node
/**
 * Generates the fixtures of the inspector of the images of OCI.
 *
 * The documents come from a public registry: the index, the manifest, and
 * the configuration of the images of Docker Hub, and three layers that the
 * registry holds, one of them with a file that may be run.
 *
 * Every reading is taken a second time by an implementation that is
 * independent of the engine: the library of hashes of Node computes the
 * digests, and the package tar-stream reads the archives of the layers.
 *
 * The script writes the files fixtures.json and expectations.json into the
 * folder of the fixtures.
 */

import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const tarStream = require("tar-stream");

const REGISTRY = "https://registry-1.docker.io";
const REPOSITORY = "library/redis";
const ACCEPT = [
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.docker.distribution.manifest.v2+json"
].join(", ");

/** The digest of the bytes with the algorithm sha256. */
function digestOf(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

/** Reads a token of the registry for the repository. */
async function token() {
  const response = await fetch(`https://auth.docker.io/token?service=registry.docker.io&scope=repository:${REPOSITORY}:pull`);
  const body = await response.json();
  return body.token;
}

/** Reads a document of the registry with its bytes. */
async function readBlob(path, bearer, accept) {
  const response = await fetch(`${REGISTRY}/v2/${REPOSITORY}/${path}`, {
    headers: { Authorization: `Bearer ${bearer}`, ...(accept ? { Accept: accept } : {}) }
  });
  if (!response.ok) throw new Error(`The registry answered ${response.status} for ${path}`);
  const bytes = Buffer.from(await response.arrayBuffer());
  return { bytes, digest: response.headers.get("docker-content-digest") ?? digestOf(bytes) };
}

/** Reads the entries of an archive with the package tar-stream. */
function readEntries(bytes) {
  return new Promise((resolvePromise, rejectPromise) => {
    const extract = tarStream.extract();
    const entries = [];
    extract.on("entry", (header, stream, next) => {
      const chunks = [];
      stream.on("data", (chunk) => chunks.push(chunk));
      stream.on("end", () => {
        entries.push({
          name: header.name,
          type: header.type,
          mode: header.mode,
          size: header.size,
          uid: header.uid,
          gid: header.gid,
          link: header.linkname || undefined,
          contentLength: chunks.reduce((total, chunk) => total + chunk.length, 0)
        });
        next();
      });
      stream.resume();
    });
    extract.on("finish", () => resolvePromise(entries));
    extract.on("error", rejectPromise);
    extract.end(bytes);
  });
}

async function main() {
  const bearer = await token();

  const indexBlob = await readBlob("manifests/latest", bearer, ACCEPT);
  const index = JSON.parse(indexBlob.bytes.toString("utf8"));
  const platforms = index.manifests.filter((manifest) => manifest.platform?.os && manifest.platform.architecture !== "unknown");
  const attestations = index.manifests.filter((manifest) => manifest.annotations?.["vnd.docker.reference.type"] === "attestation-manifest");

  const amd64 = platforms.find((manifest) => manifest.platform.architecture === "amd64");
  const manifestBlob = await readBlob(`manifests/${amd64.digest}`, bearer, ACCEPT);
  const manifest = JSON.parse(manifestBlob.bytes.toString("utf8"));

  const configBlob = await readBlob(`blobs/${manifest.config.digest}`, bearer);
  const config = JSON.parse(configBlob.bytes.toString("utf8"));

  // Three layers of the image are small enough to travel with the fixtures:
  // the layer of the volume, the layer that holds no file, and the layer of
  // the script that starts the service.
  const wanted = manifest.layers.filter((layer) => layer.size < 4096);
  const layers = [];
  for (const layer of wanted) {
    const blob = await readBlob(`blobs/${layer.digest}`, bearer);
    const { gunzipSync } = await import("node:zlib");
    const archive = gunzipSync(blob.bytes);
    const entries = await readEntries(archive);
    layers.push({
      name: layer.digest.slice(7, 19),
      digest: layer.digest,
      diffId: config.rootfs.diff_ids[manifest.layers.indexOf(layer)],
      size: layer.size,
      base64: blob.bytes.toString("base64"),
      reference: {
        digest: digestOf(blob.bytes),
        diffId: digestOf(archive),
        uncompressedSize: archive.length,
        entries
      }
    });
  }

  const fixtures = {
    index: {
      text: indexBlob.bytes.toString("utf8"),
      digest: digestOf(indexBlob.bytes),
      reference: {
        schemaVersion: index.schemaVersion,
        mediaType: index.mediaType,
        manifests: index.manifests.length,
        platforms: platforms.map((manifest) => `${manifest.platform.os}/${manifest.platform.architecture}${manifest.platform.variant ? `/${manifest.platform.variant}` : ""}`),
        attestations: attestations.length
      }
    },
    manifest: {
      text: manifestBlob.bytes.toString("utf8"),
      digest: digestOf(manifestBlob.bytes),
      reference: {
        schemaVersion: manifest.schemaVersion,
        mediaType: manifest.mediaType,
        configDigest: manifest.config.digest,
        configSize: manifest.config.size,
        layers: manifest.layers.map((layer) => ({ digest: layer.digest, size: layer.size, mediaType: layer.mediaType }))
      }
    },
    config: {
      text: configBlob.bytes.toString("utf8"),
      digest: digestOf(configBlob.bytes),
      reference: {
        architecture: config.architecture,
        os: config.os,
        created: config.created,
        exposedPorts: Object.keys(config.config.ExposedPorts ?? {}),
        env: config.config.Env ?? [],
        entrypoint: config.config.Entrypoint ?? [],
        cmd: config.config.Cmd ?? [],
        workingDir: config.config.WorkingDir,
        diffIds: config.rootfs.diff_ids,
        history: config.history.length
      }
    },
    layers
  };

  const expectations = {
    platforms: platforms.length,
    attestations: attestations.length,
    layers: manifest.layers.length,
    diffIds: config.rootfs.diff_ids.length,
    history: config.history.length,
    exposedPorts: Object.keys(config.config.ExposedPorts ?? {}).length,
    smallLayers: layers.length,
    entries: layers.reduce((total, layer) => total + layer.reference.entries.length, 0)
  };

  await writeFile(resolve(here, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`, "utf8");
  await writeFile(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`, "utf8");
  process.stdout.write(`Wrote the index, the manifest, the configuration, and ${layers.length} layers.\n`);
}

main().catch((error) => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
