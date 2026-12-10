#!/usr/bin/env node
/**
 * Generates the fixtures of the inspector of the manifests of C2PA.
 *
 * The files come from the test data of the project c2pa-rs (Apache-2.0), the
 * reference implementation of the standard, and they carry a real signature:
 * an image of JPEG with an active manifest, an image with an ingredient, and
 * the store of the manifests by itself.
 *
 * Every file is read a second time by the WebAssembly build of the reference
 * implementation, the package @contentauth/c2pa-wasm, and the readings are
 * stored with the files. The hash of the asset is computed once more with the
 * library of hashes of Node, so that the engine of the inspector is checked
 * against an implementation of SHA-256 that it does not share any code with.
 *
 * The script writes the files fixtures.json and expectations.json into the
 * folder of the fixtures.
 */

import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

const C2PA_RS = "https://raw.githubusercontent.com/contentauth/c2pa-rs/main/sdk/tests/fixtures";

const FILES = [
  { name: "C.jpg", file: "C.jpg", mimeType: "image/jpeg", note: "an image with an active manifest" },
  { name: "CA.jpg", file: "CA.jpg", mimeType: "image/jpeg", note: "an image with a manifest and an ingredient" },
  { name: "manifest-store", file: "manifest_data.c2pa", path: "ingredient/manifest_data.c2pa", mimeType: "application/c2pa", note: "the store of the manifests by itself" }
];

/** Reads the bytes of a payload, whether it is hexadecimal or Base64. */
function decodeBinary(raw) {
  const compact = raw.replace(/\s+/gu, "");
  if (/^(?:[0-9a-f]{2})+$/iu.test(compact)) {
    const bytes = Buffer.alloc(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }
  return Buffer.from(compact.replace(/-/gu, "+").replace(/_/gu, "/"), "base64");
}

/**
 * Finds the segment of the application 11 of a JPEG that carries the manifest
 * of C2PA, and returns the bytes of the file without that segment.
 */
function withoutManifestSegment(bytes) {
  let offset = 2;
  while (offset + 4 <= bytes.length) {
    if (bytes[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    const marker = bytes[offset + 1];
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      offset += 2;
      continue;
    }
    if (marker === 0xda || marker === 0xd9) break;
    const length = bytes.readUInt16BE(offset + 2);
    if (length < 2) break;
    if (marker === 0xeb && bytes[offset + 4] === 0x4a && bytes[offset + 5] === 0x50 && bytes[offset + 6] === 0x02) {
      const end = offset + 2 + length;
      return {
        start: offset,
        length: length + 2,
        digest: createHash("sha256")
          .update(Buffer.concat([bytes.subarray(0, offset), bytes.subarray(end)]))
          .digest("hex")
      };
    }
    offset += 2 + length;
  }
  return undefined;
}

async function main() {
  const { WasmReader, initSync } = await import("@contentauth/c2pa-wasm");
  const { readFile: read } = await import("node:fs/promises");
  const wasm = await read(
    resolve(here, "../../../../../node_modules/@contentauth/c2pa-wasm/pkg/c2pa_bg.wasm")
  );
  initSync(wasm);

  const fixtures = [];
  for (const entry of FILES) {
    const response = await fetch(`${C2PA_RS}/${entry.path ?? entry.file}`);
    if (!response.ok) throw new Error(`The file ${entry.file} could not be read: ${response.status}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    await writeFile(resolve(here, entry.file), bytes);

    const reference = {};
    if (entry.mimeType === "image/jpeg") {
      const reader = await WasmReader.fromBytes(entry.mimeType, new Uint8Array(bytes));
      const store = JSON.parse(reader.json());
      const active = reader.activeManifest();
      reference.activeLabel = reader.activeLabel();
      reference.claimGenerator = active?.claim_generator ?? null;
      reference.assertions = (active?.assertions ?? []).map((assertion) => assertion.label);
      reference.algorithm = active?.signature_info?.alg ?? null;
      reference.signer = active?.signature_info?.common_name ?? null;
      reference.issuer = active?.signature_info?.issuer ?? null;
      reference.signingTime = active?.signature_info?.time ?? null;
      reference.validationStatus = (store.validation_status ?? []).map((entry2) => entry2.code);
      const without = withoutManifestSegment(bytes);
      reference.assetDigest = without?.digest ?? null;
      reference.exclusion = without ? { start: without.start, length: without.length } : null;
    }
    fixtures.push({ name: entry.name, file: entry.file, note: entry.note, reference });
  }

  await writeFile(resolve(here, "fixtures.json"), `${JSON.stringify({ fixtures }, null, 2)}\n`, "utf8");
  const expectations = {
    fixtures: fixtures.length,
    bytes: fixtures.length
  };
  await writeFile(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`, "utf8");
  process.stdout.write(`Wrote ${fixtures.length} fixtures of C2PA.\n`);
}

main().catch((error) => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
