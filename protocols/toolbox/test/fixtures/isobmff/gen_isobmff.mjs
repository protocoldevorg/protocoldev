#!/usr/bin/env node
/**
 * Generates the fixtures of the inspector of the files of ISO base media.
 *
 * The files come from the test data of the project c2pa-rs (Apache-2.0), and
 * they are real segments: an initialisation segment of DASH with a manifest
 * of C2PA, and a file whose movie holds a thousand movies inside, which is
 * the worst case that a parser of boxes meets.
 *
 * Every file is read a second time by the package mp4box (BSD-3-Clause), a
 * parser of the format, and the readings are stored with the files.
 *
 * The script writes the files fixtures.json and expectations.json into the
 * folder of the fixtures.
 */

import { readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

const C2PA_RS = "https://raw.githubusercontent.com/contentauth/c2pa-rs/main/sdk/tests/fixtures";

const FILES = [
  { name: "dash-init", file: "dashinit.mp4", note: "an initialisation segment of DASH that carries a manifest of C2PA" },
  { name: "nested-moov", file: "nested_moov_1000.mp4", note: "a file whose movie holds a thousand movies inside" }
];

/** Reads a file of MP4 with the reference implementation. */
async function readWithMp4box(path) {
  const { createFile } = await import("mp4box");
  const file = createFile();
  const reading = new Promise((resolveReading, rejectReading) => {
    file.onError = (error) => rejectReading(error);
    file.onReady = (info) =>
      resolveReading({
        brands: info.brands,
        isFragmented: info.isFragmented,
        tracks: info.tracks.map((track) => ({
          id: track.id,
          type: track.type,
          codec: track.codec,
          duration: track.duration,
          timescale: track.timescale,
          nbSamples: track.nb_samples
        }))
      });
  });
  const buffer = await readFile(path);
  const array = buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
  array.fileStart = 0;
  file.appendBuffer(array);
  file.flush();
  return reading;
}

async function main() {
  const fixtures = [];
  for (const entry of FILES) {
    const response = await fetch(`${C2PA_RS}/${entry.file}`);
    if (!response.ok) throw new Error(`The file ${entry.file} could not be read: ${response.status}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    await writeFile(resolve(here, entry.file), bytes);
    // The file whose movie holds a thousand movies inside breaks the
    // reference implementation, which is the point of that fixture.
    let reference = null;
    let referenceError = null;
    try {
      reference = await readWithMp4box(resolve(here, entry.file));
    } catch (error) {
      referenceError = error?.message ?? String(error);
    }
    fixtures.push({ name: entry.name, file: entry.file, note: entry.note, reference, referenceError });
  }

  await writeFile(resolve(here, "fixtures.json"), `${JSON.stringify({ fixtures }, null, 2)}\n`, "utf8");
  const expectations = { fixtures: fixtures.length };
  await writeFile(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`, "utf8");
  process.stdout.write(`Wrote ${fixtures.length} fixtures of ISO base media.\n`);
}

main().catch((error) => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
