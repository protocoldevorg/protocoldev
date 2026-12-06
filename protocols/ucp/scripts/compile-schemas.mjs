import { readdir, readFile, mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import Ajv2020 from "ajv/dist/2020.js";
import standaloneCode from "ajv/dist/standalone/index.js";
import codegen from "ajv/dist/compile/codegen/index.js";
import { build } from "esbuild";
import { schemaOptions, supportedVersion } from "../src/schemas.js";
import { workbenchFormats } from "../src/validation-formats.js";

const src = new URL("../src/", import.meta.url);
const output = new URL("generated/", src);
const schemas = new URL(`../vendor/${supportedVersion}/schemas/`, import.meta.url);
const ajv = new Ajv2020({
  allErrors: true,
  ownProperties: true,
  strict: false,
  formats: workbenchFormats,
  code: { source: true, esm: true, formats: codegen._`workbenchFormats` },
});

async function addSchemas(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) await addSchemas(new URL(`${entry.name}/`, directory));
    else if (entry.name.endsWith(".json")) {
      ajv.addSchema(JSON.parse(await readFile(new URL(entry.name, directory), "utf8")));
    }
  }
}

await addSchemas(schemas);
const exportsById = {};
for (const [name, { schema }] of Object.entries(schemaOptions)) {
  ajv.addSchema(schema);
  exportsById[name] = schema.$id;
}

const generated = standaloneCode(ajv, exportsById);
const { outputFiles } = await build({
  stdin: {
    contents: `import { workbenchFormats } from "./validation-formats.js";\n${generated}`,
    resolveDir: fileURLToPath(src),
  },
  bundle: true,
  format: "esm",
  platform: "browser",
  write: false,
});
await mkdir(output, { recursive: true });
await writeFile(new URL("validators.mjs", output), outputFiles[0].text);
