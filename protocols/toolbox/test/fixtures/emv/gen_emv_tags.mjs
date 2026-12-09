// Writes the EMV tag dictionary of the inspector from the `emv` package.
//
// The `emv` package (MIT licence) holds the tag numbers and their names of
// the EMV application layer. The generated file is kept in the tree so that
// the inspector does not depend on the card reader parts of that package.

import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// The package does not export the path of the module with the dictionary, so
// the file is loaded from the directory of the entry point.
const require = createRequire(import.meta.url);
const tagsModule = join(dirname(require.resolve("emv")), "emv-tags.js");
const { EMV_TAGS } = await import(pathToFileURL(tagsModule).href);

const here = dirname(fileURLToPath(import.meta.url));
const target = join(here, "..", "..", "src", "engines", "emv-tags.ts");

const entries = Object.entries(EMV_TAGS).sort(([left], [right]) => left.localeCompare(right));
const body = entries.map(([tag, name]) => `  ${JSON.stringify(tag)}: ${JSON.stringify(name)}`).join(",\n");

const source = `/**
 * The EMV tag dictionary.
 *
 * The tag numbers and their names come from the \`emv\` package (MIT licence),
 * a chip card library for PC/SC readers. The generated file is kept in the
 * tree so that the inspector does not depend on the card reader parts of that
 * package.
 */

export const EMV_TAGS: Record<string, string> = {
${body}
};
`;

writeFileSync(target, source);
console.log(`emv-tags.ts written with ${entries.length} tags`);
