import { cp, mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const protocol = process.argv[2];
const publicDirectory = process.argv[3];
if (!/^[a-z0-9][a-z0-9-]*$/u.test(protocol ?? "") || !publicDirectory) {
  throw new Error("Usage: prepare-workbench.mjs <protocol-id> <public-directory-relative-to-repository>");
}

const source = resolve(repositoryRoot, "packages/brand/silk.js");
const target = resolve(repositoryRoot, publicDirectory, "brand/silk.js");
if (!target.startsWith(`${resolve(repositoryRoot)}/`)) throw new Error("Public directory must stay inside the repository.");
await mkdir(dirname(target), { recursive: true });
await cp(source, target);

const shellSource = resolve(repositoryRoot, "packages/brand/shell.js");
const shellTarget = resolve(repositoryRoot, publicDirectory, "brand/shell.js");
await cp(shellSource, shellTarget);
console.log(`Prepared shared motion asset for ${protocol}: ${publicDirectory}/brand/silk.js`);
console.log(`Prepared shared shell script for ${protocol}: ${publicDirectory}/brand/shell.js`);
