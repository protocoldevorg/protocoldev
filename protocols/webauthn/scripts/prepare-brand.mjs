import { cp, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const workspaceRoot = fileURLToPath(new URL("../", import.meta.url));
const brandSource = fileURLToPath(new URL("../../../packages/brand/", import.meta.url));
const brandTarget = join(workspaceRoot, "public", "brand");

await mkdir(brandTarget, { recursive: true });
await cp(join(brandSource, "tokens.css"), join(brandTarget, "tokens.css"));
await cp(join(brandSource, "workbench.css"), join(brandTarget, "workbench.css"));
await cp(join(brandSource, "silk.js"), join(brandTarget, "silk.js"));
await cp(join(brandSource, "shell.js"), join(brandTarget, "shell.js"));
await cp(join(brandSource, "fonts"), join(brandTarget, "fonts"), { recursive: true });
