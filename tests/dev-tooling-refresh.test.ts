import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { isDevToolingFile } from "../src/core/dev-tooling.js";

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

it.each(["package.json", "pyproject.toml", "deno.json", "deno.jsonc"])(
  "refreshes package-root classification after %s is created and removed",
  (manifest) => {
    const root = mkdtempSync(join(tmpdir(), "bla-tooling-refresh-"));
    roots.push(root);
    const path = join(root, "vite.config.js");
    expect(isDevToolingFile(path, "vite.config.js")).toBe(false);
    writeFileSync(join(root, manifest), "{}");
    expect(isDevToolingFile(path, "vite.config.js")).toBe(true);
    rmSync(join(root, manifest));
    expect(isDevToolingFile(path, "vite.config.js")).toBe(false);
  },
);
