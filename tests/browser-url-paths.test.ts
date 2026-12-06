import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { classifyBrowserBundles } from "../src/engine/browser-bundle.js";
const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
it("resolves URL-encoded HTML and module paths without decoding query delimiters twice", () => {
  const root = mkdtempSync(join(tmpdir(), "bla-browser-urls-")); roots.push(root);
  const sources: Record<string, string> = {
    "index.html": '<script type="module" src="./my%20entry.js?v=1"></script>',
    "my entry.js": 'import "./chunk%231.js?build=2"; import "./invalid%ZZ.js";',
    "chunk#1.js": 'export const value = 1;',
    "invalid%ZZ.js": 'export const value = 2;',
  };
  const candidates = Object.entries(sources).map(([name, source]) => {
    const path = join(root, name); writeFileSync(path, source);
    return { path, relativePath: name };
  });
  const result = classifyBrowserBundles(candidates, root);
  expect(result.has(join(root, "my entry.js"))).toBe(true);
  expect(result.has(join(root, "chunk#1.js"))).toBe(true);
  expect(result.has(join(root, "invalid%ZZ.js"))).toBe(false);
});
