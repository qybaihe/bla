import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { classifyBrowserBundles } from "../src/engine/browser-bundle.js";
const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
it("propagates browser-global evidence to transitive chunks without an HTML entry", () => {
  const root = mkdtempSync(join(tmpdir(), "bla-browser-imports-")); roots.push(root);
  const sources: Record<string, string> = {
    "entry.js": 'import { value } from "./chunk.js"; document.title = value;',
    "chunk.js": 'export { value } from "./leaf.js";',
    "leaf.js": 'export const value = "hello"; import "./entry.js";',
    "server.js": 'export const value = "server";',
  };
  const candidates = Object.entries(sources).map(([name, source]) => {
    const path = join(root, name); writeFileSync(path, source);
    return { path, relativePath: name, format: "javascript" };
  });
  const result = classifyBrowserBundles(candidates, root);
  expect(result.has(join(root, "entry.js"))).toBe(true);
  expect(result.has(join(root, "chunk.js"))).toBe(true);
  expect(result.has(join(root, "leaf.js"))).toBe(true);
  expect(result.has(join(root, "server.js"))).toBe(false);
});
