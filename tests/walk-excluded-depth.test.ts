import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { walkBounded } from "../src/core/walk.js";
const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
it.each([true, false])("does not report deliberately excluded directories as a depth cutoff (descend=%s)", (descendAtMaxDepth) => {
  const root = mkdtempSync(join(tmpdir(), "bla-excluded-depth-"));
  roots.push(root);
  mkdirSync(join(root, "ignored"));
  mkdirSync(join(root, "included"));
  writeFileSync(join(root, "entry.js"), "module.exports = 1;");
  const errors: string[] = [];
  const files = walkBounded(root, {
    maxDepth: 0, maxFiles: 10, descendAtMaxDepth,
    skipDir: (_path, name) => name === "ignored",
    onError: (path) => errors.push(path),
  });
  expect(files).toEqual([join(root, "entry.js")]);
  expect(errors).toEqual([join(root, "included")]);
});
