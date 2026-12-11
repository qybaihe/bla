import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { comparePolymorphArtifacts } from "../src/engine/polymorph-report.js";
const roots: string[] = [];
function fixture() { const root = mkdtempSync(join(tmpdir(), "bla-poly-complete-")); roots.push(root); const a = join(root, "a"), b = join(root, "b"); mkdirSync(a); mkdirSync(b); return { a, b }; }
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
it("accepts a complete inventory exactly at the requested file cap", () => {
  const { a, b } = fixture();
  for (const dir of [a,b]) writeFileSync(join(dir, "entry.js"), "export const x = 1;");
  const result = comparePolymorphArtifacts({ dirA: a, dirB: b, maxFiles: 1, expect: "same" });
  expect(result.truncated).toBe(false); expect(result.status).toBe("ok"); expect(result.reproducible).toBe(true);
});
it("cannot pass an equality gate based on only the inspected prefix", () => {
  const { a, b } = fixture();
  for (const dir of [a,b]) writeFileSync(join(dir, "a.js"), "export const x = 1;");
  writeFileSync(join(a, "z.js"), "export const x = 2;"); writeFileSync(join(b, "z.js"), "export const x = 3;");
  const result = comparePolymorphArtifacts({ dirA: a, dirB: b, maxFiles: 1, expect: "same" });
  expect(result.truncated).toBe(true); expect(result.reproducible).toBe(false); expect(result.status).toBe("error");
  expect(result.pairedFileCount).toBe(1);
});
it("cannot certify two trees with nothing comparable in common", () => {
  const { a, b } = fixture();
  const result = comparePolymorphArtifacts({ dirA: a, dirB: b, expect: "same" });
  expect(result.pairedFileCount).toBe(0);
  expect(result.reproducible).toBe(false);
  expect(result.status).toBe("fail");
});
it("surfaces depth cutoffs instead of declaring two unseen subtrees reproducible", () => {
  const { a, b } = fixture();
  for (const dir of [a,b]) { const deep = join(dir, ...Array.from({length:9}, (_,i) => `d${i}`)); mkdirSync(deep, {recursive:true}); writeFileSync(join(deep, "entry.js"), "export const x = 1;"); }
  const result = comparePolymorphArtifacts({ dirA: a, dirB: b, expect: "same" });
  expect(result.truncated).toBe(true); expect(result.reproducible).toBe(false); expect(result.status).toBe("error");
});
