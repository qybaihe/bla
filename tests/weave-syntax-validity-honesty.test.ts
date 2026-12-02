import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyWeaveTarget } from "../src/shields/weave/weave-decoy.js";

const tempDirs: string[] = [];
function tempFile(name: string, content: string): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-weave-syntax-"));
  tempDirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, content, "utf8");
  return path;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("weave syntax validity honesty", () => {
  it("does not claim Python syntax validity without a parser", () => {
    const path = tempFile("broken.py", "def broken(:\n    pass\n");
    const file = verifyWeaveTarget(path).files[0]!;
    expect(file.syntaxValid).not.toBe(true);
  });

  it("does not claim native syntax validity without a compiler", () => {
    const path = tempFile("broken.c", "int f( { return 0; }\n");
    const file = verifyWeaveTarget(path).files[0]!;
    expect(file.syntaxValid).not.toBe(true);
  });

  it("still reports a JavaScript parse failure", () => {
    const path = tempFile("broken.js", "function f( {\n");
    const file = verifyWeaveTarget(path).files[0]!;
    expect(file.syntaxValid).toBe(false);
  });
});