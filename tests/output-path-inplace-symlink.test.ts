import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertSafeOutputPath } from "../src/core/output-path.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function write(path: string, content: string): void {
  writeFileSync(path, content, "utf8");
}

function canSymlink(): boolean {
  const dir = tempDir("bla-symlink-probe-");
  const a = join(dir, "a.txt");
  const b = join(dir, "b.txt");
  write(a, "x\n");
  try {
    symlinkSync(a, b);
    rmSync(b);
    return true;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("output-path in-place symlink guard", () => {
  it("refuses an in-place overwrite whose target path is a symlink to a sensitive file", () => {
    if (!canSymlink()) {
      // Windows without Developer Mode/admin cannot create symlinks; skip.
      return;
    }
    const dir = tempDir("bla-outpath-");
    const sensitive = join(dir, "sensitive.txt");
    writeFileSync(sensitive, "SECRET\n");

    // The caller's "input" path is a symlink pointing at the sensitive file.
    const symlinkInput = join(dir, "input.js");
    symlinkSync(sensitive, symlinkInput);

    // In-place overwrite of the symlinked input should be refused.
    expect(() =>
      assertSafeOutputPath(symlinkInput, symlinkInput, false, true),
    ).toThrow(/symlink|unsafe|refuse/i);
  });

  it("still allows a normal in-place overwrite when no symlink is involved", () => {
    const dir = tempDir("bla-outpath-");
    const input = join(dir, "input.js");
    writeFileSync(input, "const x = 1;\n");

    expect(() => assertSafeOutputPath(input, input, false, true)).not.toThrow();
  });
});
