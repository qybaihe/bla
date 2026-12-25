import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { walkBounded } from "../src/core/walk.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function canCreateDirLink(target: string, link: string): boolean {
  try {
    symlinkSync(target, link, process.platform === "win32" ? "junction" : "dir");
    return true;
  } catch {
    return false;
  }
}

/**
 * `walkBounded` dropped every entry that is neither a regular file nor a
 * directory (symlinks, FIFOs) with a bare `continue`, while depth cutoffs and
 * the file cap are reported. A caller that must stay honest about an
 * incomplete inventory had no way to learn that a member was skipped.
 */
describe("walkBounded non-regular entries", () => {
  it("reports a skipped directory link instead of dropping it silently", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-walk-skip-"));
    dirs.push(dir);
    mkdirSync(join(dir, "target"));
    writeFileSync(join(dir, "target", "inside.js"), "const x = 1;\n");
    writeFileSync(join(dir, "plain.js"), "const y = 2;\n");
    const link = join(dir, "link");
    if (!canCreateDirLink(join(dir, "target"), link)) return;

    const skipped: Array<{ name: string; kind: string }> = [];
    const files = walkBounded(dir, {
      maxDepth: 3,
      maxFiles: 100,
      accept: (full) => full.endsWith(".js"),
      onSkipped: (path, kind) => skipped.push({ name: basename(path), kind }),
    });

    expect(files.map((f) => basename(f))).toContain("plain.js");
    expect(skipped).toContainEqual({ name: "link", kind: "symlink" });
  });
});
