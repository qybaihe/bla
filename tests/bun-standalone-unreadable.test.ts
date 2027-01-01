import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { detectBunStandaloneGraphInFile } from "../src/shields/formats/bun-standalone.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-bun-unreadable-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("bun standalone file detection honesty", () => {
  it("reports a directory target as unreadable instead of none", () => {
    const dir = tempDir();
    const fakeBin = join(dir, "target");
    mkdirSync(fakeBin);

    expect(detectBunStandaloneGraphInFile(fakeBin)).toMatchObject({ kind: "unreadable" });
  });

  it("still reports a missing path as none", () => {
    expect(detectBunStandaloneGraphInFile(join(tempDir(), "missing"))).toEqual({ kind: "none" });
  });
});
