import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildTestJsAesUnwrapFootgun } from "../src/engine/js-aes-unwrap-lint.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-lint-exclude-"));
  tempDirs.push(dir);
  return dir;
}

describe("bla lint exclude", () => {
  it("drops findings from excluded project-relative paths", () => {
    const dir = scratch();
    writeFileSync(join(dir, "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");
    writeFileSync(join(dir, "clean.js"), "export const answer = 42;\n", "utf8");

    const all = scanPackagingGates({ directory: dir, includeProtectTimeGates: false });
    expect(all.findings.some((f) => f.relativePath === "license.cjs")).toBe(true);
    expect(all.shouldRefuseBankrupt).toBe(true);

    const excluded = scanPackagingGates({
      directory: dir,
      includeProtectTimeGates: false,
      exclude: ["license.cjs"],
    });
    expect(excluded.findings.some((f) => f.relativePath === "license.cjs")).toBe(false);
    expect(excluded.shouldRefuseBankrupt).toBe(false);
    expect(excluded.gateCounts["js-aes-unwrap"]).toBe(0);
  });

  it("still reports the same finding in the source of a folded build twin", () => {
    const dir = scratch();
    writeFileSync(join(dir, "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");

    const excluded = scanPackagingGates({
      directory: dir,
      includeProtectTimeGates: false,
      exclude: ["other.js"],
    });
    expect(excluded.findings.some((f) => f.relativePath === "license.cjs")).toBe(true);
  });
});