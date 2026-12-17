import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

/**
 * REA writes several caps through a named constant
 * (`module_count: DEFAULT_ARTIFACT_MEMBER_COUNT`) instead of an inline literal.
 * The drift harness only understood literal arithmetic, so a matching cap was
 * reported as drift. These tests run the real script against a throwaway REA
 * tree and read the two rows that depend on a reference being resolved.
 */
const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function fakeRea(limitsSource: string): string {
  const root = mkdtempSync(join(tmpdir(), "bla-fake-rea-"));
  roots.push(root);
  mkdirSync(join(root, "src", "domain"), { recursive: true });
  writeFileSync(join(root, "src", "domain", "artifactReaderLimits.ts"), limitsSource, "utf8");
  return root;
}

function row(label: string, reaRoot: string): string {
  const run = spawnSync(process.execPath, ["scripts/verify-rea-constants.mjs"], {
    cwd: process.cwd(),
    encoding: "utf8",
    env: { ...process.env, REA_ROOT: reaRoot },
  });
  const line = (run.stdout ?? "")
    .split("\n")
    .find((entry) => entry.includes(label));
  expect(line, `no ${label} row in:\n${run.stdout}`).toBeTruthy();
  return line!.trim();
}

describe("verify:rea resolves a constant that names another constant", () => {
  it("passes a cap written through DEFAULT_ARTIFACT_MEMBER_COUNT", () => {
    const rea = fakeRea(
      [
        "export const DEFAULT_ARTIFACT_MEMBER_COUNT = 100_000;",
        "export const DEFAULT_BUN_READER_LIMITS = {",
        "  module_count: DEFAULT_ARTIFACT_MEMBER_COUNT,",
        "  representation_bytes: DEFAULT_ARTIFACT_MEMBER_COUNT,",
        "};",
        "",
      ].join("\n"),
    );
    const line = row("MAX_BUN_MODULE_COUNT", rea);
    expect(line).toContain("PASS");
    expect(line).toContain("100000");
  });

  it("names the reference it could not resolve instead of a bare parse error", () => {
    const rea = fakeRea(
      [
        "export const DEFAULT_BUN_READER_LIMITS = {",
        "  module_count: MISSING_CAP_CONSTANT,",
        "};",
        "",
      ].join("\n"),
    );
    const line = row("MAX_BUN_MODULE_COUNT", rea);
    expect(line).toContain("FAIL");
    expect(line).toContain("MISSING_CAP_CONSTANT");
  });
});
