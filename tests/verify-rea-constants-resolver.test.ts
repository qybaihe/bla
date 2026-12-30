import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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

// Directory junctions work without a privilege on Windows; symlinks need one.
const canLinkDirectory = (() => {
  const root = mkdtempSync(join(tmpdir(), "bla-rea-junction-probe-"));
  roots.push(root);
  try {
    const target = join(root, "target");
    mkdirSync(target);
    symlinkSync(target, join(root, "link"), process.platform === "win32" ? "junction" : "dir");
    return true;
  } catch {
    return false;
  }
})();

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

  it.skipIf(!canLinkDirectory)("does not read source files through a linked directory", () => {
    const outside = mkdtempSync(join(tmpdir(), "bla-fake-rea-outside-"));
    roots.push(outside);
    writeFileSync(
      join(outside, "outsideLimits.ts"),
      [
        "export const DEFAULT_BUN_READER_LIMITS = {",
        "  module_count: 1,",
        "  representation_bytes: 1,",
        "};",
        "",
      ].join("\n"),
      "utf8",
    );
    const rea = fakeRea("// no limits in the real tree\n");
    symlinkSync(
      outside,
      join(rea, "src", "domain", "linked"),
      process.platform === "win32" ? "junction" : "dir",
    );
    const line = row("MAX_BUN_MODULE_COUNT", rea);
    expect(line).toContain("property not found");
    expect(line).not.toContain("found 1");
  });

  it("refuses a source tree nested deeper than the walk bound", () => {
    const rea = fakeRea("export const DEFAULT_ARTIFACT_MEMBER_COUNT = 100_000;\n");
    let dir = join(rea, "src");
    for (let i = 0; i <= 40; i++) {
      dir = join(dir, "d");
      mkdirSync(dir);
    }
    writeFileSync(join(dir, "deep.ts"), "export const DEEP = 1;\n", "utf8");
    const run = spawnSync(process.execPath, ["scripts/verify-rea-constants.mjs"], {
      cwd: process.cwd(),
      encoding: "utf8",
      env: { ...process.env, REA_ROOT: rea },
    });
    expect(run.status).not.toBe(0);
    expect(run.stderr).toMatch(/maximum directory depth/i);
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

  /**
   * REA 7.0.0 (#14623) moved `MAX_SNAPSHOT_HASH_CANDIDATES` out of a standalone
   * `export const` into the per-call `FLUTTER_APK_LIMIT_BOUNDS` table, one level
   * deeper than `findObjectProperty` reads. `verify:rea` follows it to
   * `default_value` instead of reporting a missing constant.
   */
  it("reads a per-call default inside a *_LIMIT_BOUNDS table", () => {
    const rea = fakeRea(
      [
        "export const FLUTTER_APK_LIMIT_BOUNDS = {",
        "  apk_bytes: {",
        "    default_value: 2 * 1024 * 1024 * 1024,",
        "    maximum: Number.MAX_SAFE_INTEGER,",
        '    unit: "bytes",',
        "  },",
        "  snapshot_hash_candidates: {",
        "    default_value: 64,",
        "    maximum: 0x7fffffff,",
        '    unit: "count",',
        "  },",
        "} as const;",
        "",
      ].join("\n"),
    );
    const line = row("MAX_SNAPSHOT_HASH_CANDIDATES", rea);
    expect(line).toContain("PASS");
    expect(line).toContain("64");
  });

  it("fails by name when a *_LIMIT_BOUNDS entry loses its default_value", () => {
    const rea = fakeRea(
      [
        "export const FLUTTER_APK_LIMIT_BOUNDS = {",
        "  snapshot_hash_candidates: {",
        "    maximum: 0x7fffffff,",
        '    unit: "count",',
        "  },",
        "} as const;",
        "",
      ].join("\n"),
    );
    const line = row("MAX_SNAPSHOT_HASH_CANDIDATES", rea);
    expect(line).toContain("FAIL");
    expect(line).toContain("FLUTTER_APK_LIMIT_BOUNDS.snapshot_hash_candidates.default_value");
  });
});
