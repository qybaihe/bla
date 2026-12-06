import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

/**
 * A directory audit names the members it could not read and downgrades
 * `parseStatus` to "partial" (see the unreadable-file path just below). The
 * directory listing itself was unguarded, so a single unreadable subdirectory
 * threw out of `auditTarget` and the whole `bla audit` / `bla defend` invocation
 * died with a raw filesystem error: no report, no coverage gap, nothing.
 */

const deniedSuffix = { value: "" };

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const readdirSync = ((path: unknown, options: unknown) => {
    if (deniedSuffix.value.length > 0 && String(path).endsWith(deniedSuffix.value)) {
      const error = new Error(`EACCES: permission denied, scandir '${String(path)}'`) as NodeJS.ErrnoException;
      error.code = "EACCES";
      throw error;
    }
    return (actual.readdirSync as unknown as (p: unknown, o: unknown) => unknown)(path, options);
  }) as typeof actual.readdirSync;
  return { ...actual, default: actual, readdirSync };
});

const { auditTarget } = await import("../src/engine/auditor.js");

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  deniedSuffix.value = "";
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("audit survives a directory it cannot list", () => {
  it("names the unlistable directory instead of aborting the audit", () => {
    const root = tempDir("bla-audit-locked-");
    mkdirSync(join(root, "locked"), { recursive: true });
    writeFileSync(join(root, "app.js"), "exports.add = function add(a, b) { return a + b; };\n");
    deniedSuffix.value = "locked";

    const report = auditTarget(root);

    expect(report.reaSimulation.parseStatus).toBe("partial");
    expect(report.unreadableFiles ?? []).toContain("locked");
  });

  it("still reports a fully readable tree as complete", () => {
    const root = tempDir("bla-audit-clean-");
    writeFileSync(join(root, "app.js"), "exports.add = function add(a, b) { return a + b; };\n");

    const report = auditTarget(root);

    expect(report.reaSimulation.parseStatus).toBe("complete");
    expect(report.unreadableFiles ?? []).toEqual([]);
  });
});
