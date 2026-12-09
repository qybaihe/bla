import type * as NodeFs from "node:fs";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";

/**
 * A directory audit names the members it could not read and downgrades
 * `parseStatus` to "partial". The single-file path called `readFileSync` bare,
 * and format detection opens the file too, so `bla audit app.js --json` died
 * with a raw EPERM: no report, no `unreadableFiles` entry, and no JSON for a CI
 * job to parse.
 */

const denied = { read: "", open: "" };

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof NodeFs>();
  const readFileSync = ((path: unknown, options?: unknown) => {
    if (denied.read.length > 0 && String(path).endsWith(denied.read)) {
      const error = new Error(
        `EACCES: permission denied, open '${String(path)}'`,
      ) as NodeJS.ErrnoException;
      error.code = "EACCES";
      throw error;
    }
    return (actual.readFileSync as unknown as (p: unknown, o?: unknown) => unknown)(path, options);
  }) as typeof actual.readFileSync;
  const openSync = ((path: unknown, ...rest: unknown[]) => {
    if (denied.open.length > 0 && String(path).endsWith(denied.open)) {
      const error = new Error(
        `EPERM: operation not permitted, open '${String(path)}'`,
      ) as NodeJS.ErrnoException;
      error.code = "EPERM";
      throw error;
    }
    return (actual.openSync as unknown as (p: unknown, ...r: unknown[]) => unknown)(path, ...rest);
  }) as typeof actual.openSync;
  return { ...actual, default: actual, readFileSync, openSync };
});

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  denied.read = "";
  denied.open = "";
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

describe("single-file audit records a target it cannot read", () => {
  it("returns a partial report when the content read is denied", () => {
    const dir = tempDir("bla-audit-unreadable-read-");
    const file = join(dir, "app.js");
    writeFileSync(file, "'use strict';\nmodule.exports = { run: () => 1 };\n");

    denied.read = join("app.js");
    const report = auditTarget(file);

    expect(report.unreadableFiles).toEqual(["app.js: EACCES"]);
    expect(report.reaSimulation.parseStatus).toBe("partial");
    expect(report.byteSize).toBe(0);
    expect(report.sha256).toBe(EMPTY_SHA256);
    expect(report.detectedFormat).toBe("javascript");
  });

  it("returns a partial report when format detection cannot open the target", () => {
    const dir = tempDir("bla-audit-unreadable-open-");
    const file = join(dir, "app.js");
    writeFileSync(file, "module.exports = 1;\n");

    denied.open = join("app.js");
    const report = auditTarget(file);

    expect(report.unreadableFiles).toEqual(["app.js: EPERM"]);
    expect(report.reaSimulation.parseStatus).toBe("partial");
    expect(report.detectedFormat).toBe("unknown");
  });

  it("audits the same file normally once it can be read", () => {
    const dir = tempDir("bla-audit-readable-file-");
    const file = join(dir, "app.js");
    writeFileSync(file, "'use strict';\nmodule.exports = { run: () => 1 };\n");

    const report = auditTarget(file);

    expect(report.unreadableFiles).toBeUndefined();
    expect(report.reaSimulation.parseStatus).toBe("complete");
    expect(report.byteSize).toBeGreaterThan(0);
  });
});