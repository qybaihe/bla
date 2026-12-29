import { closeSync, mkdtempSync, openSync, ftruncateSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { applyBindScope, buildBindScopeContract } from "../src/engine/bind-scope.js";

/**
 * `applyBindScope` resolved `entry_path` without checking that it was inside
 * the target directory, a regular JavaScript entry, or within the lint entry
 * ceiling. It read the path unbounded and, without `outDir`, wrote the injected
 * file back to that absolute path, so an outside regular file could be
 * rewritten.
 */

const dirs: string[] = [];
function scratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const ENTRY = `"use strict";
module.exports.unlock = function unlock(key) {
  return key === "ok" ? "FLAG{in_scope}" : null;
};
`;

const canSymlink = (() => {
  const probe = scratch("bla-entry-symlink-probe-");
  try {
    writeFileSync(join(probe, "a"), "a");
    symlinkSync(join(probe, "a"), join(probe, "b"));
    return true;
  } catch {
    return false;
  }
})();

function sparseFile(path: string, bytes: number): void {
  const fd = openSync(path, "w");
  try {
    ftruncateSync(fd, bytes);
  } finally {
    closeSync(fd);
  }
}

describe("bind-scope apply entry_path containment", () => {
  it("still injects into a regular entry inside the directory", () => {
    const dir = scratch("bla-bind-entry-ok-");
    writeFileSync(join(dir, "license.cjs"), ENTRY);
    const report = applyBindScope({
      directory: dir,
      domains: ["inside.example"],
      dryRun: true,
    });
    expect(report.status).toBe("ok");
    expect(report.runtimeInjected).toBe(true);
  });

  it("refuses an entry_path outside the target directory without writing it", () => {
    const dir = scratch("bla-bind-entry-outside-");
    const outside = scratch("bla-bind-entry-outside-dir-");
    const outsideEntry = join(outside, "license.cjs");
    writeFileSync(outsideEntry, ENTRY);

    const report = applyBindScope({
      directory: dir,
      entryPath: outsideEntry,
      domains: ["inside.example"],
    });

    expect(report.status).toBe("error");
    expect(report.written).toBe(false);
    expect(report.error ?? "").toMatch(/inside the target directory/);
    expect(readFileSync(outsideEntry, "utf8")).toBe(ENTRY);
  });

  it("refuses an outside entry_path even when outDir is set", () => {
    const dir = scratch("bla-bind-entry-outdir-");
    const outside = scratch("bla-bind-entry-outdir-outside-");
    const out = scratch("bla-bind-entry-outdir-out-");
    const outsideEntry = join(outside, "license.cjs");
    writeFileSync(outsideEntry, ENTRY);

    const report = applyBindScope({
      directory: dir,
      entryPath: outsideEntry,
      outDir: out,
      domains: ["inside.example"],
    });

    expect(report.status).toBe("error");
    expect(report.written).toBe(false);
  });

  it("refuses a non-JavaScript entry_path inside the directory", () => {
    const dir = scratch("bla-bind-entry-ext-");
    const notes = join(dir, "notes.txt");
    writeFileSync(notes, ENTRY);

    const report = applyBindScope({
      directory: dir,
      entryPath: notes,
      domains: ["inside.example"],
      dryRun: true,
    });

    expect(report.status).toBe("error");
    expect(report.runtimeInjected).toBe(false);
  });

  it("refuses an entry above the lint entry ceiling", () => {
    const dir = scratch("bla-bind-entry-cap-");
    const big = join(dir, "license.cjs");
    sparseFile(big, 8 * 1024 * 1024 + 1);

    const report = applyBindScope({
      directory: dir,
      entryPath: big,
      domains: ["inside.example"],
      dryRun: true,
    });

    expect(report.status).toBe("error");
    expect(report.lint.reasons).toContain("oversized-entry");
  });

  it.skipIf(!canSymlink)("refuses a symlinked entry inside the directory", () => {
    const dir = scratch("bla-bind-entry-link-");
    const target = join(dir, "real.cjs");
    writeFileSync(target, ENTRY);
    const link = join(dir, "license.cjs");
    symlinkSync(target, link);

    const report = applyBindScope({
      directory: dir,
      entryPath: link,
      domains: ["inside.example"],
      dryRun: true,
    });

    expect(report.status).toBe("error");
    expect(report.error ?? "").toMatch(/not a regular file/);
  });

  it("refuses an entry whose parent symlink escapes the directory", () => {
    const dir = scratch("bla-bind-entry-parent-");
    const outside = scratch("bla-bind-entry-parent-outside-");
    writeFileSync(join(outside, "license.cjs"), ENTRY);
    try {
      symlinkSync(outside, join(dir, "linked"), process.platform === "win32" ? "junction" : "dir");
    } catch {
      return;
    }

    const report = applyBindScope({
      directory: dir,
      entryPath: join(dir, "linked", "license.cjs"),
      domains: ["inside.example"],
      dryRun: true,
    });

    expect(report.status).toBe("error");
    expect(report.error ?? "").toMatch(/inside the target directory/);
  });

  it("keeps a valid contract and entry path unchanged in the report", () => {
    const dir = scratch("bla-bind-entry-path-");
    const entry = join(dir, "index.cjs");
    writeFileSync(entry, ENTRY);
    const contract = buildBindScopeContract({ domains: ["inside.example"] });
    const report = applyBindScope({
      directory: dir,
      entryPath: entry,
      domains: contract.domains,
      dryRun: true,
    });
    expect(report.status).toBe("ok");
    expect(report.entryPath).toBe(entry);
  });
});
