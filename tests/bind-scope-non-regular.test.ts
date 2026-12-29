import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  BIND_SCOPE_SCHEMA,
  buildBindScopeContract,
  buildBindScopeRuntimeSnippet,
  discoverAndLintBindScope,
  lintBindScopeFile,
} from "../src/engine/bind-scope.js";

/**
 * `walkFiles` in `bind-scope.ts` accepted any directory entry whose name
 * matched, including symlinks and special files, and `lintBindScopeFile` read
 * them with `statSync` + `readFileSync` that followed links and could block on
 * a FIFO. Discovery now collects only regular files and the direct lint path
 * reads through the bounded regular-file reader.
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

const canSymlink = (() => {
  const probe = scratch("bla-bind-symlink-probe-");
  try {
    writeFileSync(join(probe, "a"), "a");
    symlinkSync(join(probe, "a"), join(probe, "b"));
    return true;
  } catch {
    return false;
  }
})();

function contractJson(domains: readonly string[]): string {
  return JSON.stringify(buildBindScopeContract({ domains }), null, 2);
}

describe("bind-scope rejects symlinked and non-regular contracts", () => {
  it.skipIf(!canSymlink)("skips a symlinked contract during discovery", () => {
    const root = scratch("bla-bind-discovery-");
    const outside = scratch("bla-bind-outside-");
    writeFileSync(join(root, "bind-scope.json"), contractJson(["inside.example"]));
    const outsideContract = join(outside, "outside.bind-scope.json");
    writeFileSync(outsideContract, contractJson(["outside.example"]));
    symlinkSync(outsideContract, join(root, "linked.bind-scope.json"));

    const reports = discoverAndLintBindScope(root);

    expect(reports.map((r) => r.path)).toContain(join(root, "bind-scope.json"));
    expect(reports.some((r) => r.path.endsWith("linked.bind-scope.json"))).toBe(false);
    expect(JSON.stringify(reports)).not.toContain("outside.example");
  });

  it.skipIf(!canSymlink)("returns a parse-error report for a symlinked contract path", () => {
    const root = scratch("bla-bind-direct-");
    const outside = scratch("bla-bind-direct-outside-");
    const outsideContract = join(outside, "outside.bind-scope.json");
    writeFileSync(outsideContract, contractJson(["outside.example"]));
    const link = join(root, "bind-scope.json");
    symlinkSync(outsideContract, link);

    const report = lintBindScopeFile(link);

    expect(report.reasons).toContain("parse-error");
    expect(report.contract).toBeUndefined();
    expect(JSON.stringify(report)).not.toContain("outside.example");
  });

  it.skipIf(!canSymlink)("does not follow a symlinked paired entry", () => {
    const dir = scratch("bla-bind-entry-");
    const outside = scratch("bla-bind-entry-outside-");
    const contract = buildBindScopeContract({ domains: ["inside.example"] });
    const contractPath = join(dir, "bind-scope.json");
    writeFileSync(contractPath, JSON.stringify(contract, null, 2));
    const outsideEntry = join(outside, "license.cjs");
    writeFileSync(outsideEntry, `${buildBindScopeRuntimeSnippet(contract)}module.exports = {};\n`);
    const entryLink = join(dir, "license.cjs");
    symlinkSync(outsideEntry, entryLink);

    const report = lintBindScopeFile(contractPath, entryLink);

    expect(report.runtimeCheckPresent).toBe(false);
    expect(report.reasons).toContain("missing-runtime-check");
    expect(report.ok).toBe(false);
  });

  it("skips a linked directory named like a contract during discovery", () => {
    const root = scratch("bla-bind-junction-");
    const outside = scratch("bla-bind-junction-outside-");
    writeFileSync(join(root, "bind-scope.json"), contractJson(["inside.example"]));
    writeFileSync(join(outside, "bind-scope.json"), contractJson(["outside.example"]));
    const linkedDir = join(root, "linked.bind-scope.json");
    try {
      symlinkSync(outside, linkedDir, process.platform === "win32" ? "junction" : "dir");
    } catch {
      return; // filesystem refuses links; the symlink cases above cover POSIX CI
    }

    const reports = discoverAndLintBindScope(root);

    expect(reports.map((r) => r.path)).toContain(join(root, "bind-scope.json"));
    expect(reports.some((r) => r.path === linkedDir)).toBe(false);
    expect(reports.some((r) => r.path.startsWith(linkedDir))).toBe(false);
  });

  it("returns a parse-error report when the contract path is a directory", () => {
    const root = scratch("bla-bind-dir-");
    const report = lintBindScopeFile(root);
    expect(report.schema).toBe(BIND_SCOPE_SCHEMA);
    expect(report.reasons).toContain("parse-error");
    expect(report.shouldRefuseBankrupt).toBe(true);
  });
});
