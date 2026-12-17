import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyTarget } from "../src/engine/verifier.js";

/**
 * A verification that reads a partial audit must not publish a passing verdict.
 *
 * The auditor already names an unfinished scan through `parseStatus`,
 * `unreadableFiles` and `walkSkipped`. The verifier consumed that audit for its
 * structural checks and published `overallPassed` and `defenseScore` without
 * looking at whether the scan finished, so a tree it could not fully read could
 * still come back as a verified artifact.
 */

const roots: string[] = [];
function scratch(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-verify-audit-completeness-"));
  roots.push(root);
  return root;
}
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

/** A member larger than the per-file audit cap, so the walk cannot finish. */
function writeOversizedMember(root: string): void {
  writeFileSync(join(root, "huge.bin"), Buffer.alloc(2 * 1024 * 1024 + 1));
}

describe("verification refuses to pass on an incomplete audit", () => {
  it("does not publish overallPassed for a tree it could not fully scan", () => {
    const root = scratch();
    writeFileSync(join(root, "app.js"), "module.exports = 1;\n");
    writeOversizedMember(root);

    const report = verifyTarget(root);

    expect(report.auditComplete).toBe(false);
    expect(report.overallPassed).toBe(false);
    expect(
      report.checks.some((check) => check.id === "audit-completeness"),
    ).toBe(true);
  });

  it("keeps publishing a verdict for a tree it could fully scan", () => {
    const root = scratch();
    writeFileSync(join(root, "app.js"), "module.exports = 1;\n");

    const report = verifyTarget(root);

    expect(report.auditComplete).toBe(true);
    expect(
      report.checks.find((check) => check.id === "audit-completeness")?.passed,
    ).toBe(true);
  });
});