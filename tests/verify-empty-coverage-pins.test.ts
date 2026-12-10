import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyTarget } from "../src/engine/verifier.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("verify sidecar proof from an integrity-coverage matrix", () => {
  it("does not pass sidecar verification from a matrix that pins nothing", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-verify-empty-pins-"));
    tempDirs.push(dir);
    const target = join(dir, "license.cjs");
    writeFileSync(
      target,
      'module.exports = { check: (key) => key === "ENT-2026-SECRET-AB12CD34" };\n',
      "utf8",
    );
    writeFileSync(
      join(dir, "integrity-coverage.json"),
      JSON.stringify({ schema: "bla-integrity-coverage/v1", expectedSha256: {} }),
      "utf8",
    );

    const report = verifyTarget(target, undefined, { autoDetectBindings: true });

    const check = report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity");
    expect(check?.passed).toBe(false);
    expect(report.overallPassed).toBe(false);
  });

  it("still accepts a matrix that pins the target", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-verify-valid-pins-"));
    tempDirs.push(dir);
    const target = join(dir, "license.cjs");
    const source = 'module.exports = { check: (key) => key === "ENT-2026-SECRET-AB12CD34" };\n';
    writeFileSync(target, source, "utf8");
    writeFileSync(
      join(dir, "integrity-coverage.json"),
      JSON.stringify({
        schema: "bla-integrity-coverage/v1",
        expectedSha256: { "license.cjs": createHash("sha256").update(source).digest("hex") },
      }),
      "utf8",
    );

    const report = verifyTarget(target, undefined, { autoDetectBindings: true });
    expect(report.checks.some((c) => c.id === "sidecar-sibling-digest-integrity")).toBe(false);
  });
});
