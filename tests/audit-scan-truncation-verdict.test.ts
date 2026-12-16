import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { protectTarget } from "../src/engine/protector.js";

/**
 * A bounded walk that left entries out used to still report
 * `parseStatus: "complete"`, so a caller could not tell a partial scan from a
 * finished one. The cap-driven skips are named in `walkSkipped`.
 */
const roots: string[] = [];
function scratch(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-audit-truncation-"));
  roots.push(root);
  return root;
}
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("audit scan truncation verdict", () => {
  it("reports a partial parse when a member exceeds the per-file audit cap", () => {
    const root = scratch();
    writeFileSync(join(root, "small.js"), "module.exports = 1;\n");
    writeFileSync(join(root, "huge.bin"), Buffer.alloc(2 * 1024 * 1024 + 1));
    const report = auditTarget(root);
    expect(report.reaSimulation.parseStatus).toBe("partial");
    expect(report.walkSkipped?.files ?? 0).toBeGreaterThanOrEqual(1);
    expect(report.walkSkipped?.bytes ?? 0).toBeGreaterThan(2 * 1024 * 1024);
  });

  it("still reports a complete parse for a tree that fits", () => {
    const root = scratch();
    writeFileSync(join(root, "small.js"), "module.exports = 1;\n");
    const report = auditTarget(root);
    expect(report.reaSimulation.parseStatus).toBe("complete");
    expect(report.walkSkipped).toBeUndefined();
  });

  it("does not publish a protected verdict for a tree it could not finish", () => {
    const root = scratch();
    const source = join(root, "app.js");
    writeFileSync(
      source,
      'export function verifyLicense(key) { return key.startsWith("ENT-") && key.length === 28; }\n',
      "utf8",
    );
    const hardened = join(root, "app.hardened.js");
    protectTarget({
      inputPath: source,
      outputPath: hardened,
      intensity: "bankrupt",
      seed: "partial-verdict",
    });

    // Guard the fixture: on its own the hardened artifact does reach the top band,
    // so the assertion below is about the unfinished scan, not a weak artifact.
    expect(auditTarget(hardened).protectionStatus).toBe("BLA_PROTECTED");

    writeFileSync(join(root, "huge.bin"), Buffer.alloc(2 * 1024 * 1024 + 1));
    const report = auditTarget(root);
    expect(report.reaSimulation.parseStatus).toBe("partial");
    expect(report.protectionStatus).not.toBe("BLA_PROTECTED");
    expect(report.protectionStatus).toBe("PARTIALLY_SHIELDED");
    expect(report.headlineWarning).not.toContain("SHIELD ACTIVE");
    expect(report.coverageContract?.clientArtifact.status).toBe("not-protected");
  });
});
