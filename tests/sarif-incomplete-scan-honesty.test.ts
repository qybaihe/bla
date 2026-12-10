import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildSarifReport } from "../src/core/sarif.js";
import { auditTarget } from "../src/engine/auditor.js";
import type { AuditReport } from "../src/core/types.js";
import type { ReleaseExposureReport } from "../src/core/release-exposure.js";

/**
 * A consumer reads an empty SARIF `results` array as "no findings / clean".
 * An audit that bounded its walk, could not read nested artifacts, or only
 * partially parsed the target used to project exactly that, masking an
 * incomplete scan behind a clean verdict. The incomplete coverage must stay
 * visible in the SARIF instead.
 */

function baseAudit(overrides: Partial<AuditReport> = {}): AuditReport {
  return {
    targetPath: "project",
    exposedItems: [],
    reaSimulation: { parseStatus: "complete" },
    ...overrides,
  } as unknown as AuditReport;
}

function partialRelease(): ReleaseExposureReport {
  return {
    evidenceBasis: "static-file-observation",
    status: "partial",
    scope: "local-map-and-js-ts-css-files-only",
    filesInspected: 3,
    bytesRead: 10,
    findings: [],
    limitations: [{ file: "dist/app.js", reason: "entry exceeded the read cap" }],
    networkAccessed: false,
    targetModified: false,
  } as unknown as ReleaseExposureReport;
}

describe("SARIF incomplete-scan honesty", () => {
  it("keeps a completed scan with no findings as an empty result set", () => {
    const log = buildSarifReport(baseAudit());
    expect(log.runs[0].results).toHaveLength(0);
  });

  it("emits a warning when the audit reports unreadable nested artifacts", () => {
    const log = buildSarifReport(
      baseAudit({
        unreadableFiles: ["a/deep.js"],
        reaSimulation: { parseStatus: "partial" } as AuditReport["reaSimulation"],
      }),
    );
    const result = log.runs[0].results.find((r) => r.ruleId === "BLA-AUDIT-INCOMPLETE");
    expect(result).toBeDefined();
    expect(result?.level).toBe("warning");
    expect(log.runs[0].tool.driver.rules.some((r) => r.id === "BLA-AUDIT-INCOMPLETE")).toBe(true);
  });

  it("emits a warning when the walk hit its bounds even with no unreadable files", () => {
    const log = buildSarifReport(
      baseAudit({ walkSkipped: { directories: 1, files: 0, bytes: 0 } }),
    );
    expect(log.runs[0].results.map((r) => r.ruleId)).toContain("BLA-AUDIT-INCOMPLETE");
  });

  it("does not emit an incomplete warning when nothing was actually skipped", () => {
    const log = buildSarifReport(
      baseAudit({ walkSkipped: { directories: 0, files: 0, bytes: 0 } }),
    );
    expect(log.runs[0].results).toHaveLength(0);
  });

  it("emits a warning when the release exposure scan was partial", () => {
    const log = buildSarifReport(baseAudit(), partialRelease());
    const result = log.runs[0].results.find((r) => r.ruleId === "BLA-RELEASE-INCOMPLETE");
    expect(result).toBeDefined();
    expect(result?.level).toBe("warning");
  });

  it("emits a warning when parsing failed instead of exporting an empty result set", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sarif-failed-parse-"));
    try {
      const target = join(dir, "broken.js");
      writeFileSync(target, "function {{{{{ const = ;\n", "utf8");
      const audit = auditTarget(target);
      expect(audit.reaSimulation.parseStatus).toBe("failed");
      expect(audit.exposedItems).toHaveLength(0);

      const log = buildSarifReport(audit);
      const result = log.runs[0].results.find((r) => r.ruleId === "BLA-AUDIT-INCOMPLETE");
      expect(result).toBeDefined();
      expect(result?.message.text).toContain("failed");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not claim the walk was bounded when only the parse was partial", () => {
    const log = buildSarifReport(
      baseAudit({
        walkSkipped: { directories: 0, files: 0, bytes: 0 },
        reaSimulation: { parseStatus: "partial" } as AuditReport["reaSimulation"],
      }),
    );
    const result = log.runs[0].results.find((r) => r.ruleId === "BLA-AUDIT-INCOMPLETE");
    expect(result?.message.text).not.toContain("walk bounded");
    expect(result?.message.text).toContain("partial");
  });
});
