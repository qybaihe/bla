import { describe, expect, it } from "vitest";
import { buildSarifReport } from "../src/core/sarif.js";
import type { AuditReport } from "../src/core/types.js";

/**
 * A SARIF rule's `defaultConfiguration.level` is set from the first result that
 * introduces the rule. When a later result for the same rule is more severe,
 * the rule default kept the earlier, milder level even though the result itself
 * carried the right one. Consumers that read rule severity under-reported.
 */

function auditWithLevels(levels: readonly string[]): AuditReport {
  return {
    targetPath: "project",
    exposedItems: levels.map((riskLevel, i) => ({
      id: String(i),
      name: `item${i}`,
      kind: "function",
      location: `src/a.js:${i + 1}`,
      riskLevel,
      reaToolUsed: "test",
      estimatedTokensToReconstruct: 1,
      estimatedCostUsd: 0,
      reason: "fixture",
    })),
  } as unknown as AuditReport;
}

describe("SARIF rule level", () => {
  it("raises a rule's default level to the worst severity seen", () => {
    const log = buildSarifReport(auditWithLevels(["high", "critical"]));

    const rule = log.runs[0].tool.driver.rules.find((r) => r.id === "BLA-AUDIT-FUNCTION");
    expect(rule?.defaultConfiguration.level).toBe("error");
    expect(log.runs[0].results.map((r) => r.level)).toEqual(["warning", "error"]);
  });

  it("keeps the worst level when the milder result comes last", () => {
    const log = buildSarifReport(auditWithLevels(["critical", "high"]));

    const rule = log.runs[0].tool.driver.rules.find((r) => r.id === "BLA-AUDIT-FUNCTION");
    expect(rule?.defaultConfiguration.level).toBe("error");
  });
});
