import { describe, expect, it } from "vitest";
import { buildSarifReport } from "../src/core/sarif.js";
import { buildPackagingGatesSarif } from "../src/engine/packaging-gates.js";
import type { AuditReport } from "../src/core/types.js";
import type { ReleaseExposureReport } from "../src/core/release-exposure.js";
import type { PackagingGatesReport } from "../src/engine/packaging-gates.js";
const audit = (location: string): AuditReport => ({
  targetPath: "project", exposedItems: [{ id: "1", name: "entry", kind: "function", location,
    riskLevel: "high", reaToolUsed: "test", estimatedTokensToReconstruct: 1, estimatedCostUsd: 0, reason: "fixture" }],
} as unknown as AuditReport);
const uri = (log: ReturnType<typeof buildSarifReport>) => log.runs[0].results[0]!.locations[0].physicalLocation.artifactLocation.uri;
describe("SARIF artifact URIs", () => {
  it.each([
    ["src/my file#1?.js", "src/my%20file%231%3F.js"],
    ["src/100%.js", "src/100%25.js"],
    ["src/中文.js", "src/%E4%B8%AD%E6%96%87.js"],
    ["/repo/my file.js", "file:///repo/my%20file.js"],
    ["C:\\repo\\my file.js", "file:///C:/repo/my%20file.js"],
  ])("encodes audit file %s", (path, expected) => {
    const report = buildSarifReport(audit(`${path}:7`));
    expect(uri(report)).toBe(expected);
    expect(report.runs[0].results[0]!.locations[0].physicalLocation.region?.startLine).toBe(7);
  });
  it("encodes release source-map and lint paths with the same rules", () => {
    const a = { ...audit("entry.js"), exposedItems: [] };
    const exposure = { findings: [{ file: "dist/app #1.map", kind: "embedded-source-text", representation: "standalone-map" }] } as ReleaseExposureReport;
    expect(uri(buildSarifReport(a, exposure))).toBe("dist/app%20%231.map");
    const gates = { findings: [{ id: "x", gate: "plaintext-secret", relativePath: "dist/app #1.js", severity: "error", oneLineAdvice: "fixture", shouldRefuseBankrupt: true }] } as unknown as PackagingGatesReport;
    expect(uri(buildPackagingGatesSarif(gates))).toBe("dist/app%20%231.js");
  });
});
