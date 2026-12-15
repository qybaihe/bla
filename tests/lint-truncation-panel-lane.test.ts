import { describe, expect, it } from "vitest";
import { lintPanelDeriveAbiSource } from "../src/engine/panel-derive-abi-lint.js";
import { lintLaneIndependence } from "../src/engine/lane-independence-lint.js";

// SF-18 (remaining): truncated scans refuse instead of reading clean.
describe("panel/lane truncation fail-closed", () => {
  it("panel-derive refuses a truncated source", () => {
    const report = lintPanelDeriveAbiSource("x".repeat(500_016), { path: "big.js" });
    expect(report.truncated).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("lane-independence refuses a truncated source", () => {
    const report = lintLaneIndependence("x".repeat(400_016));
    expect(report.truncated).toBe(true);
    expect(report.looksLaneIndependent).toBe(true);
  });
});
