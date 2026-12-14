import { describe, expect, it, vi } from "vitest";

/**
 * On a Node without `node:sqlite`, the showcase silently dropped the SQLite
 * target (15 cases) yet derived `overallPassed` solely from `failedCaseIds`
 * — a 15-target aggregate shaped exactly like a full pass, while docs claim
 * 16 targets. The report must name skipped targets and must not claim a
 * passing suite for an incomplete one.
 */

vi.mock("../src/core/sqlite-runtime.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/core/sqlite-runtime.js")>();
  return {
    ...actual,
    isNodeSqliteAvailable: () => false,
  };
});

const { runShowcaseBenchmark } = await import("../src/engine/benchmark.js");

describe("benchmark reports skipped targets honestly", () => {
  it(
    "names the sqlite target as skipped and does not claim a passing suite",
    async () => {
      const report = await runShowcaseBenchmark({ seed: "bench-skip-test" });
      expect(report.skippedCaseIds).toContain("sqlite-db");
      expect(report.suiteComplete).toBe(false);
      expect(report.overallPassed).toBe(false);
      expect(report.failedCaseIds).not.toContain("sqlite-db");
      expect(report.cases.map((c) => c.id)).not.toContain("sqlite-db");
    },
    300_000,
  );
});
