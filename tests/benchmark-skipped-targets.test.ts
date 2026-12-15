import { describe, expect, it, vi } from "vitest";

/**
 * A host without `node:sqlite` still runs the other showcase targets. The
 * resulting report must name the omitted target and must not claim that the
 * advertised 16-target suite passed.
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
      expect(report).toMatchObject({
        skippedCaseIds: expect.arrayContaining(["sqlite-db"]),
        suiteComplete: false,
        overallPassed: false,
      });
      expect(report.failedCaseIds).not.toContain("sqlite-db");
      expect(report.cases.map((c) => c.id)).not.toContain("sqlite-db");
    },
    300_000,
  );
});
