import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { isNodeSqliteAvailable } from "../src/core/sqlite-runtime.js";
import { runShowcaseBenchmark } from "../src/engine/benchmark.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");

/** Every surface that publishes the aggregate showcase figure. */
const AGGREGATE_SURFACES = ["README.md", "STATE.md", "docs/readme/README_zh.md"] as const;

/**
 * Reads the published aggregate as `~<token>× … ~<cost>×`, in that order. The
 * figure always carries a `~`, which keeps the per-target table rows (bare
 * `**3,172.7×**`) and prose ranges (`300×–2,800×`) out of the match set.
 */
function publishedAggregate(rel: string): { readonly token: number; readonly cost: number } {
  const figures = [...read(rel).matchAll(/~([\d.,]+)×/g)]
    .map((match) => Number(match[1]!.replace(/,/g, "")))
    .filter((value) => Number.isFinite(value));
  expect(figures.length, `${rel} must state exactly one token and one cost figure`).toBe(2);
  return { token: figures[0]!, cost: figures[1]! };
}

/**
 * Small wobble is tolerated so this guard survives a seed or estimator tweak,
 * while still catching the ~40% drift these figures had accumulated.
 */
const TOLERANCE = 0.1;

describe("benchmark aggregate claim drift", () => {
  it("states one aggregate figure across README, STATE and the localized readme", () => {
    const [head, ...rest] = AGGREGATE_SURFACES.map((rel) => ({ rel, ...publishedAggregate(rel) }));
    for (const figure of rest) {
      expect(figure.token, `${figure.rel} token figure vs ${head!.rel}`).toBe(head!.token);
      expect(figure.cost, `${figure.rel} cost figure vs ${head!.rel}`).toBe(head!.cost);
    }
  });

  it.skipIf(!isNodeSqliteAvailable())(
    "keeps the published aggregate within 10% of the showcase run",
    async () => {
      const report = await runShowcaseBenchmark();
      for (const rel of AGGREGATE_SURFACES) {
        const { token, cost } = publishedAggregate(rel);
        expect(
          Math.abs(token - report.aggregateTokenMultiplier) / report.aggregateTokenMultiplier,
          `${rel} claims ${token}× vs computed ${report.aggregateTokenMultiplier}×`,
        ).toBeLessThan(TOLERANCE);
        expect(
          Math.abs(cost - report.aggregateCostMultiplier) / report.aggregateCostMultiplier,
          `${rel} claims ${cost}× vs computed ${report.aggregateCostMultiplier}×`,
        ).toBeLessThan(TOLERANCE);
      }
    },
  );

  it.skipIf(!isNodeSqliteAvailable())(
    "keeps every per-target row in README.md and README_zh.md equal to the computed benchmark",
    async () => {
      const report = await runShowcaseBenchmark();
      expect(report.cases).toHaveLength(16);
      for (const rel of ["README.md", "docs/readme/README_zh.md"] as const) {
        const text = read(rel);
        const multipliers = [...text.matchAll(/\*\*([\d,]+\.\d)×\*\*/g)].map((m) =>
          Number(m[1]!.replace(/,/g, "")),
        );
        expect(multipliers, `${rel} per-target multiplier rows`).toEqual(
          report.cases.map((c) => c.tokenMultiplier),
        );

        const exposures = [...text.matchAll(/^\| [^\n]*\| (\d{2}) → (\d{1,2}) \| (\d+) → ([\d,]+) \| ([\d,]+) → ([\d,]+) \|/gm)].map(
          (m) => ({
            beforeExposure: Number(m[1]),
            afterExposure: Number(m[2]),
            beforeNodes: Number(m[3]),
            afterNodes: Number(m[4]!.replace(/,/g, "")),
            beforeTokens: Number(m[5]!.replace(/,/g, "")),
            afterTokens: Number(m[6]!.replace(/,/g, "")),
          }),
        );
        expect(exposures, `${rel} per-target metric rows`).toHaveLength(16);
        exposures.forEach((row, i) => {
          const c = report.cases[i]!;
          expect(row, `${rel} row ${i + 1} (${c.id})`).toEqual({
            beforeExposure: c.before.exposureScore,
            afterExposure: c.after.exposureScore,
            beforeNodes: c.before.obligationNodes,
            afterNodes: c.after.obligationNodes,
            beforeTokens: c.before.estimatedTokens,
            afterTokens: c.after.estimatedTokens,
          });
        });
      }
    },
  );
});
