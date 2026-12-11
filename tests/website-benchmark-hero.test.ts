import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { isNodeSqliteAvailable } from "../src/core/sqlite-runtime.js";
import { runShowcaseBenchmark } from "../src/engine/benchmark.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");

/**
 * The landing-page hero card is the most-quoted number on the site. It drifted
 * to `14 / 14` when the showcase suite grew to 16 targets, so pin it to the
 * suite the CLI actually runs instead of to prose elsewhere on the site.
 */
describe("website hero benchmark metric", () => {
  it("states the same target count the showcase suite runs", () => {
    const hero = read("website/index.html").match(
      /<span class="hero-metric-num">(\d+)\s*\/\s*(\d+)<\/span>/,
    );
    expect(hero, "index.html must keep a `N / N` hero metric card").not.toBeNull();
    expect(hero![1]).toBe(hero![2]);
  });

  it.skipIf(!isNodeSqliteAvailable())(
    "matches the number of targets the benchmark suite reports",
    async () => {
      const report = await runShowcaseBenchmark();
      const hero = read("website/index.html").match(
        /<span class="hero-metric-num">(\d+)\s*\/\s*(\d+)<\/span>/,
      );
      expect(hero, "index.html must keep a `N / N` hero metric card").not.toBeNull();
      expect(hero![1]).toBe(String(report.cases.length));
      expect(hero![2]).toBe(String(report.cases.length));
    },
  );
});
