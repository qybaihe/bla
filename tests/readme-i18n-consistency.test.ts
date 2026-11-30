import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { isNodeSqliteAvailable } from "../src/core/sqlite-runtime.js";
import { runShowcaseBenchmark } from "../src/engine/benchmark.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const README_DIR = join(ROOT, "docs/readme");
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");

const localizedReadmes = readdirSync(README_DIR)
  .filter((name) => /^README_[a-zA-Z-]+\.md$/.test(name))
  .sort();

/** Compact template READMEs that previously shipped half-translated English stubs. */
const compactReadmes = localizedReadmes.filter((name) => name !== "README_zh.md");

const UNTRANSLATED_TEMPLATE_SNIPPETS = [
  "Embeds hardware enclave delegation manifests",
  "Trips `REA`'s internal analyzer limits",
  "What BLA injects & how REA fails",
  "Built-in Babel AST engine",
  "Showcase Target | Before BLA",
  "<strong>Which agents can use BLA?</strong>",
  "<strong>Does BLA slow down my app or change its runtime output?</strong>",
  "<strong>Do I need Hopper, Ghidra, IDA, or WABT installed?</strong>",
  "<strong>Does BLA upload my source code or binaries anywhere?</strong>",
] as const;

const STALE_BENCHMARK_SNIPPETS = [
  "2,121.3x",
  "10,182,068",
  "10,182,169",
  "1,711,235",
  "161.9x",
  "376.5x",
  "398.6x",
  "313.1x",
  "3,172.7×",
] as const;

const REQUIRED_ANCHORS = [
  '<a id="quick-start"></a>',
  '<a id="how-bla-works"></a>',
  '<a id="what-you-can-protect"></a>',
  '<a id="showcases"></a>',
  '<a id="faq"></a>',
  '<a id="documentation"></a>',
] as const;

describe("localized README translation and benchmark consistency", () => {
  it("covers every language linked from the root README", () => {
    // 22 localized files under docs/readme/ + root README.md = 23 languages.
    expect(localizedReadmes.length).toBe(22);
    for (const name of localizedReadmes) {
      expect(read("README.md"), name).toContain(`(docs/readme/${name})`);
    }
  });

  it("leaves no untranslated English template stubs or stale benchmark figures", () => {
    for (const name of compactReadmes) {
      const text = read(`docs/readme/${name}`);
      for (const snippet of UNTRANSLATED_TEMPLATE_SNIPPETS) {
        expect(text.includes(snippet), `${name} still contains untranslated template: ${snippet}`).toBe(false);
      }
      for (const anchor of REQUIRED_ANCHORS) {
        expect(text, `${name} missing anchor ${anchor}`).toContain(anchor);
      }
    }
    for (const name of localizedReadmes) {
      const text = read(`docs/readme/${name}`);
      for (const stale of STALE_BENCHMARK_SNIPPETS) {
        expect(text.includes(stale), `${name} still contains stale benchmark figure ${stale}`).toBe(false);
      }
      for (const match of text.matchAll(/Run (\d+)-target Counter-REA benchmark/g)) {
        expect(match[1], `${name} benchmark target count in shell comments`).toBe("16");
      }
    }
  });

  it("keeps Markdown tables structurally aligned in every localized README", () => {
    for (const name of localizedReadmes) {
      const lines = read(`docs/readme/${name}`).split("\n");
      let expectedPipes = 0;
      lines.forEach((line, index) => {
        if (!line.startsWith("|")) {
          expectedPipes = 0;
          return;
        }
        const pipes = (line.match(/\|/g) ?? []).length;
        if (expectedPipes === 0) expectedPipes = pipes;
        expect(pipes, `${name}:${index + 1} table pipe count`).toBe(expectedPipes);
      });
    }
  });

  it.skipIf(!isNodeSqliteAvailable())(
    "publishes every current 16-target benchmark multiplier in every localized README",
    async () => {
      const report = await runShowcaseBenchmark();
      const expected = report.cases.map((c) =>
        c.tokenMultiplier.toLocaleString("en-US", {
          minimumFractionDigits: 1,
          maximumFractionDigits: 1,
        }),
      );
      for (const name of localizedReadmes) {
        const text = read(`docs/readme/${name}`);
        for (const mult of expected) {
          expect(text.includes(`${mult}×`), `${name} missing current multiplier ${mult}×`).toBe(true);
        }
      }
    },
  );
});
