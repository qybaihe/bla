import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defendTarget } from "../src/engine/defender.js";
import { formatOneClickDefenseReport } from "../src/ui/reporter.js";

const roots: string[] = [];

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("one-click defend report honesty", () => {
  it("lists the score gaps behind the reported cap", () => {
    const root = mkdtempSync(join(tmpdir(), "bla-defend-report-"));
    roots.push(root);
    const input = join(root, "app.js");
    writeFileSync(
      input,
      'function double(x) { return x * 2; }\nconsole.log(double(21));\n',
      "utf8",
    );

    const report = defendTarget({ inputPath: input, intensity: "balanced" });
    expect(report.verification.defenseScoreGaps?.length ?? 0).toBeGreaterThan(0);

    const text = formatOneClickDefenseReport(report);
    expect(text).toContain("Honesty cap:");
    expect(text).toContain("Known gaps (score honesty):");
    expect(text).toContain("self-seal-not-enabled");
    expect(text).toContain("sidecar-entangle-not-enabled");
  }, 120_000);
});