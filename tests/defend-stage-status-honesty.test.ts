import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defendTarget } from "../src/engine/defender.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-defend-stages-"));
  tempDirs.push(dir);
  return dir;
}

function stage(report: ReturnType<typeof defendTarget>, index: number) {
  const found = report.stages[index];
  if (found === undefined) throw new Error(`missing stage ${index}`);
  return found;
}

describe("one-click defence stage honesty", () => {
  it("marks a partial baseline audit instead of reporting every stage passed", () => {
    const dir = scratch();
    const inputPath = join(dir, "app");
    mkdirSync(inputPath);
    writeFileSync(join(inputPath, "main.js"), "export const answer = 42;\n", "utf8");
    // The auditor bounds each file at 2 MiB; a larger entry is skipped, so the
    // baseline is partial even though nothing threw.
    writeFileSync(join(inputPath, "large.log"), Buffer.alloc(3 * 1024 * 1024, 0x41));

    const report = defendTarget({
      inputPath,
      outputPath: join(dir, "out"),
      intensity: "stealth",
      seed: "defend-stages",
    });

    expect(stage(report, 0).headline).not.toMatch(/neutralized/i);
    expect(stage(report, 1).status).toBe("warn");
    expect(stage(report, 1).headline).toMatch(/partial/i);
  });

  it("keeps the baseline stage passed when the whole tree was audited", () => {
    const dir = scratch();
    const inputPath = join(dir, "app");
    mkdirSync(inputPath);
    writeFileSync(join(inputPath, "main.js"), "export const answer = 42;\n", "utf8");

    const report = defendTarget({
      inputPath,
      outputPath: join(dir, "out"),
      intensity: "stealth",
      seed: "defend-stages",
    });

    expect(stage(report, 1).status).toBe("passed");
    expect(stage(report, 1).headline).not.toMatch(/partial/i);
  });
});