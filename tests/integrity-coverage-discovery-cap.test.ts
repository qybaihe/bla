import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintIntegrityCoverage } from "../src/engine/integrity-coverage.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";

/**
 * Discovery must not look like a clean scan when its own bounds stopped it.
 * The unreadable-directory hole is named since #526; the file and depth caps
 * were silent, so a project with more than 32 matrices (or one nested past the
 * depth cap) could hide a failing matrix from the gate.
 */

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function writeMatrix(dir: string): void {
  writeFileSync(join(dir, "integrity-coverage.json"), "{}", "utf8");
}

function collectTruncation(dir: string): string[] {
  const reasons: string[] = [];
  discoverAndLintIntegrityCoverage(dir, { onTruncated: (reason) => reasons.push(reason) });
  return reasons;
}

describe("integrity-coverage discovery bounds", () => {
  it("names the file cap instead of stopping at 32 matrices silently", () => {
    const dir = tempDir("bla-intcov-cap-");
    for (let i = 0; i < 33; i += 1) {
      const sub = join(dir, `m${i}`);
      mkdirSync(sub);
      writeMatrix(sub);
    }

    expect(collectTruncation(dir).join(" ")).toMatch(/file limit \(32\)/i);
  });

  it("names the depth cap", () => {
    const dir = tempDir("bla-intcov-depth-");
    let current = dir;
    for (let i = 0; i < 10; i += 1) {
      current = join(current, `d${i}`);
      mkdirSync(current);
    }
    writeMatrix(current);

    expect(collectTruncation(dir).join(" ")).toMatch(/depth limit \(8\)/i);
  });

  it("says nothing when every matrix fits", () => {
    const dir = tempDir("bla-intcov-clean-");
    writeMatrix(dir);
    expect(collectTruncation(dir)).toEqual([]);
  });

  it("surfaces the cutoff through the unified gate coverage", () => {
    const dir = tempDir("bla-intcov-gate-");
    for (let i = 0; i < 33; i += 1) {
      const sub = join(dir, `m${i}`);
      mkdirSync(sub);
      writeMatrix(sub);
    }

    const report = scanPackagingGates({ directory: dir, intensity: "bankrupt" });
    const coverage = report.coverage.find((c) => c.gate === "integrity-coverage");
    expect(coverage?.truncated).toBe(true);
  });

  it("does not flag ordinary package trees, virtualenvs or BLA output with no matrices", () => {
    const dir = tempDir("bla-intcov-ordinary-");
    for (const rel of [
      "src/main/java/com/example/app",
      ".venv/lib/python3.12/site-packages/pip/_internal/utils",
      ".bla-hardened/dist/assets/chunks/nested/deep",
    ]) {
      mkdirSync(join(dir, rel), { recursive: true });
    }
    writeFileSync(join(dir, "src/main/java/com/example/app/Main.java"), "class Main {}\n");

    const report = scanPackagingGates({ directory: dir, intensity: "bankrupt" });
    expect(report.findings.filter((f) => f.gate === "integrity-coverage")).toEqual([]);
    expect(report.coverage.find((c) => c.gate === "integrity-coverage")?.truncated).toBe(false);
  });
});
