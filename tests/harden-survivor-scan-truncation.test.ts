import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("plaintext-survivor scan window honesty", () => {
  it("names a truncated source window instead of reporting a clean survivor scan", () => {
    // The plaintext-secret scanner inspects the first 800,000 characters and
    // emits only a warning for the tail. findPlaintextSurvivors keeps error
    // findings only, so a secret past 800k used to produce neither survivors
    // nor a skip verdict — the artifact looked clean.
    const dir = tempDir("bla-surv-trunc-");
    const pad = `// ${"x".repeat(800_010)}\n`;
    // Assembled so no scanner-recognisable token is written into the repo.
    const secret = ["7f3a9c2e", "1b8d4f6a", "0e5c9b7d", "3a1f8e6c"].join("");
    const source = `${pad}const token = "${secret}";\nmodule.exports = { token };\n`;
    const file = join(dir, "dist", "app.cjs");
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, source);

    const report = hardenProject({
      directory: dir,
      intensity: "balanced",
      seed: "survivor-window-seed",
      applyStateRoot: tempDir("bla-surv-state-"),
    });
    const summary = report.artifacts[0]!;
    expect(summary.success, summary.error).toBe(true);
    expect(summary.plaintextSurvivorScan).toBe("skipped-scan-window-truncated");
    expect(report.nextSteps?.join("\n")).toContain("skipped-scan-window-truncated");
  }, 240000);
});
