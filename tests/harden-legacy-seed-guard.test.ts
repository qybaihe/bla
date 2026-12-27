import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveProjectSeed } from "../src/core/config.js";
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

function projectWithSeed(seed: string): { dir: string; state: string } {
  const dir = tempDir("bla-seed-guard-");
  mkdirSync(join(dir, "dist"), { recursive: true });
  writeFileSync(join(dir, "dist", "app.mjs"), "export const add = (a, b) => a + b;\n");
  writeFileSync(join(dir, ".blarc"), JSON.stringify({ seed }), "utf8");
  return { dir, state: tempDir("bla-seed-guard-state-") };
}

describe("harden seed policy for project config", () => {
  it("replaces a legacy fixed .blarc seed instead of hardening with it", () => {
    const { dir, state } = projectWithSeed("bla-shield-seed-v1");
    const report = hardenProject({
      directory: dir,
      intensity: "stealth",
      applyStateRoot: state,
    });
    expect(report.overallSuccess).toBe(true);
    const stored = JSON.parse(readFileSync(join(dir, ".blarc"), "utf8")) as { seed: string };
    expect(stored.seed).not.toBe("bla-shield-seed-v1");
    expect(stored.seed.trim().length).toBeGreaterThan(0);
  });

  it("does not use a legacy .blarc seed during a dry-run either", () => {
    const { dir, state } = projectWithSeed("bla-shield-seed-v1");
    const dry = hardenProject({
      directory: dir,
      intensity: "stealth",
      dryRun: true,
      applyStateRoot: state,
    });
    const explicitLegacy = hardenProject({
      directory: dir,
      intensity: "stealth",
      dryRun: true,
      seed: "bla-shield-seed-v1",
      applyStateRoot: state,
    });
    expect(dry.runId).not.toBe(explicitLegacy.runId);
    // A dry-run must not rewrite the project config.
    expect(readFileSync(join(dir, ".blarc"), "utf8")).toContain("bla-shield-seed-v1");
  });

  it("treats a whitespace-only stored seed as unusable and replaces it", () => {
    const dir = tempDir("bla-seed-whitespace-");
    writeFileSync(join(dir, ".blarc"), JSON.stringify({ seed: "   " }), "utf8");
    const resolved = resolveProjectSeed(dir);
    expect(resolved.persisted).toBe(true);
    expect(resolved.seed.trim().length).toBeGreaterThan(0);
    expect(resolved.seed).not.toBe("   ");
  });
});
