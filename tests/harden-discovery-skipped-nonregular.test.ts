import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverHardenTargets, hardenProject } from "../src/engine/harden.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function canCreateDirLink(target: string, link: string): boolean {
  try {
    symlinkSync(target, link, process.platform === "win32" ? "junction" : "dir");
    return true;
  } catch {
    return false;
  }
}

describe("discovery reports skipped non-regular entries", () => {
  it("names a symlinked build-output entry instead of dropping it silently", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-discovery-skip-"));
    dirs.push(dir);
    mkdirSync(join(dir, "dist"), { recursive: true });
    mkdirSync(join(dir, "external"), { recursive: true });
    writeFileSync(join(dir, "dist", "app.js"), "module.exports = 1;\n");
    writeFileSync(join(dir, "external", "linked.js"), "module.exports = 2;\n");
    const link = join(dir, "dist", "linked");
    if (!canCreateDirLink(join(dir, "external"), link)) return;

    const discovery = discoverHardenTargets(dir);
    expect(discovery.skippedNonRegular).toContain("dist/linked (symlink)");

    const report = hardenProject({
      directory: dir,
      dryRun: true,
      seed: "discovery-skip-seed",
    });
    expect(report.skippedNonRegular).toContain("dist/linked (symlink)");
    expect(report.nextSteps?.join("\n")).toContain("dist/linked");
  });
});
