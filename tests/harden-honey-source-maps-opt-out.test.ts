import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";
import { loadBlaConfig } from "../src/core/config.js";

/**
 * `.blarc` `honeySourceMaps` and `--no-honey-maps` reach `protect`/`defend`
 * but not the primary `harden` path: `HardenProjectOptions` had no field and
 * `hardenProjectCore` never forwarded it to `defendTarget`, so an explicit
 * opt-out still embedded the honey `sourceMappingURL` directive.
 */
const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-honey-harden-"));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const JS = "export const add = (a, b) => a + b;\nexport const twice = (a) => add(a, a);\n";

function writeProject(dir: string, config?: Record<string, unknown>): string {
  writeFileSync(
    join(dir, "bla.config.json"),
    JSON.stringify({ seed: "0123456789abcdef0123456789abcdef", ...config }),
    "utf8",
  );
  const dist = join(dir, "dist");
  mkdirSync(dist, { recursive: true });
  writeFileSync(join(dist, "app.mjs"), JS, "utf8");
  return dist;
}

describe("harden honours the honey source-map opt-out", () => {
  it("omits sourceMappingURL when honeySourceMaps:false is configured", () => {
    const dir = createTempDir();
    const dist = writeProject(dir, { honeySourceMaps: false });
    expect(loadBlaConfig(dir).config.honeySourceMaps).toBe(false);
    const report = hardenProject({ directory: dist, intensity: "balanced" });
    const out = readFileSync(join(report.outputDirectory, "app.mjs"), "utf8");
    expect(out).not.toContain("sourceMappingURL");
  });

  it("still emits sourceMappingURL by default", () => {
    const dir = createTempDir();
    const dist = writeProject(dir);
    const report = hardenProject({ directory: dist, intensity: "balanced" });
    const out = readFileSync(join(report.outputDirectory, "app.mjs"), "utf8");
    expect(out).toContain("sourceMappingURL");
  });

  it("hardenProject option honeySourceMaps:false overrides the config default", () => {
    const dir = createTempDir();
    const dist = writeProject(dir);
    const report = hardenProject({
      directory: dist,
      intensity: "balanced",
      honeySourceMaps: false,
    });
    const out = readFileSync(join(report.outputDirectory, "app.mjs"), "utf8");
    expect(out).not.toContain("sourceMappingURL");
  });
});
