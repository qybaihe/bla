import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";

// SF-20: the default `.bla-hardened` mirror must pass the same admission as an
// explicit outputDirectory. (Discovery truncation itself is already honest
// via offset/maxArtifacts paging — pinned by harden-discovery-targeting.)
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function put(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true });
  writeFileSync(join(root, rel), content, "utf8");
}

function opts(dir: string) {
  return {
    directory: dir,
    intensity: "stealth" as const,
    seed: "sf20-seed",
    applyStateRoot: mkdtempSync(join(tmpdir(), "bla-sf20-state-")),
  };
}

function projectUnder(parent: string, sub: string): string {
  const dir = join(parent, sub);
  mkdirSync(dir, { recursive: true });
  put(dir, "package.json", JSON.stringify({ name: "fixture", version: "1.0.0", scripts: { build: "node tools/build.mjs" } }));
  put(dir, "dist/index.html", "<!doctype html><script type=module src=./assets/app.js></script>");
  put(dir, "dist/assets/app.js", "document.getElementById('app').textContent = 'hi';\n");
  put(dir, "tools/build.mjs", "console.log('build');\n");
  return dir;
}

describe("harden default output admission", () => {
  it("refuses a default mirror inside a .git segment", () => {
    const base = mkdtempSync(join(tmpdir(), "bla-sf20git-"));
    dirs.push(base);
    const dir = projectUnder(join(base, ".git"), "proj");
    expect(() => hardenProject(opts(dir))).toThrow(/Refusing an output directory inside \.git/);
  });

  it("hardens normally with the default output", () => {
    const base = mkdtempSync(join(tmpdir(), "bla-sf20-"));
    dirs.push(base);
    const dir = projectUnder(base, "proj");
    const report = hardenProject(opts(dir));
    expect(report.outputDirectory).toContain(".bla-hardened");
    expect(report.hardenedCount).toBeGreaterThanOrEqual(1);
  });
});
