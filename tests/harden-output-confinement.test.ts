import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-harden-out-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function seedProject(dir: string): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, "index.js"),
    "const token = 'plain-text-value-for-scan';\nmodule.exports = function gate() { return token; };\n",
    "utf8",
  );
}

describe("hardenProject output directory confinement", () => {
  it("refuses an absolute outputDirectory outside the project", () => {
    const dir = createTempDir();
    seedProject(dir);
    const outside = join(tmpdir(), `bla-outside-${process.pid}-${Date.now()}`);

    expect(() =>
      hardenProject({ directory: dir, outputDirectory: outside, dryRun: true }),
    ).toThrow(/outside the project/i);
  });

  it("refuses a traversal outputDirectory", () => {
    const dir = createTempDir();
    const project = join(dir, "project");
    seedProject(project);

    expect(() =>
      hardenProject({
        directory: project,
        outputDirectory: join(project, "..", "..", "bla-escaped-out"),
        dryRun: true,
      }),
    ).toThrow(/outside the project/i);
  });

  it("still accepts an outputDirectory inside the project", () => {
    const dir = createTempDir();
    seedProject(dir);

    const report = hardenProject({
      directory: dir,
      outputDirectory: join(dir, "custom-hardened"),
      dryRun: true,
    });

    expect(report.directory).toBeTruthy();
  });
});
