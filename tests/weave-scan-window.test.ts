import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyWeaveTarget } from "../src/shields/weave/weave-decoy.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-weave-window-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** A small JS module whose gate name makes it a crown-jewel *and* a plain candidate. */
function writeCandidate(dir: string, name: string): void {
  writeFileSync(
    join(dir, name),
    `export function check${name.replace(/\W/g, "")}(key) {\n  return key.length > 0;\n}\n`,
    "utf8",
  );
}

describe("bla_verify_weave scan window", () => {
  it("reports the window instead of silently capping a directory scan at 48 files", () => {
    const dir = makeTempDir();
    for (let i = 0; i < 60; i += 1) writeCandidate(dir, `module${i}.js`);

    const report = verifyWeaveTarget(dir);

    expect(report.candidateFilesConsidered).toBe(60);
    expect(report.filesVerified).toBe(48);
    expect(report.truncated).toBe(true);
    expect(report.summary).toContain("48 of 60");
  });

  it("stays untruncated when every candidate fits in the window", () => {
    const dir = makeTempDir();
    for (let i = 0; i < 5; i += 1) writeCandidate(dir, `module${i}.js`);

    const report = verifyWeaveTarget(dir);

    expect(report.candidateFilesConsidered).toBe(5);
    expect(report.filesVerified).toBe(5);
    expect(report.truncated).toBe(false);
    expect(report.summary).not.toContain("were not examined");
  });

  it("honours a raised maxTargets", () => {
    const dir = makeTempDir();
    for (let i = 0; i < 60; i += 1) writeCandidate(dir, `module${i}.js`);

    const report = verifyWeaveTarget(dir, { maxTargets: 64 });

    expect(report.candidateFilesConsidered).toBe(60);
    expect(report.filesVerified).toBe(60);
    expect(report.truncated).toBe(false);
  });
});
