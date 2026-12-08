import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintReleaseHygieneFile } from "../src/engine/release-hygiene-lint.js";

/**
 * The release-hygiene gate exists to stop a populated `.env` or private key from
 * shipping. "Could not read it" must therefore not be reported as "clean" — but a
 * missing path is a different case and must stay quiet.
 */
const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-release-hygiene-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("release-hygiene treats an unreadable candidate as unscanned", () => {
  it("refuses when a .env exists but cannot be scanned", () => {
    const dir = tempDir();
    // A directory at the .env path: it exists, but there are no bytes this gate
    // can read, and "could not scan it" must not read as "clean". (A permission
    // denial is the other way in, and is platform-dependent; this fixture is not.)
    mkdirSync(join(dir, ".env"), { recursive: true });

    const report = lintReleaseHygieneFile(join(dir, ".env"));

    expect(report.findings.map((f) => f.kind)).toContain("release-hygiene-unreadable");
    expect(report.shouldRefuseBankrupt).toBe(true);
    expect(report.oneLineAdvice).toMatch(/could not be read/);
  });

  it("stays quiet for a .env that is simply not there", () => {
    const report = lintReleaseHygieneFile(join(tempDir(), ".env"));

    expect(report.findings).toHaveLength(0);
    expect(report.shouldRefuseBankrupt).toBe(false);
    expect(report.oneLineAdvice).toBe("No release-hygiene leaks detected.");
  });

  it("still passes a readable .env with no secret assignments", () => {
    const dir = tempDir();
    const envPath = join(dir, ".env");
    writeFileSync(envPath, "# template only\nNODE_ENV=production\n", "utf8");

    const report = lintReleaseHygieneFile(envPath);

    expect(report.findings).toHaveLength(0);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });

  it("still reports a truncated scan without refusing on it", () => {
    const dir = tempDir();
    const envPath = join(dir, ".env");
    writeFileSync(envPath, `# ${"x".repeat(300 * 1024)}\n`, "utf8");

    const report = lintReleaseHygieneFile(envPath);

    expect(report.findings.map((f) => f.kind)).toContain("release-hygiene-scan-truncated");
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});