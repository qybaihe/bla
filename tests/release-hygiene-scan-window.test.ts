import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintReleaseHygieneFile } from "../src/engine/release-hygiene-lint.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-release-hygiene-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const SECRET = "API_KEY=super-secret-value";

describe("release-hygiene dotenv scan window", () => {
  it("finds a secret past the old 4 KiB head window", () => {
    const dir = tempDir();
    const file = join(dir, ".env");
    const padding = Array.from(
      { length: 200 },
      (_, i) => `# filler line ${i} ${"x".repeat(48)}`,
    ).join("\n");
    writeFileSync(file, `${padding}\n${SECRET}\n`, "utf8");

    const report = lintReleaseHygieneFile(file);

    expect(report.findings.map((f) => f.kind)).toContain("leaked-dotenv-secrets");
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("reports a truncated scan instead of passing an oversized dotenv as clean", () => {
    const dir = tempDir();
    const file = join(dir, ".env");
    const padding = `# ${"x".repeat(1024)}\n`.repeat(300);
    writeFileSync(file, `${padding}${SECRET}\n`, "utf8");

    const report = lintReleaseHygieneFile(file);

    expect(report.findings.map((f) => f.kind)).toContain("release-hygiene-scan-truncated");
    expect(report.shouldRefuseBankrupt).toBe(false);
  });

  it("does not report truncation for a small dotenv", () => {
    const dir = tempDir();
    const file = join(dir, ".env");
    writeFileSync(file, `${SECRET}\n`, "utf8");

    const report = lintReleaseHygieneFile(file);

    expect(report.findings.map((f) => f.kind)).toContain("leaked-dotenv-secrets");
    expect(report.findings.map((f) => f.kind)).not.toContain("release-hygiene-scan-truncated");
  });
});
