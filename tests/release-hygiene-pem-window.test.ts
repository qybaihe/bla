import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintReleaseHygieneFile } from "../src/engine/release-hygiene-lint.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-release-hygiene-pem-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("release-hygiene PEM scan window", () => {
  it("reports a key file whose header sits past the 4 KiB head window", () => {
    const dir = tempDir();
    const file = join(dir, "bundle.pem");
    const padding = Array.from(
      { length: 140 },
      (_, i) => `# certificate comment ${i} ${"x".repeat(40)}`,
    ).join("\n");
    writeFileSync(file, `${padding}\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n`, "utf8");

    const report = lintReleaseHygieneFile(file);
    const kinds = report.findings.map((f) => f.kind);

    expect(kinds).toContain("release-hygiene-scan-truncated");
    expect(report.shouldRefuseBankrupt).toBe(false);
  });

  it("still reports a private key inside the head window without a truncation finding", () => {
    const dir = tempDir();
    const file = join(dir, "server.pem");
    writeFileSync(file, "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n", "utf8");

    const report = lintReleaseHygieneFile(file);
    expect(report.findings.map((f) => f.kind)).toContain("leaked-private-key");
    expect(report.findings.map((f) => f.kind)).not.toContain("release-hygiene-scan-truncated");
    expect(report.shouldRefuseBankrupt).toBe(true);
  });
});
