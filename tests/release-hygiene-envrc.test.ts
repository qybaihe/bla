import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  discoverAndLintReleaseHygiene,
  lintReleaseHygieneFile,
} from "../src/engine/release-hygiene-lint.js";

/**
 * The release-hygiene gate exists to stop a populated env file from shipping.
 * `.env` and `.env.*` are covered; a direnv `.envrc` is the same leak in a
 * different filename, so it must be scanned (and refused) too.
 */
const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-envrc-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("release hygiene scans a direnv .envrc", () => {
  it("reports populated secret assignments in a .envrc file", () => {
    const dir = tempDir();
    const file = join(dir, ".envrc");
    writeFileSync(file, "export API_TOKEN=sk-live-1234567890\n");
    const report = lintReleaseHygieneFile(file);
    expect(report.findings.map((f) => f.kind)).toContain("leaked-dotenv-secrets");
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("discovers a .envrc in a directory walk", () => {
    const dir = tempDir();
    writeFileSync(join(dir, ".envrc"), "export DB_PASSWORD=hunter2\n");
    const reports = discoverAndLintReleaseHygiene(dir);
    expect(reports.some((r) => r.findings.some((f) => f.kind === "leaked-dotenv-secrets"))).toBe(true);
  });

  it("leaves a .envrc without secret assignments unscanned as a leak", () => {
    const dir = tempDir();
    const file = join(dir, ".envrc");
    writeFileSync(file, "layout python\nexport PATH=$PATH:/opt/bin\n");
    const report = lintReleaseHygieneFile(file);
    expect(report.findings.map((f) => f.kind)).not.toContain("leaked-dotenv-secrets");
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});
