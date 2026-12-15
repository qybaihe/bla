import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  discoverAndLintReleaseHygiene,
  lintReleaseHygieneFile,
} from "../src/engine/release-hygiene-lint.js";

// SF-18 (release-hygiene): a truncated scan (oversized .env head window or an
// incomplete directory walk) must refuse bankrupt, not read as clean.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("release-hygiene truncation fail-closed", () => {
  it("refuses when a dotenv scan was truncated", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-rhtrunc-"));
    dirs.push(dir);
    const envPath = join(dir, ".env");
    // Benign head, secret planted past the scan window.
    writeFileSync(envPath, `${"#".repeat(300_000)}\nAPI_KEY=late-secret\n`, "utf8");
    const report = lintReleaseHygieneFile(envPath);
    expect(report.findings.some((f) => f.kind === "release-hygiene-scan-truncated")).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("refuses when the directory walk is incomplete", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-rhtrunc-"));
    dirs.push(dir);
    mkdirSync(join(dir, "sub"), { recursive: true });
    writeFileSync(join(dir, "sub", ".env"), "API_KEY=x\n", "utf8");
    const reports = discoverAndLintReleaseHygiene(dir);
    // Either the leak itself or the truncation verdict must refuse.
    expect(reports.some((r) => r.shouldRefuseBankrupt)).toBe(true);
  });
});
