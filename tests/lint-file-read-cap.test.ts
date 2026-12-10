import { closeSync, ftruncateSync, mkdtempSync, openSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { lintLaneIndependenceFile } from "../src/engine/lane-independence-lint.js";
import { lintPlaintextSecretsFile } from "../src/engine/plaintext-secret-lint.js";

/** Far past any sane read ceiling; sparse on disk, never materialised in memory. */
const OVERSIZED_BYTES = 64 * 1024 * 1024;

function sparseFile(dir: string, name: string, bytes: number): string {
  const path = join(dir, name);
  const fd = openSync(path, "w");
  try {
    ftruncateSync(fd, bytes);
  } finally {
    closeSync(fd);
  }
  return path;
}

/**
 * A lint is a refuse gate, so a target it never read must not come back looking
 * clean. These wrappers used to `readFileSync` the whole file before applying
 * their scan window, so naming a multi-GB file (CLI or MCP) allocated it first.
 */
describe("lint file read ceilings", () => {
  it("reports an oversized lane-independence target instead of reading it whole", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-lane-cap-"));
    const big = sparseFile(dir, "bundle.js", OVERSIZED_BYTES);
    try {
      const report = lintLaneIndependenceFile(big);
      expect(report.findings.map((finding) => finding.id)).toContain("lane-input-oversized");
      expect(report.truncated).toBe(true);
      expect(report.scannedChars).toBe(0);
      expect(report.oneLineAdvice).toMatch(/did not inspect/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports an oversized plaintext-secret target instead of reading it whole", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-plaintext-cap-"));
    const big = sparseFile(dir, "panel.html", OVERSIZED_BYTES);
    try {
      const report = lintPlaintextSecretsFile(big);
      expect(report.findings.map((finding) => finding.id)).toContain("plaintext-input-oversized");
      expect(report.looksExposed).toBe(false);
      expect(report.shouldRefuseBankrupt).toBe(false);
      expect(report.oneLineAdvice).toMatch(/did not inspect/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("still lints an ordinary file with no oversized finding", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-lint-small-"));
    const small = join(dir, "gate.js");
    writeFileSync(small, "export function unlock(k) { return k === 'A' || k === 'B'; }\n", "utf8");
    try {
      const lane = lintLaneIndependenceFile(small);
      expect(lane.findings.map((finding) => finding.id)).not.toContain("lane-input-oversized");
      const plaintext = lintPlaintextSecretsFile(small);
      expect(plaintext.findings.map((finding) => finding.id)).not.toContain(
        "plaintext-input-oversized",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
