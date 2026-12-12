import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";

function scratch(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

describe("audit text-target read ceiling", () => {
  it("names a text target above the ceiling instead of reading it whole", () => {
    const dir = scratch("bla-audit-cap-");
    try {
      const file = join(dir, "app.js");
      writeFileSync(file, "export const x = 1;\n".repeat(64), "utf8");
      const report = auditTarget(file, { maxTextBytes: 32 });
      expect(report.unreadableFiles?.join(" ")).toContain("text-scan ceiling");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("still audits a text target below the ceiling", () => {
    const dir = scratch("bla-audit-ok-");
    try {
      const file = join(dir, "app.js");
      writeFileSync(file, "export const x = 1;\n", "utf8");
      const report = auditTarget(file);
      expect(report.unreadableFiles ?? []).toEqual([]);
      expect(report.detectedFormat).toBe("javascript");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});